//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/postgres"
)

func TestAPITokensOnPostgres(t *testing.T) {
	ctx := context.Background()
	pool := migrated(t)
	st := postgres.NewAuthStore(pool)
	orgA, orgB := newOrg(t, pool), newOrg(t, pool)
	alice, err := st.CreateUser(ctx, orgA, "alice@example.com", "x", auth.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	bob, err := st.CreateUser(ctx, orgB, "bob@example.com", "x", auth.RoleMember)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Microsecond)
	hash := func(s string) []byte { return auth.HashToken(s) }

	tok, err := st.CreateAPIToken(ctx, orgA, alice.ID, "ci", hash("a"), []string{auth.ScopeRead, auth.ScopePush}, nil, at)
	if err != nil {
		t.Fatal(err)
	}
	if tok.OrgID != orgA || tok.CreatedBy != alice.ID || tok.CreatedByEmail != "alice@example.com" || tok.Name != "ci" ||
		!slices.Equal(tok.Scopes, []string{auth.ScopeRead, auth.ScopePush}) || tok.ExpiresAt != nil || tok.LastUsedAt != nil || tok.RevokedAt != nil || !tok.CreatedAt.Equal(at) {
		t.Fatalf("created: %+v", tok)
	}

	// The creator must be a user of the organization named.
	if _, err := st.CreateAPIToken(ctx, orgB, alice.ID, "x", hash("cross"), []string{auth.ScopeRead}, nil, at); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("a token for another organization's user: %v", err)
	}
	// The database refuses what the service should never send.
	if _, err := st.CreateAPIToken(ctx, orgA, alice.ID, "dup", hash("a"), []string{auth.ScopeRead}, nil, at); err == nil {
		t.Error("two tokens with one hash")
	}
	if _, err := st.CreateAPIToken(ctx, orgA, alice.ID, "", hash("noname"), []string{auth.ScopeRead}, nil, at); err == nil {
		t.Error("a token with no name")
	}
	if _, err := st.CreateAPIToken(ctx, orgA, alice.ID, "noscope", hash("noscope"), []string{}, nil, at); err == nil {
		t.Error("a token with no scope")
	}

	// Use: the identity of the creator, with the token's scopes, and a stamp.
	id, err := st.APITokenIdentity(ctx, hash("a"))
	if err != nil {
		t.Fatal(err)
	}
	if id.UserID != alice.ID || id.OrgID != orgA || id.Email != "alice@example.com" || id.Role != auth.RoleAdmin || id.OrgName != "test" ||
		id.TokenID == nil || *id.TokenID != tok.ID || !slices.Equal(id.Scopes, tok.Scopes) {
		t.Errorf("identity: %+v", id)
	}
	if _, err := st.APITokenIdentity(ctx, hash("never issued")); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("unknown token: %v", err)
	}

	// Expiry is judged by the database clock.
	past, future := at.Add(-time.Minute), at.Add(time.Hour)
	if _, err := st.CreateAPIToken(ctx, orgA, alice.ID, "old", hash("old"), []string{auth.ScopeRead}, &past, at.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.CreateAPIToken(ctx, orgA, alice.ID, "new", hash("new"), []string{auth.ScopeWrite}, &future, at.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.APITokenIdentity(ctx, hash("old")); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("expired token: %v", err)
	}
	if _, err := st.APITokenIdentity(ctx, hash("new")); err != nil {
		t.Errorf("token with a later expiry: %v", err)
	}

	// The list is the organization's, newest first, with use stamps.
	theirs, err := st.CreateAPIToken(ctx, orgB, bob.ID, "theirs", hash("b"), []string{auth.ScopeRead}, nil, at)
	if err != nil {
		t.Fatal(err)
	}
	list, err := st.APITokens(ctx, orgA)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, l := range list {
		names = append(names, l.Name)
		if l.OrgID != orgA || l.CreatedByEmail != "alice@example.com" {
			t.Errorf("listed: %+v", l)
		}
		if used := l.LastUsedAt != nil; used != (l.Name != "old") {
			t.Errorf("%s: last used %v", l.Name, l.LastUsedAt)
		}
	}
	if !slices.Equal(names, []string{"new", "ci", "old"}) {
		t.Errorf("list: %v", names)
	}
	if !list[0].ExpiresAt.Equal(future) {
		t.Errorf("expiry %v, want %v", list[0].ExpiresAt, future)
	}

	// Revoke: only within the organization; the first time is kept.
	if err := st.RevokeAPIToken(ctx, orgA, theirs.ID, at); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("revoking another organization's token: %v", err)
	}
	if err := st.RevokeAPIToken(ctx, orgA, uuid.New(), at); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("revoking an unknown token: %v", err)
	}
	if _, err := st.APITokenIdentity(ctx, hash("b")); err != nil {
		t.Errorf("their token after the refused revoke: %v", err)
	}
	if err := st.RevokeAPIToken(ctx, orgA, tok.ID, at.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := st.RevokeAPIToken(ctx, orgA, tok.ID, at.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := st.APITokenIdentity(ctx, hash("a")); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("revoked token: %v", err)
	}
	list, _ = st.APITokens(ctx, orgA)
	if r := list[1].RevokedAt; r == nil || !r.Equal(at.Add(time.Minute)) {
		t.Errorf("revoked at %v", r)
	}

	// A disabled user's tokens stop working, and work again when enabled.
	if err := st.SetDisabled(ctx, orgA, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := st.APITokenIdentity(ctx, hash("new")); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("token of a disabled user: %v", err)
	}
	if err := st.SetDisabled(ctx, orgA, alice.ID, false); err != nil {
		t.Fatal(err)
	}
	if _, err := st.APITokenIdentity(ctx, hash("new")); err != nil {
		t.Errorf("token of a re-enabled user: %v", err)
	}
}
