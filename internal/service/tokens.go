package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/store"
)

// ErrUnknownToken is a token to revoke that the organization does not have.
var ErrUnknownToken = errors.New("no such API token")

const maxTokenNameLen = 100

// CreateToken makes an API token that acts for the signed-in user within
// scopes, until expiresAt (nil: until it is revoked). The returned token is
// its only copy: the store keeps a SHA-256 of it.
func (a *Auth) CreateToken(ctx context.Context, by auth.Identity, name string, scopes []string, expiresAt *time.Time) (string, auth.APIToken, error) {
	name = strings.TrimSpace(name)
	switch {
	case by.TokenID != nil:
		// A token that could make tokens would outlive its own revocation.
		return "", auth.APIToken{}, InputError{"an API token cannot create API tokens; sign in"}
	case name == "" || utf8.RuneCountInString(name) > maxTokenNameLen || strings.ContainsAny(name, "\r\n\t"):
		return "", auth.APIToken{}, InputError{fmt.Sprintf("give the token a name of 1 to %d characters", maxTokenNameLen)}
	case len(scopes) == 0:
		return "", auth.APIToken{}, InputError{"choose at least one scope: " + strings.Join(auth.Scopes(), ", ")}
	case expiresAt != nil && !expiresAt.After(a.now()):
		return "", auth.APIToken{}, InputError{"the expiry is in the past"}
	}
	var held []string
	for _, s := range auth.Scopes() { // stored in one order, each once
		if slices.Contains(scopes, s) {
			held = append(held, s)
		}
	}
	for _, s := range scopes {
		if !auth.ValidScope(s) {
			return "", auth.APIToken{}, InputError{fmt.Sprintf("%q is not a scope; the scopes are %s", s, strings.Join(auth.Scopes(), ", "))}
		}
	}
	token, hash := auth.NewAPIToken()
	t, err := a.store.CreateAPIToken(ctx, by.OrgID, by.UserID, name, hash, held, expiresAt, a.now())
	if err != nil {
		return "", auth.APIToken{}, fmt.Errorf("create api token: %w", err)
	}
	a.log.InfoContext(ctx, "api token created", "token_id", t.ID.String(), "org_id", by.OrgID.String(),
		"user_id", by.UserID.String(), "scopes", strings.Join(held, ","))
	return token, t, nil
}

// Tokens lists the organization's API tokens, newest first, revoked and
// expired ones included.
func (a *Auth) Tokens(ctx context.Context, orgID uuid.UUID) ([]auth.APIToken, error) {
	ts, err := a.store.APITokens(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("list api tokens: %w", err)
	}
	return ts, nil
}

// RevokeToken stops a token of the organization from being accepted. A
// token of another organization is ErrUnknownToken, like one that does not
// exist.
func (a *Auth) RevokeToken(ctx context.Context, by auth.Identity, id uuid.UUID) error {
	if by.TokenID != nil {
		return InputError{"an API token cannot revoke API tokens; sign in"}
	}
	err := a.store.RevokeAPIToken(ctx, by.OrgID, id, a.now())
	if errors.Is(err, store.ErrNotFound) {
		return ErrUnknownToken
	}
	if err != nil {
		return fmt.Errorf("revoke api token: %w", err)
	}
	a.log.InfoContext(ctx, "api token revoked", "token_id", id.String(), "org_id", by.OrgID.String(), "user_id", by.UserID.String())
	return nil
}

// AuthenticateToken resolves an API token to the user it acts for and its
// scopes. It returns ErrNoSession for a token that is unknown, revoked or
// expired, or whose user is disabled.
func (a *Auth) AuthenticateToken(ctx context.Context, token string) (auth.Identity, error) {
	if !auth.IsAPIToken(token) {
		return auth.Identity{}, ErrNoSession
	}
	id, err := a.store.APITokenIdentity(ctx, auth.HashToken(token))
	if errors.Is(err, store.ErrNotFound) {
		return auth.Identity{}, ErrNoSession
	}
	if err != nil {
		return auth.Identity{}, fmt.Errorf("look up api token: %w", err)
	}
	return id, nil
}
