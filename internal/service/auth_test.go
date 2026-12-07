package service_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/store/memory"
)

// authStore is what the suite needs from a store: the service's interface
// plus a way to disable a user.
type authStore interface {
	service.AuthStore
	SetDisabled(ctx context.Context, orgID, userID uuid.UUID, disabled bool) error
}

const (
	goodPassword = "correct horse battery"
	orgName      = "Acme Corp"
	rateLimit    = 3
)

type fixture struct {
	svc   *service.Auth
	store authStore
	logs  *bytes.Buffer
	now   *time.Time
}

func newFixture(st authStore) fixture {
	now := time.Now()
	logs := &bytes.Buffer{}
	cfg := service.AuthConfig{
		SessionTTL: time.Hour, LoginRatePerMinute: rateLimit, PasswordMinLength: 12, MaxConcurrentHashes: 2,
		Hash: auth.Params{MemoryKiB: 64, Time: 1, Threads: 1}, // cheap, for test speed
	}
	svc := service.NewAuth(st, slog.New(slog.NewJSONHandler(logs, nil)), cfg, func() time.Time { return now })
	return fixture{svc: svc, store: st, logs: logs, now: &now}
}

func (f fixture) user(t *testing.T, email string) auth.User {
	t.Helper()
	u, err := f.svc.CreateUser(context.Background(), email, goodPassword, auth.RoleAdmin)
	if err != nil {
		t.Fatalf("create user: %v", err)
	}
	return u
}

// identity is the signed-in user of a fresh session.
func (f fixture) identity(t *testing.T, email string) auth.Identity {
	t.Helper()
	id, err := f.svc.Authenticate(context.Background(), f.login(t, email).Token)
	if err != nil {
		t.Fatalf("authenticate: %v", err)
	}
	return id
}

func (f fixture) login(t *testing.T, email string) auth.Session {
	t.Helper()
	s, err := f.svc.Login(context.Background(), email, goodPassword, "198.51.100.1", "test-agent")
	if err != nil {
		t.Fatalf("login: %v", err)
	}
	return s
}

// runAuthSuite checks the auth use cases against a store holding one
// organization named orgName. The memory and Postgres stores both run it, so
// they cannot drift apart.
func runAuthSuite(t *testing.T, newStore func(t *testing.T) authStore) {
	ctx := context.Background()

	t.Run("login opens a session that authenticates", func(t *testing.T) {
		f := newFixture(newStore(t))
		u := f.user(t, "  Alice@Example.com ")
		if u.Email != "alice@example.com" {
			t.Fatalf("email stored as %q", u.Email)
		}
		if strings.Contains(u.PasswordHash, goodPassword) || !strings.HasPrefix(u.PasswordHash, "$argon2id$") {
			t.Fatalf("password stored as %q", u.PasswordHash)
		}
		s := f.login(t, " ALICE@example.com")
		if want := f.now.Add(time.Hour); !s.ExpiresAt.Equal(want) {
			t.Errorf("expires %v, want %v (TTL from config)", s.ExpiresAt, want)
		}
		id, err := f.svc.Authenticate(ctx, s.Token)
		if err != nil {
			t.Fatal(err)
		}
		if id.UserID != u.ID || id.OrgID != u.OrgID || id.OrgName != orgName || id.Email != "alice@example.com" || id.Role != auth.RoleAdmin {
			t.Errorf("identity: %+v", id)
		}
		// Each login is its own session.
		if other := f.login(t, "alice@example.com"); other.Token == s.Token {
			t.Error("two logins share a token")
		}
	})

	t.Run("every credential failure looks the same", func(t *testing.T) {
		f := newFixture(newStore(t))
		f.user(t, "alice@example.com")
		disabled := f.user(t, "disabled@example.com")
		if err := f.store.SetDisabled(ctx, disabled.OrgID, disabled.ID, true); err != nil {
			t.Fatal(err)
		}
		cases := []struct{ name, email, password string }{
			{"wrong password", "alice@example.com", "wrong password 123"},
			{"empty password", "alice@example.com", ""},
			{"unknown email", "nobody@example.com", goodPassword},
			{"empty email", "", goodPassword},
			{"disabled user", "disabled@example.com", goodPassword},
			{"oversized email", strings.Repeat("a", 300) + "@example.com", goodPassword},
			{"oversized password", "alice@example.com", strings.Repeat("p", 2000)},
		}
		for i, c := range cases {
			// A fresh IP per case keeps the per-IP limit out of the way.
			s, err := f.svc.Login(ctx, c.email, c.password, "203.0.113."+string(rune('1'+i)), "ua")
			if !errors.Is(err, service.ErrInvalidCredentials) || s.Token != "" {
				t.Errorf("%s: got %v, token %q", c.name, err, s.Token)
			}
		}
	})

	t.Run("unknown email costs a password hash too", func(t *testing.T) {
		st := newStore(t)
		logs := &bytes.Buffer{}
		cfg := service.AuthConfig{
			SessionTTL: time.Hour, LoginRatePerMinute: 1000, PasswordMinLength: 12, MaxConcurrentHashes: 2,
			Hash: auth.Params{MemoryKiB: 16 * 1024, Time: 2, Threads: 1}, // slow enough to measure
		}
		svc := service.NewAuth(st, slog.New(slog.NewJSONHandler(logs, nil)), cfg, time.Now)
		if _, err := svc.CreateUser(ctx, "alice@example.com", goodPassword, auth.RoleMember); err != nil {
			t.Fatal(err)
		}
		median := func(email string) time.Duration {
			var d []time.Duration
			for range 5 {
				start := time.Now()
				_, _ = svc.Login(ctx, email, "wrong password 123", "198.51.100.9", "ua")
				d = append(d, time.Since(start))
			}
			slices.Sort(d)
			return d[len(d)/2]
		}
		wrong, unknown := median("alice@example.com"), median("nobody@example.com")
		// Same timing class: without the decoy hash, unknown would be orders of magnitude faster.
		if unknown < wrong/3 || unknown > wrong*3 {
			t.Errorf("wrong password took %v, unknown email took %v", wrong, unknown)
		}
	})

	t.Run("rate limit per email", func(t *testing.T) {
		f := newFixture(newStore(t))
		f.user(t, "alice@example.com")
		f.user(t, "bob@example.com")
		for i := range rateLimit {
			// Different IPs: only the email is shared.
			_, err := f.svc.Login(ctx, "Alice@example.com", "wrong password 123", "203.0.113."+string(rune('1'+i)), "ua")
			if !errors.Is(err, service.ErrInvalidCredentials) {
				t.Fatalf("attempt %d: %v", i, err)
			}
		}
		// Locked out even with the right password, from a new IP.
		if _, err := f.svc.Login(ctx, "alice@example.com", goodPassword, "203.0.113.200", "ua"); !errors.Is(err, service.ErrRateLimited) {
			t.Fatalf("got %v, want rate limited", err)
		}
		// Other users are not affected.
		if _, err := f.svc.Login(ctx, "bob@example.com", goodPassword, "203.0.113.201", "ua"); err != nil {
			t.Errorf("bob: %v", err)
		}
		// The lock-out lifts after a minute.
		*f.now = f.now.Add(61 * time.Second)
		if _, err := f.svc.Login(ctx, "alice@example.com", goodPassword, "203.0.113.200", "ua"); err != nil {
			t.Errorf("after the window: %v", err)
		}
	})

	t.Run("rate limit per IP", func(t *testing.T) {
		f := newFixture(newStore(t))
		f.user(t, "alice@example.com")
		for i := range rateLimit {
			_, err := f.svc.Login(ctx, "guess"+string(rune('a'+i))+"@example.com", "x", "203.0.113.7", "ua")
			if !errors.Is(err, service.ErrInvalidCredentials) {
				t.Fatalf("attempt %d: %v", i, err)
			}
		}
		if _, err := f.svc.Login(ctx, "alice@example.com", goodPassword, "203.0.113.7", "ua"); !errors.Is(err, service.ErrRateLimited) {
			t.Fatalf("got %v, want rate limited", err)
		}
		if _, err := f.svc.Login(ctx, "alice@example.com", goodPassword, "203.0.113.8", "ua"); err != nil {
			t.Errorf("another IP: %v", err)
		}
	})

	t.Run("successful logins are not rate limited", func(t *testing.T) {
		f := newFixture(newStore(t))
		f.user(t, "alice@example.com")
		for range rateLimit * 3 {
			f.login(t, "alice@example.com")
		}
	})

	t.Run("expired session", func(t *testing.T) {
		f := newFixture(newStore(t))
		f.user(t, "alice@example.com")
		// The login happened two hours ago; the TTL is one hour.
		*f.now = f.now.Add(-2 * time.Hour)
		s := f.login(t, "alice@example.com")
		if _, err := f.svc.Authenticate(ctx, s.Token); !errors.Is(err, service.ErrNoSession) {
			t.Errorf("got %v, want no session", err)
		}
	})

	t.Run("api token acts for its user within its scopes", func(t *testing.T) {
		f := newFixture(newStore(t))
		u := f.user(t, "alice@example.com")
		by := f.identity(t, "alice@example.com")
		expires := f.now.Add(24 * time.Hour)
		token, stored, err := f.svc.CreateToken(ctx, by, "  ci  ", []string{auth.ScopePush, auth.ScopeRead, auth.ScopeRead}, &expires)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(token, auth.APITokenPrefix) || len(token) < 40 {
			t.Errorf("token %q", token)
		}
		if stored.Name != "ci" || !slices.Equal(stored.Scopes, []string{auth.ScopeRead, auth.ScopePush}) || stored.CreatedByEmail != u.Email ||
			stored.ExpiresAt == nil || !stored.ExpiresAt.Truncate(time.Microsecond).Equal(expires.Truncate(time.Microsecond)) || stored.LastUsedAt != nil || stored.RevokedAt != nil {
			t.Errorf("stored token: %+v", stored)
		}
		if strings.Contains(f.logs.String(), token) || strings.Contains(f.logs.String(), strings.TrimPrefix(token, auth.APITokenPrefix)) {
			t.Errorf("the token was logged:\n%s", f.logs)
		}

		id, err := f.svc.AuthenticateToken(ctx, token)
		if err != nil {
			t.Fatal(err)
		}
		if id.UserID != u.ID || id.OrgID != u.OrgID || id.OrgName != orgName || id.Email != u.Email ||
			id.TokenID == nil || *id.TokenID != stored.ID || !slices.Equal(id.Scopes, stored.Scopes) {
			t.Errorf("identity: %+v", id)
		}
		if !id.Can(auth.ScopeRead) || !id.Can(auth.ScopePush) || id.Can(auth.ScopeWrite) {
			t.Errorf("scopes of the identity: %v", id.Scopes)
		}
		if !by.Can(auth.ScopeWrite) {
			t.Error("a session is limited by scopes")
		}
		// The use is stamped, and the list never holds the token.
		list, err := f.svc.Tokens(ctx, u.OrgID)
		if err != nil || len(list) != 1 || list[0].ID != stored.ID || list[0].LastUsedAt == nil || list[0].CreatedByEmail != u.Email {
			t.Errorf("tokens: %+v, %v", list, err)
		}
		// A token is not a session, and a session is not a token.
		if _, err := f.svc.Authenticate(ctx, token); !errors.Is(err, service.ErrNoSession) {
			t.Errorf("token as a session: %v", err)
		}
		if _, err := f.svc.AuthenticateToken(ctx, f.login(t, "alice@example.com").Token); !errors.Is(err, service.ErrNoSession) {
			t.Errorf("session as a token: %v", err)
		}
		// A token cannot make or revoke tokens.
		if _, _, err := f.svc.CreateToken(ctx, id, "child", []string{auth.ScopeRead}, nil); !errors.As(err, &service.InputError{}) {
			t.Errorf("token created by a token: %v", err)
		}
		if err := f.svc.RevokeToken(ctx, id, stored.ID); !errors.As(err, &service.InputError{}) {
			t.Errorf("token revoked by a token: %v", err)
		}
	})

	t.Run("revoked, expired and unknown api tokens", func(t *testing.T) {
		f := newFixture(newStore(t))
		f.user(t, "alice@example.com")
		by := f.identity(t, "alice@example.com")
		none := func(token, what string) {
			t.Helper()
			if _, err := f.svc.AuthenticateToken(ctx, token); !errors.Is(err, service.ErrNoSession) {
				t.Errorf("%s: got %v, want no session", what, err)
			}
		}

		token, stored, err := f.svc.CreateToken(ctx, by, "to revoke", []string{auth.ScopeRead}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.AuthenticateToken(ctx, token); err != nil {
			t.Fatalf("before revoking: %v", err)
		}
		if err := f.svc.RevokeToken(ctx, by, stored.ID); err != nil {
			t.Fatal(err)
		}
		none(token, "revoked")
		list, _ := f.svc.Tokens(ctx, by.OrgID)
		if len(list) != 1 || list[0].RevokedAt == nil {
			t.Fatalf("after revoking: %+v", list)
		}
		first := *list[0].RevokedAt
		if err := f.svc.RevokeToken(ctx, by, stored.ID); err != nil {
			t.Errorf("revoking again: %v", err)
		}
		if list, _ = f.svc.Tokens(ctx, by.OrgID); !list[0].RevokedAt.Equal(first) {
			t.Errorf("revoking again moved the time: %v, was %v", list[0].RevokedAt, first)
		}

		// Created two days ago with one day to live.
		*f.now = f.now.Add(-48 * time.Hour)
		expires := f.now.Add(24 * time.Hour)
		expired, _, err := f.svc.CreateToken(ctx, by, "short", []string{auth.ScopeRead}, &expires)
		if err != nil {
			t.Fatal(err)
		}
		*f.now = f.now.Add(48 * time.Hour)
		none(expired, "expired")

		for _, token := range []string{"", "nope", auth.APITokenPrefix, auth.APITokenPrefix + strings.Repeat("A", 43), strings.TrimPrefix(token, auth.APITokenPrefix)} {
			none(token, "unknown "+token)
		}

		// Another organization can neither see nor revoke a token.
		live, kept, err := f.svc.CreateToken(ctx, by, "kept", []string{auth.ScopeRead}, nil)
		if err != nil {
			t.Fatal(err)
		}
		other := by
		other.OrgID = uuid.New()
		if err := f.svc.RevokeToken(ctx, other, kept.ID); !errors.Is(err, service.ErrUnknownToken) {
			t.Errorf("revoked from another organization: %v", err)
		}
		if err := f.svc.RevokeToken(ctx, by, uuid.New()); !errors.Is(err, service.ErrUnknownToken) {
			t.Errorf("revoking a token that does not exist: %v", err)
		}
		if list, err := f.svc.Tokens(ctx, other.OrgID); err != nil || len(list) != 0 {
			t.Errorf("tokens of another organization: %+v, %v", list, err)
		}
		if _, _, err := f.svc.CreateToken(ctx, other, "stray", []string{auth.ScopeRead}, nil); err == nil {
			t.Error("a token was created for an organization its user is not in")
		}
		if _, err := f.svc.AuthenticateToken(ctx, live); err != nil {
			t.Errorf("the token was touched: %v", err)
		}

		// A disabled user's tokens stop working, and work again when re-enabled.
		if err := f.store.SetDisabled(ctx, by.OrgID, by.UserID, true); err != nil {
			t.Fatal(err)
		}
		none(live, "disabled user")
		if err := f.store.SetDisabled(ctx, by.OrgID, by.UserID, false); err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.AuthenticateToken(ctx, live); err != nil {
			t.Errorf("re-enabled user: %v", err)
		}
	})

	t.Run("api token input is checked", func(t *testing.T) {
		f := newFixture(newStore(t))
		f.user(t, "alice@example.com")
		by := f.identity(t, "alice@example.com")
		past := f.now.Add(-time.Second)
		cases := []struct {
			what    string
			name    string
			scopes  []string
			expires *time.Time
		}{
			{"no name", "  ", []string{auth.ScopeRead}, nil},
			{"long name", strings.Repeat("n", 101), []string{auth.ScopeRead}, nil},
			{"name with a line break", "a\nb", []string{auth.ScopeRead}, nil},
			{"no scope", "ci", nil, nil},
			{"unknown scope", "ci", []string{auth.ScopeRead, "admin"}, nil},
			{"expiry in the past", "ci", []string{auth.ScopeRead}, &past},
			{"expiry now", "ci", []string{auth.ScopeRead}, f.now},
		}
		for _, c := range cases {
			if _, _, err := f.svc.CreateToken(ctx, by, c.name, c.scopes, c.expires); !errors.As(err, &service.InputError{}) {
				t.Errorf("%s: got %v, want an input error", c.what, err)
			}
		}
		if list, _ := f.svc.Tokens(ctx, by.OrgID); len(list) != 0 {
			t.Errorf("refused tokens were stored: %+v", list)
		}
	})

	t.Run("unknown and empty tokens", func(t *testing.T) {
		f := newFixture(newStore(t))
		for _, token := range []string{"", "nope", strings.Repeat("A", 43)} {
			if _, err := f.svc.Authenticate(ctx, token); !errors.Is(err, service.ErrNoSession) {
				t.Errorf("%q: got %v", token, err)
			}
			if err := f.svc.Logout(ctx, token); err != nil {
				t.Errorf("logout %q: %v", token, err)
			}
		}
	})

	t.Run("logout ends only that session", func(t *testing.T) {
		f := newFixture(newStore(t))
		f.user(t, "alice@example.com")
		a, b := f.login(t, "alice@example.com"), f.login(t, "alice@example.com")
		if err := f.svc.Logout(ctx, a.Token); err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.Authenticate(ctx, a.Token); !errors.Is(err, service.ErrNoSession) {
			t.Errorf("after logout: %v", err)
		}
		if _, err := f.svc.Authenticate(ctx, b.Token); err != nil {
			t.Errorf("the other session: %v", err)
		}
		if err := f.svc.Logout(ctx, a.Token); err != nil {
			t.Errorf("second logout: %v", err)
		}
	})

	t.Run("disabling a user ends their sessions", func(t *testing.T) {
		f := newFixture(newStore(t))
		u := f.user(t, "alice@example.com")
		s := f.login(t, "alice@example.com")
		if err := f.store.SetDisabled(ctx, u.OrgID, u.ID, true); err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.Authenticate(ctx, s.Token); !errors.Is(err, service.ErrNoSession) {
			t.Errorf("got %v, want no session", err)
		}
	})

	t.Run("reset password", func(t *testing.T) {
		f := newFixture(newStore(t))
		f.user(t, "alice@example.com")
		f.user(t, "bob@example.com")
		alice, bob := f.login(t, "alice@example.com"), f.login(t, "bob@example.com")

		const newPassword = "a brand new passphrase"
		if err := f.svc.ResetPassword(ctx, " Alice@example.com", newPassword); err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.Authenticate(ctx, alice.Token); !errors.Is(err, service.ErrNoSession) {
			t.Errorf("old session survived the reset: %v", err)
		}
		if _, err := f.svc.Authenticate(ctx, bob.Token); err != nil {
			t.Errorf("another user's session was removed: %v", err)
		}
		if _, err := f.svc.Login(ctx, "alice@example.com", goodPassword, "198.51.100.1", "ua"); !errors.Is(err, service.ErrInvalidCredentials) {
			t.Errorf("old password: %v", err)
		}
		if _, err := f.svc.Login(ctx, "alice@example.com", newPassword, "198.51.100.1", "ua"); err != nil {
			t.Errorf("new password: %v", err)
		}

		if err := f.svc.ResetPassword(ctx, "nobody@example.com", newPassword); !errors.Is(err, service.ErrUnknownUser) {
			t.Errorf("unknown user: %v", err)
		}
		var in service.InputError
		if err := f.svc.ResetPassword(ctx, "alice@example.com", "short"); !errors.As(err, &in) {
			t.Errorf("short password: %v", err)
		}
	})

	t.Run("a login that raced a password reset opens no session", func(t *testing.T) {
		st := newStore(t)
		f := newFixture(st)
		f.user(t, "alice@example.com")
		// The reset lands after the login read the user and before it stores the session.
		racing := newFixture(afterLookup{authStore: st, hook: func() {
			if err := f.svc.ResetPassword(ctx, "alice@example.com", "a brand new passphrase"); err != nil {
				t.Fatal(err)
			}
		}})
		s, err := racing.svc.Login(ctx, "alice@example.com", goodPassword, "198.51.100.1", "ua")
		if !errors.Is(err, service.ErrInvalidCredentials) || s.Token != "" {
			t.Errorf("got %v, token %q: the old password opened a session after the reset", err, s.Token)
		}
	})

	t.Run("create user rejects bad input", func(t *testing.T) {
		f := newFixture(newStore(t))
		f.user(t, "alice@example.com")
		var in service.InputError
		for name, c := range map[string]struct{ email, password, role string }{
			"no at":          {"alice.example.com", goodPassword, auth.RoleAdmin},
			"no local part":  {"@example.com", goodPassword, auth.RoleAdmin},
			"no domain":      {"alice@", goodPassword, auth.RoleAdmin},
			"empty email":    {"", goodPassword, auth.RoleAdmin},
			"space in email": {"al ice@example.com", goodPassword, auth.RoleAdmin},
			"long email":     {strings.Repeat("a", 250) + "@example.com", goodPassword, auth.RoleAdmin},
			"bad role":       {"new@example.com", goodPassword, "owner"},
			"empty role":     {"new@example.com", goodPassword, ""},
			"short password": {"new@example.com", "elevenchars", auth.RoleAdmin},
			"empty password": {"new@example.com", "", auth.RoleAdmin},
			"huge password":  {"new@example.com", strings.Repeat("p", 2000), auth.RoleAdmin},
		} {
			if _, err := f.svc.CreateUser(ctx, c.email, c.password, c.role); !errors.As(err, &in) {
				t.Errorf("%s: got %v, want an input error", name, err)
			}
		}
		if _, err := f.svc.CreateUser(ctx, "ALICE@example.com", goodPassword, auth.RoleMember); !errors.Is(err, service.ErrEmailTaken) {
			t.Errorf("duplicate: %v", err)
		}
		// Twelve characters, not twelve bytes.
		if _, err := f.svc.CreateUser(ctx, "unicode@example.com", "пароль-пароль", auth.RoleMember); err != nil {
			t.Errorf("12-character non-ASCII password: %v", err)
		}
	})

	t.Run("nothing secret is logged", func(t *testing.T) {
		f := newFixture(newStore(t))
		f.user(t, "alice@example.com")
		s := f.login(t, "alice@example.com")
		const typed = "hunter2-typed-into-the-wrong-field"
		_, _ = f.svc.Login(ctx, typed, "wrong password 123", "198.51.100.2", "ua")
		_, _ = f.svc.Login(ctx, "alice@example.com", typed, "198.51.100.2", "ua")
		_, _ = f.svc.Authenticate(ctx, s.Token)
		_ = f.svc.Logout(ctx, s.Token)
		logs := f.logs.String()
		for _, secret := range []string{goodPassword, typed, s.Token, "argon2id"} {
			if strings.Contains(logs, secret) {
				t.Errorf("log contains %q:\n%s", secret, logs)
			}
		}
		if !strings.Contains(logs, "login failed") || !strings.Contains(logs, `"msg":"login"`) {
			t.Errorf("logins are not logged:\n%s", logs)
		}
	})
}

// afterLookup runs hook right after a user is read, to stage a change that
// lands in the middle of a login.
type afterLookup struct {
	authStore
	hook func()
}

func (s afterLookup) UserByEmail(ctx context.Context, email string) (auth.User, error) {
	u, err := s.authStore.UserByEmail(ctx, email)
	s.hook()
	return u, err
}

func TestAuthWithMemoryStore(t *testing.T) {
	runAuthSuite(t, func(*testing.T) authStore {
		st := memory.NewAuth(time.Now)
		st.AddOrg(orgName)
		return st
	})
}

func TestPasswordChecksAreCapped(t *testing.T) {
	st := memory.NewAuth(time.Now)
	st.AddOrg(orgName)
	cfg := service.AuthConfig{
		SessionTTL: time.Hour, LoginRatePerMinute: 1000, PasswordMinLength: 12, MaxConcurrentHashes: 1,
		Hash: auth.Params{MemoryKiB: 32 * 1024, Time: 3, Threads: 1}, // slow enough to overlap
	}
	svc := service.NewAuth(st, slog.New(slog.DiscardHandler), cfg, time.Now)
	ctx := context.Background()

	// One login holds the only slot...
	done := make(chan struct{})
	go func() {
		defer close(done)
		for range 20 {
			_, _ = svc.Login(ctx, "nobody@example.com", "x", "198.51.100.1", "ua")
		}
	}()
	// ...so a login whose request is cancelled gives up instead of queueing a
	// second hash, and is not reported as a credential failure.
	sawWait := false
	for range 200 {
		cancelled, cancel := context.WithCancel(ctx)
		cancel()
		_, err := svc.Login(cancelled, "nobody@example.com", "x", "198.51.100.2", "ua")
		if errors.Is(err, context.Canceled) {
			sawWait = true
			if errors.Is(err, service.ErrInvalidCredentials) {
				t.Fatalf("a cancelled wait reads as a credential failure: %v", err)
			}
			break
		}
		time.Sleep(time.Millisecond)
	}
	<-done
	if !sawWait {
		t.Error("no login ever waited for the single hashing slot")
	}
}

func TestQueuedGuessesDoNotOutrunTheLockout(t *testing.T) {
	st := memory.NewAuth(time.Now)
	st.AddOrg(orgName)
	cfg := service.AuthConfig{
		SessionTTL: time.Hour, LoginRatePerMinute: rateLimit, PasswordMinLength: 12, MaxConcurrentHashes: 1,
		Hash: auth.Params{MemoryKiB: 64, Time: 1, Threads: 1},
	}
	svc := service.NewAuth(st, slog.New(slog.DiscardHandler), cfg, time.Now)
	ctx := context.Background()
	if _, err := svc.CreateUser(ctx, "alice@example.com", goodPassword, auth.RoleAdmin); err != nil {
		t.Fatal(err)
	}

	// 40 guesses at once: all pass the first limit check before any has failed.
	const guesses = 40
	results := make(chan error, guesses)
	start := make(chan struct{})
	for range guesses {
		go func() {
			<-start
			_, err := svc.Login(ctx, "alice@example.com", "wrong password 123", "198.51.100.1", "ua")
			results <- err
		}()
	}
	close(start)
	checked := 0
	for range guesses {
		switch err := <-results; {
		case errors.Is(err, service.ErrInvalidCredentials):
			checked++
		case !errors.Is(err, service.ErrRateLimited):
			t.Fatalf("unexpected error: %v", err)
		}
	}
	// With one hashing slot, exactly the allowed number of passwords is tried.
	if checked != rateLimit {
		t.Errorf("%d passwords were checked, want %d", checked, rateLimit)
	}
}

func TestCreateUserNeedsAnOrganization(t *testing.T) {
	f := newFixture(memory.NewAuth(time.Now))
	_, err := f.svc.CreateUser(context.Background(), "a@example.com", goodPassword, auth.RoleAdmin)
	if !errors.Is(err, service.ErrNoOrganization) {
		t.Errorf("got %v", err)
	}
}

func TestExpiredSessionsAreSweptAtLogin(t *testing.T) {
	st := memory.NewAuth(time.Now)
	st.AddOrg(orgName)
	f := newFixture(st)
	f.user(t, "alice@example.com")
	*f.now = f.now.Add(-2 * time.Hour)
	f.login(t, "alice@example.com") // already expired
	*f.now = f.now.Add(2 * time.Hour)
	f.login(t, "alice@example.com")
	if n := st.SessionCount(); n != 1 {
		t.Errorf("%d sessions stored, want 1", n)
	}
}

// brokenStore fails every call, as a database outage would.
type brokenStore struct{ authStore }

var errDown = errors.New("connection refused")

func (brokenStore) OrgIDs(context.Context) ([]uuid.UUID, error) { return nil, errDown }

func (brokenStore) UserByEmail(context.Context, string) (auth.User, error) {
	return auth.User{}, errDown
}

func (brokenStore) SessionIdentity(context.Context, []byte) (auth.Identity, error) {
	return auth.Identity{}, errDown
}
func (brokenStore) DeleteSession(context.Context, []byte) error { return errDown }

func TestStoreFailuresAreNotCredentialFailures(t *testing.T) {
	ctx := context.Background()
	f := newFixture(brokenStore{})
	// An outage must not read as "wrong password", count against the rate
	// limit, or pass for "no session".
	for range rateLimit + 1 {
		_, err := f.svc.Login(ctx, "alice@example.com", goodPassword, "198.51.100.1", "ua")
		if !errors.Is(err, errDown) || errors.Is(err, service.ErrInvalidCredentials) || errors.Is(err, service.ErrRateLimited) {
			t.Fatalf("login: %v", err)
		}
	}
	if _, err := f.svc.Authenticate(ctx, "token"); !errors.Is(err, errDown) || errors.Is(err, service.ErrNoSession) {
		t.Errorf("authenticate: %v", err)
	}
	if err := f.svc.Logout(ctx, "token"); !errors.Is(err, errDown) {
		t.Errorf("logout: %v", err)
	}
	if _, err := f.svc.CreateUser(ctx, "a@example.com", goodPassword, auth.RoleAdmin); !errors.Is(err, errDown) {
		t.Errorf("create user: %v", err)
	}
	if err := f.svc.ResetPassword(ctx, "a@example.com", goodPassword); !errors.Is(err, errDown) {
		t.Errorf("reset password: %v", err)
	}
}
