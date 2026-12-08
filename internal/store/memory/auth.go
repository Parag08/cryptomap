// Package memory is the in-memory store used by the CLI and by tests.
package memory

import (
	"bytes"
	"context"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/store"
)

type apiToken struct {
	auth.APIToken
	hash []byte
}

type session struct {
	userID    uuid.UUID
	tokenHash []byte
	expiresAt time.Time
}

// Auth holds organizations, users and sessions. It behaves like the Postgres
// store, including its constraints.
type Auth struct {
	now func() time.Time

	mu       sync.Mutex
	orgs     map[uuid.UUID]string
	orgOrder []uuid.UUID
	users    map[uuid.UUID]auth.User
	sessions []session
	tokens   []apiToken
}

// NewAuth returns an empty store. now is the clock sessions expire against.
func NewAuth(now func() time.Time) *Auth {
	return &Auth{now: now, orgs: map[uuid.UUID]string{}, users: map[uuid.UUID]auth.User{}}
}

// AddOrg creates an organization.
func (a *Auth) AddOrg(name string) uuid.UUID {
	a.mu.Lock()
	defer a.mu.Unlock()
	id := uuid.New()
	a.orgs[id] = name
	a.orgOrder = append(a.orgOrder, id)
	return id
}

// OrgIDs lists every organization, oldest first.
func (a *Auth) OrgIDs(context.Context) ([]uuid.UUID, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]uuid.UUID(nil), a.orgOrder...), nil
}

// UserByEmail finds a user across organizations; email is globally unique.
func (a *Auth) UserByEmail(_ context.Context, email string) (auth.User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, u := range a.users {
		if u.Email == strings.ToLower(email) {
			return u, nil
		}
	}
	return auth.User{}, store.ErrNotFound
}

// CreateUser adds a user to an organization.
func (a *Auth) CreateUser(_ context.Context, orgID uuid.UUID, email, passwordHash, role string) (auth.User, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	email = strings.ToLower(email)
	if _, ok := a.orgs[orgID]; !ok {
		return auth.User{}, store.ErrNotFound
	}
	for _, u := range a.users {
		if u.Email == email {
			return auth.User{}, store.ErrConflict
		}
	}
	u := auth.User{ID: uuid.New(), OrgID: orgID, Email: email, PasswordHash: passwordHash, Role: role}
	a.users[u.ID] = u
	return u, nil
}

// SetPassword replaces a user's password hash and signs the user out everywhere.
func (a *Auth) SetPassword(_ context.Context, orgID, userID uuid.UUID, passwordHash string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	u, ok := a.users[userID]
	if !ok || u.OrgID != orgID {
		return store.ErrNotFound
	}
	u.PasswordHash = passwordHash
	a.users[userID] = u
	a.dropSessions(func(s session) bool { return s.userID == userID })
	return nil
}

// SetDisabled disables or re-enables a user.
func (a *Auth) SetDisabled(_ context.Context, orgID, userID uuid.UUID, disabled bool) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	u, ok := a.users[userID]
	if !ok || u.OrgID != orgID {
		return store.ErrNotFound
	}
	u.DisabledAt = nil
	if disabled {
		now := a.now()
		u.DisabledAt = &now
	}
	a.users[userID] = u
	return nil
}

// RecordLogin notes a successful login. The memory store keeps no login time.
func (a *Auth) RecordLogin(context.Context, uuid.UUID, uuid.UUID) error { return nil }

// CreateSession stores a session by the hash of its token.
func (a *Auth) CreateSession(_ context.Context, userID uuid.UUID, passwordHash string, tokenHash []byte, expiresAt time.Time, _, _ string) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if u, ok := a.users[userID]; !ok || u.PasswordHash != passwordHash || u.DisabledAt != nil {
		return store.ErrNotFound
	}
	a.sessions = append(a.sessions, session{userID: userID, tokenHash: tokenHash, expiresAt: expiresAt})
	return nil
}

// SessionIdentity resolves a token hash to its user. Expired sessions and
// disabled users do not match.
func (a *Auth) SessionIdentity(_ context.Context, tokenHash []byte) (auth.Identity, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, s := range a.sessions {
		if !bytes.Equal(s.tokenHash, tokenHash) || !s.expiresAt.After(a.now()) {
			continue
		}
		u := a.users[s.userID]
		if u.DisabledAt != nil {
			break
		}
		return auth.Identity{UserID: u.ID, OrgID: u.OrgID, OrgName: a.orgs[u.OrgID], Email: u.Email, Role: u.Role}, nil
	}
	return auth.Identity{}, store.ErrNotFound
}

// DeleteSession removes one session; removing a missing one is not an error.
func (a *Auth) DeleteSession(_ context.Context, tokenHash []byte) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.dropSessions(func(s session) bool { return bytes.Equal(s.tokenHash, tokenHash) })
	return nil
}

// DeleteExpiredSessions removes every session past its expiry.
func (a *Auth) DeleteExpiredSessions(context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.dropSessions(func(s session) bool { return !s.expiresAt.After(a.now()) })
	return nil
}

// SessionCount is the number of stored sessions, live or not.
func (a *Auth) SessionCount() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.sessions)
}

func (a *Auth) dropSessions(drop func(session) bool) {
	kept := a.sessions[:0]
	for _, s := range a.sessions {
		if !drop(s) {
			kept = append(kept, s)
		}
	}
	a.sessions = kept
}

// CreateAPIToken stores a token by its hash. The creator must be a user of
// the organization.
func (a *Auth) CreateAPIToken(_ context.Context, orgID, userID uuid.UUID, name string, tokenHash []byte, scopes []string, expiresAt *time.Time, at time.Time) (auth.APIToken, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	u, ok := a.users[userID]
	if !ok || u.OrgID != orgID {
		return auth.APIToken{}, store.ErrNotFound
	}
	t := auth.APIToken{
		ID: uuid.New(), OrgID: orgID, CreatedBy: userID, CreatedByEmail: u.Email, Name: name,
		Scopes: append([]string(nil), scopes...), ExpiresAt: expiresAt, CreatedAt: at,
	}
	a.tokens = append(a.tokens, apiToken{APIToken: t, hash: tokenHash})
	return t, nil
}

// APITokens lists the organization's tokens, newest first.
func (a *Auth) APITokens(_ context.Context, orgID uuid.UUID) ([]auth.APIToken, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var out []auth.APIToken
	for i := len(a.tokens) - 1; i >= 0; i-- {
		if t := a.tokens[i].APIToken; t.OrgID == orgID {
			t.Scopes = append([]string(nil), t.Scopes...)
			out = append(out, t)
		}
	}
	return out, nil
}

// RevokeAPIToken revokes a token of the organization. Revoking again keeps
// the first time.
func (a *Auth) RevokeAPIToken(_ context.Context, orgID, id uuid.UUID, at time.Time) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	for i, t := range a.tokens {
		if t.ID == id && t.OrgID == orgID {
			if t.RevokedAt == nil {
				a.tokens[i].RevokedAt = &at
			}
			return nil
		}
	}
	return store.ErrNotFound
}

// APITokenIdentity resolves a token hash to the user it acts for and stamps
// its use. Revoked and expired tokens and disabled users do not match.
func (a *Auth) APITokenIdentity(_ context.Context, tokenHash []byte) (auth.Identity, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	for i, t := range a.tokens {
		if !bytes.Equal(t.hash, tokenHash) {
			continue
		}
		u := a.users[t.CreatedBy]
		if !t.Live(now) || u.DisabledAt != nil {
			break
		}
		a.tokens[i].LastUsedAt = &now
		id := t.ID
		return auth.Identity{
			UserID: u.ID, OrgID: t.OrgID, OrgName: a.orgs[t.OrgID], Email: u.Email, Role: u.Role,
			TokenID: &id, Scopes: append([]string(nil), t.Scopes...),
		}, nil
	}
	return auth.Identity{}, store.ErrNotFound
}
