package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/store"
)

// Errors the auth use cases return. Callers show ErrInvalidCredentials the
// same way whatever the cause, so a response never reveals which emails exist.
var (
	ErrInvalidCredentials = errors.New("email or password is incorrect")
	ErrRateLimited        = errors.New("too many failed sign-in attempts; try again in a minute")
	ErrNoSession          = errors.New("no valid session")
	ErrEmailTaken         = errors.New("a user with this email already exists")
	ErrUnknownUser        = errors.New("no user has this email")
	ErrNoOrganization     = errors.New("no organization exists; run `cryptomap migrate up` first")
)

// InputError is a rejected email, password or role. Its message is safe to show.
type InputError struct{ msg string }

func (e InputError) Error() string { return e.msg }

// AuthStore is the persistence the auth use cases need.
type AuthStore interface {
	OrgIDs(ctx context.Context) ([]uuid.UUID, error)
	UserByEmail(ctx context.Context, email string) (auth.User, error)
	CreateUser(ctx context.Context, orgID uuid.UUID, email, passwordHash, role string) (auth.User, error)
	// SetPassword also deletes the user's sessions.
	SetPassword(ctx context.Context, orgID, userID uuid.UUID, passwordHash string) error
	RecordLogin(ctx context.Context, orgID, userID uuid.UUID) error
	// CreateSession returns store.ErrNotFound if the user's password hash is
	// no longer passwordHash or the user is disabled, so a login that raced a
	// password reset cannot leave a session behind.
	CreateSession(ctx context.Context, userID uuid.UUID, passwordHash string, tokenHash []byte, expiresAt time.Time, ip, userAgent string) error
	SessionIdentity(ctx context.Context, tokenHash []byte) (auth.Identity, error)
	DeleteSession(ctx context.Context, tokenHash []byte) error
	DeleteExpiredSessions(ctx context.Context) error

	// CreateAPIToken returns store.ErrNotFound if the user is not in the
	// organization.
	CreateAPIToken(ctx context.Context, orgID, userID uuid.UUID, name string, tokenHash []byte, scopes []string, expiresAt *time.Time, at time.Time) (auth.APIToken, error)
	APITokens(ctx context.Context, orgID uuid.UUID) ([]auth.APIToken, error)
	// RevokeAPIToken returns store.ErrNotFound for a token of another
	// organization. Revoking a revoked token changes nothing.
	RevokeAPIToken(ctx context.Context, orgID, id uuid.UUID, at time.Time) error
	// APITokenIdentity resolves a live token and stamps its use.
	APITokenIdentity(ctx context.Context, tokenHash []byte) (auth.Identity, error)
}

// AuthConfig is the tunable part of authentication; every value comes from
// internal/config.
type AuthConfig struct {
	SessionTTL         time.Duration
	LoginRatePerMinute int
	PasswordMinLength  int
	Hash               auth.Params
	// MaxConcurrentHashes caps password checks running at once. Each one
	// allocates Hash.MemoryKiB, so without a cap a burst of logins could
	// exhaust memory. Must be at least 1.
	MaxConcurrentHashes int
}

const (
	maxEmailLen     = 254  // RFC 5321 path limit
	maxPasswordLen  = 1024 // bounds the hashing work one request can ask for
	maxUserAgentLen = 256
)

// Auth implements login, sessions and user administration.
type Auth struct {
	store   AuthStore
	log     *slog.Logger
	cfg     AuthConfig
	now     func() time.Time
	limiter *auth.Limiter
	// decoy is verified when the email is unknown, so that case costs the
	// same time as a wrong password.
	decoy string
	// hashing holds one slot per password check in progress.
	hashing chan struct{}
}

// NewAuth builds the auth service. now is the clock (time.Now in production).
func NewAuth(st AuthStore, log *slog.Logger, cfg AuthConfig, now func() time.Time) *Auth {
	token, _ := auth.NewToken()
	return &Auth{
		store: st, log: log, cfg: cfg, now: now,
		limiter: auth.NewLimiter(cfg.LoginRatePerMinute, time.Minute, now),
		decoy:   auth.Hash(token, cfg.Hash),
		hashing: make(chan struct{}, cfg.MaxConcurrentHashes),
	}
}

func normalizeEmail(email string) string { return strings.ToLower(strings.TrimSpace(email)) }

// Login checks the credentials and opens a session. Every failure a caller
// could cause returns ErrInvalidCredentials or ErrRateLimited. Emails and
// passwords are never logged: a password typed into the email field would
// otherwise land in the log.
func (a *Auth) Login(ctx context.Context, email, password, ip, userAgent string) (auth.Session, error) {
	email = normalizeEmail(email)
	emailKey, ipKey := "email:"+email, "ip:"+ip
	if len(email) > maxEmailLen {
		emailKey = "email:too-long"
	}
	limited := func() bool {
		if !a.limiter.Blocked(emailKey) && !a.limiter.Blocked(ipKey) {
			return false
		}
		a.log.WarnContext(ctx, "login rate limited", "ip", ip)
		return true
	}
	if limited() {
		return auth.Session{}, ErrRateLimited
	}
	fail := func(reason string) (auth.Session, error) {
		a.limiter.Record(emailKey)
		a.limiter.Record(ipKey)
		a.log.WarnContext(ctx, "login failed", "reason", reason, "ip", ip)
		return auth.Session{}, ErrInvalidCredentials
	}

	if len(email) > maxEmailLen || len(password) > maxPasswordLen {
		return fail("oversized input")
	}
	user, err := a.store.UserByEmail(ctx, email)
	known := err == nil
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return auth.Session{}, fmt.Errorf("look up user: %w", err)
	}
	hash := a.decoy
	if known {
		hash = user.PasswordHash
	}
	// Wait for a hashing slot; give up if the request is cancelled or times out.
	select {
	case a.hashing <- struct{}{}:
	case <-ctx.Done():
		return auth.Session{}, fmt.Errorf("wait to verify password: %w", ctx.Err())
	}
	// Check the limit again: attempts that failed while this one waited may
	// have started a lock-out, and a queue of guesses must not outrun it.
	if limited() {
		<-a.hashing
		return auth.Session{}, ErrRateLimited
	}
	ok, err := auth.Verify(password, hash)
	// A failure is counted before the slot is released, so the next queued
	// attempt sees it when it re-checks the limit.
	var failed string
	switch {
	case err != nil:
	case !known:
		failed = "unknown email"
	case !ok:
		failed = "wrong password"
	case user.DisabledAt != nil:
		failed = "disabled user"
	}
	if failed != "" {
		defer func() { <-a.hashing }()
		return fail(failed)
	}
	<-a.hashing
	if err != nil {
		return auth.Session{}, fmt.Errorf("verify password of user %s: %w", user.ID, err)
	}

	token, tokenHash := auth.NewToken()
	expires := a.now().Add(a.cfg.SessionTTL)
	if len(userAgent) > maxUserAgentLen {
		userAgent = userAgent[:maxUserAgentLen]
	}
	err = a.store.CreateSession(ctx, user.ID, user.PasswordHash, tokenHash, expires, ip, userAgent)
	if errors.Is(err, store.ErrNotFound) {
		return fail("credentials changed during login")
	}
	if err != nil {
		return auth.Session{}, fmt.Errorf("create session: %w", err)
	}
	// Housekeeping; a failure here must not fail the login.
	if err := a.store.RecordLogin(ctx, user.OrgID, user.ID); err != nil {
		a.log.WarnContext(ctx, "record login time", "error", err.Error())
	}
	if err := a.store.DeleteExpiredSessions(ctx); err != nil {
		a.log.WarnContext(ctx, "delete expired sessions", "error", err.Error())
	}
	a.log.InfoContext(ctx, "login", "user_id", user.ID.String(), "org_id", user.OrgID.String(), "ip", ip)
	return auth.Session{Token: token, ExpiresAt: expires}, nil
}

// Authenticate resolves a session token to its user. It returns ErrNoSession
// for a token that is unknown, expired or belongs to a disabled user.
func (a *Auth) Authenticate(ctx context.Context, token string) (auth.Identity, error) {
	if token == "" {
		return auth.Identity{}, ErrNoSession
	}
	id, err := a.store.SessionIdentity(ctx, auth.HashToken(token))
	if errors.Is(err, store.ErrNotFound) {
		return auth.Identity{}, ErrNoSession
	}
	if err != nil {
		return auth.Identity{}, fmt.Errorf("look up session: %w", err)
	}
	return id, nil
}

// Logout ends the session of token. Ending an unknown session is not an error.
func (a *Auth) Logout(ctx context.Context, token string) error {
	if token == "" {
		return nil
	}
	if err := a.store.DeleteSession(ctx, auth.HashToken(token)); err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}

func (a *Auth) checkPassword(password string) error {
	switch {
	case len([]rune(password)) < a.cfg.PasswordMinLength:
		return InputError{fmt.Sprintf("password must be at least %d characters", a.cfg.PasswordMinLength)}
	case len(password) > maxPasswordLen:
		return InputError{fmt.Sprintf("password must be at most %d bytes", maxPasswordLen)}
	}
	return nil
}

// CreateUser adds a user to the single Phase 1 organization.
func (a *Auth) CreateUser(ctx context.Context, email, password, role string) (auth.User, error) {
	email = normalizeEmail(email)
	at := strings.LastIndex(email, "@")
	switch {
	case at < 1 || at == len(email)-1 || len(email) > maxEmailLen || strings.ContainsAny(email, " \t\r\n"):
		return auth.User{}, InputError{"email is not valid"}
	case !auth.ValidRole(role):
		return auth.User{}, InputError{fmt.Sprintf("role must be %s or %s", auth.RoleAdmin, auth.RoleMember)}
	}
	if err := a.checkPassword(password); err != nil {
		return auth.User{}, err
	}
	orgs, err := a.store.OrgIDs(ctx)
	if err != nil {
		return auth.User{}, fmt.Errorf("list organizations: %w", err)
	}
	if len(orgs) == 0 {
		return auth.User{}, ErrNoOrganization
	}
	user, err := a.store.CreateUser(ctx, orgs[0], email, auth.Hash(password, a.cfg.Hash), role)
	if errors.Is(err, store.ErrConflict) {
		return auth.User{}, ErrEmailTaken
	}
	if err != nil {
		return auth.User{}, fmt.Errorf("create user: %w", err)
	}
	return user, nil
}

// ResetPassword sets a new password and signs the user out everywhere.
func (a *Auth) ResetPassword(ctx context.Context, email, password string) error {
	if err := a.checkPassword(password); err != nil {
		return err
	}
	user, err := a.store.UserByEmail(ctx, normalizeEmail(email))
	if errors.Is(err, store.ErrNotFound) {
		return ErrUnknownUser
	}
	if err != nil {
		return fmt.Errorf("look up user: %w", err)
	}
	if err := a.store.SetPassword(ctx, user.OrgID, user.ID, auth.Hash(password, a.cfg.Hash)); err != nil {
		return fmt.Errorf("set password: %w", err)
	}
	return nil
}
