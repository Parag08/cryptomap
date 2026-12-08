package postgres

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/postgres/sqlcgen"
)

// AuthStore keeps users and sessions in Postgres.
type AuthStore struct {
	pool *pgxpool.Pool
	q    *sqlcgen.Queries
}

// NewAuthStore returns the store on pool.
func NewAuthStore(pool *pgxpool.Pool) *AuthStore {
	return &AuthStore{pool: pool, q: sqlcgen.New(pool)}
}

const uniqueViolation = "23505"

func toUser(u sqlcgen.User) auth.User {
	return auth.User{
		ID: u.ID, OrgID: u.OrgID, Email: u.Email, PasswordHash: u.PasswordHash, Role: u.Role, DisabledAt: u.DisabledAt,
	}
}

// OrgIDs lists every organization, oldest first.
func (s *AuthStore) OrgIDs(ctx context.Context) ([]uuid.UUID, error) {
	orgs, err := s.q.ListOrgs(ctx)
	if err != nil {
		return nil, fmt.Errorf("list organizations: %w", err)
	}
	ids := make([]uuid.UUID, len(orgs))
	for i, o := range orgs {
		ids[i] = o.ID
	}
	return ids, nil
}

// UserByEmail finds a user across organizations; email is globally unique.
func (s *AuthStore) UserByEmail(ctx context.Context, email string) (auth.User, error) {
	u, err := s.q.GetUserByEmail(ctx, email)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.User{}, store.ErrNotFound
	}
	if err != nil {
		return auth.User{}, fmt.Errorf("get user by email: %w", err)
	}
	return toUser(u), nil
}

// CreateUser adds a user. It returns store.ErrConflict when the email is taken.
func (s *AuthStore) CreateUser(ctx context.Context, orgID uuid.UUID, email, passwordHash, role string) (auth.User, error) {
	u, err := s.q.CreateUser(ctx, sqlcgen.CreateUserParams{OrgID: orgID, Email: email, PasswordHash: passwordHash, Role: role})
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == uniqueViolation {
		return auth.User{}, store.ErrConflict
	}
	if err != nil {
		return auth.User{}, fmt.Errorf("insert user: %w", err)
	}
	return toUser(u), nil
}

// SetPassword replaces a user's password hash and deletes the user's sessions,
// in one transaction.
func (s *AuthStore) SetPassword(ctx context.Context, orgID, userID uuid.UUID, passwordHash string) error {
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return fmt.Errorf("begin: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit

	q := s.q.WithTx(tx)
	n, err := q.SetUserPassword(ctx, sqlcgen.SetUserPasswordParams{OrgID: orgID, ID: userID, PasswordHash: passwordHash})
	if err != nil {
		return fmt.Errorf("update password: %w", err)
	}
	if n == 0 {
		return store.ErrNotFound
	}
	if _, err := q.DeleteUserSessions(ctx, sqlcgen.DeleteUserSessionsParams{OrgID: orgID, ID: userID}); err != nil {
		return fmt.Errorf("delete sessions: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return fmt.Errorf("commit: %w", err)
	}
	return nil
}

// SetDisabled disables or re-enables a user.
func (s *AuthStore) SetDisabled(ctx context.Context, orgID, userID uuid.UUID, disabled bool) error {
	n, err := s.q.SetUserDisabled(ctx, sqlcgen.SetUserDisabledParams{OrgID: orgID, ID: userID, Disabled: disabled})
	if err != nil {
		return fmt.Errorf("set disabled: %w", err)
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// RecordLogin stamps the user's last login time.
func (s *AuthStore) RecordLogin(ctx context.Context, orgID, userID uuid.UUID) error {
	if err := s.q.TouchUserLogin(ctx, sqlcgen.TouchUserLoginParams{OrgID: orgID, ID: userID}); err != nil {
		return fmt.Errorf("record login: %w", err)
	}
	return nil
}

// CreateSession stores a session by the hash of its token. It returns
// store.ErrNotFound if the user no longer has passwordHash or is disabled.
func (s *AuthStore) CreateSession(ctx context.Context, userID uuid.UUID, passwordHash string, tokenHash []byte, expiresAt time.Time, ip, userAgent string) error {
	_, err := s.q.CreateSession(ctx, sqlcgen.CreateSessionParams{
		UserID: userID, PasswordHash: passwordHash, TokenHash: tokenHash, ExpiresAt: expiresAt, Ip: ip, UserAgent: userAgent,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return store.ErrNotFound
	}
	if err != nil {
		return fmt.Errorf("insert session: %w", err)
	}
	return nil
}

// SessionIdentity resolves a token hash to its user. Expired sessions and
// disabled users return store.ErrNotFound.
func (s *AuthStore) SessionIdentity(ctx context.Context, tokenHash []byte) (auth.Identity, error) {
	row, err := s.q.GetLiveSession(ctx, tokenHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.Identity{}, store.ErrNotFound
	}
	if err != nil {
		return auth.Identity{}, fmt.Errorf("get session: %w", err)
	}
	return auth.Identity{UserID: row.UserID, OrgID: row.OrgID, OrgName: row.OrgName, Email: row.Email, Role: row.Role}, nil
}

// DeleteSession removes one session; removing a missing one is not an error.
func (s *AuthStore) DeleteSession(ctx context.Context, tokenHash []byte) error {
	if _, err := s.q.DeleteSessionByTokenHash(ctx, tokenHash); err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	return nil
}

// DeleteExpiredSessions removes every session past its expiry.
func (s *AuthStore) DeleteExpiredSessions(ctx context.Context) error {
	if _, err := s.q.DeleteExpiredSessions(ctx); err != nil {
		return fmt.Errorf("delete expired sessions: %w", err)
	}
	return nil
}

// CreateAPIToken stores a token by its hash. It returns store.ErrNotFound if
// the creator is not a user of the organization.
func (s *AuthStore) CreateAPIToken(ctx context.Context, orgID, userID uuid.UUID, name string, tokenHash []byte, scopes []string, expiresAt *time.Time, at time.Time) (auth.APIToken, error) {
	row, err := s.q.CreateAPIToken(ctx, sqlcgen.CreateAPITokenParams{
		OrgID: orgID, CreatedBy: userID, Name: name, TokenHash: tokenHash, Scopes: scopes, ExpiresAt: expiresAt, CreatedAt: at,
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.APIToken{}, store.ErrNotFound
	}
	if err != nil {
		return auth.APIToken{}, fmt.Errorf("insert api token: %w", err)
	}
	u, err := s.q.GetUser(ctx, sqlcgen.GetUserParams{OrgID: orgID, ID: userID})
	if err != nil {
		return auth.APIToken{}, fmt.Errorf("get the token's user: %w", err)
	}
	return auth.APIToken{
		ID: row.ID, OrgID: row.OrgID, CreatedBy: row.CreatedBy, CreatedByEmail: u.Email, Name: row.Name, Scopes: row.Scopes,
		ExpiresAt: row.ExpiresAt, CreatedAt: row.CreatedAt, LastUsedAt: row.LastUsedAt, RevokedAt: row.RevokedAt,
	}, nil
}

// APITokens lists the organization's tokens, newest first.
func (s *AuthStore) APITokens(ctx context.Context, orgID uuid.UUID) ([]auth.APIToken, error) {
	rows, err := s.q.ListAPITokens(ctx, orgID)
	if err != nil {
		return nil, fmt.Errorf("list api tokens: %w", err)
	}
	out := make([]auth.APIToken, len(rows))
	for i, r := range rows {
		out[i] = auth.APIToken{
			ID: r.ID, OrgID: r.OrgID, CreatedBy: r.CreatedBy, CreatedByEmail: r.CreatedByEmail, Name: r.Name, Scopes: r.Scopes,
			ExpiresAt: r.ExpiresAt, CreatedAt: r.CreatedAt, LastUsedAt: r.LastUsedAt, RevokedAt: r.RevokedAt,
		}
	}
	return out, nil
}

// RevokeAPIToken revokes a token of the organization; revoking again keeps
// the first time. A token of another organization is store.ErrNotFound.
func (s *AuthStore) RevokeAPIToken(ctx context.Context, orgID, id uuid.UUID, at time.Time) error {
	n, err := s.q.RevokeAPIToken(ctx, sqlcgen.RevokeAPITokenParams{OrgID: orgID, ID: id, RevokedAt: at})
	if err != nil {
		return fmt.Errorf("revoke api token: %w", err)
	}
	if n == 0 {
		return store.ErrNotFound
	}
	return nil
}

// APITokenIdentity resolves a token hash to the user it acts for and stamps
// its use. Revoked and expired tokens and disabled users return
// store.ErrNotFound.
func (s *AuthStore) APITokenIdentity(ctx context.Context, tokenHash []byte) (auth.Identity, error) {
	row, err := s.q.UseAPIToken(ctx, tokenHash)
	if errors.Is(err, pgx.ErrNoRows) {
		return auth.Identity{}, store.ErrNotFound
	}
	if err != nil {
		return auth.Identity{}, fmt.Errorf("use api token: %w", err)
	}
	id := row.TokenID
	return auth.Identity{
		UserID: row.UserID, OrgID: row.OrgID, OrgName: row.OrgName, Email: row.Email, Role: row.Role,
		TokenID: &id, Scopes: row.Scopes,
	}, nil
}
