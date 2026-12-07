package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/Parag08/cryptomap/internal/store/postgres/sqlcgen"
	"github.com/Parag08/cryptomap/migrations"
)

// ErrInvalidURL is returned for a connection string the driver cannot parse.
// The driver's own message is dropped on purpose: it quotes the connection
// string, and its password redaction misses some spellings.
var ErrInvalidURL = errors.New("CRYPTOMAP_DATABASE_URL is not a valid Postgres connection string " +
	"(expected postgres://user:password@host:port/database?sslmode=...)")

// parseURL accepts everything the pool accepts, including pool settings such
// as pool_max_conns.
func parseURL(url string) (*pgxpool.Config, error) {
	cfg, err := pgxpool.ParseConfig(url)
	// The pool's health-check ticker panics on a zero or negative period.
	if err != nil || cfg.HealthCheckPeriod <= 0 {
		return nil, ErrInvalidURL
	}
	return cfg, nil
}

// Open connects a pool and checks the database answers.
func Open(ctx context.Context, url string) (*pgxpool.Pool, error) {
	cfg, err := parseURL(url)
	if err != nil {
		return nil, err
	}
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := pool.Ping(ctx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("reach database: %w", err)
	}
	return pool, nil
}

// Migrator applies the embedded migrations.
type Migrator struct {
	db       *sql.DB
	provider *goose.Provider
}

// MigrationStatus is one line of `cryptomap migrate status`.
type MigrationStatus struct {
	Version int64
	Name    string
	Applied bool
}

// NewMigrator connects to the database for migration work. Close it when done.
func NewMigrator(url string) (*Migrator, error) {
	cfg, err := parseURL(url)
	if err != nil {
		return nil, err
	}
	// The connection part only: the server rejects pool settings it is sent.
	db := stdlib.OpenDB(*cfg.ConnConfig)
	provider, err := goose.NewProvider(goose.DialectPostgres, db, migrations.FS)
	if err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("load migrations: %w", err)
	}
	return &Migrator{db: db, provider: provider}, nil
}

// Close releases the connection.
func (m *Migrator) Close() error { return m.db.Close() }

// Up applies every pending migration and returns how many ran.
func (m *Migrator) Up(ctx context.Context) (int, error) {
	res, err := m.provider.Up(ctx)
	if err != nil {
		return len(res), fmt.Errorf("migrate up: %w", err)
	}
	return len(res), nil
}

// Down rolls back the most recent migration. It reports false when there was
// nothing to roll back.
func (m *Migrator) Down(ctx context.Context) (bool, error) {
	_, err := m.provider.Down(ctx)
	if errors.Is(err, goose.ErrNoNextVersion) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("migrate down: %w", err)
	}
	return true, nil
}

// Status lists every migration and whether it is applied.
func (m *Migrator) Status(ctx context.Context) ([]MigrationStatus, error) {
	sts, err := m.provider.Status(ctx)
	if err != nil {
		return nil, fmt.Errorf("migration status: %w", err)
	}
	out := make([]MigrationStatus, len(sts))
	for i, s := range sts {
		out[i] = MigrationStatus{Version: s.Source.Version, Name: s.Source.Path, Applied: s.State == goose.StateApplied}
	}
	return out, nil
}

// Pending reports whether any migration has not been applied.
func (m *Migrator) Pending(ctx context.Context) (bool, error) {
	pending, err := m.provider.HasPending(ctx)
	if err != nil {
		return false, fmt.Errorf("check pending migrations: %w", err)
	}
	return pending, nil
}

// Beginner starts a transaction; *pgxpool.Pool and *pgx.Conn satisfy it.
type Beginner interface {
	BeginTx(ctx context.Context, opts pgx.TxOptions) (pgx.Tx, error)
}

// EnsureDefaultOrg creates the single Phase 1 organization if the database has
// none. It reports whether it created one, and is safe to run repeatedly and
// concurrently: a transaction-scoped advisory lock serializes bootstraps.
func EnsureDefaultOrg(ctx context.Context, db Beginner, name string) (sqlcgen.Org, bool, error) {
	// Read Committed, whatever the database default: the insert must see an
	// organization committed by the bootstrap that held the lock before us.
	tx, err := db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return sqlcgen.Org{}, false, fmt.Errorf("begin bootstrap: %w", err)
	}
	defer func() { _ = tx.Rollback(ctx) }() // no-op after Commit

	q := sqlcgen.New(tx)
	if err := q.LockBootstrap(ctx); err != nil {
		return sqlcgen.Org{}, false, fmt.Errorf("lock bootstrap: %w", err)
	}
	org, err := q.EnsureDefaultOrg(ctx, name)
	created := err == nil
	if errors.Is(err, pgx.ErrNoRows) {
		var orgs []sqlcgen.Org
		if orgs, err = q.ListOrgs(ctx); err == nil && len(orgs) == 0 {
			err = errors.New("no organization exists and none could be created")
		}
		if err == nil {
			org = orgs[0]
		}
	}
	if err != nil {
		return sqlcgen.Org{}, false, fmt.Errorf("create default organization: %w", err)
	}
	if err := tx.Commit(ctx); err != nil {
		return sqlcgen.Org{}, false, fmt.Errorf("commit bootstrap: %w", err)
	}
	return org, created, nil
}

// Health answers the server's readiness check.
type Health struct {
	Pool     *pgxpool.Pool
	Migrator *Migrator
}

// ErrMigrationsPending means the schema is older than this binary expects.
var ErrMigrationsPending = errors.New("database migrations are pending; run `cryptomap migrate up`")

// Ready reports whether the database is reachable and fully migrated.
func (h Health) Ready(ctx context.Context) error {
	if err := h.Pool.Ping(ctx); err != nil {
		return fmt.Errorf("reach database: %w", err)
	}
	pending, err := h.Migrator.Pending(ctx)
	if err != nil {
		return err
	}
	if pending {
		return ErrMigrationsPending
	}
	return nil
}
