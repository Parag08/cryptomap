package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	_ "github.com/jackc/pgx/v5/stdlib" // database/sql driver used by goose
	"github.com/pressly/goose/v3"

	"github.com/Parag08/cryptomap/internal/store/postgres/sqlcgen"
	"github.com/Parag08/cryptomap/migrations"
)

// ErrInvalidURL is returned for a connection string the driver cannot parse.
// The driver's own message is dropped on purpose: it quotes the connection
// string, and its password redaction misses some spellings.
var ErrInvalidURL = errors.New("CRYPTOMAP_DATABASE_URL is not a valid Postgres connection string " +
	"(expected postgres://user:password@host:port/database?sslmode=...)")

func checkURL(url string) error {
	if _, err := pgx.ParseConfig(url); err != nil {
		return ErrInvalidURL
	}
	return nil
}

// Open connects a pool and checks the database answers.
func Open(ctx context.Context, url string) (*pgxpool.Pool, error) {
	if err := checkURL(url); err != nil {
		return nil, err
	}
	pool, err := pgxpool.New(ctx, url)
	if err != nil {
		return nil, ErrInvalidURL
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
	if err := checkURL(url); err != nil {
		return nil, err
	}
	db, err := sql.Open("pgx", url)
	if err != nil {
		return nil, fmt.Errorf("open database: %w", err)
	}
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

// EnsureDefaultOrg creates the single Phase 1 organization if the database has
// none. It reports whether it created one, and is safe to run repeatedly.
func EnsureDefaultOrg(ctx context.Context, db sqlcgen.DBTX, name string) (sqlcgen.Org, bool, error) {
	q := sqlcgen.New(db)
	org, err := q.EnsureDefaultOrg(ctx, name)
	if err == nil {
		return org, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return sqlcgen.Org{}, false, fmt.Errorf("create default organization: %w", err)
	}
	orgs, err := q.ListOrgs(ctx)
	if err != nil {
		return sqlcgen.Org{}, false, fmt.Errorf("list organizations: %w", err)
	}
	if len(orgs) == 0 {
		return sqlcgen.Org{}, false, errors.New("no organization exists and none could be created")
	}
	return orgs[0], false, nil
}
