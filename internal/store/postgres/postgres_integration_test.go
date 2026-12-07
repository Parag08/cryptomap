//go:build integration

package postgres_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/Parag08/cryptomap/internal/store/postgres"
	"github.com/Parag08/cryptomap/internal/store/postgres/sqlcgen"
)

func startPostgres(t *testing.T) string {
	t.Helper()
	ctx := context.Background()
	c, err := tcpostgres.Run(ctx, "postgres:16-alpine",
		tcpostgres.WithDatabase("cryptomap"), tcpostgres.WithUsername("cryptomap"), tcpostgres.WithPassword("cryptomap"),
		tcpostgres.BasicWaitStrategies())
	testcontainers.CleanupContainer(t, c)
	if err != nil {
		t.Fatalf("start postgres: %v", err)
	}
	url, err := c.ConnectionString(ctx, "sslmode=disable")
	if err != nil {
		t.Fatal(err)
	}
	return url
}

func tables(t *testing.T, pool *pgxpool.Pool) map[string]bool {
	t.Helper()
	rows, err := pool.Query(context.Background(), `SELECT tablename FROM pg_tables WHERE schemaname = 'public'`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	out := map[string]bool{}
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		out[name] = true
	}
	return out
}

func TestMigrateRoundTrip(t *testing.T) {
	ctx := context.Background()
	url := startPostgres(t)
	m, err := postgres.NewMigrator(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	pool, err := postgres.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	health := postgres.Health{Pool: pool, Migrator: m}
	if err := health.Ready(ctx); !errors.Is(err, postgres.ErrMigrationsPending) {
		t.Fatalf("unmigrated database: Ready = %v, want ErrMigrationsPending", err)
	}
	if pending, err := m.Pending(ctx); err != nil || !pending {
		t.Fatalf("fresh database: pending=%v err=%v, want pending", pending, err)
	}
	n, err := m.Up(ctx)
	if err != nil || n == 0 {
		t.Fatalf("up: applied %d, err %v", n, err)
	}
	for _, name := range []string{
		"orgs", "users", "sessions", "api_tokens", "sources", "scan_runs", "observations", "owners", "assets", "asset_sources",
		"asset_links", "crypto_uses", "evidence", "findings", "finding_crypto_uses", "finding_events", "readiness_snapshots",
		"river_job", "river_leader", "river_queue",
	} {
		if !tables(t, pool)[name] {
			t.Errorf("table %s missing after up", name)
		}
	}
	if pending, err := m.Pending(ctx); err != nil || pending {
		t.Fatalf("after up: pending=%v err=%v", pending, err)
	}
	if err := health.Ready(ctx); err != nil {
		t.Fatalf("migrated database: Ready = %v", err)
	}
	if again, err := m.Up(ctx); err != nil || again != 0 {
		t.Fatalf("second up must be a no-op: applied %d, err %v", again, err)
	}
	sts, err := m.Status(ctx)
	if err != nil || len(sts) != n {
		t.Fatalf("status: %v %v", sts, err)
	}
	for _, s := range sts {
		if !s.Applied {
			t.Errorf("status reports %s as not applied", s.Name)
		}
	}

	// Down all the way: every migration must be reversible.
	for range n {
		if ok, err := m.Down(ctx); err != nil || !ok {
			t.Fatalf("down: ok=%v err=%v", ok, err)
		}
	}
	for name := range tables(t, pool) {
		if name != "goose_db_version" {
			t.Errorf("table %s left behind after down", name)
		}
	}
	if ok, err := m.Down(ctx); err != nil || ok {
		t.Fatalf("down on an empty database: ok=%v err=%v, want false, nil", ok, err)
	}
	if n2, err := m.Up(ctx); err != nil || n2 != n {
		t.Fatalf("up after down: applied %d, err %v", n2, err)
	}

	pool.Close()
	if err := health.Ready(ctx); err == nil {
		t.Fatal("Ready must fail when the database cannot be reached")
	}
}

func TestBootstrapAndConstraints(t *testing.T) {
	ctx := context.Background()
	url := startPostgres(t)
	m, err := postgres.NewMigrator(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(ctx); err != nil {
		t.Fatal(err)
	}
	pool, err := postgres.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	q := sqlcgen.New(pool)

	org, created, err := postgres.EnsureDefaultOrg(ctx, pool, "Acme")
	if err != nil || !created || org.Name != "Acme" {
		t.Fatalf("first bootstrap: %+v created=%v err=%v", org, created, err)
	}
	same, created, err := postgres.EnsureDefaultOrg(ctx, pool, "Other name")
	if err != nil || created || same.ID != org.ID {
		t.Fatalf("second bootstrap must return the existing organization: %+v created=%v err=%v", same, created, err)
	}

	if all, err := q.ListOrgs(ctx); err != nil || len(all) != 1 {
		t.Fatalf("want exactly one organization, got %d (err %v)", len(all), err)
	}

	user, err := q.CreateUser(ctx, sqlcgen.CreateUserParams{OrgID: org.ID, Email: "Ada@Example.com", PasswordHash: "x", Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}
	if user.Email != "ada@example.com" {
		t.Errorf("email not lower-cased: %q", user.Email)
	}
	if got, err := q.GetUserByEmail(ctx, "ADA@example.com"); err != nil || got.ID != user.ID {
		t.Errorf("lookup is not case-insensitive: %v", err)
	}

	wantViolation := func(name string, err error, code string) {
		t.Helper()
		var pgErr *pgconn.PgError
		if !errors.As(err, &pgErr) || pgErr.Code != code {
			t.Errorf("%s: got %v, want SQLSTATE %s", name, err, code)
		}
	}
	_, err = q.CreateUser(ctx, sqlcgen.CreateUserParams{OrgID: org.ID, Email: "ada@example.com", PasswordHash: "x", Role: "member"})
	wantViolation("duplicate email", err, "23505")
	_, err = q.CreateUser(ctx, sqlcgen.CreateUserParams{OrgID: org.ID, Email: "b@example.com", PasswordHash: "x", Role: "owner"})
	wantViolation("unknown role", err, "23514")

	// Another organization cannot read or change this user.
	var other sqlcgen.Org
	if err := pool.QueryRow(ctx, `INSERT INTO orgs (name) VALUES ('Other') RETURNING id, name, created_at`).Scan(&other.ID, &other.Name, &other.CreatedAt); err != nil {
		t.Fatal(err)
	}
	if _, err := q.GetUser(ctx, sqlcgen.GetUserParams{OrgID: other.ID, ID: user.ID}); err == nil {
		t.Error("user readable through another organization")
	}
	if n, err := q.SetUserPassword(ctx, sqlcgen.SetUserPasswordParams{OrgID: other.ID, ID: user.ID, PasswordHash: "y"}); err != nil || n != 0 {
		t.Errorf("password changed through another organization: rows=%d err=%v", n, err)
	}

	// Sessions: live, expired, disabled user, logout.
	live, expired := []byte("live-hash"), []byte("expired-hash")
	for hash, exp := range map[string]time.Time{string(live): time.Now().Add(time.Hour), string(expired): time.Now().Add(-time.Hour)} {
		if _, err := q.CreateSession(ctx, sqlcgen.CreateSessionParams{UserID: user.ID, PasswordHash: user.PasswordHash, TokenHash: []byte(hash), ExpiresAt: exp}); err != nil {
			t.Fatal(err)
		}
	}
	if s, err := q.GetLiveSession(ctx, live); err != nil || s.OrgID != org.ID || s.UserID != user.ID {
		t.Errorf("live session not resolved: %+v %v", s, err)
	}
	if _, err := q.GetLiveSession(ctx, expired); err == nil {
		t.Error("expired session resolved")
	}
	if _, err := q.SetUserDisabled(ctx, sqlcgen.SetUserDisabledParams{OrgID: org.ID, ID: user.ID, Disabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := q.GetLiveSession(ctx, live); err == nil {
		t.Error("session of a disabled user resolved")
	}
	if n, err := q.DeleteExpiredSessions(ctx); err != nil || n != 1 {
		t.Errorf("expired cleanup: rows=%d err=%v", n, err)
	}
	if n, err := q.DeleteSessionByTokenHash(ctx, live); err != nil || n != 1 {
		t.Errorf("logout: rows=%d err=%v", n, err)
	}
}

func TestConcurrentBootstrapCreatesOneOrg(t *testing.T) {
	ctx := context.Background()
	url := startPostgres(t)
	m, err := postgres.NewMigrator(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(ctx); err != nil {
		t.Fatal(err)
	}
	pool, err := postgres.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	// The lock must hold even when the database defaults to snapshot isolation.
	if _, err := pool.Exec(ctx, `ALTER DATABASE cryptomap SET default_transaction_isolation = 'repeatable read'`); err != nil {
		t.Fatal(err)
	}
	pool.Reset() // new connections pick up the default

	const n = 8
	var wg sync.WaitGroup
	var created atomic.Int32
	errs := make(chan error, n)
	for range n {
		wg.Go(func() {
			_, ok, err := postgres.EnsureDefaultOrg(ctx, pool, "Acme")
			if ok {
				created.Add(1)
			}
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	orgs, err := sqlcgen.New(pool).ListOrgs(ctx)
	if err != nil || len(orgs) != 1 || created.Load() != 1 {
		t.Fatalf("want one organization created once, got %d organizations, %d created (err %v)", len(orgs), created.Load(), err)
	}
}

// Pool settings in the URL are for the pool only; the migrator must not send
// them to the server, which rejects unknown parameters.
func TestPoolSettingsInURL(t *testing.T) {
	ctx := context.Background()
	url := startPostgres(t) + "&pool_max_conns=3"
	m, err := postgres.NewMigrator(url)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = m.Close() }()
	if _, err := m.Up(ctx); err != nil {
		t.Fatalf("migrate up: %v", err)
	}
	pool, err := postgres.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	if got := pool.Config().MaxConns; got != 3 {
		t.Errorf("pool_max_conns not applied: %d", got)
	}
}

func TestOpenFailsOnUnreachableDatabase(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := postgres.Open(ctx, "postgres://u:p@127.0.0.1:1/x?sslmode=disable&connect_timeout=2"); err == nil {
		t.Fatal("want an error")
	}
}
