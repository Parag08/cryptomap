//go:build integration

package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/store/postgres"
)

func TestAdminCommandsAgainstPostgres(t *testing.T) {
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
	t.Setenv("CRYPTOMAP_ENV", "production")
	t.Setenv("CRYPTOMAP_DATABASE_URL", url)
	create := []string{"admin", "create-user", "--email", "Alice@Example.com"}
	const password = "correct horse battery"

	// Before `migrate up` there is no schema: a clear failure, not a panic.
	if _, err := runWithStdin(t, password+"\n", create...); err == nil {
		t.Fatal("create-user worked without a schema")
	}
	if out, err := run(t, "migrate", "up"); err != nil {
		t.Fatalf("migrate up: %v %s", err, out)
	}

	out, err := runWithStdin(t, password+"\n", create...)
	if err != nil || !strings.Contains(out, "created admin alice@example.com") {
		t.Fatalf("create-user: %v %q", err, out)
	}
	if strings.Contains(out, password) {
		t.Error("create-user printed the password")
	}

	pool, err := postgres.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	st := postgres.NewAuthStore(pool)
	verify := func(password string) bool {
		t.Helper()
		u, err := st.UserByEmail(ctx, "alice@example.com")
		if err != nil {
			t.Fatal(err)
		}
		// The defaults.env costs are what the command hashed with.
		if !strings.HasPrefix(u.PasswordHash, "$argon2id$v=19$m=19456,t=2,p=1$") {
			t.Fatalf("stored hash: %s", u.PasswordHash)
		}
		ok, err := auth.Verify(password, u.PasswordHash)
		if err != nil {
			t.Fatal(err)
		}
		return ok
	}
	if !verify(password) {
		t.Error("the stored hash does not match the password")
	}

	for name, c := range map[string]struct {
		stdin string
		args  []string
		want  string
	}{
		"duplicate email":       {password, create, "already exists"},
		"short password":        {"short", []string{"admin", "create-user", "--email", "b@example.com"}, "at least 12 characters"},
		"empty stdin":           {"", []string{"admin", "create-user", "--email", "b@example.com"}, "at least 12 characters"},
		"bad role":              {password, []string{"admin", "create-user", "--email", "b@example.com", "--role", "owner"}, "role must be"},
		"bad email":             {password, []string{"admin", "create-user", "--email", "not-an-email"}, "email is not valid"},
		"reset for unknown":     {password, []string{"admin", "reset-password", "--email", "nobody@example.com"}, "no user has this email"},
		"reset with short pass": {"short", []string{"admin", "reset-password", "--email", "alice@example.com"}, "at least 12 characters"},
	} {
		if _, err := runWithStdin(t, c.stdin, c.args...); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: got %v, want an error containing %q", name, err, c.want)
		}
	}

	if out, err := runWithStdin(t, password+"\n", "admin", "create-user", "--email", "bob@example.com", "--role", "member"); err != nil ||
		!strings.Contains(out, "created member bob@example.com") {
		t.Errorf("create member: %v %q", err, out)
	}

	// Reset: the old password stops working and open sessions are closed.
	u, _ := st.UserByEmail(ctx, "alice@example.com")
	_, hash := auth.NewToken()
	if err := st.CreateSession(ctx, u.ID, u.PasswordHash, hash, time.Now().Add(time.Hour), "", ""); err != nil {
		t.Fatal(err)
	}
	const newPassword = "a brand new passphrase"
	// No trailing newline, and CRLF, are both accepted from stdin.
	if out, err := runWithStdin(t, newPassword+"\r\n", "admin", "reset-password", "--email", "ALICE@example.com"); err != nil ||
		!strings.Contains(out, "password updated") {
		t.Fatalf("reset-password: %v %q", err, out)
	}
	if verify(password) || !verify(newPassword) {
		t.Error("the password was not replaced")
	}
	var sessions int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM sessions").Scan(&sessions); err != nil || sessions != 0 {
		t.Errorf("%d sessions left after the reset (%v)", sessions, err)
	}
}
