//go:build integration

package service_test

import (
	"context"
	"testing"

	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/Parag08/cryptomap/internal/store/postgres"
)

// TestAuthWithPostgresStore runs the same suite as the memory store against a
// real database. Each subtest gets an empty schema.
func TestAuthWithPostgresStore(t *testing.T) {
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
	m, err := postgres.NewMigrator(url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if _, err := m.Up(ctx); err != nil {
		t.Fatal(err)
	}
	pool, err := postgres.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	runAuthSuite(t, func(t *testing.T) authStore {
		// Deleting the organizations cascades to users and sessions.
		if _, err := pool.Exec(ctx, "DELETE FROM orgs"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := postgres.EnsureDefaultOrg(ctx, pool, orgName); err != nil {
			t.Fatal(err)
		}
		return postgres.NewAuthStore(pool)
	})
}
