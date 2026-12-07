//go:build integration

package postgres_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/postgres"
	"github.com/Parag08/cryptomap/internal/store/storetest"
)

// migrated starts a database with every migration applied.
func migrated(t *testing.T) *pgxpool.Pool {
	t.Helper()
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
	t.Cleanup(pool.Close)
	return pool
}

func newOrg(t *testing.T, pool *pgxpool.Pool) uuid.UUID {
	t.Helper()
	var id uuid.UUID
	if err := pool.QueryRow(context.Background(), `INSERT INTO orgs (name) VALUES ('test') RETURNING id`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// The suite the memory store passes, on one database: each case gets two
// new organizations, so cases do not see each other's rows.
func TestStoreConformance(t *testing.T) {
	pool := migrated(t)
	storetest.Run(t, func(t *testing.T) (store.Store, uuid.UUID, uuid.UUID) {
		return postgres.NewStore(pool), newOrg(t, pool), newOrg(t, pool)
	})
}

func TestStoreOnPostgres(t *testing.T) {
	ctx := context.Background()
	pool := migrated(t)
	st := postgres.NewStore(pool)
	org := newOrg(t, pool)
	at := time.Date(2026, 3, 14, 9, 0, 0, 0, time.UTC)

	src, err := st.CreateSource(ctx, org, model.Source{Kind: "domain", Ref: "example.com"}, at)
	if err != nil {
		t.Fatal(err)
	}
	run, err := st.CreateScanRun(ctx, org, src.ID, 1, 1, at)
	if err != nil {
		t.Fatal(err)
	}
	asset, err := st.UpsertAsset(ctx, org, model.Asset{Type: model.AssetEndpoint, Natural: "example.com:443"}, at)
	if err != nil {
		t.Fatal(err)
	}
	finding, err := st.UpsertFinding(ctx, org, model.Finding{
		AssetID: asset.ID, RuleID: "pq.kex.classical-only", Severity: model.SeverityHigh, Wave: model.WaveNow,
	}, at)
	if err != nil {
		t.Fatal(err)
	}

	t.Run("an organization that does not exist", func(t *testing.T) {
		_, err := st.UpsertAsset(ctx, uuid.New(), model.Asset{Type: model.AssetEndpoint, Natural: "x:1"}, at)
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("asset: got %v, want ErrNotFound", err)
		}
		_, err = st.CreateSource(ctx, uuid.New(), model.Source{Kind: "domain", Ref: "example.com"}, at)
		if !errors.Is(err, store.ErrNotFound) {
			t.Errorf("source: got %v, want ErrNotFound", err)
		}
	})

	t.Run("text the database cannot hold", func(t *testing.T) {
		_, err := st.UpsertAsset(ctx, org, model.Asset{Type: model.AssetEndpoint, Natural: "bad\x00key"}, at)
		if !errors.Is(err, store.ErrInvalid) {
			t.Errorf("got %v, want ErrInvalid", err)
		}
	})

	t.Run("the user who accepts must exist", func(t *testing.T) {
		accept := store.Acceptance{Note: "fix scheduled", At: at, ExpiresAt: at.AddDate(0, 1, 0)}
		ghost := uuid.New()
		accept.Actor = &ghost
		if _, err := st.AcceptFinding(ctx, org, finding.ID, accept); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("unknown user: got %v, want ErrNotFound", err)
		}
		// The failed attempt left nothing behind.
		if events, err := st.FindingEvents(ctx, org, finding.ID); err != nil || len(events) != 1 {
			t.Fatalf("history after a rejected acceptance: %+v, %v", events, err)
		}
		outsider, err := postgres.NewAuthStore(pool).CreateUser(ctx, newOrg(t, pool), "eve@example.com", "x", "admin")
		if err != nil {
			t.Fatal(err)
		}
		accept.Actor = &outsider.ID
		if _, err := st.AcceptFinding(ctx, org, finding.ID, accept); !errors.Is(err, store.ErrNotFound) {
			t.Fatalf("another organization's user: got %v, want ErrNotFound", err)
		}
		user, err := postgres.NewAuthStore(pool).CreateUser(ctx, org, "ada@example.com", "x", "admin")
		if err != nil {
			t.Fatal(err)
		}
		accept.Actor = &user.ID
		if _, err := st.AcceptFinding(ctx, org, finding.ID, accept); err != nil {
			t.Fatal(err)
		}
		events, err := st.FindingEvents(ctx, org, finding.ID)
		if err != nil || len(events) != 2 || events[1].ActorUserID == nil || *events[1].ActorUserID != user.ID {
			t.Errorf("history: %+v, %v", events, err)
		}
	})

	t.Run("observations land in monthly partitions", func(t *testing.T) {
		partitions := func() []string {
			rows, err := pool.Query(ctx, `SELECT c.relname FROM pg_inherits i JOIN pg_class c ON c.oid = i.inhrelid
				WHERE i.inhparent = 'observations'::regclass ORDER BY 1`)
			if err != nil {
				t.Fatal(err)
			}
			defer rows.Close()
			var out []string
			for rows.Next() {
				var name string
				if err := rows.Scan(&name); err != nil {
					t.Fatal(err)
				}
				out = append(out, name)
			}
			return out
		}
		obs := model.Observation{
			Source: "external.tls", Kind: model.ObsTLSHandshake, PayloadVersion: 1,
			Subject: model.SubjectRef{Host: "example.com", Port: 443}, Payload: json.RawMessage(`{"host":"example.com"}`),
		}
		// 23:30 on 31 January in New York is already February in UTC.
		newYork := time.FixedZone("EST", -5*3600)
		for _, when := range []time.Time{
			time.Date(2026, 1, 31, 23, 30, 0, 0, newYork),
			time.Date(2026, 2, 10, 0, 0, 0, 0, time.UTC),
			time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC),
		} {
			obs.ObservedAt = when
			if _, err := st.AddObservation(ctx, org, run.ID, obs); err != nil {
				t.Fatal(err)
			}
		}
		if got := partitions(); len(got) != 2 || got[0] != "observations_2026_02" || got[1] != "observations_2026_03" {
			t.Fatalf("partitions: %v", got)
		}
		stored, err := st.Observations(ctx, org, run.ID)
		if err != nil || len(stored) != 3 || stored[0].ObservedAt.Location() != time.UTC || stored[0].Subject.Port != 443 {
			t.Fatalf("observations: %+v, %v", stored, err)
		}
		n, err := st.PruneObservations(ctx, time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC))
		if err != nil || n != 1 {
			t.Fatalf("pruned %d, %v; want 1", n, err)
		}
		if got := partitions(); len(got) != 1 || got[0] != "observations_2026_03" {
			t.Errorf("partitions after pruning: %v", got)
		}
	})

	t.Run("deleting an organization deletes its rows", func(t *testing.T) {
		if _, err := pool.Exec(ctx, `DELETE FROM orgs WHERE id = $1`, org); err != nil {
			t.Fatal(err)
		}
		for _, table := range []string{"sources", "scan_runs", "observations", "assets", "findings", "finding_events"} {
			var n int
			if err := pool.QueryRow(ctx, `SELECT count(*) FROM `+table).Scan(&n); err != nil || n != 0 {
				t.Errorf("%s: %d rows left, %v", table, n, err)
			}
		}
	})

	t.Run("a closed pool is an error, not a panic", func(t *testing.T) {
		pool.Close()
		if _, err := st.Assets(ctx, org, ""); err == nil || errors.Is(err, store.ErrNotFound) {
			t.Errorf("got %v", err)
		}
		if _, err := st.UpsertFinding(ctx, org, model.Finding{AssetID: asset.ID, RuleID: "r", Severity: "high", Wave: "now"}, at); err == nil {
			t.Error("upsert on a closed pool succeeded")
		}
	})
}
