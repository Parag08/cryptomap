package service

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/memory"
)

type failingRetention struct {
	prune, expire error
	pruned        time.Time
	expired       bool
}

func (f *failingRetention) PruneObservations(_ context.Context, before time.Time) (int, error) {
	f.pruned = before
	return 0, f.prune
}

func (f *failingRetention) ExpireAcceptances(context.Context, time.Time) (int, error) {
	f.expired = true
	return 0, f.expire
}

func TestRetention(t *testing.T) {
	ctx := context.Background()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	now := time.Date(2026, 6, 15, 12, 0, 0, 0, time.UTC)

	if _, err := NewRetention(memory.New(), 0, quiet); err == nil {
		t.Error("a retention of 0 days was accepted")
	}

	t.Run("drops old observations, keeps evidence, reopens expired acceptances", func(t *testing.T) {
		st := memory.New()
		org := uuid.New()
		must := func(err error) {
			t.Helper()
			if err != nil {
				t.Fatal(err)
			}
		}
		src, err := st.CreateSource(ctx, org, model.Source{Kind: "domain", Ref: "example.com"}, now)
		must(err)
		run, err := st.CreateScanRun(ctx, org, src.ID, 1, 1, now)
		must(err)
		obs := model.Observation{Source: "external.tls", Kind: model.ObsTLSHandshake, PayloadVersion: 1}
		var oldID uuid.UUID
		for _, at := range []time.Time{now.AddDate(0, -5, 0), now.AddDate(0, 0, -100), now.AddDate(0, 0, -1)} {
			obs.ObservedAt = at
			id, err := st.AddObservation(ctx, org, run.ID, obs)
			must(err)
			if oldID == uuid.Nil {
				oldID = id
			}
		}
		asset, err := st.UpsertAsset(ctx, org, model.Asset{Type: model.AssetEndpoint, Natural: "example.com:443"}, now)
		must(err)
		use, err := st.UpsertCryptoUse(ctx, org, model.CryptoUse{
			AssetID: asset.ID, Algorithm: "ecdhe-x25519", Purpose: model.PurposeKeyExchange, Status: model.StatusVulnerable,
			Context: model.ContextNegotiated, Confidence: 1,
		}, now)
		must(err)
		must(st.SetEvidence(ctx, org, model.Evidence{
			CryptoUseID: use.ID, Source: "external.tls", ObservationID: oldID, ObservedAt: now.AddDate(0, -5, 0),
			Excerpt: json.RawMessage(`{"group":"X25519"}`),
		}))
		finding, err := st.UpsertFinding(ctx, org, model.Finding{
			AssetID: asset.ID, RuleID: "pq.kex.classical-only", Severity: model.SeverityHigh, Wave: model.WaveNow,
		}, now.AddDate(0, -1, 0))
		must(err)
		_, err = st.AcceptFinding(ctx, org, finding.ID, store.Acceptance{Note: "until the upgrade", At: now.AddDate(0, -1, 0), ExpiresAt: now.Add(-time.Hour)})
		must(err)

		job, err := NewRetention(st, 90, quiet)
		must(err)
		job.now = func() time.Time { return now }
		must(job.Run(ctx))

		// 90 days before 15 June is 17 March: January is gone; the March
		// observation (100 days old) stays until March as a whole is past.
		left, err := st.Observations(ctx, org, run.ID)
		must(err)
		if len(left) != 2 {
			t.Errorf("%d observations left, want 2", len(left))
		}
		evidence, err := st.Evidence(ctx, org, use.ID)
		must(err)
		if len(evidence) != 1 || evidence[0].ObservationID != oldID || string(evidence[0].Excerpt) != `{"group":"X25519"}` {
			t.Errorf("evidence after the pass: %+v", evidence)
		}
		findings, err := st.Findings(ctx, org)
		must(err)
		if findings[0].Status != model.FindingOpen {
			t.Errorf("finding with an expired acceptance is %s", findings[0].Status)
		}
	})

	t.Run("a failure in one step does not skip the other", func(t *testing.T) {
		st := &failingRetention{prune: errors.New("disk full"), expire: errors.New("deadlock")}
		job, err := NewRetention(st, 30, quiet)
		if err != nil {
			t.Fatal(err)
		}
		job.now = func() time.Time { return now }
		err = job.Run(ctx)
		if err == nil || !errors.Is(err, st.prune) || !errors.Is(err, st.expire) || !strings.Contains(err.Error(), "prune observations before 2026-05-16") {
			t.Errorf("got %v", err)
		}
		if !st.expired || !st.pruned.Equal(now.AddDate(0, 0, -30)) {
			t.Errorf("expired=%v, pruned before %s", st.expired, st.pruned)
		}
	})
}
