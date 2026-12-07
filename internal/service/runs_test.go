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

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/memory"
)

// brokenStore fails the writes of a scan's results.
type brokenStore struct {
	*memory.Store
	broken bool
}

func (b *brokenStore) AddObservation(ctx context.Context, org, run uuid.UUID, o model.Observation) (uuid.UUID, error) {
	if b.broken {
		return uuid.Nil, errors.New("disk full")
	}
	return b.Store.AddObservation(ctx, org, run, o)
}

func TestScanRuns(t *testing.T) {
	ctx := context.Background()
	org := uuid.New()
	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))

	seen := ScanResult{
		probed: 1,
		Observations: []model.Observation{{
			Source: "external.tls", Kind: model.ObsTLSHandshake, PayloadVersion: 1, ObservedAt: now,
			Subject: model.SubjectRef{Host: "example.com", Port: 443},
		}},
	}
	withErrors := seen
	for _, host := range []string{"a.example.com", "b.example.com", "c.example.com"} {
		withErrors.Errors = append(withErrors.Errors, model.ScanError{
			Source: "external.tls", Subject: model.SubjectRef{Host: host, Port: 443}, At: now, Message: "connection refused",
		})
	}
	returns := func(res ScanResult, err error) ScanFunc {
		return func(context.Context, model.Source, ScanOverrides) (ScanResult, error) { return res, err }
	}

	setup := func(t *testing.T) (*ScanRuns, *brokenStore, model.ScanRun) {
		t.Helper()
		st := &brokenStore{Store: memory.New()}
		clock := now
		runs := NewScanRuns(st, quiet, RunsConfig{RegistryVersion: 3, RulesVersion: 4, MaxStoredErrors: 2}, func() time.Time {
			clock = clock.Add(time.Second)
			return clock
		})
		src, err := runs.EnsureSource(ctx, org, "domain", "example.com")
		if err != nil {
			t.Fatal(err)
		}
		if again, err := runs.EnsureSource(ctx, org, "domain", "example.com"); err != nil || again.ID != src.ID || src.VerifiedAt != nil ||
			len(src.VerifyToken) != 32 || again.VerifyToken != src.VerifyToken {
			t.Fatalf("second EnsureSource: %+v, %v", again, err)
		}
		run, err := runs.Create(ctx, org, src.ID)
		if err != nil {
			t.Fatal(err)
		}
		if run.Status != model.ScanQueued || run.RegistryVersion != 3 || run.RulesVersion != 4 {
			t.Fatalf("queued run: %+v", run)
		}
		return runs, st, run
	}
	counts := func(t *testing.T, run model.ScanRun) RunCounts {
		t.Helper()
		var c RunCounts
		if err := json.Unmarshal(run.Counts, &c); err != nil {
			t.Fatalf("counts %q: %v", run.Counts, err)
		}
		return c
	}

	t.Run("a clean scan succeeds and is stored", func(t *testing.T) {
		runs, st, run := setup(t)
		var scanned model.Source
		done, err := runs.Execute(ctx, org, run.ID, func(_ context.Context, src model.Source, _ ScanOverrides) (ScanResult, error) {
			scanned = src
			return seen, nil
		})
		if err != nil || done.Status != model.ScanSucceeded || done.StartedAt == nil || done.FinishedAt == nil || done.Error != "" {
			t.Fatalf("run %+v, %v", done, err)
		}
		if scanned.Ref != "example.com" {
			t.Errorf("scanned source %+v", scanned)
		}
		if c := counts(t, done); c.Observations != 1 || c.Errors != 0 || c.ErrorMessages != nil {
			t.Errorf("counts %+v", c)
		}
		if obs, err := st.Observations(ctx, org, run.ID); err != nil || len(obs) != 1 {
			t.Errorf("stored observations: %d, %v", len(obs), err)
		}
		// A finished run is not scanned again.
		again, err := runs.Execute(ctx, org, run.ID, returns(ScanResult{}, errors.New("must not be called")))
		if err != nil || again.Status != model.ScanSucceeded {
			t.Errorf("second Execute: %+v, %v", again, err)
		}
		if err := runs.Abandon(ctx, org, run.ID, "late"); err != nil {
			t.Errorf("abandon a finished run: %v", err)
		}
		if got, _ := st.ScanRun(ctx, org, run.ID); got.Status != model.ScanSucceeded {
			t.Errorf("abandon changed a finished run to %s", got.Status)
		}
	})

	t.Run("host errors make the run partial and are capped", func(t *testing.T) {
		runs, _, run := setup(t)
		done, err := runs.Execute(ctx, org, run.ID, returns(withErrors, nil))
		if err != nil || done.Status != model.ScanPartial {
			t.Fatalf("run %+v, %v", done, err)
		}
		c := counts(t, done)
		if c.Errors != 3 || len(c.ErrorMessages) != 2 ||
			c.ErrorMessages[0] != (RunError{Source: "external.tls", Host: "a.example.com", Port: 443, Message: "connection refused"}) {
			t.Errorf("counts %+v", c)
		}
	})

	t.Run("a scan of part of the source is partial", func(t *testing.T) {
		runs, _, run := setup(t)
		limited := seen
		limited.Limited = true
		if done, err := runs.Execute(ctx, org, run.ID, returns(limited, nil)); err != nil || done.Status != model.ScanPartial {
			t.Fatalf("run %+v, %v", done, err)
		}
	})

	t.Run("a scan that cannot run fails the run", func(t *testing.T) {
		for name, tc := range map[string]struct {
			res  ScanResult
			err  error
			want string
		}{
			"refused":          {ScanResult{}, collector.ErrOwnershipNotProven, "ownership of the target is not proven"},
			"nothing answered": {ScanResult{Errors: withErrors.Errors}, nil, "no endpoint could be scanned"},
		} {
			t.Run(name, func(t *testing.T) {
				runs, st, run := setup(t)
				_, err := runs.Execute(ctx, org, run.ID, returns(tc.res, tc.err))
				if !errors.Is(err, ErrScanFailed) || !strings.Contains(err.Error(), tc.want) {
					t.Fatalf("got %v", err)
				}
				got, _ := st.ScanRun(ctx, org, run.ID)
				if got.Status != model.ScanFailed || !strings.Contains(got.Error, tc.want) || counts(t, got).Errors != len(tc.res.Errors) {
					t.Errorf("run %+v", got)
				}
			})
		}
	})

	t.Run("an interrupted scan stays running and is picked up again", func(t *testing.T) {
		runs, st, run := setup(t)
		stopped, cancel := context.WithCancel(ctx)
		_, err := runs.Execute(stopped, org, run.ID, func(ctx context.Context, _ model.Source, _ ScanOverrides) (ScanResult, error) {
			cancel() // the worker is killed mid-scan
			return ScanResult{}, ctx.Err()
		})
		if err == nil || errors.Is(err, ErrScanFailed) || !errors.Is(err, context.Canceled) {
			t.Fatalf("got %v", err)
		}
		first, _ := st.ScanRun(ctx, org, run.ID)
		if first.Status != model.ScanRunning {
			t.Fatalf("after the interruption the run is %s", first.Status)
		}
		done, err := runs.Execute(ctx, org, run.ID, returns(seen, nil))
		if err != nil || done.Status != model.ScanSucceeded || !done.StartedAt.Equal(*first.StartedAt) {
			t.Errorf("second attempt: %+v, %v", done, err)
		}
	})

	t.Run("a store failure leaves the run for another attempt, or to be abandoned", func(t *testing.T) {
		runs, st, run := setup(t)
		st.broken = true
		_, err := runs.Execute(ctx, org, run.ID, returns(seen, nil))
		if err == nil || errors.Is(err, ErrScanFailed) || !strings.Contains(err.Error(), "disk full") {
			t.Fatalf("got %v", err)
		}
		if got, _ := st.ScanRun(ctx, org, run.ID); got.Status != model.ScanRunning {
			t.Fatalf("run is %s", got.Status)
		}
		if err := runs.Abandon(ctx, org, run.ID, "gave up after 3 attempts"); err != nil {
			t.Fatal(err)
		}
		if got, _ := st.ScanRun(ctx, org, run.ID); got.Status != model.ScanFailed || got.Error != "gave up after 3 attempts" {
			t.Errorf("abandoned run: %+v", got)
		}
	})

	t.Run("a queued run can be abandoned", func(t *testing.T) {
		runs, st, run := setup(t)
		if err := runs.Abandon(ctx, org, run.ID, "the scan could not be queued"); err != nil {
			t.Fatal(err)
		}
		if got, _ := st.ScanRun(ctx, org, run.ID); got.Status != model.ScanFailed {
			t.Errorf("run is %s", got.Status)
		}
	})

	t.Run("unknown runs and sources", func(t *testing.T) {
		runs, _, run := setup(t)
		if _, err := runs.Execute(ctx, org, uuid.New(), returns(seen, nil)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("unknown run: %v", err)
		}
		if _, err := runs.Execute(ctx, uuid.New(), run.ID, returns(seen, nil)); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("another organization's run: %v", err)
		}
		if err := runs.Abandon(ctx, org, uuid.New(), "x"); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("abandon an unknown run: %v", err)
		}
		if _, err := runs.Create(ctx, org, uuid.New()); !errors.Is(err, store.ErrNotFound) {
			t.Errorf("run of an unknown source: %v", err)
		}
		if _, err := runs.EnsureSource(ctx, org, "", "example.com"); !errors.Is(err, store.ErrInvalid) {
			t.Errorf("source without a kind: %v", err)
		}
	})
}

// A scan is scored with the secrecy lifetimes the organization set.
func TestScanRunsPassOverrides(t *testing.T) {
	ctx := context.Background()
	org, other := uuid.New(), uuid.New()
	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	st := memory.New()
	runs := NewScanRuns(st, slog.New(slog.NewTextHandler(io.Discard, nil)),
		RunsConfig{RegistryVersion: 1, RulesVersion: 1, MaxStoredErrors: 1}, func() time.Time { return now })
	sourceYears, assetYears := 15, 30
	src, err := st.CreateSource(ctx, org, model.Source{Kind: "domain", Ref: "example.com", DefaultSecrecyYears: &sourceYears}, now)
	if err != nil {
		t.Fatal(err)
	}
	endpoint := model.Asset{Type: model.AssetEndpoint, Natural: "shop.example.com:443", Name: "shop", Exposure: model.ExposureInternet}
	for _, o := range []uuid.UUID{org, other} {
		a, err := st.UpsertAsset(ctx, o, endpoint, now)
		if err != nil {
			t.Fatal(err)
		}
		years := assetYears
		if o == other {
			years = 99
		}
		if _, err := st.SetAssetAttributes(ctx, o, a.ID, store.AssetAttributes{SetSecrecy: true, SecrecyYears: &years}); err != nil {
			t.Fatal(err)
		}
	}
	run, err := runs.Create(ctx, org, src.ID)
	if err != nil {
		t.Fatal(err)
	}
	var got ScanOverrides
	if _, err := runs.Execute(ctx, org, run.ID, func(_ context.Context, _ model.Source, ov ScanOverrides) (ScanResult, error) {
		got = ov
		return ScanResult{probed: 1}, nil
	}); err != nil {
		t.Fatal(err)
	}
	if got.DefaultSecrecyYears == nil || *got.DefaultSecrecyYears != 15 {
		t.Errorf("source default: %v", got.DefaultSecrecyYears)
	}
	if y := got.AssetSecrecy(model.AssetEndpoint, "shop.example.com:443"); y == nil || *y != 30 {
		t.Errorf("asset secrecy: %v", y)
	}
	if y := got.AssetSecrecy(model.AssetEndpoint, "vpn.example.com:443"); y != nil {
		t.Errorf("an asset nobody set: %v", *y)
	}
	if y := got.AssetSecrecy(model.AssetCertificate, "shop.example.com:443"); y != nil {
		t.Errorf("another type with the same key: %v", *y)
	}
}
