package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/core/pipeline"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
)

// ErrScanFailed wraps the reason a scan run ended as failed. The run is
// finished: trying again needs a new run.
var ErrScanFailed = errors.New("scan failed")

// RunStore is the persistence a scan run needs.
type RunStore interface {
	pipeline.Store
	CreateSource(ctx context.Context, orgID uuid.UUID, s model.Source, at time.Time) (model.Source, error)
	Source(ctx context.Context, orgID, id uuid.UUID) (model.Source, error)
	Sources(ctx context.Context, orgID uuid.UUID) ([]model.Source, error)
	CreateScanRun(ctx context.Context, orgID, sourceID uuid.UUID, registryVersion, rulesVersion int, at time.Time) (model.ScanRun, error)
	StartScanRun(ctx context.Context, orgID, runID uuid.UUID, at time.Time) (model.ScanRun, error)
	FinishScanRun(ctx context.Context, orgID, runID uuid.UUID, f store.FinishScan) (model.ScanRun, error)
	ScanRun(ctx context.Context, orgID, id uuid.UUID) (model.ScanRun, error)
	ScanRuns(ctx context.Context, orgID, sourceID uuid.UUID) ([]model.ScanRun, error)
	Assets(ctx context.Context, orgID uuid.UUID, t model.AssetType) ([]model.Asset, error)
}

// RunsConfig is what a recorded run needs beyond the store.
type RunsConfig struct {
	RegistryVersion int // of algorithms.yaml
	RulesVersion    int // of rules.yaml
	MaxStoredErrors int // CRYPTOMAP_SCAN_MAX_STORED_ERRORS
}

// ScanRuns records scans as scan runs: queued, running, then succeeded,
// partial (some hosts failed, or only part of the source was scanned) or failed.
type ScanRuns struct {
	store RunStore
	log   *slog.Logger
	cfg   RunsConfig
	now   func() time.Time
	snap  Snapshotter
}

// Snapshotter stores the readiness scores as they are after a scan run.
// *Readiness implements it.
type Snapshotter interface {
	Snapshot(ctx context.Context, orgID, scanRunID uuid.UUID) error
}

// WithReadiness makes every run that completes (succeeded or partial) store
// the readiness scores, which is what the trend reads. A failed run stores
// none: it changed nothing.
func (r *ScanRuns) WithReadiness(s Snapshotter) *ScanRuns {
	r.snap = s
	return r
}

// NewScanRuns returns the use case.
func NewScanRuns(st RunStore, log *slog.Logger, cfg RunsConfig, now func() time.Time) *ScanRuns {
	return &ScanRuns{store: st, log: log, cfg: cfg, now: now}
}

// EnsureSource returns the organization's source (kind, ref), creating it
// when it is new. A source created here is not verified.
func (r *ScanRuns) EnsureSource(ctx context.Context, orgID uuid.UUID, kind, ref string) (model.Source, error) {
	find := func() (model.Source, bool, error) {
		all, err := r.store.Sources(ctx, orgID)
		if err != nil {
			return model.Source{}, false, fmt.Errorf("list sources: %w", err)
		}
		for _, s := range all {
			if s.Kind == kind && s.Ref == ref {
				return s, true, nil
			}
		}
		return model.Source{}, false, nil
	}
	if s, ok, err := find(); err != nil || ok {
		return s, err
	}
	// The token lets the source be verified later from the dashboard or API.
	token, err := newVerifyToken()
	if err != nil {
		return model.Source{}, err
	}
	s, err := r.store.CreateSource(ctx, orgID, model.Source{Kind: kind, Ref: ref, DisplayName: ref, VerifyToken: token}, r.now())
	if errors.Is(err, store.ErrConflict) { // created meanwhile by someone else
		if s, ok, err := find(); err != nil || ok {
			return s, err
		}
	}
	if err != nil {
		return model.Source{}, fmt.Errorf("create source %s %s: %w", kind, ref, err)
	}
	return s, nil
}

// Create queues a run of the source.
func (r *ScanRuns) Create(ctx context.Context, orgID, sourceID uuid.UUID) (model.ScanRun, error) {
	run, err := r.store.CreateScanRun(ctx, orgID, sourceID, r.cfg.RegistryVersion, r.cfg.RulesVersion, r.now())
	if err != nil {
		return model.ScanRun{}, fmt.Errorf("queue scan of source %s: %w", sourceID, err)
	}
	return run, nil
}

// ScanFunc scans a source. An error means the source as a whole could not
// be scanned; hosts that failed are listed in the result.
// The overrides are what the organization set on the source and its assets.
type ScanFunc func(ctx context.Context, src model.Source, ov ScanOverrides) (ScanResult, error)

// Execute runs a queued run to its end: it scans, stores the results and
// finishes the run. It can be called again for the same run, which is how a
// run whose worker died is picked up: a run still running is scanned again
// (stores supporting WithTx roll back partial writes and raw observations on
// failure, and all inventory writes are upserts), and a finished one is
// returned as it is, after its readiness scores are stored again.
//
// The error wraps ErrScanFailed when the scan could not run and the run was
// finished as failed. Any other error (a cancelled context, a store failure)
// leaves the run running, to be tried again or given up with Abandon; only
// a failure to store the readiness scores comes after the run is finished,
// and trying again stores them.
func (r *ScanRuns) Execute(ctx context.Context, orgID, runID uuid.UUID, scan ScanFunc) (model.ScanRun, error) {
	run, err := r.store.ScanRun(ctx, orgID, runID)
	if err != nil {
		return model.ScanRun{}, fmt.Errorf("scan run %s: %w", runID, err)
	}
	switch {
	case run.Status.Finished():
		// A run that finished but whose scores could not be stored comes
		// back here; storing them again replaces the run's snapshot.
		if run.Status != model.ScanFailed {
			if err := r.snapshot(ctx, run); err != nil {
				return run, err
			}
		}
		return run, nil
	case run.Status == model.ScanQueued:
		if run, err = r.store.StartScanRun(ctx, orgID, runID, r.now()); err != nil {
			return model.ScanRun{}, fmt.Errorf("start scan run %s: %w", runID, err)
		}
	default:
		r.log.InfoContext(ctx, "scan run picked up again", "scan_run", runID)
	}
	src, err := r.store.Source(ctx, orgID, run.SourceID)
	if err != nil {
		return run, fmt.Errorf("scan run %s: %w", runID, err)
	}

	ov, err := r.overrides(ctx, src)
	if err != nil {
		return run, fmt.Errorf("scan run %s: %w", runID, err)
	}
	res, err := scan(ctx, src, ov)
	if err == nil {
		err = res.Checked()
	}
	if err != nil {
		if ctx.Err() != nil { // stopped, not failed: leave it for the next attempt
			return run, fmt.Errorf("scan run %s interrupted: %w", runID, err)
		}
		return r.fail(ctx, run, res, err)
	}

	// A re-scan keeps the run's first start as the time things were seen,
	// so runs stay ordered by when they started.
	seenAt := r.now()
	if run.StartedAt != nil {
		seenAt = *run.StartedAt
	}
	p := pipeline.Run{OrgID: orgID, ScanRunID: run.ID, SourceID: src.ID, SeenAt: seenAt}
	status := model.ScanSucceeded
	if len(res.Errors) > 0 || res.Limited {
		status = model.ScanPartial
	}
	fin := store.FinishScan{Status: status, Counts: r.counts(res)}
	var done model.ScanRun
	persistAndFinish := func(st RunStore) error {
		if err := pipeline.Persist(ctx, st, p, res.Observations, res.Inventory); err != nil {
			return fmt.Errorf("scan run %s: %w", runID, err)
		}
		var err error
		done, err = finishOn(ctx, st, r.log, run, fin, r.now)
		return err
	}
	if pe, ok := r.store.(partitionEnsurer); ok && len(res.Observations) > 0 {
		times := make([]time.Time, len(res.Observations))
		for i, o := range res.Observations {
			times[i] = o.ObservedAt
		}
		if err := pe.EnsureObservationPartitions(ctx, times); err != nil {
			return run, fmt.Errorf("scan run %s: %w", runID, err)
		}
	}
	if tx, ok := r.store.(txStore); ok {
		err = tx.WithTx(ctx, func(st store.Store) error { return persistAndFinish(st) })
	} else {
		err = persistAndFinish(r.store)
	}
	if err != nil {
		return done, err
	}
	// After the run is finished, because finishing is what resolves the
	// findings the run no longer saw, and the scores must show that.
	return done, r.snapshot(ctx, done)
}

func (r *ScanRuns) snapshot(ctx context.Context, run model.ScanRun) error {
	if r.snap == nil {
		return nil
	}
	if err := r.snap.Snapshot(ctx, run.OrgID, run.ID); err != nil {
		return fmt.Errorf("scan run %s: %w", run.ID, err)
	}
	return nil
}

// overrides loads the secrecy lifetimes set on the source and on its
// organization's assets, so a re-scan scores with them.
func (r *ScanRuns) overrides(ctx context.Context, src model.Source) (ScanOverrides, error) {
	assets, err := r.store.Assets(ctx, src.OrgID, "")
	if err != nil {
		return ScanOverrides{}, fmt.Errorf("list assets: %w", err)
	}
	type key struct {
		t       model.AssetType
		natural string
	}
	set := map[key]*int{}
	for _, a := range assets {
		if a.SecrecyYears != nil {
			set[key{a.Type, a.Natural}] = a.SecrecyYears
		}
	}
	return ScanOverrides{
		DefaultSecrecyYears: src.DefaultSecrecyYears,
		AssetSecrecy:        func(t model.AssetType, natural string) *int { return set[key{t, natural}] },
	}, nil
}

// Abandon finishes a run that will not be tried again as failed. A run that
// is already finished is left alone.
func (r *ScanRuns) Abandon(ctx context.Context, orgID, runID uuid.UUID, reason string) error {
	run, err := r.store.ScanRun(ctx, orgID, runID)
	if err != nil {
		return fmt.Errorf("scan run %s: %w", runID, err)
	}
	if run.Status.Finished() {
		return nil
	}
	if run.Status == model.ScanQueued {
		if run, err = r.store.StartScanRun(ctx, orgID, runID, r.now()); err != nil {
			return fmt.Errorf("start scan run %s: %w", runID, err)
		}
	}
	_, err = r.finish(ctx, run, store.FinishScan{Status: model.ScanFailed, Error: reason})
	return err
}

func (r *ScanRuns) fail(ctx context.Context, run model.ScanRun, res ScanResult, cause error) (model.ScanRun, error) {
	run, err := r.finish(ctx, run, store.FinishScan{Status: model.ScanFailed, Counts: r.counts(res), Error: cause.Error()})
	if err != nil {
		return run, errors.Join(cause, err)
	}
	return run, fmt.Errorf("%w: %w", ErrScanFailed, cause)
}

// txStore is an optional Store capability that runs a scan's Persist and
// FinishScanRun atomically inside one database transaction.
type txStore interface {
	WithTx(ctx context.Context, fn func(store.Store) error) error
}

type partitionEnsurer interface {
	EnsureObservationPartitions(ctx context.Context, times []time.Time) error
}

func (r *ScanRuns) finish(ctx context.Context, run model.ScanRun, f store.FinishScan) (model.ScanRun, error) {
	return finishOn(ctx, r.store, r.log, run, f, r.now)
}

func finishOn(ctx context.Context, st RunStore, log *slog.Logger, run model.ScanRun, f store.FinishScan, now func() time.Time) (model.ScanRun, error) {
	f.At = now()
	done, err := st.FinishScanRun(ctx, run.OrgID, run.ID, f)
	if err != nil {
		return run, fmt.Errorf("finish scan run %s as %s: %w", run.ID, f.Status, err)
	}
	log.InfoContext(ctx, "scan run finished", "scan_run", run.ID, "source", run.SourceID, "status", string(f.Status), "error", f.Error)
	return done, nil
}

// RunCounts is the JSON stored in a scan run's counts.
type RunCounts struct {
	Observations int `json:"observations"`
	Assets       int `json:"assets"`
	CryptoUses   int `json:"crypto_uses"`
	Findings     int `json:"findings"`
	// Errors counts every collector error; ErrorMessages holds the first few.
	Errors        int        `json:"errors"`
	ErrorMessages []RunError `json:"error_messages,omitempty"`
}

// RunError is one collector error kept with a scan run.
type RunError struct {
	Source  string `json:"source"`
	Host    string `json:"host,omitempty"`
	Port    int    `json:"port,omitempty"`
	Message string `json:"message"`
}

func (r *ScanRuns) counts(res ScanResult) json.RawMessage {
	c := RunCounts{
		Observations: len(res.Observations), Assets: len(res.Inventory.Assets), CryptoUses: len(res.Inventory.Uses),
		Findings: len(res.Inventory.Findings), Errors: len(res.Errors),
	}
	for _, e := range res.Errors[:min(len(res.Errors), r.cfg.MaxStoredErrors)] {
		c.ErrorMessages = append(c.ErrorMessages, RunError{Source: e.Source, Host: e.Subject.Host, Port: e.Subject.Port, Message: e.Message})
	}
	b, err := json.Marshal(c)
	if err != nil { // cannot happen: the struct holds only strings and ints
		return nil
	}
	return b
}
