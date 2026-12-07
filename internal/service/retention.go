package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

// RetentionStore is the persistence the housekeeping job needs.
type RetentionStore interface {
	PruneObservations(ctx context.Context, before time.Time) (int, error)
	ExpireAcceptances(ctx context.Context, now time.Time) (int, error)
}

// Retention is the housekeeping job: it drops raw observations past the
// retention window and reopens findings whose acceptance has ended. Evidence
// is kept, so a finding stays explainable after its observations are gone.
type Retention struct {
	store RetentionStore
	days  int // CRYPTOMAP_OBSERVATION_RETENTION_DAYS
	log   *slog.Logger
	now   func() time.Time
}

// NewRetention returns the job. retentionDays must be at least 1.
func NewRetention(store RetentionStore, retentionDays int, log *slog.Logger) (*Retention, error) {
	if retentionDays < 1 {
		return nil, fmt.Errorf("observation retention must be at least 1 day, got %d", retentionDays)
	}
	return &Retention{store: store, days: retentionDays, log: log, now: time.Now}, nil
}

// Run does one pass. Observations are dropped a calendar month at a time, so
// one may outlive the window by up to a month. Both steps are attempted even
// if the first fails.
func (r *Retention) Run(ctx context.Context) error {
	now := r.now().UTC()
	cutoff := now.AddDate(0, 0, -r.days)
	months, pruneErr := r.store.PruneObservations(ctx, cutoff)
	if pruneErr != nil {
		pruneErr = fmt.Errorf("prune observations before %s: %w", cutoff.Format(time.RFC3339), pruneErr)
	}
	expired, expireErr := r.store.ExpireAcceptances(ctx, now)
	if expireErr != nil {
		expireErr = fmt.Errorf("expire acceptances: %w", expireErr)
	}
	r.log.InfoContext(ctx, "retention pass",
		slog.Time("cutoff", cutoff), slog.Int("months_dropped", months), slog.Int("acceptances_expired", expired))
	return errors.Join(pruneErr, expireErr)
}
