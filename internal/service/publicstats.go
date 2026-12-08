package service

import (
	"context"
	"fmt"
	"sync"
	"time"
)

// ScanCounter counts the scans that produced a result, in every
// organization together.
type ScanCounter interface {
	CountFinishedScans(ctx context.Context) (int64, error)
}

// PublicStats is what the public homepage shows of this server: one number,
// which names no organization. It is the only use case that reads across
// organizations.
type PublicStats struct {
	store ScanCounter
	ttl   time.Duration
	now   func() time.Time

	mu    sync.Mutex
	scans int64
	at    time.Time
}

// NewPublicStats returns the use case. The count is read from the store at
// most once per ttl, since the page is open to anyone.
func NewPublicStats(st ScanCounter, ttl time.Duration, now func() time.Time) (*PublicStats, error) {
	if ttl <= 0 {
		return nil, fmt.Errorf("public stats: cache time %s must be positive", ttl)
	}
	return &PublicStats{store: st, ttl: ttl, now: now}, nil
}

// ScansDone returns the number of finished scans. When the store fails, the
// last known number is returned with the error, and the store is not asked
// again until ttl has passed.
func (p *PublicStats) ScansDone(ctx context.Context) (int64, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	if !p.at.IsZero() && now.Sub(p.at) < p.ttl {
		return p.scans, nil
	}
	p.at = now
	n, err := p.store.CountFinishedScans(ctx)
	if err != nil {
		return p.scans, fmt.Errorf("count finished scans: %w", err)
	}
	p.scans = n
	return n, nil
}
