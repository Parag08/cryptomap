package external

import (
	"context"
	"errors"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/model"
)

// Runner probes endpoints with the scan's limits: at most
// CRYPTOMAP_SCAN_CONCURRENCY at once and CRYPTOMAP_SCAN_RATE_PER_HOST
// connections per second to one host.
type Runner struct {
	Timeout     time.Duration // per connection
	concurrency int
	perHost     rate.Limit

	mu       sync.Mutex
	limiters map[string]*rate.Limiter
}

// NewRunner reads the limits from the scan configuration.
func NewRunner(cfg config.Scan) (*Runner, error) {
	if cfg.Timeout <= 0 || cfg.Concurrency < 1 || cfg.RatePerHost <= 0 {
		return nil, errors.New("CRYPTOMAP_SCAN_TIMEOUT, CRYPTOMAP_SCAN_CONCURRENCY and CRYPTOMAP_SCAN_RATE_PER_HOST must be positive")
	}
	return &Runner{
		Timeout: time.Duration(cfg.Timeout), concurrency: cfg.Concurrency, perHost: rate.Limit(cfg.RatePerHost),
		limiters: map[string]*rate.Limiter{},
	}, nil
}

// Wait blocks until the host's rate limit allows one more connection.
func (r *Runner) Wait(ctx context.Context, host string) error {
	r.mu.Lock()
	l, ok := r.limiters[host]
	if !ok {
		l = rate.NewLimiter(r.perHost, 1)
		r.limiters[host] = l
	}
	r.mu.Unlock()
	return l.Wait(ctx)
}

// Each calls probe for every endpoint and hands what it returns to emit, one
// endpoint at a time. It returns the context's error when cancelled.
func (r *Runner) Each(ctx context.Context, endpoints []Endpoint, emit collector.Emitter,
	probe func(context.Context, Endpoint) ([]model.Observation, []model.ScanError),
) error {
	var (
		wg     sync.WaitGroup
		emitMu sync.Mutex
		slots  = make(chan struct{}, r.concurrency)
	)
	for _, e := range endpoints {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Go(func() {
			defer func() { <-slots }()
			observations, scanErrors := probe(ctx, e)
			emitMu.Lock()
			defer emitMu.Unlock()
			for _, o := range observations {
				emit.Observation(o)
			}
			for _, se := range scanErrors {
				emit.Error(se)
			}
		})
	}
	wg.Wait()
	return ctx.Err()
}
