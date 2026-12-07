package auth

import (
	"sync"
	"time"
)

// Limiter counts events per key over a sliding window, in memory. It backs the
// login rate limit: a key is an email or an IP address, an event is a failed
// attempt. State is per process, which is enough for the single Phase 1 server.
type Limiter struct {
	limit  int
	window time.Duration
	now    func() time.Time

	mu     sync.Mutex
	events map[string][]time.Time
	swept  time.Time
}

// NewLimiter allows limit events per key in any window.
func NewLimiter(limit int, window time.Duration, now func() time.Time) *Limiter {
	return &Limiter{limit: limit, window: window, now: now, events: map[string][]time.Time{}}
}

// live drops the events of key that have left the window.
func (l *Limiter) live(key string, now time.Time) []time.Time {
	ev := l.events[key]
	i := 0
	for i < len(ev) && now.Sub(ev[i]) >= l.window {
		i++
	}
	ev = ev[i:]
	if len(ev) == 0 {
		delete(l.events, key)
	} else {
		l.events[key] = ev
	}
	return ev
}

// Blocked reports whether key has used up its events.
func (l *Limiter) Blocked(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.live(key, l.now())) >= l.limit
}

// Record counts one event against key.
func (l *Limiter) Record(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	// Keys are chosen by callers we do not trust, so forget idle ones once per
	// window; memory stays bounded by the events of one window.
	if now.Sub(l.swept) >= l.window {
		for k := range l.events {
			l.live(k, now)
		}
		l.swept = now
	}
	if ev := l.live(key, now); len(ev) < l.limit {
		l.events[key] = append(ev, now)
	}
}
