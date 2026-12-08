package service

import (
	"context"
	"errors"
	"testing"
	"time"
)

type stubCounter struct {
	n     int64
	err   error
	calls int
}

func (c *stubCounter) CountFinishedScans(context.Context) (int64, error) {
	c.calls++
	return c.n, c.err
}

func TestPublicStats(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 6, 1, 9, 0, 0, 0, time.UTC)
	c := &stubCounter{n: 7}
	if _, err := NewPublicStats(c, 0, time.Now); err == nil {
		t.Error("a zero cache time was accepted")
	}
	p, err := NewPublicStats(c, time.Minute, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	if n, err := p.ScansDone(ctx); n != 7 || err != nil {
		t.Fatalf("first read: %d, %v", n, err)
	}
	// Within the cache time the store is not asked again.
	c.n, now = 9, now.Add(59*time.Second)
	if n, err := p.ScansDone(ctx); n != 7 || err != nil || c.calls != 1 {
		t.Errorf("cached read: %d, %v, %d calls", n, err, c.calls)
	}
	now = now.Add(time.Second)
	if n, err := p.ScansDone(ctx); n != 9 || err != nil || c.calls != 2 {
		t.Errorf("read after the cache time: %d, %v, %d calls", n, err, c.calls)
	}
	// A failing store: the last number, the error once, and no retry storm.
	c.err, now = errors.New("database down"), now.Add(time.Minute)
	if n, err := p.ScansDone(ctx); n != 9 || err == nil || c.calls != 3 {
		t.Errorf("failed read: %d, %v, %d calls", n, err, c.calls)
	}
	if n, err := p.ScansDone(ctx); n != 9 || err != nil || c.calls != 3 {
		t.Errorf("read after a failure: %d, %v, %d calls", n, err, c.calls)
	}
}
