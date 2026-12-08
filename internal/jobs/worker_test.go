package jobs

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/riverqueue/river"
	"github.com/riverqueue/river/rivertype"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/store"
)

type fakeRuns struct {
	src       model.Source
	err       error // returned by Execute instead of scanning
	abandoned string
}

func (f *fakeRuns) Create(context.Context, uuid.UUID, uuid.UUID) (model.ScanRun, error) {
	return model.ScanRun{}, nil
}

func (f *fakeRuns) Execute(ctx context.Context, _, _ uuid.UUID, scan service.ScanFunc) (model.ScanRun, error) {
	if f.err != nil {
		return model.ScanRun{}, f.err
	}
	_, err := scan(ctx, f.src, service.ScanOverrides{})
	return model.ScanRun{}, err
}

func (f *fakeRuns) Abandon(_ context.Context, _, _ uuid.UUID, reason string) error {
	f.abandoned = reason
	return nil
}

type fakeScanner struct{ got collector.Target }

func (f *fakeScanner) RunWith(_ context.Context, t collector.Target, _ service.ScanOverrides) (service.ScanResult, error) {
	f.got = t
	return service.ScanResult{}, nil
}

func TestScanDomainWorker(t *testing.T) {
	now := time.Now()
	domain := model.Source{ID: uuid.New(), Kind: "domain", Ref: "example.com"}
	verified := domain
	verified.VerifiedAt = &now
	job := func(attempt int) *river.Job[ScanDomainArgs] {
		return &river.Job[ScanDomainArgs]{JobRow: &rivertype.JobRow{Attempt: attempt, MaxAttempts: 3}}
	}
	var cancelled *river.JobCancelError

	byFile := verified
	byFile.VerifiedBy = model.VerifiedByFile
	verified.VerifiedBy = model.VerifiedByDNS
	tests := []struct {
		name      string
		runs      *fakeRuns
		attempt   int
		wantErr   bool
		cancelled bool // not retried
		abandoned bool
		proven    bool
		single    bool // no subdomain discovery
	}{
		{name: "verified source is scanned with proof", runs: &fakeRuns{src: verified}, attempt: 1, proven: true},
		{name: "a source proved by file is scanned without discovery", runs: &fakeRuns{src: byFile}, attempt: 1, proven: true, single: true},
		{name: "unverified source is scanned without proof", runs: &fakeRuns{src: domain}, attempt: 1},
		{name: "a failed scan is not retried", runs: &fakeRuns{err: service.ErrScanFailed}, attempt: 1, wantErr: true, cancelled: true},
		{name: "a missing run is not retried", runs: &fakeRuns{err: store.ErrNotFound}, attempt: 1, wantErr: true, cancelled: true},
		{name: "an interruption is retried", runs: &fakeRuns{err: context.Canceled}, attempt: 2, wantErr: true},
		{name: "the last attempt abandons the run", runs: &fakeRuns{err: context.Canceled}, attempt: 3, wantErr: true, abandoned: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			sc := &fakeScanner{}
			w := &scanDomainWorker{runs: tt.runs, scanner: sc, ports: "443", timeout: time.Minute}
			err := w.Work(context.Background(), job(tt.attempt))
			if (err != nil) != tt.wantErr || errors.As(err, &cancelled) != tt.cancelled {
				t.Fatalf("got %v", err)
			}
			if (tt.runs.abandoned != "") != tt.abandoned {
				t.Errorf("abandoned: %q", tt.runs.abandoned)
			}
			if tt.runs.err == nil && (sc.got.Ref != "example.com" || sc.got.OwnershipProven != tt.proven ||
				sc.got.Params[collector.ParamPorts] != "443" || sc.got.Params[collector.ParamDiscover] != strconv.FormatBool(!tt.single)) {
				t.Errorf("target %+v", sc.got)
			}
		})
	}

	t.Run("a source of another kind fails", func(t *testing.T) {
		sc := &fakeScanner{}
		w := &scanDomainWorker{runs: &fakeRuns{src: model.Source{Kind: "aws"}}, scanner: sc}
		if err := w.Work(context.Background(), job(1)); err == nil || sc.got.Ref != "" {
			t.Errorf("got %v, scanned %+v", err, sc.got)
		}
	})
	if got := w(time.Minute); got != time.Minute {
		t.Errorf("timeout %s", got)
	}
}

func w(d time.Duration) time.Duration {
	return (&scanDomainWorker{timeout: d}).Timeout(nil)
}
