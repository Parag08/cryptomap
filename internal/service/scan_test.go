package service_test

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/core/findings"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/service"
)

type fakeCollector struct {
	name         string
	observations []model.Observation
	errors       []model.ScanError
	err          error
	calls        int
}

func (f *fakeCollector) Name() string { return f.name }

func (f *fakeCollector) Collect(_ context.Context, _ collector.Target, emit collector.Emitter) error {
	f.calls++
	for _, o := range f.observations {
		emit.Observation(o)
	}
	for _, e := range f.errors {
		emit.Error(e)
	}
	return f.err
}

type fakeBuilder struct {
	got  []model.Observation
	opts findings.Options
	errs []error
}

func (b *fakeBuilder) Build(obs []model.Observation, o findings.Options) (inventory.Inventory, []error) {
	b.got, b.opts = obs, o
	return inventory.Inventory{Assets: make([]inventory.Asset, len(obs))}, b.errs
}

func newScan(b service.Builder, collectors ...collector.Collector) *service.Scan {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	return service.NewScan(collectors, b, slog.New(slog.NewTextHandler(io.Discard, nil)),
		service.ScanConfig{CertExpiryWarnDays: 30, DefaultSecrecyYears: 10}, func() time.Time { return now })
}

func owned() collector.Target {
	return collector.Target{Kind: collector.TargetDomain, Ref: "example.com", OwnershipProven: true}
}

func TestScanRunCollectsBuildsAndReportsErrors(t *testing.T) {
	a := &fakeCollector{name: "a", observations: []model.Observation{{Source: "a"}, {Source: "a"}}}
	b := &fakeCollector{
		name: "b", observations: []model.Observation{{Source: "b"}},
		errors: []model.ScanError{{Source: "b", Subject: model.SubjectRef{Host: "down.example.com", Port: 443}, Message: "unreachable"}},
	}
	builder := &fakeBuilder{errs: []error{errors.New("observation 2: bad payload")}}

	res, err := newScan(builder, a, b).Run(context.Background(), owned())
	if err != nil {
		t.Fatal(err)
	}
	if len(builder.got) != 3 || len(res.Observations) != 3 || len(res.Inventory.Assets) != 3 {
		t.Errorf("observations: built from %d, result has %d, want 3", len(builder.got), len(res.Observations))
	}
	if builder.opts.CertExpiryWarnDays != 30 || builder.opts.DefaultSecrecyYears != 10 || builder.opts.Now.IsZero() {
		t.Errorf("options not passed to the core: %+v", builder.opts)
	}
	if got := strings.Join(res.Collectors, ","); got != "a,b" {
		t.Errorf("collectors %q, want a,b", got)
	}
	if len(res.Errors) != 2 || res.Errors[0].Message != "unreachable" ||
		res.Errors[1].Source != service.SourceNormalize || res.Errors[1].Message != "observation 2: bad payload" {
		t.Errorf("errors: %+v", res.Errors)
	}
	if res.StartedAt.IsZero() || res.FinishedAt.IsZero() {
		t.Error("start and finish times are not set")
	}
	if err := res.Checked(); err != nil {
		t.Errorf("a scan with observations is not empty: %v", err)
	}
}

func TestScanRunRefusals(t *testing.T) {
	boom := errors.New("bad target")
	tests := []struct {
		name       string
		target     collector.Target
		collectors []collector.Collector
		want       string
		is         error
	}{
		{
			"ownership not proven",
			collector.Target{Kind: collector.TargetDomain, Ref: "example.com"},
			[]collector.Collector{&fakeCollector{name: "a"}},
			"ownership", collector.ErrOwnershipNotProven,
		},
		{"no collector", owned(), nil, "no collector handles a domain target", nil},
		{"collector fails", owned(), []collector.Collector{&fakeCollector{name: "a", err: boom}}, "a: bad target", boom},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := newScan(&fakeBuilder{}, tt.collectors...).Run(context.Background(), tt.target)
			if err == nil || !strings.Contains(err.Error(), tt.want) || (tt.is != nil && !errors.Is(err, tt.is)) {
				t.Fatalf("got %v, want an error containing %q", err, tt.want)
			}
			for _, c := range tt.collectors {
				if f := c.(*fakeCollector); f.err == nil && f.calls != 0 {
					t.Error("the collector ran although the scan was refused")
				}
			}
		})
	}
}

func TestScanResultChecked(t *testing.T) {
	down := &fakeCollector{name: "a", errors: []model.ScanError{{Message: "unreachable: connection refused"}}}
	res, err := newScan(&fakeBuilder{}, down).Run(context.Background(), owned())
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Checked(); !errors.Is(err, service.ErrNothingScanned) || !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("got %v, want ErrNothingScanned naming the first error", err)
	}
	// Nothing found and nothing failed is a valid, empty result.
	res, err = newScan(&fakeBuilder{}, &fakeCollector{name: "a"}).Run(context.Background(), owned())
	if err != nil || res.Checked() != nil {
		t.Errorf("empty scan: %v, %v", err, res.Checked())
	}
}
