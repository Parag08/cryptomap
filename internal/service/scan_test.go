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
	"github.com/Parag08/cryptomap/internal/collector/external/discover"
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
	years := 3
	if _, err := newScan(builder, a).RunWith(context.Background(), owned(), service.ScanOverrides{
		DefaultSecrecyYears: &years, AssetSecrecy: func(model.AssetType, string) *int { return &years },
	}); err != nil {
		t.Fatal(err)
	}
	if builder.opts.DefaultSecrecyYears != 3 || builder.opts.Secrecy == nil || *builder.opts.Secrecy(model.AssetEndpoint, "x") != 3 {
		t.Errorf("overrides not passed to the core: %+v", builder.opts)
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

type fakeDiscoverer struct {
	hosts []string
	scan  []string // nil: all of hosts
	obs   []model.Observation
	errs  []model.ScanError
	err   error
	root  string
}

func (f *fakeDiscoverer) Discover(_ context.Context, root string) (discover.Result, error) {
	f.root = root
	scan := f.hosts
	if f.scan != nil {
		scan = f.scan
	}
	return discover.Result{Hosts: f.hosts, Scan: scan, Observations: f.obs, Errors: f.errs}, f.err
}

// targetRecorder is a collector that remembers the target it was given.
type targetRecorder struct {
	fakeCollector
	target collector.Target
}

func (r *targetRecorder) Collect(ctx context.Context, t collector.Target, emit collector.Emitter) error {
	r.target = t
	return r.fakeCollector.Collect(ctx, t, emit)
}

func TestScanDiscovery(t *testing.T) {
	dnsObs := model.Observation{Source: "external.dns", Kind: model.ObsDNSResolution}
	disc := &fakeDiscoverer{
		hosts: []string{"example.com", "shop.example.com"}, obs: []model.Observation{dnsObs},
		errs: []model.ScanError{{Source: "external.ctlog", Message: "slow"}},
	}
	c := &targetRecorder{fakeCollector: fakeCollector{name: "external.tls", observations: []model.Observation{{Source: "external.tls"}}}}
	b := &fakeBuilder{}
	target := owned()
	target.Params = map[string]string{collector.ParamHosts: "10.0.0.1:8443, shop.example.com", collector.ParamDiscover: "true"}

	res, err := newScan(b, c).WithDiscovery(disc).Run(context.Background(), target)
	if err != nil {
		t.Fatal(err)
	}
	// Listed hosts first, discovered ones added, nothing twice.
	if got := c.target.Params[collector.ParamHosts]; got != "10.0.0.1:8443,shop.example.com,example.com" || disc.root != "example.com" {
		t.Errorf("hosts %q for root %q", got, disc.root)
	}
	if target.Params[collector.ParamHosts] != "10.0.0.1:8443, shop.example.com" {
		t.Error("the caller's target was changed")
	}
	if len(res.Hosts) != 2 || len(res.Observations) != 2 || len(b.got) != 2 || len(res.Errors) != 1 || res.Checked() != nil {
		t.Errorf("hosts %v, %d observations, errors %+v, checked %v", res.Hosts, len(res.Observations), res.Errors, res.Checked())
	}

	// Hosts over the cap are reported as found but not handed to the collectors.
	capped := &fakeDiscoverer{hosts: []string{"example.com", "a.example.com", "b.example.com"}, scan: []string{"example.com", "a.example.com"}}
	capTarget := owned()
	capTarget.Params = map[string]string{collector.ParamDiscover: "true"}
	res, err = newScan(&fakeBuilder{}, c).WithDiscovery(capped).Run(context.Background(), capTarget)
	if err != nil || len(res.Hosts) != 3 || c.target.Params[collector.ParamHosts] != "example.com,a.example.com" {
		t.Errorf("found %v, scanned %q, %v", res.Hosts, c.target.Params[collector.ParamHosts], err)
	}

	// DNS answers alone are not a scan: with every probe failing it is empty.
	dead := &fakeCollector{name: "external.tls", errors: []model.ScanError{{Message: "connection refused"}}}
	res, err = newScan(&fakeBuilder{}, dead).WithDiscovery(disc).Run(context.Background(), target)
	if err != nil || !errors.Is(res.Checked(), service.ErrNothingScanned) {
		t.Errorf("got %v, checked %v; want ErrNothingScanned", err, res.Checked())
	}
}

func TestScanDiscoveryRefusals(t *testing.T) {
	target := owned()
	target.Params = map[string]string{collector.ParamDiscover: "true"}
	c := &fakeCollector{name: "external.tls"}

	if _, err := newScan(&fakeBuilder{}, c).Run(context.Background(), target); err == nil || !strings.Contains(err.Error(), "not set up") {
		t.Errorf("no discoverer: got %v", err)
	}
	failing := &fakeDiscoverer{err: context.Canceled}
	if _, err := newScan(&fakeBuilder{}, c).WithDiscovery(failing).Run(context.Background(), target); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled discovery: got %v", err)
	}
	// Not asked for, or not proven: discovery does not run.
	disc := &fakeDiscoverer{}
	if _, err := newScan(&fakeBuilder{}, c).WithDiscovery(disc).Run(context.Background(), owned()); err != nil || disc.root != "" {
		t.Errorf("discovery ran unasked (%v)", err)
	}
	target.OwnershipProven = false
	if _, err := newScan(&fakeBuilder{}, c).WithDiscovery(disc).Run(context.Background(), target); !errors.Is(err, collector.ErrOwnershipNotProven) || disc.root != "" || c.calls != 1 {
		t.Errorf("unproven target: got %v, discovery root %q, %d collector calls", err, disc.root, c.calls)
	}
}

// A combined scan scores the observations of every target together, and a
// target that fails as a whole does not stop the others.
func TestRunAll(t *testing.T) {
	ctx := context.Background()
	obs := func(source string) model.Observation { return model.Observation{Source: source} }
	b := &fakeBuilder{}
	tls := &fakeCollector{name: "external.tls", observations: []model.Observation{obs("external.tls")}}
	acm := &fakeCollector{
		name: "aws.acm", observations: []model.Observation{obs("aws.acm"), obs("aws.acm")},
		errors: []model.ScanError{{Source: "aws.acm", Message: "eu-west-1: throttled"}},
	}
	broken := &fakeCollector{name: "code.semgrep", err: errors.New("semgrep is not installed")}
	parts := []service.Part{
		{Scan: newScan(b, tls), Target: owned()},
		{Scan: newScan(b, tls), Target: collector.Target{Kind: collector.TargetDomain, Ref: "example.org", OwnershipProven: true}},
		{Scan: newScan(b, acm), Target: collector.Target{Kind: collector.TargetAWSAccount, Ref: "123456789012", OwnershipProven: true}},
		{Scan: newScan(b, broken), Target: collector.Target{Kind: collector.TargetRepo, Ref: ".", OwnershipProven: true}},
	}
	res, err := service.RunAll(ctx, parts)
	if err != nil {
		t.Fatal(err)
	}
	if res.Target.Kind != service.TargetAll || res.Target.Ref != "example.com,example.org,123456789012,." {
		t.Errorf("target: %+v", res.Target)
	}
	// One build over everything: that is what lets sources correlate.
	if len(b.got) != 4 || len(res.Observations) != 4 || len(res.Inventory.Assets) != 4 {
		t.Errorf("built from %d observations, result has %d", len(b.got), len(res.Observations))
	}
	if got := strings.Join(res.Collectors, ","); got != "external.tls,aws.acm" {
		t.Errorf("collectors: %s", got)
	}
	if len(res.Errors) != 2 || res.Errors[0].Source != "aws.acm" || res.Errors[1].Source != service.SourceScan ||
		!strings.Contains(res.Errors[1].Message, "repo . was not scanned") || !strings.Contains(res.Errors[1].Message, "semgrep is not installed") {
		t.Errorf("errors: %+v", res.Errors)
	}
	if err := res.Checked(); err != nil {
		t.Errorf("a scan that saw something is not empty: %v", err)
	}

	// Nothing scanned at all is the same failure as for one target.
	res, err = service.RunAll(ctx, []service.Part{{Scan: newScan(b, broken), Target: owned()}})
	if err != nil || !errors.Is(res.Checked(), service.ErrNothingScanned) {
		t.Errorf("all targets failed: %v, checked %v", err, res.Checked())
	}
	// An unproven domain is refused as part of a combined scan too.
	res, err = service.RunAll(ctx, []service.Part{{Scan: newScan(b, tls), Target: collector.Target{Kind: collector.TargetDomain, Ref: "example.com"}}})
	if err != nil || len(res.Observations) != 0 || len(res.Errors) != 1 || !strings.Contains(res.Errors[0].Message, "ownership") {
		t.Errorf("unproven target: %+v, %v", res.Errors, err)
	}
	if _, err := service.RunAll(ctx, nil); err == nil {
		t.Error("no parts: want an error")
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	if _, err := service.RunAll(cancelled, []service.Part{{Scan: newScan(b, broken), Target: owned()}}); !errors.Is(err, context.Canceled) {
		t.Errorf("cancelled: %v", err)
	}
}
