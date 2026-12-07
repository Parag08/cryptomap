package service

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/collector/external/discover"
	"github.com/Parag08/cryptomap/internal/core/findings"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
)

// SourceNormalize is the source of a scan error raised by the core, for an
// observation it could not read.
const SourceNormalize = "core.normalize"

// Builder turns observations into a scored inventory (pipeline.Engine).
type Builder interface {
	Build(observations []model.Observation, o findings.Options) (inventory.Inventory, []error)
}

// ScanConfig is the configuration a scan needs beyond its collectors.
type ScanConfig struct {
	CertExpiryWarnDays  int // CRYPTOMAP_CERT_EXPIRY_WARN_DAYS
	DefaultSecrecyYears int // CRYPTOMAP_RISK_DEFAULT_SECRECY_YEARS
}

// Discoverer finds the hosts of a domain without connecting to them
// (discover.Discoverer).
type Discoverer interface {
	Discover(ctx context.Context, root string) (discover.Result, error)
}

// Scan runs collectors against one target and scores what they find.
type Scan struct {
	collectors []collector.Collector
	discoverer Discoverer // nil when discovery is not available
	builder    Builder
	log        *slog.Logger
	cfg        ScanConfig
	now        func() time.Time
}

// NewScan builds the scan use case.
func NewScan(collectors []collector.Collector, b Builder, log *slog.Logger, cfg ScanConfig, now func() time.Time) *Scan {
	return &Scan{collectors: collectors, builder: b, log: log, cfg: cfg, now: now}
}

// WithDiscovery lets the scan expand a domain target that asks for it
// (collector.ParamDiscover).
func (s *Scan) WithDiscovery(d Discoverer) *Scan {
	s.discoverer = d
	return s
}

// ScanResult is one finished scan.
type ScanResult struct {
	Target       collector.Target
	StartedAt    time.Time
	FinishedAt   time.Time
	Collectors   []string
	Observations []model.Observation
	Inventory    inventory.Inventory
	Errors       []model.ScanError
	// Hosts is what subdomain discovery found, including hosts over the
	// scan cap that were not probed; nil when it did not run.
	Hosts []string
	// Limited is set by a caller that scanned only part of the source (a
	// host list, chosen ports). Such a scan is stored as partial, so findings
	// on what it left out are not resolved.
	Limited bool
	// probed counts the observations made by collectors, as opposed to discovery.
	probed int
}

type recorder struct {
	mu           sync.Mutex
	observations []model.Observation
	errors       []model.ScanError
}

func (r *recorder) Observation(o model.Observation) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observations = append(r.observations, o)
}

func (r *recorder) Error(e model.ScanError) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errors = append(r.errors, e)
}

// Run scans the target. A host that fails is listed in the result's Errors;
// Run itself fails only when the target as a whole could not be scanned:
// ownership not proven, a bad target, or a cancelled context.
func (s *Scan) Run(ctx context.Context, t collector.Target) (ScanResult, error) {
	return s.RunWith(ctx, t, ScanOverrides{})
}

// ScanOverrides is what the organization has set that changes how a scan is
// scored (docs/RISK_MODEL.md §1a).
type ScanOverrides struct {
	// DefaultSecrecyYears is the source's default; nil uses the configured one.
	DefaultSecrecyYears *int
	// AssetSecrecy returns the secrecy lifetime a user set on an asset, or nil.
	AssetSecrecy func(t model.AssetType, natural string) *int
}

// RunWith is Run with the organization's overrides.
func (s *Scan) RunWith(ctx context.Context, t collector.Target, ov ScanOverrides) (ScanResult, error) {
	res := ScanResult{Target: t, StartedAt: s.now()}
	if err := s.collect(ctx, t, &res); err != nil {
		return ScanResult{}, err
	}
	s.build(ctx, &res, ov)
	return res, nil
}

// collect runs the collectors against t and adds what they find to res.
func (s *Scan) collect(ctx context.Context, t collector.Target, res *ScanResult) error {
	if len(s.collectors) == 0 {
		return fmt.Errorf("no collector handles a %s target", t.Kind)
	}
	// Checked here as well as in each collector, so a scan is refused before
	// any collector starts.
	if !t.OwnershipProven {
		return collector.ErrOwnershipNotProven
	}
	var rec recorder
	if t.Kind == collector.TargetDomain && t.Params[collector.ParamDiscover] == "true" {
		if s.discoverer == nil {
			return errors.New("subdomain discovery was asked for but is not set up")
		}
		found, err := s.discoverer.Discover(ctx, t.Ref)
		if err != nil {
			return fmt.Errorf("subdomain discovery: %w", err)
		}
		rec.observations, rec.errors = found.Observations, found.Errors
		res.Hosts = append(res.Hosts, found.Hosts...)
		t = withHosts(t, found.Scan)
		s.log.DebugContext(ctx, "discovery finished", "target", t.Ref, "hosts", len(found.Hosts), "errors", len(found.Errors))
	}
	discovered := len(rec.observations)
	var names []string
	for _, c := range s.collectors {
		names = append(names, c.Name())
		s.log.DebugContext(ctx, "collector started", "collector", c.Name(), "target", t.Ref)
		if err := c.Collect(ctx, t, &rec); err != nil {
			return fmt.Errorf("%s: %w", c.Name(), err)
		}
	}
	for _, n := range names {
		if !slices.Contains(res.Collectors, n) {
			res.Collectors = append(res.Collectors, n)
		}
	}
	res.Observations = append(res.Observations, rec.observations...)
	res.Errors = append(res.Errors, rec.errors...)
	res.probed += len(rec.observations) - discovered
	return nil
}

// build scores the observations of res.
func (s *Scan) build(ctx context.Context, res *ScanResult, ov ScanOverrides) {
	secrecy := s.cfg.DefaultSecrecyYears
	if ov.DefaultSecrecyYears != nil {
		secrecy = *ov.DefaultSecrecyYears
	}
	inv, errs := s.builder.Build(res.Observations, findings.Options{
		Now: s.now(), CertExpiryWarnDays: s.cfg.CertExpiryWarnDays, DefaultSecrecyYears: secrecy, Secrecy: ov.AssetSecrecy,
	})
	for _, err := range errs {
		res.Errors = append(res.Errors, model.ScanError{Source: SourceNormalize, At: s.now(), Message: err.Error()})
	}
	res.Inventory = inv
	res.FinishedAt = s.now()
	s.log.DebugContext(ctx, "scan finished", "target", res.Target.Ref, "observations", len(res.Observations),
		"findings", len(inv.Findings), "errors", len(res.Errors))
}

// TargetAll is the target kind of a report that covers several targets.
const TargetAll collector.TargetKind = "all"

// SourceScan is the source of a scan error raised when one target of a
// combined scan could not be scanned at all.
const SourceScan = "scan"

// Part is one target of a combined scan, with the scan that handles its kind.
type Part struct {
	Scan   *Scan
	Target collector.Target
}

// RunAll scans every part and scores all their observations together, so
// what two sources say about one asset (a certificate served by an endpoint
// and listed by ACM) ends up on one asset. A target that cannot be scanned
// is a scan error and the others still run; RunAll itself fails only on
// a cancelled context or when it is given nothing to scan.
func RunAll(ctx context.Context, parts []Part) (ScanResult, error) {
	if len(parts) == 0 {
		return ScanResult{}, errors.New("nothing to scan")
	}
	first := parts[0].Scan
	refs := make([]string, len(parts))
	for i, p := range parts {
		refs[i] = p.Target.Ref
	}
	res := ScanResult{Target: collector.Target{Kind: TargetAll, Ref: strings.Join(refs, ","), OwnershipProven: true}, StartedAt: first.now()}
	for _, p := range parts {
		if err := p.Scan.collect(ctx, p.Target, &res); err != nil {
			if ctx.Err() != nil {
				return ScanResult{}, ctx.Err()
			}
			first.log.WarnContext(ctx, "target not scanned", "kind", string(p.Target.Kind), "target", p.Target.Ref, "error", err)
			res.Errors = append(res.Errors, model.ScanError{
				Source: SourceScan, At: first.now(),
				Message: fmt.Sprintf("%s %s was not scanned: %v", p.Target.Kind, p.Target.Ref, err),
			})
		}
	}
	first.build(ctx, &res, ScanOverrides{})
	return res, nil
}

// withHosts returns t with hosts added to those it already lists. The caller's
// Params map is left alone.
func withHosts(t collector.Target, hosts []string) collector.Target {
	var all []string
	seen := map[string]bool{}
	for _, h := range append(strings.Split(t.Params[collector.ParamHosts], ","), hosts...) {
		if h = strings.TrimSpace(h); h != "" && !seen[h] {
			seen[h] = true
			all = append(all, h)
		}
	}
	params := maps.Clone(t.Params)
	params[collector.ParamHosts] = strings.Join(all, ",")
	t.Params = params
	return t
}

// ErrNothingScanned is returned by Checked when a scan saw nothing at all.
var ErrNothingScanned = errors.New("no endpoint could be scanned")

// Checked returns ErrNothingScanned for a scan that produced errors and no
// observation: every host was down or spoke no protocol a collector knows.
func (r ScanResult) Checked() error {
	if r.probed == 0 && len(r.Errors) > 0 {
		return fmt.Errorf("%w: %d error(s), the first: %s", ErrNothingScanned, len(r.Errors), r.Errors[0].Message)
	}
	return nil
}
