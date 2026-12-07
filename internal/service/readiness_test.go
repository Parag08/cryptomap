package service

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
	"github.com/Parag08/cryptomap/internal/store/memory"
)

// fakeScoring weighs internet assets 1 and the rest 0.5, and tells the kind
// of a rule by its prefix.
type fakeScoring struct{}

func (fakeScoring) ReadinessWeight(e model.Exposure) float64 {
	if e == model.ExposureInternet {
		return 1
	}
	return 0.5
}

func (fakeScoring) RuleKind(id string) string {
	switch {
	case strings.HasPrefix(id, "pq."):
		return inventory.KindPQ
	case strings.HasPrefix(id, "hygiene."):
		return inventory.KindHygiene
	}
	return "" // a rule the data files no longer have
}

// estate seeds a memory store through the same calls a scan makes.
type estate struct {
	t     *testing.T
	ctx   context.Context
	store *memory.Store
	org   uuid.UUID
	at    time.Time
	svc   *Readiness
}

func newEstate(t *testing.T, cfg ReadinessConfig) *estate {
	t.Helper()
	e := &estate{t: t, ctx: context.Background(), store: memory.New(), org: uuid.New(), at: time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)}
	svc, err := NewReadiness(e.store, fakeScoring{}, cfg, func() time.Time { return e.at })
	if err != nil {
		t.Fatal(err)
	}
	e.svc = svc
	return e
}

func (e *estate) source(domain string) (model.Source, model.ScanRun) {
	e.t.Helper()
	src, err := e.store.CreateSource(e.ctx, e.org, model.Source{Kind: "domain", Ref: domain, DisplayName: domain}, e.at)
	if err != nil {
		e.t.Fatal(err)
	}
	return src, e.run(src)
}

func (e *estate) run(src model.Source) model.ScanRun {
	e.t.Helper()
	run, err := e.store.CreateScanRun(e.ctx, e.org, src.ID, 1, 1, e.at)
	if err != nil {
		e.t.Fatal(err)
	}
	return run
}

// asset stores an asset reported by a run, with one crypto use unless bare.
func (e *estate) asset(run model.ScanRun, typ model.AssetType, name, protocol string, exp model.Exposure, bare bool) model.Asset {
	e.t.Helper()
	labels := map[string]string{}
	if protocol != "" {
		labels[inventory.LabelProtocol] = protocol
	}
	a, err := e.store.UpsertAsset(e.ctx, e.org, model.Asset{Type: typ, Natural: name, Name: name, Exposure: exp, Labels: labels}, e.at)
	if err != nil {
		e.t.Fatal(err)
	}
	if err := e.store.RecordAssetSource(e.ctx, e.org, a.ID, run.SourceID, run.ID); err != nil {
		e.t.Fatal(err)
	}
	if !bare {
		if _, err := e.store.UpsertCryptoUse(e.ctx, e.org, model.CryptoUse{
			AssetID: a.ID, Algorithm: "ecdhe-x25519", Purpose: model.PurposeKeyExchange, Status: model.StatusVulnerable,
			Context: model.ContextNegotiated, Confidence: 1, RegistryVersion: 1,
		}, e.at); err != nil {
			e.t.Fatal(err)
		}
	}
	return a
}

func (e *estate) endpoint(run model.ScanRun, name string) model.Asset {
	return e.asset(run, model.AssetEndpoint, name, inventory.ProtocolTLS, model.ExposureInternet, false)
}

func (e *estate) finding(a model.Asset, rule string, score float64, wave model.Wave) model.Finding {
	e.t.Helper()
	f, err := e.store.UpsertFinding(e.ctx, e.org, model.Finding{
		AssetID: a.ID, RuleID: rule, Severity: model.SeverityHigh, RiskScore: score, Wave: wave, Title: rule, Recommendation: "fix",
	}, e.at)
	if err != nil {
		e.t.Fatal(err)
	}
	return f
}

func (e *estate) summary() Summary {
	e.t.Helper()
	sum, err := e.svc.Summary(e.ctx, e.org)
	if err != nil {
		e.t.Fatal(err)
	}
	return sum
}

func (e *estate) snapshots(scope, ref string) []model.ReadinessSnapshot {
	e.t.Helper()
	got, err := e.store.ReadinessSnapshots(e.ctx, e.org, scope, ref)
	if err != nil {
		e.t.Fatal(err)
	}
	return got
}

func scoreOf(s *Score) string {
	if s == nil {
		return "none"
	}
	return fmt.Sprintf("%.1f/%.1f assets=%d blocked=%d", s.Readiness, s.Achievable, s.Assets, s.Blocked)
}

var sizes = ReadinessConfig{TopFindings: 10, TrendRuns: 10}

// Done-when: no assets is an empty state, not 100.
func TestReadinessWithoutAssetsHasNoScore(t *testing.T) {
	e := newEstate(t, sizes)
	sum := e.summary()
	if sum.Score != nil || sum.Assets != 0 || len(sum.Sources) != 0 || len(sum.Surfaces) != 0 || len(sum.Trend) != 0 {
		t.Fatalf("empty organization: %+v (score %s)", sum, scoreOf(sum.Score))
	}

	// A source that found nothing, and one whose assets use no cryptography,
	// still have no score; neither does the organization.
	src, run := e.source("example.com")
	if sum = e.summary(); sum.Score != nil || len(sum.Sources) != 1 || sum.Sources[0].Score != nil {
		t.Errorf("a source without assets: %s", scoreOf(sum.Score))
	}
	e.asset(run, model.AssetEndpoint, "plain.example.com:80", "", model.ExposureInternet, true)
	if sum = e.summary(); sum.Score != nil || sum.Sources[0].Score != nil || sum.Assets != 1 || len(sum.Surfaces) != 0 {
		t.Errorf("assets without cryptography: %s, %d assets", scoreOf(sum.Score), sum.Assets)
	}
	// Such a run adds no point to the trend.
	if err := e.svc.Snapshot(e.ctx, e.org, run.ID); err != nil {
		t.Fatal(err)
	}
	for _, scope := range [][2]string{{model.ScopeOrg, ""}, {model.ScopeSource, src.ID.String()}, {model.ScopeSurface, SurfaceTLS}} {
		if got := e.snapshots(scope[0], scope[1]); len(got) != 0 {
			t.Errorf("%v: %d snapshots of an estate without a score", scope, len(got))
		}
	}
	if sum = e.summary(); len(sum.Trend) != 0 {
		t.Errorf("trend %v", sum.Trend)
	}
}

// Done-when: only Blocked findings is achievable 100, readiness below 100.
func TestReadinessOnlyBlockedFindings(t *testing.T) {
	e := newEstate(t, sizes)
	_, run := e.source("example.com")
	cert := e.asset(run, model.AssetCertificate, "sha256:aa", "", model.ExposureInternet, false)
	e.finding(cert, "pq.cert.classical-signature", 40, model.WaveBlocked)
	e.endpoint(run, "www.example.com:443") // nothing to fix

	sum := e.summary()
	if got := scoreOf(sum.Score); got != "80.0/100.0 assets=2 blocked=1" {
		t.Errorf("score %s", got)
	}
	// The blocked finding is still a priority to track.
	if len(sum.Priorities) != 1 || sum.OpenFindings != 1 || len(sum.QuickWins) != 0 {
		t.Errorf("priorities %d, open %d, quick wins %d", len(sum.Priorities), sum.OpenFindings, len(sum.QuickWins))
	}
}

func TestReadinessScoreEdgeCases(t *testing.T) {
	tests := []struct {
		name  string
		build func(e *estate, run model.ScanRun)
		want  string
	}{
		{"nothing to fix is 100", func(e *estate, run model.ScanRun) {
			e.endpoint(run, "a.example.com:443")
		}, "100.0/100.0 assets=1 blocked=0"},
		{"the worst finding of an asset counts, once", func(e *estate, run model.ScanRun) {
			a := e.endpoint(run, "a.example.com:443")
			e.finding(a, "pq.kex.classical-only", 60, model.WaveNow)
			e.finding(a, "pq.kex.other", 30, model.WaveNext)
		}, "40.0/40.0 assets=1 blocked=0"},
		{"a blocked finding hides behind no fixable one", func(e *estate, run model.ScanRun) {
			a := e.endpoint(run, "a.example.com:443")
			e.finding(a, "pq.cert.classical-signature", 80, model.WaveBlocked)
			e.finding(a, "pq.kex.classical-only", 50, model.WaveNow)
		}, "20.0/50.0 assets=1 blocked=1"},
		{"hygiene findings do not count", func(e *estate, run model.ScanRun) {
			e.finding(e.endpoint(run, "a.example.com:443"), "hygiene.tls.legacy-version", 85, model.WaveNow)
		}, "100.0/100.0 assets=1 blocked=0"},
		{"a finding of a rule that no longer exists does not count", func(e *estate, run model.ScanRun) {
			e.finding(e.endpoint(run, "a.example.com:443"), "retired.rule", 85, model.WaveNow)
		}, "100.0/100.0 assets=1 blocked=0"},
		{"an accepted finding still counts", func(e *estate, run model.ScanRun) {
			f := e.finding(e.endpoint(run, "a.example.com:443"), "pq.kex.classical-only", 70, model.WaveNow)
			if _, err := e.store.AcceptFinding(e.ctx, e.org, f.ID, store.Acceptance{Note: "later", ExpiresAt: e.at.Add(time.Hour), At: e.at}); err != nil {
				e.t.Fatal(err)
			}
		}, "30.0/30.0 assets=1 blocked=0"},
		{"an asset without cryptography is left out", func(e *estate, run model.ScanRun) {
			e.finding(e.endpoint(run, "a.example.com:443"), "pq.kex.classical-only", 50, model.WaveNow)
			e.asset(run, model.AssetEndpoint, "plain.example.com:80", "", model.ExposureInternet, true)
		}, "50.0/50.0 assets=1 blocked=0"},
		{"exposure weighs an asset", func(e *estate, run model.ScanRun) {
			e.finding(e.endpoint(run, "a.example.com:443"), "pq.kex.classical-only", 90, model.WaveNow)
			e.asset(run, model.AssetEndpoint, "b.internal:443", inventory.ProtocolTLS, model.ExposureInternal, false)
		}, "40.0/40.0 assets=2 blocked=0"}, // 100 × (1 − 90×1 / (100×1 + 100×0.5))
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEstate(t, sizes)
			_, run := e.source("example.com")
			tc.build(e, run)
			if got := scoreOf(e.summary().Score); got != tc.want {
				t.Errorf("score %s, want %s", got, tc.want)
			}
		})
	}
}

func TestReadinessSummary(t *testing.T) {
	e := newEstate(t, ReadinessConfig{TopFindings: 2, TrendRuns: 2})
	web, webRun := e.source("example.com")
	corp, corpRun := e.source("corp.example")
	empty, _ := e.source("empty.example")

	www := e.endpoint(webRun, "www.example.com:443")
	api := e.endpoint(webRun, "api.example.com:443")
	ssh := e.asset(webRun, model.AssetEndpoint, "www.example.com:22", inventory.ProtocolSSH, model.ExposureInternet, false)
	mail := e.asset(corpRun, model.AssetEndpoint, "mail.corp.example:25", inventory.ProtocolSMTP, model.ExposureInternet, false)
	cert := e.asset(webRun, model.AssetCertificate, "sha256:aa", "", model.ExposureInternet, false)
	// Both sources present the same certificate.
	if err := e.store.RecordAssetSource(e.ctx, e.org, cert.ID, corp.ID, corpRun.ID); err != nil {
		t.Fatal(err)
	}
	owner, err := e.store.UpsertOwner(e.ctx, e.org, "Payments", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.SetAssetAttributes(e.ctx, e.org, www.ID, store.AssetAttributes{SetOwner: true, OwnerID: &owner.ID}); err != nil {
		t.Fatal(err)
	}

	e.finding(www, "pq.kex.classical-only", 80, model.WaveNow)
	e.finding(api, "pq.kex.classical-only", 60, model.WaveNext)
	e.finding(ssh, "pq.kex.classical-only", 20, model.WaveNow)
	e.finding(cert, "pq.cert.classical-signature", 40, model.WaveBlocked)
	e.finding(www, "hygiene.tls.legacy-version", 85, model.WaveNow)
	e.finding(mail, "hygiene.cert.expiring", 40, model.WaveNow)
	e.finding(api, "hygiene.cert.sha1", 60, model.WaveNow)
	accepted := e.finding(mail, "pq.kex.classical-only", 100, model.WaveNow)
	if _, err := e.store.AcceptFinding(e.ctx, e.org, accepted.ID, store.Acceptance{Note: "vendor", ExpiresAt: e.at.Add(time.Hour), At: e.at}); err != nil {
		t.Fatal(err)
	}

	sum := e.summary()
	// (80 + 60 + 20 + 100 + 40) / 500; without the blocked 40: 260 / 500.
	if got := scoreOf(sum.Score); got != "40.0/48.0 assets=5 blocked=1" {
		t.Errorf("organization: %s", got)
	}
	bySource := map[uuid.UUID]string{}
	for _, s := range sum.Sources {
		bySource[s.Source.ID] = scoreOf(s.Score)
	}
	if len(sum.Sources) != 3 || bySource[web.ID] != "50.0/60.0 assets=4 blocked=1" ||
		bySource[corp.ID] != "30.0/50.0 assets=2 blocked=1" || bySource[empty.ID] != "none" {
		t.Errorf("by source: %v", bySource)
	}
	var surfaces []string
	for _, s := range sum.Surfaces {
		surfaces = append(surfaces, s.Surface+" "+scoreOf(&s.Score))
	}
	if got := strings.Join(surfaces, "; "); got != "certificates 60.0/100.0 assets=1 blocked=1; smtp 0.0/0.0 assets=1 blocked=0; "+
		"ssh 80.0/80.0 assets=1 blocked=0; tls 30.0/30.0 assets=2 blocked=0" {
		t.Errorf("by surface: %s", got)
	}
	if sum.Statuses[model.StatusVulnerable] != 5 || len(sum.Statuses) != 1 || sum.Assets != 5 || sum.OpenFindings != 7 {
		t.Errorf("statuses %v, %d assets, %d open findings", sum.Statuses, sum.Assets, sum.OpenFindings)
	}

	// The top two of each kind, highest risk first; the accepted one is not
	// work to do.
	list := func(items []FindingItem) string {
		var out []string
		for _, i := range items {
			owner := ""
			if i.Owner != nil {
				owner = " (" + i.Owner.Name + ")"
			}
			out = append(out, fmt.Sprintf("%s %s %.0f%s", i.Asset.Name, i.Finding.RuleID, i.Finding.RiskScore, owner))
		}
		return strings.Join(out, "; ")
	}
	if got := list(sum.Priorities); got != "www.example.com:443 pq.kex.classical-only 80 (Payments); api.example.com:443 pq.kex.classical-only 60" {
		t.Errorf("priorities: %s", got)
	}
	if got := list(sum.QuickWins); got != "www.example.com:443 hygiene.tls.legacy-version 85 (Payments); api.example.com:443 hygiene.cert.sha1 60" {
		t.Errorf("quick wins: %s", got)
	}

	// Another organization sees none of it.
	other, err := e.svc.Summary(e.ctx, uuid.New())
	if err != nil || other.Score != nil || other.Assets != 0 || len(other.Sources) != 0 || len(other.Priorities) != 0 {
		t.Errorf("another organization: %+v, %v", other, err)
	}
}

func TestReadinessSnapshotsAndTrend(t *testing.T) {
	e := newEstate(t, ReadinessConfig{TopFindings: 10, TrendRuns: 2})
	src, run1 := e.source("example.com")
	www := e.endpoint(run1, "www.example.com:443")
	cert := e.asset(run1, model.AssetCertificate, "sha256:aa", "", model.ExposureInternet, false)
	e.finding(www, "pq.kex.classical-only", 60, model.WaveNow)
	e.finding(cert, "pq.cert.classical-signature", 40, model.WaveBlocked)

	if err := e.svc.Snapshot(e.ctx, e.org, run1.ID); err != nil {
		t.Fatal(err)
	}
	row := func(scope, ref string) string {
		got := e.snapshots(scope, ref)
		if len(got) != 1 {
			return fmt.Sprintf("%d rows", len(got))
		}
		var c SnapshotCounts
		if err := json.Unmarshal(got[0].Counts, &c); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("%.1f/%.1f assets=%d blocked=%d run=%v at=%v", got[0].Readiness, got[0].Achievable, c.Assets, c.Blocked,
			got[0].ScanRunID == run1.ID, got[0].CreatedAt.Equal(e.at))
	}
	for scope, want := range map[[2]string]string{
		{model.ScopeOrg, ""}:                      "50.0/70.0 assets=2 blocked=1 run=true at=true",
		{model.ScopeSource, src.ID.String()}:      "50.0/70.0 assets=2 blocked=1 run=true at=true",
		{model.ScopeSurface, SurfaceTLS}:          "40.0/40.0 assets=1 blocked=0 run=true at=true",
		{model.ScopeSurface, SurfaceCertificates}: "60.0/100.0 assets=1 blocked=1 run=true at=true",
		{model.ScopeSurface, SurfaceSSH}:          "0 rows",
	} {
		if got := row(scope[0], scope[1]); got != want {
			t.Errorf("%v: %s, want %s", scope, got, want)
		}
	}
	// A retried run replaces its snapshot: one point, with the new score.
	e.finding(www, "pq.kex.classical-only", 80, model.WaveNow)
	if err := e.svc.Snapshot(e.ctx, e.org, run1.ID); err != nil {
		t.Fatal(err)
	}
	if got := row(model.ScopeOrg, ""); got != "40.0/60.0 assets=2 blocked=1 run=true at=true" {
		t.Errorf("after a retry: %s", got)
	}

	// The trend is the last two runs, oldest first.
	for i, score := range []float64{50, 20} {
		e.at = e.at.Add(time.Hour)
		e.finding(www, "pq.kex.classical-only", score, model.WaveNow)
		if err := e.svc.Snapshot(e.ctx, e.org, e.run(src).ID); err != nil {
			t.Fatalf("run %d: %v", i+2, err)
		}
	}
	trend := e.summary().Trend
	if len(trend) != 2 || trend[0].Readiness != 55 || trend[0].Achievable != 75 || trend[1].Readiness != 70 || trend[1].Achievable != 90 ||
		!trend[1].At.Equal(e.at) || !trend[0].At.Before(trend[1].At) {
		t.Errorf("trend %+v", trend)
	}

	// A run of another organization is refused by the store, and reported.
	if err := e.svc.Snapshot(e.ctx, e.org, uuid.New()); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("snapshot of an unknown run: %v", err)
	}
}

func TestNewReadinessChecksItsSizes(t *testing.T) {
	for _, cfg := range []ReadinessConfig{{TopFindings: 0, TrendRuns: 10}, {TopFindings: 10, TrendRuns: 1}} {
		if _, err := NewReadiness(memory.New(), fakeScoring{}, cfg, time.Now); err == nil {
			t.Errorf("%+v accepted", cfg)
		}
	}
}

// failingSnapshots stands in for a store that is down when the scores are
// written.
type failingSnapshots struct{ err error }

func (f failingSnapshots) Snapshot(context.Context, uuid.UUID, uuid.UUID) error { return f.err }

func TestScanRunsStoreReadiness(t *testing.T) {
	ctx := context.Background()
	org := uuid.New()
	now := time.Date(2026, 5, 1, 10, 0, 0, 0, time.UTC)
	st := memory.New()
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	scores, err := NewReadiness(st, fakeScoring{}, sizes, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	runs := NewScanRuns(st, quiet, RunsConfig{RegistryVersion: 1, RulesVersion: 1, MaxStoredErrors: 2}, func() time.Time { return now }).WithReadiness(scores)
	src, err := runs.EnsureSource(ctx, org, "domain", "example.com")
	if err != nil {
		t.Fatal(err)
	}
	ref := inventory.Ref{Type: model.AssetEndpoint, Natural: "www.example.com:443"}
	key := inventory.UseKey{Asset: ref, Algorithm: "ecdhe-x25519", Purpose: model.PurposeKeyExchange, Context: model.ContextNegotiated}
	found := ScanResult{
		probed: 1,
		Inventory: inventory.Inventory{
			Assets: []inventory.Asset{{Ref: ref, Name: "www.example.com", Exposure: model.ExposureInternet}},
			Uses:   []inventory.Use{{UseKey: key, Status: model.StatusVulnerable, Confidence: 1, RegistryVersion: 1}},
			Findings: []inventory.Finding{{
				Asset: ref, RuleID: "pq.kex.classical-only", Kind: inventory.KindPQ, Severity: model.SeverityHigh, RiskScore: 70,
				Wave: model.WaveNow, Title: "Classical key exchange", Recommendation: "Enable the hybrid group", Uses: []inventory.UseKey{key},
			}},
		},
	}
	execute := func(r *ScanRuns, res ScanResult, scanErr error) (model.ScanRun, error) {
		t.Helper()
		run, err := r.Create(ctx, org, src.ID)
		if err != nil {
			t.Fatal(err)
		}
		return r.Execute(ctx, org, run.ID, func(context.Context, model.Source, ScanOverrides) (ScanResult, error) { return res, scanErr })
	}
	points := func() []model.ReadinessSnapshot {
		t.Helper()
		got, err := st.ReadinessSnapshots(ctx, org, model.ScopeOrg, "")
		if err != nil {
			t.Fatal(err)
		}
		return got
	}

	// A completed run stores the scores of every scope.
	done, err := execute(runs, found, nil)
	if err != nil || done.Status != model.ScanSucceeded {
		t.Fatalf("run %+v, %v", done, err)
	}
	if got := points(); len(got) != 1 || got[0].ScanRunID != done.ID || got[0].Readiness != 30 || got[0].Achievable != 30 {
		t.Fatalf("organization snapshots: %+v", got)
	}
	for _, scope := range [][2]string{{model.ScopeSource, src.ID.String()}, {model.ScopeSurface, SurfaceOther}} {
		if got, err := st.ReadinessSnapshots(ctx, org, scope[0], scope[1]); err != nil || len(got) != 1 {
			t.Errorf("%v: %d snapshots, %v", scope, len(got), err)
		}
	}
	// So does a partial one; a failed one stores nothing.
	partial := found
	partial.Limited = true
	if done, err = execute(runs, partial, nil); err != nil || done.Status != model.ScanPartial || len(points()) != 2 {
		t.Errorf("partial run: %s, %v, %d points", done.Status, err, len(points()))
	}
	if done, err = execute(runs, ScanResult{}, errors.New("no network")); !errors.Is(err, ErrScanFailed) || done.Status != model.ScanFailed || len(points()) != 2 {
		t.Errorf("failed run: %s, %v, %d points", done.Status, err, len(points()))
	}

	// The scores are those after the run resolved what it no longer saw.
	clean := found
	clean.Inventory.Findings = nil
	if done, err = execute(runs, clean, nil); err != nil || done.Status != model.ScanSucceeded {
		t.Fatalf("clean run %+v, %v", done, err)
	}
	if got := points(); len(got) != 3 || got[2].Readiness != 100 || got[2].Achievable != 100 {
		t.Errorf("after a run that resolved the finding: %+v", got)
	}

	// When the scores cannot be stored the run is finished and the error is
	// reported, so that trying again stores them.
	down := errors.New("database is down")
	broken := NewScanRuns(st, quiet, RunsConfig{RegistryVersion: 1, RulesVersion: 1, MaxStoredErrors: 2}, func() time.Time { return now }).WithReadiness(failingSnapshots{down})
	if done, err = execute(broken, found, nil); !errors.Is(err, down) || errors.Is(err, ErrScanFailed) || done.Status != model.ScanSucceeded || len(points()) != 3 {
		t.Errorf("snapshot failure: %s, %v", done.Status, err)
	}
	if again, err := runs.Execute(ctx, org, done.ID, func(context.Context, model.Source, ScanOverrides) (ScanResult, error) { return found, nil }); err != nil ||
		again.Status != model.ScanSucceeded || len(points()) != 4 {
		t.Errorf("retry: %s, %v, %d points", again.Status, err, len(points()))
	}
}
