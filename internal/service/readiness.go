package service

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/core/readiness"
	"github.com/Parag08/cryptomap/internal/model"
)

// ReadinessStore is the persistence the readiness scores need.
type ReadinessStore interface {
	Sources(ctx context.Context, orgID uuid.UUID) ([]model.Source, error)
	Assets(ctx context.Context, orgID uuid.UUID, t model.AssetType) ([]model.Asset, error)
	AssetSources(ctx context.Context, orgID, assetID uuid.UUID) ([]model.AssetSource, error)
	CryptoUses(ctx context.Context, orgID, assetID uuid.UUID) ([]model.CryptoUse, error)
	Evidence(ctx context.Context, orgID, cryptoUseID uuid.UUID) ([]model.Evidence, error)
	AssetLinks(ctx context.Context, orgID uuid.UUID) ([]model.AssetLink, error)
	Findings(ctx context.Context, orgID uuid.UUID) ([]model.Finding, error)
	Owners(ctx context.Context, orgID uuid.UUID) ([]model.Owner, error)
	AddReadinessSnapshot(ctx context.Context, orgID uuid.UUID, s model.ReadinessSnapshot) (model.ReadinessSnapshot, error)
	ReadinessSnapshots(ctx context.Context, orgID uuid.UUID, scope, scopeRef string) ([]model.ReadinessSnapshot, error)
}

// Scoring is what the loaded data files say about scores: an asset's weight
// by exposure (risk.yaml) and whether a rule is a post-quantum or a hygiene
// one (rules.yaml). *pipeline.Engine implements it.
type Scoring interface {
	ReadinessWeight(model.Exposure) float64
	RuleKind(ruleID string) string
}

// ReadinessConfig sizes the summary.
type ReadinessConfig struct {
	TopFindings int // CRYPTOMAP_OVERVIEW_TOP_FINDINGS
	TrendRuns   int // CRYPTOMAP_OVERVIEW_TREND_RUNS
}

// Readiness computes the readiness scores of docs/RISK_MODEL.md §5 from the
// stored inventory, and keeps their history.
type Readiness struct {
	store   ReadinessStore
	scoring Scoring
	cfg     ReadinessConfig
	now     func() time.Time
}

// NewReadiness returns the use case.
func NewReadiness(st ReadinessStore, scoring Scoring, cfg ReadinessConfig, now func() time.Time) (*Readiness, error) {
	if cfg.TopFindings < 1 || cfg.TrendRuns < 2 {
		return nil, fmt.Errorf("readiness: need at least 1 top finding and 2 trend runs, got %d and %d", cfg.TopFindings, cfg.TrendRuns)
	}
	return &Readiness{store: st, scoring: scoring, cfg: cfg, now: now}, nil
}

// Surfaces a score is broken down by. An endpoint belongs to the surface of
// the protocol it speaks; certificates and their keys are one surface.
const (
	SurfaceTLS          = inventory.ProtocolTLS
	SurfaceSSH          = inventory.ProtocolSSH
	SurfaceSMTP         = inventory.ProtocolSMTP
	SurfaceCertificates = "certificates"
	SurfaceOther        = "other"
)

func surfaceOf(a model.Asset) string {
	switch a.Type {
	case model.AssetCertificate, model.AssetKey:
		return SurfaceCertificates
	case model.AssetEndpoint:
		if p := a.Labels[inventory.LabelProtocol]; slices.Contains(inventory.Protocols, p) {
			return p
		}
	}
	return SurfaceOther
}

// Score is the pair of readiness scores of one scope.
type Score struct {
	Readiness  float64
	Achievable float64
	Assets     int // assets with cryptography, the ones the score covers
	Blocked    int // open post-quantum findings the customer cannot fix
}

// SourceScore is the score of the assets one source reported. Score is nil
// when none of them uses cryptography.
type SourceScore struct {
	Source model.Source
	Score  *Score
}

// SurfaceScore is the score of one surface.
type SurfaceScore struct {
	Surface string
	Score   Score
}

// TrendPoint is the organization's score after one scan run.
type TrendPoint struct {
	At         time.Time
	Readiness  float64
	Achievable float64
}

// Summary is what the Overview shows.
type Summary struct {
	// Score is nil until a scan has found an asset that uses cryptography:
	// an empty inventory has no score, it is not 100% ready.
	Score    *Score
	Sources  []SourceScore  // every source, oldest first
	Surfaces []SurfaceScore // surfaces that have a score, by name
	// Statuses counts the crypto uses by quantum status.
	Statuses map[model.QuantumStatus]int
	Assets   int
	// BlockedAccepted is how many of the score's blocked findings are
	// accepted; the rest are open.
	BlockedAccepted int
	// OpenFindings counts the open findings of both kinds.
	OpenFindings int
	Priorities   []FindingItem // open post-quantum findings, highest risk first
	QuickWins    []FindingItem // open hygiene findings, highest risk first
	Trend        []TrendPoint  // the last runs, oldest first
}

// state is the organization's stored inventory, loaded once.
type state struct {
	sources  []model.Source
	assets   []model.Asset
	uses     []model.CryptoUse
	findings []model.Finding                      // open and accepted
	reported map[uuid.UUID]map[uuid.UUID]struct{} // source -> assets
}

func (r *Readiness) load(ctx context.Context, orgID uuid.UUID) (state, error) {
	var (
		st  state
		err error
	)
	if st.sources, err = r.store.Sources(ctx, orgID); err != nil {
		return st, fmt.Errorf("list sources: %w", err)
	}
	if st.assets, err = r.store.Assets(ctx, orgID, ""); err != nil {
		return st, fmt.Errorf("list assets: %w", err)
	}
	if st.uses, err = r.store.CryptoUses(ctx, orgID, uuid.Nil); err != nil {
		return st, fmt.Errorf("list crypto uses: %w", err)
	}
	all, err := r.store.Findings(ctx, orgID)
	if err != nil {
		return st, fmt.Errorf("list findings: %w", err)
	}
	for _, f := range all {
		// An accepted finding still counts: accepting a risk does not remove it.
		if f.Status == model.FindingOpen || f.Status == model.FindingAccepted {
			st.findings = append(st.findings, f)
		}
	}
	links, err := r.store.AssetSources(ctx, orgID, uuid.Nil)
	if err != nil {
		return st, fmt.Errorf("list asset sources: %w", err)
	}
	st.reported = map[uuid.UUID]map[uuid.UUID]struct{}{}
	for _, l := range links {
		set := st.reported[l.SourceID]
		if set == nil {
			set = map[uuid.UUID]struct{}{}
			st.reported[l.SourceID] = set
		}
		set[l.AssetID] = struct{}{}
	}
	return st, nil
}

// score computes the scores over the assets that keep returns true for. It
// is nil when none of them uses cryptography.
func (r *Readiness) score(st state, keep func(model.Asset) bool) *Score {
	refs := map[uuid.UUID]inventory.Ref{}
	var assets []inventory.Asset
	for _, a := range st.assets {
		if keep(a) {
			ref := inventory.Ref{Type: a.Type, Natural: a.Natural}
			refs[a.ID] = ref
			assets = append(assets, inventory.Asset{Ref: ref, Exposure: a.Exposure})
		}
	}
	var uses []inventory.Use
	for _, u := range st.uses {
		if ref, ok := refs[u.AssetID]; ok {
			uses = append(uses, inventory.Use{UseKey: inventory.UseKey{Asset: ref}})
		}
	}
	var findings []inventory.Finding
	for _, f := range st.findings {
		if ref, ok := refs[f.AssetID]; ok {
			findings = append(findings, inventory.Finding{Asset: ref, Kind: r.scoring.RuleKind(f.RuleID), RiskScore: f.RiskScore, Wave: f.Wave})
		}
	}
	got := readiness.Compute(assets, uses, findings, r.scoring.ReadinessWeight)
	if got == nil {
		return nil
	}
	return &Score{Readiness: got.Readiness, Achievable: got.Achievable, Assets: got.Assets, Blocked: got.Blocked}
}

func all(model.Asset) bool { return true }

func (st state) reportedBy(source uuid.UUID) func(model.Asset) bool {
	ids := st.reported[source]
	return func(a model.Asset) bool { _, ok := ids[a.ID]; return ok }
}

func (r *Readiness) surfaces(st state) []SurfaceScore {
	var out []SurfaceScore
	for _, name := range []string{SurfaceCertificates, SurfaceOther, SurfaceSMTP, SurfaceSSH, SurfaceTLS} {
		if s := r.score(st, func(a model.Asset) bool { return surfaceOf(a) == name }); s != nil {
			out = append(out, SurfaceScore{Surface: name, Score: *s})
		}
	}
	return out
}

// Summary computes the scores from the inventory as it is now, so an
// accepted finding or a new owner shows without waiting for a scan.
func (r *Readiness) Summary(ctx context.Context, orgID uuid.UUID) (Summary, error) {
	st, err := r.load(ctx, orgID)
	if err != nil {
		return Summary{}, err
	}
	sum := Summary{Score: r.score(st, all), Surfaces: r.surfaces(st), Statuses: map[model.QuantumStatus]int{}, Assets: len(st.assets)}
	for _, src := range st.sources {
		sum.Sources = append(sum.Sources, SourceScore{Source: src, Score: r.score(st, st.reportedBy(src.ID))})
	}
	for _, u := range st.uses {
		sum.Statuses[u.Status]++
	}

	owners, err := r.store.Owners(ctx, orgID)
	if err != nil {
		return Summary{}, fmt.Errorf("list owners: %w", err)
	}
	assets := map[uuid.UUID]model.Asset{}
	for _, a := range st.assets {
		assets[a.ID] = a
	}
	item := func(f model.Finding) FindingItem {
		it := FindingItem{Finding: f, Asset: assets[f.AssetID]}
		if id := it.Asset.OwnerID; id != nil {
			if i := slices.IndexFunc(owners, func(o model.Owner) bool { return o.ID == *id }); i >= 0 {
				it.Owner = &owners[i]
			}
		}
		return it
	}
	for _, f := range st.findings {
		if f.Status != model.FindingOpen {
			if f.Wave == model.WaveBlocked && r.scoring.RuleKind(f.RuleID) == inventory.KindPQ {
				sum.BlockedAccepted++
			}
			continue
		}
		sum.OpenFindings++
		switch r.scoring.RuleKind(f.RuleID) {
		case inventory.KindPQ:
			sum.Priorities = append(sum.Priorities, item(f))
		case inventory.KindHygiene:
			sum.QuickWins = append(sum.QuickWins, item(f))
		}
	}
	top := func(items []FindingItem) []FindingItem {
		slices.SortFunc(items, func(a, b FindingItem) int {
			return cmp.Or(cmp.Compare(b.Finding.RiskScore, a.Finding.RiskScore),
				cmp.Compare(a.Asset.Name, b.Asset.Name), cmp.Compare(a.Finding.ID.String(), b.Finding.ID.String()))
		})
		return items[:min(len(items), r.cfg.TopFindings)]
	}
	sum.Priorities, sum.QuickWins = top(sum.Priorities), top(sum.QuickWins)

	snaps, err := r.store.ReadinessSnapshots(ctx, orgID, model.ScopeOrg, "")
	if err != nil {
		return Summary{}, fmt.Errorf("list readiness snapshots: %w", err)
	}
	for _, s := range snaps[max(0, len(snaps)-r.cfg.TrendRuns):] {
		sum.Trend = append(sum.Trend, TrendPoint{At: s.CreatedAt, Readiness: s.Readiness, Achievable: s.Achievable})
	}
	return sum, nil
}

// SnapshotCounts is the JSON stored in a readiness snapshot's counts.
type SnapshotCounts struct {
	Assets  int `json:"assets"`
	Blocked int `json:"blocked_findings"`
}

// Snapshot stores the scores as they are after a scan run: one row for the
// organization, one per source and one per surface. A scope without a score
// (no asset with cryptography) gets no row. Storing a run's snapshot again
// replaces it, so a retried run leaves one point on the trend.
func (r *Readiness) Snapshot(ctx context.Context, orgID, scanRunID uuid.UUID) error {
	st, err := r.load(ctx, orgID)
	if err != nil {
		return err
	}
	at := r.now()
	add := func(scope, ref string, s *Score) error {
		if s == nil {
			return nil
		}
		counts, err := json.Marshal(SnapshotCounts{Assets: s.Assets, Blocked: s.Blocked})
		if err != nil {
			return fmt.Errorf("readiness snapshot counts: %w", err)
		}
		if _, err := r.store.AddReadinessSnapshot(ctx, orgID, model.ReadinessSnapshot{
			ScanRunID: scanRunID, Scope: scope, ScopeRef: ref,
			Readiness: s.Readiness, Achievable: s.Achievable, Counts: counts, CreatedAt: at,
		}); err != nil {
			return fmt.Errorf("store %s readiness snapshot %q: %w", scope, ref, err)
		}
		return nil
	}
	if err := add(model.ScopeOrg, "", r.score(st, all)); err != nil {
		return err
	}
	for _, src := range st.sources {
		if err := add(model.ScopeSource, src.ID.String(), r.score(st, st.reportedBy(src.ID))); err != nil {
			return err
		}
	}
	for _, s := range r.surfaces(st) {
		if err := add(model.ScopeSurface, s.Surface, &s.Score); err != nil {
			return err
		}
	}
	return nil
}
