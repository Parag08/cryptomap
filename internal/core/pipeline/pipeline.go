// Package pipeline runs the core end to end: observations in, a scored
// inventory out, and the inventory into the store.
package pipeline

import (
	"context"
	"fmt"
	"io/fs"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/correlate"
	"github.com/Parag08/cryptomap/internal/core/findings"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/core/normalize"
	"github.com/Parag08/cryptomap/internal/core/readiness"
	"github.com/Parag08/cryptomap/internal/core/risk"
	"github.com/Parag08/cryptomap/internal/model"
)

// Engine holds the loaded data files.
type Engine struct {
	normalizer *normalize.Normalizer
	risk       *risk.Model
	rules      *findings.Engine
}

// New loads risk.yaml and rules.yaml from the data directory.
func New(fsys fs.FS, reg *classify.Registry) (*Engine, error) {
	m, err := risk.Load(fsys)
	if err != nil {
		return nil, err
	}
	rules, err := findings.Load(fsys, m)
	if err != nil {
		return nil, err
	}
	confidence := normalize.Confidence{
		Live: m.Confidence(risk.EvidenceLive), ConfigFile: m.Confidence(risk.EvidenceConfigFile),
		CodeRecent: m.Confidence(risk.EvidenceCodeRecent), CodeOld: m.Confidence(risk.EvidenceCodeOld),
		CodeLow: m.Confidence(risk.EvidenceCodeLow), CodeOldYears: m.CodeOldYears(),
	}
	return &Engine{normalizer: normalize.New(reg, confidence), risk: m, rules: rules}, nil
}

// ReadinessWeight is the weight of an asset in the readiness score.
func (e *Engine) ReadinessWeight(x model.Exposure) float64 { return e.risk.ReadinessWeight(x) }

// RuleKind is the kind (inventory.KindPQ or inventory.KindHygiene) of a
// finding rule, or "" for a rule that rules.yaml no longer has.
func (e *Engine) RuleKind(ruleID string) string {
	for _, r := range e.rules.Rules() {
		if r.ID == ruleID {
			return r.Kind
		}
	}
	return ""
}

// Build normalizes, correlates, evaluates the finding rules and scores. An
// observation that cannot be normalized is reported in the returned errors
// and skipped; the rest still count.
func (e *Engine) Build(observations []model.Observation, o findings.Options) (inventory.Inventory, []error) {
	var (
		batches []inventory.Batch
		errs    []error
	)
	for i, obs := range observations {
		b, err := e.normalizer.Normalize(obs, i)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		batches = append(batches, b)
	}
	inv := correlate.Merge(batches, e.risk.Agree)
	if o.Secrecy != nil {
		for i := range inv.Assets {
			if years := o.Secrecy(inv.Assets[i].Type, inv.Assets[i].Natural); years != nil {
				inv.Assets[i].SecrecyYears = years
			}
		}
	}
	inv.Findings = e.rules.Evaluate(inv.Assets, inv.Uses, o)
	inv.Readiness = readiness.Compute(inv.Assets, inv.Uses, inv.Findings, e.risk.ReadinessWeight)
	inv.Sort()
	return inv, errs
}

// Store is the part of store.Store that Persist writes through.
type Store interface {
	UpsertAsset(ctx context.Context, orgID uuid.UUID, a model.Asset, seenAt time.Time) (model.Asset, error)
	RecordAssetSource(ctx context.Context, orgID, assetID, sourceID, scanRunID uuid.UUID) error
	LinkAssets(ctx context.Context, orgID, from, to uuid.UUID, relation string, seenAt time.Time) error
	UpsertCryptoUse(ctx context.Context, orgID uuid.UUID, u model.CryptoUse, seenAt time.Time) (model.CryptoUse, error)
	AddObservation(ctx context.Context, orgID, scanRunID uuid.UUID, o model.Observation) (uuid.UUID, error)
	SetEvidence(ctx context.Context, orgID uuid.UUID, e model.Evidence) error
	UpsertFinding(ctx context.Context, orgID uuid.UUID, f model.Finding, seenAt time.Time) (model.Finding, error)
}

// Run identifies the scan run whose results are being stored.
type Run struct {
	OrgID     uuid.UUID
	ScanRunID uuid.UUID
	SourceID  uuid.UUID // uuid.Nil when the scan has no stored source (a CLI scan)
	SeenAt    time.Time
}

// Persist writes the observations and the inventory built from them. Every
// write is an upsert on the natural keys, so storing the same scan twice
// changes nothing but last-seen times.
func Persist(ctx context.Context, st Store, run Run, observations []model.Observation, inv inventory.Inventory) error {
	obsIDs := make([]uuid.UUID, len(observations))
	for i, o := range observations {
		id, err := st.AddObservation(ctx, run.OrgID, run.ScanRunID, o)
		if err != nil {
			return fmt.Errorf("store observation %d: %w", i, err)
		}
		obsIDs[i] = id
	}

	assetIDs := map[inventory.Ref]uuid.UUID{}
	for _, a := range inv.Assets {
		// The secrecy lifetime is the user's to set. The inventory carries
		// the value the scan scored with, for the report; storing it again
		// would undo an edit made while the scan ran.
		stored, err := st.UpsertAsset(ctx, run.OrgID, model.Asset{
			Type: a.Type, Natural: a.Natural, Name: a.Name, Exposure: a.Exposure, Labels: a.Labels,
		}, run.SeenAt)
		if err != nil {
			return fmt.Errorf("store asset %s %s: %w", a.Type, a.Natural, err)
		}
		assetIDs[a.Ref] = stored.ID
		if run.SourceID != uuid.Nil {
			if err := st.RecordAssetSource(ctx, run.OrgID, stored.ID, run.SourceID, run.ScanRunID); err != nil {
				return fmt.Errorf("store source of asset %s %s: %w", a.Type, a.Natural, err)
			}
		}
	}
	for _, l := range inv.Links {
		if err := st.LinkAssets(ctx, run.OrgID, assetIDs[l.From], assetIDs[l.To], l.Relation, run.SeenAt); err != nil {
			return fmt.Errorf("store link %s -%s-> %s: %w", l.From.Natural, l.Relation, l.To.Natural, err)
		}
	}

	useIDs := map[inventory.UseKey]uuid.UUID{}
	for _, u := range inv.Uses {
		stored, err := st.UpsertCryptoUse(ctx, run.OrgID, model.CryptoUse{
			AssetID: assetIDs[u.Asset], Algorithm: u.Algorithm, Purpose: u.Purpose, Status: u.Status, Context: u.Context,
			Confidence: u.Confidence, RegistryVersion: u.RegistryVersion, LastScanRunID: run.ScanRunID,
		}, run.SeenAt)
		if err != nil {
			return fmt.Errorf("store crypto use %s on %s: %w", u.Algorithm, u.Asset.Natural, err)
		}
		useIDs[u.UseKey] = stored.ID
		for _, ev := range u.Evidence {
			evidence := model.Evidence{CryptoUseID: stored.ID, Source: ev.Source, ObservedAt: ev.ObservedAt, Excerpt: ev.Excerpt}
			if ev.Observation >= 0 && ev.Observation < len(obsIDs) {
				evidence.ObservationID = obsIDs[ev.Observation]
			}
			if err := st.SetEvidence(ctx, run.OrgID, evidence); err != nil {
				return fmt.Errorf("store evidence for %s on %s: %w", u.Algorithm, u.Asset.Natural, err)
			}
		}
	}

	for _, f := range inv.Findings {
		finding := model.Finding{
			AssetID: assetIDs[f.Asset], RuleID: f.RuleID, Severity: f.Severity, RiskScore: f.RiskScore, RiskFactors: f.RiskFactors,
			Wave: f.Wave, Title: f.Title, Recommendation: f.Recommendation, Status: model.FindingOpen, LastScanRunID: run.ScanRunID,
		}
		for _, k := range f.Uses {
			finding.CryptoUseIDs = append(finding.CryptoUseIDs, useIDs[k])
		}
		if _, err := st.UpsertFinding(ctx, run.OrgID, finding, run.SeenAt); err != nil {
			return fmt.Errorf("store finding %s on %s: %w", f.RuleID, f.Asset.Natural, err)
		}
	}
	return nil
}

// RulesVersion is the version of rules.yaml.
func (e *Engine) RulesVersion() int { return e.rules.Version() }

// RuleIDs returns the id of every finding rule.
func (e *Engine) RuleIDs() []string { return e.rules.RuleIDs() }
