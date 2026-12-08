package service

import (
	"cmp"
	"context"
	"fmt"
	"slices"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
)

// EstateFinding is a stored finding that still counts, with its status.
type EstateFinding struct {
	inventory.Finding
	Status model.FindingStatus // open or accepted
}

// Estate is the organization's stored inventory in the shape a scan
// produces, objects referring to each other by natural key, for the exports.
type Estate struct {
	Assets   []inventory.Asset
	Uses     []inventory.Use
	Links    []inventory.Link
	Findings []EstateFinding // open and accepted, highest risk first
	// Readiness is nil when no asset uses cryptography.
	Readiness  *inventory.Readiness
	Collectors []string // the collectors the evidence came from
}

// Estate loads the whole inventory of the organization as it is now. Every
// list is sorted as a scan result's is, so two exports of an unchanged
// inventory are the same.
func (r *Readiness) Estate(ctx context.Context, orgID uuid.UUID) (Estate, error) {
	st, err := r.load(ctx, orgID)
	if err != nil {
		return Estate{}, err
	}
	links, err := r.store.AssetLinks(ctx, orgID)
	if err != nil {
		return Estate{}, fmt.Errorf("list asset links: %w", err)
	}
	evidence, err := r.store.Evidence(ctx, orgID, uuid.Nil)
	if err != nil {
		return Estate{}, fmt.Errorf("list evidence: %w", err)
	}

	var e Estate
	refs := map[uuid.UUID]inventory.Ref{}
	for _, a := range st.assets {
		ref := inventory.Ref{Type: a.Type, Natural: a.Natural}
		refs[a.ID] = ref
		e.Assets = append(e.Assets, inventory.Asset{Ref: ref, Name: a.Name, Exposure: a.Exposure, SecrecyYears: a.SecrecyYears, Labels: a.Labels})
	}
	proof := map[uuid.UUID][]inventory.Evidence{}
	for _, ev := range evidence {
		proof[ev.CryptoUseID] = append(proof[ev.CryptoUseID], inventory.Evidence{Source: ev.Source, ObservedAt: ev.ObservedAt, Excerpt: ev.Excerpt})
		if !slices.Contains(e.Collectors, ev.Source) {
			e.Collectors = append(e.Collectors, ev.Source)
		}
	}
	slices.Sort(e.Collectors)
	keys := map[uuid.UUID]inventory.UseKey{}
	for _, u := range st.uses {
		k := inventory.UseKey{Asset: refs[u.AssetID], Algorithm: u.Algorithm, Purpose: u.Purpose, Context: u.Context}
		keys[u.ID] = k
		e.Uses = append(e.Uses, inventory.Use{
			UseKey: k, Status: u.Status, Confidence: u.Confidence, RegistryVersion: u.RegistryVersion, Evidence: proof[u.ID],
		})
	}
	for _, l := range links {
		e.Links = append(e.Links, inventory.Link{From: refs[l.From], To: refs[l.To], Relation: l.Relation})
	}
	for _, f := range st.findings {
		out := inventory.Finding{
			Asset: refs[f.AssetID], RuleID: f.RuleID, Kind: r.scoring.RuleKind(f.RuleID), Severity: f.Severity,
			RiskScore: f.RiskScore, RiskFactors: f.RiskFactors, Wave: f.Wave, Title: f.Title, Recommendation: f.Recommendation,
			Uses: []inventory.UseKey{}, // never null in JSON, as in a scan's report
		}
		for _, id := range f.CryptoUseIDs {
			if k, ok := keys[id]; ok {
				out.Uses = append(out.Uses, k)
			}
		}
		slices.SortFunc(out.Uses, inventory.UseKey.Compare)
		e.Findings = append(e.Findings, EstateFinding{Finding: out, Status: f.Status})
	}

	slices.SortFunc(e.Assets, func(a, b inventory.Asset) int { return a.Compare(b.Ref) })
	slices.SortFunc(e.Uses, func(a, b inventory.Use) int { return a.Compare(b.UseKey) })
	slices.SortFunc(e.Links, inventory.Link.Compare)
	slices.SortFunc(e.Findings, func(a, b EstateFinding) int {
		return cmp.Or(cmp.Compare(b.RiskScore, a.RiskScore), cmp.Compare(a.RuleID, b.RuleID), a.Asset.Compare(b.Asset))
	})
	if s := r.score(st, all); s != nil {
		e.Readiness = &inventory.Readiness{Readiness: s.Readiness, Achievable: s.Achievable, Assets: s.Assets, Blocked: s.Blocked}
	}
	return e, nil
}
