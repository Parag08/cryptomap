package service

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
)

func TestEstate(t *testing.T) {
	e := newEstate(t, sizes)
	if got, err := e.svc.Estate(e.ctx, e.org); err != nil || got.Readiness != nil || len(got.Assets)+len(got.Findings) != 0 {
		t.Fatalf("empty estate: %+v, %v", got, err)
	}

	_, run := e.source("example.com")
	shop := e.endpoint(run, "shop.example.com:443")
	api := e.endpoint(run, "api.example.com:443")
	cert := e.asset(run, model.AssetCertificate, "cert-1", "", model.ExposureInternet, true)
	if err := e.store.LinkAssets(e.ctx, e.org, shop.ID, cert.ID, model.RelationPresents, e.at); err != nil {
		t.Fatal(err)
	}
	uses, err := e.store.CryptoUses(e.ctx, e.org, shop.ID)
	if err != nil || len(uses) != 1 {
		t.Fatal(uses, err)
	}
	for _, source := range []string{"external.tls", "external.ct"} {
		if err := e.store.SetEvidence(e.ctx, e.org, model.Evidence{
			CryptoUseID: uses[0].ID, Source: source, ObservedAt: e.at, Excerpt: json.RawMessage(`{"group":"X25519"}`),
		}); err != nil {
			t.Fatal(err)
		}
	}
	low := e.finding(api, "pq.kex.classical-only", 30, model.WaveNext)
	high, err := e.store.UpsertFinding(e.ctx, e.org, model.Finding{
		AssetID: shop.ID, RuleID: "pq.kex.classical-only", Severity: model.SeverityHigh, RiskScore: 70, Wave: model.WaveNow,
		Title: "Classical", Recommendation: "fix", CryptoUseIDs: []uuid.UUID{uses[0].ID},
	}, e.at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.store.AcceptFinding(e.ctx, e.org, low.ID, store.Acceptance{Note: "x", ExpiresAt: e.at.Add(time.Hour), At: e.at}); err != nil {
		t.Fatal(err)
	}
	// Another organization's inventory is not part of it.
	other := newEstate(t, sizes)
	other.store, other.svc = e.store, e.svc
	_, theirs := other.source("other.test")
	other.endpoint(theirs, "www.other.test:443")

	got, err := e.svc.Estate(e.ctx, e.org)
	if err != nil {
		t.Fatal(err)
	}
	var assets []string
	for _, a := range got.Assets {
		assets = append(assets, string(a.Type)+" "+a.Natural)
	}
	if !slices.IsSorted(assets) || len(assets) != 3 || strings.Contains(strings.Join(assets, " "), "other.test") {
		t.Errorf("assets: %v", assets)
	}
	shopRef := inventory.Ref{Type: model.AssetEndpoint, Natural: "shop.example.com:443"}
	if len(got.Links) != 1 || got.Links[0].From != shopRef || got.Links[0].To.Natural != "cert-1" || got.Links[0].Relation != model.RelationPresents {
		t.Errorf("links: %+v", got.Links)
	}
	if len(got.Uses) != 2 || !slices.Equal(got.Collectors, []string{"external.ct", "external.tls"}) {
		t.Fatalf("uses %+v, collectors %v", got.Uses, got.Collectors)
	}
	for _, u := range got.Uses {
		if want := map[bool]int{true: 2, false: 0}[u.Asset == shopRef]; len(u.Evidence) != want || u.RegistryVersion != 1 {
			t.Errorf("use %+v", u)
		}
	}
	// Open and accepted, highest risk first.
	if len(got.Findings) != 2 || got.Findings[0].Asset != shopRef || got.Findings[0].Status != model.FindingOpen ||
		got.Findings[0].Kind != inventory.KindPQ || len(got.Findings[0].Uses) != 1 || got.Findings[0].Uses[0].Algorithm != "ecdhe-x25519" ||
		got.Findings[1].Status != model.FindingAccepted || got.Findings[1].RiskScore != 30 || high.ID == uuid.Nil {
		t.Errorf("findings: %+v", got.Findings)
	}
	if got.Findings[1].Uses == nil {
		t.Error("a finding without uses has a nil list, which is null in JSON")
	}
	if got.Readiness == nil || got.Readiness.Assets != 2 {
		t.Errorf("readiness: %+v", got.Readiness)
	}
}

// failingReads fails one read of the store.
type failingReads struct {
	ReadinessStore
	links, evidence bool
}

func (f failingReads) AssetLinks(ctx context.Context, org uuid.UUID) ([]model.AssetLink, error) {
	if f.links {
		return nil, errors.New("connection reset")
	}
	return f.ReadinessStore.AssetLinks(ctx, org)
}

func (f failingReads) Evidence(ctx context.Context, org, use uuid.UUID) ([]model.Evidence, error) {
	if f.evidence {
		return nil, errors.New("connection reset")
	}
	return f.ReadinessStore.Evidence(ctx, org, use)
}

func TestEstateStoreErrors(t *testing.T) {
	e := newEstate(t, sizes)
	for want, st := range map[string]failingReads{
		"list asset links": {ReadinessStore: e.store, links: true},
		"list evidence":    {ReadinessStore: e.store, evidence: true},
	} {
		svc, err := NewReadiness(st, fakeScoring{}, sizes, time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := svc.Estate(e.ctx, e.org); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("got %v, want %q", err, want)
		}
	}
}
