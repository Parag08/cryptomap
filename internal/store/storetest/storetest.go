// Package storetest is the conformance suite every store.Store must pass.
// The memory store and the Postgres store both run it.
package storetest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/store"
)

var (
	t1 = time.Date(2026, 1, 10, 9, 0, 0, 0, time.UTC)
	t2 = t1.Add(24 * time.Hour)
)

// Run runs the suite. newStore returns an empty store and the IDs of two
// organizations that exist in it.
func Run(t *testing.T, newStore func(t *testing.T) (s store.Store, orgA, orgB uuid.UUID)) {
	t.Helper()
	for name, test := range map[string]func(*testing.T, fixture){
		"asset upsert is idempotent":                testAssetUpsert,
		"certificates and keys are separate assets": testCertificateAndKey,
		"crypto use upsert is idempotent":           testCryptoUseUpsert,
		"finding upsert is idempotent":              testFindingUpsert,
		"evidence keeps the latest per source":      testEvidence,
		"links are idempotent":                      testLinks,
		"asset sources keep the first run":          testAssetSources,
		"observations are append-only":              testObservations,
		"a whole scan can be re-run":                testRescan,
		"organizations are isolated":                testIsolation,
		"invalid rows are rejected":                 testInvalid,
		"returned rows are copies":                  testCopies,
		"concurrent upserts make one row":           testConcurrent,
		"sources are unique per organization":       testSources,
		"scan runs move forward only":               testScanRuns,
		"a succeeded run resolves what it missed":   testResolution,
		"a run resolves only its own source":        testResolutionScope,
		"accepting needs a reason and an end":       testAcceptance,
		"owners are keyed by name":                  testOwners,
		"readiness snapshots are kept per scope":    testSnapshots,
		"pruning observations keeps evidence":       testPrune,
		"rows must point into the organization":     testReferences,
		"a user's asset settings survive a scan":    testAssetAttributes,
		"a source is verified once":                 testVerifySource,
		"finished scans are counted":                testCountFinishedScans,
		"a source keeps its sealed config":          testSourceConfig,
	} {
		t.Run(name, func(t *testing.T) {
			s, a, b := newStore(t)
			test(t, fixture{Store: s, ctx: context.Background(), org: a, other: b})
		})
	}
}

type fixture struct {
	store.Store
	ctx        context.Context
	org, other uuid.UUID
}

// source creates a new domain source in the organization.
func (f fixture) source(t *testing.T, org uuid.UUID) uuid.UUID {
	t.Helper()
	ref := uuid.NewString() + ".example.com"
	return need(f.CreateSource(f.ctx, org, model.Source{Kind: "domain", Ref: ref}, t1))(t).ID
}

// runAt creates a run of the source and starts it at the given time.
func (f fixture) runAt(t *testing.T, org, source uuid.UUID, at time.Time) uuid.UUID {
	t.Helper()
	run := need(f.CreateScanRun(f.ctx, org, source, 1, 1, at))(t)
	need(f.StartScanRun(f.ctx, org, run.ID, at))(t)
	return run.ID
}

// run starts a run of a new source in the fixture's organization.
func (f fixture) run(t *testing.T) uuid.UUID {
	t.Helper()
	return f.runAt(t, f.org, f.source(t, f.org), t1)
}

func (f fixture) finish(t *testing.T, run uuid.UUID, status model.ScanStatus, at time.Time) {
	t.Helper()
	need(f.FinishScanRun(f.ctx, f.org, run, store.FinishScan{Status: status, At: at}))(t)
}

func endpoint(natural string) model.Asset {
	return model.Asset{Type: model.AssetEndpoint, Natural: natural, Name: natural, Exposure: model.ExposureInternet}
}

func kex(asset uuid.UUID) model.CryptoUse {
	return model.CryptoUse{
		AssetID: asset, Algorithm: "ecdhe-x25519", Purpose: model.PurposeKeyExchange,
		Status: model.StatusVulnerable, Context: model.ContextNegotiated, Confidence: 1, RegistryVersion: 1,
	}
}

func classicalOnly(asset uuid.UUID, uses ...uuid.UUID) model.Finding {
	return model.Finding{
		AssetID: asset, RuleID: "pq.kex.classical-only", Severity: model.SeverityHigh, RiskScore: 72,
		RiskFactors: model.RiskFactors{Urgency: .9, Exposure: 1, Doability: .8, Confidence: 1, SecrecyYears: 10, MigrationYears: 3, HorizonYears: 9},
		Wave:        model.WaveNow, Title: "Classical-only key exchange", Recommendation: "Enable X25519MLKEM768",
		CryptoUseIDs: uses,
	}
}

// need(f.Call())(t) returns the call's value, or fails the test on an error.
func need[T any](v T, err error) func(*testing.T) T {
	return func(t *testing.T) T {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
}

func ok(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func wantErr(t *testing.T, what string, err, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Errorf("%s: got %v, want %v", what, err, want)
	}
}

func seenBetween(t *testing.T, what string, first, last, wantFirst, wantLast time.Time) {
	t.Helper()
	if !first.Equal(wantFirst) || !last.Equal(wantLast) {
		t.Errorf("%s: seen %s to %s, want %s to %s", what, first, last, wantFirst, wantLast)
	}
}

func testAssetUpsert(t *testing.T, f fixture) {
	first := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1))(t)
	if first.ID == uuid.Nil || first.OrgID != f.org {
		t.Fatalf("new asset: %+v", first)
	}
	seenBetween(t, "new asset", first.FirstSeen, first.LastSeen, t1, t1)

	// The second scan sees it again, with a better name and an owner label.
	again := endpoint("shop.example.com:443")
	again.Name, again.Labels = "Shop", map[string]string{"team": "payments"}
	years := 10
	again.SecrecyYears = &years
	second := need(f.UpsertAsset(f.ctx, f.org, again, t2))(t)
	if second.ID != first.ID {
		t.Errorf("re-upsert made a new asset: %s then %s", first.ID, second.ID)
	}
	seenBetween(t, "re-upserted asset", second.FirstSeen, second.LastSeen, t1, t2)

	// An out-of-order write (an older run finishing late) never moves last-seen back.
	third := need(f.UpsertAsset(f.ctx, f.org, again, t1))(t)
	seenBetween(t, "late older write", third.FirstSeen, third.LastSeen, t1, t2)

	all := need(f.Assets(f.ctx, f.org, ""))(t)
	if len(all) != 1 {
		t.Fatalf("%d assets after three upserts of one, want 1", len(all))
	}
	got := need(f.Asset(f.ctx, f.org, first.ID))(t)
	if got.Name != "Shop" || got.Labels["team"] != "payments" || got.SecrecyYears == nil || *got.SecrecyYears != 10 {
		t.Errorf("the latest fields were not stored: %+v", got)
	}

	// A different natural key is a different asset; the type filter works.
	need(f.UpsertAsset(f.ctx, f.org, endpoint("vpn.example.com:443"), t1))(t)
	need(f.UpsertAsset(f.ctx, f.org, model.Asset{Type: model.AssetRepo, Natural: "github.com/acme/api"}, t1))(t)
	if n := len(need(f.Assets(f.ctx, f.org, model.AssetEndpoint))(t)); n != 2 {
		t.Errorf("%d endpoints, want 2", n)
	}
	if n := len(need(f.Assets(f.ctx, f.org, ""))(t)); n != 3 {
		t.Errorf("%d assets, want 3", n)
	}
	_, err := f.Asset(f.ctx, f.org, uuid.New())
	wantErr(t, "unknown asset", err, store.ErrNotFound)
}

// A certificate and its key are two assets joined by uses-key, and a renewed
// certificate that keeps its key points at the same Key asset
// (docs/ARCHITECTURE.md §5.1).
func testCertificateAndKey(t *testing.T, f fixture) {
	const spki, cert2025, cert2026 = "spki-aa", "cert-2025", "cert-2026"
	key := need(f.UpsertAsset(f.ctx, f.org, model.Asset{Type: model.AssetKey, Natural: spki}, t1))(t)
	oldCert := need(f.UpsertAsset(f.ctx, f.org, model.Asset{Type: model.AssetCertificate, Natural: cert2025}, t1))(t)
	ok(t, f.LinkAssets(f.ctx, f.org, oldCert.ID, key.ID, model.RelationUsesKey, t1))

	// Renewal: new certificate hash, same public key.
	newCert := need(f.UpsertAsset(f.ctx, f.org, model.Asset{Type: model.AssetCertificate, Natural: cert2026}, t2))(t)
	sameKey := need(f.UpsertAsset(f.ctx, f.org, model.Asset{Type: model.AssetKey, Natural: spki}, t2))(t)
	ok(t, f.LinkAssets(f.ctx, f.org, newCert.ID, sameKey.ID, model.RelationUsesKey, t2))

	if sameKey.ID != key.ID {
		t.Error("the renewed certificate's key became a second Key asset")
	}
	if newCert.ID == oldCert.ID || newCert.ID == key.ID {
		t.Error("the renewed certificate is not its own asset")
	}
	// The same string as a natural key of two types is two assets.
	clash := need(f.UpsertAsset(f.ctx, f.org, model.Asset{Type: model.AssetCertificate, Natural: spki}, t2))(t)
	if clash.ID == key.ID {
		t.Error("a certificate and a key with the same natural key were merged")
	}
	if n := len(need(f.Assets(f.ctx, f.org, model.AssetKey))(t)); n != 1 {
		t.Errorf("%d keys, want 1", n)
	}
	if n := len(need(f.Assets(f.ctx, f.org, model.AssetCertificate))(t)); n != 3 {
		t.Errorf("%d certificates, want 3", n)
	}
	links := need(f.AssetLinks(f.ctx, f.org))(t)
	if len(links) != 2 || links[0].To != key.ID || links[1].To != key.ID || links[0].From == links[1].From {
		t.Errorf("want both certificates linked to the one key, got %+v", links)
	}
	// Expiry findings stay per certificate.
	expiring := model.Finding{RuleID: "hygiene.cert.expiring", Severity: model.SeverityMedium, Wave: model.WaveNow, RiskScore: 40}
	expiring.AssetID = oldCert.ID
	a := need(f.UpsertFinding(f.ctx, f.org, expiring, t2))(t)
	expiring.AssetID = newCert.ID
	b := need(f.UpsertFinding(f.ctx, f.org, expiring, t2))(t)
	if a.ID == b.ID {
		t.Error("two certificates share one expiry finding")
	}
}

func testCryptoUseUpsert(t *testing.T, f fixture) {
	asset := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1))(t)
	run1, run2 := f.run(t), f.run(t)
	u := kex(asset.ID)
	u.LastScanRunID = run1
	first := need(f.UpsertCryptoUse(f.ctx, f.org, u, t1))(t)

	// Re-classified with a newer registry on the next run.
	u.Status, u.RegistryVersion, u.LastScanRunID = model.StatusHybrid, 2, run2
	second := need(f.UpsertCryptoUse(f.ctx, f.org, u, t2))(t)
	if second.ID != first.ID {
		t.Error("re-upsert made a new crypto use")
	}
	seenBetween(t, "crypto use", second.FirstSeen, second.LastSeen, t1, t2)

	// Each part of the key makes a different row.
	for name, change := range map[string]func(*model.CryptoUse){
		"algorithm": func(u *model.CryptoUse) { u.Algorithm = "x25519mlkem768" },
		"purpose":   func(u *model.CryptoUse) { u.Purpose = model.PurposeSignature },
		"context":   func(u *model.CryptoUse) { u.Context = model.ContextSupported },
	} {
		other := kex(asset.ID)
		change(&other)
		if got := need(f.UpsertCryptoUse(f.ctx, f.org, other, t2))(t); got.ID == first.ID {
			t.Errorf("a different %s was merged into the same crypto use", name)
		}
	}
	otherAsset := need(f.UpsertAsset(f.ctx, f.org, endpoint("vpn.example.com:443"), t1))(t)
	need(f.UpsertCryptoUse(f.ctx, f.org, kex(otherAsset.ID), t1))(t)

	mine := need(f.CryptoUses(f.ctx, f.org, asset.ID))(t)
	if len(mine) != 4 {
		t.Fatalf("%d crypto uses on the asset, want 4", len(mine))
	}
	if got := mine[0]; got.Status != model.StatusHybrid || got.RegistryVersion != 2 || got.LastScanRunID != run2 {
		t.Errorf("the latest classification was not stored: %+v", got)
	}
	if n := len(need(f.CryptoUses(f.ctx, f.org, uuid.Nil))(t)); n != 5 {
		t.Errorf("%d crypto uses in the organization, want 5", n)
	}
	_, err := f.UpsertCryptoUse(f.ctx, f.org, kex(uuid.New()), t1)
	wantErr(t, "crypto use on an unknown asset", err, store.ErrNotFound)
	_, err = f.CryptoUses(f.ctx, f.org, uuid.New())
	wantErr(t, "crypto uses of an unknown asset", err, store.ErrNotFound)
}

func testFindingUpsert(t *testing.T, f fixture) {
	asset := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1))(t)
	use := need(f.UpsertCryptoUse(f.ctx, f.org, kex(asset.ID), t1))(t)
	supported := kex(asset.ID)
	supported.Context = model.ContextSupported
	use2 := need(f.UpsertCryptoUse(f.ctx, f.org, supported, t1))(t)

	in := classicalOnly(asset.ID, use.ID)
	in.Status = model.FindingAccepted // callers cannot set the status through an upsert
	first := need(f.UpsertFinding(f.ctx, f.org, in, t1))(t)
	if first.Status != model.FindingOpen {
		t.Errorf("a new finding is %q, want open", first.Status)
	}

	// The next scan rescores it and ties it to one more crypto use.
	in = classicalOnly(asset.ID, use.ID, use2.ID)
	in.RiskScore, in.Severity = 91, model.SeverityCritical
	second := need(f.UpsertFinding(f.ctx, f.org, in, t2))(t)
	if second.ID != first.ID {
		t.Error("re-upsert made a new finding")
	}
	seenBetween(t, "finding", second.FirstSeen, second.LastSeen, t1, t2)

	all := need(f.Findings(f.ctx, f.org))(t)
	if len(all) != 1 {
		t.Fatalf("%d findings after two upserts of one, want 1", len(all))
	}
	got := all[0]
	if got.RiskScore != 91 || got.Severity != model.SeverityCritical || len(got.CryptoUseIDs) != 2 {
		t.Errorf("the latest score and crypto uses were not stored: %+v", got)
	}
	if got.RiskFactors != in.RiskFactors || got.Title != in.Title || got.Recommendation != in.Recommendation || got.Wave != in.Wave {
		t.Errorf("fields lost: %+v", got)
	}

	// Another rule on the same asset is another finding.
	other := classicalOnly(asset.ID)
	other.RuleID = "hygiene.tls.old-version"
	if got := need(f.UpsertFinding(f.ctx, f.org, other, t2))(t); got.ID == first.ID {
		t.Error("two rules share one finding")
	}

	_, err := f.UpsertFinding(f.ctx, f.org, classicalOnly(uuid.New()), t1)
	wantErr(t, "finding on an unknown asset", err, store.ErrNotFound)
	_, err = f.UpsertFinding(f.ctx, f.org, classicalOnly(asset.ID, uuid.New()), t1)
	wantErr(t, "finding with an unknown crypto use", err, store.ErrNotFound)
	// A finding only cites crypto uses of its own asset.
	elsewhere := need(f.UpsertAsset(f.ctx, f.org, endpoint("vpn.example.com:443"), t1))(t)
	_, err = f.UpsertFinding(f.ctx, f.org, classicalOnly(elsewhere.ID, use.ID), t1)
	wantErr(t, "finding citing another asset's crypto use", err, store.ErrInvalid)
	if n := len(need(f.Findings(f.ctx, f.org))(t)); n != 2 {
		t.Errorf("%d findings after rejected writes, want 2", n)
	}
}

func testEvidence(t *testing.T, f fixture) {
	asset := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1))(t)
	use := need(f.UpsertCryptoUse(f.ctx, f.org, kex(asset.ID), t1))(t)
	ev := func(source, group string, at time.Time) model.Evidence {
		return model.Evidence{
			CryptoUseID: use.ID, Source: source, ObservationID: uuid.New(), ObservedAt: at,
			Excerpt: json.RawMessage(`{"group":"` + group + `"}`),
		}
	}
	ok(t, f.SetEvidence(f.ctx, f.org, ev("external.tls", "X25519", t1)))
	ok(t, f.SetEvidence(f.ctx, f.org, ev("external.tls", "P-256", t2)))
	ok(t, f.SetEvidence(f.ctx, f.org, ev("external.tls", "stale", t1))) // older, arrives late
	ok(t, f.SetEvidence(f.ctx, f.org, ev("aws.elb", "X25519", t1)))

	got := need(f.Evidence(f.ctx, f.org, use.ID))(t)
	if len(got) != 2 {
		t.Fatalf("%d evidence rows, want one per source (2): %+v", len(got), got)
	}
	if got[0].Source != "external.tls" || !got[0].ObservedAt.Equal(t2) || !json.Valid(got[0].Excerpt) {
		t.Errorf("want the latest external.tls excerpt, got %+v", got[0])
	}
	var excerpt struct{ Group string }
	if err := json.Unmarshal(got[0].Excerpt, &excerpt); err != nil || excerpt.Group != "P-256" {
		t.Errorf("excerpt %s (%v), want group P-256", got[0].Excerpt, err)
	}
	if got[0].ID == uuid.Nil || got[0].ID == got[1].ID {
		t.Errorf("evidence IDs: %s, %s", got[0].ID, got[1].ID)
	}

	// uuid.Nil lists every use's evidence, of this organization only.
	other := need(f.UpsertCryptoUse(f.ctx, f.org, model.CryptoUse{
		AssetID: asset.ID, Algorithm: "rsa-2048", Purpose: model.PurposeSignature, Status: model.StatusVulnerable, Context: model.ContextCertKey,
	}, t1))(t)
	ok(t, f.SetEvidence(f.ctx, f.org, model.Evidence{
		CryptoUseID: other.ID, Source: "external.tls", ObservationID: uuid.New(), ObservedAt: t1, Excerpt: json.RawMessage(`{}`),
	}))
	if all := need(f.Evidence(f.ctx, f.org, uuid.Nil))(t); len(all) != 3 || all[2].CryptoUseID != other.ID {
		t.Errorf("evidence of every use: %+v", all)
	}
	if none := need(f.Evidence(f.ctx, f.other, uuid.Nil))(t); len(none) != 0 {
		t.Errorf("another organization sees evidence: %+v", none)
	}

	e := ev("external.tls", "X25519", t1)
	e.CryptoUseID = uuid.New()
	wantErr(t, "evidence for an unknown crypto use", f.SetEvidence(f.ctx, f.org, e), store.ErrNotFound)
	_, err := f.Evidence(f.ctx, f.org, uuid.New())
	wantErr(t, "evidence of an unknown crypto use", err, store.ErrNotFound)
}

func testLinks(t *testing.T, f fixture) {
	ep := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1))(t)
	cert := need(f.UpsertAsset(f.ctx, f.org, model.Asset{Type: model.AssetCertificate, Natural: "cert-1"}, t1))(t)
	ok(t, f.LinkAssets(f.ctx, f.org, ep.ID, cert.ID, model.RelationPresents, t1))
	ok(t, f.LinkAssets(f.ctx, f.org, ep.ID, cert.ID, model.RelationPresents, t2))
	ok(t, f.LinkAssets(f.ctx, f.org, cert.ID, ep.ID, model.RelationPresents, t2))       // direction matters
	ok(t, f.LinkAssets(f.ctx, f.org, ep.ID, cert.ID, model.RelationTerminatesWith, t2)) // so does the relation

	links := need(f.AssetLinks(f.ctx, f.org))(t)
	if len(links) != 3 {
		t.Fatalf("%d links, want 3: %+v", len(links), links)
	}
	if l := links[0]; l.From != ep.ID || l.To != cert.ID || l.Relation != model.RelationPresents {
		t.Errorf("first link: %+v", l)
	}
	seenBetween(t, "repeated link", links[0].FirstSeen, links[0].LastSeen, t1, t2)

	wantErr(t, "link to an unknown asset", f.LinkAssets(f.ctx, f.org, ep.ID, uuid.New(), model.RelationPresents, t1), store.ErrNotFound)
	wantErr(t, "link from an unknown asset", f.LinkAssets(f.ctx, f.org, uuid.New(), cert.ID, model.RelationPresents, t1), store.ErrNotFound)
}

func testAssetSources(t *testing.T, f fixture) {
	asset := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1))(t)
	domain, aws := f.source(t, f.org), f.source(t, f.org)
	run1, run2, run3 := f.runAt(t, f.org, domain, t1), f.runAt(t, f.org, domain, t2), f.runAt(t, f.org, aws, t2)
	ok(t, f.RecordAssetSource(f.ctx, f.org, asset.ID, domain, run1))
	ok(t, f.RecordAssetSource(f.ctx, f.org, asset.ID, domain, run2))
	ok(t, f.RecordAssetSource(f.ctx, f.org, asset.ID, aws, run3))

	got := need(f.AssetSources(f.ctx, f.org, asset.ID))(t)
	if len(got) != 2 {
		t.Fatalf("%d sources, want 2: %+v", len(got), got)
	}
	if want := (model.AssetSource{AssetID: asset.ID, SourceID: domain, FirstScanRunID: run1, LastScanRunID: run2}); got[0] != want {
		t.Errorf("got %+v, want %+v", got[0], want)
	}
	if got[1].SourceID != aws || got[1].FirstScanRunID != run3 {
		t.Errorf("second source: %+v", got[1])
	}
	wantErr(t, "source of an unknown asset", f.RecordAssetSource(f.ctx, f.org, uuid.New(), domain, run1), store.ErrNotFound)
	_, err := f.AssetSources(f.ctx, f.org, uuid.New())
	wantErr(t, "sources of an unknown asset", err, store.ErrNotFound)
}

func observation(host string) model.Observation {
	return model.Observation{
		Source: "external.tls", ObservedAt: t1, Kind: model.ObsTLSHandshake, PayloadVersion: 1,
		Subject: model.SubjectRef{Host: host, Port: 443},
		Payload: json.RawMessage(`{"host":"` + host + `","port":443}`),
	}
}

func testObservations(t *testing.T, f fixture) {
	run1, run2 := f.run(t), f.run(t)
	a := need(f.AddObservation(f.ctx, f.org, run1, observation("a.example.com")))(t)
	b := need(f.AddObservation(f.ctx, f.org, run1, observation("a.example.com")))(t) // same fact twice: two rows
	need(f.AddObservation(f.ctx, f.org, run1, observation("b.example.com")))(t)
	need(f.AddObservation(f.ctx, f.org, run2, observation("a.example.com")))(t)
	if a == uuid.Nil || a == b {
		t.Errorf("observation IDs: %s, %s", a, b)
	}
	got := need(f.Observations(f.ctx, f.org, run1))(t)
	if len(got) != 3 {
		t.Fatalf("%d observations in run 1, want 3", len(got))
	}
	// Evidence refers to observations by these IDs.
	if got[0].ID != a || got[1].ID != b {
		t.Errorf("stored IDs %s, %s; AddObservation returned %s, %s", got[0].ID, got[1].ID, a, b)
	}
	o := got[2]
	if o.Subject.Host != "b.example.com" || o.Kind != model.ObsTLSHandshake || o.Source != "external.tls" ||
		o.PayloadVersion != 1 || !o.ObservedAt.Equal(t1) {
		t.Errorf("observation changed in storage: %+v", o)
	}
	var p struct{ Host string }
	if err := json.Unmarshal(o.Payload, &p); err != nil || p.Host != "b.example.com" {
		t.Errorf("payload %s (%v)", o.Payload, err)
	}
	if n := len(need(f.Observations(f.ctx, f.org, uuid.New()))(t)); n != 0 {
		t.Errorf("%d observations in an unknown run, want 0", n)
	}
}

// Scanning an unchanged target twice adds observations and nothing else.
func testRescan(t *testing.T, f fixture) {
	source := f.source(t, f.org)
	scan := func(at time.Time) {
		run := f.runAt(t, f.org, source, at)
		obsID := need(f.AddObservation(f.ctx, f.org, run, observation("shop.example.com")))(t)
		ep := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), at))(t)
		cert := need(f.UpsertAsset(f.ctx, f.org, model.Asset{Type: model.AssetCertificate, Natural: "cert-1"}, at))(t)
		key := need(f.UpsertAsset(f.ctx, f.org, model.Asset{Type: model.AssetKey, Natural: "spki-1"}, at))(t)
		for _, a := range []model.Asset{ep, cert, key} {
			ok(t, f.RecordAssetSource(f.ctx, f.org, a.ID, source, run))
		}
		ok(t, f.LinkAssets(f.ctx, f.org, ep.ID, cert.ID, model.RelationPresents, at))
		ok(t, f.LinkAssets(f.ctx, f.org, cert.ID, key.ID, model.RelationUsesKey, at))
		use := need(f.UpsertCryptoUse(f.ctx, f.org, kex(ep.ID), at))(t)
		ok(t, f.SetEvidence(f.ctx, f.org, model.Evidence{
			CryptoUseID: use.ID, Source: "external.tls", ObservationID: obsID, ObservedAt: at, Excerpt: json.RawMessage(`{}`),
		}))
		need(f.UpsertFinding(f.ctx, f.org, classicalOnly(ep.ID, use.ID), at))(t)
	}
	type counts struct{ assets, links, uses, evidence, findings, sources int }
	count := func() counts {
		assets := need(f.Assets(f.ctx, f.org, ""))(t)
		uses := need(f.CryptoUses(f.ctx, f.org, uuid.Nil))(t)
		c := counts{
			assets: len(assets), uses: len(uses),
			links:    len(need(f.AssetLinks(f.ctx, f.org))(t)),
			findings: len(need(f.Findings(f.ctx, f.org))(t)),
		}
		for _, u := range uses {
			c.evidence += len(need(f.Evidence(f.ctx, f.org, u.ID))(t))
		}
		for _, a := range assets {
			c.sources += len(need(f.AssetSources(f.ctx, f.org, a.ID))(t))
		}
		return c
	}

	scan(t1)
	before := count()
	if want := (counts{assets: 3, links: 2, uses: 1, evidence: 1, findings: 1, sources: 3}); before != want {
		t.Fatalf("after one scan: %+v, want %+v", before, want)
	}
	scan(t2)
	if after := count(); after != before {
		t.Errorf("the second scan changed the row counts: %+v, was %+v", after, before)
	}
	for _, a := range need(f.Assets(f.ctx, f.org, ""))(t) {
		seenBetween(t, "asset "+a.Natural, a.FirstSeen, a.LastSeen, t1, t2)
	}
	for _, x := range need(f.Findings(f.ctx, f.org))(t) {
		seenBetween(t, "finding", x.FirstSeen, x.LastSeen, t1, t2)
	}
	for _, x := range need(f.CryptoUses(f.ctx, f.org, uuid.Nil))(t) {
		seenBetween(t, "crypto use", x.FirstSeen, x.LastSeen, t1, t2)
	}
}

func testIsolation(t *testing.T, f fixture) {
	// Both organizations scan the same host.
	mine := need(f.UpsertAsset(f.ctx, f.org, endpoint("shared.example.com:443"), t1))(t)
	theirs := need(f.UpsertAsset(f.ctx, f.other, endpoint("shared.example.com:443"), t2))(t)
	if mine.ID == theirs.ID {
		t.Fatal("two organizations share one asset row")
	}
	use := need(f.UpsertCryptoUse(f.ctx, f.org, kex(mine.ID), t1))(t)
	source := f.source(t, f.org)
	run := f.runAt(t, f.org, source, t1)
	need(f.AddObservation(f.ctx, f.org, run, observation("shared.example.com")))(t)
	finding := need(f.UpsertFinding(f.ctx, f.org, classicalOnly(mine.ID, use.ID), t1))(t)
	ok(t, f.RecordAssetSource(f.ctx, f.org, mine.ID, source, run))
	ok(t, f.SetEvidence(f.ctx, f.org, model.Evidence{CryptoUseID: use.ID, Source: "external.tls", ObservedAt: t1}))
	cert := need(f.UpsertAsset(f.ctx, f.org, model.Asset{Type: model.AssetCertificate, Natural: "cert-1"}, t1))(t)
	ok(t, f.LinkAssets(f.ctx, f.org, mine.ID, cert.ID, model.RelationPresents, t1))

	// The other organization cannot read any of it...
	_, err := f.Asset(f.ctx, f.other, mine.ID)
	wantErr(t, "read another organization's asset", err, store.ErrNotFound)
	_, err = f.CryptoUses(f.ctx, f.other, mine.ID)
	wantErr(t, "list another organization's crypto uses", err, store.ErrNotFound)
	_, err = f.Evidence(f.ctx, f.other, use.ID)
	wantErr(t, "list another organization's evidence", err, store.ErrNotFound)
	_, err = f.AssetSources(f.ctx, f.other, mine.ID)
	wantErr(t, "list another organization's asset sources", err, store.ErrNotFound)
	if got := need(f.Assets(f.ctx, f.other, ""))(t); len(got) != 1 || got[0].ID != theirs.ID {
		t.Errorf("the other organization lists %+v", got)
	}
	for what, n := range map[string]int{
		"crypto uses":  len(need(f.CryptoUses(f.ctx, f.other, uuid.Nil))(t)),
		"findings":     len(need(f.Findings(f.ctx, f.other))(t)),
		"links":        len(need(f.AssetLinks(f.ctx, f.other))(t)),
		"observations": len(need(f.Observations(f.ctx, f.other, run))(t)),
	} {
		if n != 0 {
			t.Errorf("the other organization sees %d %s", n, what)
		}
	}

	// ...or write to it, even knowing the IDs.
	_, err = f.UpsertCryptoUse(f.ctx, f.other, kex(mine.ID), t2)
	wantErr(t, "crypto use on another organization's asset", err, store.ErrNotFound)
	_, err = f.UpsertFinding(f.ctx, f.other, classicalOnly(mine.ID), t2)
	wantErr(t, "finding on another organization's asset", err, store.ErrNotFound)
	_, err = f.UpsertFinding(f.ctx, f.other, classicalOnly(theirs.ID, use.ID), t2)
	wantErr(t, "finding citing another organization's crypto use", err, store.ErrNotFound)
	wantErr(t, "evidence on another organization's crypto use",
		f.SetEvidence(f.ctx, f.other, model.Evidence{CryptoUseID: use.ID, Source: "external.tls", ObservedAt: t2}), store.ErrNotFound)
	wantErr(t, "source on another organization's asset",
		f.RecordAssetSource(f.ctx, f.other, mine.ID, source, run), store.ErrNotFound)
	// A source, a run or a finding of the first organization is unknown to the other.
	_, err = f.Source(f.ctx, f.other, source)
	wantErr(t, "read another organization's source", err, store.ErrNotFound)
	_, err = f.ScanRun(f.ctx, f.other, run)
	wantErr(t, "read another organization's run", err, store.ErrNotFound)
	_, err = f.ScanRuns(f.ctx, f.other, source)
	wantErr(t, "list another organization's runs", err, store.ErrNotFound)
	_, err = f.CreateScanRun(f.ctx, f.other, source, 1, 1, t2)
	wantErr(t, "run of another organization's source", err, store.ErrNotFound)
	_, err = f.FinishScanRun(f.ctx, f.other, run, store.FinishScan{Status: model.ScanSucceeded, At: t2})
	wantErr(t, "finish another organization's run", err, store.ErrNotFound)
	_, err = f.AddObservation(f.ctx, f.other, run, observation("shared.example.com"))
	wantErr(t, "observation in another organization's run", err, store.ErrNotFound)
	_, err = f.FindingEvents(f.ctx, f.other, finding.ID)
	wantErr(t, "history of another organization's finding", err, store.ErrNotFound)
	_, err = f.AcceptFinding(f.ctx, f.other, finding.ID, store.Acceptance{Note: "x", At: t1, ExpiresAt: t2})
	wantErr(t, "accept another organization's finding", err, store.ErrNotFound)
	if n := len(need(f.Sources(f.ctx, f.other))(t)); n != 0 {
		t.Errorf("the other organization sees %d sources", n)
	}
	// The same source may exist in both.
	need(f.CreateSource(f.ctx, f.org, model.Source{Kind: "domain", Ref: "shared.example.com"}, t1))(t)
	need(f.CreateSource(f.ctx, f.other, model.Source{Kind: "domain", Ref: "shared.example.com"}, t1))(t)
	wantErr(t, "link into another organization",
		f.LinkAssets(f.ctx, f.other, theirs.ID, mine.ID, model.RelationPresents, t2), store.ErrNotFound)
	wantErr(t, "link out of another organization",
		f.LinkAssets(f.ctx, f.other, mine.ID, theirs.ID, model.RelationPresents, t2), store.ErrNotFound)

	// Nothing of the first organization changed.
	got := need(f.Asset(f.ctx, f.org, mine.ID))(t)
	seenBetween(t, "first organization's asset", got.FirstSeen, got.LastSeen, t1, t1)
	if n := len(need(f.CryptoUses(f.ctx, f.org, uuid.Nil))(t)); n != 1 {
		t.Errorf("first organization has %d crypto uses, want 1", n)
	}
	if n := len(need(f.AssetLinks(f.ctx, f.org))(t)); n != 1 {
		t.Errorf("first organization has %d links, want 1", n)
	}
}

func testInvalid(t *testing.T, f fixture) {
	asset := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1))(t)
	use := need(f.UpsertCryptoUse(f.ctx, f.org, kex(asset.ID), t1))(t)
	var zero time.Time

	_, err := f.UpsertAsset(f.ctx, f.org, model.Asset{Type: "mainframe", Natural: "x"}, t1)
	wantErr(t, "unknown asset type", err, store.ErrInvalid)
	_, err = f.UpsertAsset(f.ctx, f.org, model.Asset{Type: model.AssetEndpoint}, t1)
	wantErr(t, "asset without a natural key", err, store.ErrInvalid)
	_, err = f.UpsertAsset(f.ctx, f.org, endpoint("x:1"), zero)
	wantErr(t, "asset without a time", err, store.ErrInvalid)

	for name, change := range map[string]func(*model.CryptoUse){
		"no algorithm":   func(u *model.CryptoUse) { u.Algorithm = "" },
		"no purpose":     func(u *model.CryptoUse) { u.Purpose = "" },
		"no status":      func(u *model.CryptoUse) { u.Status = "" },
		"no context":     func(u *model.CryptoUse) { u.Context = "" },
		"confidence > 1": func(u *model.CryptoUse) { u.Confidence = 1.5 },
		"confidence < 0": func(u *model.CryptoUse) { u.Confidence = -.1 },
	} {
		u := kex(asset.ID)
		change(&u)
		_, err := f.UpsertCryptoUse(f.ctx, f.org, u, t1)
		wantErr(t, "crypto use: "+name, err, store.ErrInvalid)
	}
	_, err = f.UpsertCryptoUse(f.ctx, f.org, kex(asset.ID), zero)
	wantErr(t, "crypto use without a time", err, store.ErrInvalid)

	for name, change := range map[string]func(*model.Finding){
		"no rule":     func(x *model.Finding) { x.RuleID = "" },
		"no severity": func(x *model.Finding) { x.Severity = "" },
		"no wave":     func(x *model.Finding) { x.Wave = "" },
		"score > 100": func(x *model.Finding) { x.RiskScore = 100.5 },
		"score < 0":   func(x *model.Finding) { x.RiskScore = -1 },
	} {
		x := classicalOnly(asset.ID, use.ID)
		change(&x)
		_, err := f.UpsertFinding(f.ctx, f.org, x, t1)
		wantErr(t, "finding: "+name, err, store.ErrInvalid)
	}
	_, err = f.UpsertFinding(f.ctx, f.org, classicalOnly(asset.ID), zero)
	wantErr(t, "finding without a time", err, store.ErrInvalid)

	other := need(f.UpsertAsset(f.ctx, f.org, endpoint("vpn.example.com:443"), t1))(t)
	wantErr(t, "link without a relation", f.LinkAssets(f.ctx, f.org, asset.ID, other.ID, "", t1), store.ErrInvalid)
	wantErr(t, "link to itself", f.LinkAssets(f.ctx, f.org, asset.ID, asset.ID, model.RelationPresents, t1), store.ErrInvalid)
	wantErr(t, "link without a time", f.LinkAssets(f.ctx, f.org, asset.ID, other.ID, model.RelationPresents, zero), store.ErrInvalid)

	wantErr(t, "asset source without a source", f.RecordAssetSource(f.ctx, f.org, asset.ID, uuid.Nil, uuid.New()), store.ErrInvalid)
	wantErr(t, "asset source without a run", f.RecordAssetSource(f.ctx, f.org, asset.ID, uuid.New(), uuid.Nil), store.ErrInvalid)
	wantErr(t, "evidence that is not JSON", f.SetEvidence(f.ctx, f.org, model.Evidence{
		CryptoUseID: use.ID, Source: "external.tls", ObservedAt: t1, Excerpt: json.RawMessage(`{"group":`),
	}), store.ErrInvalid)

	wantErr(t, "evidence without a source",
		f.SetEvidence(f.ctx, f.org, model.Evidence{CryptoUseID: use.ID, ObservedAt: t1}), store.ErrInvalid)
	wantErr(t, "evidence without a time",
		f.SetEvidence(f.ctx, f.org, model.Evidence{CryptoUseID: use.ID, Source: "external.tls"}), store.ErrInvalid)

	run := f.run(t)
	for name, change := range map[string]func(*model.Observation){
		"bad payload": func(o *model.Observation) { o.Payload = json.RawMessage(`{"host":`) },
		"no source":   func(o *model.Observation) { o.Source = "" },
		"no kind":     func(o *model.Observation) { o.Kind = "" },
		"no version":  func(o *model.Observation) { o.PayloadVersion = 0 },
		"no time":     func(o *model.Observation) { o.ObservedAt = zero },
	} {
		o := observation("a.example.com")
		change(&o)
		_, err := f.AddObservation(f.ctx, f.org, run, o)
		wantErr(t, "observation: "+name, err, store.ErrInvalid)
	}
	_, err = f.AddObservation(f.ctx, f.org, uuid.Nil, observation("a.example.com"))
	wantErr(t, "observation without a run", err, store.ErrInvalid)

	// Rejected writes stored nothing.
	if n := len(need(f.Assets(f.ctx, f.org, ""))(t)); n != 2 {
		t.Errorf("%d assets, want 2", n)
	}
	if n := len(need(f.CryptoUses(f.ctx, f.org, uuid.Nil))(t)); n != 1 {
		t.Errorf("%d crypto uses, want 1", n)
	}
	for what, n := range map[string]int{
		"findings":     len(need(f.Findings(f.ctx, f.org))(t)),
		"links":        len(need(f.AssetLinks(f.ctx, f.org))(t)),
		"observations": len(need(f.Observations(f.ctx, f.org, run))(t)),
		"evidence":     len(need(f.Evidence(f.ctx, f.org, use.ID))(t)),
		"sources":      len(need(f.AssetSources(f.ctx, f.org, asset.ID))(t)),
	} {
		if n != 0 {
			t.Errorf("%d %s were stored by rejected writes", n, what)
		}
	}
}

// Callers cannot change stored rows through what they passed in or got back.
func testCopies(t *testing.T, f fixture) {
	in := endpoint("shop.example.com:443")
	in.Labels = map[string]string{"team": "payments"}
	out := need(f.UpsertAsset(f.ctx, f.org, in, t1))(t)
	in.Labels["team"] = "changed-input"
	out.Labels["team"] = "changed-output"
	if got := need(f.Asset(f.ctx, f.org, out.ID))(t); got.Labels["team"] != "payments" {
		t.Errorf("stored labels changed to %q", got.Labels["team"])
	}

	use := need(f.UpsertCryptoUse(f.ctx, f.org, kex(out.ID), t1))(t)
	ids := []uuid.UUID{use.ID}
	finding := need(f.UpsertFinding(f.ctx, f.org, classicalOnly(out.ID, ids...), t1))(t)
	ids[0], finding.CryptoUseIDs[0] = uuid.New(), uuid.New()
	if got := need(f.Findings(f.ctx, f.org))(t); got[0].CryptoUseIDs[0] != use.ID {
		t.Error("stored crypto use IDs changed")
	}

	payload := json.RawMessage(`{"host":"a"}`)
	o := observation("a")
	o.Payload = payload
	run := f.run(t)
	need(f.AddObservation(f.ctx, f.org, run, o))(t)
	payload[2] = 'X'
	if got := need(f.Observations(f.ctx, f.org, run))(t); !json.Valid(got[0].Payload) || string(got[0].Payload) == string(payload) {
		t.Errorf("stored payload changed to %s", got[0].Payload)
	}
}

func testConcurrent(t *testing.T, f fixture) {
	const workers = 16
	run := f.run(t)
	var wg sync.WaitGroup
	ids := make([]uuid.UUID, workers)
	errs := make([]error, workers)
	for i := range workers {
		wg.Go(func() {
			a, err := f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1.Add(time.Duration(i)*time.Minute))
			if err != nil {
				errs[i] = err
				return
			}
			ids[i] = a.ID
			u, err := f.UpsertCryptoUse(f.ctx, f.org, kex(a.ID), t1)
			if err != nil {
				errs[i] = err
				return
			}
			if _, err := f.UpsertFinding(f.ctx, f.org, classicalOnly(a.ID, u.ID), t1); err != nil {
				errs[i] = err
				return
			}
			if _, err := f.AddObservation(f.ctx, f.org, run, observation("shop.example.com")); err != nil {
				errs[i] = err
			}
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil {
			t.Fatalf("worker %d: %v", i, err)
		}
		if ids[i] != ids[0] {
			t.Fatalf("workers got different asset IDs: %s and %s", ids[0], ids[i])
		}
	}
	assets := need(f.Assets(f.ctx, f.org, ""))(t)
	uses := need(f.CryptoUses(f.ctx, f.org, uuid.Nil))(t)
	findings := need(f.Findings(f.ctx, f.org))(t)
	if len(assets) != 1 || len(uses) != 1 || len(findings) != 1 {
		t.Fatalf("%d assets, %d crypto uses, %d findings; want 1 of each", len(assets), len(uses), len(findings))
	}
	seenBetween(t, "asset", assets[0].FirstSeen, assets[0].LastSeen, t1, t1.Add((workers-1)*time.Minute))
	if events := need(f.FindingEvents(f.ctx, f.org, findings[0].ID))(t); len(events) != 1 {
		t.Errorf("%d events for a finding opened once, want 1", len(events))
	}
	if n := len(need(f.Observations(f.ctx, f.org, run))(t)); n != workers {
		t.Errorf("%d observations, want %d", n, workers)
	}
}

func testSources(t *testing.T, f fixture) {
	years := 25
	verified := t1
	in := model.Source{
		Kind: "domain", Ref: "example.com", DisplayName: "Example", DefaultSecrecyYears: &years,
		VerifyToken: "tok", VerifiedAt: &verified,
	}
	src := need(f.CreateSource(f.ctx, f.org, in, t1))(t)
	if src.ID == uuid.Nil || src.OrgID != f.org || !src.CreatedAt.Equal(t1) {
		t.Fatalf("new source: %+v", src)
	}
	got := need(f.Source(f.ctx, f.org, src.ID))(t)
	if got.Kind != "domain" || got.Ref != "example.com" || got.DisplayName != "Example" || got.VerifyToken != "tok" ||
		got.DefaultSecrecyYears == nil || *got.DefaultSecrecyYears != 25 || got.VerifiedAt == nil || !got.VerifiedAt.Equal(t1) {
		t.Errorf("source changed in storage: %+v", got)
	}
	_, err := f.CreateSource(f.ctx, f.org, in, t2)
	wantErr(t, "the same source twice", err, store.ErrConflict)
	need(f.CreateSource(f.ctx, f.org, model.Source{Kind: "repo", Ref: "example.com"}, t2))(t) // another kind is another source
	if all := need(f.Sources(f.ctx, f.org))(t); len(all) != 2 || all[0].ID != src.ID {
		t.Errorf("sources: %+v", all)
	}
	_, err = f.Source(f.ctx, f.org, uuid.New())
	wantErr(t, "an unknown source", err, store.ErrNotFound)

	negative := -1
	for name, bad := range map[string]model.Source{
		"no kind":          {Ref: "example.org"},
		"no ref":           {Kind: "domain"},
		"negative secrecy": {Kind: "domain", Ref: "example.org", DefaultSecrecyYears: &negative},
	} {
		_, err := f.CreateSource(f.ctx, f.org, bad, t1)
		wantErr(t, "source: "+name, err, store.ErrInvalid)
	}
	_, err = f.CreateSource(f.ctx, f.org, model.Source{Kind: "domain", Ref: "example.org"}, time.Time{})
	wantErr(t, "source without a time", err, store.ErrInvalid)
}

func testScanRuns(t *testing.T, f fixture) {
	source := f.source(t, f.org)
	run := need(f.CreateScanRun(f.ctx, f.org, source, 3, 2, t1))(t)
	if run.Status != model.ScanQueued || run.StartedAt != nil || run.FinishedAt != nil || run.SourceID != source ||
		run.RegistryVersion != 3 || run.RulesVersion != 2 || !run.CreatedAt.Equal(t1) {
		t.Fatalf("new run: %+v", run)
	}
	finish := store.FinishScan{Status: model.ScanPartial, Counts: json.RawMessage(`{"errors":1}`), Error: "one host timed out", At: t2}
	_, err := f.FinishScanRun(f.ctx, f.org, run.ID, finish)
	wantErr(t, "finish a run that never started", err, store.ErrConflict)

	started := need(f.StartScanRun(f.ctx, f.org, run.ID, t1.Add(time.Minute)))(t)
	if started.Status != model.ScanRunning || started.StartedAt == nil || !started.StartedAt.Equal(t1.Add(time.Minute)) {
		t.Errorf("started run: %+v", started)
	}
	_, err = f.StartScanRun(f.ctx, f.org, run.ID, t2)
	wantErr(t, "start a run twice", err, store.ErrConflict)

	for name, bad := range map[string]store.FinishScan{
		"still running": {Status: model.ScanRunning, At: t2},
		"no status":     {At: t2},
		"no time":       {Status: model.ScanSucceeded},
		"bad counts":    {Status: model.ScanSucceeded, At: t2, Counts: json.RawMessage(`{`)},
	} {
		_, err := f.FinishScanRun(f.ctx, f.org, run.ID, bad)
		wantErr(t, "finish: "+name, err, store.ErrInvalid)
	}
	need(f.FinishScanRun(f.ctx, f.org, run.ID, finish))(t)
	got := need(f.ScanRun(f.ctx, f.org, run.ID))(t)
	var counts struct{ Errors int }
	if got.Status != model.ScanPartial || got.FinishedAt == nil || !got.FinishedAt.Equal(t2) || got.Error != "one host timed out" ||
		json.Unmarshal(got.Counts, &counts) != nil || counts.Errors != 1 {
		t.Errorf("finished run: %+v", got)
	}
	_, err = f.FinishScanRun(f.ctx, f.org, run.ID, finish)
	wantErr(t, "finish a run twice", err, store.ErrConflict)
	_, err = f.StartScanRun(f.ctx, f.org, run.ID, t2)
	wantErr(t, "restart a finished run", err, store.ErrConflict)

	second := need(f.CreateScanRun(f.ctx, f.org, source, 3, 2, t2))(t)
	if runs := need(f.ScanRuns(f.ctx, f.org, source))(t); len(runs) != 2 || runs[0].ID != run.ID || runs[1].ID != second.ID {
		t.Errorf("runs of the source: %+v", runs)
	}

	_, err = f.CreateScanRun(f.ctx, f.org, uuid.New(), 1, 1, t1)
	wantErr(t, "run of an unknown source", err, store.ErrNotFound)
	_, err = f.CreateScanRun(f.ctx, f.org, source, 0, 1, t1)
	wantErr(t, "run without a registry version", err, store.ErrInvalid)
	_, err = f.CreateScanRun(f.ctx, f.org, source, 1, 1, time.Time{})
	wantErr(t, "run without a time", err, store.ErrInvalid)
	_, err = f.StartScanRun(f.ctx, f.org, uuid.New(), t1)
	wantErr(t, "start an unknown run", err, store.ErrNotFound)
	_, err = f.StartScanRun(f.ctx, f.org, second.ID, time.Time{})
	wantErr(t, "start without a time", err, store.ErrInvalid)
	_, err = f.FinishScanRun(f.ctx, f.org, uuid.New(), finish)
	wantErr(t, "finish an unknown run", err, store.ErrNotFound)
	_, err = f.ScanRun(f.ctx, f.org, uuid.New())
	wantErr(t, "an unknown run", err, store.ErrNotFound)
	_, err = f.ScanRuns(f.ctx, f.org, uuid.New())
	wantErr(t, "runs of an unknown source", err, store.ErrNotFound)
}

func kinds(events []model.FindingEvent) []model.FindingEventKind {
	var out []model.FindingEventKind
	for _, e := range events {
		out = append(out, e.Kind)
	}
	return out
}

func (f fixture) finding(t *testing.T, id uuid.UUID) model.Finding {
	t.Helper()
	for _, x := range need(f.Findings(f.ctx, f.org))(t) {
		if x.ID == id {
			return x
		}
	}
	t.Fatalf("finding %s is gone", id)
	return model.Finding{}
}

func wantKinds(t *testing.T, f fixture, finding uuid.UUID, want ...model.FindingEventKind) {
	t.Helper()
	got := kinds(need(f.FindingEvents(f.ctx, f.org, finding))(t))
	if len(got) != len(want) {
		t.Errorf("finding history %v, want %v", got, want)
		return
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("finding history %v, want %v", got, want)
			return
		}
	}
}

// docs/RISK_MODEL.md §6: the run-1/run-2 cases.
func testResolution(t *testing.T, f fixture) {
	source := f.source(t, f.org)
	asset := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1))(t)
	report := func(run uuid.UUID, rule string, at time.Time) model.Finding {
		t.Helper()
		in := classicalOnly(asset.ID)
		in.RuleID, in.LastScanRunID = rule, run
		return need(f.UpsertFinding(f.ctx, f.org, in, at))(t)
	}
	at := func(days int) time.Time { return t1.AddDate(0, 0, days) }

	// Run 1 reports two findings.
	run1 := f.runAt(t, f.org, source, at(0))
	stays := report(run1, "pq.kex.classical-only", at(0))
	goes := report(run1, "hygiene.tls.old-version", at(0))
	f.finish(t, run1, model.ScanSucceeded, at(0))
	if got := f.finding(t, goes.ID); got.Status != model.FindingOpen || got.ResolvedAt != nil {
		t.Fatalf("a run resolved what it reported itself: %+v", got)
	}
	wantKinds(t, f, goes.ID, model.EventOpened)

	// Run 2: the host errors, so the run is partial and sees neither. Both stay open.
	run2 := f.runAt(t, f.org, source, at(1))
	f.finish(t, run2, model.ScanPartial, at(1))
	// Run 3 fails outright. Still open.
	run3 := f.runAt(t, f.org, source, at(2))
	f.finish(t, run3, model.ScanFailed, at(2))
	for _, id := range []uuid.UUID{stays.ID, goes.ID} {
		if got := f.finding(t, id); got.Status != model.FindingOpen {
			t.Errorf("a partial or failed run changed finding %s to %s", got.RuleID, got.Status)
		}
	}

	// Run 4 succeeds and reports only one of them.
	run4 := f.runAt(t, f.org, source, at(3))
	report(run4, "pq.kex.classical-only", at(3))
	f.finish(t, run4, model.ScanSucceeded, at(3))
	if got := f.finding(t, stays.ID); got.Status != model.FindingOpen || got.ID != stays.ID || !got.FirstSeen.Equal(at(0)) {
		t.Errorf("the finding still reported: %+v", got)
	}
	gone := f.finding(t, goes.ID)
	if gone.Status != model.FindingResolved || gone.ResolvedAt == nil || !gone.ResolvedAt.Equal(at(3)) {
		t.Errorf("the finding no longer reported: %+v", gone)
	}
	wantKinds(t, f, stays.ID, model.EventOpened)
	wantKinds(t, f, goes.ID, model.EventOpened, model.EventResolved)
	if events := need(f.FindingEvents(f.ctx, f.org, goes.ID))(t); len(events) == 2 &&
		(!events[1].CreatedAt.Equal(at(3)) || events[1].ActorUserID != nil || events[1].ID == events[0].ID) {
		t.Errorf("resolved event: %+v", events[1])
	}

	// Run 5 sees it again: same finding, reopened, first-seen kept.
	run5 := f.runAt(t, f.org, source, at(4))
	back := report(run5, "hygiene.tls.old-version", at(4))
	if back.ID != goes.ID || back.Status != model.FindingOpen || back.ResolvedAt != nil || !back.FirstSeen.Equal(at(0)) {
		t.Errorf("reopened finding: %+v", back)
	}
	wantKinds(t, f, goes.ID, model.EventOpened, model.EventResolved, model.EventReopened)

	// An accepted finding that disappears is resolved too, and comes back open.
	f.finish(t, run5, model.ScanSucceeded, at(4)) // resolves "stays", not reported by run 5
	if got := f.finding(t, stays.ID); got.Status != model.FindingResolved {
		t.Fatalf("finding missed by run 5 is %s", got.Status)
	}
	run6 := f.runAt(t, f.org, source, at(5))
	report(run6, "pq.kex.classical-only", at(5))
	need(f.AcceptFinding(f.ctx, f.org, stays.ID, store.Acceptance{Note: "vendor fix due", At: at(5), ExpiresAt: at(90)}))(t)
	report(run6, "hygiene.tls.old-version", at(5))
	f.finish(t, run6, model.ScanSucceeded, at(5))
	run7 := f.runAt(t, f.org, source, at(6))
	f.finish(t, run7, model.ScanSucceeded, at(6))
	if got := f.finding(t, stays.ID); got.Status != model.FindingResolved || got.AcceptedUntil != nil {
		t.Errorf("accepted finding no longer reported: %+v", got)
	}
	wantKinds(t, f, stays.ID, model.EventOpened, model.EventResolved, model.EventReopened, model.EventAccepted, model.EventResolved)

	// A run that started before the one that last reported a finding says
	// nothing about it, even if it finishes later.
	early := f.runAt(t, f.org, source, at(7))
	late := f.runAt(t, f.org, source, at(8))
	seen := report(late, "hygiene.cert.expiring", at(8))
	f.finish(t, late, model.ScanSucceeded, at(8))
	f.finish(t, early, model.ScanSucceeded, at(9))
	if got := f.finding(t, seen.ID); got.Status != model.FindingOpen {
		t.Errorf("an older run resolved a finding reported by a newer one: %s", got.Status)
	}

	// Nor does its late report undo a resolution made by a newer run.
	slow := f.runAt(t, f.org, source, at(10))
	quick := f.runAt(t, f.org, source, at(11))
	f.finish(t, quick, model.ScanSucceeded, at(11))
	stale := report(slow, "hygiene.cert.expiring", at(10))
	f.finish(t, slow, model.ScanSucceeded, at(12))
	if got := f.finding(t, seen.ID); stale.Status != model.FindingResolved || got.Status != model.FindingResolved ||
		got.LastScanRunID != late || got.ResolvedAt == nil || !got.ResolvedAt.Equal(at(11)) {
		t.Errorf("a report older than the resolution: returned %+v, stored %+v", stale, got)
	}
	wantKinds(t, f, seen.ID, model.EventOpened, model.EventResolved)
	_, err := f.UpsertFinding(f.ctx, f.org, model.Finding{
		AssetID: seen.AssetID, RuleID: seen.RuleID, Severity: seen.Severity, Wave: seen.Wave, LastScanRunID: uuid.New(),
	}, at(10))
	wantErr(t, "stale report by an unknown run", err, store.ErrNotFound)
}

func testResolutionScope(t *testing.T, f fixture) {
	domain, aws := f.source(t, f.org), f.source(t, f.org)
	asset := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1))(t)
	awsRun := f.runAt(t, f.org, aws, t1)
	in := classicalOnly(asset.ID)
	in.LastScanRunID = awsRun
	fromAWS := need(f.UpsertFinding(f.ctx, f.org, in, t1))(t)
	f.finish(t, awsRun, model.ScanSucceeded, t1)
	// A finding stored without a run (a one-off import) is never resolved by a scan.
	manual := classicalOnly(asset.ID)
	manual.RuleID = "hygiene.cert.expiring"
	noRun := need(f.UpsertFinding(f.ctx, f.org, manual, t1))(t)

	// The domain source scans, succeeds and reports nothing: not its finding to resolve.
	domainRun := f.runAt(t, f.org, domain, t2)
	f.finish(t, domainRun, model.ScanSucceeded, t2)
	for _, id := range []uuid.UUID{fromAWS.ID, noRun.ID} {
		if got := f.finding(t, id); got.Status != model.FindingOpen {
			t.Errorf("a run of another source resolved %s", got.RuleID)
		}
	}
	// Another organization's successful run changes nothing here either.
	otherSource := f.source(t, f.other)
	otherRun := f.runAt(t, f.other, otherSource, t2)
	need(f.FinishScanRun(f.ctx, f.other, otherRun, store.FinishScan{Status: model.ScanSucceeded, At: t2}))(t)
	if got := f.finding(t, fromAWS.ID); got.Status != model.FindingOpen {
		t.Error("another organization's run resolved a finding")
	}

	// The source that reported it looks again and does not see it.
	f.finish(t, f.runAt(t, f.org, aws, t2), model.ScanSucceeded, t2)
	if got := f.finding(t, fromAWS.ID); got.Status != model.FindingResolved {
		t.Errorf("finding is %s after its own source missed it, want resolved", got.Status)
	}
	if got := f.finding(t, noRun.ID); got.Status != model.FindingOpen {
		t.Error("a finding without a run was resolved")
	}
}

func testAcceptance(t *testing.T, f fixture) {
	asset := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1))(t)
	finding := need(f.UpsertFinding(f.ctx, f.org, classicalOnly(asset.ID), t1))(t)
	until := t1.AddDate(0, 3, 0)

	for name, bad := range map[string]store.Acceptance{
		"no note":         {At: t1, ExpiresAt: until},
		"no expiry":       {Note: "x", At: t1},
		"already expired": {Note: "x", At: t2, ExpiresAt: t1},
		"no time":         {Note: "x", ExpiresAt: until},
	} {
		_, err := f.AcceptFinding(f.ctx, f.org, finding.ID, bad)
		wantErr(t, "acceptance: "+name, err, store.ErrInvalid)
	}
	accept := store.Acceptance{Note: "vendor fix due in Q2", At: t1, ExpiresAt: until}
	_, err := f.AcceptFinding(f.ctx, f.org, uuid.New(), accept)
	wantErr(t, "accept an unknown finding", err, store.ErrNotFound)

	got := need(f.AcceptFinding(f.ctx, f.org, finding.ID, accept))(t)
	if got.Status != model.FindingAccepted || got.AcceptedUntil == nil || !got.AcceptedUntil.Equal(until) || got.ID != finding.ID {
		t.Fatalf("accepted finding: %+v", got)
	}
	_, err = f.AcceptFinding(f.ctx, f.org, finding.ID, accept)
	wantErr(t, "accept twice", err, store.ErrConflict)

	// Seen again by the next scan: still accepted.
	again := need(f.UpsertFinding(f.ctx, f.org, classicalOnly(asset.ID), t2))(t)
	if again.Status != model.FindingAccepted || again.AcceptedUntil == nil || !again.AcceptedUntil.Equal(until) {
		t.Errorf("accepted finding after a re-scan: %+v", again)
	}
	events := need(f.FindingEvents(f.ctx, f.org, finding.ID))(t)
	if len(events) != 2 || events[1].Kind != model.EventAccepted || events[1].Note != accept.Note ||
		events[1].ExpiresAt == nil || !events[1].ExpiresAt.Equal(until) || !events[1].CreatedAt.Equal(t1) {
		t.Fatalf("history: %+v", events)
	}

	// Not yet due, then due.
	if n := need(f.ExpireAcceptances(f.ctx, until.Add(-time.Second)))(t); n != 0 {
		t.Errorf("%d acceptances expired early", n)
	}
	if n := need(f.ExpireAcceptances(f.ctx, until))(t); n != 1 {
		t.Errorf("%d acceptances expired, want 1", n)
	}
	if got := f.finding(t, finding.ID); got.Status != model.FindingOpen || got.AcceptedUntil != nil {
		t.Errorf("finding after its acceptance expired: %+v", got)
	}
	wantKinds(t, f, finding.ID, model.EventOpened, model.EventAccepted, model.EventAcceptanceExpired)
	if n := need(f.ExpireAcceptances(f.ctx, until))(t); n != 0 {
		t.Errorf("%d acceptances expired twice", n)
	}

	_, err = f.FindingEvents(f.ctx, f.org, uuid.New())
	wantErr(t, "history of an unknown finding", err, store.ErrNotFound)
}

func testOwners(t *testing.T, f fixture) {
	first := need(f.UpsertOwner(f.ctx, f.org, "Payments", "pay@example.com"))(t)
	second := need(f.UpsertOwner(f.ctx, f.org, "Payments", "payments@example.com"))(t)
	if first.ID == uuid.Nil || second.ID != first.ID || second.Email != "payments@example.com" || second.OrgID != f.org {
		t.Errorf("owner upsert: %+v then %+v", first, second)
	}
	need(f.UpsertOwner(f.ctx, f.org, "Platform", ""))(t)
	theirs := need(f.UpsertOwner(f.ctx, f.other, "Payments", ""))(t)
	if theirs.ID == first.ID {
		t.Error("two organizations share one owner")
	}
	if all := need(f.Owners(f.ctx, f.org))(t); len(all) != 2 || all[0].ID != first.ID || all[0].Email != "payments@example.com" {
		t.Errorf("owners: %+v", all)
	}
	_, err := f.UpsertOwner(f.ctx, f.org, "", "x@example.com")
	wantErr(t, "owner without a name", err, store.ErrInvalid)

	owned := endpoint("shop.example.com:443")
	owned.OwnerID = &first.ID
	asset := need(f.UpsertAsset(f.ctx, f.org, owned, t1))(t)
	if got := need(f.Asset(f.ctx, f.org, asset.ID))(t); got.OwnerID == nil || *got.OwnerID != first.ID {
		t.Errorf("asset owner: %+v", got.OwnerID)
	}
	owned.Natural, owned.OwnerID = "vpn.example.com:443", &theirs.ID
	_, err = f.UpsertAsset(f.ctx, f.org, owned, t1)
	wantErr(t, "asset owned by another organization's owner", err, store.ErrNotFound)
	unknown := uuid.New()
	owned.OwnerID = &unknown
	_, err = f.UpsertAsset(f.ctx, f.org, owned, t1)
	wantErr(t, "asset with an unknown owner", err, store.ErrNotFound)
	if n := len(need(f.Assets(f.ctx, f.org, ""))(t)); n != 1 {
		t.Errorf("%d assets, want 1", n)
	}
}

func testSnapshots(t *testing.T, f fixture) {
	source := f.source(t, f.org)
	run1, run2 := f.runAt(t, f.org, source, t1), f.runAt(t, f.org, source, t2)
	snap := func(run uuid.UUID, scope, ref string, readiness float64, at time.Time) model.ReadinessSnapshot {
		return model.ReadinessSnapshot{
			ScanRunID: run, Scope: scope, ScopeRef: ref, Readiness: readiness, Achievable: readiness + 10,
			Counts: json.RawMessage(`{"assets":3}`), CreatedAt: at,
		}
	}
	first := need(f.AddReadinessSnapshot(f.ctx, f.org, snap(run1, model.ScopeOrg, "", 60, t1)))(t)
	need(f.AddReadinessSnapshot(f.ctx, f.org, snap(run1, model.ScopeSource, source.String(), 55, t1)))(t)
	need(f.AddReadinessSnapshot(f.ctx, f.org, snap(run2, model.ScopeOrg, "", 65, t2)))(t)
	if first.ID == uuid.Nil || first.OrgID != f.org {
		t.Errorf("new snapshot: %+v", first)
	}

	// A retried job stores the same point again: it replaces, not adds.
	again := need(f.AddReadinessSnapshot(f.ctx, f.org, snap(run2, model.ScopeOrg, "", 65, t2)))(t)
	if retried := need(f.AddReadinessSnapshot(f.ctx, f.org, snap(run2, model.ScopeOrg, "", 65, t2)))(t); retried.ID != again.ID {
		t.Errorf("snapshot stored twice got ids %s and %s", again.ID, retried.ID)
	}

	trend := need(f.ReadinessSnapshots(f.ctx, f.org, model.ScopeOrg, ""))(t)
	var counts struct{ Assets int }
	if len(trend) != 2 || trend[0].Readiness != 60 || trend[1].Readiness != 65 || trend[1].Achievable != 75 ||
		trend[0].ScanRunID != run1 || !trend[1].CreatedAt.Equal(t2) ||
		json.Unmarshal(trend[0].Counts, &counts) != nil || counts.Assets != 3 {
		t.Errorf("organization trend: %+v", trend)
	}
	if got := need(f.ReadinessSnapshots(f.ctx, f.org, model.ScopeSource, source.String()))(t); len(got) != 1 || got[0].Readiness != 55 {
		t.Errorf("source trend: %+v", got)
	}
	if got := need(f.ReadinessSnapshots(f.ctx, f.other, model.ScopeOrg, ""))(t); len(got) != 0 {
		t.Errorf("the other organization sees %d snapshots", len(got))
	}

	for name, change := range map[string]func(*model.ReadinessSnapshot){
		"no run":             func(s *model.ReadinessSnapshot) { s.ScanRunID = uuid.Nil },
		"unknown scope":      func(s *model.ReadinessSnapshot) { s.Scope = "galaxy" },
		"org with a ref":     func(s *model.ReadinessSnapshot) { s.ScopeRef = "x" },
		"score > 100":        func(s *model.ReadinessSnapshot) { s.Readiness = 101 },
		"achievable < 0":     func(s *model.ReadinessSnapshot) { s.Achievable = -1 },
		"no time":            func(s *model.ReadinessSnapshot) { s.CreatedAt = time.Time{} },
		"bad counts":         func(s *model.ReadinessSnapshot) { s.Counts = json.RawMessage(`[`) },
		"source with no ref": func(s *model.ReadinessSnapshot) { s.Scope = model.ScopeSource },
	} {
		s := snap(run1, model.ScopeOrg, "", 60, t1)
		change(&s)
		_, err := f.AddReadinessSnapshot(f.ctx, f.org, s)
		wantErr(t, "snapshot: "+name, err, store.ErrInvalid)
	}
	_, err := f.AddReadinessSnapshot(f.ctx, f.org, snap(uuid.New(), model.ScopeOrg, "", 60, t1))
	wantErr(t, "snapshot of an unknown run", err, store.ErrNotFound)
	_, err = f.AddReadinessSnapshot(f.ctx, f.other, snap(run1, model.ScopeOrg, "", 60, t1))
	wantErr(t, "snapshot of another organization's run", err, store.ErrNotFound)
}

// Observations are dropped by month; what a finding rests on is not.
func testPrune(t *testing.T, f fixture) {
	// Other tests may have left observations in a shared database; start clean.
	need(f.PruneObservations(f.ctx, time.Date(2100, 1, 1, 0, 0, 0, 0, time.UTC)))(t)

	run := f.run(t)
	asset := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1))(t)
	use := need(f.UpsertCryptoUse(f.ctx, f.org, kex(asset.ID), t1))(t)
	finding := need(f.UpsertFinding(f.ctx, f.org, classicalOnly(asset.ID, use.ID), t1))(t)

	at := func(y int, m time.Month, d int) model.Observation {
		o := observation("shop.example.com")
		o.ObservedAt = time.Date(y, m, d, 12, 0, 0, 0, time.UTC)
		return o
	}
	old := need(f.AddObservation(f.ctx, f.org, run, at(2025, 11, 30)))(t)
	need(f.AddObservation(f.ctx, f.org, run, at(2025, 12, 1)))(t)
	// The last instant of December and the first of January, in UTC.
	edge := at(2025, 12, 31)
	edge.ObservedAt = time.Date(2025, 12, 31, 23, 59, 59, 0, time.UTC)
	need(f.AddObservation(f.ctx, f.org, run, edge))(t)
	kept := at(2026, 1, 1)
	kept.ObservedAt = time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	keptID := need(f.AddObservation(f.ctx, f.org, run, kept))(t)
	ok(t, f.SetEvidence(f.ctx, f.org, model.Evidence{
		CryptoUseID: use.ID, Source: "external.tls", ObservationID: old, ObservedAt: at(2025, 11, 30).ObservedAt,
		Excerpt: json.RawMessage(`{"group":"X25519"}`),
	}))

	// A cutoff inside December drops November only: December has not ended.
	if n := need(f.PruneObservations(f.ctx, time.Date(2025, 12, 15, 0, 0, 0, 0, time.UTC)))(t); n != 1 {
		t.Errorf("pruned %d months, want 1 (November)", n)
	}
	if n := len(need(f.Observations(f.ctx, f.org, run))(t)); n != 3 {
		t.Errorf("%d observations left, want 3", n)
	}
	// A cutoff on the month boundary drops December and keeps January.
	if n := need(f.PruneObservations(f.ctx, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)))(t); n != 1 {
		t.Errorf("pruned %d months, want 1 (December)", n)
	}
	left := need(f.Observations(f.ctx, f.org, run))(t)
	if len(left) != 1 || left[0].ID != keptID {
		t.Errorf("observations left: %+v", left)
	}
	if n := need(f.PruneObservations(f.ctx, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)))(t); n != 0 {
		t.Errorf("a second prune dropped %d months", n)
	}

	// The evidence, the crypto use and the finding are all still there, and
	// the evidence still names the observation it came from.
	evidence := need(f.Evidence(f.ctx, f.org, use.ID))(t)
	var excerpt struct{ Group string }
	if len(evidence) != 1 || evidence[0].ObservationID != old || json.Unmarshal(evidence[0].Excerpt, &excerpt) != nil || excerpt.Group != "X25519" {
		t.Errorf("evidence after pruning: %+v", evidence)
	}
	if got := f.finding(t, finding.ID); got.Status != model.FindingOpen || len(got.CryptoUseIDs) != 1 {
		t.Errorf("finding after pruning: %+v", got)
	}
	// A pruned month can be written to again.
	need(f.AddObservation(f.ctx, f.org, run, at(2025, 11, 30)))(t)
	if n := len(need(f.Observations(f.ctx, f.org, run))(t)); n != 2 {
		t.Errorf("%d observations after writing to a pruned month, want 2", n)
	}
}

// Unknown runs and sources are rejected, not stored as dangling references.
func testReferences(t *testing.T, f fixture) {
	asset := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1))(t)
	source := f.source(t, f.org)
	run := f.runAt(t, f.org, source, t1)
	otherSource := f.source(t, f.org)

	_, err := f.AddObservation(f.ctx, f.org, uuid.New(), observation("shop.example.com"))
	wantErr(t, "observation in an unknown run", err, store.ErrNotFound)
	u := kex(asset.ID)
	u.LastScanRunID = uuid.New()
	_, err = f.UpsertCryptoUse(f.ctx, f.org, u, t1)
	wantErr(t, "crypto use from an unknown run", err, store.ErrNotFound)
	x := classicalOnly(asset.ID)
	x.LastScanRunID = uuid.New()
	_, err = f.UpsertFinding(f.ctx, f.org, x, t1)
	wantErr(t, "new finding from an unknown run", err, store.ErrNotFound)
	need(f.UpsertFinding(f.ctx, f.org, classicalOnly(asset.ID), t1))(t)
	_, err = f.UpsertFinding(f.ctx, f.org, x, t2)
	wantErr(t, "known finding from an unknown run", err, store.ErrNotFound)
	if got := need(f.Findings(f.ctx, f.org))(t); len(got) != 1 || !got[0].LastSeen.Equal(t1) {
		t.Errorf("a rejected write changed the finding: %+v", got)
	}

	wantErr(t, "asset source with an unknown source",
		f.RecordAssetSource(f.ctx, f.org, asset.ID, uuid.New(), run), store.ErrNotFound)
	wantErr(t, "asset source with an unknown run",
		f.RecordAssetSource(f.ctx, f.org, asset.ID, source, uuid.New()), store.ErrNotFound)
	wantErr(t, "asset source with a run of another source",
		f.RecordAssetSource(f.ctx, f.org, asset.ID, otherSource, run), store.ErrNotFound)
	if n := len(need(f.AssetSources(f.ctx, f.org, asset.ID))(t)); n != 0 {
		t.Errorf("%d asset sources stored by rejected writes", n)
	}
	if n := len(need(f.CryptoUses(f.ctx, f.org, uuid.Nil))(t)); n != 0 {
		t.Errorf("%d crypto uses stored by rejected writes", n)
	}
}

func testAssetAttributes(t *testing.T, f fixture) {
	owner := need(f.UpsertOwner(f.ctx, f.org, "Payments", ""))(t)
	theirs := need(f.UpsertOwner(f.ctx, f.other, "Payments", ""))(t)
	asset := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t1))(t)
	years := 25

	set := need(f.SetAssetAttributes(f.ctx, f.org, asset.ID, store.AssetAttributes{SetOwner: true, OwnerID: &owner.ID, SetSecrecy: true, SecrecyYears: &years}))(t)
	if set.ID != asset.ID || set.OwnerID == nil || *set.OwnerID != owner.ID || set.SecrecyYears == nil || *set.SecrecyYears != 25 {
		t.Fatalf("set attributes: %+v", set)
	}
	// A scan carries neither value and must not undo them.
	again := need(f.UpsertAsset(f.ctx, f.org, endpoint("shop.example.com:443"), t2))(t)
	if again.OwnerID == nil || *again.OwnerID != owner.ID || again.SecrecyYears == nil || *again.SecrecyYears != 25 {
		t.Errorf("a re-scan undid the user's settings: %+v", again)
	}
	// Nil clears.
	// A change to one field leaves the other alone.
	ten := 10
	if got := need(f.SetAssetAttributes(f.ctx, f.org, asset.ID, store.AssetAttributes{SetSecrecy: true, SecrecyYears: &ten}))(t); got.OwnerID == nil || *got.SecrecyYears != 10 {
		t.Errorf("a secrecy change touched the owner: %+v", got)
	}
	if got := need(f.SetAssetAttributes(f.ctx, f.org, asset.ID, store.AssetAttributes{SetOwner: true}))(t); got.OwnerID != nil || got.SecrecyYears == nil || *got.SecrecyYears != 10 {
		t.Errorf("an owner change touched the secrecy: %+v", got)
	}
	if got := need(f.SetAssetAttributes(f.ctx, f.org, asset.ID, store.AssetAttributes{OwnerID: &owner.ID, SecrecyYears: &years}))(t); got.OwnerID != nil || *got.SecrecyYears != 10 {
		t.Errorf("values without their Set flag were written: %+v", got)
	}
	cleared := need(f.SetAssetAttributes(f.ctx, f.org, asset.ID, store.AssetAttributes{SetOwner: true, SetSecrecy: true}))(t)
	if cleared.OwnerID != nil || cleared.SecrecyYears != nil {
		t.Errorf("cleared attributes: %+v", cleared)
	}

	negative, unknown := -1, uuid.New()
	_, err := f.SetAssetAttributes(f.ctx, f.org, asset.ID, store.AssetAttributes{SetSecrecy: true, SecrecyYears: &negative})
	wantErr(t, "negative secrecy", err, store.ErrInvalid)
	_, err = f.SetAssetAttributes(f.ctx, f.org, asset.ID, store.AssetAttributes{SetOwner: true, OwnerID: &theirs.ID})
	wantErr(t, "another organization's owner", err, store.ErrNotFound)
	_, err = f.SetAssetAttributes(f.ctx, f.org, asset.ID, store.AssetAttributes{SetOwner: true, OwnerID: &unknown})
	wantErr(t, "unknown owner", err, store.ErrNotFound)
	_, err = f.SetAssetAttributes(f.ctx, f.other, asset.ID, store.AssetAttributes{})
	wantErr(t, "another organization's asset", err, store.ErrNotFound)
	_, err = f.SetAssetAttributes(f.ctx, f.org, unknown, store.AssetAttributes{})
	wantErr(t, "unknown asset", err, store.ErrNotFound)
	if got := need(f.Asset(f.ctx, f.org, asset.ID))(t); got.OwnerID != nil || got.SecrecyYears != nil {
		t.Errorf("a refused change was stored: %+v", got)
	}

	// Every asset's sources at once.
	src := need(f.CreateSource(f.ctx, f.org, model.Source{Kind: "domain", Ref: "example.com"}, t1))(t)
	run := need(f.CreateScanRun(f.ctx, f.org, src.ID, 1, 1, t1))(t)
	other := need(f.UpsertAsset(f.ctx, f.org, endpoint("vpn.example.com:443"), t1))(t)
	for _, id := range []uuid.UUID{asset.ID, other.ID} {
		if err := f.RecordAssetSource(f.ctx, f.org, id, src.ID, run.ID); err != nil {
			t.Fatal(err)
		}
	}
	if all := need(f.AssetSources(f.ctx, f.org, uuid.Nil))(t); len(all) != 2 || all[0].AssetID != asset.ID || all[1].AssetID != other.ID {
		t.Errorf("all asset sources: %+v", all)
	}
	if all := need(f.AssetSources(f.ctx, f.other, uuid.Nil))(t); len(all) != 0 {
		t.Errorf("another organization sees %d asset sources", len(all))
	}
}

func testSourceConfig(t *testing.T, f fixture) {
	src, second := f.source(t, f.org), f.source(t, f.org)
	if got := need(f.SourceConfig(f.ctx, f.org, src))(t); got != nil {
		t.Fatalf("a new source has config %x", got)
	}
	sealed := []byte{1, 0, 0xff, 0, 2} // any bytes, NUL included
	ok(t, f.SetSourceConfig(f.ctx, f.org, src, sealed))
	if got := need(f.SourceConfig(f.ctx, f.org, src))(t); !bytes.Equal(got, sealed) {
		t.Errorf("config %x, want %x", got, sealed)
	}
	if got := need(f.SourceConfig(f.ctx, f.org, second))(t); got != nil {
		t.Errorf("another source got config %x", got)
	}
	ok(t, f.SetSourceConfig(f.ctx, f.org, src, []byte{9}))
	if got := need(f.SourceConfig(f.ctx, f.org, src))(t); !bytes.Equal(got, []byte{9}) {
		t.Errorf("replaced config %x", got)
	}

	wantErr(t, "set on another organization's source", f.SetSourceConfig(f.ctx, f.other, src, []byte{7}), store.ErrNotFound)
	_, err := f.SourceConfig(f.ctx, f.other, src)
	wantErr(t, "read of another organization's source", err, store.ErrNotFound)
	wantErr(t, "set on an unknown source", f.SetSourceConfig(f.ctx, f.org, uuid.New(), []byte{7}), store.ErrNotFound)
	_, err = f.SourceConfig(f.ctx, f.org, uuid.New())
	wantErr(t, "read of an unknown source", err, store.ErrNotFound)
	if got := need(f.SourceConfig(f.ctx, f.org, src))(t); !bytes.Equal(got, []byte{9}) {
		t.Errorf("config after refused writes %x", got)
	}

	ok(t, f.SetSourceConfig(f.ctx, f.org, src, nil))
	if got := need(f.SourceConfig(f.ctx, f.org, src))(t); got != nil {
		t.Errorf("removed config is %x", got)
	}
}

func testVerifySource(t *testing.T, f fixture) {
	src := need(f.CreateSource(f.ctx, f.org, model.Source{Kind: "domain", Ref: "example.com", VerifyToken: "tok"}, t1))(t)
	if src.VerifiedAt != nil || src.VerifiedBy != "" {
		t.Fatalf("a new source is verified: %+v", src)
	}
	got := need(f.VerifySource(f.ctx, f.org, src.ID, model.VerifiedByFile, t2))(t)
	if got.VerifiedAt == nil || !got.VerifiedAt.Equal(t2) || got.VerifyToken != "tok" || got.VerifiedBy != model.VerifiedByFile {
		t.Fatalf("verified source: %+v", got)
	}
	// Verifying again keeps the first time and method.
	if again := need(f.VerifySource(f.ctx, f.org, src.ID, model.VerifiedByDNS, t2.Add(time.Hour)))(t); !again.VerifiedAt.Equal(t2) || again.VerifiedBy != model.VerifiedByFile {
		t.Errorf("second verification changed the source to %+v", again)
	}
	_, err := f.VerifySource(f.ctx, f.other, src.ID, model.VerifiedByFile, t2)
	wantErr(t, "another organization's source", err, store.ErrNotFound)
	_, err = f.VerifySource(f.ctx, f.org, uuid.New(), model.VerifiedByFile, t2)
	wantErr(t, "unknown source", err, store.ErrNotFound)
	_, err = f.VerifySource(f.ctx, f.org, src.ID, model.VerifiedByFile, time.Time{})
	wantErr(t, "zero time", err, store.ErrInvalid)
	_, err = f.VerifySource(f.ctx, f.org, src.ID, "email", t2)
	wantErr(t, "unknown method", err, store.ErrInvalid)
}

// Only scans that produced a result count, in every organization together.
// The store may hold other tests' runs, so the test reads the change.
func testCountFinishedScans(t *testing.T, f fixture) {
	before := need(f.CountFinishedScans(f.ctx))(t)
	finish := func(org uuid.UUID, status model.ScanStatus) {
		t.Helper()
		run := need(f.CreateScanRun(f.ctx, org, f.source(t, org), 1, 1, t1))(t)
		if status == model.ScanQueued {
			return
		}
		need(f.StartScanRun(f.ctx, org, run.ID, t1))(t)
		if status != model.ScanRunning {
			need(f.FinishScanRun(f.ctx, org, run.ID, store.FinishScan{Status: status, At: t2}))(t)
		}
	}
	for _, status := range []model.ScanStatus{model.ScanQueued, model.ScanRunning, model.ScanFailed} {
		finish(f.org, status)
	}
	if got := need(f.CountFinishedScans(f.ctx))(t); got != before {
		t.Errorf("queued, running and failed scans were counted: %d, was %d", got, before)
	}
	finish(f.org, model.ScanSucceeded)
	finish(f.org, model.ScanPartial)
	finish(f.other, model.ScanSucceeded)
	if got := need(f.CountFinishedScans(f.ctx))(t); got != before+3 {
		t.Errorf("count %d, want %d", got, before+3)
	}
}
