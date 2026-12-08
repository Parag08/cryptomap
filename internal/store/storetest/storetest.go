// Package storetest is the conformance suite every store.Store must pass.
// The memory store runs it now; the Postgres store reuses it.
package storetest

import (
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
		RiskFactors: model.RiskFactors{Urgency: .9, Exposure: 1, DataLifetime: .8, Confidence: 1, SecrecyYears: 10, MigrationYears: 3, HorizonYears: 9},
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
	run1, run2 := uuid.New(), uuid.New()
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
	domain, aws := uuid.New(), uuid.New()
	run1, run2, run3 := uuid.New(), uuid.New(), uuid.New()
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
	run1, run2 := uuid.New(), uuid.New()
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
	source := uuid.New()
	scan := func(at time.Time) {
		run := uuid.New()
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
	run := uuid.New()
	need(f.AddObservation(f.ctx, f.org, run, observation("shared.example.com")))(t)
	need(f.UpsertFinding(f.ctx, f.org, classicalOnly(mine.ID, use.ID), t1))(t)
	ok(t, f.RecordAssetSource(f.ctx, f.org, mine.ID, uuid.New(), run))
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
		f.RecordAssetSource(f.ctx, f.other, mine.ID, uuid.New(), uuid.New()), store.ErrNotFound)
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

	wantErr(t, "evidence without a source",
		f.SetEvidence(f.ctx, f.org, model.Evidence{CryptoUseID: use.ID, ObservedAt: t1}), store.ErrInvalid)
	wantErr(t, "evidence without a time",
		f.SetEvidence(f.ctx, f.org, model.Evidence{CryptoUseID: use.ID, Source: "external.tls"}), store.ErrInvalid)

	run := uuid.New()
	for name, change := range map[string]func(*model.Observation){
		"no source":  func(o *model.Observation) { o.Source = "" },
		"no kind":    func(o *model.Observation) { o.Kind = "" },
		"no version": func(o *model.Observation) { o.PayloadVersion = 0 },
		"no time":    func(o *model.Observation) { o.ObservedAt = zero },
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
	run := uuid.New()
	need(f.AddObservation(f.ctx, f.org, run, o))(t)
	payload[2] = 'X'
	if got := need(f.Observations(f.ctx, f.org, run))(t); !json.Valid(got[0].Payload) || string(got[0].Payload) == string(payload) {
		t.Errorf("stored payload changed to %s", got[0].Payload)
	}
}

func testConcurrent(t *testing.T, f fixture) {
	const workers = 16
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
			if _, err := f.AddObservation(f.ctx, f.org, uuid.New(), observation("shop.example.com")); err != nil {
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
}
