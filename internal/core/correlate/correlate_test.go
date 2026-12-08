package correlate

import (
	"testing"
	"time"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
)

func agree(c ...float64) float64 {
	if len(c) > 1 {
		return min(c[0]+0.1, 1)
	}
	return c[0]
}

func TestMergeAcrossSources(t *testing.T) {
	t0 := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	cert := inventory.Ref{Type: model.AssetCertificate, Natural: "abc"}
	key := inventory.Ref{Type: model.AssetKey, Natural: "def"}
	ghost := inventory.Ref{Type: model.AssetCertificate, Natural: "never seen"}
	use := func(source string, at time.Time, confidence float64) inventory.Use {
		return inventory.Use{
			UseKey:     inventory.UseKey{Asset: cert, Algorithm: "rsa-2048", Purpose: model.PurposeSignature, Context: model.ContextCertKey},
			Confidence: confidence, Evidence: []inventory.Evidence{{Source: source, ObservedAt: at}},
		}
	}
	years := 7
	inv := Merge([]inventory.Batch{
		{ // seen by the external scanner
			Assets: []inventory.Asset{{Ref: cert, Exposure: model.ExposureUnknown, Labels: map[string]string{inventory.LabelCertPosition: "leaf", "a": "1"}}},
			Uses:   []inventory.Use{use("external.tls", t0, 0.7), use("external.tls", t0.Add(time.Hour), 0.7)},
			Links:  []inventory.Link{{From: cert, To: key, Relation: model.RelationUsesKey}, {From: cert, To: ghost, Relation: model.RelationIssuedBy}},
		},
		{ // and by a cloud collector, as an intermediate elsewhere
			Assets: []inventory.Asset{
				{Ref: cert, Name: "CN=x", Exposure: model.ExposureInternal, SecrecyYears: &years, Labels: map[string]string{inventory.LabelCertPosition: "intermediate", "a": "", "b": "2"}},
				{Ref: key},
			},
			Uses: []inventory.Use{use("aws.acm", t0, 0.7)},
		},
	}, agree)

	if len(inv.Assets) != 2 || len(inv.Uses) != 1 {
		t.Fatalf("%d assets, %d uses; want 2 and 1", len(inv.Assets), len(inv.Uses))
	}
	c := inv.Assets[0]
	if c.Name != "CN=x" || c.Exposure != model.ExposureInternal || c.SecrecyYears == nil || *c.SecrecyYears != 7 {
		t.Errorf("merged asset %+v", c)
	}
	if c.Labels[inventory.LabelCertPosition] != "leaf" || c.Labels["a"] != "1" || c.Labels["b"] != "2" {
		t.Errorf("merged labels %v", c.Labels)
	}
	// The key takes the exposure of the certificate that uses it.
	if k := inv.Assets[1]; k.Exposure != model.ExposureInternal {
		t.Errorf("key exposure %q", k.Exposure)
	}
	// The link to the issuer nobody observed is dropped.
	if len(inv.Links) != 1 || inv.Links[0].To != key {
		t.Errorf("links %+v", inv.Links)
	}
	// One piece of evidence per source, the latest; two sources agreeing raise confidence.
	u := inv.Uses[0]
	if len(u.Evidence) != 2 || u.Evidence[0].Source != "aws.acm" || !u.Evidence[1].ObservedAt.Equal(t0.Add(time.Hour)) {
		t.Errorf("evidence %+v", u.Evidence)
	}
	if u.Confidence < 0.79 || u.Confidence > 0.81 {
		t.Errorf("confidence %v, want 0.8", u.Confidence)
	}
}

func TestMergeNothing(t *testing.T) {
	inv := Merge(nil, agree)
	if len(inv.Assets)+len(inv.Uses)+len(inv.Links) != 0 {
		t.Errorf("%+v", inv)
	}
}

func TestWider(t *testing.T) {
	for _, tc := range []struct{ a, b, want model.Exposure }{
		{model.ExposureUnknown, model.ExposureInternet, model.ExposureInternet},
		{model.ExposureInternet, model.ExposureInternal, model.ExposureInternet},
		{model.ExposureInternal, model.ExposureUnknown, model.ExposureInternal},
		{"", "", model.ExposureUnknown},
	} {
		if got := wider(tc.a, tc.b); got != tc.want {
			t.Errorf("wider(%q, %q) = %q, want %q", tc.a, tc.b, got, tc.want)
		}
	}
}
