package pipeline

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/findings"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
	"github.com/Parag08/cryptomap/internal/store/memory"
)

var now = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func engine(t *testing.T) *Engine {
	t.Helper()
	reg, err := classify.Load(data.FS(""), nil)
	if err != nil {
		t.Fatal(err)
	}
	e, err := New(data.FS(""), reg)
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func options() findings.Options {
	return findings.Options{Now: now, CertExpiryWarnDays: 30, DefaultSecrecyYears: 10}
}

func observation(t *testing.T, host string, kind model.ObsKind, body any) model.Observation {
	t.Helper()
	raw, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	return model.Observation{
		Source: "external.tls", ObservedAt: now, Subject: model.SubjectRef{Host: host, Port: 443},
		Kind: kind, PayloadVersion: 1, Payload: raw,
	}
}

// handshake is an endpoint that accepts the given groups over TLS 1.2 and 1.3.
func handshake(t *testing.T, host string, groups ...string) model.Observation {
	t.Helper()
	return observation(t, host, model.ObsTLSHandshake, payload.TLSHandshake{
		Host: host, Port: 443, VersionsSupported: []string{"TLS1.2", "TLS1.3"}, GroupsSupported: groups,
		DefaultNegotiation: &payload.Negotiation{Version: "TLS1.3", Cipher: "TLS_AES_128_GCM_SHA256", Group: groups[0]},
	})
}

func fingerprint(name string) string {
	return fmt.Sprintf("%064x", []byte(name))[:64]
}

// cert is a valid, CA-issued ECDSA leaf certificate; change it per test.
func cert(name string, change func(*payload.Certificate)) payload.Certificate {
	c := payload.Certificate{
		Position: payload.PositionLeaf, Subject: "CN=" + name, Issuer: "CN=Some CA", SANs: []string{name},
		NotBefore: now.AddDate(0, -1, 0), NotAfter: now.AddDate(0, 2, 0),
		PubkeyAlg: "ECDSA", PubkeyBits: 256, Curve: "P-256", SigAlg: "ECDSA-SHA256",
		SHA256Cert: fingerprint("cert " + name), SHA256SPKI: fingerprint("key " + name),
	}
	if change != nil {
		change(&c)
	}
	return c
}

func rules(inv inventory.Inventory, asset string) []string {
	var out []string
	for _, f := range inv.Findings {
		if f.Asset.Natural == asset {
			out = append(out, f.RuleID)
		}
	}
	slices.Sort(out)
	return out
}

func finding(t *testing.T, inv inventory.Inventory, rule string) inventory.Finding {
	t.Helper()
	for _, f := range inv.Findings {
		if f.RuleID == rule {
			return f
		}
	}
	t.Fatalf("no %s finding among %d", rule, len(inv.Findings))
	return inventory.Finding{}
}

func build(t *testing.T, o findings.Options, observations ...model.Observation) inventory.Inventory {
	t.Helper()
	inv, errs := engine(t).Build(observations, o)
	if len(errs) != 0 {
		t.Fatalf("normalize errors: %v", errs)
	}
	return inv
}

// docs/RISK_MODEL.md §6: the key-exchange rows.
func TestClassicalKeyExchange(t *testing.T) {
	const host = "shop.example.com:443"
	classical := handshake(t, "shop.example.com", "X25519", "P-256")

	t.Run("default secrecy", func(t *testing.T) {
		inv := build(t, options(), classical)
		f := finding(t, inv, "pq.kex.classical-only")
		want := model.RiskFactors{Urgency: 0.65, Exposure: 1, Doability: 1, Confidence: 1, SecrecyYears: 10, MigrationYears: 3, HorizonYears: 10}
		if f.RiskScore != 65 || f.Severity != model.SeverityHigh || f.Wave != model.WaveNow || f.RiskFactors != want || f.Kind != "pq" {
			t.Errorf("%+v", f)
		}
		if f.Asset != (inventory.Ref{Type: model.AssetEndpoint, Natural: host}) || f.Title == "" || !strings.Contains(f.Recommendation, "X25519MLKEM768") {
			t.Errorf("%+v", f)
		}
		// The finding points at the uses that triggered it: two supported groups and the negotiated one.
		var got []string
		for _, u := range f.Uses {
			got = append(got, u.Context+" "+u.Algorithm)
		}
		if want := []string{"negotiated ecdhe-x25519", "supported ecdhe-p256", "supported ecdhe-x25519"}; !slices.Equal(got, want) {
			t.Errorf("uses %v, want %v", got, want)
		}
	})
	for name, tc := range map[string]struct {
		secrecy  int
		score    float64
		severity model.Severity
	}{
		"asset secrecy 25 years": {25, 100, model.SeverityCritical},
		"asset secrecy 1 year":   {1, 30, model.SeverityMedium},
	} {
		t.Run(name, func(t *testing.T) {
			e := engine(t)
			inv, _ := e.Build([]model.Observation{classical}, options())
			// A user set the secrecy lifetime on the asset; re-evaluate with it.
			inv.Assets[0].SecrecyYears = &tc.secrecy
			f := finding(t, inventory.Inventory{Findings: e.rules.Evaluate(inv.Assets, inv.Uses, options())}, "pq.kex.classical-only")
			if f.RiskScore != tc.score || f.Severity != tc.severity || f.Wave != model.WaveNow || f.RiskFactors.SecrecyYears != tc.secrecy {
				t.Errorf("%+v", f)
			}
		})
	}
	t.Run("a secrecy lifetime set by a user is applied by Build", func(t *testing.T) {
		o := options()
		years := 25
		o.Secrecy = func(typ model.AssetType, _ string) *int {
			if typ == model.AssetEndpoint {
				return &years
			}
			return nil
		}
		inv := build(t, o, classical)
		f := finding(t, inv, "pq.kex.classical-only")
		if f.RiskScore != 100 || f.RiskFactors.SecrecyYears != 25 {
			t.Errorf("%+v", f)
		}
		for _, a := range inv.Assets {
			if set := a.SecrecyYears != nil; set != (a.Type == model.AssetEndpoint) {
				t.Errorf("%s %s secrecy %v", a.Type, a.Natural, a.SecrecyYears)
			}
		}
	})
	t.Run("the default secrecy comes from configuration", func(t *testing.T) {
		o := options()
		o.DefaultSecrecyYears = 25
		if f := finding(t, build(t, o, classical), "pq.kex.classical-only"); f.RiskScore != 100 {
			t.Errorf("%+v", f)
		}
	})
	t.Run("also supports X25519MLKEM768", func(t *testing.T) {
		inv := build(t, options(), handshake(t, "shop.example.com", "X25519MLKEM768", "X25519", "P-256"))
		if got := rules(inv, host); len(got) != 0 {
			t.Errorf("findings %v, want none", got)
		}
		if inv.Readiness == nil || inv.Readiness.Readiness != 100 || inv.Readiness.Achievable != 100 {
			t.Errorf("readiness %+v", inv.Readiness)
		}
		statuses := map[string]model.QuantumStatus{}
		for _, u := range inv.Uses {
			statuses[u.Context+" "+u.Algorithm] = u.Status
		}
		if statuses["supported x25519mlkem768"] != model.StatusHybrid || statuses["negotiated x25519mlkem768"] != model.StatusHybrid ||
			statuses["supported ecdhe-x25519"] != model.StatusVulnerable {
			t.Errorf("statuses %v", statuses)
		}
	})
	t.Run("hybrid offered but classical negotiated", func(t *testing.T) {
		// Supported is what counts (CLASSIFICATION, "Context").
		o := observation(t, "shop.example.com", model.ObsTLSHandshake, payload.TLSHandshake{
			VersionsSupported: []string{"TLS1.3"}, GroupsSupported: []string{"X25519", "SecP256r1MLKEM768"},
			DefaultNegotiation: &payload.Negotiation{Version: "TLS1.3", Group: "X25519"},
		})
		if got := rules(build(t, options(), o), host); len(got) != 0 {
			t.Errorf("findings %v, want none", got)
		}
	})
	t.Run("static RSA key transport", func(t *testing.T) {
		o := observation(t, "shop.example.com", model.ObsTLSHandshake, payload.TLSHandshake{
			VersionsSupported:  []string{"TLS1.2"},
			DefaultNegotiation: &payload.Negotiation{Version: "TLS1.2", Cipher: "TLS_RSA_WITH_AES_128_GCM_SHA256"},
		})
		inv := build(t, options(), o)
		if got, want := rules(inv, host), []string{"hygiene.tls.no-tls13", "pq.kex.classical-only"}; !slices.Equal(got, want) {
			t.Errorf("findings %v, want %v", got, want)
		}
		if len(inv.Uses) != 1 || inv.Uses[0].Algorithm != "rsa-kex" || inv.Uses[0].Context != model.ContextNegotiated {
			t.Errorf("uses %+v", inv.Uses)
		}
	})
	t.Run("static RSA the default handshake cannot reach", func(t *testing.T) {
		// Go's default client offers no static RSA: only the version probe gets through.
		o := observation(t, "shop.example.com", model.ObsTLSHandshake, payload.TLSHandshake{
			VersionsSupported: []string{"TLS1.2"}, GroupsSupported: []string{},
			VersionNegotiations: []payload.Negotiation{{Version: "TLS1.2", Cipher: "TLS_RSA_WITH_AES_128_GCM_SHA256"}},
		})
		inv := build(t, options(), o)
		if got, want := rules(inv, host), []string{"hygiene.tls.no-tls13", "pq.kex.classical-only"}; !slices.Equal(got, want) {
			t.Errorf("findings %v, want %v", got, want)
		}
		if inv.Readiness == nil || inv.Readiness.Readiness != 35 {
			t.Errorf("readiness %+v, want 35", inv.Readiness)
		}
	})
	t.Run("handshakes sharing a key exchange keep every cipher suite", func(t *testing.T) {
		o := observation(t, "shop.example.com", model.ObsTLSHandshake, payload.TLSHandshake{
			VersionsSupported: []string{"TLS1.2", "TLS1.3"}, GroupsSupported: []string{},
			VersionNegotiations: []payload.Negotiation{
				{Version: "TLS1.3", Cipher: "TLS_AES_128_GCM_SHA256", Group: "X25519"},
				{Version: "TLS1.2", Cipher: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", Group: "X25519"},
				{Version: "TLS1.1", Cipher: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", Group: "P-256"},
			},
		})
		inv := build(t, options(), o)
		if len(inv.Uses) != 2 {
			t.Fatalf("uses %+v, want one per key exchange", inv.Uses)
		}
		for _, u := range inv.Uses {
			var excerpt struct {
				Ciphers []string `json:"ciphers"`
			}
			if len(u.Evidence) != 1 {
				t.Fatalf("%s: evidence %+v", u.Algorithm, u.Evidence)
			}
			if err := json.Unmarshal(u.Evidence[0].Excerpt, &excerpt); err != nil {
				t.Fatal(err)
			}
			want := []string{"TLS_AES_128_GCM_SHA256", "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"}
			if u.Algorithm != "ecdhe-x25519" {
				want = nil // one handshake: the excerpt's "cipher" says it all
			}
			if !slices.Equal(excerpt.Ciphers, want) {
				t.Errorf("%s: ciphers %v, want %v", u.Algorithm, excerpt.Ciphers, want)
			}
		}
	})
	t.Run("TLS 1.0 only, ECDHE", func(t *testing.T) {
		o := observation(t, "shop.example.com", model.ObsTLSHandshake, payload.TLSHandshake{
			VersionsSupported: []string{"TLS1.0"}, GroupsSupported: []string{},
			VersionNegotiations: []payload.Negotiation{{Version: "TLS1.0", Cipher: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", Group: "P-256"}},
		})
		got := rules(build(t, options(), o), host)
		if want := []string{"hygiene.tls.legacy-version", "hygiene.tls.no-tls13", "pq.kex.classical-only"}; !slices.Equal(got, want) {
			t.Errorf("findings %v, want %v", got, want)
		}
	})
	t.Run("a hybrid probe that got no answer proves nothing", func(t *testing.T) {
		o := observation(t, "shop.example.com", model.ObsTLSHandshake, payload.TLSHandshake{
			VersionsSupported: []string{"TLS1.2", "TLS1.3"}, GroupsSupported: []string{"X25519"}, GroupsUnanswered: []string{"X25519MLKEM768"},
		})
		if got := rules(build(t, options(), o), host); len(got) != 0 {
			t.Errorf("findings %v, want none", got)
		}
		// A server that refused TLS 1.3 cannot do hybrid key exchange, answered or not.
		o = observation(t, "shop.example.com", model.ObsTLSHandshake, payload.TLSHandshake{
			VersionsSupported: []string{"TLS1.2"}, GroupsSupported: []string{"X25519"}, GroupsUnanswered: []string{"X25519MLKEM768"},
		})
		if got, want := rules(build(t, options(), o), host), []string{"hygiene.tls.no-tls13", "pq.kex.classical-only"}; !slices.Equal(got, want) {
			t.Errorf("TLS 1.3 refused: findings %v, want %v", got, want)
		}
		// With the TLS 1.3 probe unanswered as well, nothing is proven.
		o = observation(t, "shop.example.com", model.ObsTLSHandshake, payload.TLSHandshake{
			VersionsSupported: []string{"TLS1.2"}, VersionsUnanswered: []string{"TLS1.3"},
			GroupsSupported: []string{"X25519"}, GroupsUnanswered: []string{"X25519MLKEM768"},
		})
		if got := rules(build(t, options(), o), host); len(got) != 0 {
			t.Errorf("TLS 1.3 unanswered: findings %v, want none", got)
		}
		// An unanswered classical probe changes nothing.
		o = observation(t, "shop.example.com", model.ObsTLSHandshake, payload.TLSHandshake{
			VersionsSupported: []string{"TLS1.2", "TLS1.3"}, GroupsSupported: []string{"X25519"}, GroupsUnanswered: []string{"P-384"},
		})
		if got, want := rules(build(t, options(), o), host), []string{"pq.kex.classical-only"}; !slices.Equal(got, want) {
			t.Errorf("findings %v, want %v", got, want)
		}
	})
	t.Run("only draft Kyber besides classical", func(t *testing.T) {
		inv := build(t, options(), handshake(t, "shop.example.com", "0x6399", "X25519"))
		if got, want := rules(inv, host), []string{"pq.kex.draft-kyber"}; !slices.Equal(got, want) {
			t.Errorf("findings %v, want %v", got, want)
		}
		if f := finding(t, inv, "pq.kex.draft-kyber"); f.RiskScore != 65 || f.Wave != model.WaveNow {
			t.Errorf("%+v", f)
		}
		both := build(t, options(), handshake(t, "shop.example.com", "0x6399", "X25519MLKEM768", "X25519"))
		if got := rules(both, host); len(got) != 0 {
			t.Errorf("with the standard group too: %v", got)
		}
	})
	t.Run("a group the registry does not know", func(t *testing.T) {
		inv := build(t, options(), handshake(t, "shop.example.com", "Curve9000", "X25519"))
		if got, want := rules(inv, host), []string{"pq.kex.classical-only", "pq.unknown"}; !slices.Equal(got, want) {
			t.Errorf("findings %v, want %v", got, want)
		}
		if f := finding(t, inv, "pq.unknown"); f.RiskScore != 51 || f.Wave != model.WaveNext || len(f.Uses) != 2 {
			t.Errorf("%+v", f)
		}
	})
}

func TestTLSVersionHygiene(t *testing.T) {
	for name, tc := range map[string]struct {
		versions []string
		want     []string
	}{
		"TLS 1.2 and 1.3":  {[]string{"TLS1.2", "TLS1.3"}, nil},
		"TLS 1.3 only":     {[]string{"TLS1.3"}, nil},
		"TLS 1.0 to 1.3":   {[]string{"TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"}, []string{"hygiene.tls.legacy-version"}},
		"TLS 1.1 and 1.2":  {[]string{"TLS1.1", "TLS1.2"}, []string{"hygiene.tls.legacy-version", "hygiene.tls.no-tls13"}},
		"TLS 1.2 only":     {[]string{"TLS1.2"}, []string{"hygiene.tls.no-tls13"}},
		"no version known": {nil, nil},
	} {
		t.Run(name, func(t *testing.T) {
			o := observation(t, "a.example.com", model.ObsTLSHandshake, payload.TLSHandshake{
				VersionsSupported: tc.versions, GroupsSupported: []string{"X25519MLKEM768"},
			})
			inv := build(t, options(), o)
			if got := rules(inv, "a.example.com:443"); !slices.Equal(got, tc.want) {
				t.Errorf("findings %v, want %v", got, tc.want)
			}
			for _, f := range inv.Findings {
				if f.Kind != "hygiene" || f.Wave != model.WaveNow || f.RiskFactors != (model.RiskFactors{}) {
					t.Errorf("%+v", f)
				}
			}
		})
	}
	for name, h := range map[string]payload.TLSHandshake{
		"the TLS 1.3 probe got no answer": {VersionsSupported: []string{"TLS1.2"}, VersionsUnanswered: []string{"TLS1.3"}},
		"the TLS 1.3 probe got no answer, but the default handshake used it": {
			VersionsSupported: []string{"TLS1.2"}, VersionsUnanswered: []string{"TLS1.3"},
			DefaultNegotiation: &payload.Negotiation{Version: "TLS1.3", Group: "X25519MLKEM768"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			h.GroupsSupported = []string{"X25519MLKEM768"}
			if got := rules(build(t, options(), observation(t, "a.example.com", model.ObsTLSHandshake, h)), "a.example.com:443"); len(got) != 0 {
				t.Errorf("findings %v, want none", got)
			}
		})
	}
	inv := build(t, options(), observation(t, "a.example.com", model.ObsTLSHandshake, payload.TLSHandshake{
		VersionsSupported: []string{"TLS1.0"}, GroupsSupported: []string{"X25519MLKEM768"},
	}))
	if f := finding(t, inv, "hygiene.tls.legacy-version"); f.Severity != model.SeverityHigh || f.RiskScore != 60 {
		t.Errorf("%+v", f)
	}
	if f := finding(t, inv, "hygiene.tls.no-tls13"); f.Severity != model.SeverityMedium || f.RiskScore != 40 {
		t.Errorf("%+v", f)
	}
}

func TestCertificateFindings(t *testing.T) {
	days := func(n int) time.Time { return now.AddDate(0, 0, n) }
	for name, tc := range map[string]struct {
		change func(*payload.Certificate)
		want   []string // besides pq.cert.classical, which every classical certificate has
	}{
		"healthy":                         {nil, nil},
		"expires in 10 days, warn 30":     {func(c *payload.Certificate) { c.NotAfter = days(10) }, []string{"hygiene.cert.expiring"}},
		"expires in exactly 30 days":      {func(c *payload.Certificate) { c.NotAfter = days(30) }, []string{"hygiene.cert.expiring"}},
		"expires in 31 days":              {func(c *payload.Certificate) { c.NotAfter = days(31) }, nil},
		"expired yesterday":               {func(c *payload.Certificate) { c.NotAfter = days(-1) }, []string{"hygiene.cert.expired"}},
		"expires this instant":            {func(c *payload.Certificate) { c.NotAfter = now }, []string{"hygiene.cert.expired"}},
		"RSA 1024":                        {func(c *payload.Certificate) { c.PubkeyAlg, c.PubkeyBits, c.Curve = "RSA", 1024, "" }, []string{"hygiene.cert.weak-key"}},
		"RSA 2048":                        {func(c *payload.Certificate) { c.PubkeyAlg, c.PubkeyBits, c.Curve = "RSA", 2048, "" }, nil},
		"ECDSA P-256 is not a short key":  {func(c *payload.Certificate) { c.PubkeyBits = 256 }, nil},
		"SHA-1 signature":                 {func(c *payload.Certificate) { c.SigAlg = "SHA1-RSA" }, []string{"hygiene.cert.sha1-sig"}},
		"SHA-1 with ECDSA":                {func(c *payload.Certificate) { c.SigAlg = "ECDSA-SHA1" }, []string{"hygiene.cert.sha1-sig"}},
		"SHA-1, OpenSSL spelling":         {func(c *payload.Certificate) { c.SigAlg = "sha1WithRSAEncryption" }, []string{"hygiene.cert.sha1-sig"}},
		"MD5 signature":                   {func(c *payload.Certificate) { c.SigAlg = "MD5-RSA" }, []string{"hygiene.cert.sha1-sig"}},
		"SHA-1 on a root is not reported": {func(c *payload.Certificate) { c.SigAlg, c.Position = "SHA1-RSA", payload.PositionRoot }, nil},
		"self-signed leaf":                {func(c *payload.Certificate) { c.SelfIssued = true }, []string{"hygiene.cert.self-signed-public"}},
		"self-signed root in the chain":   {func(c *payload.Certificate) { c.SelfIssued, c.Position = true, payload.PositionRoot }, nil},
		"everything at once": {
			func(c *payload.Certificate) {
				c.PubkeyAlg, c.PubkeyBits, c.Curve, c.SigAlg, c.SelfIssued, c.NotAfter = "RSA", 1024, "", "SHA1-RSA", true, days(5)
			},
			[]string{"hygiene.cert.expiring", "hygiene.cert.self-signed-public", "hygiene.cert.sha1-sig", "hygiene.cert.weak-key"},
		},
	} {
		t.Run(name, func(t *testing.T) {
			c := cert("a.example.com", tc.change)
			inv := build(t, options(), handshake(t, "a.example.com", "X25519MLKEM768"),
				observation(t, "a.example.com", model.ObsCertificate, c))
			got := rules(inv, c.SHA256Cert)
			if want := append(slices.Clone(tc.want), "pq.cert.classical"); !slices.Equal(got, want) {
				t.Errorf("findings %v, want %v", got, want)
			}
		})
	}

	t.Run("severities", func(t *testing.T) {
		expiring := build(t, options(), observation(t, "a.example.com", model.ObsCertificate,
			cert("a.example.com", func(c *payload.Certificate) { c.NotAfter = days(10) })))
		if f := finding(t, expiring, "hygiene.cert.expiring"); f.Severity != model.SeverityHigh {
			t.Errorf("%+v", f)
		}
		expired := build(t, options(), observation(t, "a.example.com", model.ObsCertificate,
			cert("a.example.com", func(c *payload.Certificate) { c.NotAfter = days(-1) })))
		if f := finding(t, expired, "hygiene.cert.expired"); f.Severity != model.SeverityCritical {
			t.Errorf("%+v", f)
		}
	})
	t.Run("the warning window comes from configuration", func(t *testing.T) {
		o := options()
		o.CertExpiryWarnDays = 5
		inv := build(t, o, observation(t, "a.example.com", model.ObsCertificate,
			cert("a.example.com", func(c *payload.Certificate) { c.NotAfter = days(10) })))
		if got := rules(inv, fingerprint("cert a.example.com")); !slices.Equal(got, []string{"pq.cert.classical"}) {
			t.Errorf("findings %v", got)
		}
	})
	t.Run("pq.cert.classical", func(t *testing.T) {
		inv := build(t, options(), handshake(t, "a.example.com", "X25519MLKEM768"),
			observation(t, "a.example.com", model.ObsCertificate, cert("a.example.com", nil)))
		f := finding(t, inv, "pq.cert.classical")
		want := model.RiskFactors{Urgency: 0.5, Exposure: 1, Doability: 0.6, Confidence: 1, SecrecyYears: 10, MigrationYears: 3, HorizonYears: 10}
		if f.RiskScore != 30 || f.Severity != model.SeverityMedium || f.Wave != model.WaveBlocked || f.RiskFactors != want || len(f.Uses) != 2 {
			t.Errorf("%+v", f)
		}
	})
	t.Run("a long-lived CA certificate is more urgent", func(t *testing.T) {
		ca := cert("Some CA", func(c *payload.Certificate) {
			c.Position, c.IsCA, c.SelfIssued, c.NotAfter = payload.PositionRoot, true, true, now.AddDate(9, 0, 0)
		})
		shortLived := cert("Other CA", func(c *payload.Certificate) {
			c.Position, c.IsCA, c.NotAfter = payload.PositionIntermediate, true, now.AddDate(2, 0, 0)
		})
		inv := build(t, options(), observation(t, "a.example.com", model.ObsCertificate, ca),
			observation(t, "a.example.com", model.ObsCertificate, shortLived))
		for _, f := range inv.Findings {
			want := 0.5
			if f.Asset.Natural == ca.SHA256Cert {
				want = 0.8
			}
			if f.RuleID != "pq.cert.classical" || f.RiskFactors.Urgency != want {
				t.Errorf("%s on %s: U=%v, want %v", f.RuleID, f.Asset.Natural, f.RiskFactors.Urgency, want)
			}
		}
	})
	t.Run("a post-quantum certificate has no finding", func(t *testing.T) {
		c := cert("a.example.com", func(c *payload.Certificate) {
			c.PubkeyAlg, c.PubkeyBits, c.Curve, c.SigAlg = "ML-DSA-65", 0, "", "ML-DSA-65"
		})
		inv := build(t, options(), observation(t, "a.example.com", model.ObsCertificate, c))
		if len(inv.Findings) != 0 {
			t.Errorf("findings %+v", inv.Findings)
		}
	})
}

func TestCorrelation(t *testing.T) {
	ca := cert("Some CA", func(c *payload.Certificate) { c.Position, c.IsCA, c.SelfIssued = payload.PositionRoot, true, true })
	leafA := cert("a.example.com", func(c *payload.Certificate) { c.IssuerSHA256Cert = ca.SHA256Cert })
	// b.example.com serves a renewed certificate that kept a.example.com's key.
	leafB := cert("b.example.com", func(c *payload.Certificate) {
		c.SHA256SPKI, c.IssuerSHA256Cert = leafA.SHA256SPKI, fingerprint("a CA the server did not send")
	})
	inv := build(t, options(),
		handshake(t, "a.example.com", "X25519"), observation(t, "a.example.com", model.ObsCertificate, leafA),
		observation(t, "a.example.com", model.ObsCertificate, ca),
		handshake(t, "b.example.com", "X25519"), observation(t, "b.example.com", model.ObsCertificate, leafB),
		// The same wildcard leaf and CA seen again on a second endpoint.
		handshake(t, "c.example.com", "X25519"), observation(t, "c.example.com", model.ObsCertificate, leafA),
		observation(t, "c.example.com", model.ObsCertificate, ca),
	)
	count := map[model.AssetType]int{}
	for _, a := range inv.Assets {
		count[a.Type]++
		if a.Exposure != model.ExposureInternet {
			t.Errorf("%s %s exposure %s, want internet (reached by the external scanner)", a.Type, a.Name, a.Exposure)
		}
	}
	if count[model.AssetEndpoint] != 3 || count[model.AssetCertificate] != 3 || count[model.AssetKey] != 2 {
		t.Errorf("assets by type: %v", count)
	}
	var links []string
	short := func(r inventory.Ref) string {
		for name, fp := range map[string]string{"leafA": leafA.SHA256Cert, "leafB": leafB.SHA256Cert, "ca": ca.SHA256Cert, "keyA": leafA.SHA256SPKI, "keyCA": ca.SHA256SPKI} {
			if r.Natural == fp {
				return name
			}
		}
		return r.Natural
	}
	for _, l := range inv.Links {
		links = append(links, short(l.From)+" "+l.Relation+" "+short(l.To))
	}
	slices.Sort(links)
	want := []string{
		"a.example.com:443 presents leafA", "b.example.com:443 presents leafB", "c.example.com:443 presents leafA",
		"ca uses-key keyCA", "leafA issued-by ca", "leafA uses-key keyA", "leafB uses-key keyA",
	}
	if !slices.Equal(links, want) {
		t.Errorf("links:\n got %v\nwant %v", links, want)
	}
	// Seen on two endpoints, still one use per (asset, algorithm, purpose, context).
	seen := map[inventory.UseKey]bool{}
	for _, u := range inv.Uses {
		if seen[u.UseKey] {
			t.Errorf("duplicate use %+v", u.UseKey)
		}
		seen[u.UseKey] = true
		if len(u.Evidence) != 1 || u.Confidence != 1 || u.RegistryVersion < 1 {
			t.Errorf("use %+v", u)
		}
	}
	// A certificate without crypto of its own would dilute the score: keys carry no uses.
	if inv.Readiness == nil || inv.Readiness.Assets != 6 {
		t.Errorf("readiness %+v, want 6 assets with crypto (3 endpoints, 3 certificates)", inv.Readiness)
	}
}

// docs/RISK_MODEL.md §5 and §6: readiness.
func TestReadiness(t *testing.T) {
	t.Run("no assets, no score", func(t *testing.T) {
		if inv := build(t, options()); inv.Readiness != nil {
			t.Errorf("readiness %+v, want none", inv.Readiness)
		}
	})
	t.Run("only blocked findings", func(t *testing.T) {
		inv := build(t, options(), handshake(t, "a.example.com", "X25519MLKEM768"),
			observation(t, "a.example.com", model.ObsCertificate, cert("a.example.com", nil)))
		// Endpoint: no finding. Certificate: pq.cert.classical, risk 30, blocked.
		want := inventory.Readiness{Readiness: 85, Achievable: 100, Assets: 2, Blocked: 1}
		if inv.Readiness == nil || *inv.Readiness != want {
			t.Errorf("readiness %+v, want %+v", inv.Readiness, want)
		}
	})
	t.Run("a classical endpoint", func(t *testing.T) {
		inv := build(t, options(), handshake(t, "a.example.com", "X25519"),
			observation(t, "a.example.com", model.ObsCertificate, cert("a.example.com", nil)))
		// 100 × (1 − (65 + 30) / 200) and 100 × (1 − 65 / 200).
		want := inventory.Readiness{Readiness: 52.5, Achievable: 67.5, Assets: 2, Blocked: 1}
		if inv.Readiness == nil || *inv.Readiness != want {
			t.Errorf("readiness %+v, want %+v", inv.Readiness, want)
		}
	})
	t.Run("hygiene findings do not count", func(t *testing.T) {
		inv := build(t, options(), observation(t, "a.example.com", model.ObsTLSHandshake, payload.TLSHandshake{
			VersionsSupported: []string{"TLS1.0"}, GroupsSupported: []string{"X25519MLKEM768"},
		}))
		if len(inv.Findings) != 2 || inv.Readiness == nil || inv.Readiness.Readiness != 100 {
			t.Errorf("findings %d, readiness %+v", len(inv.Findings), inv.Readiness)
		}
	})
}

func TestBadObservationsAreSkipped(t *testing.T) {
	good := handshake(t, "a.example.com", "X25519")
	bad := map[string]model.Observation{
		"unknown kind":        {Kind: "Telepathy", PayloadVersion: 1, Payload: []byte("{}")},
		"newer payload":       {Kind: model.ObsTLSHandshake, PayloadVersion: 2, Subject: good.Subject, Payload: good.Payload},
		"version zero":        {Kind: model.ObsTLSHandshake, Subject: good.Subject, Payload: good.Payload},
		"not JSON":            {Kind: model.ObsTLSHandshake, PayloadVersion: 1, Subject: good.Subject, Payload: []byte("{")},
		"no host":             {Kind: model.ObsTLSHandshake, PayloadVersion: 1, Payload: good.Payload},
		"bad port":            {Kind: model.ObsTLSHandshake, PayloadVersion: 1, Subject: model.SubjectRef{Host: "a", Port: 70000}, Payload: good.Payload},
		"cert without hashes": {Kind: model.ObsCertificate, PayloadVersion: 1, Subject: good.Subject, Payload: []byte(`{"subject":"CN=x"}`)},
		"cert with bad hash":  {Kind: model.ObsCertificate, PayloadVersion: 1, Subject: good.Subject, Payload: []byte(`{"sha256_cert":"` + strings.Repeat("z", 64) + `","sha256_spki":"` + strings.Repeat("a", 64) + `"}`)},
		"DNS not JSON":        {Kind: model.ObsDNSResolution, PayloadVersion: 1, Payload: []byte("[")},
		"DNS without a name":  {Kind: model.ObsDNSResolution, PayloadVersion: 1, Payload: []byte(`{"addresses":["192.0.2.1"]}`)},
		"cert not JSON":       {Kind: model.ObsCertificate, PayloadVersion: 1, Subject: good.Subject, Payload: []byte("nope")},
	}
	for name, o := range bad {
		t.Run(name, func(t *testing.T) {
			inv, errs := engine(t).Build([]model.Observation{o, good}, options())
			if len(errs) != 1 || !strings.Contains(errs[0].Error(), "observation 0") {
				t.Errorf("errors %v, want one naming observation 0", errs)
			}
			if len(inv.Assets) != 1 || len(inv.Findings) != 1 {
				t.Errorf("the good observation was lost: %d assets, %d findings", len(inv.Assets), len(inv.Findings))
			}
		})
	}
}

// A resolved name uses no cryptography: it adds no asset and does not dilute
// readiness, and it is not an error.
func TestDNSResolutionAddsNothing(t *testing.T) {
	dns := observation(t, "a.example.com", model.ObsDNSResolution,
		payload.DNSResolution{Name: "a.example.com", CNAMEs: []string{"lb.example.net"}, Addresses: []string{"192.0.2.1"}})
	dns.Subject.Port = 0
	with := build(t, options(), dns, handshake(t, "a.example.com", "X25519"))
	without := build(t, options(), handshake(t, "a.example.com", "X25519"))
	if len(with.Assets) != 1 || len(with.Findings) != len(without.Findings) || !reflect.DeepEqual(with.Readiness, without.Readiness) {
		t.Errorf("with the DNS observation: %d assets, %d findings, readiness %+v; without: %+v",
			len(with.Assets), len(with.Findings), with.Readiness, without.Readiness)
	}
}

func TestStableOrder(t *testing.T) {
	var obs []model.Observation
	for _, host := range []string{"c.example.com", "a.example.com", "b.example.com"} {
		obs = append(obs, handshake(t, host, "X25519", "P-256"), observation(t, host, model.ObsCertificate, cert(host, nil)))
	}
	first, err := json.Marshal(build(t, options(), obs...))
	if err != nil {
		t.Fatal(err)
	}
	slices.Reverse(obs)
	second, _ := json.Marshal(build(t, options(), obs...))
	if string(first) != string(second) {
		t.Error("the inventory depends on the order observations arrive in")
	}
	inv := build(t, options(), obs...)
	if !slices.IsSortedFunc(inv.Findings, func(a, b inventory.Finding) int { return int(b.RiskScore - a.RiskScore) }) {
		t.Error("findings are not sorted by risk, highest first")
	}
}

// startRun creates a source (or reuses one) and a running scan of it.
func startRun(t *testing.T, st *memory.Store, org, source uuid.UUID, at time.Time) Run {
	t.Helper()
	ctx := context.Background()
	if source == uuid.Nil {
		src, err := st.CreateSource(ctx, org, model.Source{Kind: "domain", Ref: "example.com"}, at)
		if err != nil {
			t.Fatal(err)
		}
		source = src.ID
	}
	run, err := st.CreateScanRun(ctx, org, source, 1, 1, at)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.StartScanRun(ctx, org, run.ID, at); err != nil {
		t.Fatal(err)
	}
	return Run{OrgID: org, ScanRunID: run.ID, SourceID: source, SeenAt: at}
}

// docs/RISK_MODEL.md §6: "Same scan run twice on an unchanged target".
func TestPersistIsIdempotent(t *testing.T) {
	ctx := context.Background()
	st := memory.New()
	org := uuid.New()
	obs := []model.Observation{
		handshake(t, "a.example.com", "X25519", "P-256"),
		observation(t, "a.example.com", model.ObsCertificate, cert("a.example.com", func(c *payload.Certificate) { c.NotAfter = now.AddDate(0, 0, 3) })),
	}
	// The scan scored with a user's secrecy lifetime, which the report shows
	// but the store must not be handed back: the user may have changed it.
	o := options()
	years := 25
	o.Secrecy = func(model.AssetType, string) *int { return &years }
	inv := build(t, o, obs...)

	first := startRun(t, st, org, uuid.Nil, now)
	if err := Persist(ctx, st, first, obs, inv); err != nil {
		t.Fatal(err)
	}
	stored, _ := st.Assets(ctx, org, "")
	for i, a := range stored {
		if inv.Assets[i].SecrecyYears == nil || a.SecrecyYears != nil {
			t.Errorf("asset %s: inventory secrecy %v, stored %v", a.Natural, inv.Assets[i].SecrecyYears, a.SecrecyYears)
		}
	}
	before, _ := st.Findings(ctx, org)
	second := startRun(t, st, org, first.SourceID, now.Add(time.Hour))
	if err := Persist(ctx, st, second, obs, inv); err != nil {
		t.Fatal(err)
	}
	after, _ := st.Findings(ctx, org)

	if len(before) != 3 || len(after) != 3 {
		t.Fatalf("%d findings, then %d; want 3 both times", len(before), len(after))
	}
	for i := range after {
		b, a := before[i], after[i]
		if a.ID != b.ID || !a.FirstSeen.Equal(now) || !a.LastSeen.Equal(now.Add(time.Hour)) || a.LastScanRunID != second.ScanRunID || a.Status != model.FindingOpen {
			t.Errorf("finding %s: %+v", a.RuleID, a)
		}
		if len(a.CryptoUseIDs) != len(inv.Findings[i].Uses) && a.RuleID == inv.Findings[i].RuleID {
			t.Errorf("finding %s links %d uses", a.RuleID, len(a.CryptoUseIDs))
		}
	}
	assets, _ := st.Assets(ctx, org, "")
	uses, _ := st.CryptoUses(ctx, org, uuid.Nil)
	links, _ := st.AssetLinks(ctx, org)
	if len(assets) != 3 || len(uses) != 5 || len(links) != 2 {
		t.Errorf("%d assets, %d uses, %d links; want 3, 5, 2", len(assets), len(uses), len(links))
	}
	for _, u := range uses {
		evidence, _ := st.Evidence(ctx, org, u.ID)
		if len(evidence) != 1 || evidence[0].ObservationID == uuid.Nil || evidence[0].Source != "external.tls" {
			t.Errorf("evidence for %s: %+v", u.Algorithm, evidence)
		}
	}
	for _, a := range assets {
		sources, _ := st.AssetSources(ctx, org, a.ID)
		if len(sources) != 1 || sources[0].FirstScanRunID != first.ScanRunID || sources[0].LastScanRunID != second.ScanRunID {
			t.Errorf("sources of %s: %+v", a.Name, sources)
		}
	}
	// Another organization sees none of it.
	if other, _ := st.Findings(ctx, uuid.New()); len(other) != 0 {
		t.Errorf("another organization sees %d findings", len(other))
	}
}

func TestPersistFailures(t *testing.T) {
	obs := []model.Observation{handshake(t, "a.example.com", "X25519")}
	inv := build(t, options(), obs...)
	org := uuid.New()
	for name, tc := range map[string]struct {
		change func(*Run, *inventory.Inventory)
		want   string
	}{
		"no scan run":      {func(r *Run, _ *inventory.Inventory) { r.ScanRunID = uuid.Nil }, "store observation 0"},
		"unknown scan run": {func(r *Run, _ *inventory.Inventory) { r.ScanRunID = uuid.New() }, "store observation 0"},
		"no seen time":     {func(r *Run, _ *inventory.Inventory) { r.SeenAt = time.Time{} }, "store asset endpoint a.example.com:443"},
		"a link to an asset that is not in the inventory": {func(_ *Run, inv *inventory.Inventory) {
			inv.Links = append(inv.Links, inventory.Link{From: inv.Assets[0].Ref, To: inventory.Ref{Type: model.AssetKey, Natural: "x"}, Relation: model.RelationUsesKey})
		}, "store link"},
	} {
		t.Run(name, func(t *testing.T) {
			st := memory.New()
			r, i := startRun(t, st, org, uuid.Nil, now), inv
			tc.change(&r, &i)
			err := Persist(context.Background(), st, r, obs, i)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
	// Without a stored source (a CLI scan) nothing is recorded as its origin, and that is fine.
	st := memory.New()
	run := startRun(t, st, org, uuid.Nil, now)
	run.SourceID = uuid.Nil
	if err := Persist(context.Background(), st, run, obs, inv); err != nil {
		t.Error(err)
	}
}

func TestNewRejectsBadData(t *testing.T) {
	reg, err := classify.Load(data.FS(""), nil)
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) []byte {
		b, err := data.FS("").(interface{ ReadFile(string) ([]byte, error) }).ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	if _, err := New(fstest.MapFS{"rules.yaml": {Data: read("rules.yaml")}}, reg); err == nil || !strings.Contains(err.Error(), "risk.yaml") {
		t.Errorf("no risk.yaml: %v", err)
	}
	if _, err := New(fstest.MapFS{"risk.yaml": {Data: read("risk.yaml")}}, reg); err == nil || !strings.Contains(err.Error(), "rules.yaml") {
		t.Errorf("no rules.yaml: %v", err)
	}
}

func sshServer(t *testing.T, host string, change func(*payload.SSHKexInit)) model.Observation {
	t.Helper()
	p := payload.SSHKexInit{
		Host: host, Port: 22, Banner: "SSH-2.0-OpenSSH_9.9",
		Kex:        []string{"mlkem768x25519-sha256", "curve25519-sha256", "curve25519-sha256@libssh.org", "ext-info-s", "kex-strict-s-v00@openssh.com"},
		HostKey:    []string{"ssh-ed25519", "rsa-sha2-512"},
		CiphersC2S: []string{"chacha20-poly1305@openssh.com", "aes256-gcm@openssh.com"},
		MACsC2S:    []string{"hmac-sha2-256-etm@openssh.com", "umac-128-etm@openssh.com"},
	}
	if change != nil {
		change(&p)
	}
	o := observation(t, host, model.ObsSSHKexInit, p)
	o.Source, o.Subject.Port = "external.ssh", 22
	return o
}

func TestSSH(t *testing.T) {
	const host = "git.example.com:22"
	t.Run("hybrid key exchange offered", func(t *testing.T) {
		inv := build(t, options(), sshServer(t, "git.example.com", nil))
		if got := rules(inv, host); len(got) != 0 {
			t.Errorf("findings %v, want none", got)
		}
		if len(inv.Assets) != 1 || inv.Assets[0].Exposure != model.ExposureInternet ||
			inv.Assets[0].Labels[inventory.LabelProtocol] != "ssh" || inv.Assets[0].Labels[inventory.LabelSSHBanner] != "SSH-2.0-OpenSSH_9.9" {
			t.Errorf("asset %+v", inv.Assets)
		}
		var got []string
		for _, u := range inv.Uses {
			got = append(got, string(u.Purpose)+" "+u.Algorithm+" "+string(u.Status)+" "+u.Context)
		}
		// The two spellings of curve25519 are one use; the markers are none.
		want := []string{
			"encryption aes-256-gcm safe supported", "encryption chacha20-poly1305 safe supported",
			"key-exchange ecdhe-x25519 vulnerable supported", "key-exchange mlkem768x25519-sha256 hybrid supported",
			"mac hmac-sha256 safe supported", "mac umac-128 safe supported",
			"signature ed25519 vulnerable supported", "signature rsa vulnerable supported",
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("uses\n%v, want\n%v", got, want)
		}
		for _, u := range inv.Uses {
			if u.Algorithm == "ecdhe-x25519" && !strings.Contains(string(u.Evidence[0].Excerpt), `"curve25519-sha256","curve25519-sha256@libssh.org"`) {
				t.Errorf("evidence %s", u.Evidence[0].Excerpt)
			}
		}
	})
	t.Run("classical key exchange only", func(t *testing.T) {
		inv := build(t, options(), sshServer(t, "git.example.com", func(p *payload.SSHKexInit) {
			p.Kex = []string{"curve25519-sha256", "ecdh-sha2-nistp256", "diffie-hellman-group14-sha256"}
		}))
		if got, want := rules(inv, host), []string{"pq.ssh.classical-kex"}; !slices.Equal(got, want) {
			t.Fatalf("findings %v, want %v", got, want)
		}
		f := finding(t, inv, "pq.ssh.classical-kex")
		if f.RiskScore != 65 || f.Wave != model.WaveNow || len(f.Uses) != 3 || !strings.Contains(f.Recommendation, "mlkem768x25519-sha256") {
			t.Errorf("%+v", f)
		}
	})
	t.Run("sntrup counts as hybrid", func(t *testing.T) {
		inv := build(t, options(), sshServer(t, "git.example.com", func(p *payload.SSHKexInit) {
			p.Kex = []string{"sntrup761x25519-sha512@openssh.com", "curve25519-sha256"}
		}))
		if got := rules(inv, host); len(got) != 0 {
			t.Errorf("findings %v, want none", got)
		}
	})
	for name, change := range map[string]func(*payload.SSHKexInit){
		"ssh-dss":         func(p *payload.SSHKexInit) { p.HostKey = append(p.HostKey, "ssh-dss") },
		"group1":          func(p *payload.SSHKexInit) { p.Kex = append(p.Kex, "diffie-hellman-group1-sha1") },
		"a CBC cipher":    func(p *payload.SSHKexInit) { p.CiphersC2S = append(p.CiphersC2S, "aes256-cbc") },
		"rijndael CBC":    func(p *payload.SSHKexInit) { p.CiphersC2S = append(p.CiphersC2S, "rijndael-cbc@lysator.liu.se") },
		"hmac-md5":        func(p *payload.SSHKexInit) { p.MACsC2S = append(p.MACsC2S, "hmac-md5-etm@openssh.com") },
		"arcfour":         func(p *payload.SSHKexInit) { p.CiphersC2S = append(p.CiphersC2S, "arcfour256") },
		"upper-case name": func(p *payload.SSHKexInit) { p.MACsC2S = append(p.MACsC2S, "HMAC-MD5") },
	} {
		t.Run("weak: "+name, func(t *testing.T) {
			inv := build(t, options(), sshServer(t, "git.example.com", change))
			got := rules(inv, host)
			if !slices.Contains(got, "hygiene.ssh.weak-algos") || slices.Contains(got, "pq.ssh.classical-kex") {
				t.Fatalf("findings %v", got)
			}
			if f := finding(t, inv, "hygiene.ssh.weak-algos"); f.Severity != model.SeverityMedium || f.Kind != "hygiene" {
				t.Errorf("%+v", f)
			}
		})
	}
	t.Run("the TLS rules do not apply", func(t *testing.T) {
		inv := build(t, options(), sshServer(t, "git.example.com", func(p *payload.SSHKexInit) { p.Kex = []string{"curve25519-sha256"} }))
		for _, r := range rules(inv, host) {
			if strings.HasPrefix(r, "pq.kex.") || strings.HasPrefix(r, "hygiene.tls.") {
				t.Errorf("finding %s on an SSH endpoint", r)
			}
		}
	})
	t.Run("the NIST-curve ML-KEM hybrids", func(t *testing.T) {
		for _, kex := range []string{"mlkem768nistp256-sha256", "mlkem1024nistp384-sha384"} {
			inv := build(t, options(), sshServer(t, "git.example.com", func(p *payload.SSHKexInit) { p.Kex = []string{kex, "ecdh-sha2-nistp256"} }))
			if got := rules(inv, host); len(got) != 0 {
				t.Errorf("%s: findings %v, want none", kex, got)
			}
		}
	})
	t.Run("an unknown name", func(t *testing.T) {
		inv := build(t, options(), sshServer(t, "git.example.com", func(p *payload.SSHKexInit) { p.Kex = append(p.Kex, "quantum-magic@example.com") }))
		if got, want := rules(inv, host), []string{"pq.unknown"}; !slices.Equal(got, want) {
			t.Errorf("findings %v, want %v", got, want)
		}
	})
}

func TestSMTP(t *testing.T) {
	const host = "mail.example.com:25"
	smtp := func(body payload.SMTPStartTLS) model.Observation {
		o := observation(t, "mail.example.com", model.ObsSMTPStartTLS, body)
		o.Source, o.Subject.Port = "external.smtp", 25
		return o
	}
	t.Run("classical STARTTLS", func(t *testing.T) {
		inv := build(t, options(), smtp(payload.SMTPStartTLS{Host: "mail.example.com", Port: 25, StartTLSOffered: true, TLS: &payload.TLSHandshake{
			Host: "mail.example.com", Port: 25, VersionsSupported: []string{"TLS1.0", "TLS1.2"}, GroupsSupported: []string{"X25519"},
			DefaultNegotiation: &payload.Negotiation{Version: "TLS1.2", Cipher: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", Group: "X25519"},
		}}))
		want := []string{"hygiene.tls.legacy-version", "hygiene.tls.no-tls13", "pq.kex.classical-only"}
		if got := rules(inv, host); !slices.Equal(got, want) {
			t.Errorf("findings %v, want %v", got, want)
		}
		if l := inv.Assets[0].Labels; l[inventory.LabelProtocol] != "smtp" || l[inventory.LabelSMTPStartTLS] != "true" {
			t.Errorf("labels %v", l)
		}
	})
	t.Run("hybrid STARTTLS", func(t *testing.T) {
		inv := build(t, options(), smtp(payload.SMTPStartTLS{StartTLSOffered: true, TLS: &payload.TLSHandshake{
			VersionsSupported: []string{"TLS1.2", "TLS1.3"}, GroupsSupported: []string{"X25519MLKEM768", "X25519"},
		}}))
		if got := rules(inv, host); len(got) != 0 {
			t.Errorf("findings %v, want none", got)
		}
	})
	t.Run("no STARTTLS", func(t *testing.T) {
		inv := build(t, options(), smtp(payload.SMTPStartTLS{Host: "mail.example.com", Port: 25}))
		if len(inv.Assets) != 1 || inv.Assets[0].Labels[inventory.LabelSMTPStartTLS] != "false" || len(inv.Uses) != 0 || len(inv.Findings) != 0 {
			t.Errorf("assets %+v, uses %d, findings %d", inv.Assets, len(inv.Uses), len(inv.Findings))
		}
		// An endpoint without cryptography is outside the readiness score.
		if inv.Readiness != nil {
			t.Errorf("readiness %+v", inv.Readiness)
		}
	})
	t.Run("a subject that is not an endpoint", func(t *testing.T) {
		bad := smtp(payload.SMTPStartTLS{})
		bad.Subject.Port = 0
		ssh := sshServer(t, "git.example.com", nil)
		ssh.Subject.Host = ""
		if _, errs := engine(t).Build([]model.Observation{bad, ssh}, options()); len(errs) != 2 {
			t.Errorf("errors %v, want 2", errs)
		}
	})
}
