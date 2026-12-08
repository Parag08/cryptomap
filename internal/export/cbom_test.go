package export_test

import (
	"bytes"
	"encoding/csv"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v5"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/export"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/service"
)

const (
	schemaDir = "../../test/schemas"
	schemaURL = "http://cyclonedx.org/schema/"
)

// cbomSchema compiles the official CycloneDX 1.6 JSON schema vendored in
// test/schemas, with the two schemas it refers to.
func cbomSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	c := jsonschema.NewCompiler()
	c.Draft = jsonschema.Draft7
	c.AssertFormat = true
	for _, name := range []string{"bom-1.6.schema.json", "spdx.schema.json", "jsf-0.82.schema.json"} {
		f, err := os.Open(filepath.Join(schemaDir, name)) //nolint:gosec // a vendored schema
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close() //nolint:errcheck // read-only
		if err := c.AddResource(schemaURL+name, f); err != nil {
			t.Fatal(err)
		}
	}
	s, err := c.Compile(schemaURL + "bom-1.6.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func registry(t *testing.T) *classify.Registry {
	t.Helper()
	reg, err := classify.Load(data.FS(""), nil)
	if err != nil {
		t.Fatal(err)
	}
	return reg
}

type bom struct {
	BOMFormat    string `json:"bomFormat"`
	SpecVersion  string `json:"specVersion"`
	SerialNumber string `json:"serialNumber"`
	Metadata     struct {
		Timestamp string `json:"timestamp"`
	} `json:"metadata"`
	Components []struct {
		Ref    string `json:"bom-ref"`
		Type   string `json:"type"`
		Name   string `json:"name"`
		Crypto struct {
			AssetType string `json:"assetType"`
			Algorithm struct {
				Primitive string `json:"primitive"`
				Parameter string `json:"parameterSetIdentifier"`
				Curve     string `json:"curve"`
				Level     *int   `json:"nistQuantumSecurityLevel"`
			} `json:"algorithmProperties"`
			Certificate struct {
				Subject   string `json:"subjectName"`
				Issuer    string `json:"issuerName"`
				NotBefore string `json:"notValidBefore"`
				NotAfter  string `json:"notValidAfter"`
				SigRef    string `json:"signatureAlgorithmRef"`
				KeyRef    string `json:"subjectPublicKeyRef"`
			} `json:"certificateProperties"`
			Material struct {
				Type   string `json:"type"`
				Size   int    `json:"size"`
				AlgRef string `json:"algorithmRef"`
			} `json:"relatedCryptoMaterialProperties"`
			Protocol struct {
				Type    string `json:"type"`
				Version string `json:"version"`
				Suites  []struct {
					Name       string   `json:"name"`
					Algorithms []string `json:"algorithms"`
				} `json:"cipherSuites"`
			} `json:"protocolProperties"`
		} `json:"cryptoProperties"`
		Evidence struct {
			Occurrences []struct {
				Location string `json:"location"`
			} `json:"occurrences"`
		} `json:"evidence"`
		Properties []struct{ Name, Value string } `json:"properties"`
	} `json:"components"`
	Dependencies []struct {
		Ref       string   `json:"ref"`
		DependsOn []string `json:"dependsOn"`
	} `json:"dependencies"`
}

// writeCBOM renders the report, checks it against the official schema and
// that every reference points at a component, and returns it decoded.
func writeCBOM(t *testing.T, rep export.Report) bom {
	t.Helper()
	var buf bytes.Buffer
	if err := export.WriteCBOM(&buf, rep, registry(t)); err != nil {
		t.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if err := cbomSchema(t).Validate(doc); err != nil {
		t.Fatalf("the CBOM does not validate against the CycloneDX 1.6 schema: %#v", err)
	}
	var b bom
	if err := json.Unmarshal(buf.Bytes(), &b); err != nil {
		t.Fatal(err)
	}
	refs := map[string]bool{}
	for _, c := range b.Components {
		if refs[c.Ref] {
			t.Errorf("bom-ref %q is used twice", c.Ref)
		}
		refs[c.Ref] = true
	}
	check := func(from, ref string) {
		if ref != "" && !refs[ref] {
			t.Errorf("%s refers to %q, which is not a component", from, ref)
		}
	}
	for _, c := range b.Components {
		check(c.Ref, c.Crypto.Certificate.SigRef)
		check(c.Ref, c.Crypto.Certificate.KeyRef)
		check(c.Ref, c.Crypto.Material.AlgRef)
		for _, s := range c.Crypto.Protocol.Suites {
			for _, a := range s.Algorithms {
				check(c.Ref, a)
			}
		}
	}
	inGraph := map[string]bool{}
	for _, d := range b.Dependencies {
		inGraph[d.Ref] = true
	}
	for _, c := range b.Components {
		if c.Type == "cryptographic-asset" && !inGraph[c.Ref] {
			t.Errorf("component %q is missing from the dependency graph", c.Ref)
		}
	}
	for _, d := range b.Dependencies {
		check("dependencies", d.Ref)
		for _, on := range d.DependsOn {
			check(d.Ref, on)
		}
	}
	return b
}

func (b bom) component(t *testing.T, ref string) int {
	t.Helper()
	for i, c := range b.Components {
		if c.Ref == ref {
			return i
		}
	}
	t.Fatalf("no component %q", ref)
	return -1
}

func (b bom) dependsOn(ref string) []string {
	for _, d := range b.Dependencies {
		if d.Ref == ref {
			return d.DependsOn
		}
	}
	return nil
}

// estate is a small inventory with one of everything the CBOM describes.
func estate() export.Report {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	ep := inventory.Ref{Type: model.AssetEndpoint, Natural: "shop.example.com:443"}
	ssh := inventory.Ref{Type: model.AssetEndpoint, Natural: "shop.example.com:22"}
	cert := inventory.Ref{Type: model.AssetCertificate, Natural: "cert-1"}
	root := inventory.Ref{Type: model.AssetCertificate, Natural: "cert-0"}
	key := inventory.Ref{Type: model.AssetKey, Natural: "spki-1"}
	repo := inventory.Ref{Type: model.AssetRepo, Natural: "github.com/acme/shop"}
	use := func(a inventory.Ref, alg string, p model.Purpose, ctx string, st model.QuantumStatus) inventory.Use {
		return inventory.Use{UseKey: inventory.UseKey{Asset: a, Algorithm: alg, Purpose: p, Context: ctx}, Status: st, Confidence: 1}
	}
	kex := use(ep, "ecdhe-x25519", model.PurposeKeyExchange, model.ContextSupported, model.StatusVulnerable)
	// A mail server that no longer offers STARTTLS still has the use of an earlier scan.
	stale := use(inventory.Ref{Type: model.AssetEndpoint, Natural: "plain.example.com:25"}, "ecdhe-p521", model.PurposeKeyExchange, model.ContextNegotiated, model.StatusVulnerable)
	stale.Evidence = []inventory.Evidence{{Source: "external.smtp", Excerpt: json.RawMessage(`{"cipher":"TLS_AES_128_GCM_SHA256"}`)}}
	negotiated := use(ep, "x25519mlkem768", model.PurposeKeyExchange, model.ContextNegotiated, model.StatusHybrid)
	negotiated.Evidence = []inventory.Evidence{
		{Source: "external.tls", Excerpt: json.RawMessage(`{"version":"TLS 1.3","cipher":"TLS_AES_256_GCM_SHA384","ciphers":["TLS_AES_256_GCM_SHA384","TLS_CHACHA20_POLY1305_SHA256"],"group":"X25519MLKEM768"}`)},
		{Source: "external.other", Excerpt: json.RawMessage(`not JSON`)},
	}
	return export.NewReport(service.ScanResult{
		StartedAt: at, FinishedAt: at,
		Inventory: inventory.Inventory{
			Assets: []inventory.Asset{
				{Ref: ep, Name: "shop.example.com:443", Exposure: model.ExposureInternet, Labels: map[string]string{
					inventory.LabelProtocol: inventory.ProtocolTLS, inventory.LabelTLSVersions: "TLS 1.2,TLS 1.3",
				}},
				{Ref: ssh, Name: "shop.example.com:22", Exposure: model.ExposureInternet, Labels: map[string]string{inventory.LabelProtocol: inventory.ProtocolSSH}},
				{Ref: cert, Name: "CN=shop.example.com", Exposure: model.ExposureInternet, Labels: map[string]string{
					inventory.LabelCertSubject: "CN=shop.example.com", inventory.LabelCertIssuer: "CN=Example CA",
					inventory.LabelCertNotBefore: "2026-01-01T00:00:00+01:00", inventory.LabelCertNotAfter: "2027-01-01T00:00:00Z",
				}},
				{Ref: root, Name: "CN=Example CA", Labels: map[string]string{inventory.LabelCertNotAfter: "not a time"}},
				{Ref: key, Name: "rsa 2048", Labels: map[string]string{inventory.LabelKeyBits: "2048"}},
				{Ref: repo, Name: "acme/shop"},
				{Ref: inventory.Ref{Type: model.AssetEndpoint, Natural: "idle.example.com:25"}},
				{Ref: inventory.Ref{Type: model.AssetEndpoint, Natural: "plain.example.com:25"}, Labels: map[string]string{
					inventory.LabelProtocol: inventory.ProtocolSMTP, inventory.LabelSMTPStartTLS: "false",
				}},
				{Ref: inventory.Ref{Type: model.AssetEndpoint, Natural: "mx.example.com:25"}, Labels: map[string]string{
					inventory.LabelProtocol: inventory.ProtocolSMTP, inventory.LabelSMTPStartTLS: "true",
				}},
			},
			Uses: []inventory.Use{
				stale,
				kex,
				negotiated,
				use(ep, "x25519mlkem768", model.PurposeKeyExchange, model.ContextSupported, model.StatusHybrid),
				use(ep, "aes-256-gcm", model.PurposeEncryption, model.ContextNegotiated, model.StatusSafe),
				use(ssh, "ed25519", model.PurposeSignature, model.ContextSupported, model.StatusVulnerable),
				use(ssh, "made-up-kex", model.PurposeKeyExchange, model.ContextSupported, model.StatusUnknown),
				use(cert, "rsa-2048", model.PurposeSignature, model.ContextCertSig, model.StatusVulnerable),
				use(cert, "sha256", model.PurposeHash, model.ContextCertSig, model.StatusWeakened),
				use(cert, "rsa-2048", model.PurposeSignature, model.ContextCertKey, model.StatusVulnerable), // the key's algorithm is a use of its certificate
				use(root, "ecdsa-p384", model.PurposeSignature, model.ContextCertSig, model.StatusVulnerable),
				use(repo, "rsa", model.PurposeEncryption, model.ContextCodeCall, model.StatusVulnerable),
				use(repo, "rsa", model.PurposeSignature, model.ContextCodeCall, model.StatusVulnerable),
			},
			Links: []inventory.Link{
				{From: ep, To: cert, Relation: model.RelationPresents},
				{From: cert, To: key, Relation: model.RelationUsesKey},
				{From: cert, To: root, Relation: model.RelationIssuedBy},
				{From: root, To: inventory.Ref{Type: model.AssetCertificate, Natural: "not in the report"}, Relation: model.RelationIssuedBy},
			},
			Findings: []inventory.Finding{{
				Asset: ep, RuleID: "pq.kex.classical-only", Kind: inventory.KindPQ, Severity: model.SeverityHigh, RiskScore: 65.5,
				Wave: model.WaveNow, Title: "Key exchange is not quantum-safe", Recommendation: "Enable a hybrid group, then re-scan.",
				Uses: []inventory.UseKey{kex.UseKey, kex.UseKey},
			}},
		},
	})
}

func TestCBOM(t *testing.T) {
	b := writeCBOM(t, estate())
	if b.BOMFormat != "CycloneDX" || b.SpecVersion != "1.6" || b.Metadata.Timestamp != "2026-01-02T03:04:05Z" ||
		!strings.HasPrefix(b.SerialNumber, "urn:uuid:") {
		t.Errorf("header: %+v", b)
	}
	if again := writeCBOM(t, estate()); again.SerialNumber != b.SerialNumber {
		t.Errorf("the same report got two serial numbers")
	}
	for _, c := range b.Components[:len(b.Components)-1] {
		if c.Type != "cryptographic-asset" && c.Ref != "asset:repo:github.com/acme/shop" {
			t.Errorf("%s has type %s", c.Ref, c.Type)
		}
	}

	ep := b.Components[b.component(t, "asset:endpoint:shop.example.com:443")].Crypto
	if ep.AssetType != "protocol" || ep.Protocol.Type != "tls" || ep.Protocol.Version != "TLS 1.3" || len(ep.Protocol.Suites) != 2 || ep.Protocol.Suites[1].Name != "TLS_CHACHA20_POLY1305_SHA256" ||
		// The suite the server negotiated, by name; what it only offers is not a suite.
		ep.Protocol.Suites[0].Name != "TLS_AES_256_GCM_SHA384" || !slices.Equal(ep.Protocol.Suites[0].Algorithms, []string{"algorithm:x25519mlkem768"}) {
		t.Errorf("endpoint: %+v", ep)
	}
	if got := b.dependsOn("asset:endpoint:shop.example.com:443"); !slices.Equal(got, []string{
		"algorithm:aes-256-gcm", "algorithm:ecdhe-x25519", "algorithm:x25519mlkem768", "asset:certificate:cert-1",
	}) {
		t.Errorf("endpoint depends on %v", got)
	}
	if ssh := b.Components[b.component(t, "asset:endpoint:shop.example.com:22")].Crypto.Protocol; ssh.Type != "ssh" || ssh.Version != "" {
		t.Errorf("ssh endpoint: %+v", ssh)
	}
	// Mail is TLS only when the server offers STARTTLS.
	for ref, want := range map[string]string{"asset:endpoint:plain.example.com:25": "other", "asset:endpoint:mx.example.com:25": "tls"} {
		if got := b.Components[b.component(t, ref)].Crypto.Protocol.Type; got != want {
			t.Errorf("%s: protocol type %s, want %s", ref, got, want)
		}
		if got := b.Components[b.component(t, ref)].Crypto.Protocol.Suites; len(got) != 0 {
			t.Errorf("%s: cipher suites %v, want none", ref, got)
		}
	}
	if got := b.dependsOn("asset:key:spki-1"); !slices.Equal(got, []string{"algorithm:rsa-2048"}) {
		t.Errorf("key depends on %v", got)
	}
	// An endpoint nothing is known about is still a valid component.
	if idle := b.Components[b.component(t, "asset:endpoint:idle.example.com:25")]; idle.Crypto.Protocol.Type != "unknown" ||
		idle.Name != "idle.example.com:25" || b.dependsOn(idle.Ref) != nil {
		t.Errorf("idle endpoint: %+v", idle)
	}

	cert := b.Components[b.component(t, "asset:certificate:cert-1")].Crypto
	if c := cert.Certificate; cert.AssetType != "certificate" || c.Subject != "CN=shop.example.com" || c.Issuer != "CN=Example CA" ||
		c.NotBefore != "2025-12-31T23:00:00Z" || c.NotAfter != "2027-01-01T00:00:00Z" ||
		c.SigRef != "algorithm:rsa-2048" || c.KeyRef != "asset:key:spki-1" {
		t.Errorf("certificate: %+v", cert)
	}
	if got := b.dependsOn("asset:certificate:cert-1"); !slices.Equal(got, []string{
		"algorithm:rsa-2048", "algorithm:sha256", "asset:certificate:cert-0", "asset:key:spki-1",
	}) {
		t.Errorf("certificate depends on %v", got)
	}
	// A time label that is not a time is left out, and a link to an asset
	// outside the report is not a dependency.
	if root := b.Components[b.component(t, "asset:certificate:cert-0")].Crypto.Certificate; root.NotAfter != "" || root.KeyRef != "" {
		t.Errorf("root certificate: %+v", root)
	}
	if got := b.dependsOn("asset:certificate:cert-0"); !slices.Equal(got, []string{"algorithm:ecdsa-p384"}) {
		t.Errorf("root depends on %v", got)
	}

	key := b.Components[b.component(t, "asset:key:spki-1")].Crypto
	if key.AssetType != "related-crypto-material" || key.Material.Type != "public-key" || key.Material.Size != 2048 || key.Material.AlgRef != "algorithm:rsa-2048" {
		t.Errorf("key: %+v", key)
	}
	if repo := b.Components[b.component(t, "asset:repo:github.com/acme/shop")]; repo.Type != "application" || repo.Crypto.AssetType != "" ||
		!slices.Equal(b.dependsOn(repo.Ref), []string{"algorithm:rsa"}) {
		t.Errorf("repo: %+v", repo)
	}

	level := func(n int) *int { return &n }
	for _, tc := range []struct {
		id, primitive, parameter, curve string
		level                           *int
		status                          string
		occurrences                     int
	}{
		{"x25519mlkem768", "kem", "", "", level(3), "hybrid", 2},
		{"ecdhe-x25519", "key-agree", "", "", level(0), "vulnerable", 1},
		{"aes-256-gcm", "ae", "", "", level(5), "safe", 1},
		{"rsa-2048", "signature", "2048", "", level(0), "vulnerable", 2},
		{"ecdsa-p384", "signature", "", "P-384", level(0), "vulnerable", 1},
		{"sha256", "hash", "", "", level(2), "weakened", 1},
		{"ed25519", "signature", "", "", level(0), "vulnerable", 1},
		{"rsa", "other", "", "", level(0), "vulnerable", 2},     // two purposes, so neither
		{"made-up-kex", "key-agree", "", "", nil, "unknown", 1}, // not in the registry
	} {
		c := b.Components[b.component(t, "algorithm:"+tc.id)]
		a := c.Crypto.Algorithm
		if c.Crypto.AssetType != "algorithm" || c.Name != tc.id || a.Primitive != tc.primitive || a.Parameter != tc.parameter || a.Curve != tc.curve {
			t.Errorf("%s: %+v", tc.id, c.Crypto)
		}
		if (a.Level == nil) != (tc.level == nil) || (a.Level != nil && *a.Level != *tc.level) {
			t.Errorf("%s: NIST level %v, want %v", tc.id, a.Level, tc.level)
		}
		if len(c.Evidence.Occurrences) != tc.occurrences || c.Properties[0].Name != "cryptomap:quantum-status" || c.Properties[0].Value != tc.status {
			t.Errorf("%s: %d occurrences, properties %+v", tc.id, len(c.Evidence.Occurrences), c.Properties)
		}
	}
}

// Every algorithm of the registry, and the full fixture scan, export as a
// valid CBOM.
// A scan sees which libraries a repository names, not what they depend on, so
// a library is not listed in the graph as having no dependencies.
func TestCBOMLibraryDependenciesUnknown(t *testing.T) {
	lib := inventory.Ref{Type: model.AssetDependency, Natural: "github.com/acme/shop:npm:node-forge"}
	b := writeCBOM(t, export.NewReport(service.ScanResult{
		Inventory: inventory.Inventory{Assets: []inventory.Asset{{Ref: lib, Name: "node-forge"}}},
	}))
	i := b.component(t, "asset:dependency:"+lib.Natural)
	if b.Components[i].Type != "library" {
		t.Fatalf("library: %+v", b.Components[i])
	}
	for _, d := range b.Dependencies {
		if d.Ref == b.Components[i].Ref {
			t.Errorf("library is listed in the graph: %+v", d)
		}
	}
}

func TestCBOMValidates(t *testing.T) {
	t.Run("empty report", func(t *testing.T) {
		if b := writeCBOM(t, export.NewReport(service.ScanResult{})); len(b.Components) != 0 || len(b.Dependencies) != 0 {
			t.Errorf("empty report: %+v", b)
		}
	})
	t.Run("every registry algorithm", func(t *testing.T) {
		reg := registry(t)
		ep := inventory.Ref{Type: model.AssetEndpoint, Natural: "all.example.com:443"}
		inv := inventory.Inventory{Assets: []inventory.Asset{{Ref: ep}}}
		for _, id := range reg.IDs() {
			a, ok := reg.Describe(id)
			if !ok {
				t.Fatalf("the registry does not describe its own %s", id)
			}
			inv.Uses = append(inv.Uses, inventory.Use{
				UseKey: inventory.UseKey{Asset: ep, Algorithm: id, Purpose: a.Purposes[0], Context: model.ContextSupported}, Status: a.Status,
			})
		}
		if b := writeCBOM(t, export.NewReport(service.ScanResult{Inventory: inv})); len(b.Components) != len(reg.IDs())+1 {
			t.Errorf("%d components for %d algorithms", len(b.Components), len(reg.IDs()))
		}
	})
	t.Run("fixture scan", func(t *testing.T) {
		raw, err := os.ReadFile("../../test/golden/fixtures-external.json")
		if err != nil {
			t.Fatal(err)
		}
		var inv inventory.Inventory
		if err := json.Unmarshal(raw, &inv); err != nil {
			t.Fatal(err)
		}
		b := writeCBOM(t, export.NewReport(service.ScanResult{Inventory: inv}))
		types := map[string]int{}
		named := 0
		for _, c := range b.Components {
			types[c.Crypto.AssetType]++
			if c.Crypto.AssetType == "related-crypto-material" && c.Crypto.Material.AlgRef == "" {
				t.Errorf("key %s has no algorithm", c.Ref)
			}
			for _, s := range c.Crypto.Protocol.Suites {
				if strings.HasPrefix(s.Name, "TLS_") {
					named++
				}
			}
		}
		if named == 0 {
			t.Error("no endpoint lists a negotiated cipher suite by name")
		}
		for _, want := range []string{"algorithm", "certificate", "protocol", "related-crypto-material"} {
			if types[want] == 0 {
				t.Errorf("no %s component in the fixture CBOM: %v", want, types)
			}
		}
		if len(b.Components) != len(inv.Assets)+types["algorithm"] {
			t.Errorf("%d components for %d assets and %d algorithms", len(b.Components), len(inv.Assets), types["algorithm"])
		}
	})
}

func TestCBOMWriteError(t *testing.T) {
	if err := export.WriteCBOM(failingWriter{}, estate(), registry(t)); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("got %v", err)
	}
}

func TestCSV(t *testing.T) {
	rep := estate()
	rep.Findings = append(rep.Findings, export.Finding{
		Finding: inventory.Finding{
			Asset: inventory.Ref{Type: model.AssetCertificate, Natural: "cert-1"}, RuleID: "hygiene.cert.sha1", Kind: inventory.KindHygiene,
			Severity: model.SeverityMedium, RiskScore: 40, Wave: model.WaveNext,
			Title: "=HYPERLINK(\"http://evil.example\")", Recommendation: "Reissue, with \"SHA-256\",\nthen re-scan.",
		},
		Status: model.FindingAccepted,
	}, export.Finding{Finding: inventory.Finding{Asset: inventory.Ref{Type: model.AssetEndpoint, Natural: "-gone.example.com:443"}, RiskScore: -1}})
	var buf bytes.Buffer
	if err := export.WriteCSV(&buf, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(buf.String(), "asset_type,asset,asset_name,exposure,rule_id,kind,severity,risk_score,wave,status,title,recommendation,algorithms\r\n") {
		t.Errorf("header row: %q", buf.String())
	}
	rows, err := csv.NewReader(&buf).ReadAll() // fails on a row with another number of fields
	if err != nil {
		t.Fatal(err)
	}
	want := [][]string{
		{
			"endpoint", "shop.example.com:443", "shop.example.com:443", "internet", "pq.kex.classical-only", "pq", "high", "65.5", "now", "open",
			"Key exchange is not quantum-safe", "Enable a hybrid group, then re-scan.", "ecdhe-x25519",
		},
		// A quoted, multi-line cell survives; a formula is defused.
		{
			"certificate", "cert-1", "CN=shop.example.com", "internet", "hygiene.cert.sha1", "hygiene", "medium", "40", "next", "accepted",
			"'=HYPERLINK(\"http://evil.example\")", "Reissue, with \"SHA-256\",\nthen re-scan.", "",
		},
		// An asset the report does not list, a name that starts like a
		// formula, and a negative number, which stays a number.
		{"endpoint", "'-gone.example.com:443", "", "", "", "", "", "-1", "", "open", "", "", ""},
	}
	if len(rows) != len(want)+1 {
		t.Fatalf("%d rows, want %d", len(rows), len(want)+1)
	}
	for i, w := range want {
		if !slices.Equal(rows[i+1], w) {
			t.Errorf("row %d:\n got %q\nwant %q", i+1, rows[i+1], w)
		}
	}

	buf.Reset()
	if err := export.WriteCSV(&buf, export.NewReport(service.ScanResult{})); err != nil || strings.Count(buf.String(), "\r\n") != 1 {
		t.Errorf("no findings: %q, %v", buf.String(), err)
	}
	if err := export.WriteCSV(failingWriter{}, rep); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("got %v", err)
	}
}
