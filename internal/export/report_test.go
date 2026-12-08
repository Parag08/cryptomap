package export_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/export"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/service"
)

func result() service.ScanResult {
	at := time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("x", 3600))
	ep := inventory.Ref{Type: model.AssetEndpoint, Natural: "shop.example.com:443"}
	use := inventory.UseKey{Asset: ep, Algorithm: "x25519", Purpose: model.PurposeKeyExchange, Context: "tls-kex-supported"}
	return service.ScanResult{
		Target:    collector.Target{Kind: collector.TargetDomain, Ref: "example.com"},
		StartedAt: at, FinishedAt: at.Add(time.Second), Collectors: []string{"external.tls"},
		Inventory: inventory.Inventory{
			Assets: []inventory.Asset{{Ref: ep, Name: "shop.example.com:443", Exposure: model.ExposureInternet}},
			Uses:   []inventory.Use{{UseKey: use, Status: model.StatusVulnerable, Confidence: 1, Evidence: []inventory.Evidence{{Source: "external.tls", ObservedAt: at}}}},
			Links:  nil,
			Findings: []inventory.Finding{{
				Asset: ep, RuleID: "pq.kex.classical-only", Kind: inventory.KindPQ, Severity: model.SeverityHigh, RiskScore: 65,
				Wave: model.WaveNow, Title: "Key exchange is not quantum-safe", Uses: []inventory.UseKey{use},
			}},
			Readiness: &inventory.Readiness{Readiness: 35, Achievable: 35, Assets: 1},
		},
		Errors: []model.ScanError{
			{Source: "external.tls", Subject: model.SubjectRef{Host: "z.example.com", Port: 443}, At: at, Message: "unreachable"},
			{Source: "external.tls", Subject: model.SubjectRef{Host: "a.example.com", Port: 8443}, At: at, Message: "no TLS"},
			{Source: "external.tls", Subject: model.SubjectRef{Host: "a.example.com", Port: 443}, At: at, Message: "evil\x1b[2J\nname"},
		},
	}
}

func TestJSONReport(t *testing.T) {
	var buf bytes.Buffer
	if err := export.WriteJSON(&buf, export.NewReport(result())); err != nil {
		t.Fatal(err)
	}
	var got struct {
		Scan struct {
			SchemaVersion  int            `json:"schema_version"`
			Tool           string         `json:"tool"`
			Target         string         `json:"target"`
			TargetKind     string         `json:"target_kind"`
			Collectors     []string       `json:"collectors"`
			Discovered     []string       `json:"hosts_discovered"`
			StartedAt      string         `json:"started_at"`
			FinishedAt     string         `json:"finished_at"`
			Readiness      map[string]any `json:"readiness"`
			StatusCounts   map[string]int `json:"status_counts"`
			SeverityCounts map[string]int `json:"severity_counts"`
		} `json:"scan"`
		Assets   []map[string]any `json:"assets"`
		Uses     []map[string]any `json:"crypto_uses"`
		Links    []map[string]any `json:"links"`
		Findings []map[string]any `json:"findings"`
		Errors   []map[string]any `json:"errors"`
	}
	dec := json.NewDecoder(&buf)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&got); err != nil {
		t.Fatal(err)
	}
	s := got.Scan
	if s.SchemaVersion != export.SchemaVersion || s.Target != "example.com" || s.TargetKind != "domain" ||
		!strings.HasPrefix(s.Tool, "cryptomap ") || len(s.Collectors) != 1 {
		t.Errorf("scan: %+v", s)
	}
	if s.StartedAt != "2026-01-02T02:04:05Z" {
		t.Errorf("started_at %q, want UTC", s.StartedAt)
	}
	if s.Readiness["readiness"] != 35.0 || s.Readiness["readiness_achievable"] != 35.0 {
		t.Errorf("readiness: %v", s.Readiness)
	}
	if len(s.StatusCounts) != 5 || s.StatusCounts["vulnerable"] != 1 || len(s.SeverityCounts) != 5 || s.SeverityCounts["high"] != 1 {
		t.Errorf("counts: %v %v", s.StatusCounts, s.SeverityCounts)
	}
	if len(got.Assets) != 1 || len(got.Uses) != 1 || got.Links == nil || len(got.Findings) != 1 {
		t.Errorf("lists: %d assets, %d uses, links %v, %d findings", len(got.Assets), len(got.Uses), got.Links, len(got.Findings))
	}
	if ev := got.Uses[0]["evidence"].([]any)[0].(map[string]any); ev["observed_at"] != "2026-01-02T02:04:05Z" {
		t.Errorf("evidence observed_at %v, want UTC", ev["observed_at"])
	}
	var order []string
	for _, e := range got.Errors {
		order = append(order, e["host"].(string))
	}
	if strings.Join(order, " ") != "a.example.com a.example.com z.example.com" || got.Errors[0]["port"] != 443.0 {
		t.Errorf("errors are not ordered by host and port: %v", got.Errors)
	}
}

// A scan that found nothing still has every key, with empty lists and a null
// readiness: consumers need not test for missing keys.
func TestJSONReportEmpty(t *testing.T) {
	var buf bytes.Buffer
	if err := export.WriteJSON(&buf, export.NewReport(service.ScanResult{})); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		`"assets": []`, `"crypto_uses": []`, `"links": []`, `"findings": []`, `"errors": []`,
		`"collectors": []`, `"hosts_discovered": null`, `"readiness": null`, `"vulnerable": 0`, `"critical": 0`,
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s in\n%s", want, out)
		}
	}
}

func TestTableReport(t *testing.T) {
	var buf bytes.Buffer
	if err := export.WriteTable(&buf, export.NewReport(result())); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, want := range []string{
		"Target      example.com",
		"Readiness   35.0 / 100   (achievable now: 35.0; 1 asset(s), 0 blocked finding(s))",
		"Crypto uses 1 vulnerable, 0 weakened, 0 unknown, 0 hybrid, 0 safe",
		"Findings    0 critical, 1 high, 0 medium, 0 low, 0 info",
		"65.0  high      now   pq.kex.classical-only  shop.example.com:443  Key exchange is not quantum-safe",
		"3 error(s):",
		"  z.example.com:443  unreachable",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in\n%s", want, out)
		}
	}
	// Text from a scanned server cannot move the cursor or add lines.
	if strings.Contains(out, "\x1b") || !strings.Contains(out, "evil [2J name") {
		t.Errorf("control characters were not replaced:\n%q", out)
	}

	buf.Reset()
	if err := export.WriteTable(&buf, export.NewReport(service.ScanResult{Target: collector.Target{Ref: "example.com"}})); err != nil {
		t.Fatal(err)
	}
	if out := buf.String(); !strings.Contains(out, "no score") || strings.Contains(out, "RISK") || strings.Contains(out, "error(s)") {
		t.Errorf("empty table:\n%s", out)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) { return 0, errors.New("disk full") }

func TestWriteErrors(t *testing.T) {
	rep := export.NewReport(result())
	if err := export.WriteJSON(failingWriter{}, rep); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("json: %v", err)
	}
	if err := export.WriteTable(failingWriter{}, rep); err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Errorf("table: %v", err)
	}
}

func TestReportListsDiscoveredHosts(t *testing.T) {
	res := result()
	res.Hosts = []string{"example.com", "shop.example.com"}
	rep := export.NewReport(res)
	var js, table bytes.Buffer
	if err := export.WriteJSON(&js, rep); err != nil {
		t.Fatal(err)
	}
	if err := export.WriteTable(&table, rep); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(js.String(), `"hosts_discovered": [`) || !strings.Contains(js.String(), `"shop.example.com"`) {
		t.Errorf("JSON does not list the hosts:\n%s", js.String())
	}
	if !strings.Contains(table.String(), "Discovered  2 host(s)") {
		t.Errorf("table does not count the hosts:\n%s", table.String())
	}
	table.Reset()
	if err := export.WriteTable(&table, export.NewReport(result())); err != nil || strings.Contains(table.String(), "Discovered") {
		t.Errorf("without discovery the table has no such line (%v):\n%s", err, table.String())
	}
}
