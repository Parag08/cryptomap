package httpapi_test

import (
	"encoding/csv"
	"encoding/json"
	"net/http"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/export"
	"github.com/Parag08/cryptomap/internal/httpapi"
	"github.com/Parag08/cryptomap/internal/model"
)

func init() {
	// The contract validator decodes a CBOM as the JSON it is.
	openapi3filter.RegisterBodyDecoder("application/vnd.cyclonedx+json", openapi3filter.JSONBodyDecoder)
}

// download fetches an export as the signed-in user, validated against the
// spec, and checks it is sent as a file that is not cached.
func (a *api) download(path, contentType, filename string) []byte {
	a.t.Helper()
	res, out := a.exchange("GET", path, nil, a.session, false)
	if res.StatusCode != http.StatusOK {
		a.t.Fatalf("%s -> %d: %s", path, res.StatusCode, out)
	}
	if got := res.Header.Get("Content-Type"); !strings.HasPrefix(got, contentType) {
		a.t.Errorf("%s: content type %q, want %s", path, got, contentType)
	}
	if got := res.Header.Get("Content-Disposition"); !regexp.MustCompile(`^attachment; filename="` + filename + `"$`).MatchString(got) {
		a.t.Errorf("%s: content disposition %q, want file %s", path, got, filename)
	}
	if got := res.Header.Get("Cache-Control"); got != "no-store" {
		a.t.Errorf("%s: cache control %q", path, got)
	}
	return out
}

func TestExports(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")
	// Another organization's inventory is in no export.
	a.seed(uuid.New(), "other.test")
	// An accepted finding is exported with its status, a resolved one is not.
	until := time.Now().Add(48 * time.Hour).UTC().Format(time.RFC3339)
	a.want(200, "")(a.call("POST", "/api/v1/findings/"+s.vpnFinding.ID.String()+"/accept", map[string]any{"note": "x", "expires_at": until}))

	t.Run("findings JSON", func(t *testing.T) {
		raw := a.download(httpapi.ExportJSONPath, "application/json", `cryptomap-findings-\d{8}T\d{6}Z\.json`)
		if strings.Contains(string(raw), "other.test") {
			t.Fatal("the export holds another organization's data")
		}
		var rep export.Report
		dec := json.NewDecoder(strings.NewReader(string(raw)))
		dec.DisallowUnknownFields() // the schema of the CLI report
		if err := dec.Decode(&rep); err != nil {
			t.Fatal(err)
		}
		if rep.Scan.TargetKind != "organization" || rep.Scan.Target == "" || rep.Scan.Readiness == nil ||
			len(rep.Assets) != 3 || len(rep.Uses) != 3 || len(rep.Findings) != 3 || len(rep.Errors) != 0 ||
			len(rep.Scan.Collectors) != 1 || rep.Scan.Collectors[0] != "external.tls" {
			t.Fatalf("report: %+v", rep.Scan)
		}
		if rep.Scan.SeverityCounts[model.SeverityCritical] != 1 || rep.Scan.StatusCounts[model.StatusVulnerable] != 3 {
			t.Errorf("counts: %+v", rep.Scan)
		}
		if len(rep.Uses[0].Evidence) != 1 || !strings.Contains(string(rep.Uses[0].Evidence[0].Excerpt), `"X25519"`) {
			t.Errorf("evidence: %+v", rep.Uses[0].Evidence)
		}
		// Highest risk first, each with its status, kind and uses.
		want := []struct {
			asset, rule, kind string
			status            model.FindingStatus
			algorithm         string
		}{
			{"mail.example.com:443", "hygiene.tls.legacy-version", "hygiene", model.FindingOpen, "dhe-ffdhe2048"},
			{"shop.example.com:443", "pq.kex.classical-only", "pq", model.FindingOpen, "ecdhe-x25519"},
			{"vpn.example.com:443", "pq.cert.classical-signature", "pq", model.FindingAccepted, "rsa-2048"},
		}
		for i, w := range want {
			f := rep.Findings[i]
			if f.Asset.Natural != w.asset || f.RuleID != w.rule || f.Kind != w.kind || f.Status != w.status ||
				len(f.Uses) != 1 || f.Uses[0].Algorithm != w.algorithm || f.RiskFactors.SecrecyYears != 10 {
				t.Errorf("finding %d: %+v", i, f)
			}
		}
	})

	t.Run("findings CSV", func(t *testing.T) {
		raw := a.download(httpapi.ExportCSVPath, "text/csv", `cryptomap-findings-\d{8}T\d{6}Z\.csv`)
		rows, err := csv.NewReader(strings.NewReader(string(raw))).ReadAll()
		if err != nil {
			t.Fatal(err)
		}
		if len(rows) != 4 || rows[0][0] != "asset_type" || rows[0][9] != "status" {
			t.Fatalf("rows: %q", rows)
		}
		if r := rows[3]; r[1] != "vpn.example.com:443" || r[4] != "pq.cert.classical-signature" || r[7] != "40" || r[9] != "accepted" || r[12] != "rsa-2048" {
			t.Errorf("last row: %q", r)
		}
		if strings.Contains(string(raw), "other.test") {
			t.Error("the export holds another organization's data")
		}
	})

	t.Run("CBOM", func(t *testing.T) {
		raw := a.download(httpapi.ExportCBOMPath, "application/vnd.cyclonedx+json", `cryptomap-cbom-\d{8}T\d{6}Z\.cdx\.json`)
		var bom struct {
			SpecVersion string `json:"specVersion"`
			Components  []struct {
				Ref  string `json:"bom-ref"`
				Type string `json:"type"`
			} `json:"components"`
			Dependencies []struct {
				Ref       string   `json:"ref"`
				DependsOn []string `json:"dependsOn"`
			} `json:"dependencies"`
		}
		if err := json.Unmarshal(raw, &bom); err != nil {
			t.Fatal(err)
		}
		// Three endpoints and their three algorithms, each in the graph.
		if bom.SpecVersion != "1.6" || len(bom.Components) != 6 || len(bom.Dependencies) != 6 {
			t.Fatalf("CBOM: %s", raw)
		}
		for _, c := range bom.Components {
			if c.Type != "cryptographic-asset" || strings.Contains(c.Ref, "other.test") {
				t.Errorf("component %+v", c)
			}
		}
	})

	t.Run("needs a session", func(t *testing.T) {
		for _, path := range []string{httpapi.ExportCBOMPath, httpapi.ExportJSONPath, httpapi.ExportCSVPath} {
			res, out := a.exchange("GET", path, nil, nil, false)
			if res.StatusCode != http.StatusUnauthorized || strings.Contains(string(out), "example.com") {
				t.Errorf("%s without a session -> %d: %s", path, res.StatusCode, out)
			}
		}
	})

	t.Run("page", func(t *testing.T) {
		doc := a.page("/exports", 200)
		for id, path := range map[string]string{"cbom": httpapi.ExportCBOMPath, "json": httpapi.ExportJSONPath, "csv": httpapi.ExportCSVPath} {
			link := doc.Find("#export-" + id + " a[download]")
			if href, _ := link.Attr("href"); href != path {
				t.Errorf("%s download links to %q, want %s", id, href, path)
			}
		}
		if doc.Find(".empty").Length() != 0 {
			t.Error("the page shows its empty state")
		}
		// The time of the last scan that stored its scores.
		if doc.Find("#exports-as-of time").Length() != 0 {
			t.Error("a last scan is shown before any stored its scores")
		}
		a.snapshot(s)
		if doc := a.page("/exports", 200); doc.Find("#exports-as-of time").Length() != 1 {
			t.Error("the last completed scan is not shown")
		}
	})
}

// With nothing scanned the exports are valid and empty, and the page says so.
func TestExportsOfAnEmptyInventory(t *testing.T) {
	a := newAPI(t)
	if raw := a.download(httpapi.ExportCSVPath, "text/csv", ".*"); string(raw) !=
		"asset_type,asset,asset_name,exposure,rule_id,kind,severity,risk_score,wave,status,title,recommendation,algorithms\r\n" {
		t.Errorf("CSV: %q", raw)
	}
	var rep export.Report
	if err := json.Unmarshal(a.download(httpapi.ExportJSONPath, "application/json", ".*"), &rep); err != nil ||
		rep.Scan.Readiness != nil || rep.Assets == nil || rep.Findings == nil {
		t.Errorf("JSON: %+v, %v", rep, err)
	}
	if raw := a.download(httpapi.ExportCBOMPath, "application/vnd.cyclonedx+json", ".*"); !strings.Contains(string(raw), `"specVersion": "1.6"`) {
		t.Errorf("CBOM: %s", raw)
	}
	doc := a.page("/exports", 200)
	if doc.Find(".empty a[href='/sources']").Length() != 1 || doc.Find("a[download]").Length() != 0 {
		t.Error("the empty state is not shown")
	}
}
