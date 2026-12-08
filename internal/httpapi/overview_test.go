package httpapi_test

import (
	"context"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/httpapi"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/store"
)

// testScoring weighs internet assets 1 and the rest 0.5, and tells the kind
// of a rule by its prefix.
type testScoring struct{}

func (testScoring) ReadinessWeight(e model.Exposure) float64 {
	if e == model.ExposureInternet {
		return 1
	}
	return 0.5
}

func (testScoring) RuleKind(id string) string {
	if strings.HasPrefix(id, "hygiene.") {
		return inventory.KindHygiene
	}
	return inventory.KindPQ
}

// snapshot stores the scores as a new run of the seeded source would.
func (a *api) snapshot(s seed) {
	a.t.Helper()
	ctx := context.Background()
	run, err := a.store.CreateScanRun(ctx, a.org, s.source, 3, 2, time.Now())
	if err != nil {
		a.t.Fatal(err)
	}
	if err := a.scores.Snapshot(ctx, a.org, run.ID); err != nil {
		a.t.Fatal(err)
	}
}

// rescore gives a seeded finding a new risk score, as a later scan would.
func (a *api) rescore(f model.Finding, score float64, wave model.Wave) {
	a.t.Helper()
	f.RiskScore, f.Wave = score, wave
	if _, err := a.store.UpsertFinding(context.Background(), a.org, f, time.Now()); err != nil {
		a.t.Fatal(err)
	}
}

// Done-when: no assets is an empty state, not 100.
func TestOverviewWithoutAssetsIsAnEmptyState(t *testing.T) {
	a := newAPI(t)
	doc := a.page("/", 200)
	if got := text(doc, "#no-score p"); !strings.Contains(got, "No scans yet") {
		t.Errorf("empty state %q", got)
	}
	if href, _ := doc.Find("#no-score a").Attr("href"); href != "/sources" {
		t.Errorf("empty state links to %q", href)
	}
	if doc.Find("#score, #achievable, #by-source, #priorities").Length() != 0 || strings.Contains(text(doc, "main"), "100") {
		t.Errorf("an empty organization shows a score: %q", text(doc, "main"))
	}
	checkKeyboard(t, "/", doc)

	sum := a.want(200, "")(a.call("GET", "/api/v1/summary", nil))
	if sum["score"] != nil || sum["assets"] != float64(0) || len(sum["sources"].([]any)) != 0 || len(sum["trend"].([]any)) != 0 {
		t.Errorf("summary of an empty organization: %v", sum)
	}

	// A source that has found nothing yet is still not 100.
	a.dns["example.com"] = nil
	a.want(201, "")(a.call("POST", "/api/v1/sources", map[string]any{"kind": "domain", "ref": "example.com"}))
	doc = a.page("/", 200)
	if got := text(doc, "#no-score p"); !strings.Contains(got, "No score yet") || doc.Find("#score").Length() != 0 {
		t.Errorf("a source without assets: %q", got)
	}
	sum = a.want(200, "")(a.call("GET", "/api/v1/summary", nil))
	if src := sum["sources"].([]any); sum["score"] != nil || len(src) != 1 || src[0].(map[string]any)["score"] != nil {
		t.Errorf("summary with an unscanned source: %v", sum)
	}
}

// Done-when: only Blocked findings is achievable 100.
func TestOverviewOnlyBlockedFindings(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")
	a.rescore(s.shopFinding, 72, model.WaveBlocked)
	a.rescore(s.vpnFinding, 40, model.WaveBlocked)

	doc := a.page("/", 200)
	// (72 + 40) / (100 + 100 + 50), all of it blocked.
	if text(doc, "#achievable") != "100.0" || text(doc, "#readiness") != "55.2" || text(doc, "#blocked") != "2" {
		t.Errorf("achievable %q, total %q, blocked %q", text(doc, "#achievable"), text(doc, "#readiness"), text(doc, "#blocked"))
	}
	if href, _ := doc.Find("#blocked a").Attr("href"); href != "/findings?wave=blocked" {
		t.Errorf("blocked count links to %q", href)
	}
	// An accepted one still counts, and is listed apart from the open one,
	// each linked to the list that shows it.
	if _, err := a.store.AcceptFinding(context.Background(), a.org, s.vpnFinding.ID, store.Acceptance{
		Note: "vendor", ExpiresAt: time.Now().Add(time.Hour), At: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	doc = a.page("/", 200)
	if got := text(doc, "#blocked"); got != "1 open · 1 accepted" || text(doc, "#achievable") != "100.0" {
		t.Errorf("blocked with an acceptance: %q", got)
	}
	for href, want := range map[string]string{
		"/findings?wave=blocked":                 "Finding pq.kex.classical-only",
		"/findings?wave=blocked&status=accepted": "Finding pq.cert.classical-signature",
	} {
		if doc.Find("#blocked a[href='"+href+"']").Length() != 1 {
			t.Errorf("no link to %s", href)
		}
		if got := strings.Join(texts(a.page(href, 200), "#findings tbody th a"), ","); got != want {
			t.Errorf("%s lists %s", href, got)
		}
	}
	score := a.want(200, "")(a.call("GET", "/api/v1/summary", nil))["score"].(map[string]any)
	if score["readiness_achievable"] != float64(100) || score["readiness"] != 55.2 || score["blocked_findings"] != float64(2) {
		t.Errorf("score %v", score)
	}
}

func TestOverview(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")
	a.seed(uuid.New(), "other.example") // another organization's inventory

	doc := a.page("/", 200)
	// The achievable score leads, the total and the blocked count beside it.
	if text(doc, "#score h2") != "Achievable readiness" || text(doc, "#achievable") != "55.2" ||
		text(doc, "#readiness") != "55.2" || text(doc, "#blocked") != "0" || doc.Find("#blocked a").Length() != 0 {
		t.Errorf("score card: %q", text(doc, "#score"))
	}
	if got := text(doc, "#statuses .legend"); !strings.Contains(got, "vulnerable") || text(doc, "#statuses .count") != "3" ||
		doc.Find("#statuses rect").Length() != 1 {
		t.Errorf("status breakdown %q", got)
	}
	if w, _ := doc.Find("#statuses rect.seg-vulnerable").Attr("width"); w != "1000" {
		t.Errorf("the only status fills %q of the bar", w)
	}
	tile := doc.Find("#by-source li")
	if href, _ := tile.Find("a").Attr("href"); tile.Length() != 1 || href != "/sources/"+s.source.String() ||
		!strings.Contains(tile.Text(), "55.2") || !strings.Contains(tile.Text(), "· 3 assets") {
		t.Errorf("source tiles: %q", tile.Text())
	}
	if got := strings.Join(texts(doc, "#by-surface h3"), ","); got != "Other" {
		t.Errorf("surface tiles: %s", got)
	}
	// Priorities are the post-quantum findings by risk; the hygiene one is a quick win.
	if got := strings.Join(texts(doc, "#priorities tbody th a"), ","); got != "Finding pq.kex.classical-only,Finding pq.cert.classical-signature" {
		t.Errorf("priorities: %s", got)
	}
	if got := strings.Join(texts(doc, "#quick-wins tbody th a"), ","); got != "Finding hygiene.tls.legacy-version" {
		t.Errorf("quick wins: %s", got)
	}
	if href, _ := doc.Find("#priorities tbody th a").First().Attr("href"); href != "/findings/"+s.shopFinding.ID.String() {
		t.Errorf("first priority links to %q", href)
	}
	if got := text(doc, "#priorities tbody tr:first-child td:last-child"); got != "Payments" {
		t.Errorf("owner of the first priority: %q", got)
	}
	// One run is not a trend.
	if doc.Find("#trend svg").Length() != 0 || !strings.Contains(text(doc, "#trend"), "after the second scan") {
		t.Errorf("trend before a second scan: %q", text(doc, "#trend"))
	}
	if doc.Find("script:not([src]), [style], style").Length() != 0 {
		t.Error("inline scripts or styles the content policy would block")
	}
	checkKeyboard(t, "/", doc)

	// The list is capped (2 in this test); an accepted finding leaves it but
	// still counts against the score.
	a.rescore(s.mailFinding, 85, model.WaveNow)
	if _, err := a.store.AcceptFinding(context.Background(), a.org, s.shopFinding.ID, store.Acceptance{
		Note: "vendor", ExpiresAt: time.Now().Add(time.Hour), At: time.Now(),
	}); err != nil {
		t.Fatal(err)
	}
	doc = a.page("/", 200)
	if got := strings.Join(texts(doc, "#priorities tbody th a"), ","); got != "Finding pq.cert.classical-signature" || text(doc, "#achievable") != "55.2" {
		t.Errorf("after an acceptance: priorities %s, achievable %s", got, text(doc, "#achievable"))
	}

	// Each run adds a point; the sparkline shows the last three.
	for _, score := range []float64{40, 30, 20, 10} {
		a.rescore(s.vpnFinding, score, model.WaveNext)
		a.snapshot(s)
	}
	doc = a.page("/", 200)
	line, _ := doc.Find("#trend polyline.spark-achievable").Attr("points")
	if pts := strings.Fields(line); len(pts) != 3 || doc.Find("#trend polyline").Length() != 2 {
		t.Errorf("sparkline points %q", line)
	}
	if got := text(doc, "#trend-text"); got != "Achievable readiness rose from 59.2 to 67.2 over the last 3 scans." {
		t.Errorf("trend text %q", got)
	}
	if id, _ := doc.Find("#trend svg").Attr("aria-labelledby"); id != "trend-text" {
		t.Errorf("sparkline is labelled by %q", id)
	}

	sum := a.want(200, "")(a.call("GET", "/api/v1/summary", nil))
	trend := sum["trend"].([]any)
	if len(trend) != 3 || trend[2].(map[string]any)["readiness_achievable"] != 67.2 || sum["open_findings"] != float64(2) ||
		len(sum["priorities"].([]any)) != 1 || len(sum["quick_wins"].([]any)) != 1 || sum["statuses"].(map[string]any)["vulnerable"] != float64(3) {
		t.Errorf("summary: %v", sum)
	}
}

func TestOverviewNeedsSession(t *testing.T) {
	a := newAPI(t)
	a.seed(a.org, "example.com")
	// A visitor gets the public homepage at "/", never the scores.
	res := a.get("/", true)
	if out := body(t, res); strings.Contains(out, "Achievable readiness") || strings.Contains(out, "55.2") {
		t.Errorf("status %d: the Overview without a session", res.StatusCode)
	}
	if status, _ := a.callAs("GET", "/api/v1/summary", nil, nil, false); status != http.StatusUnauthorized {
		t.Errorf("summary without a session: %d", status)
	}
}

type brokenReadiness struct{}

func (brokenReadiness) Summary(context.Context, uuid.UUID) (service.Summary, error) {
	return service.Summary{}, errDatabase
}

func (brokenReadiness) Estate(context.Context, uuid.UUID) (service.Estate, error) {
	return service.Estate{}, errDatabase
}

func TestOverviewInternalError(t *testing.T) {
	a := newAPI(t)
	inner := newApp(t, func(o *httpapi.Options) {
		d := &httpapi.Dashboard{Sources: brokenSources{}, Readiness: brokenReadiness{}, Logger: o.Logger, Now: time.Now}
		o.Home = d.Overview
		o.App = func(r chi.Router) {
			(&httpapi.API{Readiness: brokenReadiness{}, Logger: o.Logger, Now: time.Now}).Routes(r)
			d.Routes(r)
		}
	})
	a.app = inner
	a.session = inner.signIn()
	res := inner.get("/", true, a.session)
	if out := body(t, res); res.StatusCode != http.StatusInternalServerError || strings.Contains(out, "s3cret") {
		t.Errorf("page: status %d, body %q", res.StatusCode, out)
	}
	if msg := errMessage(a.want(500, "internal")(a.call("GET", "/api/v1/summary", nil))); strings.Contains(msg, "s3cret") {
		t.Errorf("the cause leaked: %q", msg)
	}
	// A failed export is a JSON error, never half a file, and the page fails
	// the same way.
	for _, path := range []string{httpapi.ExportCBOMPath, httpapi.ExportJSONPath, httpapi.ExportCSVPath} {
		res, out := a.exchange("GET", path, nil, a.session, false)
		if res.StatusCode != 500 || res.Header.Get("Content-Disposition") != "" || strings.Contains(string(out), "s3cret") ||
			!strings.Contains(string(out), `"code":"internal"`) {
			t.Errorf("%s: status %d, body %s", path, res.StatusCode, out)
		}
	}
	if res := inner.get("/exports", true, a.session); res.StatusCode != http.StatusInternalServerError || strings.Contains(body(t, res), "s3cret") {
		t.Errorf("exports page: status %d", res.StatusCode)
	}
	if !strings.Contains(inner.logs.String(), "password authentication failed") {
		t.Error("the cause was not logged")
	}
}
