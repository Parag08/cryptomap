package httpapi_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/PuerkitoBio/goquery"
	"github.com/google/uuid"
	"golang.org/x/net/html"

	"github.com/Parag08/cryptomap/internal/httpapi"
	"github.com/Parag08/cryptomap/internal/model"
)

// page fetches a dashboard page as the signed-in user and parses it.
func (a *api) page(path string, wantStatus int) *goquery.Document {
	a.t.Helper()
	return a.parse(a.get(path, true, a.session), path, wantStatus)
}

// partial fetches a page the way an htmx filter does.
func (a *api) partial(path string, wantStatus int) *goquery.Document {
	a.t.Helper()
	req := httptest.NewRequest(http.MethodGet, path, nil)
	req.Header.Set("HX-Request", "true")
	req.AddCookie(requestCookie(a.session.Name, a.session.Value))
	return a.parse(a.do(req), path, wantStatus)
}

func (a *api) parse(res *http.Response, path string, wantStatus int) *goquery.Document {
	a.t.Helper()
	if res.StatusCode != wantStatus {
		a.t.Fatalf("%s: status %d, want %d: %s", path, res.StatusCode, wantStatus, body2(a.t, res))
	}
	if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
		a.t.Errorf("%s: content type %q", path, ct)
	}
	doc, err := goquery.NewDocumentFromReader(res.Body)
	if err != nil {
		a.t.Fatal(err)
	}
	return doc
}

// submit posts a form as the signed-in user and returns the response.
func (a *api) submit(path string, form url.Values) *http.Response {
	a.t.Helper()
	return a.post(path, form, "", a.session)
}

// texts returns the text of each match, with one space between the text of
// neighbouring elements, as a reader sees it.
func texts(doc *goquery.Document, selector string) []string {
	var out []string
	doc.Find(selector).Each(func(_ int, s *goquery.Selection) {
		var parts []string
		var walk func(n *html.Node)
		walk = func(n *html.Node) {
			if n.Type == html.TextNode {
				parts = append(parts, n.Data)
			}
			for c := n.FirstChild; c != nil; c = c.NextSibling {
				walk(c)
			}
		}
		for _, n := range s.Nodes {
			walk(n)
		}
		out = append(out, strings.Join(strings.Fields(strings.Join(parts, " ")), " "))
	})
	return out
}

func text(doc *goquery.Document, selector string) string {
	return strings.Join(texts(doc, selector), " | ")
}

// checkKeyboard asserts what keyboard navigation rests on: every control is
// a native link, button or field that takes focus in document order, every
// field has a label, and nothing acts on click alone.
func checkKeyboard(t *testing.T, path string, doc *goquery.Document) {
	t.Helper()
	if doc.Find("a.skip[href='#content']").Length() != 1 || doc.Find("main#content").Length() != 1 {
		t.Errorf("%s: no skip link to the content", path)
	}
	doc.Find("[tabindex]").Each(func(_ int, s *goquery.Selection) {
		if v, _ := s.Attr("tabindex"); v != "-1" && v != "0" {
			t.Errorf("%s: tabindex=%s reorders the focus", path, v)
		}
	})
	if n := doc.Find("[onclick], [role='button']:not(button), div[hx-get], tr[hx-get], span[hx-get]").Length(); n != 0 {
		t.Errorf("%s: %d controls that are not native links or buttons", path, n)
	}
	doc.Find("a").Each(func(_ int, s *goquery.Selection) {
		if href, _ := s.Attr("href"); href == "" || strings.TrimSpace(s.Text()) == "" {
			t.Errorf("%s: a link without a target or text: %q", path, s.Text())
		}
	})
	doc.Find("button").Each(func(_ int, s *goquery.Selection) {
		if typ, _ := s.Attr("type"); typ == "" || strings.TrimSpace(s.Text()) == "" {
			t.Errorf("%s: a button without a type or text: %q", path, s.Text())
		}
	})
	doc.Find("input:not([type='hidden']), select, textarea").Each(func(_ int, s *goquery.Selection) {
		id, _ := s.Attr("id")
		if id == "" || doc.Find("label[for='"+id+"']").Length() != 1 {
			name, _ := s.Attr("name")
			t.Errorf("%s: field %q has no label", path, name)
		}
	})
	doc.Find("table.data").Each(func(_ int, s *goquery.Selection) {
		if s.Find("thead th[scope='col']").Length() == 0 {
			t.Errorf("%s: a table without column headers", path)
		}
	})
	doc.Find("form[method='post']").Each(func(_ int, s *goquery.Selection) {
		if s.Find("input[name='csrf_token'][value!='']").Length() != 1 {
			action, _ := s.Attr("action")
			t.Errorf("%s: form %s has no CSRF token", path, action)
		}
	})
}

// Done-when: every page renders with fixture data and is keyboard navigable.
func TestDashboardPagesRender(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")

	pages := map[string]string{
		"/sources":                               "Sources",
		"/sources/" + s.source.String():          "example.com",
		"/findings":                              "Findings",
		"/findings/" + s.shopFinding.ID.String(): "Finding pq.kex.classical-only",
		"/assets":                                "Assets",
		"/assets/" + s.shop.ID.String():          "shop.example.com",
		"/roadmap":                               "Roadmap",
		"/":                                      "Overview",
		"/exports":                               "Exports",
	}
	for path, heading := range pages {
		doc := a.page(path, 200)
		if got := text(doc, "h1"); got != heading {
			t.Errorf("%s: h1 %q, want %q", path, got, heading)
		}
		if got := text(doc, "title"); got != heading+" · Cryptomap" {
			t.Errorf("%s: title %q", path, got)
		}
		if got := text(doc, ".topbar time"); !strings.Contains(got, "2026-05-01 12:00 UTC") {
			t.Errorf("%s: top bar last scan %q", path, got)
		}
		if doc.Find("script[src='/static/vendor/htmx.min.js']").Length() != 1 || doc.Find("script:not([src]), [style], style").Length() != 0 {
			t.Errorf("%s: scripts or styles the content policy would block", path)
		}
		if strings.HasPrefix(path, "/") && len(path) > 1 {
			section := "/" + strings.Split(path, "/")[1]
			if got, _ := doc.Find(".sidebar a[aria-current='page']").Attr("href"); got != section {
				t.Errorf("%s: sidebar marks %q", path, got)
			}
		}
		checkKeyboard(t, path, doc)
	}
}

func TestDashboardEmptyStates(t *testing.T) {
	a := newAPI(t)
	for path, want := range map[string]string{
		"/":         "No scans yet",
		"/sources":  "No sources yet",
		"/findings": "No findings match",
		"/assets":   "No assets match",
		"/roadmap":  "Nothing to plan yet",
	} {
		doc := a.page(path, 200)
		if got := text(doc, ".empty p"); !strings.Contains(got, want) {
			t.Errorf("%s: empty state %q", path, got)
		}
		if got := text(doc, ".topbar .muted"); !strings.Contains(got, "No scans yet") {
			t.Errorf("%s: top bar %q", path, got)
		}
	}
}

// The source page offers the file next to the TXT record, and says what a
// file-proved source covers.
func TestDashboardVerifyByFile(t *testing.T) {
	a := newAPI(t)
	res := a.submit("/sources", url.Values{"kind": {"domain"}, "ref": {"shop.vercel.app"}})
	path, _, _ := strings.Cut(res.Header.Get("Location"), "?")
	doc := a.page(path, 200)
	record := text(doc, "#file-record")
	if record == "" || record != text(doc, "#txt-record") || doc.Find("button[data-copy='file-record']").Length() != 1 ||
		!strings.Contains(text(doc, "main"), "https://shop.vercel.app/.well-known/cryptomap-verify.txt") {
		t.Fatalf("the page does not offer the file: record %q", record)
	}
	doc = a.parse(a.submit(path+"/verify", nil), "verify without the file", 403)
	if got := text(doc, "[role='alert']"); !strings.Contains(got, "no file at") {
		t.Errorf("verify without the file: %q", got)
	}
	a.files["shop.vercel.app"] = "<html>" + record + "</html>"
	a.parse(a.submit(path+"/verify", nil), "verify with a page around the token", 403)

	a.files["shop.vercel.app"] = record
	if res = a.submit(path+"/verify", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("verify: %d", res.StatusCode)
	}
	doc = a.page(res.Header.Get("Location"), 200)
	if !strings.Contains(text(doc, ".notice"), "Ownership verified") || doc.Find("#file-record").Length() != 0 ||
		!strings.Contains(text(doc, "main"), "does not look for subdomains") {
		t.Errorf("after verifying by file: %q", text(doc, "main"))
	}
	if res = a.submit(path+"/scans", nil); res.StatusCode != http.StatusSeeOther {
		t.Fatalf("scan: %d", res.StatusCode)
	}
}

func TestDashboardSources(t *testing.T) {
	a := newAPI(t)

	// Add a domain: the page that follows shows the TXT record to publish.
	res := a.submit("/sources", url.Values{"kind": {"domain"}, "ref": {" Example.COM. "}, "name": {"Main site"}})
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/sources/") {
		t.Fatalf("add domain: %d %q", res.StatusCode, loc)
	}
	doc := a.page(loc, 200)
	record := text(doc, "#txt-record")
	if text(doc, "h1") != "Main site" || !strings.HasPrefix(record, "cryptomap-verify=") || len(record) != len("cryptomap-verify=")+32 {
		t.Fatalf("new source page: h1 %q, record %q", text(doc, "h1"), record)
	}
	if doc.Find("button[data-copy='txt-record']").Length() != 1 || !strings.Contains(text(doc, ".notice"), "Domain added") {
		t.Errorf("no copy button or confirmation: %q", text(doc, ".notice"))
	}
	if doc.Find("form[action$='/scans']").Length() != 0 || doc.Find("form[action$='/verify'] button").Length() != 1 {
		t.Error("an unverified source offers a scan, or no verify button")
	}
	path, _, _ := strings.Cut(loc, "?")

	// Failures are shown in place, with what was typed.
	for name, tc := range map[string]struct {
		form   url.Values
		status int
		want   string
	}{
		"duplicate":    {url.Values{"kind": {"domain"}, "ref": {"example.com"}}, 409, "already one of your sources"},
		"not a domain": {url.Values{"kind": {"domain"}, "ref": {"not a domain"}, "name": {"Typed"}}, 400, "domain"},
		"empty":        {url.Values{"kind": {"domain"}}, 400, "domain"},
		"no kind":      {url.Values{"ref": {"example.org"}}, 400, "Choose what to add"},
		"unknown kind": {url.Values{"kind": {"ldap"}, "ref": {"example.org"}}, 400, "Choose what to add"},
	} {
		doc := a.parse(a.submit("/sources", tc.form), name, tc.status)
		if got := text(doc, "[role='alert']"); !strings.Contains(got, tc.want) {
			t.Errorf("%s: error %q", name, got)
		}
		if got, _ := doc.Find("#domain").Attr("value"); got != tc.form.Get("ref") {
			t.Errorf("%s: the domain field lost %q", name, got)
		}
		if doc.Find("#sources tbody tr").Length() != 1 {
			t.Errorf("%s: the sources table is gone", name)
		}
	}

	// A scan of an unverified domain is refused, and so is a verification
	// without the record.
	doc = a.parse(a.submit(path+"/scans", nil), "scan unverified", 403)
	if got := text(doc, "[role='alert']"); !strings.Contains(got, "Ownership is not verified") {
		t.Errorf("unverified scan: %q", got)
	}
	doc = a.parse(a.submit(path+"/verify", nil), "verify without record", 403)
	if got := text(doc, "[role='alert']"); !strings.Contains(got, "no TXT record") {
		t.Errorf("verify without the record: %q", got)
	}
	a.dns["example.com"] = nil
	doc = a.parse(a.submit(path+"/verify", nil), "verify with DNS down", 502)
	if got := text(doc, "[role='alert']"); !strings.Contains(got, "DNS lookup failed") || strings.Contains(got, "10.0.0.53") {
		t.Errorf("verify with DNS down: %q", got)
	}
	if doc.Find("#runs tbody tr").Length() != 0 {
		t.Error("a refused scan was queued")
	}

	// With the record published: verify, then scan.
	a.dns["example.com"] = []string{record}
	res = a.submit(path+"/verify", nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("verify: %d", res.StatusCode)
	}
	doc = a.page(res.Header.Get("Location"), 200)
	if !strings.Contains(text(doc, ".notice"), "Ownership verified") || doc.Find("#txt-record").Length() != 0 {
		t.Errorf("after verifying: %q", text(doc, ".notice"))
	}
	res = a.submit(path+"/scans", nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("scan: %d", res.StatusCode)
	}
	doc = a.page(res.Header.Get("Location"), 200)
	if rows := texts(doc, "#runs tbody tr"); len(rows) != 1 || !strings.Contains(rows[0], "queued") {
		t.Errorf("history after a scan: %v", rows)
	}
	// A notice comes from a fixed list, not from the link.
	if got := text(a.page(path+"?done=<b>pwned</b>", 200), ".notice"); got != "" {
		t.Errorf("a notice taken from the URL: %q", got)
	}

	doc = a.page("/sources", 200)
	if rows := texts(doc, "#sources tbody tr"); len(rows) != 1 || !strings.Contains(rows[0], "Main site") ||
		!strings.Contains(rows[0], "example.com") || !strings.Contains(rows[0], "verified") || !strings.Contains(rows[0], "queued") {
		t.Errorf("sources table: %v", rows)
	}
}

func TestDashboardSourceHistory(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")
	doc := a.page("/sources/"+s.source.String(), 200)
	rows := texts(doc, "#runs tbody tr")
	if len(rows) != 1 || !strings.Contains(rows[0], "partial") || !strings.Contains(rows[0], "3 assets, 3 findings, 1 errors") ||
		!strings.Contains(rows[0], "external.ssh vpn.example.com:22: connection refused") {
		t.Errorf("history: %v", rows)
	}
	if doc.Find("form[action$='/scans'] button").Length() != 1 {
		t.Error("a verified source has no scan button")
	}
}

func TestDashboardFindings(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")

	// Highest risk first; the page size of the test is 2.
	doc := a.page("/findings", 200)
	rows := texts(doc, "#findings tbody tr")
	if len(rows) != 2 || !strings.HasPrefix(rows[0], "85.0") || !strings.HasPrefix(rows[1], "72.0") {
		t.Fatalf("first page: %v", rows)
	}
	if got, _ := doc.Find("#f-status option[selected]").Attr("value"); got != "open" {
		t.Errorf("status filter starts on %q", got)
	}
	if doc.Find("#f-source option").Length() != 2 || doc.Find("#f-owner option").Length() != 2 {
		t.Error("source and owner filters do not list the choices")
	}
	if got, _ := doc.Find("form.filters").Attr("hx-target"); got != "#results" {
		t.Errorf("filters reload %q", got)
	}
	next, _ := doc.Find(".pager a[rel='next']").Attr("href")
	if rows := texts(a.page(next, 200), "#findings tbody tr"); len(rows) != 1 || !strings.HasPrefix(rows[0], "40.0") {
		t.Errorf("second page (%s): %v", next, rows)
	}
	if got, _ := doc.Find("#findings th[aria-sort='descending'] a").Attr("href"); got != "" {
		t.Errorf("default sort marked on a column: %q", got)
	}
	sortURL, _ := doc.Find("#findings thead a").First().Attr("href")
	if rows := texts(a.page(sortURL, 200), "#findings tbody tr"); len(rows) != 2 || !strings.HasPrefix(rows[0], "40.0") {
		t.Errorf("sorted by %s: %v", sortURL, rows)
	}

	// A filter change loads the table alone.
	part := a.partial("/findings?status=open&severity=high&wave=&source=&owner=&exposure=&purpose=&q=", 200)
	if part.Find("#results").Length() != 1 || part.Find("nav.sidebar, form.filters, h1").Length() != 0 {
		t.Error("the partial is not the table alone")
	}
	if rows := texts(part, "#findings tbody tr"); len(rows) != 1 || !strings.Contains(rows[0], "shop.example.com") || !strings.Contains(rows[0], "Payments") {
		t.Errorf("severity=high: %v", rows)
	}
	for query, want := range map[string]int{
		"wave=next":                    1,
		"owner=" + s.owner.ID.String(): 1,
		"source=" + s.source.String():  2,
		"source=" + uuid.NewString():   0,
		"exposure=internal":            1,
		"purpose=signature":            1,
		"q=legacy":                     1,
		"status=accepted":              0,
		"status=all&q=example":         2,
	} {
		if n := a.partial("/findings?"+query, 200).Find("#findings tbody tr").Length(); n != want {
			t.Errorf("%s: %d rows, want %d", query, n, want)
		}
	}
	// htmx keeps no snapshots of pages (they would outlive the session), so
	// Back asks again and gets the whole page, with the filters of its URL.
	if cfg, _ := doc.Find("meta[name='htmx-config']").Attr("content"); !strings.Contains(cfg, `"historyCacheSize":0`) || !strings.Contains(cfg, `"refreshOnHistoryMiss":true`) {
		t.Errorf("htmx config keeps history snapshots: %s", cfg)
	}
	req := httptest.NewRequest(http.MethodGet, "/findings?status=open&severity=high", nil)
	req.Header.Set("HX-Request", "true")
	req.Header.Set("HX-History-Restore-Request", "true")
	req.AddCookie(requestCookie(a.session.Name, a.session.Value))
	restored := a.parse(a.do(req), "history restore", 200)
	if got, _ := restored.Find("#f-severity option[selected]").Attr("value"); got != "high" || restored.Find("nav.sidebar").Length() != 1 {
		t.Errorf("history restore: severity filter %q, or not the whole page", got)
	}

	// A filter the server refuses is explained, in the page and the partial.
	for _, query := range []string{"severity=urgent", "source=nope", "sort=colour", "cursor=nope"} {
		for _, doc := range []*goquery.Document{a.page("/findings?"+query, 400), a.partial("/findings?"+query, 400)} {
			if text(doc, "#results [role='alert']") == "" || doc.Find("#findings").Length() != 0 {
				t.Errorf("%s: no explanation", query)
			}
		}
	}
}

func TestDashboardFindingAccept(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")
	path := "/findings/" + s.shopFinding.ID.String()

	doc := a.page(path, 200)
	if got := text(doc, ".factors"); !strings.Contains(got, "Risk score 72.0 / 100") || !strings.Contains(got, "Urgency 0.90") ||
		!strings.Contains(got, "Secrecy lifetime 10 years") || !strings.Contains(got, "Quantum horizon 9 years") {
		t.Errorf("score factors: %q", got)
	}
	if got := text(doc, ".rec"); !strings.Contains(got, "Now") || !strings.Contains(got, "Fix it") {
		t.Errorf("recommendation: %q", got)
	}
	if got := texts(doc, "#history li"); len(got) != 1 || !strings.HasPrefix(got[0], "Opened") {
		t.Errorf("history: %v", got)
	}
	if got, _ := doc.Find("a[href^='/assets/']").Attr("href"); got != "/assets/"+s.shop.ID.String() {
		t.Errorf("asset link %q", got)
	}

	until := time.Now().UTC().AddDate(0, 1, 0).Format(time.DateOnly)
	today := time.Now().UTC().Format(time.DateOnly)
	if earliest, _ := doc.Find("#expires").Attr("min"); earliest != today {
		t.Errorf("earliest end date %q, want today %s", earliest, today)
	}
	// Accepting for the rest of today works.
	other := "/findings/" + s.vpnFinding.ID.String()
	if res := a.submit(other+"/accept", url.Values{"note": {"Fixed tonight"}, "expires": {today}}); res.StatusCode != http.StatusSeeOther {
		t.Errorf("accept until today: %d", res.StatusCode)
	}
	for name, tc := range map[string]struct {
		form url.Values
		want string
	}{
		"no note":     {url.Values{"note": {"  "}, "expires": {until}}, "note"},
		"no date":     {url.Values{"note": {"Vendor fix due"}}, "Pick the date"},
		"bad date":    {url.Values{"note": {"Vendor fix due"}, "expires": {"next week"}}, "Pick the date"},
		"in the past": {url.Values{"note": {"Vendor fix due"}, "expires": {"2020-01-01"}}, "expire after"},
	} {
		doc := a.parse(a.submit(path+"/accept", tc.form), name, 400)
		if got := text(doc, "[role='alert']"); !strings.Contains(got, tc.want) {
			t.Errorf("%s: error %q", name, got)
		}
		if got := doc.Find("#note").Text(); got != tc.form.Get("note") {
			t.Errorf("%s: the note field lost %q", name, got)
		}
	}

	res := a.submit(path+"/accept", url.Values{"note": {"Vendor fix due in Q3"}, "expires": {until}})
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != path {
		t.Fatalf("accept: %d %q", res.StatusCode, res.Header.Get("Location"))
	}
	doc = a.page(path, 200)
	if got := texts(doc, "#history li"); len(got) != 2 || !strings.Contains(strings.Join(got, "\n"), "Risk accepted") ||
		!strings.Contains(strings.Join(got, "\n"), "Vendor fix due in Q3") || !strings.Contains(strings.Join(got, "\n"), "until "+until) {
		t.Errorf("history after accepting: %v", got)
	}
	if doc.Find("form[action$='/accept']").Length() != 0 || !strings.Contains(text(doc, ".card"), "Risk accepted until "+until) {
		t.Error("an accepted finding still offers the form, or does not say until when")
	}
	// Accepting twice is refused, and it has left the open list.
	doc = a.parse(a.submit(path+"/accept", url.Values{"note": {"again"}, "expires": {until}}), "accept twice", 409)
	if got := text(doc, "[role='alert']"); !strings.Contains(got, "Only an open finding") {
		t.Errorf("accept twice: %q", got)
	}
	if n := a.page("/findings?q=shop", 200).Find("#findings tbody tr").Length(); n != 0 {
		t.Errorf("accepted finding still in the open list: %d rows", n)
	}
	if n := a.page("/findings?status=accepted&q=shop", 200).Find("#findings tbody tr").Length(); n != 1 {
		t.Errorf("accepted list has %d rows", n)
	}
}

func TestDashboardAssets(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")

	doc := a.page("/assets", 200)
	rows := texts(doc, "#assets tbody tr")
	if len(rows) != 2 || !strings.HasPrefix(rows[0], "mail.example.com") || !strings.HasPrefix(rows[1], "shop.example.com") {
		t.Fatalf("first page: %v", rows)
	}
	if got, _ := doc.Find("#assets th[aria-sort='none'] a").First().Attr("href"); got != "/assets?sort=name" {
		t.Errorf("sort link %q", got)
	}
	if rows := texts(a.page("/assets?sort=-name", 200), "#assets tbody tr"); !strings.HasPrefix(rows[0], "vpn.example.com") {
		t.Errorf("sorted by -name: %v", rows)
	}
	for query, want := range map[string]int{
		"type=endpoint": 2, "type=certificate": 0, "exposure=internal": 1, "q=VPN": 1,
		"owner=" + s.owner.ID.String(): 1, "purpose=signature": 1,
	} {
		part := a.partial("/assets?"+query, 200)
		if n := part.Find("#assets tbody tr").Length(); n != want || part.Find("nav.sidebar").Length() != 0 {
			t.Errorf("%s: %d rows, want %d", query, n, want)
		}
	}
	if text(a.page("/assets?type=spaceship", 400), "#results [role='alert']") == "" {
		t.Error("a bad type is not explained")
	}

	// Detail: header, crypto uses, evidence, findings with their factors.
	path := "/assets/" + s.shop.ID.String()
	doc = a.page(path, 200)
	if got := text(doc, "#asset-header"); !strings.Contains(got, "Type endpoint") || !strings.Contains(got, "Exposure internet") ||
		!strings.Contains(got, "Owner Payments") || !strings.Contains(got, "Secrecy lifetime Inherited") || !strings.Contains(got, "Reported by example.com") {
		t.Errorf("header: %q", got)
	}
	if got := texts(doc, "#uses tbody tr"); len(got) != 1 || !strings.Contains(got[0], "ecdhe-x25519 key-exchange ● vulnerable") || !strings.Contains(got[0], "100%") {
		t.Errorf("crypto uses: %v", got)
	}
	if got := text(doc, "#evidence .evidence"); !strings.Contains(got, "external.tls") || !strings.Contains(got, `"group": "X25519"`) ||
		doc.Find("#evidence button[data-copy='ev-0-0']").Length() != 1 || doc.Find("#ev-0-0").Length() != 1 {
		t.Errorf("evidence: %q", got)
	}
	if got := text(doc, "#asset-findings article"); !strings.Contains(got, "Finding pq.kex.classical-only") || !strings.Contains(got, "Fix it") ||
		!strings.Contains(got, "Why this score (72.0)") || !strings.Contains(got, "Doability 0.80") {
		t.Errorf("findings: %q", got)
	}

	// Edit the owner and the secrecy lifetime.
	res := a.submit(path, url.Values{"owner": {"Platform"}, "secrecy_years": {"25"}})
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("save: %d", res.StatusCode)
	}
	doc = a.page(res.Header.Get("Location"), 200)
	if got := text(doc, "#asset-header"); !strings.Contains(got, "Owner Platform") || !strings.Contains(got, "Secrecy lifetime 25 years") ||
		!strings.Contains(text(doc, ".notice"), "Saved") {
		t.Errorf("after saving: %q", got)
	}
	if v, _ := doc.Find("#secrecy").Attr("value"); v != "25" {
		t.Errorf("secrecy field %q", v)
	}
	// A refused edit changes nothing and keeps what was typed in the form.
	for name, form := range map[string]url.Values{
		"negative":     {"owner": {"Typed owner"}, "secrecy_years": {"-1"}},
		"not a number": {"owner": {"Typed owner"}, "secrecy_years": {"ten"}},
		"a fraction":   {"owner": {"Typed owner"}, "secrecy_years": {"2.5"}},
		"not finite":   {"owner": {"Typed owner"}, "secrecy_years": {"NaN"}},
		"huge":         {"owner": {"Typed owner"}, "secrecy_years": {"1e30"}},
	} {
		doc := a.parse(a.submit(path, form), name, 400)
		if got := text(doc, "#asset-header"); text(doc, "[role='alert']") == "" || !strings.Contains(got, "Secrecy lifetime 25 years") || !strings.Contains(got, "Owner Platform") {
			t.Errorf("%s: %q, header %q", name, text(doc, "[role='alert']"), got)
		}
		owner, _ := doc.Find("#owner").Attr("value")
		years, _ := doc.Find("#secrecy").Attr("value")
		if owner != "Typed owner" || years != form.Get("secrecy_years") {
			t.Errorf("%s: the form lost what was typed: %q, %q", name, owner, years)
		}
	}
	// A number field submits "30.0" for a whole number; it is one.
	a.submit(path, url.Values{"owner": {"Platform"}, "secrecy_years": {"30.0"}})
	if got := text(a.page(path, 200), "#asset-header"); !strings.Contains(got, "Secrecy lifetime 30 years") {
		t.Errorf("after 30.0: %q", got)
	}
	// Any lifetime the API accepts can be sent back, so an owner-only edit
	// of such an asset saves.
	a.want(200, "")(a.call("PATCH", "/api/v1/assets/"+s.shop.ID.String(), map[string]any{"secrecy_years": 2000000}))
	years, _ := a.page(path, 200).Find("#secrecy").Attr("value")
	if res := a.submit(path, url.Values{"owner": {"Archive"}, "secrecy_years": {years}}); res.StatusCode != http.StatusSeeOther {
		t.Errorf("owner edit with %s years saved: %d", years, res.StatusCode)
	}
	if got := text(a.page(path, 200), "#asset-header"); !strings.Contains(got, "Owner Archive") || !strings.Contains(got, "Secrecy lifetime 2000000 years") {
		t.Errorf("after the owner edit: %q", got)
	}
	// Empty fields clear both.
	a.submit(path, url.Values{"owner": {""}, "secrecy_years": {""}})
	if got := text(a.page(path, 200), "#asset-header"); !strings.Contains(got, "Owner Unassigned") || !strings.Contains(got, "Secrecy lifetime Inherited") {
		t.Errorf("after clearing: %q", got)
	}
}

func TestDashboardRoadmap(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")
	// A second asset with the same rule joins its group; an accepted finding leaves.
	ctx := context.Background()
	extra, err := a.store.UpsertAsset(ctx, a.org, model.Asset{Type: model.AssetEndpoint, Natural: "api.example.com:443", Name: "api.example.com"}, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := a.store.UpsertFinding(ctx, a.org, model.Finding{
		AssetID: extra.ID, RuleID: "pq.kex.classical-only", Severity: model.SeverityCritical, RiskScore: 90, Wave: model.WaveNow,
		Title: "Finding pq.kex.classical-only", Recommendation: "Fix it",
	}, time.Now()); err != nil {
		t.Fatal(err)
	}

	doc := a.page("/roadmap", 200)
	now := texts(doc, "#wave-now li")
	if len(now) != 2 || !strings.Contains(now[0], "pq.kex.classical-only") || !strings.Contains(now[0], "2 assets") ||
		!strings.Contains(now[0], "critical") || !strings.Contains(now[0], "top risk 90.0") || !strings.Contains(now[1], "1 asset") {
		t.Errorf("Now: %v", now)
	}
	if got := text(doc, "#wave-now h2"); got != "Now 3 findings" {
		t.Errorf("Now heading %q", got)
	}
	if got := texts(doc, "#wave-next li"); len(got) != 1 || !strings.Contains(got[0], "pq.cert.classical-signature") {
		t.Errorf("Next: %v", got)
	}
	if got := text(doc, "#wave-blocked"); !strings.Contains(got, "0 findings") || !strings.Contains(got, "Nothing here") {
		t.Errorf("Blocked: %q", got)
	}
	// A group links to its findings.
	href, _ := doc.Find("#wave-now li a").First().Attr("href")
	if n := a.page(href, 200).Find("#findings tbody tr").Length(); n != 2 {
		t.Errorf("%s lists %d findings", href, n)
	}

	a.submit("/findings/"+s.mailFinding.ID.String()+"/accept", url.Values{"note": {"ok"}, "expires": {time.Now().UTC().AddDate(0, 1, 0).Format(time.DateOnly)}})
	if got := texts(a.page("/roadmap", 200), "#wave-now li"); len(got) != 1 {
		t.Errorf("Now after accepting one: %v", got)
	}
}

// Another organization's pages are 404, like ones that do not exist, and
// its rows never show in a list.
func TestDashboardOrganizationScope(t *testing.T) {
	a := newAPI(t)
	mine := a.seed(a.org, "example.com")
	theirs := a.seed(uuid.New(), "other.example")

	for _, path := range []string{
		"/sources/" + theirs.source.String(), "/assets/" + theirs.shop.ID.String(), "/findings/" + theirs.shopFinding.ID.String(),
		"/sources/" + uuid.NewString(), "/assets/" + uuid.NewString(), "/findings/" + uuid.NewString(),
		"/sources/nope", "/assets/nope", "/findings/nope",
	} {
		if res := a.get(path, true, a.session); res.StatusCode != http.StatusNotFound {
			t.Errorf("GET %s: %d", path, res.StatusCode)
		}
	}
	for path, form := range map[string]url.Values{
		"/sources/" + theirs.source.String() + "/verify":          nil,
		"/sources/" + theirs.source.String() + "/scans":           nil,
		"/assets/" + theirs.shop.ID.String():                      {"owner": {"Mine now"}},
		"/findings/" + theirs.shopFinding.ID.String() + "/accept": {"note": {"x"}, "expires": {"2999-01-01"}},
	} {
		if res := a.submit(path, form); res.StatusCode != http.StatusNotFound {
			t.Errorf("POST %s: %d", path, res.StatusCode)
		}
	}
	for _, path := range []string{"/sources", "/findings?status=all", "/assets", "/roadmap", "/assets/" + mine.shop.ID.String()} {
		res := a.get(path, true, a.session)
		if strings.Contains(body2(t, res), "other.example") {
			t.Errorf("%s shows another organization's data", path)
		}
	}
}

func TestDashboardNeedsSessionAndCSRF(t *testing.T) {
	a := newAPI(t)
	s := a.seed(a.org, "example.com")
	for _, path := range []string{"/sources", "/findings", "/assets", "/roadmap", "/assets/" + s.shop.ID.String()} {
		if res := a.get(path, true); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
			t.Errorf("GET %s without a session: %d", path, res.StatusCode)
		}
	}
	// A form without the token changes nothing.
	req := httptest.NewRequest(http.MethodPost, "/sources", strings.NewReader("kind=domain&ref=evil.example"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(requestCookie(a.session.Name, a.session.Value))
	if res := a.do(req); res.StatusCode != http.StatusForbidden {
		t.Errorf("POST without CSRF: %d", res.StatusCode)
	}
	if n := a.page("/sources", 200).Find("#sources tbody tr").Length(); n != 1 {
		t.Errorf("%d sources after a forged post", n)
	}
}

// brokenSources fails every read with a cause that must not reach the page.
type brokenSources struct{ httpapi.DashboardSources }

var errDatabase = errors.New(`password authentication failed for user "cryptomap" with s3cret`)

func (brokenSources) List(context.Context, uuid.UUID) ([]model.Source, error) {
	return nil, errDatabase
}

func (brokenSources) LastScan(context.Context, uuid.UUID) (model.ScanRun, bool, error) {
	return model.ScanRun{}, false, errDatabase
}

// A failure the user cannot fix is a plain 500 that names no cause.
func TestDashboardInternalError(t *testing.T) {
	inner := newApp(t, func(o *httpapi.Options) {
		o.App = (&httpapi.Dashboard{Sources: brokenSources{}, Logger: o.Logger, Now: time.Now}).Routes
	})
	res := inner.get("/sources", true, inner.signIn())
	if out := body(t, res); res.StatusCode != http.StatusInternalServerError || strings.Contains(out, "s3cret") || strings.Contains(out, "password") {
		t.Errorf("status %d, body %q", res.StatusCode, out)
	}
	if !strings.Contains(inner.logs.String(), "password authentication failed") {
		t.Error("the cause was not logged")
	}
}

// W3-07 "Done when": an AWS account and a GitHub organization can be added
// and scanned from the dashboard.
func TestDashboardAWSAndGitHubSources(t *testing.T) {
	a := newAPI(t)
	const role = "arn:aws:iam::123456789012:role/cryptomap-readonly"

	// The Sources page links the policy to attach to the role, and serves it.
	doc := a.page("/sources", 200)
	href, _ := doc.Find("section[aria-labelledby='add-aws'] a").Attr("href")
	res := a.get(href, true, a.session)
	policy := body2(t, res)
	if res.StatusCode != 200 || res.Header.Get("Content-Type") != "application/json" || !json.Valid([]byte(policy)) ||
		!strings.Contains(policy, "kms:ListKeys") {
		t.Fatalf("policy at %q: %d %s", href, res.StatusCode, policy)
	}
	if res := a.get(href, true); res.StatusCode == 200 {
		t.Error("the policy is served without a session")
	}

	// Refusals are shown in the AWS form, with what was typed but not the secret.
	for name, tc := range map[string]struct {
		form   url.Values
		status int
		want   string
	}{
		"bad account": {url.Values{"kind": {"aws"}, "ref": {"1234"}, "role_arn": {role}, "external_id": {"s3cret-ext"}}, 400, "12 digits"},
		"bad role":    {url.Values{"kind": {"aws"}, "ref": {"123456789012"}, "role_arn": {"cryptomap"}, "external_id": {"s3cret-ext"}}, 400, "role ARN"},
		"no id":       {url.Values{"kind": {"aws"}, "ref": {"123456789012"}, "role_arn": {role}}, 400, "external id"},
	} {
		doc := a.parse(a.submit("/sources", tc.form), name, tc.status)
		if got := text(doc, "section[aria-labelledby='add-aws'] [role='alert']"); !strings.Contains(got, tc.want) {
			t.Errorf("%s: error %q", name, got)
		}
		if doc.Find("[role='alert']").Length() != 1 {
			t.Errorf("%s: the error is shown in more than one form", name)
		}
		if got, _ := doc.Find("#aws-account").Attr("value"); got != tc.form.Get("ref") {
			t.Errorf("%s: the account field lost %q", name, got)
		}
		if got, _ := doc.Find("#aws-role").Attr("value"); got != tc.form.Get("role_arn") {
			t.Errorf("%s: the role field lost %q", name, got)
		}
		html, _ := doc.Html()
		if strings.Contains(html, "s3cret-ext") {
			t.Errorf("%s: the external id was sent back", name)
		}
		if got, _ := doc.Find("#domain").Attr("value"); got != "" {
			t.Errorf("%s: the domain form was filled with %q", name, got)
		}
	}

	// Add the account: its page offers a scan at once, with no DNS record.
	res = a.submit("/sources", url.Values{"kind": {"aws"}, "ref": {"123456789012"}, "role_arn": {role}, "external_id": {"s3cret-ext"}, "name": {"Production"}})
	loc := res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther || !strings.HasPrefix(loc, "/sources/") {
		t.Fatalf("add AWS account: %d %q", res.StatusCode, loc)
	}
	doc = a.page(loc, 200)
	if text(doc, "h1") != "Production" || !strings.Contains(text(doc, ".notice"), "You can scan it now") ||
		doc.Find("#txt-record").Length() != 0 || doc.Find("form[action$='/verify']").Length() != 0 || doc.Find("form[action$='/scans'] button").Length() != 1 {
		t.Errorf("AWS source page: h1 %q, notice %q", text(doc, "h1"), text(doc, ".notice"))
	}
	html, _ := doc.Html()
	if strings.Contains(html, "s3cret-ext") || strings.Contains(html, role) {
		t.Error("the source page shows the credentials")
	}
	awsPath, _, _ := strings.Cut(loc, "?")
	res = a.submit(awsPath+"/scans", nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("scan AWS: %d", res.StatusCode)
	}
	if rows := texts(a.page(res.Header.Get("Location"), 200), "#runs tbody tr"); len(rows) != 1 || !strings.Contains(rows[0], "queued") {
		t.Errorf("AWS history after a scan: %v", rows)
	}
	doc = a.parse(a.submit("/sources", url.Values{"kind": {"aws"}, "ref": {"123456789012"}, "role_arn": {role}, "external_id": {"other-ext"}}), "duplicate", 409)
	if got := text(doc, "section[aria-labelledby='add-aws'] [role='alert']"); !strings.Contains(got, "already one of your sources") {
		t.Errorf("duplicate account: %q", got)
	}

	// A GitHub organization, the same way. A local path is refused.
	doc = a.parse(a.submit("/sources", url.Values{"kind": {"repo"}, "ref": {"/etc"}, "token": {"ghp_s3cret"}}), "local path", 400)
	if got := text(doc, "section[aria-labelledby='add-github'] [role='alert']"); !strings.Contains(got, "github.com/<org>") {
		t.Errorf("local path: %q", got)
	}
	if html, _ := doc.Html(); strings.Contains(html, "ghp_s3cret") {
		t.Error("the token was sent back")
	}
	res = a.submit("/sources", url.Values{"kind": {"repo"}, "ref": {"github.com/acme"}, "token": {"ghp_s3cret"}})
	loc = res.Header.Get("Location")
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("add GitHub organization: %d", res.StatusCode)
	}
	doc = a.page(loc, 200)
	if text(doc, "h1") != "github.com/acme" || doc.Find("form[action$='/scans'] button").Length() != 1 {
		t.Errorf("GitHub source page: h1 %q", text(doc, "h1"))
	}
	if html, _ := doc.Html(); strings.Contains(html, "ghp_s3cret") {
		t.Error("the source page shows the token")
	}
	repoPath, _, _ := strings.Cut(loc, "?")
	res = a.submit(repoPath+"/scans", nil)
	if res.StatusCode != http.StatusSeeOther {
		t.Fatalf("scan GitHub: %d", res.StatusCode)
	}
	if rows := texts(a.page(res.Header.Get("Location"), 200), "#runs tbody tr"); len(rows) != 1 || !strings.Contains(rows[0], "queued") {
		t.Errorf("GitHub history after a scan: %v", rows)
	}

	rows := texts(a.page("/sources", 200), "#sources tbody tr")
	if len(rows) != 2 || !strings.Contains(rows[0], "AWS account") || !strings.Contains(rows[0], "by its credentials") || !strings.Contains(rows[1], "Code") {
		t.Errorf("sources table: %v", rows)
	}
	if a.logs.Len() > 0 && (strings.Contains(a.logs.String(), "s3cret-ext") || strings.Contains(a.logs.String(), "ghp_s3cret")) {
		t.Error("a credential was logged")
	}
}
