package httpapi_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/httpapi"
	"github.com/Parag08/cryptomap/internal/service"
	"github.com/Parag08/cryptomap/internal/store/memory"
)

const (
	testEmail    = "alice@example.com"
	testPassword = "correct horse battery"
	loginLimit   = 3
	sessionName  = "__Host-cryptomap_session"
	csrfName     = "__Host-cryptomap_csrf"
)

// app is the real router on the real auth service and the memory store.
type app struct {
	t       *testing.T
	handler http.Handler
	router  chi.Router
	store   *memory.Auth
	svc     *service.Auth
	logs    *bytes.Buffer
	now     *time.Time
	user    auth.User
}

func newApp(t *testing.T, mod func(*httpapi.Options)) *app {
	t.Helper()
	now := time.Now()
	logs := &bytes.Buffer{}
	log := slog.New(slog.NewJSONHandler(logs, nil))
	st := memory.NewAuth(func() time.Time { return now })
	st.AddOrg("Acme Corp")
	svc := service.NewAuth(st, log, service.AuthConfig{
		SessionTTL: time.Hour, LoginRatePerMinute: loginLimit, PasswordMinLength: 12, MaxConcurrentHashes: 2,
		Hash: auth.Params{MemoryKiB: 64, Time: 1, Threads: 1},
	}, func() time.Time { return now })
	user, err := svc.CreateUser(context.Background(), testEmail, testPassword, auth.RoleAdmin)
	if err != nil {
		t.Fatal(err)
	}
	o := httpapi.Options{
		Logger: log, Ready: ready{}, Auth: svc,
		Static: fstest.MapFS{
			"css/app.css": {Data: []byte("body{}")},
			"home.html":   {Data: []byte("<title>public homepage</title><!-- cryptomap:analytics --><!-- cryptomap:scans-done -->")},
		},
		SecretKey: bytes.Repeat([]byte{7}, 32), RequestTimeout: 5 * time.Second, MaxBodyBytes: 4096,
	}
	if mod != nil {
		mod(&o)
	}
	h := httpapi.New(o)
	return &app{t: t, handler: h, router: h.(chi.Router), store: st, svc: svc, logs: logs, now: &now, user: user}
}

func (a *app) do(req *http.Request) *http.Response {
	rec := httptest.NewRecorder()
	a.handler.ServeHTTP(rec, req)
	return rec.Result()
}

func cookie(res *http.Response, name string) *http.Cookie {
	for _, c := range res.Cookies() {
		if c.Name == name {
			return c
		}
	}
	return nil
}

var csrfInput = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`)

// form loads the login page and returns its CSRF token and cookie.
func (a *app) form() (string, *http.Cookie) {
	a.t.Helper()
	res := a.do(httptest.NewRequest(http.MethodGet, "/login", nil))
	m := csrfInput.FindStringSubmatch(body(a.t, res))
	ck := cookie(res, csrfName)
	if res.StatusCode != http.StatusOK || m == nil || ck == nil {
		a.t.Fatalf("login form: status %d, token %v, cookie %v", res.StatusCode, m, ck)
	}
	return m[1], ck
}

// The sign-in page links back to the public homepage.
func TestLoginLinksHome(t *testing.T) {
	a := newApp(t, nil)
	page := body(t, a.do(httptest.NewRequest(http.MethodGet, "/login", nil)))
	if !strings.Contains(page, `<a id="home-link" href="/">`) {
		t.Errorf("no link to the homepage on the sign-in page: %q", page)
	}
}

// post submits a form with a valid CSRF token, plus any extra cookies.
func (a *app) post(path string, form url.Values, remoteAddr string, cookies ...*http.Cookie) *http.Response {
	a.t.Helper()
	token, ck := a.form()
	if form == nil {
		form = url.Values{}
	}
	form.Set(httpapi.CSRFField, token)
	req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(requestCookie(ck.Name, ck.Value))
	for _, c := range cookies {
		req.AddCookie(requestCookie(c.Name, c.Value))
	}
	if remoteAddr != "" {
		req.RemoteAddr = remoteAddr
	}
	return a.do(req)
}

func (a *app) login(email, password, remoteAddr string) *http.Response {
	return a.post("/login", url.Values{"email": {email}, "password": {password}}, remoteAddr)
}

// signIn logs the test user in and returns the session cookie.
func (a *app) signIn() *http.Cookie {
	a.t.Helper()
	res := a.login(testEmail, testPassword, "")
	ck := cookie(res, sessionName)
	if res.StatusCode != http.StatusSeeOther || ck == nil {
		a.t.Fatalf("sign in: status %d, cookie %v", res.StatusCode, ck)
	}
	return ck
}

func (a *app) get(path string, html bool, cookies ...*http.Cookie) *http.Response {
	req := httptest.NewRequest(http.MethodGet, path, nil)
	if html {
		req.Header.Set("Accept", "text/html,application/xhtml+xml")
	}
	for _, c := range cookies {
		req.AddCookie(requestCookie(c.Name, c.Value))
	}
	return a.do(req)
}

func TestLoginSuccess(t *testing.T) {
	a := newApp(t, nil)
	res := a.login("  Alice@Example.com", testPassword, "")
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Fatalf("got %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	ck := cookie(res, sessionName)
	if ck == nil {
		t.Fatal("no session cookie")
	}
	if !ck.Secure || !ck.HttpOnly || ck.SameSite != http.SameSiteLaxMode || ck.Path != "/" || ck.Domain != "" {
		t.Errorf("cookie attributes: %+v", ck)
	}
	if want := a.now.Add(time.Hour); ck.Expires.Sub(want).Abs() > time.Second {
		t.Errorf("cookie expires %v, want %v (the session TTL)", ck.Expires, want)
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Error("login response may be cached")
	}

	// The cookie opens the app shell, which shows who is signed in and where.
	res = a.get("/", true, ck)
	page := body(t, res)
	if res.StatusCode != http.StatusOK {
		t.Fatalf("overview: %d", res.StatusCode)
	}
	for _, want := range []string{"Acme Corp", testEmail, "Add a domain to start", `action="/logout"`, `aria-current="page"`} {
		if !strings.Contains(page, want) {
			t.Errorf("overview lacks %q", want)
		}
	}
	if res.Header.Get("Cache-Control") != "no-store" {
		t.Error("a signed-in page may be cached")
	}
	// An address the browser's own email validation would refuse must still be
	// submittable: the form does not use type="email".
	if _, err := a.svc.CreateUser(context.Background(), "josé@example.com", testPassword, auth.RoleMember); err != nil {
		t.Fatal(err)
	}
	if form := body(t, a.get("/login", true)); strings.Contains(form, `type="email"`) {
		t.Error(`the login form uses type="email"`)
	}
	if res := a.login("José@example.com", testPassword, ""); res.StatusCode != http.StatusSeeOther {
		t.Errorf("non-ASCII email: %d", res.StatusCode)
	}
	// A signed-in user has no use for the login form.
	if res := a.get("/login", true, ck); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/" {
		t.Errorf("login form while signed in: %d", res.StatusCode)
	}
}

func TestLoginFailuresAreIndistinguishable(t *testing.T) {
	a := newApp(t, nil)
	if err := a.store.SetDisabled(context.Background(), a.user.OrgID, a.user.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := a.svc.CreateUser(context.Background(), "bob@example.com", testPassword, auth.RoleMember); err != nil {
		t.Fatal(err)
	}
	// Mask what legitimately differs: the CSRF token and the echoed email.
	mask := func(page, email string) string {
		page = csrfInput.ReplaceAllString(page, "CSRF")
		return strings.ReplaceAll(page, email, "EMAIL")
	}
	var first string
	for i, c := range []struct{ name, email, password string }{
		{"wrong password", "bob@example.com", "wrong password 123"},
		{"unknown email", "nobody@example.com", testPassword},
		{"disabled user", testEmail, testPassword},
	} {
		res := a.login(c.email, c.password, "203.0.113."+string(rune('1'+i))+":4000")
		page := mask(body(t, res), c.email)
		if res.StatusCode != http.StatusUnauthorized {
			t.Errorf("%s: status %d", c.name, res.StatusCode)
		}
		if cookie(res, sessionName) != nil {
			t.Errorf("%s: a session cookie was set", c.name)
		}
		if !strings.Contains(page, "Email or password is incorrect.") {
			t.Errorf("%s: no generic error in the page", c.name)
		}
		if first == "" {
			first = page
		} else if page != first {
			t.Errorf("%s: response differs from the wrong-password response", c.name)
		}
	}
}

func TestLoginRateLimit(t *testing.T) {
	a := newApp(t, nil)
	for i := range loginLimit {
		if res := a.login(testEmail, "wrong password 123", "203.0.113.5:999"); res.StatusCode != http.StatusUnauthorized {
			t.Fatalf("attempt %d: %d", i, res.StatusCode)
		}
	}
	// Even the right password is refused now.
	res := a.login(testEmail, testPassword, "203.0.113.5:999")
	if res.StatusCode != http.StatusTooManyRequests || res.Header.Get("Retry-After") == "" {
		t.Fatalf("got %d, Retry-After %q", res.StatusCode, res.Header.Get("Retry-After"))
	}
	if cookie(res, sessionName) != nil {
		t.Error("a session cookie was set while rate limited")
	}
	if !strings.Contains(body(t, res), "Too many failed sign-in attempts") {
		t.Error("no explanation in the page")
	}
	// The limit is per IP too: another email from the same address is refused.
	if res := a.login("other@example.com", "x", "203.0.113.5:1000"); res.StatusCode != http.StatusTooManyRequests {
		t.Errorf("same IP, other email: %d", res.StatusCode)
	}
	*a.now = a.now.Add(61 * time.Second)
	if res := a.login(testEmail, testPassword, "203.0.113.5:999"); res.StatusCode != http.StatusSeeOther {
		t.Errorf("after a minute: %d", res.StatusCode)
	}
}

// The homepage shows how many scans this server has finished, and nothing
// else about them.
func TestHomepageScanCount(t *testing.T) {
	var n int64
	var fail error
	a := newApp(t, func(o *httpapi.Options) {
		o.ScansDone = func(context.Context) (int64, error) { return n, fail }
	})
	for count, want := range map[int64]string{
		0:       "",
		1:       "<strong>1</strong> scan completed on this server",
		999:     "<strong>999</strong> scans completed on this server",
		1000:    "<strong>1,000</strong> scans completed on this server",
		1234567: "<strong>1,234,567</strong> scans completed on this server",
	} {
		n = count
		res := a.get("/", true)
		page := body(t, res)
		if res.StatusCode != http.StatusOK || !strings.Contains(page, "public homepage") || strings.Contains(page, "cryptomap:scans-done") {
			t.Fatalf("%d scans: %d %q", count, res.StatusCode, page)
		}
		if strings.Contains(page, "completed") != (want != "") || !strings.Contains(page, want) {
			t.Errorf("%d scans: %q", count, page)
		}
		if ct := res.Header.Get("Content-Type"); !strings.HasPrefix(ct, "text/html") {
			t.Errorf("content type %q", ct)
		}
	}
	// A count that cannot be read costs the line, not the page.
	n, fail = 5, errors.New("database down")
	res := a.get("/", true)
	if page := body(t, res); res.StatusCode != http.StatusOK || strings.Contains(page, "completed") || strings.Contains(page, "database down") || strings.Contains(page, "cryptomap:scans-done") {
		t.Errorf("failed count: %d %q", res.StatusCode, page)
	}
	// Without a counter the marker is removed too.
	plain := newApp(t, nil)
	if page := body(t, plain.get("/", true)); strings.Contains(page, "cryptomap:scans-done") || strings.Contains(page, "completed") {
		t.Errorf("no counter: %q", page)
	}
}

func TestHomepageAnalytics(t *testing.T) {
	// Default (unset): marker is removed and CSP stays strictly 'self'.
	plain := newApp(t, nil)
	res := plain.get("/", true)
	page := body(t, res)
	if strings.Contains(page, "cryptomap:analytics") || strings.Contains(page, "googletagmanager.com") {
		t.Errorf("unset analytics leaked into page: %q", page)
	}
	if csp := res.Header.Get("Content-Security-Policy"); strings.Contains(csp, "googletagmanager.com") {
		t.Errorf("unset analytics relaxed CSP: %q", csp)
	}

	// Valid GA4 ID injects gtag + same-origin analytics.js and scopes CSP to public "/".
	ga := newApp(t, func(o *httpapi.Options) { o.HomeAnalyticsID = "G-CPDMHKP4J6" })
	res = ga.get("/", true)
	page = body(t, res)
	if !strings.Contains(page, `https://www.googletagmanager.com/gtag/js?id=G-CPDMHKP4J6`) || !strings.Contains(page, `/static/js/analytics.js`) {
		t.Errorf("GA4 tags missing: %q", page)
	}
	if csp := res.Header.Get("Content-Security-Policy"); !strings.Contains(csp, "https://www.googletagmanager.com") || strings.Contains(csp, "unsafe-inline") {
		t.Errorf("unexpected GA4 CSP: %q", csp)
	}
	// Signed-in Overview never loads GA4 or relaxes CSP.
	ck := ga.signIn()
	*ga.now = ga.now.Add(time.Minute)
	authRes := ga.get("/", true, ck)
	if csp := authRes.Header.Get("Content-Security-Policy"); strings.Contains(csp, "googletagmanager.com") {
		t.Errorf("signed-in page relaxed CSP: %q", csp)
	}

	// Valid GTM ID injects gtm.js.
	gtm := newApp(t, func(o *httpapi.Options) { o.HomeAnalyticsID = "GTM-W84BRCLF" })
	page = body(t, gtm.get("/", true))
	if !strings.Contains(page, `https://www.googletagmanager.com/gtm.js?id=GTM-W84BRCLF`) {
		t.Errorf("GTM tag missing: %q", page)
	}

	// Malformed ID is rejected and never injected.
	bad := newApp(t, func(o *httpapi.Options) { o.HomeAnalyticsID = `G-123"><script>alert(1)</script>` })
	res = bad.get("/", true)
	page = body(t, res)
	if strings.Contains(page, "alert(1)") || strings.Contains(page, "googletagmanager.com") {
		t.Errorf("malformed analytics ID injected: %q", page)
	}
	if csp := res.Header.Get("Content-Security-Policy"); strings.Contains(csp, "googletagmanager.com") {
		t.Errorf("malformed analytics ID relaxed CSP: %q", csp)
	}
}

func TestHomepage(t *testing.T) {
	a := newApp(t, nil)
	ck := a.signIn()
	*a.now = a.now.Add(time.Minute)

	// Without a session, or with a dead one, "/" is the public homepage and
	// never the dashboard.
	for name, cookies := range map[string][]*http.Cookie{
		"visitor":        nil,
		"made-up cookie": {requestCookie(sessionName, "made-up")},
	} {
		res := a.get("/", true, cookies...)
		page := body(t, res)
		if res.StatusCode != http.StatusOK || !strings.Contains(page, "public homepage") {
			t.Errorf("%s: %d %q", name, res.StatusCode, page)
		}
		if strings.Contains(page, "Acme Corp") || strings.Contains(page, testEmail) {
			t.Errorf("%s: dashboard content on the homepage", name)
		}
		// One URL, two pages: a cached copy must not be shown to the other audience.
		if res.Header.Get("Cache-Control") != "no-store" {
			t.Errorf("%s: homepage may be cached", name)
		}
		if res.Header.Get("Content-Security-Policy") == "" {
			t.Errorf("%s: no CSP on the homepage", name)
		}
	}
	// With a session it is the Overview.
	if page := body(t, a.get("/", true, ck)); !strings.Contains(page, "<h1>Overview</h1>") || strings.Contains(page, "public homepage") {
		t.Error("a signed-in user does not get the Overview")
	}
	// After the session expires it is the homepage again.
	*a.now = a.now.Add(time.Hour)
	if page := body(t, a.get("/", true, ck)); !strings.Contains(page, "public homepage") {
		t.Error("an expired session still shows the dashboard")
	}
}

func TestExpiredSession(t *testing.T) {
	a := newApp(t, nil)
	ck := a.signIn()
	*a.now = a.now.Add(time.Hour + time.Second)

	res := a.get("/findings", true, ck)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Fatalf("got %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	if c := cookie(res, sessionName); c == nil || c.MaxAge >= 0 {
		t.Errorf("the dead cookie was not cleared: %+v", c)
	}
	if res := a.get("/findings", false, ck); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("non-browser request: %d", res.StatusCode)
	}
}

func TestLogout(t *testing.T) {
	a := newApp(t, nil)
	ck := a.signIn()
	other := a.signIn()

	res := a.post("/logout", nil, "", ck)
	if res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
		t.Fatalf("got %d to %q", res.StatusCode, res.Header.Get("Location"))
	}
	if c := cookie(res, sessionName); c == nil || c.MaxAge >= 0 || c.Value != "" {
		t.Errorf("cookie not cleared: %+v", c)
	}
	// The session is gone on the server, not just in the browser.
	if res := a.get("/findings", false, ck); res.StatusCode != http.StatusUnauthorized {
		t.Errorf("old cookie still works: %d", res.StatusCode)
	}
	if res := a.get("/findings", false, other); res.StatusCode != http.StatusOK {
		t.Errorf("another session was ended: %d", res.StatusCode)
	}
	// Logging out is a state change: GET must not do it.
	if res := a.get("/logout", false, other); res.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("GET /logout: %d", res.StatusCode)
	}
}

func TestCSRFRejection(t *testing.T) {
	a := newApp(t, nil)
	session := a.signIn()
	token, csrfCookie := a.form()
	creds := url.Values{"email": {testEmail}, "password": {testPassword}}

	send := func(path string, form url.Values, cookies ...*http.Cookie) *http.Response {
		req := httptest.NewRequest(http.MethodPost, path, strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, c := range cookies {
			req.AddCookie(requestCookie(c.Name, c.Value))
		}
		return a.do(req)
	}
	with := func(v url.Values, token string) url.Values {
		out := url.Values{httpapi.CSRFField: {token}}
		for k, vals := range v {
			out[k] = vals
		}
		return out
	}

	for name, res := range map[string]*http.Response{
		"login without a token":     send("/login", creds, csrfCookie),
		"login without the cookie":  send("/login", with(creds, token)),
		"login with a forged token": send("/login", with(creds, "forged"), requestCookie(csrfName, "forged")),
		"logout without a token":    send("/logout", url.Values{}, session, csrfCookie),
		"logout without the cookie": send("/logout", with(nil, token), session),
		"logout with a wrong token": send("/logout", with(nil, token+"x"), session, csrfCookie),
	} {
		if res.StatusCode != http.StatusForbidden {
			t.Errorf("%s: got %d, want 403", name, res.StatusCode)
		}
		if cookie(res, sessionName) != nil {
			t.Errorf("%s: touched the session cookie", name)
		}
	}
	// The forged logouts did not end the session.
	if res := a.get("/findings", false, session); res.StatusCode != http.StatusOK {
		t.Errorf("session ended by a forged request: %d", res.StatusCode)
	}
}

func TestEveryRouteRequiresASessionExceptThePublicOnes(t *testing.T) {
	a := newApp(t, nil)
	public := map[string]bool{
		"GET /healthz": true, "GET /readyz": true, "GET /static/*": true,
		"GET /login": true, "POST /login": true,
		"GET /": true, // the public homepage; TestHomepage checks it shows nothing else
	}
	seen := 0
	err := chi.Walk(a.router, func(method, route string, _ http.Handler, _ ...func(http.Handler) http.Handler) error {
		seen++
		key := method + " " + route
		path := strings.Replace(route, "*", "css/app.css", 1)

		for _, c := range []struct {
			name   string
			cookie *http.Cookie
		}{
			{"no cookie", nil},
			{"made-up cookie", requestCookie(sessionName, "made-up")},
		} {
			req := httptest.NewRequest(method, path, nil)
			if c.cookie != nil {
				req.AddCookie(c.cookie)
			}
			res := a.do(req)
			if public[key] {
				if res.StatusCode == http.StatusUnauthorized {
					t.Errorf("%s (%s): public route asked for a session", key, c.name)
				}
				continue
			}
			if res.StatusCode != http.StatusUnauthorized {
				t.Errorf("%s (%s): got %d, want 401", key, c.name, res.StatusCode)
			}
			if b := body(t, res); strings.Contains(b, "Acme Corp") || strings.Contains(b, "cryptomap_http") {
				t.Errorf("%s (%s): content served without a session", key, c.name)
			}
		}
		// A browser is sent to the login form instead.
		if !public[key] && method == http.MethodGet {
			if res := a.get(path, true); res.StatusCode != http.StatusSeeOther || res.Header.Get("Location") != "/login" {
				t.Errorf("%s: browser got %d to %q", key, res.StatusCode, res.Header.Get("Location"))
			}
		}
		delete(public, key)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Guards the test itself: the walk found the routes, including every public one.
	if seen < 12 || len(public) != 0 {
		t.Errorf("walked %d routes; public routes not found: %v", seen, public)
	}
}

func TestEveryPageRendersInTheShell(t *testing.T) {
	a := newApp(t, nil)
	ck := a.signIn()
	for path, title := range map[string]string{
		"/": "Overview", "/findings": "Findings", "/assets": "Assets",
		"/roadmap": "Roadmap", "/sources": "Sources", "/exports": "Exports",
	} {
		res := a.get(path, true, ck)
		page := body(t, res)
		if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/html") {
			t.Errorf("%s: %d %s", path, res.StatusCode, res.Header.Get("Content-Type"))
		}
		for _, want := range []string{"<h1>" + title + "</h1>", `class="sidebar"`, `class="topbar"`, `class="empty"`, "/static/css/tokens.css"} {
			if !strings.Contains(page, want) {
				t.Errorf("%s lacks %q", path, want)
			}
		}
		// The strict CSP forbids inline styles and scripts.
		for _, banned := range []string{"<script>", "style=", "<style", "onclick"} {
			if strings.Contains(page, banned) {
				t.Errorf("%s contains %q", path, banned)
			}
		}
	}
	// Metrics are behind the session too.
	if res := a.get("/metrics", false, ck); res.StatusCode != http.StatusOK {
		t.Errorf("/metrics signed in: %d", res.StatusCode)
	}
}

func TestIdentityReachesHandlers(t *testing.T) {
	var got auth.Identity
	a := newApp(t, func(o *httpapi.Options) {
		o.App = func(r chi.Router) {
			r.Get("/whoami", func(_ http.ResponseWriter, r *http.Request) { got, _ = auth.FromContext(r.Context()) })
		}
	})
	a.get("/whoami", false, a.signIn())
	if got.UserID != a.user.ID || got.OrgID != a.user.OrgID || got.Email != testEmail {
		t.Errorf("identity in the request context: %+v", got)
	}
}

func TestNoPasswordOrTokenInLogs(t *testing.T) {
	a := newApp(t, nil)
	const typed = "hunter2-typed-into-the-wrong-field"
	a.login(testEmail, typed, "")
	a.login(typed, testPassword, "")
	token, csrfCookie := a.form()
	ck := a.signIn()
	a.get("/", true, ck)
	a.get("/", true, requestCookie(sessionName, "stale-token-value"))
	a.post("/logout", nil, "", ck)

	logs := a.logs.String()
	for name, secret := range map[string]string{
		"password": testPassword, "mistyped password": typed, "session token": ck.Value,
		"stale session token": "stale-token-value", "CSRF token": token, "CSRF cookie": csrfCookie.Value,
		"password hash": "argon2id",
	} {
		if strings.Contains(logs, secret) {
			t.Errorf("%s in the log", name)
		}
	}
	if !strings.Contains(logs, "login failed") {
		t.Error("failed logins are not logged")
	}
}

type failingAuth struct{}

var errAuthDown = errors.New("dial tcp 10.9.8.7:5432: connection refused")

func (failingAuth) Login(context.Context, string, string, string, string) (auth.Session, error) {
	return auth.Session{}, errAuthDown
}

func (failingAuth) Authenticate(_ context.Context, token string) (auth.Identity, error) {
	if token == "good" {
		return auth.Identity{}, nil
	}
	return auth.Identity{}, errAuthDown
}

func (failingAuth) AuthenticateToken(context.Context, string) (auth.Identity, error) {
	return auth.Identity{}, errAuthDown
}
func (failingAuth) Logout(context.Context, string) error { return errAuthDown }

func TestAuthOutageIsA500NotALoginFailure(t *testing.T) {
	a := newApp(t, func(o *httpapi.Options) { o.Auth = failingAuth{} })
	good := requestCookie(sessionName, "good")
	for name, res := range map[string]*http.Response{
		"login":  a.login(testEmail, testPassword, ""),
		"page":   a.get("/", true, requestCookie(sessionName, "any")),
		"logout": a.post("/logout", nil, "", good),
	} {
		b := body(t, res)
		if res.StatusCode != http.StatusInternalServerError {
			t.Errorf("%s: got %d, want 500", name, res.StatusCode)
		}
		if strings.Contains(b, "10.9.8.7") {
			t.Errorf("%s: the cause is in the response", name)
		}
		if c := cookie(res, sessionName); c != nil {
			t.Errorf("%s: touched the session cookie during an outage", name)
		}
	}
	if !strings.Contains(a.logs.String(), "10.9.8.7") {
		t.Error("the cause is not logged")
	}
}

func TestClientIPBehindTrustedProxy(t *testing.T) {
	proxies, err := httpapi.ParseTrustedProxies([]string{"10.0.0.0/8", "192.0.2.10"})
	if err != nil {
		t.Fatal(err)
	}
	a := newApp(t, func(o *httpapi.Options) { o.TrustedProxies = proxies })

	attempt := 0
	fail := func(remote, xff string) int {
		token, ck := a.form()
		// A new email each time, so only the per-IP limit is in play.
		attempt++
		form := url.Values{"email": {"guess" + strconv.Itoa(attempt) + "@example.com"}, "password": {"x"}, httpapi.CSRFField: {token}}
		req := httptest.NewRequest(http.MethodPost, "/login", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.AddCookie(requestCookie(ck.Name, ck.Value))
		req.RemoteAddr = remote
		if xff != "" {
			req.Header.Set("X-Forwarded-For", xff)
		}
		return a.do(req).StatusCode
	}

	// Through the proxy, the limit counts the real client, not the proxy:
	// client A is locked out, client B is not.
	for range loginLimit {
		fail("10.1.1.1:5000", "198.51.100.1")
	}
	if got := fail("10.1.1.1:5000", "198.51.100.1"); got != http.StatusTooManyRequests {
		t.Errorf("client A through the proxy: %d", got)
	}
	if got := fail("10.1.1.1:5000", "198.51.100.2"); got != http.StatusUnauthorized {
		t.Errorf("client B through the proxy: %d", got)
	}
	// A client cannot dodge the limit by prepending addresses: only the entry
	// added by the trusted proxy counts.
	if got := fail("10.1.1.1:5000", "1.2.3.4, 198.51.100.1"); got != http.StatusTooManyRequests {
		t.Errorf("spoofed prefix: %d", got)
	}
	// The single trusted address, in a chain of two proxies.
	if got := fail("192.0.2.10:5000", "198.51.100.1, 10.2.2.2"); got != http.StatusTooManyRequests {
		t.Errorf("two proxies: %d", got)
	}
	// From an untrusted peer the header is ignored: the peer itself is counted.
	for range loginLimit {
		fail("203.0.113.50:5000", "198.51.100.77")
	}
	if got := fail("203.0.113.50:5000", "198.51.100.78"); got != http.StatusTooManyRequests {
		t.Errorf("untrusted peer with a forged header: %d", got)
	}
}

func TestParseTrustedProxies(t *testing.T) {
	got, err := httpapi.ParseTrustedProxies([]string{"10.0.0.0/8", "192.0.2.10", "2001:db8::1", "172.16.5.4/12"})
	want := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"), netip.MustParsePrefix("192.0.2.10/32"),
		netip.MustParsePrefix("2001:db8::1/128"), netip.MustParsePrefix("172.16.0.0/12"),
	}
	if err != nil || len(got) != len(want) {
		t.Fatalf("got %v, %v", got, err)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("item %d: got %v, want %v", i, got[i], want[i])
		}
	}
	if got, err := httpapi.ParseTrustedProxies(nil); err != nil || len(got) != 0 {
		t.Errorf("empty list: %v, %v", got, err)
	}
	for _, bad := range []string{"proxy.internal", "10.0.0.0/33", "999.1.1.1", ""} {
		if _, err := httpapi.ParseTrustedProxies([]string{bad}); err == nil || !strings.Contains(err.Error(), "CRYPTOMAP_HTTP_TRUSTED_PROXIES") {
			t.Errorf("%q: got %v, want an error naming the variable", bad, err)
		}
	}
}
