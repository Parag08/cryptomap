package httpapi_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/go-chi/chi/v5"

	"github.com/Parag08/cryptomap/internal/auth"
	"github.com/Parag08/cryptomap/internal/httpapi"
	"github.com/Parag08/cryptomap/internal/service"
)

type ready struct{ err error }

func (r ready) Ready(context.Context) error { return r.err }

// signedIn is a fake auth service that accepts one fixed session token, so the
// server tests can reach routes behind the session check. The real service is
// exercised in auth_test.go.
type signedIn struct{}

const fakeSession = "fake-session-token"

func (signedIn) Login(context.Context, string, string, string, string) (auth.Session, error) {
	return auth.Session{}, service.ErrInvalidCredentials
}

func (signedIn) Authenticate(_ context.Context, token string) (auth.Identity, error) {
	if token != fakeSession {
		return auth.Identity{}, service.ErrNoSession
	}
	return auth.Identity{OrgName: "Acme Corp", Email: "alice@example.com", Role: auth.RoleAdmin}, nil
}

func (signedIn) AuthenticateToken(context.Context, string) (auth.Identity, error) {
	return auth.Identity{}, service.ErrNoSession
}

func (signedIn) Logout(context.Context, string) error { return nil }

type harness struct {
	handler http.Handler
	logs    *bytes.Buffer
	anon    bool // send no session cookie
}

func newHarness(t *testing.T, mod func(*httpapi.Options)) harness {
	t.Helper()
	logs := &bytes.Buffer{}
	o := httpapi.Options{
		Logger: slog.New(slog.NewJSONHandler(logs, nil)),
		Ready:  ready{},
		Auth:   signedIn{},
		Static: fstest.MapFS{
			"css/app.css": {Data: []byte(strings.Repeat("body{margin:0}\n", 200))},
		},
		SecretKey:      bytes.Repeat([]byte{7}, 32),
		RequestTimeout: time.Second,
		MaxBodyBytes:   1024,
		App: func(r chi.Router) {
			r.Get("/form", func(w http.ResponseWriter, r *http.Request) {
				_, _ = io.WriteString(w, httpapi.CSRFToken(r.Context()))
			})
			r.Post("/form", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "saved") })
			r.Get("/panic", func(http.ResponseWriter, *http.Request) { panic("boom") })
			r.Get("/slow", func(_ http.ResponseWriter, r *http.Request) {
				<-r.Context().Done()
			})
		},
	}
	if mod != nil {
		mod(&o)
	}
	return harness{handler: httpapi.New(o), logs: logs}
}

func (h harness) do(req *http.Request) *http.Response {
	if !h.anon {
		req.AddCookie(requestCookie("__Host-cryptomap_session", fakeSession))
	}
	rec := httptest.NewRecorder()
	h.handler.ServeHTTP(rec, req)
	return rec.Result()
}

func (h harness) get(path string) *http.Response {
	return h.do(httptest.NewRequest(http.MethodGet, path, nil))
}

func body(t *testing.T, res *http.Response) string {
	t.Helper()
	b, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestSecurityHeadersOnEveryResponse(t *testing.T) {
	h := newHarness(t, nil)
	want := map[string]string{
		"X-Content-Type-Options":       "nosniff",
		"X-Frame-Options":              "DENY",
		"Referrer-Policy":              "same-origin",
		"Cross-Origin-Opener-Policy":   "same-origin",
		"Cross-Origin-Resource-Policy": "same-origin",
		"Strict-Transport-Security":    "max-age=31536000; includeSubDomains",
	}
	// Success, static, error and panic responses all carry the headers.
	for _, path := range []string{"/healthz", "/readyz", "/metrics", "/static/css/app.css", "/form", "/missing", "/panic"} {
		res := h.get(path)
		for name, value := range want {
			if got := res.Header.Get(name); got != value {
				t.Errorf("%s: %s = %q, want %q", path, name, got, value)
			}
		}
		csp := res.Header.Get("Content-Security-Policy")
		for _, directive := range []string{
			"default-src 'self'", "script-src 'self'", "style-src 'self'", "object-src 'none'",
			"base-uri 'none'", "frame-ancestors 'none'", "form-action 'self'",
		} {
			if !strings.Contains(csp, directive) {
				t.Errorf("%s: CSP lacks %q: %s", path, directive, csp)
			}
		}
		for _, banned := range []string{"unsafe-inline", "unsafe-eval", "*", "http:", "https:"} {
			if strings.Contains(csp, banned) {
				t.Errorf("%s: CSP must not contain %q: %s", path, banned, csp)
			}
		}
		if res.Header.Get("Permissions-Policy") == "" {
			t.Errorf("%s: no Permissions-Policy", path)
		}
	}
}

func TestHealthz(t *testing.T) {
	// Liveness must not depend on the database.
	h := newHarness(t, func(o *httpapi.Options) { o.Ready = ready{err: errors.New("db down")} })
	res := h.get("/healthz")
	if res.StatusCode != http.StatusOK || strings.TrimSpace(body(t, res)) != `{"status":"ok"}` {
		t.Errorf("got %d", res.StatusCode)
	}
}

func TestReadyz(t *testing.T) {
	if res := newHarness(t, nil).get("/readyz"); res.StatusCode != http.StatusOK {
		t.Errorf("ready: got %d", res.StatusCode)
	}

	h := newHarness(t, func(o *httpapi.Options) {
		o.Ready = ready{err: errors.New("dial tcp 10.1.2.3:5432: connection refused")}
	})
	res := h.get("/readyz")
	got := body(t, res)
	if res.StatusCode != http.StatusServiceUnavailable || strings.TrimSpace(got) != `{"status":"unavailable"}` {
		t.Errorf("not ready: got %d %s", res.StatusCode, got)
	}
	if strings.Contains(got, "10.1.2.3") {
		t.Error("the failure cause must not be in the response")
	}
	if !strings.Contains(h.logs.String(), "10.1.2.3") {
		t.Error("the failure cause must be logged")
	}
}

func TestRequestIDIsFreshAndLogged(t *testing.T) {
	h := newHarness(t, nil)
	req := httptest.NewRequest(http.MethodGet, "/healthz?token=s3cr3t-query", nil)
	req.Header.Set("X-Request-ID", "forged")
	req.Header.Set("Authorization", "Bearer s3cr3t-header")
	req.Header.Set("Cookie", "session=s3cr3t-cookie")
	first := h.do(req).Header.Get("X-Request-ID")
	second := h.get("/healthz").Header.Get("X-Request-ID")
	if len(first) != 32 || first == "forged" || first == second {
		t.Fatalf("request IDs: %q, %q", first, second)
	}

	var line struct {
		Msg, Method, Path, Route string
		RequestID                string `json:"request_id"`
		Status                   int
	}
	firstLine, _, _ := strings.Cut(h.logs.String(), "\n")
	if err := json.Unmarshal([]byte(firstLine), &line); err != nil {
		t.Fatalf("log line is not JSON: %v: %s", err, firstLine)
	}
	if line.Msg != "request" || line.Method != "GET" || line.Path != "/healthz" || line.Route != "/healthz" ||
		line.Status != 200 || line.RequestID != first {
		t.Errorf("log line: %+v", line)
	}
	if strings.Contains(h.logs.String(), "s3cr3t") {
		t.Errorf("query string, cookie or header leaked into the log: %s", h.logs)
	}
}

func TestPanicBecomes500(t *testing.T) {
	h := newHarness(t, nil)
	res := h.get("/panic")
	if res.StatusCode != http.StatusInternalServerError {
		t.Fatalf("got %d", res.StatusCode)
	}
	if got := body(t, res); strings.Contains(got, "boom") || strings.Contains(got, "goroutine") {
		t.Errorf("panic detail in the response: %s", got)
	}
	logs := h.logs.String()
	if !strings.Contains(logs, "boom") || !strings.Contains(logs, "stack") {
		t.Errorf("panic not logged with its stack: %s", logs)
	}
	if !strings.Contains(logs, `"status":500`) {
		t.Errorf("request line does not record the 500: %s", logs)
	}
	if h.get("/healthz").StatusCode != http.StatusOK {
		t.Error("server did not survive the panic")
	}
}

func TestRequestTimeout(t *testing.T) {
	h := newHarness(t, func(o *httpapi.Options) { o.RequestTimeout = 20 * time.Millisecond })
	if res := h.get("/slow"); res.StatusCode != http.StatusGatewayTimeout {
		t.Errorf("got %d, want 504", res.StatusCode)
	}
}

func TestStatic(t *testing.T) {
	h := newHarness(t, nil)
	req := httptest.NewRequest(http.MethodGet, "/static/css/app.css", nil)
	req.Header.Set("Accept-Encoding", "gzip")
	res := h.do(req)
	if res.StatusCode != http.StatusOK || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/css") {
		t.Errorf("got %d %s", res.StatusCode, res.Header.Get("Content-Type"))
	}
	if res.Header.Get("Content-Encoding") != "gzip" {
		t.Error("response not gzipped")
	}
	for _, path := range []string{"/static/", "/static/css/", "/static/nope.css", "/static/../server.go", "/static/%2e%2e/%2e%2e/go.mod"} {
		if got := h.get(path).StatusCode; got != http.StatusNotFound && got != http.StatusMovedPermanently {
			t.Errorf("%s: got %d", path, got)
		} else if got == http.StatusMovedPermanently && path != "/static/../server.go" {
			t.Errorf("%s: unexpected redirect", path)
		}
	}
	if got := h.do(httptest.NewRequest(http.MethodPost, "/static/css/app.css", nil)).StatusCode; got != http.StatusMethodNotAllowed {
		t.Errorf("POST to static: got %d", got)
	}
}

func TestMetrics(t *testing.T) {
	h := newHarness(t, nil)
	h.get("/healthz")
	h.get("/static/css/app.css?x=secret-query")
	h.get("/random/secret-path")
	h.do(httptest.NewRequest("BREW", "/healthz", nil))
	got := body(t, h.get("/metrics"))
	for _, want := range []string{
		`cryptomap_http_requests_total{method="GET",route="/healthz",status="200"} 1`,
		`cryptomap_http_requests_total{method="GET",route="/static/*",status="200"} 1`,
		`cryptomap_http_requests_total{method="GET",route="unmatched",status="404"} 1`,
		`cryptomap_http_requests_total{method="other",`,
		`cryptomap_http_request_duration_seconds_count{method="GET",route="/healthz"} 1`,
		"go_goroutines",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("metrics lack %s", want)
		}
	}
	// Labels are bounded: raw paths, queries and odd methods never become label values.
	for _, banned := range []string{"secret-path", "secret-query", "BREW"} {
		if strings.Contains(got, banned) {
			t.Errorf("metrics contain %q", banned)
		}
	}
}

// csrfSession fetches the form and returns the token and its cookie.
func csrfSession(t *testing.T, h harness) (string, *http.Cookie) {
	t.Helper()
	res := h.get("/form")
	token := body(t, res)
	cookies := res.Cookies()
	if len(cookies) != 1 || token == "" || cookies[0].Value != token {
		t.Fatalf("no CSRF cookie matching the token: %v %q", cookies, token)
	}
	return token, cookies[0]
}

// requestCookie is a cookie as a browser sends it: name and value only.
func requestCookie(name, value string) *http.Cookie {
	return &http.Cookie{Name: name, Value: value} //nolint:gosec // request cookie; attributes apply to Set-Cookie only
}

func post(token string, cookie *http.Cookie, viaHeader bool) *http.Request {
	form := url.Values{}
	if token != "" && !viaHeader {
		form.Set(httpapi.CSRFField, token)
	}
	req := httptest.NewRequest(http.MethodPost, "/form", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if viaHeader {
		req.Header.Set(httpapi.CSRFHeader, token)
	}
	if cookie != nil {
		req.AddCookie(cookie)
	}
	return req
}

func TestCSRFCookieAttributes(t *testing.T) {
	h := newHarness(t, nil)
	_, c := csrfSession(t, h)
	if !strings.HasPrefix(c.Name, "__Host-") || !c.Secure || !c.HttpOnly || c.SameSite != http.SameSiteLaxMode || c.Path != "/" || c.Domain != "" {
		t.Errorf("cookie attributes: %+v", c)
	}
	// A valid cookie is reused, not reissued.
	req := httptest.NewRequest(http.MethodGet, "/form", nil)
	req.AddCookie(c)
	res := h.do(req)
	if len(res.Cookies()) != 0 || body(t, res) != c.Value {
		t.Error("valid token was replaced")
	}
	// Routes outside the app group set no cookie.
	if len(h.get("/healthz").Cookies()) != 0 {
		t.Error("/healthz set a cookie")
	}
}

func TestCSRF(t *testing.T) {
	h := newHarness(t, nil)
	token, cookie := csrfSession(t, h)
	otherToken, otherCookie := csrfSession(t, h)
	// Signed with a different server key: well-formed but not ours.
	_, foreign := csrfSession(t, newHarness(t, func(o *httpapi.Options) { o.SecretKey = bytes.Repeat([]byte{9}, 32) }))
	unsigned := requestCookie(cookie.Name, "attacker-chosen")

	tests := []struct {
		name string
		req  *http.Request
		want int
	}{
		{"form field", post(token, cookie, false), http.StatusOK},
		{"header", post(token, cookie, true), http.StatusOK},
		{"no token", post("", cookie, false), http.StatusForbidden},
		{"no cookie", post(token, nil, false), http.StatusForbidden},
		{"neither", post("", nil, false), http.StatusForbidden},
		{"wrong token", post(otherToken, cookie, false), http.StatusForbidden},
		{"token of another cookie", post(token, otherCookie, false), http.StatusForbidden},
		{"planted unsigned cookie with matching field", post(unsigned.Value, unsigned, false), http.StatusForbidden},
		{"cookie signed by another key", post(foreign.Value, foreign, false), http.StatusForbidden},
		{"tampered", post(token+"x", requestCookie(cookie.Name, token+"x"), false), http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			res := h.do(tt.req)
			if res.StatusCode != tt.want {
				t.Fatalf("got %d, want %d", res.StatusCode, tt.want)
			}
			if got := body(t, res); (tt.want == http.StatusOK) != (got == "saved") {
				t.Errorf("handler ran = %v", got == "saved")
			}
		})
	}
	if strings.Contains(h.logs.String(), token) {
		t.Error("CSRF token in the log")
	}
}

func TestBodyLimit(t *testing.T) {
	h := newHarness(t, nil)
	token, cookie := csrfSession(t, h)
	form := url.Values{"pad": {strings.Repeat("a", 4096)}, httpapi.CSRFField: {token}}
	req := httptest.NewRequest(http.MethodPost, "/form", strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.AddCookie(cookie)
	if got := h.do(req).StatusCode; got == http.StatusOK {
		t.Errorf("oversized body accepted: %d", got)
	}
}

func TestUnknownRoutesAndMethods(t *testing.T) {
	h := newHarness(t, nil)
	for _, path := range []string{"/healthz", "/readyz", "/static/css/app.css"} {
		// net/http drops the body of a HEAD response itself.
		if got := h.do(httptest.NewRequest(http.MethodHead, path, nil)).StatusCode; got != http.StatusOK {
			t.Errorf("HEAD %s: %d", path, got)
		}
	}
	if got := h.get("/nope").StatusCode; got != http.StatusNotFound {
		t.Errorf("unknown route: %d", got)
	}
	for _, path := range []string{"/healthz", "/readyz", "/metrics"} {
		res := h.do(httptest.NewRequest(http.MethodPost, path, nil))
		if res.StatusCode != http.StatusMethodNotAllowed {
			t.Errorf("POST %s: %d", path, res.StatusCode)
		}
		if allow := strings.Join(res.Header.Values("Allow"), ","); !strings.Contains(allow, http.MethodGet) {
			t.Errorf("POST %s: Allow = %q, want it to list GET", path, allow)
		}
	}
}
