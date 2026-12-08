package main

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Parag08/cryptomap/internal/service"
)

const testAPIToken = "cmt_test-token-that-is-not-real"

func TestPushEndpoint(t *testing.T) {
	for in, want := range map[string]string{
		"https://cryptomap.example.com":      "https://cryptomap.example.com/api/v1/scans",
		"https://cryptomap.example.com/":     "https://cryptomap.example.com/api/v1/scans",
		"https://example.com:8443/cryptomap": "https://example.com:8443/cryptomap/api/v1/scans",
		" http://localhost:8080 ":            "http://localhost:8080/api/v1/scans",
		"http://127.0.0.1:8080":              "http://127.0.0.1:8080/api/v1/scans",
		"http://[::1]:8080":                  "http://[::1]:8080/api/v1/scans",
	} {
		if got, err := pushEndpoint(in); err != nil || got != want {
			t.Errorf("pushEndpoint(%q) = %q, %v; want %q", in, got, err, want)
		}
	}
	for in, want := range map[string]string{
		"http://cryptomap.example.com":         "must use https",
		"http://192.0.2.10:8080":               "must use https",
		"http://localhost.example.com":         "must use https",
		"ftp://localhost":                      "must use https",
		"cryptomap.example.com":                "not the address of a server",
		"":                                     "not the address of a server",
		"https://user:pw@example.com":          "not the address of a server",
		"https://cryptomap.example.com?x=1":    "not the address of a server",
		"https://cryptomap.example.com/#token": "not the address of a server",
	} {
		if got, err := pushEndpoint(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("pushEndpoint(%q) = %q, %v; want an error containing %q", in, got, err, want)
		}
	}
}

// pushServer is a fake Cryptomap server that records what is pushed to it.
type pushServer struct {
	*httptest.Server
	mu       sync.Mutex
	requests []*http.Request
	bodies   [][]byte
}

func newPushServer(t *testing.T, answer http.HandlerFunc) *pushServer {
	t.Helper()
	s := &pushServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		s.mu.Lock()
		s.requests = append(s.requests, r)
		s.bodies = append(s.bodies, body)
		s.mu.Unlock()
		answer(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func stored(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_, _ = w.Write([]byte(`{"id":"0b6f4d5e-3c0b-4a52-9d3b-6f0f5a3f8a11","status":"succeeded"}`))
}

func TestScanPush(t *testing.T) {
	dir := codeRepo(t)
	srv := newPushServer(t, stored)
	t.Setenv("CRYPTOMAP_SERVER_URL", srv.URL)
	t.Setenv("CRYPTOMAP_API_TOKEN", testAPIToken)
	// --push switches the database off even when its URL is set.
	t.Setenv("CRYPTOMAP_DATABASE_URL", "postgres://nobody@192.0.2.1:5432/none")

	out, err := run(t, "scan", "repo", dir, "--format", "json", "--push")
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if r := parseReport(t, out); len(r.Findings) != 1 {
		t.Errorf("the report is still written: %+v", r)
	}
	if strings.Contains(out, testAPIToken) {
		t.Error("the token is printed")
	}
	if !strings.Contains(out, "scan pushed") || !strings.Contains(out, "0b6f4d5e-3c0b-4a52-9d3b-6f0f5a3f8a11") {
		t.Errorf("the push is not logged:\n%s", out)
	}
	if len(srv.requests) != 1 {
		t.Fatalf("%d requests", len(srv.requests))
	}
	req := srv.requests[0]
	if req.Method != http.MethodPost || req.URL.Path != "/api/v1/scans" ||
		req.Header.Get("Authorization") != "Bearer "+testAPIToken || req.Header.Get("Content-Type") != "application/json" {
		t.Errorf("request: %s %s %v", req.Method, req.URL.Path, req.Header)
	}
	var p service.Push
	dec := json.NewDecoder(strings.NewReader(string(srv.bodies[0])))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&p); err != nil {
		t.Fatalf("the body is not a push: %v", err)
	}
	if p.Kind != "repo" || p.Ref != dir || len(p.Observations) == 0 || p.StartedAt.IsZero() {
		t.Errorf("pushed: kind %q ref %q, %d observations", p.Kind, p.Ref, len(p.Observations))
	}
	// Observations go, not this machine's findings: the server scores them.
	if strings.Contains(string(srv.bodies[0]), "risk_score") || strings.Contains(string(srv.bodies[0]), `"findings"`) {
		t.Error("the push carries findings")
	}
}

func TestScanPushFailures(t *testing.T) {
	dir := codeRepo(t)
	elsewhere := newPushServer(t, stored)
	answer := func(status int, body string) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(status)
			_, _ = w.Write([]byte(body))
		}
	}
	for name, tc := range map[string]struct {
		answer http.HandlerFunc
		want   []string
	}{
		"bad token":    {answer(401, `{"error":{"code":"unauthenticated","message":"sign in"}}`), []string{"401", "sign in", "CRYPTOMAP_API_TOKEN"}},
		"no scope":     {answer(403, `{"error":{"code":"forbidden","message":"needs push"}}`), []string{"403", `"push" scope`}},
		"too large":    {answer(413, `{"error":{"code":"too_large","message":"too large"}}`), []string{"413", "CRYPTOMAP_HTTP_MAX_PUSH_BYTES"}},
		"refused":      {answer(400, `{"error":{"code":"invalid","message":"ref is empty"}}`), []string{"400", "ref is empty"}},
		"not json":     {answer(502, `<html>bad gateway</html>`), []string{"502"}},
		"not a run":    {answer(201, `{}`), []string{"was not a scan run"}},
		"empty answer": {answer(201, ``), []string{"was not a scan run"}},
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, elsewhere.URL+"/api/v1/scans", http.StatusTemporaryRedirect)
		}, []string{"307"}},
	} {
		t.Run(name, func(t *testing.T) {
			srv := newPushServer(t, tc.answer)
			t.Setenv("CRYPTOMAP_SERVER_URL", srv.URL)
			t.Setenv("CRYPTOMAP_API_TOKEN", testAPIToken)
			out, err := run(t, "scan", "repo", dir, "--push")
			if err == nil {
				t.Fatalf("no error:\n%s", out)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Errorf("error %q lacks %q", err, want)
				}
			}
			if strings.Contains(err.Error()+out, testAPIToken) {
				t.Error("the token is printed")
			}
			// The scan ran, so its report is still written.
			if !strings.Contains(out, "Readiness") {
				t.Errorf("no report:\n%s", out)
			}
		})
	}
	if len(elsewhere.requests) != 0 {
		t.Error("the token followed a redirect to another server")
	}

	t.Run("server down", func(t *testing.T) {
		srv := newPushServer(t, stored)
		srv.Close()
		t.Setenv("CRYPTOMAP_SERVER_URL", srv.URL)
		t.Setenv("CRYPTOMAP_API_TOKEN", testAPIToken)
		out, err := run(t, "scan", "repo", dir, "--push")
		if err == nil || !strings.Contains(err.Error(), "--push to") || !strings.Contains(out, "Readiness") {
			t.Errorf("got %v\n%s", err, out)
		}
	})
}

// Each of these is refused before anything is scanned or sent.
func TestScanPushRefusals(t *testing.T) {
	dir := codeRepo(t)
	srv := newPushServer(t, stored)
	for name, tc := range map[string]struct {
		args []string
		env  map[string]string
		want string
	}{
		"no server":   {nil, map[string]string{"CRYPTOMAP_API_TOKEN": testAPIToken}, "CRYPTOMAP_SERVER_URL is required"},
		"no token":    {nil, map[string]string{"CRYPTOMAP_SERVER_URL": srv.URL}, "CRYPTOMAP_API_TOKEN is required"},
		"plain http":  {nil, map[string]string{"CRYPTOMAP_SERVER_URL": "http://cryptomap.example.com", "CRYPTOMAP_API_TOKEN": testAPIToken}, "must use https"},
		"bad timeout": {nil, map[string]string{"CRYPTOMAP_SERVER_URL": srv.URL, "CRYPTOMAP_API_TOKEN": testAPIToken, "CRYPTOMAP_PUSH_TIMEOUT": "soon"}, "CRYPTOMAP_PUSH_TIMEOUT"},
		"with db":     {[]string{"--db"}, map[string]string{"CRYPTOMAP_SERVER_URL": srv.URL, "CRYPTOMAP_API_TOKEN": testAPIToken, "CRYPTOMAP_DATABASE_URL": "postgres://nobody@192.0.2.1:5432/none"}, "--push and --db cannot be used together"},
	} {
		t.Run(name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			out, err := run(t, append([]string{"scan", "repo", dir, "--push"}, tc.args...)...)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("got error %v, want one containing %q", err, tc.want)
			}
			if strings.Contains(out, "Readiness") {
				t.Errorf("a report was written:\n%s", out)
			}
			if strings.Contains(err.Error()+out, testAPIToken) {
				t.Error("the token is printed")
			}
		})
	}
	if len(srv.requests) != 0 {
		t.Errorf("%d requests were sent", len(srv.requests))
	}
	// scan all has no single source to push to.
	if _, err := run(t, "scan", "all", "--config", "scan.yaml", "--push"); err == nil || !strings.Contains(err.Error(), "unknown flag: --push") {
		t.Errorf("scan all --push: %v", err)
	}
	for _, kind := range []string{"domain", "aws", "repo"} {
		if out, err := run(t, "scan", kind, "--help"); err != nil || !strings.Contains(out, "--push") || !strings.Contains(out, "CRYPTOMAP_API_TOKEN") {
			t.Errorf("scan %s --help does not document --push", kind)
		}
	}
}
