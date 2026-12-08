package ctlog_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Parag08/cryptomap/internal/collector/external/ctlog"
	"github.com/Parag08/cryptomap/internal/config"
)

func cfg(url string) config.Scan {
	return config.Scan{
		CTLogURL: url, UserAgent: "cryptomap-test", CTLogTimeout: config.Duration(2 * time.Second),
		CTLogRetries: 2, CTLogBackoff: config.Duration(time.Millisecond), CTLogMaxBytes: 1 << 20,
	}
}

func recorded(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile("../../../../test/golden/ctlog/example.org.json")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCrtShRecordedAnswer(t *testing.T) {
	body := recorded(t)
	var query, agent string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		query, agent = r.URL.RawQuery, r.Header.Get("User-Agent")
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	src, err := ctlog.NewCrtSh(cfg(srv.URL + "/"))
	if err != nil {
		t.Fatal(err)
	}
	got, err := src.Names(context.Background(), "example.org")
	if err != nil {
		t.Fatal(err)
	}
	// The recording also holds *.example.org, name@example.org, example.com
	// and three unrelated hosts that share a certificate.
	want := []string{"example.org", "www.example.org", "www.testdomain.example.org"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("names %v, want %v", got, want)
	}
	if query != "output=json&q=%25.example.org" || agent != "cryptomap-test" {
		t.Errorf("query %q, user agent %q", query, agent)
	}
}

func TestCrtShFailures(t *testing.T) {
	tests := []struct {
		name     string
		handler  func(n int32, w http.ResponseWriter)
		requests int32
		want     string // "" for success
	}{
		{"502 twice then an answer", func(n int32, w http.ResponseWriter) {
			if n < 3 {
				w.WriteHeader(http.StatusBadGateway)
				return
			}
			_, _ = w.Write([]byte(`[{"common_name":"a.example.org","name_value":"A.Example.org.\nb.example.org"}]`))
		}, 3, ""},
		{"503 until retries run out", func(_ int32, w http.ResponseWriter) { w.WriteHeader(http.StatusServiceUnavailable) }, 3, "503"},
		{"429 is retried", func(_ int32, w http.ResponseWriter) { w.WriteHeader(http.StatusTooManyRequests) }, 3, "429"},
		{"404 is not retried", func(_ int32, w http.ResponseWriter) { w.WriteHeader(http.StatusNotFound) }, 1, "404"},
		{"not JSON", func(_ int32, w http.ResponseWriter) { _, _ = w.Write([]byte("<html>busy</html>")) }, 1, "not the expected JSON"},
		{"too large", func(_ int32, w http.ResponseWriter) { _, _ = w.Write([]byte(strings.Repeat(" ", 1<<20+1))) }, 1, "CRYPTOMAP_CTLOG_MAX_BYTES"},
		{"no certificates", func(_ int32, w http.ResponseWriter) { _, _ = w.Write([]byte("[]")) }, 1, ""},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			var n atomic.Int32
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { tc.handler(n.Add(1), w) }))
			defer srv.Close()
			src, err := ctlog.NewCrtSh(cfg(srv.URL))
			if err != nil {
				t.Fatal(err)
			}
			names, err := src.Names(context.Background(), "example.org")
			if tc.want == "" && err != nil || tc.want != "" && (err == nil || !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("error %v, want %q", err, tc.want)
			}
			if n.Load() != tc.requests {
				t.Errorf("%d requests, want %d", n.Load(), tc.requests)
			}
			if tc.name == "502 twice then an answer" && !reflect.DeepEqual(names, []string{"a.example.org", "b.example.org"}) {
				t.Errorf("names %v", names)
			}
		})
	}
}

func TestCrtShUnreachableAndSlow(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	url := srv.URL
	srv.Close() // nothing listens there now
	src, err := ctlog.NewCrtSh(cfg(url))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Names(context.Background(), "example.org"); err == nil || strings.Contains(err.Error(), "http://") {
		t.Errorf("got %v, want a connection error without the URL", err)
	}

	release := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { <-release }))
	defer slow.Close()
	defer close(release)
	c := cfg(slow.URL)
	c.CTLogTimeout, c.CTLogRetries = config.Duration(20*time.Millisecond), 1
	src, err = ctlog.NewCrtSh(c)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := src.Names(context.Background(), "example.org"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v, want the per-attempt timeout", err)
	}

	// A cancelled scan stops at once, also in the middle of a backoff.
	c.CTLogBackoff = config.Duration(time.Hour)
	src, err = ctlog.NewCrtSh(c)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancel()
	if _, err := src.Names(ctx, "example.org"); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("got %v, want the context's error", err)
	}
}

func TestNewCrtShRejectsBadConfig(t *testing.T) {
	for name, change := range map[string]func(*config.Scan){
		"not a URL":      func(c *config.Scan) { c.CTLogURL = "crt.sh" },
		"file URL":       func(c *config.Scan) { c.CTLogURL = "file:///etc/passwd" },
		"with a secret":  func(c *config.Scan) { c.CTLogURL = "ftp://user:hunter2@ct.example/" },
		"no timeout":     func(c *config.Scan) { c.CTLogTimeout = 0 },
		"negative retry": func(c *config.Scan) { c.CTLogRetries = -1 },
		"no backoff":     func(c *config.Scan) { c.CTLogBackoff = 0 },
		"no size limit":  func(c *config.Scan) { c.CTLogMaxBytes = 0 },
	} {
		c := cfg("https://crt.sh/")
		change(&c)
		if _, err := ctlog.NewCrtSh(c); err == nil || !strings.Contains(err.Error(), "CRYPTOMAP_CTLOG_") || strings.Contains(err.Error(), "hunter2") {
			t.Errorf("%s: got %v, want an error naming the variable and not its value", name, err)
		}
	}
}

func TestClean(t *testing.T) {
	got := ctlog.Clean("Example.com.", []string{
		"*.example.com", "example.com", "WWW.Example.com", "www.example.com.", " api.example.com ", "*.dev.example.com",
		"notexample.com", "example.com.evil.test", "example.org", "admin@example.com", "two words.example.com",
		"-bad.example.com", "a..example.com", "", "_dmarc.example.com", strings.Repeat("a", 64) + ".example.com",
	})
	want := []string{"_dmarc.example.com", "api.example.com", "dev.example.com", "example.com", "www.example.com"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v\nwant %v", got, want)
	}
	if got := ctlog.Clean("example.com", nil); len(got) != 0 {
		t.Errorf("no names: got %v", got)
	}
}
