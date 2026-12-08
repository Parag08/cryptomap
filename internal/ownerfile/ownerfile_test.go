package ownerfile

import (
	"context"
	"crypto/x509"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const path = "/.well-known/cryptomap-verify.txt"

// serve starts a local HTTPS server whose certificate is valid for
// example.com, and returns a Fetcher that reaches it under that name.
func serve(t *testing.T, h http.HandlerFunc, maxBytes int) *Fetcher {
	t.Helper()
	srv := httptest.NewTLSServer(h)
	t.Cleanup(srv.Close)
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	f, err := New(path, 5*time.Second, maxBytes, WithRoots(pool), WithLocalTarget(srv.Listener.Addr().String()))
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestOwnershipFile(t *testing.T) {
	ctx := context.Background()
	var asked string
	f := serve(t, func(w http.ResponseWriter, r *http.Request) {
		asked = r.Host + r.URL.Path
		_, _ = w.Write([]byte("cryptomap-verify=abc\n"))
	}, 64)
	// httptest's certificate names example.com.
	got, err := f.OwnershipFile(ctx, "example.com")
	if err != nil {
		t.Fatal(err)
	}
	// A name the certificate is not for is not read.
	if _, err := f.OwnershipFile(ctx, "other.test"); err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Errorf("wrong certificate: %v", err)
	}
	if got != "cryptomap-verify=abc\n" || asked != "example.com"+path {
		t.Errorf("got %q, asked %q", got, asked)
	}
}

func TestOwnershipFileRefused(t *testing.T) {
	ctx := context.Background()
	for name, c := range map[string]struct {
		handler http.HandlerFunc
		want    string
	}{
		"not found": {http.NotFound, "answered 404"},
		"redirect": {func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, "https://other.example"+path, http.StatusFound)
		}, "answered 302"},
		"too long": {func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(strings.Repeat("x", 65)))
		}, "longer than 64 bytes"},
	} {
		f := serve(t, c.handler, 64)
		_, err := f.OwnershipFile(ctx, "example.com")
		if !errors.Is(err, ErrRefused) || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
}

func TestOwnershipFileHost(t *testing.T) {
	f, err := New(path, time.Second, 64)
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range []string{"", "127.0.0.1", "::1", "example.com:8443", "example.com/x", "user@example.com", "a b"} {
		if _, err := f.OwnershipFile(context.Background(), host); !errors.Is(err, ErrRefused) {
			t.Errorf("host %q: %v", host, err)
		}
	}
	// A name that resolves to this machine is refused when connecting.
	if _, err := f.OwnershipFile(context.Background(), "localhost"); !errors.Is(err, ErrRefused) {
		t.Errorf("localhost: %v", err)
	}
}

func TestPublic(t *testing.T) {
	for addr, ok := range map[string]bool{
		"93.184.216.34:443":        true,
		"[2606:2800:220:1::1]:443": true,
		"127.0.0.1:443":            false,
		"10.0.0.1:443":             false,
		"172.16.5.4:443":           false,
		"192.168.1.1:443":          false,
		"169.254.169.254:443":      false, // cloud metadata
		"100.64.0.1:443":           false,
		"0.0.0.0:443":              false,
		"224.0.0.1:443":            false,
		"[::1]:443":                false,
		"[fe80::1]:443":            false,
		"[fd00::1]:443":            false,
		"[::ffff:10.0.0.1]:443":    false,
		"not an address":           false,
	} {
		if err := public(addr); (err == nil) != ok {
			t.Errorf("public(%s) = %v, want ok %v", addr, err, ok)
		}
	}
}

func TestNewRejects(t *testing.T) {
	for name, f := range map[string]func() (*Fetcher, error){
		"relative path": func() (*Fetcher, error) { return New("x", time.Second, 1) },
		"no timeout":    func() (*Fetcher, error) { return New("/x", 0, 1) },
		"no size":       func() (*Fetcher, error) { return New("/x", time.Second, 0) },
	} {
		if _, err := f(); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
