//go:build integration

package tlsprobe

import (
	"cmp"
	"net"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/Parag08/cryptomap/internal/collector"
)

// These tests scan the nginx fixtures of test/fixtures (start them with
// `make fixtures-up`). The expectations are the tables in
// test/fixtures/README.md.

func fixture(t *testing.T, portVar, defaultPort string) collector.Target {
	t.Helper()
	addr := net.JoinHostPort("127.0.0.1", cmp.Or(os.Getenv(portVar), defaultPort))
	conn, err := net.DialTimeout("tcp", addr, 2*time.Second) //nolint:gosec // loopback fixture
	if err != nil {
		t.Fatalf("fixture at %s is not running; start it with `make fixtures-up`: %v", addr, err)
	}
	_ = conn.Close()
	return collector.Target{
		Kind: collector.TargetHostList, Ref: "fixtures", OwnershipProven: true,
		Params: map[string]string{collector.ParamHosts: addr},
	}
}

func TestFixturePQ(t *testing.T) {
	r := collect(t, prober(t), fixture(t, "FIXTURE_NGINX_PQ_PORT", "18443"))
	h := r.handshake(t)
	if h.DefaultNegotiation == nil || h.DefaultNegotiation.Group != "X25519MLKEM768" || h.DefaultNegotiation.Version != "TLS1.3" {
		t.Errorf("default negotiation %+v, want X25519MLKEM768 over TLS1.3", h.DefaultNegotiation)
	}
	if want := []string{"X25519MLKEM768", "X25519"}; !slices.Equal(h.GroupsSupported, want) {
		t.Errorf("groups %v, want %v", h.GroupsSupported, want)
	}
	if want := []string{"TLS1.2", "TLS1.3"}; !slices.Equal(h.VersionsSupported, want) {
		t.Errorf("versions %v, want %v", h.VersionsSupported, want)
	}
	if h.ALPN != "h2" {
		t.Errorf("alpn %q, want h2", h.ALPN)
	}
	if !strings.Contains(h.ChainError, "unknown authority") {
		t.Errorf("chain error %q, want the fixture CA to be untrusted", h.ChainError)
	}
	certs := r.certificates(t)
	if len(certs) != 2 {
		t.Fatalf("%d certificates, want leaf and fixture CA", len(certs))
	}
	if c := certs[0]; c.Position != "leaf" || c.PubkeyAlg != "ECDSA" || c.Curve != "P-256" || c.SigAlg != "ECDSA-SHA256" ||
		!slices.Contains(c.SANs, "pq.fixture.test") || !slices.Contains(c.SANs, "127.0.0.1") {
		t.Errorf("leaf: %+v", c)
	}
	if c := certs[1]; c.Position != "root" || c.Curve != "P-384" || c.SigAlg != "ECDSA-SHA384" || !strings.Contains(c.Subject, "Cryptomap fixture CA") {
		t.Errorf("CA: %+v", c)
	}
	if len(r.errors) != 0 {
		t.Errorf("scan errors: %+v", r.errors)
	}
}

func TestFixtureClassic(t *testing.T) {
	r := collect(t, prober(t), fixture(t, "FIXTURE_NGINX_CLASSIC_PORT", "18444"))
	h := r.handshake(t)
	if h.DefaultNegotiation == nil || h.DefaultNegotiation.Group != "X25519" {
		t.Errorf("default negotiation %+v, want X25519", h.DefaultNegotiation)
	}
	// No hybrid group, although the probe offered all three.
	if want := []string{"X25519", "P-256"}; !slices.Equal(h.GroupsSupported, want) {
		t.Errorf("groups %v, want %v", h.GroupsSupported, want)
	}
	if want := []string{"TLS1.2", "TLS1.3"}; !slices.Equal(h.VersionsSupported, want) {
		t.Errorf("versions %v, want %v", h.VersionsSupported, want)
	}
	certs := r.certificates(t)
	if len(certs) != 2 || certs[0].PubkeyAlg != "RSA" || certs[0].PubkeyBits != 2048 || certs[0].SigAlg != "ECDSA-SHA256" {
		t.Errorf("certificates: %+v", certs)
	}
}

func TestFixtureLegacy(t *testing.T) {
	r := collect(t, prober(t), fixture(t, "FIXTURE_NGINX_LEGACY_PORT", "18445"))
	h := r.handshake(t)
	if want := []string{"TLS1.0", "TLS1.1", "TLS1.2"}; !slices.Equal(h.VersionsSupported, want) {
		t.Errorf("versions %v, want %v (TLS 1.0 detected, TLS 1.3 refused)", h.VersionsSupported, want)
	}
	if h.DefaultNegotiation == nil || h.DefaultNegotiation.Version != "TLS1.2" || h.DefaultNegotiation.Group != "X25519" {
		t.Errorf("default negotiation %+v, want TLS1.2 with X25519", h.DefaultNegotiation)
	}
	if want := []string{"X25519", "P-256"}; !slices.Equal(h.GroupsSupported, want) {
		t.Errorf("groups %v, want %v", h.GroupsSupported, want)
	}
	certs := r.certificates(t)
	if len(certs) != 1 {
		t.Fatalf("%d certificates, want one self-signed", len(certs))
	}
	c := certs[0]
	if c.Position != "leaf" || c.PubkeyAlg != "RSA" || c.PubkeyBits != 1024 || c.SigAlg != "SHA1-RSA" || c.Subject != c.Issuer {
		t.Errorf("certificate: %+v", c)
	}
	if left := time.Until(c.NotAfter); left <= 0 || left > 5*24*time.Hour {
		t.Errorf("expires in %s, want within 5 days", left)
	}
	if h.ChainError == "" {
		t.Error("the self-signed SHA-1 certificate verified")
	}
}
