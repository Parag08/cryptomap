package tlsprobe

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math/big"
	"net"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

var defaultGroups = []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519", "P-256", "P-384"}

func deps(t *testing.T, groups ...string) collector.Deps {
	t.Helper()
	reg, err := classify.Load(data.FS(""), nil)
	if err != nil {
		t.Fatal(err)
	}
	if groups == nil {
		groups = defaultGroups
	}
	return collector.Deps{
		Algorithms: reg,
		Scan:       config.Scan{Timeout: 5 * time.Second, Concurrency: 4, RatePerHost: 1000, TLSProbeGroups: groups},
	}
}

func prober(t *testing.T, groups ...string) *Prober {
	t.Helper()
	p, err := New(deps(t, groups...))
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// pki is a throwaway CA; keys live only in the test process.
type pki struct {
	t      *testing.T
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	serial int64
}

func newPKI(t *testing.T) *pki {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &pki{t: t, caCert: cert, caKey: key, serial: 1}
}

func (p *pki) roots() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AddCert(p.caCert)
	return pool
}

// leaf issues a server certificate for localhost and 127.0.0.1 (or names) and
// returns it with the CA appended, as a server would present it.
func (p *pki) leaf(key any, notAfter time.Time, names ...string) tls.Certificate {
	p.t.Helper()
	p.serial++
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(p.serial), Subject: pkix.Name{CommonName: "localhost"},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames: names,
	}
	if names == nil {
		tmpl.DNSNames, tmpl.IPAddresses = []string{"localhost"}, []net.IP{net.ParseIP("127.0.0.1")}
	}
	var pub any
	switch k := key.(type) {
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, pub, p.caKey)
	if err != nil {
		p.t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der, p.caCert.Raw}, PrivateKey: key}
}

func ecKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

type server struct {
	port        int
	connections atomic.Int64
}

func (s *server) target(host string) collector.Target {
	return collector.Target{
		Kind: collector.TargetHostList, Ref: "test", OwnershipProven: true,
		Params: map[string]string{collector.ParamHosts: net.JoinHostPort(host, strconv.Itoa(s.port))},
	}
}

// serve runs handle for every connection to a loopback listener.
func serve(t *testing.T, handle func(net.Conn)) *server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	s := &server{port: ln.Addr().(*net.TCPAddr).Port}
	var wg sync.WaitGroup
	t.Cleanup(func() {
		_ = ln.Close()
		wg.Wait()
	})
	wg.Go(func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			s.connections.Add(1)
			wg.Go(func() {
				defer func() { _ = conn.Close() }()
				handle(conn)
			})
		}
	})
	return s
}

func serveTLS(t *testing.T, cfg *tls.Config) *server {
	t.Helper()
	return serve(t, func(c net.Conn) {
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_ = tls.Server(c, cfg).Handshake()
	})
}

type recorder struct {
	observations []model.Observation
	errors       []model.ScanError
	busy         atomic.Bool
	overlapped   bool
}

func (r *recorder) enter() func() {
	if !r.busy.CompareAndSwap(false, true) {
		r.overlapped = true
	}
	return func() { r.busy.Store(false) }
}

func (r *recorder) Observation(o model.Observation) {
	defer r.enter()()
	r.observations = append(r.observations, o)
}

func (r *recorder) Error(e model.ScanError) {
	defer r.enter()()
	r.errors = append(r.errors, e)
}

func (r *recorder) handshake(t *testing.T) payload.TLSHandshake {
	t.Helper()
	var found []payload.TLSHandshake
	for _, o := range r.observations {
		if o.Kind != model.ObsTLSHandshake {
			continue
		}
		if o.Source != Name || o.PayloadVersion != payload.TLSHandshakeVersion || o.ObservedAt.IsZero() {
			t.Errorf("observation envelope: %+v", o)
		}
		var h payload.TLSHandshake
		if err := json.Unmarshal(o.Payload, &h); err != nil {
			t.Fatal(err)
		}
		found = append(found, h)
	}
	if len(found) != 1 {
		t.Fatalf("%d TLSHandshake observations, want 1; errors: %+v", len(found), r.errors)
	}
	return found[0]
}

func (r *recorder) certificates(t *testing.T) []payload.Certificate {
	t.Helper()
	var out []payload.Certificate
	for _, o := range r.observations {
		if o.Kind != model.ObsCertificate {
			continue
		}
		var c payload.Certificate
		if err := json.Unmarshal(o.Payload, &c); err != nil {
			t.Fatal(err)
		}
		out = append(out, c)
	}
	return out
}

func collect(t *testing.T, p *Prober, target collector.Target) *recorder {
	t.Helper()
	var r recorder
	if err := p.Collect(context.Background(), target, &r); err != nil {
		t.Fatal(err)
	}
	if r.overlapped {
		t.Error("the emitter was called from two goroutines at once")
	}
	return &r
}

func TestProbeModernServer(t *testing.T) {
	ca := newPKI(t)
	// A Go server with its defaults: every group crypto/tls has, TLS 1.2 and 1.3.
	srv := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{ca.leaf(ecKey(t), time.Now().Add(time.Hour))}, NextProtos: []string{"h2"}})
	p := prober(t)
	p.roots = ca.roots()
	r := collect(t, p, srv.target("localhost"))

	h := r.handshake(t)
	if h.Host != "localhost" || h.Port != srv.port || h.SNI != "localhost" || net.ParseIP(h.IP) == nil || !net.ParseIP(h.IP).IsLoopback() {
		t.Errorf("endpoint: %+v", h)
	}
	want := payload.Negotiation{Version: "TLS1.3", Cipher: "TLS_AES_128_GCM_SHA256", Group: "X25519MLKEM768"}
	if h.DefaultNegotiation == nil || *h.DefaultNegotiation != want {
		t.Errorf("default negotiation %+v, want %+v", h.DefaultNegotiation, want)
	}
	if !slices.Equal(h.GroupsSupported, defaultGroups) {
		t.Errorf("groups %v, want %v", h.GroupsSupported, defaultGroups)
	}
	if want := []string{"TLS1.2", "TLS1.3"}; !slices.Equal(h.VersionsSupported, want) {
		t.Errorf("versions %v, want %v", h.VersionsSupported, want)
	}
	if h.ALPN != "h2" || h.ChainError != "" || h.Error != "" {
		t.Errorf("alpn %q, chain error %q, error %q", h.ALPN, h.ChainError, h.Error)
	}
	if len(r.errors) != 0 {
		t.Errorf("scan errors: %+v", r.errors)
	}
	// 1 default + 6 groups + 4 versions (ARCHITECTURE §6.1 step 4).
	if n := srv.connections.Load(); n != 11 {
		t.Errorf("%d handshakes, want 11", n)
	}
	for _, o := range r.observations {
		if o.Subject != (model.SubjectRef{Host: "localhost", Port: srv.port}) {
			t.Errorf("subject %+v", o.Subject)
		}
	}
}

func TestProbeClassicalServer(t *testing.T) {
	ca := newPKI(t)
	srv := serveTLS(t, &tls.Config{
		Certificates:     []tls.Certificate{ca.leaf(ecKey(t), time.Now().Add(time.Hour))},
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	})
	h := collect(t, prober(t), srv.target("localhost")).handshake(t)
	if h.DefaultNegotiation == nil || h.DefaultNegotiation.Group != "X25519" {
		t.Errorf("default negotiation %+v, want group X25519", h.DefaultNegotiation)
	}
	if want := []string{"X25519", "P-256"}; !slices.Equal(h.GroupsSupported, want) {
		t.Errorf("groups %v, want %v", h.GroupsSupported, want)
	}
	if h.ALPN != "" {
		t.Errorf("alpn %q from a server that offers none", h.ALPN)
	}
}

// A negotiated group that is not in the probe list is reported by codepoint.
func TestNegotiatedGroupOutsideProbeList(t *testing.T) {
	ca := newPKI(t)
	srv := serveTLS(t, &tls.Config{
		Certificates:     []tls.Certificate{ca.leaf(ecKey(t), time.Now().Add(time.Hour))},
		CurvePreferences: []tls.CurveID{tls.CurveP521},
	})
	h := collect(t, prober(t, "X25519"), srv.target("localhost")).handshake(t)
	if h.DefaultNegotiation == nil || h.DefaultNegotiation.Group != "0x0019" {
		t.Errorf("default negotiation %+v, want group 0x0019", h.DefaultNegotiation)
	}
	if len(h.GroupsSupported) != 0 || h.GroupsSupported == nil {
		t.Errorf("groups %#v, want an empty list", h.GroupsSupported)
	}
}

func TestProbeLegacyServer(t *testing.T) {
	ca := newPKI(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	for name, tc := range map[string]struct {
		min, max uint16
		versions []string
		groups   []string
		noDeflt  bool
	}{
		"TLS 1.0 to 1.2": {tls.VersionTLS10, tls.VersionTLS12, []string{"TLS1.0", "TLS1.1", "TLS1.2"}, []string{"X25519", "P-256", "P-384"}, false},
		"TLS 1.2 only":   {tls.VersionTLS12, tls.VersionTLS12, []string{"TLS1.2"}, []string{"X25519", "P-256", "P-384"}, false},
		// The default handshake (TLS 1.2+) is refused, the rest still reported.
		"TLS 1.0 only": {tls.VersionTLS10, tls.VersionTLS10, []string{"TLS1.0"}, []string{}, true},
	} {
		t.Run(name, func(t *testing.T) {
			srv := serveTLS(t, &tls.Config{
				Certificates: []tls.Certificate{ca.leaf(key, time.Now().Add(time.Hour))}, MinVersion: tc.min, MaxVersion: tc.max,
			})
			r := collect(t, prober(t), srv.target("localhost"))
			h := r.handshake(t)
			if !slices.Equal(h.VersionsSupported, tc.versions) {
				t.Errorf("versions %v, want %v", h.VersionsSupported, tc.versions)
			}
			if !slices.Equal(h.GroupsSupported, tc.groups) {
				t.Errorf("groups %v, want %v", h.GroupsSupported, tc.groups)
			}
			if tc.noDeflt != (h.DefaultNegotiation == nil) || tc.noDeflt != strings.HasPrefix(h.Error, "default handshake: ") {
				t.Errorf("default negotiation %+v, error %q", h.DefaultNegotiation, h.Error)
			}
			if !tc.noDeflt && h.DefaultNegotiation.Version != "TLS1.2" {
				t.Errorf("negotiated %s, want TLS1.2", h.DefaultNegotiation.Version)
			}
			if certs := r.certificates(t); len(certs) != 2 || certs[0].PubkeyAlg != "RSA" || certs[0].PubkeyBits != 2048 {
				t.Errorf("certificates: %+v", certs)
			}
		})
	}
}

// Static RSA key exchange uses no group; the cipher name carries the fact.
func TestStaticRSAKeyExchange(t *testing.T) {
	ca := newPKI(t)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	srv := serveTLS(t, &tls.Config{
		Certificates: []tls.Certificate{ca.leaf(key, time.Now().Add(time.Hour))}, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_GCM_SHA256}, //nolint:gosec // the weak server under test
	})
	h := collect(t, prober(t), srv.target("localhost")).handshake(t)
	// Go's default client no longer offers static RSA, so only the version probe gets through.
	if h.DefaultNegotiation != nil || !slices.Equal(h.VersionsSupported, []string{"TLS1.2"}) || len(h.GroupsSupported) != 0 {
		t.Errorf("%+v", h)
	}
	// What that probe negotiated is the only record of the server's key exchange.
	want := []payload.Negotiation{{Version: "TLS1.2", Cipher: "TLS_RSA_WITH_AES_128_GCM_SHA256"}}
	if !slices.Equal(h.VersionNegotiations, want) {
		t.Errorf("version negotiations %+v, want %+v", h.VersionNegotiations, want)
	}
}

func TestCertificateChain(t *testing.T) {
	ca := newPKI(t)
	key := ecKey(t)
	leaf := ca.leaf(key, time.Now().Add(time.Hour))
	srv := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{leaf}})
	p := prober(t)
	p.roots = ca.roots()
	r := collect(t, p, srv.target("localhost"))

	certs := r.certificates(t)
	if len(certs) != 2 {
		t.Fatalf("%d certificates, want leaf and CA", len(certs))
	}
	sum := func(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }
	parsed, _ := x509.ParseCertificate(leaf.Certificate[0])
	got, want := certs[0], payload.Certificate{
		Position: "leaf", Subject: "CN=localhost", SANs: []string{"localhost", "127.0.0.1"}, Issuer: "CN=Test CA", Serial: "2",
		NotBefore: parsed.NotBefore, NotAfter: parsed.NotAfter, PubkeyAlg: "ECDSA", PubkeyBits: 256, Curve: "P-256",
		SigAlg: "ECDSA-SHA384", SHA256Cert: sum(leaf.Certificate[0]), SHA256SPKI: sum(parsed.RawSubjectPublicKeyInfo),
	}
	if !got.NotAfter.Equal(want.NotAfter) || !got.NotBefore.Equal(want.NotBefore) {
		t.Errorf("validity %s to %s", got.NotBefore, got.NotAfter)
	}
	got.NotBefore, got.NotAfter = want.NotBefore, want.NotAfter
	if !slices.Equal(got.SANs, want.SANs) {
		t.Errorf("SANs %v", got.SANs)
	}
	got.SANs, want.SANs = nil, nil
	if !equalCert(got, want) {
		t.Errorf("leaf:\n got %+v\nwant %+v", got, want)
	}
	if root := certs[1]; root.Position != "root" || root.Subject != "CN=Test CA" || root.Curve != "P-384" ||
		root.SHA256Cert != sum(ca.caCert.Raw) || root.SHA256SPKI == certs[0].SHA256SPKI || root.SANs == nil {
		t.Errorf("root: %+v", root)
	}
	// The private key never leaves the server; nothing in an observation is derived from it.
	der, _ := x509.MarshalECPrivateKey(key)
	for _, o := range r.observations {
		if strings.Contains(string(o.Payload), hex.EncodeToString(der)[:32]) || strings.Contains(string(o.Payload), "PRIVATE") {
			t.Error("an observation contains private key material")
		}
	}
}

func equalCert(a, b payload.Certificate) bool {
	return a.Position == b.Position && a.Subject == b.Subject && a.Issuer == b.Issuer && a.Serial == b.Serial &&
		a.PubkeyAlg == b.PubkeyAlg && a.PubkeyBits == b.PubkeyBits && a.Curve == b.Curve && a.SigAlg == b.SigAlg &&
		a.SHA256Cert == b.SHA256Cert && a.SHA256SPKI == b.SHA256SPKI
}

// An invalid chain is still inventoried, with the reason it does not verify.
func TestInvalidChainsAreRecorded(t *testing.T) {
	ca := newPKI(t)
	for name, tc := range map[string]struct {
		cert      tls.Certificate
		host      string
		trustCA   bool
		wantError string
	}{
		"untrusted CA":    {ca.leaf(ecKey(t), time.Now().Add(time.Hour)), "localhost", false, "unknown authority"},
		"expired":         {ca.leaf(ecKey(t), time.Now().Add(-time.Hour)), "localhost", true, "expired"},
		"wrong host name": {ca.leaf(ecKey(t), time.Now().Add(time.Hour), "other.example.com"), "localhost", true, "valid for other.example.com, not localhost"},
		"wrong IP":        {ca.leaf(ecKey(t), time.Now().Add(time.Hour), "localhost"), "127.0.0.1", true, "127.0.0.1"},
		"valid by IP":     {ca.leaf(ecKey(t), time.Now().Add(time.Hour)), "127.0.0.1", true, ""},
	} {
		t.Run(name, func(t *testing.T) {
			srv := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{tc.cert}})
			p := prober(t, "X25519")
			if tc.trustCA {
				p.roots = ca.roots()
			}
			r := collect(t, p, srv.target(tc.host))
			h := r.handshake(t)
			if (tc.wantError == "") != (h.ChainError == "") || !strings.Contains(h.ChainError, tc.wantError) {
				t.Errorf("chain error %q, want it to contain %q", h.ChainError, tc.wantError)
			}
			if len(r.certificates(t)) != 2 || h.DefaultNegotiation == nil {
				t.Errorf("the chain or the handshake was dropped: %+v", h)
			}
			if tc.host == "127.0.0.1" && h.SNI != "" {
				t.Errorf("SNI %q sent for an IP address", h.SNI)
			}
		})
	}
}

func TestHostsThatFail(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	closedPort := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	plain := serve(t, func(c net.Conn) { _, _ = c.Write([]byte("220 mail.example.com ESMTP\r\n")) })
	hangup := serve(t, func(net.Conn) {})
	silent := serve(t, func(c net.Conn) { _, _ = c.Read(make([]byte, 1<<16)); time.Sleep(2 * time.Second) })

	for name, tc := range map[string]struct {
		port        int
		want        string
		connections func() int64
		maxConns    int64
	}{
		"closed port":       {closedPort, "unreachable", func() int64 { return 0 }, 0},
		"not a TLS server":  {plain.port, "no TLS handshake completed", plain.connections.Load, 12},
		"server hangs up":   {hangup.port, "no TLS handshake completed", hangup.connections.Load, 12},
		"server stays mute": {silent.port, "unreachable", silent.connections.Load, 1}, // gives up after the first timeout
	} {
		t.Run(name, func(t *testing.T) {
			d := deps(t)
			d.Scan.Timeout = 300 * time.Millisecond
			p, err := New(d)
			if err != nil {
				t.Fatal(err)
			}
			s := &server{port: tc.port}
			r := collect(t, p, s.target("127.0.0.1"))
			if len(r.observations) != 0 {
				t.Errorf("observations from a host that speaks no TLS: %+v", r.observations)
			}
			if len(r.errors) != 1 || !strings.Contains(r.errors[0].Message, tc.want) {
				t.Fatalf("errors %+v, want one containing %q", r.errors, tc.want)
			}
			e := r.errors[0]
			if e.Source != Name || e.Subject != (model.SubjectRef{Host: "127.0.0.1", Port: tc.port}) || e.At.IsZero() {
				t.Errorf("scan error: %+v", e)
			}
			if n := tc.connections(); n > tc.maxConns {
				t.Errorf("%d connections, want at most %d", n, tc.maxConns)
			}
		})
	}
}

// One bad host does not stop the others, and both are reported.
func TestManyHosts(t *testing.T) {
	ca := newPKI(t)
	good := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{ca.leaf(ecKey(t), time.Now().Add(time.Hour))}})
	bad := serve(t, func(net.Conn) {})
	target := collector.Target{
		Kind: collector.TargetDomain, Ref: "example.com", OwnershipProven: true,
		Params: map[string]string{
			// Two names for the good server, a duplicate, and a host that takes its port from the list.
			collector.ParamHosts: "localhost:" + strconv.Itoa(good.port) + ", 127.0.0.1:" + strconv.Itoa(good.port) +
				",LOCALHOST:" + strconv.Itoa(good.port) + ",127.0.0.1",
			collector.ParamPorts: strconv.Itoa(bad.port),
		},
	}
	r := collect(t, prober(t, "X25519"), target)
	hosts := map[string]int{}
	for _, o := range r.observations {
		if o.Kind == model.ObsTLSHandshake {
			hosts[o.Subject.Host+":"+strconv.Itoa(o.Subject.Port)]++
		}
	}
	if len(hosts) != 2 || hosts["localhost:"+strconv.Itoa(good.port)] != 1 || hosts["127.0.0.1:"+strconv.Itoa(good.port)] != 1 {
		t.Errorf("handshake observations per endpoint: %v", hosts)
	}
	if len(r.errors) != 1 || r.errors[0].Subject.Port != bad.port {
		t.Errorf("errors: %+v", r.errors)
	}
}

func TestOwnershipIsRequired(t *testing.T) {
	srv := serve(t, func(net.Conn) {})
	target := srv.target("127.0.0.1")
	target.OwnershipProven = false
	var r recorder
	err := prober(t).Collect(context.Background(), target, &r)
	if !errors.Is(err, collector.ErrOwnershipNotProven) {
		t.Errorf("got %v, want ErrOwnershipNotProven", err)
	}
	time.Sleep(50 * time.Millisecond)
	if n := srv.connections.Load(); n != 0 || len(r.observations)+len(r.errors) != 0 {
		t.Errorf("%d connections made without proof of ownership", n)
	}
}

func TestBadTargets(t *testing.T) {
	for name, tc := range map[string]struct {
		ref    string
		params map[string]string
		want   string
	}{
		"no host":           {"", nil, "names no host"},
		"no port":           {"example.com", nil, "has no port"},
		"port not a number": {"example.com:https", nil, "not a host or host:port"},
		"port out of range": {"example.com:70000", nil, "not a host or host:port"},
		"port zero":         {"x", map[string]string{"hosts": "example.com", "ports": "0"}, `"0" is not a port`},
		"bad port list":     {"x", map[string]string{"hosts": "example.com", "ports": "443,tls"}, `"tls" is not a port`},
		"a URL":             {"x", map[string]string{"hosts": "https://example.com/", "ports": "443"}, "not a host or host:port"},
		"empty host":        {":443", nil, "not a host or host:port"},
	} {
		t.Run(name, func(t *testing.T) {
			var r recorder
			err := prober(t).Collect(context.Background(), collector.Target{Kind: collector.TargetHostList, Ref: tc.ref, Params: tc.params, OwnershipProven: true}, &r)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
	got, err := endpoints(collector.Target{Ref: "Example.com", Params: map[string]string{"ports": "443, 8443"}})
	if want := []endpoint{{"example.com", 443}, {"example.com", 8443}}; err != nil || !slices.Equal(got, want) {
		t.Errorf("endpoints %v (%v), want %v", got, err, want)
	}
	got, err = endpoints(collector.Target{Ref: "x", Params: map[string]string{"hosts": "[::1]:443\n[2001:db8::1]", "ports": "8443"}})
	if want := []endpoint{{"::1", 443}, {"2001:db8::1", 8443}}; err != nil || !slices.Equal(got, want) {
		t.Errorf("endpoints %v (%v), want %v", got, err, want)
	}
}

func TestCancellation(t *testing.T) {
	silent := serve(t, func(c net.Conn) { _, _ = c.Read(make([]byte, 1<<16)); time.Sleep(3 * time.Second) })
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	var r recorder
	start := time.Now()
	err := prober(t).Collect(ctx, silent.target("127.0.0.1"), &r)
	if !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Errorf("returned %s after cancellation", elapsed)
	}
	// A cancelled probe says nothing, rather than reporting groups as unsupported.
	if len(r.observations)+len(r.errors) != 0 {
		t.Errorf("a cancelled probe emitted %+v %+v", r.observations, r.errors)
	}

	done, stop := context.WithCancel(context.Background())
	stop()
	if err := prober(t).Collect(done, silent.target("127.0.0.1"), &r); !errors.Is(err, context.Canceled) {
		t.Errorf("already cancelled: got %v", err)
	}
}

func TestRateLimitPerHost(t *testing.T) {
	ca := newPKI(t)
	var mu sync.Mutex
	var times []time.Time
	cfg := &tls.Config{Certificates: []tls.Certificate{ca.leaf(ecKey(t), time.Now().Add(time.Hour))}}
	srv := serve(t, func(c net.Conn) {
		mu.Lock()
		times = append(times, time.Now())
		mu.Unlock()
		_ = tls.Server(c, cfg).Handshake()
	})
	d := deps(t, "X25519") // 1 + 1 + 4 = 6 handshakes
	d.Scan.RatePerHost = 20
	p, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	collect(t, p, srv.target("127.0.0.1"))
	mu.Lock()
	defer mu.Unlock()
	if len(times) != 6 {
		t.Fatalf("%d handshakes, want 6", len(times))
	}
	// 6 handshakes at 20 per second take at least 5 intervals of 50 ms.
	if span := times[5].Sub(times[0]); span < 225*time.Millisecond {
		t.Errorf("6 handshakes in %s; the limit is 20 per second", span)
	}
}

func TestConcurrencyLimit(t *testing.T) {
	var current, peak atomic.Int64
	srv := serve(t, func(net.Conn) {
		n := current.Add(1)
		for {
			if old := peak.Load(); n <= old || peak.CompareAndSwap(old, n) {
				break
			}
		}
		time.Sleep(20 * time.Millisecond)
		current.Add(-1)
	})
	d := deps(t, "X25519")
	d.Scan.Concurrency = 2
	p, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	// Eight names for the same server: each is its own host for the limiter.
	var hosts []string
	for i := 1; i <= 8; i++ {
		hosts = append(hosts, "127.0.0."+strconv.Itoa(i)+":"+strconv.Itoa(srv.port))
	}
	r := collect(t, p, collector.Target{Kind: collector.TargetHostList, OwnershipProven: true, Params: map[string]string{"hosts": strings.Join(hosts, ",")}})
	if len(r.errors) != 8 {
		t.Errorf("%d errors, want 8", len(r.errors))
	}
	if got := peak.Load(); got > 2 {
		t.Errorf("%d hosts probed at once, the limit is 2", got)
	}
}

func TestNewRejects(t *testing.T) {
	for name, tc := range map[string]struct {
		change func(*collector.Deps)
		want   string
	}{
		"unknown group":       {func(d *collector.Deps) { d.Scan.TLSProbeGroups = []string{"X25519", "Curve9000"} }, `"Curve9000" is not a TLS group`},
		"not a group":         {func(d *collector.Deps) { d.Scan.TLSProbeGroups = []string{"RSA"} }, `"RSA" is not a TLS group`},
		"Go cannot probe it":  {func(d *collector.Deps) { d.Scan.TLSProbeGroups = []string{"X448"} }, `"X448" (0x001e) cannot be probed`},
		"draft Kyber":         {func(d *collector.Deps) { d.Scan.TLSProbeGroups = []string{"X25519Kyber768Draft00"} }, "cannot be probed"},
		"listed twice":        {func(d *collector.Deps) { d.Scan.TLSProbeGroups = []string{"P-256", "secp256r1"} }, `"secp256r1" is listed twice`},
		"no registry":         {func(d *collector.Deps) { d.Algorithms = nil }, "algorithm registry is required"},
		"no timeout":          {func(d *collector.Deps) { d.Scan.Timeout = 0 }, "must be positive"},
		"no concurrency":      {func(d *collector.Deps) { d.Scan.Concurrency = 0 }, "must be positive"},
		"no rate":             {func(d *collector.Deps) { d.Scan.RatePerHost = 0 }, "must be positive"},
		"every problem named": {func(d *collector.Deps) { d.Scan.TLSProbeGroups = []string{"nope", "X448"} }, `"nope" is not a TLS group`},
	} {
		t.Run(name, func(t *testing.T) {
			d := deps(t)
			tc.change(&d)
			_, err := New(d)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("got %v, want an error containing %q", err, tc.want)
			}
		})
	}
	// The shipped default must be probeable.
	defaults, err := config.Defaults()
	if err != nil {
		t.Fatal(err)
	}
	d := deps(t, strings.Split(defaults["CRYPTOMAP_TLS_PROBE_GROUPS"], ",")...)
	if p, err := New(d); err != nil || len(p.groups) != 6 {
		t.Errorf("defaults.env groups: %v", err)
	}
	// No groups configured is allowed: versions and the chain are still probed.
	if _, err := New(deps(t, []string{}...)); err != nil {
		t.Errorf("no groups: %v", err)
	}
}

func TestRegistered(t *testing.T) {
	for _, kind := range []collector.TargetKind{collector.TargetDomain, collector.TargetHostList} {
		if !slices.Contains(collector.Names(kind), Name) {
			t.Errorf("%s is not registered for %s targets", Name, kind)
		}
	}
	if slices.Contains(collector.Names(collector.TargetRepo), Name) {
		t.Error("registered for repositories")
	}
	c, err := collector.New(Name, deps(t))
	if err != nil || c.Name() != "external.tls" {
		t.Errorf("collector.New: %v, %v", c, err)
	}
	d := deps(t, "X448")
	if _, err := collector.New(Name, d); err == nil || !strings.Contains(err.Error(), "collector external.tls: ") {
		t.Errorf("a bad configuration through the registry: %v", err)
	}
	if _, err := collector.New("external.nope", deps(t)); err == nil {
		t.Error("an unregistered collector was built")
	}
	all, err := collector.For(collector.TargetDomain, deps(t))
	if err != nil || len(all) == 0 {
		t.Errorf("collector.For: %v, %v", all, err)
	}
}

// A server that refuses clients offering no ALPN protocol still gets its
// groups and versions reported.
func TestServerRequiringALPN(t *testing.T) {
	ca := newPKI(t)
	base := &tls.Config{Certificates: []tls.Certificate{ca.leaf(ecKey(t), time.Now().Add(time.Hour))}, NextProtos: []string{"h2"}}
	base.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		if len(hello.SupportedProtos) == 0 {
			return nil, errors.New("ALPN required")
		}
		return nil, nil
	}
	h := collect(t, prober(t), serveTLS(t, base).target("localhost")).handshake(t)
	if !slices.Equal(h.GroupsSupported, defaultGroups) || !slices.Equal(h.VersionsSupported, []string{"TLS1.2", "TLS1.3"}) {
		t.Errorf("groups %v, versions %v", h.GroupsSupported, h.VersionsSupported)
	}
}

func TestSubjectAlternativeNames(t *testing.T) {
	uri, err := url.Parse("https://user:hunter2@example.org/service")
	if err != nil {
		t.Fatal(err)
	}
	got := certificate(&x509.Certificate{
		SerialNumber: big.NewInt(1), DNSNames: []string{"a.example.org"}, IPAddresses: []net.IP{net.ParseIP("2001:db8::1")},
		EmailAddresses: []string{"ops@example.org"}, URIs: []*url.URL{uri},
	}, 0).SANs
	if want := []string{"a.example.org", "2001:db8::1", "ops@example.org", "https://user:xxxxx@example.org/service"}; !slices.Equal(got, want) {
		t.Errorf("SANs %v, want %v", got, want)
	}
}

// Later handshakes dial the address the first one reached, not the name.
func TestHandshakeDialsPinnedAddress(t *testing.T) {
	ca := newPKI(t)
	srv := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{ca.leaf(ecKey(t), time.Now().Add(time.Hour))}})
	e := endpoint{host: "does-not-resolve.invalid", port: srv.port}
	a := prober(t).handshake(context.Background(), e, "127.0.0.1", &tls.Config{})
	if a.outcome != accepted || a.ip != "127.0.0.1" {
		t.Errorf("outcome %v, ip %q, err %v", a.outcome, a.ip, a.err)
	}
	if a := prober(t).handshake(context.Background(), e, "", &tls.Config{}); a.outcome != inconclusive {
		t.Errorf("an unresolvable name: outcome %v", a.outcome)
	}
}

// A TLS service that is not HTTP and refuses HTTP's ALPN protocols is probed
// without ALPN instead of being reported as not speaking TLS.
func TestServerRefusingHTTPALPN(t *testing.T) {
	ca := newPKI(t)
	srv := serveTLS(t, &tls.Config{Certificates: []tls.Certificate{ca.leaf(ecKey(t), time.Now().Add(time.Hour))}, NextProtos: []string{"dot"}})
	r := collect(t, prober(t), srv.target("localhost"))
	h := r.handshake(t)
	if h.DefaultNegotiation == nil || h.ALPN != "" || h.Error != "" || !slices.Equal(h.GroupsSupported, defaultGroups) ||
		!slices.Equal(h.VersionsSupported, []string{"TLS1.2", "TLS1.3"}) || len(r.certificates(t)) != 2 {
		t.Errorf("%+v", h)
	}
	if n := srv.connections.Load(); n != 12 { // one refused attempt with ALPN, then the usual 11
		t.Errorf("%d handshakes, want 12", n)
	}
}

// A probe that gets no answer is recorded as unanswered, not as refused: the
// core must not conclude "unsupported" from it.
func TestUnansweredProbesAreRecorded(t *testing.T) {
	ca := newPKI(t)
	cfg := &tls.Config{Certificates: []tls.Certificate{ca.leaf(ecKey(t), time.Now().Add(time.Hour))}}
	var s *server
	s = serve(t, func(c net.Conn) {
		if s.connections.Load() > 2 { // the default handshake and the first group probe get through
			_, _ = c.Read(make([]byte, 1<<16))
			time.Sleep(time.Second)
			return
		}
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		_ = tls.Server(c, cfg).Handshake()
	})
	d := deps(t, "X25519", "X25519MLKEM768")
	d.Scan.Timeout = 200 * time.Millisecond
	p, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	r := collect(t, p, s.target("localhost"))
	h := r.handshake(t)
	if !slices.Equal(h.GroupsSupported, []string{"X25519"}) || !slices.Equal(h.GroupsUnanswered, []string{"X25519MLKEM768"}) {
		t.Errorf("groups %v, unanswered %v", h.GroupsSupported, h.GroupsUnanswered)
	}
	if len(h.VersionsSupported) != 0 || !slices.Equal(h.VersionsUnanswered, []string{"TLS1.0", "TLS1.1", "TLS1.2", "TLS1.3"}) {
		t.Errorf("versions %v, unanswered %v", h.VersionsSupported, h.VersionsUnanswered)
	}
	if len(r.errors) != 5 {
		t.Errorf("%d scan errors, want one per unanswered probe: %+v", len(r.errors), r.errors)
	}
}

func TestIssuerOf(t *testing.T) {
	cert := func(subject, issuer string, ski, aki []byte) *x509.Certificate {
		return &x509.Certificate{RawSubject: []byte(subject), RawIssuer: []byte(issuer), SubjectKeyId: ski, AuthorityKeyId: aki}
	}
	root := cert("root", "root", []byte{1}, []byte{1})
	inter := cert("inter", "root", []byte{2}, []byte{1})
	leaf := cert("leaf", "inter", []byte{3}, []byte{2})
	// A second CA with the intermediate's name but another key.
	twin := cert("inter", "root", []byte{9}, []byte{1})
	noIDs := cert("leaf", "inter", nil, nil)

	for name, tc := range map[string]struct {
		c     *x509.Certificate
		chain []*x509.Certificate
		want  *x509.Certificate
	}{
		"in order":                        {leaf, []*x509.Certificate{leaf, inter, root}, inter},
		"leaf, root, intermediate":        {leaf, []*x509.Certificate{leaf, root, inter}, inter},
		"intermediate in a shuffled list": {inter, []*x509.Certificate{leaf, root, inter}, root},
		"a root has no issuer but itself": {root, []*x509.Certificate{leaf, inter, root}, nil},
		"issuer not sent":                 {leaf, []*x509.Certificate{leaf, root}, nil},
		"same name, other key":            {leaf, []*x509.Certificate{leaf, twin, inter}, inter},
		"only the wrong key was sent":     {leaf, []*x509.Certificate{leaf, twin}, nil},
		"no key identifiers: name only":   {noIDs, []*x509.Certificate{noIDs, root, twin}, twin},
		// Key rollover: the old root and the cross-signed new CA share a name.
		"root without key ids, same-named CA": {cert("ca", "ca", nil, nil), []*x509.Certificate{leaf, cert("ca", "ca", []byte{7}, []byte{8})}, nil},
	} {
		if got := issuerOf(tc.c, tc.chain); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
}

func TestSelfIssued(t *testing.T) {
	cert := func(subject, issuer string, ski, aki []byte) *x509.Certificate {
		return &x509.Certificate{RawSubject: []byte(subject), RawIssuer: []byte(issuer), SubjectKeyId: ski, AuthorityKeyId: aki}
	}
	for name, tc := range map[string]struct {
		c    *x509.Certificate
		want bool
	}{
		"self-signed":                        {cert("a", "a", []byte{1}, []byte{1}), true},
		"self-signed, no key identifiers":    {cert("a", "a", nil, nil), true},
		"self-signed, no authority key id":   {cert("a", "a", []byte{1}, nil), true},
		"issued by a CA":                     {cert("a", "ca", []byte{1}, []byte{2}), false},
		"issued by a CA with the same name":  {cert("a", "a", []byte{1}, []byte{2}), false},
		"issued by a CA, no key identifiers": {cert("a", "ca", nil, nil), false},
	} {
		if got := selfIssued(tc.c); got != tc.want {
			t.Errorf("%s: got %v, want %v", name, got, tc.want)
		}
	}
	if got := certificate(cert("a", "a", []byte{1}, []byte{2}), 0); got.SelfIssued {
		t.Error("a leaf issued by a same-named CA is recorded as self-issued")
	}
}
