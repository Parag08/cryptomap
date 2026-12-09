// Package tlsprobe is the external.tls collector: it handshakes with an
// endpoint the way docs/ARCHITECTURE.md §6.1 describes and reports what the
// server negotiated, which key-exchange groups and TLS versions it accepts,
// and the certificate chain it presents.
//
// It reports facts only. Deciding whether a group is quantum-safe is the
// classifier's job.
package tlsprobe

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/collector/external"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
	"github.com/Parag08/cryptomap/internal/netguard"
)

// Name is the collector's name in the registry and in Observation.Source.
const Name = "external.tls"

func init() {
	collector.Register(collector.Registration{
		Name:  Name,
		Kinds: []collector.TargetKind{collector.TargetDomain, collector.TargetHostList},
		New:   func(d collector.Deps) (collector.Collector, error) { return New(d) },
	})
}

// probeable is every key-exchange group crypto/tls can offer as a client, as
// of Go 1.26 (the version in go.mod):
//
//   - CurveP256, CurveP384, CurveP521, X25519: classical, long-standing.
//   - X25519MLKEM768 (0x11ec): hybrid, added and on by default in Go 1.24.
//   - SecP256r1MLKEM768 (0x11eb), SecP384r1MLKEM1024 (0x11ed): hybrid, added
//     and on by default in Go 1.26.
//
// crypto/tls has no X448, no finite-field (ffdhe) groups, no pure ML-KEM
// groups and not the draft X25519Kyber768Draft00 (it was in Go 1.23 only, never
// exported). A server that supports only those cannot be probed for them; a
// group in CRYPTOMAP_TLS_PROBE_GROUPS that is not listed here is rejected at
// start-up rather than silently reported as unsupported.
var probeable = []tls.CurveID{
	tls.CurveP256, tls.CurveP384, tls.CurveP521, tls.X25519,
	tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024,
}

// versions are probed oldest first. crypto/tls offers TLS 1.0 and 1.1 as a
// client only when MinVersion is lowered explicitly, which the probe does.
var versions = []struct {
	id   uint16
	name string
}{
	{tls.VersionTLS10, "TLS1.0"},
	{tls.VersionTLS11, "TLS1.1"},
	{tls.VersionTLS12, "TLS1.2"},
	{tls.VersionTLS13, "TLS1.3"},
}

func versionName(v uint16) string {
	for _, known := range versions {
		if known.id == v {
			return known.name
		}
	}
	return fmt.Sprintf("0x%04x", v)
}

type group struct {
	name string // as written in CRYPTOMAP_TLS_PROBE_GROUPS
	id   tls.CurveID
}

// Prober is the external.tls collector.
type Prober struct {
	scan        config.Scan
	groups      []group
	timeout     time.Duration
	concurrency int
	perHost     rate.Limit
	roots       *x509.CertPool // nil means the system roots
	publicOnly  bool
	now         func() time.Time

	mu       sync.Mutex
	limiters map[string]*rate.Limiter
}

// New builds the collector from the scan configuration. Group names are
// resolved to TLS codepoints through the algorithm registry.
func New(d collector.Deps) (*Prober, error) {
	if d.Algorithms == nil {
		return nil, errors.New("the algorithm registry is required to resolve CRYPTOMAP_TLS_PROBE_GROUPS")
	}
	p := &Prober{
		scan:        d.Scan,
		timeout:     d.Scan.Timeout,
		concurrency: d.Scan.Concurrency,
		perHost:     rate.Limit(d.Scan.RatePerHost),
		publicOnly:  d.PublicOnly,
		now:         time.Now,
		limiters:    map[string]*rate.Limiter{},
	}
	if p.timeout <= 0 || p.concurrency < 1 || p.perHost <= 0 {
		return nil, errors.New("CRYPTOMAP_SCAN_TIMEOUT, CRYPTOMAP_SCAN_CONCURRENCY and CRYPTOMAP_SCAN_RATE_PER_HOST must be positive")
	}
	var errs []error
	for _, name := range d.Scan.TLSProbeGroups {
		_, code, ok := d.Algorithms.TLSGroup(name)
		id := tls.CurveID(code)
		switch {
		case !ok:
			errs = append(errs, fmt.Errorf("CRYPTOMAP_TLS_PROBE_GROUPS: %q is not a TLS group in the algorithm registry", name))
		case !slices.Contains(probeable, id):
			errs = append(errs, fmt.Errorf("CRYPTOMAP_TLS_PROBE_GROUPS: %q (0x%04x) cannot be probed: crypto/tls does not implement it", name, code))
		case slices.ContainsFunc(p.groups, func(g group) bool { return g.id == id }):
			errs = append(errs, fmt.Errorf("CRYPTOMAP_TLS_PROBE_GROUPS: %q is listed twice", name))
		default:
			p.groups = append(p.groups, group{name: name, id: id})
		}
	}
	if err := errors.Join(errs...); err != nil {
		return nil, err
	}
	return p, nil
}

// Name implements collector.Collector.
func (p *Prober) Name() string { return Name }

type endpoint = external.Endpoint

// Collect probes every endpoint of the target. A host that is down or does
// not speak TLS is reported through emit.Error and does not stop the others.
func (p *Prober) Collect(ctx context.Context, t collector.Target, emit collector.Emitter) error {
	if !t.OwnershipProven {
		return collector.ErrOwnershipNotProven
	}
	endpoints, err := external.Endpoints(t, p.scan, external.TLS)
	if err != nil {
		return fmt.Errorf("tls probe: %w", err)
	}
	var (
		wg     sync.WaitGroup
		emitMu sync.Mutex
		slots  = make(chan struct{}, p.concurrency)
	)
	for _, e := range endpoints {
		select {
		case slots <- struct{}{}:
		case <-ctx.Done():
			wg.Wait()
			return ctx.Err()
		}
		wg.Go(func() {
			defer func() { <-slots }()
			observations, scanErrors := p.probe(ctx, e)
			emitMu.Lock()
			defer emitMu.Unlock()
			for _, o := range observations {
				emit.Observation(o)
			}
			for _, se := range scanErrors {
				emit.Error(se)
			}
		})
	}
	wg.Wait()
	return ctx.Err()
}

// outcome of one handshake attempt.
type outcome int

const (
	accepted     outcome = iota // the handshake completed
	refused                     // the server answered and declined
	inconclusive                // no answer: unreachable, timed out or cancelled
)

type attempt struct {
	outcome outcome
	state   tls.ConnectionState
	ip      string
	err     error
}

// handshake waits for the host's rate limiter, connects and handshakes once.
// A non-empty ip is dialled instead of resolving the host again.
func (p *Prober) handshake(ctx context.Context, e endpoint, ip string, prepare Prepare, cfg *tls.Config) attempt {
	if err := p.limiter(e.Host).Wait(ctx); err != nil {
		return attempt{outcome: inconclusive, err: err}
	}
	ctx, cancel := context.WithTimeout(ctx, p.timeout)
	defer cancel()

	var d net.Dialer
	if p.publicOnly {
		d.Control = netguard.PublicControl
	}
	addr := e.Addr()
	if ip != "" {
		addr = net.JoinHostPort(ip, strconv.Itoa(e.Port))
	}
	raw, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return attempt{outcome: inconclusive, err: err}
	}
	defer func() { _ = raw.Close() }()
	a := attempt{}
	if tcp, ok := raw.RemoteAddr().(*net.TCPAddr); ok {
		a.ip = tcp.IP.String()
	}

	if prepare != nil {
		// prepare reads and writes the bare connection; closing it is what
		// ends a stalled dialogue when the scan is cancelled.
		stop := context.AfterFunc(ctx, func() { _ = raw.Close() })
		defer stop()
		if deadline, ok := ctx.Deadline(); ok {
			_ = raw.SetDeadline(deadline)
		}
		if err := prepare(ctx, raw); err != nil {
			return attempt{outcome: inconclusive, ip: a.ip, err: err}
		}
	}
	cfg = cfg.Clone()
	// The chain is recorded whether or not it verifies (an expired or
	// self-signed certificate is exactly what an inventory must show), so the
	// handshake itself accepts any certificate and verifyChain judges it
	// afterwards. Nothing is sent over the connection.
	cfg.InsecureSkipVerify = true // #nosec G402 -- see above
	if net.ParseIP(e.Host) == nil {
		cfg.ServerName = e.Host
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		a.err = err
		a.outcome = refused
		var netErr net.Error
		if ctx.Err() != nil || (errors.As(err, &netErr) && netErr.Timeout()) {
			a.outcome = inconclusive
		}
		return a
	}
	a.state = conn.ConnectionState()
	return a
}

// Wait blocks until the host's rate limit allows one more connection. A
// probe that opens connections of its own around Examine (SMTP's greeting)
// waits here, so both share one limit.
func (p *Prober) Wait(ctx context.Context, host string) error { return p.limiter(host).Wait(ctx) }

func (p *Prober) limiter(host string) *rate.Limiter {
	p.mu.Lock()
	defer p.mu.Unlock()
	l, ok := p.limiters[host]
	if !ok {
		l = rate.NewLimiter(p.perHost, 1)
		p.limiters[host] = l
	}
	return l
}

// httpALPN is offered on every handshake: some servers refuse a client that
// offers no protocol. A server that refuses these two (a TLS service that is
// not HTTP) is probed again without ALPN.
var httpALPN = []string{"h2", "http/1.1"}

// allCipherSuites lets the version probes reach servers that only offer what
// crypto/tls no longer enables by default (static RSA, 3DES, RC4, CBC-SHA256).
// Finding those servers is the point of the probe.
func allCipherSuites() []uint16 {
	var ids []uint16
	for _, s := range tls.CipherSuites() {
		ids = append(ids, s.ID)
	}
	for _, s := range tls.InsecureCipherSuites() {
		ids = append(ids, s.ID)
	}
	return ids
}

// ecdheCipherSuites are the TLS 1.2 suites whose key exchange uses a named
// group, so that a completed handshake proves the group was accepted.
func ecdheCipherSuites() []uint16 {
	var ids []uint16
	for _, s := range append(tls.CipherSuites(), tls.InsecureCipherSuites()...) {
		if strings.HasPrefix(s.Name, "TLS_ECDHE_") {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// Prepare readies a freshly opened connection for a TLS handshake, for a
// protocol that starts in the clear (SMTP STARTTLS). It runs on every
// connection the probe opens, under that connection's deadline.
type Prepare func(ctx context.Context, conn net.Conn) error

// Result is what the probe learned about an endpoint that speaks TLS.
type Result struct {
	Handshake    payload.TLSHandshake
	Certificates []payload.Certificate // the presented chain, leaf first
}

// probe examines one endpoint and reports it as observations.
func (p *Prober) probe(ctx context.Context, e endpoint) ([]model.Observation, []model.ScanError) {
	res, problems := p.Examine(ctx, e, "", nil)
	at := p.now()
	var errs []model.ScanError
	for _, msg := range problems {
		errs = append(errs, model.ScanError{Source: Name, Subject: e.Subject(), At: at, Message: msg})
	}
	if res == nil {
		return nil, errs
	}
	observations := []model.Observation{observation(e, at, model.ObsTLSHandshake, payload.TLSHandshakeVersion, res.Handshake)}
	for _, body := range res.Certificates {
		observations = append(observations, observation(e, at, model.ObsCertificate, payload.CertificateVersion, body))
	}
	return observations, errs
}

// Examine runs every handshake against one endpoint: 1 default + one per
// configured group + one per TLS version. It returns nil when no handshake
// completed, and what went wrong either way. A cancelled examination returns
// nothing at all.
//
// Every handshake goes to one address: ip when the caller has already reached
// the host there, otherwise the one the first handshake resolves.
func (p *Prober) Examine(ctx context.Context, e external.Endpoint, ip string, prepare Prepare) (*Result, []string) {
	fail := func(format string, args ...any) []string { return []string{fmt.Sprintf(format, args...)} }
	out := payload.TLSHandshake{Host: e.Host, Port: e.Port, VersionsSupported: []string{}, GroupsSupported: []string{}}
	if net.ParseIP(e.Host) == nil {
		out.SNI = e.Host
	}
	var chain []*x509.Certificate
	var errs []string
	answered := false
	keep := func(a attempt) {
		if a.ip != "" {
			out.IP = a.ip
		}
		if a.outcome != inconclusive {
			answered = true
		}
		if a.outcome == accepted && chain == nil {
			chain = a.state.PeerCertificates
		}
	}

	// 1. Default handshake: the Go client's own preferences.
	alpn := httpALPN
	if prepare != nil {
		alpn = nil // not an HTTP service
	}
	first := p.handshake(ctx, e, ip, prepare, &tls.Config{NextProtos: alpn})
	if first.outcome == refused && alpn != nil {
		// crypto/tls does not expose which alert the server sent, so any
		// refusal is retried once without ALPN.
		if bare := p.handshake(ctx, e, first.ip, prepare, &tls.Config{}); bare.outcome == accepted {
			alpn, first = nil, bare
		}
	}
	keep(first)
	switch first.outcome {
	case accepted:
		out.DefaultNegotiation = &payload.Negotiation{
			Version: versionName(first.state.Version),
			Cipher:  tls.CipherSuiteName(first.state.CipherSuite),
			Group:   p.groupName(first.state.CurveID),
		}
		out.ALPN = first.state.NegotiatedProtocol
	case refused:
		out.Error = "default handshake: " + first.err.Error()
	case inconclusive:
		// Nothing listening, or nothing answering: do not spend ten more
		// handshakes finding that out again.
		if ctx.Err() != nil {
			return nil, nil
		}
		return nil, fail("unreachable: %v", first.err)
	}

	// Every later handshake goes to the address the first one reached (out.IP).
	// A name with several addresses can sit in front of differently configured
	// servers; one observation must describe one of them.

	// 2. Which key-exchange groups the server accepts. TLS 1.2 is allowed
	// too, so a server without TLS 1.3 still reports its classical groups.
	for _, g := range p.groups {
		a := p.handshake(ctx, e, out.IP, prepare, &tls.Config{
			NextProtos: alpn, MinVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{g.id}, CipherSuites: ecdheCipherSuites(),
		})
		keep(a)
		switch {
		case a.outcome == accepted && a.state.CurveID == g.id:
			out.GroupsSupported = append(out.GroupsSupported, g.name)
		case a.outcome == inconclusive && ctx.Err() == nil:
			out.GroupsUnanswered = append(out.GroupsUnanswered, g.name)
			errs = append(errs, fail("group %s: no answer: %v", g.name, a.err)...)
		}
	}

	// 3. Which TLS versions the server accepts.
	for _, v := range versions {
		a := p.handshake(ctx, e, out.IP, prepare, &tls.Config{NextProtos: alpn, MinVersion: v.id, MaxVersion: v.id, CipherSuites: allCipherSuites()})
		keep(a)
		switch {
		case a.outcome == accepted:
			out.VersionsSupported = append(out.VersionsSupported, v.name)
			out.VersionNegotiations = append(out.VersionNegotiations, payload.Negotiation{
				Version: v.name, Cipher: tls.CipherSuiteName(a.state.CipherSuite), Group: p.groupName(a.state.CurveID),
			})
		case a.outcome == inconclusive && ctx.Err() == nil:
			out.VersionsUnanswered = append(out.VersionsUnanswered, v.name)
			errs = append(errs, fail("%s: no answer: %v", v.name, a.err)...)
		}
	}

	if ctx.Err() != nil {
		return nil, nil // a half-finished probe would read as "unsupported"
	}
	if chain == nil {
		if !answered {
			return nil, fail("unreachable: %v", first.err)
		}
		return nil, fail("no TLS handshake completed: %v", first.err)
	}
	out.ChainError = p.verifyChain(chain, out.SNI, e.Host)

	res := &Result{Handshake: out}
	for i, cert := range chain {
		body := certificate(cert, i)
		if issuer := issuerOf(cert, chain); issuer != nil {
			body.IssuerSHA256Cert = fingerprint(issuer.Raw)
		}
		res.Certificates = append(res.Certificates, body)
	}
	return res, errs
}

func observation(e endpoint, at time.Time, kind model.ObsKind, version int, body any) model.Observation {
	raw, err := json.Marshal(body)
	if err != nil { // unreachable: the payload structs hold only strings, numbers and times
		raw = []byte("{}")
	}
	return model.Observation{
		Source: Name, ObservedAt: at, Subject: e.Subject(), Kind: kind, PayloadVersion: version, Payload: raw,
	}
}

// groupName reports a negotiated group under the name it has in the probe
// list, or as its codepoint, which the registry also resolves. 0 means the
// key exchange used no named group (static RSA).
func (p *Prober) groupName(id tls.CurveID) string {
	if id == 0 {
		return ""
	}
	for _, g := range p.groups {
		if g.id == id {
			return g.name
		}
	}
	return fmt.Sprintf("0x%04x", uint16(id))
}

// verifyChain reports why the chain is not valid for the host, or "".
func (p *Prober) verifyChain(chain []*x509.Certificate, sni, host string) string {
	opts := x509.VerifyOptions{Roots: p.roots, Intermediates: x509.NewCertPool(), CurrentTime: p.now(), DNSName: sni}
	if sni == "" {
		opts.DNSName = host // an IP address: checked against the IP SANs
	}
	for _, c := range chain[1:] {
		opts.Intermediates.AddCert(c)
	}
	if _, err := chain[0].Verify(opts); err != nil {
		return err.Error()
	}
	return ""
}

// keyIDsDiffer reports whether the authority key identifier of c names a key
// other than the one in candidate. Unknown (either identifier absent) is not
// a difference.
func keyIDsDiffer(c, candidate *x509.Certificate) bool {
	return len(c.AuthorityKeyId) > 0 && len(candidate.SubjectKeyId) > 0 && !bytes.Equal(c.AuthorityKeyId, candidate.SubjectKeyId)
}

// selfIssued reports whether c names itself as its issuer: the same name, and
// key identifiers that do not point at another key. A leaf issued by a CA
// that shares its name is not self-issued.
func selfIssued(c *x509.Certificate) bool {
	return bytes.Equal(c.RawSubject, c.RawIssuer) && !keyIDsDiffer(c, c)
}

// issuerOf finds the certificate of the presented chain that issued c, or nil.
// Servers do not always send the chain in order, so every certificate is a
// candidate. Names and key identifiers are compared; signatures are not
// checked, because crypto/x509 refuses the SHA-1 and MD5 signatures this
// probe must still describe.
func issuerOf(c *x509.Certificate, chain []*x509.Certificate) *x509.Certificate {
	if selfIssued(c) {
		// Its issuer is itself. A same-named CA in the chain (a key rollover)
		// would otherwise be linked both ways.
		return nil
	}
	for _, candidate := range chain {
		if candidate != c && bytes.Equal(candidate.RawSubject, c.RawIssuer) && !keyIDsDiffer(c, candidate) {
			return candidate
		}
	}
	return nil
}

// certificate describes one certificate of the chain. Public data only.
func certificate(c *x509.Certificate, index int) payload.Certificate {
	out := payload.Certificate{
		Position:   payload.PositionIntermediate,
		Subject:    c.Subject.String(),
		SANs:       []string{},
		Issuer:     c.Issuer.String(),
		Serial:     c.SerialNumber.Text(16),
		NotBefore:  c.NotBefore.UTC(),
		NotAfter:   c.NotAfter.UTC(),
		PubkeyAlg:  c.PublicKeyAlgorithm.String(),
		SigAlg:     c.SignatureAlgorithm.String(),
		SHA256Cert: fingerprint(c.Raw),
		SHA256SPKI: fingerprint(c.RawSubjectPublicKeyInfo),
		IsCA:       c.IsCA,
		SelfIssued: selfIssued(c),
	}
	switch {
	case index == 0:
		out.Position = payload.PositionLeaf
	case c.IsCA && c.CheckSignatureFrom(c) == nil: // self-signed CA
		out.Position = payload.PositionRoot
	}
	out.SANs = append(out.SANs, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		out.SANs = append(out.SANs, ip.String())
	}
	out.SANs = append(out.SANs, c.EmailAddresses...)
	for _, u := range c.URIs {
		out.SANs = append(out.SANs, u.Redacted()) // a URI may carry user:password
	}
	switch key := c.PublicKey.(type) {
	case *rsa.PublicKey:
		out.PubkeyBits = key.N.BitLen()
	case *ecdsa.PublicKey:
		out.Curve = key.Curve.Params().Name
		out.PubkeyBits = key.Curve.Params().BitSize
	case ed25519.PublicKey:
		out.PubkeyBits = len(key) * 8
	}
	return out
}

func fingerprint(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
