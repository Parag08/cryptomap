package smtpprobe

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"errors"
	"math/big"
	"net"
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

type recorder struct {
	mu           sync.Mutex
	observations []model.Observation
	errors       []model.ScanError
}

func (r *recorder) Observation(o model.Observation) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.observations = append(r.observations, o)
}

func (r *recorder) Error(e model.ScanError) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.errors = append(r.errors, e)
}

func deps(t *testing.T, ports ...int) collector.Deps {
	t.Helper()
	reg, err := classify.Load(data.FS(""), nil)
	if err != nil {
		t.Fatal(err)
	}
	return collector.Deps{Algorithms: reg, Scan: config.Scan{
		Timeout: config.Duration(2 * time.Second), Concurrency: 4, RatePerHost: 1000,
		TLSProbeGroups: []string{"X25519MLKEM768", "X25519", "P-256"},
		SMTPPorts:      ports, SMTPHeloName: "probe.test",
	}}
}

// certificate is a throwaway self-signed certificate; the key lives only in
// the test process.
func certificate(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "mail.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"mail.test"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// mailServer is a fake SMTP server. Each field changes one step of the
// dialogue.
type mailServer struct {
	greeting string       // default "220 mail.test ESMTP"
	ehlo     []string     // extension lines; default offers STARTTLS
	startTLS string       // reply to STARTTLS; default "220 2.0.0 Ready"
	tls      *tls.Config  // nil: hang up instead of handshaking
	helo     atomic.Value // the last EHLO line seen
	sessions atomic.Int32
	upgrades atomic.Int32
	afterTLS atomic.Int32 // commands received inside TLS
	hangFrom int32        // when > 0, sessions from this one on say nothing
	port     int
}

func (s *mailServer) start(t *testing.T) *mailServer {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	s.port = ln.Addr().(*net.TCPAddr).Port
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go s.session(c)
		}
	}()
	return s
}

func (s *mailServer) session(c net.Conn) {
	defer func() { _ = c.Close() }()
	n := s.sessions.Add(1)
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	if s.hangFrom > 0 && n >= s.hangFrom {
		_, _ = c.Read(make([]byte, 1)) // until the client hangs up
		return
	}
	say := func(line string) { _, _ = c.Write([]byte(line + "\r\n")) }
	greeting := s.greeting
	if greeting == "" {
		greeting = "220 mail.test ESMTP"
	}
	say(greeting)
	r := bufio.NewReader(c)
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		verb, _, _ := strings.Cut(strings.TrimSpace(line), " ")
		switch strings.ToUpper(verb) {
		case "EHLO":
			s.helo.Store(strings.TrimSpace(line))
			ext := s.ehlo
			if ext == nil {
				ext = []string{"PIPELINING", "SIZE 10240000", "STARTTLS", "8BITMIME"}
			}
			for _, e := range append([]string{"mail.test"}, ext...)[:len(ext)] {
				say("250-" + e)
			}
			say("250 " + append([]string{"mail.test"}, ext...)[len(ext)])
		case "STARTTLS":
			reply := s.startTLS
			if reply == "" {
				reply = "220 2.0.0 Ready to start TLS"
			}
			say(reply)
			if !strings.HasPrefix(reply, "220") {
				continue
			}
			if s.tls == nil {
				return
			}
			s.upgrades.Add(1)
			tc := tls.Server(c, s.tls)
			if tc.Handshake() == nil {
				if _, err := bufio.NewReader(tc).ReadString('\n'); err == nil {
					s.afterTLS.Add(1)
				}
			}
			return
		case "QUIT":
			say("221 Bye")
			return
		default:
			say("502 not implemented")
		}
	}
}

func (s *mailServer) target() collector.Target {
	return collector.Target{
		Kind: collector.TargetHostList, Ref: "test", OwnershipProven: true,
		Params: map[string]string{collector.ParamHosts: "127.0.0.1:" + strconv.Itoa(s.port)},
	}
}

func collect(t *testing.T, d collector.Deps, target collector.Target) *recorder {
	t.Helper()
	p, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	var r recorder
	if err := p.Collect(context.Background(), target, &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

func smtpPayload(t *testing.T, o model.Observation) payload.SMTPStartTLS {
	t.Helper()
	var p payload.SMTPStartTLS
	if o.Kind != model.ObsSMTPStartTLS || o.Source != Name || o.PayloadVersion != payload.SMTPStartTLSVersion {
		t.Fatalf("observation %+v", o)
	}
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestStartTLSIsExamined(t *testing.T) {
	srv := (&mailServer{tls: &tls.Config{
		Certificates: []tls.Certificate{certificate(t)}, MinVersion: tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519},
	}}).start(t)
	r := collect(t, deps(t, srv.port), srv.target())
	if len(r.errors) != 0 || len(r.observations) != 2 {
		t.Fatalf("observations %+v, errors %+v", r.observations, r.errors)
	}
	p := smtpPayload(t, r.observations[0])
	if p.Host != "127.0.0.1" || p.Port != srv.port || !p.StartTLSOffered || p.TLS == nil || p.TLS.IP != "127.0.0.1" {
		t.Fatalf("payload %+v", p)
	}
	if p.TLS.DefaultNegotiation == nil || p.TLS.DefaultNegotiation.Group != "X25519MLKEM768" ||
		!slices.Equal(p.TLS.GroupsSupported, []string{"X25519MLKEM768", "X25519"}) ||
		!slices.Equal(p.TLS.VersionsSupported, []string{"TLS1.2", "TLS1.3"}) || p.TLS.ALPN != "" {
		t.Errorf("TLS %+v", p.TLS)
	}
	cert := r.observations[1]
	var c payload.Certificate
	if err := json.Unmarshal(cert.Payload, &c); err != nil {
		t.Fatal(err)
	}
	if cert.Kind != model.ObsCertificate || cert.Source != Name || cert.Subject.Port != srv.port || c.Position != payload.PositionLeaf {
		t.Errorf("certificate observation %+v", cert)
	}
	if got := srv.helo.Load(); got != "EHLO probe.test" {
		t.Errorf("the server saw %q", got)
	}
	// Nothing is sent inside the TLS session: no AUTH, no mail.
	if srv.afterTLS.Load() != 0 {
		t.Errorf("%d commands were sent after the handshake", srv.afterTLS.Load())
	}
	// One plain session, then one upgraded connection per handshake.
	if srv.sessions.Load() != srv.upgrades.Load()+1 {
		t.Errorf("%d sessions, %d upgrades", srv.sessions.Load(), srv.upgrades.Load())
	}
}

func TestNoStartTLS(t *testing.T) {
	srv := (&mailServer{ehlo: []string{"PIPELINING", "8BITMIME"}}).start(t)
	r := collect(t, deps(t, srv.port), srv.target())
	if len(r.errors) != 0 || len(r.observations) != 1 {
		t.Fatalf("observations %+v, errors %+v", r.observations, r.errors)
	}
	if p := smtpPayload(t, r.observations[0]); p.StartTLSOffered || p.TLS != nil {
		t.Errorf("payload %+v", p)
	}
	if srv.sessions.Load() != 1 {
		t.Errorf("%d sessions, want 1", srv.sessions.Load())
	}
}

func TestFailures(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	raw := func(banner string) int {
		l, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = l.Close() })
		go func() {
			for {
				c, err := l.Accept()
				if err != nil {
					return
				}
				_, _ = c.Write([]byte(banner))
				_ = c.Close()
			}
		}()
		return l.Addr().(*net.TCPAddr).Port
	}
	for name, tc := range map[string]struct {
		port         int
		want         string
		observations int // STARTTLS offered but unusable is still an observation
	}{
		"nothing listening":  {refused, "unreachable", 0},
		"an SSH server":      {raw("SSH-2.0-OpenSSH_9.9\r\n"), "not an SMTP reply", 0},
		"hangs up":           {raw(""), "read greeting", 0},
		"busy":               {(&mailServer{greeting: "554 no service"}).start(t).port, "greeting is 554", 0},
		"endless greeting":   {raw(strings.Repeat("220-hello\r\n", 500)), "longer than 128 lines", 0},
		"STARTTLS refused":   {(&mailServer{startTLS: "454 TLS not available"}).start(t).port, "after STARTTLS: ", 1},
		"handshake hangs up": {(&mailServer{}).start(t).port, "after STARTTLS: ", 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			target := collector.Target{
				Kind: collector.TargetHostList, Ref: "test", OwnershipProven: true,
				Params: map[string]string{collector.ParamHosts: "127.0.0.1:" + strconv.Itoa(tc.port)},
			}
			r := collect(t, deps(t, tc.port), target)
			if len(r.observations) != tc.observations || len(r.errors) == 0 || !strings.Contains(r.errors[0].Message, tc.want) {
				t.Fatalf("observations %+v, errors %+v, want an error containing %q", r.observations, r.errors, tc.want)
			}
			if e := r.errors[0]; e.Source != Name || e.Subject.Port != tc.port || e.At.IsZero() {
				t.Errorf("error %+v", e)
			}
			if tc.observations == 1 {
				if p := smtpPayload(t, r.observations[0]); !p.StartTLSOffered || p.TLS != nil {
					t.Errorf("payload %+v", p)
				}
			}
		})
	}
}

type fakeMX struct {
	hosts []string
	err   error
	asked []string
}

func (f *fakeMX) MX(_ context.Context, domain string) ([]string, error) {
	f.asked = append(f.asked, domain)
	return f.hosts, f.err
}

func TestMailHostsOfADomain(t *testing.T) {
	srv := (&mailServer{ehlo: []string{"8BITMIME"}}).start(t)
	d := deps(t, srv.port)
	target := collector.Target{
		Kind: collector.TargetDomain, Ref: "example.test", OwnershipProven: true,
		Params: map[string]string{collector.ParamPorts: "443", collector.ParamDiscover: "true"},
	}
	run := func(mx mxResolver, target collector.Target) *recorder {
		p, err := New(d)
		if err != nil {
			t.Fatal(err)
		}
		p.mx = mx
		var r recorder
		if err := p.Collect(context.Background(), target, &r); err != nil {
			t.Fatal(err)
		}
		return &r
	}

	mx := &fakeMX{hosts: []string{"127.0.0.1", "localhost"}}
	r := run(mx, target)
	if len(r.errors) != 0 || len(r.observations) != 2 || !slices.Equal(mx.asked, []string{"example.test"}) {
		t.Fatalf("observations %+v, errors %+v, asked %v", r.observations, r.errors, mx.asked)
	}

	// A port also listed as an SSH port belongs to the SSH probe.
	both := d
	both.Scan.SSHPorts = []int{srv.port}
	p, err := New(both)
	if err != nil {
		t.Fatal(err)
	}
	p.mx = &fakeMX{hosts: []string{"127.0.0.1"}}
	var claimed recorder
	if err := p.Collect(context.Background(), target, &claimed); err != nil || len(claimed.observations)+len(claimed.errors) != 0 {
		t.Errorf("port in both lists: %v, observations %+v, errors %+v", err, claimed.observations, claimed.errors)
	}

	// Without discovery the mail hosts are not looked up.
	quiet := &fakeMX{hosts: []string{"127.0.0.1"}}
	off := target
	off.Params = map[string]string{collector.ParamPorts: "443"}
	if r := run(quiet, off); len(quiet.asked) != 0 || len(r.observations) != 0 {
		t.Errorf("discovery off: asked %v, observations %+v", quiet.asked, r.observations)
	}

	// A failed lookup is reported; the scan goes on.
	r = run(&fakeMX{err: errors.New("resolver 192.0.2.1:53 answered SERVFAIL")}, target)
	if len(r.errors) != 1 || !strings.Contains(r.errors[0].Message, "SERVFAIL") || r.errors[0].Subject != (model.SubjectRef{Host: "example.test"}) {
		t.Errorf("failed lookup: %+v", r.errors)
	}
	r = run(nil, target)
	if len(r.errors) != 1 || !strings.Contains(r.errors[0].Message, "CRYPTOMAP_DNS_RESOLVERS") {
		t.Errorf("no resolver: %+v", r.errors)
	}
}

func TestRefusals(t *testing.T) {
	p, err := New(deps(t, 25))
	if err != nil {
		t.Fatal(err)
	}
	var r recorder
	target := collector.Target{Kind: collector.TargetDomain, Ref: "example.com", Params: map[string]string{collector.ParamPorts: "25"}}
	if err := p.Collect(context.Background(), target, &r); !errors.Is(err, collector.ErrOwnershipNotProven) {
		t.Errorf("without ownership proof: got %v", err)
	}
	target.OwnershipProven = true
	target.Params[collector.ParamPorts] = "smtp"
	if err := p.Collect(context.Background(), target, &r); err == nil || !strings.Contains(err.Error(), "not a port") {
		t.Errorf("bad port: got %v", err)
	}
	for name, edit := range map[string]func(*config.Scan){
		"no HELO name":      func(c *config.Scan) { c.SMTPHeloName = "" },
		"HELO line break":   func(c *config.Scan) { c.SMTPHeloName = "a\r\nMAIL FROM:<x>" },
		"HELO with a space": func(c *config.Scan) { c.SMTPHeloName = "a b" },
		"no timeout":        func(c *config.Scan) { c.Timeout = 0 },
		"bad resolver":      func(c *config.Scan) { c.DNSResolvers = []string{"nowhere"} },
	} {
		d := deps(t, 25)
		edit(&d.Scan)
		if _, err := New(d); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestCancellation(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() { time.Sleep(3 * time.Second); _ = c.Close() }()
		}
	}()
	port := l.Addr().(*net.TCPAddr).Port
	p, err := New(deps(t, port))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	var r recorder
	start := time.Now()
	target := collector.Target{
		Kind: collector.TargetHostList, Ref: "test", OwnershipProven: true,
		Params: map[string]string{collector.ParamHosts: "127.0.0.1:" + strconv.Itoa(port)},
	}
	if err := p.Collect(ctx, target, &r); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	if time.Since(start) > time.Second || len(r.errors)+len(r.observations) != 0 {
		t.Errorf("took %s, emitted %+v", time.Since(start), r.errors)
	}
}

// A server that stalls in the dialogue before STARTTLS must not hold a
// cancelled scan until the connection times out.
func TestCancellationBeforeStartTLS(t *testing.T) {
	srv := (&mailServer{hangFrom: 2}).start(t)
	d := deps(t, srv.port)
	d.Scan.Timeout = config.Duration(4 * time.Second)
	p, err := New(d)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(300*time.Millisecond, cancel)
	var r recorder
	start := time.Now()
	if err := p.Collect(ctx, srv.target(), &r); !errors.Is(err, context.Canceled) {
		t.Errorf("got %v, want context.Canceled", err)
	}
	if time.Since(start) > 2*time.Second || srv.sessions.Load() < 2 || len(r.errors)+len(r.observations) != 0 {
		t.Errorf("took %s over %d sessions, emitted %+v", time.Since(start), srv.sessions.Load(), r.errors)
	}
}

// The greeting session and the handshakes that follow count against the same
// per-host rate limit.
func TestOneRateLimitPerHost(t *testing.T) {
	srv := (&mailServer{tls: &tls.Config{Certificates: []tls.Certificate{certificate(t)}, MinVersion: tls.VersionTLS12}}).start(t)
	d := deps(t, srv.port)
	d.Scan.RatePerHost = 20 // one connection every 50 ms
	start := time.Now()
	r := collect(t, d, srv.target())
	if len(r.errors) != 0 {
		t.Fatalf("errors %+v", r.errors)
	}
	if n, took := srv.sessions.Load(), time.Since(start); n < 3 || took < time.Duration(n-1)*50*time.Millisecond {
		t.Errorf("%d connections in %s: closer together than the limit allows", n, took)
	}
}

func TestReadReply(t *testing.T) {
	for name, tc := range map[string]struct {
		in    string
		code  int
		lines int
		err   string
	}{
		"single":        {"220 ready\r\n", 220, 1, ""},
		"code only":     {"220\r\n", 220, 1, ""},
		"multi-line":    {"250-a\r\n250-STARTTLS\r\n250 HELP\r\n", 250, 3, ""},
		"code changes":  {"250-a\r\n220 b\r\n", 0, 0, "changes"},
		"not digits":    {"HTTP/1.1 400\r\n", 0, 0, "not an SMTP reply"},
		"bad separator": {"220_x\r\n", 0, 0, "not an SMTP reply"},
		"short":         {"22\r\n", 0, 0, "not an SMTP reply"},
		"cut off":       {"250-a\r\n", 0, 0, "EOF"},
		"long line":     {"220 " + strings.Repeat("x", 5000) + "\r\n", 0, 0, "longer than 2048"},
	} {
		got, err := readReply(bufio.NewReader(strings.NewReader(tc.in)))
		if (err == nil) != (tc.err == "") || (err != nil && !strings.Contains(err.Error(), tc.err)) || got.code != tc.code || len(got.lines) != tc.lines {
			t.Errorf("%s: got %+v, %v", name, got, err)
		}
	}
}

// A server that pipelines data behind its reply to STARTTLS is refused.
func TestStartTLSRejectsInjectedData(t *testing.T) {
	client, server := net.Pipe()
	defer func() { _ = client.Close() }()
	go func() {
		defer func() { _ = server.Close() }()
		r := bufio.NewReader(server)
		_, _ = server.Write([]byte("220 mail.test\r\n"))
		_, _ = r.ReadString('\n')
		_, _ = server.Write([]byte("250-mail.test\r\n250 STARTTLS\r\n"))
		_, _ = r.ReadString('\n')
		_, _ = server.Write([]byte("220 go ahead\r\n250 injected\r\n"))
	}()
	if err := startTLS(client, "probe.test"); err == nil || !strings.Contains(err.Error(), "sent data after") {
		t.Errorf("got %v", err)
	}
}
