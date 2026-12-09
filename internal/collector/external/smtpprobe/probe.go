// Package smtpprobe is the external.smtp collector: it connects to a mail
// server, sends EHLO, and when STARTTLS is offered upgrades the connection
// and examines its TLS layer with the TLS probe (docs/ARCHITECTURE.md §6.2).
// It sends no mail and does not authenticate.
//
// For a domain target with discovery on, it also probes the domain's mail
// hosts (MX records) on CRYPTOMAP_SCAN_SMTP_PORTS.
package smtpprobe

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/collector/external"
	"github.com/Parag08/cryptomap/internal/collector/external/dns"
	"github.com/Parag08/cryptomap/internal/collector/external/tlsprobe"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
	"github.com/Parag08/cryptomap/internal/netguard"
)

// Name is the collector's name in the registry and in Observation.Source.
const Name = "external.smtp"

func init() {
	collector.Register(collector.Registration{
		Name:  Name,
		Kinds: []collector.TargetKind{collector.TargetDomain, collector.TargetHostList},
		New:   func(d collector.Deps) (collector.Collector, error) { return New(d) },
	})
}

// mxResolver finds a domain's mail hosts (dns.Resolver).
type mxResolver interface {
	MX(ctx context.Context, domain string) ([]string, error)
}

// Prober is the external.smtp collector.
type Prober struct {
	scan config.Scan
	run  *external.Runner
	tls  *tlsprobe.Prober
	mx         mxResolver // nil when no resolver is configured
	helo       string
	publicOnly bool
	now        func() time.Time
}

// New builds the collector from the scan configuration.
func New(d collector.Deps) (*Prober, error) {
	run, err := external.NewRunner(d.Scan)
	if err != nil {
		return nil, err
	}
	tlsProber, err := tlsprobe.New(d)
	if err != nil {
		return nil, err
	}
	p := &Prober{scan: d.Scan, run: run, tls: tlsProber, helo: d.Scan.SMTPHeloName, publicOnly: d.PublicOnly, now: time.Now}
	// The name goes on the wire in a command line.
	if p.helo == "" || len(p.helo) > 255 || strings.ContainsFunc(p.helo, func(r rune) bool {
		return (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') && (r < '0' || r > '9') && !strings.ContainsRune("-.:[]", r)
	}) {
		return nil, errors.New("CRYPTOMAP_SMTP_HELO_NAME must be a host name or an address literal")
	}
	if len(d.Scan.DNSResolvers) > 0 {
		r, err := dns.New(d.Scan)
		if err != nil {
			return nil, err
		}
		p.mx = r
	}
	return p, nil
}

// Name implements collector.Collector.
func (p *Prober) Name() string { return Name }

// Collect probes every SMTP endpoint of the target, and the mail hosts of a
// domain whose scan discovers hosts.
func (p *Prober) Collect(ctx context.Context, t collector.Target, emit collector.Emitter) error {
	if !t.OwnershipProven {
		return collector.ErrOwnershipNotProven
	}
	endpoints, err := external.Endpoints(t, p.scan, external.SMTP)
	if err != nil {
		return fmt.Errorf("smtp probe: %w", err)
	}
	if t.Kind == collector.TargetDomain && t.Params[collector.ParamDiscover] == "true" {
		hosts, err := p.mailHosts(ctx, t.Ref)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			emit.Error(model.ScanError{Source: Name, Subject: model.SubjectRef{Host: t.Ref}, At: p.now(), Message: err.Error()})
		}
		seen := map[external.Endpoint]bool{}
		for _, e := range endpoints {
			seen[e] = true
		}
		for _, host := range hosts {
			for _, port := range p.scan.SMTPPorts {
				// A port also in CRYPTOMAP_SCAN_SSH_PORTS is the SSH probe's.
				if external.ProtocolOf(p.scan, port) != external.SMTP {
					continue
				}
				if e := (external.Endpoint{Host: host, Port: port}); !seen[e] {
					seen[e] = true
					endpoints = append(endpoints, e)
				}
			}
		}
	}
	return p.run.Each(ctx, endpoints, emit, p.probe)
}

func (p *Prober) mailHosts(ctx context.Context, domain string) ([]string, error) {
	if p.mx == nil {
		return nil, errors.New("mail hosts not looked up: CRYPTOMAP_DNS_RESOLVERS is empty")
	}
	return p.mx.MX(ctx, domain)
}

func (p *Prober) probe(ctx context.Context, e external.Endpoint) ([]model.Observation, []model.ScanError) {
	var errs []model.ScanError
	fail := func(msg string) {
		errs = append(errs, model.ScanError{Source: Name, Subject: e.Subject(), At: p.now(), Message: msg})
	}
	offered, ip, err := p.greet(ctx, e)
	if ctx.Err() != nil {
		return nil, nil
	}
	if err != nil {
		fail(err.Error())
		return nil, errs
	}
	body := payload.SMTPStartTLS{Host: e.Host, Port: e.Port, StartTLSOffered: offered}
	var certs []payload.Certificate
	if offered {
		res, problems := p.tls.Examine(ctx, e, ip, func(_ context.Context, conn net.Conn) error { return startTLS(conn, p.helo) })
		if ctx.Err() != nil {
			return nil, nil
		}
		for _, msg := range problems {
			fail("after STARTTLS: " + msg)
		}
		if res != nil {
			body.TLS, certs = &res.Handshake, res.Certificates
		}
	}
	at := p.now()
	observations := []model.Observation{observation(e, at, model.ObsSMTPStartTLS, payload.SMTPStartTLSVersion, body)}
	for _, c := range certs {
		observations = append(observations, observation(e, at, model.ObsCertificate, payload.CertificateVersion, c))
	}
	return observations, errs
}

// greet opens a session to learn whether STARTTLS is offered, and ends it. It
// also returns the address it reached: a mail host can have several, and the
// handshakes must go to the server that made the offer.
func (p *Prober) greet(ctx context.Context, e external.Endpoint) (offered bool, ip string, err error) {
	if err := p.tls.Wait(ctx, e.Host); err != nil {
		return false, "", err
	}
	ctx, cancel := context.WithTimeout(ctx, p.run.Timeout)
	defer cancel()
	var d net.Dialer
	if p.publicOnly {
		d.Control = netguard.PublicControl
	}
	conn, err := d.DialContext(ctx, "tcp", e.Addr())
	if err != nil {
		return false, "", fmt.Errorf("unreachable: %w", err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() }) // unblocks the reads on cancellation
	defer stop()
	if tcp, ok := conn.RemoteAddr().(*net.TCPAddr); ok {
		ip = tcp.IP.String()
	}
	offered, err = hello(conn, bufio.NewReader(conn), p.helo)
	if err != nil {
		return false, "", fmt.Errorf("not an SMTP server: %w", err)
	}
	_, _ = conn.Write([]byte("QUIT\r\n"))
	return offered, ip, nil
}

func observation(e external.Endpoint, at time.Time, kind model.ObsKind, version int, body any) model.Observation {
	raw, err := json.Marshal(body)
	if err != nil { // unreachable: strings, numbers and times only
		raw = []byte("{}")
	}
	return model.Observation{Source: Name, ObservedAt: at, Subject: e.Subject(), Kind: kind, PayloadVersion: version, Payload: raw}
}
