// Package sshprobe is the external.ssh collector: it reads an SSH server's
// identification string and its SSH_MSG_KEXINIT, the plaintext message in
// which the server lists every algorithm it supports (RFC 4253 §4.2, §7.1;
// docs/ARCHITECTURE.md §6.2). No key exchange is performed and nothing is
// authenticated.
//
// It reports the lists as sent. Deciding which names are quantum-safe is the
// classifier's job.
package sshprobe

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
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
	"github.com/Parag08/cryptomap/internal/netguard"
)

// Name is the collector's name in the registry and in Observation.Source.
const Name = "external.ssh"

func init() {
	collector.Register(collector.Registration{
		Name:  Name,
		Kinds: []collector.TargetKind{collector.TargetDomain, collector.TargetHostList},
		New:   func(d collector.Deps) (collector.Collector, error) { return New(d) },
	})
}

// Prober is the external.ssh collector.
type Prober struct {
	scan       config.Scan
	run        *external.Runner
	banner     string
	publicOnly bool
	now        func() time.Time
}

// New builds the collector from the scan configuration.
func New(d collector.Deps) (*Prober, error) {
	run, err := external.NewRunner(d.Scan)
	if err != nil {
		return nil, err
	}
	b := d.Scan.SSHClientBanner
	// RFC 4253 §4.2: "SSH-2.0-softwareversion", printable US-ASCII, at most
	// 255 bytes with CR LF.
	ok := strings.HasPrefix(b, "SSH-2.0-") && len(b) > len("SSH-2.0-") && len(b) <= maxBannerLine-2
	for _, c := range []byte(b) {
		ok = ok && c >= ' ' && c < 0x7f
	}
	if !ok {
		return nil, errors.New(`CRYPTOMAP_SSH_CLIENT_BANNER must be "SSH-2.0-" and a software version, in printable ASCII`)
	}
	return &Prober{scan: d.Scan, run: run, banner: b, publicOnly: d.PublicOnly, now: time.Now}, nil
}

// Name implements collector.Collector.
func (p *Prober) Name() string { return Name }

// Collect probes every SSH endpoint of the target. A host that is down or
// does not speak SSH is reported through emit.Error.
func (p *Prober) Collect(ctx context.Context, t collector.Target, emit collector.Emitter) error {
	if !t.OwnershipProven {
		return collector.ErrOwnershipNotProven
	}
	endpoints, err := external.Endpoints(t, p.scan, external.SSH)
	if err != nil {
		return fmt.Errorf("ssh probe: %w", err)
	}
	return p.run.Each(ctx, endpoints, emit, p.probe)
}

func (p *Prober) probe(ctx context.Context, e external.Endpoint) ([]model.Observation, []model.ScanError) {
	body, err := p.exchange(ctx, e)
	if ctx.Err() != nil {
		return nil, nil
	}
	at := p.now()
	if err != nil {
		return nil, []model.ScanError{{Source: Name, Subject: e.Subject(), At: at, Message: err.Error()}}
	}
	raw, err := json.Marshal(body)
	if err != nil { // unreachable: strings and numbers only
		return nil, []model.ScanError{{Source: Name, Subject: e.Subject(), At: at, Message: err.Error()}}
	}
	return []model.Observation{{
		Source: Name, ObservedAt: at, Subject: e.Subject(),
		Kind: model.ObsSSHKexInit, PayloadVersion: payload.SSHKexInitVersion, Payload: raw,
	}}, nil
}

// exchange connects, swaps identification strings, reads the server's first
// packet and hangs up.
func (p *Prober) exchange(ctx context.Context, e external.Endpoint) (payload.SSHKexInit, error) {
	out := payload.SSHKexInit{Host: e.Host, Port: e.Port}
	if err := p.run.Wait(ctx, e.Host); err != nil {
		return out, err
	}
	ctx, cancel := context.WithTimeout(ctx, p.run.Timeout)
	defer cancel()
	var d net.Dialer
	if p.publicOnly {
		d.Control = netguard.PublicControl
	}
	conn, err := d.DialContext(ctx, "tcp", e.Addr())
	if err != nil {
		return out, fmt.Errorf("unreachable: %w", err)
	}
	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() }) // unblocks the reads on cancellation
	defer stop()

	r := bufio.NewReader(conn)
	banner, err := readBanner(r)
	if err != nil {
		return out, fmt.Errorf("not an SSH server: no identification string: %w", err)
	}
	out.Banner = banner
	// "SSH-1.99-" is a server that speaks 2.0 and also 1.x (§5.1).
	if !strings.HasPrefix(banner, "SSH-2.0-") && !strings.HasPrefix(banner, "SSH-1.99-") {
		return out, fmt.Errorf("the server speaks %q, not SSH protocol 2", banner)
	}
	if _, err := conn.Write([]byte(p.banner + "\r\n")); err != nil {
		return out, fmt.Errorf("send identification string: %w", err)
	}
	packet, err := readPacket(r)
	if err != nil {
		return out, fmt.Errorf("read the server's first packet: %w", err)
	}
	k, err := ParseKexInit(packet)
	if err != nil {
		return out, fmt.Errorf("the server's first packet: %w", err)
	}
	out.Kex, out.HostKey, out.CiphersC2S, out.MACsC2S = k.Kex, k.HostKey, k.CiphersC2S, k.MACsC2S
	return out, nil
}
