package sshprobe

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

const clientBanner = "SSH-2.0-cryptomap_test"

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

func scanConfig(port int) config.Scan {
	return config.Scan{
		Timeout: config.Duration(2 * time.Second), Concurrency: 4, RatePerHost: 1000,
		SSHClientBanner: clientBanner, SSHPorts: []int{port},
	}
}

// serve runs handle on every connection to a loopback listener.
func serve(t *testing.T, handle func(net.Conn)) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { defer func() { _ = c.Close() }(); handle(c) }()
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func collect(t *testing.T, port int) *recorder {
	t.Helper()
	p, err := New(collector.Deps{Scan: scanConfig(port)})
	if err != nil {
		t.Fatal(err)
	}
	var r recorder
	target := collector.Target{
		Kind: collector.TargetHostList, Ref: "test", OwnershipProven: true,
		Params: map[string]string{collector.ParamHosts: "127.0.0.1:" + strconv.Itoa(port)},
	}
	if err := p.Collect(context.Background(), target, &r); err != nil {
		t.Fatal(err)
	}
	return &r
}

func TestCollect(t *testing.T) {
	var sawClient atomic.Value
	port := serve(t, func(c net.Conn) {
		_, _ = c.Write([]byte("Authorized use only\r\nSSH-2.0-OpenSSH_9.9\r\n"))
		_, _ = c.Write(packet(kexPayload(
			"mlkem768x25519-sha256,curve25519-sha256", "ssh-ed25519", "aes256-ctr", "aes128-ctr",
			"hmac-sha2-256", "hmac-sha1", "none", "none")))
		line, _ := bufio.NewReader(c).ReadString('\n')
		sawClient.Store(line)
	})
	r := collect(t, port)
	if len(r.errors) != 0 || len(r.observations) != 1 {
		t.Fatalf("observations %+v, errors %+v", r.observations, r.errors)
	}
	o := r.observations[0]
	if o.Source != Name || o.Kind != model.ObsSSHKexInit || o.PayloadVersion != payload.SSHKexInitVersion ||
		o.Subject != (model.SubjectRef{Host: "127.0.0.1", Port: port}) || o.ObservedAt.IsZero() {
		t.Errorf("observation %+v", o)
	}
	var got payload.SSHKexInit
	if err := json.Unmarshal(o.Payload, &got); err != nil {
		t.Fatal(err)
	}
	if got.Host != "127.0.0.1" || got.Port != port || got.Banner != "SSH-2.0-OpenSSH_9.9" ||
		!slices.Equal(got.Kex, []string{"mlkem768x25519-sha256", "curve25519-sha256"}) ||
		!slices.Equal(got.HostKey, []string{"ssh-ed25519"}) ||
		!slices.Equal(got.CiphersC2S, []string{"aes256-ctr"}) || !slices.Equal(got.MACsC2S, []string{"hmac-sha2-256"}) {
		t.Errorf("payload %+v", got)
	}
	deadline := time.Now().Add(2 * time.Second)
	for sawClient.Load() == nil && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if sawClient.Load() != clientBanner+"\r\n" {
		t.Errorf("the server saw %q, want the configured banner", sawClient.Load())
	}
}

func TestCollectReportsFailures(t *testing.T) {
	closed := serve(t, func(net.Conn) {})
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	refused := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	for name, tc := range map[string]struct {
		port int
		want string
	}{
		"nothing listening": {refused, "unreachable"},
		"hangs up":          {closed, "not an SSH server"},
		"an SMTP server": {serve(t, func(c net.Conn) {
			_, _ = c.Write([]byte("220 mail.example.com ESMTP\r\n"))
		}), "not an SSH server"},
		"SSH 1 only": {serve(t, func(c net.Conn) {
			_, _ = c.Write([]byte("SSH-1.5-old\r\n"))
		}), `speaks "SSH-1.5-old"`},
		"garbage after the banner": {serve(t, func(c net.Conn) {
			_, _ = c.Write([]byte("SSH-2.0-x\r\nnot a packet at all"))
		}), "first packet"},
		"another message first": {serve(t, func(c net.Conn) {
			_, _ = c.Write(append([]byte("SSH-2.0-x\r\n"), packet(append([]byte{2}, make([]byte, 20)...))...))
		}), "message type 2"},
		"silent": {serve(t, func(net.Conn) { time.Sleep(3 * time.Second) }), "not an SSH server"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			r := collect(t, tc.port)
			if len(r.observations) != 0 || len(r.errors) != 1 || !strings.Contains(r.errors[0].Message, tc.want) {
				t.Fatalf("observations %+v, errors %+v, want one error containing %q", r.observations, r.errors, tc.want)
			}
			if e := r.errors[0]; e.Source != Name || e.Subject.Port != tc.port || e.At.IsZero() {
				t.Errorf("error %+v", e)
			}
		})
	}
}

func TestCollectOnlySSHPorts(t *testing.T) {
	var connections atomic.Int32
	port := serve(t, func(net.Conn) { connections.Add(1) })
	cfg := scanConfig(22)
	p, err := New(collector.Deps{Scan: cfg})
	if err != nil {
		t.Fatal(err)
	}
	var r recorder
	target := collector.Target{
		Kind: collector.TargetHostList, Ref: "test", OwnershipProven: true,
		Params: map[string]string{collector.ParamHosts: "127.0.0.1:" + strconv.Itoa(port)},
	}
	if err := p.Collect(context.Background(), target, &r); err != nil {
		t.Fatal(err)
	}
	if connections.Load() != 0 || len(r.errors)+len(r.observations) != 0 {
		t.Errorf("a port that is not an SSH port was probed: %+v", r.errors)
	}
}

func TestCollectRefusals(t *testing.T) {
	p, err := New(collector.Deps{Scan: scanConfig(22)})
	if err != nil {
		t.Fatal(err)
	}
	var r recorder
	target := collector.Target{Kind: collector.TargetDomain, Ref: "example.com", Params: map[string]string{collector.ParamPorts: "22"}}
	if err := p.Collect(context.Background(), target, &r); !errors.Is(err, collector.ErrOwnershipNotProven) {
		t.Errorf("without ownership proof: got %v", err)
	}
	target.OwnershipProven = true
	target.Params[collector.ParamPorts] = "ssh"
	if err := p.Collect(context.Background(), target, &r); err == nil || !strings.Contains(err.Error(), "not a port") {
		t.Errorf("bad port: got %v", err)
	}
}

func TestCancellation(t *testing.T) {
	port := serve(t, func(net.Conn) { time.Sleep(3 * time.Second) })
	p, err := New(collector.Deps{Scan: scanConfig(port)})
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

func TestNewRejectsBadConfig(t *testing.T) {
	for name, edit := range map[string]func(*config.Scan){
		"no banner":        func(c *config.Scan) { c.SSHClientBanner = "" },
		"not SSH-2.0":      func(c *config.Scan) { c.SSHClientBanner = "cryptomap" },
		"no version":       func(c *config.Scan) { c.SSHClientBanner = "SSH-2.0-" },
		"line break":       func(c *config.Scan) { c.SSHClientBanner = "SSH-2.0-x\r\nSSH-2.0-y" },
		"too long":         func(c *config.Scan) { c.SSHClientBanner = "SSH-2.0-" + strings.Repeat("x", 250) },
		"no timeout":       func(c *config.Scan) { c.Timeout = 0 },
		"zero concurrency": func(c *config.Scan) { c.Concurrency = 0 },
	} {
		cfg := scanConfig(22)
		edit(&cfg)
		if _, err := New(collector.Deps{Scan: cfg}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
