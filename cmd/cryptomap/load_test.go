//go:build load

package main

import (
	"cmp"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Parag08/cryptomap/internal/export"
)

func loadInt(t *testing.T, name string, def int) int {
	t.Helper()
	n, err := strconv.Atoi(cmp.Or(os.Getenv(name), strconv.Itoa(def)))
	if err != nil || n < 0 {
		t.Fatalf("%s must be a whole number", name)
	}
	return n
}

// The PRD's performance target: an external scan of 500 hosts in under ten
// minutes at the default concurrency, rate limit and timeout. `make load-test`
// runs it; docs/benchmarks.md records the result.
//
// The hosts are TLS servers on 500 loopback addresses, each a host of its own
// for the per-host rate limit. LOAD_LATENCY_MS delays every connection, as a
// network would, and LOAD_SILENT of the hosts accept connections and never
// answer, so every probe of them runs into the timeout.
func TestLoadExternalScan(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs the whole of 127.0.0.0/8 on loopback, as on Linux")
	}
	hosts := loadInt(t, "LOAD_HOSTS", 500)
	silent := loadInt(t, "LOAD_SILENT", 25)
	latency := time.Duration(loadInt(t, "LOAD_LATENCY_MS", 50)) * time.Millisecond
	limit := time.Duration(loadInt(t, "LOAD_LIMIT_SECONDS", 600)) * time.Second
	if silent > hosts || hosts > 60000 {
		t.Fatalf("LOAD_SILENT (%d) must not exceed LOAD_HOSTS (%d)", silent, hosts)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "load.test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	conf := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}

	var lines strings.Builder
	for i := range hosts {
		ip := fmt.Sprintf("127.%d.%d.%d", 1+i/(250*250), i/250%250, 1+i%250)
		ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
		if err != nil {
			t.Fatalf("listen on %s: %v", ip, err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		lines.WriteString(ln.Addr().String() + "\n")
		go func(quiet bool) {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				go func() {
					defer func() { _ = c.Close() }()
					time.Sleep(latency)
					if quiet {
						_ = c.SetReadDeadline(time.Now().Add(limit))
						_, _ = c.Read(make([]byte, 1)) // until the scanner gives up
						return
					}
					s := tls.Server(c, conf)
					_ = s.SetDeadline(time.Now().Add(time.Minute))
					if s.Handshake() == nil {
						_, _ = s.Read(make([]byte, 1))
					}
				}()
			}
		}(i < silent)
	}

	t.Setenv("CRYPTOMAP_ENV", "production")
	out := filepath.Join(t.TempDir(), "report.json")
	start := time.Now()
	if _, err := run(t, "scan", "domain", "load.test", "--i-own-this", "--db=false",
		"--hosts", hostsFile(t, lines.String()), "--format", "json", "--out", out); err != nil {
		t.Fatalf("scan: %v", err)
	}
	took := time.Since(start)

	raw, err := os.ReadFile(out) //nolint:gosec // a file this test wrote
	if err != nil {
		t.Fatal(err)
	}
	var rep export.Report
	if err := json.Unmarshal(raw, &rep); err != nil {
		t.Fatal(err)
	}
	endpoints := 0
	for _, a := range rep.Assets {
		if a.Type == "endpoint" {
			endpoints++
		}
	}
	t.Logf("hosts=%d silent=%d latency=%s cpus=%d: %s, %d endpoints, %d findings, %d errors",
		hosts, silent, latency, runtime.NumCPU(), took.Round(time.Second), endpoints, len(rep.Findings), len(rep.Errors))
	if endpoints != hosts-silent {
		t.Errorf("%d endpoints in the report, want the %d that answer", endpoints, hosts-silent)
	}
	if len(rep.Errors) < silent {
		t.Errorf("%d errors, want at least one for each of the %d silent hosts", len(rep.Errors), silent)
	}
	if took > limit {
		t.Errorf("the scan took %s, the target is %s", took, limit)
	}
}
