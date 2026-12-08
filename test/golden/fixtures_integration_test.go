//go:build integration

// Package golden_test scans the fixtures of test/fixtures end to end and
// compares the scored inventory with a golden file.
package golden_test

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"flag"
	"net"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/collector"
	_ "github.com/Parag08/cryptomap/internal/collector/all"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/findings"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/core/pipeline"
	"github.com/Parag08/cryptomap/internal/model"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const goldenFile = "fixtures-external.json"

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

// Every fixture (nginx, OpenSSH, Postfix), scanned through the collector registry and run
// through the core. Certificates are generated when the fixtures start, so
// fingerprints and times differ between runs; the test replaces them with
// stable names before comparing.
func TestFixturesExternalGolden(t *testing.T) {
	reg, err := classify.Load(data.FS(""), nil)
	if err != nil {
		t.Fatal(err)
	}
	engine, err := pipeline.New(data.FS(""), reg)
	if err != nil {
		t.Fatal(err)
	}
	fixtures := []struct {
		name, portVar, port string
		protocol            string // what the port is probed for; "" is TLS
	}{
		{"nginx-pq", "FIXTURE_NGINX_PQ_PORT", "18443", ""},
		{"nginx-classic", "FIXTURE_NGINX_CLASSIC_PORT", "18444", ""},
		{"nginx-legacy", "FIXTURE_NGINX_LEGACY_PORT", "18445", ""},
		{"openssh-new", "FIXTURE_OPENSSH_NEW_PORT", "18022", "ssh"},
		{"openssh-old", "FIXTURE_OPENSSH_OLD_PORT", "18023", "ssh"},
		{"postfix-smtp", "FIXTURE_POSTFIX_SMTP_PORT", "18025", "smtp"},
		{"postfix-submission", "FIXTURE_POSTFIX_SUBMISSION_PORT", "18587", "smtp"},
	}
	scan := config.Scan{
		Timeout: config.Duration(5 * time.Second), Concurrency: 4, RatePerHost: 1000,
		TLSProbeGroups:  []string{"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "X25519", "P-256", "P-384"},
		SSHClientBanner: "SSH-2.0-cryptomap_test", SMTPHeloName: "cryptomap.invalid",
	}
	for _, f := range fixtures {
		port, err := strconv.Atoi(cmp.Or(os.Getenv(f.portVar), f.port))
		if err != nil {
			t.Fatalf("%s: %v", f.portVar, err)
		}
		switch f.protocol {
		case "ssh":
			scan.SSHPorts = append(scan.SSHPorts, port)
		case "smtp":
			scan.SMTPPorts = append(scan.SMTPPorts, port)
		}
	}
	collectors, err := collector.For(collector.TargetHostList, collector.Deps{Algorithms: reg, Scan: scan})
	if err != nil {
		t.Fatal(err)
	}

	// The golden file names the fixtures, not the ports they happen to be on.
	names := map[string]string{}
	var rec recorder
	for _, f := range fixtures {
		addr := net.JoinHostPort("127.0.0.1", cmp.Or(os.Getenv(f.portVar), f.port))
		names[addr] = f.name
		target := collector.Target{
			Kind: collector.TargetHostList, Ref: "fixtures", OwnershipProven: true,
			Params: map[string]string{collector.ParamHosts: addr},
		}
		for _, c := range collectors {
			if err := c.Collect(context.Background(), target, &rec); err != nil {
				t.Fatalf("%s on %s (start the fixtures with `make fixtures-up`): %v", c.Name(), f.name, err)
			}
		}
	}
	if len(rec.errors) != 0 {
		t.Fatalf("scan errors (start the fixtures with `make fixtures-up`): %+v", rec.errors)
	}

	inv, errs := engine.Build(rec.observations, findings.Options{Now: time.Now(), CertExpiryWarnDays: 30, DefaultSecrecyYears: 10})
	if len(errs) != 0 {
		t.Fatalf("normalize: %v", errs)
	}
	got := stabilize(t, inv, names)

	if *update {
		if err := os.WriteFile(goldenFile, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(goldenFile)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the fixture scan differs from test/golden/%s; if the change is intended, run\n"+
			"  go test -tags=integration ./test/golden/ -update\n--- got ---\n%s", goldenFile, got)
	}
}

var sha256Hex = regexp.MustCompile(`\b[0-9a-f]{64}\b`)

// stabilize renders the inventory with everything that changes between runs
// replaced: fingerprints become the certificate's name, times become fixed
// and fixture addresses become fixture names. Lists are sorted again
// afterwards, because their order depended on the fingerprints.
func stabilize(t *testing.T, inv inventory.Inventory, names map[string]string) []byte {
	t.Helper()
	rename := map[string]string{}
	for _, a := range inv.Assets {
		if a.Type == model.AssetCertificate {
			rename[a.Natural] = "cert:" + a.Name
		}
	}
	// Each fixture has its own CA with the same subject; tell them apart by
	// the leaf they issued.
	for _, l := range inv.Links {
		if l.Relation == model.RelationIssuedBy {
			rename[l.To.Natural] += " (issuer of " + strings.TrimPrefix(rename[l.From.Natural], "cert:") + ")"
		}
	}
	for _, l := range inv.Links {
		if l.Relation == model.RelationUsesKey {
			rename[l.To.Natural] = "key-of:" + strings.TrimPrefix(rename[l.From.Natural], "cert:")
		}
	}
	text := func(s string) string {
		s = sha256Hex.ReplaceAllStringFunc(s, func(fp string) string { return cmp.Or(rename[fp], "sha256") })
		for addr, name := range names {
			s = strings.ReplaceAll(s, addr, name)
		}
		return s
	}
	ref := func(r *inventory.Ref) { r.Natural = text(r.Natural) }
	useKey := func(k *inventory.UseKey) { ref(&k.Asset) }

	for i := range inv.Assets {
		a := &inv.Assets[i]
		ref(&a.Ref)
		a.Name = text(a.Name)
		for _, label := range []string{inventory.LabelCertNotBefore, inventory.LabelCertNotAfter} {
			if _, ok := a.Labels[label]; ok {
				a.Labels[label] = "(time)"
			}
		}
	}
	for i := range inv.Uses {
		u := &inv.Uses[i]
		useKey(&u.UseKey)
		for j := range u.Evidence {
			u.Evidence[j].ObservedAt = time.Time{}
			u.Evidence[j].Excerpt = []byte(text(string(u.Evidence[j].Excerpt)))
		}
	}
	for i := range inv.Links {
		ref(&inv.Links[i].From)
		ref(&inv.Links[i].To)
	}
	for i := range inv.Findings {
		ref(&inv.Findings[i].Asset)
		for j := range inv.Findings[i].Uses {
			useKey(&inv.Findings[i].Uses[j])
		}
	}
	inv.Sort()
	out, err := json.MarshalIndent(inv, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return append(out, '\n')
}
