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
	"github.com/Parag08/cryptomap/internal/model/payload"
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
	engine, observations, names := scanFixtures(t)
	inv, errs := engine.Build(observations, findings.Options{Now: time.Now(), CertExpiryWarnDays: 30, DefaultSecrecyYears: 10})
	if len(errs) != 0 {
		t.Fatalf("normalize: %v", errs)
	}
	compare(t, goldenFile, stabilize(t, inv, names))
}

// The fixture scan together with an AWS account whose ACM certificate is the
// one nginx-classic serves, on a load balancer and a CloudFront distribution
// (ARCHITECTURE §5.4): the certificate is one asset with evidence from both
// sources. The AWS observations are built here in the shape the AWS
// collector emits them, from the certificate the probe saw, because the
// fixtures make their certificates when they start.
func TestCrossSourceGolden(t *testing.T) {
	engine, observations, names := scanFixtures(t)
	var leaf *payload.Certificate
	for _, o := range observations {
		var c payload.Certificate
		if o.Kind != model.ObsCertificate || names[net.JoinHostPort(o.Subject.Host, strconv.Itoa(o.Subject.Port))] != "nginx-classic" {
			continue
		}
		if err := json.Unmarshal(o.Payload, &c); err != nil {
			t.Fatal(err)
		}
		if c.Position == payload.PositionLeaf {
			leaf = &c
		}
	}
	if leaf == nil {
		t.Fatal("nginx-classic presented no leaf certificate")
	}
	const (
		account  = "123456789012"
		certARN  = "arn:aws:acm:us-east-1:" + account + ":certificate/0a1b2c3d-1111-4222-8333-444455556666"
		lbARN    = "arn:aws:elasticloadbalancing:us-east-1:" + account + ":loadbalancer/app/classic/50dc6c495c0c9188"
		listener = "arn:aws:elasticloadbalancing:us-east-1:" + account + ":listener/app/classic/50dc6c495c0c9188/0000000000000001"
		distARN  = "arn:aws:cloudfront::" + account + ":distribution/E2QWRUHEXAMPLE"
		kmsARN   = "arn:aws:kms:us-east-1:" + account + ":key/00000002-1111-4222-8333-444455556666"
	)
	notAfter := leaf.NotAfter
	// ACM spells "ECDSA-SHA256" as "SHA256WITHECDSA".
	key, hash, ok := strings.Cut(leaf.SigAlg, "-")
	if !ok {
		t.Fatalf("signature algorithm %q of nginx-classic's certificate", leaf.SigAlg)
	}
	aws := func(source string, kind model.ObsKind, arn string, p any) {
		raw, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		observations = append(observations, model.Observation{
			Source: source, ObservedAt: time.Now(), Subject: model.SubjectRef{ARN: arn}, Kind: kind, PayloadVersion: 1, Payload: raw,
		})
	}
	aws("aws.acm", model.ObsACMCert, certARN, payload.ACMCert{
		ARN: certARN, Region: "us-east-1", KeyAlgorithm: "RSA_2048", SignatureAlgorithm: hash + "WITH" + key, Domains: leaf.SANs,
		InUseBy: []string{lbARN}, NotAfter: &notAfter, Type: "IMPORTED", Status: "ISSUED",
		SHA256Cert: leaf.SHA256Cert, SHA256SPKI: leaf.SHA256SPKI, Owner: "team-web",
	})
	aws("aws.elbv2", model.ObsLBPolicy, listener, payload.LBPolicy{
		ARN: listener, Region: "us-east-1", LoadBalancerARN: lbARN, DNSName: "classic-1234567890.us-east-1.elb.amazonaws.com",
		Scheme: "internal", ListenerPort: 443, ListenerProtocol: "HTTPS", PolicyName: "ELBSecurityPolicy-TLS13-1-2-2021-06",
		Protocols: []string{"TLSv1.2", "TLSv1.3"}, CertificateARNs: []string{certARN}, Owner: "team-web",
	})
	aws("aws.cloudfront", model.ObsCloudFrontDist, distARN, payload.CloudFrontDist{
		ID: "E2QWRUHEXAMPLE", ARN: distARN, DomainName: "d111111abcdef8.cloudfront.net", Enabled: true,
		MinProtocol: "TLSv1.2_2021", CertSource: payload.CertSourceACM, ACMARN: certARN,
	})
	aws("aws.kms", model.ObsKMSKey, kmsARN, payload.KMSKey{
		ARN: kmsARN, Region: "us-east-1", KeySpec: "RSA_2048", KeyUsage: "SIGN_VERIFY", State: "Enabled", KeyManager: "CUSTOMER",
		Aliases: []string{"alias/release-signing"},
	})

	inv, errs := engine.Build(observations, findings.Options{Now: time.Now(), CertExpiryWarnDays: 30, DefaultSecrecyYears: 10})
	if len(errs) != 0 {
		t.Fatalf("normalize: %v", errs)
	}
	// One certificate asset, with evidence from both sources on each of its uses.
	var certs, uses int
	for _, a := range inv.Assets {
		if a.Type == model.AssetCertificate && a.Natural == leaf.SHA256Cert {
			certs++
			if a.Labels[inventory.LabelARN] != certARN || a.Labels[inventory.LabelCertSubject] == "" || a.Exposure != model.ExposureInternet {
				t.Errorf("certificate %+v", a)
			}
		}
	}
	for _, u := range inv.Uses {
		if u.Asset.Natural != leaf.SHA256Cert {
			continue
		}
		uses++
		var sources []string
		for _, e := range u.Evidence {
			sources = append(sources, e.Source)
		}
		if strings.Join(sources, " ") != "aws.acm external.tls" {
			t.Errorf("%s %s has evidence from %v, want aws.acm and external.tls", u.Context, u.Algorithm, sources)
		}
	}
	if certs != 1 || uses != 2 {
		t.Errorf("%d certificate assets with %d uses, want 1 with 2", certs, uses)
	}
	compare(t, "fixtures-cross-source.json", stabilize(t, inv, names))
}

func compare(t *testing.T, file string, got []byte) {
	t.Helper()
	if *update {
		if err := os.WriteFile(file, got, 0o600); err != nil {
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(file) //nolint:gosec // a golden file named by the test
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the fixture scan differs from test/golden/%s; if the change is intended, run\n"+
			"  go test -tags=integration ./test/golden/ -update\n--- got ---\n%s", file, got)
	}
}

// scanFixtures scans every fixture through the collector registry. It
// returns the observations and the fixture name of each scanned address.
func scanFixtures(t *testing.T) (*pipeline.Engine, []model.Observation, map[string]string) {
	t.Helper()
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

	return engine, rec.observations, names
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
