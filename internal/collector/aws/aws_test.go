package aws

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"
	kmstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"

	"github.com/Parag08/cryptomap/data"
	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/config"
	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

var update = flag.Bool("update", false, "rewrite the golden files")

const (
	account    = "123456789012"
	goldenFile = "../../../test/golden/aws/observations.json"
)

func awsConfig(regions ...string) config.AWS {
	return config.AWS{
		Regions: regions, OwnerTagKeys: []string{"owner", "team"},
		HomeRegion: "us-east-1", MaxAttempts: 3, RetryMaxBackoff: time.Second,
	}
}

func target() collector.Target {
	return collector.Target{Kind: collector.TargetAWSAccount, Ref: account}
}

type result struct {
	Observations []observation `json:"observations"`
	Errors       []scanError   `json:"errors"`
}

type observation struct {
	Source         string          `json:"source"`
	Kind           model.ObsKind   `json:"kind"`
	ARN            string          `json:"arn"`
	PayloadVersion int             `json:"payload_version"`
	Payload        json.RawMessage `json:"payload"`
}

type scanError struct {
	Source  string `json:"source"`
	ARN     string `json:"arn,omitempty"`
	Message string `json:"message"`
}

func (r *result) Observation(o model.Observation) {
	r.Observations = append(r.Observations, observation{o.Source, o.Kind, o.Subject.ARN, o.PayloadVersion, o.Payload})
}

func (r *result) Error(e model.ScanError) {
	r.Errors = append(r.Errors, scanError{e.Source, e.Subject.ARN, e.Message})
}

// of decodes the payloads of one kind.
func of[P any](t *testing.T, r *result, kind model.ObsKind) []P {
	t.Helper()
	var out []P
	for _, o := range r.Observations {
		if o.Kind != kind {
			continue
		}
		var p P
		if err := json.Unmarshal(o.Payload, &p); err != nil {
			t.Fatal(err)
		}
		out = append(out, p)
	}
	return out
}

func (r *result) errorsWith(parts ...string) int {
	return len(slices.DeleteFunc(slices.Clone(r.Errors), func(e scanError) bool {
		for _, p := range parts {
			if !strings.Contains(e.Source+" "+e.ARN+" "+e.Message, p) {
				return true
			}
		}
		return false
	}))
}

func newCollector(t *testing.T, f *fakeAWS, cfg config.AWS) *Collector {
	t.Helper()
	c, err := New(collector.Deps{AWS: cfg})
	if err != nil {
		t.Fatal(err)
	}
	c.connect = func(context.Context, config.AWS, collector.Target) (Clients, error) { return f, nil }
	c.now = func() time.Time { return time.Date(2026, 12, 7, 9, 0, 0, 0, time.UTC) }
	return c
}

func run(t *testing.T, f *fakeAWS, cfg config.AWS) *result {
	t.Helper()
	r := &result{}
	if err := newCollector(t, f, cfg).Collect(context.Background(), target(), r); err != nil {
		t.Fatal(err)
	}
	return r
}

// TestGolden scans the recorded account: two healthy regions and one
// (ap-south-1) where every call is refused.
func TestGolden(t *testing.T) {
	r := run(t, newFake(t), awsConfig("all"))
	got, err := json.MarshalIndent(r, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	got = append(got, '\n')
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
		t.Errorf("observations differ from %s; if the change is intended, regenerate with\n"+
			"  go test ./internal/collector/aws/ -update\n--- got ---\n%s", goldenFile, got)
	}
}

func TestKMS(t *testing.T) {
	f := newFake(t)
	r := run(t, f, awsConfig("us-east-1", "eu-west-1"))
	keys := map[string]payload.KMSKey{}
	for _, k := range of[payload.KMSKey](t, r, model.ObsKMSKey) {
		keys[k.KeySpec+" "+k.Region] = k
	}
	// Both pages of us-east-1 (two of its four keys are symmetric), and the
	// one readable key of eu-west-1.
	if len(keys) != 4 || len(r.Observations) < 5 {
		t.Fatalf("keys %v", keys)
	}
	sym := keys["SYMMETRIC_DEFAULT us-east-1"]
	if sym.KeyManager != "AWS" { // the map kept the later of the two symmetric keys
		t.Fatalf("got %+v", sym)
	}
	if sym.RotationEnabled != nil || sym.Owner != "" || !slices.Equal(sym.Aliases, []string{"alias/aws/rds"}) {
		t.Errorf("AWS-managed key %+v", sym)
	}
	var customer payload.KMSKey
	for _, k := range of[payload.KMSKey](t, r, model.ObsKMSKey) {
		if k.KeySpec == "SYMMETRIC_DEFAULT" && k.KeyManager == "CUSTOMER" {
			customer = k
		}
	}
	// Aliases from both alias pages, sorted; the owner tag matches by case.
	if customer.RotationEnabled == nil || !*customer.RotationEnabled || customer.Owner != "payments" ||
		!slices.Equal(customer.Aliases, []string{"alias/ledger", "alias/payments"}) || customer.KeyUsage != "ENCRYPT_DECRYPT" {
		t.Errorf("customer key %+v", customer)
	}
	// "team" is used where "owner" is absent.
	if k := keys["RSA_2048 us-east-1"]; k.Owner != "identity" || k.RotationEnabled != nil || k.KeyUsage != "SIGN_VERIFY" {
		t.Errorf("RSA key %+v", k)
	}
	if k := keys["ML_DSA_65 us-east-1"]; k.State != "PendingDeletion" || len(k.Aliases) != 0 || k.Aliases == nil {
		t.Errorf("ML-DSA key %+v", k)
	}
	if k := keys["HMAC_256 eu-west-1"]; k.Owner != "platform" {
		t.Errorf("HMAC key %+v", k)
	}
	// Rotation and tags are not asked for where AWS would refuse.
	for key, want := range map[string]int{
		"us-east-1/kms.GetKeyRotationStatus.00000001-1111-4222-8333-444455556666": 1,
		"us-east-1/kms.GetKeyRotationStatus.00000002-1111-4222-8333-444455556666": 0, // asymmetric
		"us-east-1/kms.GetKeyRotationStatus.00000003-1111-4222-8333-444455556666": 0, // AWS-managed
		"us-east-1/kms.ListResourceTags.00000003-1111-4222-8333-444455556666":     0,
		"us-east-1/kms.ListKeys": 2,
	} {
		if got := f.count(key); got != want {
			t.Errorf("%s called %d times, want %d", key, got, want)
		}
	}
	// One unreadable key is one error, on that key.
	if n := r.errorsWith(SourceKMS, "key/00000005-", "eu-west-1: describe key", "AccessDeniedException"); n != 1 || len(r.Errors) != 2 {
		t.Errorf("errors %+v", r.Errors)
	}
}

func TestKMSPartialFailures(t *testing.T) {
	f := newFake(t)
	denied := &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "no"}
	f.fail["us-east-1/kms.ListAliases"] = denied
	f.fail["us-east-1/kms.GetKeyRotationStatus.00000001-1111-4222-8333-444455556666"] = denied
	f.fail["us-east-1/kms.ListResourceTags.00000002-1111-4222-8333-444455556666"] = denied
	r := run(t, f, awsConfig("us-east-1"))
	keys := of[payload.KMSKey](t, r, model.ObsKMSKey)
	if len(keys) != 4 {
		t.Fatalf("%d keys, want all 4 despite the failures", len(keys))
	}
	for _, k := range keys {
		if len(k.Aliases) != 0 || k.RotationEnabled != nil || (k.KeySpec == "RSA_2048" && k.Owner != "") {
			t.Errorf("key %+v", k)
		}
	}
	for _, want := range []string{"list key aliases", "read key rotation", "list key tags"} {
		if r.errorsWith(SourceKMS, "us-east-1: "+want) != 1 {
			t.Errorf("no error for %q in %+v", want, r.Errors)
		}
	}
}

func TestACM(t *testing.T) {
	r := run(t, newFake(t), awsConfig("us-east-1"))
	certs := of[payload.ACMCert](t, r, model.ObsACMCert)
	if len(certs) != 2 { // one per page
		t.Fatalf("certificates %+v", certs)
	}
	issued, pending := certs[0], certs[1]
	if issued.KeyAlgorithm != "EC_secp384r1" || issued.Status != "ISSUED" || issued.Type != "AMAZON_ISSUED" || issued.Owner != "web" ||
		!slices.Equal(issued.Domains, []string{"www.example.com", "example.com"}) || len(issued.InUseBy) != 2 ||
		!slices.IsSorted(issued.InUseBy) || issued.NotAfter == nil || issued.SignatureAlgorithm != "SHA384WITHECDSA" {
		t.Errorf("issued %+v", issued)
	}
	if len(issued.SHA256Cert) != 64 || len(issued.SHA256SPKI) != 64 || issued.SHA256Cert == issued.SHA256SPKI {
		t.Errorf("hashes %q %q", issued.SHA256Cert, issued.SHA256SPKI)
	}
	// A certificate that is not issued has no body to hash, and none is asked for.
	if pending.Status != "PENDING_VALIDATION" || pending.SHA256Cert != "" || pending.NotAfter != nil || pending.InUseBy == nil {
		t.Errorf("pending %+v", pending)
	}
	if r.errorsWith(SourceACM) != 0 {
		t.Errorf("errors %+v", r.Errors)
	}
}

func TestACMFailures(t *testing.T) {
	f := newFake(t)
	denied := &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "no"}
	f.fail["us-east-1/acm.GetCertificate.0a1b2c3d-1111-4222-8333-444455556666"] = denied
	f.fail["us-east-1/acm.ListTagsForCertificate.0a1b2c3d-1111-4222-8333-444455556666"] = denied
	f.fail["us-east-1/acm.DescribeCertificate.9f8e7d6c-1111-4222-8333-444455556666"] = denied
	r := run(t, f, awsConfig("us-east-1"))
	certs := of[payload.ACMCert](t, r, model.ObsACMCert)
	if len(certs) != 1 || certs[0].SHA256Cert != "" || certs[0].Owner != "" || certs[0].KeyAlgorithm != "EC_secp384r1" {
		t.Fatalf("certificates %+v", certs)
	}
	for _, want := range []string{"get certificate body", "list certificate tags", "describe certificate"} {
		if r.errorsWith(SourceACM, ":certificate/", want) != 1 {
			t.Errorf("no error for %q in %+v", want, r.Errors)
		}
	}
}

func TestELBv2(t *testing.T) {
	f := newFake(t)
	r := run(t, f, awsConfig("us-east-1"))
	ls := of[payload.LBPolicy](t, r, model.ObsLBPolicy)
	// Three TLS listeners over two load balancer pages and two listener
	// pages; the plain HTTP listener is not one.
	if len(ls) != 3 {
		t.Fatalf("listeners %+v", ls)
	}
	for _, l := range ls[:2] {
		if !l.PQHybrid || l.PolicyName != "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09" || l.Scheme != "internet-facing" || l.Owner != "web" ||
			!slices.Equal(l.Protocols, []string{"TLSv1.2", "TLSv1.3"}) || len(l.Ciphers) != 6 || l.ListenerProtocol != "HTTPS" ||
			!strings.HasSuffix(l.DNSName, ".elb.amazonaws.com") {
			t.Errorf("ALB listener %+v", l)
		}
	}
	if ls[0].ListenerPort != 443 || ls[1].ListenerPort != 8443 {
		t.Errorf("ports %d %d", ls[0].ListenerPort, ls[1].ListenerPort)
	}
	// The default certificate first, then the SNI ones of both pages, each once.
	if c := ls[0].CertificateARNs; len(c) != 3 || !strings.Contains(c[0], ":acm:") || !strings.Contains(c[2], ":server-certificate/legacy-elb") || len(ls[1].CertificateARNs) != 1 {
		t.Errorf("listener certificates %v, %v", c, ls[1].CertificateARNs)
	}
	// Ciphers come in the policy's priority order.
	if nlb := ls[2]; nlb.PQHybrid || nlb.Scheme != "internal" || nlb.ListenerProtocol != "TLS" || nlb.ListenerPort != 853 || nlb.Owner != "" ||
		!slices.Equal(nlb.Ciphers, []string{"ECDHE-RSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-SHA", "AES128-SHA"}) {
		t.Errorf("NLB listener %+v", nlb)
	}
	// A policy is resolved once per region, however many listeners use it.
	if n := f.count("us-east-1/elbv2.DescribeSSLPolicies.ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"); n != 1 {
		t.Errorf("the policy was resolved %d times", n)
	}
}

func TestELBv2Failures(t *testing.T) {
	f := newFake(t)
	denied := &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "no"}
	f.fail["us-east-1/elbv2.DescribeSSLPolicies.ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09"] = denied
	f.fail["us-east-1/elbv2.DescribeListeners.2f1e0d9c8b7a6f5e"] = denied
	f.fail["us-east-1/elbv2.DescribeTags"] = denied
	f.fail["us-east-1/elbv2.DescribeListenerCertificates.0000000000000001"] = denied
	r := run(t, f, awsConfig("us-east-1"))
	ls := of[payload.LBPolicy](t, r, model.ObsLBPolicy)
	// The listeners are reported with the policy's name, without its contents.
	if len(ls) != 2 || !ls[0].PQHybrid || len(ls[0].Protocols) != 0 || ls[0].Protocols == nil || ls[0].Owner != "" {
		t.Fatalf("listeners %+v", ls)
	}
	// Without the certificate list the default certificate is still reported.
	if len(ls[0].CertificateARNs) != 1 || r.errorsWith(SourceELBv2, "list listener certificates") != 1 {
		t.Errorf("certificates %v, errors %+v", ls[0].CertificateARNs, r.Errors)
	}
	// The failed policy is tried and reported once, not per listener.
	if f.count("us-east-1/elbv2.DescribeSSLPolicies.ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09") != 1 || r.errorsWith(SourceELBv2, "resolve TLS policy") != 1 {
		t.Errorf("errors %+v", r.Errors)
	}
	if r.errorsWith(SourceELBv2, "loadbalancer/net/", "list listeners") != 1 || r.errorsWith(SourceELBv2, "list load balancer tags") != 1 {
		t.Errorf("errors %+v", r.Errors)
	}
}

func TestCloudFront(t *testing.T) {
	r := run(t, newFake(t), awsConfig("eu-west-1"))
	ds := of[payload.CloudFrontDist](t, r, model.ObsCloudFrontDist)
	if len(ds) != 2 { // one per page; global, so found whatever the regions
		t.Fatalf("distributions %+v", ds)
	}
	if d := ds[0]; d.CertSource != payload.CertSourceACM || !strings.Contains(d.ACMARN, ":acm:us-east-1:") || d.MinProtocol != "TLSv1.2_2021" ||
		!slices.Equal(d.Aliases, []string{"www.example.com", "example.com"}) || !d.Enabled || d.Owner != "web" || d.ID != "E2QWRUHEXAMPLE" {
		t.Errorf("distribution %+v", d)
	}
	if d := ds[1]; d.CertSource != payload.CertSourceCloudFront || d.ACMARN != "" || d.MinProtocol != "TLSv1" || d.Enabled || d.Aliases == nil {
		t.Errorf("default-certificate distribution %+v", d)
	}

	f := newFake(t)
	f.fail["global/cloudfront.ListTagsForResource.E2QWRUHEXAMPLE"] = errors.New("throttled")
	r = run(t, f, awsConfig("eu-west-1"))
	if len(of[payload.CloudFrontDist](t, r, model.ObsCloudFrontDist)) != 2 || r.errorsWith(SourceCloudFront, "distribution/E2QWRUHEXAMPLE", "list distribution tags") != 1 {
		t.Errorf("after a tag failure: %+v", r.Errors)
	}
	f = newFake(t)
	f.fail["global/cloudfront.ListDistributions"] = errors.New("throttled")
	r = run(t, f, awsConfig("eu-west-1"))
	if len(of[payload.CloudFrontDist](t, r, model.ObsCloudFrontDist)) != 0 || r.errorsWith(SourceCloudFront, "list distributions") != 1 {
		t.Errorf("after a list failure: %+v", r.Errors)
	}
}

func TestAPIGateway(t *testing.T) {
	r := run(t, newFake(t), awsConfig("us-east-1"))
	ds := of[payload.APIGWDomain](t, r, model.ObsAPIGWDomain)
	var names []string
	for _, d := range ds {
		names = append(names, d.Name)
	}
	// Two v1 pages and two v2 pages; api.example.com is in both APIs, once here.
	if !slices.Equal(names, []string{"api.example.com", "legacy-api.example.com", "ws.example.com"}) {
		t.Fatalf("domains %v", names)
	}
	if d := ds[0]; d.SecurityPolicy != "TLS_1_2" || d.ACMARN == "" || !slices.Equal(d.EndpointTypes, []string{"REGIONAL"}) || d.Owner != "platform" {
		t.Errorf("regional %+v", d)
	}
	// An edge name without an ARN in the answer gets one built.
	if d := ds[1]; d.SecurityPolicy != "TLS_1_0" || d.ACMARN == "" || !slices.Equal(d.EndpointTypes, []string{"EDGE"}) ||
		d.ARN != "arn:aws:apigateway:us-east-1::/domainnames/legacy-api.example.com" {
		t.Errorf("edge %+v", d)
	}
	if d := ds[2]; d.SecurityPolicy != "TLS_1_2" || d.Owner != "realtime" || !slices.Equal(d.EndpointTypes, []string{"REGIONAL"}) {
		t.Errorf("v2 %+v", d)
	}

	// One API failing does not hide the other's domains.
	f := newFake(t)
	f.fail["us-east-1/apigateway.GetDomainNames"] = errors.New("throttled")
	r = run(t, f, awsConfig("us-east-1"))
	if n := len(of[payload.APIGWDomain](t, r, model.ObsAPIGWDomain)); n != 2 || r.errorsWith(SourceAPIGateway, "us-east-1: list REST API domain names") != 1 {
		t.Errorf("%d domains, errors %+v", n, r.Errors)
	}
}

func TestIAM(t *testing.T) {
	r := run(t, newFake(t), awsConfig("eu-west-1"))
	cs := of[payload.IAMServerCert](t, r, model.ObsIAMServerCert)
	if len(cs) != 2 { // one per page
		t.Fatalf("certificates %+v", cs)
	}
	// A blank owner tag is no owner; the next tag key is used.
	if c := cs[0]; c.Name != "legacy-elb" || c.KeyAlgorithm != "RSA" || c.KeyBits != 2048 || c.SignatureAlgorithm != "SHA256-RSA" ||
		len(c.SHA256Cert) != 64 || len(c.SHA256SPKI) != 64 || c.NotAfter == nil || c.NotAfter.Year() != 2036 || c.Owner != "infra" {
		t.Errorf("certificate %+v", c)
	}
	// A body that does not parse: reported with what IAM says, plus an error.
	if c := cs[1]; c.Name != "broken" || c.KeyAlgorithm != "" || c.SHA256Cert != "" || c.NotAfter == nil || c.NotAfter.Year() != 2020 {
		t.Errorf("broken certificate %+v", c)
	}
	if r.errorsWith(SourceIAM, "server-certificate/cloudfront/broken", "parse the certificate") != 1 {
		t.Errorf("errors %+v", r.Errors)
	}

	f := newFake(t)
	f.fail["global/iam.GetServerCertificate.legacy-elb"] = errors.New("throttled")
	r = run(t, f, awsConfig("eu-west-1"))
	if len(of[payload.IAMServerCert](t, r, model.ObsIAMServerCert)) != 1 || r.errorsWith(SourceIAM, "server-certificate/legacy-elb", "get server certificate") != 1 {
		t.Errorf("after a failure: %+v", r.Errors)
	}
}

// TestRegionFailure: a region where every call is refused is reported, and
// the other regions and the global services are scanned all the same.
func TestRegionFailure(t *testing.T) {
	r := run(t, newFake(t), awsConfig("all"))
	for _, source := range []string{SourceKMS, SourceACM, SourceELBv2, SourceAPIGateway} {
		if r.errorsWith(source, "ap-south-1: ", "AccessDeniedException") == 0 {
			t.Errorf("no ap-south-1 error from %s in %+v", source, r.Errors)
		}
	}
	for _, o := range r.Observations {
		if strings.Contains(string(o.Payload), "ap-south-1") {
			t.Errorf("an observation from the failed region: %s", o.Payload)
		}
	}
	for kind, want := range map[model.ObsKind]int{
		model.ObsKMSKey: 5, model.ObsACMCert: 2, model.ObsLBPolicy: 3,
		model.ObsCloudFrontDist: 2, model.ObsAPIGWDomain: 3, model.ObsIAMServerCert: 2,
	} {
		if got := len(of[json.RawMessage](t, r, kind)); got != want {
			t.Errorf("%d %s observations, want %d", got, kind, want)
		}
	}
	// Every observation names its resource and its sub-collector.
	for _, o := range r.Observations {
		if !strings.HasPrefix(o.ARN, "arn:aws:") || !strings.HasPrefix(o.Source, "aws.") || o.PayloadVersion != 1 {
			t.Errorf("observation %+v", o)
		}
	}
}

func TestRegions(t *testing.T) {
	denied := &smithy.GenericAPIError{Code: "UnauthorizedOperation", Message: "no"}
	regionsOf := func(r *result) []string {
		var out []string
		for _, k := range of[payload.KMSKey](t, r, model.ObsKMSKey) {
			if !slices.Contains(out, k.Region) {
				out = append(out, k.Region)
			}
		}
		return out
	}

	// A configured region the account has not enabled is reported, not scanned.
	f := newFake(t)
	r := run(t, f, awsConfig("eu-west-1", "me-south-1", "eu-west-1"))
	if got := regionsOf(r); !slices.Equal(got, []string{"eu-west-1"}) || r.errorsWith("me-south-1: the region is not enabled") != 1 {
		t.Errorf("regions %v, errors %+v", got, r.Errors)
	}
	if f.count("eu-west-1/kms.ListKeys") != 1 || f.count("us-east-1/kms.ListKeys") != 0 {
		t.Error("a region listed twice was scanned twice, or an unlisted one was scanned")
	}

	// With named regions, a refused region list is reported and they are scanned.
	f = newFake(t)
	f.fail["global/ec2.DescribeRegions"] = denied
	r = run(t, f, awsConfig("us-east-1"))
	if got := regionsOf(r); !slices.Equal(got, []string{"us-east-1"}) || r.errorsWith(Name, "list the account's regions") != 1 {
		t.Errorf("regions %v, errors %+v", got, r.Errors)
	}

	// With "all" there is nothing to scan without the list.
	f = newFake(t)
	f.fail["global/ec2.DescribeRegions"] = denied
	err := newCollector(t, f, awsConfig("all")).Collect(context.Background(), target(), &result{})
	if err == nil || !strings.Contains(err.Error(), "list the account's regions") {
		t.Errorf("got %v", err)
	}
}

func TestRefusedTargets(t *testing.T) {
	wrongAccount := newFake(t)
	noIdentity := newFake(t)
	noIdentity.fail["global/sts.GetCallerIdentity"] = &smithy.GenericAPIError{Code: "ExpiredToken", Message: "expired"}
	for _, tc := range []struct {
		name   string
		f      *fakeAWS
		target collector.Target
		want   string
	}{
		{"a domain target", newFake(t), collector.Target{Kind: collector.TargetDomain, Ref: "example.com"}, "cannot scan a domain target"},
		{"not an account id", newFake(t), collector.Target{Kind: collector.TargetAWSAccount, Ref: "prod"}, "12-digit account id"},
		{"external id without a role", newFake(t), collector.Target{
			Kind: collector.TargetAWSAccount, Ref: account, Params: map[string]string{ParamExternalID: "s3cr3t-external-id"},
		}, "needs a role"},
		// The credentials are for another account than the one asked for.
		{"another account's credentials", wrongAccount, collector.Target{Kind: collector.TargetAWSAccount, Ref: "999999999999"}, "belong to account 123456789012, not 999999999999"},
		{"credentials that do not work", noIdentity, target(), "identify the caller"},
	} {
		r := &result{}
		err := newCollector(t, tc.f, awsConfig("all")).Collect(context.Background(), tc.target, r)
		if err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v, want %q", tc.name, err, tc.want)
		}
		if err != nil && strings.Contains(err.Error(), "s3cr3t") {
			t.Errorf("%s: the error carries the external id: %v", tc.name, err)
		}
		if len(r.Observations) != 0 || tc.f.count("global/ec2.DescribeRegions") != 0 {
			t.Errorf("%s: the scan went on", tc.name)
		}
	}

	c := newCollector(t, newFake(t), awsConfig("all"))
	c.connect = func(context.Context, config.AWS, collector.Target) (Clients, error) {
		return nil, errors.New("no credentials")
	}
	if err := c.Collect(context.Background(), target(), &result{}); err == nil || !strings.Contains(err.Error(), "no credentials") {
		t.Errorf("failed connect: %v", err)
	}
}

// TestCancelled: a scan cancelled part-way returns the cancellation, stops
// calling AWS, and does not report the cancelled calls as failures.
func TestCancelled(t *testing.T) {
	for _, at := range []string{
		"global/ec2.DescribeRegions", "global/iam.ListServerCertificates", "global/cloudfront.ListDistributions",
		"us-east-1/kms.ListKeys", "us-east-1/acm.ListCertificates", "us-east-1/elbv2.DescribeLoadBalancers",
		"us-east-1/apigateway.GetDomainNames",
	} {
		f := newFake(t)
		ctx, cancel := context.WithCancel(context.Background())
		r := &result{}
		after, errorsBefore := 0, 0
		f.after = func(key string) {
			if key == at && ctx.Err() == nil {
				errorsBefore = len(r.Errors)
				cancel()
			} else if ctx.Err() != nil {
				after++
			}
		}
		err := newCollector(t, f, awsConfig("all")).Collect(ctx, target(), r)
		cancel()
		if !errors.Is(err, context.Canceled) {
			t.Errorf("cancelled at %s: %v", at, err)
		}
		// A sub-collector may finish the call it is in, no more.
		if len(r.Errors) != errorsBefore || after > 1 {
			t.Errorf("cancelled at %s: %d calls after, errors %+v", at, after, r.Errors[errorsBefore:])
		}
	}
}

func TestNew(t *testing.T) {
	for name, change := range map[string]func(*config.AWS){
		"no regions":          func(c *config.AWS) { c.Regions = nil },
		"all and a region":    func(c *config.AWS) { c.Regions = []string{"all", "us-east-1"} },
		"no home region":      func(c *config.AWS) { c.HomeRegion = "" },
		"no attempts":         func(c *config.AWS) { c.MaxAttempts = 0 },
		"no backoff":          func(c *config.AWS) { c.RetryMaxBackoff = 0 },
		"the zero AWS config": func(c *config.AWS) { *c = config.AWS{} },
	} {
		cfg := awsConfig("all")
		change(&cfg)
		if _, err := New(collector.Deps{AWS: cfg}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if !slices.Contains(collector.Names(collector.TargetAWSAccount), Name) || len(collector.Names(collector.TargetDomain)) != 0 {
		t.Errorf("registered for %v and %v", collector.Names(collector.TargetAWSAccount), collector.Names(collector.TargetDomain))
	}
}

// TestConnect builds the real SDK clients, without calling AWS.
func TestConnect(t *testing.T) {
	t.Setenv("AWS_CONFIG_FILE", "/nonexistent")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", "/nonexistent")
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	tg := target()
	tg.Params = map[string]string{ParamRoleARN: "arn:aws:iam::123456789012:role/cryptomap-readonly", ParamExternalID: "s3cr3t-external-id"}
	clients, err := connect(context.Background(), awsConfig("all"), tg)
	if err != nil {
		t.Fatal(err)
	}
	sc, ok := clients.(sdkClients)
	if !ok || sc.cfg.Region != "us-east-1" || sc.in("eu-west-1").Region != "eu-west-1" || sc.cfg.Region != "us-east-1" {
		t.Fatalf("clients %T", clients)
	}
	if got := sc.cfg.Retryer().MaxAttempts(); got != 3 {
		t.Errorf("max attempts %d, want CRYPTOMAP_AWS_MAX_ATTEMPTS", got)
	}
	for name, c := range map[string]any{
		"sts": clients.STS(), "ec2": clients.EC2(), "iam": clients.IAM(), "cloudfront": clients.CloudFront(),
		"kms": clients.KMS("eu-west-1"), "acm": clients.ACM("eu-west-1"), "elbv2": clients.ELBv2("eu-west-1"),
		"apigateway": clients.APIGateway("eu-west-1"), "apigatewayv2": clients.APIGatewayV2("eu-west-1"),
	} {
		if c == nil {
			t.Errorf("no %s client", name)
		}
	}

	// A profile that does not exist is an error, not a silent fallback.
	tg.Params = map[string]string{ParamProfile: "no-such-profile"}
	if _, err := connect(context.Background(), awsConfig("all"), tg); err == nil || !strings.Contains(err.Error(), "load credentials") {
		t.Errorf("unknown profile: %v", err)
	}
}

func TestParseCert(t *testing.T) {
	for name, body := range map[string]string{
		"empty":             "",
		"not PEM":           "hello",
		"another PEM block": "-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n",
		"not a certificate": "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
	} {
		if _, err := parseCert(body); err == nil {
			t.Errorf("%s: parsed", name)
		}
	}
}

// TestEveryKeySpecClassifies: every key spec KMS and key algorithm ACM can
// report (the SDK's enums) resolves in the registry, with the status
// docs/CLASSIFICATION.md gives it.
func TestEveryKeySpecClassifies(t *testing.T) {
	reg, err := classify.Load(data.FS(""), nil)
	if err != nil {
		t.Fatal(err)
	}
	status := func(raw string) model.QuantumStatus {
		t.Helper()
		a, ok := reg.Resolve(raw, classify.Hints{})
		if !ok {
			t.Errorf("%s is not in data/algorithms.yaml", raw)
		}
		return a.Status
	}
	for _, spec := range kmstypes.KeySpec("").Values() {
		want := model.StatusVulnerable
		switch s := string(spec); {
		case s == "SYMMETRIC_DEFAULT", strings.HasPrefix(s, "HMAC_"), strings.HasPrefix(s, "ML_DSA_"), strings.HasPrefix(s, "ML_KEM_"):
			want = model.StatusSafe
		}
		if got := status(string(spec)); got != want {
			t.Errorf("KMS %s is %s, want %s", spec, got, want)
		}
	}
	for _, alg := range acmtypes.KeyAlgorithm("").Values() {
		if got := status(string(alg)); got != model.StatusVulnerable {
			t.Errorf("ACM %s is %s, want vulnerable", alg, got)
		}
	}
}
