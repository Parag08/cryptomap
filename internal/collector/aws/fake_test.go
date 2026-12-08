package aws

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sync"
	"testing"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/aws/smithy-go"
)

// apiDir holds one JSON file per API answer, in the shape of the SDK's output
// type: <region or "global">/<service>.<Operation>[.<resource>][.<page token>].json.
const apiDir = "../../../test/golden/aws/api"

const global = "global"

// fakeAWS answers API calls from the files of apiDir. A call with no file is
// refused the way AWS refuses a call the policy does not allow, so a region
// without files is a region where everything fails.
type fakeAWS struct {
	t  *testing.T
	mu sync.Mutex
	// calls counts the calls by "<region>/<service>.<Operation>[.<resource>]".
	calls map[string]int
	// fail overrides the answer of a call, by the same key.
	fail map[string]error
	// after runs after every call, with its key.
	after func(key string)
}

func newFake(t *testing.T) *fakeAWS {
	return &fakeAWS{t: t, calls: map[string]int{}, fail: map[string]error{}}
}

// call answers one API call into out. resource and token may be empty.
func (f *fakeAWS) call(ctx context.Context, region, op, resource, token string, out any) error {
	key := region + "/" + op
	if resource != "" {
		key += "." + resource
	}
	f.mu.Lock()
	f.calls[key]++
	err, after := f.fail[key], f.after
	f.mu.Unlock()
	if after != nil {
		defer after(key)
	}
	if ctx.Err() != nil {
		return fmt.Errorf("operation error %s: %w", op, ctx.Err())
	}
	if err != nil {
		return err
	}
	name := key
	if token != "" {
		name += "." + token
	}
	body, err := os.ReadFile(filepath.Join(apiDir, filepath.FromSlash(name)+".json"))
	if errors.Is(err, os.ErrNotExist) {
		return &smithy.GenericAPIError{Code: "AccessDeniedException", Message: "not authorized to perform " + op}
	}
	if err != nil {
		f.t.Fatal(err)
	}
	if err := json.Unmarshal(body, out); err != nil {
		f.t.Fatalf("%s: %v", name, err)
	}
	return nil
}

func (f *fakeAWS) count(key string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[key]
}

// last is the final path element of an ARN or id: the resource in file names.
func last(p *string) string { return path.Base(sdk.ToString(p)) }

func (f *fakeAWS) STS() STSAPI                           { return fakeGlobal{f} }
func (f *fakeAWS) EC2() EC2API                           { return fakeGlobal{f} }
func (f *fakeAWS) IAM() IAMAPI                           { return fakeGlobal{f} }
func (f *fakeAWS) CloudFront() CloudFrontAPI             { return fakeCloudFront{f} }
func (f *fakeAWS) KMS(r string) KMSAPI                   { return fakeKMS{f, r} }
func (f *fakeAWS) ACM(r string) ACMAPI                   { return fakeACM{f, r} }
func (f *fakeAWS) ELBv2(r string) ELBv2API               { return fakeELB{f, r} }
func (f *fakeAWS) APIGateway(r string) APIGatewayAPI     { return fakeAPIGW{f, r} }
func (f *fakeAWS) APIGatewayV2(r string) APIGatewayV2API { return fakeAPIGWv2{f, r} }

type fakeGlobal struct{ f *fakeAWS }

func (c fakeGlobal) GetCallerIdentity(ctx context.Context, _ *sts.GetCallerIdentityInput, _ ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error) {
	out := &sts.GetCallerIdentityOutput{}
	return out, c.f.call(ctx, global, "sts.GetCallerIdentity", "", "", out)
}

func (c fakeGlobal) DescribeRegions(ctx context.Context, _ *ec2.DescribeRegionsInput, _ ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error) {
	out := &ec2.DescribeRegionsOutput{}
	return out, c.f.call(ctx, global, "ec2.DescribeRegions", "", "", out)
}

func (c fakeGlobal) ListServerCertificates(ctx context.Context, in *iam.ListServerCertificatesInput, _ ...func(*iam.Options)) (*iam.ListServerCertificatesOutput, error) {
	out := &iam.ListServerCertificatesOutput{}
	return out, c.f.call(ctx, global, "iam.ListServerCertificates", "", sdk.ToString(in.Marker), out)
}

func (c fakeGlobal) GetServerCertificate(ctx context.Context, in *iam.GetServerCertificateInput, _ ...func(*iam.Options)) (*iam.GetServerCertificateOutput, error) {
	out := &iam.GetServerCertificateOutput{}
	return out, c.f.call(ctx, global, "iam.GetServerCertificate", sdk.ToString(in.ServerCertificateName), "", out)
}

type fakeCloudFront struct{ f *fakeAWS }

func (c fakeCloudFront) ListDistributions(ctx context.Context, in *cloudfront.ListDistributionsInput, _ ...func(*cloudfront.Options)) (*cloudfront.ListDistributionsOutput, error) {
	out := &cloudfront.ListDistributionsOutput{}
	return out, c.f.call(ctx, global, "cloudfront.ListDistributions", "", sdk.ToString(in.Marker), out)
}

func (c fakeCloudFront) ListTagsForResource(ctx context.Context, in *cloudfront.ListTagsForResourceInput, _ ...func(*cloudfront.Options)) (*cloudfront.ListTagsForResourceOutput, error) {
	out := &cloudfront.ListTagsForResourceOutput{}
	return out, c.f.call(ctx, global, "cloudfront.ListTagsForResource", last(in.Resource), "", out)
}

type fakeKMS struct {
	f      *fakeAWS
	region string
}

func (c fakeKMS) ListKeys(ctx context.Context, in *kms.ListKeysInput, _ ...func(*kms.Options)) (*kms.ListKeysOutput, error) {
	out := &kms.ListKeysOutput{}
	return out, c.f.call(ctx, c.region, "kms.ListKeys", "", sdk.ToString(in.Marker), out)
}

func (c fakeKMS) DescribeKey(ctx context.Context, in *kms.DescribeKeyInput, _ ...func(*kms.Options)) (*kms.DescribeKeyOutput, error) {
	out := &kms.DescribeKeyOutput{}
	return out, c.f.call(ctx, c.region, "kms.DescribeKey", sdk.ToString(in.KeyId), "", out)
}

func (c fakeKMS) ListAliases(ctx context.Context, in *kms.ListAliasesInput, _ ...func(*kms.Options)) (*kms.ListAliasesOutput, error) {
	out := &kms.ListAliasesOutput{}
	return out, c.f.call(ctx, c.region, "kms.ListAliases", "", sdk.ToString(in.Marker), out)
}

func (c fakeKMS) GetKeyRotationStatus(ctx context.Context, in *kms.GetKeyRotationStatusInput, _ ...func(*kms.Options)) (*kms.GetKeyRotationStatusOutput, error) {
	out := &kms.GetKeyRotationStatusOutput{}
	return out, c.f.call(ctx, c.region, "kms.GetKeyRotationStatus", sdk.ToString(in.KeyId), "", out)
}

func (c fakeKMS) ListResourceTags(ctx context.Context, in *kms.ListResourceTagsInput, _ ...func(*kms.Options)) (*kms.ListResourceTagsOutput, error) {
	out := &kms.ListResourceTagsOutput{}
	return out, c.f.call(ctx, c.region, "kms.ListResourceTags", sdk.ToString(in.KeyId), sdk.ToString(in.Marker), out)
}

type fakeACM struct {
	f      *fakeAWS
	region string
}

func (c fakeACM) ListCertificates(ctx context.Context, in *acm.ListCertificatesInput, _ ...func(*acm.Options)) (*acm.ListCertificatesOutput, error) {
	// Without the key-type filter ACM leaves out every certificate that is
	// not RSA 1024 or 2048; the fake leaves out everything.
	if in.Includes == nil || len(in.Includes.KeyTypes) == 0 {
		return &acm.ListCertificatesOutput{}, nil
	}
	out := &acm.ListCertificatesOutput{}
	return out, c.f.call(ctx, c.region, "acm.ListCertificates", "", sdk.ToString(in.NextToken), out)
}

func (c fakeACM) DescribeCertificate(ctx context.Context, in *acm.DescribeCertificateInput, _ ...func(*acm.Options)) (*acm.DescribeCertificateOutput, error) {
	out := &acm.DescribeCertificateOutput{}
	return out, c.f.call(ctx, c.region, "acm.DescribeCertificate", last(in.CertificateArn), "", out)
}

func (c fakeACM) GetCertificate(ctx context.Context, in *acm.GetCertificateInput, _ ...func(*acm.Options)) (*acm.GetCertificateOutput, error) {
	out := &acm.GetCertificateOutput{}
	return out, c.f.call(ctx, c.region, "acm.GetCertificate", last(in.CertificateArn), "", out)
}

func (c fakeACM) ListTagsForCertificate(ctx context.Context, in *acm.ListTagsForCertificateInput, _ ...func(*acm.Options)) (*acm.ListTagsForCertificateOutput, error) {
	out := &acm.ListTagsForCertificateOutput{}
	return out, c.f.call(ctx, c.region, "acm.ListTagsForCertificate", last(in.CertificateArn), "", out)
}

type fakeELB struct {
	f      *fakeAWS
	region string
}

func (c fakeELB) DescribeLoadBalancers(ctx context.Context, in *elbv2.DescribeLoadBalancersInput, _ ...func(*elbv2.Options)) (*elbv2.DescribeLoadBalancersOutput, error) {
	out := &elbv2.DescribeLoadBalancersOutput{}
	return out, c.f.call(ctx, c.region, "elbv2.DescribeLoadBalancers", "", sdk.ToString(in.Marker), out)
}

func (c fakeELB) DescribeListeners(ctx context.Context, in *elbv2.DescribeListenersInput, _ ...func(*elbv2.Options)) (*elbv2.DescribeListenersOutput, error) {
	out := &elbv2.DescribeListenersOutput{}
	return out, c.f.call(ctx, c.region, "elbv2.DescribeListeners", last(in.LoadBalancerArn), sdk.ToString(in.Marker), out)
}

func (c fakeELB) DescribeListenerCertificates(ctx context.Context, in *elbv2.DescribeListenerCertificatesInput, _ ...func(*elbv2.Options)) (*elbv2.DescribeListenerCertificatesOutput, error) {
	out := &elbv2.DescribeListenerCertificatesOutput{}
	return out, c.f.call(ctx, c.region, "elbv2.DescribeListenerCertificates", last(in.ListenerArn), sdk.ToString(in.Marker), out)
}

func (c fakeELB) DescribeSSLPolicies(ctx context.Context, in *elbv2.DescribeSSLPoliciesInput, _ ...func(*elbv2.Options)) (*elbv2.DescribeSSLPoliciesOutput, error) {
	if len(in.Names) != 1 {
		c.f.t.Errorf("DescribeSSLPolicies for %v, want one name", in.Names)
		return &elbv2.DescribeSSLPoliciesOutput{}, nil
	}
	out := &elbv2.DescribeSSLPoliciesOutput{}
	return out, c.f.call(ctx, c.region, "elbv2.DescribeSSLPolicies", in.Names[0], "", out)
}

func (c fakeELB) DescribeTags(ctx context.Context, in *elbv2.DescribeTagsInput, _ ...func(*elbv2.Options)) (*elbv2.DescribeTagsOutput, error) {
	if len(in.ResourceArns) == 0 || len(in.ResourceArns) > tagBatch {
		c.f.t.Errorf("DescribeTags for %d resources", len(in.ResourceArns))
	}
	out := &elbv2.DescribeTagsOutput{}
	return out, c.f.call(ctx, c.region, "elbv2.DescribeTags", "", "", out)
}

type fakeAPIGW struct {
	f      *fakeAWS
	region string
}

func (c fakeAPIGW) GetDomainNames(ctx context.Context, in *apigateway.GetDomainNamesInput, _ ...func(*apigateway.Options)) (*apigateway.GetDomainNamesOutput, error) {
	out := &apigateway.GetDomainNamesOutput{}
	return out, c.f.call(ctx, c.region, "apigateway.GetDomainNames", "", sdk.ToString(in.Position), out)
}

type fakeAPIGWv2 struct {
	f      *fakeAWS
	region string
}

func (c fakeAPIGWv2) GetDomainNames(ctx context.Context, in *apigatewayv2.GetDomainNamesInput, _ ...func(*apigatewayv2.Options)) (*apigatewayv2.GetDomainNamesOutput, error) {
	out := &apigatewayv2.GetDomainNamesOutput{}
	return out, c.f.call(ctx, c.region, "apigatewayv2.GetDomainNames", "", sdk.ToString(in.NextToken), out)
}
