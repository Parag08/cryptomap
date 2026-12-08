package aws

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// The interfaces below are every AWS API call the connector makes. All are
// reads. policy_test.go checks that deploy/aws/readonly-policy.json grants
// exactly these, so add a method here and its action there together.

// STSAPI identifies the caller.
type STSAPI interface {
	GetCallerIdentity(context.Context, *sts.GetCallerIdentityInput, ...func(*sts.Options)) (*sts.GetCallerIdentityOutput, error)
}

// EC2API lists the account's regions.
type EC2API interface {
	DescribeRegions(context.Context, *ec2.DescribeRegionsInput, ...func(*ec2.Options)) (*ec2.DescribeRegionsOutput, error)
}

// KMSAPI reads key metadata.
type KMSAPI interface {
	ListKeys(context.Context, *kms.ListKeysInput, ...func(*kms.Options)) (*kms.ListKeysOutput, error)
	DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	ListAliases(context.Context, *kms.ListAliasesInput, ...func(*kms.Options)) (*kms.ListAliasesOutput, error)
	GetKeyRotationStatus(context.Context, *kms.GetKeyRotationStatusInput, ...func(*kms.Options)) (*kms.GetKeyRotationStatusOutput, error)
	ListResourceTags(context.Context, *kms.ListResourceTagsInput, ...func(*kms.Options)) (*kms.ListResourceTagsOutput, error)
}

// ACMAPI reads certificates. GetCertificate returns the public certificate
// and chain; ACM has no call in this list that returns a private key.
type ACMAPI interface {
	ListCertificates(context.Context, *acm.ListCertificatesInput, ...func(*acm.Options)) (*acm.ListCertificatesOutput, error)
	DescribeCertificate(context.Context, *acm.DescribeCertificateInput, ...func(*acm.Options)) (*acm.DescribeCertificateOutput, error)
	GetCertificate(context.Context, *acm.GetCertificateInput, ...func(*acm.Options)) (*acm.GetCertificateOutput, error)
	ListTagsForCertificate(context.Context, *acm.ListTagsForCertificateInput, ...func(*acm.Options)) (*acm.ListTagsForCertificateOutput, error)
}

// ELBv2API reads load balancers, their listeners and TLS policies.
type ELBv2API interface {
	DescribeLoadBalancers(context.Context, *elbv2.DescribeLoadBalancersInput, ...func(*elbv2.Options)) (*elbv2.DescribeLoadBalancersOutput, error)
	DescribeListeners(context.Context, *elbv2.DescribeListenersInput, ...func(*elbv2.Options)) (*elbv2.DescribeListenersOutput, error)
	DescribeListenerCertificates(context.Context, *elbv2.DescribeListenerCertificatesInput, ...func(*elbv2.Options)) (*elbv2.DescribeListenerCertificatesOutput, error)
	DescribeSSLPolicies(context.Context, *elbv2.DescribeSSLPoliciesInput, ...func(*elbv2.Options)) (*elbv2.DescribeSSLPoliciesOutput, error)
	DescribeTags(context.Context, *elbv2.DescribeTagsInput, ...func(*elbv2.Options)) (*elbv2.DescribeTagsOutput, error)
}

// CloudFrontAPI reads distributions.
type CloudFrontAPI interface {
	ListDistributions(context.Context, *cloudfront.ListDistributionsInput, ...func(*cloudfront.Options)) (*cloudfront.ListDistributionsOutput, error)
	ListTagsForResource(context.Context, *cloudfront.ListTagsForResourceInput, ...func(*cloudfront.Options)) (*cloudfront.ListTagsForResourceOutput, error)
}

// APIGatewayAPI reads the custom domain names of REST APIs.
type APIGatewayAPI interface {
	GetDomainNames(context.Context, *apigateway.GetDomainNamesInput, ...func(*apigateway.Options)) (*apigateway.GetDomainNamesOutput, error)
}

// APIGatewayV2API reads the custom domain names of HTTP and WebSocket APIs.
type APIGatewayV2API interface {
	GetDomainNames(context.Context, *apigatewayv2.GetDomainNamesInput, ...func(*apigatewayv2.Options)) (*apigatewayv2.GetDomainNamesOutput, error)
}

// IAMAPI reads server certificates. GetServerCertificate returns the public
// certificate body; IAM never returns the private key.
type IAMAPI interface {
	ListServerCertificates(context.Context, *iam.ListServerCertificatesInput, ...func(*iam.Options)) (*iam.ListServerCertificatesOutput, error)
	GetServerCertificate(context.Context, *iam.GetServerCertificateInput, ...func(*iam.Options)) (*iam.GetServerCertificateOutput, error)
}

// Clients hands out one client per service. The regional services take the
// region; the others are account-wide.
type Clients interface {
	STS() STSAPI
	EC2() EC2API
	IAM() IAMAPI
	CloudFront() CloudFrontAPI
	KMS(region string) KMSAPI
	ACM(region string) ACMAPI
	ELBv2(region string) ELBv2API
	APIGateway(region string) APIGatewayAPI
	APIGatewayV2(region string) APIGatewayV2API
}

// sdkClients builds the real clients from one SDK configuration.
type sdkClients struct{ cfg aws.Config }

func (c sdkClients) in(region string) aws.Config {
	cfg := c.cfg.Copy()
	cfg.Region = region
	return cfg
}

func (c sdkClients) STS() STSAPI               { return sts.NewFromConfig(c.cfg) }
func (c sdkClients) EC2() EC2API               { return ec2.NewFromConfig(c.cfg) }
func (c sdkClients) IAM() IAMAPI               { return iam.NewFromConfig(c.cfg) }
func (c sdkClients) CloudFront() CloudFrontAPI { return cloudfront.NewFromConfig(c.cfg) }
func (c sdkClients) KMS(r string) KMSAPI       { return kms.NewFromConfig(c.in(r)) }
func (c sdkClients) ACM(r string) ACMAPI       { return acm.NewFromConfig(c.in(r)) }
func (c sdkClients) ELBv2(r string) ELBv2API   { return elbv2.NewFromConfig(c.in(r)) }
func (c sdkClients) APIGateway(r string) APIGatewayAPI {
	return apigateway.NewFromConfig(c.in(r))
}

func (c sdkClients) APIGatewayV2(r string) APIGatewayV2API {
	return apigatewayv2.NewFromConfig(c.in(r))
}
