package aws

import (
	"fmt"
	"slices"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/apigateway"
	"github.com/aws/aws-sdk-go-v2/service/apigatewayv2"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

// apigateway emits one APIGWDomain per custom domain name of the region. The
// REST API (v1) and the HTTP API (v2) list the same regional domain names, so
// a name both return is emitted once, from v1.
func (s *scan) apigateway(region string) {
	seen := map[string]bool{}

	v1 := s.clients.APIGateway(region)
	in := &apigateway.GetDomainNamesInput{}
	for {
		out, err := v1.GetDomainNames(s.ctx, in)
		if err != nil {
			s.fail(SourceAPIGateway, region, "", fmt.Errorf("list REST API domain names: %w", err))
			break
		}
		for _, d := range out.Items {
			p := payload.APIGWDomain{
				Name: sdk.ToString(d.DomainName), Region: region, ARN: sdk.ToString(d.DomainNameArn),
				SecurityPolicy: string(d.SecurityPolicy), EndpointTypes: []string{}, Owner: s.owner(d.Tags),
				// An edge-optimized name has its certificate in us-east-1,
				// a regional one in its own region.
				ACMARN: cmpString(sdk.ToString(d.RegionalCertificateArn), sdk.ToString(d.CertificateArn)),
			}
			if d.EndpointConfiguration != nil {
				for _, t := range d.EndpointConfiguration.Types {
					p.EndpointTypes = append(p.EndpointTypes, string(t))
				}
			}
			s.domain(seen, p)
		}
		if sdk.ToString(out.Position) == "" {
			break
		}
		in.Position = out.Position
	}

	if s.ctx.Err() != nil {
		return
	}
	v2 := s.clients.APIGatewayV2(region)
	in2 := &apigatewayv2.GetDomainNamesInput{}
	for {
		out, err := v2.GetDomainNames(s.ctx, in2)
		if err != nil {
			s.fail(SourceAPIGateway, region, "", fmt.Errorf("list HTTP API domain names: %w", err))
			return
		}
		for _, d := range out.Items {
			p := payload.APIGWDomain{
				Name: sdk.ToString(d.DomainName), Region: region, ARN: sdk.ToString(d.DomainNameArn),
				EndpointTypes: []string{}, Owner: s.owner(d.Tags),
			}
			for _, c := range d.DomainNameConfigurations {
				p.SecurityPolicy = cmpString(p.SecurityPolicy, string(c.SecurityPolicy))
				p.ACMARN = cmpString(p.ACMARN, sdk.ToString(c.CertificateArn))
				if t := string(c.EndpointType); t != "" && !slices.Contains(p.EndpointTypes, t) {
					p.EndpointTypes = append(p.EndpointTypes, t)
				}
			}
			s.domain(seen, p)
		}
		if sdk.ToString(out.NextToken) == "" {
			return
		}
		in2.NextToken = out.NextToken
	}
}

func (s *scan) domain(seen map[string]bool, p payload.APIGWDomain) {
	if p.ARN == "" {
		p.ARN = s.arn("apigateway", p.Region, "", "/domainnames/"+p.Name)
	}
	if seen[p.ARN] {
		return
	}
	seen[p.ARN] = true
	s.observe(SourceAPIGateway, model.ObsAPIGWDomain, payload.APIGWDomainVersion, p.ARN, p)
}

// cmpString returns a, or b when a is empty.
func cmpString(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
