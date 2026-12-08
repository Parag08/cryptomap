package aws

import (
	"fmt"
	"slices"
	"strings"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	elbv2 "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2"
	elbtypes "github.com/aws/aws-sdk-go-v2/service/elasticloadbalancingv2/types"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

// tagBatch is the most resources elasticloadbalancing:DescribeTags takes.
const tagBatch = 20

// pqPolicyMarker is how AWS names its post-quantum TLS policies
// (ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09).
const pqPolicyMarker = "-PQ-"

// sslPolicy is a resolved TLS policy, or why it could not be resolved.
type sslPolicy struct {
	protocols, ciphers []string
	err                error
}

// elbv2 emits one LBPolicy per HTTPS or TLS listener of the region's
// application and network load balancers.
func (s *scan) elbv2(region string) {
	api := s.clients.ELBv2(region)
	var lbs []elbtypes.LoadBalancer
	in := &elbv2.DescribeLoadBalancersInput{}
	for {
		out, err := api.DescribeLoadBalancers(s.ctx, in)
		if err != nil {
			s.fail(SourceELBv2, region, "", fmt.Errorf("list load balancers: %w", err))
			return
		}
		lbs = append(lbs, out.LoadBalancers...)
		if sdk.ToString(out.NextMarker) == "" {
			break
		}
		in.Marker = out.NextMarker
	}

	owners := s.elbOwners(api, region, lbs)
	policies := map[string]sslPolicy{} // by name, for this region
	for _, lb := range lbs {
		lbARN := sdk.ToString(lb.LoadBalancerArn)
		lin := &elbv2.DescribeListenersInput{LoadBalancerArn: lb.LoadBalancerArn}
		for {
			if s.ctx.Err() != nil {
				return
			}
			out, err := api.DescribeListeners(s.ctx, lin)
			if err != nil {
				s.fail(SourceELBv2, region, lbARN, fmt.Errorf("list listeners: %w", err))
				break
			}
			for _, l := range out.Listeners {
				// Only HTTPS and TLS listeners terminate TLS.
				if l.Protocol != elbtypes.ProtocolEnumHttps && l.Protocol != elbtypes.ProtocolEnumTls {
					continue
				}
				s.listener(api, region, lb, l, owners[lbARN], policies)
			}
			if sdk.ToString(out.NextMarker) == "" {
				break
			}
			lin.Marker = out.NextMarker
		}
	}
}

func (s *scan) listener(api ELBv2API, region string, lb elbtypes.LoadBalancer, l elbtypes.Listener, owner string, policies map[string]sslPolicy) {
	listenerARN, name := sdk.ToString(l.ListenerArn), sdk.ToString(l.SslPolicy)
	pol, cached := policies[name]
	if !cached {
		pol = resolvePolicy(s, api, name)
		policies[name] = pol
		if pol.err != nil { // once per policy and region
			s.fail(SourceELBv2, region, listenerARN, fmt.Errorf("resolve TLS policy %s: %w", name, pol.err))
		}
	}
	// The listener itself carries its default certificate only; the ones
	// added for SNI are listed apart.
	all, err := listenerCerts(s, api, listenerARN)
	if err != nil {
		s.fail(SourceELBv2, region, listenerARN, fmt.Errorf("list listener certificates: %w", err))
	}
	var certs []string
	for _, c := range append(slices.Clone(l.Certificates), all...) {
		if a := sdk.ToString(c.CertificateArn); a != "" && !slices.Contains(certs, a) {
			certs = append(certs, a)
		}
	}
	// The listener is reported with its policy's name even when the policy
	// could not be resolved.
	s.observe(SourceELBv2, model.ObsLBPolicy, payload.LBPolicyVersion, listenerARN, payload.LBPolicy{
		ARN: listenerARN, Region: region, LoadBalancerARN: sdk.ToString(lb.LoadBalancerArn),
		DNSName: sdk.ToString(lb.DNSName), Scheme: string(lb.Scheme),
		ListenerPort: int(sdk.ToInt32(l.Port)), ListenerProtocol: string(l.Protocol),
		PolicyName: name, Protocols: orEmpty(pol.protocols), Ciphers: orEmpty(pol.ciphers),
		PQHybrid: strings.Contains(name, pqPolicyMarker), CertificateARNs: orEmpty(certs), Owner: owner,
	})
}

func listenerCerts(s *scan, api ELBv2API, listenerARN string) ([]elbtypes.Certificate, error) {
	var certs []elbtypes.Certificate
	in := &elbv2.DescribeListenerCertificatesInput{ListenerArn: sdk.String(listenerARN)}
	for {
		out, err := api.DescribeListenerCertificates(s.ctx, in)
		if err != nil {
			return certs, err
		}
		certs = append(certs, out.Certificates...)
		if sdk.ToString(out.NextMarker) == "" {
			return certs, nil
		}
		in.Marker = out.NextMarker
	}
}

func resolvePolicy(s *scan, api ELBv2API, name string) sslPolicy {
	if name == "" {
		return sslPolicy{}
	}
	out, err := api.DescribeSSLPolicies(s.ctx, &elbv2.DescribeSSLPoliciesInput{Names: []string{name}})
	if err != nil {
		return sslPolicy{err: err}
	}
	for _, p := range out.SslPolicies {
		if sdk.ToString(p.Name) != name {
			continue
		}
		pol := sslPolicy{protocols: slices.Clone(p.SslProtocols)}
		ciphers := slices.Clone(p.Ciphers)
		slices.SortStableFunc(ciphers, func(a, b elbtypes.Cipher) int { return int(sdk.ToInt32(a.Priority)) - int(sdk.ToInt32(b.Priority)) })
		for _, c := range ciphers {
			pol.ciphers = append(pol.ciphers, sdk.ToString(c.Name))
		}
		return pol
	}
	return sslPolicy{err: fmt.Errorf("AWS returned no policy of that name")}
}

// elbOwners reads the owner tag of every load balancer.
func (s *scan) elbOwners(api ELBv2API, region string, lbs []elbtypes.LoadBalancer) map[string]string {
	owners := map[string]string{}
	arns := make([]string, 0, len(lbs))
	for _, lb := range lbs {
		arns = append(arns, sdk.ToString(lb.LoadBalancerArn))
	}
	for batch := range slices.Chunk(arns, tagBatch) {
		out, err := api.DescribeTags(s.ctx, &elbv2.DescribeTagsInput{ResourceArns: batch})
		if err != nil {
			s.fail(SourceELBv2, region, "", fmt.Errorf("list load balancer tags: %w", err))
			continue
		}
		for _, d := range out.TagDescriptions {
			m := map[string]string{}
			for _, t := range d.Tags {
				m[sdk.ToString(t.Key)] = sdk.ToString(t.Value)
			}
			owners[sdk.ToString(d.ResourceArn)] = s.owner(m)
		}
	}
	return owners
}
