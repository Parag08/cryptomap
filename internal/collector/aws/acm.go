package aws

import (
	"errors"
	"fmt"
	"slices"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/acm"
	acmtypes "github.com/aws/aws-sdk-go-v2/service/acm/types"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

// acm emits one ACMCert per certificate of the region.
func (s *scan) acm(region string) {
	api := s.clients.ACM(region)
	// Without this filter ACM lists RSA 1024 and 2048 certificates only.
	in := &acm.ListCertificatesInput{Includes: &acmtypes.Filters{KeyTypes: acmtypes.KeyAlgorithm("").Values()}}
	for {
		out, err := api.ListCertificates(s.ctx, in)
		if err != nil {
			s.fail(SourceACM, region, "", fmt.Errorf("list certificates: %w", err))
			return
		}
		for _, c := range out.CertificateSummaryList {
			if s.ctx.Err() != nil {
				return
			}
			s.acmCert(api, region, sdk.ToString(c.CertificateArn))
		}
		if sdk.ToString(out.NextToken) == "" {
			return
		}
		in.NextToken = out.NextToken
	}
}

func (s *scan) acmCert(api ACMAPI, region, certARN string) {
	out, err := api.DescribeCertificate(s.ctx, &acm.DescribeCertificateInput{CertificateArn: sdk.String(certARN)})
	if err != nil || out.Certificate == nil {
		s.fail(SourceACM, region, certARN, fmt.Errorf("describe certificate: %w", cmpErr(err, errors.New("no detail returned"))))
		return
	}
	d := out.Certificate
	domains := slices.Clone(d.SubjectAlternativeNames)
	if name := sdk.ToString(d.DomainName); name != "" && !slices.Contains(domains, name) {
		domains = append([]string{name}, domains...)
	}
	inUse := slices.Clone(d.InUseBy)
	slices.Sort(inUse)
	p := payload.ACMCert{
		ARN: certARN, Region: region, KeyAlgorithm: string(d.KeyAlgorithm), SignatureAlgorithm: sdk.ToString(d.SignatureAlgorithm),
		Domains: orEmpty(domains), InUseBy: orEmpty(inUse), Type: string(d.Type), Status: string(d.Status),
	}
	if d.NotAfter != nil {
		t := d.NotAfter.UTC()
		p.NotAfter = &t
		// A certificate with a validity period has a body. Only the public
		// certificate is read from the answer; the chain is ignored.
		body, err := api.GetCertificate(s.ctx, &acm.GetCertificateInput{CertificateArn: sdk.String(certARN)})
		if err != nil {
			s.fail(SourceACM, region, certARN, fmt.Errorf("get certificate body: %w", err))
		} else if info, err := parseCert(sdk.ToString(body.Certificate)); err != nil {
			s.fail(SourceACM, region, certARN, err)
		} else {
			p.SHA256Cert, p.SHA256SPKI = info.SHA256Cert, info.SHA256SPKI
		}
	}
	tags, err := api.ListTagsForCertificate(s.ctx, &acm.ListTagsForCertificateInput{CertificateArn: sdk.String(certARN)})
	if err != nil {
		s.fail(SourceACM, region, certARN, fmt.Errorf("list certificate tags: %w", err))
	} else {
		m := map[string]string{}
		for _, t := range tags.Tags {
			m[sdk.ToString(t.Key)] = sdk.ToString(t.Value)
		}
		p.Owner = s.owner(m)
	}
	s.observe(SourceACM, model.ObsACMCert, payload.ACMCertVersion, certARN, p)
}
