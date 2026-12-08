package aws

import (
	"fmt"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/cloudfront"
	cftypes "github.com/aws/aws-sdk-go-v2/service/cloudfront/types"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

// cloudfront emits one CloudFrontDist per distribution. CloudFront is global.
func (s *scan) cloudfront() {
	api := s.clients.CloudFront()
	in := &cloudfront.ListDistributionsInput{}
	for {
		out, err := api.ListDistributions(s.ctx, in)
		if err != nil || out.DistributionList == nil {
			s.fail(SourceCloudFront, "", "", fmt.Errorf("list distributions: %w", cmpErr(err, fmt.Errorf("no list returned"))))
			return
		}
		for _, d := range out.DistributionList.Items {
			if s.ctx.Err() != nil {
				return
			}
			s.distribution(api, d)
		}
		if !sdk.ToBool(out.DistributionList.IsTruncated) || sdk.ToString(out.DistributionList.NextMarker) == "" {
			return
		}
		in.Marker = out.DistributionList.NextMarker
	}
}

func (s *scan) distribution(api CloudFrontAPI, d cftypes.DistributionSummary) {
	distARN := sdk.ToString(d.ARN)
	p := payload.CloudFrontDist{
		ID: sdk.ToString(d.Id), ARN: distARN, DomainName: sdk.ToString(d.DomainName),
		Aliases: []string{}, Enabled: sdk.ToBool(d.Enabled), CertSource: payload.CertSourceCloudFront,
	}
	if d.Aliases != nil {
		p.Aliases = orEmpty(d.Aliases.Items)
	}
	if vc := d.ViewerCertificate; vc != nil {
		p.MinProtocol = string(vc.MinimumProtocolVersion)
		p.ACMARN, p.IAMCertificateID = sdk.ToString(vc.ACMCertificateArn), sdk.ToString(vc.IAMCertificateId)
		switch {
		case p.ACMARN != "":
			p.CertSource = payload.CertSourceACM
		case p.IAMCertificateID != "":
			p.CertSource = payload.CertSourceIAM
		}
	}
	tags, err := api.ListTagsForResource(s.ctx, &cloudfront.ListTagsForResourceInput{Resource: d.ARN})
	if err != nil {
		s.fail(SourceCloudFront, "", distARN, fmt.Errorf("list distribution tags: %w", err))
	} else if tags.Tags != nil {
		m := map[string]string{}
		for _, t := range tags.Tags.Items {
			m[sdk.ToString(t.Key)] = sdk.ToString(t.Value)
		}
		p.Owner = s.owner(m)
	}
	s.observe(SourceCloudFront, model.ObsCloudFrontDist, payload.CloudFrontDistVersion, distARN, p)
}
