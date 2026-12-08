package aws

import (
	"errors"
	"fmt"

	sdk "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/iam"

	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

// iam emits one IAMServerCert per server certificate. IAM is global.
func (s *scan) iam() {
	api := s.clients.IAM()
	in := &iam.ListServerCertificatesInput{}
	for {
		out, err := api.ListServerCertificates(s.ctx, in)
		if err != nil {
			s.fail(SourceIAM, "", "", fmt.Errorf("list server certificates: %w", err))
			return
		}
		for _, m := range out.ServerCertificateMetadataList {
			if s.ctx.Err() != nil {
				return
			}
			s.serverCert(api, sdk.ToString(m.Arn), sdk.ToString(m.ServerCertificateName))
		}
		if !out.IsTruncated || sdk.ToString(out.Marker) == "" {
			return
		}
		in.Marker = out.Marker
	}
}

func (s *scan) serverCert(api IAMAPI, certARN, name string) {
	out, err := api.GetServerCertificate(s.ctx, &iam.GetServerCertificateInput{ServerCertificateName: sdk.String(name)})
	if err != nil || out.ServerCertificate == nil {
		s.fail(SourceIAM, "", certARN, fmt.Errorf("get server certificate: %w", cmpErr(err, errors.New("no certificate returned"))))
		return
	}
	c := out.ServerCertificate
	p := payload.IAMServerCert{ARN: certARN, Name: name}
	if m := c.ServerCertificateMetadata; m != nil && m.Expiration != nil {
		t := m.Expiration.UTC()
		p.NotAfter = &t
	}
	// The certificate is still reported when its body does not parse.
	if info, err := parseCert(sdk.ToString(c.CertificateBody)); err != nil {
		s.fail(SourceIAM, "", certARN, err)
	} else {
		p.KeyAlgorithm, p.KeyBits, p.Curve = info.KeyAlgorithm, info.KeyBits, info.Curve
		p.SignatureAlgorithm, p.SHA256Cert, p.SHA256SPKI = info.SignatureAlgorithm, info.SHA256Cert, info.SHA256SPKI
		p.NotAfter = &info.NotAfter
	}
	tags := map[string]string{}
	for _, t := range c.Tags {
		tags[sdk.ToString(t.Key)] = sdk.ToString(t.Value)
	}
	p.Owner = s.owner(tags)
	s.observe(SourceIAM, model.ObsIAMServerCert, payload.IAMServerCertVersion, certARN, p)
}
