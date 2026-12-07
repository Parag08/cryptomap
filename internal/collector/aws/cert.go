package aws

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"time"
)

// certInfo is what the connector reads from a public certificate body.
type certInfo struct {
	SHA256Cert, SHA256SPKI string
	KeyAlgorithm           string
	KeyBits                int
	Curve                  string
	SignatureAlgorithm     string
	NotAfter               time.Time
}

// parseCert reads the first certificate of a PEM body.
func parseCert(body string) (certInfo, error) {
	rest := []byte(body)
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return certInfo{}, errors.New("no certificate in the PEM body")
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return certInfo{}, fmt.Errorf("parse the certificate: %w", err)
		}
		info := certInfo{
			SHA256Cert: fingerprint(c.Raw), SHA256SPKI: fingerprint(c.RawSubjectPublicKeyInfo),
			KeyAlgorithm: c.PublicKeyAlgorithm.String(), SignatureAlgorithm: c.SignatureAlgorithm.String(),
			NotAfter: c.NotAfter.UTC(),
		}
		switch key := c.PublicKey.(type) {
		case *rsa.PublicKey:
			info.KeyBits = key.N.BitLen()
		case *ecdsa.PublicKey:
			info.Curve = key.Curve.Params().Name
			info.KeyBits = key.Curve.Params().BitSize
		case ed25519.PublicKey:
			info.KeyBits = len(key) * 8
		}
		return info, nil
	}
}

func fingerprint(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:])
}
