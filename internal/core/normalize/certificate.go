package normalize

import (
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"

	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

func init() { register(model.ObsCertificate, payload.CertificateVersion, certificate) }

// certificate yields a Certificate asset keyed by the certificate's SHA-256
// and a Key asset keyed by the SPKI's SHA-256, linked uses-key, so a renewed
// certificate that keeps its key points at the same Key asset. The
// certificate carries two uses: its public key (cert-key) and the signature
// on it (cert-sig).
func certificate(n *Normalizer, o model.Observation, index int) (inventory.Batch, error) {
	var p payload.Certificate
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, err
	}
	if !isSHA256(p.SHA256Cert) || !isSHA256(p.SHA256SPKI) {
		return inventory.Batch{}, errors.New("certificate without sha256_cert and sha256_spki fingerprints")
	}
	cert := inventory.Ref{Type: model.AssetCertificate, Natural: strings.ToLower(p.SHA256Cert)}
	key := inventory.Ref{Type: model.AssetKey, Natural: strings.ToLower(p.SHA256SPKI)}

	pub, _ := n.reg.Resolve(p.PubkeyAlg, classify.Hints{Bits: p.PubkeyBits, Curve: p.Curve})
	sig, _ := n.reg.Resolve(p.SigAlg, classify.Hints{})

	certLabels := map[string]string{
		inventory.LabelCertSubject:   p.Subject,
		inventory.LabelCertIssuer:    p.Issuer,
		inventory.LabelCertNotBefore: p.NotBefore.UTC().Format(time.RFC3339),
		inventory.LabelCertNotAfter:  p.NotAfter.UTC().Format(time.RFC3339),
		inventory.LabelKeyAlgorithm:  pub.ID,
	}
	keyLabels := map[string]string{inventory.LabelKeyAlgorithm: pub.ID}
	if p.Position != "" {
		certLabels[inventory.LabelCertPosition] = p.Position
	}
	if p.IsCA {
		certLabels[inventory.LabelCertIsCA] = "true"
	}
	if p.SelfIssued {
		certLabels[inventory.LabelCertSelf] = "true"
	}
	if hash := n.signatureHash(p.SigAlg); hash != "" {
		certLabels[inventory.LabelCertSigHash] = hash
	}
	if p.PubkeyBits > 0 {
		certLabels[inventory.LabelKeyBits] = strconv.Itoa(p.PubkeyBits)
		keyLabels[inventory.LabelKeyBits] = strconv.Itoa(p.PubkeyBits)
	}
	if p.Curve != "" {
		certLabels[inventory.LabelKeyCurve] = p.Curve
		keyLabels[inventory.LabelKeyCurve] = p.Curve
	}

	b := inventory.Batch{
		Assets: []inventory.Asset{
			{Ref: cert, Name: p.Subject, Exposure: model.ExposureUnknown, Labels: certLabels},
			{Ref: key, Name: pub.Qualified() + " key", Exposure: model.ExposureUnknown, Labels: keyLabels},
		},
		Links: []inventory.Link{{From: cert, To: key, Relation: model.RelationUsesKey}},
		Uses: []inventory.Use{
			n.use(cert, pub, model.PurposeSignature, model.ContextCertKey, o, index,
				map[string]any{"pubkey_alg": p.PubkeyAlg, "pubkey_bits": p.PubkeyBits, "curve": p.Curve}),
			n.use(cert, sig, model.PurposeSignature, model.ContextCertSig, o, index, map[string]any{"sig_alg": p.SigAlg}),
		},
	}
	if isSHA256(p.IssuerSHA256Cert) {
		issuer := inventory.Ref{Type: model.AssetCertificate, Natural: strings.ToLower(p.IssuerSHA256Cert)}
		b.Links = append(b.Links, inventory.Link{From: cert, To: issuer, Relation: model.RelationIssuedBy})
	}
	// A certificate seen on an endpoint: the endpoint presents its leaf.
	if endpoint, err := endpointRef(o.Subject); err == nil && p.Position == payload.PositionLeaf {
		b.Links = append(b.Links, inventory.Link{From: endpoint, To: cert, Relation: model.RelationPresents})
	}
	return b, nil
}

func isSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, r := range s {
		if !strings.ContainsRune("0123456789abcdefABCDEF", r) {
			return false
		}
	}
	return true
}

// signatureHash finds the hash in a signature algorithm name such as
// "SHA1-RSA", "ECDSA-SHA256" or "sha256WithRSAEncryption" and returns its
// canonical id, or "" when the name carries none (Ed25519).
func (n *Normalizer) signatureHash(sigAlg string) string {
	name := strings.ToLower(sigAlg)
	for _, sep := range []string{"with", "-"} {
		name = strings.ReplaceAll(name, sep, " ")
	}
	for _, token := range strings.Fields(name) {
		if !strings.HasPrefix(token, "sha") && !strings.HasPrefix(token, "md") {
			continue
		}
		if a, ok := n.reg.Resolve(token, classify.Hints{}); ok && len(a.Purposes) == 1 && a.Purposes[0] == model.PurposeHash {
			return a.ID
		}
	}
	return ""
}
