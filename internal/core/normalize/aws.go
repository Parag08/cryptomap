package normalize

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

func init() {
	register(model.ObsKMSKey, payload.KMSKeyVersion, kmsKey)
	register(model.ObsACMCert, payload.ACMCertVersion, acmCert)
	register(model.ObsIAMServerCert, payload.IAMServerCertVersion, iamServerCert)
	register(model.ObsLBPolicy, payload.LBPolicyVersion, lbPolicy)
	register(model.ObsCloudFrontDist, payload.CloudFrontDistVersion, cloudFrontDist)
	register(model.ObsAPIGWDomain, payload.APIGWDomainVersion, apiGWDomain)
}

// Values of the AWS APIs the normalizers read.
const (
	kmsSignVerify     = "SIGN_VERIFY"
	kmsEncryptDecrypt = "ENCRYPT_DECRYPT"
	kmsKeyAgreement   = "KEY_AGREEMENT"
	kmsMAC            = "GENERATE_VERIFY_MAC"
	lbInternetFacing  = "internet-facing"
	apiGWPrivate      = "PRIVATE"
)

// The key exchange a load balancer policy stands for. AWS does not list a
// policy's groups: a post-quantum policy offers the hybrid group, any other
// policy elliptic-curve Diffie-Hellman on curves it does not name.
const (
	ecdsaFamily      = "ecdsa" // the registry family of an ECC_* key spec
	ecdhGeneric      = "ECDH-ES"
	lbHybridGroup    = "X25519MLKEM768"
	lbClassicalGroup = "ECDHE"
)

// kmsPurposes maps a KMS key usage to what the key is used for.
var kmsPurposes = map[string]model.Purpose{
	kmsSignVerify:     model.PurposeSignature,
	kmsEncryptDecrypt: model.PurposeEncryption,
	kmsKeyAgreement:   model.PurposeKeyExchange,
	kmsMAC:            model.PurposeMAC,
}

func arnRef(t model.AssetType, arn string) (inventory.Ref, error) {
	if !strings.HasPrefix(arn, "arn:") {
		return inventory.Ref{}, fmt.Errorf("payload has no ARN: %q", arn)
	}
	return inventory.Ref{Type: t, Natural: arn}, nil
}

// cloudLabels are the labels every AWS asset has.
func cloudLabels(region, owner string) map[string]string {
	l := map[string]string{}
	if region != "" {
		l[inventory.LabelRegion] = region
	}
	if owner != "" {
		l[inventory.LabelOwnerTag] = owner
	}
	return l
}

// kmsKey yields a Key asset keyed by the key's ARN, since KMS does not give
// out a public key to fingerprint, with one use: the key spec, for the
// purpose the key usage names. A key is internal: only AWS principals reach it.
func kmsKey(n *Normalizer, o model.Observation, index int) (inventory.Batch, error) {
	var p payload.KMSKey
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, err
	}
	ref, err := arnRef(model.AssetKey, p.ARN)
	if err != nil {
		return inventory.Batch{}, err
	}
	if p.KeySpec == "" {
		return inventory.Batch{}, errors.New("KMS key without a key spec")
	}
	a, _ := n.reg.Resolve(p.KeySpec, classify.Hints{})
	purpose, ok := kmsPurposes[p.KeyUsage]
	if !ok {
		purpose = model.PurposeUnknown
	}
	// KMS names an elliptic-curve key by its curve only. The registry reads
	// that as ECDSA; a key for key agreement does ECDH on the same curve.
	if p.KeyUsage == kmsKeyAgreement && a.Family == ecdsaFamily {
		if kex, ok := n.reg.Resolve(a.Curve, classify.Hints{}); ok && slices.Contains(kex.Purposes, model.PurposeKeyExchange) {
			a = kex
		} else {
			a, _ = n.reg.Resolve(ecdhGeneric, classify.Hints{})
		}
	}
	labels := cloudLabels(p.Region, p.Owner)
	labels[inventory.LabelKeyAlgorithm] = a.ID
	labels[inventory.LabelKMSSpec] = p.KeySpec
	for label, v := range map[string]string{
		inventory.LabelKMSUsage: p.KeyUsage, inventory.LabelKMSState: p.State, inventory.LabelKMSManager: p.KeyManager,
		inventory.LabelKMSAliases: strings.Join(p.Aliases, ","),
	} {
		if v != "" {
			labels[label] = v
		}
	}
	if p.RotationEnabled != nil {
		labels[inventory.LabelKMSRotation] = strconv.FormatBool(*p.RotationEnabled)
	}
	// What a KMS signing key signs is relied on for as long as the key
	// lives, and KMS keys do not expire (RISK_MODEL §1a).
	if p.KeyUsage == kmsSignVerify {
		labels[inventory.LabelLongLivedSigner] = "true"
	}
	name := p.ARN
	if len(p.Aliases) > 0 {
		name = p.Aliases[0]
	}
	return inventory.Batch{
		Assets: []inventory.Asset{{Ref: ref, Name: name, Exposure: model.ExposureInternal, Labels: labels}},
		Uses: []inventory.Use{n.use(ref, a, purpose, model.ContextConfigured, o, index,
			map[string]any{"key_spec": p.KeySpec, "key_usage": p.KeyUsage})},
	}, nil
}

// awsCert is what ACM and IAM both say about a certificate.
type awsCert struct {
	arn, region, owner, name string
	keyAlgorithm             string
	keyBits                  int
	curve                    string
	signatureAlgorithm       string
	notAfter                 *time.Time
	sha256Cert, sha256SPKI   string
	inUseBy                  []string
}

// awsCertificate yields the same Certificate and Key assets as a certificate
// seen in a handshake, keyed by the same hashes, so one certificate found
// both ways is one asset with evidence from both (ARCHITECTURE §5.4 rule 1).
// The certificate's ARN becomes an alias of it, for the resources that name
// it that way. A certificate that is not issued yet has no body to hash and
// yields nothing.
func (n *Normalizer) awsCertificate(c awsCert, o model.Observation, index int) (inventory.Batch, error) {
	arn, err := arnRef(model.AssetCertificate, c.arn)
	if err != nil {
		return inventory.Batch{}, err
	}
	if c.sha256Cert == "" && c.sha256SPKI == "" {
		return inventory.Batch{}, nil
	}
	if !isSHA256(c.sha256Cert) || !isSHA256(c.sha256SPKI) {
		return inventory.Batch{}, errors.New("certificate without sha256_cert and sha256_spki fingerprints")
	}
	cert := inventory.Ref{Type: model.AssetCertificate, Natural: strings.ToLower(c.sha256Cert)}
	key := inventory.Ref{Type: model.AssetKey, Natural: strings.ToLower(c.sha256SPKI)}

	pub, _ := n.reg.Resolve(c.keyAlgorithm, classify.Hints{Bits: c.keyBits, Curve: c.curve})
	certLabels := cloudLabels(c.region, c.owner)
	certLabels[inventory.LabelARN] = c.arn
	certLabels[inventory.LabelKeyAlgorithm] = pub.ID
	// A certificate held for a load balancer or a distribution is the one
	// it presents.
	certLabels[inventory.LabelCertPosition] = payload.PositionLeaf
	keyLabels := map[string]string{inventory.LabelKeyAlgorithm: pub.ID}
	if c.notAfter != nil {
		certLabels[inventory.LabelCertNotAfter] = c.notAfter.UTC().Format(time.RFC3339)
	}
	if pub.Bits > 0 {
		certLabels[inventory.LabelKeyBits] = strconv.Itoa(pub.Bits)
		keyLabels[inventory.LabelKeyBits] = strconv.Itoa(pub.Bits)
	}
	if pub.Curve != "" {
		certLabels[inventory.LabelKeyCurve] = pub.Curve
		keyLabels[inventory.LabelKeyCurve] = pub.Curve
	}
	b := inventory.Batch{
		Assets: []inventory.Asset{
			{Ref: cert, Name: c.name, Exposure: model.ExposureInternal, Labels: certLabels},
			{Ref: key, Name: pub.Qualified() + " key", Exposure: model.ExposureInternal, Labels: keyLabels},
		},
		Links:   []inventory.Link{{From: cert, To: key, Relation: model.RelationUsesKey}},
		Aliases: []inventory.Alias{{From: arn, To: cert}},
		Uses: []inventory.Use{n.use(cert, pub, model.PurposeSignature, model.ContextCertKey, o, index,
			map[string]any{"key_algorithm": c.keyAlgorithm, "arn": c.arn})},
	}
	if c.signatureAlgorithm != "" {
		sig, _ := n.reg.Resolve(c.signatureAlgorithm, classify.Hints{})
		b.Uses = append(b.Uses, n.use(cert, sig, model.PurposeSignature, model.ContextCertSig, o, index,
			map[string]any{"sig_alg": c.signatureAlgorithm, "arn": c.arn}))
		if hash := n.signatureHash(c.signatureAlgorithm); hash != "" {
			certLabels[inventory.LabelCertSigHash] = hash
		}
	}
	// The resources ACM says use the certificate. One that was not itself
	// observed has no asset, and its link is dropped.
	for _, user := range c.inUseBy {
		if from, err := arnRef(model.AssetCloudResource, user); err == nil {
			b.Links = append(b.Links, inventory.Link{From: from, To: cert, Relation: model.RelationTerminatesWith})
		}
	}
	return b, nil
}

func acmCert(n *Normalizer, o model.Observation, index int) (inventory.Batch, error) {
	var p payload.ACMCert
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, err
	}
	name := p.ARN
	if len(p.Domains) > 0 {
		name = p.Domains[0]
	}
	return n.awsCertificate(awsCert{
		arn: p.ARN, region: p.Region, owner: p.Owner, name: name, keyAlgorithm: p.KeyAlgorithm,
		signatureAlgorithm: p.SignatureAlgorithm, notAfter: p.NotAfter, sha256Cert: p.SHA256Cert, sha256SPKI: p.SHA256SPKI,
		inUseBy: p.InUseBy,
	}, o, index)
}

func iamServerCert(n *Normalizer, o model.Observation, index int) (inventory.Batch, error) {
	var p payload.IAMServerCert
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, err
	}
	return n.awsCertificate(awsCert{
		arn: p.ARN, owner: p.Owner, name: p.Name, keyAlgorithm: p.KeyAlgorithm, keyBits: p.KeyBits, curve: p.Curve,
		signatureAlgorithm: p.SignatureAlgorithm, notAfter: p.NotAfter, sha256Cert: p.SHA256Cert, sha256SPKI: p.SHA256SPKI,
	}, o, index)
}

// terminates links a cloud resource to the certificates it names by ARN.
func terminates(from inventory.Ref, arns ...string) []inventory.Link {
	var out []inventory.Link
	for _, arn := range arns {
		if to, err := arnRef(model.AssetCertificate, arn); err == nil {
			out = append(out, inventory.Link{From: from, To: to, Relation: model.RelationTerminatesWith})
		}
	}
	return out
}

// lbPolicy yields a CloudResource asset for the listener, with the key
// exchange its TLS policy stands for as a configured use. An internet-facing
// load balancer is exposed to the internet (ARCHITECTURE §5.4 rule 4).
func lbPolicy(n *Normalizer, o model.Observation, index int) (inventory.Batch, error) {
	var p payload.LBPolicy
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, err
	}
	ref, err := arnRef(model.AssetCloudResource, p.ARN)
	if err != nil {
		return inventory.Batch{}, err
	}
	labels := cloudLabels(p.Region, p.Owner)
	name := p.ARN
	if p.DNSName != "" {
		labels[inventory.LabelDNSName] = dnsName(p.DNSName)
		name = dnsName(p.DNSName)
		if p.ListenerPort > 0 {
			labels[inventory.LabelListenerPort] = strconv.Itoa(p.ListenerPort)
			name += ":" + strconv.Itoa(p.ListenerPort)
		}
	}
	exposure := model.ExposureInternal
	if p.Scheme == lbInternetFacing {
		exposure = model.ExposureInternet
	}
	b := inventory.Batch{
		Assets: []inventory.Asset{{Ref: ref, Name: name, Exposure: exposure, Labels: labels}},
		Links:  terminates(ref, p.CertificateARNs...),
	}
	if p.PolicyName != "" {
		labels[inventory.LabelTLSPolicy] = p.PolicyName
		group := lbClassicalGroup
		if p.PQHybrid {
			group = lbHybridGroup
		}
		a, _ := n.reg.Resolve(group, classify.Hints{})
		b.Uses = append(b.Uses, n.use(ref, a, model.PurposeKeyExchange, model.ContextConfigured, o, index,
			map[string]any{"policy_name": p.PolicyName, "pq_hybrid": p.PQHybrid}))
	}
	return b, nil
}

// cloudFrontDist yields a CloudResource asset linked to its certificate. An
// enabled distribution is reached from the internet. The payload names no algorithm,
// so the asset has no crypto use of its own: its certificate has them.
func cloudFrontDist(_ *Normalizer, o model.Observation, _ int) (inventory.Batch, error) {
	var p payload.CloudFrontDist
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, err
	}
	ref, err := arnRef(model.AssetCloudResource, p.ARN)
	if err != nil {
		return inventory.Batch{}, err
	}
	labels := cloudLabels("", p.Owner)
	name := p.ARN
	if p.DomainName != "" {
		labels[inventory.LabelDNSName] = dnsName(p.DomainName)
		name = dnsName(p.DomainName)
	}
	if p.MinProtocol != "" {
		labels[inventory.LabelTLSPolicy] = p.MinProtocol
	}
	// A disabled distribution serves nothing.
	exposure := model.ExposureInternal
	if p.Enabled {
		exposure = model.ExposureInternet
	}
	return inventory.Batch{
		Assets: []inventory.Asset{{Ref: ref, Name: name, Exposure: exposure, Labels: labels}},
		Links:  terminates(ref, p.ACMARN),
	}, nil
}

// apiGWDomain yields a CloudResource asset linked to its certificate. A
// custom domain is reached from the internet unless every endpoint behind it
// is private.
func apiGWDomain(_ *Normalizer, o model.Observation, _ int) (inventory.Batch, error) {
	var p payload.APIGWDomain
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, err
	}
	ref, err := arnRef(model.AssetCloudResource, p.ARN)
	if err != nil {
		return inventory.Batch{}, err
	}
	labels := cloudLabels(p.Region, p.Owner)
	if p.SecurityPolicy != "" {
		labels[inventory.LabelTLSPolicy] = p.SecurityPolicy
	}
	exposure := model.ExposureInternet
	if len(p.EndpointTypes) > 0 && !slices.ContainsFunc(p.EndpointTypes, func(t string) bool { return t != apiGWPrivate }) {
		exposure = model.ExposureInternal
	}
	name := p.Name
	if name == "" {
		name = p.ARN
	}
	return inventory.Batch{
		Assets: []inventory.Asset{{Ref: ref, Name: name, Exposure: exposure, Labels: labels}},
		Links:  terminates(ref, p.ACMARN),
	}, nil
}

// dnsName is a DNS name as correlation compares it: lower case, no final dot.
func dnsName(s string) string { return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), ".")) }
