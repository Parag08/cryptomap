package export

import (
	"cmp"
	"fmt"
	"io"
	"slices"
	"strconv"
	"strings"
	"time"

	cdx "github.com/CycloneDX/cyclonedx-go"
	"github.com/google/uuid"

	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/version"
)

// Algorithms describes an algorithm as stored on a crypto use
// (classify.Registry).
type Algorithms interface {
	Describe(qualified string) (classify.Algorithm, bool)
}

// Names of the properties the CBOM carries beyond the CycloneDX fields.
const (
	propTarget     = "cryptomap:target"
	propTargetKind = "cryptomap:target-kind"
	propAssetType  = "cryptomap:asset-type" //nolint:gosec // a property name, not a credential
	propNatural    = "cryptomap:natural-key"
	propExposure   = "cryptomap:exposure"
	propStatus     = "cryptomap:quantum-status"
	propDeprecated = "cryptomap:deprecated"
	propStandard   = "cryptomap:standard"
)

// cbomNamespace seeds the serial number, so the same report always has the
// same one.
var cbomNamespace = uuid.NewSHA1(uuid.NameSpaceURL, []byte("https://github.com/Parag08/cryptomap/cbom"))

// primitiveOf is the CycloneDX primitive of a purpose, for an algorithm whose
// registry entry names none.
var primitiveOf = map[model.Purpose]cdx.CryptoPrimitive{
	model.PurposeKeyExchange: cdx.CryptoPrimitiveKeyAgree,
	model.PurposeSignature:   cdx.CryptoPrimitiveSignature,
	model.PurposeHash:        cdx.CryptoPrimitiveHash,
	model.PurposeMAC:         cdx.CryptoPrimitiveMAC,
	model.PurposeEncryption:  cdx.CryptoPrimitiveOther,
	model.PurposeKeyWrap:     cdx.CryptoPrimitiveOther,
	model.PurposeUnknown:     cdx.CryptoPrimitiveUnknown,
}

// componentTypes is the CycloneDX component type of the assets that are not
// cryptographic assets themselves.
var componentTypes = map[model.AssetType]cdx.ComponentType{
	model.AssetCloudResource: cdx.ComponentTypePlatform,
	model.AssetRepo:          cdx.ComponentTypeApplication,
	model.AssetCodeLocation:  cdx.ComponentTypeFile,
	model.AssetDependency:    cdx.ComponentTypeLibrary,
}

func assetRef(r inventory.Ref) string { return "asset:" + string(r.Type) + ":" + r.Natural }

func algorithmRef(id string) string { return "algorithm:" + id }

// WriteCBOM writes the report as a CycloneDX 1.6 cryptography bill of
// materials in JSON (docs/output-schema.md): one component per asset and per
// algorithm, and dependencies from endpoints to certificates to keys and
// algorithms.
func WriteCBOM(w io.Writer, rep Report, algs Algorithms) error {
	b := cbom{algs: algs, uses: map[inventory.Ref][]inventory.Use{}, links: map[inventory.Ref][]inventory.Link{}, names: map[inventory.Ref]string{}}
	for _, u := range rep.Uses {
		b.uses[u.Asset] = append(b.uses[u.Asset], u)
	}
	for _, l := range rep.Links {
		b.links[l.From] = append(b.links[l.From], l)
	}
	for _, a := range rep.Assets {
		b.names[a.Ref] = a.Name
	}

	components := []cdx.Component{}
	deps := []cdx.Dependency{}
	for _, a := range rep.Assets {
		c, dependsOn := b.asset(a)
		components = append(components, c)
		if len(dependsOn) > 0 {
			slices.Sort(dependsOn)
			dependsOn = slices.Compact(dependsOn)
			deps = append(deps, cdx.Dependency{Ref: c.BOMRef, Dependencies: &dependsOn})
		}
	}
	components = append(components, b.algorithms(rep.Uses)...)
	slices.SortFunc(components, func(x, y cdx.Component) int { return cmp.Compare(x.BOMRef, y.BOMRef) })
	slices.SortFunc(deps, func(x, y cdx.Dependency) int { return cmp.Compare(x.Ref, y.Ref) })

	at := rep.Scan.FinishedAt.UTC().Format(time.RFC3339)
	// The BOM is built for 1.6 directly and encoded as it is: the library's
	// conversion to an older version (EncodeVersion) rewrites the component
	// type cryptographic-asset to application and drops a security level of 0.
	bom := cdx.NewBOM()
	bom.SpecVersion = cdx.SpecVersion1_6
	bom.JSONSchema = "http://cyclonedx.org/schema/bom-1.6.schema.json"
	bom.SerialNumber = "urn:uuid:" + uuid.NewSHA1(cbomNamespace, []byte(rep.Scan.TargetKind+"\x00"+rep.Scan.Target+"\x00"+at)).String()
	bom.Metadata = &cdx.Metadata{
		Timestamp: at,
		Tools: &cdx.ToolsChoice{Components: &[]cdx.Component{{
			Type: cdx.ComponentTypeApplication, Name: "cryptomap", Version: version.Version,
		}}},
		Properties: &[]cdx.Property{{Name: propTarget, Value: rep.Scan.Target}, {Name: propTargetKind, Value: rep.Scan.TargetKind}},
	}
	bom.Components = &components
	bom.Dependencies = &deps

	enc := cdx.NewBOMEncoder(w, cdx.BOMFileFormatJSON).SetPretty(true)
	if err := enc.Encode(bom); err != nil {
		return fmt.Errorf("write cbom: %w", err)
	}
	return nil
}

type cbom struct {
	algs  Algorithms
	uses  map[inventory.Ref][]inventory.Use
	links map[inventory.Ref][]inventory.Link
	names map[inventory.Ref]string
}

// asset is the component of one asset and the references it depends on.
func (b cbom) asset(a inventory.Asset) (cdx.Component, []string) {
	c := cdx.Component{
		BOMRef: assetRef(a.Ref), Type: cdx.ComponentTypeCryptographicAsset, Name: cmp.Or(a.Name, a.Natural),
		Properties: &[]cdx.Property{
			{Name: propAssetType, Value: string(a.Type)},
			{Name: propNatural, Value: a.Natural},
			{Name: propExposure, Value: string(a.Exposure)},
		},
	}
	var deps []string
	// first is the first algorithm the asset uses in one of the contexts.
	first := func(contexts ...string) cdx.BOMReference {
		for _, u := range b.uses[a.Ref] {
			if slices.Contains(contexts, u.Context) {
				return cdx.BOMReference(algorithmRef(u.Algorithm))
			}
		}
		return ""
	}
	linked := func(relation string) cdx.BOMReference {
		for _, l := range b.links[a.Ref] {
			if l.Relation == relation {
				return cdx.BOMReference(assetRef(l.To))
			}
		}
		return ""
	}
	for _, u := range b.uses[a.Ref] {
		deps = append(deps, algorithmRef(u.Algorithm))
	}
	for _, l := range b.links[a.Ref] {
		if _, known := b.names[l.To]; known {
			deps = append(deps, assetRef(l.To))
		}
	}

	switch a.Type {
	case model.AssetEndpoint:
		p := &cdx.CryptoProtocolProperties{Type: cdx.CryptoProtocolTypeUnknown}
		switch a.Labels[inventory.LabelProtocol] {
		case inventory.ProtocolTLS, inventory.ProtocolSMTP: // SMTP is observed through STARTTLS
			p.Type = cdx.CryptoProtocolTypeTLS
		case inventory.ProtocolSSH:
			p.Type = cdx.CryptoProtocolTypeSSH
		}
		if versions := strings.Split(a.Labels[inventory.LabelTLSVersions], ","); versions[len(versions)-1] != "" {
			p.Version = versions[len(versions)-1] // oldest first, so the last is the newest
		}
		// One suite per way the algorithms were seen: negotiated, supported.
		byContext := map[string][]cdx.BOMReference{}
		var contexts []string
		for _, u := range b.uses[a.Ref] {
			if _, seen := byContext[u.Context]; !seen {
				contexts = append(contexts, u.Context)
			}
			if ref := cdx.BOMReference(algorithmRef(u.Algorithm)); !slices.Contains(byContext[u.Context], ref) {
				byContext[u.Context] = append(byContext[u.Context], ref)
			}
		}
		slices.Sort(contexts)
		suites := []cdx.CipherSuite{}
		for _, ctx := range contexts {
			refs := byContext[ctx]
			slices.Sort(refs)
			suites = append(suites, cdx.CipherSuite{Name: ctx, Algorithms: &refs})
		}
		if len(suites) > 0 {
			p.CipherSuites = &suites
		}
		c.CryptoProperties = &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeProtocol, ProtocolProperties: p}
	case model.AssetCertificate:
		c.CryptoProperties = &cdx.CryptoProperties{
			AssetType: cdx.CryptoAssetTypeCertificate,
			CertificateProperties: &cdx.CertificateProperties{
				SubjectName: a.Labels[inventory.LabelCertSubject], IssuerName: a.Labels[inventory.LabelCertIssuer],
				NotValidBefore: timeLabel(a.Labels[inventory.LabelCertNotBefore]), NotValidAfter: timeLabel(a.Labels[inventory.LabelCertNotAfter]),
				SignatureAlgorithmRef: first(model.ContextCertSig), SubjectPublicKeyRef: linked(model.RelationUsesKey),
				CertificateFormat: "X.509",
			},
		}
	case model.AssetKey:
		m := &cdx.RelatedCryptoMaterialProperties{
			Type: cdx.RelatedCryptoMaterialTypePublicKey, ID: a.Natural, AlgorithmRef: first(model.ContextCertKey),
		}
		if bits, err := strconv.Atoi(a.Labels[inventory.LabelKeyBits]); err == nil && bits > 0 {
			m.Size = &bits
		}
		c.CryptoProperties = &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeRelatedCryptoMaterial, RelatedCryptoMaterialProperties: m}
	default:
		// Not a cryptographic asset itself: it is listed as what it is,
		// and depends on the algorithms it uses.
		c.Type = cmp.Or(componentTypes[a.Type], cdx.ComponentTypeApplication)
	}
	return c, deps
}

// timeLabel is a label's time in the form CycloneDX wants, or "" when the
// label is not a time.
func timeLabel(s string) string {
	t, err := time.Parse(time.RFC3339, s)
	if err != nil {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// algorithms is one component per algorithm in use, with where it was seen.
func (b cbom) algorithms(uses []inventory.Use) []cdx.Component {
	type seen struct {
		status      model.QuantumStatus
		deprecated  bool
		purposes    []model.Purpose
		occurrences []cdx.EvidenceOccurrence
	}
	byID := map[string]*seen{}
	var ids []string
	for _, u := range uses {
		s := byID[u.Algorithm]
		if s == nil {
			s = &seen{status: u.Status}
			byID[u.Algorithm] = s
			ids = append(ids, u.Algorithm)
		}
		s.deprecated = s.deprecated || u.Deprecated
		if !slices.Contains(s.purposes, u.Purpose) {
			s.purposes = append(s.purposes, u.Purpose)
		}
		s.occurrences = append(s.occurrences, cdx.EvidenceOccurrence{
			Location: cmp.Or(b.names[u.Asset], u.Asset.Natural), AdditionalContext: u.Context + " " + string(u.Purpose),
		})
	}

	var out []cdx.Component
	for _, id := range ids {
		s := byID[id]
		props := []cdx.Property{{Name: propStatus, Value: string(s.status)}}
		ap := &cdx.CryptoAlgorithmProperties{Primitive: cdx.CryptoPrimitiveOther}
		if len(s.purposes) == 1 {
			ap.Primitive = primitiveOf[s.purposes[0]]
		}
		a, known := b.algs.Describe(id)
		if known {
			if a.Primitive != "" {
				ap.Primitive = cdx.CryptoPrimitive(a.Primitive)
			}
			if a.Bits > 0 {
				ap.ParameterSetIdentifier = strconv.Itoa(a.Bits)
			}
			ap.Curve = a.Curve
			ap.NistQuantumSecurityLevel = a.NISTLevel
			for _, std := range a.Standards {
				props = append(props, cdx.Property{Name: propStandard, Value: std})
			}
			s.deprecated = s.deprecated || a.Deprecated
		}
		// Shor's algorithm breaks it: no post-quantum security at all.
		if ap.NistQuantumSecurityLevel == nil && s.status == model.StatusVulnerable {
			ap.NistQuantumSecurityLevel = new(int)
		}
		if s.deprecated {
			props = append(props, cdx.Property{Name: propDeprecated, Value: "true"})
		}
		out = append(out, cdx.Component{
			BOMRef: algorithmRef(id), Type: cdx.ComponentTypeCryptographicAsset, Name: id,
			CryptoProperties: &cdx.CryptoProperties{AssetType: cdx.CryptoAssetTypeAlgorithm, AlgorithmProperties: ap},
			Evidence:         &cdx.Evidence{Occurrences: &s.occurrences},
			Properties:       &props,
		})
	}
	return out
}
