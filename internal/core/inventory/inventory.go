// Package inventory holds what the core builds from one batch of observations,
// before it is stored: assets, crypto uses, links and findings that refer to
// each other by natural key instead of database id.
package inventory

import (
	"cmp"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/Parag08/cryptomap/internal/model"
)

// Labels the normalizers put on assets. Finding rules read them.
const (
	LabelProtocol           = "protocol"             // endpoint: tls, ssh or smtp (see Protocols)
	LabelSSHBanner          = "ssh.banner"           // endpoint: the server's identification string
	LabelSSHAlgorithms      = "ssh.algorithms"       // endpoint: every algorithm name the server offers, as sent, comma-separated
	LabelSMTPStartTLS       = "smtp.starttls"        // endpoint: "true" or "false", whether STARTTLS is offered
	LabelTLSVersions        = "tls.versions"         // endpoint: accepted versions, comma-separated, oldest first
	LabelTLSVersionsUnknown = "tls.versions_unknown" // endpoint: versions whose probe got no answer
	// LabelTLSKexIncomplete is "true" when the probe of a hybrid or
	// post-quantum group got no answer, so "classical only" is not proven.
	LabelTLSKexIncomplete = "tls.kex_incomplete"
	LabelTLSChainError    = "tls.chain_error" // endpoint: why the presented chain does not verify
	LabelCertSubject      = "cert.subject"
	LabelCertIssuer       = "cert.issuer"
	LabelCertNotBefore    = "cert.not_before" // RFC 3339
	LabelCertNotAfter     = "cert.not_after"  // RFC 3339
	LabelCertPosition     = "cert.position"   // leaf, intermediate or root
	LabelCertIsCA         = "cert.is_ca"      // "true" when set
	LabelCertSelf         = "cert.self_signed"
	LabelCertSigHash      = "cert.signature_hash" // canonical id of the signature's hash, e.g. sha1
	LabelKeyAlgorithm     = "key.algorithm"       // canonical id, e.g. rsa
	LabelKeyBits          = "key.bits"
	LabelKeyCurve         = "key.curve"

	LabelOwnerTag = "owner.tag" // the owner tag of a cloud resource; an endpoint it fronts inherits it
	LabelRegion   = "aws.region"
	LabelARN      = "aws.arn" // certificate: the ACM or IAM certificate it is in AWS
	// LabelDNSName is the name a load balancer or distribution is reached
	// under. A scanned host whose CNAME chain holds it is fronted by the
	// resource. LabelListenerPort narrows that to one port.
	LabelDNSName         = "cloud.dns_name"
	LabelListenerPort    = "cloud.listener_port"
	LabelTLSPolicy       = "cloud.tls_policy"  // the provider's name of the TLS policy
	LabelKMSUsage        = "kms.key_usage"     // as AWS names it: SIGN_VERIFY, ENCRYPT_DECRYPT, ...
	LabelKMSSpec         = "kms.key_spec"      // as AWS names it
	LabelKMSState        = "kms.state"         // as AWS names it
	LabelKMSManager      = "kms.key_manager"   // CUSTOMER or AWS
	LabelKMSRotation     = "kms.rotation"      // "true" or "false"; absent where rotation does not apply
	LabelKMSAliases      = "kms.aliases"       // comma-separated
	LabelLongLivedSigner = "signer.long_lived" // "true" for a key whose signatures are relied on for years (RISK_MODEL §1a)

	LabelCodeRepo     = "code.repo"
	LabelCodePath     = "code.path"
	LabelCodeLine     = "code.line"
	LabelCodeLanguage = "code.language"
	LabelCodeCommit   = "code.commit"
	// LabelCodeFindingRules lists the finding rules the Semgrep matches at a
	// code location are evidence for (their cryptomap_rule), when a match
	// names no algorithm to record as a crypto use.
	LabelCodeFindingRules = "code.finding_rules"

	LabelDepEcosystem = "dep.ecosystem"
	LabelDepName      = "dep.name"
	LabelDepVersions  = "dep.versions"  // every version the manifests name, comma-separated
	LabelDepManifests = "dep.manifests" // the manifests that name it
	// LabelDepBelowPQMin lists the versions without post-quantum support.
	LabelDepBelowPQMin   = "dep.below_pq_min"
	LabelDepPQMinVersion = "dep.pq_min_version" // the first version with it, if there is one
	// LabelDepConfidence is the confidence (C, RISK_MODEL §1b) of the best
	// sighting of a version in LabelDepBelowPQMin.
	LabelDepConfidence = "dep.confidence"
)

// AnyVersion stands in LabelDepBelowPQMin for a manifest that fixes no
// version of a library that has no post-quantum release.
const AnyVersion = "*"

// setLabels hold a comma-separated set: when two observations describe one
// asset, the sets are joined.
var setLabels = map[string]bool{
	LabelCodeFindingRules: true, LabelDepVersions: true, LabelDepManifests: true, LabelDepBelowPQMin: true, LabelKMSAliases: true,
}

// maxLabels hold a number: the highest one reported wins.
var maxLabels = map[string]bool{LabelDepConfidence: true}

// MergeLabel returns the value of a label that two observations of one asset
// both set, and whether the label has a rule of its own for that.
func MergeLabel(name, old, value string) (string, bool) {
	switch {
	case setLabels[name]:
		set := append(SplitSet(old), SplitSet(value)...)
		slices.Sort(set)
		return strings.Join(slices.Compact(set), ","), true
	case maxLabels[name]:
		a, _ := strconv.ParseFloat(old, 64)
		b, _ := strconv.ParseFloat(value, 64)
		if b > a {
			return value, true
		}
		return old, true
	}
	return "", false
}

// SplitSet reads a comma-separated label.
func SplitSet(v string) []string {
	if v == "" {
		return nil
	}
	return strings.Split(v, ",")
}

// Kinds of finding rule.
const (
	KindPQ      = "pq"
	KindHygiene = "hygiene"
)

// Ref names an asset by its natural key (docs/ARCHITECTURE.md §5.1).
type Ref struct {
	Type    model.AssetType `json:"type"`
	Natural string          `json:"natural"`
}

// Compare orders refs by type, then natural key.
func (r Ref) Compare(o Ref) int {
	return cmp.Or(cmp.Compare(r.Type, o.Type), cmp.Compare(r.Natural, o.Natural))
}

// Asset is a thing that uses cryptography.
type Asset struct {
	Ref
	Name         string            `json:"name"`
	Exposure     model.Exposure    `json:"exposure"`
	SecrecyYears *int              `json:"secrecy_years,omitempty"`
	Labels       map[string]string `json:"labels,omitempty"`
}

// Evidence is the proof for a crypto use from one source.
type Evidence struct {
	Source      string          `json:"source"`
	ObservedAt  time.Time       `json:"observed_at"`
	Observation int             `json:"-"` // index into the observations the inventory was built from
	Excerpt     json.RawMessage `json:"excerpt"`
}

// UseKey identifies a crypto use: one algorithm, for one purpose, seen one way
// on one asset.
type UseKey struct {
	Asset     Ref           `json:"asset"`
	Algorithm string        `json:"algorithm"`
	Purpose   model.Purpose `json:"purpose"`
	Context   string        `json:"context"`
}

// Compare orders use keys.
func (k UseKey) Compare(o UseKey) int {
	return cmp.Or(k.Asset.Compare(o.Asset), cmp.Compare(k.Context, o.Context),
		cmp.Compare(k.Algorithm, o.Algorithm), cmp.Compare(k.Purpose, o.Purpose))
}

// Use is one use of one algorithm by one asset.
type Use struct {
	UseKey
	Status          model.QuantumStatus `json:"status"`
	Deprecated      bool                `json:"deprecated,omitempty"` // a pre-standard draft
	Confidence      float64             `json:"confidence"`
	RegistryVersion int                 `json:"registry_version"`
	Evidence        []Evidence          `json:"evidence"`
	// FindingRules are the finding rules a code match says this use is
	// evidence for (the Semgrep rule's cryptomap_rule). Empty for a use that
	// was not found in code: the predicates of rules.yaml decide there.
	FindingRules []string `json:"-"`
}

// Link is a directed relation between two assets.
type Link struct {
	From     Ref    `json:"from"`
	To       Ref    `json:"to"`
	Relation string `json:"relation"`
}

// Compare orders links.
func (l Link) Compare(o Link) int {
	return cmp.Or(l.From.Compare(o.From), cmp.Compare(l.Relation, o.Relation), l.To.Compare(o.To))
}

// Protocols an endpoint is observed speaking (LabelProtocol). SMTP is SMTP
// with STARTTLS: its TLS layer is described like any other.
const (
	ProtocolTLS  = "tls"
	ProtocolSSH  = "ssh"
	ProtocolSMTP = "smtp"
)

// Protocols lists the values of LabelProtocol.
var Protocols = []string{ProtocolTLS, ProtocolSSH, ProtocolSMTP}

// Finding is an actionable item.
type Finding struct {
	Asset          Ref               `json:"asset"`
	RuleID         string            `json:"rule_id"`
	Kind           string            `json:"kind"`
	Severity       model.Severity    `json:"severity"`
	RiskScore      float64           `json:"risk_score"`
	RiskFactors    model.RiskFactors `json:"risk_factors"`
	Wave           model.Wave        `json:"wave"`
	Title          string            `json:"title"`
	Recommendation string            `json:"recommendation"`
	Uses           []UseKey          `json:"crypto_uses"`
}

// Readiness is the pair of scores of docs/RISK_MODEL.md §5.
type Readiness struct {
	Readiness  float64 `json:"readiness"`
	Achievable float64 `json:"readiness_achievable"`
	Assets     int     `json:"assets"`           // assets with crypto, the ones the score covers
	Blocked    int     `json:"blocked_findings"` // open PQ findings the customer cannot fix
}

// Alias says that two refs name one asset: an ACM certificate is known to
// the resources that use it by ARN, and to everything else by its hash.
type Alias struct {
	From Ref // the name other observations use
	To   Ref // the asset
}

// Resolution is a scanned name and the CNAME chain it resolves through.
type Resolution struct {
	Name   string
	CNAMEs []string
}

// Batch is what normalizing one observation yields.
type Batch struct {
	Assets      []Asset
	Uses        []Use
	Links       []Link
	Aliases     []Alias
	Resolutions []Resolution
}

// Inventory is the result of one pass over a batch of observations.
type Inventory struct {
	Assets   []Asset   `json:"assets"`
	Uses     []Use     `json:"crypto_uses"`
	Links    []Link    `json:"links"`
	Findings []Finding `json:"findings"`
	// Readiness is nil when no asset uses cryptography: an empty estate has
	// no score, not 100.
	Readiness *Readiness `json:"readiness"`
}

// Sort puts every list in its stable order: assets, uses and links by key,
// findings by risk, highest first.
func (inv *Inventory) Sort() {
	slices.SortFunc(inv.Assets, func(a, b Asset) int { return a.Compare(b.Ref) })
	slices.SortFunc(inv.Uses, func(a, b Use) int { return a.Compare(b.UseKey) })
	slices.SortFunc(inv.Links, Link.Compare)
	slices.SortFunc(inv.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(b.RiskScore, a.RiskScore), cmp.Compare(a.RuleID, b.RuleID), a.Asset.Compare(b.Asset))
	})
	for i := range inv.Findings {
		slices.SortFunc(inv.Findings[i].Uses, UseKey.Compare)
	}
}
