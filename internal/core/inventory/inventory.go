// Package inventory holds what the core builds from one batch of observations,
// before it is stored: assets, crypto uses, links and findings that refer to
// each other by natural key instead of database id.
package inventory

import (
	"cmp"
	"encoding/json"
	"slices"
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
)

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

// Batch is what normalizing one observation yields.
type Batch struct {
	Assets []Asset
	Uses   []Use
	Links  []Link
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
