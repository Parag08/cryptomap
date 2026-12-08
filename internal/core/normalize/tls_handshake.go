package normalize

import (
	"cmp"
	"encoding/json"
	"slices"
	"strings"

	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

// tls13 is the version name the TLS probe reports for TLS 1.3.
const tls13 = "TLS1.3"

func init() { register(model.ObsTLSHandshake, payload.TLSHandshakeVersion, tlsHandshake) }

// tlsHandshake yields the endpoint asset with one key-exchange use per
// supported group (context "supported") and one for each group or key
// transport a handshake chose (context "negotiated"): the default handshake
// and the per-version ones.
func tlsHandshake(n *Normalizer, o model.Observation, index int) (inventory.Batch, error) {
	var p payload.TLSHandshake
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, err
	}
	return n.tlsEndpoint(o, index, p, inventory.ProtocolTLS)
}

// tlsEndpoint describes the TLS layer of an endpoint, whichever protocol
// carries it.
func (n *Normalizer) tlsEndpoint(o model.Observation, index int, p payload.TLSHandshake, protocol string) (inventory.Batch, error) {
	ref, err := endpointRef(o.Subject)
	if err != nil {
		return inventory.Batch{}, err
	}
	// A version a handshake negotiated is accepted, whatever became of its
	// own probe.
	versions := slices.Clone(p.VersionsSupported)
	if d := p.DefaultNegotiation; d != nil && d.Version != "" && !slices.Contains(versions, d.Version) {
		versions = append(versions, d.Version)
		slices.Sort(versions)
	}
	unknown := slices.DeleteFunc(slices.Clone(p.VersionsUnanswered), func(v string) bool { return slices.Contains(versions, v) })
	asset := inventory.Asset{
		Ref: ref, Name: ref.Natural,
		// Reached from outside by the external scanner (ARCHITECTURE §5.4 rule 4).
		Exposure: model.ExposureInternet,
		Labels: map[string]string{
			inventory.LabelProtocol: protocol, inventory.LabelTLSVersions: strings.Join(versions, ","),
		},
	}
	if len(unknown) > 0 {
		asset.Labels[inventory.LabelTLSVersionsUnknown] = strings.Join(unknown, ",")
	}
	// The hybrid groups exist only in TLS 1.3. On a server that answered the
	// TLS 1.3 probe with a refusal, an unanswered hybrid probe leaves nothing
	// open.
	tls13Possible := slices.Contains(versions, tls13) || slices.Contains(unknown, tls13)
	for _, group := range p.GroupsUnanswered {
		if !tls13Possible {
			break
		}
		if a, _ := n.reg.Resolve(group, classify.Hints{}); a.Status == model.StatusHybrid || a.Status == model.StatusSafe {
			asset.Labels[inventory.LabelTLSKexIncomplete] = "true"
		}
	}
	if p.ChainError != "" {
		asset.Labels[inventory.LabelTLSChainError] = p.ChainError
	}
	b := inventory.Batch{Assets: []inventory.Asset{asset}}

	for _, group := range p.GroupsSupported {
		a, _ := n.reg.Resolve(group, classify.Hints{})
		b.Uses = append(b.Uses, n.use(ref, a, model.PurposeKeyExchange, model.ContextSupported, o, index, map[string]any{"group": group}))
	}
	negotiations := p.VersionNegotiations
	if p.DefaultNegotiation != nil {
		negotiations = append([]payload.Negotiation{*p.DefaultNegotiation}, negotiations...)
	}
	// With no group, the cipher suite itself names the key exchange (static
	// RSA key transport).
	kex := func(d payload.Negotiation) (classify.Algorithm, bool) {
		if d.Group == "" && d.Cipher == "" {
			return classify.Algorithm{}, false
		}
		a, _ := n.reg.Resolve(cmp.Or(d.Group, d.Cipher), classify.Hints{})
		return a, true
	}
	// Handshakes that agree on a key exchange are one crypto use, which
	// keeps one excerpt: it lists every cipher suite they chose.
	ciphers := map[string][]string{}
	for _, d := range negotiations {
		if a, ok := kex(d); ok && d.Cipher != "" && !slices.Contains(ciphers[a.Qualified()], d.Cipher) {
			ciphers[a.Qualified()] = append(ciphers[a.Qualified()], d.Cipher)
		}
	}
	for _, d := range negotiations {
		a, ok := kex(d)
		if !ok {
			continue
		}
		excerpt := map[string]any{"version": d.Version, "cipher": d.Cipher, "group": d.Group}
		if all := slices.Sorted(slices.Values(ciphers[a.Qualified()])); len(all) > 1 {
			excerpt["ciphers"] = all
		}
		b.Uses = append(b.Uses, n.use(ref, a, model.PurposeKeyExchange, model.ContextNegotiated, o, index, excerpt))
	}
	return b, nil
}
