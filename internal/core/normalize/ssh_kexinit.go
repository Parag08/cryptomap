package normalize

import (
	"encoding/json"
	"slices"
	"strings"

	"github.com/Parag08/cryptomap/internal/core/classify"
	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

func init() { register(model.ObsSSHKexInit, payload.SSHKexInitVersion, sshKexInit) }

// sshKexInit yields the endpoint asset with one use (context "supported")
// per algorithm the server lists: key exchange, host key signature, cipher
// and MAC. Several names for one algorithm (group14 and group16
// Diffie-Hellman) become one use whose evidence lists the names.
func sshKexInit(n *Normalizer, o model.Observation, index int) (inventory.Batch, error) {
	var p payload.SSHKexInit
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, err
	}
	ref, err := endpointRef(o.Subject)
	if err != nil {
		return inventory.Batch{}, err
	}
	asset := inventory.Asset{
		Ref: ref, Name: ref.Natural,
		// Reached from outside by the external scanner (ARCHITECTURE §5.4 rule 4).
		Exposure: model.ExposureInternet,
		Labels:   map[string]string{inventory.LabelProtocol: inventory.ProtocolSSH},
	}
	if p.Banner != "" {
		asset.Labels[inventory.LabelSSHBanner] = p.Banner
	}
	b := inventory.Batch{}
	var offered []string
	for _, list := range []struct {
		field   string
		names   []string
		purpose model.Purpose
	}{
		{"kex", p.Kex, model.PurposeKeyExchange},
		{"hostkey", p.HostKey, model.PurposeSignature},
		{"ciphers_c2s", p.CiphersC2S, model.PurposeEncryption},
		{"macs_c2s", p.MACsC2S, model.PurposeMAC},
	} {
		var order []string // algorithm ids, in the server's order of preference
		byID := map[string]classify.Algorithm{}
		names := map[string][]string{}
		for _, name := range list.names {
			if n.reg.Marker(name) {
				continue
			}
			offered = append(offered, name)
			a, _ := n.reg.Resolve(name, classify.Hints{})
			id := a.Qualified()
			if _, seen := byID[id]; !seen {
				order = append(order, id)
				byID[id] = a
			}
			names[id] = append(names[id], name)
		}
		for _, id := range order {
			b.Uses = append(b.Uses, n.use(ref, byID[id], list.purpose, model.ContextSupported, o, index,
				map[string]any{list.field: names[id]}))
		}
	}
	if len(offered) > 0 {
		slices.Sort(offered)
		asset.Labels[inventory.LabelSSHAlgorithms] = strings.Join(slices.Compact(offered), ",")
	}
	b.Assets = []inventory.Asset{asset}
	return b, nil
}
