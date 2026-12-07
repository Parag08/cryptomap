package normalize

import (
	"encoding/json"
	"fmt"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

func init() { register(model.ObsDNSResolution, payload.DNSResolutionVersion, dnsResolution) }

// dnsResolution yields no asset: a name and its addresses use no
// cryptography. The CNAME chain is kept for correlation, which links an
// endpoint to the cloud load balancer the chain passes through
// (ARCHITECTURE §5.4 rule 3).
func dnsResolution(_ *Normalizer, o model.Observation, _ int) (inventory.Batch, error) {
	var p payload.DNSResolution
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, fmt.Errorf("decode payload: %w", err)
	}
	if p.Name == "" {
		return inventory.Batch{}, fmt.Errorf("payload has no name")
	}
	if len(p.CNAMEs) == 0 {
		return inventory.Batch{}, nil
	}
	r := inventory.Resolution{Name: dnsName(p.Name)}
	for _, c := range p.CNAMEs {
		r.CNAMEs = append(r.CNAMEs, dnsName(c))
	}
	return inventory.Batch{Resolutions: []inventory.Resolution{r}}, nil
}
