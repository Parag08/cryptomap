package normalize

import (
	"encoding/json"
	"fmt"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

func init() { register(model.ObsDNSResolution, payload.DNSResolutionVersion, dnsResolution) }

// dnsResolution yields nothing: a name and its addresses use no cryptography.
// The observation is kept for correlation, which links an endpoint to the
// cloud load balancer its CNAME chain ends at (ARCHITECTURE §5.4, Week 3).
func dnsResolution(_ *Normalizer, o model.Observation, _ int) (inventory.Batch, error) {
	var p payload.DNSResolution
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, fmt.Errorf("decode payload: %w", err)
	}
	if p.Name == "" {
		return inventory.Batch{}, fmt.Errorf("payload has no name")
	}
	return inventory.Batch{}, nil
}
