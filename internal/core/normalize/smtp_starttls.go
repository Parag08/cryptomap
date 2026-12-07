package normalize

import (
	"encoding/json"
	"strconv"

	"github.com/Parag08/cryptomap/internal/core/inventory"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

func init() { register(model.ObsSMTPStartTLS, payload.SMTPStartTLSVersion, smtpStartTLS) }

// smtpStartTLS yields the mail endpoint. When STARTTLS led to a handshake,
// its TLS layer is described exactly as a TLS endpoint's is; otherwise the
// endpoint has no crypto use.
func smtpStartTLS(n *Normalizer, o model.Observation, index int) (inventory.Batch, error) {
	var p payload.SMTPStartTLS
	if err := json.Unmarshal(o.Payload, &p); err != nil {
		return inventory.Batch{}, err
	}
	b := inventory.Batch{}
	if p.TLS != nil {
		var err error
		if b, err = n.tlsEndpoint(o, index, *p.TLS, inventory.ProtocolSMTP); err != nil {
			return inventory.Batch{}, err
		}
	} else {
		ref, err := endpointRef(o.Subject)
		if err != nil {
			return inventory.Batch{}, err
		}
		b.Assets = []inventory.Asset{{
			Ref: ref, Name: ref.Natural, Exposure: model.ExposureInternet,
			Labels: map[string]string{inventory.LabelProtocol: inventory.ProtocolSMTP},
		}}
	}
	b.Assets[0].Labels[inventory.LabelSMTPStartTLS] = strconv.FormatBool(p.StartTLSOffered)
	return b, nil
}
