//go:build integration

package smtpprobe

import (
	"cmp"
	"encoding/json"
	"os"
	"slices"
	"strconv"
	"testing"

	"github.com/Parag08/cryptomap/internal/collector"
	"github.com/Parag08/cryptomap/internal/model"
	"github.com/Parag08/cryptomap/internal/model/payload"
)

// Scans the Postfix fixture of test/fixtures (start it with
// `make fixtures-up`). The expectations are in test/fixtures/README.md.
func TestFixturePostfix(t *testing.T) {
	for name, f := range map[string]struct{ portVar, port string }{
		"smtp":       {"FIXTURE_POSTFIX_SMTP_PORT", "18025"},
		"submission": {"FIXTURE_POSTFIX_SUBMISSION_PORT", "18587"},
	} {
		t.Run(name, func(t *testing.T) {
			port, err := strconv.Atoi(cmp.Or(os.Getenv(f.portVar), f.port))
			if err != nil {
				t.Fatal(err)
			}
			d := deps(t, port)
			d.Scan.TLSProbeGroups = []string{"X25519MLKEM768", "X25519", "P-256", "P-384"}
			r := collect(t, d, collector.Target{
				Kind: collector.TargetHostList, Ref: "fixtures", OwnershipProven: true,
				Params: map[string]string{collector.ParamHosts: "127.0.0.1:" + strconv.Itoa(port)},
			})
			if len(r.errors) != 0 || len(r.observations) != 3 {
				t.Fatalf("observations %d, errors %+v (start the fixtures with `make fixtures-up`)", len(r.observations), r.errors)
			}
			p := smtpPayload(t, r.observations[0])
			if !p.StartTLSOffered || p.TLS == nil {
				t.Fatalf("payload %+v", p)
			}
			if !slices.Equal(p.TLS.VersionsSupported, []string{"TLS1.2", "TLS1.3"}) ||
				!slices.Equal(p.TLS.GroupsSupported, []string{"X25519", "P-256"}) ||
				p.TLS.DefaultNegotiation == nil || p.TLS.DefaultNegotiation.Group != "X25519" {
				t.Errorf("TLS %+v", p.TLS)
			}
			// Leaf and fixture CA.
			var leaf payload.Certificate
			if err := json.Unmarshal(r.observations[1].Payload, &leaf); err != nil {
				t.Fatal(err)
			}
			if r.observations[1].Kind != model.ObsCertificate || leaf.Position != payload.PositionLeaf || !slices.Contains(leaf.SANs, "mail.fixture.test") {
				t.Errorf("leaf %+v", leaf)
			}
		})
	}
}
