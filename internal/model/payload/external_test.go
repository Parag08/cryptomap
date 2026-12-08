package payload_test

import (
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/Parag08/cryptomap/internal/model/payload"
)

// The JSON field names are the stored format (docs/ARCHITECTURE.md §5.3).
// Renaming one breaks reading observations already in the database, so a
// rename must come with a version bump and this test updated on purpose.
func TestFieldNames(t *testing.T) {
	notAfter := time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)
	tls := payload.TLSHandshake{
		Host: "shop.example.com", IP: "192.0.2.10", Port: 443, SNI: "shop.example.com",
		VersionsSupported:  []string{"TLS1.2", "TLS1.3"},
		DefaultNegotiation: &payload.Negotiation{Version: "TLS1.3", Cipher: "TLS_AES_128_GCM_SHA256", Group: "X25519MLKEM768"},
		GroupsSupported:    []string{"X25519MLKEM768", "X25519"}, ALPN: "h2",
	}
	for name, tc := range map[string]struct {
		in   any
		out  any
		want string
	}{
		"TLSHandshake": {tls, &payload.TLSHandshake{}, `{"host":"shop.example.com","ip":"192.0.2.10","port":443,"sni":"shop.example.com",` +
			`"versions_supported":["TLS1.2","TLS1.3"],"default_negotiation":{"version":"TLS1.3","cipher":"TLS_AES_128_GCM_SHA256","group":"X25519MLKEM768"},` +
			`"groups_supported":["X25519MLKEM768","X25519"],"alpn":"h2"}`},
		"TLSHandshake error": {
			payload.TLSHandshake{Host: "down.example.com", Port: 443, ChainError: "x509: certificate has expired", Error: "connection refused"},
			&payload.TLSHandshake{},
			`{"host":"down.example.com","ip":"","port":443,"sni":"","versions_supported":null,"groups_supported":null,"chain_error":"x509: certificate has expired","error":"connection refused"}`,
		},
		"Certificate": {
			payload.Certificate{
				Position: payload.PositionLeaf, Subject: "CN=shop.example.com", SANs: []string{"shop.example.com"},
				Issuer: "CN=Example CA", Serial: "0a", NotBefore: notAfter.AddDate(-1, 0, 0), NotAfter: notAfter,
				PubkeyAlg: "ECDSA", Curve: "P-256", SigAlg: "ECDSA-SHA256", SHA256Cert: "aa", SHA256SPKI: "bb",
			},
			&payload.Certificate{},
			`{"position":"leaf","subject":"CN=shop.example.com","sans":["shop.example.com"],"issuer":"CN=Example CA","serial":"0a",` +
				`"not_before":"2026-03-01T00:00:00Z","not_after":"2027-03-01T00:00:00Z","pubkey_alg":"ECDSA","curve":"P-256",` +
				`"sig_alg":"ECDSA-SHA256","sha256_cert":"aa","sha256_spki":"bb"}`,
		},
		"SSHKexInit": {
			payload.SSHKexInit{
				Host: "bastion.example.com", Port: 22, Banner: "SSH-2.0-OpenSSH_9.9", Kex: []string{"mlkem768x25519-sha256"},
				HostKey: []string{"ssh-ed25519"}, CiphersC2S: []string{"aes256-gcm@openssh.com"}, MACsC2S: []string{"hmac-sha2-256"},
			},
			&payload.SSHKexInit{},
			`{"host":"bastion.example.com","port":22,"banner":"SSH-2.0-OpenSSH_9.9","kex":["mlkem768x25519-sha256"],` +
				`"hostkey":["ssh-ed25519"],"ciphers_c2s":["aes256-gcm@openssh.com"],"macs_c2s":["hmac-sha2-256"]}`,
		},
		"DNSResolution": {
			payload.DNSResolution{Name: "shop.example.com", CNAMEs: []string{"lb-1.eu-west-1.elb.amazonaws.com"}, Addresses: []string{"192.0.2.10"}},
			&payload.DNSResolution{},
			`{"name":"shop.example.com","cnames":["lb-1.eu-west-1.elb.amazonaws.com"],"addresses":["192.0.2.10"]}`,
		},
		"SMTPStartTLS without STARTTLS": {
			payload.SMTPStartTLS{Host: "mail.example.com", Port: 25},
			&payload.SMTPStartTLS{},
			`{"host":"mail.example.com","port":25,"starttls_offered":false}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			got, err := json.Marshal(tc.in)
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
			if err := json.Unmarshal(got, tc.out); err != nil {
				t.Fatal(err)
			}
			if back := reflect.ValueOf(tc.out).Elem().Interface(); !reflect.DeepEqual(back, tc.in) {
				t.Errorf("round trip changed the value:\n got %+v\nwant %+v", back, tc.in)
			}
		})
	}
}

func TestVersionsStartAtOne(t *testing.T) {
	// The store rejects observations with a payload version below 1.
	for name, v := range map[string]int{
		"TLSHandshake": payload.TLSHandshakeVersion, "Certificate": payload.CertificateVersion,
		"SSHKexInit": payload.SSHKexInitVersion, "SMTPStartTLS": payload.SMTPStartTLSVersion,
	} {
		if v < 1 {
			t.Errorf("%s version is %d", name, v)
		}
	}
}
