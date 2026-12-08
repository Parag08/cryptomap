package payload

import "time"

// Versions of the payload structs below. Bump one when its fields change in a
// way old readers cannot handle; normalizers must keep accepting every version
// still inside the observation retention window.
const (
	TLSHandshakeVersion  = 1
	CertificateVersion   = 1
	SSHKexInitVersion    = 1
	SMTPStartTLSVersion  = 1
	DNSResolutionVersion = 1
)

// Negotiation is what a server picked when the client offered its defaults.
type Negotiation struct {
	Version string `json:"version"`
	Cipher  string `json:"cipher"`
	Group   string `json:"group"`
}

// TLSHandshake is what the TLS probe learned about one endpoint.
type TLSHandshake struct {
	Host               string       `json:"host"`
	IP                 string       `json:"ip"`
	Port               int          `json:"port"`
	SNI                string       `json:"sni"`
	VersionsSupported  []string     `json:"versions_supported"`
	DefaultNegotiation *Negotiation `json:"default_negotiation,omitempty"`
	GroupsSupported    []string     `json:"groups_supported"` // from per-group probes
	// VersionNegotiations is what each accepted version probe negotiated. A
	// server the default handshake cannot reach (static RSA only, TLS 1.0
	// only) shows its key exchange here and nowhere else.
	VersionNegotiations []Negotiation `json:"version_negotiations,omitempty"`
	// GroupsUnanswered and VersionsUnanswered are the probes that got no
	// answer (timeout, connection lost): support for them is not known,
	// which is different from refused.
	GroupsUnanswered   []string `json:"groups_unanswered,omitempty"`
	VersionsUnanswered []string `json:"versions_unanswered,omitempty"`
	ALPN               string   `json:"alpn,omitempty"`
	// ChainError is why the presented chain does not verify for this host
	// against the system roots; empty when it does. The chain is recorded
	// either way.
	ChainError string `json:"chain_error,omitempty"`
	// Error is why the default handshake failed although the endpoint speaks
	// TLS (some other probe succeeded).
	Error string `json:"error,omitempty"`
}

// Certificate positions in a chain.
const (
	PositionLeaf         = "leaf"
	PositionIntermediate = "intermediate"
	PositionRoot         = "root"
)

// Certificate is one certificate of a presented chain. It carries public data
// only.
type Certificate struct {
	Position   string    `json:"position"`
	Subject    string    `json:"subject"`
	SANs       []string  `json:"sans"`
	Issuer     string    `json:"issuer"`
	Serial     string    `json:"serial"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	PubkeyAlg  string    `json:"pubkey_alg"`
	PubkeyBits int       `json:"pubkey_bits,omitempty"`
	Curve      string    `json:"curve,omitempty"`
	SigAlg     string    `json:"sig_alg"`
	SHA256Cert string    `json:"sha256_cert"`
	SHA256SPKI string    `json:"sha256_spki"`
	IsCA       bool      `json:"is_ca,omitempty"`
	// SelfIssued says issuer and subject are the same name and the authority
	// key identifier, when present, is the certificate's own key: how a
	// self-signed certificate looks without checking its signature.
	SelfIssued bool `json:"self_issued,omitempty"`
	// IssuerSHA256Cert is the next certificate of the presented chain, when
	// its subject is this certificate's issuer.
	IssuerSHA256Cert string `json:"issuer_sha256_cert,omitempty"`
}

// SSHKexInit is the algorithm lists a server sent in SSH_MSG_KEXINIT.
type SSHKexInit struct {
	Host       string   `json:"host"`
	Port       int      `json:"port"`
	Banner     string   `json:"banner"`
	Kex        []string `json:"kex"`
	HostKey    []string `json:"hostkey"`
	CiphersC2S []string `json:"ciphers_c2s"`
	MACsC2S    []string `json:"macs_c2s"`
}

// SMTPStartTLS is a mail server's STARTTLS offer and the handshake behind it.
type SMTPStartTLS struct {
	Host            string        `json:"host"`
	Port            int           `json:"port"`
	StartTLSOffered bool          `json:"starttls_offered"`
	TLS             *TLSHandshake `json:"tls,omitempty"`
}

// DNSResolution is what a discovered name resolves to.
type DNSResolution struct {
	Name      string   `json:"name"`
	CNAMEs    []string `json:"cnames,omitempty"` // the chain, in order
	Addresses []string `json:"addresses"`
}
