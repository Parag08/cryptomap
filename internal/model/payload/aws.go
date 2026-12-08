package payload

import "time"

// Versions of the AWS payload structs. See the note in external.go.
const (
	KMSKeyVersion         = 1
	ACMCertVersion        = 1
	LBPolicyVersion       = 1
	CloudFrontDistVersion = 1
	APIGWDomainVersion    = 1
	IAMServerCertVersion  = 1
)

// KMSKey is the metadata of one KMS key. Key material is never read.
type KMSKey struct {
	ARN      string `json:"arn"`
	Region   string `json:"region"`
	KeySpec  string `json:"key_spec"`
	KeyUsage string `json:"key_usage"`
	State    string `json:"state"`
	// KeyManager is CUSTOMER or AWS (a key AWS created for a service).
	KeyManager string   `json:"key_manager"`
	Origin     string   `json:"origin,omitempty"`
	Aliases    []string `json:"aliases"`
	// RotationEnabled is nil where rotation does not apply or could not be
	// read: AWS-managed keys, asymmetric and HMAC keys, imported material.
	RotationEnabled *bool  `json:"rotation_enabled,omitempty"`
	Owner           string `json:"owner,omitempty"` // from the owner tags
}

// ACMCert is one ACM certificate. The hashes come from its public body.
type ACMCert struct {
	ARN                string     `json:"arn"`
	Region             string     `json:"region"`
	KeyAlgorithm       string     `json:"key_algorithm"`
	SignatureAlgorithm string     `json:"signature_algorithm,omitempty"`
	Domains            []string   `json:"domains"`
	InUseBy            []string   `json:"in_use_by"`
	NotAfter           *time.Time `json:"not_after,omitempty"`
	Type               string     `json:"type"`
	Status             string     `json:"status"`
	// SHA256Cert and SHA256SPKI are empty until the certificate is issued.
	SHA256Cert string `json:"sha256_cert,omitempty"`
	SHA256SPKI string `json:"sha256_spki,omitempty"`
	Owner      string `json:"owner,omitempty"`
}

// LBPolicy is the TLS policy of one HTTPS or TLS listener of a load balancer.
type LBPolicy struct {
	ARN              string   `json:"arn"` // the listener
	Region           string   `json:"region"`
	LoadBalancerARN  string   `json:"load_balancer_arn"`
	DNSName          string   `json:"dns_name,omitempty"`
	Scheme           string   `json:"scheme,omitempty"` // internet-facing or internal
	ListenerPort     int      `json:"listener_port"`
	ListenerProtocol string   `json:"listener_protocol"`
	PolicyName       string   `json:"policy_name"`
	Protocols        []string `json:"protocols"`
	Ciphers          []string `json:"ciphers"`
	// PQHybrid says the policy's name marks it as a post-quantum policy
	// ("-PQ-"). AWS does not list a policy's key-exchange groups.
	PQHybrid        bool     `json:"pq_hybrid"`
	CertificateARNs []string `json:"certificate_arns"`
	Owner           string   `json:"owner,omitempty"`
}

// Where a CloudFront distribution's viewer certificate comes from.
const (
	CertSourceACM        = "acm"
	CertSourceIAM        = "iam"
	CertSourceCloudFront = "cloudfront" // the default *.cloudfront.net certificate
)

// CloudFrontDist is the viewer TLS configuration of one distribution.
type CloudFrontDist struct {
	ID               string   `json:"id"`
	ARN              string   `json:"arn"`
	DomainName       string   `json:"domain_name"`
	Aliases          []string `json:"aliases"`
	Enabled          bool     `json:"enabled"`
	MinProtocol      string   `json:"min_protocol"`
	CertSource       string   `json:"cert_source"`
	ACMARN           string   `json:"acm_arn,omitempty"`
	IAMCertificateID string   `json:"iam_certificate_id,omitempty"`
	Owner            string   `json:"owner,omitempty"`
}

// APIGWDomain is one API Gateway custom domain name (REST, HTTP or WebSocket).
type APIGWDomain struct {
	Name           string   `json:"name"`
	Region         string   `json:"region"`
	ARN            string   `json:"arn"`
	SecurityPolicy string   `json:"security_policy"`
	ACMARN         string   `json:"acm_arn,omitempty"`
	EndpointTypes  []string `json:"endpoint_types"` // EDGE, REGIONAL, PRIVATE
	Owner          string   `json:"owner,omitempty"`
}

// IAMServerCert is one IAM server certificate, read from its public body.
type IAMServerCert struct {
	ARN                string     `json:"arn"`
	Name               string     `json:"name"`
	NotAfter           *time.Time `json:"not_after,omitempty"`
	KeyAlgorithm       string     `json:"key_algorithm,omitempty"`
	KeyBits            int        `json:"key_bits,omitempty"`
	Curve              string     `json:"curve,omitempty"`
	SignatureAlgorithm string     `json:"signature_algorithm,omitempty"`
	SHA256Cert         string     `json:"sha256_cert,omitempty"`
	SHA256SPKI         string     `json:"sha256_spki,omitempty"`
	Owner              string     `json:"owner,omitempty"`
}
