package model

import (
	"encoding/json"
	"time"

	"github.com/google/uuid"
)

// ObsKind names what a collector observed. Each kind has one payload struct in
// internal/model/payload.
type ObsKind string

// Observation kinds of the external scanner, the AWS connector and the code
// scanner.
const (
	ObsTLSHandshake  ObsKind = "TLSHandshake"
	ObsCertificate   ObsKind = "Certificate"
	ObsSSHKexInit    ObsKind = "SSHKexInit"
	ObsSMTPStartTLS  ObsKind = "SMTPStartTLS"
	ObsDNSResolution ObsKind = "DNSResolution"

	ObsKMSKey         ObsKind = "KMSKey"
	ObsACMCert        ObsKind = "ACMCert"
	ObsLBPolicy       ObsKind = "LBPolicy"
	ObsCloudFrontDist ObsKind = "CloudFrontDist"
	ObsAPIGWDomain    ObsKind = "APIGWDomain"
	ObsIAMServerCert  ObsKind = "IAMServerCert"

	ObsCodeMatch  ObsKind = "CodeMatch"
	ObsDependency ObsKind = "Dependency"
)

// AssetType is the kind of thing that uses cryptography.
type AssetType string

// Asset types. The natural key of each is listed in docs/ARCHITECTURE.md §5.1.
const (
	AssetEndpoint      AssetType = "endpoint"
	AssetCertificate   AssetType = "certificate"
	AssetKey           AssetType = "key"
	AssetCloudResource AssetType = "cloud-resource"
	AssetRepo          AssetType = "repo"
	AssetCodeLocation  AssetType = "code-location"
	AssetDependency    AssetType = "dependency"
)

// Valid reports whether t is a known asset type.
func (t AssetType) Valid() bool {
	switch t {
	case AssetEndpoint, AssetCertificate, AssetKey, AssetCloudResource, AssetRepo, AssetCodeLocation, AssetDependency:
		return true
	}
	return false
}

// Exposure says who can reach an asset.
type Exposure string

// Exposure values.
const (
	ExposureInternet Exposure = "internet"
	ExposureInternal Exposure = "internal"
	ExposureUnknown  Exposure = "unknown"
)

// Purpose is what an algorithm is used for.
type Purpose string

// Purposes.
const (
	PurposeKeyExchange Purpose = "key-exchange"
	PurposeSignature   Purpose = "signature"
	PurposeEncryption  Purpose = "encryption"
	PurposeHash        Purpose = "hash"
	PurposeKeyWrap     Purpose = "key-wrap"
	PurposeMAC         Purpose = "mac"
	PurposeUnknown     Purpose = "unknown"
)

// Valid reports whether p is one of the purposes.
func (p Purpose) Valid() bool {
	switch p {
	case PurposeKeyExchange, PurposeSignature, PurposeEncryption, PurposeHash, PurposeKeyWrap, PurposeMAC, PurposeUnknown:
		return true
	}
	return false
}

// QuantumStatus is the classification from docs/CLASSIFICATION.md.
type QuantumStatus string

// Quantum statuses.
const (
	StatusVulnerable QuantumStatus = "vulnerable"
	StatusWeakened   QuantumStatus = "weakened"
	StatusSafe       QuantumStatus = "safe"
	StatusHybrid     QuantumStatus = "hybrid"
	StatusUnknown    QuantumStatus = "unknown"
)

// Contexts say how a crypto use was seen.
const (
	ContextNegotiated = "negotiated"
	ContextSupported  = "supported"
	ContextConfigured = "configured"
	ContextCodeCall   = "code-call"
	ContextCertKey    = "cert-key"
	ContextCertSig    = "cert-sig"
)

// Relations between assets (docs/ARCHITECTURE.md §5.4).
const (
	RelationPresents       = "presents"        // endpoint -> certificate
	RelationUsesKey        = "uses-key"        // certificate -> key
	RelationIssuedBy       = "issued-by"       // certificate -> issuer certificate
	RelationTerminatesWith = "terminates-with" // cloud resource -> certificate
	RelationFrontedBy      = "fronted-by"      // endpoint -> load balancer
	RelationDependsOn      = "depends-on"      // repo -> dependency
	RelationContains       = "contains"        // repo -> code location
)

// Severity ranks a finding.
type Severity string

// Severities.
const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
	SeverityInfo     Severity = "info"
)

// Wave is when a finding should be fixed.
type Wave string

// Waves.
const (
	WaveNow     Wave = "now"
	WaveNext    Wave = "next"
	WaveBlocked Wave = "blocked"
)

// FindingStatus is the state of a finding.
type FindingStatus string

// Finding statuses.
const (
	FindingOpen     FindingStatus = "open"
	FindingResolved FindingStatus = "resolved" // no longer observed
	FindingAccepted FindingStatus = "accepted"
)

// SubjectRef says what an observation is about. Only the fields that apply
// are set: an endpoint, a cloud resource, or a place in code.
type SubjectRef struct {
	Host string `json:"host,omitempty"`
	Port int    `json:"port,omitempty"`
	ARN  string `json:"arn,omitempty"`
	Repo string `json:"repo,omitempty"`
	Path string `json:"path,omitempty"`
	Line int    `json:"line,omitempty"`
}

// Observation is a raw fact from one collector. Collectors never classify.
type Observation struct {
	ID             uuid.UUID // set by the store; collectors leave it empty
	Source         string    // collector name, e.g. "external.tls"
	ObservedAt     time.Time
	Subject        SubjectRef
	Kind           ObsKind
	PayloadVersion int             // version of the payload struct for Kind
	Payload        json.RawMessage // see internal/model/payload
}

// ScanError is a failure for one host, region or file. It does not stop the
// collector.
type ScanError struct {
	Source  string
	Subject SubjectRef
	At      time.Time
	Message string
}

// Asset is a thing that uses cryptography. (OrgID, Type, Natural) is unique.
type Asset struct {
	ID           uuid.UUID
	OrgID        uuid.UUID
	Type         AssetType
	Natural      string // natural key, see docs/ARCHITECTURE.md §5.1
	Name         string
	Exposure     Exposure
	OwnerID      *uuid.UUID
	SecrecyYears *int // nil = inherit (docs/RISK_MODEL.md §1a)
	Labels       map[string]string
	FirstSeen    time.Time
	LastSeen     time.Time
}

// AssetSource records that a source reported an asset, and in which runs.
type AssetSource struct {
	AssetID        uuid.UUID
	SourceID       uuid.UUID
	FirstScanRunID uuid.UUID
	LastScanRunID  uuid.UUID
}

// AssetLink is a directed relation between two assets of one organization.
type AssetLink struct {
	From      uuid.UUID
	To        uuid.UUID
	Relation  string
	FirstSeen time.Time
	LastSeen  time.Time
}

// CryptoUse is one use of one algorithm by one asset.
// (AssetID, Algorithm, Purpose, Context) is unique.
type CryptoUse struct {
	ID              uuid.UUID
	AssetID         uuid.UUID
	Algorithm       string // canonical id from data/algorithms.yaml
	Purpose         Purpose
	Status          QuantumStatus
	Context         string
	Confidence      float64 // 0..1
	RegistryVersion int     // version of algorithms.yaml that produced Status
	FirstSeen       time.Time
	LastSeen        time.Time
	LastScanRunID   uuid.UUID
}

// Evidence is the latest proof for a crypto use from one source: the handshake
// result, API field or redacted snippet shown in the UI. It outlives the
// observation it came from.
type Evidence struct {
	ID            uuid.UUID
	CryptoUseID   uuid.UUID
	Source        string
	ObservationID uuid.UUID // soft reference; the observation may be pruned
	ObservedAt    time.Time
	Excerpt       json.RawMessage
}

// RiskFactors are the inputs behind a risk score (docs/RISK_MODEL.md), stored
// so the score can be explained and recomputed.
type RiskFactors struct {
	Urgency        float64 `json:"u"`
	Exposure       float64 `json:"e"`
	Doability      float64 `json:"d"` // migration difficulty, inverted
	Confidence     float64 `json:"c"`
	SecrecyYears   int     `json:"secrecy_years"`
	MigrationYears int     `json:"migration_years"`
	HorizonYears   int     `json:"horizon_years"`
}

// Finding is an actionable item shown to users. (AssetID, RuleID) is unique.
type Finding struct {
	ID             uuid.UUID
	AssetID        uuid.UUID
	RuleID         string // e.g. "pq.kex.classical-only"
	Severity       Severity
	RiskScore      float64 // 0..100
	RiskFactors    RiskFactors
	Wave           Wave
	Title          string
	Recommendation string
	CryptoUseIDs   []uuid.UUID
	Status         FindingStatus
	FirstSeen      time.Time
	LastSeen       time.Time
	LastScanRunID  uuid.UUID
	ResolvedAt     *time.Time // set while Status is resolved
	AcceptedUntil  *time.Time // set while Status is accepted
}

// How ownership of a domain source was proven.
const (
	// VerifiedByDNS is a TXT record on the domain: it proves the whole domain.
	VerifiedByDNS = "dns"
	// VerifiedByFile is a file served by the host: it proves that host only.
	VerifiedByFile = "file"
)

// Source is something an organization has asked to be scanned: a domain, a
// cloud account or a repository.
type Source struct {
	ID                  uuid.UUID
	OrgID               uuid.UUID
	Kind                string // "domain", "aws", "repo"
	Ref                 string // the domain, account id or repository
	DisplayName         string
	DefaultSecrecyYears *int // nil = the organization's default (docs/RISK_MODEL.md §1a)
	VerifyToken         string
	VerifiedAt          *time.Time // nil until ownership is proven
	VerifiedBy          string     // VerifiedByDNS or VerifiedByFile; "" until then
	CreatedAt           time.Time
}

// ScanStatus is where a scan run is in its life.
type ScanStatus string

// Scan statuses. A partial run finished with some errors, or covered only
// part of its source.
const (
	ScanQueued    ScanStatus = "queued"
	ScanRunning   ScanStatus = "running"
	ScanSucceeded ScanStatus = "succeeded"
	ScanFailed    ScanStatus = "failed"
	ScanPartial   ScanStatus = "partial"
)

// Finished reports whether the status is one a run ends in.
func (s ScanStatus) Finished() bool {
	return s == ScanSucceeded || s == ScanFailed || s == ScanPartial
}

// ScanRun is one scan of one source.
type ScanRun struct {
	ID              uuid.UUID
	OrgID           uuid.UUID
	SourceID        uuid.UUID
	Status          ScanStatus
	CreatedAt       time.Time
	StartedAt       *time.Time // nil while queued
	FinishedAt      *time.Time
	Counts          json.RawMessage // what the run found, e.g. {"assets":3,"errors":1}
	Error           string
	RegistryVersion int // version of algorithms.yaml the run classified with
	RulesVersion    int // version of rules.yaml the run evaluated
}

// Owner is the team or person answerable for an asset.
type Owner struct {
	ID    uuid.UUID
	OrgID uuid.UUID
	Name  string
	Email string
}

// FindingEventKind names a change of a finding's status.
type FindingEventKind string

// Finding event kinds.
const (
	EventOpened            FindingEventKind = "opened"
	EventResolved          FindingEventKind = "resolved"
	EventReopened          FindingEventKind = "reopened"
	EventAccepted          FindingEventKind = "accepted"
	EventAcceptanceExpired FindingEventKind = "acceptance-expired"
)

// FindingEvent is one entry in a finding's history: who, when and why.
type FindingEvent struct {
	ID          uuid.UUID
	FindingID   uuid.UUID
	ActorUserID *uuid.UUID // nil when the system made the change
	Kind        FindingEventKind
	Note        string
	ExpiresAt   *time.Time // when an acceptance ends
	CreatedAt   time.Time
}

// Snapshot scopes.
const (
	ScopeOrg     = "org"
	ScopeSource  = "source"
	ScopeSurface = "surface"
)

// ReadinessSnapshot is the score of one scope after a scan run.
type ReadinessSnapshot struct {
	ID         uuid.UUID
	OrgID      uuid.UUID
	ScanRunID  uuid.UUID
	Scope      string // ScopeOrg, ScopeSource or ScopeSurface
	ScopeRef   string // the source id or surface name; empty for the organization
	Readiness  float64
	Achievable float64
	Counts     json.RawMessage
	CreatedAt  time.Time
}
