package config

import (
	"encoding/base64"
	"fmt"

	"github.com/Parag08/cryptomap/internal/secrets"
)

// Config is every setting. Commands normally load only the sections they need
// with Load; see ARCHITECTURE §9.
//
// Field tags:
//
//	env:"NAME"       the environment variable
//	required:"true"  no default; must be set
//	optional:"true"  no default; may be empty
//	oneof:"a|b"      allowed values
//	min:"1"          lowest allowed number
type Config struct {
	General  General
	Database Database
	Server   Server
	Auth     Auth
	Scan     Scan
	Jobs     Jobs
	AWS      AWS
	Code     Code
	Risk     Risk
	Overview Overview
}

// General applies to every command.
type General struct {
	Env      string `env:"CRYPTOMAP_ENV" oneof:"development|production"`
	LogLevel string `env:"CRYPTOMAP_LOG_LEVEL" oneof:"debug|info|warn|error"`
	DataDir  string `env:"CRYPTOMAP_DATA_DIR" optional:"true"`
	RulesDir string `env:"CRYPTOMAP_RULES_DIR" optional:"true"`
}

// Database is needed by every command that talks to Postgres: `serve`,
// `migrate` and `admin`.
type Database struct {
	URL     Secret `env:"CRYPTOMAP_DATABASE_URL" required:"true"`
	OrgName string `env:"CRYPTOMAP_ORG_NAME"`
}

// Server is needed by `cryptomap serve`, together with Database.
type Server struct {
	HTTPAddr                 string    `env:"CRYPTOMAP_HTTP_ADDR" required:"true"`
	ReadHeaderTimeout        Duration  `env:"CRYPTOMAP_HTTP_READ_HEADER_TIMEOUT" min:"1"`
	ReadTimeout              Duration  `env:"CRYPTOMAP_HTTP_READ_TIMEOUT" min:"1"`
	WriteTimeout             Duration  `env:"CRYPTOMAP_HTTP_WRITE_TIMEOUT" min:"1"`
	IdleTimeout              Duration  `env:"CRYPTOMAP_HTTP_IDLE_TIMEOUT" min:"1"`
	RequestTimeout           Duration  `env:"CRYPTOMAP_HTTP_REQUEST_TIMEOUT" min:"1"`
	ShutdownTimeout          Duration  `env:"CRYPTOMAP_HTTP_SHUTDOWN_TIMEOUT" min:"1"`
	MaxBodyBytes             int       `env:"CRYPTOMAP_HTTP_MAX_BODY_BYTES" min:"1"`
	MaxPushBytes             int       `env:"CRYPTOMAP_HTTP_MAX_PUSH_BYTES" min:"1"`
	SecretKey                SecretKey `env:"CRYPTOMAP_SECRET_KEY" required:"true"`
	TrustedProxies           []string  `env:"CRYPTOMAP_HTTP_TRUSTED_PROXIES" optional:"true"`
	SessionTTL               Duration  `env:"CRYPTOMAP_SESSION_TTL" min:"1"`
	LoginRatePerMinute       int       `env:"CRYPTOMAP_LOGIN_RATE_PER_MINUTE" min:"1"`
	ObservationRetentionDays int       `env:"CRYPTOMAP_OBSERVATION_RETENTION_DAYS" min:"1"`
	APIPageSize              int       `env:"CRYPTOMAP_API_PAGE_SIZE" min:"1"`
	HomeScanCountTTL         Duration  `env:"CRYPTOMAP_HOME_SCAN_COUNT_TTL" min:"1"`
	HomeAnalyticsID          string    `env:"CRYPTOMAP_HOME_ANALYTICS_ID" optional:"true"`
	VerifyFileTimeout        Duration  `env:"CRYPTOMAP_VERIFY_FILE_TIMEOUT" min:"1"`
	VerifyFileMaxBytes       int       `env:"CRYPTOMAP_VERIFY_FILE_MAX_BYTES" min:"1"`
	APIMaxPageSize           int       `env:"CRYPTOMAP_API_MAX_PAGE_SIZE" min:"1"`
}

// Push is where `cryptomap scan --push` sends a scan, and as whom. It is the
// one section outside Config: a server never needs it.
type Push struct {
	ServerURL string   `env:"CRYPTOMAP_SERVER_URL" required:"true"`
	APIToken  Secret   `env:"CRYPTOMAP_API_TOKEN" required:"true"`
	Timeout   Duration `env:"CRYPTOMAP_PUSH_TIMEOUT" min:"1"`
}

// Overview sizes the readiness summary, needed by `serve` and by a scan
// that stores its result.
type Overview struct {
	TopFindings int `env:"CRYPTOMAP_OVERVIEW_TOP_FINDINGS" min:"1"`
	TrendRuns   int `env:"CRYPTOMAP_OVERVIEW_TREND_RUNS" min:"2"`
}

// Auth is the password policy, needed by `serve` and `admin`.
type Auth struct {
	PasswordMinLength int `env:"CRYPTOMAP_PASSWORD_MIN_LENGTH" min:"8"`
	Argon2MemoryKiB   int `env:"CRYPTOMAP_ARGON2_MEMORY_KIB" min:"8192"`
	Argon2Time        int `env:"CRYPTOMAP_ARGON2_TIME" min:"1"`
	Argon2Threads     int `env:"CRYPTOMAP_ARGON2_THREADS" min:"1"`
	// MaxConcurrentHashes caps password checks running at once, which caps
	// their memory at this many times Argon2MemoryKiB.
	MaxConcurrentHashes int `env:"CRYPTOMAP_ARGON2_MAX_CONCURRENT" min:"1"`
}

// Scan configures the external collectors.
type Scan struct {
	UserAgent          string   `env:"CRYPTOMAP_USER_AGENT"`
	SSHClientBanner    string   `env:"CRYPTOMAP_SSH_CLIENT_BANNER"`
	Concurrency        int      `env:"CRYPTOMAP_SCAN_CONCURRENCY" min:"1"`
	RatePerHost        float64  `env:"CRYPTOMAP_SCAN_RATE_PER_HOST" min:"0.01"`
	Timeout            Duration `env:"CRYPTOMAP_SCAN_TIMEOUT" min:"1"`
	Ports              []int    `env:"CRYPTOMAP_SCAN_PORTS" min:"1"`
	SSHPorts           []int    `env:"CRYPTOMAP_SCAN_SSH_PORTS" min:"1"`
	SMTPPorts          []int    `env:"CRYPTOMAP_SCAN_SMTP_PORTS" min:"1"`
	SMTPHeloName       string   `env:"CRYPTOMAP_SMTP_HELO_NAME"`
	TLSProbeGroups     []string `env:"CRYPTOMAP_TLS_PROBE_GROUPS"`
	DNSResolvers       []string `env:"CRYPTOMAP_DNS_RESOLVERS"`
	CTLogURL           string   `env:"CRYPTOMAP_CTLOG_URL"`
	CTLogTimeout       Duration `env:"CRYPTOMAP_CTLOG_TIMEOUT" min:"1"`
	CTLogRetries       int      `env:"CRYPTOMAP_CTLOG_RETRIES" min:"0"`
	CTLogBackoff       Duration `env:"CRYPTOMAP_CTLOG_BACKOFF" min:"1"`
	CTLogMaxBytes      int      `env:"CRYPTOMAP_CTLOG_MAX_BYTES" min:"1"`
	MaxHosts           int      `env:"CRYPTOMAP_SCAN_MAX_HOSTS" min:"1"`
	CertExpiryWarnDays int      `env:"CRYPTOMAP_CERT_EXPIRY_WARN_DAYS" min:"0"`
}

// Jobs configures the job queue: the scans `serve` runs in the background
// and how a scan run is recorded. `scan --db` uses MaxStoredErrors.
type Jobs struct {
	// WorkerConcurrency is how many scans run at once in one process.
	WorkerConcurrency int `env:"CRYPTOMAP_WORKER_CONCURRENCY" min:"1"`
	// ScanTimeout ends a scan job that runs longer; the job is then retried.
	ScanTimeout     Duration `env:"CRYPTOMAP_SCAN_JOB_TIMEOUT" min:"1"`
	ScanMaxAttempts int      `env:"CRYPTOMAP_SCAN_JOB_MAX_ATTEMPTS" min:"1"`
	// RescueAfter is how long a job may look stuck (its worker was killed)
	// before another worker takes it. Must be longer than ScanTimeout.
	RescueAfter       Duration `env:"CRYPTOMAP_JOB_RESCUE_AFTER" min:"1"`
	RetentionInterval Duration `env:"CRYPTOMAP_RETENTION_INTERVAL" min:"1"`
	// MaxStoredErrors is how many collector error messages a scan run keeps.
	MaxStoredErrors int `env:"CRYPTOMAP_SCAN_MAX_STORED_ERRORS" min:"0"`
}

// AWS configures the AWS connector.
type AWS struct {
	// Regions is "all" (every region enabled for the account) or a list.
	Regions      []string `env:"CRYPTOMAP_AWS_REGIONS"`
	OwnerTagKeys []string `env:"CRYPTOMAP_AWS_OWNER_TAG_KEYS"`
	// HomeRegion is where the account-wide calls go: STS, the region list,
	// IAM and CloudFront.
	HomeRegion string `env:"CRYPTOMAP_AWS_HOME_REGION"`
	// MaxAttempts and RetryMaxBackoff configure the SDK's retries of
	// throttled and failed calls.
	MaxAttempts     int      `env:"CRYPTOMAP_AWS_MAX_ATTEMPTS" min:"1"`
	RetryMaxBackoff Duration `env:"CRYPTOMAP_AWS_RETRY_MAX_BACKOFF" min:"1"`
}

// Code configures the code scanner.
type Code struct {
	GitHubToken Secret `env:"CRYPTOMAP_GITHUB_TOKEN" optional:"true"`
	// GitHubURL is where repositories are cloned from and GitHubAPIURL where
	// an organization's repositories are listed; both change for GitHub
	// Enterprise Server.
	GitHubURL        string   `env:"CRYPTOMAP_GITHUB_URL"`
	GitHubAPIURL     string   `env:"CRYPTOMAP_GITHUB_API_URL"`
	GitHubAPITimeout Duration `env:"CRYPTOMAP_GITHUB_API_TIMEOUT" min:"1"`
	GitBin           string   `env:"CRYPTOMAP_GIT_BIN"`
	CloneTimeout     Duration `env:"CRYPTOMAP_CODE_CLONE_TIMEOUT" min:"1"`
	SemgrepBin       string   `env:"CRYPTOMAP_SEMGREP_BIN"`
	// SemgrepTimeout bounds the Semgrep run over one repository.
	SemgrepTimeout Duration `env:"CRYPTOMAP_SEMGREP_TIMEOUT" min:"1"`
	// SemgrepJobs is the number of Semgrep subprocesses per scan and
	// SemgrepMaxMemoryMB the memory each may use on one file before the file
	// is skipped; 0 leaves that to Semgrep.
	SemgrepJobs        int      `env:"CRYPTOMAP_SEMGREP_JOBS" min:"1"`
	SemgrepMaxMemoryMB int      `env:"CRYPTOMAP_SEMGREP_MAX_MEMORY_MB" min:"0"`
	LowConfidenceGlobs []string `env:"CRYPTOMAP_CODE_LOW_CONFIDENCE_GLOBS"`
	// A stored snippet holds at most SnippetMaxLines lines of
	// SnippetMaxLineBytes bytes each.
	SnippetMaxLines     int `env:"CRYPTOMAP_CODE_SNIPPET_MAX_LINES" min:"1"`
	SnippetMaxLineBytes int `env:"CRYPTOMAP_CODE_SNIPPET_MAX_LINE_BYTES" min:"1"`
	// SecretMinLength is the length from which a run of base64 or hex
	// characters in a snippet is taken for a secret and redacted.
	SecretMinLength int `env:"CRYPTOMAP_CODE_SECRET_MIN_LENGTH" min:"8"`
	// ManifestMaxBytes is the size up to which a dependency manifest or lock
	// file is read.
	ManifestMaxBytes int `env:"CRYPTOMAP_CODE_MANIFEST_MAX_BYTES" min:"1"`
}

// Risk configures scoring inputs that are not in data/risk.yaml.
type Risk struct {
	DefaultSecrecyYears int `env:"CRYPTOMAP_RISK_DEFAULT_SECRECY_YEARS" min:"0"`
}

const redacted = "[redacted]"

// Secret is a string that never prints its value, so it cannot leak through
// logs or error messages. Call Reveal to use it.
type Secret string

// Reveal returns the secret value.
func (s Secret) Reveal() string { return string(s) }

// String hides the value.
func (Secret) String() string { return redacted }

// GoString hides the value under %#v.
func (Secret) GoString() string { return redacted }

// MarshalText hides the value in JSON and slog output.
func (Secret) MarshalText() ([]byte, error) { return []byte(redacted), nil }

// SecretKey is the 32-byte server key, given as base64.
type SecretKey struct{ b []byte }

const secretKeyLen = secrets.KeyLen

// Bytes returns the key.
func (k SecretKey) Bytes() []byte { return k.b }

// String hides the value.
func (SecretKey) String() string { return redacted }

// GoString hides the value under %#v.
func (SecretKey) GoString() string { return redacted }

// MarshalText hides the value in JSON and slog output.
func (SecretKey) MarshalText() ([]byte, error) { return []byte(redacted), nil }

func parseSecretKey(raw string) (SecretKey, error) {
	b, err := base64.StdEncoding.DecodeString(raw)
	if err != nil {
		// The cause is dropped on purpose: it can quote part of the key.
		return SecretKey{}, fmt.Errorf("must be base64 (openssl rand -base64 %d)", secretKeyLen)
	}
	if len(b) != secretKeyLen {
		return SecretKey{}, fmt.Errorf("must decode to %d bytes, got %d", secretKeyLen, len(b))
	}
	return SecretKey{b: b}, nil
}
