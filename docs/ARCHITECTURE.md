# Architecture (Phase 1)

## 1. Overview

One Go binary (`cryptomap`) runs as a CLI or as a server. In server mode it hosts the HTTP API, the dashboard and the background workers. Postgres is the only stateful dependency.

```
                 ┌──────────────────────── cryptomap serve ────────────────────────┐
 Browser ──────▶ │ HTTP (chi)                                                      │
 CLI/CI  ──────▶ │  ├─ /            dashboard (templ + htmx)                       │
                 │  ├─ /api/v1      JSON API                                       │
                 │  └─ /metrics     Prometheus                                     │
                 │                                                                 │
                 │ Jobs (river, Postgres-backed)                                   │
                 │  ├─ scan.domain ─▶ collector/external ─┐                        │
                 │  ├─ scan.aws    ─▶ collector/aws      ─┼─▶ []Observation        │
                 │  └─ scan.repo   ─▶ collector/code     ─┘          │             │
                 │                                                   ▼             │
                 │  core/normalize ─▶ core/classify ─▶ core/correlate ─▶ core/risk │
                 │                                                   │             │
                 └───────────────────────────────────────────────────┼─────────────┘
                                                                     ▼
                                                               PostgreSQL
```

The CLI runs the same pipeline in-process, without Postgres, and writes the result to a file (an in-memory store implements the same `store.Store` interface).

## 2. Repository layout

```
cryptomap/
├── cmd/cryptomap/            # main.go, cobra commands
├── internal/
│   ├── config/               # settings: loads + validates env, no defaults
│   ├── model/                # domain types (Observation, Asset, CryptoUse, Finding, ...)
│   ├── collector/
│   │   ├── collector.go      # Collector interface
│   │   ├── external/         # ctlog/, dns/, tlsprobe/, sshprobe/, smtpprobe/
│   │   ├── aws/              # kms.go, acm.go, elbv2.go, cloudfront.go, apigw.go, iam.go
│   │   └── code/             # semgrep.go, configfiles.go, deps/ (one parser per ecosystem)
│   ├── core/
│   │   ├── normalize/        # Observation -> CryptoUse
│   │   ├── classify/         # algorithm registry from data/algorithms.yaml
│   │   ├── correlate/        # dedupe by fingerprint, attach evidence
│   │   └── risk/             # scoring, quick wins, waves, readiness score
│   ├── store/                # Store interface; postgres/ (sqlc), memory/
│   ├── jobs/                 # river workers
│   ├── export/               # cyclonedx/, csv/, json/
│   ├── httpapi/              # handlers, auth, middleware
│   ├── web/                  # templ components, static css/js
│   └── secrets/              # AES-256-GCM encryption for stored connector credentials
├── data/
│   ├── algorithms.yaml       # algorithm taxonomy (see CLASSIFICATION.md)
│   ├── crypto-libraries.yaml # library -> min version with PQ support
│   └── aws-ssl-policies.yaml # optional cache of ELB policy -> groups
├── rules/semgrep/            # go.yaml, java.yaml, python.yaml, js.yaml, config.yaml
├── migrations/               # goose SQL migrations
├── api/openapi.yaml
├── deploy/
│   ├── aws/readonly-policy.json
│   └── docker/Dockerfile
├── test/
│   ├── fixtures/             # docker-compose targets: nginx (PQ + classical), openssh, postfix
│   ├── repos/                # sample repos with known crypto usage
│   └── golden/               # expected outputs
├── docker-compose.yml
├── Makefile
├── .env.example
└── AGENTS.md
```

## 3. Key libraries

| Need | Choice | Notes |
|---|---|---|
| CLI | `spf13/cobra` | |
| HTTP router | `go-chi/chi/v5` | |
| DB access | `jackc/pgx/v5` + `sqlc` | Queries in `internal/store/postgres/queries/*.sql` |
| Migrations | `pressly/goose/v3` | Embedded in binary |
| Jobs | `riverqueue/river` | Postgres-backed, no Redis |
| Templates | `a-h/templ` + htmx (vendored JS file) | |
| TLS probing | stdlib `crypto/tls` | Go ≥ 1.26 for `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024` and `ConnectionState.CurveID`. Verify against the Go release notes in Week 1 |
| SSH probing | Raw protocol (KEXINIT is plaintext) | Do **not** use `x/crypto/ssh` client; it negotiates and hides the server lists |
| DNS | `miekg/dns` | |
| AWS | `aws-sdk-go-v2` | |
| GitHub | `google/go-github` | |
| CycloneDX | `CycloneDX/cyclonedx-go` | Must support spec 1.6 crypto properties |
| YAML | `gopkg.in/yaml.v3` | |
| Logging | `log/slog` | JSON handler |
| Metrics | `prometheus/client_golang` | |
| Tests | stdlib `testing`, `testcontainers-go` for Postgres | |

## 4. Collector interface

```go
// internal/collector/collector.go
type Target struct {
    Kind   TargetKind        // Domain, HostList, AWSAccount, Repo
    Ref    string            // "example.com", "123456789012", "github.com/org/repo"
    Params map[string]string // connector-specific
}

type Collector interface {
    Name() string                                   // "external.tls", "aws.kms", "code.semgrep"
    Collect(ctx context.Context, t Target, emit func(model.Observation)) error
}
```

Collectors only emit **Observations** (raw facts). They never classify or score. Errors for a single host/region/file are emitted as `model.ScanError` and do not abort the collector.

## 5. Data model

### 5.1 Domain types

```go
type Observation struct {     // raw fact from one collector
    Source     string          // collector name
    ObservedAt time.Time
    Subject    SubjectRef      // what was observed (endpoint, cloud resource, file+line)
    Kind       ObsKind         // TLSHandshake, Certificate, SSHKexInit, KMSKey, ACMCert, LBPolicy, CodeMatch, Dependency, ...
    Payload    json.RawMessage // kind-specific struct, see 5.3
}

type Asset struct {           // a thing that uses crypto
    ID         uuid.UUID
    Type       AssetType       // Endpoint, Certificate, Key, CloudResource, Repo, CodeLocation, Dependency
    Natural    string          // natural key: "host:port", SPKI sha256, ARN, "repo@path:line", "repo:pkg"
    Name       string
    Exposure   Exposure        // Internet, Internal, Unknown
    Owner      string
    Labels     map[string]string
    FirstSeen, LastSeen time.Time
}

type CryptoUse struct {       // one use of one algorithm by one asset
    ID          uuid.UUID
    AssetID     uuid.UUID
    Algorithm   string         // canonical id from algorithms.yaml, e.g. "ecdhe-x25519", "rsa-2048", "x25519mlkem768"
    Purpose     Purpose        // KeyExchange, Signature, Encryption, Hash, KeyWrap, Unknown
    Status      QuantumStatus  // Vulnerable, Weakened, Safe, Hybrid, Unknown
    Context     string         // "negotiated", "supported", "configured", "code-call", "cert-key", "cert-sig"
    Confidence  float64        // 0..1, see RISK_MODEL.md
    EvidenceIDs []uuid.UUID
}

type Finding struct {         // actionable item shown to users
    ID          uuid.UUID
    AssetID     uuid.UUID
    RuleID      string         // "pq.kex.classical-only", "hygiene.cert.expiring", ...
    Severity    Severity       // Critical, High, Medium, Low, Info
    RiskScore   float64        // 0..100
    Wave        Wave           // Now, Next, Blocked
    Title, Recommendation string
    CryptoUseIDs []uuid.UUID
    Status      FindingStatus  // Open, Resolved (no longer observed), Accepted
    FirstSeen, LastSeen time.Time
}
```

### 5.2 Postgres schema (sketch; migrations are the source of truth)

```
sources        (id, kind, ref, display_name, config_encrypted bytea, verified_at, created_at)
scan_runs      (id, source_id, status, started_at, finished_at, counts jsonb, error text)
observations   (id, scan_run_id, source, kind, subject jsonb, payload jsonb, observed_at)
assets         (id, type, natural_key UNIQUE(type,natural_key), name, exposure, owner, labels jsonb, first_seen, last_seen)
asset_links    (from_asset, to_asset, relation)  -- endpoint->certificate, cert->issuer, repo->dependency
crypto_uses    (id, asset_id, algorithm, purpose, status, context, confidence, first_seen, last_seen)
evidence       (crypto_use_id, observation_id)
findings       (id, asset_id, rule_id, severity, risk_score, wave, title, recommendation, status, first_seen, last_seen)
domain_verifications (domain, token, verified_at)
api_tokens     (id, name, hash, created_at, last_used_at)
```

Observations are append-only; a retention job prunes them after `CRYPTOMAP_OBSERVATION_RETENTION_DAYS`.

### 5.3 Observation payloads (Phase 1)

| Kind | Payload fields |
|---|---|
| `TLSHandshake` | host, ip, port, sni, versions_supported[], default_negotiation {version, cipher, group}, groups_supported[] (from per-group probes), alpn, error |
| `Certificate` | position (leaf/intermediate/root), subject, sans[], issuer, serial, not_before, not_after, pubkey_alg, pubkey_bits/curve, sig_alg, sha256_cert, sha256_spki |
| `SSHKexInit` | host, port, banner, kex[], hostkey[], ciphers_c2s[], macs_c2s[] |
| `SMTPStartTLS` | host, port, starttls_offered, then embedded TLSHandshake |
| `KMSKey` | arn, region, key_spec, key_usage, state, aliases[], rotation_enabled, tags |
| `ACMCert` | arn, region, key_algorithm, domains[], in_use_by[], not_after, type |
| `LBPolicy` | arn, region, listener_port, policy_name, protocols[], ciphers[], pq_hybrid bool |
| `CloudFrontDist` | id, aliases[], min_protocol, cert_source, acm_arn |
| `APIGWDomain` | name, region, security_policy, acm_arn |
| `IAMServerCert` | arn, name, not_after, key_algorithm (parsed from the cert body) |
| `CodeMatch` | repo, commit, path, line, rule_id, algorithm_hint, purpose_hint, snippet, language, file_mtime |
| `Dependency` | repo, ecosystem, name, version, manifest_path, meets_pq_min bool |

### 5.4 Correlation rules

1. `Certificate` observations from the TLS probe, ACM and IAM are keyed by `sha256_spki`. One Certificate asset, many evidence rows. Link the endpoint asset to it (`presents`).
2. ACM `in_use_by` and CloudFront/APIGW `acm_arn` link cloud resources to the certificate asset (`terminates-with`).
3. A cloud load balancer DNS name that matches a discovered subdomain's CNAME is linked to the endpoint (`fronted-by`), and the endpoint inherits the LB's owner tag.
4. A resource is `Exposure=Internet` if it was reached by the external scanner, or it is an internet-facing LB / CloudFront / public APIGW. Otherwise `Internal` for cloud resources and `Unknown` for code.

## 6. External scanner details

### 6.1 TLS probe algorithm

For each `host:port`:

1. **Default handshake** with the Go client's default preferences (TLS 1.2–1.3). Record version, cipher, `CurveID` and the certificate chain (`VerifyConnection` callback; record chain even if verification fails, with `InsecureSkipVerify` + manual verification so expired/self-signed certs are still inventoried).
2. **Per-group probes:** for each group in `CRYPTOMAP_TLS_PROBE_GROUPS`, a TLS 1.3 handshake with `CurvePreferences = []tls.CurveID{g}`. Success means the server supports that group. A `HelloRetryRequest` is handled by the stdlib; a handshake failure means unsupported.
3. **Version probes:** TLS 1.0, 1.1, 1.2 with `MinVersion = MaxVersion = v` (TLS 1.0/1.1 may need `tls.Config` overrides; record "unknown" if the client cannot attempt it).
4. Total handshakes per endpoint ≈ 1 + groups + versions; respect the per-host rate limit.

### 6.2 SSH probe

Connect, read the server banner, send the client banner (`CRYPTOMAP_SSH_CLIENT_BANNER`), read one binary packet, parse `SSH_MSG_KEXINIT` (RFC 4253 §7.1) name-lists, then close. No key exchange is performed.

### 6.3 Subdomain discovery

`ctlog.Source` interface; Phase 1 implementation queries `https://crt.sh/?q=%25.<domain>&output=json` with backoff (crt.sh is slow and rate limited; make timeouts configurable and cache results per scan run). Deduplicate names, strip wildcards, resolve with `miekg/dns` against `CRYPTOMAP_DNS_RESOLVERS`. Hosts in `CRYPTOMAP_SCAN_PORTS` (e.g. 443, 8443, 22) are probed.

## 7. Code scanner details

- Run `semgrep --config rules/semgrep --json --metrics=off` as a subprocess (`CRYPTOMAP_SEMGREP_BIN`). Parse JSON. Each rule carries `metadata.algorithm` and `metadata.purpose`.
- Config-file rules (nginx, sshd, Terraform, JWT) live in `rules/semgrep/config.yaml` where Semgrep supports the format; otherwise small Go parsers in `collector/code/configfiles.go`.
- Dependency parsers produce `Dependency` observations; `data/crypto-libraries.yaml` defines which packages are crypto libraries and the minimum version with ML-KEM/ML-DSA support.
- Redact anything matching secret patterns in snippets before storing.

## 8. HTTP API (excerpt; full spec in `api/openapi.yaml`)

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/sources` | Add a domain / AWS account / GitHub org |
| POST | `/api/v1/sources/{id}/verify` | Check DNS TXT ownership |
| POST | `/api/v1/sources/{id}/scans` | Start a scan |
| GET | `/api/v1/scans/{id}` | Scan status and counts |
| GET | `/api/v1/assets` | Filterable asset list |
| GET | `/api/v1/assets/{id}` | Asset with crypto uses, evidence, findings |
| GET | `/api/v1/findings` | Filterable, sortable by risk |
| GET | `/api/v1/summary` | Readiness score and dashboard numbers |
| GET | `/api/v1/export/cbom` | CycloneDX 1.6 JSON |
| GET | `/api/v1/export/findings.csv` | CSV |

Auth: session cookie for the dashboard; `Authorization: Bearer <token>` for API clients.

## 9. Configuration

All configuration comes from environment variables (loaded from `.env` in development). `internal/config` defines one struct, loads every field, and **fails startup listing every missing or invalid variable**. There are no defaults in code. `.env.example` lists every variable with a comment and a sensible example value. Variables used in Phase 1 (non-exhaustive, extend as needed):

```
CRYPTOMAP_ENV, CRYPTOMAP_HTTP_ADDR, CRYPTOMAP_DATABASE_URL, CRYPTOMAP_LOG_LEVEL
CRYPTOMAP_SECRET_KEY                 # 32-byte base64, encrypts stored connector creds
CRYPTOMAP_ADMIN_EMAIL, CRYPTOMAP_ADMIN_PASSWORD_HASH, CRYPTOMAP_SESSION_TTL
CRYPTOMAP_USER_AGENT, CRYPTOMAP_SSH_CLIENT_BANNER
CRYPTOMAP_SCAN_CONCURRENCY, CRYPTOMAP_SCAN_RATE_PER_HOST, CRYPTOMAP_SCAN_TIMEOUT
CRYPTOMAP_SCAN_PORTS, CRYPTOMAP_TLS_PROBE_GROUPS, CRYPTOMAP_DNS_RESOLVERS
CRYPTOMAP_CTLOG_URL, CRYPTOMAP_CTLOG_TIMEOUT
CRYPTOMAP_AWS_REGIONS, CRYPTOMAP_AWS_OWNER_TAG_KEYS
CRYPTOMAP_GITHUB_TOKEN, CRYPTOMAP_SEMGREP_BIN, CRYPTOMAP_CODE_LOW_CONFIDENCE_GLOBS
CRYPTOMAP_DATA_DIR, CRYPTOMAP_RULES_DIR, CRYPTOMAP_OBSERVATION_RETENTION_DAYS
CRYPTOMAP_RISK_DEFAULT_SECRECY_YEARS
```

## 10. Security of Cryptomap itself

Cryptomap holds a map of an organization's cryptographic weaknesses, so it is a target.

- Metadata only. Never request private keys; never store secret values from code.
- Connector credentials encrypted at rest with `CRYPTOMAP_SECRET_KEY`; never logged; never returned by the API.
- AWS access via assumed role with external ID and the published read-only policy.
- GitHub access: read-only contents scope; clones deleted after each scan.
- Passwords hashed with argon2id; API tokens stored as SHA-256 hashes.
- CSRF protection on dashboard forms; secure, HTTP-only, SameSite cookies; strict CSP.
