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
                 │  core: normalize ─▶ classify ─▶ correlate ─▶ findings ─▶ risk   │
                 │                                                   │             │
                 └───────────────────────────────────────────────────┼─────────────┘
                                                                     ▼
                                                               PostgreSQL
```

The CLI runs the same pipeline in-process, without Postgres, and writes the result to a file (an in-memory store implements the same `store.Store` interface).

Pipeline stages: `normalize` turns observations into assets and crypto uses, `classify` assigns quantum status, `correlate` merges the same thing seen by several sources, `findings` evaluates the rules in `data/rules.yaml`, `risk` scores each finding, and `readiness` aggregates the scores per organization.

## 2. Repository layout

```
cryptomap/
├── cmd/cryptomap/            # main.go, cobra commands
├── internal/
│   ├── config/               # settings: embedded defaults + env overrides, validated at startup
│   │   └── defaults.env      # every tunable default, embedded with go:embed (no defaults in Go code)
│   ├── model/                # domain types (Observation, Asset, CryptoUse, Finding, ...)
│   │   └── payload/          # one typed, versioned struct per observation kind (§5.3)
│   ├── collector/
│   │   ├── collector.go      # Collector interface
│   │   ├── registry.go       # collectors register by name; jobs and CLI look them up here
│   │   ├── external/         # ctlog/, dns/, discover/, tlsprobe/, sshprobe/, smtpprobe/
│   │   ├── aws/              # kms.go, acm.go, elbv2.go, cloudfront.go, apigw.go, iam.go
│   │   └── code/             # semgrep.go, dependencies.go, deps/ (manifest parsers, crypto-libraries.yaml loader)
│   ├── core/
│   │   ├── normalize/        # one file per observation kind: Observation -> assets + CryptoUse
│   │   ├── classify/         # algorithm registry from data/algorithms.yaml
│   │   ├── correlate/        # merge across sources, attach evidence, link assets
│   │   ├── findings/         # rule engine: data/rules.yaml + Go predicates; waves, quick wins
│   │   ├── risk/             # PQ risk score and severity bands only
│   │   ├── readiness/        # org / source / surface readiness scores and snapshots
│   │   ├── inventory/        # what the stages hand each other: assets, uses, links, findings by natural key
│   │   └── pipeline/         # runs the stages in order and upserts the result through the store
│   ├── store/                # Store interface; postgres/ (queries/*.sql, generated sqlcgen/), memory/
│   ├── auth/                 # users, password hashing, sessions, API tokens
│   ├── service/              # use cases shared by the JSON API and the dashboard
│   ├── jobs/                 # river workers
│   ├── export/               # report (JSON), table, CSV and CycloneDX CBOM writers
│   ├── httpapi/              # handlers, middleware (call service/, never the store directly)
│   ├── web/                  # templ components, static css/js
│   └── secrets/              # AES-256-GCM encryption for stored connector credentials
├── data/                     # embedded in the binary; CRYPTOMAP_DATA_DIR overrides
│   ├── algorithms.yaml       # algorithm taxonomy (see CLASSIFICATION.md)
│   ├── rules.yaml            # finding rules: id, wave, difficulty, severity, texts (see RISK_MODEL.md)
│   ├── risk.yaml             # scoring weights and thresholds
│   ├── crypto-libraries.yaml # crypto library -> PQ support and the first version with it
├── rules/semgrep/            # go.yaml, java.yaml, python.yaml, js.yaml, config.yaml
├── migrations/               # goose SQL migrations, embedded in the binary
├── sqlc.yaml                 # sqlc settings; `make generate`
├── api/openapi.yaml
├── deploy/
│   ├── aws/readonly-policy.json
│   └── docker/Dockerfile
├── docs/
│   ├── decisions/            # one short record per design decision, plus open questions
│   └── GLOSSARY.md           # the project's terms in one place
├── test/
│   ├── fixtures/             # docker-compose targets: nginx (PQ + classical), openssh, postfix
│   ├── repos/                # sample repos with known crypto usage
│   └── golden/               # expected outputs
├── docker-compose.yml
├── Makefile
├── .env.example
└── AGENTS.md
```

Dependency direction: `httpapi` and `web` → `service` → `core`, `store`, `auth`, `jobs`. `collector` imports only `model`, `config` and `core/classify` (to turn configured algorithm names into wire codepoints, never to classify). `core` never imports `collector`, `store/postgres` or `httpapi`.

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
| GitHub | stdlib `net/http` | Minimal REST client in `internal/collector/code/github.go` |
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
    OwnershipProven bool     // set by the caller: --i-own-this, or the source's verification (TXT record or file)
}

type Emitter interface {
    Observation(model.Observation)
    Error(model.ScanError) // one host, region or file failed; the collector carries on
}

type Collector interface {
    Name() string                                   // "external.tls", "aws.kms", "code.semgrep"
    Collect(ctx context.Context, t Target, emit Emitter) error
}
```

Collectors only emit **Observations** (raw facts). They never classify or score. Errors for a single host/region/file are emitted as `model.ScanError` and do not abort the collector. A collector that connects to the target returns `ErrOwnershipNotProven` unless `OwnershipProven` is set, so the ownership rule holds for every caller, not only the CLI.

Each collector registers itself in `collector/registry.go` under its name and the target kinds it handles; `collector/all` imports every collector package so the registrations run. Jobs and CLI commands resolve collectors through the registry, so they do not change when a collector is added.

### 4.1 Adding a collector (checklist)

1. A package under `internal/collector/<group>/` that implements `Collector` and registers itself.
2. One payload struct per new observation kind in `internal/model/payload/`, with a `Version` constant.
3. One normalizer file per new kind in `internal/core/normalize/`, registered by `ObsKind`.
4. New algorithm spellings as aliases in `data/algorithms.yaml`.
5. New finding rules in `data/rules.yaml`; a Go predicate in `core/findings` only if no existing predicate fits.
6. Fixtures or fakes, plus golden output under `test/golden/`.

Nothing else should need editing. If it does, fix the seam instead of adding a special case.

## 5. Data model

### 5.1 Domain types

```go
type Observation struct {     // raw fact from one collector
    ID         uuid.UUID       // set by the store
    Source     string          // collector name
    ObservedAt time.Time
    Subject    SubjectRef      // what was observed (endpoint, cloud resource, file+line)
    Kind       ObsKind         // TLSHandshake, Certificate, SSHKexInit, KMSKey, ACMCert, LBPolicy, CodeMatch, Dependency, ...
    PayloadVersion int         // version of the payload struct for Kind, see 5.3
    Payload    json.RawMessage // kind-specific struct, see 5.3
}

type Asset struct {           // a thing that uses crypto
    ID         uuid.UUID
    OrgID      uuid.UUID
    Type       AssetType       // Endpoint, Certificate, Key, CloudResource, Repo, CodeLocation, Dependency
    Natural    string          // natural key, see the table below
    Name       string
    Exposure   Exposure        // Internet, Internal, Unknown
    OwnerID    *uuid.UUID
    SecrecyYears *int          // how long the protected data must stay secret; nil = inherit (RISK_MODEL §1a)
    Labels     map[string]string
    FirstSeen, LastSeen time.Time
}

type CryptoUse struct {       // one use of one algorithm by one asset
    ID          uuid.UUID
    AssetID     uuid.UUID
    Algorithm   string         // canonical id from algorithms.yaml, e.g. "ecdhe-x25519", "rsa-2048", "x25519mlkem768"
    Purpose     Purpose        // KeyExchange, Signature, Encryption, Hash, KeyWrap, MAC, Unknown
    Status      QuantumStatus  // Vulnerable, Weakened, Safe, Hybrid, Unknown
    Context     string         // "negotiated", "supported", "configured", "code-call", "cert-key", "cert-sig"
    Confidence  float64        // 0..1, see RISK_MODEL.md
    RegistryVersion int        // version of algorithms.yaml that produced Status
    FirstSeen, LastSeen time.Time
    LastScanRunID uuid.UUID
}

type Evidence struct {        // latest proof for a crypto use from one source
    ID            uuid.UUID
    CryptoUseID   uuid.UUID
    Source        string
    ObservationID uuid.UUID    // soft reference; the observation may be pruned
    ObservedAt    time.Time
    Excerpt       json.RawMessage
}

type Finding struct {         // actionable item shown to users
    ID          uuid.UUID
    AssetID     uuid.UUID
    RuleID      string         // "pq.kex.classical-only", "hygiene.cert.expiring", ...
    Severity    Severity       // Critical, High, Medium, Low, Info
    RiskScore   float64        // 0..100
    RiskFactors RiskFactors    // U, E, D, C and the inputs behind them, so the score can be explained
    Wave        Wave           // Now, Next, Blocked
    Title, Recommendation string
    CryptoUseIDs []uuid.UUID
    Status      FindingStatus  // Open, Resolved (no longer observed), Accepted
    FirstSeen, LastSeen time.Time
    LastScanRunID uuid.UUID
}
```

The store interface (`internal/store`) takes the organization on every method, and its writes are idempotent on the unique keys in §5.2. `internal/store/storetest` is the conformance suite both the memory and the Postgres store must pass.

Natural keys, unique per organization and asset type:

| Asset type | Natural key |
|---|---|
| Endpoint | `host:port` |
| Certificate | SHA-256 of the DER certificate |
| Key | SHA-256 of the SPKI when the public key is known, otherwise the provider ARN (e.g. a KMS key) |
| CloudResource | ARN |
| Repo | `host/org/repo` |
| CodeLocation | `repo@path:line` |
| Dependency | `repo:ecosystem:package` |

A certificate and its key are two assets joined by a `uses-key` link. A renewed certificate that keeps its key is a new Certificate asset pointing at the same Key asset, so expiry findings stay per certificate.

### 5.2 Postgres schema (sketch; migrations are the source of truth)

```
-- tenancy and access
orgs            (id, name, created_at)
users           (id, org_id, email UNIQUE, password_hash, role, created_at, last_login_at, disabled_at)
sessions        (id, user_id, token_hash UNIQUE, created_at, expires_at, ip, user_agent)
api_tokens      (id, org_id, created_by, name, token_hash UNIQUE, scopes text[], expires_at,
                 created_at, last_used_at, revoked_at)

-- sources and scans
sources         (id, org_id, kind, ref, display_name, config_encrypted bytea, default_secrecy_years,
                 verify_token, verified_at, verified_by, created_at, UNIQUE(org_id, kind, ref))
scan_runs       (id, org_id, source_id, status, created_at, started_at, finished_at, counts jsonb,
                 error text, registry_version, rules_version)
                 -- status: queued -> running -> succeeded | failed | partial
observations    (id, org_id, scan_run_id, source, kind, payload_version, subject jsonb, payload jsonb,
                 observed_at)                      -- partitioned by month on observed_at

-- inventory
owners          (id, org_id, name, email, UNIQUE(org_id, name))
assets          (id, org_id, type, natural_key, name, exposure, owner_id, secrecy_years, labels jsonb,
                 first_seen, last_seen, UNIQUE(org_id, type, natural_key))
asset_sources   (asset_id, source_id, first_scan_run_id, last_scan_run_id, PRIMARY KEY(asset_id, source_id))
asset_links     (org_id, from_asset, to_asset, relation, first_seen, last_seen,
                 PRIMARY KEY(from_asset, to_asset, relation))
                 -- endpoint->certificate, certificate->key, cert->issuer, repo->dependency
crypto_uses     (id, org_id, asset_id, algorithm, purpose, status, context, confidence, registry_version,
                 first_seen, last_seen, last_scan_run_id,
                 UNIQUE(asset_id, algorithm, purpose, context))
evidence        (id, crypto_use_id, source, observation_id, observed_at, excerpt jsonb,
                 UNIQUE(crypto_use_id, source))

-- findings and scores
findings        (id, org_id, asset_id, rule_id, severity, risk_score, risk_factors jsonb, wave, title,
                 recommendation, status, first_seen, last_seen, last_scan_run_id, resolved_at,
                 accepted_until, UNIQUE(asset_id, rule_id))
finding_crypto_uses (finding_id, crypto_use_id, position, PRIMARY KEY(finding_id, crypto_use_id))
finding_events  (id, finding_id, actor_user_id, kind, note, expires_at, created_at)
readiness_snapshots (id, org_id, scan_run_id, scope, scope_ref, readiness, readiness_achievable,
                 counts jsonb, created_at)
```

Rules the schema must uphold:

- **Tenancy.** Every table carries `org_id` directly or through its parent, and every query filters on it. Phase 1 runs with one organization, created at bootstrap, but nothing assumes there is only one. Unique keys always include `org_id`.
- **Idempotent scans.** Re-scanning upserts on the unique keys above: `first_seen` is kept, `last_seen` and `last_scan_run_id` are updated. A second scan of an unchanged target adds observations only.
- **Provenance.** `asset_sources` records which sources reported an asset and in which run. Deleting a source removes its rows there, and deletes assets no other source reports.
- **Resolution.** A finding is resolved only when a run finishes `succeeded` without reporting it, and the run that last reported it was an earlier run of the same source. A `partial` or `failed` run resolves nothing, a run of another source resolves nothing, and a run that started before the one that last reported the finding resolves nothing. An accepted finding that disappears is resolved too; a resolved finding seen again is reopened under the same id, unless the report is older than the resolution (an older run reporting late). A crypto use is never deleted or flagged: its `last_seen` and `last_scan_run_id` simply stop advancing.
- **References are checked.** A write that names a source, scan run, owner or user must name one in the same organization, in both stores. `last_scan_run_id` may be empty (a result stored without a run), and such a finding is never resolved by a scan.
- **Evidence outlives observations.** Observations are append-only and pruned after `CRYPTOMAP_OBSERVATION_RETENTION_DAYS` by dropping monthly partitions (calendar months in UTC, created on first use by a database function). A month is dropped only once all of it is past the window, so an observation can outlive the window by up to a month. The retention pass (`service.Retention`) also reopens findings whose acceptance has ended. `evidence` keeps the latest excerpt per crypto use and source (the handshake result, API field or redacted snippet shown in the UI), so pruning never removes what a finding is based on. `observation_id` is a soft reference and may point at a pruned row.
- **Scans run as jobs.** `internal/jobs` runs on `riverqueue/river`, whose tables (`river_job` and friends) are created by goose migrations 00003 and 00004, copied from River's own. A job holds IDs only. Queuing a scan creates a `queued` scan run and a `scan.domain`, `scan.aws` or `scan.repo` job, by the source's kind; a worker inside `cryptomap serve` (`--workers=false` turns them off) marks it `running`, scans with the collectors the registry lists for the source kind, stores the result and finishes it: `succeeded`, `partial` when some hosts failed or the scan covered only part of the source (a CLI scan with `--hosts`, `--ports` or `--discover=false`), `failed` when the scan could not run or nothing answered. A domain without `verified_at` is refused by the collectors, so its run fails. An AWS or GitHub source has no DNS record to verify: its worker decrypts the source's credentials when the job runs (they are never in the job) and scans with those alone. An AWS source is read only through the role stored with it, never with the server's own identity, and a repository only with the token stored with it, never with `CRYPTOMAP_GITHUB_TOKEN`; a source without stored access (one created by `scan aws --db` or `scan repo --db`, or a local path) is refused. `scan_runs.counts` holds the totals, `errors` (every collector error) and the first `CRYPTOMAP_SCAN_MAX_STORED_ERRORS` messages.
- **A killed worker leaves the run retryable.** A scan that is interrupted (shutdown, crash, timeout, store failure) leaves its run `running` and its job in the queue; the next attempt scans again under the same run, which is safe because results are upserts (raw observations are stored again). After `CRYPTOMAP_SCAN_JOB_MAX_ATTEMPTS` the run is finished as `failed`. A job whose process died without a trace is picked up after `CRYPTOMAP_JOB_RESCUE_AFTER`.
- **Housekeeping is a job too.** The retention pass runs when the workers start and every `CRYPTOMAP_RETENTION_INTERVAL`.
- **Explainable, recomputable results.** `crypto_uses.registry_version`, `scan_runs.registry_version` / `rules_version` and `findings.risk_factors` record what produced a status or score. When `data/*.yaml` changes, a re-classify job recomputes from stored crypto uses without re-scanning.
- **Finding history.** Every status change (opened, resolved, reopened, accepted, acceptance expired) is a `finding_events` row with who, when and why, written in the same transaction as the change. Accepting a finding requires a note and an expiry date, kept in `findings.accepted_until`.
- **Stable order.** Tables that are listed carry a `seq` identity column; "oldest first" means insertion order.
- **Domain verification** lives on the source (`verify_token`, `verified_at`, and `verified_by`: `dns` or `file`); there is no separate table.
- **Score history.** `readiness_snapshots` holds one row per scope (`org`, `source`, `surface`) after each completed run; the Overview trend reads from it.

### 5.3 Observation payloads (Phase 1)

| Kind | Payload fields |
|---|---|
| `TLSHandshake` | host, ip, port, sni, versions_supported[], default_negotiation {version, cipher, group}, groups_supported[] (from per-group probes), alpn, error, version_negotiations[] (what each accepted version probe negotiated), groups_unanswered[], versions_unanswered[] (probes that got no answer: support unknown, not refused) |
| `Certificate` | position (leaf/intermediate/root), subject, sans[], issuer, serial, not_before, not_after, pubkey_alg, pubkey_bits/curve, sig_alg, sha256_cert, sha256_spki, is_ca, self_issued, issuer_sha256_cert (the next certificate of the presented chain, when it is the issuer) |
| `SSHKexInit` | host, port, banner, kex[], hostkey[], ciphers_c2s[], macs_c2s[] |
| `SMTPStartTLS` | host, port, starttls_offered, then embedded TLSHandshake |
| `DNSResolution` | name, cnames[] (the chain, in order), addresses[]. Yields no asset: a name uses no cryptography |
| `KMSKey` | arn, region, key_spec, key_usage, state, aliases[], rotation_enabled, owner_tag |
| `ACMCert` | arn, region, key_algorithm, domains[], in_use_by[], not_after, type, sha256_cert, sha256_spki (computed from the public certificate body, `acm:GetCertificate`) |
| `LBPolicy` | arn, region, listener_port, policy_name, protocols[], ciphers[], pq_hybrid bool |
| `CloudFrontDist` | id, aliases[], min_protocol, cert_source, acm_arn |
| `APIGWDomain` | name, region, security_policy, acm_arn |
| `IAMServerCert` | arn, name, not_after, key_algorithm, sha256_cert, sha256_spki (all parsed from the public cert body) |
| `CodeMatch` | repo, commit, path, line, end_line, rule_id, algorithm_hint, purpose_hint, finding_rule_hint, snippet (redacted), language, file_mtime, low_confidence |
| `Dependency` | repo, commit, ecosystem, name, version, manifest_path, meets_pq_min (true, false or null), pq_min_version, low_confidence |

Each payload struct carries a version, stored in `observations.payload_version`. A normalizer must accept every version still inside the retention window.

### 5.4 Correlation rules

1. `Certificate` observations from the TLS probe, ACM and IAM are keyed by `sha256_cert`: one Certificate asset, many evidence rows. Link the endpoint asset to it (`presents`). Its public key is a Key asset keyed by `sha256_spki`, linked `uses-key`, so key reuse across certificates is visible.
2. ACM `in_use_by` and CloudFront/APIGW `acm_arn` link cloud resources to the certificate asset (`terminates-with`).
3. A cloud load balancer DNS name that matches a discovered subdomain's CNAME is linked to the endpoint (`fronted-by`), and the endpoint inherits the LB's owner tag.
4. A resource is `Exposure=Internet` if it was reached by the external scanner, or it is an internet-facing LB / CloudFront / public APIGW. Otherwise `Internal` for cloud resources and `Unknown` for code. Exposure passes along `presents`, `terminates-with`, `fronted-by`, `issued-by` and `uses-key`, so a certificate on an internet-facing listener, and an internal-scheme listener that fronts a scanned endpoint, are `Internet`.

How each source becomes assets (`internal/core/normalize`):

| Observation | Asset (natural key) | Crypto uses |
|---|---|---|
| `KMSKey` | Key (ARN; KMS gives no public key to fingerprint), `Internal` | the key spec, context `configured`; purpose from the key usage |
| `ACMCert`, `IAMServerCert` | Certificate (`sha256_cert`) and Key (`sha256_spki`), as for a probed certificate. The ARN is an alias, so links that name it reach the asset. A certificate with no body yet (pending validation) yields nothing | `cert-key`, `cert-sig` |
| `LBPolicy` | CloudResource (listener ARN) | key exchange, `configured`: `X25519MLKEM768` for a PQ policy, generic `ECDHE` otherwise, since AWS does not list a policy's groups |
| `CloudFrontDist`, `APIGWDomain` | CloudResource (ARN) | none: the payload names no algorithm; the linked certificate has them |
| `CodeMatch` | Repo, and CodeLocation (`repo@path:line`) linked `contains` | the rule's `algorithm`, context `code-call` (`configured` for `cryptomap.config.*` rules). A rule about a protocol version (`TLSv1.0`) yields no use |
| `Dependency` | Repo, and Dependency (`repo:ecosystem:package`) linked `depends-on`; several versions in one repository are one asset | none: a library is not an algorithm. Versions and manifests are labels |

Findings for code are chosen by the Semgrep rule, not by a predicate: a match is evidence for the finding rule in its `cryptomap_rule` metadata, which may be any rule of `data/rules.yaml` (an nginx file without a hybrid group raises `pq.kex.classical-only` on the code location). A PQ rule still needs a vulnerable, weakened or unknown algorithm to score, so a safe algorithm under a PQ rule raises nothing.

Correlation works on the observations of one inventory build. Certificates and keys from different scan runs still meet in the store, because their natural keys are hashes; `fronted-by` needs the DNS and AWS observations in the same build.

## 6. External scanner details

### 6.1 TLS probe algorithm

For each `host:port`:

1. **Default handshake** with the Go client's default preferences (TLS 1.2–1.3). Record version, cipher, `CurveID`, ALPN and the certificate chain. The handshake accepts any certificate (`InsecureSkipVerify`) and the chain is verified afterwards against the system roots, so expired and self-signed certificates are still inventoried; the reason a chain does not verify is recorded as `chain_error`. If nothing answers (connection refused, timeout), the endpoint is reported as a `ScanError` and the remaining probes are skipped.
2. **Per-group probes:** for each group in `CRYPTOMAP_TLS_PROBE_GROUPS`, a handshake with `CurvePreferences = []tls.CurveID{g}`, TLS 1.2 or 1.3, ECDHE cipher suites only. Success with that group negotiated means the server supports it. TLS 1.2 is allowed so that a server without TLS 1.3 still reports its classical groups. A `HelloRetryRequest` is handled by the stdlib; a handshake failure means unsupported. Group names are resolved to codepoints through the algorithm registry. A group `crypto/tls` cannot offer (X448, ffdhe, pure ML-KEM) is a configuration error at start-up, not a silent "unsupported".
3. **Version probes:** TLS 1.0, 1.1, 1.2 and 1.3 with `MinVersion = MaxVersion = v`, offering every cipher suite `crypto/tls` implements, including the ones it no longer enables by default, since those servers are what the probe is looking for.
4. Every handshake offers ALPN `h2, http/1.1` and goes to the address the first one reached, so one observation describes one server. If the default handshake is refused it is retried once without ALPN, and a TLS service that is not HTTP is then probed without it.
5. Total handshakes per endpoint = 1 + groups + 4 versions (11 with the default groups), plus the one retry, spaced by the per-host rate limit; `CRYPTOMAP_SCAN_CONCURRENCY` caps endpoints probed at once.
6. A probe that gets no answer (timeout) is reported as a `ScanError` and is not counted as "unsupported". A cancelled scan emits nothing for the endpoints it had not finished.

### 6.2 SSH probe

Connect, read the server banner, send the client banner (`CRYPTOMAP_SSH_CLIENT_BANNER`), read one binary packet, parse `SSH_MSG_KEXINIT` (RFC 4253 §7.1) name-lists, then close. No key exchange is performed.

- The first packet must be `SSH_MSG_KEXINIT`; anything else (SSH 1.x, a non-SSH service, a malformed or oversized packet) is a `ScanError` and no observation is emitted. Lengths are bounded (banner line 255 bytes, packet 35000 bytes, RFC 4253 §4.2 and §6.1) and the parser is fuzzed for 30 s in CI (`make fuzz`).
- One connection per endpoint. Signalling names in the kex list (`ext-info-s`, `kex-strict-s-v00@openssh.com`) are listed as `markers` in the algorithm registry and are not classified as algorithms.

### 6.2a SMTP probe

For each mail endpoint: read the greeting, send `EHLO` with `CRYPTOMAP_SMTP_HELO_NAME`, and note whether `STARTTLS` is offered. If it is, the TLS probe of §6.1 runs with the same steps, each handshake on a fresh connection that first repeats greeting, `EHLO` and `STARTTLS`. No mail command (`MAIL`, `RCPT`, `AUTH`) is ever sent. Data sent by the server between its `STARTTLS` reply and the handshake is rejected. A server without `STARTTLS` still yields an observation (`starttls_offered: false`).

For a domain target with discovery on, the probe also looks up the domain's MX hosts and probes them on `CRYPTOMAP_SCAN_SMTP_PORTS`.

### 6.2b Which probe a port gets

A port in `CRYPTOMAP_SCAN_SSH_PORTS` gets the SSH probe, one in `CRYPTOMAP_SCAN_SMTP_PORTS` the SMTP probe, every other port the TLS probe. This holds for ports from `CRYPTOMAP_SCAN_PORTS`, `--ports` and `host:port` entries alike. Endpoint assets carry a `protocol` label (`tls`, `ssh`, `smtp`) and finding rules can be limited to protocols.

### 6.3 Subdomain discovery

`internal/collector/external/discover` finds the hosts of a domain before the collectors run. It is not a collector: it sends nothing to the hosts, and its output (the host list) is the collectors' input. `service.Scan` runs it for a domain target that sets the `discover` parameter.

1. **Names.** `ctlog.Source` interface; the Phase 1 implementation queries a crt.sh-compatible endpoint, `<CRYPTOMAP_CTLOG_URL>?q=%25.<domain>&output=json`. crt.sh is slow and often answers 502, so each attempt has a timeout (`CRYPTOMAP_CTLOG_TIMEOUT`), and a network error, 429 or 5xx is retried `CRYPTOMAP_CTLOG_RETRIES` times with a backoff that doubles from `CRYPTOMAP_CTLOG_BACKOFF`. An answer larger than `CRYPTOMAP_CTLOG_MAX_BYTES` is refused.
2. **Cleaning.** Lower-case, strip `*.` and a trailing dot, drop duplicates, names outside the domain and anything that is not a host name (CT entries also hold email addresses).
3. **Resolution.** Each name is resolved (A and AAAA) with `miekg/dns` against `CRYPTOMAP_DNS_RESOLVERS`, tried in order. A name that does not exist is dropped without an error, since most CT names are of hosts long gone; a resolver failure is a scan error. Each resolved name is recorded as a `DNSResolution` observation with its CNAME chain, which correlation uses to link an endpoint to its load balancer (§5.4).
4. **Limits.** The root domain is always a host, resolved or not. At most `CRYPTOMAP_SCAN_MAX_HOSTS` resolved hosts are scanned; the rest stay in the report's list of discovered hosts, with one scan error saying they were not scanned.

If the CT log cannot be reached, that is a scan error and the scan continues with the root and any listed hosts. In the CLI, `--hosts` replaces discovery unless `--discover` is also given. Hosts are probed on `CRYPTOMAP_SCAN_PORTS` (e.g. 443, 8443, 22).

## 7. Code scanner details

- **Target.** A repo target's `Ref` is a local directory, `github.com/org/repo`, or `github.com/org` for every repository of an organization (listed through the GitHub API with `CRYPTOMAP_GITHUB_TOKEN`). A GitHub repository is cloned with `git clone --depth 1` (default branch only) into a temporary directory that is removed when its scan ends, however it ends. The token reaches git through its environment, never its arguments or the clone's config, and is sent to the GitHub host only. A local directory is scanned in place and never written to. The collector only clones and lists: it makes no call that changes anything on GitHub.
- **Run.** `semgrep scan --config <rules> --json --metrics=off` as a subprocess (`CRYPTOMAP_SEMGREP_BIN`) with a timeout per repository (`CRYPTOMAP_SEMGREP_TIMEOUT`) and a reduced environment, so Cryptomap's own secrets are not passed on. Semgrep's ignore files (`.semgrepignore` and its built-in list, which skips `test/`, `vendor/` and the like) are switched off with `--x-ignore-semgrepignore-files`: such paths are scanned and marked low confidence instead. That flag is outside Semgrep's stable interface, so the Semgrep version is pinned and a test fails if the flag stops working. Files git ignores are still skipped.
- **Output.** One `CodeMatch` per result, with the rule's `metadata.algorithm`, `metadata.purpose` and `metadata.cryptomap_rule` as hints. The snippet is read from the file (at most `CRYPTOMAP_CODE_SNIPPET_MAX_LINES` lines from the match's first line) and redacted. `file_mtime` is the time of the last commit that touched the file (`git log -1 --format=%ct -- <path>`); in a shallow clone that is the time of the head commit for every file, and in a directory that is not a git repository it is the file's modification time. `low_confidence` is set for a path matching `CRYPTOMAP_CODE_LOW_CONFIDENCE_GLOBS`. A file Semgrep could not parse is a scan error and the rest is still reported; a failed or timed-out Semgrep run fails that repository.
- **Redaction.** In a snippet, a PEM block (also one cut off by the snippet's edge), a run of at least `CRYPTOMAP_CODE_SECRET_MIN_LENGTH` hex characters or mixed-case base64 characters with a digit, and the value assigned to a name containing `password`, `passwd`, `secret`, `token` or `api_key` are replaced by `[redacted]`. An assigned value that is a call or a lookup (`jwt.encode(...)`, `os.environ[...]`) is kept, because it is code, not a value. Lines are redacted before they are cut to length, and the text Semgrep or git print about a failure is redacted the same way before it becomes a scan error.
- Config-file rules (nginx, sshd, Terraform, JWT) live in `rules/semgrep/config.yaml`.
- Rule metadata: `algorithm` is a name the registry resolves (`unknown` when it depends on a key or value the rule cannot see; a protocol version such as `TLSv1.0` for `hygiene.tls.legacy-version`), `purpose` is a purpose of the model, and `cryptomap_rule` is the finding rule of RISK_MODEL.md the match is evidence for, or `none` for inventory only (safe and hybrid algorithms, and SSH host keys, which have no finding rule). A rule only hints: the core still classifies and decides the finding.
- Rule tests: annotated cases per rule file in `test/semgrep/testdata/` (`semgrep --test`), and one sample repository per language in `test/repos/` with an `expected.yaml` of exact matches. `make test-rules` runs both; CI pins the Semgrep version.
- **Dependencies.** Before Semgrep runs, the collector walks the repository (not into `.git`, not through symbolic links) and reads each manifest and lock file up to `CRYPTOMAP_CODE_MANIFEST_MAX_BYTES`: `go.mod`, `package-lock.json` (lockfileVersion 1 to 3), `pnpm-lock.yaml` (5, 6, 9), `yarn.lock` (Yarn 1 and berry), `requirements*.txt`, `poetry.lock`, `pom.xml`, `build.gradle` and `build.gradle.kts`. Nothing is resolved, downloaded or run. It emits one `Dependency` observation, source `code.deps`, per crypto library and version a manifest names; packages that `data/crypto-libraries.yaml` does not list are not reported. A manifest that cannot be read or parsed is a scan error and the others are still read.
  - `version` is empty when the manifest does not fix one: a range in `requirements.txt` (only `==` pins), a Maven property that is not in the same `pom.xml` (a profile's properties apply to that profile's dependencies), a version from a parent POM or BOM, a Gradle variable, version catalog or dynamic version (`1.+`). The Gradle files are read with regular expressions, so only coordinates written as literals are found.
  - The Go toolchain is the package `go`, with the version of the `toolchain` directive or else of the `go` directive.
  - `data/crypto-libraries.yaml` gives each library its `support`: `version` (from `min_version` on), `none`, `all`, or `external` (it depends on the library the package is built against, as for OpenSSL bindings). `meets_pq_min` follows from it, and is null when it cannot be told: the version is unknown, or the support is `external`. Versions are ordered by the rules of their ecosystem (semantic versioning for npm and Go modules, PEP 440 for PyPI, Maven qualifiers), and a pre-release of `min_version` does not meet it. The comparison is the collector's only judgement; the finding `pq.dep.no-pq-support` is still the core's.
  - `low_confidence` marks a manifest under a low-confidence path, as for a match.

## 8. HTTP API (excerpt; full spec in `api/openapi.yaml`)

| Method | Path | Purpose |
|---|---|---|
| POST | `/login`, `/logout` | Dashboard session (form post, CSRF-protected) |
| GET | `/api/v1/sources`, `/api/v1/sources/{id}` | List sources; one source with its verification record |
| POST | `/api/v1/sources` | Add a domain, an AWS account (`role_arn`, `external_id`) or a GitHub organization or repository (optional `token`). Credentials are stored encrypted and never returned |
| POST | `/api/v1/sources/{id}/verify` | Check ownership: DNS TXT record, or the file the host serves |
| GET | `/api/v1/sources/{id}/scans` | Scans of a source, newest first |
| POST | `/api/v1/sources/{id}/scans` | Start a scan; 403 until a domain is verified. AWS and GitHub sources need no DNS record: reading them with the stored credentials is the proof |
| GET | `/api/v1/scans/{id}` | Scan status and counts |
| POST | `/api/v1/scans` | Store a scan that ran elsewhere (`cryptomap scan --push`): the body holds observations, which the server classifies, scores and stores as a finished run. Body limit `CRYPTOMAP_HTTP_MAX_PUSH_BYTES` |
| GET | `/api/v1/assets` | Filterable asset list |
| GET | `/api/v1/assets/{id}` | Asset with crypto uses, evidence, findings |
| PATCH | `/api/v1/assets/{id}` | Set owner and secrecy lifetime |
| POST | `/api/v1/findings/{id}/accept` | Accept a finding with a note and expiry |
| GET | `/api/v1/findings` | Filterable, sortable by risk |
| GET | `/api/v1/summary` | Readiness scores, status breakdown, per-source and per-surface scores, top priorities, quick wins, trend |
| GET | `/api/v1/export/cbom` | The stored inventory as CycloneDX 1.6 JSON |
| GET | `/api/v1/export/findings.json` | The stored inventory and findings in the schema of the CLI report |
| GET | `/api/v1/export/findings.csv` | Open and accepted findings as CSV |

The three exports are generated on request from the inventory as it is now (`service.Readiness.Estate`), sent as downloads, and described in `docs/output-schema.md`.

Rules that hold for every `/api/` endpoint:

- **Spec first.** `api/openapi.yaml` is the contract; a test sends real requests through the router and validates every response against it, and fails when an operation in the spec has no such test.
- **Handlers call `internal/service`, never a store.** `service.Sources`, `service.Inventory` and `service.Readiness` hold the use cases.
- **Organization scope.** The organization comes from the session. Another organization's resource answers 404 with the same body as one that does not exist.
- **Errors are JSON**: `{"error": {"code", "message", "request_id"}}`, including 401, CSRF 403 and 404 raised by middleware. A 500 never carries the cause; it is logged with the request id.
- **Writes need the CSRF token** in `X-CSRF-Token`, because the session cookie authenticates them.
- **Lists** are filtered, sorted and paged in the service over the organization's rows. The cursor encodes the sort key and id of the last row, so a page is stable when rows change between requests. Page sizes: `CRYPTOMAP_API_PAGE_SIZE`, `CRYPTOMAP_API_MAX_PAGE_SIZE`.
- **Domain verification.** A new domain gets a random token; its owner publishes the TXT record `cryptomap-verify=<token>` on the domain, and the verify endpoint looks it up through `CRYPTOMAP_DNS_RESOLVERS`. An owner who cannot publish DNS records on the name (a host name lent by a hosting provider, such as one under `vercel.app`) serves the same value as a file at `https://<domain>/.well-known/cryptomap-verify.txt`; the verify endpoint looks for the record first, then the file. `internal/ownerfile` reads it over HTTPS on port 443 with a certificate valid for the name, from public addresses only (checked on the address connected to, after resolution), without following redirects, within `CRYPTOMAP_VERIFY_FILE_TIMEOUT` and `CRYPTOMAP_VERIFY_FILE_MAX_BYTES`. The file must hold the record and nothing else. A file proves the one host, so a scan of a source with `verified_by = file` does not run subdomain discovery ([decision 0007](decisions/0007-ownership-by-file.md)). `service.Sources.StartScan` refuses an unverified source before anything is queued, and the worker checks again.
- **What a user sets survives a scan.** An asset's owner and secrecy lifetime are written only by `SetAssetAttributes`; a scan's upsert keeps them. The next scan of the source scores with the asset's secrecy lifetime, then the source's default, then `CRYPTOMAP_RISK_DEFAULT_SECRECY_YEARS`.

Dashboard pages (`internal/httpapi/dashboard.go`, templates in `internal/web`) sit behind the same session and CSRF middleware and call the same `service.Sources` and `service.Inventory` methods as the API, so both show the same rows:

| Path | Page |
|---|---|
| `/` | Overview: achievable readiness first, total and blocked count beside it, trend, status breakdown, per-source and per-surface tiles, top priorities, quick wins |
| `/sources`, `/sources/{id}` | Add a domain, an AWS account (role ARN, external ID, link to the read-only policy JSON) or a GitHub organization; TXT record to publish, or file to serve, and verify for a domain; scan now; scan history |
| `/findings`, `/findings/{id}` | Filtered, risk-sorted table; one finding with its score factors, history, and the accept form |
| `/assets`, `/assets/{id}` | Asset table; one asset with crypto uses, evidence, findings, and the owner and secrecy-lifetime form |
| `/roadmap` | Open findings grouped by rule under Now, Next and Blocked |
| `/settings` | API tokens: create (name, scopes, optional expiry; the token is shown once), list with last use and state, revoke |

- **Forms are plain posts** answered with a redirect; a refused form is shown again with what was typed and the reason. Every page works without JavaScript.
- **htmx only reloads the table** when a filter changes (`HX-Request` gets the `#results` fragment). The address bar keeps the filter, so a filtered view can be linked.
- **Another organization's page is a 404**, as in the API.
- **Readiness** (`service.Readiness`) is computed from the stored inventory with `core/readiness`, the same function a scan uses. The Overview and `/summary` compute it on request, so an accepted finding or a rule change shows at once. Every run that completes (succeeded or partial) stores the scores right after it is finished (finishing resolves the findings the run no longer saw); if that write fails, the retried job stores them: one `readiness_snapshots` row for the organization, one per source and one per surface. A scope with no asset that uses cryptography has no score and gets no row, so an empty inventory shows an empty state, not 100. The trend is the organization's last `CRYPTOMAP_OVERVIEW_TREND_RUNS` rows; the priority and quick-win lists hold `CRYPTOMAP_OVERVIEW_TOP_FINDINGS` rows each.
- **Surfaces in Phase 1**: `tls`, `ssh` and `smtp` (an endpoint, by the protocol it speaks), `certificates` (certificates and their keys) and `other`. A source's score covers the assets that source reported.

Auth: session cookie for the dashboard; `Authorization: Bearer <token>` for API clients. Users live in the `users` table; there is no self sign-up in Phase 1. The first user is created with `cryptomap admin create-user`, and passwords are reset with `cryptomap admin reset-password`.

API tokens (`service.Auth`, table `api_tokens`):

- Created, listed and revoked on the Settings page (`/settings`), by a signed-in user only: a token cannot create or revoke tokens. The token (`cmt_` and 32 random bytes) is shown once; only its SHA-256 is stored.
- A token acts for the user who created it, in that user's organization, and stops working when it is revoked, when it expires or when that user is disabled. Each use sets `last_used_at`.
- Tokens are accepted under `/api/v1` only. A request that sends one is judged by it alone (no fallback to a session cookie) and needs no CSRF token, since a browser does not send the header on its own.
- Scopes: `read` for every GET, `push` for `POST /api/v1/scans`, `write` for every other request. A missing scope answers 403; an unknown, revoked or expired token answers 401. A session has no scopes and may do all three.

## 9. Configuration

All configuration goes through `internal/config`. Values are resolved in this order:

1. Environment variables (loaded from `.env` when `CRYPTOMAP_ENV=development`).
2. `internal/config/defaults.env`, embedded in the binary. It holds a default for every tunable (timeouts, concurrency, ports, probe groups, resolvers, thresholds).

There are still **no defaults in Go code**: a value is either in `defaults.env` or required. Deployment-specific and secret values have no default and must be set: `CRYPTOMAP_DATABASE_URL`, `CRYPTOMAP_SECRET_KEY`, `CRYPTOMAP_HTTP_ADDR`. `cryptomap migrate` and `cryptomap admin` need only `CRYPTOMAP_DATABASE_URL`. Startup fails listing every missing or invalid variable. Commands load only the section they need, so `cryptomap scan domain` runs with no configuration at all.

`data/*.yaml` and `rules/semgrep/` are embedded the same way; `CRYPTOMAP_DATA_DIR` and `CRYPTOMAP_RULES_DIR` are optional overrides. `.env.example` lists the required variables and, commented out, every overridable default.

```
# required for `serve`
CRYPTOMAP_DATABASE_URL, CRYPTOMAP_SECRET_KEY, CRYPTOMAP_HTTP_ADDR
# defaults in defaults.env, overridable
CRYPTOMAP_ENV, CRYPTOMAP_LOG_LEVEL, CRYPTOMAP_SESSION_TTL, CRYPTOMAP_LOGIN_RATE_PER_MINUTE
CRYPTOMAP_HTTP_{READ_HEADER,READ,WRITE,IDLE,REQUEST,SHUTDOWN}_TIMEOUT, CRYPTOMAP_HTTP_MAX_BODY_BYTES
CRYPTOMAP_ORG_NAME
CRYPTOMAP_PASSWORD_MIN_LENGTH, CRYPTOMAP_ARGON2_{MEMORY_KIB,TIME,THREADS,MAX_CONCURRENT}
CRYPTOMAP_USER_AGENT, CRYPTOMAP_SSH_CLIENT_BANNER
CRYPTOMAP_SCAN_CONCURRENCY, CRYPTOMAP_SCAN_RATE_PER_HOST, CRYPTOMAP_SCAN_TIMEOUT
CRYPTOMAP_SCAN_PORTS, CRYPTOMAP_SCAN_SSH_PORTS, CRYPTOMAP_SCAN_SMTP_PORTS, CRYPTOMAP_SMTP_HELO_NAME
CRYPTOMAP_TLS_PROBE_GROUPS, CRYPTOMAP_DNS_RESOLVERS
CRYPTOMAP_CTLOG_URL, CRYPTOMAP_CTLOG_TIMEOUT, CRYPTOMAP_CTLOG_RETRIES, CRYPTOMAP_CTLOG_BACKOFF,
CRYPTOMAP_CTLOG_MAX_BYTES, CRYPTOMAP_SCAN_MAX_HOSTS, CRYPTOMAP_CERT_EXPIRY_WARN_DAYS
CRYPTOMAP_AWS_REGIONS, CRYPTOMAP_AWS_OWNER_TAG_KEYS, CRYPTOMAP_AWS_HOME_REGION,
CRYPTOMAP_AWS_MAX_ATTEMPTS, CRYPTOMAP_AWS_RETRY_MAX_BACKOFF
CRYPTOMAP_GITHUB_URL, CRYPTOMAP_GITHUB_API_URL, CRYPTOMAP_GITHUB_API_TIMEOUT, CRYPTOMAP_GIT_BIN,
CRYPTOMAP_CODE_CLONE_TIMEOUT, CRYPTOMAP_SEMGREP_BIN, CRYPTOMAP_SEMGREP_TIMEOUT, CRYPTOMAP_SEMGREP_JOBS, CRYPTOMAP_SEMGREP_MAX_MEMORY_MB, CRYPTOMAP_CODE_LOW_CONFIDENCE_GLOBS,
CRYPTOMAP_CODE_SNIPPET_MAX_LINES, CRYPTOMAP_CODE_SNIPPET_MAX_LINE_BYTES, CRYPTOMAP_CODE_SECRET_MIN_LENGTH,
CRYPTOMAP_CODE_MANIFEST_MAX_BYTES
CRYPTOMAP_WORKER_CONCURRENCY, CRYPTOMAP_SCAN_JOB_TIMEOUT, CRYPTOMAP_SCAN_JOB_MAX_ATTEMPTS,
CRYPTOMAP_JOB_RESCUE_AFTER, CRYPTOMAP_RETENTION_INTERVAL, CRYPTOMAP_SCAN_MAX_STORED_ERRORS
CRYPTOMAP_OBSERVATION_RETENTION_DAYS, CRYPTOMAP_API_PAGE_SIZE, CRYPTOMAP_API_MAX_PAGE_SIZE, CRYPTOMAP_HOME_SCAN_COUNT_TTL, CRYPTOMAP_VERIFY_FILE_TIMEOUT, CRYPTOMAP_VERIFY_FILE_MAX_BYTES, CRYPTOMAP_RISK_DEFAULT_SECRECY_YEARS
CRYPTOMAP_OVERVIEW_TOP_FINDINGS, CRYPTOMAP_OVERVIEW_TREND_RUNS
# optional, no default
CRYPTOMAP_GITHUB_TOKEN, CRYPTOMAP_DATA_DIR, CRYPTOMAP_RULES_DIR, CRYPTOMAP_HTTP_TRUSTED_PROXIES, CRYPTOMAP_HOME_ANALYTICS_ID
```

## 10. Security of Cryptomap itself

Cryptomap holds a map of an organization's cryptographic weaknesses, so it is a target.

- **SSRF & DNS rebinding protection (`internal/netguard`):** In server mode (`cryptomap serve`), both ownership-file fetches (`internal/ownerfile`) and active external probes (`external.tls`, `external.ssh`, `external.smtp`) attach `netguard.PublicControl` to `net.Dialer.Control`, refusing connections to loopback, RFC 1918 private, link-local / cloud IMDS (`169.254.169.254`), ULA, and CGNAT (`100.64.0.0/10`) addresses after DNS resolution. CLI scans leave `PublicOnly` off so operators can scan private networks they own.
- Metadata only. Never request private keys; never store secret values from code.
- Connector credentials encrypted at rest with `CRYPTOMAP_SECRET_KEY`; never logged; never returned by the API.
  - `internal/secrets` seals them with AES-256-GCM under a key derived from the server key with HKDF-SHA256, so the encryption key is not the key that signs CSRF tokens. Each value gets a random 96-bit nonce.
  - A sealed value is `version (1 byte) | key id (4 bytes) | nonce (12 bytes) | ciphertext and tag`. The key id names the key that sealed it: a value sealed under another `CRYPTOMAP_SECRET_KEY` is reported as such instead of as corrupt, and rotation can later hold the old key beside the new one. **There is no rotation yet: changing `CRYPTOMAP_SECRET_KEY` makes stored credentials unreadable**, and they must be entered again.
  - `service.Credentials` binds each value to its organization and source (GCM additional data), so a row copied to another source does not decrypt. It stores into `sources.config_encrypted`; the store never sees plaintext.
  - Decrypted values travel as `secrets.Value`, which prints, logs and marshals as `[redacted]` under every `fmt` verb, `slog` and JSON. Errors from decryption carry neither the value nor the key.
- AWS access via assumed role with external ID and the published read-only policy (served to signed-in users at `/sources/aws/readonly-policy.json`). The role must be in the account it is added for.
- GitHub access: read-only contents scope; clones deleted after each scan.
- Passwords hashed with argon2id; session and API tokens stored as SHA-256 hashes, never in clear. API tokens have scopes and an optional expiry.
- Every query is scoped to the caller's organization.
- CSRF protection on dashboard forms; secure, HTTP-only, SameSite cookies; strict CSP.
  - CSRF is a signed double-submit token: a `__Host-` cookie whose value must come back in the `csrf_token` form field or the `X-CSRF-Token` header on every request that is not GET/HEAD/OPTIONS. The token is HMAC-signed with a key derived from `CRYPTOMAP_SECRET_KEY`, so a cookie planted from another subdomain is rejected.
  - The CSP is same-origin only (`default-src 'self'`, no inline scripts or styles, `frame-ancestors 'none'`, `form-action 'self'`), set on every response together with `nosniff`, `X-Frame-Options: DENY`, HSTS and a same-origin referrer policy.
  - Login: the session token is 256 random bits in a `__Host-` cookie (Secure, HTTP-only, SameSite=Lax); the database keeps only its SHA-256, so a database leak opens no session. Sessions last `CRYPTOMAP_SESSION_TTL`; a password reset or disabling the user ends them all.
  - Every login failure (wrong password, unknown email, disabled user) gives the same response and costs one argon2id hash, so neither the page nor its timing reveals which emails exist. Failed attempts are limited to `CRYPTOMAP_LOGIN_RATE_PER_MINUTE` per email and per client IP; the counters are in memory, per process. At most `CRYPTOMAP_ARGON2_MAX_CONCURRENT` password checks run at once, so a burst of logins cannot exhaust memory; the rest wait.
  - The client IP is the TCP peer. `X-Forwarded-For` is believed only when the peer is listed in `CRYPTOMAP_HTTP_TRUSTED_PROXIES`; set it to the reverse proxy's address when one sits in front, or every user shares the proxy's limit.
  - Every route requires a session except `/login`, `/healthz`, `/readyz` and `/static`. That includes `/metrics`. The one exception is `/`: without a session it serves the public homepage (`internal/web/static/home.html`, never cached), with one the Overview. The homepage shows the number of scans finished on the server, in all organizations together and nothing else about them, read at most once per `CRYPTOMAP_HOME_SCAN_COUNT_TTL` ([decision 0008](decisions/0008-public-scan-count.md)); the sign-in page links back to it. A test walks the router and fails if a new route is reachable without one.
  - Passwords are set only through `cryptomap admin`, read from a prompt or stdin and never from a flag. The argon2id costs are configuration and are recorded in each hash, so changing them does not invalidate stored passwords.
  - Request logs carry method, path, matched route, status, size, duration and a server-generated request ID. Query strings, headers and cookies are never logged.
