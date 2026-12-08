# PRD: Phase 1, Agentless Discovery MVP

## 1. Problem

Security teams are being asked by regulators, auditors and customers: *"Where do you use quantum-vulnerable cryptography, and what is your migration plan?"* They cannot answer, because cryptography lives in endpoints, cloud services and code owned by different teams. Existing tools take months to deploy.

## 2. Goal

In under one hour of setup, give a security lead:

1. An inventory of cryptography across their **internet-facing endpoints, AWS account(s) and GitHub repositories**.
2. A **quantum status** for every finding (vulnerable / weakened / safe / hybrid / unknown).
3. A **prioritized list** of what to migrate first, plus classical **quick wins** fixable today.
4. A **CycloneDX 1.6 CBOM** export to hand to an auditor.

## 3. Users

| Persona | Needs |
|---|---|
| **Security lead / CISO office** (primary) | Readiness score, prioritized roadmap, exportable report |
| **Platform / DevOps engineer** | Exact location and evidence of each finding, what to change |
| **Auditor / GRC** (consumer of exports) | CBOM in a standard format, timestamps, evidence |

## 4. User stories

1. As a security lead, I enter my domain, verify ownership, and see every subdomain's TLS and SSH posture, including whether it supports PQ hybrid key exchange.
2. As a security lead, I connect an AWS account with a read-only role and see every KMS key, certificate and TLS policy with its quantum status.
3. As an engineer, I connect a GitHub org (or point the CLI at a local repo) and see each file and line that uses RSA/ECC, plus crypto libraries that are too old to support PQ.
4. As a security lead, I see one readiness score and a ranked list ("fix these 20 first"), and I can filter by source, status, exposure and owner.
5. As an engineer, I click a finding and see the raw evidence (handshake result, API response field, code snippet) and the recommended fix.
6. As a GRC analyst, I download a CBOM and a CSV of all findings.
7. As an engineer, I run the same scans from the CLI in CI and get JSON output and a non-zero exit code when a threshold is breached.

## 5. Functional requirements

### 5.1 External scanner

| ID | Requirement |
|---|---|
| EXT-1 | Enumerate subdomains of a root domain from certificate transparency (crt.sh JSON API; pluggable source interface so others can be added) and resolve them via DNS (A/AAAA/CNAME). |
| EXT-2 | Accept explicit host lists (`host:port`) in addition to discovery. |
| EXT-3 | TLS probe per endpoint: supported versions (1.0–1.3), the negotiated group with default client preferences, and **per-group support** for `X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`, `X25519`, `P-256`, `P-384`. |
| EXT-4 | Certificate chain capture: subject, SANs, issuer, serial, validity, public key algorithm and size/curve, signature algorithm, SHA-256 fingerprint of cert and of SPKI. |
| EXT-5 | SSH probe on port 22 (configurable ports): server banner and the server's KEXINIT lists (kex, host key, ciphers, MACs). Detect `mlkem768x25519-sha256` and `sntrup761x25519-sha512`. |
| EXT-6 | STARTTLS probe for SMTP (25/587) on MX hosts. |
| EXT-7 | Rate limiting (global and per host), timeouts, concurrency all from config. Configurable User-Agent / SSH client banner. |
| EXT-8 | Active probes run only for domains with verified ownership (DNS TXT `cryptomap-verify=<token>`) when running in server mode. The CLI requires an explicit `--i-own-this` flag instead. |

### 5.2 AWS connector

| ID | Requirement |
|---|---|
| AWS-1 | Authenticate via assumed role (role ARN + external ID) or the default credential chain (CLI). Read-only. Publish the minimal IAM policy JSON in `deploy/aws/readonly-policy.json`. |
| AWS-2 | Enumerate all enabled regions (configurable allow-list). |
| AWS-3 | KMS: every customer-managed key: `KeySpec`, `KeyUsage`, state, aliases, rotation status. |
| AWS-4 | ACM: every certificate: key algorithm, in-use-by, expiry, domain names. |
| AWS-5 | ELBv2: every HTTPS/TLS listener: SSL policy name; resolve policy to protocols and ciphers via `DescribeSSLPolicies`; mark PQ-hybrid policies. |
| AWS-6 | CloudFront: viewer certificate and minimum protocol version. API Gateway: custom domain security policy. IAM: server certificates. |
| AWS-7 | Map resources to owners via configured tag keys (e.g. `owner`, `team`). |

### 5.3 Code scanner

| ID | Requirement |
|---|---|
| CODE-1 | Input: local path (CLI) or GitHub org/repos via GitHub App or token (server). Shallow clone into a temp dir, delete after scan. |
| CODE-2 | Semgrep rule pack in `rules/semgrep/` detecting key generation, signing, key exchange, encryption and hashing calls for Go, Java, Python, JavaScript/TypeScript. Each rule maps to an algorithm + purpose. |
| CODE-3 | Config-file rules: JWT `alg` settings, nginx `ssl_ecdh_curve`/`ssl_protocols`, `sshd_config` `KexAlgorithms`, Terraform `aws_lb_listener.ssl_policy`, `aws_kms_key.customer_master_key_spec`. |
| CODE-4 | Dependency scan: parse `go.mod`, `package-lock.json`/`pnpm-lock.yaml`/`yarn.lock`, `requirements.txt`/`poetry.lock`, `pom.xml`/`build.gradle` for crypto libraries; compare against `data/crypto-libraries.yaml` (minimum versions with PQ support). |
| CODE-5 | Each code finding records repo, commit SHA, path, line, rule ID, snippet (max 5 lines, secrets redacted), last-modified date of the file. |
| CODE-6 | Lower confidence for test/vendor/example paths (configurable globs). |

### 5.4 Core

| ID | Requirement |
|---|---|
| CORE-1 | All findings normalized into the data model in [ARCHITECTURE.md](ARCHITECTURE.md#data-model). |
| CORE-2 | Classification per [CLASSIFICATION.md](CLASSIFICATION.md), driven by `data/algorithms.yaml` (no hard-coded algorithm lists in Go). |
| CORE-3 | Correlation: certificates deduplicated by certificate fingerprint and keys by SPKI fingerprint across sources; a certificate links to its key; an asset keeps all evidence. |
| CORE-4 | Risk score and quick-win rules per [RISK_MODEL.md](RISK_MODEL.md). |
| CORE-5 | Every scan is a `scan_run` with status, timings, counts and errors; findings carry `first_seen` / `last_seen`. Re-scanning never duplicates assets, crypto uses or findings. |
| CORE-7 | Every asset records which sources reported it. A finding is resolved only by a fully successful run that no longer observes it. |
| CORE-8 | Finding status changes (resolved, reopened, accepted) are recorded with who, when and why. Accepting a finding requires a note and an expiry date. |
| CORE-9 | A user can set an asset's owner and secrecy lifetime; the risk score uses them. |
| CORE-10 | All data is scoped to an organization. Phase 1 runs one organization, but the schema and every query carry `org_id`. |
| CORE-6 | Exports: CycloneDX 1.6 CBOM (JSON), findings JSON, findings CSV. |

### 5.5 Server, API and dashboard

| ID | Requirement |
|---|---|
| UI-1 | Overview: achievable readiness score and total readiness score (0–100, see [RISK_MODEL.md](RISK_MODEL.md#5-readiness-score)), counts by quantum status, breakdown by source, top 10 priorities, quick wins. |
| UI-2 | Asset explorer: table with filters (source, status, purpose, exposure, owner, text search), sort by risk; detail page with evidence and recommended fix. |
| UI-3 | Roadmap: findings grouped into waves: *Now (config change)*, *Next (library/code change)*, *Blocked (vendor/platform dependency)*. |
| UI-4 | Sources page: add domain (with verification flow), AWS account, GitHub org; trigger scans; see scan history. |
| UI-5 | Exports page: download CBOM / JSON / CSV. |
| API-1 | JSON REST API under `/api/v1` covering everything the UI does (UI uses the same handlers). OpenAPI spec in `api/openapi.yaml`. |
| AUTH-1 | Login with email and password against a `users` table (argon2id hashes), server-side sessions in a secure cookie, logout, login rate limiting, CSRF protection on every form. |
| AUTH-2 | No self sign-up in Phase 1. Users are created and passwords reset from the CLI (`cryptomap admin create-user`, `cryptomap admin reset-password`). Each user belongs to one organization and has a role (`admin`, `member`). |
| AUTH-3 | API tokens for CLI/CI: created, listed and revoked in the UI, with scopes and an optional expiry; stored hashed. |
| AUTH-4 | Every page and API route except `/login`, `/healthz`, `/readyz` and static files requires a session or token. |

### 5.6 CLI

```
cryptomap scan domain <root> [--hosts file] [--discover] [--ports list] [--i-own-this] [--out file] [--format json|cbom|csv|table] [--fail-on severity|rule]
cryptomap scan aws <account-id> [--profile p] [--role-arn arn --external-id id] [--regions ...]
cryptomap scan repo <path|github.com/org/repo|github.com/org>
cryptomap scan all --config scan.yaml [--i-own-this]
cryptomap serve
cryptomap migrate
cryptomap admin create-user | reset-password
cryptomap version
```

`--fail-on <severity|rule id>` makes the CLI exit with code 2 if any finding has that severity or worse, or that rule (for CI). Exposure is already part of the risk score behind the severity. The JSON output is specified in [output-schema.md](output-schema.md).

## 6. Non-functional requirements

- **Security:** never read or store private keys or secret values; secrets in code findings are redacted. Credentials for connectors encrypted at rest (AES-256-GCM, key from env). Read-only cloud permissions only.
- **Config:** every parameter goes through one settings package. Tunable defaults live in an embedded `defaults.env`, overridable from the environment; there are no defaults in Go code. Secrets and deployment values (database URL, secret key, listen address) have no default, and startup fails with a clear message listing every missing variable. `cryptomap scan domain` needs no configuration. `.env.example` documents every variable.
- **Performance:** external scan of 500 hosts in < 10 minutes at default concurrency; AWS scan of an account with 10 regions in < 5 minutes; repo scan of 1M LOC in < 5 minutes.
- **Reliability:** a failing host/region/repo is recorded as a scan error, never aborts the whole scan.
- **Observability:** structured JSON logs (`log/slog`), Prometheus metrics endpoint.
- **Quality:** unit tests on all classification/risk/parsing code; integration tests against Docker fixtures; `golangci-lint` clean; CI on GitHub Actions.

## 7. Out of scope for Phase 1

Identity providers, host agent, internal CAs, Azure/GCP, passive network capture, vendor module, hosting more than one organization, self sign-up, email-based password reset, SSO, remediation PRs, graph visualization, the public no-login scanner (see [decisions/README.md](decisions/README.md#open-questions)).

## 8. Success criteria

- A user created from the CLI can log in, is rate-limited after repeated failures, and cannot reach any page or API route without a session or token.
- Scanning the same fixtures twice yields identical asset, crypto-use and finding counts.
- Scanning a test org (fixture domain + LocalStack/mocked AWS + sample repos) produces correct classifications for 100% of fixture cases.
- Against real public sites: correctly reports PQ hybrid support for at least 3 known-supporting sites (e.g. Cloudflare-fronted, Google) and 3 non-supporting.
- A new user goes from `docker compose up` to a populated dashboard in under 15 minutes following the README.
- CBOM export validates against the CycloneDX 1.6 JSON schema.
