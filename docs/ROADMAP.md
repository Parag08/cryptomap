# Roadmap

## Vision

Make post-quantum migration a managed program instead of a panic. Cryptomap answers three questions continuously:

1. **Where is our cryptography?** (inventory / CBOM)
2. **Which of it will a quantum computer break, and how much does that matter?** (classification + risk)
3. **What do we fix first, and is it getting better?** (roadmap + progress + drift)

Later phases add the fourth: **fix it for me** (remediation).

## The enterprise surface map

Every phase expands coverage across these surfaces:

| # | Surface | Vulnerable part | Harvest-now risk | Phase |
|---|---|---|---|---|
| 1 | Public web, APIs, CDN, load balancers | ECDHE key exchange, RSA/ECDSA certificates | High | **1** |
| 2 | Cloud key management and TLS termination | RSA/ECC keys in KMS, ACM certs, LB TLS policies | Medium–High | **1** (AWS), 2 (Azure, GCP) |
| 3 | Source code and dependencies | Hardcoded RSA/ECC, outdated crypto libraries, custom crypto | Hidden | **1** |
| 4 | SSH | Key exchange, host keys, user keys | Medium | **1** (external), 2 (hosts) |
| 5 | Identity: SAML, OIDC/JWT, smart cards | Signatures | Later, catastrophic | 2 |
| 6 | Internal PKI and service-to-service mTLS | Internal CA, service mesh | Medium | 2 |
| 7 | Hosts: keystores, configs, loaded libraries | Everything local | Medium | 2 |
| 8 | Internal network traffic (TLS, SSH, IKE/VPN) | What is actually negotiated | High | 3 |
| 9 | Third-party SaaS and vendors | Everything on their side | High | 3 |
| 10 | Data at rest: key wrapping, backups, archives | RSA-wrapped keys | Depends on lifetime | 2–3 |
| 11 | Email and documents (S/MIME, PGP, e-signatures) | Encryption and signatures | High (archives) | 3 |
| 12 | OT / IoT, payments (EMV, HSMs) | Baked-in crypto | High, slow to fix | Later (track only) |

## Phases

### Phase 1: Agentless discovery MVP (3 weeks): built

Goal: a customer connects a domain, an AWS account and a GitHub org, and gets a credible readiness report the same day.

- `cryptomap` CLI and server (single Go binary)
- Login with real user accounts (created from the CLI), sessions and API tokens; schema scoped by organization from the first migration
- External scanner: CT log + DNS subdomain discovery; TLS probe (versions, groups incl. PQ hybrids, certificate chain); SSH probe (KEX, host key algorithms)
- AWS connector: KMS, ACM, ELBv2, CloudFront, API Gateway, IAM server certificates
- Code scanner: Semgrep rules for Go/Java/Python/JS/TS crypto APIs; lockfile parsing for crypto library versions
- Core: normalized data model, algorithm classification, correlation by fingerprint, risk score, scan history
- Dashboard: readiness score, asset explorer with evidence, prioritized roadmap, quick wins
- Exports: CycloneDX 1.6 CBOM, JSON, CSV
- Domain ownership verification (DNS TXT) for active scans

Build order within Phase 1: login and app shell, then the domain scan end to end, then AWS and code. Each week ends with something a user can click through.

Spec: [PRD-phase1.md](PRD-phase1.md). Plan: [plan/](../plan/).

#### Phase 1 status

Every item above is implemented and covered by CI (lint, unit, integration against Docker fixtures, API contract, CBOM schema, Semgrep rule tests, `gosec`, `govulncheck`, a 500-host load test, and a build of the image and release artifacts). Measured performance is in [benchmarks.md](benchmarks.md).

Not yet done:

- **No release is published.** The release workflow has only run as a dry run; the first `v*` tag publishes the image and binaries.
- **Not run against real accounts.** The AWS connector is tested against fakes of the AWS API, and the GitHub clone and organization listing against a fake GitHub. The PRD's AWS (10 regions) and repository (1M lines) performance targets are not measured.
- **Not deployed with a real hostname.** The Compose stack is verified on `localhost`, where the proxy uses its own CA, not Let's Encrypt.

Known limitations:

| Area | Limitation |
|---|---|
| Accounts | One organization per server. Users are created from the CLI: no self sign-up, password reset by email, or SSO. |
| Sources | A source cannot be edited or deleted, so a wrong or expired AWS role or GitHub token cannot be replaced. |
| Secret key | Changing `CRYPTOMAP_SECRET_KEY` makes stored connector credentials unreadable; there is no key rotation. |
| AWS | The external ID is typed by the user, not generated. The read-only policy names the `aws` partition; GovCloud and China accounts must change it. An endpoint is linked to its load balancer only when DNS and AWS are observed in the same scan. |
| Code scan | Clones are bounded by time and history depth, not size. File dates in a shallow clone are the head commit's date. Rules rely on Semgrep to resolve imports, so a crypto API reached through a wildcard import is missed. |
| Dependencies | PQ support is judged from the library version. For Python `cryptography` it really depends on the OpenSSL it was built against, which a manifest does not say. |
| Pushed scans | The server trusts the observations a token pushes. A local checkout is named by its directory path, so two repositories at the same CI path become one source. A CLI clock behind the server's can get a push refused as stale. |
| `scan all` | Printed or exported only; it is not stored in the database. |
| Backups | The backup script keeps dumps on the server; copying them elsewhere is left to the operator. |
| Dashboard | Tested through HTTP and HTML assertions; there is no browser test suite. Contrast is checked by a test, keyboard use is not. |
| Scope | Left to later phases: identity providers, host agent, internal CAs, Azure and GCP, passive network capture, vendors, remediation PRs, graph view, and the public no-login scanner ([open question](decisions/README.md#open-questions)). |

### Phase 2: Self-hosted enterprise VM, multi-cloud & internal estate

Sequenced into two stages:

#### Phase 2A: Core scale, self-hosted VM & multi-cloud
- **Core scale & stability (Small):** Atomic transactional scan persistence, SQL pagination/filtering in `internal/service`, source edit/delete, and secret-key rotation.
- **Self-hosted enterprise VM & local directory scanning (Major):** `CRYPTOMAP_MODE=hosted|self-hosted`, `CRYPTOMAP_ALLOW_PRIVATE_PROBES` for internal VPC scanning, `local-dir` UI/API source type constrained by `CRYPTOMAP_LOCAL_SCAN_ROOTS` with read-only bind mounts, and one-command VM bootstrap.
- **GCP & Azure cloud connectors (Major):** Read-only GCP (Cloud KMS, Certificate Manager, HTTPS LB SSL policies via native VM Service Account / Workload Identity) and Azure (Key Vault, App Gateway, Front Door).

#### Phase 2B: Identity, internal PKI & hosts
- Okta and Microsoft Entra connectors: token signing algorithms, SAML signing certs, federation trusts; JWKS fetch for any OIDC issuer
- Host inventory (Go, single static binary): Java keystores, PEM/PKCS#12 files, `sshd_config`, nginx/Apache/HAProxy TLS config, OpenSSL/BoringSSL versions
- Internal CA connectors: AD CS, HashiCorp Vault PKI, EJBCA; existing cert managers (Venafi, Keyfactor) import
- Owner attestation workflow: ask each asset owner "how long must this data stay secret?" via email/Slack; feed into risk score
- Multi-tenant hosted service: self sign-up, email password reset, SSO login, RBAC, and blast-radius graph view

### Phase 3: Connected runner, drift alerts & automated remediation

- **Connected Runner (Medium):** Outbound-only HTTPS worker (`cryptomap runner`) so enterprises can trigger internal VM scans from the hosted site without opening inbound firewall ports
- **Drift detection & vendor posture (Small):** Alerts ("new RSA-1024 key in prod", "endpoint lost PQ support") and third-party vendor TLS/CBOM tracking
- **Automated fix PRs & passive network telemetry (Major):** Remediation PRs for configs and libraries (nginx, OpenSSH, LB policies, Terraform), Zeek/eBPF internal traffic sensor, CI gate, and compliance packs (NIST IR 8547, CNSA 2.0, EU PQC, MAS TRM)

## Positioning

Incumbents (IBM Quantum Safe, SandboxAQ AQtive Guard, Keyfactor, CyberArk/Venafi, DigiCert, Entrust) sell heavyweight discovery to large enterprises with long deployments. Cryptomap's wedge:

1. **Agentless, same-day results** for mid-market and regulated firms (and their suppliers) that are being asked about PQ readiness now.
2. **Free external scanner** as top of funnel: "SSL Labs for the quantum era." Not yet scheduled: it conflicts with the ownership-proof rule for active scans, see [decisions/README.md](decisions/README.md#open-questions).
3. **Remediation, not just inventory** (Phase 3): an agent that opens the fix.

## Non-goals (all phases)

- Implementing our own cryptography. We recommend vetted libraries and hybrid modes only.
- Collecting private keys or secrets. Metadata only.
- Breaking or bypassing anything. Probes are standard handshakes.
