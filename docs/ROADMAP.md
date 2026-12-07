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

### Phase 1: Agentless discovery MVP (3 weeks)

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

### Phase 2: Identity, internal PKI, hosts (≈ 6 weeks)

- Okta and Microsoft Entra connectors: token signing algorithms, SAML signing certs, federation trusts; JWKS fetch for any OIDC issuer
- Host agent (Go, single static binary): Java keystores, PEM/PKCS#12 files, `sshd_config`, nginx/Apache/HAProxy TLS config, OpenSSL/BoringSSL versions, crypto libraries loaded into processes
- Internal CA connectors: AD CS, HashiCorp Vault PKI, EJBCA; existing cert managers (Venafi, Keyfactor) import
- Azure (Key Vault, App Gateway, Front Door) and GCP (Cloud KMS, Certificate Manager, LB) connectors
- Owner attestation workflow: ask each asset owner "how long must this data stay secret?" via email/Slack; feed into risk score
- Hosted service for many organizations (the schema is organization-scoped since Phase 1), self sign-up, email password reset, SSO login, finer-grained RBAC
- Graph view: blast radius of a CA, key or library

### Phase 3: Full coverage and closing the loop (≈ 8 weeks)

- Passive network sensor: Zeek scripts or eBPF probe; reports negotiated TLS groups, SSH KEX, IKE proposals for internal traffic
- Vendor module: questionnaires, vendor endpoint probing, ingest vendor-supplied SBOM/CBOM
- Drift detection and alerts ("new RSA-1024 key in prod", "endpoint lost PQ support")
- Remediation agent: generates PRs for config fixes (nginx, OpenSSH, LB policies, Terraform), library upgrades; flags custom crypto for review
- CI gate (GitHub Action) that blocks new quantum-vulnerable crypto
- Compliance packs mapped to NIST IR 8547, CNSA 2.0, EU PQC roadmap, MAS TRM

## Positioning

Incumbents (IBM Quantum Safe, SandboxAQ AQtive Guard, Keyfactor, CyberArk/Venafi, DigiCert, Entrust) sell heavyweight discovery to large enterprises with long deployments. Cryptomap's wedge:

1. **Agentless, same-day results** for mid-market and regulated firms (and their suppliers) that are being asked about PQ readiness now.
2. **Free external scanner** as top of funnel: "SSL Labs for the quantum era." Not yet scheduled: it conflicts with the ownership-proof rule for active scans, see [decisions/README.md](decisions/README.md#open-questions).
3. **Remediation, not just inventory** (Phase 3): an agent that opens the fix.

## Non-goals (all phases)

- Implementing our own cryptography. We recommend vetted libraries and hybrid modes only.
- Collecting private keys or secrets. Metadata only.
- Breaking or bypassing anything. Probes are standard handshakes.
