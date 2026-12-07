# Cryptomap

**Find every piece of cryptography in your organization, see which of it a quantum computer will break, and know what to fix first.**

Cryptomap is a cryptographic discovery and post-quantum (PQ) readiness platform. It builds a live inventory of where an organization uses cryptography (a CBOM, cryptography bill of materials), classifies every use as quantum-vulnerable, weakened, safe or hybrid, and ranks what to migrate first.

> Status: **Phase 1 in development.** See [docs/ROADMAP.md](docs/ROADMAP.md) and the week-by-week plan in [plan/](plan/).

---

## Why this exists

A large enough quantum computer breaks the asymmetric cryptography almost everything depends on:

| Broken (Shor's algorithm) | Weakened (Grover's algorithm) | Safe |
|---|---|---|
| RSA, ECDH/ECDHE, ECDSA, Ed25519/X25519, DH, DSA | AES-128, SHA-224 (security roughly halved) | AES-256, SHA-384/512, ML-KEM, ML-DSA, SLH-DSA, hybrids like X25519MLKEM768 |

Two clocks are running:

1. **Harvest now, decrypt later.** Traffic recorded today can be decrypted once a quantum computer exists. Any data that must stay secret for 10+ years is exposed **now** if its key exchange is classical.
2. **Forged signatures.** Signatures are only forgeable once the machine exists, but long-lived trust roots (CAs, firmware signing keys, device identities) take years to rotate.

Regulators are setting dates: NIST IR 8547 deprecates RSA/ECC by 2030 and disallows them by 2035. NSA CNSA 2.0, the EU PQC roadmap, UK NCSC and MAS (Singapore) all point the same way. **Every one of them starts with the same ask: produce a cryptographic inventory.** Most organizations cannot, because crypto is scattered across code, config, cloud services, appliances and vendors, and no single team owns it.

## What Cryptomap does

```
 COLLECTORS                         CORE                              OUTPUTS
 ─────────────────                  ─────────────────────             ──────────────────────
 External scan (TLS, SSH, CT logs)  Normalize → Classify →            Readiness dashboard
 Cloud connectors (AWS first)  ───▶ Correlate → Asset graph ───▶      Asset explorer + evidence
 Code & dependency scanner          Risk engine (Mosca score)         Prioritized roadmap
 (later: IdP, hosts, network,                                         CycloneDX CBOM export
  internal CA, vendors)                                               JSON / CSV / API
```

- **Discover:** agentless collectors find cryptography in internet-facing endpoints, cloud services and source code.
- **Classify:** every finding becomes a normalized `CryptoUse` (algorithm, purpose, quantum status, evidence, confidence).
- **Correlate:** the same certificate seen by the network scan, AWS ACM and a repository is one asset, not three.
- **Prioritize:** a risk score combines how long the data must stay secret, how exposed it is and how hard it is to migrate.
- **Report:** a dashboard, a ranked roadmap and a standards-based CBOM export (CycloneDX 1.6).

Only metadata is collected. **Cryptomap never reads, stores or transmits private keys.**

## Phase 1 scope (3 weeks)

Phase 1 ships an agentless product that gives a same-day result:

| Component | What it does |
|---|---|
| `cryptomap` CLI | Scan a domain, an AWS account or a Git repo from the terminal; JSON and CBOM output |
| External scanner | Subdomain discovery from certificate transparency + DNS; TLS and SSH probing including PQ hybrid key exchange detection |
| AWS connector | KMS, ACM, ELBv2, CloudFront, API Gateway, IAM server certificates (read-only) |
| Code scanner | Crypto API usage in Go, Java, Python, JS/TS; crypto library versions from lockfiles |
| Core | Postgres store, classification, correlation, risk scoring, scan history |
| Server + dashboard | Go HTTP API + server-rendered dashboard (login, readiness score, asset explorer, roadmap, exports) |

Build order: login and the app shell first, then the domain scan end to end (scan, store, dashboard, export), then the AWS connector and the code scanner. Full detail: [docs/PRD-phase1.md](docs/PRD-phase1.md).

## Roadmap

| Phase | Theme | Highlights |
|---|---|---|
| **1** | Agentless discovery MVP | External scan, AWS, GitHub code scan, risk score, dashboard, CBOM |
| **2** | Identity and internal PKI | Okta/Entra connectors, host agent (keystores, SSH, configs), AD CS / Vault / EJBCA, owner attestation workflow, Azure + GCP |
| **3** | Full coverage + close the loop | Passive network sensor (Zeek/eBPF), vendor module, drift alerts, remediation agent that opens PRs, compliance report packs |

Details: [docs/ROADMAP.md](docs/ROADMAP.md).

## Documentation

| Doc | Contents |
|---|---|
| [docs/ROADMAP.md](docs/ROADMAP.md) | Vision, phases, market positioning |
| [docs/PRD-phase1.md](docs/PRD-phase1.md) | Phase 1 requirements, user stories, acceptance criteria |
| [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, repo layout, data model, collector specs, API |
| [docs/CLASSIFICATION.md](docs/CLASSIFICATION.md) | Algorithm taxonomy and quantum status rules |
| [docs/RISK_MODEL.md](docs/RISK_MODEL.md) | Risk scoring formula, quick-win hygiene rules, readiness score |
| [docs/cli.md](docs/cli.md) | Command line: scan commands, flags, exit codes, examples |
| [docs/DESIGN.md](docs/DESIGN.md) | Dashboard design system |
| [docs/decisions/](docs/decisions/README.md) | Design decisions and open questions |
| [docs/GLOSSARY.md](docs/GLOSSARY.md) | Terms used across the docs |
| [plan/week-1.md](plan/week-1.md) · [week-2](plan/week-2.md) · [week-3](plan/week-3.md) | Task-level build plan with acceptance criteria |
| [AGENTS.md](AGENTS.md) | Instructions for coding agents (conventions, definition of done) |

## Tech stack

- **Go** (≥ 1.26) for everything: collectors, core, API server, CLI. Go's standard `crypto/tls` supports the hybrid PQ key exchanges natively, which the scanner relies on.
- **PostgreSQL 16+** for storage; job queue on Postgres ([river](https://github.com/riverqueue/river)).
- **Dashboard:** server-rendered Go ([templ](https://templ.guide)) + [htmx](https://htmx.org), plain CSS. One binary, no Node backend.
- **Semgrep** (invoked as an external binary) for code-pattern rules.
- **Docker Compose** for local dev and integration-test fixtures.

## Getting started

```bash
make build
./bin/cryptomap scan domain example.com --i-own-this            # no configuration needed; finds subdomains, prints a summary and findings
./bin/cryptomap scan domain example.com --i-own-this --hosts hosts.txt --format json --out report.json
./bin/cryptomap scan domain example.com --i-own-this --format cbom --out cbom.cdx.json   # CycloneDX 1.6 CBOM; --format csv for the findings
./bin/cryptomap scan domain example.com --i-own-this --fail-on high   # exit code 2 for CI when a high or critical finding exists

cp .env.example .env          # set the three required values; everything else has a default
export CRYPTOMAP_ENV=development   # makes the binary read .env
docker compose up -d --wait postgres   # needs .env (cp .env.example .env)
make migrate
./bin/cryptomap admin create-user --email you@example.com
./bin/cryptomap serve          # log in on CRYPTOMAP_HTTP_ADDR
```

With `CRYPTOMAP_DATABASE_URL` set (or `--db`), `scan domain` also stores the scan in the database as a scan run, after `cryptomap migrate up`; `--db=false` only prints. `cryptomap serve` runs queued scans in the background (`--workers=false` for a web-only replica).

`scan domain` finds subdomains in certificate transparency logs and probes their TLS, SSH and mail (STARTTLS) endpoints, or probes the hosts you list with `--hosts`. The JSON report is described in [docs/output-schema.md](docs/output-schema.md); `cryptomap scan domain --help` covers flags and exit codes.

## Responsible use

Only scan domains, accounts and repositories you own or are authorized to assess. The hosted service requires DNS TXT ownership verification before active scanning of a domain. Probes are rate-limited and identify themselves with a configurable User-Agent.
