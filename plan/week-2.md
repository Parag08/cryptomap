# Week 2: Domain Scan End to End

**Goal:** the external scanner is a complete product slice. A logged-in user adds a domain, verifies it, scans it, and explores stored results in the dashboard; scans can be repeated without duplicating anything; a CBOM can be exported.

**End-of-week demo:** `docker compose up` → log in → add the fixture domain → verify → scan → Overview with both readiness scores, findings, roadmap, asset detail with evidence → scan again and show `first_seen` unchanged and the trend updated → download a CBOM that validates against the CycloneDX 1.6 schema.

---

## W2-01 Subdomain discovery

- `collector/external/ctlog`: `Source` interface; crt.sh implementation with configurable URL, timeout, retries with exponential backoff, response size limit.
- `collector/external/dns`: resolve A/AAAA/CNAME using `miekg/dns` and configured resolvers; record CNAME chain.
- Deduplicate, strip `*.`, drop names outside the root domain; accept `--hosts file` to add/replace.

**Done when:** unit tests with recorded crt.sh JSON fixtures (in `test/golden/ctlog/`) and a fake DNS server (`miekg/dns` test server).

## W2-02 SSH and SMTP probes

- `sshprobe`: raw banner exchange + parse `SSH_MSG_KEXINIT` (RFC 4253 §6, §7.1). No KEX. Fuzz test the packet parser (`go test -fuzz`).
- `smtpprobe`: for MX hosts, connect to 25 and 587, `EHLO`, `STARTTLS` if offered, then reuse the TLS probe on the upgraded conn.

**Done when:** integration tests against OpenSSH fixture (expects `mlkem768x25519-sha256` in kex list for OpenSSH ≥ 9.9 image) and Postfix fixture; fuzz test runs 30 s in CI without crash.

Also add normalizers for `SSHKexInit` and `SMTPStartTLS` and the rules `pq.ssh.classical-kex` and `hygiene.ssh.*`; extend the golden fixture output.

## W2-03 Postgres store for scan data

- Migrations for the remaining tables in ARCHITECTURE §5.2: sources, scan runs, observations (partitioned by month), owners, assets, asset sources, asset links, crypto uses, evidence, findings, finding links and events, readiness snapshots.
- `internal/store/postgres` passes the shared `storetest` conformance suite.
- Upserts on the unique keys; `first_seen` kept, `last_seen` and `last_scan_run_id` updated.
- Resolution rule: a finding is resolved only by a `succeeded` run of a source that previously reported its asset; every status change writes a `finding_events` row.
- Evidence keeps the latest excerpt per crypto use and source; the retention job drops old observation partitions.

**Done when:** conformance suite green on both stores, including the RISK_MODEL §6 idempotency and resolution cases; migration up/down round-trip test; a test prunes observations and asserts evidence is still readable.

## W2-04 Scan runs and job queue

- `scan_runs` lifecycle: queued → running → succeeded / failed / partial (some errors).
- `river` workers: `scan.domain` this week (`scan.aws`, `scan.repo` in Week 3), resolving collectors through the registry; concurrency from config. Workers start inside `cryptomap serve` (flag to disable for API-only replicas).
- Each run records `registry_version` and `rules_version`, and updates `asset_sources`.
- Collector errors stored per scan run (`counts.errors`, first N error messages).
- CLI `--db` flag (or `CRYPTOMAP_DATABASE_URL` present) persists results instead of memory store.

**Done when:** integration test enqueues a domain scan against fixtures and asserts stored assets/findings; a killed worker leaves the run retryable.

## W2-05 JSON API + OpenAPI (domain slice)

- Endpoints from ARCHITECTURE §8, with filtering (`source`, `status`, `purpose`, `severity`, `wave`, `exposure`, `owner`, `q`), sorting, cursor pagination.
- `api/openapi.yaml` written first; a test validates real responses against the spec (`kin-openapi`).
- `internal/service` holds the use cases; handlers call it and never the store.
- Assets: set owner and secrecy lifetime. Findings: accept with a note and expiry.
- Sources: create domain (AWS and GitHub in Week 3); domain verification endpoint checks TXT `cryptomap-verify=<token>`; active scans refused until verified.

**Done when:** contract tests pass for every endpoint; unverified-domain active scan returns 403 with a clear message; a request for another organization's resource returns 404.

## W2-06 Dashboard pages (domain slice)

Fill the app shell from W1-05 with the pages from [DESIGN.md](../docs/DESIGN.md), using its tokens:

1. Sources (add domain with TXT verification instructions, scan now, history)
2. Findings (filters via htmx partials, sorted by risk; accept with note and expiry; history from `finding_events`)
3. Assets list + asset detail (crypto uses, evidence blocks, findings, recommendation cards, the score factors behind each finding, edit owner and secrecy lifetime)
4. Roadmap (Now / Next / Blocked)

UI calls `internal/service`, the same layer as the API (no duplicated queries). Dark mode via `prefers-color-scheme`.

**Done when:** every page renders with fixture data; smoke tests via `httptest` + HTML assertions (`goquery`) for key elements; keyboard navigation works.

## W2-07 Readiness scores, trend and Overview

- Write `readiness_snapshots` (org, per source, per surface) after each completed run, with both `readiness` and `readiness_achievable`.
- Overview page: achievable score first with the total beside it and the count of blocked items, status breakdown, by-source tiles, top 10 priorities, quick wins, sparkline of the last 10 runs.

**Done when:** tests written first for score edge cases (no assets → empty state, not 100; only Blocked findings → achievable 100).

## W2-08 Exports

- CycloneDX 1.6 CBOM via `cyclonedx-go`: components of type `cryptographic-asset` with `cryptoProperties` (assetType algorithm/certificate/protocol/related-crypto-material; algorithm primitive, parameterSetIdentifier, curve, nistQuantumSecurityLevel; certificate subject/issuer/validity/signatureAlgorithmRef; protocol type tls/ssh with cipher suites), plus `dependencies` linking endpoints → certs → algorithms. Evidence: occurrence locations for code findings.
- Findings JSON (same schema as CLI) and CSV.
- Also available from CLI `--format cbom|csv`.

**Done when:** exported CBOM validates against the official CycloneDX 1.6 JSON schema in a test (schema file vendored in `test/schemas/`); CSV opens cleanly with header row.

## W2-09 Docker image

- Multi-stage `deploy/docker/Dockerfile`: build static binary; runtime image with ca-certificates (Semgrep is added in Week 3); runs as non-root.
- Root `docker-compose.yml`: `cryptomap` + `postgres:16` with healthchecks; `.env` driven.
- The `cryptomap` service must have both `build:` (context `.`, file `deploy/docker/Dockerfile`) and `image: ${CRYPTOMAP_IMAGE}`, plus `env_file: .env`; add `CRYPTOMAP_IMAGE=cryptomap:dev` to `.env.example`. Merging this task to `main` switches on continuous deploy to the VM (`.github/workflows/deploy.yml`, `docs/deploy.md`), which sets `CRYPTOMAP_IMAGE` to the GHCR image and runs `docker compose up -d --no-build`. Must fit in 1 GB RAM (tune Postgres).

**Done when:** `docker compose up` from a clean clone with the three required variables set reaches the login page.

---

### Week 2 exit checklist

- [ ] Postgres + memory stores pass conformance, including idempotency and resolution
- [ ] Domain scan works from the dashboard, the API and the CLI with the same results
- [x] CBOM validates against the CycloneDX 1.6 schema
- [ ] Contract tests green for every endpoint
- [ ] `.env.example` updated; docs and `docs/decisions/` updated for any changed decision
