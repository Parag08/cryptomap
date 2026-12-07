# Week 3: API, Dashboard, Exports, Ship

**Goal:** `cryptomap serve` gives a working product: log in, add sources, run scans, explore results, export a CBOM. Deployed to a staging server with a Docker image.

**End-of-week demo:** fresh machine → `docker compose up` → log in → add the fixture domain (verified), a fake AWS source and a sample GitHub repo → scan → readiness score, findings, roadmap, asset detail with evidence → download CBOM that validates against the CycloneDX 1.6 schema.

---

## W3-01 HTTP server foundation

- `cryptomap serve`: chi router, `log/slog` request logging, request IDs, panic recovery, timeouts, gzip, graceful shutdown.
- Security middleware: secure headers, strict CSP (no inline scripts; htmx vendored under `/static`), CSRF tokens on forms.
- `/healthz` (liveness), `/readyz` (DB reachable, migrations current), `/metrics` (Prometheus; scan durations, observations per collector, errors).
- River workers start in the same process (flag to disable for API-only replicas).

**Done when:** handler tests with `httptest`; security headers asserted in tests.

## W3-02 Auth

- Admin login: email + argon2id hash from config; session cookie (secure, HTTP-only, SameSite=Lax, TTL from config); logout; login rate limiting.
- API tokens: create/list/revoke in UI; stored as SHA-256; `Authorization: Bearer`.
- `cryptomap admin hash-password` helper command to produce the hash for `.env`.

**Done when:** tests for login success/failure/rate limit, token auth, CSRF rejection.

## W3-03 JSON API + OpenAPI

- Endpoints from ARCHITECTURE §8, with filtering (`source`, `status`, `purpose`, `severity`, `wave`, `exposure`, `owner`, `q`), sorting, cursor pagination.
- `api/openapi.yaml` written first; a test validates real responses against the spec (`kin-openapi`).
- Sources: create domain / AWS / GitHub; domain verification endpoint checks TXT `cryptomap-verify=<token>`; active scans refused until verified.

**Done when:** contract tests pass for every endpoint; unverified-domain active scan returns 403 with a clear message.

## W3-04 Dashboard (templ + htmx)

Implement pages from [DESIGN.md](../docs/DESIGN.md) using its tokens:

1. Overview (readiness gauge, status breakdown, by-source tiles, top 10, quick wins)
2. Findings (filters via htmx partials, sorted by risk)
3. Assets list + asset detail (crypto uses, evidence blocks, findings, recommendation cards)
4. Roadmap (Now / Next / Blocked)
5. Sources (add flows incl. TXT verification instructions, scan now, history)
6. Exports
7. Settings: API tokens

UI calls the same service layer as the API (no duplicated queries). Dark mode via `prefers-color-scheme`.

**Done when:** every page renders with fixture data; Playwright-free smoke tests via `httptest` + HTML assertions (`goquery`) for key elements; keyboard navigation works; contrast checked against WCAG AA and DESIGN.md updated with any changes.

## W3-05 Exports

- CycloneDX 1.6 CBOM via `cyclonedx-go`: components of type `cryptographic-asset` with `cryptoProperties` (assetType algorithm/certificate/protocol/related-crypto-material; algorithm primitive, parameterSetIdentifier, curve, nistQuantumSecurityLevel; certificate subject/issuer/validity/signatureAlgorithmRef; protocol type tls/ssh with cipher suites), plus `dependencies` linking endpoints → certs → algorithms. Evidence: occurrence locations for code findings.
- Findings JSON (same schema as CLI) and CSV.
- Also available from CLI `--format cbom|csv`.

**Done when:** exported CBOM validates against the official CycloneDX 1.6 JSON schema in a test (schema file vendored in `test/schemas/`); CSV opens cleanly with header row.

## W3-06 Readiness score + trend

- Implement RISK_MODEL §5 in `core/risk`; store per scan run (overall, per source, per surface).
- Sparkline of last 10 runs on Overview.

**Done when:** unit tests for score edge cases (no assets → show empty state, not 100).

## W3-07 Packaging and deployment

- Multi-stage `deploy/docker/Dockerfile`: build static binary; runtime image includes Semgrep (pinned version) and ca-certificates; runs as non-root.
- Root `docker-compose.yml`: `cryptomap` + `postgres:16` with healthchecks; `.env` driven.
- `docs/deploy.md`: single VPS deploy (Docker Compose + Caddy for TLS — Caddy config enabling X25519MLKEM768 so our own dashboard is PQ-ready), backups (`pg_dump` cron), upgrades (`migrate up` on start).
- GitHub Actions `release.yml`: on tag, build multi-arch image to GHCR and attach binaries (goreleaser).

**Done when:** `docker compose up` from a clean clone with a filled `.env` reaches the login page; release workflow dry-run passes.

## W3-08 Hardening and docs pass

- Load test: 500-host external scan within PRD target; record results in `docs/benchmarks.md`.
- `gosec` and `govulncheck` clean in CI.
- README "Getting started" verified step by step on a clean machine; screenshots of Overview and Asset detail added to README.
- Update ROADMAP.md Phase 1 status; list known limitations.

**Done when:** all exit criteria below are checked.

---

### Week 3 / Phase 1 exit checklist

- [ ] All PRD Phase 1 functional requirements implemented or explicitly deferred in ROADMAP.md
- [ ] PRD success criteria met (fixture accuracy 100%, public-site check, < 15 min setup, CBOM validates)
- [ ] CI green: lint, unit, integration, contract, schema, gosec, govulncheck
- [ ] Docker image published on tag
- [ ] Docs current: README, ARCHITECTURE, DESIGN, cli.md, deploy.md, output-schema.md
