# Week 1: Foundations, Login, TLS Scan Core

**Goal:** two thin slices that prove the whole stack. (1) `cryptomap serve` starts against Postgres and a user created from the CLI can log in to an empty app shell. (2) `cryptomap scan domain --hosts hosts.txt --i-own-this` probes TLS (including PQ hybrid support), classifies everything and prints a report from the in-memory store.

**End-of-week demo:** create a user, log in, get rate-limited on bad passwords, log out. Then run the CLI against the local Docker fixtures and 3 public sites; show JSON output with correct `hybrid` / `vulnerable` statuses and findings.

Read first: [ARCHITECTURE.md](../docs/ARCHITECTURE.md), [CLASSIFICATION.md](../docs/CLASSIFICATION.md), [RISK_MODEL.md](../docs/RISK_MODEL.md), [GLOSSARY.md](../docs/GLOSSARY.md), [AGENTS.md](../AGENTS.md) (including **How to test**).

Order: W1-01 → W1-05 deliver login; W1-06 → W1-11 deliver the scan core. The two tracks only share W1-01 and W1-02.

---

## W1-01 Project skeleton

- `go mod init github.com/Parag08/cryptomap`, Go ≥ 1.26 in `go.mod`.
- Layout per ARCHITECTURE §2 (create packages with doc.go where empty).
- `Makefile`: `build`, `test`, `test-integration`, `lint`, `fmt`, `generate`, `migrate`, `fixtures-up`, `fixtures-down`.
- `.golangci.yml` (govet, staticcheck, errcheck, gosec, revive, gofumpt).
- GitHub Actions `ci.yml`: lint + unit tests on push/PR; integration tests job using Docker.
- `cmd/cryptomap` with cobra root, `version` command (version injected via ldflags).

**Done when:** `make build lint test` passes locally and in CI; `./bin/cryptomap version` prints version and commit.

## W1-02 Config package

- `internal/config`: one `Config` struct. Values come from the environment, falling back to `internal/config/defaults.env` (embedded with `go:embed`); `godotenv` loads `.env` only when `CRYPTOMAP_ENV=development`. See ARCHITECTURE §9.
- **No defaults in Go code.** A field is either defaulted in `defaults.env`, explicitly optional, or required. Validation collects *all* errors and prints them together, then exits non-zero.
- Commands load only the sub-config they need via per-command config sections: `scan domain` needs no configuration; `serve` requires the database URL, secret key and listen address.
- `.env.example` documents every variable (required ones set, defaults commented out).

**Done when:** tests written first cover missing required vars (all reported at once), invalid durations/ints/lists, environment overriding a default, and section-scoped loading; a test asserts every key in `defaults.env` maps to a `Config` field and every variable is listed in `.env.example`.

## W1-03 Database foundation

- Goose migrations in `migrations/`, embedded with `embed.FS`; `cryptomap migrate up|down|status`.
- First migration: `orgs`, `users`, `sessions` per ARCHITECTURE §5.2. Bootstrap creates the single Phase 1 organization.
- `sqlc` queries in `internal/store/postgres/queries/`; generated code committed; `make generate` regenerates.
- Tests use `testcontainers-go` for Postgres.
- Root `docker-compose.yml` with `postgres:16` and a healthcheck, for local development.

**Done when:** migration up/down round-trip test passes; `make migrate` works against the compose database.

## W1-04 HTTP server foundation

- `cryptomap serve`: chi router, `log/slog` request logging, request IDs, panic recovery, timeouts, gzip, graceful shutdown.
- Security middleware: secure headers, strict CSP (no inline scripts; htmx vendored under `/static`), CSRF tokens on forms.
- `/healthz` (liveness), `/readyz` (DB reachable, migrations current), `/metrics` (Prometheus; request metrics now, scan metrics added with the job queue).

**Done when:** handler tests with `httptest`; security headers asserted in tests.

## W1-05 Login flow and app shell

- `internal/auth`: users, argon2id password hashing, server-side sessions (random token in a secure, HTTP-only, SameSite=Lax cookie; only its SHA-256 stored; TTL from config), logout.
- Login page (email + password), generic error message for any failure, rate limiting per email and per IP (`CRYPTOMAP_LOGIN_RATE_PER_MINUTE`), CSRF token on the form.
- `cryptomap admin create-user --email ... [--role admin|member]` and `cryptomap admin reset-password` (password read from a prompt or stdin, never from a flag).
- Auth middleware: every route except `/login`, `/healthz`, `/readyz` and `/static` requires a session; the session carries the user's `org_id` into the request context.
- App shell after login: sidebar and top bar from [DESIGN.md](../docs/DESIGN.md) with empty states on every page ("Add a domain to start"). Use the design tokens as CSS variables only, so the theme can change without touching templates (the theme is still to be finalised, see [decisions](../docs/decisions/README.md#open-questions)).

**Done when:** tests cover login success, wrong password, unknown email (same response and timing class as wrong password), disabled user, rate limit, expired session, logout, CSRF rejection, and an unauthenticated request to every registered route; no password or session token appears in logs (log-capture test).

## W1-06 Domain model + memory store

- `internal/model`: types from ARCHITECTURE §5.1 and versioned payload structs from §5.3 in `internal/model/payload` (external ones this week).
- `internal/store`: `Store` interface (UpsertAsset, UpsertCryptoUse, AddObservation, SetEvidence, LinkAssets, UpsertFinding, RecordAssetSource, queries used by reports); every method takes the organization.
- `internal/store/memory`: thread-safe implementation.

**Done when:** store interface has a shared conformance test suite (`store/storetest`) that the memory store passes (Postgres will reuse it in Week 2). The suite includes: re-running the same writes creates no duplicates and keeps `first_seen`; certificates and keys are separate assets (ARCHITECTURE §5.1); one organization cannot read another's rows.

## W1-07 Algorithm registry + classifier

- `data/algorithms.yaml` with every entry in CLASSIFICATION.md "Initial registry contents".
- `internal/core/classify`: load YAML, build case-insensitive alias index, `Resolve(raw string, hints) (Algorithm, bool)`, support parameterized entries (`rsa` + bits, `ecdsa` + curve).
- Startup validation: duplicate aliases or ids are an error.

**Done when:** table-driven tests, written first from the CLASSIFICATION.md tables, resolve every alias listed in CLASSIFICATION.md (including TLS codepoints as hex and decimal) to the right id/status; unknown strings return `unknown` and are logged once.

## W1-08 Test fixtures

`test/fixtures/docker-compose.yml` with:

| Service | Purpose |
|---|---|
| `nginx-pq` | nginx on OpenSSL ≥ 3.5, `ssl_ecdh_curve X25519MLKEM768:X25519`, ECDSA cert |
| `nginx-classic` | nginx with `ssl_ecdh_curve X25519:prime256v1`, RSA-2048 cert |
| `nginx-legacy` | TLS 1.0 enabled, RSA-1024 self-signed, SHA-1 sig, cert expiring in 5 days |
| `openssh-new` | OpenSSH ≥ 9.9 |
| `openssh-old` | Older OpenSSH offering `diffie-hellman-group1-sha1`, `ssh-dss` if possible |
| `postfix` | STARTTLS on 25/587 |

Certificates generated at build time by a script in `test/fixtures/certs/` (never commit private keys used beyond tests; generate on `make fixtures-up`).

**Done when:** `make fixtures-up` starts everything; README in `test/fixtures/` lists each fixture's expected classification.

Only the three nginx fixtures are needed this week; the OpenSSH and Postfix fixtures may land with W2-02.

## W1-09 TLS probe

Implement ARCHITECTURE §6.1:

- Default handshake capturing version, cipher, negotiated `CurveID`, ALPN, full chain (even if invalid; record validation error).
- Per-group probes for `CRYPTOMAP_TLS_PROBE_GROUPS` (names resolved via the registry to `tls.CurveID`).
- Version probes TLS 1.0–1.3.
- Registers itself in `collector/registry.go` as `external.tls`.
- Emits `TLSHandshake` and one `Certificate` observation per chain element (with certificate SHA-256 and SPKI SHA-256).
- Concurrency and per-host rate limiting from config; context cancellation honoured.

**Done when:**
- Integration test against fixtures (W1-08), written before the probe: PQ nginx reports `X25519MLKEM768` supported; classical nginx does not; TLS 1.0 fixture detected.
- Manual check against at least 3 public hosts known to support X25519MLKEM768 and 3 that do not; record results in `test/golden/public-sites.md` with the date.
- First verify in Go release notes which hybrid `CurveID` constants exist in the Go version used; document in code comments.

## W1-10 Normalize, correlate, findings, risk (TLS subset)

- `core/normalize`: `TLSHandshake`, `Certificate` → assets + crypto uses (contexts per CLASSIFICATION), one file per observation kind.
- `core/correlate`: Certificate assets keyed by certificate SHA-256, Key assets by SPKI SHA-256, linked `uses-key`; endpoint `presents` certificate; issuer links.
- `core/findings`: load `data/rules.yaml`; rule engine with named predicates; rules `pq.kex.*`, `pq.cert.classical`, all `hygiene.tls.*`, `hygiene.cert.*`; waves and quick wins.
- `core/risk`: load `data/risk.yaml`; formula with `saturation_ratio`, secrecy-lifetime resolution order, severity bands; store `risk_factors` on each finding.
- `core/readiness`: `readiness` and `readiness_achievable` (RISK_MODEL §5).

**Done when:** every RISK_MODEL §6 test case that concerns TLS and certificates exists as a test before the implementation and passes; golden test: fixture scan → `test/golden/fixtures-external.json` (stable ordering, timestamps normalized).

## W1-11 CLI `scan domain` + output

- `cryptomap scan domain <root> [--hosts f] [--ports] [--i-own-this] [--out f] [--format json|table]`.
- Refuses active probing without `--i-own-this`. This week targets come from `--hosts`; subdomain discovery arrives in W2-01.
- `table` format: summary (both readiness scores, counts by status) + findings sorted by risk.
- `json` format: `{scan, assets, crypto_uses, findings, errors}` schema documented in `docs/output-schema.md`.
- `--fail-on <rule|severity>` exit code behaviour.

**Done when:** end-of-week demo works; output schema documented; `--help` text complete.

---

### Week 1 exit checklist

- [ ] CI green (lint, unit, integration)
- [ ] Login demo works end to end; every route is behind auth
- [ ] Fixture golden test passes
- [ ] Public-site validation recorded
- [ ] `defaults.env` and `.env.example` complete for all Week 1 variables
- [ ] Docs updated, and a record added under `docs/decisions/`, if any design decision changed
