# Week 1: Foundations + External Scanner

**Goal:** `cryptomap scan domain example.com --i-own-this` discovers subdomains, probes TLS and SSH (including PQ hybrid support), classifies everything and prints a report. No database yet: the CLI uses the in-memory store.

**End-of-week demo:** run the CLI against the local Docker fixtures and 3 public sites; show JSON output with correct `hybrid` / `vulnerable` statuses and findings.

Read first: [ARCHITECTURE.md](../docs/ARCHITECTURE.md), [CLASSIFICATION.md](../docs/CLASSIFICATION.md), [RISK_MODEL.md](../docs/RISK_MODEL.md), [AGENTS.md](../AGENTS.md).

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

- `internal/config`: one `Config` struct, loads from environment (use `godotenv` to load `.env` only when `CRYPTOMAP_ENV=development`).
- **No defaults in code.** Every field is required unless it is explicitly marked optional in a struct tag; validation collects *all* errors and prints them together, then exits non-zero.
- Commands load only the sub-config they need (e.g. `scan domain` does not need `DATABASE_URL`) via per-command config sections.
- `.env.example` documents every variable (comment + example value).

**Done when:** unit tests cover missing vars (all reported at once), invalid durations/ints/lists, and section-scoped loading.

## W1-03 Domain model + memory store

- `internal/model`: types from ARCHITECTURE §5.1 and payload structs from §5.3 (external ones this week).
- `internal/store`: `Store` interface (UpsertAsset, AddCryptoUse, AddObservation, LinkAssets, UpsertFinding, queries used by reports).
- `internal/store/memory`: thread-safe implementation.

**Done when:** store interface has a shared conformance test suite (`store/storetest`) that the memory store passes (Postgres will reuse it in Week 2).

## W1-04 Algorithm registry + classifier

- `data/algorithms.yaml` with every entry in CLASSIFICATION.md "Initial registry contents".
- `internal/core/classify`: load YAML, build case-insensitive alias index, `Resolve(raw string, hints) (Algorithm, bool)`, support parameterized entries (`rsa` + bits, `ecdsa` + curve).
- Startup validation: duplicate aliases or ids are an error.

**Done when:** table-driven tests resolve every alias listed in CLASSIFICATION.md (including TLS codepoints as hex and decimal) to the right id/status; unknown strings return `unknown` and are logged once.

## W1-05 Subdomain discovery

- `collector/external/ctlog`: `Source` interface; crt.sh implementation with configurable URL, timeout, retries with exponential backoff, response size limit.
- `collector/external/dns`: resolve A/AAAA/CNAME using `miekg/dns` and configured resolvers; record CNAME chain.
- Deduplicate, strip `*.`, drop names outside the root domain; accept `--hosts file` to add/replace.

**Done when:** unit tests with recorded crt.sh JSON fixtures (in `test/golden/ctlog/`) and a fake DNS server (`miekg/dns` test server).

## W1-06 TLS probe

Implement ARCHITECTURE §6.1:

- Default handshake capturing version, cipher, negotiated `CurveID`, ALPN, full chain (even if invalid; record validation error).
- Per-group probes for `CRYPTOMAP_TLS_PROBE_GROUPS` (names resolved via the registry to `tls.CurveID`).
- Version probes TLS 1.0–1.3.
- Emits `TLSHandshake` and one `Certificate` observation per chain element (with SPKI SHA-256).
- Concurrency and per-host rate limiting from config; context cancellation honoured.

**Done when:**
- Integration test against fixtures (W1-08): PQ nginx reports `X25519MLKEM768` supported; classical nginx does not; TLS 1.0 fixture detected.
- Manual check against at least 3 public hosts known to support X25519MLKEM768 and 3 that do not; record results in `test/golden/public-sites.md` with the date.
- First verify in Go release notes which hybrid `CurveID` constants exist in the Go version used; document in code comments.

## W1-07 SSH and SMTP probes

- `sshprobe`: raw banner exchange + parse `SSH_MSG_KEXINIT` (RFC 4253 §6, §7.1). No KEX. Fuzz test the packet parser (`go test -fuzz`).
- `smtpprobe`: for MX hosts, connect to 25 and 587, `EHLO`, `STARTTLS` if offered, then reuse the TLS probe on the upgraded conn.

**Done when:** integration tests against OpenSSH fixture (expects `mlkem768x25519-sha256` in kex list for OpenSSH ≥ 9.9 image) and Postfix fixture; fuzz test runs 30 s in CI without crash.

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

## W1-09 Normalize, correlate, risk (external subset)

- `core/normalize`: `TLSHandshake`, `Certificate`, `SSHKexInit`, `SMTPStartTLS` → assets + crypto uses (contexts per CLASSIFICATION).
- `core/correlate`: certificates keyed by SPKI SHA-256; endpoint `presents` certificate; issuer links.
- `core/risk`: load `data/risk.yaml`; implement formula, severity bands, waves; rules `pq.kex.*`, `pq.ssh.classical-kex`, `pq.cert.classical`, all `hygiene.tls.*`, `hygiene.cert.*`, `hygiene.ssh.*`.

**Done when:** every test case in RISK_MODEL §6 that concerns external data passes; golden test: fixture scan → `test/golden/fixtures-external.json` (stable ordering, timestamps normalized).

## W1-10 CLI `scan domain` + output

- `cryptomap scan domain <root> [--hosts f] [--ports] [--i-own-this] [--out f] [--format json|table]`.
- Refuses active probing without `--i-own-this`; discovery-only mode works without it.
- `table` format: summary (readiness score, counts by status) + findings sorted by risk.
- `json` format: `{scan, assets, crypto_uses, findings, errors}` schema documented in `docs/output-schema.md`.
- `--fail-on <rule|severity>` exit code behaviour.

**Done when:** end-of-week demo works; output schema documented; `--help` text complete.

---

### Week 1 exit checklist

- [ ] CI green (lint, unit, integration, fuzz smoke)
- [ ] Fixture golden test passes
- [ ] Public-site validation recorded
- [ ] `.env.example` complete for all Week 1 variables
- [ ] Docs updated if any design decision changed
