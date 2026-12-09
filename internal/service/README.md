# `internal/service`

Application use cases shared by the HTTP JSON API, the HTML dashboard, the CLI, and background workers (`internal/jobs`).

## Use Cases

| File(s) | Type(s) | Responsibility |
|---|---|---|
| `auth.go`, `tokens.go` | `Auth` | Login (constant-time decoy Argon2id hash on unknown email, per-email/IP rate limiting via `internal/auth`, bounded concurrency), session lifecycle, user admin, and API token create/list/revoke |
| `sources.go`, `connectors.go` | `Sources`, `Connectors` | Register domains, AWS accounts, and GitHub orgs/repos; verify domain ownership (DNS TXT `cryptomap-verify=<token>` or HTTPS file via `internal/ownerfile`); enqueue scans via `internal/jobs` |
| `credentials.go` | `Credentials` | Encrypt/decrypt connector credentials in `sources.config_encrypted` via `internal/secrets` |
| `inventory.go` | `Inventory` | Filter, sort, and cursor-page assets and findings; asset details and user-set attributes (owner, secrecy lifetime); finding details, acceptance, and roadmap grouping |
| `readiness.go`, `estate.go` | `Readiness` | Compute org, per-source, and per-surface readiness scores and snapshots (`core/readiness`); build deterministic `Estate` snapshots for CBOM/JSON/CSV exports |
| `scan.go`, `runs.go` | `Scan`, `ScanRuns` | Execute collectors (plus optional subdomain discovery), run the core pipeline (`core/pipeline`), record scan runs (`queued` → `running` → `succeeded`/`partial`/`failed`), and snapshot readiness |
| `push.go` | `Pushes` | Validate and store externally run scans (`POST /api/v1/scans` from `cryptomap scan --push`); classifies and scores server-side, rejects stale pushes (`ErrStalePush`) |
| `retention.go` | `Retention` | Periodic housekeeping: drop expired monthly observation partitions (preserving `evidence`) and reopen findings whose acceptance has expired |
| `publicstats.go` | `PublicStats` | Cached count of finished scans across all organizations for the public homepage |

## Supporting Packages

- `internal/auth` — Argon2id password hashing, session/API token generation and SHA-256 hashing, `Identity` context helpers, scopes (`read`, `write`, `push`), and in-memory login rate limiter.
- `internal/jobs` — `riverqueue/river` job queue and workers (`scan.domain`, `scan.aws`, `scan.repo`, and periodic retention); jobs carry IDs only, never credentials.
- `internal/secrets` — AES-256-GCM sealing/opening with HKDF-SHA256 key derivation from `CRYPTOMAP_SECRET_KEY` and `secrets.Value` redaction (`[redacted]` across `fmt`, `slog`, JSON).
- `internal/ownerfile` — Hardened HTTPS-only fetcher for `/.well-known/cryptomap-verify.txt` (port 443, valid cert, public IP check after DNS resolution, no redirects, bounded timeout/bytes).

## Key Invariants

- **Organization scoping:** Every use case takes `orgID` (or `auth.Identity`) and scopes all reads and writes to that organization. The sole cross-organization read is `PublicStats.ScansDone` (decision 0008), which returns only a cached integer count.
- **Ownership proof before active scans:** `Sources.StartScan` refuses unverified domains (`ErrNotVerified`) before enqueuing; workers re-check before scanning. File-verified domains (`verified_by = file`) skip subdomain discovery (decision 0007).
- **Encrypted, bound credentials:** `Credentials` binds every sealed blob to `(orgID, sourceID)` via GCM additional data so ciphertext cannot be transplanted across rows; plaintext credentials are never returned by the API or logged.
- **API tokens cannot manage API tokens:** `Auth.CreateToken` and `Auth.RevokeToken` reject callers authenticated with a token (`by.TokenID != nil`).

## Tests

```sh
go test -race ./internal/service/... ./internal/auth/... ./internal/secrets/... ./internal/ownerfile/...
go test -race -tags=integration ./internal/service/... ./internal/jobs/...
```
