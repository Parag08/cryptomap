# `cmd/cryptomap`

Single-binary Go entrypoint (`package main`) for the Cryptomap CLI, web dashboard, JSON API, database migrator, and background job worker.

Build a static binary from the repository root with `make build` (`CGO_ENABLED=0`, output `bin/cryptomap`, version/commit injected into `internal/version`).

## File map

| File | Responsibility |
|---|---|
| `main.go` | Runs `newRootCmd().Execute()`, prints errors to stderr, and maps `*exitCodeError` to its process exit code (`2` for `--fail-on`, `1` for all other errors). |
| `root.go` | Defines the `cryptomap` root Cobra command and registers `version`, `migrate`, `serve`, `admin`, and `scan`. |
| `serve.go` | Wires the HTTP server (`internal/httpapi`, `internal/web`), Postgres pool and `/readyz` health check, encrypted connector store, and `internal/jobs` worker queue. |
| `migrate.go` | Runs embedded goose migrations (`up`, `down`, `status`) via `internal/store/postgres`. |
| `admin.go` | Creates users and resets passwords via `internal/service.Auth` with Argon2id hashing. |
| `scan.go` | Implements `scan`, `scan domain`, shared scan/report/DB-store execution, `--hosts` parsing, atomic `--out` writes, and `--fail-on` evaluation. |
| `scan_sources.go` | Implements `scan aws`, `scan repo`, and `scan all --config <yaml>`. |
| `push.go` | Implements `--push`, posting scan observations to `CRYPTOMAP_SERVER_URL` (`httpapi.PushPath`) with a Bearer API token. |

## Subcommands

### `cryptomap version`
Prints `cryptomap <version> (commit <commit>)`.

### `cryptomap migrate {up | down | status}`
Requires `CRYPTOMAP_DATABASE_URL`. Migrations are embedded in the binary.
- `up` applies all pending migrations and calls `postgres.EnsureDefaultOrg` to create the default organization if none exists.
- `down` rolls back the most recent migration.
- `status` prints applied/pending state for each migration.

### `cryptomap serve [--workers=true|false]`
Requires `CRYPTOMAP_HTTP_ADDR`, `CRYPTOMAP_DATABASE_URL`, and `CRYPTOMAP_SECRET_KEY`.
- Serves the dashboard, JSON API, and `/readyz` readiness probe.
- With `--workers=true` (default), runs background scan workers and periodic retention clean-up in the same process; pass `--workers=false` for web-only replicas.
- Handles `SIGINT`/`SIGTERM` cleanly, giving in-flight HTTP requests and running jobs `CRYPTOMAP_HTTP_SHUTDOWN_TIMEOUT` to finish.

### `cryptomap admin`
Requires `CRYPTOMAP_DATABASE_URL`.
- `create-user --email <addr> [--role admin|member]` (default role: `admin`).
- `reset-password --email <addr>` updates the password and invalidates existing sessions.
- Passwords are never accepted via flags: they are read from an interactive TTY prompt (typed twice, no echo) or from the first line of stdin when non-interactive.

### `cryptomap scan`
Subcommands:
- `scan domain <root> --i-own-this [--hosts <file>] [--discover] [--ports <list>]` — probes TLS, SSH, and SMTP/STARTTLS endpoints. Without `--hosts`, discovers subdomains via CT logs and DNS (plus MX hosts); `--hosts` replaces discovery unless `--discover` is also set.
- `scan aws <12-digit-account-id> [--profile <name>] [--role-arn <arn> [--external-id <id>]] [--regions all|<list>]` — reads KMS, ACM, IAM server certs, ELB/ALB listeners/policies, CloudFront, and API Gateway custom domains (read-only). Verifies credentials belong to `<account-id>`.
- `scan repo <dir | github.com/org/repo | github.com/org>` — runs Semgrep (`CRYPTOMAP_SEMGREP_BIN`) and dependency manifest parsers. Private GitHub targets use read-only `CRYPTOMAP_GITHUB_TOKEN`.
- `scan all --config <scan.yaml> [--i-own-this]` — scans multiple domains, AWS accounts, and repos into one correlated report. Unknown YAML keys are rejected. `--i-own-this` is required whenever `domains` is non-empty. Does not support `--db` or `--push` (stored scan runs belong to a single source).

Shared report flags:
- `--format table|json|cbom|csv` (default `table`; JSON schema in [`docs/output-schema.md`](../../docs/output-schema.md))
- `--out <file>` — writes report atomically via a `0600` temporary file instead of stdout (logs always go to stderr)
- `--fail-on <severity|rule-id>` — repeatable or comma-separated; exits `2` on match

Per-source persistence flags (`scan domain`, `scan aws`, `scan repo`):
- `--db` — stores the scan in Postgres (defaults to `true` when `CRYPTOMAP_DATABASE_URL` is set and `--push` is not set; requires a migrated DB with exactly one organization)
- `--push` — sends observations to `CRYPTOMAP_SERVER_URL` using `CRYPTOMAP_API_TOKEN` (mutually exclusive with `--db`)

## Invariants

- **Exit codes**: `0` = scan succeeded and passed `--fail-on`; `1` = setup/runtime error or nothing answered; `2` = scan succeeded and matched `--fail-on`.
- **Ownership proof**: Active domain scans fail fast unless `--i-own-this` is passed. Domain scans stored with `--db` create an unverified source so the server will not auto-scan it later.
- **Partial scans**: Limiting scope via `--hosts`, `--ports`, `--discover=false`, or a subset of AWS `--regions` marks `ScanResult.Limited = true` so out-of-scope findings are not auto-resolved.
- **Credential isolation**: `serve` clears `cc.GitHubToken` on startup so server-side repo scans only use per-source encrypted credentials, never an operator's CLI `CRYPTOMAP_GITHUB_TOKEN`.
- **Push transport safety**: `pushEndpoint` requires `https://` (allowing `http://` only for `localhost` or loopback IPs) and disables HTTP redirects so the Bearer token is never leaked.
- **Config discipline**: All settings are loaded through `internal/config` (`FromOS()` + `Load()`); see [`.env.example`](../../.env.example).

## Tests

```sh
# Unit tests (CLI parsing, flags, push client, server wiring, admin helpers)
go test -race ./cmd/cryptomap/...

# Integration tests (requires Docker; starts Postgres via testcontainers-go and probes test/fixtures)
make fixtures-up
go test -race -tags=integration ./cmd/cryptomap/...

# Load test (Linux only: 500 loopback TLS servers, see docs/benchmarks.md)
make test-load
```
