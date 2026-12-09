# `internal/config`

Single source of configuration for every `cryptomap` command. Loads settings from the environment with fallback to the embedded `defaults.env` and validates all fields at startup.

## Layout

| File | Purpose |
|---|---|
| `config.go` | Section structs (`General`, `Database`, `Server`, `Auth`, `Scan`, `Jobs`, `AWS`, `Code`, `Risk`, `Overview`, and CLI-only `Push`) plus redacted `Secret` and `SecretKey` types |
| `load.go` | `Source` resolution, `//go:embed defaults.env`, reflection-based `Load` and validation, aggregated `Errors` reporting |
| `defaults.env` | Embedded defaults for every tunable setting (timeouts, concurrency, ports, probe groups, resolvers, thresholds) |
| `config_test.go` | Validation, precedence, secret-redaction, and `.env.example` parity tests |

## Resolution Order

1. Process environment variables (`os.LookupEnv`).
2. Local `.env` file, **only** when `CRYPTOMAP_ENV=development` is set in the process environment (a missing `.env` is not an error; an unreadable one is).
3. Embedded `defaults.env`.

An empty string (`NAME=`) counts as unset and falls through to the next source.

## Key Invariants

- **No defaults in Go code.** Every struct field with an `env:"..."` tag must be **exactly one** of:
  1. Present in `defaults.env` (tunables).
  2. Tagged `required:"true"` (secrets and deployment values: `CRYPTOMAP_DATABASE_URL`, `CRYPTOMAP_SECRET_KEY`, `CRYPTOMAP_HTTP_ADDR`, plus `CRYPTOMAP_SERVER_URL` and `CRYPTOMAP_API_TOKEN` for `Push`).
  3. Tagged `optional:"true"` (optional overrides such as `CRYPTOMAP_DATA_DIR`, `CRYPTOMAP_RULES_DIR`, `CRYPTOMAP_GITHUB_TOKEN`, `CRYPTOMAP_HTTP_TRUSTED_PROXIES`, `CRYPTOMAP_HOME_ANALYTICS_ID`).
- **`.env.example` parity.** Every variable in `Config` and `Push` must be documented in root `.env.example` with matching default values, and `defaults.env` cannot contain orphan keys. Enforced automatically by `TestDefaultsFieldsAndExampleAgree`.
- **Section-scoped loading.** Commands load only the sections they need (`Load(src, &g, &s, &r)`), so `cryptomap scan domain` runs with no environment variables set and ignores unrelated server settings.
- **Fail-all validation without leaking values.** `Load` checks every field and returns all missing/invalid variables at once (`Errors`). Error messages never quote raw values.
- **Redacted secrets.** `Secret` and `SecretKey` implement `String()`, `GoString()`, and `MarshalText()` returning `[redacted]`; callers must explicitly call `.Reveal()` or `.Bytes()`.

## Tests

```sh
go test -race ./internal/config/...
```
