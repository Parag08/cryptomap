# `internal/store`

Persistence contract (`Store` interface) and its two implementations: an in-memory store for the CLI and unit tests, and a PostgreSQL store for `cryptomap serve`.

## Layout

| Path | Purpose |
|---|---|
| `store.go` | `Store` interface and value types (`FinishScan`, `Acceptance`, `AssetAttributes`) |
| `errors.go` | Sentinel errors (`ErrNotFound`, `ErrConflict`, `ErrInvalid`) so callers never depend on driver errors |
| `validate.go` | Shared input validation applied by both store implementations |
| `memory/` | Thread-safe in-memory `Store` (and auth store) matching Postgres unique keys and semantics |
| `postgres/` | `pgx/v5` pool, embedded `goose` migrator (`migrations/`), `Store` & `AuthStore` implementations |
| `postgres/queries/*.sql` | Hand-written SQL queries for `sqlc` (`api_tokens`, `findings`, `inventory`, `orgs`, `sessions`, `users`) |
| `postgres/sqlcgen/` | Generated Go query code (`make generate` / `sqlc generate`); do not hand-edit |
| `storetest/` | Shared conformance suite (`storetest.Run`) that both `memory` and `postgres` must pass |

## Key Invariants

- **Organization isolation:** Every method takes `orgID` and never reads or mutates another organization's rows; referencing an ID from another organization returns `ErrNotFound`. The only cross-org methods are `CountFinishedScans` (decision 0008, returns only a total count) and housekeeping (`ExpireAcceptances`, `PruneObservations`).
- **Reference integrity:** Any `sourceID`, `scanRunID`, `ownerID`, or `userID` passed to a write must exist in the same organization (except `uuid.Nil` where explicitly allowed, e.g. `last_scan_run_id` for a scanless write).
- **Idempotent upserts:** Re-running a scan upserts on natural/unique keys (`(org, type, natural_key)` for assets; `(asset, algorithm, purpose, context)` for crypto uses; `(asset, rule_id)` for findings; `(crypto_use, source)` for evidence; `(from, to, relation)` for links). `ID` and `FirstSeen` are preserved; `LastSeen` and `LastScanRunID` advance. Observations are append-only.
- **Finding resolution & history:** `FinishScanRun` with `succeeded` resolves open or accepted findings last reported by an earlier run of the same source that were not seen in this run. `partial` and `failed` runs resolve nothing. Every status transition writes a `finding_events` row in the same transaction.
- **User settings survive rescans:** `UpsertAsset` with nil `OwnerID` or `SecrecyYears` preserves values set via `SetAssetAttributes`.
- **Evidence outlives observations:** `PruneObservations` drops whole UTC calendar-month partitions past the retention window while keeping `evidence` rows intact so findings remain explainable.
- **SQL discipline:** All Postgres SQL is generated via `sqlc` from `postgres/queries/*.sql`; schema changes go through new `goose` migrations in `migrations/` (never edit an applied migration).

## Tests & Code Generation

```sh
# Unit tests + memory conformance suite
go test -race ./internal/store/...

# Postgres conformance & integration tests (requires Docker / testcontainers)
go test -race -tags=integration ./internal/store/postgres/...

# Regenerate sqlcgen after editing migrations/ or postgres/queries/*.sql
make generate
```
