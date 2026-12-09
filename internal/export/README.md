# `internal/export`

Formatters that serialize a scan result or stored organization estate into JSON, terminal table, CSV, and CycloneDX 1.6 CBOM.

## Architectural Boundary

- **Presentation / serialization only.** Consumes `service.ScanResult` or `service.Estate` (and `classify.Registry` via the narrow `Algorithms` interface for CBOM metadata) and writes to an `io.Writer`. Performs no database queries, scanning, or re-scoring.
- **Deterministic & safe output.**
  - All timestamps are normalized to UTC; JSON slice fields are never `null` (`[]` when empty); errors are stably sorted by host, port, source, and message.
  - CBOM serial numbers are deterministic UUIDv5 (`NewSHA1`) derived from target kind, target, and finish timestamp; components and dependencies are sorted by `BOMRef`.
  - Terminal output strips control characters (`clean`) and CSV output neutralizes spreadsheet formula injection (`cell` prefixes leading `=+-@\t\r\n` on non-numeric values with `'`).
- **Schema stability.** `SchemaVersion` tracks the JSON report schema documented in `docs/output-schema.md`.

## Key Types & Functions

| File | Key Types & Entry Points | Output Format |
|---|---|---|
| `report.go` | `Report`, `Scan`, `Finding`, `Readiness`, `Error`, `SchemaVersion`, `TargetOrganization`, `Severities()`, `NewReport(service.ScanResult)`, `NewEstateReport(service.Estate, org, at)`, `WriteJSON(w, rep)`, `WriteTable(w, rep)` | Indented JSON report (`schema_version: 1`) and aligned CLI summary/findings table (`text/tabwriter`). |
| `csv.go` | `WriteCSV(w, rep)` | RFC 4180 CSV (CRLF) with one row per finding (`asset_type`, `asset`, `asset_name`, `exposure`, `rule_id`, `kind`, `severity`, `risk_score`, `wave`, `status`, `title`, `recommendation`, `algorithms`) and formula-injection protection. |
| `cbom.go` | `Algorithms` interface (`Describe(qualified string)`), `WriteCBOM(w, rep, algs)` | CycloneDX 1.6 JSON CBOM: maps endpoints (protocol + negotiated cipher suites), certificates (X.509 properties), keys (public key material), non-crypto assets (platform/application/file/library), and algorithms (primitive, parameter set, curve, NIST PQC level, occurrences) into components and a dependency graph, annotated with `cryptomap:*` properties. |

## Data Flow

```text
service.ScanResult / service.Estate
   │
   ▼  export.NewReport / export.NewEstateReport
export.Report
   ├──▶ export.WriteJSON   (JSON report)
   ├──▶ export.WriteTable  (CLI terminal summary)
   ├──▶ export.WriteCSV    (RFC 4180 findings CSV)
   └──▶ export.WriteCBOM   (CycloneDX 1.6 JSON CBOM, enriched via classify.Registry)
```

## Testing

```sh
go test -race ./internal/export/...
```
