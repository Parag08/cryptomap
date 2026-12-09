# `internal/model`

Domain types shared across collectors, the core engine, persistence (`internal/store`), services, and exporters.

## Architectural Boundary

- **Pure data definitions.** No I/O, no classification logic, no scoring, and no persistence logic live here.
- **Collector/core boundary.** Collectors emit `model.Observation` values carrying a versioned JSON payload from `internal/model/payload`. Collectors never populate `QuantumStatus`, `RiskScore`, or `Finding`—only the core engine produces classified `CryptoUse` and `Finding` records.
- **Zero secret collection.** Every payload struct carries public metadata, configuration, public certificate fields/hashes, or redacted code snippets—never private keys, key material, or credentials.
- **Multi-tenant & idempotent.** Persisted domain entities (`Asset`, `Source`, `ScanRun`, `Owner`, `ReadinessSnapshot`) are scoped by `OrgID`. Natural uniqueness keys—`(OrgID, Type, Natural)` for `Asset`, `(AssetID, Algorithm, Purpose, Context)` for `CryptoUse`, `(AssetID, RuleID)` for `Finding`—enable idempotent upserts across repeated scans.

## Packages & Key Types

### `internal/model` (`model.go`)

| Category | Key Types & Constants |
|---|---|
| Raw collector output | `Observation`, `ObsKind` (13 kinds across external, AWS, and code), `SubjectRef`, `ScanError` |
| Inventory graph | `Asset`, `AssetType` (`endpoint`, `certificate`, `key`, `cloud-resource`, `repo`, `code-location`, `dependency`), `Exposure` (`internet`, `internal`, `unknown`), `AssetSource`, `AssetLink` (`presents`, `uses-key`, `issued-by`, `terminates-with`, `fronted-by`, `depends-on`, `contains`) |
| Crypto classification | `CryptoUse`, `Purpose` (`key-exchange`, `signature`, `encryption`, `hash`, `key-wrap`, `mac`, `unknown`), `QuantumStatus` (`vulnerable`, `weakened`, `safe`, `hybrid`, `unknown`), `Evidence`, context constants (`negotiated`, `supported`, `configured`, `code-call`, `cert-key`, `cert-sig`) |
| Findings & risk | `Finding`, `RiskFactors` (`u`, `e`, `d`, `c`, secrecy/migration/horizon years), `Severity` (`critical`..`info`), `Wave` (`now`, `next`, `blocked`), `FindingStatus` (`open`, `resolved`, `accepted`), `FindingEvent`, `FindingEventKind` |
| Scans & readiness | `Source` (`VerifiedByDNS` / `VerifiedByFile`), `ScanRun`, `ScanStatus`, `Owner`, `ReadinessSnapshot` (`ScopeOrg`, `ScopeSource`, `ScopeSurface`) |

### `internal/model/payload`

One typed, versioned JSON struct per `model.ObsKind` (each paired with a `*Version` constant so normalizers can validate and support schema evolution within the retention window):

- **External (`external.go`):** `TLSHandshake` (with `Negotiation`), `Certificate` (`PositionLeaf` / `PositionIntermediate` / `PositionRoot`), `SSHKexInit`, `SMTPStartTLS`, `DNSResolution`
- **AWS (`aws.go`):** `KMSKey`, `ACMCert`, `LBPolicy`, `CloudFrontDist` (`CertSourceACM` / `CertSourceIAM` / `CertSourceCloudFront`), `APIGWDomain`, `IAMServerCert`
- **Code (`code.go`):** `CodeMatch` (with rule hints and redacted `Snippet`), `Dependency` (with `Ecosystem`, `MeetsPQMin`, `PQMinVersion`)

## Data Flow

```text
collector ─▶ model.Observation (+ payload.*) ─▶ core/normalize ─▶ core/inventory ─▶ core/pipeline.Persist ─▶ store (model.Asset, CryptoUse, Evidence, Finding)
```

## Testing

```sh
go test -race ./internal/model/...
```
