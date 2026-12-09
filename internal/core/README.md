# `internal/core`

Pure classification, normalization, correlation, rule evaluation, risk scoring, and readiness engine.

## Architectural Boundary

- **Collectors emit observations; core classifies.** The core consumes `[]model.Observation` and produces a deterministic, natural-keyed `inventory.Inventory`. It never performs network probes, cloud API calls, or repository scans.
- **Data-driven, no hard-coded tables.** All algorithm definitions, risk parameters, and finding rules are loaded from embedded/configured YAML under `data/` (`data/algorithms.yaml`, `data/risk.yaml`, `data/rules.yaml`) and validated completely at load time.
- **Idempotent persistence via narrow interface.** `pipeline.Persist` writes observations and inventory to a narrow `pipeline.Store` interface using natural-key upserts scoped to `Run.OrgID`. User-set `SecrecyYears` are not overwritten by scans.

## Data Flow

```text
[]model.Observation
   │
   ▼  normalize.Normalizer (dispatches by ObsKind & PayloadVersion, resolves via classify.Registry)
[]inventory.Batch
   │
   ▼  correlate.Merge (dedupes assets/uses/links, resolves ARN→hash aliases & CNAME fronted-by, propagates owner & exposure, raises multi-source confidence)
inventory.Inventory (assets, uses, links)
   │
   ▼  findings.Engine.Evaluate (matches data/rules.yaml predicates, scores PQ via risk.Model & hygiene via severity table)
inventory.Inventory (+ findings)
   │
   ▼  readiness.Compute (exposure-weighted readiness & achievable readiness scores)
inventory.Inventory (sorted, ready for export or pipeline.Persist)
```

## Subpackages

| Package | Responsibility | Key Types & Entry Points |
|---|---|---|
| `pipeline` | End-to-end orchestration and idempotent store persistence. | `Engine`, `New(fsys, reg)`, `(*Engine).Build`, `Persist`, `Store`, `Run` |
| `inventory` | Pre-persistence graph keyed by natural keys (`Ref`, `UseKey`) instead of DB UUIDs, plus canonical asset label constants and label-merge rules. | `Inventory`, `Batch`, `Ref`, `Asset`, `Use`, `UseKey`, `Evidence`, `Link`, `Finding`, `Readiness`, `Alias`, `Resolution`, `MergeLabel` |
| `classify` | Loads `data/algorithms.yaml`; resolves raw collector spellings, TLS codepoints (`0x11ec`), prefixes, and curve/bit hints into canonical qualified IDs (e.g., `rsa-2048`, `ecdsa-p256`, `x25519mlkem768`). Concurrent-safe; logs unknown spellings once (bounded). | `Registry`, `Load`, `Parse`, `Algorithm`, `Hints`, `Hygiene`, `(*Registry).Resolve`, `(*Registry).Describe`, `(*Registry).TLSGroup`, `(*Registry).Marker` |
| `normalize` | Registry-dispatched normalizers (one file per source family: `tls_handshake.go`, `certificate.go`, `ssh_kexinit.go`, `smtp_starttls.go`, `dns_resolution.go`, `aws.go`, `code.go`) mapping all 13 `model.ObsKind`s to `inventory.Batch` with confidence (`Confidence`) and evidence excerpts. | `Normalizer`, `New`, `(*Normalizer).Normalize`, `Confidence`, `Func` |
| `correlate` | Merges batches into one graph: merges asset labels (preserving leaf position, unioning set labels), rewrites ARN aliases to certificate hashes, creates `fronted-by` links from DNS CNAME chains to cloud resources, inherits `owner.tag`, propagates widest `Exposure` (`internet > internal > unknown`) across links, keeps latest evidence per source, and applies multi-source agreement bonus. | `Merge(batches, agree)` |
| `findings` | Loads `data/rules.yaml` and binds each rule's `when` clause to a named predicate in `predicates.go` (e.g., `kex-classical-only`, `kex-deprecated-only`, `cert-classical`, `cert-expired`, `cert-weak-key`, `tls-version-accepted`, `ssh-offers`, `kms-asymmetric`, `dependency-below-pq-min`, `code-match`). Code locations match directly via Semgrep `cryptomap_rule` hints. Produces at most one finding per `(asset, rule)`. | `Engine`, `Load`, `Rule`, `Params`, `Options`, `(*Engine).Evaluate` |
| `risk` | Loads `data/risk.yaml` and computes `risk = 100 × U × E × D × C` (rounded to 0.1), severity bands, hygiene scores, multi-source confidence agreement, and readiness weights (per `docs/RISK_MODEL.md`). | `Model`, `Load`, `Input`, `Difficulty` (`config`, `code`, `vendor`), `SecrecyYears`, `(*Model).Score`, `(*Model).Agree`, `(*Model).ReadinessWeight` |
| `readiness` | Computes exposure-weighted `Readiness` and `Achievable` (excluding `WaveBlocked` findings) over assets with crypto uses or PQ findings. Returns `nil` for estates with no crypto assets. | `Compute(assets, uses, findings, weight)` |

## Testing

All core packages are pure unit tests (table-driven, backed by `data/` YAML files):

```sh
go test -race ./internal/core/...
```
