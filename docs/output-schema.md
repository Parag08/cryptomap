# CLI output schema

`cryptomap scan domain … --format json` writes one JSON object. This page is its contract; the Go types are in `internal/export/report.go` and `internal/core/inventory`.

Rules that hold for every report:

- All six top-level keys are always present. Lists are `[]` when empty, never `null`.
- Times are RFC 3339 in UTC.
- Assets, crypto uses and links are sorted by their keys, findings by risk (highest first), errors by host and port. Two scans of an unchanged estate differ only in times.
- Objects refer to each other by natural key, not by a database id: a CLI scan stores nothing.
- No private key or secret value is ever in the report (`AGENTS.md`).
- `scan.schema_version` is `1`. It goes up when a field is removed, renamed or changes meaning. Adding a field does not change it, so ignore keys you do not know.

```json
{
  "scan": { … },
  "assets": [ … ],
  "crypto_uses": [ … ],
  "links": [ … ],
  "findings": [ … ],
  "errors": [ … ]
}
```

`links` is not in the list in `plan/week-1.md`; it is included because without it the report cannot say which certificate an endpoint presents or which key a certificate uses.

## `scan`

| Field | Type | Meaning |
|---|---|---|
| `schema_version` | number | Version of this schema |
| `tool` | string | `cryptomap <version> (commit <sha>)` |
| `target` | string | The `<root>` argument, lower-cased |
| `target_kind` | string | `domain` |
| `collectors` | string[] | Collectors that ran, e.g. `external.tls` |
| `hosts_discovered` | string[] or null | Hosts found by subdomain discovery, the root first. When there are more than `CRYPTOMAP_SCAN_MAX_HOSTS`, only the first that many are scanned (an entry in `errors` says so) and the rest are listed here unscanned; `null` when discovery did not run (`--hosts` without `--discover`, or `--discover=false`) |
| `started_at`, `finished_at` | time | When the scan ran |
| `readiness` | object or `null` | The two readiness scores (`docs/RISK_MODEL.md` §5). `null` when nothing that uses cryptography was found: an empty result has no score, not 100 |
| `readiness.readiness` | number 0–100 | Share of exposure-weighted risk already retired |
| `readiness.readiness_achievable` | number 0–100 | The same, leaving out findings in the `blocked` wave |
| `readiness.assets` | number | Assets the score covers (those with at least one crypto use) |
| `readiness.blocked_findings` | number | Open post-quantum findings that wait on a vendor or standard |
| `status_counts` | object | Crypto uses per quantum status. Always has `vulnerable`, `weakened`, `unknown`, `hybrid`, `safe` |
| `severity_counts` | object | Findings per severity. Always has `critical`, `high`, `medium`, `low`, `info` |

## `assets[]`

| Field | Type | Meaning |
|---|---|---|
| `type` | string | `endpoint`, `certificate` or `key` in a domain scan (`docs/ARCHITECTURE.md` §5.1 lists all types) |
| `natural` | string | Natural key. Endpoint: `host:port`. Certificate: SHA-256 of the certificate. Key: SHA-256 of its public key (SPKI) |
| `name` | string | Display name: `host:port`, or the certificate subject |
| `exposure` | string | `internet`, `internal` or `unknown`. A scanned endpoint is `internet`; the certificates it presents and their keys inherit that |
| `secrecy_years` | number, optional | How long the data must stay secret, when set for the asset |
| `labels` | object, optional | Facts the finding rules read, all strings. Endpoint: `protocol` (`tls`, `ssh` or `smtp`), `ssh.banner`, `ssh.algorithms`, `smtp.starttls`, `tls.versions`, `tls.versions_unknown`, `tls.kex_incomplete`, `tls.chain_error`. Certificate: `cert.subject`, `cert.issuer`, `cert.not_before`, `cert.not_after`, `cert.position`, `cert.is_ca`, `cert.self_signed`, `cert.signature_hash`. Key: `key.algorithm`, `key.bits`, `key.curve` |

## `crypto_uses[]`

One algorithm, used for one purpose, seen one way on one asset.

| Field | Type | Meaning |
|---|---|---|
| `asset` | `{type, natural}` | The asset |
| `algorithm` | string | Canonical id from `data/algorithms.yaml`, e.g. `x25519`, `x25519mlkem768`, `rsa` |
| `purpose` | string | `key-exchange`, `signature`, `encryption`, `hash`, `key-wrap`, `mac`, `unknown` |
| `context` | string | How it was seen, `supported` or `negotiated` (TLS key exchange), `cert-key`, `cert-sig` |
| `status` | string | `vulnerable`, `weakened`, `safe`, `hybrid`, `unknown` (`docs/CLASSIFICATION.md`) |
| `deprecated` | bool, optional | A pre-standard draft algorithm |
| `confidence` | number 0–1 | How sure the evidence is |
| `registry_version` | number | Version of `algorithms.yaml` that classified it |
| `evidence[]` | objects | `source` (collector), `observed_at`, `excerpt` (the part of the raw observation that proves the use) |

## `links[]`

| Field | Type | Meaning |
|---|---|---|
| `from`, `to` | `{type, natural}` | The two assets |
| `relation` | string | `presents` (endpoint → certificate), `uses-key` (certificate → key), `issued-by` (certificate → issuer certificate) |

## `findings[]`

At most one per asset and rule.

| Field | Type | Meaning |
|---|---|---|
| `asset` | `{type, natural}` | The asset |
| `rule_id` | string | Rule from `data/rules.yaml`, e.g. `pq.kex.classical-only` |
| `kind` | string | `pq` (counts against readiness) or `hygiene` (does not) |
| `severity` | string | `critical`, `high`, `medium`, `low`, `info` |
| `risk_score` | number 0–100 | `docs/RISK_MODEL.md` §1. Hygiene findings carry the fixed score of their severity |
| `risk_factors` | object | What a `pq` score was computed from: `u` urgency, `e` exposure, `d` doability, `c` confidence (score = 100 × u × e × d × c), plus `secrecy_years`, `migration_years` and `horizon_years` behind the urgency. All zero for hygiene findings |
| `wave` | string | `now`, `next` or `blocked` |
| `title`, `recommendation` | string | What is wrong and what to do |
| `crypto_uses[]` | `{asset, algorithm, purpose, context}` | The uses that triggered the rule; empty for rules about the asset itself (an expired certificate) |

## `errors[]`

A host that could not be scanned, or an observation the core could not read. The rest of the scan is unaffected.

| Field | Type | Meaning |
|---|---|---|
| `source` | string | Collector name, `external.ctlog` or `external.dns` for subdomain discovery, or `core.normalize` |
| `host`, `port` | string, number, optional | The endpoint. Discovery errors have a `host` and no `port` |
| `at` | time | When it failed |
| `message` | string | Why |

## Exit codes

| Code | Meaning |
|---|---|
| 0 | The scan ran. There may be findings and per-host errors |
| 1 | The scan could not run (no `--i-own-this`, bad flag, bad configuration), or it ran and no endpoint answered. In the second case the report is still written |
| 2 | The scan ran, the report was written, and at least one finding matched `--fail-on` |

`--fail-on` takes a severity (that severity or worse) or a rule id, and may be repeated or comma-separated: `--fail-on high`, `--fail-on pq.kex.classical-only,critical`. A value that is neither is an error, so a typo cannot turn a CI gate into one that always passes.

## Table format

`--format table` (the default) is for people and is not a stable contract: a summary (target, both readiness scores, crypto uses per status, findings per severity), the findings sorted by risk, then the errors.
