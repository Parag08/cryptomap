# Output schema

`cryptomap scan domain … --format json` writes one JSON object, and the server's `GET /api/v1/export/findings.json` writes the same object for everything the organization has stored. The other export formats, CSV and CBOM, are described [at the end](#csv-format). This page is its contract; the Go types are in `internal/export/report.go` and `internal/core/inventory`.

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
| `target` | string | What was scanned: the domain (lower-cased), the AWS account id, or the repository argument. For `scan all`, every target of the config file, comma-separated |
| `target_kind` | string | `domain`, `aws-account`, `repo`, or `all` for `scan all` |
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
| `status` | string, optional | `open` or `accepted`. Only in the server export; a finding of a fresh CLI scan has none and is open. Resolved findings are not exported |

## Server export

`GET /api/v1/export/findings.json` (and the Exports page) writes this report for the organization's stored inventory as it is now, not for one scan:

- `scan.target` is the organization's name and `scan.target_kind` is `organization`.
- `scan.started_at` and `scan.finished_at` are both the time of the export.
- `scan.collectors` lists the collectors the stored evidence came from.
- `scan.hosts_discovered` is `null` and `errors` is `[]`: both belong to a single run (see the scan's page in the dashboard).
- `findings[]` holds open and accepted findings, each with `status`.

## `errors[]`

A host, AWS region or repository that could not be scanned, or an observation the core could not read. The rest of the scan is unaffected.

| Field | Type | Meaning |
|---|---|---|
| `source` | string | Collector name, `external.ctlog` or `external.dns` for subdomain discovery, `core.normalize`, or `scan` when `scan all` could not scan one of its targets at all |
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

## CSV format

`--format csv` and `GET /api/v1/export/findings.csv` write the findings only: a header row, then one row per finding in the report's order (highest risk first). RFC 4180, UTF-8, CRLF line ends.

| Column | Meaning |
|---|---|
| `asset_type`, `asset` | The asset's type and natural key |
| `asset_name`, `exposure` | Its display name and exposure |
| `rule_id`, `kind`, `severity`, `risk_score`, `wave`, `title`, `recommendation` | As in `findings[]` |
| `status` | `open` or `accepted` |
| `algorithms` | The algorithms of the uses that triggered the rule, separated by spaces |

Host names and certificate fields are chosen by whoever runs the scanned server, so a text cell that starts with `=`, `+`, `-`, `@`, a tab or a line break is prefixed with an apostrophe: a spreadsheet then shows it as text instead of running it as a formula. Numbers are left as numbers. Columns are only ever added at the end.

## CBOM format

`--format cbom` and `GET /api/v1/export/cbom` write a CycloneDX 1.6 JSON document (`internal/export/cbom.go`). A test validates it against the official schema vendored in `test/schemas/`.

| Inventory | CycloneDX component |
|---|---|
| Endpoint | `cryptographic-asset`, `assetType: protocol`. `protocolProperties.type` is `tls` (also for mail with STARTTLS) or `ssh`, `other` for a mail server without STARTTLS, `unknown` when the scan could not tell; `version` is the highest TLS version the endpoint accepts; `cipherSuites` lists each cipher suite the endpoint negotiated, by its name, with the key exchange of that handshake (none for a mail server without STARTTLS). Algorithms that were only offered are in `dependencies` |
| Certificate | `cryptographic-asset`, `assetType: certificate`, with `subjectName`, `issuerName`, `notValidBefore`, `notValidAfter`, `signatureAlgorithmRef` and `subjectPublicKeyRef` |
| Key | `cryptographic-asset`, `assetType: related-crypto-material`, `type: public-key`, with `size` and `algorithmRef` (the public-key algorithm of the certificate that holds it). Only public keys are ever recorded |
| Algorithm (one per distinct algorithm, e.g. `rsa-2048`) | `cryptographic-asset`, `assetType: algorithm`, with `primitive`, `parameterSetIdentifier` (key size), `curve` and `nistQuantumSecurityLevel` from `data/algorithms.yaml`. `evidence.occurrences` lists every asset that uses it |
| Any other asset (a repository, a cloud resource) | `application`, with dependencies on its algorithms |

- `bom-ref` is `asset:<type>:<natural key>` for an asset and `algorithm:<id>` for an algorithm, so references are stable between exports.
- `dependencies` link an endpoint to the certificate it presents and the algorithms it uses, and a certificate to its key, its issuer and its algorithms. A cryptographic asset with no dependencies, such as an algorithm, is listed with none, so it is not read as unknown; a library or repository with none is left out, since a scan does not see all it depends on.
- `nistQuantumSecurityLevel` is 0 for an algorithm a quantum computer breaks, the registry's `nist_level` where it has one, and absent otherwise (including algorithms the registry does not know).
- Properties named `cryptomap:*` carry what CycloneDX has no field for: the asset type, natural key and exposure, and an algorithm's quantum status (`vulnerable`, `weakened`, `safe`, `hybrid`, `unknown`).
- `serialNumber` is derived from the target and the time of the report, so rendering one report twice gives the same document. Findings and risk scores are not part of a CBOM; use the JSON or CSV export for those.
