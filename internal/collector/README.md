# `internal/collector`

Read-only collectors that gather raw cryptographic facts from external endpoints, AWS accounts, and source repositories.

## Architectural Boundary & Guarantees

- **Collectors emit observations; core classifies.** Every collector implements `collector.Collector` and emits `model.Observation` (with a versioned `internal/model/payload` body) and per-item `model.ScanError` values via `collector.Emitter`. Collectors never classify quantum safety or compute risk scores.
- **Active scans require ownership proof.** External network probes (`external.tls`, `external.ssh`, `external.smtp`) refuse to run and return `collector.ErrOwnershipNotProven` unless `Target.OwnershipProven` is `true` (CLI `--i-own-this` or verified domain source in server mode). Passive discovery (`ctlog`, `dns`, `discover`) never connects to target hosts.
- **Strictly read-only.** AWS uses a fixed set of read-only SDK calls in `aws/clients.go` (verified against `deploy/aws/readonly-policy.json` by `aws/policy_test.go`). Code scanning reads local directories in place and clones remote GitHub repos into temporary directories that are always removed.
- **Zero private keys or secrets.** TLS/SSH/SMTP probes read handshake/banner/public-cert data only; AWS reads key metadata and public certificates only; `code` redacts PEM blocks, secret assignments, and high-entropy hex/base64 runs in snippets and parser errors (`code/redact.go`).
- **Config via `collector.Deps` only.** All timeouts, ports, concurrency limits, rate limits, URLs, and paths come from `internal/config`.

## Registry & Wiring

- `collector.go` defines `Collector`, `Emitter`, `Target`, `TargetKind` (`domain`, `host-list`, `aws-account`, `repo`), `Deps`, and `ErrOwnershipNotProven`.
- `registry.go` provides `Register`, `Names(kind)`, `New(name, deps)`, and `For(kind, deps)`. Invalid or duplicate registrations are recorded and surfaced at startup rather than panicking in `init`.
- `all/all.go` blank-imports every collector package so callers that look up collectors by name or target kind get the full set:
  - `external.tls` (`domain`, `host-list`)
  - `external.ssh` (`domain`, `host-list`)
  - `external.smtp` (`domain`, `host-list`)
  - `aws` (`aws-account`)
  - `code.semgrep` (`repo`)

## Collector Subtrees

### `external/` — Network Probes & Passive Discovery

Shared helpers in `external/` (`endpoints.go`, `run.go`):
- `Endpoints` parses `Target.Ref`, `ParamHosts`, and `ParamPorts` and routes each port to exactly one protocol (`SSH` for `CRYPTOMAP_SCAN_SSH_PORTS`, `SMTP` for `CRYPTOMAP_SCAN_SMTP_PORTS`, `TLS` otherwise).
- `Runner` enforces `CRYPTOMAP_SCAN_CONCURRENCY` and per-host `CRYPTOMAP_SCAN_RATE_PER_HOST` rate limits while serializing calls to `Emitter`.

| Subpackage | Collector / Role | Emitted `ObsKind`s | Notes |
|---|---|---|---|
| `external/tlsprobe` | `external.tls` | `TLSHandshake`, `Certificate` | Probes default negotiation, per-group key exchange (Go `crypto/tls` classical + hybrid ML-KEM groups), and TLS 1.0–1.3 versions; records full presented chain and verification errors. |
| `external/sshprobe` | `external.ssh` | `SSHKexInit` | Reads server banner and plaintext `SSH_MSG_KEXINIT` algorithm lists (RFC 4253) without key exchange or auth. |
| `external/smtpprobe` | `external.smtp` | `SMTPStartTLS`, `Certificate` | Sends `EHLO`, upgrades via `STARTTLS` if offered, and delegates TLS inspection to `tlsprobe`; also resolves MX hosts when `ParamDiscover=true`. Sends no mail. |
| `external/ctlog` | Passive CT helper (`external.ctlog`) | — | Queries crt.sh-compatible JSON endpoint with retries/backoff and response size limits; normalizes & deduplicates hostnames. |
| `external/dns` | Passive DNS helper (`external.dns`) | — | Queries configured `CRYPTOMAP_DNS_RESOLVERS` for A/AAAA (recording ordered CNAME chains for load-balancer correlation) and MX records. |
| `external/discover` | Passive domain discovery | `DNSResolution` | Combines `ctlog` + `dns` to discover resolvable subdomains (capped at `CRYPTOMAP_SCAN_MAX_HOSTS`, always keeping the root domain). |

### `aws/` — Read-Only AWS Connector (`aws`)

Single registered collector (`aws`) that resolves enabled regions (`CRYPTOMAP_AWS_REGIONS`, or `all` via `ec2:DescribeRegions`), supports profile and `sts:AssumeRole` (`ParamProfile`, `ParamRoleARN`, `ParamExternalID`), and emits observations tagged with per-service sources:

| Source | File | Emitted `ObsKind` | Scope |
|---|---|---|---|
| `aws.kms` | `kms.go` | `KMSKey` | Regional |
| `aws.acm` | `acm.go` | `ACMCert` | Regional (public cert body/hashes only) |
| `aws.elbv2` | `elbv2.go` | `LBPolicy` | Regional |
| `aws.apigateway` | `apigw.go` | `APIGWDomain` | Regional (REST v1 + HTTP/WS v2) |
| `aws.cloudfront` | `cloudfront.go` | `CloudFrontDist` | Global |
| `aws.iam` | `iam.go` | `IAMServerCert` | Global (public cert body/hashes only) |

### `code/` — Source Code & Dependency Scanner (`code.semgrep`)

Scans local directories or GitHub repositories (`git.go`, `github.go`, optional `ParamToken`):
- **Semgrep (`semgrep.go`, source `code.semgrep`):** Runs the external `semgrep` binary against `rules/semgrep` (embedded or `Deps.RulesDir`), attaches file mtime (from git history or filesystem) and low-confidence path flags (`glob.go`), redacts snippets (`redact.go`), and emits `CodeMatch`.
- **Dependencies (`dependencies.go` + `code/deps/`, source `code.deps`):** Walks the repo (skipping `.git` and symlinks) using pure byte-parsing lockfile/manifest readers (`go.mod`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock`, `requirements*.txt`, `poetry.lock`, `pom.xml`, `build.gradle`, `build.gradle.kts`), filters against `data/crypto-libraries.yaml`, evaluates `MeetsPQMin`, and emits `Dependency`.

## Testing

```sh
# Unit tests (no Docker or external binaries required)
go test -race ./internal/collector/...

# Integration tests against Docker fixtures (tlsprobe, sshprobe, smtpprobe)
make fixtures-up
go test -race -tags=integration ./internal/collector/external/...
make fixtures-down

# Semgrep collector tests (requires semgrep binary)
make test-rules

# Fuzz SSH KEXINIT packet parser
make fuzz
```
