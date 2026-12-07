# Week 3: AWS, Code Scanner, Ship

**Goal:** two more collectors plug into the finished product slice without changing the pipeline (ARCHITECTURE §4.1 checklist). Results from all three sources correlate into one asset set. Deployed to a staging server with a Docker image.

**End-of-week demo:** fresh machine → `docker compose up` → create user → log in → add the fixture domain (verified), a fake AWS source and a sample GitHub repo → scan → one certificate asset seen by both the TLS probe and ACM; code findings with file/line evidence; readiness scores, roadmap → download CBOM.

---

## W3-01 Connector credential encryption

- `internal/secrets`: AES-256-GCM with key from `CRYPTOMAP_SECRET_KEY` (base64, must decode to 32 bytes; startup error otherwise); random nonce per value; key-id prefix for future rotation.
- Used for `sources.config_encrypted`.

**Done when:** round-trip, tamper-detection and wrong-key tests pass; no secret appears in logs (test with a log capture).

## W3-02 AWS connector

- Auth: `--profile` (default credential chain) or `--role-arn` + `--external-id` via STS AssumeRole.
- Region enumeration via `ec2:DescribeRegions` filtered by `CRYPTOMAP_AWS_REGIONS`.
- Sub-collectors (each its own file, each emits observations per ARCHITECTURE §5.3): `kms`, `acm` (including certificate and SPKI SHA-256 from the public certificate body), `elbv2` (resolve policies with `DescribeSSLPolicies`, cache per region), `cloudfront` (global), `apigateway` (v1 + v2 custom domains), `iam` server certs (parse PEM body for key algorithm and both hashes).
- Pagination everywhere; per-region errors recorded, not fatal; AWS SDK retry config from env.
- Owner from tags listed in `CRYPTOMAP_AWS_OWNER_TAG_KEYS`.
- `deploy/aws/readonly-policy.json`: the minimal list of actions actually called (keep in sync; a unit test greps the code for SDK calls and checks the policy contains them).
- Define an interface per AWS client so tests use fakes; record realistic API responses in `test/golden/aws/`.

**Done when:** unit tests with fakes cover every sub-collector, pagination and region failure; classification of every KMS/ACM enum value in CLASSIFICATION.md; optional LocalStack smoke test if the services used are available in LocalStack's free tier (skip otherwise).

## W3-03 Semgrep rule pack

- `rules/semgrep/{go,java,python,js}.yaml`. Each rule has `metadata: {algorithm, purpose, cryptomap_rule}`. Cover at least:
  - Go: `rsa.GenerateKey`, `rsa.EncryptOAEP/PKCS1v15`, `rsa.Sign*`, `ecdsa.GenerateKey/Sign*`, `ecdh.P256()/X25519()`, `ed25519.GenerateKey/Sign`, `elliptic.P*`, `dsa.*`, `md5.*`, `sha1.*`, `des.*`, `rc4.*`, `tls.Config{CurvePreferences|MinVersion}`, `mlkem.*` (as safe).
  - Java: `KeyPairGenerator.getInstance("RSA"|"EC"|"DSA"|"DH")`, `Cipher.getInstance("RSA/...")`, `Signature.getInstance("SHA256withRSA"|"SHA256withECDSA"...)`, `KeyAgreement.getInstance("ECDH"|"DH")`, `MessageDigest.getInstance("MD5"|"SHA-1")`, BouncyCastle ML-KEM/ML-DSA (safe).
  - Python: `cryptography` (`rsa.generate_private_key`, `ec.generate_private_key`, `ec.ECDH`, `padding.OAEP`), PyCryptodome (`RSA.generate`, `ECC.generate`), `hashlib.md5/sha1`, PyJWT `algorithm=`.
  - JS/TS: `crypto.generateKeyPair(Sync)('rsa'|'ec'|'ed25519'|'x25519')`, `crypto.publicEncrypt`, `createSign`, `createECDH`, `createHash('md5'|'sha1')`, `jsonwebtoken.sign(..., {algorithm})`, `jose` alg strings, WebCrypto `subtle.generateKey({name:'RSA-OAEP'|'ECDSA'|'ECDH'})`.
  - Config (`config.yaml` or Go parsers): nginx `ssl_ecdh_curve`, `ssl_protocols`; `sshd_config` `KexAlgorithms`, `HostKeyAlgorithms`; Terraform `aws_lb_listener.ssl_policy`, `aws_kms_key.customer_master_key_spec`, `aws_acm_certificate.key_algorithm`.
- `test/repos/` contains one small sample repo per language with a `expected.yaml` of exact matches.

**Done when:** `semgrep --test` passes for every rule file (Semgrep's rule-test annotations), and the Go collector test asserts `expected.yaml` for each sample repo.

## W3-04 Code collector

- Input: local path, or GitHub (`CRYPTOMAP_GITHUB_TOKEN`; org → list repos; shallow clone default branch to a temp dir; always delete).
- Runs Semgrep subprocess with timeout; parses JSON; emits `CodeMatch` with repo, commit SHA, path, line, rule, snippet (≤ 5 lines), language, file mtime from `git log -1 --format=%ct -- <path>`.
- Secret redaction on snippets (PEM blocks, long base64/hex, `password=` / `secret=` / `token=` values).
- Low-confidence globs from config.

**Done when:** sample repos produce expected matches; a snippet containing a fake PEM private key is redacted (test); temp dirs removed even on failure (test).

## W3-05 Dependency scanner

- Parsers: `go.mod`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` (v1 + berry), `requirements.txt`, `poetry.lock`, `pom.xml`, `build.gradle(.kts)` (best effort, regex for declared versions).
- `data/crypto-libraries.yaml`: package → ecosystem, min version with ML-KEM/ML-DSA support, notes. Seed with OpenSSL bindings, BouncyCastle (`org.bouncycastle:bcprov-*`), `cryptography`, `pycryptodome`, `liboqs-*`, Go toolchain version from `go.mod` `go`/`toolchain` directive, `node-forge`, `jose`, `jsonwebtoken`. Each entry cites its source (release notes URL) in a comment; verify versions against the projects' release notes during implementation.
- Emits `Dependency` observations; rule `pq.dep.no-pq-support`.

**Done when:** each parser has fixture tests; unknown versions handled gracefully.

## W3-06 Normalize/correlate/findings for AWS + code

- Normalizers for all AWS and code observation kinds.
- Correlation rules 1–4 from ARCHITECTURE §5.4 (ACM ↔ TLS-probe certificate by certificate hash, shared keys by SPKI; LB ↔ endpoint by CNAME; exposure rules).
- Finding rules in `data/rules.yaml`: `pq.kms.asym-key`, `pq.lb.classical-policy`, `pq.code.asym-call`, `pq.jwt.classical-alg`, `pq.dep.no-pq-support`, `pq.unknown`, `hygiene.code.broken-algo`, `hygiene.kms.rotation-off`.

**Done when:** all RISK_MODEL §6 test cases pass; cross-source golden test (fixtures + fake AWS whose ACM cert is the same as `nginx-classic`'s) shows one correlated certificate asset with evidence from both sources.

## W3-07 AWS and GitHub in the CLI, API and dashboard

- `scan aws` and `scan repo`: same flags/output conventions as `scan domain`.
- `scan.aws` and `scan.repo` workers; API and Sources page gain AWS account (role ARN, external ID, link to policy JSON) and GitHub org.
- Runtime Docker image gains Semgrep (pinned version).
- `cryptomap scan all --config scan.yaml` runs multiple sources and correlates them in one report.

**Done when:** documented in `docs/cli.md` with examples; an AWS and a GitHub source can be added and scanned from the dashboard.

## W3-08 API tokens

- Settings page: create, list and revoke API tokens, with scopes and an optional expiry; the token is shown once and stored as SHA-256.
- `Authorization: Bearer` accepted on `/api/v1`; `last_used_at` updated.
- CLI can push results to a server with a token.

**Done when:** tests for token auth, revoked token, expired token, insufficient scope, and a token from another organization.

## W3-09 Deployment and release

- `docs/deploy.md`: single VPS deploy (Docker Compose + Caddy for TLS — Caddy config enabling X25519MLKEM768 so our own dashboard is PQ-ready), first-user creation, backups (`pg_dump` cron), upgrades (`migrate up` on start).
- GitHub Actions `release.yml`: on tag, build multi-arch image to GHCR and attach binaries (goreleaser).
- Continuous deploy to the VM already exists (`.github/workflows/deploy.yml`, documented in `docs/deploy.md`). Follow its contract: Dockerfile at `deploy/docker/Dockerfile`, compose app service uses `image: ${CRYPTOMAP_IMAGE}`, config via `env_file: .env`, fits in 1 GB RAM. Extend `docs/deploy.md` rather than replacing it.

**Done when:** release workflow dry-run passes; deploy guide verified on a clean machine.

## W3-10 Hardening and docs pass

- Load test: 500-host external scan within PRD target; record results in `docs/benchmarks.md`.
- `gosec` and `govulncheck` clean in CI (`make security`).
- Contrast checked against WCAG AA; DESIGN.md updated with any changes.
- README "Getting started" verified step by step on a clean machine; screenshots of Overview and Asset detail added to README.
- Update ROADMAP.md Phase 1 status; list known limitations.

**Done when:** all exit criteria below are checked.

---

### Week 3 / Phase 1 exit checklist

- [x] All PRD Phase 1 functional requirements implemented or explicitly deferred in ROADMAP.md
- [x] PRD success criteria met (fixture accuracy 100%, public-site check, < 15 min setup, login and idempotency criteria, CBOM validates)
- [x] AWS policy JSON matches code (test); `semgrep --test` green; cross-source correlation golden test green
- [x] CI green: lint, unit, integration, contract, schema, gosec, govulncheck
- [ ] Docker image published on tag (the release workflow is in place and dry-run in CI; needs the first `v*` tag)
- [x] Docs current: README, ARCHITECTURE, DESIGN, GLOSSARY, decisions, cli.md, deploy.md, output-schema.md
