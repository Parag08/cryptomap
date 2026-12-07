# Week 2: Postgres, AWS Connector, Code Scanner

**Goal:** persistent storage, plus two more collectors. `cryptomap scan aws` and `cryptomap scan repo` work from the CLI, results from all three sources correlate into one asset set, and every scan is stored in Postgres when running against a database.

**End-of-week demo:** scan the fixtures + a mocked AWS account + the sample repos into Postgres; show one certificate asset that was seen by the TLS probe and by ACM (correlated); show code findings with file/line evidence.

---

## W2-01 Postgres store

- Goose migrations in `migrations/` implementing ARCHITECTURE §5.2 (embedded with `embed.FS`; `cryptomap migrate up|down|status`).
- `sqlc` queries in `internal/store/postgres/queries/`; generated code committed; `make generate` regenerates.
- `internal/store/postgres` passes the shared `storetest` conformance suite using `testcontainers-go`.
- Upserts keyed by natural keys; `first_seen` kept, `last_seen` updated.
- Findings no longer observed in a completed scan of the same source → `Resolved`.

**Done when:** conformance suite green on both stores; migration up/down round-trip test.

## W2-02 Scan runs and job queue

- `scan_runs` lifecycle: queued → running → succeeded / failed / partial (some errors).
- `river` workers: `scan.domain`, `scan.aws`, `scan.repo`; concurrency from config.
- Collector errors stored per scan run (`counts.errors`, first N error messages).
- CLI `--db` flag (or `CRYPTOMAP_DATABASE_URL` present) persists results instead of memory store.

**Done when:** integration test enqueues a domain scan against fixtures and asserts stored assets/findings; a killed worker leaves the run retryable.

## W2-03 Connector credential encryption

- `internal/secrets`: AES-256-GCM with key from `CRYPTOMAP_SECRET_KEY` (base64, must decode to 32 bytes; startup error otherwise); random nonce per value; key-id prefix for future rotation.
- Used for `sources.config_encrypted`.

**Done when:** round-trip, tamper-detection and wrong-key tests pass; no secret appears in logs (test with a log capture).

## W2-04 AWS connector

- Auth: `--profile` (default credential chain) or `--role-arn` + `--external-id` via STS AssumeRole.
- Region enumeration via `ec2:DescribeRegions` filtered by `CRYPTOMAP_AWS_REGIONS`.
- Sub-collectors (each its own file, each emits observations per ARCHITECTURE §5.3): `kms`, `acm`, `elbv2` (resolve policies with `DescribeSSLPolicies`, cache per region), `cloudfront` (global), `apigateway` (v1 + v2 custom domains), `iam` server certs (parse PEM body for key algorithm).
- Pagination everywhere; per-region errors recorded, not fatal; AWS SDK retry config from env.
- Owner from tags listed in `CRYPTOMAP_AWS_OWNER_TAG_KEYS`.
- `deploy/aws/readonly-policy.json`: the minimal list of actions actually called (keep in sync; a unit test greps the code for SDK calls and checks the policy contains them).
- Define an interface per AWS client so tests use fakes; record realistic API responses in `test/golden/aws/`.

**Done when:** unit tests with fakes cover every sub-collector, pagination and region failure; classification of every KMS/ACM enum value in CLASSIFICATION.md; optional LocalStack smoke test if the services used are available in LocalStack's free tier (skip otherwise).

## W2-05 Semgrep rule pack

- `rules/semgrep/{go,java,python,js}.yaml`. Each rule has `metadata: {algorithm, purpose, cryptomap_rule}`. Cover at least:
  - Go: `rsa.GenerateKey`, `rsa.EncryptOAEP/PKCS1v15`, `rsa.Sign*`, `ecdsa.GenerateKey/Sign*`, `ecdh.P256()/X25519()`, `ed25519.GenerateKey/Sign`, `elliptic.P*`, `dsa.*`, `md5.*`, `sha1.*`, `des.*`, `rc4.*`, `tls.Config{CurvePreferences|MinVersion}`, `mlkem.*` (as safe).
  - Java: `KeyPairGenerator.getInstance("RSA"|"EC"|"DSA"|"DH")`, `Cipher.getInstance("RSA/...")`, `Signature.getInstance("SHA256withRSA"|"SHA256withECDSA"...)`, `KeyAgreement.getInstance("ECDH"|"DH")`, `MessageDigest.getInstance("MD5"|"SHA-1")`, BouncyCastle ML-KEM/ML-DSA (safe).
  - Python: `cryptography` (`rsa.generate_private_key`, `ec.generate_private_key`, `ec.ECDH`, `padding.OAEP`), PyCryptodome (`RSA.generate`, `ECC.generate`), `hashlib.md5/sha1`, PyJWT `algorithm=`.
  - JS/TS: `crypto.generateKeyPair(Sync)('rsa'|'ec'|'ed25519'|'x25519')`, `crypto.publicEncrypt`, `createSign`, `createECDH`, `createHash('md5'|'sha1')`, `jsonwebtoken.sign(..., {algorithm})`, `jose` alg strings, WebCrypto `subtle.generateKey({name:'RSA-OAEP'|'ECDSA'|'ECDH'})`.
  - Config (`config.yaml` or Go parsers): nginx `ssl_ecdh_curve`, `ssl_protocols`; `sshd_config` `KexAlgorithms`, `HostKeyAlgorithms`; Terraform `aws_lb_listener.ssl_policy`, `aws_kms_key.customer_master_key_spec`, `aws_acm_certificate.key_algorithm`.
- `test/repos/` contains one small sample repo per language with a `expected.yaml` of exact matches.

**Done when:** `semgrep --test` passes for every rule file (Semgrep's rule-test annotations), and the Go collector test asserts `expected.yaml` for each sample repo.

## W2-06 Code collector

- Input: local path, or GitHub (`CRYPTOMAP_GITHUB_TOKEN`; org → list repos; shallow clone default branch to a temp dir; always delete).
- Runs Semgrep subprocess with timeout; parses JSON; emits `CodeMatch` with repo, commit SHA, path, line, rule, snippet (≤ 5 lines), language, file mtime from `git log -1 --format=%ct -- <path>`.
- Secret redaction on snippets (PEM blocks, long base64/hex, `password=` / `secret=` / `token=` values).
- Low-confidence globs from config.

**Done when:** sample repos produce expected matches; a snippet containing a fake PEM private key is redacted (test); temp dirs removed even on failure (test).

## W2-07 Dependency scanner

- Parsers: `go.mod`, `package-lock.json`, `pnpm-lock.yaml`, `yarn.lock` (v1 + berry), `requirements.txt`, `poetry.lock`, `pom.xml`, `build.gradle(.kts)` (best effort, regex for declared versions).
- `data/crypto-libraries.yaml`: package → ecosystem, min version with ML-KEM/ML-DSA support, notes. Seed with OpenSSL bindings, BouncyCastle (`org.bouncycastle:bcprov-*`), `cryptography`, `pycryptodome`, `liboqs-*`, Go toolchain version from `go.mod` `go`/`toolchain` directive, `node-forge`, `jose`, `jsonwebtoken`. Each entry cites its source (release notes URL) in a comment; verify versions against the projects' release notes during implementation.
- Emits `Dependency` observations; rule `pq.dep.no-pq-support`.

**Done when:** each parser has fixture tests; unknown versions handled gracefully.

## W2-08 Normalize/correlate/risk for AWS + code

- Normalizers for all AWS and code observation kinds.
- Correlation rules 1–4 from ARCHITECTURE §5.4 (ACM ↔ TLS-probe cert by SPKI; LB ↔ endpoint by CNAME; exposure rules).
- Risk rules: `pq.kms.asym-key`, `pq.lb.classical-policy`, `pq.code.asym-call`, `pq.jwt.classical-alg`, `pq.dep.no-pq-support`, `pq.unknown`, `hygiene.code.broken-algo`, `hygiene.kms.rotation-off`.

**Done when:** all RISK_MODEL §6 test cases pass; cross-source golden test (fixtures + fake AWS whose ACM cert is the same as `nginx-classic`'s) shows one correlated certificate asset with evidence from both sources.

## W2-09 CLI `scan aws` and `scan repo`

- Same flags/output conventions as `scan domain`.
- `cryptomap scan all --config scan.yaml` runs multiple sources and correlates them in one report.

**Done when:** documented in `docs/cli.md` with examples; end-of-week demo works.

---

### Week 2 exit checklist

- [ ] Postgres + memory stores pass conformance
- [ ] AWS policy JSON matches code (test)
- [ ] `semgrep --test` green, sample repos match `expected.yaml`
- [ ] Cross-source correlation golden test green
- [ ] `.env.example` updated; docs updated for any changed decision
