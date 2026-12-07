# Risk Model

Cryptomap turns thousands of crypto uses into a short, ordered list. Three outputs:

1. **Findings** with a `risk_score` (0–100), `severity` and `wave`.
2. **Quick wins**: classical hygiene problems fixable today.
3. **Readiness score** (0–100) for the whole organization.

All weights, thresholds and defaults below live in `data/risk.yaml`, not in Go code, so they can be tuned without a release. Values shown are the initial settings.

## 1. PQ risk score

```
risk = 100 × U × E × D × C
```

| Factor | Meaning | Values |
|---|---|---|
| **U: urgency by purpose and secrecy lifetime** | How soon this breaks in a way that matters | see table 1a |
| **E: exposure** | Can an attacker record or reach it? | Internet 1.0 · Unknown 0.7 · Internal 0.5 |
| **D: migration difficulty, inverted to "doability"** | Rank cheap fixes higher within the same risk | Config change 1.0 · Library/code change 0.85 · Vendor/platform blocked 0.6 |
| **C: confidence** | How sure we are this is real and live | see table 1b |

### 1a. Urgency (U)

Based on Mosca's inequality: if *secrecy lifetime* + *migration time* > *years to a quantum computer*, the asset is already at risk. Phase 1 has no per-asset data classification yet, so it uses `secrecy_years = CRYPTOMAP_RISK_DEFAULT_SECRECY_YEARS` (and a per-source override, e.g. tagged `data-retention-years` on AWS resources).

| Purpose | Status | U |
|---|---|---|
| key-exchange, key-wrap, encryption (asymmetric) | vulnerable | `clamp((secrecy_years + migration_years) / horizon_years, 0.3, 1.0)` |
| signature on a long-lived root (CA cert valid > 5 years, code signing, KMS signing key) | vulnerable | 0.8 |
| signature, other (leaf certs, JWT) | vulnerable | 0.5 |
| unknown purpose (e.g. bare key generation in code) | vulnerable | 0.5 (treated as "signature, other") |
| any | weakened | 0.25 |
| any | unknown | 0.6 (needs review) |
| any | safe, hybrid | 0 (no PQ finding) |

Initial constants: `horizon_years = 10`, `migration_years = 3` (per purpose, configurable).

### 1b. Confidence (C)

| Evidence | C |
|---|---|
| Observed live (TLS/SSH handshake, cloud API config) | 1.0 |
| Config file in repo (nginx, Terraform, sshd) | 0.8 |
| Code call in non-test path, file modified within 2 years | 0.7 |
| Code call in non-test path, file older than 2 years | 0.5 |
| Code call in test/vendor/example path (`CRYPTOMAP_CODE_LOW_CONFIDENCE_GLOBS`) | 0.2 |
| Multiple independent sources agree | max of sources + 0.1 (cap 1.0) |

### 1c. Severity bands

| risk | severity |
|---|---|
| ≥ 70 | Critical |
| 50–69 | High |
| 30–49 | Medium |
| 10–29 | Low |
| < 10 | Info |

## 2. Waves

| Wave | Rule |
|---|---|
| **Now** | Fix is a configuration change under the customer's control: enable hybrid groups on nginx/LB/CDN, switch ELB SSL policy to a PQ policy, enable `mlkem768x25519-sha256` in OpenSSH, upgrade KMS key spec for new keys |
| **Next** | Requires code or library change: upgrade OpenSSL/BoringSSL/BouncyCastle/Go, replace RSA calls, change JWT algorithm |
| **Blocked** | Depends on a vendor or ecosystem: public WebPKI PQ certificates, managed services without PQ options, third-party SaaS |

The wave is assigned by the finding rule (each rule declares its wave), not computed.

## 3. Finding rules (Phase 1)

| Rule ID | Trigger | Wave | Recommendation (template) |
|---|---|---|---|
| `pq.kex.classical-only` | Endpoint supports no hybrid/PQ group | Now | Enable X25519MLKEM768 (nginx: `ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;` with OpenSSL ≥ 3.5; AWS ELB: a PQ TLS policy; CDN: enable PQ) |
| `pq.kex.draft-kyber` | Supports only X25519Kyber768Draft00 | Now | Replace draft Kyber with standardized X25519MLKEM768 |
| `pq.ssh.classical-kex` | SSH server offers no PQ hybrid KEX | Now | Upgrade OpenSSH ≥ 9.9 and prefer `mlkem768x25519-sha256` |
| `pq.cert.classical` | Public endpoint cert key/signature vulnerable | Blocked | Track WebPKI PQ certificate availability; ensure automated renewal (crypto agility) |
| `pq.kms.asym-key` | KMS RSA/ECC key | Next | For signing: plan ML-DSA keys (KMS supports ML_DSA_*); for encryption: use symmetric KMS keys or envelope encryption |
| `pq.lb.classical-policy` | ELB listener policy without PQ | Now | Switch to an AWS PQ TLS security policy |
| `pq.code.asym-call` | Code uses RSA/ECC/DH directly | Next | Abstract behind a crypto-agility layer; migrate to ML-KEM / ML-DSA or hybrids via a vetted library |
| `pq.jwt.classical-alg` | JWT configured with RS*/ES*/PS* | Next | Track IdP/library support for ML-DSA JWS; centralize signing config |
| `pq.dep.no-pq-support` | Crypto library below PQ-capable version | Next | Upgrade to version listed in `crypto-libraries.yaml` |
| `pq.unknown` | Unknown algorithm or custom crypto | Next | Manual review |

## 4. Quick wins (classical hygiene)

These are not quantum issues but are high value today and give the product immediate usefulness. Scored separately with fixed severities.

| Rule ID | Trigger | Severity |
|---|---|---|
| `hygiene.cert.expired` | Certificate expired | Critical |
| `hygiene.cert.expiring` | Expires within `CRYPTOMAP_CERT_EXPIRY_WARN_DAYS` | High |
| `hygiene.tls.legacy-version` | TLS 1.0 or 1.1 accepted | High |
| `hygiene.tls.no-tls13` | TLS 1.3 not supported (also blocks PQ hybrid) | Medium |
| `hygiene.cert.weak-key` | RSA < 2048 | High |
| `hygiene.cert.sha1-sig` | SHA-1 signature in chain (excluding roots) | High |
| `hygiene.cert.self-signed-public` | Self-signed cert on internet endpoint | Medium |
| `hygiene.ssh.weak-algos` | SSH offers ssh-dss, diffie-hellman-group1, CBC ciphers, hmac-md5 | Medium |
| `hygiene.code.broken-algo` | MD5/SHA-1/DES/RC4 used for security in code | Medium |
| `hygiene.kms.rotation-off` | Symmetric KMS key rotation disabled | Low |

## 5. Readiness score

```
readiness = 100 × (1 − Σ(risk_i × w_i) / Σ(100 × w_i))   over all assets with crypto
w_i = 1.0 for Internet, 0.6 for Unknown, 0.4 for Internal
```

Each asset contributes its **highest open PQ finding's risk** (0 if none). The score is also shown per source (domain / AWS / code) and per surface. Show the trend across scan runs.

Note: this score answers "how much risk remains", so a small estate with one critical public endpoint scores low. That is intended.

## 6. Test cases (must be unit-tested)

| Input | Expected |
|---|---|
| Internet endpoint, supports only X25519 + P-256, live | `pq.kex.classical-only`, U=1.0 (secrecy 10, migration 3, horizon 10 → clamp 1.0), E=1, D=1, C=1 → risk 100, Critical, Now |
| Same endpoint, also supports X25519MLKEM768 | no `pq.kex` finding |
| KMS RSA_2048 SIGN_VERIFY key, internal | `pq.kms.asym-key`, U=0.8, E=0.5, D=0.85, C=1 → 34, Medium, Next |
| `rsa.GenerateKey` in `internal/auth/keys.go`, modified 3 months ago | purpose cannot be inferred from key generation → treated as "signature, other" U=0.5; E=0.7 (code = Unknown exposure); D=0.85; C=0.7 → 20.8, Low, Next |
| Same call in `testdata/` | C=0.2 → ≈ 6, Info |
| Cert expiring in 10 days, warn days 30 | `hygiene.cert.expiring`, High |
