# Algorithm Classification

Every `CryptoUse` gets one **quantum status**. The rules live in `data/algorithms.yaml`; Go code loads the registry and never hard-codes algorithm lists. This document defines the taxonomy and the initial contents of that file.

## Quantum status values

| Status | Meaning | Examples |
|---|---|---|
| `vulnerable` | Broken by a cryptographically relevant quantum computer (Shor) | RSA (any size), ECDH/ECDHE, ECDSA, EdDSA, X25519/X448 alone, DH, DSA |
| `weakened` | Security roughly halved (Grover); acceptable short-term, migrate when convenient | AES-128, SHA-224, 3DES (also classically weak) |
| `safe` | Considered quantum-resistant at its parameter set | AES-256, ChaCha20-Poly1305*, SHA-256+, SHA-3, HMAC-SHA-256+, ML-KEM, ML-DSA, SLH-DSA, FN-DSA, LMS/XMSS |
| `hybrid` | Classical + PQ combined; secure if either component holds. **Current best practice for key exchange** | X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, mlkem768x25519-sha256, sntrup761x25519-sha512 |
| `unknown` | Unrecognized or custom construction; needs human review | Anything not in the registry, homegrown crypto |

\* ChaCha20 uses a 256-bit key, so it is `safe`.

Status is about quantum resistance only. Classical weakness (SHA-1, RSA-1024, TLS 1.0) is handled separately by **hygiene rules** in [RISK_MODEL.md](RISK_MODEL.md).

## Purpose values

`key-exchange`, `signature`, `encryption`, `hash`, `key-wrap`, `mac`, `unknown`. An entry with several purposes (`rsa`) leaves the choice to the context.

Purpose matters for urgency: `key-exchange` and `key-wrap` protecting long-lived data are exposed to harvest-now-decrypt-later **today**; `signature` becomes urgent only when a quantum computer exists, except for long-lived roots.

## `data/algorithms.yaml` format

```yaml
version: 1
algorithms:
  - id: x25519mlkem768
    family: hybrid-kem
    purpose: key-exchange
    status: hybrid
    aliases:                       # every spelling collectors may emit
      - X25519MLKEM768
      - "0x11ec"                   # TLS NamedGroup codepoint; decimal 4588 resolves too
    standards: [FIPS-203, draft-ietf-tls-ecdhe-mlkem]
    recommendation: "Already quantum-safe for key exchange. Keep."
  - id: ecdhe-x25519
    family: ecdh
    purpose: key-exchange
    status: vulnerable
    aliases: [X25519, curve25519-sha256, "curve25519-sha256@libssh.org", "0x001d"]
    recommendation: "Enable hybrid X25519MLKEM768 alongside X25519."
  - id: rsa
    family: rsa
    purpose: [signature, encryption, key-wrap]   # purpose decided by context
    status: vulnerable
    parameterized: bits            # rsa-2048, rsa-3072, rsa-4096 normalize to this entry
    aliases: [rsaEncryption, ssh-rsa, rsa-sha2-256, rsa-sha2-512, RS256, RS384, RS512, PS256]
    prefixes: [RSA_SIGN_]          # any spelling starting with this
    alias_params: {RSA_2048: 2048, RSA_3072: 3072, RSA_4096: 4096}   # aliases that carry the key size
    recommendation: "Plan migration to ML-DSA (signatures) or ML-KEM (key transport). RSA-3072+ is acceptable classically until migration."
```

The normalizer resolves a collector's raw string through `aliases` (case-insensitive) to a canonical `id`. Anything unresolved becomes `unknown` with the raw string kept, and is logged once per spelling so the registry can be extended.

Rules the loader (`internal/core/classify`) applies:

- An `id` always resolves to itself, so it need not be repeated under `aliases`.
- A TLS codepoint is listed once, in hex. `0x11ec`, `0x11EC` and decimal `4588` all resolve to it.
- `prefixes` match any spelling that starts with them (`TLS_RSA_WITH_`, `SLH-DSA-`). An exact alias wins over a prefix, and the longest prefix wins.
- `parameterized: bits` or `curve` marks an entry whose key size or curve varies. The value comes from the collector's hint (a certificate's measured key size) or, failing that, from `alias_params`. Curve spellings are mapped to one name by the top-level `curves:` list.
- The top-level `markers:` list names values that appear in a protocol's algorithm lists but are signalling, not algorithms (SSH `ext-info-s`, `kex-strict-s-v00@openssh.com`). Normalizers skip them, so they do not become `unknown` findings.
- `hygiene: low | broken` marks classical weakness and `deprecated: true` marks a pre-standard draft; the finding rules use both.
- `primitive` and `nist_level` are read only by the CBOM export. `primitive` is the CycloneDX 1.6 primitive (`kem`, `ae`, `block-cipher`, `stream-cipher`, `pke`, ...) for an entry whose purpose does not say it; without it a key exchange is `key-agree`, and a signature, hash or MAC is itself. `nist_level` is the NIST post-quantum security category, 1 to 5. An entry with status `vulnerable` and no level is exported as level 0.
- Startup fails, listing every problem, on a duplicate id, a duplicate alias or prefix, or an unknown status, purpose or field.
- `version` must be raised whenever a status changes; it is stored with every crypto use.

## Initial registry contents (minimum for Phase 1)

### Key exchange (TLS groups, SSH KEX)

| Canonical id | Status | Aliases to include |
|---|---|---|
| `x25519mlkem768` | hybrid | X25519MLKEM768, 0x11ec |
| `secp256r1mlkem768` | hybrid | SecP256r1MLKEM768, 0x11eb |
| `secp384r1mlkem1024` | hybrid | SecP384r1MLKEM1024, 0x11ed |
| `x25519kyber768draft00` | hybrid (deprecated draft; flag for upgrade) | X25519Kyber768Draft00, 0x6399 |
| `mlkem768x25519-sha256` | hybrid | mlkem768x25519-sha256 (OpenSSH ≥ 9.9) |
| `sntrup761x25519-sha512` | hybrid | sntrup761x25519-sha512, sntrup761x25519-sha512@openssh.com |
| `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384` | hybrid | the NIST-curve hybrids of draft-ietf-sshm-mlkem-hybrid-kex |
| `mlkem512`, `mlkem768`, `mlkem1024` | safe | ML-KEM-*, 0x0200, 0x0201, 0x0202 |
| `ecdhe-x25519` | vulnerable | X25519, curve25519-sha256(@libssh.org), 0x001d |
| `ecdhe-x448` | vulnerable | X448, 0x001e |
| `ecdh` (curve not known, from code) | vulnerable | ECDH, ECDHE, ECDH-ES |
| `ecdhe-p256` / `-p384` / `-p521` | vulnerable | P-256, secp256r1, prime256v1, ecdh-sha2-nistp256, 0x0017 (etc.) |
| `dh` | vulnerable | ffdhe2048…, diffie-hellman-group14-sha256, group16, group18, group-exchange |
| `rsa-kex` | vulnerable | TLS_RSA_* cipher suites (static RSA key transport) |

### Signatures and public keys

| Canonical id | Status | Aliases |
|---|---|---|
| `rsa` (+bits) | vulnerable | rsaEncryption, sha256WithRSAEncryption, ssh-rsa, rsa-sha2-*, RS256/384/512, PS256/384/512, RSA_2048/3072/4096, RSA_SIGN_*, SHA256WITHRSA (ACM) |
| `ecdsa` (+curve) | vulnerable | ecdsa-with-SHA256/384/512, ecdsa-sha2-nistp*, ES256/384/512, EC_prime256v1, ECC_NIST_P256/P384/P521, ECC_SECG_P256K1 |
| `ed25519` / `ed448` | vulnerable | ssh-ed25519, Ed25519, EdDSA |
| `dsa` | vulnerable | ssh-dss, DSA |
| `ml-dsa-44/65/87` | safe | ML-DSA-*, ML_DSA_44/65/87, id-ml-dsa-* |
| `slh-dsa` | safe | SLH-DSA-* (every parameter set, by prefix), SPHINCS+ |
| `fn-dsa` (+bits) | safe | FN-DSA, Falcon, FN-DSA-512/1024, Falcon-512/1024 |
| `lms`, `xmss` | safe | LMS, HSS, XMSS |
| `composite-mldsa` | hybrid | composite ML-DSA + ECDSA/RSA names (`id-MLDSA44-*`, `id-MLDSA65-*`, `id-MLDSA87-*`) |

### Symmetric, hash, MAC

| Canonical id | Status |
|---|---|
| `aes-128-*` (gcm, cbc, ccm, ctr) | weakened |
| `aes-192-*`, `aes-256-*` | safe |
| `chacha20-poly1305` | safe |
| `3des`, `des`, `rc4` | weakened (and hygiene: broken classically) |
| `md5`, `sha1` | weakened (and hygiene: broken classically) |
| `sha224` | weakened |
| `sha256`, `sha384`, `sha512`, `sha3-*` | safe |
| `hmac-sha1` | safe; hygiene: low |
| `hmac-md5` | safe; hygiene: broken |
| `umac-64` | weakened (64-bit tag); hygiene: low |
| `umac-128` | safe |
| `hmac-sha256+` | safe |

### AWS-specific values

| AWS value | Canonical |
|---|---|
| KMS `SYMMETRIC_DEFAULT` | aes-256-gcm, safe |
| KMS `RSA_2048/3072/4096` | rsa (+bits), vulnerable |
| KMS `ECC_NIST_P256/P384/P521`, `ECC_SECG_P256K1` | ecdsa (+curve), vulnerable |
| KMS `ECC_NIST_EDWARDS25519` | ed25519, vulnerable |
| KMS `SM2` (China regions) | sm2, vulnerable |
| KMS `ML_DSA_44/65/87` | ml-dsa-*, safe |
| KMS `ML_KEM_512/768/1024` | mlkem*, safe |
| KMS `HMAC_*` | hmac-sha*, safe |
| ACM `RSA_1024/2048/3072/4096` | rsa (+bits), vulnerable |
| ACM `EC_prime256v1/secp384r1/secp521r1` | ecdsa (+curve), vulnerable |
| ELBv2 policy containing PQ (e.g. names with `-PQ-`) | key exchange hybrid (AWS `DescribeSSLPolicies` does not expose key-exchange groups; confirm negotiated groups via the external TLS probe) |

These are every value of the SDK's `kms` `KeySpec` and `acm` `KeyAlgorithm` enums. A test in `internal/collector/aws` resolves each one, so an SDK upgrade that adds a value fails until it has an alias here.

## Context and how status is applied

| Context | Example | How status is derived |
|---|---|---|
| `negotiated` | TLS default handshake chose X25519 | Status of the negotiated group |
| `supported` | Server accepts X25519MLKEM768 in per-group probe | Recorded per group; the **endpoint's key-exchange status** is `hybrid` if any hybrid/PQ group is supported, otherwise `vulnerable` |
| `cert-key` | Leaf certificate public key is ECDSA P-256 | `vulnerable` (signature purpose) |
| `cert-sig` | Certificate signed with sha256WithRSAEncryption | `vulnerable` |
| `configured` | KMS key spec, LB policy, nginx `ssl_ecdh_curve` | Status of the configured algorithm |
| `code-call` | `rsa.GenerateKey(rand.Reader, 2048)` | Status of the algorithm; confidence lowered per RISK_MODEL |
| `dependency` | `openssl 3.0.13` | No direct status; produces a hygiene/readiness finding if below PQ minimum version |

## Known limits to surface in the UI

- A server that supports a hybrid group but whose clients (internal callers) don't will still negotiate classically. Phase 1 can only see what the server supports.
- Public WebPKI certificates are not yet available with PQ signatures. Certificate findings on public endpoints are therefore `Blocked` wave (see RISK_MODEL) rather than `Now`.
