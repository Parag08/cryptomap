# Scan fixtures

Local targets that the collectors' integration tests scan. Each one has a known configuration, so a test can state exactly what Cryptomap must report for it.

```bash
make fixtures-up       # build and start; waits until every fixture is healthy
make fixtures-verify   # check each fixture against the tables below with the OpenSSL and OpenSSH clients
make fixtures-down     # stop and remove
```

Keys, certificates and SSH host keys are generated (`certs/generate.sh`, `ssh-keygen -A`) each time a container starts. Nothing is committed or stored in an image, and the 5-day certificate is always fresh. Restart the fixtures (`make fixtures-down fixtures-up`) if they have been running for more than four days.

## Addresses

Ports are bound to loopback only. Tests that scan from the host use these addresses; set the variable to move a port that is taken.

| Fixture | Address | Variable | Name in the certificate |
|---|---|---|---|
| `nginx-pq` | `127.0.0.1:18443` | `FIXTURE_NGINX_PQ_PORT` | `pq.fixture.test` |
| `nginx-classic` | `127.0.0.1:18444` | `FIXTURE_NGINX_CLASSIC_PORT` | `classic.fixture.test` |
| `nginx-legacy` | `127.0.0.1:18445` | `FIXTURE_NGINX_LEGACY_PORT` | `legacy.fixture.test` |
| `openssh-new` | `127.0.0.1:18022` | `FIXTURE_OPENSSH_NEW_PORT` | none (SSH host keys) |
| `openssh-old` | `127.0.0.1:18023` | `FIXTURE_OPENSSH_OLD_PORT` | none (SSH host keys) |
| `postfix` | `127.0.0.1:18025` (smtp), `127.0.0.1:18587` (submission) | `FIXTURE_POSTFIX_SMTP_PORT`, `FIXTURE_POSTFIX_SUBMISSION_PORT` | `mail.fixture.test` |

Every certificate also names `localhost` and `127.0.0.1`. None is trusted by the system store: `nginx-pq` and `nginx-classic` are signed by a throwaway CA created in the container, and `nginx-legacy` is self-signed. A probe must record the chain and the validation error, not fail.

## Expected classification

Statuses are the ones in [docs/CLASSIFICATION.md](../../docs/CLASSIFICATION.md); waves and hygiene rules are in [docs/RISK_MODEL.md](../../docs/RISK_MODEL.md).

### `nginx-pq`: post-quantum ready

nginx on OpenSSL 3.5, `ssl_ecdh_curve X25519MLKEM768:X25519`, TLS 1.2 and 1.3.

| What | Observed | Canonical id | Status |
|---|---|---|---|
| Negotiated group (default handshake from a PQ-capable client) | X25519MLKEM768 | `x25519mlkem768` | hybrid |
| Supported groups | X25519MLKEM768, X25519 | `x25519mlkem768`, `ecdhe-x25519` | hybrid, vulnerable |
| **Endpoint key-exchange status** | | | **hybrid** |
| Leaf public key | ECDSA P-256 | `ecdsa` (P-256) | vulnerable |
| Leaf signature | ecdsa-with-SHA256 (signed by the P-384 fixture CA) | `ecdsa` | vulnerable |
| CA public key and signature | ECDSA P-384, ecdsa-with-SHA384 | `ecdsa` (P-384) | vulnerable |
| TLS versions | 1.2, 1.3 | | no hygiene finding |

Expected findings: no `pq.kex.classical-only`. `pq.cert.classical` only (wave Blocked on a public endpoint).

### `nginx-classic`: classical only

`ssl_ecdh_curve X25519:prime256v1`, TLS 1.2 and 1.3.

| What | Observed | Canonical id | Status |
|---|---|---|---|
| Negotiated group | X25519 | `ecdhe-x25519` | vulnerable |
| Supported groups | X25519, P-256. X25519MLKEM768 is refused | `ecdhe-x25519`, `ecdhe-p256` | vulnerable |
| **Endpoint key-exchange status** | | | **vulnerable** |
| Leaf public key | RSA 2048 | `rsa` (2048) | vulnerable |
| Leaf signature | ecdsa-with-SHA256 (signed by the P-384 fixture CA) | `ecdsa` | vulnerable |
| TLS versions | 1.2, 1.3 | | no hygiene finding |

Expected findings: `pq.kex.classical-only` (wave Now) and `pq.cert.classical`.

### `nginx-legacy`: classically weak

TLS 1.0, 1.1 and 1.2 only; `ssl_ciphers DEFAULT:@SECLEVEL=0`.

| What | Observed | Canonical id | Status |
|---|---|---|---|
| Negotiated group | X25519 (TLS 1.2) | `ecdhe-x25519` | vulnerable |
| Supported groups | X25519, P-256 | `ecdhe-x25519`, `ecdhe-p256` | vulnerable |
| **Endpoint key-exchange status** | | | **vulnerable** |
| Leaf public key | RSA 1024 | `rsa` (1024) | vulnerable; `hygiene.cert.weak-key` |
| Leaf signature | sha1WithRSAEncryption, self-signed | `rsa`, hash `sha1` | vulnerable; `hygiene.cert.sha1-sig`, `hygiene.cert.self-signed-public` |
| Certificate expiry | 5 days after the container started | | `hygiene.cert.expiring` |
| TLS versions | 1.0, 1.1, 1.2. TLS 1.3 is refused | | `hygiene.tls.legacy-version`, `hygiene.tls.no-tls13` |

Expected findings: everything `nginx-classic` has, plus the six hygiene findings above.

Note for the Go probe: `crypto/tls` only offers TLS 1.0 and 1.1 when `MinVersion` is lowered, and Go clients refuse RSA keys under 1024 bits; 1024 itself is accepted.

### `openssh-new`: post-quantum ready SSH

OpenSSH 10 (Alpine 3.22) with its default algorithms. Probed with the SSH probe; nobody can log in.

| What | Observed | Status |
|---|---|---|
| Key exchange | `mlkem768x25519-sha256`, `sntrup761x25519-sha512`, then classical curve25519 and ECDH | hybrid |
| Host keys | `ssh-ed25519`, `rsa-sha2-*`, `ecdsa-sha2-nistp256` | vulnerable |
| Ciphers, MACs | ChaCha20-Poly1305, AES-GCM, AES-CTR; HMAC-SHA2, UMAC | no hygiene finding |

Expected findings: none. (`ext-info-s` and `kex-strict-s-v00@openssh.com` in the kex list are signalling, not algorithms.)

### `openssh-old`: classical and weak SSH

OpenSSH 7.7 (Alpine 3.8, end of life; used only because later releases dropped these algorithms), configured in `openssh/old.conf`.

| What | Observed | Status |
|---|---|---|
| Key exchange | `curve25519-sha256`, `diffie-hellman-group14-sha1`, `diffie-hellman-group1-sha1` | vulnerable |
| Host keys | `ssh-rsa`, `rsa-sha2-*`, `ssh-dss` | vulnerable |
| Ciphers | `aes256-ctr`, `aes128-cbc`, `3des-cbc` | |
| MACs | `hmac-sha2-256`, `hmac-sha1`, `hmac-md5` | |

Expected findings: `pq.ssh.classical-kex` (wave Now) and `hygiene.ssh.weak-algos` (`ssh-dss`, group1, CBC, `hmac-md5`).

### `postfix`: mail with classical STARTTLS

Postfix on OpenSSL 3.5, ports 25 (STARTTLS optional) and 587 (STARTTLS required), groups X25519 and P-256, TLS 1.2 and 1.3. It relays and delivers nothing.

| What | Observed | Status |
|---|---|---|
| STARTTLS | offered on both ports | |
| Negotiated group | X25519 | vulnerable |
| Supported groups | X25519, P-256. X25519MLKEM768 is refused | vulnerable |
| Leaf public key | RSA 2048, signed by the P-384 fixture CA | vulnerable |

Expected findings on each port: `pq.kex.classical-only` (wave Now); `pq.cert.classical` on the certificate.
