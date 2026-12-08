# TLS probe against public sites

A manual check that the `external.tls` probe agrees with what well-known sites
are publicly known to do. It is not run in CI: it connects to servers we do not
own, and their configuration changes.

**Recorded:** 2026-12-07, Go 1.26.11, probe groups
`X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, X25519, P-256, P-384`,
2 handshakes per second per host (11 handshakes per host).

To repeat it:

```bash
CRYPTOMAP_TEST_PUBLIC_HOSTS=www.cloudflare.com,www.github.com \
  go test -count=1 -run TestPublicSites -v ./internal/collector/external/tlsprobe/
```

## Hosts that support X25519MLKEM768

| Host | Negotiated | Groups supported | Versions | Chain |
|---|---|---|---|---|
| www.cloudflare.com | TLS1.3 X25519MLKEM768 | X25519MLKEM768, X25519, P-256, P-384 | TLS1.2, TLS1.3 | valid (3 certificates) |
| pq.cloudflareresearch.com | TLS1.3 X25519MLKEM768 | X25519MLKEM768, X25519, P-256, P-384 | TLS1.0, TLS1.1, TLS1.2, TLS1.3 | valid (3 certificates) |
| www.google.com | TLS1.3 X25519MLKEM768 | X25519MLKEM768, X25519, P-256 | TLS1.0, TLS1.1, TLS1.2, TLS1.3 | valid (3 certificates) |
| www.microsoft.com | TLS1.3 X25519MLKEM768 | X25519MLKEM768, X25519, P-256 | TLS1.2, TLS1.3 | valid (3 certificates) |
| www.apple.com | TLS1.3 X25519MLKEM768 | X25519MLKEM768, X25519, P-256 | TLS1.2, TLS1.3 | valid (2 certificates) |
| www.amazon.com | TLS1.3 X25519MLKEM768 | X25519MLKEM768, SecP256r1MLKEM768, X25519, P-256, P-384 | TLS1.0, TLS1.1, TLS1.2, TLS1.3 | valid (3 certificates) |
| www.nist.gov | TLS1.3 X25519MLKEM768 | X25519MLKEM768, P-256, P-384 | TLS1.2, TLS1.3 | valid (4 certificates) |
| www.bbc.co.uk | TLS1.3 X25519MLKEM768 | X25519MLKEM768, X25519, P-256, P-384 | TLS1.2, TLS1.3 | valid (3 certificates) |
| www.ietf.org | TLS1.3 X25519MLKEM768 | X25519MLKEM768, X25519, P-256, P-384 | TLS1.2, TLS1.3 | valid (4 certificates) |

## Hosts that do not

| Host | Negotiated | Groups supported | Versions | Chain |
|---|---|---|---|---|
| www.github.com | TLS1.3 X25519 | X25519, P-256 | TLS1.2, TLS1.3 | valid (3 certificates) |
| www.wikipedia.org | TLS1.3 X25519 | X25519, P-256 | TLS1.2, TLS1.3 | valid (4 certificates) |

## Shortfall

The task asks for three hosts without X25519MLKEM768; this run found two among
the eleven tried. Hybrid key exchange is now on by default at most large
providers, so classical-only examples among well-known sites are getting rare.
The classical case is covered in CI by the `nginx-classic` and `nginx-legacy`
fixtures. Add a third host here when one is known.
