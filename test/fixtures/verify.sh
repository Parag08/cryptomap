#!/bin/sh
# Checks that each running fixture behaves as README.md says, using the
# OpenSSL 3.5 client inside the nginx-pq container (the host's may be older).
# Run with `make fixtures-verify` after `make fixtures-up`.
set -u
cd "$(dirname "$0")"

failed=0
client() { docker compose exec -T nginx-pq sh -c "$1" 2>&1; }
# connect <host> <s_client options>: prints the handshake summary and certificate.
connect() { client "openssl s_client -connect $1:443 -servername $1 $2 </dev/null"; }
cert() { client "openssl s_client -connect $1:443 -cipher DEFAULT:@SECLEVEL=0 </dev/null 2>/dev/null | openssl x509 -noout $2"; }

check() { # check <description> <expected pattern> <output>
    if printf '%s' "$3" | grep -Eq "$2"; then
        echo "ok    $1"
    else
        echo "FAIL  $1 (wanted /$2/)"
        failed=1
    fi
}
refuse() { # refuse <description> <output>: the handshake must not complete
    if printf '%s' "$2" | grep -Eq 'Cipher is \(NONE\)|handshake failure|alert|no protocols available|errno'; then
        echo "ok    $1"
    else
        echo "FAIL  $1 (the handshake completed)"
        failed=1
    fi
}

# nginx-pq
check "nginx-pq negotiates X25519MLKEM768 by default" 'group: X25519MLKEM768' "$(connect nginx-pq '-tls1_3')"
check "nginx-pq accepts classical X25519" 'Peer Temp Key: X25519,' "$(connect nginx-pq '-tls1_3 -groups X25519')"
check "nginx-pq has an ECDSA P-256 key" 'ASN1 OID: prime256v1' "$(cert nginx-pq -text)"
check "nginx-pq sends leaf and CA" 'CN ?= ?Cryptomap fixture CA' "$(connect nginx-pq '-showcerts')"
refuse "nginx-pq refuses TLS 1.1" "$(connect nginx-pq '-tls1_1 -cipher DEFAULT:@SECLEVEL=0')"

# nginx-classic
refuse "nginx-classic refuses X25519MLKEM768" "$(connect nginx-classic '-tls1_3 -groups X25519MLKEM768')"
check "nginx-classic negotiates X25519" 'Peer Temp Key: X25519,' "$(connect nginx-classic '-tls1_3')"
check "nginx-classic accepts P-256" 'Peer Temp Key: ECDH, prime256v1' "$(connect nginx-classic '-tls1_3 -groups P-256')"
check "nginx-classic has an RSA-2048 key" 'Public-Key: \(2048 bit\)' "$(cert nginx-classic -text)"
check "nginx-classic is signed with SHA-256" 'Signature Algorithm: ecdsa-with-SHA256' "$(cert nginx-classic -text)"

# nginx-legacy
check "nginx-legacy accepts TLS 1.0" 'Protocol *: TLSv1$' "$(connect nginx-legacy '-tls1 -cipher DEFAULT:@SECLEVEL=0')"
check "nginx-legacy accepts TLS 1.1" 'Protocol *: TLSv1\.1' "$(connect nginx-legacy '-tls1_1 -cipher DEFAULT:@SECLEVEL=0')"
refuse "nginx-legacy refuses TLS 1.3" "$(connect nginx-legacy '-tls1_3')"
check "nginx-legacy has an RSA-1024 key" 'Public-Key: \(1024 bit\)' "$(cert nginx-legacy -text)"
check "nginx-legacy is signed with SHA-1" 'Signature Algorithm: sha1WithRSAEncryption' "$(cert nginx-legacy -text)"
check "nginx-legacy is self-signed" 'self-signed|self signed' "$(connect nginx-legacy '-cipher DEFAULT:@SECLEVEL=0')"
check "nginx-legacy expires within 5 days" 'Certificate will expire' "$(cert nginx-legacy '-checkend 432001')"
check "nginx-legacy is still valid for 4 days" 'Certificate will not expire' "$(cert nginx-legacy '-checkend 345600')"

exit $failed
