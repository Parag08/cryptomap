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

# openssh-new and openssh-old: the server's offer, read from the client's debug log.
ssh_offer() { # ssh_offer <host>: the client never authenticates; it only logs the KEXINIT
    docker compose exec -T openssh-new sh -c "ssh -vv -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o KexAlgorithms=+diffie-hellman-group1-sha1,diffie-hellman-group14-sha1 -o HostKeyAlgorithms=+ssh-rsa nobody@$1 true" 2>&1
}
new=$(ssh_offer openssh-new)
check "openssh-new offers mlkem768x25519-sha256 in its kex list" 'KEX algorithms: .*mlkem768x25519-sha256' "$(printf '%s' "$new" | sed -n '/peer server KEXINIT/,/first_kex_follows/p')"
old=$(ssh_offer openssh-old | sed -n '/peer server KEXINIT/,/first_kex_follows/p')
check "openssh-old is OpenSSH 7.7" 'OpenSSH_7\.7' "$(ssh_offer openssh-old)"
check "openssh-old offers diffie-hellman-group1-sha1" 'KEX algorithms: .*diffie-hellman-group1-sha1' "$old"
check "openssh-old offers ssh-dss" 'host key algorithms: .*ssh-dss' "$old"
check "openssh-old offers a CBC cipher" 'ciphers ctos: .*aes128-cbc' "$old"
check "openssh-old offers hmac-md5" 'MACs ctos: .*hmac-md5' "$old"
if printf '%s' "$old" | grep -Eq 'KEX algorithms: .*(mlkem|sntrup)'; then
    echo "FAIL  openssh-old offers a hybrid key exchange"
    failed=1
else
    echo "ok    openssh-old offers no hybrid key exchange"
fi

# postfix
starttls() { client "openssl s_client -connect postfix:$1 -starttls smtp -servername mail.fixture.test $2 </dev/null"; }
for port in 25 587; do
    check "postfix:$port offers STARTTLS and negotiates X25519" 'Peer Temp Key: X25519,' "$(starttls $port '-tls1_3')"
    refuse "postfix:$port refuses X25519MLKEM768" "$(starttls $port '-tls1_3 -groups X25519MLKEM768')"
    refuse "postfix:$port refuses TLS 1.1" "$(starttls $port '-tls1_1 -cipher DEFAULT:@SECLEVEL=0')"
    check "postfix:$port has an RSA-2048 key" 'Public-Key: \(2048 bit\)' "$(starttls $port '' 2>/dev/null | openssl x509 -noout -text 2>/dev/null || client "openssl s_client -connect postfix:$port -starttls smtp </dev/null 2>/dev/null | openssl x509 -noout -text")"
done

exit $failed
