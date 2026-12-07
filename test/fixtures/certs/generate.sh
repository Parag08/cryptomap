#!/bin/sh
# Generates the key and certificate for one TLS fixture into $2.
# It runs each time a fixture container starts, so no private key is ever
# committed or baked into an image, and the short-lived certificate is fresh.
set -eu

profile=${1:?usage: generate.sh pq|classic|legacy|mail <output dir>}
out=${2:?usage: generate.sh pq|classic|legacy|mail <output dir>}
mkdir -p "$out"
cd "$out"
umask 077

service="nginx-$profile"
[ "$profile" = mail ] && service=postfix
san="subjectAltName=DNS:$profile.fixture.test,DNS:$service,DNS:localhost,IP:127.0.0.1"

# signed_by_ca <days>: sign leaf.csr with a throwaway fixture CA, so the server
# presents a two-certificate chain.
signed_by_ca() {
    openssl ecparam -name secp384r1 -genkey -noout -out ca.key
    openssl req -x509 -new -key ca.key -sha384 -days 30 -subj "/O=Cryptomap fixtures/CN=Cryptomap fixture CA" \
        -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" -out ca.crt
    printf '%s\nbasicConstraints=CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\n' "$san" >leaf.ext
    openssl x509 -req -in leaf.csr -CA ca.crt -CAkey ca.key -CAcreateserial -sha256 -days "$1" -extfile leaf.ext -out leaf.crt
    cat leaf.crt ca.crt >chain.crt
    rm -f ca.key ca.srl leaf.csr leaf.ext
}

case "$profile" in
pq)
    # ECDSA P-256 leaf.
    openssl ecparam -name prime256v1 -genkey -noout -out leaf.key
    openssl req -new -key leaf.key -subj "/O=Cryptomap fixtures/CN=pq.fixture.test" -out leaf.csr
    signed_by_ca 30
    ;;
classic)
    # RSA-2048 leaf.
    openssl genrsa -out leaf.key 2048
    openssl req -new -key leaf.key -subj "/O=Cryptomap fixtures/CN=classic.fixture.test" -out leaf.csr
    signed_by_ca 30
    ;;
mail)
    # RSA-2048 leaf for the Postfix fixture.
    openssl genrsa -out leaf.key 2048
    openssl req -new -key leaf.key -subj "/O=Cryptomap fixtures/CN=mail.fixture.test" -out leaf.csr
    signed_by_ca 30
    ;;
legacy)
    # RSA-1024, self-signed with SHA-1, expiring in 5 days.
    openssl genrsa -out leaf.key 1024
    openssl req -x509 -new -key leaf.key -sha1 -days 5 -subj "/O=Cryptomap fixtures/CN=legacy.fixture.test" \
        -addext "$san" -out leaf.crt
    cp leaf.crt chain.crt
    ;;
*)
    echo "unknown fixture profile: $profile" >&2
    exit 2
    ;;
esac

chmod 600 leaf.key
