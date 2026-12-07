#!/bin/sh
# Host keys are generated each time the container starts, so no private key
# is ever committed or baked into an image. Nobody can log in: the fixture
# only has to answer the key-exchange negotiation.
set -eu
: "${FIXTURE:?set FIXTURE to new or old}"
ssh-keygen -A >/dev/null 2>&1 || {
    echo "host key generation failed" >&2
    exit 1
}
mkdir -p /var/empty /run/sshd
exec /usr/sbin/sshd -D -e -f "/etc/ssh/fixtures/$FIXTURE.conf"
