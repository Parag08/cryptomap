#!/bin/sh
set -eu
: "${FIXTURE:?set FIXTURE to pq, classic or legacy}"
generate-certs "$FIXTURE" /etc/nginx/tls >/dev/null 2>&1 || {
    echo "certificate generation failed for $FIXTURE" >&2
    exit 1
}
exec nginx -c "/etc/nginx/fixtures/$FIXTURE.conf" -g 'daemon off;'
