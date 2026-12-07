#!/bin/sh
# The key and certificate are generated each time the container starts. The
# server accepts no mail for anyone: it only has to answer EHLO and STARTTLS.
set -eu
generate-certs mail /etc/postfix/tls >/dev/null 2>&1 || {
    echo "certificate generation failed" >&2
    exit 1
}
postconf -e \
    "myhostname = mail.fixture.test" \
    "mydestination =" \
    "inet_interfaces = all" \
    "maillog_file = /dev/stdout" \
    "smtpd_tls_security_level = may" \
    "smtpd_tls_chain_files = /etc/postfix/tls/leaf.key, /etc/postfix/tls/chain.crt" \
    "smtpd_tls_protocols = >=TLSv1.2" \
    "smtpd_tls_mandatory_protocols = >=TLSv1.2" \
    "tls_eecdh_auto_curves = X25519 prime256v1" \
    "tls_ffdhe_auto_groups =" \
    "smtpd_relay_restrictions = reject" \
    "smtpd_client_connection_count_limit = 0" \
    "smtpd_client_connection_rate_limit = 0"
postconf -M "submission/inet=submission inet n - n - - smtpd -o smtpd_tls_security_level=encrypt"
newaliases 2>/dev/null || true
exec postfix start-fg
