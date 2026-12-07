# Mail fixture: Postfix with STARTTLS on 25 (smtp) and 587 (submission).
# Alpine 3.22 ships OpenSSL 3.5, the first release with ML-KEM groups.
FROM alpine:3.22
RUN apk add --no-cache postfix openssl
COPY certs/generate.sh /usr/local/bin/generate-certs
COPY postfix/entrypoint.sh /usr/local/bin/fixture-entrypoint
EXPOSE 25 587
ENTRYPOINT ["/usr/local/bin/fixture-entrypoint"]
