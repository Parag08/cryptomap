# One image for the three nginx TLS fixtures; FIXTURE picks the profile.
# Alpine 3.22 ships OpenSSL 3.5, the first release with ML-KEM groups.
FROM alpine:3.22
RUN apk add --no-cache nginx openssl
COPY certs/generate.sh /usr/local/bin/generate-certs
COPY nginx/entrypoint.sh /usr/local/bin/fixture-entrypoint
COPY nginx/*.conf /etc/nginx/fixtures/
EXPOSE 443
ENTRYPOINT ["/usr/local/bin/fixture-entrypoint"]
