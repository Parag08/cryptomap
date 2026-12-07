# The two OpenSSH fixtures; FIXTURE picks the profile and ALPINE the release:
#   new: Alpine 3.22, OpenSSH 10 (offers mlkem768x25519-sha256, added in 9.9)
#   old: Alpine 3.8, OpenSSH 7.7 (the last releases that still had DSA and
#        diffie-hellman-group1-sha1)
ARG ALPINE=3.22
FROM alpine:${ALPINE}
# The client is only used by verify.sh, to read the server's offer.
RUN apk add --no-cache openssh-server openssh-client
COPY openssh/entrypoint.sh /usr/local/bin/fixture-entrypoint
COPY openssh/*.conf /etc/ssh/fixtures/
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/fixture-entrypoint"]
