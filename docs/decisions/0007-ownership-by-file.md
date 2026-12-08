# 0007: Ownership of a host can be proven by a file

## Context

Server mode scanned a domain only after its owner published a DNS TXT record on it. That leaves out every site served on a name its owner cannot add records to: the host names hosting providers hand out (`<project>.vercel.app`, `<site>.netlify.app`, `<ip>.sslip.io`). Those owners could only scan from the CLI with `--i-own-this`.

## Decision

A domain source is verified by either of:

1. **DNS TXT record** `cryptomap-verify=<token>` on the domain (unchanged). It proves control of the whole domain, so scans look for subdomains.
2. **File** at `https://<domain>/.well-known/cryptomap-verify.txt` whose whole content is that same value. It proves control of what that one host serves.

Verification looks for the record first and for the file second, and stores which one it found in `sources.verified_by` (`dns` or `file`).

Limits that come with the file:

- **One host.** A scan of a source verified by file does not run subdomain discovery. Serving a file on `app.example.com` says nothing about `mail.example.com`.
- **The request is narrow**, because the host name comes from a signed-in user and the server makes the request (`internal/ownerfile`): HTTPS only, port 443, a certificate valid for the name, no proxy, no redirects, a time and a size limit, and only to a public address. The address check is on the address actually connected to, after DNS resolution, so a name that resolves to a private, loopback, link-local or cloud-metadata address is refused.
- **Exact content.** The file must hold the record and nothing else (surrounding white space aside). A page that merely contains the token, such as a comment or profile field on a shared site, proves nothing.

## Consequences

- A user who can write to the `.well-known` path of a host they do not own (a compromised site, or a host that serves user uploads from its root) can have it scanned. A scan is read-only and sends what any TLS client sends, and the same user could already do it from the CLI.
- The token is per source and per organization, so one organization's file does not verify another's source.
- Sources verified before this change are marked `dns` by migration 00006.
- `AGENTS.md`, `ARCHITECTURE.md` §7 and the README now name both proofs.
