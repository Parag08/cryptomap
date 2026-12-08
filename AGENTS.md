# Instructions for Coding Agents

This file is for AI coding agents (Devin, Claude Code, Codex, etc.) and human contributors.

## How to work through the plan

1. Read `README.md`, then `docs/ARCHITECTURE.md`, `docs/CLASSIFICATION.md`, `docs/RISK_MODEL.md`, `docs/GLOSSARY.md`, then the current week in `plan/`.
2. Work task by task in ID order (`W1-01`, `W1-02`, ...) unless a task says otherwise. One PR per task (or a small group of tightly coupled tasks). PR title starts with the task ID.
3. A task is done only when its **Done when** criteria pass in CI. Tick the week's exit checklist in the PR that completes the last item.
4. If the docs are wrong or a decision must change, **update the doc in the same PR**, add a record under `docs/decisions/`, and explain why in the PR description. Do not silently diverge from the docs.
5. If something is ambiguous and blocks you, open a GitHub issue labelled `question` with the options you see and your recommendation; continue with the next unblocked task.

## Non-negotiables

- **Go only.** No Python or Node services. (Semgrep runs as an external binary; htmx is a vendored static JS file.)
- **Config through `internal/config` only.** Tunable defaults live in the embedded `internal/config/defaults.env` and are overridable from the environment; secrets and deployment values have no default. No defaults in Go code, no hard-coded hosts, ports, timeouts, thresholds or algorithm lists. Tunable data lives in `data/*.yaml`. Add every new variable to `.env.example` with a comment.
- **Never collect private keys or secret values.** Collectors emit metadata only. Redact secrets in code snippets. Never log credentials.
- **No custom cryptography.** Use the Go standard library and vetted packages only.
- **Read-only access** to every customer system. Any write call to AWS/GitHub is a bug.
- **Active scans only with ownership proof** (`--i-own-this` in CLI; in server mode a DNS TXT record on the domain, or a file served by the host, which proves that one host only).
- **Collectors emit observations; core classifies.** Keep that boundary.
- **Every table and query is organization-scoped.** No query without an `org_id` filter; the one exception is the count of finished scans on the public homepage (decision 0008).
- **Scans are idempotent.** Writes are upserts on the unique keys in ARCHITECTURE §5.2; re-running a scan must not duplicate rows.
- **Handlers call `internal/service`**, never the store directly, so the API and the dashboard cannot drift apart.

## How to test

Pick the method by the kind of code. The order of work is: failing test, then code, then refactor, wherever the first row applies.

| Code | Method |
|---|---|
| Classification, normalization, findings rules, risk and readiness scores, lockfile parsers, secret redaction, config loading | **Test first.** The tables in `CLASSIFICATION.md` and `RISK_MODEL.md` §6 are the test list; write them as table-driven tests before the implementation. |
| Probes and collectors (TLS, SSH, SMTP, AWS, Semgrep) | **Fixture first.** Build the Docker fixture or fake, write the golden output, then the collector. |
| Store | **Shared conformance suite** (`store/storetest`) run against both the memory and Postgres stores, including the idempotency and resolution cases. |
| JSON API | **Contract first.** Write `api/openapi.yaml`, then validate real responses against it. |
| Auth and dashboard pages | `httptest` plus HTML assertions; every auth rule gets a failure-path test (wrong password, rate limit, missing CSRF token, no session, another organization's data). |

A bug fix starts with a test that reproduces the bug.

## Code conventions

- Go ≥ 1.26, modules, `gofumpt` formatting, `golangci-lint` config in repo must pass.
- Errors wrapped with `%w` and context; no panics outside `main`.
- `context.Context` first argument for anything doing I/O; respect cancellation.
- Logging via `log/slog` with structured fields; no `fmt.Println` in library code.
- Interfaces defined where they are consumed; fakes for external services in tests.
- Table-driven tests; golden files under `test/golden/` with an `-update` flag to regenerate.
- SQL only via `sqlc`-generated code; migrations via goose, never edit an applied migration.

## Definition of done (every PR)

- [ ] `make lint test` passes; integration tests pass where relevant
- [ ] New behaviour covered by tests, including failure paths, written per **How to test**
- [ ] `.env.example` and docs updated
- [ ] No secrets, keys or customer data committed (test certs generated at fixture start-up)
- [ ] PR description: what, why, how tested, task ID

## Useful references

- NIST FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA); NIST IR 8547 (transition timeline)
- IETF draft-ietf-tls-ecdhe-mlkem (hybrid TLS groups and codepoints)
- RFC 4253 (SSH transport, KEXINIT format)
- CycloneDX 1.6 specification, cryptographic asset / CBOM section
- Go release notes for `crypto/tls` hybrid group support
