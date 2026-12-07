# Instructions for Coding Agents

This file is for AI coding agents (Devin, Claude Code, Codex, etc.) and human contributors.

## How to work through the plan

1. Read `README.md`, then `docs/ARCHITECTURE.md`, `docs/CLASSIFICATION.md`, `docs/RISK_MODEL.md`, then the current week in `plan/`.
2. Work task by task in ID order (`W1-01`, `W1-02`, ...) unless a task says otherwise. One PR per task (or a small group of tightly coupled tasks). PR title starts with the task ID.
3. A task is done only when its **Done when** criteria pass in CI. Tick the week's exit checklist in the PR that completes the last item.
4. If the docs are wrong or a decision must change, **update the doc in the same PR** and explain why in the PR description. Do not silently diverge from the docs.
5. If something is ambiguous and blocks you, open a GitHub issue labelled `question` with the options you see and your recommendation; continue with the next unblocked task.

## Non-negotiables

- **Go only.** No Python or Node services. (Semgrep runs as an external binary; htmx is a vendored static JS file.)
- **Config from environment only.** Every parameter goes through `internal/config`. No defaults in code, no hard-coded hosts, ports, timeouts, thresholds or algorithm lists. Tunable data lives in `data/*.yaml`. Add every new variable to `.env.example` with a comment.
- **Never collect private keys or secret values.** Collectors emit metadata only. Redact secrets in code snippets. Never log credentials.
- **No custom cryptography.** Use the Go standard library and vetted packages only.
- **Read-only access** to every customer system. Any write call to AWS/GitHub is a bug.
- **Active scans only with ownership proof** (`--i-own-this` in CLI, DNS TXT verification in server mode).
- **Collectors emit observations; core classifies.** Keep that boundary.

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
- [ ] New behaviour covered by tests, including failure paths
- [ ] `.env.example` and docs updated
- [ ] No secrets, keys or customer data committed (test certs generated at fixture start-up)
- [ ] PR description: what, why, how tested, task ID

## Useful references

- NIST FIPS 203 (ML-KEM), 204 (ML-DSA), 205 (SLH-DSA); NIST IR 8547 (transition timeline)
- IETF draft-ietf-tls-ecdhe-mlkem (hybrid TLS groups and codepoints)
- RFC 4253 (SSH transport, KEXINIT format)
- CycloneDX 1.6 specification, cryptographic asset / CBOM section
- Go release notes for `crypto/tls` hybrid group support
