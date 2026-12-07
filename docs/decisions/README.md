# Decisions

One short record per design decision: what was decided, why, and what it costs. Add a record in the same PR that changes a decision (see [AGENTS.md](../../AGENTS.md)). Records are numbered and never rewritten; a later record supersedes an earlier one.

| # | Decision | Status |
|---|---|---|
| [0001](0001-organization-scoped-schema-and-real-users.md) | Organization-scoped schema and real user accounts from the first migration | Accepted |
| [0002](0002-embedded-config-defaults.md) | Tunable defaults in an embedded file, not required environment variables | Accepted |
| [0003](0003-certificate-and-key-identity.md) | Certificates keyed by certificate hash, keys by SPKI hash | Accepted |
| [0004](0004-idempotent-scans-and-finding-history.md) | Idempotent scans, source provenance, self-contained evidence, finding history | Accepted |
| [0005](0005-urgency-scaling-and-achievable-readiness.md) | Urgency saturates at twice the Mosca threshold; second "achievable" readiness score | Accepted, constants to be tuned on real scans |
| [0006](0006-vertical-slices-login-first.md) | Build in vertical slices, login first | Accepted |

## Open questions

| Question | Options | Blocks |
|---|---|---|
| **Free public scanner vs ownership proof.** The positioning calls for a no-login scanner ("SSL Labs for the quantum era"), but active scans currently require proof of ownership. | (a) Keep ownership proof everywhere; no public scanner. (b) Public scanner limited to one standard handshake set per host on 443, rate-limited per requester and per target, with an opt-out list. (c) Public page that only shows results for domains whose owner has verified. | Nothing in Phase 1; must be settled before the public scanner is scheduled. |
| **Theme colours.** A homepage exists in `internal/web/static/` (dark, cube terrain in three.js, Archivo and Spline Sans Mono). Its dark palette and pink accent are provisional. | Keep; or move to a dark blue / royal blue palette without pink. Then write the result into [DESIGN.md](../DESIGN.md) and restyle the dashboard to match. | Visual polish only. Colours are CSS variables in `css/home.css`. The WebGL scene means the "no browser tests" rule in the plan needs revisiting. |
