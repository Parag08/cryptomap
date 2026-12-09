# 0009: Swiss Vault Light (Crimson & White) as the unified design theme

## Context

The initial public homepage used a provisional dark navy palette with a hot-pink accent (`--overprint`), while the signed-in dashboard used a light alabaster palette with a blue accent (`#3B5BDB`). This created a jarring visual split between `/`, `/login`, and the Overview, and left the open "Theme colours" question in `docs/decisions/README.md`.

## Decision

- Adopt **Swiss Vault Light (Crimson & White)** as the unified visual identity across both the public homepage (`internal/web/static/css/home.css`, `home.js`, `favicon.svg`) and the signed-in dashboard (`internal/web/static/css/tokens.css`).
- Pure gallery white (`#FFFFFF` / `#FAFAFB`) surfaces, deep carbon ink (`#0D1117`), cool-stone hairlines (`#E2E5EB`), and Swiss Crimson (`#C81E2B` / `#D41926`) as the primary brand and action accent.
- Dark mode remains supported on the signed-in dashboard via `prefers-color-scheme: dark` with a matching luminous crimson accent (`#FF6B74` on `#0D1016` / `#151922`).
- Every text, accent, and quantum-status token must continue to meet WCAG 2.2 AA (`4.5:1`), enforced automatically by `internal/web/contrast_test.go`.

## Consequences

- Public homepage, `/login`, and all dashboard pages share one coherent, institutional security identity.
- Resolves the open "Theme colours" question in `docs/decisions/README.md`.
- Future UI work and components must use the tokens in `internal/web/static/css/tokens.css` and `docs/DESIGN.md`.
