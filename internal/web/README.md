# `internal/web`

Server-rendered HTML dashboard templates (`a-h/templ`), view models, and embedded static assets.

## Layout

| File(s) | Purpose |
|---|---|
| `views.go` | Sidebar navigation registry (`Pages()`, `PageAt`), `LoginView`, `ShellView` |
| `pages.templ` (+ `pages_templ.go`) | App shell, sign-in page, and empty-state placeholder pages |
| `overview.go`, `overview.templ` (+ `overview_templ.go`) | Overview page: readiness gauges, trend, status breakdown, per-source/surface tiles, top priorities, quick wins |
| `dashboard.go`, `dashboard.templ` (+ `dashboard_templ.go`) | Sources, source detail, findings list/detail, assets list/detail, and roadmap views (plus htmx `#results` fragments) |
| `exports.templ` (+ `exports_templ.go`) | Exports page linking to CBOM, JSON, and CSV downloads |
| `settings.templ` (+ `settings_templ.go`) | Settings page for creating, listing, and revoking API tokens |
| `static.go` | `//go:embed static` exposing `Static() fs.FS` served under `/static/` |
| [`static/README.md`](static/README.md) | Documentation for `home.html`, CSS tokens (`tokens.css`, `app.css`, `home.css`), JS (`app.js`, `home.js`, `analytics.js`), self-hosted fonts, and vendored `htmx` / `three.js` |
| `contrast_test.go` | WCAG 2.2 AA contrast verification against `static/css/tokens.css` |
| `static_test.go` | Strict CSP compliance checks and asset-reference verification for `home.html` and `home.css` |

## Key Invariants

- **Works without JavaScript:** Forms are standard POSTs with redirect-after-POST; `htmx` is used only for progressive partial table reloads (`#results`) while keeping filters in the URL.
- **Strict CSP compliance:** No inline `<style>`, `style=""` attributes, inline `<script>`, inline `on*` event handlers, or third-party origins in templates or static assets. `static_test.go` enforces this on `home.html` and `home.css` and verifies every `/static/...` reference exists in the embedded FS.
- **WCAG 2.2 AA contrast:** `contrast_test.go` parses `static/css/tokens.css` for both light and dark (`prefers-color-scheme: dark`) themes and asserts ≥ 4.5:1 contrast for all text, accent, and status-pill combinations.
- **Generated templ files are committed:** Edit `.templ` sources and regenerate `*_templ.go` via `make generate` (`go tool templ generate`).

## Tests & Code Generation

```sh
# Contrast, CSP, and embedded static asset tests
go test -race ./internal/web/...

# Regenerate *_templ.go after editing *.templ files
make generate
```
