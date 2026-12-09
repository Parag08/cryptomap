# Static web assets

`home.html` is the public homepage. It is plain HTML, CSS and JavaScript with no build step; and is embedded in the binary. `cryptomap serve` shows it at `/` to visitors without a session (signed-in users get the Overview there) and serves this directory under `/static/`, so asset URLs in `home.html` are absolute (`/static/...`).

| File | What it is |
|---|---|
| `home.html` | Six full-viewport scroll-snapping sections: hero + security trust strip, how a scan works, interactive final report preview, website & enterprise coverage, enterprise roadmap, and CLI/sign-in CTA |
| `css/home.css` | All homepage styling. Swiss Vault Light (pure white & Swiss crimson) security palette defined as CSS custom properties at the top of the file |
| `js/home.js` | The cube terrain (three.js), section tracking, four-step sequence, report preview tabs, and CLI copy button |
| `css/tokens.css` | Dashboard design tokens from `docs/DESIGN.md`, light and dark. The only place dashboard colours, type and spacing are set |
| `css/app.css` | Sign-in page, app shell and dashboard pages (tables, filters, pills, evidence blocks, roadmap). Uses the tokens only |
| `js/app.js` | Dashboard script: sends the CSRF token with htmx requests and runs the copy buttons. Every page works without it |
| `vendor/htmx.min.js` | htmx 2.0.4, vendored. Do not edit |
| `fonts/*.woff2` | Archivo and Spline Sans Mono (SIL Open Font License), Latin subset, self-hosted because the CSP allows same-origin fonts only |
| `vendor/three.min.js` | three.js, vendored like htmx. Do not edit |

All assets and findings shown are sample data. The page runs under the server's strict CSP: no inline `style` attributes or scripts and nothing loaded from another origin (a test enforces this).

Not final:

- "Scan a domain" points at the CLI instructions until the public scanner question is decided.
