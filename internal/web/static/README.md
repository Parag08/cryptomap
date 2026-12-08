# Static web assets

`home.html` is the public homepage. It is plain HTML, CSS and JavaScript with no build step; open the file in a browser to view it. The Go server will serve this directory once `cryptomap serve` exists (Week 1).

| File | What it is |
|---|---|
| `home.html` | Six full-screen pages: headline, how a scan works, Phases 1 to 3, how to start |
| `css/home.css` | All styling. Colours are the variables at the top of the file |
| `js/home.js` | The cube terrain (three.js), page snapping and the four-step sequence |
| `css/tokens.css` | Dashboard design tokens from `docs/DESIGN.md`, light and dark. The only place dashboard colours, type and spacing are set |
| `css/app.css` | Sign-in page and app shell (sidebar, top bar, empty states). Uses the tokens only |
| `vendor/three.min.js` | three.js, vendored like htmx. Do not edit |

All assets and findings shown are sample data.

Not final:

- **Colours.** The dark palette and the pink accent (`--overprint`) are provisional; see the open question in `docs/decisions/README.md`.
- **Fonts** load from Google Fonts. Self-host them before the strict CSP is turned on.
- **Inline `style` attributes** on a few illustration bars must move to classes for the same reason.
- "Scan a domain" points at the CLI instructions until the public scanner question is decided.
