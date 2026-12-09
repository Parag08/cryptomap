# Dashboard Design System

Update this file with every UI or theme change.

## Direction

**"Swiss Vault Light — instrument panel, not dark cyber cliché."** Users are security engineers, CISOs and auditors reading dense tables, reports and evidence. Both the public homepage (`internal/web/static/home.html`) and the signed-in dashboard use a pure white and Swiss crimson identity by default, with dark mode supported on the dashboard, monospace for technical values (algorithms, hosts, ARNs, fingerprints), and status colors always paired with shape and text. See [decision 0009](decisions/0009-swiss-vault-crimson-white-theme.md).

## Tokens (CSS custom properties in `internal/web/static/css/tokens.css`)

### Color

| Token | Light | Dark | Use |
|---|---|---|---|
| `--bg` | `#FAFAFB` | `#0D1016` | Page |
| `--surface` | `#FFFFFF` | `#151922` | Cards, tables |
| `--surface-2` | `#F2F4F7` | `#1E2430` | Table header, hover |
| `--border` | `#E2E5EB` | `#2C3444` | Hairlines |
| `--text` | `#0D1117` | `#ECEFF4` | Body |
| `--text-muted` | `#525866` | `#98A2B3` | Secondary |
| `--accent` | `#C81E2B` | `#FF6B74` | Links, primary buttons, focus ring |
| `--on-accent` | `#FFFFFF` | `#0D1016` | Text on accent buttons |

Quantum status colors (also always paired with a text label and icon shape, never color alone):

| Status | Token | Light | Dark | Shape |
|---|---|---|---|---|
| vulnerable | `--st-vulnerable` | `#B91C1C` | `#FF6B6B` | ● filled circle |
| weakened | `--st-weakened` | `#9A4F00` | `#FFA94D` | ◐ half circle |
| unknown | `--st-unknown` | `#5A6270` | `#A0A6B1` | ? |
| hybrid | `--st-hybrid` | `#1659A8` | `#74C0FC` | ◆ diamond |
| safe | `--st-safe` | `#176B3A` | `#69DB7C` | ✓ check |

Severity uses the same scale: Critical/High → vulnerable red, Medium → weakened amber, Low/Info → muted.

### Type

- UI: `Inter`, fallback `system-ui, -apple-system, Segoe UI, sans-serif`
- Technical values: `JetBrains Mono`, fallback `ui-monospace, SFMono-Regular, Menlo, monospace`
- Scale: 12 / 13 (table body) / 14 (body) / 16 / 20 / 28 / 44 (readiness score numeral)
- Tabular numerals (`font-variant-numeric: tabular-nums`) in all tables and stats

### Space, radius, elevation

- 4 px grid: 4, 8, 12, 16, 24, 32, 48
- Radius: 6 px (controls), 10 px (cards)
- No drop shadows; separation by border and surface color

## Layout

- Left sidebar (220 px): Overview, Findings, Assets, Roadmap, Sources, Exports. Collapses below 900 px.
- Content max width 1280 px; tables may use full width.
- Top bar: org name, last scan time, "Scan now" button.

## Components

| Component | Notes |
|---|---|
| **Readiness gauge** | Large numeral (44 px) + thin horizontal bar segmented by status share; trend sparkline of last 10 scans |
| **Stat tile** | Label (12 px muted, uppercase tracking 0.04em), value (28 px), delta vs previous scan |
| **Status pill** | Shape icon + label, status color text on 10% tint background |
| **Data table** | Sticky header, 36 px rows, sortable columns, row click → detail; filter chips above; htmx partial reload on filter change |
| **Evidence block** | Monospace, `--surface-2` background, source + timestamp header, copy button |
| **Recommendation card** | Wave badge (Now / Next / Blocked), what to change, example config snippet |
| **Empty state** | One sentence + the action that fills it ("Add a domain to start") |

## Pages

1. **Overview:** readiness gauge, status breakdown, by-source tiles, top 10 priorities table, quick wins list.
2. **Findings:** filterable table (severity, wave, rule, source, owner), sorted by risk.
3. **Assets:** table of assets; detail page = header (name, type, exposure, owner) + crypto uses table + evidence blocks + findings.
4. **Roadmap:** three columns Now / Next / Blocked, each a list of findings grouped by rule with counts.
5. **Sources:** add domain (verification instructions with copyable TXT record), AWS account (role ARN, external ID, link to policy JSON), GitHub org; scan history table.
6. **Exports:** CBOM, JSON, CSV buttons with last-generated time.

## Accessibility

- WCAG 2.2 AA contrast (4.5:1) for all text and status colors on every background they are used on (`--bg`, `--surface`, `--surface-2`, and a status pill's own 10% tint), in both themes. `internal/web/contrast_test.go` reads `tokens.css` and fails when a color falls below it. The Week 3 check darkened the five light-theme status colors, which were between 3.4:1 and 4.4:1 on some backgrounds
- Status never conveyed by color alone (shape + label)
- Keyboard navigable tables and filters; visible focus ring (`--accent`, 2 px)
- Respect `prefers-color-scheme` and `prefers-reduced-motion`
