# Dashboard Design System

Update this file with every UI or theme change.

## Direction

**"Instrument panel, not marketing site."** Users are security engineers and auditors reading dense tables and evidence. The UI should feel precise, calm and trustworthy: dark-on-light by default, dark mode supported, monospace for anything technical (algorithms, hosts, ARNs, fingerprints), color used only to carry status.

## Tokens (CSS custom properties in `internal/web/static/css/tokens.css`)

### Color

| Token | Light | Dark | Use |
|---|---|---|---|
| `--bg` | `#F7F7F5` | `#0F1115` | Page |
| `--surface` | `#FFFFFF` | `#171A21` | Cards, tables |
| `--surface-2` | `#EFEFEC` | `#1F232C` | Table header, hover |
| `--border` | `#DEDED9` | `#2A2F3A` | Hairlines |
| `--text` | `#16181D` | `#E6E8EC` | Body |
| `--text-muted` | `#5E636E` | `#9097A3` | Secondary |
| `--accent` | `#3B5BDB` | `#7C93F0` | Links, primary buttons, focus ring |

Quantum status colors (also always paired with a text label and icon shape, never color alone):

| Status | Token | Light | Dark | Shape |
|---|---|---|---|---|
| vulnerable | `--st-vulnerable` | `#BB2727` | `#FF6B6B` | ● filled circle |
| weakened | `--st-weakened` | `#9A4F00` | `#FFA94D` | ◐ half circle |
| unknown | `--st-unknown` | `#5F636B` | `#A0A6B1` | ? |
| hybrid | `--st-hybrid` | `#1663AB` | `#74C0FC` | ◆ diamond |
| safe | `--st-safe` | `#237133` | `#69DB7C` | ✓ check |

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
