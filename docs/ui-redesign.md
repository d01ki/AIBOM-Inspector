# UI redesign: monochrome, results first

Plan and progress of the 2027 redesign of the web UI. Principle: *minimal
interface, meaningful visualization*. The interface is black, white and gray;
color appears only where it carries information (component types in a graph,
serious findings, attack paths).

The analysis is not part of this work. Detection, paths, drift, scoring,
exports, the CLI and the existing API fields stay as they are. One field is
added to the diff API (see below).

## Audit: screens and what feeds them

| Screen | Was | Fed by |
|---|---|---|
| Analyze, start | headline, paragraph, 4 capability cards, form, 2 example links, 4 disclosures, help panel | `/api/health` |
| Analyze, result | status box, 6 to 7 tiles, 2 limit boxes, 7 tabs, findings first | `/api/scan/stream`, `/api/demo`, `/api/results/*` |
| Usage map | force layout, circles colored by severity and by type | `graph`, `graph.impact_paths`, `graph.exposure_paths` |
| Dependencies | layered graph and table | `dependencies` |
| Agent paths, data flows, SBOM fields | tabs of equal weight | `agent_security`, `data_flows`, `minimum_elements` |
| Security drift, start | headline, paragraph, 3 cards, form, 5 demo buttons in 2 cards | none |
| Security drift, result | 3 verdict cards, 2 revision cards, path as a wrapped row, 5 sections, map, table | `/api/diff`, `/api/diff/demo`, `/api/agent-drift/demo` |
| Store dashboard | shares `web/app.css` | `/api/projects`, `/api/assets` |
| HTML report | own stylesheet in `report/html.py` | the scan result |

Problems found: the same message was told two or three times per screen; five
demos competed; the map, the strongest visual, was the third tab; a new
attack path was a row of nine equal boxes with no "before"; the changed line of
source was never shown.

## Decisions

- **Tokens** are CSS variables at the top of `web/app.css`. One light theme, no
  shadows, no gradients. Geist Sans and Geist Mono are served from `web/fonts/`
  (SIL OFL 1.1); icons are Lucide (ISC), inlined as one sprite. No CDN.
- **Contrast.** Amber and green fail 4.5:1 as text on white, so they are only
  used for marks next to dark words. A state is never told by color alone.
- **Analyze** opens on the usage map. Inventory, Findings and Dependencies follow, then
  the specialist views. All tabs are visible; none is behind a menu.
- **The map** draws what the analyzer already returns as attack paths: the
  untrusted input and the operation are nodes with their own `file:line`, and
  only that route is red. Ordinary packages are hidden behind a switch that
  states how many there are.
- **Security drift** leads with three results, then the path as *Before* and
  *After* side by side, then the changed source. Everything else is in panels: open
  when something changed, otherwise one line that says *No change* or *Not evaluated*.
- **One demo**: the cross-file Python fixture pair
  (`tests/fixtures/xfile-py-*`). The inventory is identical, one file changes,
  and untrusted input reaches a privileged prompt whose agent can run a shell
  command. Its result leads on to the fixed revision and to a full sample
  analysis. The other fixtures are reachable with `?demo=` (see [web-ui.md](web-ui.md)).
- **No function leaves the page.** The first version of this redesign was reverted,
  because controls and facts had disappeared with the text around them. The old and new
  page were then compared by data field, control, link and text, and what was missing
  came back: the example repository, Help, the fixed revision, the sample analysis,
  *Copy name*, confidence, controlled parameters, compared types, cross-file, change
  kind, manifests read and package URLs. `tests/test_web_ui.py` and the browser check
  `kept-functions` guard them.
- **API addition:** `source_changes` in `/api/diff` and `/api/diff/demo`: the
  changed lines of the files a drift result cites, redacted and bounded
  (`src/aibom/source_changes.py`), without prompt text. It is shown, never analyzed.

## Phases

| Phase | Work | Status |
|---|---|---|
| P0 | audit, screenshots of the old UI, this plan | done |
| P1 | tokens, type, navigation, buttons, forms, tables, logo | done |
| P2 | Analyze: form, overview, map, inventory, findings, dependencies | done |
| P3 | Security drift: form, summary, before and after, source, panels | done |
| P4 | one offline demo, less text | done |
| P5 | tests, browser checks, Docker, offline, accessibility, docs | done |

Visible words on the page at 1280 px, before and after: Analyze 369 → 82, Security
drift 252 → 64, demo result 652 → 370, usage map 720 → 298, findings 708 → 303,
dependencies 667 → 231. The demo result is the one screen above half: the panels with
a change stay open. The technical text moved to [web-ui.md](web-ui.md).

The store's dashboard loads the same two font files from its own server. Its content
policy allows that with `font-src 'self'` and still allows no other host.

Files: `web/index.html`, `web/app.css`, `web/fonts.css`, `web/app.js`, `web/favicon.svg`,
`web/fonts/`, `src/aibom/source_changes.py`, `src/aibom/server/app.py`,
`src/aibom/report/html.py`, `src/aibom/store/web/dashboard.css`,
`scripts/verify_ui.py`, `tests/test_web_ui.py`, and the docs.
