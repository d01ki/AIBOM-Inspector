# Web UI

## Overview

A dependency-free page with no build step (`web/index.html`, `app.css`,
`app.js`, `fonts.css`) that drives the API. Two views: *Analyze* (form, five numbers,
AI usage map, Inventory, Findings, Dependencies, and the rest under *More*) and
*Security Drift* (form, three numbers, each path before and after, source change,
folded details). One demo is offered on both. [ui-redesign.md](../ui-redesign.md)
has the design decisions. It also works when served from GitHub Pages with a separate
backend (`?api=`).

## Entry points

`aibom serve`, then `http://localhost:8000/`. `?repo=<url>` pre-fills the
form and starts the scan, and `?api=<url>`
offers a backend: the address is prefilled under *Advanced* and used only
after the visitor chooses *Use this backend*; nothing starts automatically
until then. A backend other than the page's own origin is always named
under the scan form.

The page has one demo, *Explore demo* (`?demo=drift`). Its result
continues, by button, to the fixed revision and the sample scan. By address:
`?demo=1` (sample scan), `typescript`, `fixed`, `typescript-fixed`, `policy` and `mcp`.

## Source

`web/index.html`, `web/app.css`, `web/fonts.css`, `web/app.js`, `web/favicon.svg`,
`web/fonts/` (Geist, SIL OFL 1.1). Icons are Lucide (`web/LICENSE-Lucide.txt`), inlined.

## Depends on

The HTTP API response shapes (`graph`, `findings`, `inventory`,
`agent_security`, `cyclonedx`, and the drift payloads).

## Normal paths

Scan → the usage map opens, attack paths in red → selecting a component lists its
connections with evidence. Explore demo → three numbers → Before and After → the
changed line.

## Error paths

A backend error shows a status message, not a blank page. A missing DOM id
must not throw at load (guarded by `tests/test_web_ui.py`).

## Boundaries

An empty graph shows "Nothing to map." with a link to Dependencies and hides the legends. Long
labels are truncated with `…`.

## How to verify

| Check | Proves |
|---|---|
| `pytest tests/test_web_ui.py` | structural guards: no dangling `$("id")`, results not hidden by CSS |
| `python scripts/verify_ui.py --fixture <f>` | headless Chromium: real render, edge arrows, legend, panel text, no console errors, plus a screenshot |
| a human looks at the screenshot | layout and readability. **Manual** |

## Expected results

The verify_ui JSON shows `"status": "PASS"`, `edges == edges_with_arrow`, and
`console_errors == []`.

## Evidence

`verify-out/<run>/ui-<fixture>.png` and `.json`.

## Known gaps / what usually breaks

A link that applied `?api=` silently could route a visitor's repository URL
to any server and show that server's "results"; `tests/test_web_ui.py`
now guards the consent step, and that every `href` built from response data
goes through `safeHref` (http and https only).

The page has no JS unit-test harness. Behavior is only proven by the
browser run.

The page is `web/index.html` + `app.css` + `fonts.css` + `app.js`, served
side by side with no build step; the structural test reads all four. The UI
is English only.

Progress: a repository scan reads `/api/scan/stream` and lists each stage as
the backend reports it; Cancel closes the stream, which stops the server-side
scan at the next stage. A backend without the stream endpoint (404/405) gets
the plain `/api/scan`, with elapsed time only.

What broke before, and the check that now holds it:

- `esc()` escaped `<` and `&` but not quotes, so a repository file named
  `a" onfocus="…` broke out of an `aria-label` in the Compare view (HTML
  injection on the app's origin). `esc()` now escapes `"` and `'` as well, the
  server sends a CSP without inline script, and `verify_ui.py --fixture demos`
  replays every demo with an HTML payload appended to each repository-controlled
  string and fails if any view renders it as markup.
- A critical finding read as a pass because "76 / B" was the biggest thing on
  screen. The summary leads with the API's `headline`; the score sits in a
  collapsed "secondary" disclosure. `verify_ui.py --fixture demos` fails if the
  sample is not headed "Action required".
- The map shrank to an unreadable 351 px on a phone, and tabs scrolled out of
  view. The demos check loads the sample at 403 px and 1280 px and fails on
  page-level sideways scroll, a tab off screen, or a map label under 9 px.
- Two paths from one source into one tool (instructions and user message) read
  the same in the Compare cards. Each row now names its way in, and the demos
  check fails if two such rows match or if a demo's fixed revision still lists
  a path.
- The first version of the source diff returned short lines of a multi-line prompt.
  `tests/test_redaction.py` searches `/api/diff` for planted prompts, and
  `tests/test_source_changes.py` holds the multi-line case.
- The store's dashboard shares `app.css` and `fonts.css`, but serves only files it names.
  A new font needs a route in `src/aibom/store/dashboard.py`.
- Style rules (no gradient, no shadow, local files only, one demo, every icon defined)
  are checked in `tests/test_web_ui.py`; `verify_ui.py --fixture demos` checks the
  rendered page for the same, for names of controls and for requests to other hosts.
- "No edges" looked like "no dependencies". The Dependencies tab renders the
  API's full `dependencies` table and says "relations unresolved" when no
  edge-recording lockfile exists; the map says when it has nothing to connect.

```json verify
{
  "id": "web-ui",
  "paths": [
    "web/**",
    "scripts/verify_ui.py"
  ],
  "tests": [
    "tests/test_web_ui.py"
  ],
  "smoke": [],
  "ui": ["vulnerable-ai-app", "vulnerable-ts-agent", "demos"],
  "manual": [
    "A human reviews the screenshot for layout and readability."
  ]
}
```
