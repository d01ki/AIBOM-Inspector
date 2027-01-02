# Web UI

## Overview

A dependency-free page with no build step (`web/index.html`, `app.css`,
`app.js`) that drives the API. It contains the scan form, the result tabs (agent security,
findings, Dependencies, inventory, exports), the compare and drift view, and
the hero demos. It also works when served from GitHub Pages with a separate
backend (`?api=`).

## Entry points

`aibom serve`, then `http://localhost:8000/`. `?repo=<url>` pre-fills the
form and starts the scan, `?demo=1` runs the bundled demo, and `?api=<url>`
offers a backend: the address is prefilled under *Advanced* and used only
after the visitor chooses *Use this backend*; nothing starts automatically
until then. A backend other than the page's own origin is always named
under the scan form.

## Source

`web/index.html`, `web/app.css`, `web/app.js`, `web/favicon.svg`.

## Depends on

The HTTP API response shapes (`graph`, `findings`, `inventory`,
`agent_security`, `cyclonedx`, and the drift payloads).

## Normal paths

Scan → results visible → Dependencies tab draws directed, typed edges →
clicking a node lists its connections with evidence.

## Error paths

A backend error shows a status message, not a blank page. A missing DOM id
must not throw at load (guarded by `tests/test_web_ui.py`).

## Boundaries

An empty graph shows "No components to graph." and hides the legends. Long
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
browser run. The attack-path visualization (impact and exposure paths) is not
yet covered by a browser check.

The page is `web/index.html` + `app.css` + `app.js` (+ `favicon.svg`), served
side by side with no build step; the structural test reads all three. The UI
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
- Bigger node labels moved the centre of a node group into empty space, so
  clicking the group missed; the check clicks the node's circle.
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
