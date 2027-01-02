"""Drive the real web UI against a local fixture and capture evidence.

Starts the FastAPI app (UI + API) in-process on a free port, with the repo
cloner replaced by a read-only copy of a local fixture, so no network is used.
A headless Chromium then loads ``/?repo=...`` (which starts the scan), opens the
Dependencies tab, selects the best-connected node, and records:

* ``<out>/ui-<fixture>.png``      - screenshot of the dependency graph
* ``<out>/ui-<fixture>.json``     - DOM measurements + console errors + status

``--fixture demos`` instead opens the bundled offline fixtures (sample scan,
privilege drift, MCP tool exposure, compare; ``?demo=`` names them, only one has
a button on the page) and checks that each one draws a
dependency map with directed, evidence-labelled edges
(``<out>/ui-demos-<demo>.png`` and ``<out>/ui-demos.json``). It then loads the
sample at 403 px and 1280 px wide and checks the page does not scroll
sideways, every result tab is on screen, and map labels stay readable
(``<out>/ui-demos-viewport-<width>.png``). The sample's Dependencies tab must
draw one node per package and one lockfile-cited arrow per recorded dependency
(``<out>/ui-demos-dependency-graph.png``). Finally it replays the demos with
every repository-controlled string in the API responses carrying an HTML
payload, and fails if any view renders it as markup (escaping regression).

The run also clicks the page's one demo and checks what the redesign promises:
before and after side by side, the changed source line, no request to another
host, no gradient or shadow, and a name for every control
(``<out>/ui-demos-explore-demo.png``).

A fixture run also checks that the scan went through ``/api/scan/stream`` and
that the backend reported its stages.

Exit code: 0 PASS, 1 FAIL (an assertion about the page failed), 2 BLOCKED
(Playwright or a browser is unavailable). Never reports PASS for a check it
could not run.

Usage::

    python scripts/verify_ui.py --fixture vulnerable-ai-app --out verify-out
"""

from __future__ import annotations

import argparse
import contextlib
import json
import shutil
import socket
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures"

PASS, FAIL, BLOCKED = 0, 1, 2


def _free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _serve(fixture: Path, port: int) -> Any:
    import uvicorn

    from aibom.server.app import create_app, get_cloner

    @contextlib.contextmanager
    def fake_clone(_url: str, *, ref: str | None = None) -> Iterator[Path]:
        # A throwaway copy, as the real cloner would give: the scan can never
        # touch the fixture in the working tree.
        with tempfile.TemporaryDirectory() as tmp:
            dest = Path(tmp) / fixture.name
            shutil.copytree(fixture, dest)
            yield dest

    app = create_app()
    app.dependency_overrides[get_cloner] = lambda: fake_clone
    server = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning"))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("server did not start")
        time.sleep(0.05)
    return server


DEMOS = "demos"
# (name, value of ``?demo=``, dependency-map host, legend, detail panel)
_DEMO_CASES = (
    ("sample", "1", "graph", "edgeLegend", "graphDetail"),
    ("privilege-drift", "policy", "driftDepGraph", "driftDepLegend", "driftDepDetail"),
    ("mcp-tool-exposure", "mcp", "driftDepGraph", "driftDepLegend", "driftDepDetail"),
    ("compare", "drift", "compareDepGraph", "compareDepLegend", "compareDepDetail"),
)
#: Narrow phone and desktop widths from the review's acceptance criteria.
_VIEWPORTS = (403, 1280)
#: Smallest rendered map label height, in CSS pixels, that still reads.
_MIN_LABEL_PX = 9.0
_RESULTS = {"1": "#securitySummary .headline"}


def _open_demo(page: Any, port: int, name: str) -> None:
    """Open a bundled fixture by its link and wait for its result."""
    page.goto(f"http://127.0.0.1:{port}/?demo={name}")
    page.wait_for_selector(
        _RESULTS.get(name, "#compareResult:not([hidden]), #privResult:not([hidden])"),
        timeout=60_000,
    )
    # What is folded for a reader is opened for the checks.
    page.evaluate("() => document.querySelectorAll('.view:not([hidden]) details:not(.menu)')"
                  ".forEach(d => { d.open = true; })")


def _open_tab(page: Any, name: str) -> None:
    """Choose a result view as a reader does."""
    page.locator(f'[data-tab="{name}"]').click(timeout=60_000)


def _choose_node(page: Any, node: Any) -> None:
    """Click a card; focusing it first brings it into the frame."""
    node.focus()
    node.locator("rect.card").click()


def _viewport_checks(
    page: Any, port: int, width: int, out: Path
) -> tuple[dict[str, Any], list[str]]:
    """Load the sample at ``width`` and measure what a reader can actually reach."""
    page.set_viewport_size({"width": width, "height": 900})
    _open_demo(page, port, "1")
    checks: dict[str, Any] = page.evaluate(
        """(w) => {
          const tabs = [...document.querySelectorAll('.result-tab')].filter(t => !t.hidden);
          return {
            page_overflow_px: document.documentElement.scrollWidth - window.innerWidth,
            tabs: tabs.length,
            tabs_off_screen: tabs.filter(t => {
              const r = t.getBoundingClientRect(); return r.right > w + 1 || r.left < -1;
            }).map(t => t.dataset.tab),
            headline: document.querySelector('#securitySummary .headline-label').textContent,
            coverage: [...document.querySelectorAll('#securitySummary .coverage tbody tr')]
              .map(r => r.innerText.replace(/\\s+/g, ' ').trim()),
            coverage_cut_px: (t => t.scrollWidth - t.clientWidth)(
              document.querySelector('#securitySummary .coverage .tablewrap')),
            body_font_px: parseFloat(getComputedStyle(document.body).fontSize),
          };
        }""",
        width,
    )
    page.screenshot(path=str(out / f"ui-{DEMOS}-viewport-{width}.png"), full_page=True)
    page.wait_for_selector("#graph svg", timeout=60_000)
    checks["min_label_px"] = page.evaluate(
        "() => Math.min(...[...document.querySelectorAll('#graph .node text')]"
        ".map(t => t.getBoundingClientRect().height))"
    )
    page.locator("#graphSection").screenshot(path=str(out / f"ui-{DEMOS}-viewport-{width}-map.png"))
    failures = []
    prefix = f"viewport {width}px: "
    if checks["page_overflow_px"] > 0:
        failures.append(prefix + f"page scrolls sideways by {checks['page_overflow_px']}px")
    if checks["tabs_off_screen"]:
        failures.append(prefix + f"tabs off screen: {checks['tabs_off_screen']}")
    if checks["min_label_px"] < _MIN_LABEL_PX:
        failures.append(prefix + f"map labels {checks['min_label_px']:.1f}px < {_MIN_LABEL_PX}px")
    if checks["body_font_px"] < 14:
        failures.append(prefix + "body text below 14px")
    if not any(row.startswith("Python") and "% of" in row for row in checks["coverage"]):
        failures.append(prefix + f"coverage table does not state Python: {checks['coverage']}")
    if checks["coverage_cut_px"] > 0:
        failures.append(prefix + f"coverage table is cut by {checks['coverage_cut_px']}px")
    if checks["headline"] != "Action required":
        failures.append(prefix + "sample with a critical finding is not headed 'Action required'")
    return checks, failures


_PAGE_RULES = """() => {
  const seen = [...document.querySelectorAll('body *')].filter(e => e.checkVisibility());
  const style = (e, key) => getComputedStyle(e)[key];
  const name = (e) => e.getAttribute('aria-label') || e.textContent.trim() || e.title
    || [...(e.labels || [])].map(l => l.textContent.trim()).join('');
  return {
    overflow_px: document.documentElement.scrollWidth - document.documentElement.clientWidth,
    gradients: seen.filter(e => style(e, 'backgroundImage').includes('gradient')).length,
    shadows: seen.filter(e => style(e, 'boxShadow') !== 'none'
      && e !== document.activeElement).map(e => e.className),
    unnamed: seen.filter(e => e.matches('button, a, input, select, summary, [role=button]')
      && !name(e)).map(e => e.outerHTML.slice(0, 90)),
    small_text: [...new Set(seen.filter(e => !e.closest('svg') && [...e.childNodes].some(
      n => n.nodeType === 3 && n.textContent.trim()) && parseFloat(style(e, 'fontSize')) < 12)
      .map(e => e.className || e.tagName))],
  };
}"""


def _explore_demo_checks(
    page: Any, port: int, width: int, out: Path
) -> tuple[dict[str, Any], list[str]]:
    """One click: identical components, one new path, and the line that made it."""
    foreign: list[str] = []
    origin = f"http://127.0.0.1:{port}/"

    def watch(request: Any) -> None:
        if not request.url.startswith((origin, "data:", "blob:")):
            foreign.append(request.url)

    page.on("request", watch)
    page.set_viewport_size({"width": width, "height": 900})
    page.goto(origin)
    page.evaluate("() => document.fonts.ready")
    failures = []
    checks: dict[str, Any] = {"start": page.evaluate(_PAGE_RULES)}
    checks["demo_buttons"] = page.get_by_role("button", name="demo").count()
    with page.expect_response("**/api/diff/demo*") as response:
        page.get_by_role("button", name="Explore demo").click()
    body = response.value.json()
    page.wait_for_selector("#compareResult:not([hidden]) .path-change")
    checks["result"] = page.evaluate(_PAGE_RULES)
    checks |= page.evaluate("""() => {
      const text = (s) => [...document.querySelectorAll(s)].map(e => e.innerText.trim());
      const red = (s) => document.querySelectorAll(s + '.is-risk').length;
      const [before, after] = [...document.querySelectorAll('.side')];
      return {
        metrics: text('#compareResult .metrics-3 .metric'),
        before: [...before.querySelectorAll('.path-node')].map(e => e.innerText),
        after: [...after.querySelectorAll('.path-node')].map(e => e.innerText),
        red_before: red('.side:first-child .path-node'),
        red_after: red('.side:last-child .path-node'),
        side_by_side: before.getBoundingClientRect().top === after.getBoundingClientRect().top,
        cited_lines: text('.diff .is-cited .tx'),
        folds: text('#comparePanels .fold-state'),
        fonts: [...document.fonts].filter(f => f.status === 'loaded').map(f => f.family),
        demo_offered_again: document.querySelector('#demoSection').checkVisibility(),
      };
    }""")
    page.screenshot(path=str(out / f"ui-{DEMOS}-explore-demo-{width}.png"), full_page=True)
    page.locator(".side:last-child .path-node.is-risk").last.click()
    checks["evidence"] = page.locator(".node-detail:visible").inner_text()
    checks["foreign_requests"] = foreign
    page.remove_listener("request", watch)
    prefix = f"explore demo {width}px: "
    new = [c for c in body["drift"]["changes"] if c["kind"] == "impact_path_added"]
    path = new[0]["details"]["nodes"]
    changed = next(n for n in path if n["file"] == "prompts/builder.py")
    expected = (body["drift"]["bom"]["identical"] and len(new) == 1
                and "\n0" in checks["metrics"][0] and "\n1" in checks["metrics"][1]
                and "Not evaluated" in checks["metrics"][2])
    if not expected:
        failures.append(prefix + f"the summary is not the API's answer: {checks['metrics']}")
    if checks["demo_buttons"] != 1 or checks["demo_offered_again"]:
        failures.append(prefix + "the page does not offer exactly one demo")
    if checks["red_before"] or not checks["red_after"]:
        failures.append(prefix + "red does not mark the new path only")
    if checks["side_by_side"] != (width > 640):
        failures.append(prefix + "before and after are not placed as designed")
    if f"{changed['file']}:{changed['line']}" not in checks["evidence"]:
        failures.append(prefix + f"no file:line for the changed step: {checks['evidence']}")
    if len(checks["cited_lines"]) != 1 or "problem" not in checks["cited_lines"][0]:
        failures.append(prefix + f"the changed line is not marked: {checks['cited_lines']}")
    if checks["folds"].count("Not evaluated") != 2 or "No change" not in checks["folds"]:
        failures.append(prefix + f"not evaluated and no change are mixed: {checks['folds']}")
    if set(checks["fonts"]) != {"Geist", "Geist Mono"}:
        failures.append(prefix + f"fonts loaded: {checks['fonts']}")
    if foreign:
        failures.append(prefix + f"requests to other hosts: {foreign}")
    for where in ("start", "result"):
        for rule, found in checks[where].items():
            if (found > 0) if isinstance(found, int) else found:
                failures.append(prefix + f"{where}: {rule}: {found}")
    return checks, failures


def _map_controls_checks(page: Any, port: int) -> tuple[dict[str, Any], list[str]]:
    """Zoom, drag, fit, full screen, search and close work on the map."""
    page.set_viewport_size({"width": 1280, "height": 900})
    _open_demo(page, port, "1")
    view = "() => ({...document.querySelector('#graph')._view})"
    steps = {"start": page.evaluate(view)}
    page.locator("#graph").scroll_into_view_if_needed()
    page.locator('.graph-frame:has(#graph) [data-zoom="in"]').click()
    steps["zoomed"] = page.evaluate(view)
    box = page.locator("#graph").bounding_box()
    page.mouse.move(box["x"] + box["width"] / 2, box["y"] + box["height"] - 20)
    page.mouse.down()
    page.mouse.move(box["x"] + box["width"] / 2 - 60, box["y"] + box["height"] - 50, steps=4)
    page.mouse.up()
    steps["dragged"] = page.evaluate(view)
    page.locator('.graph-frame:has(#graph) [data-zoom="fit"]').click()
    steps["fitted"] = page.evaluate(view)
    page.locator('.graph-frame:has(#graph) [data-zoom="full"]').click()
    page.wait_for_function("() => document.fullscreenElement")
    page.wait_for_timeout(300)
    steps["full_screen_px"] = page.evaluate("() => document.querySelector('#graph').clientHeight")
    page.evaluate("() => document.exitFullscreen()")
    page.wait_for_function("() => !document.fullscreenElement")
    search = page.locator(".graph-frame:has(#graph) .graph-search")
    search.fill("run_diag")
    search.press("Enter")
    steps["found"] = page.locator("#graphDetail .dt-name").inner_text()
    page.locator("#graphDetail .detail-close").click()
    steps["closed"] = not page.locator("#graphDetail").is_visible()
    steps["red"] = page.evaluate(
        "() => document.querySelector('#graph')._nodes.filter(n => n.risk).map(n => n.type)")
    failures = []
    if steps["zoomed"]["k"] <= steps["start"]["k"]:
        failures.append("map: zoom in does not enlarge")
    if round(steps["dragged"]["x"] - steps["zoomed"]["x"]) != -60:
        failures.append(f"map: dragging does not move it: {steps}")
    if steps["full_screen_px"] < 600:
        failures.append(f"map: full screen is only {steps['full_screen_px']}px high")
    if not steps["found"].startswith("run_diagnostic") or not steps["closed"]:
        failures.append("map: search or close does not work")
    if sorted(steps["red"]) != ["input", "operation", "prompt", "tool"]:
        failures.append(f"map: the attack path is not what is red: {steps['red']}")
    return steps, failures


#: Appended to every repository-controlled string: closes an attribute and a
#: tag, then adds an element the check can count.
_INJECTION = "\"'><img src=x onerror=\"window.__xss=1\"><b data-pwned=1>"
#: Enum-like fields the UI switches on. Every other string (names, labels,
#: files, versions, ids) can come from a scanned repository.
_ENUM_KEYS = frozenset({
    "severity", "type", "status", "role", "kind", "verdict", "state", "relations",
    "scope", "category", "source_kind", "sink_kind", "trust_boundary", "evidence_level",
    "usage", "change_type", "bomFormat", "specVersion", "edge_type", "reachable",
    "strength", "privileged", "impact", "confidence_level", "lifecycle", "match",
    "severity_rule", "operation_class", "effect", "decision", "mode", "level",
    "change", "sending",
})


def _taint(value: Any, key: str | None = None) -> Any:
    if isinstance(value, dict):
        return {k: _taint(v, k) for k, v in value.items()}
    if isinstance(value, list):
        return [_taint(v, key) for v in value]
    if isinstance(value, str) and key not in _ENUM_KEYS and not value.startswith("http"):
        return value + _INJECTION
    return value


def _dependency_graph_checks(page: Any, port: int, out: Path) -> tuple[dict[str, Any], list[str]]:
    """The sample's package graph matches the API's dependency table, edge for edge."""
    page.set_viewport_size({"width": 1280, "height": 1000})
    with page.expect_response(lambda r: r.url.endswith("/api/demo")) as response:
        _open_demo(page, port, "1")
    summary = response.value.json()["dependencies"]["summary"]
    _open_tab(page, "deps")
    page.wait_for_selector("#depsGraph svg", timeout=60_000)
    checks: dict[str, Any] = page.evaluate(
        """() => ({
          nodes: document.querySelectorAll('#depsGraph .node').length,
          edges: document.querySelectorAll('#depsGraph path.edge').length,
          edges_citing_lockfile: [...document.querySelectorAll('#depsGraph path.edge title')]
            .filter(t => /\\.lock:\\d+\\)$/.test(t.textContent)).length,
          left_to_right: document.querySelector('#depsGraph')._links.every(l => l.t.x > l.s.x),
        })"""
    )
    page.locator("#depsSection").screenshot(path=str(out / f"ui-{DEMOS}-dependency-graph.png"))
    _choose_node(page, page.locator("#depsGraph .node").first)
    checks["detail"] = page.locator("#depsDetail").inner_text()
    checks["api"] = {"total": summary["total"], "edges": summary["edges"]}
    failures = []
    if checks["nodes"] != summary["total"] or checks["edges"] != summary["edges"]:
        failures.append(f"dependency graph: drew {checks['nodes']} nodes / {checks['edges']} "
                        f"edges, API has {summary['total']} / {summary['edges']}")
    if checks["edges_citing_lockfile"] != checks["edges"]:
        failures.append("dependency graph: an edge does not cite its lockfile line")
    if not checks["left_to_right"]:
        failures.append("dependency graph: an arrow points backwards (layering broke)")
    if ".lock:" not in checks["detail"]:
        failures.append("dependency graph: the detail panel shows no lockfile evidence")
    return checks, failures


def _injection_checks(page: Any, port: int) -> tuple[dict[str, Any], list[str]]:
    """Render every demo view from tainted API data; nothing may become markup."""

    def tainted(route: Any) -> None:
        response = route.fetch()
        route.fulfill(response=response, json=_taint(response.json()))

    patterns = ("**/api/demo", "**/api/diff/demo*", "**/api/agent-drift/demo*",
                "**/api/demo/affected*")
    for pattern in patterns:
        page.route(pattern, tainted)
    count = "() => [window.__xss || 0, document.querySelectorAll('[data-pwned]').length]"
    checks: dict[str, Any] = {}
    page.set_viewport_size({"width": 1400, "height": 1000})
    _open_demo(page, port, "1")
    for tab in page.locator(".result-tab:not([hidden])").all():
        name = tab.get_attribute("data-tab")
        _open_tab(page, name)
        if name == "graph":
            page.wait_for_selector("#graph svg", timeout=60_000)
            # Opens the detail panel, which renders names and evidence too.
            _choose_node(page, page.locator("#graph .node").first)
            # The names in the list are tainted too, and the server knows none of them.
            page.evaluate("""() => { const pick = document.querySelector('#affectedStart');
              pick.add(new Option('openai', 'sdk:openai')); pick.value = 'sdk:openai';
              document.querySelector('#affectedVersion').value = ''; }""")
            page.locator("#affectedRun").click()
            page.wait_for_selector("#affectedTable", timeout=60_000)
    checks["sample"] = page.evaluate(count)
    for demo in ("drift", "policy", "mcp"):
        _open_demo(page, port, demo)
        nodes = page.locator(".path-node")
        if nodes.count():
            nodes.first.dispatch_event("click")
        checks[demo] = page.evaluate(count)
    for pattern in patterns:
        page.unroute(pattern)
    failures = [f"injection: {view} rendered repository data as markup {found}"
                for view, found in checks.items() if any(found)]
    return checks, failures


def _revision_checks(page: Any, port: int) -> tuple[dict[str, Any], list[str]]:
    """Compare cards: clean before, one path after, clean when fixed, and rows tell apart."""
    rows = """(id) => [...document.querySelectorAll(`#${id} li`)].map(li => li.innerText)"""
    checks: dict[str, Any] = {}
    failures: list[str] = []

    def add_message_path(route: Any) -> None:
        response = route.fetch()
        body = response.json()
        paths = body["candidate_paths"]["impact"]
        # Same severity on purpose: only the route may tell the two rows apart.
        paths.append({**paths[0], "path_class": "direct_input", "route_label": "user message"})
        route.fulfill(response=response, json=body)

    def compare(demo: str) -> tuple[list[str], list[str]]:
        _open_demo(page, port, demo)
        return page.evaluate(rows, "baselineCard"), page.evaluate(rows, "candidateCard")

    for demo, repaired in (("drift", "fixed"), ("typescript", "typescript-fixed")):
        before, after = compare(demo)
        _, fixed = compare(repaired)
        checks[demo] = {"before": before, "after": after, "fixed": fixed}
        if before or fixed or len(after) != 1:
            failures.append(f"{demo}: expected 0 -> 1 -> 0 paths, got "
                            f"{len(before)} -> {len(after)} -> {len(fixed)}")
    page.route("**/api/diff/demo*", add_message_path)
    _, after = compare("typescript")
    page.unroute("**/api/diff/demo*")
    checks["two_ways_in"] = after
    if len(after) != 2 or len(set(after)) != 2:
        failures.append(f"compare: two paths into one tool read the same: {after}")
    return checks, failures


def _tool_change_checks(page: Any, port: int, out: Path) -> tuple[dict[str, Any], list[str]]:
    """ "What agents can do" and "MCP servers": a row per change, the review marked, and
    no markup from names."""
    from aibom.agent_security.analyzer import analyze
    from aibom.capability_drift import compare_capabilities
    from aibom.mcp_manifest import DEFAULT_MCP_MANIFEST, compare_mcp, find_mcp_manifest
    from aibom.service import run_scan

    def scanned(name: str) -> Any:
        root = ROOT / "examples" / "capability-drift" / name
        inventory = run_scan(root).inventory
        return inventory, analyze(root, inventory)

    def recorded(name: str) -> Any:
        return find_mcp_manifest(ROOT / "examples" / "mcp-manifest" / name, DEFAULT_MCP_MANIFEST)

    base, manifest = scanned("baseline"), recorded("baseline")
    reports = []
    for name in ("candidate", "unreadable"):
        side = scanned(name)
        reports.append(("capabilities", name, compare_capabilities(
            base[0], side[0], base[1], side[1])))
    for name in ("candidate", "unavailable"):
        reports.append(("mcp", name, compare_mcp(manifest, recorded(name))))

    checks: dict[str, Any] = {}
    failures: list[str] = []
    page.set_viewport_size({"width": 1280, "height": 1000})
    for (key, name, result), tainted in [(item, flag) for item in reports for flag in (0, 1)]:
        report = result.model_dump(mode="json")
        sent = _taint(report) if tainted else report

        # Playwright passes the request as a second argument, so the rest is keyword-only.
        def fulfill(route: Any, *, key: str = key, sent: Any = sent) -> None:
            response = route.fetch()
            route.fulfill(response=response, json={**response.json(), key: sent})

        table = {"capabilities": "#capabilityChanges", "mcp": "#mcpChanges"}[key]
        page.route("**/api/diff/demo*", fulfill)
        _open_demo(page, port, "drift")
        page.wait_for_selector(table, timeout=10_000)
        page.unroute("**/api/diff/demo*")
        rows = page.locator(f"{table} tbody tr").all_inner_texts()
        label = f"{key} {name}" + (" tainted" if tainted else "")
        checks[label] = rows
        if len(rows) != len(report["changes"]):
            failures.append(f"{label}: {len(rows)} rows for {len(report['changes'])} changes")
        if tainted and page.locator("[data-pwned]").count():
            failures.append(f"{label}: repository data rendered as markup")
        if not tainted:
            marked = ["review required" in row.lower() for row in rows]
            if marked != [not change["confirmed"] for change in report["changes"]]:
                failures.append(f"{label}: review marks are wrong: {rows}")
            page.locator(table).locator("xpath=../..").screenshot(
                path=str(out / f"ui-{DEMOS}-{key}-{name}.png")
            )
        page.goto("about:blank")  # the next table must not be this one
    return checks, failures


def _change_graph_checks(page: Any, port: int, out: Path) -> tuple[dict[str, Any], list[str]]:
    """One map for two revisions: from an agent to its model, tool and identity and their
    evidence, marks besides color, a cycle that ends, and no markup from names."""
    from aibom.agent_security.analyzer import analyze
    from aibom.change_graph import Revision, compare_graphs
    from aibom.mcp_manifest import DEFAULT_MCP_MANIFEST, find_mcp_manifest
    from aibom.service import run_scan

    def revision(name: str) -> Any:
        root = ROOT / "examples" / "change-graph" / name
        scan = run_scan(root)
        return Revision(scan=scan, agents=analyze(root, scan.inventory),
                        mcp=find_mcp_manifest(root, DEFAULT_MCP_MANIFEST))

    marks = {"added": "+", "removed": "\u2212", "changed": "\u0394", "unconfirmed": "?"}
    checks: dict[str, Any] = {}
    failures: list[str] = []
    page.set_viewport_size({"width": 1400, "height": 1000})
    base = revision("baseline")
    for name, tainted in (("candidate", 0), ("unreadable", 0), ("candidate", 1)):
        graph = compare_graphs(base, revision(name)).model_dump(mode="json")
        templates = {side: f"https://forge.example/{side}/{{path}}#L{{line}}"
                     for side in ("baseline", "candidate")}
        graph["source_url_templates"] = templates
        loop = next(n for n in graph["nodes"] if n["type"] == "agent")
        graph["edges"].append({**graph["edges"][0], "id": "rel:self", "type": "delegates_to",
                               "source": loop["id"], "target": loop["id"], "change": "added"})
        sent = _taint(graph) if tainted else graph

        def fulfill(route: Any, *, sent: Any = sent) -> None:
            response = route.fetch()
            route.fulfill(response=response, json={**response.json(), "change_graph": sent})

        page.route("**/api/diff/demo*", fulfill)
        _open_demo(page, port, "drift")
        page.wait_for_selector("#graphChanges", timeout=10_000)
        page.unroute("**/api/diff/demo*")
        label = f"{name}" + (" tainted" if tainted else "")
        agent = page.locator("#compareDepGraph .node[aria-label*='support']").first
        if tainted:
            _choose_node(page, agent)
            page.locator("#graphChanges [data-select]").first.click()
            if page.locator("[data-pwned]").count():
                failures.append(f"change graph {label}: repository data rendered as markup")
            continue
        drawn = {kind: page.locator(f"#compareDepGraph .c-{kind} > .change-mark")
                 .all_text_contents() for kind in marks}
        wanted = {kind: sum(n["change"] == kind for n in graph["nodes"]) for kind in marks}
        for kind, mark in marks.items():
            if drawn[kind] != [mark] * wanted[kind]:
                failures.append(f"change graph {label}: {kind} nodes marked {drawn[kind]}")
        edge_marks = page.locator("#compareDepGraph .edge-mark").count()
        if edge_marks != sum(e["change"] != "unchanged" for e in graph["edges"]):
            failures.append(f"change graph {label}: {edge_marks} relations are marked")
        rows = page.locator("#graphChanges tbody tr").all_inner_texts()
        width = page.evaluate("() => document.getElementById('compareDepGraph')._W")
        if width > 1400:
            failures.append(f"change graph {label}: the cycle spread the map to {width}px")
        # By keyboard: the agent, then each thing it is connected to, then that one's evidence.
        reached = {}
        for kind in ("model", "tool", "identity"):
            agent.focus()
            page.keyboard.press("Enter")
            near = page.locator("#compareDepDetail li", has_text=f"({kind})").first
            near.locator("button[data-near]").first.focus()
            page.keyboard.press("Enter")
            panel = page.locator("#compareDepDetail")
            reached[kind] = {
                "title": panel.locator(".dt-type").inner_text(),
                "link": panel.locator("a.src").first.get_attribute("href"),
                "focused": page.evaluate("() => document.activeElement.getAttribute('aria-label')"),
            }
            if (not reached[kind]["title"].lower().startswith(kind)
                    or "https://forge.example/" not in str(reached[kind]["link"])
                    or f", {kind}" not in str(reached[kind]["focused"])):
                failures.append(f"change graph {label}: {kind} not reached: {reached[kind]}")
        _choose_node(page, agent)
        page.locator("#compareDepStages").scroll_into_view_if_needed()
        page.locator("#compareDepGraph").locator("xpath=ancestor::div[contains(@class,"
                                                 "'graphgrid')]").screenshot(
            path=str(out / f"ui-{DEMOS}-change-graph-{name}.png"))
        page.locator("#compareDepChanges").screenshot(
            path=str(out / f"ui-{DEMOS}-change-graph-{name}-rows.png"))
        stages = {}
        for stage, side in (("before", "before"), ("after", "after"), ("changes", None)):
            page.locator(f"[data-change-stage={stage}]").click()
            stages[stage] = page.locator("#compareDepGraph .node").count()
            if side and stages[stage] != sum(n[side] is not None for n in graph["nodes"]):
                failures.append(f"change graph {label}: {stage} shows {stages[stage]} nodes")
        checks[label] = {"marks": drawn, "rows": len(rows), "reached": reached, "stages": stages,
                         "width": width, "status": page.locator("#compareDepStatus").inner_text()}
        page.goto("about:blank")
    return checks, failures


def _kept_function_checks(page: Any, port: int) -> tuple[dict[str, Any], list[str]]:
    """What a redesign once dropped or hid: use each as a reader does, by clicking."""
    failures: list[str] = []
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto(f"http://127.0.0.1:{port}/")
    page.locator("#loadExample").click()
    if not page.input_value("#repo").startswith("https://github.com/"):
        failures.append("kept: the example repository is not filled in")
    for _ in range(2):  # the link also opens what the reader has closed
        page.locator(".page-footer a", has_text="Help").click()
        page.locator("#help .help-grid").wait_for(timeout=5_000)
        page.locator("#help > summary").click()
    page.locator("#exploreDemo").click()
    page.wait_for_selector("#compareResult:not([hidden])", timeout=60_000)
    for panel in ("#otherChanges", "#compareDepGraph > svg"):
        if not page.locator(panel).is_visible():
            failures.append(f"kept: {panel} changed but is folded away")
    page.locator("#demoFix").click()
    page.locator(".path-change h3", has_text="Removed attack path").wait_for(timeout=60_000)
    page.locator("#demoFull").click()
    page.wait_for_selector("#securitySummary .headline", timeout=60_000)
    for shown in ("#affectedForm", "#exposurePaths", "#securitySummary .limits ul"):
        if not page.locator(shown).is_visible():
            failures.append(f"kept: {shown} is not visible in a result")
    if "confidence" not in page.locator("#impactPaths").inner_text():
        failures.append("kept: an attack path does not state its confidence")
    tabs = page.locator(".result-tab:visible")
    names = [name.split("\n")[0].strip() for name in tabs.all_inner_texts()]
    for index in range(tabs.count()):
        tabs.nth(index).click()
        if page.locator(".tab-panel:visible").count() != 1:
            failures.append(f"kept: tab {names[index]} does not open its view")
    if len(names) != 7:
        failures.append("kept: not all seven result views have a visible tab")
    return {"tabs": names}, failures


def _affected_checks(page: Any, port: int, out: Path) -> tuple[dict[str, Any], list[str]]:
    """"What uses it?": the table is the API's answer, and a limit that was hit is said."""
    failures: list[str] = []
    page.set_viewport_size({"width": 1280, "height": 1000})
    _open_demo(page, port, "1")

    def search(depth: int) -> dict[str, Any]:
        page.locator("#affectedDepth").fill(str(depth))
        with page.expect_response(lambda r: "/affected?" in r.url) as response:
            page.locator("#affectedDepth").press("Enter")
        page.wait_for_function(
            "() => /found|No use/.test(document.querySelector('#affectedStatus').textContent)"
        )
        answer: dict[str, Any] = response.value.json()
        return answer

    page.locator("#affectedStart").select_option("sdk:openai")
    checks: dict[str, Any] = {"versions": page.locator("#affectedVersion option").all_inner_texts()}
    answer = search(10)
    rows = page.locator("#affectedTable tbody tr")
    checks |= {"status": page.locator("#affectedStatus").inner_text(), "rows": rows.count()}
    if rows.count() != len(answer["items"]) or not rows.count():
        failures.append("affected: the table does not have the API's items")
    steps = page.locator("#affectedTable .affected-path > li").count()
    if steps != sum(len(item["path"]) for item in answer["items"]):
        failures.append("affected: a path lacks a step")
    if "uv.lock:" not in rows.last.inner_text():
        failures.append("affected: the path of the last row cites no lockfile line")
    page.locator("#affectedSection").screenshot(path=str(out / f"ui-{DEMOS}-affected.png"))
    search(1)
    checks["limited"] = page.locator("#affectedResult .affected-notes").inner_text()
    if "Stopped at the limit of 1 steps" not in checks["limited"]:
        failures.append("affected: the depth limit is not reported")
    page.set_viewport_size({"width": 390, "height": 900})
    checks["overflow_390"] = page.evaluate(
        "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"
    )
    if checks["overflow_390"] > 0:
        failures.append("affected: the page scrolls sideways at 390 px")
    page.locator("#affectedSection").screenshot(path=str(out / f"ui-{DEMOS}-affected-390.png"))
    return checks, failures


def _data_flow_checks(page: Any, port: int, out: Path) -> tuple[dict[str, Any], list[str]]:
    """The example's data flows: can be sent, was sent and the controls are told apart."""
    from aibom.agent_security.analyzer import analyze
    from aibom.data_flows import data_flows
    from aibom.data_manifest import DEFAULT_DATA_MANIFEST, load_data_manifest
    from aibom.service import run_scan

    root = Path(__file__).parents[1] / "examples" / "data-flows"
    scan = run_scan(root)
    agents = analyze(root, scan.inventory, display_target="data-flows")
    report = data_flows(
        scan, agents, load_data_manifest(root, DEFAULT_DATA_MANIFEST), root
    ).model_dump(mode="json")
    failures: list[str] = []
    checks: dict[str, Any] = {}

    def sample(change: dict[str, Any] | None) -> None:
        def answer(route: Any) -> None:
            response = route.fetch()
            payload = response.json()
            route.fulfill(
                response=response, json=payload | ({"data_flows": change} if change else {})
            )

        page.route("**/api/demo", answer)
        _open_demo(page, port, "1")
        _open_tab(page, "data")
        page.unroute("**/api/demo")

    page.set_viewport_size({"width": 1280, "height": 1000})
    sample(None)
    checks["without_manifest"] = page.locator("#dataStatus").inner_text()
    if "no aibom-data.yaml" not in checks["without_manifest"]:
        failures.append("data flows: the missing manifest is not reported")
    if page.locator("#dataPlaces tbody tr").count() == 0:
        failures.append("data flows: the sample's destinations are not listed")
    sample(report)
    text = page.locator("#dataFlowTable").inner_text()
    rows = page.locator("#dataFlowTable tbody tr").count()
    checks |= {"rows": rows, "status": page.locator("#dataStatus").inner_text()}
    if rows != len(report["flows"]):
        failures.append("data flows: the table does not have the report's flows")
    for words in ("Can be sent", "No path in the code", "Recorded", "No record supplied",
                  "In place", "Missing", "Not confirmed"):
        if words not in text:
            failures.append(f"data flows: '{words}' is not shown")
    page.locator("#dataSection").screenshot(path=str(out / f"ui-{DEMOS}-data-flows.png"))
    page.set_viewport_size({"width": 390, "height": 900})
    checks["overflow_390"] = page.evaluate(
        "() => document.documentElement.scrollWidth - document.documentElement.clientWidth"
    )
    if checks["overflow_390"] > 0:
        failures.append("data flows: the page scrolls sideways at 390 px")
    sample(_taint(report))
    checks["injection"] = page.evaluate(
        "() => [window.__xss || 0, document.querySelectorAll('[data-pwned]').length]"
    )
    if any(checks["injection"]):
        failures.append("data flows: repository data was rendered as markup")
    return checks, failures


def _graph_checks(page: Any, host: str, legend: str, detail: str) -> dict[str, Any]:
    """Count nodes/edges/arrows in one graph and read the best-connected node's panel."""
    checks: dict[str, Any] = {
        "nodes": page.locator(f"#{host} .node").count(),
        "edges": page.locator(f"#{host} .edge").count(),
        "edges_with_arrow": page.locator(f"#{host} .edge[marker-end]").count(),
        "edges_with_evidence": page.evaluate(
            "(h) => (document.getElementById(h)._links || [])"
            ".filter(l => l.evidence && l.evidence.length).length",
            host,
        ),
    }
    checks["edge_legend"] = page.locator(f"#{legend}").inner_text() if checks["edges"] else ""
    # A relation is named on its line or, in a dense map, in the legend.
    checks["unnamed_edges"] = page.evaluate(
        """([h, legend]) => (document.getElementById(h)._links || []).filter(l => !l.word
          && !document.getElementById(legend).textContent.includes(edgeStyle(l.type).label))
          .length""",
        [host, legend],
    )
    best = page.evaluate(
        """(h) => {
          const host = document.getElementById(h);
          const nodes = host._nodes || [];
          const links = host._links || [];
          let best = -1, score = -1;
          nodes.forEach((n, i) => {
            const s = links.filter(l => l.s.id === n.id || l.t.id === n.id).length;
            if (s > score) { score = s; best = i; }
          });
          return best;
        }""",
        host,
    )
    if best >= 0:
        _choose_node(page, page.locator(f"#{host} .node").nth(best))
        checks["detail_panel"] = page.locator(f"#{detail}").inner_text()
    return checks


def _graph_failures(checks: dict[str, Any], prefix: str = "") -> list[str]:
    failures = []
    if checks.get("nodes", 0) == 0:
        failures.append(prefix + "graph rendered no nodes")
    if checks.get("edges", 0) != checks.get("edges_with_arrow", -1):
        failures.append(prefix + "some edges have no direction marker")
    if checks.get("unnamed_edges"):
        failures.append(prefix + f"{checks['unnamed_edges']} edges do not say what they mean")
    if "Connections" not in checks.get("detail_panel", "Connections"):
        failures.append(prefix + "detail panel does not list connections")
    return failures


def run_demos(out: Path) -> int:
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("BLOCKED: playwright is not installed", file=sys.stderr)
        return BLOCKED
    out.mkdir(parents=True, exist_ok=True)
    port = _free_port()
    server = _serve(FIXTURES / "vulnerable-ai-app", port)  # demos never clone
    report: dict[str, Any] = {"fixture": DEMOS, "checks": {}, "console_errors": []}
    failures: list[str] = []
    try:
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch()
            except Exception as exc:  # noqa: BLE001 - any launch failure is BLOCKED
                print(f"BLOCKED: chromium unavailable: {exc}", file=sys.stderr)
                return BLOCKED
            page = browser.new_page(viewport={"width": 1400, "height": 1000})
            page.on(
                "console",
                lambda msg: report["console_errors"].append(msg.text)
                if msg.type == "error"
                else None,
            )
            page.on("pageerror", lambda err: report["console_errors"].append(str(err)))
            for name, link, host, legend, detail in _DEMO_CASES:
                _open_demo(page, port, link)
                page.wait_for_selector(f"#{host} svg", timeout=60_000)
                checks = _graph_checks(page, host, legend, detail)
                # Demo edges are all evidence-backed; an unlabelled one is a bug.
                if checks["edges_with_evidence"] != checks["edges"]:
                    failures.append(f"{name}: some edges carry no evidence")
                if checks["edges"] == 0:
                    failures.append(f"{name}: dependency map has no edges")
                failures += _graph_failures(checks, f"{name}: ")
                report["checks"][name] = checks
                page.locator(f"#{host}").locator("xpath=ancestor::div[contains(@class,"
                                                 "'graphgrid')]").screenshot(
                    path=str(out / f"ui-{DEMOS}-{name}.png")
                )
            for width in _VIEWPORTS:
                checks, problems = _viewport_checks(page, port, width, out)
                report["checks"][f"viewport-{width}"] = checks
                failures += problems
            for demo_width in (1280, 390):
                checks, problems = _explore_demo_checks(page, port, demo_width, out)
                report["checks"][f"explore-demo-{demo_width}"] = checks
                failures += problems
            checks, problems = _map_controls_checks(page, port)
            report["checks"]["map-controls"] = checks
            failures += problems
            checks, problems = _dependency_graph_checks(page, port, out)
            report["checks"]["dependency-graph"] = checks
            failures += problems
            checks, problems = _revision_checks(page, port)
            report["checks"]["revisions"] = checks
            failures += problems
            checks, problems = _tool_change_checks(page, port, out)
            report["checks"]["tool-changes"] = checks
            failures += problems
            checks, problems = _change_graph_checks(page, port, out)
            report["checks"]["change-graph"] = checks
            failures += problems
            checks, problems = _kept_function_checks(page, port)
            report["checks"]["kept-functions"] = checks
            failures += problems
            checks, problems = _affected_checks(page, port, out)
            report["checks"]["affected"] = checks
            failures += problems
            checks, problems = _data_flow_checks(page, port, out)
            report["checks"]["data-flows"] = checks
            failures += problems
            checks, problems = _injection_checks(page, port)
            report["checks"]["injection"] = checks
            failures += problems
            browser.close()
    finally:
        server.should_exit = True
    if report["console_errors"]:
        failures.append("browser console errors")
    report["failures"] = failures
    report["status"] = "FAIL" if failures else "PASS"
    (out / f"ui-{DEMOS}.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    summary = {k: {"nodes": v["nodes"], "edges": v["edges"]} if "nodes" in v else v
               for k, v in report["checks"].items()}
    print(json.dumps({"fixture": DEMOS, "status": report["status"], **summary,
                      "failures": failures}))  # ASCII: Windows consoles are cp932
    return FAIL if failures else PASS


def run(fixture_name: str, out: Path) -> int:
    if fixture_name == DEMOS:
        return run_demos(out)
    fixture = FIXTURES / fixture_name
    if not fixture.is_dir():
        print(f"FAIL: no fixture {fixture}", file=sys.stderr)
        return FAIL
    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("BLOCKED: playwright is not installed", file=sys.stderr)
        return BLOCKED

    out.mkdir(parents=True, exist_ok=True)
    port = _free_port()
    server = _serve(fixture, port)
    report: dict[str, Any] = {"fixture": fixture_name, "checks": {}, "console_errors": []}
    status = PASS
    try:
        with sync_playwright() as pw:
            try:
                browser = pw.chromium.launch()
            except Exception as exc:  # noqa: BLE001 - any launch failure is BLOCKED
                print(f"BLOCKED: chromium unavailable: {exc}", file=sys.stderr)
                return BLOCKED
            page = browser.new_page(viewport={"width": 1400, "height": 1000})
            page.on(
                "console",
                lambda msg: report["console_errors"].append(msg.text)
                if msg.type == "error"
                else None,
            )
            page.on("pageerror", lambda err: report["console_errors"].append(str(err)))

            def static_only(route: Any) -> None:
                # The UI asks for network enrichment; the check must stay offline.
                body = json.loads(route.request.post_data or "{}")
                body.update(resolve=False, vulns=False)
                route.continue_(post_data=json.dumps(body))

            # Both the stream and the plain fallback: never let either go online.
            page.route("**/api/scan", static_only)
            page.route("**/api/scan/stream", static_only)
            streamed: list[Any] = []
            page.on("response", lambda r: streamed.append(r)
                    if r.url.endswith("/api/scan/stream") else None)
            repo = f"https://github.com/example/{fixture_name}"
            page.goto(f"http://127.0.0.1:{port}/?repo={repo}")
            page.wait_for_selector("#graph svg, #graph .empty-graph", timeout=60_000)

            report["checks"].update(_graph_checks(page, "graph", "edgeLegend", "graphDetail"))
            lines = [json.loads(line) for r in streamed for line in r.text().splitlines()
                     if line.strip()]
            report["checks"]["stream_stages"] = [ln["stage"] for ln in lines if "stage" in ln]
            report["checks"]["stream_result"] = any("result" in ln for ln in lines)
            report["checks"]["status_text"] = page.locator("#status").text_content()
            page.locator("#graphSection").screenshot(path=str(out / f"ui-{fixture_name}.png"))
            browser.close()
    finally:
        server.should_exit = True

    checks = report["checks"]
    failures = _graph_failures(checks)
    stages = checks.get("stream_stages", [])
    if not checks.get("stream_result") or stages[:2] != ["clone", "collect"] \
            or stages[-1:] != ["report"]:
        failures.append(f"scan did not stream its stages and result: {stages}")
    if "resolve" in stages or "vulns" in stages:
        failures.append("the offline check reached a network stage (resolve/vulns)")
    if report["console_errors"]:
        failures.append("browser console errors")
    report["failures"] = failures
    if failures:
        status = FAIL
    report["status"] = {PASS: "PASS", FAIL: "FAIL"}[status]
    (out / f"ui-{fixture_name}.json").write_text(
        json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8", newline="\n"
    )
    print(json.dumps({"fixture": fixture_name, "status": report["status"], **checks,
                      "failures": failures}))  # ASCII: Windows consoles are cp932
    return status


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--fixture", default="vulnerable-ai-app")
    parser.add_argument("--out", type=Path, default=ROOT / "verify-out")
    args = parser.parse_args()
    if args.fixture == "store":
        from verify_store_ui import run_store

        return run_store(args.out, _free_port(), BLOCKED)
    return run(args.fixture, args.out)


if __name__ == "__main__":
    sys.exit(main())
