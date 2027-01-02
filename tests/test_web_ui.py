"""Guards for the single-page UI, which has no JavaScript test harness.

These are cheap structural checks, not a substitute for opening the page. They
exist because two classes of breakage shipped unnoticed and both are trivially
detectable from the file itself:

1. results were rendered into a container the stylesheet kept at
   ``display: none``, so every analysis succeeded invisibly;
2. removing a feature left ``$("id")`` lookups pointing at markup that no
   longer exists, which throws at load and takes the whole page with it.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

WEB = Path(__file__).resolve().parents[1] / "web"
# The page is markup + one stylesheet + one script, served side by side.
PARTS = ("index.html", "fonts.css", "app.css", "app.js")


@pytest.fixture(scope="module")
def page() -> str:
    return "\n".join((WEB / name).read_text(encoding="utf-8") for name in PARTS)


def test_the_page_loads_its_stylesheet_and_script() -> None:
    markup = (WEB / "index.html").read_text(encoding="utf-8")
    assert '<link rel="stylesheet" href="app.css">' in markup
    assert '<script src="app.js"></script>' in markup
    assert "<style>" not in markup and "<script>" not in markup


def _results_rule(page: str) -> str:
    """The base ``.results`` declaration block."""
    match = re.search(r"\n\.results \{(.*?)\}", page, re.S)
    assert match, ".results rule not found; did the stylesheet get restructured?"
    return match.group(1)


def test_results_container_is_not_hidden_by_the_stylesheet(page: str) -> None:
    """`display: none` here outlives `style.display = ""` and hides every result.

    Visibility belongs to the `hidden` attribute, which `[hidden]` implements
    with `!important`, so JavaScript can actually turn it off again.
    """
    assert "display" not in _results_rule(page), (
        "`.results` must not set `display`: the code toggles the `hidden` "
        "attribute, and a stylesheet `display` declaration wins over clearing "
        "an inline style"
    )
    assert "[hidden] { display: none !important; }" in page


def test_results_visibility_is_toggled_by_the_hidden_attribute(page: str) -> None:
    assert 'id="results" tabindex="-1" hidden' in page, "results must start hidden"
    assert '$("results").hidden = false;' in page
    assert '$("results").style.display' not in page, (
        "inline display toggling is what broke the results area; use .hidden"
    )


def test_every_element_id_used_by_the_script_exists_in_the_markup(page: str) -> None:
    """A stale `$("id")` after removing a feature throws and kills page load."""
    defined = set(re.findall(r'\bid="([A-Za-z0-9_-]+)"', page))
    # Literal lookups only: `$("step" + n)` is built at runtime and skipped.
    used = set(re.findall(r'\$\("([A-Za-z0-9_-]+)"\)', page))
    missing = sorted(used - defined)
    assert not missing, f"script references ids that are not in the markup: {missing}"


def test_revision_comparison_is_its_own_view(page: str) -> None:
    """Comparing revisions is a separate view over the diff API, not a scan mode.

    An earlier version made drift a *mode* of the scan panel and shared its
    result container; the review then asked for comparison and demos to leave
    the main analysis flow entirely (#43, #46).
    """
    for leftover in ("modeDrift", "driftFields", "driftResult", "runDriftDemo", "downloadDrift",
                     "heroDrift", "heroMcp"):
        assert leftover not in page, f"leftover drift UI reference: {leftover}"
    analyze = page.index('data-view="analyze"')
    compare_view = page.index('data-view="compare"')
    compare = page.index('id="compareSection"')
    assert analyze < page.index('id="scanResult"') < compare_view < compare
    assert 'id="compareView" hidden' in page
    assert 'id="compareResult" tabindex="-1" hidden' in page
    assert '$("compareResult").hidden = false;' in page
    # The page renders the engine's verdicts; it does not compute its own.
    assert "/api/diff/demo?" in page and '"/api/diff"' in page
    assert "drift.bom" in page and "security_boundary_changed" in page
    assert "agent_privileges" in page


def test_demos_are_labelled_and_never_claim_to_verify_user_code(page: str) -> None:
    assert "Bundled demo" in page and "Bundled sample" in page
    assert "bundled fixed revision" in page
    assert "gates CI" not in page, "say what fails CI (--fail-on), not that the demo gates it"
    assert "Same AIBOM" not in page
    assert "Compared components identical" in page


def test_the_page_can_be_pointed_at_a_backend(page: str) -> None:
    """Statically hosted, the page has no API of its own and must say so."""
    assert 'id="apiEndpoint"' in page
    assert "BackendUnavailable" in page
    assert "/api/health" in page


def test_the_page_offers_one_demo(page: str) -> None:
    """Five demos competed; the other fixtures stay reachable for the browser checks only."""
    markup = (WEB / "index.html").read_text(encoding="utf-8")
    buttons = re.findall(r"<button[^>]*>(.*?)</button>", markup, re.S)
    assert [b for b in buttons if "demo" in b.lower() or "sample" in b.lower()] == [
        b for b in buttons if "Explore demo" in b
    ]
    assert markup.count('id="exploreDemo"') == 1
    assert "Same inventory. New attack path." in markup
    assert "const DEMO_LINKS = {" in page


def test_the_style_is_monochrome_local_and_flat(page: str) -> None:
    css = "".join((WEB / name).read_text(encoding="utf-8") for name in ("fonts.css", "app.css"))
    assert not re.search(r"gradient|box-shadow: (?!none)|backdrop-filter|@import|https?:", css)
    for token in ("--bg: #ffffff", "--surface: #fafafa", "--surface-2: #f5f5f5",
                  "--border: #e5e5e5", "--border-strong: #d4d4d4", "--primary: #171717",
                  "--text-2: #525252", "--muted: #737373", "--crit: #dc2626", "--warn: #d97706",
                  "--ok: #16a34a", "--page-width: 1200px"):
        assert token in css, token
    defined = set(re.findall(r"(--[a-z0-9-]+):", css + page))
    shared = (WEB.parent / "src/aibom/store/web/dashboard.css").read_text(encoding="utf-8")
    assert set(re.findall(r"var\((--[a-z0-9-]+)\)", css + shared)) <= defined
    for font in re.findall(r'url\("([^"]+)"\)', css):
        assert (WEB / font).is_file(), font
    markup = (WEB / "index.html").read_text(encoding="utf-8")
    assert not re.search(r'<(?:link|script|img)[^>]*(?:href|src)="https?:', markup)


def test_every_icon_in_use_is_in_the_sprite(page: str) -> None:
    defined = set(re.findall(r'<symbol id="i-([\w-]+)"', page))
    used = set(re.findall(r'href="#i-([\w-]+)"', page)) | set(re.findall(r'icon\("([\w-]+)"', page))
    roles = re.search(r"const ROLE_ICON = \{(.*?)\};", page, re.S)
    types = re.search(r"const TYPE_ICON = new Set\(\[(.*?)\]\)", page, re.S)
    assert roles and types
    used |= set(re.findall(r'"([\w-]+)"', roles.group(1) + types.group(1)))
    assert used and used <= defined, used - defined


def test_the_map_leads_and_the_score_is_secondary(page: str) -> None:
    """The headline comes from the worst finding (API `headline`), not the grade (#36)."""
    tabs = re.findall(r'class="result-tab" data-tab="(\w+)"', page)
    assert tabs[:4] == ["graph", "inventory", "findings", "deps"]
    assert {"deps", "graph", "agent", "inventory", "compliance"} <= set(tabs)
    assert 'selectTab("graph")' in page
    assert "d.headline" in page
    # The hygiene score lives in a collapsed, explicitly secondary disclosure.
    assert '<details class="disclosure score-box" id="overview">' in page
    assert "Supply-chain hygiene score (secondary)" in page


def test_agent_paths_distinguish_not_detected_from_not_evaluated(page: str) -> None:
    for state in ("not_detected", "not_evaluated", "failed", "evaluated"):
        assert f'"{state}"' in page
    assert '$("agentTab").hidden = state.state === "not_detected";' in page
    # The page renders the analyzer's verdicts and unknowns; it does not compute its own.
    assert "capability_paths" in page and "unknowns" in page
    assert '"/api/agent-drift/demo?scenario="' in page


def test_web_ui_allows_browser_translation(page: str) -> None:
    assert '<html lang="en">' in page
    assert 'content="notranslate"' not in page


def test_dependencies_tab_renders_the_full_table_and_says_when_relations_are_unknown(
    page: str,
) -> None:
    assert 'id="depsSection" data-panel="deps"' in page
    assert "d.dependencies" in page and "relations_resolved" in page
    assert "Dependency relations unresolved" in page


def _stage_ids() -> set[str]:
    script = (WEB / "app.js").read_text(encoding="utf-8")
    stages = re.search(r"const STAGES = \{(.*?)\};", script, re.S)
    assert stages, "STAGES table not found in app.js"
    return set(re.findall(r"^  (\w+):", stages.group(1), re.M))


def test_stream_stages_match_the_backend() -> None:
    """The UI labels exactly the stage ids the server can send."""
    root = WEB.parent / "src" / "aibom"
    backend = set(re.findall(r'report\("(\w+)"\)',
                             (root / "service.py").read_text(encoding="utf-8")
                             + (root / "server" / "app.py").read_text(encoding="utf-8")))
    assert _stage_ids() == backend



def test_the_scan_reads_the_stage_stream_with_a_fallback() -> None:
    script = (WEB / "app.js").read_text(encoding="utf-8")
    assert "/api/scan/stream" in script and "NO_STREAM" in script
    assert 'id="progressSteps"' in (WEB / "index.html").read_text(encoding="utf-8")


def test_a_shared_link_cannot_silently_switch_the_analysis_backend() -> None:
    """``?api=`` is offered to the visitor, never applied on load.

    Applying it silently let anyone send a link that routes the visitor's
    repository URL to their own server and shows that server's "results".
    """
    script = (WEB / "app.js").read_text(encoding="utf-8")
    assert re.search(r'get\("api"\)\s*\|\|\s*storedApiBase', script) is None
    assert "let apiOverride = storedApiBase();" in script
    assert "function offerLinkedApi()" in script
    # Nothing (scan, demo) starts automatically while the offer is pending.
    assert "if (!offerLinkedApi()) checkBackend()" in script
    # Where analyses go is visible outside the Advanced disclosure.
    assert 'id="backendNote"' in (WEB / "index.html").read_text(encoding="utf-8")


def test_links_built_from_response_data_are_limited_to_http() -> None:
    """Escaping does not stop a ``javascript:`` URL; every dynamic href is checked."""
    script = (WEB / "app.js").read_text(encoding="utf-8")
    hrefs = re.findall(r'href="\$\{esc\(([^)]*\)?)\)\}"', script)
    assert hrefs, "no dynamic hrefs found; did the markup change?"
    for expr in hrefs:
        assert expr.startswith("safeHref(") or expr in {"href", "tree"}, expr
    assert "const href = safeHref(template" in script
    assert "? safeHref(meta.source_url_template" in script


def test_the_page_leads_with_attack_paths_and_security_drift(page: str) -> None:
    """The product is positioned on trust boundaries, attack paths and drift."""
    markup = (WEB / "index.html").read_text(encoding="utf-8")
    assert 'data-view-link="compare">Security Drift' in markup
    assert '<h1 id="compare-title">Security drift</h1>' in markup
    assert "Detect security risks introduced between two revisions." in markup
    for metric in ("Attack paths", "New attack paths", "Component changes", "Permission changes"):
        assert f'"{metric}"' in page, metric
    # The summary counts trust boundaries from the analyzer's paths, and never
    # counts the "unknown" placeholder as one.
    assert "function trustBoundaries(graph)" in page
    assert 'b !== "unknown"' in page


def test_the_reused_sample_result_is_labelled_with_its_real_time() -> None:
    """Demo payloads are cached per process: show when, and that it is reused."""
    script = (WEB / "app.js").read_text(encoding="utf-8")
    assert "sample analyzed ${stamp}" in script
    assert "result reused; the bundled" in script


def test_a_redesign_keeps_what_the_page_could_do(page: str) -> None:
    """Functions and facts that once left the page with a redesign, unnoticed."""
    controls = ("loadExample", "exploreDemo", "demoFix", "demoFull", "help", "affectedForm",
                "apiEndpoint", "download", "downloadCdx", "downloadSarif", "downloadInventory")
    assert [name for name in controls if f'id="{name}"' not in page] == []
    tabs = re.findall(r'role="tab" class="result-tab" data-tab="(\w+)"', page)
    assert tabs == ["graph", "inventory", "findings", "deps", "agent", "data", "compliance"]
    facts = ("manifests_parsed", "purl", "detectors", "controlled_parameters", "path.confidence",
             "compared_types", "cross_file", "potential_consequence", "changed_boundary",
             "change.kind", "copy-name", "not AWS effective authorization")
    assert [name for name in facts if name not in page] == []
