"""Self-contained HTML report renderer.

No external resources are referenced (CSP-safe, offline-openable). All
entity-derived text is HTML-escaped — the report never trusts scanned content.
"""

from __future__ import annotations

from html import escape
from math import cos, pi, sin

from aibom.compliance.minimum_elements import (
    ElementOrigin,
    ElementStatus,
    evaluate_cyclonedx,
)
from aibom.coverage import unsupported_path_languages
from aibom.export.cyclonedx import SbomContext, to_cyclonedx
from aibom.graph import build_graph
from aibom.inventory import Inventory, dependencies_resolved
from aibom.models.entities import Package
from aibom.models.findings import Finding, SecurityScore, Severity
from aibom.policy import production_view
from aibom.risk.scoring import headline

_SEVERITY_COLOR = {
    Severity.CRITICAL: "#b3123b",
    Severity.HIGH: "#d64500",
    Severity.MEDIUM: "#b8860b",
    Severity.LOW: "#3a7d3a",
    Severity.INFO: "#5a6472",
}
_GRADE_COLOR = {"A": "#2e8b57", "B": "#6a9c3a", "C": "#b8860b", "D": "#d64500", "F": "#b3123b"}

_ELEMENT_COLOR = {
    ElementStatus.SATISFIED: "#2e8b57",
    ElementStatus.PARTIAL: "#b8860b",
    ElementStatus.DECLARED_UNKNOWN: "#556070",
    ElementStatus.MISSING: "#b3123b",
}
_ELEMENT_LABEL = {
    ElementStatus.SATISFIED: "ok",
    ElementStatus.PARTIAL: "partial",
    ElementStatus.DECLARED_UNKNOWN: "declared",
    ElementStatus.MISSING: "missing",
}
_ORIGIN_LABEL = {
    ElementOrigin.CARRIED_OVER: "2021",
    ElementOrigin.UPDATED_2026: "2026 updated",
    ElementOrigin.NEW_2026: "2026 new",
}

_CSS = """
:root { color-scheme: light; }
* { box-sizing: border-box; }
body { margin: 0; font: 1rem/1.55 -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
  color: #1c2330; background: #f5f6f8; }
.wrap { max-width: 1600px; margin: 0 auto; padding: 32px clamp(16px, 2vw, 32px) 64px; }
h1 { font-size: clamp(1.5rem, 2.5vw, 2rem); margin: 0 0 4px; overflow-wrap: anywhere; }
h2 { font-size: 1.375rem; margin: 36px 0 12px; }
.sub { color: #5a6472; margin: 0 0 24px; font-size: .9375rem; overflow-wrap: anywhere; }
.scope-note { margin: -12px 0 20px; padding: 9px 11px; border: 1px solid #d8dee8;
  border-radius: 7px; background: #f8fafc; color: #4b5563; font-size: .9375rem; }
.cards { display: flex; flex-wrap: wrap; gap: 16px; align-items: stretch; }
.score { flex: 0 0 180px; background: #fff; border-radius: 12px; padding: 20px; text-align: center;
  box-shadow: 0 1px 3px rgba(0,0,0,.08); }
.score .num { font-size: 52px; font-weight: 700; line-height: 1; }
.score .grade { font-size: 14px; color: #5a6472; margin-top: 6px; }
.cats { flex: 1 1 300px; background: #fff; border-radius: 12px; padding: 16px 20px;
  box-shadow: 0 1px 3px rgba(0,0,0,.08); }
.cat { margin: 10px 0; }
.cat .row { display: flex; justify-content: space-between; font-size: .9375rem;
  margin-bottom: 3px; }
.bar { height: 8px; border-radius: 4px; background: #e6e8ec; overflow: hidden; }
.bar > span { display: block; height: 100%; border-radius: 4px; }
.chips { margin: 16px 0 0; display: flex; flex-wrap: wrap; gap: 8px; }
.chip { font-size: .875rem; font-weight: 600; color: #fff; padding: 3px 10px;
  border-radius: 999px; }
.table-scroll { overflow-x: auto; border-radius: 12px;
  box-shadow: 0 1px 3px rgba(0,0,0,.08); }
table { width: 100%; min-width: 600px; border-collapse: collapse; background: #fff; }
th, td { text-align: left; padding: 10px 12px; font-size: 1rem; vertical-align: top;
  overflow-wrap: anywhere; border-bottom: 1px solid #eef0f3; }
th { background: #fafbfc; font-size: .875rem; text-transform: uppercase; letter-spacing: .04em;
  color: #5a6472; }
tr:last-child td { border-bottom: none; }
.sev { font-weight: 700; color: #fff; padding: 2px 8px; border-radius: 6px; font-size: .8125rem;
  white-space: nowrap; }
code { background: #eef0f3; padding: 1px 5px; border-radius: 4px; font-size: .9em;
  overflow-wrap: anywhere; }
.rem { color: #3a4453; font-size: .9375rem; margin-top: 4px; }
.empty { background: #fff; border-radius: 12px; padding: 24px; text-align: center; color: #2e8b57;
  box-shadow: 0 1px 3px rgba(0,0,0,.08); }
.graph-card { margin: 0; padding: 18px; overflow-x: auto; background: #fff; border-radius: 12px;
  box-shadow: 0 1px 3px rgba(0,0,0,.08); }
.graph-card svg { display: block; width: 100%; min-width: 900px; height: auto; }
.graph-edge { stroke: #9aa3b2; stroke-width: 1.5; stroke-opacity: .55; }
.graph-node circle { stroke: #fff; stroke-width: 2.5; }
.graph-node text { fill: #263142; font-size: .875rem; font-weight: 600; }
.graph-legend { display: flex; flex-wrap: wrap; gap: 8px 16px; margin: 12px 0 0;
  color: #5a6472; font-size: .875rem; }
.graph-legend span { display: inline-flex; align-items: center; gap: 6px; }
.graph-legend i { width: 10px; height: 10px; border-radius: 50%; }
.exposure-paths { display: grid; gap: 8px; margin: 0 0 12px; }
.exposure-path { background: #fff; border: 1px solid #e1e5ea; border-left: 4px solid #6b7280;
  border-radius: 8px; padding: 10px 12px; font-size: .9375rem; }
.exposure-path.privileged { border-left-color: #d64500; }
.exposure-path strong { display: block; margin-bottom: 3px; }
.exposure-path .meta { color: #5a6472; margin-left: 6px; }
.impact-paths { display: grid; gap: 10px; margin: 0 0 14px; }
.impact-path { background: #fff7f8; border: 1px solid #d7b2b7; border-left: 5px solid #b3123b;
  border-radius: 8px; padding: 12px 14px; font-size: .9375rem; }
.impact-path strong { display: block; margin-bottom: 4px; color: #7e2532; }
.impact-path .route { display: block; margin-bottom: 4px; font-weight: 650; }
footer { margin-top: 40px; color: #5a6472; font-size: .9375rem; }
.headline { border-radius: 10px; padding: 14px 18px; margin: 18px 0; border: 1px solid #ccd3dc;
  background: #fff; }
.headline strong { font-size: 20px; display: block; }
.headline.action_required { border-left: 6px solid #b3123b; }
.headline.review { border-left: 6px solid #b8860b; }
.headline.no_findings { border-left: 6px solid #2e8b57; }
.coverage { font-size: .9375rem; color: #3b4452; background: #fff; border: 1px solid #e1e5ea;
  border-radius: 8px; padding: 10px 14px; margin: 0 0 16px; }
.coverage li { margin: 2px 0; }
.adv { font-size: .9375rem; color: #3b4452; margin-top: 4px; }
@media (max-width: 600px) {
  .wrap { padding-top: 20px; }
  .graph-card { padding: 12px; }
}
"""

_TYPE_COLOR = {
    "model": "#3a6ea5",
    "dataset": "#7a5ea5",
    "prompt": "#9c7a2e",
    "agent": "#2e7d5b",
    "service": "#556070",
    "package": "#8a6d3b",
    "license": "#667085",
}


def render_html(
    inventory: Inventory,
    findings: list[Finding],
    score: SecurityScore,
    *,
    sbom_context: SbomContext | None = None,
) -> str:
    meta = inventory.metadata
    parts: list[str] = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        f"<title>AIBOM report — {escape(meta.target)}</title>",
        f"<style>{_CSS}</style></head><body><div class='wrap'>",
        "<h1>AIBOM Inspector report</h1>",
        f"<p class='sub'>{escape(meta.target)} · "
        f"{escape(meta.tool)} {escape(meta.tool_version)} · {escape(meta.created_at)}"
        f"{_stats_suffix(inventory)}</p>",
        _provenance(inventory),
        _headline(findings),
        _coverage_notes(inventory),
        _scope_notice(inventory),
        # "Nothing found" must not read as a triumphant 100/A.
        _score_cards(score)
        if production_view(inventory).has_ai_components()
        else (
            "<div class='empty'>No production AI components detected — nothing to score. "
            "Test/example/docs components remain in the inventory.</div>"
        ),
        _severity_chips(score),
        _findings_section(findings),
        _graph_section(inventory, findings),
        _inventory_section(inventory),
        _minimum_elements_section(inventory, sbom_context),
        "<footer>Static, evidence-backed analysis. The headline is decided by the worst "
        "finding; the hygiene score is secondary and is not a pass/fail verdict. Scores "
        "are computed from deterministic rules only (no LLM). Each category starts at "
        "100 and loses points per finding "
        "(critical 40 / high 20 / medium 10 / low 3, max 3 findings per rule); overall = "
        "0.55 &times; mean + 0.45 &times; worst category.</footer>",
        "</div></body></html>",
    ]
    return "".join(parts)


def _provenance(inventory: Inventory) -> str:
    meta = inventory.metadata
    if not meta.commit and not meta.ref:
        return ""
    bits = []
    if meta.ref:
        bits.append(f"ref <code>{escape(meta.ref)}</code>")
    if meta.commit:
        bits.append(f"commit <code>{escape(meta.commit)}</code>")
    return f"<p class='sub'>Analyzed {' · '.join(bits)}</p>"


def _headline(findings: list[Finding]) -> str:
    head = headline(findings)
    return (
        f"<div class='headline {escape(head.status)}'><strong>{escape(head.label)}</strong>"
        f"{escape(head.detail)}</div>"
    )


def coverage_notes(inventory: Inventory) -> list[str]:
    """Plain-language limits of this scan; shared by the HTML report and the API."""
    notes: list[str] = []
    packages = [e for e in inventory.entities if isinstance(e, Package)]
    unresolved = [p for p in packages if not dependencies_resolved(p)]
    if packages and unresolved:
        unparsed = inventory.stats.lockfiles_unparsed
        reason = (
            f"{', '.join(unparsed)} {'is' if len(unparsed) == 1 else 'are'} in the "
            "repository but not parsed yet (unsupported format)"
            if unparsed
            else "no lockfile that records dependency edges covers them"
        )
        notes.append(
            f"Dependency relations unresolved for {len(unresolved)} of {len(packages)} "
            f"package(s): {reason}, so their own (transitive) dependencies are unknown, "
            "not absent."
        )
    lookup = inventory.stats.vuln_lookup
    if not lookup.requested:
        notes.append("Known-vulnerability lookup (OSV) was not run for this scan.")
    else:
        if lookup.failed:
            notes.append(
                f"Advisory lookup failed for {lookup.failed} package(s); they are not "
                "reported as vulnerability-free."
            )
        if lookup.not_queried_unpinned:
            notes.append(
                f"{lookup.not_queried_unpinned} package(s) have no exact version, so they "
                "were not looked up in OSV."
            )
        if lookup.not_queried_over_limit:
            notes.append(
                f"{lookup.not_queried_over_limit} pinned package(s) were over the per-scan "
                "lookup limit and were not checked."
            )
    if inventory.stats.parse_errors:
        notes.append(
            f"{len(inventory.stats.parse_errors)} file(s) could not be parsed structurally "
            "and were read with a pattern fallback; input-to-tool paths were not looked for "
            f"in them: {_some(inventory.stats.unparsed_files)}."
        )
    if inventory.stats.skipped_files:
        notes.append(
            f"{len(inventory.stats.skipped_files)} file(s) were not read (over the 2 MB limit "
            f"or unreadable): {_some(inventory.stats.skipped_files)}."
        )
    if inventory.stats.coverage is not None:
        count, languages = unsupported_path_languages(inventory.stats.coverage)
        if count:
            notes.append(
                f"{count} file(s) in {', '.join(languages)} have no path analysis: it covers "
                "Python and JavaScript/TypeScript only. That no input-to-tool path is reported "
                "says nothing about them."
            )
    return notes


def _some(files: list[str], limit: int = 5) -> str:
    shown = ", ".join(files[:limit])
    return f"{shown} and {len(files) - limit} more" if len(files) > limit else shown


def _coverage_notes(inventory: Inventory) -> str:
    notes = coverage_notes(inventory)
    if not notes:
        return ""
    items = "".join(f"<li>{escape(n)}</li>" for n in notes)
    return f"<div class='coverage'><strong>Analysis limits</strong><ul>{items}</ul></div>"


def _advisory_html(f: Finding) -> str:
    adv = f.advisory
    if adv is None:
        return ""
    links = ", ".join(
        f"<a href='{escape(url)}'>{escape(url.rsplit('/', 1)[-1])}</a>" for url in adv.urls
    )
    others = [i for i in adv.ids if not any(url.endswith("/" + i) for url in adv.urls)]
    rated = ", ".join(
        f"{escape(s.advisory_id)}: {escape(s.severity.value if s.severity else 'unrated')}"
        f" ({escape(s.source)}{', ' + str(s.score) if s.score is not None else ''})"
        for s in adv.severity_sources
    )
    ranges = "; ".join(adv.affected_ranges) or "not stated"
    return (
        f"<div class='adv'>Advisories: {links}"
        f"{' · aliases ' + escape(', '.join(others)) if others else ''}<br>"
        f"Installed {escape(adv.installed_version)} · affected {escape(ranges)} · "
        f"fixed in {escape(adv.fixed_version or 'unknown')} · {escape(adv.match)}<br>"
        f"Severity: {escape(adv.severity_rule)} — {rated}"
        f"{' · updated ' + escape(adv.modified) if adv.modified else ''}</div>"
    )


def _stats_suffix(inventory: Inventory) -> str:
    st = inventory.stats
    if not st.files_scanned:
        return ""
    parts = f" · read {st.files_scanned} files ({st.bytes_scanned // 1024} KB)"
    if st.duration_ms is not None:
        parts += f" in {st.duration_ms} ms"
    if st.manifests_parsed:
        parts += f" · manifests: {escape(', '.join(st.manifests_parsed))}"
    return parts


def _scope_notice(inventory: Inventory) -> str:
    policy_inventory = production_view(inventory)
    excluded = len(inventory.entities) - len(policy_inventory.entities)
    suffix = (
        f" {excluded} test/example/docs component(s) remain in the inventory "
        "but are excluded from findings, score, and graph."
        if excluded
        else " No non-production components were excluded."
    )
    return (
        "<p class='scope-note'><strong>Risk scope: production.</strong>"
        f"{escape(suffix)}</p>"
    )


def _score_cards(score: SecurityScore) -> str:
    grade = score.grade
    color = _GRADE_COLOR.get(grade, "#5a6472")
    bars: list[str] = []
    for cat in score.categories:
        bar_color = "#2e8b57" if cat.score >= 75 else "#b8860b" if cat.score >= 50 else "#b3123b"
        bars.append(
            "<div class='cat'>"
            f"<div class='row'><span>{escape(cat.category.value)}</span>"
            f"<span>{cat.score} · {cat.finding_count} finding(s)</span></div>"
            "<div class='bar'>"
            f"<span style='width:{cat.score}%;background:{bar_color}'></span></div>"
            "</div>"
        )
    return (
        "<div class='cards'>"
        f"<div class='score'><div class='num' style='color:{color}'>{score.overall}</div>"
        f"<div class='grade'>/ 100 · hygiene grade {grade} (secondary)</div></div>"
        f"<div class='cats'>{''.join(bars)}</div>"
        "</div>"
    )


def _severity_chips(score: SecurityScore) -> str:
    chips: list[str] = []
    for sev in (Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO):
        n = score.severity_counts.get(sev.value, 0)
        if n:
            chips.append(
                f"<span class='chip' style='background:{_SEVERITY_COLOR[sev]}'>"
                f"{n} {escape(sev.value)}</span>"
            )
    if not chips:
        return ""
    return f"<div class='chips'>{''.join(chips)}</div>"


def _findings_section(findings: list[Finding]) -> str:
    if not findings:
        return (
            "<h2>Findings</h2><div class='empty'>No findings from the applied rules in the "
            "analyzed scope.</div>"
        )
    rows: list[str] = []
    for f in findings:
        locations = ", ".join(ev.location() for ev in f.source_evidence[:4]) or "—"
        flow = ""
        if f.source_kind or f.sink_kind:
            flow = (
                "<div class='rem'>Flow: "
                f"{escape(f.source_kind or 'unknown')} &rarr; "
                f"{escape(f.sink_kind or 'unknown')}</div>"
            )
        rows.append(
            "<tr>"
            f"<td><span class='sev' style='background:{_SEVERITY_COLOR[f.severity]}'>"
            f"{escape(f.severity.value)}</span></td>"
            f"<td><code>{escape(f.rule_id)}</code></td>"
            f"<td><strong>{escape(f.title)}</strong><br>{escape(f.description)}"
            f"{flow}"
            f"<div class='rem'>Fix: {escape(f.remediation)}</div>{_advisory_html(f)}</td>"
            f"<td>{escape(f.entity_name or '—')}<br><code>{escape(locations)}</code></td>"
            "</tr>"
        )
    return (
        "<h2>Findings</h2><div class='table-scroll'><table><thead><tr>"
        "<th>Severity</th><th>Rule</th><th>Finding</th><th>Where</th>"
        f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
    )


def _graph_section(inventory: Inventory, findings: list[Finding]) -> str:
    graph = build_graph(inventory, findings)
    nodes = graph["nodes"]
    if not nodes:
        return (
            "<h2>Trust-boundary and dependency context</h2>"
            "<div class='empty'>No components to graph.</div>"
        )

    exposure_markup: list[str] = []
    for path in graph.get("exposure_paths", []):
        models = ", ".join(path.get("model_names", [])) or "unresolved model"
        label = (
            f"{path['source_kind']} &rarr; {path['sink_kind']} &rarr; {models}"
        )
        heading = (
            "Privileged prompt exposure"
            if path.get("privileged")
            else "Expected user-input path"
        )
        css_class = "exposure-path privileged" if path.get("privileged") else "exposure-path"
        evidence = path.get("source_evidence", [])
        location = ""
        if evidence:
            first = evidence[0]
            location = f"{first['file']}:{first['line_start']}"
        exposure_markup.append(
            f"<div class='{css_class}'><strong>{heading}</strong>"
            f"<code>{escape(label)}</code>"
            f"<span class='meta'>{escape(path['trust_boundary'])}"
            f"{' &middot; ' + escape(location) if location else ''}</span></div>"
        )

    impact_markup: list[str] = []
    for path in graph.get("impact_paths", []):
        models = ", ".join(path.get("model_names", [])) or "unresolved model"
        tools = ", ".join(path.get("tool_names", [])) or "unresolved tool"
        route = (
            f"{path['source_kind']} -> {path['route_label']} -> {models} -> {tools}"
        )
        capabilities = path.get("capabilities", [])
        consequences = "; ".join(
            dict.fromkeys(str(item.get("impact", "")) for item in capabilities)
        )
        operations = ", ".join(
            (
                f"{item.get('operation', '')}"
                f"({', '.join(item.get('controlled_parameters', []))})"
            )
            for item in capabilities
        )
        impact_markup.append(
            "<div class='impact-path'>"
            f"<strong>Untrusted input reaches a bound tool &middot; "
            f"{escape(path['severity'])}</strong>"
            f"<span class='route'>{escape(route)}</span>"
            f"Could {escape(consequences)}."
            f"<span class='meta'> Direct binding + tool-parameter flow &middot; "
            f"{escape(operations)}"
            f" &middot; confidence {float(path['confidence']):.2f}</span></div>"
        )

    width = 1040
    height = 460 if len(nodes) > 1 else 300
    center_x, center_y = width / 2, height / 2
    positions: dict[str, tuple[float, float]] = {}
    if len(nodes) == 1:
        positions[nodes[0]["id"]] = (center_x, center_y)
    else:
        radius = min(330, 130 + len(nodes) * 8)
        for index, node in enumerate(nodes):
            angle = -pi / 2 + 2 * pi * index / len(nodes)
            positions[node["id"]] = (
                center_x + radius * cos(angle),
                center_y + min(radius, 170) * sin(angle),
            )

    labels = {node["id"]: str(node["label"]) for node in nodes}
    edges: list[str] = []
    for edge in graph["edges"]:
        source = positions.get(edge["source"])
        target = positions.get(edge["target"])
        if source is None or target is None:
            continue
        # Stop short of the target circle (r=11) so the arrowhead stays visible.
        dx, dy = target[0] - source[0], target[1] - source[1]
        length = max((dx * dx + dy * dy) ** 0.5, 1.0)
        end = (target[0] - dx / length * 14, target[1] - dy / length * 14)
        evidence = edge.get("evidence") or []
        title = (
            f"{labels[edge['source']]} {edge['type'].replace('_', ' ')} "
            f"{labels[edge['target']]}" + (f" ({evidence[0]})" if evidence else "")
        )
        edges.append(
            "<line class='graph-edge' marker-end='url(#graph-arrow)' "
            f"x1='{source[0]:.1f}' y1='{source[1]:.1f}' "
            f"x2='{end[0]:.1f}' y2='{end[1]:.1f}'>"
            f"<title>{escape(title)}</title></line>"
        )

    node_markup: list[str] = []
    for node in nodes:
        x, y = positions[node["id"]]
        severity = node.get("severity")
        color = (
            _SEVERITY_COLOR[Severity(severity)]
            if severity is not None
            else _TYPE_COLOR.get(node["type"], "#6b7280")
        )
        full_label = str(node["label"])
        label = full_label if len(full_label) <= 20 else f"{full_label[:19]}…"
        detail = f"{full_label} · {node['type']}"
        if severity:
            detail += f" · {severity} severity"
        if node.get("location"):
            detail += f" · {node['location']}"
        delta_x, delta_y = x - center_x, y - center_y
        if abs(delta_x) > abs(delta_y) * 0.4:
            label_x = x + (18 if delta_x > 0 else -18)
            label_y = y + 4
            anchor = "start" if delta_x > 0 else "end"
        else:
            label_x = x
            label_y = y + (30 if delta_y >= 0 else -18)
            anchor = "middle"
        node_markup.append(
            f"<g class='graph-node'><title>{escape(detail)}</title>"
            f"<circle cx='{x:.1f}' cy='{y:.1f}' r='11' fill='{color}'></circle>"
            f"<text x='{label_x:.1f}' y='{label_y:.1f}' text-anchor='{anchor}'>"
            f"{escape(label)}</text></g>"
        )

    legend_items = [
        ("#b3123b", "critical"),
        ("#d64500", "high"),
        ("#b8860b", "medium"),
        ("#3a7d3a", "low"),
        ("#6b7280", "no finding"),
    ]
    legend = "".join(
        f"<span><i style='background:{color}'></i>{label}</span>"
        for color, label in legend_items
    )
    return (
        "<h2>Trust-boundary and dependency context</h2>"
        f"<div class='impact-paths'>{''.join(impact_markup)}</div>"
        f"<div class='exposure-paths'>{''.join(exposure_markup)}</div>"
        "<figure class='graph-card'>"
        f"<svg viewBox='0 0 {width} {height}' role='img' "
        "aria-labelledby='graph-title graph-description'>"
        "<title id='graph-title'>AI dependency graph</title>"
        "<desc id='graph-description'>Components and their detected relationships. "
        "Node colors indicate the highest related finding severity; arrows point "
        "from a component to what it depends on, flows to, or is served by.</desc>"
        "<defs><marker id='graph-arrow' viewBox='0 0 10 10' refX='9' refY='5' "
        "markerWidth='7' markerHeight='7' orient='auto-start-reverse'>"
        "<path d='M 0 0 L 10 5 L 0 10 z' fill='#9aa3b2'></path></marker></defs>"
        f"{''.join(edges)}{''.join(node_markup)}</svg>"
        f"<figcaption class='graph-legend'>{legend}</figcaption>"
        "</figure>"
    )


def _inventory_section(inventory: Inventory) -> str:
    rows: list[str] = []
    for entity in sorted(inventory.entities, key=lambda e: (e.type.value, e.name)):
        provider = (
            getattr(entity, "provider", None)
            or getattr(entity, "source", None)
            or getattr(entity, "source_kind", None)
            or getattr(entity, "ecosystem", None)
            or "—"
        )
        loc = entity.source_evidence[0].location() if entity.source_evidence else "—"
        confidence = max((ev.confidence for ev in entity.source_evidence), default=0.0)
        contexts = ", ".join(sorted(item.value for item in entity.source_contexts)) or "—"
        detectors = ", ".join(sorted(entity.detector_ids)) or "—"
        rows.append(
            "<tr>"
            f"<td>{escape(entity.type.value)}</td>"
            f"<td>{escape(entity.name)}</td>"
            f"<td>{escape(str(provider))}</td>"
            f"<td>{escape(_usage_label(entity))}</td>"
            f"<td>{escape(contexts)}</td>"
            f"<td>{confidence:.2f}</td>"
            f"<td><code>{escape(loc)}</code><br>{escape(detectors)}</td>"
            "</tr>"
        )
    if not rows:
        return "<h2>Inventory</h2><div class='empty'>No AI components discovered.</div>"
    counts = inventory.counts()
    summary = " · ".join(f"{v} {k}" for k, v in counts.items())
    return (
        "<h2>Inventory <span style='font-size:.9375rem;color:#5a6472'>"
        f"({escape(summary)})</span></h2>"
        "<div class='table-scroll'><table><thead><tr><th>Type</th><th>Name</th>"
        "<th>Provider/Source</th><th>Usage</th><th>Context</th><th>Confidence</th>"
        "<th>Evidence / Detector</th>"
        f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
    )


def _minimum_elements_section(inventory: Inventory, context: SbomContext | None) -> str:
    """Score the SBOM this report is about against the CISA 2026 baseline."""
    report = evaluate_cyclonedx(to_cyclonedx(inventory, context=context))
    rows: list[str] = []
    for element in report.elements:
        coverage = (
            f"{element.present}/{element.applicable}"
            if element.applicable > 1
            else ("yes" if element.present else "no")
        )
        if element.declared_unknown:
            coverage += (
                f" <span style='color:#5a6472'>+{element.declared_unknown} declared</span>"
            )
        detail = (
            escape(element.remediation)
            if element.status is not ElementStatus.SATISFIED
            else escape(element.description)
        )
        gaps = (
            f"<div class='rem'>undeclared: {escape(', '.join(element.undeclared_gaps[:5]))}</div>"
            if element.undeclared_gaps
            else ""
        )
        rows.append(
            "<tr>"
            f"<td><span class='sev' style='background:{_ELEMENT_COLOR[element.status]}'>"
            f"{escape(_ELEMENT_LABEL[element.status])}</span></td>"
            f"<td>{escape(element.name)}<div class='rem'>{detail}</div>{gaps}</td>"
            f"<td>{escape(_ORIGIN_LABEL[element.origin])}</td>"
            f"<td>{coverage}</td>"
            f"<td><code>{escape(element.cyclonedx_path)}</code></td>"
            "</tr>"
        )
    verdict = (
        "conformant — every gap is explicitly declared"
        if report.conformant
        else f"{report.missing} element(s) silently missing"
    )
    return (
        "<h2>SBOM minimum elements "
        "<span style='font-size:.9375rem;color:#5a6472'>(CISA 2026)</span></h2>"
        f"<p class='scope-note'><strong>{escape(verdict)}.</strong> "
        f"{report.satisfied} satisfied · {report.partial} partial · "
        f"{report.declared_unknown} declared unknown · {report.missing} missing "
        f"of {len(report.elements)} elements · {report.components} components "
        f"({report.transitive_components} transitive) · "
        f"{escape(report.document_format)}. Data static analysis cannot know is declared "
        "as a known unknown rather than left blank.</p>"
        "<div class='table-scroll'><table><thead><tr><th>Status</th><th>Element</th><th>Since</th>"
        "<th>Coverage</th><th>CycloneDX field</th>"
        f"</tr></thead><tbody>{''.join(rows)}</tbody></table></div>"
    )


def _usage_label(entity: object) -> str:
    usage = getattr(entity, "usage", None)
    if usage is None:
        return "—"
    states = [
        name
        for name in ("declared", "imported", "instantiated", "invoked")
        if bool(getattr(usage, name, False))
    ]
    states.append(f"reachable:{usage.reachable.value}")
    return " → ".join(states)
