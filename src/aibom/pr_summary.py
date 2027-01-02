"""One short answer for a pull request: what changed, and what could not be read.

Judges nothing by itself.  It takes the results of the component, path, capability
and MCP comparisons and says which of five things holds (:class:`Result`).  Files that
could not be analyzed are never "no change".

Everything that comes from the scanned code is untrusted text in a comment that
GitHub renders, so the Markdown puts it into code spans or takes its effect away.
Nothing is posted from here.
"""

from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterable
from enum import Enum

from pydantic import BaseModel, Field

from aibom.capability_drift import CapabilityChange, CapabilityDriftReport
from aibom.coverage import analysis_coverage, format_ratio, unsupported_path_languages
from aibom.drift import DriftChange, DriftKind, DriftReport
from aibom.mcp_manifest import McpChange, McpDriftReport
from aibom.models.analysis import AnalysisFeature, AnalysisIssue, CoverageCounts
from aibom.models.findings import Severity
from aibom.service import ScanResult

SCHEMA_VERSION = 1
DEFAULT_ROWS = 10
MAX_ROWS = 100
#: GitHub refuses a comment over 65,536 characters.
_MAX_MARKDOWN = 60_000
_MAX_NOTES = 5


class Result(str, Enum):
    """The answer for the whole comparison, and for one area of it."""

    CHANGED = "changed"
    REVIEW_REQUIRED = "review_required"  # differences, none of them confirmed
    NOT_ANALYZED = "not_analyzed"  # a source file or a whole comparison failed
    NO_CHANGE_FOUND = "no_change_found"  # all files read, but something in them is not known
    NO_CHANGE = "no_change"
    NOT_EVALUATED = "not_evaluated"  # nothing to compare; for an area only


class Area(str, Enum):
    COMPONENTS = "components"
    BEHAVIOR = "behavior"
    CAPABILITIES = "capabilities"
    MCP = "mcp"


class SummaryChange(BaseModel):
    area: Area
    kind: str
    severity: str
    confirmed: bool = Field(description="False if one side could not be read for it.")
    subject: str | None = Field(default=None, description="Agent, tool or server.")
    title: str
    detail: str = ""
    before: list[str] = Field(default_factory=list)
    after: list[str] = Field(default_factory=list)
    evidence: list[str] = Field(default_factory=list, description="file:line or file#pointer")
    evidence_side: str = Field(default="candidate", description="candidate | baseline")


class AreaSummary(BaseModel):
    area: Area
    status: Result
    changes: int = 0
    not_confirmed: int = 0
    note: str = ""


class FeatureChange(BaseModel):
    """Analysis coverage of one feature on both sides."""

    feature: AnalysisFeature
    baseline: CoverageCounts
    candidate: CoverageCounts


class SideIssue(AnalysisIssue):
    side: str = Field(description="baseline | candidate")
    new: bool = Field(description="Only this side has it.")


class PrSummary(BaseModel):
    schema_version: int = SCHEMA_VERSION
    baseline: str
    candidate: str
    result: Result
    headline: str
    bom_identical: bool | None = Field(
        description="null: the components differ only where a file could not be analyzed."
    )
    complete: bool = Field(description="Every source file and every comparison was read.")
    areas: list[AreaSummary]
    severity_counts: dict[str, int] = Field(description="Confirmed changes.")
    changes: list[SummaryChange] = Field(description="Most severe first; all of them.")
    coverage: list[FeatureChange]
    not_analyzed: list[SideIssue] = Field(description="Source files that were not analyzed.")
    failed: list[str] = Field(description="Comparisons that could not be made, and why.")
    not_known: list[str] = Field(description="Read, but not resolved, in the candidate.")


_COMPONENT_KINDS = {
    DriftKind.COMPONENT_ADDED, DriftKind.COMPONENT_REMOVED, DriftKind.COMPONENT_CHANGED,
}
_ADDED_KINDS = {
    DriftKind.COMPONENT_ADDED, DriftKind.EXPOSURE_ADDED, DriftKind.IMPACT_PATH_ADDED,
    DriftKind.FINDING_ADDED,
}


def summarize(
    baseline: ScanResult,
    candidate: ScanResult,
    drift: DriftReport,
    capabilities: CapabilityDriftReport | str,
    mcp: McpDriftReport | str | None,
) -> PrSummary:
    """Put the comparisons together; a ``str`` is why one could not be made.

    ``mcp`` is None if neither revision has a manifest.
    """
    issues = _issues(drift)
    missed_before, missed_after = (
        {issue.path for issue in issues if issue.side == side} for side in ("baseline", "candidate")
    )
    changes = [
        _drift_change(change, missed_before, missed_after)
        for change in drift.changes
        if change.kind is not DriftKind.ANALYSIS_INCOMPLETE  # in ``not_analyzed``
    ]
    if not isinstance(capabilities, str):
        changes += [_listed_change(Area.CAPABILITIES, c, c.agent) for c in capabilities.changes]
    if isinstance(mcp, McpDriftReport):
        changes += [_listed_change(Area.MCP, c, c.server) for c in mcp.changes]
    # Stable: each comparison has its own order already.
    changes.sort(key=lambda c: (-Severity(c.severity).rank, not c.confirmed))

    coverage = _coverage(baseline, candidate)
    identical = _bom_identical(drift, changes)
    areas = [
        _components(drift, changes, identical, bool(issues)),
        _behavior(changes, candidate, bool(issues)),
        _compared(Area.CAPABILITIES, changes, capabilities),
        _compared(Area.MCP, changes, mcp),
    ]
    failed = [f"{area.area.value}: {area.note}" for area in areas
              if area.status is Result.NOT_ANALYZED]
    if not _anything_read(candidate):
        failed.append("the candidate has no source file and no AI component")
    states = {area.status for area in areas}
    if Result.CHANGED in states:
        result = Result.CHANGED
    elif issues or failed:
        result = Result.NOT_ANALYZED
    elif Result.REVIEW_REQUIRED in states:
        result = Result.REVIEW_REQUIRED
    elif Result.NO_CHANGE_FOUND in states:
        result = Result.NO_CHANGE_FOUND
    else:
        result = Result.NO_CHANGE
    counts = {severity.value: 0 for severity in reversed(Severity)}
    for change in changes:
        counts[change.severity] += change.confirmed
    return PrSummary(
        baseline=drift.baseline_target,
        candidate=drift.candidate_target,
        result=result,
        headline=_headline(result, identical, changes),
        bom_identical=identical,
        complete=not issues and not failed,
        areas=areas,
        severity_counts=counts,
        changes=changes,
        coverage=coverage,
        not_analyzed=issues,
        failed=failed,
        not_known=_not_known(capabilities, mcp, {issue.path for issue in issues}),
    )


def _headline(result: Result, identical: bool | None, changes: list[SummaryChange]) -> str:
    if result is Result.CHANGED:
        if identical:
            return "Same components, different behavior"
        behavior = any(c.confirmed and c.area is not Area.COMPONENTS for c in changes)
        if identical is None:
            return "Behavior changed, components not comparable"
        return "Components and behavior changed" if behavior else "Components changed"
    return {
        Result.NOT_ANALYZED: "Not everything could be analyzed",
        Result.REVIEW_REQUIRED: "Needs a review",
        Result.NO_CHANGE_FOUND: "No change found in what could be resolved",
    }.get(result, "No change")


def _issues(drift: DriftReport) -> list[SideIssue]:
    quality = drift.analysis_quality
    if quality is None:
        return []
    sides = {"candidate": quality.candidate.issues, "baseline": quality.baseline.issues}
    paths = {side: {issue.path for issue in issues} for side, issues in sides.items()}
    other = {"candidate": "baseline", "baseline": "candidate"}
    return [
        SideIssue(path=i.path, reason=i.reason, side=side, new=i.path not in paths[other[side]])
        for side, issues in sides.items()
        for i in issues
    ]


def _drift_change(
    change: DriftChange, missed_before: set[str], missed_after: set[str]
) -> SummaryChange:
    evidence = change.after_evidence or change.before_evidence
    confirmed = change.gates and not change.details.get("unconfirmed_files")
    files = {item.file for item in [*change.before_evidence, *change.after_evidence]}
    if change.kind in _ADDED_KINDS:
        # It may have been there before, in a file that was not analyzed.
        files |= {node.get("file") for node in change.details.get("nodes", [])}
        confirmed = confirmed and not files & missed_before
    elif change.before_evidence and change.after_evidence:
        # Patterns still find a component in a file that does not parse, with less detail.
        confirmed = confirmed and not files & (missed_before | missed_after)
    component = change.kind in _COMPONENT_KINDS
    before, after = _fields(change) if component else ([], [])
    return SummaryChange(
        area=Area.COMPONENTS if component else Area.BEHAVIOR,
        kind=change.kind.value,
        severity=change.severity.value,
        confirmed=confirmed,
        title=change.title,
        detail=change.description,
        subject=(change.after_name or change.before_name) if component else None,
        before=before,
        after=after,
        evidence=_refs(f"{item.file}:{item.line_start}" for item in evidence),
        evidence_side="candidate" if change.after_evidence else "baseline",
    )


def _fields(change: DriftChange) -> tuple[list[str], list[str]]:
    """The declared fields of a component that differ, such as its version."""
    old, new = (change.details.get(side) or {} for side in ("before", "after"))
    keys = [key for key in sorted(old.keys() | new.keys()) if old.get(key) != new.get(key)]
    before, after = (
        [f"{key}: {side[key]}" for key in keys if side.get(key) not in (None, "", [], {})]
        for side in (old, new)
    )
    return before, after


def _listed_change(
    area: Area, change: CapabilityChange | McpChange, owner: str | None
) -> SummaryChange:
    evidence = change.after_evidence or change.before_evidence
    details = change.details if isinstance(change, McpChange) else []
    return SummaryChange(
        area=area,
        kind=change.kind,
        severity=change.severity,
        confirmed=change.confirmed,
        subject=" / ".join(filter(None, [owner, change.tool])) or None,
        title=change.title,
        detail=" ".join([change.description, *details]),
        before=change.before,
        after=change.after,
        evidence=_refs(item.ref() for item in evidence),
        evidence_side="candidate" if change.after_evidence else "baseline",
    )


def _refs(references: Iterable[str]) -> list[str]:
    return list(dict.fromkeys(references))


# -- the areas -----------------------------------------------------------------------


def _bom_identical(drift: DriftReport, changes: list[SummaryChange]) -> bool | None:
    if drift.bom is None or drift.bom.identical:
        return None if drift.bom is None else True
    rows = [change for change in changes if change.area is Area.COMPONENTS]
    return None if rows and not any(change.confirmed for change in rows) else False


def _count(area: Area, changes: list[SummaryChange]) -> dict[str, int]:
    own = [change.confirmed for change in changes if change.area is area]
    return {"changes": sum(own), "not_confirmed": len(own) - sum(own)}


def _components(
    drift: DriftReport, changes: list[SummaryChange], identical: bool | None, missed: bool
) -> AreaSummary:
    bom = drift.bom
    if identical:
        status = Result.NO_CHANGE_FOUND if missed else Result.NO_CHANGE
        note = f"{bom.candidate_components if bom else 0} compared"
    else:
        status = Result.REVIEW_REQUIRED if identical is None else Result.CHANGED
        sides = (("added", bom.added), ("removed", bom.removed), ("changed", bom.changed)) \
            if bom else ()
        note = ", ".join(f"{len(names)} {word}" for word, names in sides if names)
    return AreaSummary(
        area=Area.COMPONENTS, status=status, note=note, **_count(Area.COMPONENTS, changes)
    )


def _behavior(
    changes: list[SummaryChange], candidate: ScanResult, missed: bool
) -> AreaSummary:
    count = _count(Area.BEHAVIOR, changes)
    note = ""
    if count["changes"]:
        status = Result.CHANGED
    elif count["not_confirmed"]:
        status = Result.REVIEW_REQUIRED
    else:
        status = Result.NO_CHANGE_FOUND if missed else Result.NO_CHANGE
        coverage = analysis_coverage(candidate.inventory)
        number, languages = unsupported_path_languages(coverage)
        paths = next(t for t in coverage.totals if t.feature is AnalysisFeature.PATH_ANALYSIS)
        if number and not paths.eligible:
            status = Result.NO_CHANGE_FOUND
            note = f"paths are not analyzed for {', '.join(languages)}"
    return AreaSummary(area=Area.BEHAVIOR, status=status, note=note, **count)


def _compared(
    area: Area,
    changes: list[SummaryChange],
    report: CapabilityDriftReport | McpDriftReport | str | None,
) -> AreaSummary:
    if report is None:
        return AreaSummary(area=area, status=Result.NOT_EVALUATED,
                           note="no MCP manifest in either revision")
    if isinstance(report, str):
        return AreaSummary(area=area, status=Result.NOT_ANALYZED, note=report)
    return AreaSummary(area=area, status=Result(report.status), **_count(area, changes))


def _coverage(baseline: ScanResult, candidate: ScanResult) -> list[FeatureChange]:
    before, after = (
        {total.feature: total for total in analysis_coverage(side.inventory).totals}
        for side in (baseline, candidate)
    )
    return [
        FeatureChange(feature=f, baseline=before[f], candidate=after[f]) for f in AnalysisFeature
    ]


def _anything_read(result: ScanResult) -> bool:
    files = analysis_coverage(result.inventory).totals[0].files
    return bool(files or result.inventory.entities)


def _not_known(
    capabilities: CapabilityDriftReport | str, mcp: McpDriftReport | str | None, files: set[str]
) -> list[str]:
    found = [] if isinstance(capabilities, str) else [
        line for line in capabilities.incomplete
        if line.removesuffix(": not analyzed") not in files  # in ``not_analyzed``
    ]
    if isinstance(mcp, McpDriftReport):
        found += [f"MCP manifest: {line}" for line in mcp.incomplete]
    return list(dict.fromkeys(found))


# -- Markdown ------------------------------------------------------------------------

_AREA_NAMES = {
    Area.COMPONENTS: "Components",
    Area.BEHAVIOR: "Paths, prompts, findings",
    Area.CAPABILITIES: "Agent capabilities",
    Area.MCP: "MCP servers",
}
_RESULT_NAMES = {
    Result.CHANGED: "**Changed**",
    Result.REVIEW_REQUIRED: "**Needs a review**",
    Result.NOT_ANALYZED: "**Could not be analyzed**",
    Result.NO_CHANGE_FOUND: "No change found in what was read",
    Result.NO_CHANGE: "No change",
    Result.NOT_EVALUATED: "Not compared",
}
_FEATURE_NAMES = {
    AnalysisFeature.COMPONENT_DETECTION: "component detection",
    AnalysisFeature.PATH_ANALYSIS: "path analysis",
}
_EXPLANATIONS = {
    Result.NOT_ANALYZED: "This is not a “no change” result: a change in the parts listed "
    "below would not be seen.",
    Result.REVIEW_REQUIRED: "The revisions differ, but one side could not be read well enough "
    "to confirm what changed.",
    Result.NO_CHANGE_FOUND: "Every source file was analyzed, but some values in them are only "
    "known at run time.",
    Result.NO_CHANGE: "Everything that was compared is the same.",
}


def render_markdown(summary: PrSummary, *, max_rows: int = DEFAULT_ROWS) -> str:
    """GitHub-flavored Markdown that fits into one comment."""
    lines = [f"## AI changes: {summary.headline}", ""]
    if summary.result is Result.CHANGED:
        counts = ", ".join(f"{n} {s}" for s, n in summary.severity_counts.items() if n)
        lines.append(
            f"Confirmed changes: {counts}." if counts else "The list of components differs."
        )
        if summary.bom_identical:
            lines.append("A comparison of components alone would not show them.")
        if not summary.complete:
            lines.append("**Not everything could be analyzed**, so there may be more.")
    else:
        lines.append(_EXPLANATIONS[summary.result])
    lines += ["", "| Area | Result |", "|---|---|"]
    lines += [f"| {_AREA_NAMES[area.area]} | {_area_cell(area)} |" for area in summary.areas]
    lines += [f"| Analysis coverage | {_coverage_cell(summary)} |", ""]
    lines += _not_read(summary)
    lines += _table(summary, max_rows, _MAX_MARKDOWN - len("\n".join(lines)) - 1_000)
    lines += [
        f"<sub>Static analysis of {_code(summary.baseline)} → {_code(summary.candidate)}. "
        "No code was run; a path is what the code allows, not what happened.</sub>",
    ]
    return "\n".join(lines) + "\n"


def _area_cell(area: AreaSummary) -> str:
    counted = area.changes and area.area is not Area.COMPONENTS  # the note counts them
    parts = [f"{area.changes} confirmed"] if counted else []
    parts += [f"{area.not_confirmed} not confirmed"] if area.not_confirmed else []
    if area.note:
        parts.append(_text(area.note))
    return _RESULT_NAMES[area.status] + (f": {'; '.join(parts)}" if parts else "")


def _coverage_cell(summary: PrSummary) -> str:
    def side(counts: CoverageCounts) -> str:
        plural = "file" if counts.eligible == 1 else "files"
        share = format_ratio(counts)
        share += f" of {counts.eligible} {plural}" if counts.eligible else ""
        names = [n for n in ("partial", "unsupported", "failed") if getattr(counts, n)]
        detail = ", ".join(f"{getattr(counts, n)} {n}" for n in names)
        return share + (f" ({detail})" if detail else "")

    cells = []
    for row in summary.coverage:
        before, after = side(row.baseline), side(row.candidate)
        change = after if before == after else f"{before} → {after}"
        cells.append(f"{_FEATURE_NAMES[row.feature]} {change}")
    return "; ".join(cells)


def _not_read(summary: PrSummary) -> list[str]:
    lines: list[str] = []
    for issue in summary.not_analyzed:
        where = f"in the {issue.side}" + (" only" if issue.new else "")
        lines.append(f"- {_code(issue.path)}: {issue.reason.value.replace('_', ' ')}, {where}")
    lines = [f"- {_text(line)}" for line in summary.failed] + lines
    shown = ["**Not analyzed**", "", *_cut(lines), ""] if lines else []
    if summary.not_known:
        known = [f"- {_code(line)}" for line in summary.not_known]
        shown += ["**Not known in the candidate**", "", *_cut(known), ""]
    return shown


def _cut(lines: list[str]) -> list[str]:
    more = len(lines) - _MAX_NOTES
    return lines[:_MAX_NOTES] + ([f"- and {more} more"] if more > 0 else [])


def _table(summary: PrSummary, max_rows: int, budget: int) -> list[str]:
    if not summary.changes:
        return []
    lines = ["| Severity | Change | Where |", "|---|---|---|"]
    shown = 0
    for change in summary.changes[:max_rows]:
        row = _row(change)
        budget -= len(row) + 1
        if budget < 0:
            break
        lines.append(row)
        shown += 1
    left = len(summary.changes) - shown
    lines.append("")
    if left:
        lines += [f"{left} more, of the same or a lower severity, are in the JSON result.", ""]
    return lines


def _row(change: SummaryChange) -> str:
    what = f"**{_text(change.title)}**"
    if change.subject:
        what += f" {_code(change.subject, table=True)}"
    if not change.confirmed:
        what += " (not confirmed)"
    if change.before or change.after:
        before, after = (_values(side) for side in (change.before, change.after))
        what += f"<br>{before} → {after}"
    elif change.detail and change.area is not Area.COMPONENTS:  # its name says it
        what += f"<br>{_text(change.detail)}"
    where = "<br>".join(_code(item, table=True) for item in change.evidence[:2])
    if len(change.evidence) > 2:
        where += f"<br>and {len(change.evidence) - 2} more"
    if where and change.evidence_side == "baseline":
        where += "<br>(baseline)"
    return f"| {change.severity.capitalize()} | {what} | {where} |"


def _values(values: list[str]) -> str:
    shown = ", ".join(_code(value, table=True) for value in values[:3]) or "none"
    return shown + (f" and {len(values) - 3} more" if len(values) > 3 else "")


def _plain(text: str, limit: int) -> str:
    """One line without characters that are not seen or that turn the text around."""
    text = "".join(
        " " if char.isspace() else char
        for char in text
        if char.isspace() or unicodedata.category(char) not in {"Cc", "Cf", "Cs", "Co", "Cn"}
    )
    text = " ".join(text.split())
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _code(text: str, *, table: bool = False) -> str:
    """A code span: no link, mention, image or HTML in it has an effect."""
    text = _plain(text, 160)
    if not text:
        return "(empty)"
    fence = "`" * (max((len(run) for run in re.findall(r"`+", text)), default=0) + 1)
    pad = " " if text[0] == "`" or text[-1] == "`" else ""
    if table:
        text = text.replace("|", "\\|")
    return f"{fence}{pad}{text}{pad}{fence}"


_BREAK = "\u200b"  # keeps GitHub from making a link or a mention
_AUTOLINK = re.compile(r"@|://|\bwww(?=\.)|#(?=\d)|\bGH-(?=\d)", re.IGNORECASE)


def _text(text: str) -> str:
    """Running text that may quote the scanned code."""
    text = _plain(text, 300).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    text = re.sub(r"([\\`*_\[\]|~$])", r"\\\1", text)
    return _AUTOLINK.sub(
        lambda m: f":{_BREAK}//" if m[0] == "://" else m[0] + _BREAK, text
    )
