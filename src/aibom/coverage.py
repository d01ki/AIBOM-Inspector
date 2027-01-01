"""How much of a repository each analysis covered, per language.

A scan that reports no path says nothing about files no path was looked for
in.  This counts every source file of the walk by what was done with it, once
per feature.  It is derived from facts the collector recorded and is never a
detection rate: a covered file can still hold something no rule describes.
"""

from __future__ import annotations

from collections import Counter
from pathlib import PurePosixPath

from aibom.inventory import Inventory, ScanStats
from aibom.models.analysis import (
    AnalysisCoverage,
    AnalysisFeature,
    CoverageCounts,
    CoverageMethod,
    FeatureCoverage,
    LanguageCoverage,
)
from aibom.policy import in_path_analysis_scope

PYTHON = "Python"
JAVASCRIPT = "JavaScript/TypeScript"

#: Source languages that can be told from the extension.  The ones the scanner
#: does not read are listed too, so their files are counted and not just absent.
_LANGUAGES: dict[str, tuple[str, ...]] = {
    PYTHON: (".py",),
    JAVASCRIPT: (".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts"),
    "Jupyter Notebook": (".ipynb",),
    "Go": (".go",),
    "Java": (".java",),
    "Kotlin": (".kt", ".kts"),
    "Rust": (".rs",),
    "Ruby": (".rb",),
    "C#": (".cs",),
    "PHP": (".php",),
    "Swift": (".swift",),
    "Scala": (".scala",),
    "Shell": (".sh",),
    "C/C++": (".c", ".h", ".cc", ".cpp", ".cxx", ".hh", ".hpp"),
    "Dart": (".dart",),
    "Elixir": (".ex", ".exs"),
    "Groovy": (".groovy",),
    "Julia": (".jl",),
    "Lua": (".lua",),
    "Perl": (".pl", ".pm"),
    "PowerShell": (".ps1", ".psm1"),
    "R": (".r",),
    "Svelte": (".svelte",),
    "Vue": (".vue",),
}
_BY_SUFFIX = {suffix: name for name, suffixes in _LANGUAGES.items() for suffix in suffixes}

_PATTERNS = "legacy.regex"
#: Without one of these no path, or no tool at its end, can be found.
_PATH_DETECTORS = {
    PYTHON: {"python.prompt-flow.ast", "python.tool-capability.ast"},
    JAVASCRIPT: {"javascript.prompt-flow.ast", "javascript.tool-capability.ast"},
}
_COMPONENT_DETECTORS = {
    PYTHON: {
        _PATTERNS,
        "python.openai.ast",
        "python.anthropic.ast",
        "python.huggingface.ast",
        "python.security-signals.ast",
    },
    JAVASCRIPT: {_PATTERNS, "javascript.model-catalog.ast"},
}

NOTE = (
    "Share of in-scope source files that were processed, by language and feature. "
    "It is not a detection rate: a processed file can contain something no rule covers."
)


def source_language(file: str) -> str | None:
    """The source language of ``file``, or None for data, docs and manifests."""
    return _BY_SUFFIX.get(PurePosixPath(file).suffix.lower())


def analysis_coverage(inventory: Inventory) -> AnalysisCoverage:
    """Count every source file of the scan once per feature."""
    stats = inventory.stats
    languages: dict[str, list[str]] = {}
    for file in stats.source_files:
        language = source_language(file)
        if language is not None:
            languages.setdefault(language, []).append(file)
    rows = [
        classify(language, files, stats)
        for language, files in sorted(languages.items(), key=lambda item: item[0].lower())
        for classify in (_component_detection, _path_analysis)
    ]
    return AnalysisCoverage(
        rows=rows,
        totals=[
            FeatureCoverage(
                feature=feature,
                **_tally(
                    {
                        name: sum(getattr(row, name) for row in rows if row.feature is feature)
                        for name in _OUTCOMES
                    }
                ),
            )
            for feature in AnalysisFeature
        ],
        note=NOTE,
    )


def unsupported_path_languages(coverage: AnalysisCoverage) -> tuple[int, list[str]]:
    """Files with no path analysis because of their language, and the languages."""
    rows = [
        row
        for row in coverage.rows
        if row.feature is AnalysisFeature.PATH_ANALYSIS and row.unsupported
    ]
    return sum(row.unsupported for row in rows), [row.language for row in rows]


def format_ratio(counts: CoverageCounts) -> str:
    """A whole percentage, rounded down so that one failure never reads as 100%."""
    return "N/A" if counts.ratio is None else f"{int(counts.ratio * 100 + 1e-9)}%"


_OUTCOMES = ("analyzed", "partial", "unsupported", "failed", "excluded")


def _tally(outcomes: Counter[str] | dict[str, int]) -> dict[str, int | float | None]:
    counts = {name: outcomes.get(name, 0) for name in _OUTCOMES}
    processed = counts["analyzed"] + counts["partial"]
    eligible = processed + counts["failed"]
    # Cut, not rounded: one failure among many files must not read as all of them.
    ratio = int(processed / eligible * 10_000) / 10_000 if eligible else None
    return {"files": sum(counts.values()), **counts, "eligible": eligible, "ratio": ratio}


def _row(
    language: str, feature: AnalysisFeature, method: CoverageMethod, outcomes: Counter[str]
) -> LanguageCoverage:
    return LanguageCoverage(
        language=language, feature=feature, method=method, **_tally(outcomes)
    )


def _path_analysis(language: str, files: list[str], stats: ScanStats) -> LanguageCoverage:
    """Input-to-tool paths: exposure, impact and the drift verdicts built on them."""
    needed = _PATH_DETECTORS.get(language)
    if needed is None:
        method = CoverageMethod.NONE
    elif not needed <= set(stats.detectors_run):
        method = CoverageMethod.DISABLED
    elif language == PYTHON:
        method = CoverageMethod.SYNTAX_TREE
    else:
        method = CoverageMethod.BOUNDED_PARSER
    lost = {*stats.unparsed_files, *stats.skipped_files}

    def outcome(file: str) -> str:
        if method is CoverageMethod.DISABLED or not in_path_analysis_scope(file):
            return "excluded"
        if method is CoverageMethod.NONE:
            return "unsupported"
        if file in lost:
            return "failed"
        # The JS/TS parser models a subset of the language and does not report
        # what it skipped, so no single file can be called fully analyzed.
        return "analyzed" if method is CoverageMethod.SYNTAX_TREE else "partial"

    return _row(language, AnalysisFeature.PATH_ANALYSIS, method, Counter(map(outcome, files)))


def _component_detection(language: str, files: list[str], stats: ScanStats) -> LanguageCoverage:
    """Models, providers, prompts and secrets; tests and examples are included."""
    read, unparsed, skipped = (
        set(stats.files_read), set(stats.unparsed_files), set(stats.skipped_files)
    )
    run = set(stats.detectors_run)
    supported = any(file in read or file in skipped for file in files)
    structured = language in _COMPONENT_DETECTORS
    needed = _COMPONENT_DETECTORS.get(language, {_PATTERNS})
    if not supported:
        method = CoverageMethod.NONE
    elif not needed & run:
        method = CoverageMethod.DISABLED
    elif language == PYTHON:
        method = CoverageMethod.SYNTAX_TREE
    else:
        method = CoverageMethod.PATTERNS

    def outcome(file: str) -> str:
        if method is CoverageMethod.NONE:
            return "unsupported"
        if method is CoverageMethod.DISABLED:
            return "excluded"
        if file in skipped:
            return "failed"
        if structured and file in unparsed:
            return "partial" if _PATTERNS in run else "failed"  # the pattern fallback
        return "analyzed" if needed <= run else "partial"

    return _row(
        language, AnalysisFeature.COMPONENT_DETECTION, method, Counter(map(outcome, files))
    )
