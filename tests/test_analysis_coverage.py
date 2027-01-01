"""Which files each analysis covered, per language.

"No path found" in a repository that is half Go means something else than in a
Python one: no path was looked for in the Go half.  Coverage counts files by
what was done with them.  It is not a detection rate.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aibom.cli import app as cli
from aibom.coverage import format_ratio
from aibom.inventory import Inventory
from aibom.models.analysis import (
    AnalysisFeature,
    CoverageCounts,
    CoverageMethod,
    LanguageCoverage,
)
from aibom.policy import analysis_quality
from aibom.report.html import coverage_notes, render_html
from aibom.service import run_scan

COMPONENTS, PATHS = AnalysisFeature.COMPONENT_DETECTION, AnalysisFeature.PATH_ANALYSIS
runner = CliRunner()
BIG = "x" * 2_000_001


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def _scan(root: Path, files: dict[str, str], disabled: set[str] | None = None) -> Inventory:
    return run_scan(_write(root, files), disabled_detectors=disabled).inventory


def _row(inventory: Inventory, language: str, feature: AnalysisFeature) -> LanguageCoverage:
    coverage = inventory.stats.coverage
    assert coverage is not None
    [row] = [r for r in coverage.rows if r.language == language and r.feature is feature]
    return row


def _counts(row: LanguageCoverage) -> dict[str, int]:
    names = ("analyzed", "partial", "unsupported", "failed", "excluded")
    return {name: getattr(row, name) for name in names if getattr(row, name)}


MIXED = {
    "a.py": "x = 1\n",
    "main.go": "package main\n",
    "svc/other.go": "package svc\n",
    "native.cpp": "int main() {}\n",
}


def test_path_analysis_does_not_cover_pattern_only_languages(tmp_path: Path) -> None:
    inventory = _scan(tmp_path, MIXED)
    python, go = _row(inventory, "Python", PATHS), _row(inventory, "Go", PATHS)
    assert _counts(python) == {"analyzed": 1} and python.ratio == 1.0
    assert _counts(go) == {"unsupported": 2}
    assert go.ratio is None and go.method is CoverageMethod.NONE
    # The pattern layer did read them.
    assert _counts(_row(inventory, "Go", COMPONENTS)) == {"analyzed": 2}
    assert _row(inventory, "Go", COMPONENTS).method is CoverageMethod.PATTERNS


def test_language_that_is_not_read_at_all_is_still_counted(tmp_path: Path) -> None:
    inventory = _scan(tmp_path, MIXED)
    for feature in (COMPONENTS, PATHS):
        assert _counts(_row(inventory, "C/C++", feature)) == {"unsupported": 1}


def test_zero_denominator_is_not_applicable_never_zero_or_full(tmp_path: Path) -> None:
    inventory = _scan(tmp_path, {"main.go": "package main\n", "README.md": "# hi\n"})
    coverage = inventory.stats.coverage
    assert coverage is not None
    [total] = [t for t in coverage.totals if t.feature is PATHS]
    assert total.files == 1 and total.ratio is None
    assert format_ratio(total) == "N/A"


def test_repository_without_source_files_has_no_rows(tmp_path: Path) -> None:
    coverage = _scan(tmp_path, {"README.md": "# hi\n"}).stats.coverage
    assert coverage is not None and coverage.rows == []
    assert all(total.ratio is None and total.files == 0 for total in coverage.totals)


def test_failures_match_the_incomplete_gate(tmp_path: Path) -> None:
    files = {"ok.py": "x = 1\n", "bad.py": "def f(:\n", "big.py": "#" + BIG, "big.ts": "//" + BIG}
    inventory = _scan(tmp_path, {**files, "tests/test_bad.py": "def f(:\n"})
    python = _row(inventory, "Python", PATHS)
    assert _counts(python) == {"analyzed": 1, "failed": 2, "excluded": 1}
    assert python.ratio == pytest.approx(1 / 3, abs=1e-4)
    assert inventory.stats.coverage is not None
    [total] = [t for t in inventory.stats.coverage.totals if t.feature is PATHS]
    assert total.failed == analysis_quality(inventory).incomplete_files == 3
    # A file that does not parse still goes through the pattern fallback.
    assert _counts(_row(inventory, "Python", COMPONENTS)) == {
        "analyzed": 1, "partial": 2, "failed": 1,
    }


def test_javascript_path_analysis_is_partial_support(tmp_path: Path) -> None:
    """Its parser models a subset and cannot tell which expression it skipped."""
    row = _row(_scan(tmp_path, {"a.ts": "const a = 1;\n", "b.jsx": "f();\n"}),
               "JavaScript/TypeScript", PATHS)
    assert _counts(row) == {"partial": 2}
    assert row.ratio == 1.0 and row.method is CoverageMethod.BOUNDED_PARSER


def test_out_of_scope_files_are_excluded_from_path_analysis_only(tmp_path: Path) -> None:
    inventory = _scan(
        tmp_path,
        {"tests/test_a.py": "x = 1\n", "examples/b.py": "x = 1\n", "a.min.js": "f()\n",
         "t.d.ts": "export {};\n", "node_modules/p/i.js": "f()\n"},
    )
    assert _counts(_row(inventory, "Python", PATHS)) == {"excluded": 2}
    assert _row(inventory, "Python", PATHS).ratio is None
    assert _counts(_row(inventory, "JavaScript/TypeScript", PATHS)) == {"excluded": 2}
    assert _counts(_row(inventory, "Python", COMPONENTS)) == {"analyzed": 2}


@pytest.mark.parametrize("detector", ["python.prompt-flow.ast", "python.tool-capability.ast"])
def test_disabled_path_detector_is_not_counted_as_analyzed(tmp_path: Path, detector: str) -> None:
    row = _row(_scan(tmp_path, {"a.py": "x = 1\n"}, {detector}), "Python", PATHS)
    assert _counts(row) == {"excluded": 1}
    assert row.method is CoverageMethod.DISABLED and row.ratio is None


def test_disabled_pattern_layer(tmp_path: Path) -> None:
    inventory = _scan(tmp_path, {**MIXED, "bad.py": "def f(:\n"}, {"legacy.regex"})
    assert _counts(_row(inventory, "Go", COMPONENTS)) == {"excluded": 2}
    assert _counts(_row(inventory, "Python", COMPONENTS)) == {"partial": 1, "failed": 1}


def test_every_file_is_counted_exactly_once(tmp_path: Path) -> None:
    inventory = _scan(tmp_path, {**MIXED, "bad.py": "def f(:\n", "docs/x.py": "x = 1\n"})
    coverage = inventory.stats.coverage
    assert coverage is not None
    for row in [*coverage.rows, *coverage.totals]:
        assert row.files == sum(_counts(row).values())
    assert {t.files for t in coverage.totals} == {6}


def test_json_cli_and_report_state_the_scope(tmp_path: Path) -> None:
    root, saved = _write(tmp_path / "r", MIXED), tmp_path / "inv.json"
    result = runner.invoke(cli, ["scan", str(root), "-o", str(saved)])
    out = " ".join(result.stdout.split())
    assert result.exit_code == 0
    assert "Analysis coverage" in out and "N/A" in out and "Go" in out
    coverage = json.loads(saved.read_text(encoding="utf-8"))["stats"]["coverage"]
    [go] = [r for r in coverage["rows"] if r["language"] == "Go" and r["feature"] == PATHS.value]
    assert go["unsupported"] == 2 and go["ratio"] is None
    scan = run_scan(root)
    notes = " ".join(coverage_notes(scan.inventory))
    assert "3 file(s) in C/C++, Go" in notes
    assert "3 file(s) in C/C++, Go" in render_html(scan.inventory, scan.findings, scan.score)
    # Coverage of files says nothing about how much of what is there was found.
    for text in (out, notes, json.dumps(coverage)):
        assert "not a detection rate" in text or "recall" not in text.lower()
    assert "not a detection rate" in out and "not a detection rate" in coverage["note"]


def test_one_failure_never_reads_as_full_coverage() -> None:
    assert format_ratio(CoverageCounts(ratio=0.9999)) == "99%"
    assert format_ratio(CoverageCounts(ratio=0.29)) == "29%"
    assert format_ratio(CoverageCounts(ratio=1.0)) == "100%"


def test_quiet_scan_prints_no_coverage(tmp_path: Path) -> None:
    result = runner.invoke(cli, ["scan", str(_write(tmp_path, MIXED)), "-q"])
    assert "Analysis coverage" not in result.stdout


def test_fully_supported_repository_gets_no_scope_note(tmp_path: Path) -> None:
    inventory = _scan(tmp_path, {"a.py": "x = 1\n"})
    assert not any("path analysis" in note for note in coverage_notes(inventory))


def test_inventory_saved_by_an_earlier_version_still_loads(tmp_path: Path) -> None:
    saved = _scan(tmp_path, MIXED).model_dump(mode="json")
    del saved["stats"]["coverage"]
    loaded = Inventory.model_validate({**saved, "entities": []})
    assert loaded.stats.coverage is None
    assert coverage_notes(loaded)  # and the report does not fail on it


def test_api_serves_the_same_coverage() -> None:
    from fastapi.testclient import TestClient

    from aibom.server.app import create_app

    stats = TestClient(create_app()).post("/api/demo").json()["stats"]
    assert {r["feature"] for r in stats["coverage"]["rows"]} == {COMPONENTS.value, PATHS.value}
