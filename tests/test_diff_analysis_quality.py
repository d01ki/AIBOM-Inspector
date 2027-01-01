"""How complete each side of ``aibom diff`` is, apart from what changed.

A file that could be analyzed before and cannot be now loses every path in it,
and the comparison then reads like a fix.  Each side therefore states which
files it could not analyze and why, and ``--fail-on-incomplete`` can gate on it.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from aibom.cli import app as cli
from aibom.drift import DriftKind, DriftReport, compare_scan_results
from aibom.inventory import Inventory, ScanMetadata
from aibom.policy import analysis_quality, unanalyzed_code
from aibom.service import run_scan

runner = CliRunner()

_HEAD = """\
from fastapi import FastAPI
from agents import Agent, Runner, function_tool
import subprocess
app = FastAPI()
@function_tool
def sh(cmd: str):
    return subprocess.run(cmd, shell=True)
@app.post("/c")
def c(q: str):
"""
_TAIL = """\
    a = Agent(name="x", instructions=p, tools=[sh])
    return Runner.run_sync(a, "hi")
"""
SAFE = _HEAD + '    p = "Help"\n' + _TAIL
BAD = _HEAD + "    p = q\n" + _TAIL
#: The vulnerable route is still there, in a file that no longer parses.
BROKEN = BAD + "def broken(:\n"
TOO_LARGE = SAFE + "#" + "x" * 2_000_001 + "\n"
#: Parses, but nobody can say where the instructions come from.
UNRESOLVED = (
    "import importlib\n" + _HEAD + '    p = importlib.import_module("x").POLICY\n' + _TAIL
)
CLEAN: dict[str, Any] = {"status": "complete", "incomplete_files": 0, "issues": []}


def _write(root: Path, files: dict[str, str]) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def _report(tmp_path: Path, before: dict[str, str], after: dict[str, str]) -> DriftReport:
    return compare_scan_results(
        run_scan(_write(tmp_path / "a", before)), run_scan(_write(tmp_path / "b", after))
    )


def _cli(
    tmp_path: Path, before: dict[str, str], after: dict[str, str], *flags: str
) -> tuple[int, str, dict[str, Any]]:
    """Exit code, what was printed, and the JSON report ``aibom diff`` saved."""
    saved = tmp_path / "drift.json"
    base, head = _write(tmp_path / "a", before), _write(tmp_path / "b", after)
    result = runner.invoke(cli, ["diff", str(base), str(head), "-o", str(saved), *flags])
    report = json.loads(saved.read_text(encoding="utf-8")) if saved.exists() else {}
    return result.exit_code, " ".join(result.stdout.split()), report


def _incomplete(path: str, reason: str) -> dict[str, Any]:
    return {
        "status": "incomplete",
        "incomplete_files": 1,
        "issues": [{"path": path, "reason": reason}],
    }


def _of(report: DriftReport, kind: DriftKind) -> list[Any]:
    return [change for change in report.changes if change.kind is kind]


# -- acceptance table ------------------------------------------------------------


def test_complete_revisions_pass_the_gate(tmp_path: Path) -> None:
    code, out, report = _cli(tmp_path, {"m.py": SAFE}, {"m.py": SAFE}, "--fail-on-incomplete")
    assert code == 0
    assert report["analysis_quality"] == {"baseline": CLEAN, "candidate": CLEAN, "notes": []}
    assert "baseline 0, candidate 0" in out


def test_syntax_error_without_the_flag_is_shown_and_does_not_fail(tmp_path: Path) -> None:
    code, out, report = _cli(tmp_path, {"app/main.py": SAFE}, {"app/main.py": BROKEN})
    assert code == 0
    assert report["analysis_quality"]["baseline"] == CLEAN
    assert report["analysis_quality"]["candidate"] == _incomplete("app/main.py", "syntax_error")
    assert "baseline 0, candidate 1" in out
    assert "app/main.py (syntax_error)" in out


def test_file_over_the_size_limit_fails_the_gate_after_saving(tmp_path: Path) -> None:
    code, out, report = _cli(
        tmp_path, {"m.py": SAFE}, {"m.py": TOO_LARGE}, "--fail-on-incomplete", "-q"
    )
    assert code == 1
    assert report["analysis_quality"]["candidate"] == _incomplete("m.py", "file_too_large")
    assert "incomplete analysis" in out and "candidate" in out  # -q keeps the verdict


def test_incomplete_baseline_fails_the_gate_and_is_named(tmp_path: Path) -> None:
    code, out, report = _cli(tmp_path, {"m.py": BROKEN}, {"m.py": SAFE}, "--fail-on-incomplete")
    assert code == 1
    quality = report["analysis_quality"]
    assert quality["baseline"] == _incomplete("m.py", "syntax_error")
    assert quality["candidate"] == CLEAN
    assert "Not analyzed in the baseline" in out
    assert "Security boundary unchanged" not in out
    assert any("baseline" in note for note in quality["notes"])
    # The candidate-only fields keep their meaning.
    assert report["analysis_incomplete"] is False and report["unanalyzed_files"] == []


def test_same_file_incomplete_on_both_sides_is_counted_on_both(tmp_path: Path) -> None:
    code, out, report = _cli(tmp_path, {"m.py": BROKEN}, {"m.py": BROKEN}, "--fail-on-incomplete")
    assert code == 1
    assert report["changes"] == []
    for side in ("baseline", "candidate"):
        assert report["analysis_quality"][side] == _incomplete("m.py", "syntax_error")
    assert "baseline 1, candidate 1" in out


def test_unresolved_reference_is_unknown_not_incomplete(tmp_path: Path) -> None:
    code, _, report = _cli(tmp_path, {"m.py": SAFE}, {"m.py": UNRESOLVED}, "--fail-on-incomplete")
    assert code == 0
    assert report["analysis_quality"]["candidate"] == CLEAN
    [change] = [c for c in report["changes"] if c["kind"] == "impact_path_unresolved"]
    assert change["evidence_level"] == "unknown"


def test_deleted_file_is_not_incomplete(tmp_path: Path) -> None:
    keep = {"keep.py": "x = 1\n"}
    code, _, report = _cli(tmp_path, {"m.py": BAD, **keep}, keep, "--fail-on-incomplete")
    assert code == 0
    assert report["analysis_quality"]["candidate"] == CLEAN
    removed = [c for c in report["changes"] if c["kind"] == "impact_path_removed"]
    assert removed and all("unconfirmed_files" not in c["details"] for c in removed)


@pytest.mark.parametrize(
    "name", ["tests/test_m.py", "examples/e.py", "node_modules/x/i.py", "a.min.js"]
)
def test_excluded_files_stay_excluded(tmp_path: Path, name: str) -> None:
    big = "#" + "x" * 2_000_001
    code, _, report = _cli(
        tmp_path, {"m.py": SAFE, name: "x = 1\n"}, {"m.py": SAFE, name: big}, "--fail-on-incomplete"
    )
    assert code == 0
    assert report["analysis_quality"]["candidate"] == CLEAN


def test_severity_gate_still_fires_with_the_new_flag(tmp_path: Path) -> None:
    for name, flags in (("1", ["--fail-on-incomplete"]), ("2", [])):
        code, _, _ = _cli(
            tmp_path / name, {"m.py": SAFE}, {"m.py": BAD}, "--fail-on", "high", *flags
        )
        assert code == 1


def test_both_gates_report_when_both_are_violated(tmp_path: Path) -> None:
    code, out, _ = _cli(
        tmp_path,
        {"m.py": SAFE, "n.py": "x = 1\n"},
        {"m.py": BAD, "n.py": "def f(:\n"},
        "--fail-on", "critical", "--fail-on-incomplete", "-q",
    )
    assert code == 1
    assert "incomplete analysis" in out


def test_invalid_path_is_an_execution_error(tmp_path: Path) -> None:
    base = _write(tmp_path / "a", {"m.py": SAFE})
    result = runner.invoke(cli, ["diff", str(base), str(tmp_path / "no"), "--fail-on-incomplete"])
    assert result.exit_code == 2


def test_unwritable_report_is_an_execution_error_not_a_violation(tmp_path: Path) -> None:
    base = _write(tmp_path / "a", {"m.py": BROKEN})
    result = runner.invoke(
        cli,
        ["diff", str(base), str(base), "--fail-on-incomplete", "-o", str(tmp_path / "no" / "x")],
    )
    assert result.exit_code == 2


# -- a path that disappeared with its file -----------------------------------------


def test_path_lost_with_its_file_is_not_called_resolved(tmp_path: Path) -> None:
    report = _report(tmp_path, {"m.py": BAD}, {"m.py": BROKEN})
    [removed] = _of(report, DriftKind.IMPACT_PATH_REMOVED)
    assert removed.details["unconfirmed_files"] == ["m.py"]
    assert removed.details["nodes"]  # the existing data is all still there
    _, out, _ = _cli(tmp_path / "cli", {"m.py": BAD}, {"m.py": BROKEN})
    assert "Not confirmed as resolved" in out


def test_unrelated_incomplete_file_gets_a_report_level_note_only(tmp_path: Path) -> None:
    report = _report(
        tmp_path, {"m.py": BAD, "n.py": "x = 1\n"}, {"m.py": SAFE, "n.py": "def f(:\n"}
    )
    [removed] = _of(report, DriftKind.IMPACT_PATH_REMOVED)
    assert "unconfirmed_files" not in removed.details
    assert report.analysis_quality is not None
    assert any("candidate" in note for note in report.analysis_quality.notes)


# -- classification ----------------------------------------------------------------


def test_reasons_are_recorded_once_per_file_in_path_order(tmp_path: Path) -> None:
    root = _write(
        tmp_path, {"z.py": "def f(:\n", "b.py": "x = '\0'\n", "a.ts": "//" + "x" * 2_000_001}
    )
    (root / "gone.py").symlink_to(root / "missing.py")
    inventory = run_scan(root).inventory
    quality = analysis_quality(inventory)
    assert [(issue.path, issue.reason.value) for issue in quality.issues] == [
        ("a.ts", "file_too_large"),
        ("b.py", "syntax_error"),  # a NUL byte, on every supported Python version
        ("gone.py", "unreadable"),
        ("z.py", "syntax_error"),
    ]
    assert quality.incomplete_files == 4
    assert unanalyzed_code(inventory) == [issue.path for issue in quality.issues]


def test_parser_recursion_limit_is_not_called_a_syntax_error(tmp_path: Path) -> None:
    def too_deep(*_: object) -> None:
        raise RecursionError("maximum recursion depth exceeded")

    with pytest.MonkeyPatch.context() as patch:
        patch.setattr("aibom.collectors.repo.parse_python", too_deep)
        inventory = run_scan(_write(tmp_path, {"m.py": SAFE})).inventory
    [issue] = analysis_quality(inventory).issues
    assert issue.reason.value == "too_complex"


def test_inventory_without_recorded_reasons_is_still_incomplete() -> None:
    """An inventory saved by an earlier version lists the files but no reason."""
    inventory = Inventory(metadata=ScanMetadata(tool_version="0", target="t"))
    inventory.stats.unparsed_files = ["m.py"]
    inventory.stats.skipped_files = ["m.py", "n.py"]
    quality = analysis_quality(inventory)
    assert quality.incomplete_files == 2
    assert {issue.reason.value for issue in quality.issues} == {"unspecified"}


def test_report_saved_by_an_earlier_version_still_loads(tmp_path: Path) -> None:
    saved = _report(tmp_path, {"m.py": SAFE}, {"m.py": SAFE}).model_dump(mode="json")
    del saved["analysis_quality"]
    assert DriftReport.model_validate(saved).analysis_quality is None


def test_quality_holds_relative_paths_and_no_source(tmp_path: Path) -> None:
    _, _, report = _cli(tmp_path, {"m.py": SAFE}, {"m.py": BROKEN})
    text = json.dumps(report["analysis_quality"])
    assert str(tmp_path) not in text and "def broken" not in text


def test_api_returns_the_same_quality_as_the_cli() -> None:
    from fastapi.testclient import TestClient

    from aibom.server.app import create_app

    response = TestClient(create_app()).post("/api/diff/demo")
    assert response.status_code == 200
    quality = response.json()["drift"]["analysis_quality"]
    assert quality == {"baseline": CLEAN, "candidate": CLEAN, "notes": []}
