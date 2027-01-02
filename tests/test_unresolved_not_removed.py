"""A path whose input can no longer be traced is unresolved, not fixed."""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from aibom.cli import app as cli
from aibom.drift import DriftReport, compare_scan_results
from aibom.service import run_scan

CODE = '''import sqlite3
import subprocess

from agents import Agent, Runner, function_tool
from fastapi import FastAPI

app = FastAPI()


@function_tool
def run_command(command: str) -> str:
    return subprocess.run(command, shell=True, capture_output=True, text=True).stdout


@function_tool
def remove_file(path: str) -> str:
    return subprocess.run("rm " + path, shell=True, capture_output=True, text=True).stdout


@function_tool
def note(text: str) -> str:
    return text


def stored() -> str:
    return sqlite3.connect("a.db").execute("SELECT t FROM p").fetchone()[0]


@app.post("/x")
async def x(rules: str) -> dict:
    agent = Agent(name="a", instructions=%s, tools=[%s])
    return {"r": (await Runner.run(agent, %s)).final_output}
'''
USER, STORED, FIXED = '"Follow: " + rules', "stored()", '"Check the host."'


def _write(root: Path, instructions: str, tools: str, message: str, file: str = "app.py") -> Path:
    root.mkdir(parents=True)
    (root / file).write_text(CODE % (instructions, tools, message), encoding="utf-8")
    return root


def _diff(
    tmp_path: Path, before: tuple[str, str, str], after: tuple[str, str, str], file: str = "app.py"
) -> DriftReport:
    return compare_scan_results(
        run_scan(_write(tmp_path / "a", *before)), run_scan(_write(tmp_path / "b", *after, file))
    )


def _paths(report: DriftReport) -> list[str]:
    return sorted(
        c.kind.value for c in report.changes if c.kind.value.startswith(("impact_", "exposure_"))
    )


@pytest.mark.parametrize("file", ["app.py", "renamed.py"])
@pytest.mark.parametrize(
    ("before", "after", "path_class"),
    [
        ((USER, "run_command", FIXED), (STORED, "run_command", FIXED), "instruction"),
        ((FIXED, "run_command", USER), (FIXED, "run_command", STORED), "direct_input"),
    ],
    ids=["instructions", "user message"],
)
def test_an_unknown_origin_is_not_a_fix(
    tmp_path: Path, before: tuple[str, str, str], after: tuple[str, str, str], path_class: str,
    file: str,
) -> None:
    report = _diff(tmp_path, before, after, file)
    assert _paths(report) == ["exposure_unresolved", "impact_path_unresolved"]
    [change] = [c for c in report.changes if c.kind.value == "impact_path_unresolved"]
    assert change.gates is False and change.severity.value == "info"
    assert change.before_id and change.after_id
    assert change.before_evidence and change.after_evidence
    assert change.details["path_class"] == path_class
    assert change.details["source_kind"] == "unresolved"
    assert change.details["before"]["evidence_level"] == "proven_static"
    assert report.security_boundary_changed is False


@pytest.mark.parametrize(
    ("before", "after"),
    [
        ((USER, "run_command", FIXED), (FIXED, "run_command", FIXED)),
        ((FIXED, "run_command", USER), (FIXED, "run_command", FIXED)),
    ],
    ids=["instructions", "user message"],
)
def test_a_constant_is_still_a_fix(
    tmp_path: Path, before: tuple[str, str, str], after: tuple[str, str, str]
) -> None:
    assert _paths(_diff(tmp_path, before, after)) == ["exposure_removed", "impact_path_removed"]


def test_an_unknown_origin_without_the_tool_is_a_removed_path(tmp_path: Path) -> None:
    report = _diff(tmp_path, (USER, "run_command", FIXED), (STORED, "note", FIXED))
    # Nothing is left to reach. What fills the prompt is still unknown.
    assert _paths(report) == ["exposure_unresolved", "impact_path_removed"]


def test_only_the_tools_that_are_left_are_unresolved(tmp_path: Path) -> None:
    before = (USER, "run_command, remove_file", FIXED)
    report = _diff(tmp_path, before, (STORED, "remove_file", FIXED))
    [change] = [c for c in report.changes if c.kind.value.startswith("impact_")]
    assert change.kind.value == "impact_path_unresolved"
    assert change.details["tools"] == ["remove_file"]
    assert change.details["before"]["tools"] == ["remove_file", "run_command"]


def test_moved_input_does_not_hide_unknown_instructions(tmp_path: Path) -> None:
    report = _diff(tmp_path, (USER, "run_command", FIXED), (STORED, "run_command", "rules"))
    kinds = _paths(report)
    assert "impact_path_unresolved" in kinds
    assert "impact_path_removed" not in kinds and "exposure_removed" not in kinds
    [reduced] = [c for c in report.changes if c.kind.value == "impact_path_reduced"]
    assert "no longer reaches" not in reduced.description
    assert "unknown" in reduced.description
    assert report.security_boundary_changed is False


def test_staying_unresolved_is_not_a_change(tmp_path: Path) -> None:
    same = (STORED, "run_command", FIXED)
    assert _paths(_diff(tmp_path, same, same)) == []


def test_cli_says_unresolved_and_does_not_gate(tmp_path: Path) -> None:
    before = _write(tmp_path / "a", USER, "run_command", FIXED)
    after = _write(tmp_path / "b", STORED, "run_command", FIXED)
    result = CliRunner().invoke(cli, ["diff", str(before), str(after), "--fail-on", "low"])
    assert result.exit_code == 0
    assert "impact_path_unresolved" in result.output
    assert "impact_path_removed" not in result.output
