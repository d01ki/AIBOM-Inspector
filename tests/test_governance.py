"""Evidence for frameworks: what is there, what is missing, and never a verdict."""

from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from aibom.agent_security.safeio import InputError
from aibom.cli import app
from aibom.compliance.governance import (
    CONTROLS,
    FRAMEWORKS,
    GovernanceReport,
    governance_report,
    load_reviews,
)
from aibom.data_flows import data_flows
from aibom.service import run_scan

ROOT = Path(__file__).parents[1]
FIXTURE = Path(__file__).parent / "fixtures" / "vulnerable-ai-app"
EXAMPLE = ROOT / "examples" / "governance" / "reviews.yaml"


def _report(folder: Path, **options: Any) -> GovernanceReport:
    scan = run_scan(folder)
    return governance_report(scan, data_flows(scan, "none", None, folder), **options)


def _states(report: GovernanceReport) -> dict[str, str]:
    return {c.check: c.state for r in report.controls for c in r.checks}


def _reviews(path: Path, **change: Any) -> Path:
    item = {"framework": "nist-ai-rmf", "framework_version": "1.0 (2023-01)",
            "control": "GOVERN 1.6", "reviewer": "A", "reviewed_on": "2026-12-01",
            "evidence": "register", **change}
    path.write_text(json.dumps({"schema_version": 1, "reviews": [item]}), encoding="utf-8")
    return path


def test_every_item_says_what_it_is_and_what_a_person_must_do() -> None:
    names = {framework.id for framework in FRAMEWORKS}
    assert {control.framework for control in CONTROLS} == names
    assert len({(c.framework, c.id) for c in CONTROLS}) == len(CONTROLS)
    assert all(control.by_hand for control in CONTROLS)
    assert all(framework.version and framework.url for framework in FRAMEWORKS)
    # The standard itself was not available, and the report must not claim otherwise.
    assert {c.basis for c in CONTROLS if c.framework == "iso-42001"} == {"secondary_description"}


def test_what_a_scan_has_and_what_is_missing(tmp_path: Path) -> None:
    states = _states(_report(FIXTURE))
    assert states["inventory"] == states["findings"] == "found"
    assert states["models"] == "incomplete"  # without a pinned revision
    assert states["vulnerabilities"] == states["data_flows"] == "not_collected"
    (tmp_path / "a.py").write_text("print(1)\n", encoding="utf-8")
    states = _states(_report(tmp_path))
    assert states["inventory"] == states["models"] == states["datasets"] == "nothing_found"
    (tmp_path / "b.py").write_text("def (\n", encoding="utf-8")
    assert _states(_report(tmp_path))["inventory"] == "incomplete"


def test_nothing_says_that_it_is_met() -> None:
    report = _report(FIXTURE, reviews=load_reviews(EXAMPLE, date(2027, 1, 2)))
    assert "not an assessment" in report.notice
    text = report.model_dump_json().replace(report.notice, "").lower()
    assert not re.search(r"complian|conform|certif|satisf|passed|\bmet\b", text)
    assert {r.state for r in report.controls} == {"needs_review", "reviewed"}


def test_a_review_by_hand() -> None:
    report = _report(FIXTURE, reviews=load_reviews(EXAMPLE, date(2027, 1, 2)),
                     framework="nist-ai-rmf")
    assert [f.id for f in report.frameworks] == ["nist-ai-rmf"]
    (done,) = [r for r in report.controls if r.state == "reviewed"]
    assert done.control.id == "GOVERN 1.6" and done.review
    assert done.review.reviewer == "Example Reviewer" and done.missing == []
    other = next(r for r in report.controls if r.control.id == "MANAGE 3.2")
    assert other.review is None and any("by hand" in text for text in other.missing)


def test_a_review_of_another_version_is_outdated(tmp_path: Path) -> None:
    reviews = load_reviews(_reviews(tmp_path / "r.json", framework_version="0.9"),
                           date(2027, 1, 2))
    (found,) = [r for r in _report(FIXTURE, reviews=reviews).controls if r.review]
    assert found.state == "review_outdated"
    assert any("by hand" in text for text in found.missing)
    # A review by hand does not hide what the scan did not find.
    reviews = load_reviews(_reviews(tmp_path / "r.json", control="MANAGE 3.1"), date(2027, 1, 2))
    (found,) = [r for r in _report(FIXTURE, reviews=reviews).controls if r.review]
    assert found.state == "reviewed" and any("vulnerabilities" in t for t in found.missing)


@pytest.mark.parametrize(
    "change",
    [{"control": "GOVERN 9.9"}, {"framework": "x"}, {"reviewer": ""}, {"reviewed_on": "soon"},
     {"reviewed_on": "2027-01-03"}, {"evidence": "a\x1b[2J"}, {"extra": 1},
     {"evidence": "api_key=sk-" + "FAKEfake0" * 5}],
)
def test_a_wrong_review_is_an_error(tmp_path: Path, change: dict[str, Any]) -> None:
    with pytest.raises(InputError) as raised:
        load_reviews(_reviews(tmp_path / "r.json", **change), date(2027, 1, 2))
    assert "FAKEfake" not in str(raised.value)


def test_the_command(tmp_path: Path) -> None:
    def run(*arguments: object, code: int) -> str:
        done = CliRunner().invoke(app, ["governance", *map(str, arguments)])
        assert done.exit_code == code, done.output
        return " ".join(done.output.split())

    out = tmp_path / "g.json"
    shown = run(FIXTURE, "--reviews", EXAMPLE, "-o", out, code=0)
    for text in ("version 1.2 (2026-03-31)", "version 1.0 (2023-01)", "version 2023, edition 1",
                 "items checked on 2027-01-02", "checked by hand by: nobody",
                 "reviewed: Example Reviewer, 2026-12-01", "missing"):
        assert text in shown
    assert json.loads(out.read_text(encoding="utf-8"))["schema_version"] == 1
    run(FIXTURE, "--framework", "x", code=2)
    run(FIXTURE, "--reviews", tmp_path / "none", code=2)
    run(tmp_path / "none", code=2)
