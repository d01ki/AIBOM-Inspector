"""The path benchmark: its scoring rules, its labels, and its frozen first run."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest
from benchmark.paths.evaluate import (
    HERE,
    REPORTS,
    Observed,
    Row,
    agent_lines,
    dataset_digest,
    evaluate,
    metrics,
    observe,
    render_markdown,
    score_case,
    summarize,
    write_case,
    write_report,
)
from jsonschema import Draft202012Validator

TRUTHS = [
    json.loads(path.read_text(encoding="utf-8"))
    for path in sorted((HERE / "ground_truth").glob("*.json"))
]
PATH = Row("remote_request", "instruction", "a", "run", "command_execution", "proven")
OTHER = PATH._replace(tool="delete")


def _truth(before: list[Row] = (), after: list[Row] = (), **extra: Any) -> dict[str, Any]:  # type: ignore[assignment]
    def side(rows: list[Row]) -> dict[str, Any]:
        return {"paths": [r._asdict() for r in rows], "unresolved": [], "unanalyzable": []}

    return {
        "id": "x",
        "language": "python",
        "situation": "added",
        "baseline": side(before),
        "candidate": side(after),
        "undetermined_changes": [],
    } | extra


def _seen(
    before: set[Row] = frozenset(),  # type: ignore[assignment]
    after: set[Row] = frozenset(),  # type: ignore[assignment]
    changes: set[tuple[str, Row]] = frozenset(),  # type: ignore[assignment]
) -> Observed:
    return Observed(
        paths={"baseline": set(before), "candidate": set(after)},
        unresolved={"baseline": set(), "candidate": set()},
        unanalyzable={"baseline": set(), "candidate": set()},
        changes=set(changes),
    )


def _outcomes(case: dict[str, Any], task: str) -> list[tuple[str, str]]:
    return [(r["where"], r["outcome"]) for r in case["rows"] if r["task"] == task]


# -- scoring ---------------------------------------------------------------------------


def test_found_missed_and_invented_paths() -> None:
    case = score_case(_truth(after=[PATH]), _seen(after={OTHER}, changes={("added", PATH)}))
    assert _outcomes(case, "paths") == [("candidate", "fp"), ("candidate", "fn")]
    assert _outcomes(case, "changes") == [("added", "tp")]


@pytest.mark.parametrize("name", Row._fields)
def test_every_part_of_a_path_has_to_match(name: str) -> None:
    case = score_case(_truth(after=[PATH]), _seen(after={PATH._replace(**{name: "other"})}))
    assert _outcomes(case, "paths") == [("candidate", "fp"), ("candidate", "fn")]


def test_an_undetermined_change_is_neither_right_nor_wrong_unless_claimed() -> None:
    item = PATH.target._asdict() | {"reason": "unanalyzable"}
    truth = _truth(before=[PATH], undetermined_changes=[item])
    silent = score_case(truth, _seen(before={PATH}))
    assert _outcomes(silent, "changes") == []
    assert [u["outcome"] for u in silent["undetermined"]] == ["missed"]

    honest = _seen(before={PATH})
    honest.undetermined_changes = {PATH.target}
    assert [u["outcome"] for u in score_case(truth, honest)["undetermined"]] == ["reported"]

    claimed = score_case(truth, _seen(before={PATH}, changes={("removed", PATH)}))
    assert _outcomes(claimed, "changes") == [("removed", "fp")]


def test_not_deciding_a_known_path_is_a_miss_and_is_counted() -> None:
    seen = _seen()
    seen.unresolved["candidate"] = {PATH.target}
    case = score_case(_truth(after=[PATH]), seen)
    assert _outcomes(case, "paths") == [("candidate", "fn")]
    assert [u["outcome"] for u in case["undetermined"]] == ["extra"]


def test_a_language_without_path_analysis_is_counted_apart() -> None:
    case = score_case(_truth(after=[PATH], scope="out_of_scope"), _seen())
    report = summarize([case])
    assert report["not_evaluated"] == {"cases": 1, "rows": 2}
    assert report["tasks"]["paths"]["overall"]["recall"] is None


def test_an_empty_denominator_is_not_a_score() -> None:
    assert metrics([])["precision"] is None and metrics([])["recall"] is None
    report = summarize([score_case(_truth(), _seen())]) | {"dataset": "0" * 64}
    assert "| **All** | N/A | N/A | 0 | 0 | 0 |" in render_markdown(report)


# -- files -----------------------------------------------------------------------------


def test_candidate_is_the_baseline_with_its_own_changes(tmp_path: Path) -> None:
    text = (
        "### baseline a.py\none\n### baseline b/c.py\ntwo\n"
        "### candidate a.py pad=5\nthree\n### delete b/c.py\n"
    )
    roots = write_case(text, tmp_path)
    assert (roots["baseline"] / "b/c.py").read_text() == "two\n"
    assert (roots["candidate"] / "a.py").read_text() == "three\n# xxxxx\n"
    assert not (roots["candidate"] / "b/c.py").exists()
    for bad in ("### baseline ../x\n", "### baseline /x\n", "### other x\n"):
        with pytest.raises(ValueError):
            write_case(bad, tmp_path)


def test_a_first_run_is_never_overwritten(tmp_path: Path) -> None:
    report = summarize([]) | {"dataset": "0" * 64}
    write_report(report, tmp_path / "latest")
    write_report(report, tmp_path / "latest")
    write_report(report, tmp_path / "first", freeze=True)
    before = (tmp_path / "first.json").read_bytes()
    for freeze in (True, False):
        with pytest.raises(FileExistsError):
            write_report(report | {"cases": 9}, tmp_path / "first", freeze=freeze)
    with pytest.raises(FileExistsError):  # an ordinary report does not become a first run
        write_report(report, tmp_path / "latest", freeze=True)
    assert (tmp_path / "first.json").read_bytes() == before


# -- labels ----------------------------------------------------------------------------


@pytest.mark.parametrize("truth", TRUTHS, ids=lambda t: t["id"])
def test_labels_are_valid_and_refer_to_the_code(truth: dict[str, Any], tmp_path: Path) -> None:
    schema = HERE.parent / "schemas/path-ground-truth.schema.json"
    Draft202012Validator(json.loads(schema.read_text(encoding="utf-8"))).validate(truth)
    text = (HERE / "cases" / f"{truth['id']}.case").read_text(encoding="utf-8")
    roots = write_case(text, tmp_path)
    for side, root in roots.items():
        assert set(agent_lines(truth, side, root).values()) == set(truth["agents"])
        for row in [*truth[side]["paths"], *truth[side]["unresolved"]]:
            assert row["agent"] in truth["agents"]
            assert any(row["tool"] in f.read_text() for f in root.rglob("*.*") if f.is_file())
        for name in truth[side]["unanalyzable"]:
            assert (root / name).is_file()


def test_both_languages_cover_every_situation() -> None:
    situations = {"benign", "added", "removed", "unchanged", "unresolved", "unanalyzable"}
    for language in ("python", "typescript"):
        assert {t["situation"] for t in TRUTHS if t["language"] == language} == situations


# -- the cases against the current scanner -----------------------------------------------


def test_nothing_the_first_run_got_right_is_lost() -> None:
    """Not a target score: known misses stay visible, and only a step back fails."""
    first = json.loads((REPORTS / "paths-first-run.json").read_text(encoding="utf-8"))
    assert first["frozen"] is True
    assert first["dataset"] == dataset_digest(HERE), (
        "the cases or labels changed after the first run: freeze a new first run under "
        "another name and compare with that one"
    )

    def split(report: dict[str, Any]) -> tuple[set[str], set[str]]:
        good: set[str] = set()
        bad: set[str] = set()
        for case in report["results"]:
            for item in [*case["rows"], *case["undetermined"]]:
                outcome = item["outcome"]
                key = json.dumps([case["id"], {**item, "outcome": ""}], sort_keys=True)
                if outcome in {"tp", "reported"}:
                    good.add(key)
                elif outcome in {"fp", "extra"}:
                    bad.add(key)
        return good, bad

    (good_then, bad_then), (good_now, bad_now) = split(first), split(evaluate())
    assert good_then <= good_now
    assert bad_now <= bad_then


@pytest.mark.parametrize("language", ["py", "ts"])
def test_a_path_that_became_unknown_is_not_scored_as_removed(
    language: str, tmp_path: Path
) -> None:
    """Wrong in the first run; `removed` read like a confirmed fix."""
    name = f"{language}-proven-to-unresolved"
    truth = next(t for t in TRUTHS if t["id"] == name)
    text = (HERE / "cases" / f"{name}.case").read_text(encoding="utf-8")
    case = score_case(truth, observe(truth, write_case(text, tmp_path)))
    assert _outcomes(case, "changes") == []
    assert {u["outcome"] for u in case["undetermined"]} == {"reported"}
