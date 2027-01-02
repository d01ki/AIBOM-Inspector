"""Score impact paths, and the changes between two revisions, against labeled cases.

The component benchmark (``benchmark/evaluate.py``) says nothing about paths.
This one asks two questions per case: which paths does each revision have, and
which of them were added or removed.

Run ``python -m benchmark.paths.evaluate``.  It is offline: cases are read as
text, written to a temporary directory and scanned.  Nothing is executed.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from typing import Any, NamedTuple

from aibom import __version__
from aibom.drift import DriftChange, DriftKind, compare_scan_results
from aibom.exposure import prompt_slots
from aibom.impact import (
    ImpactPath,
    build_impact_paths,
    build_unresolved_impacts,
    unresolved_impact,
)
from aibom.models.entities import ToolCapability
from aibom.policy import analysis_quality
from aibom.service import ScanResult, run_scan

HERE = Path(__file__).resolve().parent
REPORTS = HERE.parent / "reports"
SIDES = ("baseline", "candidate")
TASKS = ("paths", "changes")
GROUPS = ("language", "situation", "region", "evidence")

# The scanner's words, in the vocabulary of the ground truth.
_SOURCES = {
    "http_parameter": "remote_request",
    "http_request": "remote_request",
    "web_page": "web_content",
    "web_search": "web_content",
}
_REGIONS = {"direct_input": "user_message"}
_EVIDENCE = {"proven_static": "proven"}


class Row(NamedTuple):
    """One path to one operation.  It has no line number: lines move, paths do not."""

    source: str
    region: str
    agent: str
    tool: str
    operation: str
    evidence: str

    @property
    def target(self) -> Target:
        return Target(self.region, self.agent, self.tool, self.operation)


class Target(NamedTuple):
    """What an undetermined path would reach; its source is what is not known."""

    region: str
    agent: str
    tool: str
    operation: str


@dataclass
class Observed:
    """What the scanner said, in the vocabulary of the ground truth."""

    paths: dict[str, set[Row]] = field(default_factory=dict)
    unresolved: dict[str, set[Target]] = field(default_factory=dict)
    unanalyzable: dict[str, set[str]] = field(default_factory=dict)
    changes: set[tuple[str, Row]] = field(default_factory=set)
    undetermined_changes: set[Target] = field(default_factory=set)


# -- cases -----------------------------------------------------------------------------


def write_case(text: str, root: Path) -> dict[str, Path]:
    """Write both revisions.  The candidate is the baseline plus its own blocks."""
    files: dict[str, dict[str, str]] = {side: {} for side in SIDES}
    deleted: list[str] = []
    for block in re.split(r"(?m)^### ", text)[1:]:
        header, _, body = block.partition("\n")
        action, name, *options = header.split()
        if PurePosixPath(name).is_absolute() or ".." in PurePosixPath(name).parts:
            raise ValueError(f"case file outside its directory: {name}")
        if action == "delete":
            deleted.append(name)
            continue
        if action not in SIDES:
            raise ValueError(f"unknown block: {header}")
        for option in options:
            key, _, value = option.partition("=")
            if key != "pad":
                raise ValueError(f"unknown option: {option}")
            comment = "#" if name.endswith(".py") else "//"
            body += f"{comment} {'x' * int(value)}\n"
        files[action][name] = body
    files["candidate"] = {**files["baseline"], **files["candidate"]}
    for name in deleted:
        del files["candidate"][name]
    roots = {}
    for side in SIDES:
        roots[side] = root / side
        for name, body in files[side].items():
            path = roots[side] / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8", newline="\n")
    return roots


def agent_lines(truth: dict[str, Any], side: str, root: Path) -> dict[tuple[str, int], str]:
    """Where each labeled agent is built.

    The ground truth names an agent by a text that occurs once in a file, and
    the line is looked up here, so editing a case does not change its labels.
    """
    found: dict[tuple[str, int], str] = {}
    for agent, places in truth["agents"].items():
        place = places[side]
        text = (root / place["file"]).read_text(encoding="utf-8")
        if text.count(place["text"]) != 1:
            raise ValueError(f"{truth['id']}: {place['text']!r} is not unique in {place['file']}")
        line = text.count("\n", 0, text.index(place["text"])) + 1
        found[(place["file"], line)] = agent
    return found


# -- what the scanner said -------------------------------------------------------------


def observe(truth: dict[str, Any], roots: dict[str, Path]) -> Observed:
    scans: dict[str, ScanResult] = {side: run_scan(roots[side]) for side in SIDES}
    seen = Observed()
    by_id: dict[str, dict[str, set[Row]]] = {}
    for side in SIDES:
        agents = agent_lines(truth, side, roots[side])
        inventory = scans[side].inventory
        paths = build_impact_paths(inventory)
        by_id[side] = {path.id: _rows(path, agents) for path in paths}
        seen.paths[side] = {row for rows in by_id[side].values() for row in rows}
        seen.unresolved[side] = {
            _target(path, item, agents, inventory_site(scans[side], path))
            for path in build_unresolved_impacts(inventory)
            for item in path.capabilities
        }
        seen.unanalyzable[side] = {issue.path for issue in analysis_quality(inventory).issues}
        if side == "candidate":
            candidate_agents = agents
    for change in compare_scan_results(scans["baseline"], scans["candidate"]).changes:
        _add_change(seen, change, by_id, scans["candidate"], candidate_agents)
    return seen


def _add_change(
    seen: Observed,
    change: DriftChange,
    by_id: dict[str, dict[str, set[Row]]],
    candidate: ScanResult,
    agents: dict[tuple[str, int], str],
) -> None:
    """Every kind of path change, as rows that appeared and rows that went away."""
    details = change.details
    if change.kind is DriftKind.IMPACT_PATH_UNRESOLVED:
        slot = next(s for s in prompt_slots(candidate.inventory) if s.prompt.id == change.after_id)
        path = unresolved_impact(slot)
        seen.undetermined_changes |= {
            _target(path, item, agents, inventory_site(candidate, path))
            for item in path.capabilities
        }
        return
    before: set[Row] = set()
    after: set[Row] = set()
    if change.kind is DriftKind.IMPACT_PATH_ADDED:
        after = by_id["candidate"][details["path_id"]]
    elif change.kind is DriftKind.IMPACT_PATH_REMOVED:
        before = by_id["baseline"][details["path_id"]]
    elif change.kind in {DriftKind.IMPACT_PATH_CHANGED, DriftKind.IMPACT_PATH_REDUCED}:
        before = by_id["baseline"][details["before"]["path_id"]]
        after = by_id["candidate"][details["after"]["path_id"]]
    else:
        return
    if details.get("unconfirmed_files"):
        # The report says itself that this removal is not confirmed.
        seen.undetermined_changes |= {row.target for row in before - after}
    else:
        seen.changes |= {("removed", row) for row in before - after}
    seen.changes |= {("added", row) for row in after - before}


def inventory_site(scan: ScanResult, path: ImpactPath) -> str:
    """An unresolved path does not carry its agent's place; its prompt does."""
    if path.agent_site:
        return path.agent_site
    sites = {entity.id: getattr(entity, "agent_site", None) for entity in scan.inventory.entities}
    return sites.get(path.prompt_id) or ""


def _rows(path: ImpactPath, agents: dict[tuple[str, int], str]) -> set[Row]:
    return {
        Row(
            _SOURCES.get(path.source_kind, path.source_kind),
            *_target(path, item, agents, path.agent_site),
            _EVIDENCE.get(path.evidence_level, path.evidence_level),
        )
        for item in path.capabilities
    }


def _target(
    path: ImpactPath, item: ToolCapability, agents: dict[tuple[str, int], str], site: str
) -> Target:
    file, line = (site.rsplit(":", 2) + ["0", "0"])[:2]
    # Kept visible in the report, so that an unlabeled agent is not mistaken for another.
    agent = agents.get((file, int(line)), f"unlabeled:{file}")
    region = _REGIONS.get(path.path_class, path.path_class)
    return Target(region, agent, item.tool_name, item.kind)


# -- scoring ---------------------------------------------------------------------------


def score_case(truth: dict[str, Any], seen: Observed) -> dict[str, Any]:
    """Compare one case.  Rows nobody could decide are never counted as right or wrong."""
    case: dict[str, Any] = {
        "id": truth["id"],
        "language": truth["language"],
        "situation": truth["situation"],
        "rows": [],
        "undetermined": [],
        "not_evaluated": 0,
    }
    wanted = {side: {Row(**row) for row in truth[side]["paths"]} for side in SIDES}
    open_changes = {_as_target(item) for item in truth["undetermined_changes"]}
    changes = {
        (kind, row)
        for kind, rows in (
            ("added", wanted["candidate"] - wanted["baseline"]),
            ("removed", wanted["baseline"] - wanted["candidate"]),
        )
        for row in rows
        if row.target not in open_changes
    }
    if truth.get("scope") == "out_of_scope":
        case["not_evaluated"] = sum(len(rows) for rows in wanted.values()) + len(changes)
        return case

    for side in SIDES:
        _score(case, "paths", side, wanted[side], seen.paths[side])
        _undetermined(
            case,
            "paths",
            side,
            {_as_target(item) for item in truth[side]["unresolved"]},
            seen.unresolved[side],
        )
        _undetermined(
            case, "files", side, set(truth[side]["unanalyzable"]), seen.unanalyzable[side]
        )
    for kind in ("added", "removed"):
        _score(
            case,
            "changes",
            kind,
            {row for k, row in changes if k == kind},
            {row for k, row in seen.changes if k == kind},
        )
    _undetermined(case, "changes", "", open_changes, seen.undetermined_changes)
    return case


def _score(
    case: dict[str, Any], task: str, where: str, wanted: set[Row], actual: set[Row]
) -> None:
    for outcome, rows in (
        ("tp", wanted & actual),
        ("fp", actual - wanted),
        ("fn", wanted - actual),
    ):
        case["rows"].extend(
            {"task": task, "where": where, "outcome": outcome, **row._asdict()}
            for row in sorted(rows)
        )


def _undetermined(
    case: dict[str, Any], task: str, where: str, wanted: set[Any], actual: set[Any]
) -> None:
    """Reported: the tool says it does not know.  Missed: it is silent or claims a result."""
    for outcome, items in (
        ("reported", wanted & actual),
        ("missed", wanted - actual),
        ("extra", actual - wanted),
    ):
        case["undetermined"].extend(
            {
                "task": task,
                "where": where,
                "outcome": outcome,
                "item": item if isinstance(item, str) else " > ".join(item),
            }
            for item in sorted(items)
        )


def _as_target(item: dict[str, str]) -> Target:
    return Target(*(item[name] for name in Target._fields))


def metrics(rows: list[dict[str, Any]]) -> dict[str, Any]:
    count = Counter(row["outcome"] for row in rows)
    tp, fp, fn = count["tp"], count["fp"], count["fn"]
    return {
        "true_positives": tp,
        "false_positives": fp,
        "false_negatives": fn,
        "precision": round(tp / (tp + fp), 4) if tp + fp else None,
        "recall": round(tp / (tp + fn), 4) if tp + fn else None,
    }


def evaluate(root: Path = HERE) -> dict[str, Any]:
    cases = []
    with tempfile.TemporaryDirectory() as temporary:
        for path in sorted((root / "ground_truth").glob("*.json")):
            truth = json.loads(path.read_text(encoding="utf-8"))
            if truth["id"] != path.stem:
                raise ValueError(f"{path.name}: id is {truth['id']}")
            text = (root / "cases" / f"{path.stem}.case").read_text(encoding="utf-8")
            roots = write_case(text, Path(temporary) / path.stem)
            cases.append(score_case(truth, observe(truth, roots)))
    return summarize(cases) | {"dataset": dataset_digest(root)}


def dataset_digest(root: Path) -> str:
    """Two reports compare only if they were scored on the same cases and labels."""
    digest = hashlib.sha256()
    for path in sorted([*root.glob("cases/*.case"), *root.glob("ground_truth/*.json")]):
        digest.update(f"{path.name}\0".encode() + path.read_bytes() + b"\0")
    return digest.hexdigest()


def summarize(cases: list[dict[str, Any]]) -> dict[str, Any]:
    rows = [
        row | {"language": case["language"], "situation": case["situation"]}
        for case in cases
        for row in case["rows"]
    ]
    undetermined = Counter(
        (item["task"], item["outcome"]) for case in cases for item in case["undetermined"]
    )
    evaluated = [case for case in cases if not case["not_evaluated"]]
    report: dict[str, Any] = {
        "schema_version": 1,
        "aibom_version": __version__,
        "cases": len(cases),
        "undetermined": {
            task: {name: undetermined[task, name] for name in ("reported", "missed", "extra")}
            for task in (*TASKS, "files")
        },
        "not_evaluated": {
            "cases": len(cases) - len(evaluated),
            "rows": sum(case["not_evaluated"] for case in cases),
        },
        "tasks": {},
        "results": cases,
    }
    # Cases without any path have no row; they are listed, so that N/A is not read as missing.
    known = {name: {case[name] for case in evaluated} for name in ("language", "situation")}
    for task in TASKS:
        mine = [row for row in rows if row["task"] == task]
        report["tasks"][task] = {"overall": metrics(mine)} | {
            group: {
                value: metrics([row for row in mine if row[group] == value])
                for value in sorted(known.get(group, set()) | {row[group] for row in mine})
            }
            for group in GROUPS
        }
    return report


# -- reports ---------------------------------------------------------------------------


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Path and change accuracy",
        "",
        f"{report['cases']} labeled synthetic cases, aibom {report['aibom_version']}, "
        f"dataset `{report['dataset'][:12]}`. Small cases written by the tool's author: "
        "not an estimate for real repositories.",
    ]
    for task, title in (("paths", "Paths in each revision"), ("changes", "Added and removed")):
        result = report["tasks"][task]
        lines += [
            "",
            f"## {title}",
            "",
            "| Category | Precision | Recall | TP | FP | FN |",
            "|---|---:|---:|---:|---:|---:|",
            _line("**All**", result["overall"]),
            *(
                _line(f"{group}: {name}", values)
                for group in GROUPS
                for name, values in result[group].items()
            ),
        ]
    lines += [
        "",
        "## Not decided",
        "",
        "Not part of the numbers above. *Missed*: the result cannot be known from the code "
        "and the tool did not say so. *Extra*: it did not decide something that can be.",
        "",
        "| | Reported | Missed | Extra |",
        "|---|---:|---:|---:|",
        *(
            f"| {task} | {counts['reported']} | {counts['missed']} | {counts['extra']} |"
            for task, counts in report["undetermined"].items()
        ),
        "",
        f"Not evaluated (language without path analysis): {report['not_evaluated']['cases']} "
        f"case(s), {report['not_evaluated']['rows']} labeled row(s).",
        "",
        "## Differences",
        "",
    ]
    wrong = [
        f"- `{case['id']}` {row['outcome'].upper()} {row['task']} ({row['where']}): "
        + " > ".join(str(row[name]) for name in Row._fields)
        for case in report["results"]
        for row in case["rows"]
        if row["outcome"] != "tp"
    ] + [
        f"- `{case['id']}` undetermined, {item['outcome']} {item['task']}"
        + (f" ({item['where']})" if item["where"] else "")
        + f": {item['item']}"
        for case in report["results"]
        for item in case["undetermined"]
        if item["outcome"] != "reported"
    ]
    return "\n".join([*lines, *(wrong or ["None."]), ""])


def _line(name: str, values: dict[str, Any]) -> str:
    shown = ["N/A" if values[k] is None else f"{values[k]:.3f}" for k in ("precision", "recall")]
    counts = [str(values[f"{k}s"]) for k in ("true_positive", "false_positive", "false_negative")]
    return f"| {' | '.join([name, *shown, *counts])} |"


def write_report(report: dict[str, Any], out: Path, *, freeze: bool = False) -> None:
    """Write ``out``.json and .md.  A frozen report is never written again."""
    target = out.parent / f"{out.name}.json"
    if target.exists() and (
        freeze or json.loads(target.read_text(encoding="utf-8")).get("frozen")
    ):
        raise FileExistsError(f"{target} holds a first run and is not overwritten")
    target.parent.mkdir(parents=True, exist_ok=True)
    document = ({"frozen": True} if freeze else {}) | report
    for path, text in (
        (target, json.dumps(document, indent=2, ensure_ascii=False) + "\n"),
        (out.parent / f"{out.name}.md", render_markdown(report)),
    ):
        path.write_text(text, encoding="utf-8", newline="\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=REPORTS / "paths-latest")
    parser.add_argument(
        "--freeze",
        action="store_true",
        help="Keep this report as a first run: later runs refuse to overwrite it.",
    )
    args = parser.parse_args(argv)
    report = evaluate()
    try:
        write_report(report, args.out, freeze=args.freeze)
    except FileExistsError as exc:
        print(f"error: {exc}")
        return 2
    for task in TASKS:
        print(_line(task, report["tasks"][task]["overall"]))
    print(f"undetermined: {json.dumps(report['undetermined'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
