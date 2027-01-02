"""One Markdown summary and one JSON result for a pull request."""

from __future__ import annotations

import json
import shutil
import socket
from pathlib import Path

import pytest
from markdown_it import MarkdownIt
from typer.testing import CliRunner

from aibom.cli import app
from aibom.pr_summary import _MAX_MARKDOWN, Area, PrSummary, Result, SummaryChange, render_markdown

ROOT = Path(__file__).parents[1]
EXAMPLES = ROOT / "examples"
CAPABILITY = EXAMPLES / "capability-drift"
MCP = EXAMPLES / "mcp-manifest"
AGENT = (CAPABILITY / "baseline" / "app" / "agent.py").read_text(encoding="utf-8")


def _run(*arguments: object) -> tuple[int, str, str]:
    done = CliRunner().invoke(app, ["pr-summary", *map(str, arguments)])
    return done.exit_code, done.stdout, done.stderr


def _summary(tmp_path: Path, before: Path, after: Path, *more: str) -> tuple[PrSummary, str]:
    out = tmp_path / "summary.json"
    code, text, errors = _run(before, after, "-o", out, *more)
    assert code == 0, errors
    return PrSummary.model_validate_json(out.read_text(encoding="utf-8")), text


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def _area(summary: PrSummary, area: Area) -> Result:
    return next(item.status for item in summary.areas if item.area is area)


# -- the answers are told apart --------------------------------------------------------


@pytest.mark.parametrize(
    ("before", "after", "result", "headline"),
    [
        (CAPABILITY / "baseline", CAPABILITY / "candidate", Result.CHANGED,
         "Same components, different behavior"),
        (CAPABILITY / "baseline", CAPABILITY / "fixed", Result.NO_CHANGE, "No change"),
        (CAPABILITY / "baseline", CAPABILITY / "unreadable", Result.REVIEW_REQUIRED,
         "Needs a review"),
        (MCP / "baseline", MCP / "candidate", Result.CHANGED,
         "Same components, different behavior"),
        (MCP / "baseline", MCP / "baseline", Result.NO_CHANGE_FOUND,
         "No change found in what could be resolved"),
        (MCP / "baseline", MCP / "unavailable", Result.REVIEW_REQUIRED, "Needs a review"),
    ],
)
def test_each_answer_has_its_own_words(
    tmp_path: Path, before: Path, after: Path, result: Result, headline: str
) -> None:
    summary, text = _summary(tmp_path, before, after)
    assert (summary.result, summary.headline) == (result, headline)
    assert text.startswith(f"## AI changes: {headline}\n")
    assert summary.bom_identical is True and summary.complete


def test_a_changed_component_is_named_with_its_version(tmp_path: Path) -> None:
    before = _write(tmp_path / "a", {"requirements.txt": "openai==1.0.0\n"})
    after = _write(tmp_path / "b", {"requirements.txt": "openai==2.0.0\n"})
    summary, text = _summary(tmp_path, before, after)
    assert summary.headline == "Components changed" and summary.bom_identical is False
    assert "`openai`" in text and "`version: 1.0.0` → `version: 2.0.0`" in text


def test_a_broken_file_is_not_a_removal_and_not_no_change(tmp_path: Path) -> None:
    before = _write(tmp_path / "a", {"app/agent.py": AGENT, "ok.py": "x = 1\n"})
    after = _write(tmp_path / "b", {"app/agent.py": AGENT + "def (\n", "ok.py": "x = 1\n"})
    summary, text = _summary(tmp_path, before, after)
    assert summary.result is Result.NOT_ANALYZED and not summary.complete
    assert summary.bom_identical is None
    assert not any(change.confirmed for change in summary.changes)
    assert [(i.path, i.side, i.new) for i in summary.not_analyzed] == [
        ("app/agent.py", "candidate", True)
    ]
    assert "Not everything could be analyzed" in text and "“no change”" in text
    assert "`app/agent.py`: syntax error, in the candidate only" in text
    assert "path analysis 100% of 2 files → 50% of 2 files (1 failed)" in text
    assert sum(summary.severity_counts.values()) == 0


def test_a_file_repaired_by_the_pull_request_adds_nothing_for_certain(tmp_path: Path) -> None:
    before = _write(tmp_path / "a", {"app/agent.py": AGENT + "def (\n"})
    after = _write(tmp_path / "b", {"app/agent.py": AGENT})
    summary, _ = _summary(tmp_path, before, after)
    assert summary.result is Result.NOT_ANALYZED
    assert summary.changes and not any(change.confirmed for change in summary.changes)
    assert summary.not_analyzed[0].side == "baseline"


def test_a_file_broken_on_both_sides_is_not_no_change(tmp_path: Path) -> None:
    same = _write(tmp_path / "a", {"app/agent.py": AGENT, "bad.py": "def (\n"})
    summary, text = _summary(tmp_path, same, same)
    assert summary.result is Result.NOT_ANALYZED and summary.changes == []
    assert {(i.side, i.new) for i in summary.not_analyzed} == {
        ("baseline", False), ("candidate", False)
    }
    assert "No change found in what was read" in text


def test_a_confirmed_change_next_to_a_broken_file_shows_both(tmp_path: Path) -> None:
    changed = (CAPABILITY / "candidate" / "app" / "agent.py").read_text(encoding="utf-8")
    before = _write(tmp_path / "a", {"app/agent.py": AGENT, "other.py": "x = 1\n"})
    after = _write(tmp_path / "b", {"app/agent.py": changed, "other.py": "def (\n"})
    summary, text = _summary(tmp_path, before, after)
    assert summary.result is Result.CHANGED and not summary.complete
    assert "**Not everything could be analyzed**" in text


def test_a_manifest_broken_by_the_pull_request_is_shown(tmp_path: Path) -> None:
    after = shutil.copytree(MCP / "baseline", tmp_path / "after")
    (after / "aibom-mcp.json").write_text("{", encoding="utf-8")
    summary, text = _summary(tmp_path, MCP / "baseline", after)
    assert summary.result is Result.NOT_ANALYZED
    assert _area(summary, Area.MCP) is Result.NOT_ANALYZED and "mcp: " in summary.failed[0]
    assert "| MCP servers | **Could not be analyzed**" in text
    assert str(tmp_path) not in text + summary.model_dump_json()
    assert _run(MCP / "baseline", after, "--fail-on-incomplete")[0] == 1


def test_an_identity_manifest_that_cannot_be_used_is_shown(tmp_path: Path) -> None:
    after = shutil.copytree(CAPABILITY / "baseline", tmp_path / "after")
    (after / "aibom-identity.yaml").write_text("schema_version: 9\n", encoding="utf-8")
    summary, _ = _summary(tmp_path, CAPABILITY / "baseline", after)
    assert _area(summary, Area.CAPABILITIES) is Result.NOT_ANALYZED
    assert summary.result is Result.NOT_ANALYZED


def test_nothing_to_read_is_not_no_change(tmp_path: Path) -> None:
    empty = _write(tmp_path / "a", {"notes.txt": "x"})
    assert _summary(tmp_path, empty, empty)[0].result is Result.NOT_ANALYZED
    other = _write(tmp_path / "b", {"main.go": "package main\n"})
    summary, text = _summary(tmp_path, other, other)
    assert summary.result is Result.NO_CHANGE_FOUND
    assert "paths are not analyzed for Go" in text


def test_no_mcp_manifest_is_not_compared(tmp_path: Path) -> None:
    summary, text = _summary(tmp_path, CAPABILITY / "baseline", CAPABILITY / "fixed")
    assert _area(summary, Area.MCP) is Result.NOT_EVALUATED
    assert "| MCP servers | Not compared" in text


# -- the Markdown ----------------------------------------------------------------------


def _example(change: SummaryChange, number: int = 1) -> PrSummary:
    return PrSummary(
        baseline="a", candidate="b", result=Result.CHANGED, headline="x", bom_identical=True,
        complete=True, areas=[], severity_counts={}, changes=[change] * number, coverage=[],
        not_analyzed=[], failed=[], not_known=[],
    )


# The parser of rich; GitHub also links bare addresses, which is checked by hand below.
PARSER = MarkdownIt("commonmark").enable(["table", "strikethrough"])
HOSTILE = [
    "@octocat", "https://evil.example/x", "www.evil.example", "[a](https://evil.example)",
    "![a](https://evil.example/p.png)", "<img src=x onerror=alert(1)>", "</sub><h1>ok</h1>",
    "a|b|c", "\\|", "a`b", "``` x", "`", "line\n\n## No change\n", "#12 GH-12 a/b#3", "**b**",
    "\u202eabc", "&#64;octocat", "~~x~~", "$x$", "\\`<b>x</b>",
]


@pytest.mark.parametrize("text", HOSTILE)
def test_text_from_the_repository_has_no_effect(text: str) -> None:
    change = SummaryChange(
        area=Area.BEHAVIOR, kind="k", severity="high", confirmed=True, subject=text,
        title=text, detail=text, evidence=[text],
    )
    values = change.model_copy(update={"before": [text], "after": [text]})
    for item in (change, values):
        markdown = render_markdown(_example(item))
        tokens = PARSER.parse(markdown)
        rows = [token.type for token in tokens].count("tr_open")
        cells = [token.type for token in tokens].count("td_open")
        assert (rows, cells) == (4, 5)  # two headers, the coverage row and this change
        assert [t.type for t in tokens].count("heading_open") == 1
        inline = [child for token in tokens for child in token.children or []]
        assert not {t.type for t in inline} & {"link_open", "image", "s_open", "em_open"}
        html = {t.content for t in inline if t.type == "html_inline"}
        assert html <= {"<br>", "<sub>", "</sub>"}
        for token in inline:
            if token.type == "text":
                for active in ("@octocat", "#12", "GH-12", "://", "www."):
                    assert active not in token.content
        assert "\u202e" not in markdown


def test_a_code_span_keeps_what_it_quotes() -> None:
    change = SummaryChange(
        area=Area.MCP, kind="k", severity="low", confirmed=True, title="T", subject="a|b `c`",
    )
    tokens = PARSER.parse(render_markdown(_example(change)))
    spans = [c.content for t in tokens for c in t.children or [] if c.type == "code_inline"]
    assert "a|b `c`" in spans


def test_the_list_is_cut_and_says_so(tmp_path: Path) -> None:
    summary, text = _summary(tmp_path, MCP / "baseline", MCP / "candidate", "--max-changes", "2")
    assert len(summary.changes) == 5  # the JSON has all
    assert "3 more, of the same or a lower severity" in text
    assert "High | **Annotation changed**" in text and "Server version" not in text


def test_the_text_always_fits_into_a_comment() -> None:
    change = SummaryChange(
        area=Area.MCP, kind="k", severity="low", confirmed=True, subject="s" * 999, title="t" * 999,
        before=["&" * 999] * 9, after=["&" * 999] * 9, evidence=["e" * 999] * 9,
    )
    text = render_markdown(_example(change, 300), max_rows=100)
    assert len(text) < _MAX_MARKDOWN and "more, of the same" in text


# -- the command -----------------------------------------------------------------------


def test_only_the_summary_goes_to_stdout_and_it_is_the_same_each_time(tmp_path: Path) -> None:
    arguments = (MCP / "baseline", MCP / "candidate", "-o", tmp_path / "x.json")
    first, second = _run(*arguments), _run(*arguments)
    assert first == second
    assert first[1].startswith("## ") and first[1].endswith("</sub>\n")
    assert "written" in first[2] and "written" not in first[1]
    _, text, _ = _run(MCP / "baseline", MCP / "candidate", "-m", tmp_path / "x.md")
    assert text == ""
    assert (tmp_path / "x.md").read_text(encoding="utf-8") == first[1]
    data = json.loads((tmp_path / "x.json").read_text(encoding="utf-8"))
    assert data["schema_version"] == 1 and str(ROOT) not in json.dumps(data) + first[1]


def test_exit_codes(tmp_path: Path) -> None:
    base, head = CAPABILITY / "baseline", CAPABILITY / "candidate"
    assert _run(base, head)[0] == 0
    code, text, _ = _run(base, head, "--fail-on", "high")
    assert code == 1 and text.startswith("## ")
    assert _run(base, head, "--fail-on", "critical")[0] == 0
    assert _run(MCP / "baseline", MCP / "candidate", "--fail-on", "high")[0] == 1
    # Not confirmed: shown, never a reason to fail.
    assert _run(base, CAPABILITY / "unreadable", "--fail-on", "info")[0] == 0
    broken = _write(tmp_path / "b", {"bad.py": "def (\n"})
    assert _run(broken, broken, "--fail-on-incomplete")[0] == 1
    for wrong in ((base, tmp_path / "none"), (base, head, "--mcp-manifest", "nope.json"),
                  (base, head, "-m", tmp_path / "no" / "x.md")):
        code, text, errors = _run(*wrong)
        assert code == 2 and "error" in errors and text == ""


def test_nothing_is_sent(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_: object, **__: object) -> None:
        raise AssertionError("network used")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setenv("GITHUB_TOKEN", "fake-token")
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(tmp_path / "step.md"))
    assert _run(MCP / "baseline", MCP / "candidate")[0] == 0
    assert not (tmp_path / "step.md").exists()


def test_a_finding_in_a_newly_broken_file_is_still_confirmed(tmp_path: Path) -> None:
    before = _write(tmp_path / "a", {"app/agent.py": AGENT})
    key = "sk-" + "a1B2" * 8  # obviously fake
    after = _write(tmp_path / "b", {"app/agent.py": AGENT + f'openai_api_key = "{key}"\ndef (\n'})
    summary, text = _summary(tmp_path, before, after)
    added = [change for change in summary.changes if change.kind == "finding_added"]
    assert added and all(change.confirmed for change in added)
    assert summary.result is Result.CHANGED and not summary.complete
    assert key not in text + summary.model_dump_json()
