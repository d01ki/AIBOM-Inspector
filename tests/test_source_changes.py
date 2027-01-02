"""The source lines behind a drift result: cited files only, redacted, limits stated."""

from __future__ import annotations

from pathlib import Path

from fastapi.testclient import TestClient

from aibom.server.app import create_app
from aibom.source_changes import MAX_FILE_BYTES, MAX_LINES, snapshot, source_changes


def _sides(tmp_path: Path, before: dict[str, str], after: dict[str, str]):  # type: ignore[no-untyped-def]
    taken = []
    for side, files in (("before", before), ("after", after)):
        for name, text in files.items():
            path = tmp_path / side / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, encoding="utf-8", newline="\n")
        taken.append(snapshot(tmp_path / side, files))
    return taken


def test_the_demo_shows_the_one_changed_file_and_its_lines() -> None:
    body = TestClient(create_app()).post("/api/diff/demo").json()
    changes = body["source_changes"]
    assert [item["file"] for item in changes["files"]] == ["prompts/builder.py"]
    lines = changes["files"][0]["lines"]
    added = [line for line in lines if line["kind"] == "added"]
    assert any(line["after"] == 8 and "problem" in line["text"] for line in added)
    assert any(line["kind"] == "removed" for line in lines)
    # Cited by the path, but the same in both revisions: named, not shown as a change.
    assert "tools/executor.py" in changes["unchanged"]
    assert changes["not_available"] == []
    # The text is the fixture's own, at the line the path cites.
    fixture = Path(__file__).parent / "fixtures" / "xfile-py-candidate" / "prompts" / "builder.py"
    assert fixture.read_text(encoding="utf-8").splitlines()[7] in [x["text"] for x in added]


def test_only_cited_files_are_shown(tmp_path: Path) -> None:
    before, after = _sides(tmp_path, {"a.py": "x = 1\n", "b.py": "y = 1\n"},
                           {"a.py": "x = 2\n", "b.py": "y = 2\n"})
    result = source_changes(before, after, ["a.py"])
    assert [item["file"] for item in result["files"]] == ["a.py"]
    assert result["other_changed_files"] == 1


def test_credentials_are_redacted_and_line_numbers_stay(tmp_path: Path) -> None:
    fake = "FAKE-not-a-real-value-0123456789"
    key = f"-----BEGIN PRIVATE KEY-----\n{fake}\n-----END PRIVATE KEY-----\n"
    before, after = _sides(tmp_path, {"a.py": "x = 1\n"},
                           {"a.py": f'api_key = "{fake}"\n{key}x = 2\n'})
    result = source_changes(before, after, ["a.py"])
    assert fake not in str(result)
    last = result["files"][0]["lines"][-1]
    assert (last["after"], last["text"]) == (5, "x = 2")


def test_a_limit_is_stated_not_hidden(tmp_path: Path) -> None:
    before, after = _sides(
        tmp_path, {"long.py": "", "big.py": "x = 1\n"},
        {"long.py": "x = 1\n" * (MAX_LINES * 2), "big.py": "#" * (MAX_FILE_BYTES + 1)})
    result = source_changes(before, after, ["long.py", "big.py", "gone.py"])
    assert result["files"][0]["truncated"] is True
    assert len(result["files"][0]["lines"]) == MAX_LINES
    assert result["not_available"] == ["big.py", "gone.py"]


def test_added_and_removed_files_are_told_apart(tmp_path: Path) -> None:
    before, after = _sides(tmp_path, {"old.py": "x = 1\n"}, {"new.py": "x = 1\n"})
    result = source_changes(before, after, ["old.py", "new.py"])
    assert [item["status"] for item in result["files"]] == ["removed", "added"]


def test_no_prompt_text_is_shown_but_the_value_that_enters_it_is(tmp_path: Path) -> None:
    """Short lines of a multi-line prompt do not look like prose one by one."""
    python = (
        'P = f"""You are a bot.\nCode word blue.\n{problem} first\n"""\nx = P\n'
        "def f():\n    '''Say hi.'''\n    return 1  # it's \"\"\" here\ny = 2\n"
    )
    script = (
        "const p = `Code word blue.\n  ${body.text} first`;\n/* Code word\n blue. */\nrun(p);\n"
    )
    before, after = _sides(tmp_path, {"a.py": "", "b.ts": "", "p.txt": ""},
                           {"a.py": python, "b.ts": script, "p.txt": "Code word blue.\n"})
    result = source_changes(before, after, ["a.py", "b.ts", "p.txt"])
    assert "blue" not in str(result) and "bot" not in str(result)
    shown = {item["file"]: [line["text"] for line in item["lines"]] for item in result["files"]}
    assert shown["a.py"][2] == "<text omitted>{problem}"
    assert shown["a.py"][4] == "x = P"
    assert shown["a.py"][8] == "y = 2"
    assert shown["b.ts"][1] == "<text omitted>${body.text}`;"
    assert shown["b.ts"][4] == "run(p);"
    # A prompt file has nothing but text, so it is named and not shown.
    assert result["not_available"] == ["p.txt"]
