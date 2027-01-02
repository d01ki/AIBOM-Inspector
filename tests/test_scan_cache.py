"""A scan with a cache finds what a scan without one finds, whatever changed."""

from __future__ import annotations

import json
import shutil
import sqlite3
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

import aibom.cache as cache_module
from aibom.cache import CacheLocationError, ScanCache
from aibom.cli import app
from aibom.collectors.repo import RepoCollector
from aibom.detectors.registry import default_registry
from aibom.service import ScanResult, run_scan

ROOT = Path(__file__).parents[1]
FIXTURES = sorted(
    path for base in ("tests/fixtures", "examples") for path in (ROOT / base).iterdir()
    if path.is_dir()
)


def _meaning(result: ScanResult) -> dict[str, Any]:
    document: dict[str, Any] = {
        "inventory": result.inventory.model_dump(mode="json"),
        "findings": [finding.model_dump(mode="json") for finding in result.findings],
        "score": result.score.model_dump(mode="json"),
    }
    for name in ("run_id", "created_at"):  # differ between any two scans
        document["inventory"]["metadata"].pop(name)
    for name in ("duration_ms", "cache"):
        document["inventory"]["stats"].pop(name)
    return document


class Project:
    """A directory with one cache, scanned with and without it."""

    def __init__(self, root: Path, store: Path) -> None:
        self.root, self.store = root, store
        root.mkdir(exist_ok=True)

    def write(self, files: dict[str, str]) -> None:
        for name, text in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text, "utf-8")

    def scan(self, **options: Any) -> tuple[dict[str, Any], int]:
        """The result, checked against a full scan, and how many files were analyzed."""
        cache = ScanCache(self.store, targets=[self.root])
        result = run_scan(self.root, cache=cache, **options)
        cache.close()
        assert cache.error is None
        found = _meaning(result)
        assert found == _meaning(run_scan(self.root, **options))
        use = result.inventory.stats.cache
        assert use is not None
        assert use.files_reused + use.files_analyzed == result.inventory.stats.files_scanned
        return found, use.files_analyzed


@pytest.fixture
def project(tmp_path: Path) -> Project:
    return Project(tmp_path / "project", tmp_path / "store")


APP = {
    "app/main.py": (
        "from fastapi import FastAPI\n"
        "from openai import OpenAI\n"
        "from app.prompts import build\n"
        "api = FastAPI()\n"
        "client = OpenAI()\n"
        "@api.post('/ask')\n"
        "def ask(question: str):\n"
        "    return client.responses.create(\n"
        "        model='gpt-4o', instructions=build(question), input='hi')\n"
    ),
    "app/prompts.py": "def build(text):\n    return 'You are a helper.'\n",
    "app/other.py": "LIMIT = 3\n",
    "notes.txt": "nothing here\n",
}


def _steerable(found: dict[str, Any]) -> bool:
    return any(
        entity.get("user_controlled") is True
        for entity in found["inventory"]["entities"]
        if entity["type"] == "prompt"
    )


@pytest.mark.parametrize("fixture", FIXTURES, ids=lambda path: path.name)
def test_every_fixture_gives_the_same_result(fixture: Path, tmp_path: Path) -> None:
    shutil.copytree(fixture, tmp_path / "project")
    project = Project(tmp_path / "project", tmp_path / "store")
    first, analyzed = project.scan()
    again, reanalyzed = project.scan()
    assert first == again
    assert reanalyzed == 0 < analyzed


def test_only_what_the_change_can_reach_is_analyzed(project: Project) -> None:
    project.write(APP)
    assert project.scan()[1] == 4
    project.write({"app/other.py": "LIMIT = 4\n"})
    assert project.scan()[1] == 1
    project.write({"notes.txt": "something else\n"})
    assert project.scan()[1] == 1


def test_a_change_in_an_imported_file_changes_the_importer(project: Project) -> None:
    project.write(APP)
    before, _ = project.scan()
    project.write({"app/prompts.py": "def build(text):\n    return 'Help with ' + text\n"})
    after, analyzed = project.scan()
    assert not _steerable(before)
    assert _steerable(after)
    assert analyzed == 2


def test_a_change_in_a_caller_changes_the_called_file(project: Project) -> None:
    files = {
        "llm.py": (
            "from openai import OpenAI\nclient = OpenAI()\n"
            "def run(rules):\n"
            "    return client.responses.create(\n"
            "        model='gpt-4o', instructions=rules, input='hi')\n"
        ),
        "web.py": "from llm import run\nrun('fixed text')\n",
    }
    project.write(files)
    before, _ = project.scan()
    project.write({
        "web.py": (
            "from fastapi import FastAPI\nfrom llm import run\napi = FastAPI()\n"
            "@api.post('/x')\ndef x(text: str):\n    return run(text)\n"
        )
    })
    after, _ = project.scan()
    assert not _steerable(before)
    assert _steerable(after)


def test_a_new_file_that_makes_a_name_ambiguous(project: Project) -> None:
    """Neither of the two connected files changed, and neither imports the new one."""
    project.write({
        "one/app/main.py": APP["app/main.py"],
        "one/app/prompts.py": "import app.main\ndef build(text):\n    return 'Help ' + text\n",
    })
    before, _ = project.scan()
    project.write({"two/app/prompts.py": "def build(text):\n    return 'fixed'\n"})
    after, _ = project.scan()
    assert _steerable(before)
    assert before["inventory"]["entities"] != after["inventory"]["entities"]
    (project.root / "two/app/prompts.py").unlink()
    assert project.scan()[0]["inventory"]["entities"] == before["inventory"]["entities"]


def test_a_partial_analysis_still_knows_that_a_name_is_ambiguous(project: Project) -> None:
    """One of two candidates is parsed again; that must not make the import look unique."""
    project.write({
        "one/app/main.py": APP["app/main.py"],
        "one/app/prompts.py": "def build(text):\n    return 'Help ' + text\n",
        "two/app/prompts.py": "def build(text):\n    return 'fixed'\n",
    })
    project.scan()
    project.write({
        "one/app/main.py": APP["app/main.py"] + "VALUE = 1\n",
        "one/app/prompts.py": "def build(text):\n    return 'Help with ' + text\n",
    })
    assert project.scan()[1] == 2


def test_typescript_imports_and_path_aliases(project: Project) -> None:
    shutil.copytree(ROOT / "tests/fixtures/xfile-ts-candidate", project.root, dirs_exist_ok=True)
    before, _ = project.scan()
    assert project.scan()[1] == 0
    project.write({"tsconfig.json": '{"compilerOptions": {"paths": {"@/*": ["./none/*"]}}}'})
    after, analyzed = project.scan()
    assert analyzed > 1
    assert before["inventory"]["entities"] != after["inventory"]["entities"]


def test_a_model_catalog_counts_once_another_file_imports_an_sdk(project: Project) -> None:
    project.write({"models.ts": "export const MODELS = [{ id: 'openai/gpt-4o', name: 'x' }];\n"})
    before, _ = project.scan()
    project.write({"chat.ts": "import { generateText } from 'ai';\n"})
    after, _ = project.scan()
    assert len(after["inventory"]["entities"]) > len(before["inventory"]["entities"])


def test_manifests_and_lockfiles_are_always_read(project: Project) -> None:
    project.write({**APP, "requirements.txt": "openai==1.0.0\n"})
    before, _ = project.scan()
    project.write({"requirements.txt": "openai==1.1.0\n"})
    after, _ = project.scan()

    def versions(found: dict[str, Any]) -> set[str]:
        return {e["version"] for e in found["inventory"]["entities"] if e["type"] == "package"}

    assert (versions(before), versions(after)) == ({"1.0.0"}, {"1.1.0"})


def test_settings_change_the_result(project: Project) -> None:
    project.write(APP)
    everything, _ = project.scan()
    less, analyzed = project.scan(disabled_detectors={"legacy.regex", "python.prompt-flow.ast"})
    assert analyzed == 4
    assert less["inventory"]["entities"] != everything["inventory"]["entities"]
    # These are applied after the analysis, so what is known stays valid.
    assert project.scan(min_confidence=1.0)[1] == 0
    assert project.scan(ignore_rules=["TDR-001"])[1] == 0
    assert project.scan()[0] == everything


def test_other_rules_make_every_entry_unknown(
    project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    project.write(APP)
    project.scan()
    monkeypatch.setattr(cache_module, "tool_digest", lambda: "a later version")
    assert project.scan()[1] == 4


def test_the_digest_of_the_tool_covers_all_of_its_code(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copy = tmp_path / "aibom"
    shutil.copytree(ROOT / "src/aibom", copy, ignore=shutil.ignore_patterns("__pycache__"))
    monkeypatch.setattr(cache_module, "__file__", str(copy / "cache.py"))

    def digest() -> str:
        cache_module.tool_digest.cache_clear()
        return cache_module.tool_digest()

    try:
        before = digest()
        assert digest() == before
        for name in ("detectors/reaching.py", "redaction.py", "collectors/repo.py"):
            with (copy / name).open("a") as file:
                file.write("# changed\n")
            assert digest() != before, name
            before = digest()
    finally:
        cache_module.tool_digest.cache_clear()


def test_files_that_do_not_parse_stay_reported(project: Project) -> None:
    project.write({**APP, "broken.py": "def f(:\n", "app/other.py": "x = (\n"})
    for _ in range(2):
        found, _ = project.scan()
        stats = found["inventory"]["stats"]
        assert sorted(stats["unparsed_files"]) == ["app/other.py", "broken.py"]
        assert len(stats["parse_errors"]) == 2


def test_a_moved_file_is_another_file(project: Project) -> None:
    project.write(APP)
    project.scan()
    (project.root / "app/main.py").rename(project.root / "app/server.py")
    found, _ = project.scan()
    files = {
        evidence["file"]
        for entity in found["inventory"]["entities"]
        for evidence in entity["source_evidence"]
    }
    assert "app/main.py" not in files


@pytest.mark.parametrize("value", ["", "not json", "[]", "null", "{}", '{"entities": [1]}',
                                   '{"parsed": true, "names": 3}'])
def test_a_damaged_entry_is_analyzed_again(project: Project, value: str) -> None:
    project.write(APP)
    project.scan()
    with sqlite3.connect(project.store / cache_module.FILE_NAME) as db:
        db.execute("UPDATE entries SET value = ?", ("0" * 64 + value,))
    db.close()
    assert project.scan()[1] == 4


def test_a_damaged_file_does_not_stop_the_scan(project: Project, tmp_path: Path) -> None:
    project.write(APP)
    project.store.mkdir()
    (project.store / cache_module.FILE_NAME).write_bytes(b"not a database" * 100)
    full = tmp_path / "full.json"
    result = CliRunner().invoke(
        app, ["scan", str(project.root), "--cache-dir", str(project.store), "-o", str(full)]
    )
    assert result.exit_code == 0, result.output
    assert "cache could not be used" in result.output
    entities = json.loads(full.read_text("utf-8"))["entities"]
    expected = run_scan(project.root).inventory.model_dump(mode="json")["entities"]
    assert entities == expected


def test_the_cache_has_no_source_secret_or_local_path(project: Project) -> None:
    secret = "sk-proj-" + "a1B2" * 10
    project.write({
        "app/main.py": APP["app/main.py"].replace("build(question)", "'PROMPT-BODY stay quiet'"),
        "keys.py": f"api_key = '{secret}'\nprint('ORDINARY-SOURCE')\n",
        "prompts/system.txt": "PROMPT-FILE-BODY\n",
        "remote.js": "import x from 'https://user:hunter2hunter2@host.example/x.js';\n",
    })
    project.scan()
    stored = (project.store / cache_module.FILE_NAME).read_bytes()
    assert b"app/main.py" in stored  # the check looks at what is stored
    for text in (secret, "PROMPT-BODY", "PROMPT-FILE-BODY", "ORDINARY-SOURCE", "hunter2",
                 str(project.root)):
        assert text.encode() not in stored, text


def test_a_repository_cannot_bring_its_own_cache(project: Project) -> None:
    project.write(APP)
    for folder in (project.root, project.root / "a" / "b"):
        with pytest.raises(CacheLocationError):
            ScanCache(folder, targets=[project.root])
        result = CliRunner().invoke(
            app, ["scan", str(project.root), "--cache-dir", str(folder)]
        )
        assert result.exit_code == 2
        assert "outside the scanned directory" in result.output
    assert not (project.root / "a").exists()


def test_entries_that_are_not_used_are_dropped(
    project: Project, monkeypatch: pytest.MonkeyPatch
) -> None:
    project.write(APP)
    project.scan()

    def count() -> int:
        db = sqlite3.connect(project.store / cache_module.FILE_NAME)
        try:
            return int(db.execute("SELECT count(*) FROM entries").fetchone()[0])
        finally:
            db.close()

    before = count()
    project.write({"app/other.py": "LIMIT = 9\n"})
    project.scan()
    assert count() > before
    with sqlite3.connect(project.store / cache_module.FILE_NAME) as db:
        db.execute("UPDATE entries SET used = used - ?", (cache_module.KEEP_DAYS + 1,))
    db.close()
    assert project.scan()[1] == 0  # an old entry is still good, and is now in use
    assert count() == before


def test_diff_reuses_the_other_revision(tmp_path: Path) -> None:
    for name in ("before", "after"):
        Project(tmp_path / name, tmp_path / "store").write(APP)
    (tmp_path / "after/app/prompts.py").write_text("def build(text):\n    return text\n", "utf-8")
    reports = []
    for options in ([], ["--cache-dir", str(tmp_path / "store")]):
        out = tmp_path / f"{len(options)}.json"
        result = CliRunner().invoke(
            app, ["diff", str(tmp_path / "before"), str(tmp_path / "after"), "-o", str(out),
                  *options]
        )
        assert result.exit_code == 0, result.output
        reports.append(json.loads(out.read_text("utf-8")))
    assert reports[0]["changes"]
    assert reports[0]["changes"] == reports[1]["changes"]
    cache = ScanCache(tmp_path / "store")
    use = run_scan(tmp_path / "before", cache=cache).inventory.stats.cache
    cache.close()
    assert use is not None
    assert use.files_analyzed == 0


def test_a_cache_needs_the_built_in_detectors(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="detector"):
        RepoCollector(
            tmp_path, detector_registry=default_registry(), cache=ScanCache(tmp_path / "store")
        )


def test_no_cache_unless_asked(project: Project) -> None:
    project.write(APP)
    assert run_scan(project.root).inventory.stats.cache is None
    assert not project.store.exists()


def test_the_measuring_script_compares_the_results(tmp_path: Path) -> None:
    from benchmark.performance.measure import build, digest, measure, to_markdown

    for name in ("a", "b"):
        build(tmp_path / name, 1)
    assert digest(tmp_path / "a") == digest(tmp_path / "b")
    report = measure(tmp_path / "a", 1, editable=True, cached=True)
    assert set(report["same_result"]) == set(report["runs"]) - {"without a cache"}
    assert all(report["same_result"].values())
    reused = {name: run["files"] - run["reused"] for name, run in report["runs"].items()}
    assert reused["nothing changed"] == 0
    assert reused["one file changed, imported by none"] == 1
    assert reused["one file changed, in a group of 4"] == 4
    assert "| nothing changed |" in to_markdown(report)
