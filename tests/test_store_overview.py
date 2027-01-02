"""Dashboard data: findings over time, assets, owners, and what was never looked at."""

from __future__ import annotations

import json
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from aibom.cli import app
from aibom.inventory import ScanSettings
from aibom.models.findings import Advisory, Finding
from aibom.service import run_scan
from aibom.store.dashboard import create_dashboard
from aibom.store.database import NotFound, StoreError, connect
from aibom.store.finding_history import FindingState, ScannedRun, track
from aibom.store.jobs import JobQueue
from aibom.store.overview import Overview
from aibom.store.results import OrgStore
from tests.store_fixtures import Site

START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def _finding(rule: str = "TDR-002", name: str = "gpt2", **more: Any) -> Finding:
    return Finding(
        rule_id=rule, title="t", severity="high", category="integrity", description="d",
        remediation="r", entity_id=f"model:{name}", entity_name=name, **more,
    )


def _run(day: int, *findings: Finding, **more: Any) -> ScannedRun:
    values: dict[str, Any] = {
        "run_id": f"run:{day}", "scanned_at": START + timedelta(days=day), "complete": True,
        "findings": list(findings), "vulnerabilities_complete": False,
        "settings": ScanSettings(),
        "assets": {f"model:{f.entity_name}": f"asset:{f.entity_name}" for f in findings},
    }
    return ScannedRun(**{**values, **more})


def _one(*runs: ScannedRun) -> tuple[str, str | None, int]:
    (item,) = track(runs)
    return item.state.value, item.reason, item.reappeared


# -- what became of a finding ------------------------------------------------------------


def test_open_resolved_and_back() -> None:
    found = _finding()
    assert _one(_run(1, found), _run(2, found)) == ("open", None, 0)
    assert _one(_run(1, found), _run(2)) == ("resolved", None, 0)
    assert _one(_run(1, found), _run(2), _run(3, found)) == ("open", None, 1)
    assert _one(_run(1, found), _run(2), _run(3, found), _run(4), _run(5, found)) == (
        "open", None, 2)
    (item,) = track([_run(1, found), _run(2), _run(3)])
    assert (item.resolved_by, item.last_run, item.first_seen) == (
        "run:2", "run:1", START + timedelta(days=1))


_VULNERABLE = _finding("CVE-1", "pkg", advisory=Advisory(ids=["CVE-1"], installed_version="1"))


@pytest.mark.parametrize(
    ("first", "later", "reason"),
    [
        (_run(1, _finding()), {"complete": False}, "files_not_analyzed"),
        (_run(1, _finding()), {"findings": None}, "findings_not_recorded"),
        (_run(1, _finding()), {"settings": ScanSettings(ignore_rules=["TDR-*"])}, "rule_ignored"),
        (_run(1, _finding()), {"settings": ScanSettings(min_confidence=0.9)},
         "less_was_searched"),
        (_run(1, _finding()), {"settings": ScanSettings(disabled_detectors=["x"])},
         "less_was_searched"),
        (_run(1, _finding()), {"settings": ScanSettings(lockfiles=False)}, "less_was_searched"),
        (_run(1, _VULNERABLE), {}, "vulnerabilities_not_looked_up"),
        (_run(1, _finding("TDR-005"), looked_up=frozenset({"asset:gpt2"})),
         {"present": frozenset({"asset:gpt2"})}, "model_not_looked_up"),
    ],
)
def test_a_run_that_would_not_show_it_resolves_nothing(
    first: ScannedRun, later: dict[str, Any], reason: str
) -> None:
    gone = _run(2, **later)
    assert _one(first, gone) == ("unconfirmed", reason, 0)
    found = first.findings[0]
    # Seen again after that: it was never gone.
    assert _one(first, gone, _run(3, found)) == ("open", None, 0)
    # A run that looks as closely as the first one confirms it.
    close = _run(3, vulnerabilities_complete=True, settings=first.settings)
    assert _one(first, gone, close)[0] == "resolved"


def test_what_does_not_hide_a_fix() -> None:
    for settings in (ScanSettings(ignore_rules=["TDR-001"]), ScanSettings()):
        assert _one(_run(1, _finding()), _run(2, settings=settings))[0] == "resolved"
    strict = ScanSettings(min_confidence=0.5, disabled_detectors=["x"], lockfiles=False)
    assert _one(_run(1, _finding(), settings=strict), _run(2, settings=strict))[0] == "resolved"
    # The model itself is gone, so there is nothing to look up.
    looked_up = _run(1, _finding("TDR-005"), looked_up=frozenset({"asset:gpt2"}))
    assert _one(looked_up, _run(2))[0] == "resolved"


def test_findings_are_told_apart(tmp_path: Path) -> None:
    """A moved line is the same finding, and a second place is a second one."""
    line = "m = AutoModel.from_pretrained('org/x', revision='{}', trust_remote_code=True)\n"
    head = "from transformers import AutoModel\n"

    def scan(text: str, day: int) -> ScannedRun:
        (tmp_path / "a.py").write_text(head + text, encoding="utf-8")
        found = [f for f in run_scan(tmp_path).findings if f.rule_id == "TDR-009"]
        return _run(day, *found)

    one = line.format("a" * 40)
    (item,) = track([scan(one, 1), scan("\n\n" + one, 2)])
    assert item.state is FindingState.OPEN and item.finding.source_evidence[0].line_start == 4
    states = [i.state.value for i in track([scan(one + "x = 1\n" + one, 1), scan(one, 2)])]
    assert states == ["open", "resolved"]


# -- with a database ---------------------------------------------------------------------


@contextmanager
def _open(site: Site, login: str = "alice", org: str = "acme") -> Any:
    with connect(site.address(login)) as db:
        yield OrgStore(db, org)


def _push(
    store: OrgStore, folder: Path, day: int, *, findings: bool = True, environment: str = "prod",
) -> dict[str, Any]:
    result = run_scan(folder)
    document = json.loads(result.inventory.model_dump_json())
    document["metadata"]["created_at"] = (START + timedelta(days=day)).isoformat()
    if findings:
        document["findings"] = [f.model_dump(mode="json") for f in result.findings]
    store.push("shop", json.dumps(document), environment=environment, create=True)
    return document


@pytest.fixture
def code(tmp_path: Path) -> Path:
    folder = tmp_path / "code"
    folder.mkdir()
    (folder / "a.py").write_text(
        "from transformers import AutoModel\nfrom openai import OpenAI\n"
        "m = AutoModel.from_pretrained('org/x')\nc = OpenAI()\n"
        "c.responses.create(model='gpt-4o')\n", encoding="utf-8",
    )
    return folder


def test_nobody_looked_is_not_zero(site: Site, code: Path) -> None:
    with _open(site) as store:
        overview = Overview(store)
        assert overview.environments() == []
        JobQueue(store).submit("shop", "dir:x", environment="staging", create=True)
        (waiting,) = overview.environments()
        assert (waiting.collection, waiting.open, waiting.components) == (
            "not_collected", None, None)
        assert waiting.last_job == "queued"
        assert overview.findings("shop", "staging").collection == "not_collected"
        _push(store, code, 1, findings=False)
        prod = overview.environments()[0]
        assert (prod.collection, prod.open) == ("findings_not_recorded", None)
        (code / "a.py").write_text("x = 1\n", encoding="utf-8")
        _push(store, code, 2)
        prod = overview.environments()[0]
        assert (prod.collection, prod.open, prod.components) == ("complete", {}, 0)


def test_from_the_list_to_the_line(site: Site, code: Path) -> None:
    with _open(site) as store:
        overview = Overview(store)
        _push(store, code, 1)
        good = (code / "a.py").read_text(encoding="utf-8")
        (code / "a.py").write_text("def (\n", encoding="utf-8")
        _push(store, code, 2)
        (item,) = [f for f in overview.findings("shop", "prod").findings
                   if f.finding.rule_id == "TDR-002" and f.finding.entity_name == "org/x"]
        assert (item.state, item.reason) == (FindingState.UNCONFIRMED, "files_not_analyzed")
        (row,) = overview.assets(search="ORG/x").assets
        assert (row.environments, row.unconfirmed) == ([], ["prod"])
        detail = overview.asset("shop", str(item.asset_id))
        assert detail.name == "org/x" and not detail.places[0].latest
        assert detail.places[0].evidence[0].location() == "a.py:3"
        assert [f.key for f in detail.findings["prod"]] == [item.key]
        (code / "a.py").write_text(good.replace("'org/x'", f"'org/x', revision='{'a' * 40}'"),
                                   encoding="utf-8")
        _push(store, code, 3)
        (item,) = [f for f in overview.findings("shop", "prod").findings if f.key == item.key]
        assert item.state is FindingState.RESOLVED
        (code / "a.py").write_text(good, encoding="utf-8")
        _push(store, code, 4)
        status = overview.environments()[0]
        assert (status.reappeared, status.unconfirmed) == (1, 0)
        detail = overview.asset("shop", str(item.asset_id))
        assert detail.places[0].latest and len(detail.versions) == 2
        openai = overview.assets(search="gpt-4o").assets[0]
        related = overview.asset("shop", openai.asset_id).places[0].related
        assert related and all(r.evidence[0].file == "a.py" for r in related)


def test_search_and_what_people_say(site: Site, code: Path) -> None:
    with _open(site) as store:
        overview = Overview(store)
        _push(store, code, 1)
        _push(store, code, 1, environment="staging")
        everything = overview.assets()
        assert everything.total == len(everything.assets) >= 2
        assert overview.assets(limit=1).total == everything.total
        model = overview.assets(search="org/x").assets[0]
        assert model.environments == ["prod", "staging"]
        row = overview.describe("shop", model.asset_id, owner=" Team  A ", criticality="high")
        assert (row.owner, row.criticality) == ("Team A", "high")
        assert overview.describe("shop", model.asset_id, criticality="critical").owner == "Team A"
        assert overview.assets().assets[0].asset_id == model.asset_id  # critical ones first
        for wanted, query in (
            (1, {"owner": "Team A"}), (1, {"criticality": "critical"}), (0, {"type": "tool"}),
            (everything.total - 1, {"owner": ""}), (0, {"project": "other"}),
            (everything.total, {"environment": "staging"}), (0, {"environment": "qa"}),
            (0, {"search": "%"}), (0, {"search": "' OR 1=1 --"}),
        ):
            assert overview.assets(**query).total == wanted, query
        assert overview.describe("shop", model.asset_id, owner="").owner is None
        for wrong in ({"owner": "x" * 201}, {"owner": "a\x07"}, {"criticality": "huge"}):
            with pytest.raises(StoreError):
                overview.describe("shop", model.asset_id, **wrong)
        with pytest.raises(NotFound):
            overview.describe("shop", "asset:model:0", owner="x")
        overview.describe("shop", model.asset_id, owner="Team A")
    with _open(site, "bob", "globex") as other:
        _push(other, code, 1)
        mine = Overview(other)
        assert mine.assets(search="org/x").assets[0].owner is None
        mine.describe("shop", model.asset_id, owner="Team B")
    with _open(site) as store:
        assert Overview(store).assets(search="org/x").assets[0].owner == "Team A"


def test_the_history_says_where_it_ends(
    site: Site, code: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("aibom.store.overview.MAX_RUNS", 2)
    with _open(site) as store:
        for day in (1, 2):
            _push(store, code, day)
        assert not Overview(store).findings("shop", "prod").truncated
        _push(store, code, 3)
        found = Overview(store).findings("shop", "prod")
        assert found.truncated and found.runs == 2
        assert found.findings[0].first_seen == START + timedelta(days=2)


# -- the local page ----------------------------------------------------------------------


@pytest.fixture
def client(site: Site, code: Path) -> TestClient:
    with _open(site) as store:
        _push(store, code, 1)
    return TestClient(
        create_dashboard(lambda: _open(site), "acme", 8765), base_url="http://127.0.0.1:8765"
    )


def test_the_page_answers_this_computer_only(client: TestClient) -> None:
    assert client.get("/api/overview").json()["organization"] == "acme"
    for host in ("evil.example:8765", "127.0.0.1", "127.0.0.1:80", "localhost.evil.example:8765"):
        refused = client.get("/api/overview", headers={"Host": host})
        assert refused.status_code == 421 and "acme" not in refused.text
    assert client.get("/", headers={"Host": "localhost:8765"}).status_code == 200
    for method in ("POST", "PUT", "DELETE", "PATCH", "OPTIONS"):
        assert client.request(method, "/api/overview").status_code == 405
    answer = client.get("/api/overview", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in answer.headers
    assert client.get("/docs").status_code == client.get("/openapi.json").status_code == 404


def test_the_pages_and_their_policy(client: TestClient) -> None:
    for path, kind in (("/", "text/html"), ("/dashboard.js", "text/javascript"),
                       ("/app.css", "text/css"), ("/dashboard.css", "text/css")):
        answer = client.get(path)
        assert answer.status_code == 200 and answer.headers["content-type"].startswith(kind)
        assert "unsafe-inline" not in answer.headers["content-security-policy"]
        assert answer.headers["x-frame-options"] == "DENY"


def test_the_page_may_load_its_own_fonts_and_nothing_else_new(client: TestClient) -> None:
    policy = client.get("/").headers["content-security-policy"]
    rules = dict(rule.strip().split(" ", 1) for rule in policy.split(";") if rule.strip())
    assert rules["font-src"] == "'self'"
    assert rules["default-src"] == "'none'"
    assert not [word for word in policy.split() if "*" in word or "http" in word or "data:" in word]
    assert 'href="/fonts.css"' in client.get("/").text
    for name in ("Geist-Variable.woff2", "GeistMono-Variable.woff2"):
        assert f'url("fonts/{name}")' in client.get("/fonts.css").text
        font = client.get(f"/fonts/{name}")
        assert font.status_code == 200 and font.headers["content-type"] == "font/woff2"
        assert font.content[:4] == b"wOF2"
    # Named files, not a folder.
    for path in ("/fonts/", "/fonts/LICENSE-Geist.txt", "/fonts/..%2Findex.html", "/app.js"):
        assert client.get(path).status_code == 404, path


def test_the_data_of_the_page(client: TestClient, site: Site) -> None:
    row = client.get("/api/assets", params={"q": "org/x"}).json()["assets"][0]
    detail = client.get(f"/api/projects/shop/assets/{row['asset_id']}").json()
    assert detail["places"][0]["evidence"][0]["file"] == "a.py"
    found = client.get("/api/projects/shop/findings", params={"environment": "prod"}).json()
    assert found["collection"] == "complete" and found["findings"]
    assert len(client.get("/api/projects/shop/runs", params={"environment": "prod"}).json()) == 1
    assert client.get("/api/projects/shop/jobs").json() == []
    for path in ("/api/projects/none/findings", "/api/projects/shop/assets/asset:x"):
        assert client.get(path).status_code == 404
    assert client.get("/api/assets", params={"criticality": "huge"}).status_code == 422
    with connect(site.address("owner")) as db:
        from aibom.store.database import revoke
        revoke(db, "acme", "alice")
    assert client.get("/api/assets").status_code == 404  # access ended, here as well


def test_the_commands(site: Site, code: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    with _open(site) as store:
        _push(store, code, 1)
    monkeypatch.setenv("AIBOM_DATABASE_URL", site.address("alice"))

    def run(*arguments: str, code: int = 0) -> str:
        done = CliRunner().invoke(app, ["store", *arguments, "--org", "acme"])
        assert done.exit_code == code, done.output
        return " ".join(done.output.split())

    listed = run("assets", "--search", "org/x")
    asset = next(word for word in listed.split() if word.startswith("asset:"))
    assert "1 found, 1 shown" in listed
    assert "owner Team A, criticality high" in run(
        "describe-asset", asset, "--project", "shop", "--owner", "Team A", "--criticality", "high")
    shown = run("findings", "--project", "shop", "-e", "prod")
    assert "TDR-002 org/x" in shown and shown.endswith("complete, 1 run(s)")
    assert "give --owner" in run("describe-asset", asset, "--project", "shop", code=2)


def test_settings_are_in_the_result(code: Path) -> None:
    result = run_scan(code, ignore_rules=["TDR-002"], min_confidence=0.2, lockfiles=False)
    settings = result.inventory.stats.settings
    assert settings == ScanSettings(
        ignore_rules=["TDR-002"], min_confidence=0.2, lockfiles=False)
