"""The PostgreSQL store: no duplicates, earlier states, and a wall between organizations."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import threading
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from aibom.cli import app
from aibom.identity import assign_ids, load_inventory
from aibom.store import database
from aibom.store.database import (
    Conflict,
    NotFound,
    StoreError,
    connect,
    create_organization,
    grant,
    migrate,
    revoke,
)
from aibom.store.results import OrgStore
from tests.conftest import FIXTURE
from tests.postgres import server

ROOT = Path(__file__).parents[1]
TABLES = [*database._APPEND]


@pytest.fixture(scope="module")
def admin() -> Iterator[str]:
    with server() as address:
        if address is None:
            if os.environ.get("AIBOM_REQUIRE_POSTGRES"):
                pytest.fail("PostgreSQL is required here, but initdb was not found")
            pytest.skip("PostgreSQL (initdb) is not installed")
        with connect(address) as db:
            for login in ("owner", "alice", "bob", "web"):
                db.execute(f"CREATE ROLE {login} LOGIN")
        yield address


class Site:
    """One database with two organizations; `web` is a member of both."""

    def __init__(self, admin: str, name: str) -> None:
        self._base = admin.replace("dbname=postgres", f"dbname={name}")

    def address(self, login: str) -> str:
        return self._base.replace("user=admin", f"user={login}")


@pytest.fixture
def site(admin: str) -> Iterator[Site]:
    name = f"t{os.urandom(6).hex()}"
    with connect(admin) as db:
        db.execute(f"CREATE DATABASE {name} OWNER owner")
    made = Site(admin, name)
    with connect(made.address("owner")) as db:
        assert migrate(db) == ["0001_initial"]
        for organization, login in (("acme", "alice"), ("globex", "bob")):
            assert create_organization(db, organization)
            grant(db, organization, login)
            grant(db, organization, "web")
    yield made
    with connect(admin) as db:
        db.execute(f"DROP DATABASE {name} WITH (FORCE)")


@pytest.fixture(scope="module")
def results(tmp_path_factory: pytest.TempPathFactory) -> list[str]:
    """Three scans: a fixture twice, and then a version of it with another model."""
    folder = tmp_path_factory.mktemp("results")
    changed = folder / "app"
    changed.mkdir()
    (changed / "main.py").write_text(
        'from openai import OpenAI\nOpenAI().responses.create(model="gpt-4.1", input="x")\n',
        encoding="utf-8",
    )
    texts = []
    for number, target in enumerate((FIXTURE, FIXTURE, changed)):
        out = folder / f"{number}.json"
        done = CliRunner().invoke(
            app, ["scan", str(target), "-q", "--with-findings", "-o", str(out)]
        )
        assert done.exit_code == 0, done.output
        document = json.loads(out.read_text(encoding="utf-8"))
        document["metadata"]["created_at"] = f"2026-0{number + 1}-10T12:00:00+00:00"
        texts.append(json.dumps(document))
    return texts


def _edit(text: str, **metadata: Any) -> str:
    document = json.loads(text)
    document["metadata"].update(metadata)
    return json.dumps(document)


def _counts(site: Site) -> dict[str, int]:
    with connect(site.address("admin")) as db:
        return {t: db.execute(f"SELECT count(*) FROM aibom.{t}").fetchone()[0] for t in TABLES}


# -- sending again -----------------------------------------------------------------------


def test_sending_the_same_result_again_adds_nothing(site: Site, results: list[str]) -> None:
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        first = store.push("shop", results[0], create=True)
        before = _counts(site)
        again = store.push("shop", json.dumps(json.loads(results[0]), indent=4))  # other layout
    assert (first.status, first.composition) == ("stored", "new")
    assert (again.status, again.run_id) == ("already_stored", first.run_id)
    assert _counts(site) == before and before["runs"] == 1


def test_a_second_scan_of_the_same_code_shares_its_composition(
    site: Site, results: list[str]
) -> None:
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        store.push("shop", results[0], create=True)
        before = _counts(site)
        second = store.push("shop", results[1])
        assert (second.status, second.composition) == ("stored", "known")
        assert len(store.history("shop")) == 2
    assert _counts(site) == before | {"runs": 2}


def test_a_stored_run_is_not_replaced(site: Site, results: list[str]) -> None:
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        run = store.push("shop", results[0], create=True).run_id
        before = _counts(site)
        with pytest.raises(Conflict, match="not changed"):
            store.push("shop", _edit(results[2], run_id=run))
        with pytest.raises(Conflict):
            store.push("shop", results[0], environment="prod", create=True)
        # The whole attempt is undone, the other composition included.
        assert _counts(site) == before
        assert store.restore("shop", run)["metadata"]["created_at"].startswith("2026-01-10")


def test_sent_at_the_same_moment(site: Site, results: list[str]) -> None:
    with connect(site.address("alice")) as db:
        OrgStore(db, "acme").push("shop", results[2], create=True)
    barrier = threading.Barrier(6)
    states: list[str] = []

    def send(number: int) -> None:
        with connect(site.address("alice")) as db:
            store = OrgStore(db, "acme")
            barrier.wait()
            states.append(store.push("shop", results[number % 2]).status)

    threads = [threading.Thread(target=send, args=(n,)) for n in range(6)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(states) == ["already_stored"] * 4 + ["stored"] * 2
    assert _counts(site)["snapshots"] == 2


# -- earlier states ----------------------------------------------------------------------


def test_an_earlier_state_comes_back_as_it_was(site: Site, results: list[str]) -> None:
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        for text in reversed(results):  # the order of arrival does not matter
            store.push("shop", text, create=True)
        for text, moment in zip(results, ("2026-01-31", "2026-02-10T12:00:00", "2026-12-31"),
                                strict=True):
            at = datetime.fromisoformat(moment).replace(tzinfo=timezone.utc)
            document = store.restore("shop", store.run_at("shop", at))
            assert document == json.loads(text)
            sent, back = load_inventory(text), load_inventory(json.dumps(document))
            assert back.metadata.snapshot_id == sent.metadata.snapshot_id
        with pytest.raises(NotFound, match="before that time"):
            store.run_at("shop", datetime(2025, 1, 1, tzinfo=timezone.utc))
        with pytest.raises(StoreError, match="time zone"):
            store.run_at("shop", datetime(2026, 1, 1))
        assert [run.scanned_at.month for run in store.history("shop")] == [3, 2, 1]
        assert len(store.history("shop", limit=1)) == 1


def test_hub_numbers_belong_to_the_run(site: Site, results: list[str]) -> None:
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        for number, downloads in ((0, 5), (1, 900)):
            document = json.loads(results[number])
            model = next(e for e in document["entities"] if e["type"] == "model")
            model["downloads"] = downloads
            pushed = store.push("shop", json.dumps(document), create=True)
            assert store.restore("shop", pushed.run_id) == document
        assert pushed.composition == "known"


def test_missing_findings_are_not_zero_findings(site: Site, results: list[str]) -> None:
    without, empty = json.loads(results[0]), json.loads(results[1])
    del without["findings"]
    empty["findings"] = []
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        for document in (without, empty):
            store.push("shop", json.dumps(document), create=True)
            assert store.restore("shop", document["metadata"]["run_id"]) == document
        assert [run.findings for run in store.history("shop")] == [0, None]


def test_an_incomplete_scan_is_marked(site: Site, tmp_path: Path) -> None:
    (tmp_path / "bad.py").write_text("def (\n", encoding="utf-8")
    out = tmp_path / "r.json"
    CliRunner().invoke(app, ["scan", str(tmp_path), "-q", "-o", str(out)])
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        assert not store.push("shop", out.read_bytes(), create=True).complete
        assert [run.complete for run in store.history("shop")] == [False]


def test_environments_have_their_own_history(site: Site, results: list[str]) -> None:
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        store.push("shop", results[0], environment="prod", create=True)
        store.push("shop", results[2], environment="staging", create=True)
        now = datetime.now(timezone.utc) + timedelta(days=1)
        runs = {e: store.run_at("shop", now, environment=e) for e in ("prod", "staging")}
        assert runs["prod"] != runs["staging"]
        assert [r.run_id for r in store.history("shop", environment="prod")] == [runs["prod"]]
        with pytest.raises(NotFound, match="no environment 'qa'"):
            store.history("shop", environment="qa")


# -- other organizations -----------------------------------------------------------------


def test_another_organization_is_not_reached(site: Site, results: list[str]) -> None:
    with connect(site.address("alice")) as db:
        run = OrgStore(db, "acme").push("shop", results[0], create=True).run_id
    with connect(site.address("bob")) as db:
        messages = []
        for name in ("acme", "nobody"):
            with pytest.raises(NotFound) as error:
                OrgStore(db, name)
            messages.append(str(error.value).replace(name, "X"))
        assert messages[0] == messages[1]  # does not tell that acme exists
        store = OrgStore(db, "globex")
        for call in (
            lambda: store.restore("shop", run), lambda: store.history("shop"),
            lambda: store.push("shop", results[0]),
        ):
            with pytest.raises(NotFound):
                call()
        # The same names and the same result are this organization's own.
        store.push("shop", results[0], create=True)
    counts = _counts(site)
    assert (counts["projects"], counts["runs"], counts["snapshots"]) == (2, 2, 2)


def _ids(site: Site) -> dict[str, str]:
    with connect(site.address("admin")) as db:
        return {s: str(i) for s, i in db.execute("SELECT slug, org_id FROM aibom.organizations")}


@pytest.mark.parametrize("login", ["bob", "web", "owner"])
def test_the_database_itself_keeps_them_apart(
    site: Site, results: list[str], login: str
) -> None:
    """A query without any condition, and a session that claims another organization."""
    with connect(site.address("alice")) as db:
        OrgStore(db, "acme").push("shop", results[0], create=True)
    ids = _ids(site)
    with connect(site.address(login)) as db:
        for claimed in ("", "globex") if login == "web" else ("", "globex", "acme"):
            db.execute("SELECT set_config('aibom.org', %s, false)", (ids.get(claimed, ""),))
            for table in TABLES:
                assert db.execute(f"SELECT count(*) FROM aibom.{table}").fetchone() == (0,)
            with pytest.raises(StoreError, match="row-level security"), _as_store_errors():
                db.execute(
                    "INSERT INTO aibom.projects (org_id, slug) VALUES (%s, 'x')", (ids["acme"],)
                )


class _as_store_errors:
    def __enter__(self) -> None: ...

    def __exit__(self, kind: object, error: BaseException | None, trace: object) -> None:
        if error is not None and not isinstance(error, StoreError):
            raise StoreError(str(error)) from error


def test_a_row_cannot_refer_to_another_organization(site: Site, results: list[str]) -> None:
    with connect(site.address("alice")) as db:
        OrgStore(db, "acme").push("shop", results[0], create=True)
    ids = _ids(site)
    with connect(site.address("admin")) as db:
        project = db.execute("SELECT project_id FROM aibom.projects").fetchone()[0]
    with connect(site.address("bob")) as db:
        db.execute("SELECT set_config('aibom.org', %s, false)", (ids["globex"],))
        with pytest.raises(StoreError, match="foreign key"), _as_store_errors():
            db.execute(
                "INSERT INTO aibom.environments (org_id, project_id, slug) VALUES (%s, %s, 'x')",
                (ids["globex"], project),
            )


def test_logins_cannot_change_or_delete_or_see_the_members(
    site: Site, results: list[str]
) -> None:
    with connect(site.address("alice")) as db:
        OrgStore(db, "acme").push("shop", results[0], create=True)
        db.execute("SELECT set_config('aibom.org', %s, false)", (_ids(site)["acme"],))
        tried = [f"DELETE FROM aibom.{table}" for table in TABLES]
        tried += [f"UPDATE aibom.{table} SET org_id = org_id" for table in TABLES]
        tried += [
            "SELECT * FROM aibom.memberships",
            "INSERT INTO aibom.organizations (slug) VALUES ('mine')",
            "DROP TABLE aibom.runs",
        ]
        for statement in tried:
            with pytest.raises(StoreError, match="permission denied|must be owner"), \
                    _as_store_errors():
                db.execute(statement)
        assert db.execute("SELECT slug FROM aibom.organizations").fetchall() == [("acme",)]


def test_every_table_is_covered_by_the_policy(site: Site) -> None:
    with connect(site.address("admin")) as db:
        rows = db.execute(
            "SELECT relname, relrowsecurity, relforcerowsecurity FROM pg_class"
            " WHERE relnamespace = 'aibom'::regnamespace AND relkind = 'r'"
        ).fetchall()
    bare = {name for name, enabled, forced in rows if not (enabled and forced)}
    assert bare == {"schema_migrations", "organizations", "memberships"}
    assert {name for name, *_ in rows} - bare == set(TABLES)


def test_a_login_above_the_policy_is_refused(site: Site) -> None:
    with connect(site.address("admin")) as db:
        with pytest.raises(StoreError, match="row-level security"):
            OrgStore(db, "acme")
        with pytest.raises(StoreError, match="row-level security"):
            grant(db, "acme", "admin")
        with pytest.raises(NotFound, match="no login"):
            grant(db, "acme", "nobody")
        with pytest.raises(NotFound, match="no organization"):
            grant(db, "initech", "alice")


def test_access_can_be_taken_away(site: Site, results: list[str]) -> None:
    with connect(site.address("alice")) as db, connect(site.address("owner")) as owner:
        store = OrgStore(db, "acme")
        store.push("shop", results[0], create=True)
        assert revoke(owner, "acme", "alice") and not revoke(owner, "acme", "alice")
        with pytest.raises(NotFound):  # also for a store that is open already
            store.history("shop")


# -- the schema --------------------------------------------------------------------------


def test_migrating_again_changes_nothing(site: Site) -> None:
    with connect(site.address("owner")) as db:
        assert migrate(db) == []


def test_two_migrations_at_once(admin: str) -> None:
    with connect(admin) as db:
        db.execute("CREATE DATABASE twice OWNER owner")
    address = Site(admin, "twice").address("owner")
    done: list[list[str]] = []

    def run() -> None:
        with connect(address) as db:
            done.append(migrate(db))

    threads = [threading.Thread(target=run) for _ in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert sorted(done) == [[], [], [], ["0001_initial"]]


def test_a_later_step_keeps_what_is_stored_and_a_failed_one_leaves_nothing(
    site: Site, results: list[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    with connect(site.address("alice")) as db:
        run = OrgStore(db, "acme").push("shop", results[0], create=True).run_id
    first = database.migrations()
    add = "ALTER TABLE aibom.runs ADD COLUMN note text;"
    good = database.Migration(2, "note", add, "x")
    bad = database.Migration(3, "broken", "CREATE TABLE aibom.half (a int); SELECT 1/0;", "y")
    monkeypatch.setattr(database, "migrations", lambda: [*first, good, bad])
    with pytest.raises(StoreError, match="division by zero"), \
            connect(site.address("owner")) as db:
        migrate(db)
    monkeypatch.setattr(database, "migrations", lambda: [*first, good])
    with connect(site.address("alice")) as db:
        assert OrgStore(db, "acme").restore("shop", run) == json.loads(results[0])
        assert db.execute("SELECT to_regclass('aibom.half')").fetchone() == (None,)
    # An older aibom does not touch a newer database, nor an altered one.
    monkeypatch.setattr(database, "migrations", lambda: first)
    with pytest.raises(StoreError, match="update aibom"), connect(site.address("alice")) as db:
        OrgStore(db, "acme")
    altered = [first[0]._replace(checksum="z"), good]
    monkeypatch.setattr(database, "migrations", lambda: altered)
    with pytest.raises(StoreError, match="not the one of"), connect(site.address("owner")) as db:
        migrate(db)


def test_a_database_without_tables_says_what_to_do(admin: str) -> None:
    with connect(admin) as db, pytest.raises(StoreError, match="aibom store migrate"):
        create_organization(db, "acme")


# -- what is sent ------------------------------------------------------------------------


@pytest.mark.parametrize(
    "text",
    ["", "[]", "{}", "null", '{"metadata": 1}', "\x00", '{"metadata": {"tool_version": "1"}}',
     '{"metadata": {"tool_version": "1", "target": "x", "run_id": "r", "created_at": "soon"}}',
     "[" * 100_000],
)
def test_something_else_is_refused(site: Site, text: str) -> None:
    with connect(site.address("alice")) as db, pytest.raises(StoreError) as error:
        OrgStore(db, "acme").push("shop", text, create=True)
    assert "soon" not in str(error.value)
    assert sum(_counts(site).values()) == 0


def test_credentials_and_odd_characters(site: Site, results: list[str]) -> None:
    document = json.loads(results[0])
    fake = "sk-" + "a1B2" * 8  # obviously fake
    document["entities"][0]["source_evidence"][0]["snippet"] = f'api_key = "{fake}"'
    document["entities"][1]["source_evidence"][0]["snippet"] = "a\x00b\ud800c"
    document["metadata"]["target"] = "/home/someone/shop"  # as saved by early versions
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        pushed = store.push("shop", json.dumps(document), create=True)
        restored = store.restore("shop", pushed.run_id)
    assert fake not in json.dumps(restored) and restored["metadata"]["target"] == "shop"
    # The ids are those of what is stored, not of what was sent.
    back = load_inventory(json.dumps(restored))
    assign_ids(back)
    assert back.metadata.snapshot_id == pushed.snapshot_id


def test_names_are_checked(site: Site, results: list[str]) -> None:
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        for name in ("", "Shop", "a b", "-a", "a" * 64, "a\n", "x'; DROP TABLE aibom.runs; --"):
            with pytest.raises(StoreError, match="a project must be"):
                store.push(name, results[0], create=True)
        with pytest.raises(NotFound, match="no project 'typo'"):
            store.push("typo", results[0])


# -- without a database, and the command -------------------------------------------------


def test_the_rest_works_without_the_driver(tmp_path: Path) -> None:
    code = (
        "import sys\nsys.modules['psycopg'] = None\n"
        "from aibom.cli import app\napp()\n"
    )

    def run(*arguments: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-c", code, *arguments], capture_output=True, text=True, check=False,
            env={**os.environ, "AIBOM_DATABASE_URL": "postgresql://nowhere.invalid/x"},
        )

    out = tmp_path / "r.json"
    assert run("scan", str(FIXTURE), "-q", "-o", str(out)).returncode == 0
    assert "findings" not in json.loads(out.read_text(encoding="utf-8"))
    refused = run("store", "history", "--org", "a", "--project", "b")
    assert refused.returncode == 2 and "aibom[db]" in refused.stdout


def test_the_commands(
    site: Site, results: list[str], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def run(login: str, *arguments: str, code: int = 0) -> str:
        monkeypatch.setenv("AIBOM_DATABASE_URL", site.address(login))
        done = CliRunner().invoke(app, ["store", *arguments])
        assert done.exit_code == code, done.output
        return " ".join(done.output.split())

    sent, out = tmp_path / "sent.json", tmp_path / "back.json"
    sent.write_text(results[0], encoding="utf-8")
    at = ("--org", "acme", "--project", "shop")
    assert run("owner", "migrate") == "up to date"
    assert run("owner", "org-create", "initech") == "created"
    assert run("owner", "grant", "initech", "alice") == "alice may open initech"
    assert run("owner", "revoke", "initech", "alice") == "revoked"
    assert "no project" in run("alice", "push", str(sent), *at, code=2)
    assert run("alice", "push", str(sent), *at, "--create").startswith("stored: run:")
    assert run("alice", "push", str(sent), *at).startswith("already stored: run:")
    assert "2026-01-10T12:00:00+00:00 default run:" in run("alice", "history", *at)
    run("alice", "export", *at, "--at", "2026-02-01T00:00:00Z", "-o", str(out))
    assert json.loads(out.read_text(encoding="utf-8")) == json.loads(results[0])
    for wrong in (("export", *at, "-o", str(out)), ("push", str(tmp_path / "no.json"), *at),
                  ("export", *at, "--at", "now", "-o", str(out))):
        assert "error:" in run("alice", *wrong, code=2)
    assert "no organization 'acme'" in run("bob", "history", *at, code=2)


def test_errors_do_not_show_the_password(monkeypatch: pytest.MonkeyPatch) -> None:
    for address in ("postgresql://u:hunter2@127.0.0.1:1/x?connect_timeout=2",
                    "host=127.0.0.1 port=1 password=hunter2", "password=hunter2 nonsense"):
        monkeypatch.setenv("AIBOM_DATABASE_URL", address)
        done = CliRunner().invoke(app, ["store", "migrate"])
        assert done.exit_code == 2 and "error" in done.output and "hunter2" not in done.output
    monkeypatch.delenv("AIBOM_DATABASE_URL")
    assert "set AIBOM_DATABASE_URL" in CliRunner().invoke(app, ["store", "migrate"]).output
