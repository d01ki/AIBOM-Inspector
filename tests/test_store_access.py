"""Who may do what, by role and department, and the lists for an audit."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Callable, Iterator
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from aibom.cli import app
from aibom.org_policy import Policy
from aibom.store.access import change_member, members, set_department
from aibom.store.approvals import ApprovalState
from aibom.store.database import NotFound, StoreError, connect, grant, set_retention
from aibom.store.jobs import JobQueue
from aibom.store.ledger import Ledger, rows, to_csv, to_json
from aibom.store.overview import Overview
from aibom.store.policies import PolicyBook, set_policy
from aibom.store.results import OrgStore
from tests.store_fixtures import Site
from tests.test_store_approvals import POLICY, REASON, SOON, _code

ROLES = ("viewer", "developer", "approver", "admin")


@pytest.fixture
def shop(site: Site, results: list[str]) -> Iterator[Callable[[str], OrgStore]]:
    """acme with a project, a policy and a request by web; opens it as alice in a role."""
    with connect(site.address("owner")) as owner, connect(site.address("web")) as web, \
            connect(site.address("alice")) as alice:
        set_policy(owner, "acme", POLICY)
        store = OrgStore(web, "acme")
        store.push("shop", results[0], create=True)
        book = PolicyBook(store)
        (run,) = book.check()
        book.request("shop", "default", run.result.items[0].fingerprint, reason=REASON,
                     until=SOON)

        def open_as(role: str) -> OrgStore:
            grant(owner, "acme", "alice", role)
            return OrgStore(alice, "acme")

        yield open_as


#: What the documentation promises: the action, and the first role that may do it.
TABLE: list[tuple[str, str, Callable[[OrgStore, str], Any]]] = [
    ("read results", "viewer", lambda s, _: Overview(s).findings("shop")),
    ("read approvals", "viewer", lambda s, _: PolicyBook(s).approvals()),
    ("list assets for an audit", "viewer", lambda s, _: to_csv(s, Ledger.ASSETS)),
    ("add a result", "developer", lambda s, text: s.push("shop", text)),
    ("add a job", "developer", lambda s, _: JobQueue(s).submit("shop", "dir:x")),
    ("describe an asset", "developer", lambda s, _: Overview(s).describe(
        "shop", Overview(s).assets().assets[0].asset_id, owner="me")),
    ("check the policy", "developer", lambda s, _: PolicyBook(s).check()),
    ("prune", "developer", lambda s, _: s.prune()),
    ("approve", "approver", lambda s, _: PolicyBook(s).decide(
        PolicyBook(s).approvals()[0].request_id, ApprovalState.APPROVED)),
    ("read the log", "approver", lambda s, _: to_json(s, Ledger.AUDIT, "acme")),
    ("set a policy", "admin", lambda s, _: set_policy(
        s._db, "acme", POLICY.model_copy(update={"version": "2"}))),
    ("set the period", "admin", lambda s, _: set_retention(s._db, "acme", 9)),
    ("list members", "admin", lambda s, _: to_csv(s, Ledger.MEMBERS)),
    ("change a member", "admin", lambda s, _: change_member(s, "web", "viewer", None)),
    ("set a department", "admin", lambda s, _: set_department(s, "shop", "sales")),
]


@pytest.mark.parametrize(("action", "least", "do"), TABLE, ids=[row[0] for row in TABLE])
def test_the_permission_table(
    shop: Callable[[str], OrgStore], results: list[str], action: str, least: str,
    do: Callable[[OrgStore, str], Any],
) -> None:
    allowed = ROLES[ROLES.index(least):]
    for role in ROLES:  # the weakest first, so that nothing was done before
        store = shop(role)
        if role in allowed:
            do(store, results[1])
            return
        with pytest.raises(Exception, match="this needs the role"):
            do(store, results[1])
    pytest.fail("no role may do it")


@pytest.mark.parametrize("role", ROLES[:3])
def test_what_an_admin_does_is_refused_by_the_database(
    shop: Callable[[str], OrgStore], role: str
) -> None:
    store = shop(role)
    for statement, error in (
        ("SELECT aibom.change_member('alice', 'admin', NULL)", "needs the role admin"),
        ("INSERT INTO aibom.policies (org_id, number, version, digest, body)"
         " SELECT aibom.current_org(), 9, 'x', 'x', '{}'", "row-level security"),
    ):
        with pytest.raises(Exception, match=error), store.transaction() as db:
            db.execute(statement)
    with store.transaction() as db:
        assert db.execute("SELECT * FROM aibom.members()").fetchall() == []
        for statement in ("UPDATE aibom.projects SET department = 'x'",
                          "UPDATE aibom.organizations SET retention_days = 1"):
            assert db.execute(statement).rowcount == 0


def test_an_admin_is_bound_to_the_organization_and_not_to_themselves(
    shop: Callable[[str], OrgStore],
) -> None:
    store = shop("admin")
    assert [(m.login, m.role) for m in members(store)] == [
        ("alice", "admin"), ("web", "developer")]
    with pytest.raises(Exception, match="their own role"):
        change_member(store, "alice", "viewer", None)
    for login in ("bob", "nobody"):
        with pytest.raises(NotFound):
            change_member(store, login, "viewer", None)
    for role, departments in (("king", None), ("viewer", ["No Name"])):
        with pytest.raises(StoreError):
            change_member(store, "web", role, departments)
    with pytest.raises(NotFound):
        set_policy(store._db, "globex", POLICY)
    with store.transaction() as db:
        assert db.execute("UPDATE aibom.organizations SET retention_days = 1"
                          " WHERE slug = 'globex'").rowcount == 0


# -- departments -------------------------------------------------------------------------


def test_a_member_sees_the_projects_of_their_departments(
    site: Site, shop: Callable[[str], OrgStore], results: list[str]
) -> None:
    with connect(site.address("owner")) as owner, connect(site.address("web")) as w:
        everything = shop("admin")
        for project in ("sales", "legal", "common"):
            everything.push(project, results[0], create=True)
            JobQueue(everything).submit(project, "dir:x")
        set_department(everything, "sales", "sales")
        set_department(everything, "legal", "legal")
        book = PolicyBook(everything)
        book.check()
        book.decide(book.approvals()[0].request_id, ApprovalState.APPROVED)
        change_member(everything, "web", "approver", ["sales", "support"])
        web = OrgStore(w, "acme")
        assert {row.project for row in Overview(web).environments()} == {"sales"}
        assert {row.project for row in Overview(web).assets(limit=None).assets} == {"sales"}
        assert {job.project for job in JobQueue(web).list()} == {"sales"}
        assert PolicyBook(web).approvals() == []  # of shop, which has no department
        assert {r.project for r in PolicyBook(web).trial(POLICY)} == {"sales"}
        for hidden in ("legal", "common", "shop"):
            with pytest.raises(NotFound):
                web.history(hidden)
            with pytest.raises(NotFound):
                web.push(hidden, results[1])
            with pytest.raises(StoreError, match="no project"):
                web.push(hidden, results[1], create=True)  # the name is taken
        for kind in (Ledger.ASSETS, Ledger.FINDINGS, Ledger.POLICY):
            assert {row["project"] for row in rows(web, kind)} == {"sales"}
        assert rows(web, Ledger.APPROVALS) == [] and rows(web, Ledger.AUDIT) == []
        assert json.loads(to_json(web, Ledger.ASSETS, "acme"))["all_departments"] is False
        # Every table, without our client.
        with everything.transaction() as db:
            (sales,) = db.execute("SELECT project_id FROM aibom.projects WHERE slug = 'sales'"
                                  ).fetchone()
            tables = [t for (t,) in db.execute(
                "SELECT table_name FROM information_schema.columns WHERE table_schema = 'aibom'"
                " AND column_name = 'project_id' ORDER BY 1").fetchall()]
        assert len(tables) == 14
        with web.transaction() as db:
            for table in tables:
                seen = {p for (p,) in db.execute(f"SELECT project_id FROM aibom.{table}")}
                assert seen <= {sales}, table
            assert db.execute("SELECT count(*) FROM aibom.approval_decisions").fetchone() == (0,)
        # A project that they add is theirs; an admin of some departments is no admin of all.
        web.push("new", results[0], create=True)
        with everything.transaction() as db:
            assert db.execute("SELECT department FROM aibom.projects WHERE slug = 'new'"
                              ).fetchone() == ("sales",)
        grant(owner, "acme", "web", "admin")
        with pytest.raises(StoreError, match="all departments"):
            set_policy(w, "acme", POLICY.model_copy(update={"version": "3"}))
        with pytest.raises(Exception, match="all departments"):
            change_member(web, "alice", "viewer", None)
        with pytest.raises(Exception, match="row-level security"):
            set_department(web, "sales", "legal")  # not out of their own


# -- lists for an audit ------------------------------------------------------------------


def _read(text: str) -> list[dict[str, str]]:
    return list(csv.DictReader(io.StringIO(text, newline="")))


def test_the_lists(shop: Callable[[str], OrgStore], results: list[str]) -> None:
    store = shop("admin")
    without = json.loads(results[2])
    without.pop("findings")
    store.push("quiet", json.dumps(without), create=True)
    with store.transaction():
        store.place("empty", "default", create=True)
    asset = Overview(store).assets().assets[0]
    Overview(store).describe(asset.project, asset.asset_id, owner='=HYPERLINK("x")')
    for kind in Ledger:
        listed = json.loads(to_json(store, kind, "acme"))
        table = _read(to_csv(store, kind))
        assert listed["created_by"] == "alice" and not listed["truncated"]
        assert len(listed["rows"]) == len(table) > 0, kind
        assert list(table[0]) == list(listed["rows"][0])
    assert next(r for r in _read(to_csv(store, Ledger.ASSETS))
                if r["asset_id"] == asset.asset_id)["owner"] == "'=HYPERLINK(\"x\")"
    # Nobody looked, looked and did not record, looked: three different things.
    found = {row["project"]: row["collection"] for row in rows(store, Ledger.FINDINGS)}
    assert found["empty"] == "not_collected" and found["quiet"] == "findings_not_recorded"
    assert found["shop"] in ("complete", "incomplete")
    policy = {row["project"]: row["status"] for row in rows(store, Ledger.POLICY)}
    assert policy["empty"] == policy["quiet"] == "not_checked" and policy["shop"] == "violated"
    store.push("shop", results[1])
    policy = {row["project"]: row["status"] for row in rows(store, Ledger.POLICY)}
    assert policy["shop"] == "not_checked_since_the_latest_run"


def test_what_people_type_is_masked(site: Site, tmp_path: Path) -> None:
    secret = "sk-" + "FAKEfake0" * 5
    with connect(site.address("owner")) as owner, connect(site.address("alice")) as a, \
            connect(site.address("web")) as w:
        set_policy(owner, "acme", Policy(version="1", models=POLICY.models))
        grant(owner, "acme", "web", "approver")
        from aibom.service import run_scan

        store = OrgStore(a, "acme")
        store.push("shop", run_scan(_code(tmp_path / "c")).inventory.model_dump_json(),
                   create=True)
        (run,) = PolicyBook(store).check()
        made = PolicyBook(store).request(
            "shop", "default", run.result.items[0].fingerprint, reason=f"works with {secret}",
            until=datetime.now(timezone.utc) + timedelta(days=2))
        web = OrgStore(w, "acme")
        PolicyBook(web).decide(made.request_id, ApprovalState.APPROVED, f"api_key={secret}")
        asset = Overview(store).assets().assets[0].asset_id
        Overview(store).describe("shop", asset, owner=f"me {secret}")
        # Also if it did not come through our client.
        with store.transaction() as db:
            db.execute("UPDATE aibom.asset_details SET owner = %s", (secret,))
        for kind in (Ledger.ASSETS, Ledger.APPROVALS, Ledger.AUDIT):
            assert secret not in to_csv(web, kind) + to_json(web, kind, "acme")
        assert secret not in repr(PolicyBook(store).approvals())


def test_the_commands(
    site: Site, shop: Callable[[str], OrgStore], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shop("admin")
    monkeypatch.setenv("AIBOM_DATABASE_URL", site.address("alice"))

    def run(*arguments: object, code: int = 0) -> str:
        done = CliRunner().invoke(app, ["store", *map(str, arguments), "--org", "acme"])
        assert done.exit_code == code, done.output
        return " ".join(done.output.split())

    run("project-department", "shop", "sales")
    run("member-change", "web", "--role", "viewer", "--department", "sales")
    assert "web viewer sales" in run("members")
    out = tmp_path / "a.csv"
    run("ledger", "assets", "-o", out)
    assert out.read_bytes().startswith(b"project,type,name") and b"\r\r" not in out.read_bytes()
    run("ledger", "audit", "-o", out, "--format", "json")
    assert json.loads(out.read_text(encoding="utf-8"))["ledger"] == "audit"
    run("ledger", "audit", "-o", out, "--format", "xml", code=2)
    shop("viewer")
    run("ledger", "audit", "-o", tmp_path / "no.csv", code=2)
    assert not (tmp_path / "no.csv").exists()
