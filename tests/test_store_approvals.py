"""Roles, approvals of what breaks a policy, and the log of who did what."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from aibom.cli import app
from aibom.org_policy import Policy
from aibom.store import database
from aibom.store.approvals import ApprovalState
from aibom.store.database import NotFound, StoreError, connect, grant, migrate, set_retention
from aibom.store.jobs import JobQueue
from aibom.store.overview import Overview
from aibom.store.policies import PolicyBook, set_policy
from aibom.store.results import OrgStore
from tests.store_fixtures import Site
from tests.test_org_policy import DRIFT, _push

POLICY = Policy.model_validate(
    {"version": "1", "models": {"allow": ["openai/*"]}, "egress": {"allow": ["openai"]},
     "capabilities": {"deny_added": ["WRITE"]}})
REASON = "Needed until the move to the new model"
SOON = datetime.now(timezone.utc) + timedelta(days=30)
APPROVED, REJECTED = ApprovalState.APPROVED, ApprovalState.REJECTED
WITHDRAWN, REVOKED = ApprovalState.WITHDRAWN, ApprovalState.REVOKED


def _code(folder: Path, model: str = "org/x", revision: str = "a" * 40) -> Path:
    folder.mkdir(exist_ok=True)
    (folder / "a.py").write_text(
        "from transformers import AutoModel\n"
        f"m = AutoModel.from_pretrained('{model}', revision='{revision}')\n", encoding="utf-8")
    return folder


class Team:
    """acme with a policy; alice develops, carol (web) approves."""

    def __init__(self, site: Site) -> None:
        self.site = site
        with connect(site.address("owner")) as db:
            set_policy(db, "acme", POLICY)
            grant(db, "acme", "web", "approver")

    def open(self, login: str) -> Any:
        return connect(self.site.address(login))


@pytest.fixture
def team(site: Site) -> Team:
    return Team(site)


def _only(book: PolicyBook, project: str = "shop") -> Any:
    (run,) = book.check(project)
    (item,) = [i for i in run.result.items if i.rule == "models"]
    return run, item


# -- approvals ---------------------------------------------------------------------------


def test_an_approval_from_request_to_end(team: Team, tmp_path: Path) -> None:
    with team.open("alice") as a, team.open("web") as w, team.open("admin") as admin:
        alice, carol = PolicyBook(OrgStore(a, "acme")), PolicyBook(OrgStore(w, "acme"))
        _push(OrgStore(a, "acme"), "shop", _code(tmp_path / "c"), 1)
        run, item = _only(alice)
        assert run.result.blocked and item.approval is None
        made = alice.request("shop", "default", item.fingerprint, reason=REASON, until=SOON)
        assert (made.state, made.requested_by) == (ApprovalState.PENDING, "alice")
        assert _only(alice)[0].result.blocked  # asking is not enough
        done = carol.decide(made.request_id, APPROVED, "until spring")
        assert (done.state, done.decided_by, done.note) == (APPROVED, "web", "until spring")
        run, item = _only(alice)
        assert not run.result.blocked and run.result.status == "not_decided"  # egress is open
        assert item.state == "violation" and item.approval.approved_by == "web"
        assert run.result.counts["models"] == {
            "violation": 0, "trial": 0, "not_known": 0, "approved": 1}
        # Another day without a new scan.
        admin.execute("UPDATE aibom.approval_requests SET requested_at = now() - interval '9 d',"
                      " expires_at = now() - interval '1 s'")
        run, item = _only(alice)
        assert run.result.blocked and item.approval.state == "expired"
        assert [r.result.blocked for _, r in alice.results("shop")] == [True, False, True]
        again = alice.request("shop", "default", item.fingerprint, reason=REASON, until=SOON)
        carol.decide(again.request_id, APPROVED)
        assert not _only(alice)[0].result.blocked
        assert carol.decide(again.request_id, REVOKED).state is REVOKED
        run, item = _only(alice)
        assert run.result.blocked and item.approval.state == "revoked"


def test_another_version_needs_another_approval(team: Team, tmp_path: Path) -> None:
    with team.open("alice") as a, team.open("web") as w:
        store = OrgStore(a, "acme")
        alice, carol = PolicyBook(store), PolicyBook(OrgStore(w, "acme"))
        code = _code(tmp_path / "c")
        _push(store, "shop", code, 1)
        made = alice.request("shop", "default", _only(alice)[1].fingerprint, reason=REASON,
                             until=SOON)
        carol.decide(made.request_id, APPROVED)
        # Lines do not matter, a revision does.
        (code / "a.py").write_text("\n\n" + (code / "a.py").read_text("utf-8"), "utf-8")
        _push(store, "shop", code, 2)
        assert not _only(alice)[0].result.blocked
        _push(store, "shop", _code(code, revision="b" * 40), 3)
        run, item = _only(alice)
        assert run.result.blocked and item.approval.state == "changed"
        # It counts for one project and environment only.
        _push(store, "other", _code(tmp_path / "d"), 1)
        from aibom.service import run_scan

        text = run_scan(_code(tmp_path / "d")).inventory.model_dump_json()
        store.push("shop", text, environment="live", create=True)
        for run in alice.check():
            (item,) = [i for i in run.result.items if i.rule == "models"]
            assert run.result.blocked
            assert (item.approval is None) == ((run.project, run.environment)
                                               != ("shop", "default"))


def test_more_capabilities_need_another_approval_and_do_not_pass_by_time(
    team: Team, tmp_path: Path,
) -> None:
    import json

    from aibom.agent_security.analyzer import analyze
    from aibom.service import run_scan

    def push(store: OrgStore, folder: str, day: int) -> str:
        scan = run_scan(DRIFT / folder)
        document = json.loads(scan.inventory.model_dump_json())
        document["metadata"]["created_at"] = f"2026-01-{day:02}T00:00:00+00:00"
        report = analyze(DRIFT / folder, scan.inventory, display_target="x")
        document["agent_security"] = report.model_dump(mode="json")
        return store.push("shop", json.dumps(document), create=True).run_id

    def found(book: PolicyBook) -> Any:
        (run,) = book.check("shop")
        return run, [i for i in run.result.items if i.rule == "capabilities"]

    with team.open("alice") as a, team.open("web") as w:
        store = OrgStore(a, "acme")
        alice, carol = PolicyBook(store), PolicyBook(OrgStore(w, "acme"))
        push(store, "baseline", 1)
        alice.check("shop")
        good = push(store, "baseline", 2)
        assert found(alice)[1] == []
        push(store, "candidate", 3)
        run, items = found(alice)
        assert run.baseline_run == good and len(items) == 2 and run.result.blocked
        # The same again is still new, compared with what was accepted.
        push(store, "candidate", 4)
        run, again = found(alice)
        assert run.baseline_run == good
        assert [i.fingerprint for i in again] == [i.fingerprint for i in items]
        for item in items:
            made = alice.request("shop", "default", item.fingerprint, reason=REASON, until=SOON)
            carol.decide(made.request_id, APPROVED)
        assert not found(alice)[0].result.blocked
        # An approval does not become the new normal: it ends.
        push(store, "candidate", 5)
        run, items = found(alice)
        assert run.baseline_run == good and len(items) == 2 and not run.result.blocked


def test_nobody_approves_their_own_request(team: Team, tmp_path: Path) -> None:
    with team.open("web") as w, team.open("alice") as a, team.open("owner") as owner:
        store = OrgStore(w, "acme")
        carol, alice = PolicyBook(store), PolicyBook(OrgStore(a, "acme"))
        _push(store, "shop", _code(tmp_path / "c"), 1)
        item = _only(carol)[1].fingerprint
        made = carol.request("shop", "default", item, reason=REASON, until=SOON)
        for role in ("approver", "admin"):
            grant(owner, "acme", "web", role)
            with pytest.raises(StoreError, match="their own"):
                carol.decide(made.request_id, APPROVED)
            with pytest.raises(Exception, match="row-level security"), store.transaction() as db:
                db.execute("INSERT INTO aibom.approval_decisions (org_id, request_id, decision)"
                           " VALUES (%s, %s, 'approved')", (store.organization_id,
                                                             made.request_id))
        # No way around it with another name, or as a developer.
        for column in ("decided_by", "decided_at"):
            with pytest.raises(Exception, match="permission denied"), store.transaction() as db:
                db.execute(f"INSERT INTO aibom.approval_decisions (org_id, request_id, decision,"
                           f" {column}) VALUES (%s, %s, 'approved', NULL)",
                           (store.organization_id, made.request_id))
        with pytest.raises(StoreError, match="needs the role approver"):
            alice.decide(made.request_id, APPROVED)
        for decision in ("approved", "rejected", "revoked"):  # also not without our client
            with pytest.raises(Exception, match="row-level security"), \
                    alice._store.transaction() as db:
                db.execute("INSERT INTO aibom.approval_decisions (org_id, request_id, decision)"
                           " VALUES (%s, %s, %s)",
                           (store.organization_id, made.request_id, decision))
        with pytest.raises(StoreError, match="only the one who asked"):
            alice.decide(made.request_id, WITHDRAWN)
        assert carol.decide(made.request_id, WITHDRAWN).state is WITHDRAWN
        with pytest.raises(StoreError, match="withdrawn"):
            carol.decide(made.request_id, REJECTED)


def test_a_request_needs_all_its_parts(team: Team, tmp_path: Path) -> None:
    with team.open("alice") as a, team.open("web") as w:
        store = OrgStore(a, "acme")
        alice, carol = PolicyBook(store), PolicyBook(OrgStore(w, "acme"))
        _push(store, "shop", _code(tmp_path / "c"), 1)
        item = _only(alice)[1].fingerprint
        day = timedelta(days=1)
        for change, message in (
            ({"reason": "because "}, "reason"), ({"reason": " " * 30}, "reason"),
            ({"until": SOON - 40 * day}, "next 366 days"), ({"until": SOON + 400 * day}, "366"),
            ({"item": "0" * 16}, "no item"), ({"environment": "x"}, "no environment|no item"),
        ):
            values: dict[str, Any] = {"project": "shop", "environment": "default", "item": item,
                                      "reason": REASON, "until": SOON, **change}
            with pytest.raises(StoreError, match=message):
                alice.request(**values)
        place = None
        columns = ("org_id, project_id, environment_id, rule, subject, item, finding,"
                   " policy_number, run_id, reason, expires_at")
        with store.transaction() as db:
            place = store.place("shop", "default")
        for reason, until in (("short", "now() + interval '1 d'"),
                              (REASON, "now() + interval '3 y'"), (REASON, "NULL")):
            with pytest.raises(Exception, match="constraint"), store.transaction() as db:
                db.execute(f"INSERT INTO aibom.approval_requests ({columns}) VALUES (%s, %s, %s,"
                           f" 'models', 'x', 'x', 'x', 1, 'r', %s, {until})",
                           (store.organization_id, *place, reason))
        # A request that says something else than the item it names.
        with store.transaction() as db:
            (bad,) = db.execute(
                f"INSERT INTO aibom.approval_requests ({columns}) VALUES (%s, %s, %s, 'models',"
                " 'harmless', %s, 'x', 1, 'r', %s, now() + interval '1 d') RETURNING request_id",
                (store.organization_id, *place, item, REASON)).fetchone()
        with pytest.raises(StoreError, match="does not describe"):
            carol.decide(bad, APPROVED)
        carol.decide(bad, REJECTED)
        assert [a.state for a in alice.approvals("shop")] == [REJECTED]
        assert alice.approvals(state=APPROVED) == []


# -- roles -------------------------------------------------------------------------------


def test_a_viewer_reads_only(team: Team, results: list[str]) -> None:
    with team.open("alice") as a, team.open("owner") as owner:
        store = OrgStore(a, "acme")
        run = store.push("shop", results[0], create=True).run_id
        job = JobQueue(store).submit("shop", "dir:x")
        asset = Overview(store).assets().assets[0].asset_id
        set_retention(owner, "acme", 1)
        grant(owner, "acme", "alice", "viewer")
        assert store.restore("shop", run) and PolicyBook(store).trial(POLICY)
        for attempt in (
            lambda: store.push("shop", results[1]),
            lambda: JobQueue(store).submit("shop", "dir:y"),
            lambda: JobQueue(store).cancel(job.job_id),
            lambda: Overview(store).describe("shop", asset, owner="me"),
            lambda: PolicyBook(store).check(),
            lambda: PolicyBook(store).audit(),
        ):
            with pytest.raises(StoreError, match="alice' is viewer"):
                attempt()
        assert JobQueue(store).claim() is None  # the same in the database
        with pytest.raises(Exception, match="developer or above"):
            store.prune()
        with pytest.raises(Exception, match="row-level security"), store.transaction() as db:
            db.execute("INSERT INTO aibom.projects (org_id, slug) VALUES (%s, 'x')",
                       (store.organization_id,))
        grant(owner, "acme", "alice")  # without a role it keeps the one it has
        assert store.role() == "viewer"
        with pytest.raises(StoreError, match="a role is one of"):
            grant(owner, "acme", "alice", "king")


def test_a_role_counts_in_its_organization(team: Team) -> None:
    with team.open("web") as w:
        assert OrgStore(w, "acme").role() == "approver"
        assert OrgStore(w, "globex").role() == "developer"


def test_members_from_before_stay_developers(
    admin: str, monkeypatch: pytest.MonkeyPatch, results: list[str]
) -> None:
    steps = database.migrations()
    site = Site(admin, "older")
    with connect(admin) as db:
        db.execute("CREATE DATABASE older OWNER owner")
    with connect(site.address("owner")) as db, connect(site.address("alice")) as a:
        monkeypatch.setattr(database, "migrations", lambda: steps[:4])
        migrate(db)
        db.execute("INSERT INTO aibom.organizations (slug) VALUES ('acme')")
        db.execute("INSERT INTO aibom.memberships (org_id, login)"
                   " SELECT org_id, 'alice' FROM aibom.organizations")
        db.execute("GRANT USAGE ON SCHEMA aibom TO alice")
        db.execute("GRANT EXECUTE ON FUNCTION aibom.prune() TO alice")
        monkeypatch.setattr(database, "migrations", lambda: steps)
        assert len(migrate(db)) == len(steps) - 4
        store = OrgStore(a, "acme")
        assert store.role() == "developer" and store.push("shop", results[0], create=True)
        assert store.prune() == 0
        with pytest.raises(Exception, match="permission denied"), store.transaction() as raw:
            raw.execute("SELECT aibom.prune_rows()")
    with connect(admin) as db:
        db.execute("DROP DATABASE older WITH (FORCE)")


# -- the log -----------------------------------------------------------------------------


def test_the_log_names_who_did_what(team: Team, tmp_path: Path) -> None:
    with team.open("alice") as a, team.open("web") as w, team.open("owner") as owner:
        store = OrgStore(a, "acme")
        alice, carol = PolicyBook(store), PolicyBook(OrgStore(w, "acme"))
        _push(store, "shop", _code(tmp_path / "c"), 1)
        made = alice.request("shop", "default", _only(alice)[1].fingerprint, reason=REASON,
                             until=SOON)
        carol.decide(made.request_id, APPROVED)
        asset = Overview(store).assets().assets[0].asset_id
        Overview(store).describe("shop", asset, owner="team a")
        Overview(store).describe("shop", asset, owner="team b")
        Overview(store).describe("shop", asset, owner="team b")  # nothing changed
        set_retention(owner, "acme", 30)
        grant(owner, "acme", "alice", "viewer")
        log = list(reversed(carol.audit()))
        assert [(e.login, e.action) for e in log] == [
            ("owner", "organization.added"), ("owner", "member.added"), ("owner", "member.added"),
            ("owner", "policy.added"), ("owner", "member.changed"),
            ("alice", "project.added"), ("alice", "run.added"),
            ("alice", "policy_result.added"), ("alice", "approval_request.added"),
            ("web", "approval_decision.added"), ("alice", "asset_details.added"),
            ("alice", "asset_details.changed"), ("owner", "organization.changed"),
            ("owner", "member.changed"),
        ]
        assert log[-1].details == {
            "before": {"role": "developer", "departments": None},
            "after": {"role": "viewer", "departments": None}}
        assert log[8].details["reason"] == REASON
        for statement in ("DELETE FROM aibom.audit_log", "UPDATE aibom.audit_log SET login = 'x'",
                          "INSERT INTO aibom.audit_log (org_id, action, target, details)"
                          " SELECT org_id, 'x', 'x', '{}' FROM aibom.organizations"):
            with pytest.raises(Exception, match="permission denied"):
                w.execute(statement)
        # A developer does not read it, and nobody reads the one of another organization.
        with store.transaction() as db:
            assert db.execute("SELECT count(*) FROM aibom.audit_log").fetchone() == (0,)
        grant(owner, "globex", "web", "admin")
        assert {e.login for e in PolicyBook(OrgStore(w, "globex")).audit()} == {"owner"}


def test_the_commands(team: Team, tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def run(login: str, *arguments: object, code: int = 0) -> str:
        monkeypatch.setenv("AIBOM_DATABASE_URL", team.site.address(login))
        done = CliRunner().invoke(app, ["store", *map(str, arguments)])
        assert done.exit_code == code, done.output
        return " ".join(done.output.split())

    org = ("--org", "acme")
    with team.open("alice") as db:
        _push(OrgStore(db, "acme"), "shop", _code(tmp_path / "c"), 1)
    shown = run("alice", "policy-check", *org, code=1)
    item = shown.split(" item ")[1].split()[0]
    made = run("alice", "approval-request", item, *org, "--project", "shop", "--reason", REASON,
               "--until", SOON.date())
    request = made.split()[0]
    assert "pending" in made and "asked by alice" in made
    assert "their own" not in run("alice", "approve", request, *org, code=2)
    assert "approved by web" in run("web", "approve", request, *org, "--note", "ok")
    assert "approved by web until" in run("alice", "policy-check", *org)
    assert request in run("alice", "approvals", *org, "--state", "approved")
    assert "revoked by web" in run("web", "revoke-approval", request, *org)
    run("alice", "policy-check", *org, code=1)
    out = tmp_path / "audit.json"
    assert "approval_decision.added" in run("web", "audit", *org, "-o", out)
    assert out.exists()
    run("alice", "audit", *org, code=2)
    assert "no request" in run("web", "reject", "0" * 32, *org, code=2)
    with pytest.raises(NotFound), team.open("bob") as db:
        PolicyBook(OrgStore(db, "globex")).approval(__import__("uuid").UUID(request))
