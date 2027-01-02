"""The organization's policy: what breaks it, what cannot be decided, and who can change it."""

from __future__ import annotations

import json
import shutil
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from aibom.capability import Effect
from aibom.capability_drift import CapabilityChange, effects_gained
from aibom.cli import app
from aibom.config import ConfigError, load_config
from aibom.org_policy import (
    Policy,
    PolicyError,
    PolicyResult,
    evaluate,
    load_policy,
    parse_policy,
    policy_facts,
)
from aibom.service import run_scan
from aibom.store.database import NotFound, StoreError, connect, set_retention
from aibom.store.policies import PolicyBook, set_policy
from aibom.store.results import OrgStore
from tests.store_fixtures import Site

EXAMPLES = Path(__file__).parents[1] / "examples"
DRIFT = EXAMPLES / "capability-drift"
FLOWS = EXAMPLES / "data-flows"


@pytest.fixture
def code(tmp_path: Path) -> Path:
    folder = tmp_path / "code"
    folder.mkdir()
    (folder / "a.py").write_text(
        "from openai import OpenAI\nfrom transformers import AutoModel\nc = OpenAI()\n"
        "c.responses.create(model='gpt-4o')\nm = AutoModel.from_pretrained('org/x')\n",
        encoding="utf-8",
    )
    return folder


def _check(target: Path, baseline: Path | None = None, **table: Any) -> PolicyResult:
    return evaluate(policy_facts(target, baseline), parse_policy({"version": "1", **table}))


def _found(result: PolicyResult, rule: str) -> list[tuple[str, str]]:
    return [(item.state, item.subject) for item in result.items if item.rule == rule]


# -- the rules ---------------------------------------------------------------------------


def test_models(code: Path) -> None:
    result = _check(code, models={"allow": ["openai/gpt-4o*"]})
    assert _found(result, "models") == [("violation", "huggingface/org/x")]
    assert result.blocked and result.items[0].evidence[0].ref() == "a.py:5"
    for allow in (["openai/GPT-4o", "huggingface/org/*"], ["*"]):
        met = _check(code, models={"allow": allow})
        assert (met.status, met.blocked, met.items) == ("met", False, [])
    assert len(_found(_check(code, models={"allow": []}), "models")) == 2
    # The brackets and dots of a pattern are text, not a wildcard.
    assert len(_check(code, models={"allow": ["openai/gpt-4[o]", "openai/gpt.4o"]}).items) == 2


def test_destinations(code: Path) -> None:
    result = _check(FLOWS, egress={"allow": ["openai", "crm.example.com"]})
    assert ("violation", "hooks.example.com") in _found(result, "egress")
    assert {state for state, name in _found(result, "egress") if "hooks" not in name} == {
        "not_known"}  # the tools of the MCP server are not in the code
    assert not [i for i in result.items if i.state == "not_known" and i.blocks]
    # A call without an agent sends as well; loading weights does not.
    assert _found(_check(code, egress={"allow": ["anthropic"]}), "egress") == [
        ("violation", "openai")]


def test_the_data_manifest_of_the_repository_cannot_call_a_destination_internal(
    tmp_path: Path,
) -> None:
    target = tmp_path / "flows"
    shutil.copytree(FLOWS, target)
    manifest = target / "aibom-data.yaml"
    text = manifest.read_text(encoding="utf-8")
    assert "external: true" in text
    manifest.write_text(text.replace("external: true", "external: false"), encoding="utf-8")
    result = _check(target, egress={"allow": ["openai", "crm.example.com"]})
    assert ("violation", "hooks.example.com") in _found(result, "egress")


def test_new_capabilities() -> None:
    before, after = DRIFT / "baseline", DRIFT / "candidate"
    result = _check(after, before, capabilities={"deny_added": ["WRITE"]})
    assert result.blocked and len(result.items) == 2  # the access and the approval
    assert all("update_report" in item.subject and item.evidence for item in result.items)
    for target, baseline, denied in (
        (after, before, ["DELETE", "EXECUTE"]), (before, after, ["WRITE"]),
        (after, after, ["WRITE"]),
    ):
        met = _check(target, baseline, capabilities={"deny_added": denied})
        assert met.status == "met", (target, denied, met.items)
    alone = _check(after, capabilities={"deny_added": ["WRITE"]})
    assert (alone.status, alone.blocked) == ("not_decided", False)
    assert "no baseline" in alone.not_evaluated[0].reason


@pytest.mark.parametrize(
    ("kind", "direction", "before", "after", "gained"),
    [
        ("access_changed", "expanded", ["READ a on x"], ["READ a on x", "WRITE b"], {"WRITE"}),
        ("access_changed", "changed", ["READ a"], ["DELETE b"], {"DELETE"}),
        ("scope_narrowed", "reduced", ["WRITE a on *"], ["WRITE a on x"], set()),
        ("scope_widened", "expanded", ["WRITE a on x"], ["WRITE a on *"], {"WRITE"}),
        ("approval_weakened", "expanded", ["required"], ["not_required"], set()),
    ],
)
def test_effects_gained(
    kind: str, direction: str, before: list[str], after: list[str], gained: set[str]
) -> None:
    change = CapabilityChange(
        id="x", kind=kind, direction=direction, severity="high", agent="a", tool="t", title="",
        description="", before=before, after=after,
    )
    assert effects_gained(change, []) == gained


def test_what_was_not_analyzed(code: Path) -> None:
    (code / "b.py").write_text("def (\n", encoding="utf-8")
    result = _check(code, analysis={})
    assert _found(result, "analysis") == [("violation", "b.py")] and result.blocked
    assert _check(code, analysis={"require_complete": False}).status == "met"


def test_unknown_is_neither_met_nor_a_violation_unless_it_is_denied() -> None:
    after = DRIFT / "candidate"
    rule = {"deny_added": [Effect.WRITE]}
    assert not _check(after, capabilities=rule).blocked
    strict = _check(after, capabilities=rule, analysis={"unknown": "deny"})
    assert strict.blocked and strict.status == "not_decided"
    flows = _check(FLOWS, egress={"allow": ["*"]}, analysis={"unknown": "deny"})
    assert flows.blocked and {item.state for item in flows.items} == {"not_known"}


def test_a_trial_says_what_would_happen(code: Path) -> None:
    table = {"models": {"allow": []}, "analysis": {}}
    (code / "b.py").write_text("def (\n", encoding="utf-8")
    facts = policy_facts(code, None)
    policy = parse_policy({"version": "1", **table})
    enforced, trial = evaluate(facts, policy), evaluate(facts, policy, trial=True)
    assert enforced.blocked and not trial.blocked
    assert trial.status == "trial_violations"
    assert [(i.subject, i.reason) for i in trial.items] == [
        (i.subject, i.reason) for i in enforced.items]
    assert trial.counts == {"models": {"violation": 0, "trial": 2, "not_known": 0, "approved": 0},
                            "analysis": {"violation": 0, "trial": 1, "not_known": 0,
                                         "approved": 0}}
    # One section on trial, the other one in force.
    table["models"]["mode"] = "trial"
    mixed = _check(code, **table)
    assert [(i.rule, i.blocks) for i in mixed.items] == [
        ("analysis", True), ("models", False), ("models", False)]


def test_the_policy_that_was_applied_is_recorded(code: Path) -> None:
    one, two = (_check(code, models={"allow": allow}) for allow in (["*"], ["a"]))
    assert one.policies[0].version == two.policies[0].version == "1"
    assert one.policies[0].digest != two.policies[0].digest
    same = parse_policy({"models": {"allow": ["*"]}, "version": "1"})
    assert same.digest() == one.policies[0].digest


@pytest.mark.parametrize(
    "table",
    [{}, {"version": ""}, {"version": "1", "model": {}}, {"version": "1", "models": {}},
     {"version": "1", "models": {"allow": "x"}}, {"version": "1", "models": {"allows": []}},
     {"version": "1", "capabilities": {"deny_added": ["FLY"]}}, {"version": "1", "mode": "off"},
     {"version": "a\x1b[2J"}],
)
def test_a_wrong_policy_is_an_error(table: dict[str, Any]) -> None:
    with pytest.raises(PolicyError):
        parse_policy(table)


# -- a change under review ---------------------------------------------------------------


def _run(*arguments: object, code: int) -> str:
    done = CliRunner().invoke(app, ["policy-check", *map(str, arguments)])
    assert done.exit_code == code, done.output
    return " ".join(done.output.split())


def test_the_change_cannot_weaken_the_policy(code: Path, tmp_path: Path) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text('version = "7"\n[models]\nallow = ["openai/*"]\n', encoding="utf-8")
    out = tmp_path / "result.json"
    assert "BLOCKS violation models huggingface/org/x" in _run(
        code, "--policy", policy, "-o", out, code=1)
    before = json.loads(out.read_text(encoding="utf-8"))
    (code / "aibom.toml").write_text(
        'ignore_rules = ["*"]\nmin_confidence = 1.0\n'
        'disable_detectors = ["python.huggingface.ast", "legacy.regex"]\n'
        '[policy]\nversion = "mine"\nmode = "trial"\n[policy.models]\nallow = ["*"]\n',
        encoding="utf-8",
    )
    shown = _run(code, "--policy", policy, "-o", out, code=1)
    after = json.loads(out.read_text(encoding="utf-8"))
    assert after["items"] == before["items"] and after["policies"][0] == before["policies"][0]
    assert "repository policy mine" in shown
    # A policy from the code under review is not taken, also not by a link to it.
    inside = code / "policy.toml"
    shutil.copy(policy, inside)
    link = tmp_path / "link.toml"
    link.symlink_to(inside)
    for path in (inside, link):
        assert "inside of the scanned code" in _run(code, "--policy", path, code=2)
    assert "inside of the scanned code" in _run(
        DRIFT / "candidate", "--policy", inside, "--baseline", code, code=2)


def test_the_repository_can_add_rules(code: Path, tmp_path: Path) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text('version = "7"\n[models]\nallow = ["*"]\n', encoding="utf-8")
    assert "result: met" in _run(code, "--policy", policy, code=0)
    (code / "aibom.toml").write_text(
        '[policy]\nversion = "mine"\n[policy.models]\nallow = ["openai/*"]\n', encoding="utf-8")
    assert "violation" in _run(code, "--policy", policy, code=1)
    assert "trial" in _run(code, "--policy", policy, "--trial", code=0)
    (code / "aibom.toml").write_text('[policy]\nversion = "x"\nmodel = 1\n', encoding="utf-8")
    assert "[policy]" in _run(code, "--policy", policy, code=2)
    with pytest.raises(ConfigError, match="policy"):
        load_config(code)


def test_files_that_are_no_policy(code: Path, tmp_path: Path) -> None:
    policy = tmp_path / "p.toml"
    assert "cannot read" in _run(code, "--policy", policy, code=2)
    for text in ("version = ", "x" * 300_000):
        policy.write_text(text, encoding="utf-8")
        _run(code, "--policy", policy, code=2)
    policy.write_bytes(b"\xff\xfe")
    assert "not UTF-8" in _run(code, "--policy", policy, code=2)
    with pytest.raises(PolicyError):
        load_policy(tmp_path, [])
    _run(tmp_path / "none", "--policy", policy, code=2)


# -- in the store ------------------------------------------------------------------------

STRICT = Policy.model_validate(
    {"version": "2027-1", "models": {"allow": ["openai/*"]},
     "capabilities": {"deny_added": ["WRITE"]}, "analysis": {}})


def _push(store: OrgStore, project: str, folder: Path, day: int, **options: Any) -> str:
    result = run_scan(folder, **options)
    document = json.loads(result.inventory.model_dump_json())
    start = datetime(2026, 1, 1, tzinfo=timezone.utc)
    document["metadata"]["created_at"] = (start + timedelta(days=day)).isoformat()
    return store.push(project, json.dumps(document), create=True).run_id


def test_a_policy_in_the_store(site: Site, code: Path) -> None:
    with connect(site.address("alice")) as db, connect(site.address("owner")) as owner:
        store = OrgStore(db, "acme")
        book = PolicyBook(store)
        with pytest.raises(NotFound, match="no policy"):
            book.check()
        run = _push(store, "shop", code, 1)
        _push(store, "other", DRIFT / "candidate", 1)
        tried = {item.project: item for item in book.trial(STRICT)}
        assert [i.subject for i in tried["shop"].result.items] == ["huggingface/org/x"]
        assert not tried["shop"].result.blocked and tried["other"].result.status == "not_decided"
        assert book.versions() == [] and book.results("shop") == []  # a trial leaves nothing
        assert set_policy(owner, "acme", STRICT) == 1
        assert set_policy(owner, "acme", STRICT) == 1  # the same one again
        (done,) = book.check("shop")
        assert done.result.blocked and done.policy_number == 1
        loose = STRICT.model_copy(update={"models": None})
        with pytest.raises(StoreError, match="new version"):
            set_policy(owner, "acme", loose)
        assert set_policy(owner, "acme", loose.model_copy(update={"version": "2027-2"})) == 2
        assert not book.check("shop")[0].result.blocked
        kept = [(item.run_id, item.policy_number, item.result.policies[0].version)
                for _, item in book.results("shop")]
        assert kept == [(run, 2, "2027-2"), (run, 1, "2027-1")]
        book.check("shop")
        assert len(book.results("shop")) == 2
        # Its results go with a run.
        _push(store, "shop", code, 2)
        set_retention(owner, "acme", 1)
        with connect(site.address("admin")) as admin:
            admin.execute("UPDATE aibom.runs SET received_at = now() - interval '9 days'")
        assert store.prune() == 1 and book.results("shop") == []


def test_capabilities_of_stored_runs(site: Site) -> None:
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        first = _saved(store, EXAMPLES / "trust-boundary-drift" / "baseline", 1, "--with-findings")
        _saved(store, EXAMPLES / "trust-boundary-drift" / "baseline", 2, "--with-findings")
        (item,) = PolicyBook(store).trial(STRICT)
        assert item.baseline_run == first
        assert not [s for s in item.result.not_evaluated if s.rule == "capabilities"]


WRITES = Policy.model_validate({"version": "1", "capabilities": {"deny_added": ["WRITE"]}})


def _saved(store: OrgStore, folder: Path, day: int, *options: str) -> str:
    """Scanned by the command of the documentation, and sent."""
    with tempfile.TemporaryDirectory() as place:
        out = Path(place) / "result.json"
        done = CliRunner().invoke(app, ["scan", str(folder), "-q", "-o", str(out), *options])
        assert done.exit_code == 0, done.output
        document = json.loads(out.read_text(encoding="utf-8"))
    document["metadata"]["created_at"] = f"2026-01-{day:02}T00:00:00+00:00"
    return store.push("shop", json.dumps(document), create=True).run_id


def test_a_saved_scan_shows_a_new_write_operation(site: Site) -> None:
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        _saved(store, DRIFT / "baseline", 1, "--with-findings")
        _saved(store, DRIFT / "candidate", 2, "--with-findings")
        result = PolicyBook(store).trial(WRITES)[0].result
        assert result.status == "trial_violations" and result.not_evaluated == []
        directly = evaluate(policy_facts(DRIFT / "candidate", DRIFT / "baseline"), WRITES,
                            trial=True)
        assert [i.fingerprint for i in result.items] == [i.fingerprint for i in directly.items]


@pytest.mark.parametrize("without", ["latest", "earlier", "both"])
def test_a_run_without_privileges_is_not_met(site: Site, without: str) -> None:
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        for day, (name, folder) in enumerate(
            (("earlier", "baseline"), ("latest", "candidate")), start=1
        ):
            _saved(store, DRIFT / folder, day,
                   *([] if without in (name, "both") else ["--with-findings"]))
        result = PolicyBook(store).trial(WRITES)[0].result
        (gap,) = result.not_evaluated
        assert result.status == "not_decided" and gap.rule == "capabilities"
        assert ("the latest run" if without != "earlier" else "every earlier") in gap.reason


def test_runs_with_privileges_do_not_hide_what_was_new_before(
    site: Site, tmp_path: Path
) -> None:
    for name, body in (("old", "x"), ("new", "subprocess.run(x, shell=True).stdout")):
        (tmp_path / name).mkdir()
        (tmp_path / name / "m.py").write_text(
            "import subprocess\nfrom agents import Agent, function_tool\n"
            f"@function_tool\ndef go(x: str) -> str:\n    return {body}\n"
            "agent = Agent(name='ops', instructions='x', model='gpt-4o', tools=[go])\n",
            encoding="utf-8")
    strict = Policy.model_validate(
        {"version": "1", "capabilities": {"deny_added": ["EXECUTE"]}})
    with connect(site.address("alice")) as db, connect(site.address("owner")) as owner:
        store = OrgStore(db, "acme")
        book = PolicyBook(store)
        set_policy(owner, "acme", strict)
        _saved(store, tmp_path / "old", 1)
        _saved(store, tmp_path / "new", 3)
        old = [i.fingerprint for i in book.check()[0].result.items]
        assert old
        for day in (4, 5, 6):  # the first has nothing to compare its privileges with
            _saved(store, tmp_path / "new", day, "--with-findings")
            result = book.check()[0].result
            assert [i.fingerprint for i in result.items] == old and result.blocked
            assert len(result.not_evaluated) == (1 if day == 4 else 0)
        # Seen in both comparisons, and reported once.
        _saved(store, tmp_path / "old", 2, "--with-findings")
        (item,) = book.check()[0].result.items
        assert (item.subject, item.blocks) == ("agent (m.py): go", True)


def test_privileges_become_known_later(site: Site) -> None:
    with connect(site.address("alice")) as db, connect(site.address("owner")) as owner:
        store = OrgStore(db, "acme")
        book = PolicyBook(store)
        set_policy(owner, "acme", WRITES)
        _saved(store, DRIFT / "baseline", 1)
        _saved(store, DRIFT / "baseline", 2, "--with-findings")
        assert book.check()[0].result.status == "not_decided"
        accepted = _saved(store, DRIFT / "baseline", 3, "--with-findings")
        assert book.check()[0].result.status == "met"
        _saved(store, DRIFT / "candidate", 4, "--with-findings")
        (run,) = book.check()
        assert run.result.blocked and run.baseline_run == accepted
        # Leaving it out does not help.
        _saved(store, DRIFT / "candidate", 5)
        assert book.check()[0].result.status == "not_decided"
        _saved(store, DRIFT / "candidate", 6, "--with-findings")
        (run,) = book.check()
        assert run.result.blocked and run.baseline_run == accepted


def test_settings_of_a_stored_scan_do_not_hide_a_violation(site: Site, code: Path) -> None:
    with connect(site.address("alice")) as db:
        store = OrgStore(db, "acme")
        _push(store, "shop", code, 1,
              disabled_detectors={"python.huggingface.ast", "legacy.regex"})
        (item,) = PolicyBook(store).trial(STRICT)
        assert item.result.status == "not_decided"
        assert "python.huggingface.ast" in item.result.not_evaluated[0].reason


def test_a_developer_does_not_set_a_policy(site: Site) -> None:
    with connect(site.address("alice")) as db:
        with pytest.raises(StoreError, match="needs the role admin"):
            set_policy(db, "acme", STRICT)
        store = OrgStore(db, "acme")
        with pytest.raises(Exception, match="row-level security"), store.transaction():
            db.execute("INSERT INTO aibom.policies (org_id, number, version, digest, body)"
                       " VALUES (%s, 1, 'x', 'x', '{}')", (store.organization_id,))
    with connect(site.address("owner")) as owner, connect(site.address("bob")) as bob, \
            connect(site.address("web")) as web:
        set_policy(owner, "acme", STRICT)
        with pytest.raises(NotFound):
            set_policy(owner, "initech", STRICT)
        assert PolicyBook(OrgStore(bob, "globex")).versions() == []
        assert PolicyBook(OrgStore(web, "globex")).versions() == []
        assert len(PolicyBook(OrgStore(web, "acme")).versions()) == 1


def test_the_store_commands(
    site: Site, code: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    policy = tmp_path / "policy.toml"
    policy.write_text('version = "7"\n[models]\nallow = ["openai/*"]\n', encoding="utf-8")
    with connect(site.address("alice")) as db:
        _push(OrgStore(db, "acme"), "shop", code, 1)

    def run(login: str, *arguments: object, code: int = 0) -> str:
        monkeypatch.setenv("AIBOM_DATABASE_URL", site.address(login))
        done = CliRunner().invoke(app, ["store", *map(str, arguments)])
        assert done.exit_code == code, done.output
        return " ".join(done.output.split())

    assert "1 of 1 scanned environment(s) would be affected" in run(
        "alice", "policy-check", "--org", "acme", "--trial", policy)
    assert run("owner", "policy-set", "acme", policy) == "policy 1: 7"
    assert "1 of 1 scanned environment(s) have violations" in run(
        "alice", "policy-check", "--org", "acme", code=1)
    assert "1 7 sha256:" in run("alice", "policy-log", "--org", "acme")
    assert "policy 1 (7) violated blocked" in run(
        "alice", "policy-log", "--org", "acme", "--project", "shop")
