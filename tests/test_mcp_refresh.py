"""Records of MCP servers that are kept up to date from approved exports."""

from __future__ import annotations

import json
import shutil
import socket
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from aibom.agent_security.safeio import InputError
from aibom.cli import app
from aibom.mcp_manifest import compare_mcp, load_mcp_manifest
from aibom.mcp_refresh import RefreshReport, refresh, status

ROOT = Path(__file__).resolve().parents[1]
EXAMPLE = ROOT / "examples" / "mcp-refresh"
NOW = datetime(2027, 1, 10, 12, tzinfo=timezone.utc)


def _tool(name: str, text: str = "Text.") -> dict[str, Any]:
    return {"name": name, "description": text, "inputSchema": {"type": "object"}}


def _server(*tools: str, name: str = "s", at: str | None = "2027-01-10T11:00:00Z",
            state: str = "complete", **extra: Any) -> dict[str, Any]:  # fmt: skip
    found: dict[str, Any] = {"name": name, "status": state, **extra}
    if at:
        found["retrieved_at"] = at
    if state != "failed":
        found["tools"] = [_tool(tool) for tool in tools]
    return found


class Place:
    """One approved source `s.json` for the server `s`."""

    def __init__(self, root: Path) -> None:
        self.root, self.state = root, root / "state"
        self.sources()

    def sources(self, servers: str = '["s"]', more: str = "", state: str = "complete") -> None:
        (self.root / "sources.toml").write_text(
            f'schema_version = 1\nstatus = "{state}"\n'
            f'[[sources]]\nfile = "s.json"\nservers = {servers}\nmax_age_hours = 24\n{more}',
            encoding="utf-8",
        )

    def export(self, *servers: dict[str, Any]) -> None:
        data = {"schema_version": 1, "status": "complete", "servers": list(servers)}
        (self.root / "s.json").write_text(json.dumps(data), encoding="utf-8")

    def run(self, *servers: dict[str, Any], now: datetime = NOW) -> RefreshReport:
        if servers:
            self.export(*servers)
        return refresh(self.root / "sources.toml", self.state, now)

    def tools(self, report: RefreshReport) -> list[str]:
        assert report.record
        manifest = load_mcp_manifest(self.state / report.record, "x")
        return sorted(tool.name for server in manifest.servers for tool in server.tools)

    def log(self, *entries: Any) -> None:
        lines = [e if isinstance(e, str) else json.dumps(e) for e in entries]
        (self.root / "calls.jsonl").write_text("\n".join(lines) + "\n", encoding="utf-8")
        self.sources(more='[[audit_logs]]\nfile = "calls.jsonl"\n')


@pytest.fixture
def place(tmp_path: Path) -> Place:
    return Place(tmp_path)


def _kinds(report: RefreshReport) -> list[str]:
    assert report.changes
    return sorted(change.kind for change in report.changes.changes)


# -- records -----------------------------------------------------------------------------


def test_a_change_makes_a_record_that_gives_the_same_comparison_later(place: Place) -> None:
    first = place.run(_server("a"))
    assert first.changes is None and first.servers[0].last_result == "updated"
    second = place.run(_server("a", "b"))
    assert _kinds(second) == ["tool_added"] and second.previous == first.record
    place.run(_server("c"))
    assert second.previous and second.record
    again = compare_mcp(*(
        load_mcp_manifest(place.state / name, name) for name in (second.previous, second.record)
    ))
    assert again == second.changes


def test_no_new_record_without_a_change(place: Place) -> None:
    first = place.run(_server("a", "b"))
    report = place.run(_server("b", "a", at="2027-01-10T11:30:00Z"))
    assert report.record == first.record and report.previous is None
    assert report.servers[0].last_result == "unchanged"
    assert report.servers[0].last_success == "2027-01-10T11:30:00Z"
    assert len(list(place.state.iterdir())) == 2


def test_the_same_input_gives_the_same_bytes(tmp_path: Path) -> None:
    for name in ("one", "two"):
        (tmp_path / name).mkdir()
        target = Place(tmp_path / name)
        target.run(_server("a"))
        target.run(_server("b"))
    one, two = ({p.name: p.read_bytes() for p in (tmp_path / n / "state").iterdir()}
                for n in ("one", "two"))  # fmt: skip
    assert one == two and len(one) == 3


def test_a_record_has_only_what_the_server_said(place: Place) -> None:
    report = place.run(_server("a"))
    text = (place.state / str(report.record)).read_text(encoding="utf-8")
    assert "Hint" not in text and "permissions" not in text


def test_an_edited_record_is_refused(place: Place) -> None:
    report = place.run(_server("a"))
    path = place.state / str(report.record)
    path.write_text(path.read_text(encoding="utf-8").replace('"a"', '"b"'), encoding="utf-8")
    with pytest.raises(InputError, match="changed after it was written"):
        place.run(_server("b"))


def test_a_server_is_removed_by_taking_its_approval_away(place: Place) -> None:
    place.sources('["s", "t"]')
    place.run(_server("a"), _server("b", name="t"))
    place.sources()
    assert _kinds(place.run()) == ["server_removed"]


# -- what could not be read --------------------------------------------------------------


@pytest.mark.parametrize("state", ["failed", "missing", "broken", "not_listed"])
def test_an_unreadable_server_keeps_its_tools(place: Place, state: str) -> None:
    first = place.run(_server("a"))
    if state == "failed":
        place.export(_server(state="failed"))
    elif state == "missing":
        (place.root / "s.json").unlink()
    elif state == "broken":
        (place.root / "s.json").write_text("{", encoding="utf-8")
    else:
        place.export(_server("x", name="other"))
    report = place.run()
    item = report.servers[0]
    assert report.record == first.record and place.tools(report) == ["a"]
    assert item.last_result == ("not_listed" if state == "not_listed" else "failed")
    assert item.reason and item.last_success == "2027-01-10T11:00:00Z"
    assert report.not_known == ["s"]
    assert report.not_approved == (["other"] if state == "not_listed" else [])


def test_what_changed_during_an_outage_is_found_after_it(place: Place) -> None:
    place.run(_server("a"))
    place.run(_server(state="failed"))
    assert _kinds(place.run(_server("a", "b"))) == ["tool_added"]


def test_a_permission_counts_while_the_server_is_away(place: Place) -> None:
    place.run(_server("a", permissions={"default": "ask"}))
    report = place.run(_server(state="failed", permissions={"default": "allow"}))
    assert "default_permission_weakened" in _kinds(report)
    assert place.tools(report) == ["a"] and report.servers[0].last_result == "failed"
    # Not stated is not the same as no permission.
    assert _kinds(place.run(_server(state="failed"))) == []


def test_a_partial_list_adds_and_never_removes(place: Place) -> None:
    place.run(_server("a", "b"))
    report = place.run(_server("b", "c", state="partial", at="2027-01-10T11:30:00Z"))
    assert _kinds(report) == ["review_required", "tool_added"]  # no longer complete
    assert place.tools(report) == ["a", "b", "c"]
    assert report.servers[0].last_result == "partial"
    assert report.servers[0].last_success == "2027-01-10T11:00:00Z"
    again = place.run()
    assert again.record == report.record
    whole = place.run(_server("b", "c", at="2027-01-10T11:45:00Z"))
    assert "tool_removed" in _kinds(whole) and place.tools(whole) == ["b", "c"]


def test_a_partial_list_without_news_changes_nothing(place: Place) -> None:
    first = place.run(_server("a", "b"))
    report = place.run(_server("b", nextCursor="2"))
    assert report.record == first.record and report.servers[0].last_result == "partial"


def test_a_server_that_never_answered(place: Place) -> None:
    report = place.run(_server(state="failed"))
    assert report.servers[0].freshness == "never" and report.stale
    assert place.tools(report) == []


# -- time --------------------------------------------------------------------------------


def test_reading_an_old_export_again_is_no_success(place: Place) -> None:
    place.run(_server("a"))
    later = datetime(2027, 1, 12, tzinfo=timezone.utc)
    item = place.run(now=later).servers[0]
    assert item.last_result == "unchanged" and item.freshness == "stale"
    assert item.last_success == "2027-01-10T11:00:00Z" and item.age_hours == 37


def test_an_older_export_does_not_replace_a_newer_one(place: Place) -> None:
    first = place.run(_server("a"))
    report = place.run(_server("b", at="2027-01-09T11:00:00Z"))
    assert report.servers[0].last_result == "outdated" and report.record == first.record


@pytest.mark.parametrize(("at", "reason"), [
    ("2027-01-10T13:00:00Z", "future"),
    ("2027-01-10T11:30:00", "no time with a zone"),
    ("yesterday", "no time with a zone"),
])  # fmt: skip
def test_a_time_that_cannot_be_right(place: Place, at: str, reason: str) -> None:
    place.run(_server("a"))
    report = place.run(_server("b", at=at))
    assert report.servers[0].last_result == "failed" and place.tools(report) == ["a"]
    assert reason in str(report.servers[0].reason)


def test_without_a_time_the_age_is_not_known(place: Place) -> None:
    report = place.run(_server("a", at=None))
    assert report.servers[0].freshness == "unknown" and report.stale


def test_zones_are_compared_as_times(place: Place) -> None:
    item = place.run(_server("a", at="2027-01-10T20:00:00+09:00")).servers[0]
    assert item.last_success == "2027-01-10T11:00:00Z" and item.freshness == "fresh"


def test_status_shows_that_nothing_ran(place: Place) -> None:
    place.run(_server("a"))
    shutil.move(place.root / "sources.toml", place.root / "gone")
    assert not status(place.state, NOW).stale
    report = status(place.state, datetime(2027, 1, 12, tzinfo=timezone.utc))
    assert report.stale and report.run_at == "2027-01-10T12:00:00Z"


# -- audit logs --------------------------------------------------------------------------


def _call(server: str, tool: str | None, at: str = "2027-01-10T11:30:00Z") -> dict[str, Any]:
    return {"time": at, "server": server, "tool": tool, "arguments": {"q": "PRIVATE-TEXT"}}


def test_use_that_the_record_does_not_have(place: Place) -> None:
    place.log(
        _call("s", "a"), _call("s", None), _call("s", "gone", "2027-01-01T00:00:00Z"),
        _call("s", "new"), _call("s", "new", "2027-01-10T11:40:00Z"), _call("other", "x"),
        "not json", {"server": "s"}, {"time": "2027-01-10", "server": "s", "tool": "q"},
    )  # fmt: skip
    report = place.run(_server("a"))
    found = [(i.server, i.tool, i.reason, i.calls, i.when) for i in report.unlisted]
    assert found == [
        ("other", "x", "server_not_listed", 1, "unknown"),
        ("s", "gone", "tool_not_listed", 1, "before_listing"),
        ("s", "new", "tool_not_listed", 2, "after_listing"),
    ]
    log = report.audit_logs[0]
    assert (log.status, log.calls, log.unusable_lines) == ("partial", 6, 3)
    kept = "".join(path.read_text(encoding="utf-8") for path in place.state.iterdir())
    assert "PRIVATE-TEXT" not in report.model_dump_json() + kept


def test_an_incomplete_list_proves_nothing_about_a_tool(place: Place) -> None:
    place.log(_call("s", "x"))
    report = place.run(_server("a", state="partial"))
    assert [item.reason for item in report.unlisted] == ["list_not_complete"]


def test_a_missing_log_is_not_a_quiet_one(place: Place) -> None:
    place.sources(more='[[audit_logs]]\nfile = "none.jsonl"\n')
    log = place.run(_server("a")).audit_logs[0]
    assert log.status == "failed" and log.reason and str(place.root) not in log.reason


# -- refused -----------------------------------------------------------------------------


@pytest.mark.parametrize("text", [
    "", "x", 'schema_version = 1\nstatus = "complete"\nsources = []',
    'schema_version = 1\nstatus = "complete"\n[[sources]]\nfile="a"\nservers=["s"]',
    'schema_version = 1\nstatus = "complete"\n'
    + '[[sources]]\nfile="a"\nservers=["s"]\nmax_age_hours=1\n' * 2,
])  # fmt: skip
def test_bad_sources(tmp_path: Path, text: str) -> None:
    (tmp_path / "sources.toml").write_text(text, encoding="utf-8")
    with pytest.raises(InputError):
        refresh(tmp_path / "sources.toml", tmp_path / "state", NOW)
    assert not (tmp_path / "state").exists()


def test_a_source_outside_of_the_directory_is_not_read(place: Place) -> None:
    (place.root / "in").mkdir()
    place.export(_server("a"))
    text = (place.root / "sources.toml").read_text(encoding="utf-8")
    inner = place.root / "in" / "sources.toml"
    inner.write_text(text.replace("s.json", "../s.json"), encoding="utf-8")
    report = refresh(inner, place.state, NOW)
    assert report.servers[0].last_result == "failed"


@pytest.mark.parametrize("text", ["{", "[]", '{"schema_version": 2}'])
def test_a_broken_state_is_not_overwritten(place: Place, text: str) -> None:
    place.state.mkdir()
    (place.state / "state.json").write_text(text, encoding="utf-8")
    with pytest.raises(InputError):
        place.run(_server("a"))
    assert (place.state / "state.json").read_text(encoding="utf-8") == text


# -- the commands ------------------------------------------------------------------------


def test_the_example(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(*_: Any, **__: Any) -> None:
        raise AssertionError("no connection is allowed")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    runner, state, out = CliRunner(), str(tmp_path / "state"), tmp_path / "out.json"

    def run(*args: str) -> tuple[int, str]:
        result = runner.invoke(app, [*args, "--state", state, "-o", str(out)])
        return result.exit_code, result.output

    day = [str(EXAMPLE / f"day{n}" / "mcp-sources.toml") for n in (1, 2)]
    code, text = run("mcp-refresh", day[0], "--as-of", "2027-01-01T12:00:00Z", "--fail-on-stale")
    assert code == 0 and "FRESH wiki" in text
    code, text = run("mcp-refresh", day[1], "--as-of", "2027-01-02T12:00:00Z",
                     "--fail-on", "high")  # fmt: skip
    assert code == 1 and "STALE wiki" in text and "REVIEW mailer / send" in text
    assert "Not known whether these changed: wiki" in text
    changes = json.loads(out.read_text(encoding="utf-8"))["changes"]
    names = sorted(path.name for path in Path(state).glob("0*"))
    runner.invoke(app, ["mcp-diff", *(str(Path(state) / name) for name in names),
                        "-o", str(out)])  # fmt: skip
    assert json.loads(out.read_text(encoding="utf-8")) == changes
    assert run("mcp-status", "--as-of", "2027-01-02T12:00:00Z")[0] == 0
    assert run("mcp-status", "--as-of", "2027-01-02T12:00:00Z", "--fail-on-stale")[0] == 1


def test_unusable_input_exits_with_2(tmp_path: Path) -> None:
    runner, state = CliRunner(), str(tmp_path / "state")
    for args in (["mcp-status"], ["mcp-refresh", "none.toml"], ["mcp-status", "--as-of", "x"]):
        result = runner.invoke(app, [*args, "--state", state])
        assert result.exit_code == 2, result.output
        assert "Traceback" not in result.output
