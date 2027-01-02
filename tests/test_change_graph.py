"""Tests for the map of two revisions."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from aibom.agent_security.analyzer import analyze
from aibom.agent_security.safeio import InputError
from aibom.change_graph import ChangeEdge, ChangeGraph, ChangeNode, Revision, compare_graphs
from aibom.mcp_manifest import DEFAULT_MCP_MANIFEST, find_mcp_manifest
from aibom.models.findings import Finding, RiskCategory, Severity
from aibom.service import run_scan

EXAMPLE = Path(__file__).parent.parent / "examples" / "change-graph"


def revision(root: Path) -> Revision:
    scan = run_scan(root)
    try:
        agents = analyze(root, scan.inventory)
    except InputError as exc:
        agents = str(exc)  # type: ignore[assignment]
    return Revision(scan=scan, agents=agents, mcp=find_mcp_manifest(root, DEFAULT_MCP_MANIFEST))


def compare(before: Path, after: Path) -> ChangeGraph:
    return compare_graphs(revision(before), revision(after))


def node(graph: ChangeGraph, kind: str, label: str) -> ChangeNode:
    [found] = [n for n in graph.nodes if n.type == kind and label in n.label]
    return found


def edges(graph: ChangeGraph, kind: str) -> dict[tuple[str, str], ChangeEdge]:
    names = {n.id: n.label.partition("@")[0] for n in graph.nodes}
    return {(names[e.source], names[e.target]): e for e in graph.edges if e.type == kind}


def copy(tmp_path: Path, name: str, source: str = "baseline") -> Path:
    shutil.copytree(EXAMPLE / source, tmp_path / name)
    return tmp_path / name


def project(tmp_path: Path, name: str, **files: str) -> Path:
    root = tmp_path / name
    root.mkdir()
    for file, text in files.items():
        (root / f"{file}.py").write_text(text, encoding="utf-8")
    return root


SUPPORT = "agent:support (app/agent.py)"
BILLING = "billing (app/billing.py)"


def test_an_agent_leads_to_model_tool_and_identity_with_evidence_of_both_sides() -> None:
    graph = compare(EXAMPLE / "baseline", EXAMPLE / "candidate")
    assert graph.status == "changed"
    for kind, old, new in (
        ("uses_model", "gpt-4.1", "gpt-4o"),
        ("invokes", "lookup_faq", "run_report"),
        ("runs_as", "aws:role/demo-orders-read", "aws:role/demo-orders-admin"),
    ):
        found = edges(graph, kind)
        gone, come = found[SUPPORT, old], found[SUPPORT, new]
        assert (gone.change, come.change) == ("removed", "added")
        assert gone.after is None and gone.before is not None and gone.before.evidence
        assert come.before is None and come.after is not None and come.after.evidence
    kept = edges(graph, "invokes")[SUPPORT, "read_order"]
    assert kept.change == "unchanged" and kept.before and kept.after
    changes = {c.title: (c.before, c.after) for c in node(graph, "agent", "support").changes}
    assert changes["Model"] == (["gpt-4.1"], ["gpt-4o"])
    assert changes["Runs as"] == (["aws:role/demo-orders-read"], ["aws:role/demo-orders-admin"])
    assert "Capability added" in changes


def test_every_item_cites_a_real_place_and_every_relation_has_both_ends() -> None:
    for name in ("baseline", "candidate", "unreadable"):
        graph = compare(EXAMPLE / "baseline", EXAMPLE / name)
        ids = [n.id for n in graph.nodes]
        assert len(ids) == len(set(ids))
        assert len({e.id for e in graph.edges}) == len(graph.edges)
        assert all(e.source in ids and e.target in ids for e in graph.edges)
        for item in [*graph.nodes, *graph.edges]:
            for side, root in ((item.before, "baseline"), (item.after, name)):
                if side is None:
                    continue
                assert side.evidence and side.evidence_total == len(side.evidence)
                for place in side.evidence:
                    lines = (EXAMPLE / root / place.file).read_text("utf-8").splitlines()
                    assert place.line is None or place.line <= len(lines)


def test_agents_that_hand_over_to_each_other_do_not_keep_it_from_ending(tmp_path: Path) -> None:
    graph = compare(EXAMPLE / "baseline", EXAMPLE / "candidate")
    found = edges(graph, "delegates_to")
    assert found[SUPPORT, BILLING].change == "unchanged"
    assert found[BILLING, SUPPORT].change == "added"
    ring = {
        f"a{i}": f"from agents import Agent\nfrom a{(i + 1) % 30} import x{(i + 1) % 30}\n"
        f'x{i} = Agent(name="X{i}", handoffs=[x{(i + 1) % 30}])\n'
        for i in range(30)
    }
    root = project(tmp_path, "ring", **ring)
    graph = compare(root, root)
    assert graph.status == "no_change"
    assert len(edges(graph, "delegates_to")) == 30


def test_the_same_revision_and_moved_lines_are_no_change(tmp_path: Path) -> None:
    moved = copy(tmp_path, "moved")
    for file in (moved / "app").iterdir():
        file.write_text("# moved\n\n\n" + file.read_text("utf-8"), encoding="utf-8")
    graph = compare(EXAMPLE / "baseline", moved)
    assert {i.change for i in [*graph.nodes, *graph.edges]} == {"unchanged"}
    # The code does not say what the remote MCP server offers.
    assert graph.status == "no_change_found"
    first = compare(EXAMPLE / "baseline", EXAMPLE / "candidate").model_dump_json()
    assert compare(EXAMPLE / "baseline", EXAMPLE / "candidate").model_dump_json() == first


@pytest.mark.parametrize("reverse", [False, True])
def test_a_file_that_cannot_be_analyzed_makes_nothing_added_or_removed(
    tmp_path: Path, reverse: bool
) -> None:
    broken = copy(tmp_path, "broken")
    with (broken / "app" / "agent.py").open("a", encoding="utf-8") as file:
        file.write("\ndef broken(:\n")
    sides = (broken, EXAMPLE / "baseline") if reverse else (EXAMPLE / "baseline", broken)
    graph = compare(*sides)
    assert graph.status == "review_required"
    assert not {"added", "removed", "changed"} & {i.change for i in [*graph.nodes, *graph.edges]}
    # Also not the identity, which only the manifest cites.
    role = node(graph, "identity", "demo-orders-read")
    assert role.change == "unconfirmed" and role.reason
    assert graph.incomplete["baseline" if reverse else "candidate"][0].startswith("app/agent.py")
    assert node(graph, "agent", "billing").change == "unchanged"


def test_a_handoff_to_an_agent_in_a_broken_file_is_not_removed(tmp_path: Path) -> None:
    broken = copy(tmp_path, "broken")
    (broken / "app" / "billing.py").write_text("def broken(:\n", encoding="utf-8")
    graph = compare(EXAMPLE / "baseline", broken)
    handoff = edges(graph, "delegates_to")[SUPPORT, BILLING]
    assert handoff.change == "unconfirmed" and handoff.reason
    assert graph.status == "review_required"


def test_a_configured_server_in_a_broken_file_is_not_removed(tmp_path: Path) -> None:
    before = EXAMPLE.parent / "mcp-tool-exposure" / "candidate"
    shutil.copytree(before, tmp_path / "after")
    (tmp_path / "after" / "servers" / "storage_server.py").write_text("def x(:\n", "utf-8")
    graph = compare(before, tmp_path / "after")
    # Only the configuration cites this relation, and it is still readable.
    assert edges(graph, "invokes")["mcp-config", "mcp-server"].change == "unconfirmed"
    assert not {"added", "removed"} & {i.change for i in [*graph.nodes, *graph.edges]}


@pytest.mark.parametrize("remote", [False, True])
def test_another_server_of_the_same_name_is_another_server(tmp_path: Path, remote: bool) -> None:
    before = EXAMPLE.parent / "mcp-tool-exposure" / "candidate"
    after = tmp_path / "after"
    shutil.copytree(before, after)
    agent = after / "app" / "agent.py"
    text = agent.read_text("utf-8")
    if remote:
        # Although the old server's code cannot be read any more.
        (after / "servers" / "storage_server.py").write_text("def x(:\n", "utf-8")
        old = 'params={"command": "python", "args": ["servers/storage_server.py"]}'
        assert old in text
        text = text.replace(old, 'params={"url": "https://mcp.example.com"}')
        text = text.replace("MCPServerStdio", "MCPServerSse")
    else:
        text = text.replace("servers/storage_server.py", "/opt/other_server.py")
    agent.write_text(text, "utf-8")
    graph = compare(before, after)
    assert node(graph, "mcp_server", "storage").change == "added"


def test_a_tool_list_that_cannot_be_read_removes_no_tool() -> None:
    graph = compare(EXAMPLE / "baseline", EXAMPLE / "unreadable")
    assert graph.status == "review_required"
    found = edges(graph, "invokes")
    assert {e.change for e in found.values()} == {"unconfirmed"}
    assert all(e.reason for e in found.values())


def test_tools_of_a_server_that_did_not_answer_are_not_removed(tmp_path: Path) -> None:
    silent = copy(tmp_path, "silent")
    shutil.copy(EXAMPLE / "unreadable" / DEFAULT_MCP_MANIFEST, silent / DEFAULT_MCP_MANIFEST)
    graph = compare(EXAMPLE / "baseline", silent)
    tool = node(graph, "tool", "search_tickets")
    assert (tool.change, tool.after) == ("unconfirmed", None)
    assert edges(graph, "served_by")["search_tickets", "tickets"].change == "unconfirmed"
    (silent / DEFAULT_MCP_MANIFEST).unlink()
    graph = compare(EXAMPLE / "baseline", silent)
    assert node(graph, "tool", "search_tickets").change == "unconfirmed"
    # The code still connects to the server.
    assert node(graph, "mcp_server", "tickets").change == "unchanged"
    data = json.loads((EXAMPLE / "baseline" / DEFAULT_MCP_MANIFEST).read_text("utf-8"))
    data["servers"][0]["tools"] = []
    (silent / DEFAULT_MCP_MANIFEST).write_text(json.dumps(data), encoding="utf-8")
    graph = compare(EXAMPLE / "baseline", silent)
    assert node(graph, "tool", "search_tickets").change == "removed"


def test_a_missing_identity_manifest_is_no_removed_identity(tmp_path: Path) -> None:
    bare = copy(tmp_path, "bare")
    (bare / "aibom-identity.yaml").unlink()
    graph = compare(EXAMPLE / "baseline", bare)
    assert node(graph, "identity", "demo-orders-read").change == "unconfirmed"
    agent = node(graph, "agent", "support")
    # What its policies allow is not known either.
    assert agent.change == "unconfirmed"
    assert not any(change.confirmed for change in agent.changes)
    assert "no identity manifest entry says what it runs as" in agent.notes


def test_agents_that_could_not_be_analyzed_are_not_new(tmp_path: Path) -> None:
    failed = copy(tmp_path, "failed")
    (failed / "aibom-identity.yaml").write_text("agents: 3\n", encoding="utf-8")
    side = revision(failed)
    assert isinstance(side.agents, str)
    for graph in (
        compare_graphs(revision(EXAMPLE / "baseline"), side),
        compare_graphs(side, revision(EXAMPLE / "baseline")),
    ):
        assert not {"added", "removed"} & {i.change for i in [*graph.nodes, *graph.edges]}
        assert graph.status == "review_required"


def test_an_unreadable_mcp_manifest_removes_nothing() -> None:
    side = revision(EXAMPLE / "baseline").model_copy(update={"mcp": "not valid JSON"})
    graph = compare_graphs(revision(EXAMPLE / "baseline"), side)
    assert node(graph, "tool", "search_tickets").change == "unconfirmed"


AGENT = """from agents import Agent, function_tool


@function_tool
def note(text: str) -> str:
    return text


helper = Agent(name="Helper", {model}tools=[note], instructions="Help the team with notes.")
"""


def test_a_model_that_cannot_be_read_is_not_a_removed_one(tmp_path: Path) -> None:
    known = project(tmp_path, "known", app=AGENT.format(model='model="gpt-4.1", '))
    hidden = project(tmp_path, "hidden", app=AGENT.format(model="model=pick(), "))
    absent = project(tmp_path, "absent", app=AGENT.format(model=""))
    graph = compare(known, hidden)
    assert edges(graph, "uses_model")["helper (app.py)", "gpt-4.1"].change == "unconfirmed"
    assert edges(graph, "flows_to")["agent-instructions", "gpt-4.1"].change == "unconfirmed"
    agent = node(graph, "agent", "helper")
    assert "its model could not be read from the code" in agent.notes
    assert agent.change == "unchanged"
    graph = compare(known, absent)
    assert edges(graph, "uses_model")["helper (app.py)", "gpt-4.1"].change == "removed"
    assert "the code states no model for it" in node(graph, "agent", "helper").notes


@pytest.mark.parametrize("gone", [False, True])
def test_a_tool_whose_code_is_not_found_is_not_another_tool(tmp_path: Path, gone: bool) -> None:
    app = (
        "from agents import Agent\nfrom tools import note\n\n"
        'helper = Agent(name="H", tools=[note], instructions="Help the team with notes.")\n'
    )
    tools = (
        "from agents import function_tool\n\n\n"
        "@function_tool\ndef note(x: str) -> str:\n    return x\n"
    )
    before = project(tmp_path, "before", app=app, tools=tools)
    after = project(tmp_path, "after", app=app, tools="def broken(:\n")
    if gone:
        (after / "tools.py").unlink()
    for sides in ((before, after), (after, before)):
        graph = compare(*sides)
        assert node(graph, "tool", "note").change == "unconfirmed"
        assert edges(graph, "invokes")["helper (app.py)", "note"].change == "unchanged"
        assert edges(graph, "invokes")["agent-instructions", "note"].change == "unconfirmed"
        assert graph.status == "review_required"


def test_a_plain_package_that_only_one_side_draws_is_not_new(tmp_path: Path) -> None:
    sides = []
    for name in ("old", "new"):
        (tmp_path / name).mkdir()
        (tmp_path / name / "requirements.txt").write_text("requests==2.0.0\n", encoding="utf-8")
        sides.append(revision(tmp_path / name))
    assert compare_graphs(*sides).nodes == []
    [package] = sides[1].scan.inventory.entities
    sides[1].scan.findings.append(
        Finding(rule_id="X", title="x", severity=Severity.HIGH, category=RiskCategory.INTEGRITY,
                description="x", remediation="x", entity_id=package.id)
    )
    [found] = compare_graphs(*sides).nodes
    assert (found.change, found.severity) == ("unchanged", "high")


def test_a_server_in_the_repository_is_one_node_with_its_recorded_tools(tmp_path: Path) -> None:
    root = tmp_path / "server"
    shutil.copytree(EXAMPLE.parent / "mcp-tool-exposure" / "candidate", root)
    manifest = {
        "schema_version": 1,
        "status": "complete",
        "servers": [{"name": "storage", "status": "complete",
                     "tools": [{"name": "read_asset", "inputSchema": {"type": "object"}}]}],
    }
    (root / DEFAULT_MCP_MANIFEST).write_text(json.dumps(manifest), encoding="utf-8")
    graph = compare(root, root)
    assert not [n for n in graph.nodes if n.type == "mcp_server"]
    tool = node(graph, "tool", "read_asset")
    assert tool.before is not None
    assert {e.file for e in tool.before.evidence} == {
        "servers/storage_server.py", DEFAULT_MCP_MANIFEST
    }
    assert ("agent:reviewer (app/agent.py)", "mcp-server") in edges(graph, "connects_to")
    assert ("mcp-server", "aws:role/demo-storage-mcp") in edges(graph, "runs_as")


def test_the_result_holds_no_prompt_text_description_or_local_path() -> None:
    text = compare(EXAMPLE / "baseline", EXAMPLE / "candidate").model_dump_json()
    for hidden in ("Help customers", "Include closed", str(EXAMPLE), "tickets.example.com"):
        assert hidden not in text
