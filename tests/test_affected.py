"""The reverse search: what uses a model, an MCP server, an SDK or a dataset."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aibom.affected import (
    AffectedReport,
    UnknownStart,
    UsageEdge,
    UsageGraph,
    UsageNode,
    affected_by,
    start_points,
    usage_graph,
)
from aibom.agent_security.analyzer import analyze
from aibom.agent_security.models import SecEvidence
from aibom.change_graph import Revision
from aibom.cli import app
from aibom.mcp_manifest import DEFAULT_MCP_MANIFEST, find_mcp_manifest
from aibom.models.entities import Model
from aibom.models.model_facts import FactStatus, ModelFact
from aibom.service import run_scan

ROOT = Path(__file__).parents[1]
EXAMPLE = ROOT / "examples" / "change-graph" / "baseline"
FIXTURES = ROOT / "tests" / "fixtures"
COMMIT = "0123456789abcdef0123456789abcdef01234567"

AGENTS = """from agents import Agent

second = Agent(name="Second", instructions="b", model="gpt-4.1-mini", handoffs=[])
first = Agent(name="First", instructions="a", model="gpt-4.1", handoffs=[second])
"""


def _graph(root: Path) -> UsageGraph:
    scan = run_scan(root)
    return usage_graph(
        Revision(
            scan=scan,
            agents=analyze(root, scan.inventory, display_target="t"),
            mcp=find_mcp_manifest(root, DEFAULT_MCP_MANIFEST),
        ),
        root,
    )


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def _found(report: AffectedReport) -> dict[tuple[str, str], tuple[bool, bool]]:
    return {(item.type, item.label): (item.direct, item.certain) for item in report.items}


# -- the four starts -------------------------------------------------------------------


def test_a_model_is_followed_through_a_handoff_to_the_agent_that_hands_over() -> None:
    report = affected_by(_graph(EXAMPLE), "model:gpt-4.1-mini")
    assert _found(report) == {
        ("agent", "billing (app/billing.py)"): (True, True),
        ("prompt", "agent-instructions@app/billing.py:8"): (True, True),
        ("file", "app/billing.py"): (True, True),
        ("agent", "agent:support (app/agent.py)"): (False, True),
        ("file", "app/agent.py"): (False, True),
    }
    assert report.counts == {"total": 5, "direct": 3, "indirect": 2, "assumed": 0}
    support = next(i for i in report.items if i.label.startswith("agent:support"))
    assert [(s.user, s.relation, s.used) for s in support.path] == [
        ("billing (app/billing.py)", "uses_model", "gpt-4.1-mini"),
        ("agent:support (app/agent.py)", "delegates_to", "billing (app/billing.py)"),
    ]
    assert [[e.ref() for e in s.evidence] for s in support.path] == [
        ["app/billing.py:5"], ["app/agent.py:30"]
    ]
    assert report.status == "affected" and report.complete


def test_an_mcp_server_is_followed_to_its_tools_and_its_agents() -> None:
    found = _found(affected_by(_graph(EXAMPLE), "mcp:tickets"))
    assert found == {
        ("agent", "agent:support (app/agent.py)"): (True, True),
        ("tool", "search_tickets"): (True, True),
        ("file", "app/agent.py"): (True, True),
    }


def test_an_sdk_is_followed_through_a_package_that_needs_it() -> None:
    report = affected_by(_graph(FIXTURES / "impact-demo"), "sdk:openai")
    found = _found(report)
    assert found[("package", "openai-agents")] == (True, True)
    assert found[("file", "app.py")] == (False, True)
    assert found[("agent", "agent (app.py)")] == (False, True)
    agent = next(i for i in report.items if i.type == "agent")
    assert [s.evidence[0].file for s in agent.path] == ["uv.lock", "app.py"]


def test_a_dataset_is_followed_to_the_file_that_loads_it(tmp_path: Path) -> None:
    _write(tmp_path, {
        "train.py": 'from datasets import load_dataset\n\ndata = load_dataset("acme/tickets")\n',
        "other.py": 'from datasets import load_dataset\n\ndata = load_dataset("acme/orders")\n',
    })
    report = affected_by(_graph(tmp_path), "dataset:acme/tickets")
    assert _found(report) == {("file", "train.py"): (True, True)}
    # The place is cited once, although two detectors saw it.
    assert [e.ref() for e in report.items[0].path[0].evidence] == ["train.py:3"]


def test_a_model_trained_on_a_dataset_is_only_possibly_affected(tmp_path: Path) -> None:
    """The publisher's claim is no evidence in the code."""
    _write(tmp_path, {"serve.py": (
        "from transformers import AutoModel\n\n"
        'model = AutoModel.from_pretrained("acme/small")\n'
    )})
    scan = run_scan(tmp_path)
    model = next(e for e in scan.inventory.entities if isinstance(e, Model))
    model.datasets = ["acme/tickets"]
    model.facts["datasets"] = ModelFact(status=FactStatus.REPORTED, source="model card")
    graph = usage_graph(Revision(scan=scan, agents="not run"), tmp_path)
    report = affected_by(graph, "dataset:acme/tickets")
    assert _found(report) == {
        ("model", "acme/small"): (True, False), ("file", "serve.py"): (False, False)
    }
    assert report.status == "possibly_affected"
    assert "publisher" in (report.items[0].path[0].assumption or "")


def test_an_adapter_is_affected_by_its_base_model(tmp_path: Path) -> None:
    _write(tmp_path, {
        "adapter/adapter_model.safetensors": "x",
        "adapter/adapter_config.json": '{\n  "base_model_name_or_path": "acme/base"\n}\n',
    })
    report = affected_by(_graph(tmp_path), "model:acme/base")
    assert _found(report) == {("model", "adapter/adapter_model.safetensors"): (True, True)}
    assert report.items[0].path[0].evidence[0].ref() == "adapter/adapter_config.json:2"


# -- versions --------------------------------------------------------------------------


@pytest.fixture
def versions(tmp_path: Path) -> UsageGraph:
    def call(revision: str) -> str:
        return ("from transformers import AutoModel\n\n"
                f'model = AutoModel.from_pretrained("acme/small"{revision})\n')

    return _graph(_write(tmp_path, {
        "fixed.py": call(f', revision="{COMMIT}"'),
        "branch.py": call(', revision="main"'),
        "open.py": call(""),
        "computed.py": "import os\n" + call(', revision=os.environ["REV"]'),
    }))


def test_a_version_leaves_out_the_calls_that_ask_for_another(versions: UsageGraph) -> None:
    found = _found(affected_by(versions, "model:acme/small@main"))
    assert found == {
        ("file", "branch.py"): (True, True),
        ("file", "open.py"): (True, False),
        ("file", "computed.py"): (True, False),
    }


def test_a_branch_may_point_to_the_commit_in_question(versions: UsageGraph) -> None:
    report = affected_by(versions, f"model:acme/small@{COMMIT}")
    assert _found(report)[("file", "fixed.py")] == (True, True)
    assert _found(report)[("file", "branch.py")] == (True, False)
    why = {i.label: i.path[0].assumption for i in report.items}
    assert why["branch.py"] == "main may point to this version"
    assert why["open.py"] == "the call states no version"


def test_without_a_version_every_call_counts(versions: UsageGraph) -> None:
    assert affected_by(versions, "model:acme/small").counts == {
        "total": 4, "direct": 4, "indirect": 0, "assumed": 0
    }


def test_a_version_nobody_asks_for_is_an_error_that_lists_the_stated_ones(tmp_path: Path) -> None:
    graph = _graph(_write(tmp_path, {
        "requirements.txt": "transformers==4.40.0\n",
        "app.py": "import transformers\n",
    }))
    assert affected_by(graph, "sdk:transformers@4.40.0").counts["assumed"] == 0
    with pytest.raises(UnknownStart, match=r"version 5\.0 of transformers; stated: 4\.40\.0"):
        affected_by(graph, "sdk:transformers@5.0")


def test_a_package_without_an_exact_version_is_only_possible(tmp_path: Path) -> None:
    graph = _graph(_write(tmp_path, {
        "requirements.txt": "transformers>=4.0\n", "app.py": "import transformers\n",
    }))
    report = affected_by(graph, "sdk:transformers@4.40.0")
    assert _found(report) == {("file", "app.py"): (True, False)}


def test_the_version_of_an_sdk_is_not_cut_from_a_scoped_name(tmp_path: Path) -> None:
    graph = _graph(_write(tmp_path, {
        "package.json": '{"dependencies": {"@ai-sdk/openai": "1.0.0"}}\n',
        "app.ts": 'import { openai } from "@ai-sdk/openai";\n',
    }))
    for start in ("sdk:@ai-sdk/openai", "sdk:@ai-sdk/openai@1.0.0"):
        assert ("file", "app.ts") in _found(affected_by(graph, start)), start


# -- what must not be claimed ----------------------------------------------------------


def test_a_model_used_through_another_sdk_does_not_carry_the_search_over(tmp_path: Path) -> None:
    """One model component, two files; only one of them imports the SDK."""
    graph = _graph(_write(tmp_path, {
        "requirements.txt": "openai==1.0.0\nlitellm==1.0.0\n",
        "direct.py": (
            "from openai import OpenAI\n\nclient = OpenAI()\n"
            'client.chat.completions.create(model="gpt-4o", messages=[])\n'
        ),
        "agents_app.py": AGENTS.replace("gpt-4.1-mini", "gpt-4o"),
    }))
    found = _found(affected_by(graph, "sdk:openai"))
    assert ("file", "direct.py") in found and ("model", "gpt-4o") in found
    assert ("file", "agents_app.py") not in found
    # The call in direct.py is a user; the agent of the other file is not.
    assert {label for kind, label in found if kind == "agent"} == {"unnamed agent (direct.py)"}
    users = _found(affected_by(graph, "model:gpt-4o"))
    assert ("agent", "second (agents_app.py)") in users


def test_things_that_are_only_in_one_file_are_possible_not_certain() -> None:
    graph = _graph(FIXTURES / "vulnerable-ai-app")
    found = _found(affected_by(graph, "model:mistralai/Mistral-7B-Instruct-v0.2"))
    assert found[("file", "agent.py")] == (True, True)
    assert found[("agent", "agent@agent.py:8")] == (True, False)


def test_a_folder_named_like_the_sdk_makes_the_import_an_assumption(tmp_path: Path) -> None:
    files = {"requirements.txt": "openai-agents==0.2.0\n", "app.py": "from agents import run\n"}
    graph = _graph(_write(tmp_path, files))
    assert _found(affected_by(graph, "sdk:openai-agents")) == {("file", "app.py"): (True, True)}
    graph = _graph(_write(tmp_path, {"agents/__init__.py": "def run(): ...\n"}))
    assert _found(affected_by(graph, "sdk:openai_agents")) == {("file", "app.py"): (True, False)}


def test_tests_are_left_out_and_said_so(tmp_path: Path) -> None:
    call = 'from transformers import AutoModel\n\nm = AutoModel.from_pretrained("acme/{}")\n'
    graph = _graph(_write(tmp_path, {
        "app.py": call.format("a"), "tests/test_a.py": call.format("a"),
        "tests/test_b.py": call.format("b"),
    }))
    assert _found(affected_by(graph, "model:acme/a")) == {("file", "app.py"): (True, True)}
    with pytest.raises(UnknownStart, match="only in tests, examples or docs"):
        affected_by(graph, "model:acme/b")


@pytest.mark.parametrize(
    ("start", "message"),
    [("gpt-4.1", "a start is"), ("agent:x", "a start is"), ("model:", "a start is"),
     ("model:nope", "no model named nope"), ("dataset:gpt-4.1", "no dataset named"),
     ("sdk:anyio", "not a known AI SDK")],
)
def test_an_unknown_start_is_an_error_not_an_empty_result(start: str, message: str) -> None:
    with pytest.raises(UnknownStart, match=message):
        affected_by(_graph(FIXTURES / "impact-demo"), start)


# -- what is not known -----------------------------------------------------------------


def test_an_agent_whose_model_cannot_be_read_is_listed_as_not_known(tmp_path: Path) -> None:
    graph = _graph(_write(tmp_path, {
        "app.py": AGENTS,
        "more.py": (
            "from agents import Agent\nfrom config import pick\n\n"
            'third = Agent(name="Third", instructions="c", model=pick())\n'
            'fourth = Agent(name="Fourth", instructions="d")\n'
        ),
    }))
    report = affected_by(graph, "model:gpt-4.1")
    assert not report.complete
    unknown = {gap.label: gap.reason for gap in report.not_known}
    assert any("third" in label.lower() for label in unknown)
    assert "the code states no model for it" in unknown.values()
    assert all(gap.evidence for gap in report.not_known)


def test_an_agent_that_is_affected_anyway_is_not_listed_as_not_known(tmp_path: Path) -> None:
    graph = _graph(_write(tmp_path, {"app.py": AGENTS.replace(', model="gpt-4.1"', "")}))
    report = affected_by(graph, "model:gpt-4.1-mini")
    assert ("agent", "first (app.py)") in _found(report)
    # Its prompt is: no line says which model that call goes to.
    assert [gap.label for gap in report.not_known] == ["agent-instructions@app.py:4"]


@pytest.mark.parametrize(
    ("manifest", "declared", "source", "line"),
    [
        ("go.mod", "module x\n\nrequire github.com/sashabaranov/go-openai v1.20.0\n", "main.go",
         'import (\n\t"github.com/sashabaranov/go-openai"\n)\n'),
        ("Cargo.toml", '[dependencies]\nasync-openai = "0.20.0"\n', "main.rs",
         "\nuse async_openai::Client;\n"),
    ],
)
def test_other_languages_import_an_sdk_too(
    tmp_path: Path, manifest: str, declared: str, source: str, line: str
) -> None:
    graph = _graph(_write(tmp_path, {manifest: declared, source: line}))
    (point,) = start_points(graph)
    report = affected_by(graph, point.ref)
    assert _found(report) == {("file", source): (True, True)}
    assert report.items[0].path[0].evidence[0].line == 2


def test_a_file_that_was_not_analyzed_makes_the_answer_incomplete(tmp_path: Path) -> None:
    graph = _graph(_write(tmp_path, {"app.py": AGENTS, "broken.py": "def (:\n"}))
    report = affected_by(graph, "model:gpt-4.1")
    assert report.incomplete == ["broken.py: not analyzed"] and not report.complete


# -- limits and cycles -----------------------------------------------------------------


def _made(edges: list[tuple[str, str, str | None]]) -> UsageGraph:
    names = dict.fromkeys(name for source, target, _ in edges for name in (target, source))
    return UsageGraph(
        nodes={
            name: UsageNode(
                id=name, type="model" if name == "m" else "agent", label=name,
                kind="model" if name == "m" else None,
            )
            for name in names
        },
        edges=[
            UsageEdge(
                source=source, target=target, type="uses", assumption=why,
                evidence=[SecEvidence(file="a.py", line=1, kind="ast")],
            )
            for source, target, why in edges
        ],
    )


def test_a_cycle_ends_and_every_user_is_listed_once() -> None:
    ring = [(f"a{n}", f"a{(n + 1) % 30}", None) for n in range(30)]
    graph = _made([("a0", "m", None), ("a5", "a5", None), ("m", "a3", None), *ring])
    report = affected_by(graph, "model:m", max_depth=50)
    assert report.counts["total"] == 30 == len({item.id for item in report.items})
    assert not report.truncated


def test_the_depth_limit_is_reported_with_what_is_left() -> None:
    graph = _made([("a", "m", None), ("b", "a", None), ("c", "a", None), ("d", "b", None)])
    report = affected_by(graph, "model:m", max_depth=1)
    assert [item.label for item in report.items] == ["a"]
    assert [cut.model_dump() for cut in report.truncated] == [
        {"limit": "depth", "value": 1, "left": 2}
    ]
    assert not report.complete
    # Nothing is left behind a limit that is just deep enough.
    assert affected_by(graph, "model:m", max_depth=3).truncated == []


def test_the_item_limit_is_reported_with_what_is_left() -> None:
    graph = _made([(f"a{n}", "m", None) for n in range(5)])
    report = affected_by(graph, "model:m", max_items=3)
    assert len(report.items) == 3
    assert [cut.model_dump() for cut in report.truncated] == [
        {"limit": "items", "value": 3, "left": 2}
    ]
    assert affected_by(graph, "model:m", max_items=5).truncated == []


def test_a_proven_path_is_preferred_to_a_shorter_assumed_one() -> None:
    graph = _made([("a", "m", None), ("b", "a", None), ("b", "m", "a guess")])
    report = affected_by(graph, "model:m")
    b = next(item for item in report.items if item.label == "b")
    assert b.certain and len(b.path) == 2
    graph = _made([("a", "m", "a guess"), ("b", "a", None)])
    assert [item.certain for item in affected_by(graph, "model:m").items] == [False, False]


# -- the command -----------------------------------------------------------------------


def test_the_command_lists_the_starts_and_writes_the_result(tmp_path: Path) -> None:
    runner = CliRunner()
    listed = runner.invoke(app, ["affected", str(EXAMPLE)])
    assert listed.exit_code == 0 and "mcp:tickets" in listed.output
    out = tmp_path / "out.json"
    done = runner.invoke(app, [
        "affected", str(EXAMPLE), "--from", "model:gpt-4.1-mini", "--max-depth", "1",
        "-o", str(out),
    ])
    assert done.exit_code == 0, done.output
    assert "Stopped at the limit of 1 steps; at least 1 more" in done.output
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["counts"]["total"] == 3 and data["truncated"][0]["limit"] == "depth"
    assert str(EXAMPLE) not in out.read_text(encoding="utf-8")


def test_the_command_fails_on_an_unknown_start_and_a_missing_folder(tmp_path: Path) -> None:
    runner = CliRunner()
    for arguments in ([str(EXAMPLE), "--from", "model:nope"], [str(tmp_path / "none")]):
        result = runner.invoke(app, ["affected", *arguments])
        assert result.exit_code == 2 and "error:" in result.output


def test_the_start_points_are_stable_and_state_their_versions(versions: UsageGraph) -> None:
    (point,) = [p for p in start_points(versions) if p.kind == "model"]
    assert point.ref == "model:acme/small" and point.versions == [COMMIT, "main"]
