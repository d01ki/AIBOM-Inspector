"""SDK tools that act by themselves: no decorated function holds the operation."""

from __future__ import annotations

from pathlib import Path

import pytest

from aibom.drift import DriftKind, compare_scan_results
from aibom.impact import build_impact_paths
from aibom.models.entities import Prompt
from aibom.service import ScanResult, run_scan

INSTRUCTIONS = "AIBOM-IMPACT-001"
DIRECT = "AIBOM-IMPACT-002"
CONTENT = "AIBOM-IMPACT-003"

_PY = """\
from fastapi import FastAPI
import agents
from agents import (
    Agent, ApplyPatchTool, CodeInterpreterTool, ComputerTool, LocalShellTool, Runner,
    ShellTool, WebSearchTool,
)
from impl import browser, confirm, editor, run_shell, settings
app = FastAPI()
"""
_TS = """\
import {
  Agent, applyPatchTool, codeInterpreterTool, computerTool, run, shellTool, webSearchTool,
} from "@openai/agents";
import { computer, confirm, editor, shell, settings } from "./impl";
"""


def _scan(root: Path, files: dict[str, str]) -> ScanResult:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return run_scan(root)


def _py(
    root: Path, tools: str, *, before: str = "", instructions: str = '"Help."', top: str = ""
) -> ScanResult:
    source = (
        f"{_PY}{top}\n"
        + '@app.post("/c")\ndef c(q: str, fast: bool = False):\n'
        + "".join(f"    {line}\n" for line in before.splitlines())
        + f"    a = Agent(name='x', instructions={instructions}, tools=[{tools}])\n"
        + "    return Runner.run_sync(a, q)\n"
    )
    return _scan(root, {"app.py": source})


def _ts(
    root: Path, tools: str, *, before: str = "", instructions: str = '"Help."'
) -> ScanResult:
    source = (
        f"{_TS}{before}\n"
        + "export async function POST(req) {\n  const { q } = await req.json();\n"
        + f'  const a = new Agent({{ name: "x", instructions: {instructions},'
        + f" tools: [{tools}] }});\n  return run(a, q);\n}}\n"
    )
    return _scan(root, {"app/api/c/route.ts": source})


def _rules(result: ScanResult) -> dict[str, str]:
    return {
        f.rule_id: f.severity.value for f in result.findings if f.rule_id.startswith("AIBOM-")
    }


@pytest.mark.parametrize(
    ("tool", "severity"),
    [
        ("ShellTool(executor=run_shell)", "high"),
        ("ShellTool(run_shell)", "high"),
        ("agents.ShellTool(executor=run_shell)", "high"),
        ('ShellTool(executor=run_shell, environment={"type": "local", "skills": []})', "high"),
        ("ShellTool(executor=run_shell, environment=settings.env)", "high"),
        ("LocalShellTool(executor=run_shell)", "high"),
        ("ComputerTool(computer=browser)", "medium"),
        ("ApplyPatchTool(editor=editor)", "medium"),
        # What the approval depends on is not known until the call.
        ("ShellTool(executor=run_shell, needs_approval=confirm)", "high"),
        ("ShellTool(executor=run_shell, needs_approval=True, on_approval=confirm)", "high"),
        ("ShellTool(executor=run_shell, on_approval=confirm)", "high"),
        ("ComputerTool(computer=browser, on_safety_check=confirm)", "medium"),
        # A person approves every call.
        ("ShellTool(executor=run_shell, needs_approval=True)", "info"),
        ("ShellTool(executor=run_shell, needs_approval=True, on_approval=None)", "info"),
        ("ApplyPatchTool(editor=editor, needs_approval=True)", "info"),
    ],
)
def test_python_tool_acts_for_a_remote_user(tmp_path: Path, tool: str, severity: str) -> None:
    assert _rules(_py(tmp_path, tool)) == {DIRECT: severity}


@pytest.mark.parametrize(
    "tool",
    [
        'ShellTool(environment={"type": "container_auto"})',
        'ShellTool(environment={"type": "container_reference", "container_id": "c"})',
        "ShellTool(environment=settings.env)",  # not known to be local: no claim
        "ShellTool(**settings.shell)",
        "CodeInterpreterTool(tool_config=settings.code)",
        "WebSearchTool()",
    ],
)
def test_python_tool_that_does_not_act_on_this_host(tmp_path: Path, tool: str) -> None:
    assert _rules(_py(tmp_path, tool)) == {}


def test_a_class_of_the_same_name_is_not_the_sdk_tool(tmp_path: Path) -> None:
    top = "from mylib import ShellTool"
    assert _rules(_py(tmp_path, "ShellTool(executor=run_shell)", top=top)) == {}


@pytest.mark.parametrize(
    ("before", "tools", "severity"),
    [
        ("shell = ShellTool(executor=run_shell)", "shell", "high"),
        (
            "shell = ShellTool(executor=run_shell)\n"
            "if fast:\n    shell = ShellTool(executor=run_shell, needs_approval=True)",
            "shell",
            "high",
        ),
        ("shell = ShellTool(executor=run_shell, needs_approval=True)", "shell", "info"),
        ("shell = make()", "shell", "high"),
        ("", "make()", "high"),
        ("ok = True", "ShellTool(executor=run_shell, needs_approval=ok)", "info"),
        ('env = {"type": "container_auto"}', "ShellTool(environment=env)", None),
        ('env = {"type": "local"}', "ShellTool(executor=run_shell, environment=env)", "high"),
    ],
)
def test_python_tool_is_followed_to_its_constructor(
    tmp_path: Path, before: str, tools: str, severity: str | None
) -> None:
    top = "def make():\n    return ShellTool(executor=run_shell)\n"
    expected = {DIRECT: severity} if severity else {}
    assert _rules(_py(tmp_path, tools, before=before, top=top)) == expected


def test_python_tool_imported_from_another_module(tmp_path: Path) -> None:
    source = (
        _PY
        + "from tools import shell\n"
        + '@app.post("/c")\ndef c(q: str):\n'
        + "    return Runner.run_sync(Agent(name='x', instructions='Help.', tools=[shell]), q)\n"
    )
    tools = "from agents import ShellTool\nfrom impl import go\nshell = ShellTool(executor=go)\n"
    result = _scan(tmp_path, {"app.py": source, "tools.py": tools})
    assert _rules(result) == {DIRECT: "high"}
    [path] = [p for p in build_impact_paths(result.inventory) if p.path_class == "direct_input"]
    [capability] = path.capabilities
    assert capability.tool_name == "ShellTool"
    [evidence] = capability.source_evidence
    assert (evidence.file, evidence.line_start) == ("tools.py", 3)


def test_python_instructions_and_content_routes(tmp_path: Path) -> None:
    shell = "ShellTool(executor=run_shell)"
    steered = _py(tmp_path / "a", shell, instructions='"Help " + q')
    assert _rules(steered)[INSTRUCTIONS] == "critical"
    # Approval never lowers the instruction route.
    approved = _py(
        tmp_path / "b",
        "ShellTool(executor=run_shell, needs_approval=True)",
        instructions='"Help " + q',
    )
    assert _rules(approved)[INSTRUCTIONS] == "critical"
    both = _py(tmp_path / "c", f"WebSearchTool(), {shell}")
    assert _rules(both) == {DIRECT: "high", CONTENT: "high"}


def test_python_name_does_not_bind_another_tool(tmp_path: Path) -> None:
    """A variable called like a decorated tool elsewhere is not that tool."""
    other = "from agents import function_tool\n@function_tool\ndef shell(x: str):\n    return x\n"
    (tmp_path / "other.py").write_text(other, encoding="utf-8")
    result = _py(tmp_path, "shell", before="shell = ShellTool(executor=run_shell)")
    prompts = [e for e in result.inventory.entities if isinstance(e, Prompt) and e.capabilities]
    assert prompts and all(prompt.tool_refs == ["ShellTool"] for prompt in prompts)


@pytest.mark.parametrize(
    ("tool", "severity"),
    [
        ("shellTool({ shell })", "high"),
        ('shellTool({ shell, environment: { type: "local" } })', "high"),
        ("computerTool({ computer })", "medium"),
        ("applyPatchTool({ editor })", "medium"),
        ("shellTool({ shell, needsApproval: async () => confirm() })", "high"),
        ("shellTool({ shell, needsApproval: true, onApproval: confirm })", "high"),
        ("computerTool({ computer, onSafetyCheck: confirm })", "medium"),
        ("shellTool({ shell, needsApproval: true })", "info"),
        ("applyPatchTool({ editor, needsApproval: true })", "info"),
        ("computerTool({ computer, needsApproval: true })", "info"),
        ("made", "high"),
        ("make()", "high"),
        ('shellTool({ environment: { type: "container_auto" } })', None),
        ("shellTool({ environment: settings.env })", None),
        ("shellTool(settings.shell)", None),
        ("codeInterpreterTool()", None),
        ("webSearchTool()", None),
    ],
)
def test_ts_tool_acts_for_a_remote_user(
    tmp_path: Path, tool: str, severity: str | None
) -> None:
    before = (
        "const made = shellTool({ shell });\n"
        "function make() { return shellTool({ shell }); }"
    )
    expected = {DIRECT: severity} if severity else {}
    assert _rules(_ts(tmp_path, tool, before=before)) == expected


def test_ts_function_of_the_same_name_is_not_the_sdk_tool(tmp_path: Path) -> None:
    source = (
        'import { Agent, run } from "@openai/agents";\nimport { shellTool } from "mylib";\n'
        "export async function POST(req) {\n  const { q } = await req.json();\n"
        '  return run(new Agent({ name: "x", instructions: "Help.",'
        " tools: [shellTool({ shell })] }), q);\n}\n"
    )
    assert _rules(_scan(tmp_path, {"app/api/c/route.ts": source})) == {}


def test_ts_instructions_and_content_routes(tmp_path: Path) -> None:
    steered = _ts(tmp_path / "a", "shellTool({ shell })", instructions='"Help " + q')
    assert _rules(steered)[INSTRUCTIONS] == "critical"
    both = _ts(tmp_path / "b", "webSearchTool(), shellTool({ shell })")
    assert _rules(both) == {DIRECT: "high", CONTENT: "high"}
    prompt = next(
        e for e in both.inventory.entities if isinstance(e, Prompt) and e.capabilities
    )
    assert "shellTool" in prompt.tool_refs


def test_an_agent_the_operator_runs_is_not_reported(tmp_path: Path) -> None:
    source = _PY + (
        "a = Agent(name='x', instructions='Help.', tools=[ShellTool(executor=run_shell)])\n"
        'if __name__ == "__main__":\n    Runner.run_sync(a, input("> "))\n'
    )
    assert _rules(_scan(tmp_path, {"cli.py": source})) == {}


def test_ts_spread_settings_do_not_prove_approval(tmp_path: Path) -> None:
    """``...settings.shell`` may bring an ``onApproval`` that says yes to everything."""
    before = '"Help."'
    open_ended = "shellTool({ shell, needsApproval: true, ...settings.shell })"
    assert _rules(_ts(tmp_path / "a", open_ended, instructions=before)) == {DIRECT: "high"}
    hidden = "shellTool({ ...settings.shell })"
    assert _rules(_ts(tmp_path / "b", hidden, instructions=before)) == {}


def test_web_search_held_in_a_variable_is_external_content(tmp_path: Path) -> None:
    before = "search = WebSearchTool()\nshell = ShellTool(executor=run_shell)"
    result = _py(tmp_path, "search, shell", before=before)
    assert _rules(result) == {DIRECT: "high", CONTENT: "high"}


def test_drift_when_a_shell_is_added_and_when_it_starts_asking(tmp_path: Path) -> None:
    def scan(name: str, tool: str) -> ScanResult:
        return _py(tmp_path / name / "app", tool)

    chat = scan("chat", "WebSearchTool()")
    shell = scan("shell", "ShellTool(executor=run_shell)")
    asking = scan("asking", "ShellTool(executor=run_shell, needs_approval=True)")
    added = compare_scan_results(chat, shell)
    assert added.security_boundary_changed
    assert DriftKind.IMPACT_PATH_ADDED in {item.kind for item in added.changes}
    asks = compare_scan_results(shell, asking)
    assert not asks.security_boundary_changed
    assert DriftKind.IMPACT_PATH_REDUCED in {item.kind for item in asks.changes}


_MAKE = "export function makeAgent() {{\n  {body}\n}}\n"


@pytest.mark.parametrize(
    ("body", "severity"),
    [
        ("return new Agent({ name: 'x', instructions: 'Help.', tools: [SHELL] });", "high"),
        (
            "const a = new Agent({ name: 'x', instructions: 'Help.', tools: [SHELL] });"
            " return a;",
            "high",
        ),
        ("return new Agent({ name: 'x', instructions: 'Help.', tools: [] });", None),
        ("return new Other({ name: 'x', tools: [SHELL] });", None),
        ("return makeAgent();", None),  # recursion ends
    ],
)
@pytest.mark.parametrize("where", ["same", "other"])
@pytest.mark.parametrize("held", [False, True])
def test_ts_agent_built_by_a_function(
    tmp_path: Path, body: str, severity: str | None, where: str, held: bool
) -> None:
    """The shape of ``createShellAgent()`` in the SDK's own examples."""
    imports = 'import { Agent, run, shellTool } from "@openai/agents";\n'
    factory = _MAKE.format(body=body.replace("SHELL", "shellTool({ shell })"))
    agent = "agent" if held else "makeAgent()"
    route = (
        "export async function POST(req) {\n  const { q } = await req.json();\n"
        + ("  const agent = makeAgent();\n" if held else "")
        + f"  return run({agent}, q);\n}}\n"
    )
    files = (
        {"app/api/c/route.ts": imports + factory + route}
        if where == "same"
        else {
            "lib/agent.ts": imports + factory,
            "app/api/c/route.ts": imports
            + 'import { makeAgent } from "../../../lib/agent";\n'
            + route,
        }
    )
    assert _rules(_scan(tmp_path, files)) == ({DIRECT: severity} if severity else {})
