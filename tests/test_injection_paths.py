"""AIBOM-IMPACT-002 and -003: input that steers an agent without owning its instructions.

IMPACT-001 needs untrusted input inside privileged instructions.  An agent with
a shell tool can also be steered by an ordinary user message (002) or by a page
it reads (003).  Every positive case has a negative twin: a user message on its
own is normal, and so is a tool that cannot do anything.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from typer.testing import CliRunner

from aibom.cli import app as cli
from aibom.drift import DriftChange, DriftReport, compare_scan_results
from aibom.graph import build_graph
from aibom.impact import ImpactPath, build_impact_paths, build_unresolved_impacts
from aibom.models.entities import Tool
from aibom.report.html import render_html
from aibom.service import ScanResult, run_scan

runner = CliRunner()

DIRECT = "AIBOM-IMPACT-002"
CONTENT = "AIBOM-IMPACT-003"

_PY = """\
from fastapi import FastAPI
from agents import Agent, Runner, WebSearchTool, function_tool
import httpx, os, requests, smtplib, subprocess, sys
app = FastAPI()
@function_tool
def sh(cmd: str):
    return subprocess.run(cmd, shell=True)
@function_tool(needs_approval=True)
def asked(cmd: str):
    return subprocess.run(cmd, shell=True)
@function_tool(needs_approval=lambda *a: False)
def maybe(cmd: str):
    return subprocess.run(cmd, shell=True)
@function_tool
def add(a: int, b: int):
    return a + b
@function_tool
def rm(path: str):
    os.remove(path)
@function_tool
def save(path: str, text: str):
    open(path, "w").write(text)
@function_tool
def read_page(url: str):
    page = requests.get(url, timeout=5)
    return page.text
@function_tool
async def read_page_async(url: str):
    async with httpx.AsyncClient() as client:
        page = await client.get(url)
        return page.text
@function_tool
def weather(city: str):
    return requests.get(f"https://api.weather.example/v1/{city}").text
@function_tool
def ping(url: str):
    requests.get(url)
    return "ok"
"""
_TS = """\
import { generateText, tool } from "ai";
import { openai } from "@ai-sdk/openai";
import { execSync } from "child_process";
const sh = tool({ execute: async ({ cmd }) => execSync(cmd).toString() });
const asked = tool({ needsApproval: true, execute: async ({ cmd }) => execSync(cmd) });
const add = tool({ execute: async ({ a, b }) => a + b });
const readPage = tool({
  execute: async ({ url }) => { const r = await fetch(url); return await r.text(); },
});
const weather = tool({
  execute: async ({ city }) => (await fetch(`https://api.example/${city}`)).json(),
});
"""


def _scan(root: Path, files: dict[str, str]) -> ScanResult:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return run_scan(root)


def _agent(tools: str, *, run: str = "Runner.run_sync(a, q)", instructions: str = '"Help."') -> str:
    return (
        _PY
        + '@app.post("/c")\ndef c(q: str):\n'
        + f"    a = Agent(name='x', instructions={instructions}, model='gpt-4o', tools=[{tools}])\n"
        + f"    return {run}\n"
    )


def _route(options: str) -> str:
    return (
        _TS
        + "export async function POST(req) {\n  const { q } = await req.json();\n"
        + f'  return generateText({{ model: openai("gpt-4o"), {options} }});\n}}\n'
    )


def _py(tmp_path: Path, source: str) -> ScanResult:
    return _scan(tmp_path, {"app.py": source})


def _ts(tmp_path: Path, options: str) -> ScanResult:
    return _scan(tmp_path, {"app/api/c/route.ts": _route(options)})


def _rules(result: ScanResult) -> dict[str, str]:
    return {
        f.rule_id: f.severity.value for f in result.findings if f.rule_id.startswith("AIBOM-")
    }


def _paths(result: ScanResult) -> list[ImpactPath]:
    return build_impact_paths(result.inventory)


# -- 002: a remote user's message --------------------------------------------


@pytest.mark.parametrize(
    "run",
    [
        "Runner.run_sync(a, q)",
        "Runner.run(a, input=q)",
        "Runner.run_streamed(starting_agent=a, input=q)",
        'Runner.run_sync(a, [{"role": "user", "content": q}])',
        'Runner.run_sync(Agent(name="y", instructions="Help.", tools=[sh]), f"Q: {q}")',
    ],
)
def test_python_user_message_reaches_a_shell_tool(tmp_path: Path, run: str) -> None:
    result = _py(tmp_path, _agent("sh", run=run))
    assert _rules(result) == {DIRECT: "high"}
    path = next(p for p in _paths(result) if p.path_class == "direct_input")
    assert path.evidence_level == "proven_static"
    assert path.impact_severity is not None and path.impact_severity.value == "critical"
    # The agent the message was sent to is a hop with its own location.
    assert "agent" in [node.role for node in path.nodes]
    assert "privileged_prompt" not in [node.role for node in path.nodes]


def test_python_agent_defined_in_another_module(tmp_path: Path) -> None:
    result = _scan(
        tmp_path,
        {
            "bot.py": _PY + "agent = Agent(name='x', instructions='Help.', tools=[sh])\n",
            "app.py": (
                "from fastapi import FastAPI\nfrom agents import Runner\nfrom bot import agent\n"
                "app = FastAPI()\n@app.post('/c')\nasync def c(q: str):\n"
                "    return await Runner.run(agent, q)\n"
            ),
        },
    )
    assert _rules(result) == {DIRECT: "high"}
    [path] = _paths(result)
    assert path.cross_file is True
    agent = next(node for node in path.nodes if node.role == "agent")
    assert agent.file == "bot.py"


@pytest.mark.parametrize(
    ("source", "why"),
    [
        (_agent("add"), "the tool does nothing"),
        (_agent(""), "no tool"),
        (_agent("sh", run='Runner.run_sync(a, "hi")'), "constant message"),
        (_agent("sh", run="Runner.run_sync(a, sys.argv[1])"), "the operator's own machine"),
        (_agent("sh", run="Runner.run_sync(other, q)"), "another agent"),
    ],
)
def test_python_ordinary_agents_are_not_reported(tmp_path: Path, source: str, why: str) -> None:
    assert _rules(_py(tmp_path, source)) == {}, why


@pytest.mark.parametrize(
    ("tools", "severity"), [("rm", "medium"), ("save", "low"), ("rm, sh", "high")]
)
def test_severity_is_one_step_below_instructions(
    tmp_path: Path, tools: str, severity: str
) -> None:
    assert _rules(_py(tmp_path, _agent(tools))) == {DIRECT: severity}


def test_owned_instructions_are_reported_once(tmp_path: Path) -> None:
    result = _py(tmp_path, _agent("sh", instructions="q"))
    assert _rules(result) == {"AIBOM-IMPACT-001": "critical"}


@pytest.mark.parametrize(
    "options",
    [
        'system: "Help.", prompt: q, tools: { sh }',
        'messages: [{ role: "user", content: q }], tools: { sh }',
    ],
)
def test_ts_user_message_reaches_a_shell_tool(tmp_path: Path, options: str) -> None:
    result = _ts(tmp_path, options)
    assert _rules(result) == {DIRECT: "high"}
    assert _paths(result)[0].evidence_level == "proven_static"


@pytest.mark.parametrize(
    "options",
    [
        'system: "Help.", prompt: q, tools: { add }',
        'system: "Help.", prompt: q',
        'system: "Help.", prompt: "hi", tools: { sh }',
        'system: "Help.", prompt: process.argv[2], tools: { sh }',
    ],
)
def test_ts_ordinary_calls_are_not_reported(tmp_path: Path, options: str) -> None:
    assert _rules(_ts(tmp_path, options)) == {}


def test_ts_openai_agents_run(tmp_path: Path) -> None:
    source = """\
import { Agent, run, tool } from "@openai/agents";
import { execSync } from "child_process";
const sh = tool({ name: "sh", execute: async ({ cmd }) => execSync(cmd).toString() });
const agent = new Agent({ name: "x", instructions: "Help.", tools: [sh] });
export async function POST(req) {
  const { q } = await req.json();
  return run(agent, MESSAGE);
}
"""
    hit = _scan(tmp_path / "a", {"app/api/c/route.ts": source.replace("MESSAGE", "q")})
    assert _rules(hit) == {DIRECT: "high"}
    clean = _scan(tmp_path / "b", {"app/api/c/route.ts": source.replace("MESSAGE", '"hi"')})
    assert _rules(clean) == {}


def test_steerable_tool_state(tmp_path: Path) -> None:
    def state(result: ScanResult, name: str) -> str:
        return next(
            e.state
            for e in result.inventory.entities
            if isinstance(e, Tool) and e.tool_name == name
        )

    assert state(_py(tmp_path / "a", _agent("sh")), "sh") == "potentially_reachable"
    assert state(_py(tmp_path / "b", _agent("asked")), "asked") == "bound"
    local = _agent("sh", run="Runner.run_sync(a, sys.argv[1])")
    assert state(_py(tmp_path / "c", local), "sh") == "bound"


# -- approval -----------------------------------------------------------------


def test_required_approval_is_shown_but_does_not_gate(tmp_path: Path) -> None:
    result = _py(tmp_path, _agent("asked"))
    assert _rules(result) == {DIRECT: "info"}
    assert "approval" in next(f for f in result.findings if f.rule_id == DIRECT).description
    # Another tool without approval decides the severity.
    assert _rules(_py(tmp_path / "b", _agent("asked, sh"))) == {DIRECT: "high"}


def test_conditional_approval_is_not_trusted(tmp_path: Path) -> None:
    assert _rules(_py(tmp_path, _agent("maybe"))) == {DIRECT: "high"}


def test_approval_does_not_lower_owned_instructions(tmp_path: Path) -> None:
    result = _py(tmp_path, _agent("asked", instructions="q"))
    assert _rules(result) == {"AIBOM-IMPACT-001": "critical"}


@pytest.mark.parametrize(
    ("options", "severity"),
    [
        ("prompt: q, tools: { asked }", "info"),
        ('prompt: q, tools: { sh }, toolApproval: { sh: "user-approval" }', "info"),
        ('prompt: q, tools: { sh }, toolApproval: { other: "user-approval" }', "high"),
        ("prompt: q, tools: { sh }, toolApproval: { sh: decide }", "high"),
    ],
)
def test_ts_approval(tmp_path: Path, options: str, severity: str) -> None:
    assert _rules(_ts(tmp_path, options)) == {DIRECT: severity}


# -- 003: content the agent reads ---------------------------------------------


@pytest.mark.parametrize("reader", ["read_page", "read_page_async", "WebSearchTool()"])
def test_python_page_reader_next_to_a_shell(tmp_path: Path, reader: str) -> None:
    source = _agent(f"sh, {reader}", run='Runner.run_sync(a, "daily report")')
    result = _py(tmp_path, source)
    assert _rules(result) == {CONTENT: "high"}
    [path] = _paths(result)
    assert path.path_class == "external_content"
    assert any("attacker" in item for item in path.limitations)
    assert all(e.file and e.line_start for e in path.source_evidence)


def test_page_reader_through_a_helper(tmp_path: Path) -> None:
    source = _agent("sh, via", run='Runner.run_sync(a, "hi")').replace(
        '@app.post("/c")',
        "def load(link):\n    return requests.get(link).text\n"
        "@function_tool\ndef via(url: str):\n    body = load(url)\n    return body[:100]\n"
        '@app.post("/c")',
    )
    assert _rules(_py(tmp_path, source)) == {CONTENT: "high"}


@pytest.mark.parametrize(
    ("tools", "why"),
    [
        ("sh, weather", "the host is fixed"),
        ("sh, ping", "the page is not returned"),
        ("read_page, add", "nothing dangerous to steer"),
        ("read_page", "reading alone"),
        ("asked", "no reader"),
    ],
)
def test_python_harmless_combinations(tmp_path: Path, tools: str, why: str) -> None:
    source = _agent(tools, run='Runner.run_sync(a, "hi")')
    assert _rules(_py(tmp_path, source)) == {}, why


@pytest.mark.parametrize("reader", ["readPage", "webSearch: openai.tools.webSearch({})"])
def test_ts_page_reader_next_to_a_shell(tmp_path: Path, reader: str) -> None:
    result = _ts(tmp_path, f'system: "Help.", prompt: "hi", tools: {{ sh, {reader} }}')
    assert _rules(result) == {CONTENT: "high"}


@pytest.mark.parametrize("tools", ["sh, weather", "readPage, add", "readPage"])
def test_ts_harmless_combinations(tmp_path: Path, tools: str) -> None:
    result = _ts(tmp_path, f'system: "Help.", prompt: "hi", tools: {{ {tools} }}')
    assert _rules(result) == {}


def test_user_and_page_are_two_ways_in(tmp_path: Path) -> None:
    result = _py(tmp_path, _agent("sh, read_page"))
    assert _rules(result) == {DIRECT: "high", CONTENT: "high"}


def test_content_of_a_url_the_user_chose(tmp_path: Path) -> None:
    result = _py(tmp_path, _agent("sh", run="Runner.run_sync(a, requests.get(q).text)"))
    assert _rules(result) == {CONTENT: "high"}
    [path] = _paths(result)
    assert path.evidence_level == "potential"


def test_answer_of_a_fixed_host_is_not_a_page_the_user_chose(tmp_path: Path) -> None:
    run = 'Runner.run_sync(a, requests.get(f"https://api.example/{q}").text)'
    result = _py(tmp_path, _agent("sh", run=run))
    assert _rules(result) == {DIRECT: "high"}
    [path] = _paths(result)
    assert path.evidence_level == "potential"


def test_ts_content_of_a_url_the_user_chose(tmp_path: Path) -> None:
    options = "prompt: await (await fetch(q)).text(), tools: { sh }"
    assert _rules(_ts(tmp_path, options)) == {CONTENT: "high"}


def test_fixed_page_stays_unresolved_and_says_why(tmp_path: Path) -> None:
    source = _agent(
        "sh", run='Runner.run_sync(a, "hi")', instructions='requests.get("https://e.example").text'
    )
    result = _py(tmp_path, source)
    assert _rules(result) == {}
    [path] = build_unresolved_impacts(result.inventory)
    assert any("external_content" in item for item in path.limitations)


# -- drift --------------------------------------------------------------------


def _drift(tmp_path: Path, before: str, after: str) -> DriftReport:
    return compare_scan_results(_py(tmp_path / "a", before), _py(tmp_path / "b", after))


def _kinds(report: DriftReport, prefix: str = "impact_path") -> dict[str, DriftChange]:
    return {c.kind.value: c for c in report.changes if c.kind.value.startswith(prefix)}


def test_shell_added_to_a_chat_agent_gates(tmp_path: Path) -> None:
    report = _drift(tmp_path, _agent("add"), _agent("add, sh"))
    assert _kinds(report)["impact_path_added"].severity.value == "high"
    assert report.security_boundary_changed is True
    assert sum(c.severity.rank >= 3 for c in report.changes) == 1, report.changes
    args = ["diff", str(tmp_path / "a"), str(tmp_path / "b"), "--fail-on", "high"]
    assert runner.invoke(cli, args).exit_code == 1


def test_same_paths_do_not_drift(tmp_path: Path) -> None:
    shifted = "\n\n" + _agent("sh, read_page")
    assert _drift(tmp_path, _agent("sh, read_page"), shifted).changes == []


def test_moving_input_out_of_the_instructions_is_a_reduction(tmp_path: Path) -> None:
    before = _agent("sh", instructions="q", run='Runner.run_sync(a, "hi")')
    report = _drift(tmp_path, before, _agent("sh"))
    kinds = _kinds(report)
    assert set(kinds) == {"impact_path_removed", "impact_path_reduced"}
    assert kinds["impact_path_reduced"].severity.value == "info"
    assert report.security_boundary_changed is False
    args = ["diff", str(tmp_path / "a"), str(tmp_path / "b"), "--fail-on", "low"]
    assert runner.invoke(cli, args).exit_code == 0


def test_a_fix_does_not_hide_a_wider_tool_surface(tmp_path: Path) -> None:
    before = _agent("rm", instructions="q", run='Runner.run_sync(a, "hi")')
    report = _drift(tmp_path, before, _agent("rm, sh"))
    assert _kinds(report)["impact_path_added"].severity.value == "high"


def test_a_fix_does_not_hide_another_agent(tmp_path: Path) -> None:
    second = (
        '@app.post("/d")\ndef d(q: str):\n'
        "    b = Agent(name='y', instructions='Help.', tools=[sh])\n"
        "    return Runner.run_sync(b, {})\n"
    )
    before = _agent("sh", instructions="q", run='Runner.run_sync(a, "hi")') + second.format('"hi"')
    after = _agent("sh", run='Runner.run_sync(a, "hi")') + second.format("q")
    assert _kinds(_drift(tmp_path, before, after))["impact_path_added"].severity.value == "high"


def test_removing_approval_gates_and_adding_it_does_not(tmp_path: Path) -> None:
    asked = _agent("asked")
    free = asked.replace("@function_tool(needs_approval=True)", "@function_tool")
    removed = _drift(tmp_path / "r", asked, free)
    assert _kinds(removed)["impact_path_changed"].severity.value == "high"
    added = _drift(tmp_path / "a", free, asked)
    assert _kinds(added)["impact_path_reduced"].severity.value == "info"
    assert added.security_boundary_changed is False


def test_adding_approval_to_owned_instructions_is_not_a_regression(tmp_path: Path) -> None:
    asked = _agent("asked", instructions="q")
    free = asked.replace("@function_tool(needs_approval=True)", "@function_tool")
    assert set(_kinds(_drift(tmp_path, free, asked))) == {"impact_path_reduced"}


def test_page_reader_added_next_to_a_shell(tmp_path: Path) -> None:
    run = 'Runner.run_sync(a, "hi")'
    report = _drift(tmp_path, _agent("sh", run=run), _agent("sh, read_page", run=run))
    assert _kinds(report)["impact_path_added"].severity.value == "high"


# -- output -------------------------------------------------------------------


def test_reports_do_not_call_a_user_message_privileged(tmp_path: Path) -> None:
    result = _py(tmp_path, _agent("sh, read_page"))
    graph = build_graph(result.inventory, result.findings)
    routes = [path["route_label"] for path in graph["impact_paths"]]
    assert sorted(routes) == ["external content", "user message"]
    html = render_html(result.inventory, result.findings, result.score)
    assert "user message" in html and "external content" in html
    assert "privileged instructions -&gt;" not in html


# -- found in public agent repositories ----------------------------------------


@pytest.mark.parametrize(
    ("imports", "decorator"),
    [
        ("from agents.decorators import tool", "@tool"),
        ("from agents.decorators import function_tool as ft", "@ft"),
        ("from agents import decorators", "@decorators.tool"),
        ("from agents.tool import function_tool as ft", "@ft"),
    ],
)
def test_every_name_of_the_sdk_tool_decorator(
    tmp_path: Path, imports: str, decorator: str
) -> None:
    def source(line: str) -> str:
        return _agent("sh").replace(
            "@function_tool\ndef sh", f"{imports}\n{line}\ndef sh"
        )

    assert _rules(_py(tmp_path / "a", source(decorator))) == {DIRECT: "high"}
    approved = source(f"{decorator}(needs_approval=True)")
    assert _rules(_py(tmp_path / "b", approved)) == {DIRECT: "info"}


def test_unrelated_tool_decorator_is_not_the_sdk_one(tmp_path: Path) -> None:
    source = _agent("sh").replace("@function_tool\ndef sh", "from mylib import tool\n@tool\ndef sh")
    assert _rules(_py(tmp_path, source)) == {}


def test_bun_spawn_is_command_execution(tmp_path: Path) -> None:
    def scan(name: str, argument: str) -> dict[str, str]:
        source = _route('prompt: q, tools: { bun }').replace(
            "const add",
            f'const bun = tool({{ execute: async (i) => Bun.spawn({argument}) }});\nconst add',
        )
        return _rules(_scan(tmp_path / name, {"app/api/c/route.ts": source}))

    assert scan("a", '["bash", "-c", i.command]') == {DIRECT: "high"}
    assert scan("b", '["uptime"]') == {}


_OPTIONS = """\
export async function POST(req) {
  const { q } = await req.json();
  return ask(ARGUMENT);
}
async function ask(opts) {
  return generateText({ model: openai("gpt-4o"), system: opts.system, prompt: opts.message });
}
"""


@pytest.mark.parametrize(
    ("argument", "privileged"),
    [
        ('{ system: "Help.", message: q }', False),
        ('{ system: "Help.", message: q, nested: { system: q } }', False),
        ('{ system: "Help." + q, message: "hi" }', True),
        ('{ system: "Help.", message: "hi", ...q }', True),
        ("q", True),
    ],
)
def test_ts_option_properties_are_told_apart(
    tmp_path: Path, argument: str, privileged: bool
) -> None:
    source = _TS + _OPTIONS.replace("ARGUMENT", argument)
    rules = _rules(_scan(tmp_path, {"app/api/c/route.ts": source}))
    assert ("AIBOM-PROMPT-004" in rules) is privileged, rules


@pytest.mark.parametrize(
    ("body", "privileged"),
    [
        ('const o = { system: "Help.", message: q };', False),
        ('const o = { system: q, message: "hi" };', True),
        ('const o = { system: "Help.", message: "hi" }; o.system = q;', None),
        ('let o = { system: "Help." }; if (q) o = { system: q };', True),
        ('const o = { message: q };', False),
    ],
)
def test_ts_properties_of_a_local_object(
    tmp_path: Path, body: str, privileged: bool | None
) -> None:
    source = _TS + (
        "export async function POST(req) {\n  const { q } = await req.json();\n"
        f"  {body}\n"
        '  return generateText({ model: openai("gpt-4o"), system: o.system });\n}\n'
    )
    result = _scan(tmp_path, {"app/api/c/route.ts": source})
    assert ("AIBOM-PROMPT-004" in _rules(result)) is (privileged is True)
    if privileged is None:
        prompt = next(e for e in result.inventory.entities if e.type.value == "prompt")
        assert getattr(prompt, "user_controlled", False) is None


@pytest.mark.parametrize(
    ("body", "privileged"),
    [
        ('o = {"system": "Help.", "message": q}', False),
        ('o = {"system": q, "message": "hi"}', True),
        ('o = {"system": "Help.", **json.loads(q)}', True),
    ],
)
def test_python_dictionary_keys_are_told_apart(
    tmp_path: Path, body: str, privileged: bool
) -> None:
    source = _agent("add", instructions='o["system"]', run='Runner.run_sync(a, "hi")').replace(
        "def c(q: str):\n", f"def c(q: str):\n    {body}\n"
    )
    rules = _rules(_py(tmp_path, "import json\n" + source))
    assert ("AIBOM-PROMPT-004" in rules) is privileged, rules


@pytest.mark.parametrize(
    ("name", "reported"),
    [
        ("src/client.test.ts", False),
        ("src/client.spec.tsx", False),
        ("src/__tests__/client.ts", False),
        ("src/client.ts", True),
        ("src/latest.ts", True),
        ("src/test.config.ts", True),
    ],
)
def test_ts_test_files_next_to_the_source(tmp_path: Path, name: str, reported: bool) -> None:
    text = 'const c = new OpenAI({ apiKey: "s3ssion-fixture-value-01" });\n'
    result = _scan(tmp_path, {name: 'import OpenAI from "openai";\n' + text})
    assert ("TDR-007" in {f.rule_id for f in result.findings}) is reported


@pytest.mark.parametrize(
    ("name", "reported"), [("pkg/client_test.py", False), ("pkg/contest.py", True)]
)
def test_python_test_files_next_to_the_source(
    tmp_path: Path, name: str, reported: bool
) -> None:
    text = 'import openai\nc = openai.OpenAI(api_key="s3ssion-fixture-value-01")\n'
    result = _scan(tmp_path, {name: text})
    assert ("TDR-007" in {f.rule_id for f in result.findings}) is reported


@pytest.mark.parametrize(
    ("argument", "privileged"),
    [('{ system: "Help.", message: q }', False), ('{ system: q, message: "hi" }', True)],
)
@pytest.mark.parametrize(
    "body",
    [
        "async function ask({ system, message }) {\n",
        "async function ask(opts) {\n  const { system, message } = opts;\n",
    ],
)
def test_ts_destructured_options(
    tmp_path: Path, body: str, argument: str, privileged: bool
) -> None:
    source = (
        _TS
        + "export async function POST(req) {\n  const { q } = await req.json();\n"
        + f"  return ask({argument});\n}}\n{body}"
        + '  return generateText({ model: openai("gpt-4o"), system, prompt: message });\n}\n'
    )
    rules = _rules(_scan(tmp_path, {"app/api/c/route.ts": source}))
    assert ("AIBOM-PROMPT-004" in rules) is privileged, rules


@pytest.mark.parametrize(
    ("pattern", "privileged"),
    [
        ("{ system: s }", False),
        ("{ message: s }", True),
        ("{ message, ...s }", True),  # the rest may hold anything: stays with the object
        ("{ other: { s } }", True),
        ("{ system: s = message }", True),
    ],
)
def test_ts_destructuring_that_is_not_plain_keeps_the_object(
    tmp_path: Path, pattern: str, privileged: bool
) -> None:
    source = _TS + (
        "export async function POST(req) {\n  const { q } = await req.json();\n"
        '  const o = { system: "Help.", message: q };\n'
        f"  const {pattern} = o;\n"
        '  return generateText({ model: openai("gpt-4o"), system: s });\n}\n'
    )
    rules = _rules(_scan(tmp_path, {"app/api/c/route.ts": source}))
    assert ("AIBOM-PROMPT-004" in rules) is privileged, rules


@pytest.mark.parametrize(("command", "reported"), [("config.cmd", False), ("config[cmd]", True)])
def test_ts_property_name_is_not_the_parameter(
    tmp_path: Path, command: str, reported: bool
) -> None:
    source = _route("prompt: q, tools: { fixed }").replace(
        "const add",
        'const config = { cmd: "uptime" };\n'
        f"const fixed = tool({{ execute: async ({{ cmd }}) => execSync({command}) }});\nconst add",
    )
    rules = _rules(_scan(tmp_path, {"app/api/c/route.ts": source}))
    assert (DIRECT in rules) is reported


@pytest.mark.parametrize(
    ("name", "reported"),
    [
        ("src/client.test.ts", True),
        ("src/__tests__/client.ts", True),
        ("pkg/client_test.py", True),
        ("tests/client.ts", False),  # a test directory is out of scope, as before
        ("tests/client.test.ts", False),
    ],
)
def test_a_real_key_format_is_reported_in_a_test_beside_the_source(
    tmp_path: Path, name: str, reported: bool
) -> None:
    key = "sk-proj-" + "FAKE" * 10
    result = _scan(tmp_path, {name: f'c = OpenAI(api_key="{key}")\n'})
    assert ("TDR-007" in {f.rule_id for f in result.findings}) is reported
    assert key not in result.inventory.model_dump_json()
