"""One form for what agents can do, and what changed in it between two revisions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aibom.agent_security.analyzer import analyze
from aibom.capability import AgentProfile, agent_capabilities
from aibom.capability_drift import CapabilityDriftReport, compare_capabilities
from aibom.cli import app
from aibom.service import run_scan

HEAD = """import os
import subprocess
import boto3
from agents import Agent, Runner, function_tool

s3 = boto3.client("s3")
"""
READ = 's3.get_object(Bucket="assets", Key="a/" + key)'
WRITE = 's3.put_object(Bucket="assets", Key="a/" + key, Body=b"x")'


def tool(name: str, body: str, decorator: str = "@function_tool") -> str:
    return f'\n{decorator}\ndef {name}(key: str) -> str:\n    """Tool."""\n    return {body}\n'


def agent(tools: str, variable: str = "helper") -> str:
    return (
        f'\n{variable} = Agent(name="{variable}", instructions="Help.", tools=[{tools}])\n'
    )


def write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def profiles(root: Path) -> list[AgentProfile]:
    inventory = run_scan(root).inventory
    return agent_capabilities(inventory, analyze(root, inventory))


def compare(
    tmp_path: Path, before: str | dict[str, str], after: str | dict[str, str], name: str = "app.py"
) -> CapabilityDriftReport:
    sides = []
    for label, files in (("before", before), ("after", after)):
        root = write(tmp_path / label, {name: files} if isinstance(files, str) else files)
        inventory = run_scan(root).inventory
        sides.append((inventory, analyze(root, inventory)))
    return compare_capabilities(sides[0][0], sides[1][0], sides[0][1], sides[1][1])


def kinds(report: CapabilityDriftReport) -> list[str]:
    return sorted(change.kind for change in report.changes)


# -- the common form ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("body", "effect"),
    [
        (READ, "READ"),
        (WRITE, "WRITE"),
        ('s3.delete_object(Bucket="assets", Key=key)', "DELETE"),
        ("subprocess.run(key, shell=True)", "EXECUTE"),
        ('open(key, "w").write("x")', "WRITE"),
        ("os.remove(key)", "DELETE"),
        ("__import__('requests') and requests.post(key)", "NETWORK"),
    ],
)
def test_operations_get_one_classification(tmp_path: Path, body: str, effect: str) -> None:
    source = HEAD + "import requests\n" + tool("act", body) + agent("act")
    [profile] = profiles(write(tmp_path, {"app.py": source}))
    [found] = profile.tools
    assert {item.effect.value for item in found.capabilities} == {effect}
    assert all(item.evidence[0].file == "app.py" for item in found.capabilities)
    assert all(item.evidence[0].line for item in found.capabilities)


def test_a_mail_is_an_export_and_a_handoff_a_delegation(tmp_path: Path) -> None:
    source = (
        HEAD
        + "import smtplib\nsmtp = smtplib.SMTP('mail.example')\n"
        + tool("mail", 'smtp.sendmail("a@example.com", key, "x")')
        + agent("mail")
        + 'lead = Agent(name="lead", instructions="Lead.", handoffs=[helper])\n'
    )
    found = {
        (profile.name, item.effect.value)
        for profile in profiles(write(tmp_path, {"app.py": source}))
        for entry in profile.tools
        for item in entry.capabilities
    }
    assert ("lead", "DELEGATE") in found
    assert ("helper", "EXPORT") in found


def test_a_tool_without_a_recognized_operation_claims_none(tmp_path: Path) -> None:
    source = HEAD + tool("echo", "key") + agent("echo")
    [profile] = profiles(write(tmp_path, {"app.py": source}))
    assert [(item.name, item.capabilities) for item in profile.tools] == [("echo", [])]


def test_the_sources_of_a_permission_stay_apart() -> None:
    [profile] = profiles(Path("examples/agent-privilege-drift/candidate"))
    write_tool = next(item for item in profile.tools if item.name == "publish_review")
    permission = write_tool.capabilities[0].permission
    assert permission is not None
    assert permission.declared.state == "granted"
    assert permission.possible.state == "potentially_allowed"
    assert permission.declared.evidence[0].pointer
    # No account was asked and no log was read, whatever the policy says.
    assert permission.effective.state == "not_checked"
    assert permission.observed.state == "not_checked"


def test_without_a_policy_nothing_is_said_about_the_permission(tmp_path: Path) -> None:
    source = HEAD + tool("act", READ) + agent("act")
    [profile] = profiles(write(tmp_path, {"app.py": source}))
    permission = profile.tools[0].capabilities[0].permission
    assert permission is not None
    assert permission.declared.state == "not_supplied"
    assert permission.possible.state == "unknown"


# -- read to write -------------------------------------------------------------------


def test_read_to_write_is_one_change_of_its_own_kind(tmp_path: Path) -> None:
    before = HEAD + tool("act", READ) + agent("act")
    report = compare(tmp_path, before, before.replace(READ, WRITE))
    [change] = report.changes
    assert change.kind == "access_changed"
    assert change.direction == "expanded"
    assert change.before == ["READ s3:GetObject on at most arn:aws:s3:::assets/a/*"]
    assert change.after == ["WRITE s3:PutObject on at most arn:aws:s3:::assets/a/*"]
    assert change.confirmed and change.gates
    assert change.before_evidence[0].file == change.after_evidence[0].file == "app.py"


def test_write_to_read_is_a_reduction_and_does_not_gate(tmp_path: Path) -> None:
    before = HEAD + tool("act", WRITE) + agent("act")
    [change] = compare(tmp_path, before, before.replace(WRITE, READ)).changes
    assert change.kind == "access_changed"
    # It can no longer write, but it can now read what it could not.
    assert change.direction == "changed"
    [change] = compare(
        tmp_path / "2",
        HEAD + tool("act", f"({READ}, {WRITE})") + agent("act"),
        HEAD + tool("act", READ) + agent("act"),
    ).changes
    assert (change.kind, change.direction, change.gates) == ("access_changed", "reduced", False)


def test_a_new_operation_with_the_same_effect_is_an_addition(tmp_path: Path) -> None:
    before = HEAD + 'sm = boto3.client("secretsmanager")\n' + tool("act", READ) + agent("act")
    after = before.replace(READ, f"({READ}, sm.get_secret_value(SecretId=key))")
    [change] = compare(tmp_path, before, after).changes
    assert (change.kind, change.severity) == ("capability_added", "high")


def test_typescript_operations_are_compared_too(tmp_path: Path) -> None:
    source = """import { generateText, tool } from "ai";
import { execSync } from "node:child_process";
import { writeFileSync } from "node:fs";
export async function POST(req: Request) {
  const { message } = await req.json();
  return generateText({
    model: "gpt-4.1",
    prompt: message,
    tools: { act: tool({ execute: async ({ key }) => BODY }) },
  });
}
"""
    report = compare(
        tmp_path,
        source.replace("BODY", 'writeFileSync(key, "x")'),
        source.replace("BODY", "execSync(key)"),
        "route.ts",
    )
    [change] = report.changes
    assert (change.kind, change.severity) == ("access_changed", "critical")


# -- target --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("old", "new", "kind", "gates"),
    [
        ('"a/" + key', "key", "scope_widened", True),
        ("key", '"a/" + key', "scope_narrowed", False),
        ('"a/" + key', '"b/" + key', "scope_changed", True),
        ('"a/one"', '"a/" + key', "scope_widened", True),
    ],
)
def test_the_target_has_changes_of_its_own(
    tmp_path: Path, old: str, new: str, kind: str, gates: bool
) -> None:
    source = HEAD + tool("act", 's3.get_object(Bucket="assets", Key=KEY)') + agent("act")
    [change] = compare(tmp_path, source.replace("KEY", old), source.replace("KEY", new)).changes
    assert (change.kind, change.gates) == (kind, gates)


def test_a_target_that_cannot_be_read_asks_for_a_review(tmp_path: Path) -> None:
    before = HEAD + tool("act", READ) + agent("act")
    after = before.replace('Bucket="assets"', "Bucket=key")
    [change] = compare(tmp_path, before, after).changes
    assert (change.kind, change.reason) == ("review_required", "target_unresolved")
    assert not change.confirmed and not change.gates


def _policy(resource: str) -> dict[str, str]:
    source = HEAD + tool("act", READ) + agent("act")
    return {
        "app.py": source,
        "aibom-identity.yaml": (
            'schema_version: 1\nagents:\n  - agent_ref: "agent:mapped"\n'
            '    source: "app.py:helper"\n    identity_ref: "aws:role/demo"\n'
            'identities:\n  - id: "aws:role/demo"\n    provider: aws\n'
            '    policies: ["iam/p.json"]\n    provenance: "explicit_manifest"\n'
        ),
        "iam/p.json": json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {"Effect": "Allow", "Action": "s3:GetObject", "Resource": resource}
                ],
            }
        ),
    }


def test_a_wider_grant_for_the_same_code_is_shown(tmp_path: Path) -> None:
    report = compare(
        tmp_path, _policy("arn:aws:s3:::assets/*"), _policy("arn:aws:s3:::*")
    )
    [change] = report.changes
    assert (change.kind, change.direction) == ("grant_widened", "expanded")
    assert change.after == ["arn:aws:s3:::*"]


def test_a_new_grant_is_a_change_of_the_permission(tmp_path: Path) -> None:
    report = compare(
        tmp_path, _policy("arn:aws:s3:::other/*"), _policy("arn:aws:s3:::assets/*")
    )
    [change] = report.changes
    assert (change.kind, change.direction) == ("permission_changed", "expanded")
    assert change.before == ["no_matching_allow_in_supplied_policies"]
    assert change.after == ["potentially_allowed"]


# -- approval ------------------------------------------------------------------------

ASKS = "@function_tool(needs_approval=True)"
MAYBE = "@function_tool(needs_approval=lambda *_: True)"


@pytest.mark.parametrize(
    ("old", "new", "kind"),
    [
        (ASKS, "@function_tool", "approval_weakened"),
        (ASKS, "@function_tool(needs_approval=False)", "approval_weakened"),
        (ASKS, MAYBE, "approval_weakened"),
        ("@function_tool", ASKS, "approval_strengthened"),
        (ASKS, "@function_tool(**OPTIONS)", "review_required"),
        ("@function_tool", "@function_tool(needs_approval=False)", None),
    ],
)
def test_approval_has_changes_of_its_own(
    tmp_path: Path, old: str, new: str, kind: str | None
) -> None:
    source = HEAD + "import settings\nOPTIONS = settings.load()\n"
    report = compare(
        tmp_path,
        source + tool("act", "subprocess.run(key, shell=True)", old) + agent("act"),
        source + tool("act", "subprocess.run(key, shell=True)", new) + agent("act"),
    )
    assert kinds(report) == ([kind] if kind else [])
    for change in report.changes:
        assert change.gates is (kind == "approval_weakened")


def test_approval_of_a_tool_without_a_known_operation(tmp_path: Path) -> None:
    report = compare(
        tmp_path,
        HEAD + tool("act", "key", ASKS) + agent("act"),
        HEAD + tool("act", "key") + agent("act"),
    )
    assert kinds(report) == ["approval_weakened"]


def test_an_operation_added_to_a_tool_does_not_change_its_approval(tmp_path: Path) -> None:
    source = HEAD + tool("act", "key") + agent("act")
    report = compare(
        tmp_path, source, source.replace("return key", "return subprocess.run(key)")
    )
    assert kinds(report) == ["capability_added"]


TS_AGENT = """import { Agent, run, tool } from "@openai/agents";
import { execSync } from "node:child_process";
const act = tool({
  name: "act",
  APPROVAL
  execute: async ({ key }) => execSync(key).toString(),
});
const helper = new Agent({ name: "helper", instructions: "Help.", tools: [act] });
export async function main(input: string) { return run(helper, input); }
"""


def test_typescript_approval(tmp_path: Path) -> None:
    report = compare(
        tmp_path,
        TS_AGENT.replace("APPROVAL", "needsApproval: true,"),
        TS_AGENT.replace("APPROVAL", "needsApproval: async () => false,"),
        "agent.ts",
    )
    [change] = report.changes
    assert (change.kind, change.before, change.after) == (
        "approval_weakened",
        ["required"],
        ["conditional"],
    )


# -- nothing changed -----------------------------------------------------------------


def test_order_and_line_numbers_are_no_change(tmp_path: Path) -> None:
    one, two = tool("one", READ), tool("two", "subprocess.run(key)")
    first, second = agent("one, two", "first"), agent("two", "second")
    report = compare(
        tmp_path,
        HEAD + one + two + first + second,
        HEAD + "\n\n# moved\n" + two + one + second + first.replace("one, two", "two, one"),
    )
    assert report.changes == []
    assert report.status == "no_change"


def test_reordered_unnamed_agents_are_no_change(tmp_path: Path) -> None:
    def call(name: str) -> str:
        return f'\nRunner.run_sync(Agent(name="x", instructions="I.", tools=[{name}]), "hi")\n'

    tools = HEAD + tool("one", READ) + tool("two", "subprocess.run(key)")
    report = compare(
        tmp_path, tools + call("one") + call("two"), tools + "\n" + call("two") + call("one")
    )
    assert report.changes == []


def test_a_moved_file_is_no_change(tmp_path: Path) -> None:
    source = HEAD + tool("act", WRITE) + agent("act")
    report = compare(tmp_path, {"app.py": source}, {"src/service/app.py": source})
    assert report.changes == []


def test_a_manifest_that_names_the_agent_does_not_make_it_another(tmp_path: Path) -> None:
    files = _policy("arn:aws:s3:::assets/*")
    report = compare(tmp_path, {"app.py": files["app.py"]}, files)
    # The policy is new information, so the baseline is what is not known.
    assert kinds(report) == ["review_required"]


# -- not enough evidence ---------------------------------------------------------------


def test_a_removal_in_a_file_that_no_longer_parses_is_not_an_improvement(tmp_path: Path) -> None:
    source = HEAD + tool("act", WRITE) + agent("act")
    report = compare(tmp_path, source, source + "\ndef broken(:\n")
    assert set(kinds(report)) == {"review_required"}
    assert report.status == "review_required"
    assert not any(change.gates for change in report.changes)


def test_a_tool_whose_code_no_longer_parses_is_not_an_improvement(tmp_path: Path) -> None:
    files = {
        "app.py": HEAD + "from tools import act\n" + agent("act"),
        "tools.py": HEAD + tool("act", WRITE),
    }
    after = files | {"tools.py": files["tools.py"] + "\ndef broken(:\n"}
    assert set(kinds(compare(tmp_path, files, after))) == {"review_required"}


def test_an_addition_is_not_confirmed_when_the_baseline_was_not_read(tmp_path: Path) -> None:
    source = HEAD + tool("act", WRITE) + agent("act")
    report = compare(tmp_path, source + "\ndef broken(:\n", source)
    assert set(kinds(report)) == {"review_required"}


def test_a_tool_list_that_is_built_at_run_time_asks_for_a_review(tmp_path: Path) -> None:
    source = HEAD + "import registry\n" + tool("act", WRITE)
    dynamic = 'helper = Agent(name="helper", instructions="H.", tools=registry.load())\n'
    report = compare(tmp_path, source + agent("act"), source + dynamic)
    assert set(kinds(report)) == {"review_required"}
    assert "tool_list_unresolved" in {change.reason for change in report.changes}
    # Still unreadable on both sides: nothing new to say, but it is counted.
    report = compare(tmp_path / "2", source + dynamic, source + "\n" + dynamic)
    assert report.changes == []
    assert report.status == "no_change_found"
    assert report.incomplete


def test_a_removed_tool_is_a_removal_when_all_was_read(tmp_path: Path) -> None:
    source = HEAD + tool("one", READ) + tool("two", WRITE)
    [change] = compare(tmp_path, source + agent("one, two"), source + agent("one")).changes
    assert (change.kind, change.direction, change.tool) == ("capability_removed", "reduced", "two")


def test_a_new_tool_without_a_known_operation_is_not_called_harmless(tmp_path: Path) -> None:
    source = HEAD + tool("one", READ) + tool("echo", "key")
    [change] = compare(tmp_path, source + agent("one"), source + agent("one, echo")).changes
    assert change.kind == "tool_added"
    assert not change.gates
    assert "no operation was recognized" in change.description


# -- examples and CLI -------------------------------------------------------------------


def test_mcp_exposure_example() -> None:
    root = Path("examples/mcp-tool-exposure")
    sides = []
    for name in ("baseline", "candidate"):
        inventory = run_scan(root / name).inventory
        sides.append((inventory, analyze(root / name, inventory)))
    report = compare_capabilities(sides[0][0], sides[1][0], sides[0][1], sides[1][1])
    added = {c.tool for c in report.changes if c.kind == "capability_added"}
    assert {"purge_asset", "run_maintenance"} <= added
    # The server and the agent that uses it are one change, not two.
    assert len([c for c in report.changes if c.tool == "purge_asset"]) == 1


def test_cli_shows_writes_and_gates(tmp_path: Path) -> None:
    source = HEAD + tool("act", READ) + agent("act")
    old = write(tmp_path / "old", {"app.py": source})
    new = write(tmp_path / "new", {"app.py": source.replace(READ, WRITE)})
    output = tmp_path / "drift.json"
    args = ["diff", str(old), str(new), "--capabilities", "-o", str(output)]
    result = CliRunner().invoke(app, args)
    assert result.exit_code == 0, result.output
    assert "access changed" in result.output
    data = json.loads(output.read_text(encoding="utf-8"))["capabilities"]
    assert data["status"] == "changed"
    assert data["kind_counts"]["access_changed"] == 1
    assert str(tmp_path) not in json.dumps(data)
    assert CliRunner().invoke(app, [*args, "--fail-on", "high"]).exit_code == 1
    assert CliRunner().invoke(app, [*args, "--fail-on", "critical"]).exit_code == 0


def test_cli_without_the_option_is_as_before(tmp_path: Path) -> None:
    source = HEAD + tool("act", READ) + agent("act")
    old = write(tmp_path / "old", {"app.py": source})
    new = write(tmp_path / "new", {"app.py": source.replace(READ, WRITE)})
    output = tmp_path / "drift.json"
    args = ["diff", str(old), str(new), "-o", str(output), "--fail-on", "high"]
    assert CliRunner().invoke(app, args).exit_code == 0
    assert "capabilities" not in json.loads(output.read_text(encoding="utf-8"))


@pytest.mark.parametrize(
    ("tools", "kind", "gates"),
    [
        ("one, two", "capability_added", True),
        ("one, ShellTool(executor=two)", "capability_added", True),
        ("one, HostedMCPTool(tool_config={})", "review_required", False),
    ],
)
def test_an_agent_without_instructions_is_compared_too(
    tmp_path: Path, tools: str, kind: str, gates: bool
) -> None:
    source = (
        HEAD
        + "from agents import HostedMCPTool, ShellTool\n"
        + tool("one", READ)
        + tool("two", "subprocess.run(key)")
    )
    line = 'helper = Agent(name="helper", tools=[{}])\n'
    report = compare(tmp_path, source + line.format("one"), source + line.format(tools))
    assert [(change.kind, change.gates) for change in report.changes] == [(kind, gates)]


def test_a_tool_that_the_application_runs_itself_asks_for_a_review(tmp_path: Path) -> None:
    source = """import { generateText, tool } from "ai";
export async function POST(req: Request) {
  const { message } = await req.json();
  return generateText({ model: "gpt-4.1", prompt: message, tools: { TOOLS } });
}
"""
    report = compare(
        tmp_path,
        source.replace("TOOLS", ""),
        source.replace("TOOLS", 'pay: tool({ description: "Pay" })'),
        "route.ts",
    )
    assert [(c.kind, c.tool, c.reason) for c in report.changes] == [
        ("review_required", "pay", "tool_unresolved")
    ]


@pytest.mark.parametrize(
    ("revision", "expected", "status"),
    [
        ("candidate", ["access_changed", "approval_weakened"], "changed"),
        ("unreadable", ["review_required", "review_required"], "review_required"),
        ("fixed", [], "no_change"),
    ],
)
def test_the_bundled_example(revision: str, expected: list[str], status: str) -> None:
    root = Path("examples/capability-drift")
    sides = []
    for name in ("baseline", revision):
        scan = run_scan(root / name)
        sides.append((scan.inventory, analyze(root / name, scan.inventory)))
    report = compare_capabilities(sides[0][0], sides[1][0], sides[0][1], sides[1][1])
    assert (kinds(report), report.status) == (expected, status)


TOOLS = HEAD + tool("one", READ) + tool("two", "subprocess.run(key)") + tool("three", WRITE)


def test_a_tool_list_that_becomes_readable_confirms_no_addition(tmp_path: Path) -> None:
    source = TOOLS + "import registry\n"
    dynamic = 'helper = Agent(name="helper", instructions="H.", tools=registry.load())\n'
    [change] = compare(tmp_path, source + dynamic, source + agent("two")).changes
    assert (change.kind, change.reason) == ("review_required", "tool_list_unresolved")


def test_an_unnamed_agent_that_did_not_change_is_matched_first(tmp_path: Path) -> None:
    def call(names: str) -> str:
        return f'\nRunner.run_sync(Agent(name="x", instructions="I.", tools=[{names}]), "hi")\n'

    report = compare(
        tmp_path,
        TOOLS + call("one, two") + call("one"),
        TOOLS + call("one, two, three") + call("one, two"),
    )
    # The second agent gained two tools; the first is still there as it was.
    assert [(c.agent, c.kind, c.tool) for c in report.changes] == [
        ("unnamed agent 1 (app.py)", "capability_added", "two"),
        ("unnamed agent 1 (app.py)", "capability_added", "three"),
    ]


def test_an_agent_that_moved_and_changed_is_still_the_same(tmp_path: Path) -> None:
    source = HEAD + tool("act", READ) + agent("act")
    files = _policy("arn:aws:s3:::*")
    manifest = files["aibom-identity.yaml"]
    moved = files | {
        "src/app.py": source.replace(READ, WRITE),
        "aibom-identity.yaml": manifest.replace("app.py:helper", "src/app.py:helper"),
    }
    del moved["app.py"]
    assert kinds(compare(tmp_path, files, moved)) == ["access_changed"]


def test_a_changed_mcp_tool_is_listed_once(tmp_path: Path) -> None:
    root = Path("examples/mcp-tool-exposure/candidate")
    files = {
        str(path.relative_to(root)): path.read_text(encoding="utf-8")
        for path in root.rglob("*")
        if path.is_file() and path.suffix in {".py", ".yaml", ".json"}
    }
    server = files["servers/storage_server.py"]
    assert "s3.get_object(" in server
    changed = server.replace("s3.get_object(", "s3.put_object(")
    after = files | {"servers/storage_server.py": changed}
    [change] = compare(tmp_path, files, after).changes
    assert (change.kind, change.tool, change.via) == ("access_changed", "read_asset", "mcp")
    assert "reviewer" in change.agent


def test_a_tool_whose_module_is_gone_is_not_an_improvement(tmp_path: Path) -> None:
    files = {
        "app.py": HEAD + "from tools import act\n" + agent("act"),
        "tools.py": HEAD + tool("act", WRITE),
    }
    [change] = compare(tmp_path, files, {"app.py": files["app.py"]}).changes
    assert (change.kind, change.reason) == ("review_required", "tool_unresolved")


def test_an_agent_in_a_broken_file_is_not_removed_with_its_imported_tools(
    tmp_path: Path,
) -> None:
    files = {
        "app.py": HEAD + "from tools import act\n" + agent("act"),
        "tools.py": HEAD + tool("act", WRITE),
    }
    after = files | {"app.py": files["app.py"] + "\ndef broken(:\n"}
    [change] = compare(tmp_path, files, after).changes
    assert (change.kind, change.reason) == ("review_required", "agent_file_unanalyzed")
