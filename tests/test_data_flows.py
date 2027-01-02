"""Classified data, where it can go, and what is known about the controls."""

from __future__ import annotations

import json
from datetime import date
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aibom.agent_security.analyzer import analyze
from aibom.agent_security.safeio import InputError
from aibom.cli import app
from aibom.data_flows import ControlResult, DataFlow, DataFlowReport, _overlap, data_flows
from aibom.data_manifest import DEFAULT_DATA_MANIFEST, load_data_manifest
from aibom.service import run_scan

ROOT = Path(__file__).parents[1]
EXAMPLE = ROOT / "examples" / "data-flows"

READER = """import boto3
from agents import Agent, function_tool


@function_tool
def read_order() -> str:
    return boto3.client("s3").get_object(Bucket="demo-orders", Key="a")["Body"].read().decode()

"""
AGENT = READER + """
support = Agent(name="Support", model="gpt-4.1", instructions="x", tools=[read_order])
"""
MANIFEST = """schema_version: 1
data:
  - id: orders
    classification: confidential
    resources: ["arn:aws:s3:::demo-orders/*"]
destinations:
  - id: openai
    provider: openai
"""


def _write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8", newline="\n")
    return root


def _run(root: Path, *, as_of: date | None = None) -> DataFlowReport:
    scan = run_scan(root)
    return data_flows(
        scan, analyze(root, scan.inventory, display_target="t"),
        load_data_manifest(root, DEFAULT_DATA_MANIFEST), root, as_of=as_of,
    )


def _flow(report: DataFlowReport, destination: str, agent: str | None = "support") -> DataFlow:
    (flow,) = [
        f for f in report.flows
        if f.destination == destination and (f.agent or "").startswith(agent or "")
    ]
    return flow


def _control(flow: DataFlow, kind: str) -> ControlResult:
    (control,) = [c for c in flow.controls if c.kind == kind]
    return control


@pytest.fixture(scope="module")
def example() -> DataFlowReport:
    return _run(EXAMPLE)


# -- can be sent, and was sent ---------------------------------------------------------


def test_what_can_be_sent_and_what_was_sent_are_two_answers(example: DataFlowReport) -> None:
    answers = {
        (f.destination, (f.agent or "").split(" ")[0]): (f.sending, f.observed.state)
        for f in example.flows
    }
    assert answers == {
        ("openai", "support"): ("possible", "recorded"),
        ("openai", "summary"): ("assumed", "recorded"),
        ("crm", "support"): ("assumed", "not_recorded"),
        ("notes", "support"): ("assumed", "not_recorded"),
        ("old-export", ""): ("not_found", "recorded"),
    }


def test_every_step_cites_the_code(example: DataFlowReport) -> None:
    flow = _flow(example, "openai")
    assert [[e.ref() for e in step.evidence] for step in flow.steps] == [
        ["app/agent.py:17"], ["app/agent.py:27"]
    ]
    assert all(s.evidence for f in example.flows for s in f.steps)


def test_a_record_without_an_agent_is_not_pinned_on_one(example: DataFlowReport) -> None:
    assert "which of the agents" in (_flow(example, "openai").observed.note or "")
    assert _flow(example, "openai").observed.last_seen == date(2026, 12, 1)


def test_a_record_that_does_not_exist_shows_nothing(tmp_path: Path) -> None:
    _write(tmp_path, {"app.py": AGENT, "aibom-data.yaml": MANIFEST + (
        "observations:\n  - data: orders\n    destination: openai\n    evidence: logs/none.json\n"
    )})
    report = _run(tmp_path)
    assert _flow(report, "openai").observed.state == "not_recorded"
    assert any("logs/none.json does not exist" in point.reason for point in report.not_known)


def test_without_a_manifest_only_the_destinations_are_listed(tmp_path: Path) -> None:
    report = _run(_write(tmp_path, {"app.py": AGENT}))
    assert report.status == "not_classified" and report.flows == []
    assert [(d.id, d.external) for d in report.destinations] == [("openai", True)]


def test_an_agent_that_does_not_read_the_data_has_no_flow(tmp_path: Path) -> None:
    other = AGENT.replace("demo-orders", "public-files")
    report = _run(_write(tmp_path, {"app.py": other, "aibom-data.yaml": MANIFEST}))
    assert report.flows == [] and report.status == "no_flow_found"
    assert not report.complete
    assert report.not_known[0].reason.startswith("nothing in the code was found")


def test_a_read_whose_target_is_not_shown_is_not_known(tmp_path: Path) -> None:
    code = AGENT.replace('read_order() ->', 'read_order(bucket: str) ->').replace(
        'Bucket="demo-orders"', "Bucket=bucket"
    )
    report = _run(_write(tmp_path, {"app.py": code, "aibom-data.yaml": MANIFEST}))
    assert report.flows == []
    assert any("may read this data" in point.reason for point in report.not_known)


def test_a_read_that_only_may_hit_the_data_is_assumed(tmp_path: Path) -> None:
    code = AGENT.replace('read_order() ->', 'read_order(key: str) ->').replace('Key="a"', "Key=key")
    _write(tmp_path, {"app.py": code, "aibom-data.yaml": MANIFEST})
    assert _flow(_run(tmp_path), "openai").sending == "possible"  # all of the bucket is the data
    (tmp_path / "aibom-data.yaml").write_text(
        MANIFEST.replace("demo-orders/*", "demo-orders/private/*"), encoding="utf-8"
    )
    flow = _flow(_run(tmp_path), "openai")
    assert flow.sending == "assumed" and "demo-orders/*" in (flow.steps[0].assumption or "")


def test_a_policy_that_denies_the_read_is_told_apart(tmp_path: Path) -> None:
    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Deny", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::demo-orders/*"}
    ]}
    report = _run(_write(tmp_path, {
        "app.py": AGENT, "aibom-data.yaml": MANIFEST, "p.json": json.dumps(policy),
        "aibom-identity.yaml": (
            "schema_version: 1\nagents:\n  - agent_ref: a\n    source: app.py:support\n"
            "    identity_ref: r\nidentities:\n  - id: r\n    provider: aws\n"
            "    policies: [p.json]\n"
        ),
    }))
    (flow,) = report.flows
    assert flow.sending == "denied_by_policy"
    assert report.status == "no_open_control"


@pytest.mark.parametrize(
    "entry",
    ['tools: ["app.py:read_order"]', 'prompts: ["app.py"]'],
)
def test_data_can_also_be_named_by_tool_or_prompt(tmp_path: Path, entry: str) -> None:
    manifest = MANIFEST.replace('resources: ["arn:aws:s3:::demo-orders/*"]', entry)
    report = _run(_write(tmp_path, {"app.py": AGENT, "aibom-data.yaml": manifest}))
    assert _flow(report, "openai").sending == "possible"
    missed = manifest.replace("app.py", "other.py")
    assert _run(_write(tmp_path, {"aibom-data.yaml": missed})).flows == []


def test_data_from_an_mcp_server_goes_to_the_model(tmp_path: Path) -> None:
    manifest = MANIFEST.replace(
        'resources: ["arn:aws:s3:::demo-orders/*"]', "mcp_servers: [crm]"
    )
    code = (EXAMPLE / "app" / "agent.py").read_text(encoding="utf-8")
    code = code.replace("from app.summary import summary\n", "").replace("[summary]", "[]")
    flow = _flow(_run(_write(tmp_path, {"app.py": code, "aibom-data.yaml": manifest})), "openai")
    assert flow.sending == "possible"
    assert _control(flow, "human_approval").state == "in_place"


def test_agents_that_hand_over_in_a_circle_end(tmp_path: Path) -> None:
    code = READER + "".join(
        f'a{n} = Agent(name="A{n}", model="gpt-4.1", instructions="x", '
        f"tools=[{'read_order' if n == 0 else ''}], handoffs=[a{(n + 1) % 4}])\n"
        for n in range(4)
    )
    report = _run(_write(tmp_path, {"app.py": code, "aibom-data.yaml": MANIFEST}))
    sending = {(f.agent or "")[:2]: f.sending for f in report.flows}
    assert sending["a0"] == "possible" and set(sending.values()) <= {"possible", "assumed"}


def test_typescript_destinations_are_found(tmp_path: Path) -> None:
    fixture = ROOT / "tests" / "fixtures" / "vulnerable-ts-agent"
    assert {"openai", "anthropic"} <= {d.id for d in _run(fixture).destinations}


# -- hosts -----------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("before", "argument", "host"),
    [
        ("", '"https://hooks.example.com/a"', "hooks.example.com"),
        ("", '"https://user:fake@hooks.example.com:8443/a"', "hooks.example.com:8443"),
        ("", 'f"https://hooks.example.com/{text}"', "hooks.example.com"),
        ('BASE = "https://hooks.example.com"\n', 'f"{BASE}/a/{text}"', "hooks.example.com"),
        ('BASE = "https://hooks.example.com"\n', 'BASE + "/a"', "hooks.example.com"),
        # What follows may still be a part of the host.
        ("", 'f"https://hooks.example.com{text}"', None),
        ("", 'f"https://{text}.example.com/"', None),
        ('BASE = "https://a.example.com"\nBASE = "https://b.example.com"\n', "BASE", None),
        ('text = "https://hooks.example.com/a"\n', "text", None),
    ],
)
def test_a_host_is_only_named_if_the_code_fixes_it(
    tmp_path: Path, before: str, argument: str, host: str | None
) -> None:
    code = "import requests\n" + before + AGENT.replace(
        "\nsupport =",
        f"@function_tool\ndef post(text: str) -> str:\n"
        f"    return requests.post({argument}, json=text).text\n\n\nsupport =",
    ).replace("[read_order]", "[read_order, post]")
    report = _run(_write(tmp_path, {"app.py": code, "aibom-data.yaml": MANIFEST}))
    (place,) = [d for d in report.destinations if d.kind in {"host", "unknown"}]
    assert place.host == host
    assert "fake" not in report.model_dump_json()
    assert _flow(report, place.id).sending == "assumed"


# -- controls: in place, missing, not confirmed ----------------------------------------


@pytest.mark.parametrize(
    ("stated", "state", "reason"),
    [
        ("", "not_confirmed", "does not say what it is approved for"),
        ("    approved_for: []\n", "missing", "approved for no data"),
        ("    approved_for: [internal]\n", "missing", "not for confidential"),
        ("    approved_for: [confidential]\n", "not_confirmed", "without evidence"),
        ("    approved_for: [confidential]\n    approval_reference: SEC-1\n",
         "not_confirmed", "SEC-1, which cannot be opened"),
        ("    approved_for: [confidential]\n    approval_evidence: no.md\n",
         "not_confirmed", "no.md does not exist"),
        ("    approved_for: [confidential]\n    approval_evidence: ok.md\n",
         "in_place", "document"),
        ("    approved_for: [confidential]\n    approval_evidence: ok.md\n"
         "    approval_expires: 2026-06-30\n", "missing", "ended on 2026-06-30"),
        ("    approved_for: [confidential]\n    approval_evidence: ok.md\n"
         "    approval_expires: 2026-07-01\n", "in_place", "document"),
    ],
)
def test_an_approval_is_missing_only_if_that_is_known(
    tmp_path: Path, stated: str, state: str, reason: str
) -> None:
    _write(tmp_path, {"app.py": AGENT, "ok.md": "x", "aibom-data.yaml": MANIFEST + stated})
    report = _run(tmp_path, as_of=date(2026, 7, 1))
    control = _control(_flow(report, "openai"), "destination_approval")
    assert (control.state, control.required) == (state, True)
    assert reason in control.reason
    assert report.status == {"in_place": "no_open_control", "missing": "missing_control",
                             "not_confirmed": "not_confirmed"}[state]


def test_an_unlisted_destination_is_not_confirmed(tmp_path: Path) -> None:
    manifest = MANIFEST.replace("provider: openai", "provider: anthropic")
    report = _run(_write(tmp_path, {"app.py": AGENT, "aibom-data.yaml": manifest}))
    control = _control(report.flows[0], "destination_approval")
    assert control.state == "not_confirmed" and "not in the manifest" in control.reason


def test_public_data_needs_no_approval(tmp_path: Path) -> None:
    manifest = MANIFEST.replace("confidential", "public")
    report = _run(_write(tmp_path, {"app.py": AGENT, "aibom-data.yaml": manifest}))
    assert report.status == "no_open_control"


def test_stated_controls(example: DataFlowReport) -> None:
    states = {f.destination: _control(f, "redaction").state for f in example.flows}
    assert states == {
        "openai": "missing", "crm": "in_place", "notes": "not_confirmed",
        "old-export": "not_confirmed",
    }
    assert example.status == "missing_control"


@pytest.mark.parametrize(
    ("decorators", "state"),
    [
        (("@function_tool(needs_approval=True)", "@function_tool"), "in_place"),
        (("@function_tool", "@function_tool"), "missing"),
        (("@function_tool(needs_approval=ask)", "@function_tool"), "not_confirmed"),
        # One of two readers asks; the other one does not.
        (("@function_tool(needs_approval=True)", "@function_tool", "both"), "missing"),
    ],
)
def test_whether_a_person_is_asked_is_read_from_the_code(
    tmp_path: Path, decorators: tuple[str, ...], state: str
) -> None:
    second = READER[READER.index("@function_tool"):].replace("read_order", "read_again")
    code = READER.replace("@function_tool", decorators[0]) + second.replace(
        "@function_tool", decorators[1]
    ) + (
        'support = Agent(name="Support", model="gpt-4.1", instructions="x", '
        f"tools=[read_order{', read_again' if len(decorators) == 3 else ''}])\n"
    )
    manifest = MANIFEST + (
        "required_controls:\n  - classification: confidential\n    controls: [human_approval]\n"
    )
    report = _run(_write(tmp_path, {"app.py": code, "aibom-data.yaml": manifest}))
    control = _control(_flow(report, "openai"), "human_approval")
    assert (control.state, control.required) == (state, True)


# -- the manifest ----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "message"),
    [
        (MANIFEST + "extra: 1\n", "extra"),
        (MANIFEST.replace("version: 1", "version: 2"), "schema_version"),
        (MANIFEST.replace("confidential", "secretish"), "classification"),
        (MANIFEST.replace("    provider: openai\n", ""), "needs one of provider"),
        (MANIFEST + "    host: a.example.com\n", "needs one of provider"),
        (MANIFEST.replace('    resources: ["arn:aws:s3:::demo-orders/*"]\n', ""),
         "needs resources"),
        (MANIFEST + "    approval_evidence: ../outside.md\n", "must not contain"),
        (MANIFEST + "    approval_evidence: /etc/hosts\n", "workspace-relative"),
        (MANIFEST + "    api_token: x\n", "looks like a credential"),
        (MANIFEST + "controls:\n  - kind: redaction\n    destination: nope\n    state: absent\n",
         "unknown destination"),
        (MANIFEST + "controls:\n  - kind: human_approval\n    destination: openai\n"
         "    state: in_place\n", "read from the code"),
        (MANIFEST + "  - id: openai\n    host: a.example.com\n", "same id"),
        ("- 1\n", "must be a mapping"),
    ],
)
def test_a_wrong_manifest_is_an_error(tmp_path: Path, text: str, message: str) -> None:
    _write(tmp_path, {"aibom-data.yaml": text})
    with pytest.raises(InputError, match=message):
        load_data_manifest(tmp_path, DEFAULT_DATA_MANIFEST)


def test_a_credential_in_a_value_is_refused_and_not_repeated(tmp_path: Path) -> None:
    fake = "sk-" + "a1B2" * 8  # obviously fake
    _write(tmp_path, {"aibom-data.yaml": MANIFEST + f"    approval_reference: {fake}\n"})
    with pytest.raises(InputError) as error:
        load_data_manifest(tmp_path, DEFAULT_DATA_MANIFEST)
    assert "credential" in str(error.value) and fake not in str(error.value)


@pytest.mark.parametrize(
    ("one", "other", "overlap", "covers"),
    [
        ("a/*", "a/b", True, True), ("a/*", "a/*", True, True), ("a/b", "a/*", True, False),
        ("a/*", "*/b", True, False), ("a/*", "b/*", False, False), ("a?", "ab", True, True),
        ("*" * 40 + "x", "a" * 200, False, False), ("", "*", True, False), ("*", "", True, True),
    ],
)
def test_patterns(one: str, other: str, overlap: bool, covers: bool) -> None:
    assert _overlap(one, other) is overlap and _overlap(other, one) is overlap
    assert _overlap(one, other, literal=True) is covers


# -- the command -----------------------------------------------------------------------


def test_the_command(tmp_path: Path) -> None:
    runner = CliRunner()
    out = tmp_path / "flows.json"
    done = runner.invoke(app, ["data-flows", str(EXAMPLE), "--as-of", "2100-01-01", "-o", str(out)])
    assert done.exit_code == 0, done.output
    assert "missing control" in done.output and "ended on 2099-12-31" in done.output
    data = json.loads(out.read_text(encoding="utf-8"))
    assert data["as_of"] == "2100-01-01" and str(EXAMPLE) not in json.dumps(data)
    for arguments in ([str(EXAMPLE), "--manifest", "nope.yaml"], [str(tmp_path / "none")]):
        assert runner.invoke(app, ["data-flows", *arguments]).exit_code == 2
    _write(tmp_path, {"aibom-data.yaml": "schema_version: 3\n"})
    assert runner.invoke(app, ["data-flows", str(tmp_path)]).exit_code == 2


def test_a_second_endpoint_in_the_file_makes_the_destination_an_assumption(tmp_path: Path) -> None:
    code = (
        'from openai import OpenAI\n\nclient = OpenAI(base_url="http://127.0.0.1:8000/v1")\n'
        + AGENT
    )
    report = _run(_write(tmp_path, {"app.py": code, "aibom-data.yaml": MANIFEST}))
    found = {f.destination: (f.sending, f.external) for f in report.flows}
    assert found == {"openai": ("assumed", True), "127.0.0.1:8000": ("assumed", False)}


def test_a_call_that_takes_nothing_from_the_model_is_no_way_out(tmp_path: Path) -> None:
    code = "import requests\n" + AGENT.replace(
        "\nsupport =",
        "@function_tool\ndef ping() -> str:\n"
        '    return requests.post("https://status.example.com/ping").text\n\n\n'
        "@function_tool\ndef fetch(url: str) -> str:\n"
        "    return requests.get(url).text\n\n\nsupport =",
    ).replace("[read_order]", "[read_order, ping, fetch]")
    report = _run(_write(tmp_path, {"app.py": code, "aibom-data.yaml": MANIFEST}))
    (flow,) = [f for f in report.flows if f.destination != "openai"]
    assert flow.destination == "not known (requests.get)" and flow.sending == "assumed"
    assert "is not known" in (flow.steps[-1].assumption or "")
