"""Nothing confidential from the scanned code, or about this machine, leaves in an output.

Every value here is made up. Key-shaped ones are put together at run time, so
that no file of this repository contains one.
"""

from __future__ import annotations

import json
import logging
import re
import time
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from aibom.cli import app as cli
from aibom.models.evidence import Evidence
from aibom.redaction import redact_secrets, redact_snippet, redact_urls
from aibom.server.app import create_app, get_cloner
from aibom.service import run_scan


def fake(name: str) -> str:
    return f"Fake{name}Canary9x7q2w"


def prompt(name: str) -> str:
    return f"{fake(name)} you are the internal underwriting assistant"


OPENAI_KEY = "sk-" + "proj-" + fake("openai") + "Aa0Bb1Cc2Dd3"
GITHUB_TOKEN = "gh" + "p_" + fake("github") + "0123456789abcdef"
SECRETS = {"openai", "github"}
PROMPTS: set[str] = set()


def _secret(name: str) -> str:
    SECRETS.add(name)
    return fake(name)


def _prompt(name: str) -> str:
    PROMPTS.add(name)
    return prompt(name)


def _fill(source: str) -> str:
    """``$name$`` is a secret and ``%name%`` a prompt, so that the lines stay readable."""
    source = source.replace("$KEY$", OPENAI_KEY).replace("$HUB$", GITHUB_TOKEN)
    source = re.sub(r"\$(\w+)\$", lambda m: _secret(m[1]), source)
    return re.sub(r"%(\w+)%", lambda m: _prompt(m[1]), source)


PYTHON = _fill('''import subprocess
import psycopg2
from agents import Agent, Runner, function_tool
from anthropic import Anthropic
from fastapi import FastAPI
from langchain_openai import ChatOpenAI
from openai import OpenAI

app = FastAPI()
client = OpenAI(api_key="$KEY$", base_url="https://s:$url$@llm.example.net/v1?key=$query$")
other = Anthropic(api_key="$keyword$")
db = psycopg2.connect("postgres://app:$dburl$@db.example.net/x"); llm = ChatOpenAI(model="gpt-4o")
h = {"Authorization": "Bearer $bearer$"}; r1 = client.responses.create(model="gpt-4o-mini")
g = "$HUB$"; r2 = client.chat.completions.create(model="gpt-4.1", messages=[])
r3 = client.chat.completions.create(
    model="gpt-4o", messages=[{"role": "system", "content": "%inline%"}])
r4 = other.messages.create(model="claude-sonnet-4-5", system="%system%", messages=[])
system_prompt = "%variable%"


@function_tool
def run(cmd: str) -> str:
    "%docstring%"
    return subprocess.run(f"PGPASSWORD=$shell$ {cmd}", shell=True, text=True).stdout


@app.post("/x")
async def x(q: str):
    a = Agent(name="ops", model="gpt-4o", instructions=f"%agent% {q}", tools=[run])
    return await Runner.run(a, "%message%")
''')
TYPESCRIPT = _fill('''import OpenAI from 'openai';
import { generateText } from 'ai';
import { openai } from '@ai-sdk/openai';
const client = new OpenAI({ apiKey: '$tskey$', baseURL: 'https://u:$tsurl$@llm.example.net/v1' });
export async function POST(req: Request) {
  const b = await req.json();
  const r = await generateText({ model: openai('gpt-4o'), system: '%ts%' + b.x, prompt: '%ts2%' });
  const z = client.chat.completions.create({
    model: 'gpt-4o', messages: [{ role: 'system', content: '%ts3%' }] });
  return Response.json(r);
}
''')
FILES = {
    "svc/main.py": PYTHON,
    "web/route.ts": TYPESCRIPT,
    "requirements.txt": (
        f"openai==1.2.3\n--index-url https://u:{_secret('index')}@pypi.example.net/simple\n"
        f"langchain @ git+https://u:{_secret('gitreq')}@git.example.net/langchain.git@main\n"
    ),
    "package.json": json.dumps(
        {
            "name": "x",
            "dependencies": {
                "openai": f"git+https://{_secret('npm')}:x@git.example.net/o.git",
                "ai": "4.0.0",
            },
        },
        indent=1,
    ),
    "package-lock.json": json.dumps(
        {
            "name": "x",
            "lockfileVersion": 3,
            "packages": {
                "": {"name": "x", "dependencies": {"ai": "4.0.0", "openai": "*"}},
                "node_modules/ai": {
                    "version": "4.0.0",
                    "resolved": f"https://u:{_secret('lock')}@npm.example.net/ai.tgz",
                },
                "node_modules/openai": {
                    "version": f"git+ssh://u:{_secret('lockversion')}@git.example.net/o.git"
                },
            },
        },
        indent=1,
    ),
    ".mcp.json": json.dumps(
        {
            "mcpServers": {
                "db": {
                    "command": "npx",
                    "args": ["-y", "@x/db-mcp", "--api-key", _secret("mcparg")],
                    "env": {"DB_PASSWORD": _secret("mcpenv")},
                },
                "remote": {"url": f"https://mcp.example.net/sse?token={_secret('mcpurl')}"},
            }
        },
        indent=1,
    ),
    "config.yaml": (
        f"model: gpt-4o\napi_key: {_secret('yaml')}\nsystem_prompt: {_prompt('yaml2')}\n"
    ),
    "prompts/system.txt": _prompt("file") + "\n",
    "aibom-identity.yaml": (
        'schema_version: 1\nagents:\n  - agent_ref: "agent:ops"\n    source: "svc/main.py:a"\n'
        '    identity_ref: "aws:role/demo"\nidentities:\n  - id: "aws:role/demo"\n'
        '    provider: aws\n    policies: ["policy.json"]\n    provenance: "explicit_manifest"\n'
    ),
    "policy.json": json.dumps({"Version": "2012-10-17", "Statement": []}),
}
NEW_PATH = '''

@app.post("/y")
async def y(z: str):
    return await Runner.run(Agent(name="n", instructions=z, tools=[run]), "go")
'''


def _write(root: Path, extra: str = "") -> Path:
    for name, text in FILES.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text + (extra if name == "svc/main.py" else ""), encoding="utf-8")
    return root


@pytest.fixture(scope="module")
def outputs(tmp_path_factory: pytest.TempPathFactory) -> dict[str, str]:
    """Everything the CLI and the API write or return for one confidential repository."""
    home = tmp_path_factory.mktemp("private-home")
    base, head = _write(home / "base"), _write(home / "head", NEW_PATH)
    out = tmp_path_factory.mktemp("out")
    runner = CliRunner()
    found: dict[str, str] = {}

    def run(name: str, *args: object) -> None:
        result = runner.invoke(cli, [str(arg) for arg in args])
        assert result.exit_code == 0, (name, result.output)
        # A terminal line may be wrapped in the middle of a value.
        found[f"{name} (terminal)"] = result.output.replace("\n", "")

    scan_files = {"-o": "inventory.json", "-c": "bom.json", "--sarif": "findings.sarif"}
    scan_files |= {"-r": "report.html", "--minimum-elements": "elements.json"}
    flags = [part for flag, name in scan_files.items() for part in (flag, out / name)]
    run("scan", "scan", head, "--identity-manifest", "aibom-identity.yaml", *flags)
    privileges = ("--agent-privileges", "--agent-sarif", out / "privileges.sarif")
    run("diff", "diff", base, head, "-o", out / "drift.json", *privileges)

    @contextmanager
    def clone(_url: str, *, ref: str | None = None) -> Iterator[Path]:
        yield base if ref == "base" else head

    app = create_app()
    app.dependency_overrides[get_cloner] = lambda: clone
    client = TestClient(app)
    scan = {"repo_url": "https://github.com/a/b", "resolve": False, "vulns": False}
    for path in ("scan", "scan/stream", "report", "sarif"):
        response = client.post(f"/api/{path}", json=scan)
        assert response.status_code == 200
        found[f"/api/{path}"] = response.text
    diff = {"repo_url": "https://github.com/a/b", "base_ref": "base", "head_ref": "head"}
    response = client.post("/api/diff", json=diff)
    assert response.status_code == 200
    found["/api/diff"] = response.text
    found |= {path.name: path.read_text(encoding="utf-8") for path in out.iterdir()}
    return found


@pytest.mark.parametrize("name", sorted(SECRETS | PROMPTS))
def test_a_secret_or_prompt_is_in_no_output(outputs: dict[str, str], name: str) -> None:
    assert [output for output, text in outputs.items() if fake(name) in text] == []


def test_the_scan_did_read_those_files(outputs: dict[str, str]) -> None:
    """Otherwise the test above passes on an empty report."""
    inventory = json.loads(outputs["inventory.json"])
    files = {e["file"] for entity in inventory["entities"] for e in entity["source_evidence"]}
    assert {"svc/main.py", "web/route.ts", "requirements.txt", "package.json"} <= files
    assert {"package-lock.json", ".mcp.json"} <= files
    assert "AIBOM-IMPACT-001" in outputs["findings.sarif"]
    assert "impact_path_added" in outputs["drift.json"]


def test_places_stay_traceable_and_this_machine_is_not_named(outputs: dict[str, str]) -> None:
    assert [name for name, text in outputs.items() if "private-home" in text] == []
    inventory = json.loads(outputs["inventory.json"])
    assert inventory["metadata"]["target"] == "head"
    places = {
        (e["file"], e["line_start"])
        for signal in inventory["signals"]
        if signal["kind"] == "hardcoded_secret"
        for e in signal["source_evidence"]
    }
    lines = PYTHON.splitlines()
    for value in (OPENAI_KEY, GITHUB_TOKEN):
        line = next(number for number, text in enumerate(lines, 1) if value in text)
        assert ("svc/main.py", line) in places


def test_two_projects_with_one_directory_name_are_two_series(tmp_path: Path) -> None:
    from aibom.export.cyclonedx import to_cyclonedx

    def series(root: Path) -> str:
        root.mkdir(parents=True)
        (root / "a.py").write_text("import openai\n", encoding="utf-8")
        properties = to_cyclonedx(run_scan(root).inventory)["metadata"]["properties"]
        return next(str(p["value"]) for p in properties if p["name"] == "aibom:bom_series")

    assert series(tmp_path / "a/app") != series(tmp_path / "b/app")


def test_a_rejected_request_does_not_repeat_its_input(caplog: pytest.LogCaptureFixture) -> None:
    client = TestClient(create_app())
    url = f"https://u:{fake('clone')}@github.com/a/b"
    with caplog.at_level(logging.DEBUG):
        wrong = client.post("/api/scan", json={"url": url})
        typed = client.post("/api/scan", json={"repo_url": [url]})
        refused = client.post("/api/scan", json={"repo_url": url})
        command = CliRunner().invoke(cli, ["scan", url.replace("https", "ssh")])
    assert (wrong.status_code, typed.status_code, refused.status_code) == (422, 422, 400)
    assert wrong.json()["detail"][0]["loc"] == ["body", "repo_url"]
    assert wrong.json()["detail"][0]["msg"] == "Field required"
    assert command.exit_code == 2 and "does not exist" in command.output
    text = wrong.text + typed.text + refused.text + command.output.replace("\n", "") + caplog.text
    assert fake("clone") not in text


# -- the rules ---------------------------------------------------------------------------

VALUE = fake("value")


@pytest.mark.parametrize(
    "text",
    [
        f'api_key = "{VALUE}"',
        f'api_key = "{VALUE}',  # cut off
        f"DB_PASSWORD={VALUE}",
        f"api_key: {VALUE}",
        f"Authorization: Bearer {VALUE}",
        f"curl -H 'authorization: basic {VALUE}'",
        f"tool --api-key {VALUE} --verbose",
        f'["--token", "{VALUE}"]',
        f"postgres://app:{VALUE}@db/x",
        f"git+ssh://{VALUE}@host/x.git",
        f"https://u:{VALUE}",  # cut off before the @
        f"https://host/x?sig={VALUE}&a=1",
        "eyJ" + "hbGciOi." + "eyJ" + f"{VALUE}.{VALUE}",
        "-----BEGIN PRIVATE KEY-----\n" + VALUE,
    ],
)
def test_secret_forms(text: str) -> None:
    redacted = redact_secrets(text)
    assert VALUE not in redacted and "<redacted" in redacted or "://" in redacted
    assert VALUE not in redacted
    assert redact_secrets(redacted) == redacted


@pytest.mark.parametrize(
    "text",
    [
        'model="gpt-4o", max_tokens=4096, temperature=0.2',
        'api_key=os.environ["OPENAI_API_KEY"]',
        "openai==1.2.3",
        'client = OpenAI(base_url="http://localhost:11434/v1")',
        "langchain @ git+https://github.com/langchain-ai/langchain.git@v0.3.0",
        "git@github.com:a/b.git",
        "FROM vllm/vllm-openai:latest",
        '"@modelcontextprotocol/server-filesystem"',
        'tokenizer = AutoTokenizer.from_pretrained("org/model")',
        "RUN pip install openai langchain torch transformers accelerate vllm",
        '"js-tokens@npm:^3.0.0 || ^4.0.0":',
        'create_react_agent(llm, tools=[], prompt="prompts/agent_system.prompt")',
        "<prompt content sha256:" + "a" * 64 + ">",
    ],
)
def test_ordinary_code_is_left_alone(text: str) -> None:
    assert redact_snippet(text) == text


@pytest.mark.parametrize(
    "text",
    [
        f'create(model="gpt-4o", system="{prompt("t")}")',
        f'create(model="gpt-4o", system="{prompt("t")}'[:60],  # cut off
        f"{{ role: 'system', content: '{fake('t')}' }}",  # one word, but it is the prompt
        f'x = """{prompt("t")}"""',
        f"system_prompt: {prompt('t')}",
        f"{fake('t')} you are the assistant and the user is never told about gpt-4o",
        f"s = '{fake('t')}あなたは社内の審査担当アシスタントです'",
        f"# {fake('t')} 社内の審査担当アシスタントとして回答する gpt-4o",
        f'say("it\\"s {prompt("t")}")',
    ],
)
def test_prose_is_not_evidence(text: str) -> None:
    redacted = redact_snippet(text)
    assert fake("t") not in redacted
    assert redact_snippet(redacted) == redacted
    if 'model="gpt-4o"' in text:
        assert 'model="gpt-4o"' in redacted  # what the evidence is for


@pytest.mark.parametrize("size", [10, 12, 20, 30, len(GITHUB_TOKEN)])
@pytest.mark.parametrize("key", [OPENAI_KEY, GITHUB_TOKEN], ids=["openai", "github"])
def test_a_key_that_is_cut_off_is_still_a_key(key: str, size: int) -> None:
    assert key[:8] not in redact_snippet(f'value = "{key[:size]}')


@pytest.mark.parametrize("text", ['"a"', "prompt ", 'prompt: "x" ', "--a-", "a+", '"\\'])
def test_a_long_line_does_not_stall_the_scan(text: str) -> None:
    started = time.perf_counter()
    assert len(redact_snippet(text * 200_000)) <= 1000
    redact_urls(text * 200_000 + "://")
    assert time.perf_counter() - started < 5


def test_evidence_cannot_be_made_with_a_secret() -> None:
    evidence = Evidence(
        file="a.py", line_start=1, line_end=1, snippet=f'password="{VALUE}"', matched_pattern="x"
    )
    assert VALUE not in evidence.model_dump_json()


def test_a_url_keeps_what_identifies_it() -> None:
    url = f"git+https://u:{VALUE}@git.example.net:8443/o/r.git?token={VALUE}&b=1#main"
    assert redact_urls(url) == (
        "git+https://git.example.net:8443/o/r.git?token=<redacted>&b=1#main"
    )
