"""Regressions for misses that used to read as "safe".

Each positive case is a small program the scanner once reported clean without
saying it had not understood it.  Each has a negative twin, so the fix cannot
be "taint everything".
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from typer.testing import CliRunner

from aibom.cli import app as cli
from aibom.drift import DriftKind, DriftReport, compare_scan_results
from aibom.impact import build_impact_paths, build_unresolved_impacts
from aibom.models.findings import Severity
from aibom.report.html import coverage_notes
from aibom.service import ScanResult, run_scan

runner = CliRunner()

_PY = """\
from fastapi import APIRouter, FastAPI
from agents import Agent, Runner, function_tool
import subprocess
app = FastAPI()
@function_tool
def sh(cmd: str):
    return subprocess.run(cmd, shell=True)
"""
_RUN = """\
    a = Agent(name="x", instructions=p, tools=[sh])
    return Runner.run_sync(a, "hi")
"""
_TS = """\
import { generateText, tool } from "ai";
import { openai } from "@ai-sdk/openai";
import { execSync } from "child_process";
const sh = tool({ execute: async ({ cmd }) => execSync(cmd).toString() });
"""
_TS_CALL = 'generateText({ model: openai("gpt-4o"), system: s, prompt: "hi", tools: { sh } });\n'


def _scan(root: Path, files: dict[str, str]) -> ScanResult:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    return run_scan(root)


def _route(body: str) -> str:
    return _PY + '@app.post("/c")\ndef c(q: str, adv: bool = False):\n' + body + _RUN


def _ts_route(body: str) -> str:
    return (
        _TS
        + "export async function POST(req: Request) {\n  const { q } = await req.json();\n"
        + body
        + "  return "
        + _TS_CALL
        + "}\n"
    )


def _levels(result: ScanResult) -> list[str]:
    return [path.evidence_level for path in build_impact_paths(result.inventory)]


# -- data flow: every definition that can reach the use counts ----------------


@pytest.mark.parametrize(
    "body",
    [
        '    p = "Help. "\n    p += q\n',
        '    if adv:\n        p = "Help " + q\n    else:\n        p = "Help"\n',
        '    p = "Help " + q\n    if adv:\n        p = "Help"\n',
        '    p = "Help"\n    for _ in range(2):\n        p = p + q\n',
        '    p = "Help " + q\n    p = p + "."\n',
        '    try:\n        p = "Help " + q\n    except ValueError:\n        p = "Help"\n',
        '    p = "Help"\n    for part in [q]:\n        p += part\n',
        '    p = "Help"\n    while adv:\n        if adv:\n            p = q\n            break\n',
        '    parts = ["Help"]\n    parts.append(q)\n    p = "".join(parts)\n',
    ],
    ids=[
        "augmented",
        "if-else",
        "if-only",
        "loop",
        "self-reference",
        "try",
        "for-each",
        "break",
        "append",
    ],
)
def test_python_tainted_definition_is_not_hidden_by_a_later_one(
    tmp_path: Path, body: str
) -> None:
    assert _levels(_scan(tmp_path, {"app.py": _route(body)})) == ["proven_static"]


@pytest.mark.parametrize(
    "body",
    [
        '    p = "Help " + q\n    p = "Help"\n',
        '    p = "Help " + q\n    if adv:\n        p = "A"\n    else:\n        p = "B"\n',
        '    p = "Help"\n    if adv:\n        p = "Help " + q\n        return p\n',
        '    p = "Help. "\n    p += "Be brief."\n',
    ],
    ids=["overwritten", "overwritten-in-every-branch", "tainted-branch-returns", "constant"],
)
def test_python_overwritten_taint_is_not_reported(tmp_path: Path, body: str) -> None:
    result = _scan(tmp_path, {"app.py": _route(body)})
    assert _levels(result) == []
    assert build_unresolved_impacts(result.inventory) == []


def test_python_tool_argument_built_with_augmented_assignment_is_controlled(
    tmp_path: Path,
) -> None:
    code = _PY.replace(
        "    return subprocess.run(cmd, shell=True)",
        '    line = "ls "\n    line += cmd\n    return subprocess.run(line, shell=True)',
    )
    result = _scan(
        tmp_path, {"app.py": code + '@app.post("/c")\ndef c(q: str):\n    p = q\n' + _RUN}
    )
    assert _levels(result) == ["proven_static"]


def test_python_parameter_default_override_keeps_the_caller_value(tmp_path: Path) -> None:
    code = (
        _PY
        + 'def build(x):\n    if not x:\n        x = "default"\n    return "Help " + x\n'
        + '@app.post("/c")\ndef c(q: str):\n    p = build(q)\n'
        + _RUN
    )
    assert _levels(_scan(tmp_path, {"app.py": code})) == ["proven_static"]


def test_python_parameter_shadows_a_module_constant(tmp_path: Path) -> None:
    code = (
        _PY
        + 'text = "constant"\ndef build(text):\n    return "Help " + text\n'
        + '@app.post("/c")\ndef c(q: str):\n    p = build(q)\n'
        + _RUN
    )
    assert _levels(_scan(tmp_path, {"app.py": code})) == ["proven_static"]


def test_result_of_an_opaque_call_is_unknown_not_safe(tmp_path: Path) -> None:
    body = '    p = fetch_page("https://example.test")\n'
    result = _scan(tmp_path, {"app.py": _route(body)})
    assert _levels(result) == []
    assert len(build_unresolved_impacts(result.inventory)) == 1


@pytest.mark.parametrize(
    "body",
    [
        '  let s = "H ";\n  s += q;\n',
        '  let s = "H "; s += q;\n',
        '  let s = "H " + q;\n  if (q.x) { s = "H"; }\n',
        '  let s = "H " + q;\n  if (q.x) s = "H";\n',
        '  let s = "H";\n  if (q.x) { s = "G"; } else s = "H " + q;\n  s += ".";\n',
        '  let s = "H " + q;\n  s = s + ".";\n',
        '  let s;\n  try { s = load(); } catch (e) { s = "H " + q; }\n',
        '  let s = "H";\n  for (const part of [q]) { s += part; }\n',
        '  let s = "H " + q;\n  q.x && (s = "H");\n',
        '  let s = "H " + q;\n  switch (q.x) { case "a": s = "H"; break; }\n',
        '  let s = "H " + q;\n  if (q.x) { const s = "inner"; use(s); }\n',
    ],
    ids=[
        "augmented",
        "same-line",
        "if-block",
        "if-bare",
        "else-bare",
        "self-reference",
        "catch",
        "for-of",
        "short-circuit",
        "switch",
        "shadowed",
    ],
)
def test_ts_tainted_definition_is_not_hidden_by_a_later_one(tmp_path: Path, body: str) -> None:
    assert _levels(_scan(tmp_path, {"app/api/c/route.ts": _ts_route(body)})) == ["proven_static"]


@pytest.mark.parametrize(
    "body",
    [
        '  let s = "H " + q;\n  s = "H";\n',
        '  let s = "H";\n  if (q.x) { s = "H " + q; return s; }\n',
        '  let s = "H ";\n  s += "brief";\n',
        '  const s = "H";\n  if (q.x) { const s = "H " + q; use(s); }\n',
        '  let s;\n  if (q.x) { s = "A"; } else if (q.y) { s = "B"; } else { s = "C"; }\n',
    ],
    ids=["overwritten", "tainted-branch-returns", "constant", "inner-scope", "else-if"],
)
def test_ts_overwritten_taint_is_not_reported(tmp_path: Path, body: str) -> None:
    result = _scan(tmp_path, {"app/api/c/route.ts": _ts_route(body)})
    assert _levels(result) == []
    assert build_unresolved_impacts(result.inventory) == []


def test_ts_opaque_fetch_is_unknown_not_safe(tmp_path: Path) -> None:
    body = '  const s = await (await fetch("https://example.test")).text();\n'
    result = _scan(tmp_path, {"app/api/c/route.ts": _ts_route(body)})
    assert _levels(result) == []
    assert len(build_unresolved_impacts(result.inventory)) == 1


def test_message_added_after_the_list_is_a_prompt(tmp_path: Path) -> None:
    code = (
        "from fastapi import FastAPI\nfrom openai import OpenAI\n"
        "app = FastAPI()\nclient = OpenAI()\n"
        '@app.post("/c")\ndef c(q: str):\n'
        '    m = [{"role": "user", "content": "hi"}]\n'
        '    m.append({"role": "system", "content": "Help " + q})\n'
        '    return client.chat.completions.create(model="gpt-4o", messages=m)\n'
    )
    result = _scan(tmp_path, {"app.py": code})
    assert "AIBOM-PROMPT-004" in {finding.rule_id for finding in result.findings}


def test_replaced_element_is_unknown(tmp_path: Path) -> None:
    body = '    cfg = {"system": "Help"}\n    cfg["system"] = q\n    p = cfg["system"]\n'
    result = _scan(tmp_path, {"app.py": _route(body)})
    assert _levels(result) == []
    assert len(build_unresolved_impacts(result.inventory)) == 1


# -- entrypoints: the variable name of a router is irrelevant ------------------

_HANDLER = 'def c(q: str):\n    p = "Help " + q\n'
_HEALTH = '@app.get("/health")\ndef health():\n    return 1\n'


@pytest.mark.parametrize(
    "registration",
    [
        'chat_router = APIRouter()\n@chat_router.post("/c")\n',
        'v1 = APIRouter()\n@v1.post("")\n',
        'from routers import chat\n@chat.post("/c")\n',
    ],
    ids=["suffix", "constructor", "imported"],
)
def test_python_route_on_any_router_name(tmp_path: Path, registration: str) -> None:
    code = _PY + _HEALTH + registration + _HANDLER + _RUN
    assert _levels(_scan(tmp_path, {"app.py": code})) == ["proven_static"]


def test_python_route_registered_by_call(tmp_path: Path) -> None:
    code = _PY + _HEALTH + _HANDLER + _RUN + 'app.add_api_route("/c", c, methods=["POST"])\n'
    assert _levels(_scan(tmp_path, {"app.py": code})) == ["proven_static"]


def test_python_unrelated_decorators_are_not_routes(tmp_path: Path) -> None:
    code = _PY + 'cache = object()\n@cache.get("users")\n' + _HANDLER + _RUN
    assert _levels(_scan(tmp_path, {"app.py": code})) == []


def test_python_callback_reference_is_unknown_not_unreachable(tmp_path: Path) -> None:
    code = _PY + _HEALTH + _HANDLER + _RUN + "register(c)\n"
    result = _scan(tmp_path, {"app.py": code})
    assert len(build_unresolved_impacts(result.inventory)) == 1


@pytest.mark.parametrize("named", [False, True], ids=["inline", "named-handler"])
def test_ts_route_on_any_router_name(tmp_path: Path, named: bool) -> None:
    handler = '(r, res) => { const s = "H " + r.payload; ' + _TS_CALL + "}"
    code = _TS + (
        f'const handle = {handler};\nchatRouter.post("/c", handle);\n'
        if named
        else f'chatRouter.post("/c", {handler});\n'
    )
    assert _levels(_scan(tmp_path, {"server.ts": code})) == ["proven_static"]


def test_ts_request_mock_is_not_a_route(tmp_path: Path) -> None:
    code = _TS + 'http.get("/c", (r) => { const s = "H " + r.payload; ' + _TS_CALL + "});\n"
    assert _levels(_scan(tmp_path, {"server.ts": code})) == []


# -- drift ---------------------------------------------------------------------


def _diff(tmp_path: Path, before: dict[str, str], after: dict[str, str]) -> DriftReport:
    return compare_scan_results(_scan(tmp_path / "a", before), _scan(tmp_path / "b", after))


def _of(report: DriftReport, kind: DriftKind) -> list[Severity]:
    return [change.severity for change in report.changes if change.kind is kind]


_SAFE = _route('    p = "Help"\n')
_BROKEN = _route("    p = q\n") + "def broken(:\n"


def test_candidate_that_stops_parsing_fails_the_gate(tmp_path: Path) -> None:
    report = _diff(tmp_path, {"app.py": _SAFE}, {"app.py": _BROKEN})
    assert _of(report, DriftKind.ANALYSIS_INCOMPLETE) == [Severity.HIGH]
    assert report.analysis_incomplete is True
    result = runner.invoke(
        cli, ["diff", str(tmp_path / "a"), str(tmp_path / "b"), "--fail-on", "high"]
    )
    assert result.exit_code == 1
    assert "Security boundary unchanged" not in result.stdout


def test_candidate_that_outgrows_the_size_cap_fails_the_gate(tmp_path: Path) -> None:
    grown = _route("    p = q\n") + "#" + "x" * 2_000_001 + "\n"
    report = _diff(tmp_path, {"app.py": _SAFE}, {"app.py": grown})
    assert _of(report, DriftKind.ANALYSIS_INCOMPLETE) == [Severity.HIGH]


def test_unparsable_file_severity_depends_on_what_was_lost(tmp_path: Path) -> None:
    broken = {"old.py": "def broken(:\n"}
    unchanged = _diff(tmp_path / "1", broken, broken)
    assert _of(unchanged, DriftKind.ANALYSIS_INCOMPLETE) == []
    assert unchanged.analysis_incomplete is True
    new_file = _diff(tmp_path / "2", {"a.py": "x = 1\n"}, {"a.py": "x = 1\n", **broken})
    assert _of(new_file, DriftKind.ANALYSIS_INCOMPLETE) == [Severity.MEDIUM]
    test_file = _diff(tmp_path / "3", {"a.py": "x = 1\n"}, {"tests/test_a.py": "def broken(:\n"})
    assert _of(test_file, DriftKind.ANALYSIS_INCOMPLETE) == []


_KEY = "a1B2c3D4" * 4


def test_second_secret_is_new_in_another_file_and_in_the_same_file(tmp_path: Path) -> None:
    one = f'import openai\napi_key = "sk-{_KEY}"\n'
    two = f'import anthropic\napi_key = "sk-ant-{_KEY}"\n'
    other = _diff(tmp_path / "1", {"a.py": one}, {"a.py": one, "b.py": two})
    assert _of(other, DriftKind.FINDING_ADDED) == [Severity.CRITICAL]
    same = _diff(tmp_path / "2", {"a.py": one}, {"a.py": one + f'token = "sk-ant-{_KEY}"\n'})
    assert _of(same, DriftKind.FINDING_ADDED) == [Severity.CRITICAL]


def test_moved_line_or_renamed_file_is_not_a_new_finding(tmp_path: Path) -> None:
    code = f'import openai\napi_key = "sk-{_KEY}"\n'
    moved = _diff(tmp_path / "1", {"a.py": code}, {"a.py": "\n\n" + code})
    renamed = _diff(tmp_path / "2", {"a.py": code}, {"b.py": code})
    for report in (moved, renamed):
        assert _of(report, DriftKind.FINDING_ADDED) == []
        assert _of(report, DriftKind.FINDING_RESOLVED) == []


def _two_routes(first: str, second: str) -> str:
    return _PY + "".join(
        f'@app.post("/{name}")\ndef {name}(q: str):\n    p = {value}\n{_RUN}'
        for name, value in (("c", first), ("d", second))
    )


def test_fixing_one_route_does_not_hide_a_new_path_in_another(tmp_path: Path) -> None:
    safe, bad = '"Help"', '"Help " + q'
    report = _diff(
        tmp_path / "1", {"app.py": _two_routes(bad, safe)}, {"app.py": _two_routes(safe, bad)}
    )
    assert _of(report, DriftKind.IMPACT_PATH_ADDED) == [Severity.CRITICAL]
    assert _of(report, DriftKind.IMPACT_PATH_REMOVED) == [Severity.INFO]
    assert _of(report, DriftKind.EXPOSURE_ADDED) == [Severity.HIGH]

    files = _diff(
        tmp_path / "2",
        {"a/x.py": _route("    p = q\n"), "b/x.py": _SAFE},
        {"a/x.py": _SAFE, "b/x.py": _route("    p = q\n")},
    )
    assert _of(files, DriftKind.IMPACT_PATH_ADDED) == [Severity.CRITICAL]


def test_reordering_routes_is_not_drift(tmp_path: Path) -> None:
    bad = '@app.post("/c")\ndef c(q: str):\n    p = q\n' + _RUN
    good = '@app.post("/d")\ndef d(q: str):\n    p = "Help"\n' + _RUN
    report = _diff(tmp_path, {"app.py": _PY + bad + good}, {"app.py": _PY + good + bad})
    assert _of(report, DriftKind.IMPACT_PATH_ADDED) == []
    assert _of(report, DriftKind.EXPOSURE_ADDED) == []


# -- incomplete scans say so -----------------------------------------------------


def test_scan_names_files_it_could_not_analyze(tmp_path: Path) -> None:
    result = _scan(tmp_path, {"broken.py": "def f(:\n", "big.py": "#" + "x" * 2_000_001})
    stats = result.inventory.stats
    assert stats.unparsed_files == ["broken.py"]
    assert stats.skipped_files == ["big.py"]
    notes = " ".join(coverage_notes(result.inventory))
    assert "broken.py" in notes and "big.py" in notes
    plain = runner.invoke(cli, ["scan", str(tmp_path)])
    assert plain.exit_code == 0
    assert "broken.py" in plain.stdout and "big.py" in plain.stdout
    gated = runner.invoke(cli, ["scan", str(tmp_path), "-q", "--fail-on-incomplete"])
    assert gated.exit_code == 1


def test_complete_scan_passes_the_incomplete_gate(tmp_path: Path) -> None:
    _scan(tmp_path, {"a.py": "x = 1\n", "tests/test_b.py": "def f(:\n"})
    result = runner.invoke(cli, ["scan", str(tmp_path), "-q", "--fail-on-incomplete"])
    assert result.exit_code == 0


# -- secrets (obviously fake values, assembled at run time) ----------------------

_PROVIDER = {
    "openai-project": "sk-proj-" + _KEY,
    "openai-project-dashes": "sk-proj-ab_c-" + _KEY,
    "anthropic": "sk-ant-" + _KEY,
    "huggingface": "hf_" + _KEY + "ab",
    "aws": "AKIA" + "ABCDEFGHIJ234567",
    "google": "AIza" + _KEY + "abc",
    "github": "ghp_" + _KEY + "abcd",
}


def _secret_count(result: ScanResult) -> int:
    return len(result.inventory.signals_of("hardcoded_secret"))


@pytest.mark.parametrize("value", _PROVIDER.values(), ids=_PROVIDER.keys())
def test_provider_keys_are_found_and_never_written_out(tmp_path: Path, value: str) -> None:
    files = {
        "assigned.py": f'import openai\nX = "{value}"\n',
        "nested.py": f'import openai\nf({{"h": "Bearer {value}"}})\n',
        "client.ts": f'const x = process.env.K || "{value}";\n',
        "conf.yaml": f'model: "gpt-4o"  # {value}\n',
    }
    result = _scan(tmp_path, files)
    found = {s.source_evidence[0].file for s in result.inventory.signals_of("hardcoded_secret")}
    assert found == set(files)
    assert value not in result.inventory.model_dump_json()
    assert value not in json.dumps([f.model_dump(mode="json") for f in result.findings])


#: Written into the scanned file at run time, in place of ``VALUE``.
_FAKE = "not-a-real-one-1"


@pytest.mark.parametrize(
    "line",
    [
        'OPENAI_API_KEY = "VALUE"',
        'db_password = "VALUE"',
        'cfg = {"api_key": "VALUE"}',
        'client.api_key = "VALUE"',
        'env["AUTH_TOKEN"] = "VALUE"',
    ],
)
def test_prefixed_and_nested_secret_names(tmp_path: Path, line: str) -> None:
    source = "import openai\n" + line.replace("VALUE", _FAKE) + "\n"
    result = _scan(tmp_path, {"a.py": source})
    assert _secret_count(result) == 1
    assert _FAKE not in result.inventory.model_dump_json()


def test_prefixed_secret_names_in_json_and_ts(tmp_path: Path) -> None:
    files = {
        "a.json": '{"api_key": "VALUE"}\n'.replace("VALUE", _FAKE),
        "b.ts": 'const OPENAI_API_KEY = "VALUE";\n'.replace("VALUE", _FAKE),
    }
    result = _scan(tmp_path, files)
    assert _secret_count(result) == 2
    assert _FAKE not in result.inventory.model_dump_json()


@pytest.mark.parametrize(
    "line",
    [
        'eos_token = "<|endoftext|>"',
        'pad_token = "[PAD]-token-value"',
        'OPENAI_API_KEY = "your-openai-key-123"',
        'OPENAI_API_KEY_NAME = "OPENAI_API_KEY_2"',
        'HF_TOKEN = "HF_TOKEN_VARIABLE_1"',
        'cfg = {"password": "Password must have 8 characters"}',
        'reset_password = "/accounts/reset/v2/password"',
        'aws_key = "AKIAIOSFODNN7EXAMPLE"',
        'next_token = "continuation"',
        'max_tokens = "4096"',
        'api_key = "no-key-required"',
        'CONFIG_OPENAI_TOKEN = "openai_token"',
    ],
)
def test_token_vocabulary_and_placeholders_are_not_secrets(tmp_path: Path, line: str) -> None:
    code = {"a.py": f"import openai\n{line}\n", "b.ts": f"const {line};\n"}
    assert _secret_count(_scan(tmp_path, code)) == 0
