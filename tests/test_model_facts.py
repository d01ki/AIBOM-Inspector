"""What is known about a model, from where, and why the rest is not known.

A branch, a tag and an alias can point to another model tomorrow, so none of
them is a fixed version, whatever a hub says they point to today.
"""

from __future__ import annotations

import hashlib
import json
import urllib.error
from pathlib import Path
from typing import Any

import pytest
from typer.testing import CliRunner

from aibom.cli import app
from aibom.compliance.references import reference_problems
from aibom.drift import DriftKind, compare_scan_results
from aibom.export.cyclonedx import to_cyclonedx
from aibom.identity import load_inventory
from aibom.inventory import Inventory
from aibom.model_facts import finalize_models
from aibom.models.entities import Dataset, Model
from aibom.models.evidence import Evidence
from aibom.models.model_facts import FactStatus, UnavailableReason, VersionKind
from aibom.resolvers.huggingface import HFClient, HuggingFaceResolver
from aibom.service import run_scan
from tests.test_hf_resolver import _inventory

SHA = "0123456789abcdef0123456789abcdef01234567"
OTHER = "f" * 40
HUB = "from transformers import AutoModel\n"


def _load(name: str = "acme/m", revision: str | None = None) -> str:
    extra = f', revision="{revision}"' if revision else ""
    return f'AutoModel.from_pretrained("{name}"{extra})\n'


def _write(root: Path, files: dict[str, str | bytes]) -> Path:
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return root


def _scan(root: Path, files: dict[str, str | bytes]) -> Inventory:
    return run_scan(_write(root, files)).inventory


def _model(inventory: Inventory) -> Model:
    [model] = [e for e in inventory.entities if isinstance(e, Model)]
    return model


def _component(inventory: Inventory) -> dict[str, Any]:
    [component] = [
        c
        for c in to_cyclonedx(inventory)["components"]
        if c["type"] == "machine-learning-model"
    ]
    return component


def _props(component: dict[str, Any], name: str) -> list[str]:
    return [p["value"] for p in component["properties"] if p["name"] == name]


def _reason(model: Model, field: str) -> UnavailableReason | None:
    return model.facts[field].reason


# -- requested version -----------------------------------------------------------------


@pytest.mark.parametrize(
    ("revision", "kind", "pinned"),
    [
        (SHA, VersionKind.COMMIT, True),
        ("main", VersionKind.MUTABLE, False),
        ("v1.0", VersionKind.MUTABLE, False),
        ("0123456", VersionKind.MUTABLE, False),  # could be a branch name
        (None, VersionKind.UNSPECIFIED, False),
    ],
)
@pytest.mark.parametrize("name", ["a.py", "a.rb"])  # syntax tree, pattern layer
def test_only_a_full_commit_is_fixed(
    tmp_path: Path, name: str, revision: str | None, kind: VersionKind, pinned: bool
) -> None:
    source = HUB if name.endswith(".py") else ""
    result = run_scan(_write(tmp_path, {name: source + _load(revision=revision)}))
    model = _model(result.inventory)
    assert (model.version_kind, model.revision_pinned) == (kind, pinned)
    assert [r.requested_version for r in model.references] == [revision]
    assert ("TDR-002" in {f.rule_id for f in result.findings}) is not pinned
    component = _component(result.inventory)
    assert component.get("version") == (revision if pinned else None)
    assert component["purl"] == "pkg:huggingface/acme/m" + (f"@{revision}" if pinned else "")
    assert _props(component, "aibom:requested_version") == ([revision] if revision else [])


@pytest.mark.parametrize("swap", [False, True])
def test_one_pinned_call_does_not_pin_the_other(tmp_path: Path, swap: bool) -> None:
    calls = [_load(revision=SHA), _load()]
    result = run_scan(_write(tmp_path, {"a.py": HUB + "".join(calls[::-1] if swap else calls)}))
    model = _model(result.inventory)
    assert model.revision_pinned is False and model.version_kind is VersionKind.UNSPECIFIED
    assert {r.requested_version for r in model.references} == {SHA, None}
    assert "TDR-002" in {f.rule_id for f in result.findings}
    assert "version" not in _component(result.inventory)


def test_two_commits_are_both_kept_and_neither_is_the_version(tmp_path: Path) -> None:
    inventory = _scan(tmp_path, {"a.py": HUB + _load(revision=SHA) + _load(revision=OTHER)})
    assert _model(inventory).revision_pinned is True
    component = _component(inventory)
    assert "version" not in component and "@" not in component["purl"]
    assert _props(component, "aibom:requested_version") == [SHA, OTHER]


def test_a_mention_in_text_is_not_an_unpinned_call(tmp_path: Path) -> None:
    source = HUB + "# https://huggingface.co/acme/m\n" + _load(revision=SHA)
    assert _model(_scan(tmp_path, {"a.py": source})).revision_pinned is True


def test_a_revision_that_cannot_be_read_is_not_called_absent(tmp_path: Path) -> None:
    source = HUB + 'AutoModel.from_pretrained("acme/m", revision=pick())\n'
    model = _model(_scan(tmp_path, {"a.py": source}))
    assert model.version_kind is VersionKind.UNRESOLVED
    assert _reason(model, "requested_version") is UnavailableReason.EXPRESSION_UNRESOLVED


@pytest.mark.parametrize(
    ("name", "kind", "requested"),
    [
        ("gpt-4o-2024-08-06", VersionKind.PROVIDER_SNAPSHOT, "2024-08-06"),
        ("gpt-4o", VersionKind.UNSPECIFIED, None),
        ("chatgpt-4o-latest", VersionKind.MUTABLE, "latest"),
    ],
)
def test_api_model_names(
    tmp_path: Path, name: str, kind: VersionKind, requested: str | None
) -> None:
    source = f'from openai import OpenAI\nc = OpenAI()\nc.responses.create(model="{name}")\n'
    inventory = _scan(tmp_path, {"a.py": source})
    model = _model(inventory)
    assert (model.version_kind, model.revision_pinned) == (kind, False)
    assert [r.requested_version for r in model.references] == [requested]
    assert _reason(model, "resolved_revision") is UnavailableReason.NOT_EXPOSED
    assert "version" not in _component(inventory)


# -- deployment ------------------------------------------------------------------------


def test_azure_model_argument_is_a_deployment(tmp_path: Path) -> None:
    source = (
        "from openai import AzureOpenAI, OpenAI\n"
        "az = AzureOpenAI()\n"
        'az.chat.completions.create(model="prod-chat", messages=[])\n'
        'OpenAI().chat.completions.create(model="gpt-4o", messages=[])\n'
    )
    models = {m.name: m for m in _scan(tmp_path, {"a.py": source}).entities if isinstance(m, Model)}
    assert models["prod-chat"].deployment_ids == ["prod-chat"]
    assert models["gpt-4o"].deployment_ids == []
    assert _reason(models["prod-chat"], "resolved_revision") is UnavailableReason.DEPLOYMENT_ALIAS
    assert _reason(models["gpt-4o"], "deployment_id") is UnavailableReason.NOT_DECLARED


@pytest.mark.parametrize("key", ["azure_deployment", "deployment_name"])
def test_langchain_azure_deployment_with_and_without_model(tmp_path: Path, key: str) -> None:
    head = "from langchain_openai import AzureChatOpenAI\n"
    both = f'AzureChatOpenAI({key}="prod", model="gpt-4o")\n'
    only = f'AzureChatOpenAI({key}="prod")\n'
    model = _model(_scan(tmp_path / "1", {"a.py": head + both}))
    assert (model.name, model.deployment_ids) == ("gpt-4o", ["prod"])
    inventory = _scan(tmp_path / "2", {"a.py": head + only})
    assert (_model(inventory).name, _model(inventory).deployment_ids) == ("prod", ["prod"])
    assert _props(_component(inventory), "aibom:deployment_id") == ["prod"]


# -- local weights ---------------------------------------------------------------------


def test_local_weight_digest_is_recorded_and_its_change_is_drift(tmp_path: Path) -> None:
    for name, data in (("a", b"one"), ("b", b"two")):
        _write(tmp_path / name, {"m.safetensors": data})
    before, after = run_scan(tmp_path / "a"), run_scan(tmp_path / "b")
    digest = hashlib.sha256(b"one").hexdigest()
    model = _model(before.inventory)
    assert model.digest == digest and model.facts["digest"].status is FactStatus.CONFIRMED
    assert _component(before.inventory)["hashes"] == [{"alg": "SHA-256", "content": digest}]
    assert model.version_id != _model(after.inventory).version_id
    report = compare_scan_results(before, after)
    assert [c.kind for c in report.changes] == [DriftKind.COMPONENT_CHANGED]


def test_lfs_pointer_names_the_digest_of_the_file_not_its_own(tmp_path: Path) -> None:
    digest = "ab" * 32
    pointer = f"version https://git-lfs.github.com/spec/v1\noid sha256:{digest}\nsize 9\n"
    model = _model(_scan(tmp_path, {"m.gguf": pointer}))
    assert model.digest == digest and model.facts["digest"].status is FactStatus.DECLARED


def test_a_weight_file_too_large_to_hash_says_so(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr("aibom.model_facts.MAX_DIGEST_BYTES", 2)
    model = _model(_scan(tmp_path, {"m.gguf": b"long"}))
    assert model.digest is None and _reason(model, "digest") is UnavailableReason.FILE_TOO_LARGE
    assert model.version_id is None  # unknown content is not "the same version"


def test_adapter_config_names_the_base_model(tmp_path: Path) -> None:
    config = '{\n  "base_model_name_or_path": "acme/base"\n}\n'
    files = {"lora/adapter_model.safetensors": "x", "lora/adapter_config.json": config}
    inventory = _scan(tmp_path, files)
    model = _model(inventory)
    assert model.base_models == ["acme/base"]
    assert model.facts["base_models"].source == "lora/adapter_config.json:2"
    [ancestor] = _component(inventory)["pedigree"]["ancestors"]
    assert ancestor["purl"] == "pkg:huggingface/acme/base"


def test_a_local_base_path_is_not_copied_into_the_result(tmp_path: Path) -> None:
    config = '{"base_model_name_or_path": "/home/someone/secret-project"}'
    files = {"adapter_model.safetensors": "x", "adapter_config.json": config}
    inventory = _scan(tmp_path, files)
    assert _reason(_model(inventory), "base_models") is UnavailableReason.LOCAL_PATH
    assert "secret-project" not in inventory.model_dump_json()


# -- hub metadata ----------------------------------------------------------------------


class Hub:
    """Canned replies per (repo, revision); records what was asked."""

    def __init__(self, replies: dict[str | None, dict[str, Any]], failure: str = "") -> None:
        self.replies, self.asked = replies, list[str | None]()
        self.failure = UnavailableReason(failure) if failure else None

    def fetch_model(self, repo_id: str, revision: str | None = None) -> dict[str, Any] | None:
        self.asked.append(revision)
        return self.replies.get(revision)

    def fetch_dataset(self, repo_id: str) -> dict[str, Any] | None:
        return None


CARD = {"license": "mit", "base_model": "acme/base", "datasets": ["acme/data", "other/data"]}


def _resolved(tmp_path: Path, hub: Hub, *calls: str) -> Inventory:
    inventory = _scan(tmp_path, {"a.py": HUB + "".join(calls)})
    HuggingFaceResolver(hub).resolve(inventory)
    finalize_models(inventory)
    return inventory


def test_commit_a_branch_points_to_now_is_recorded_but_does_not_pin_it(tmp_path: Path) -> None:
    hub = Hub({"main": {"sha": SHA, "cardData": CARD}})
    inventory = _resolved(tmp_path, hub, _load(revision="main"))
    model = _model(inventory)
    assert model.resolved_revision == SHA
    assert model.facts["resolved_revision"].status is FactStatus.CONFIRMED
    assert (model.version_kind, model.revision_pinned) == (VersionKind.MUTABLE, False)
    component = _component(inventory)
    assert "version" not in component and "@" not in component["purl"]
    assert _props(component, "aibom:resolved_revision") == [SHA]


def test_card_claims_keep_their_source(tmp_path: Path) -> None:
    model = _model(_resolved(tmp_path, Hub({None: {"sha": SHA, "cardData": CARD}}), _load()))
    assert (model.license, model.base_models) == ("mit", ["acme/base"])
    assert model.datasets == ["acme/data", "other/data"]
    for field in ("license", "base_models", "datasets"):
        assert model.facts[field].status is FactStatus.REPORTED
        assert model.facts[field].source == f"huggingface:acme/m@{SHA}"


def test_a_card_without_the_fields_says_not_declared(tmp_path: Path) -> None:
    model = _model(_resolved(tmp_path, Hub({None: {"sha": SHA}}), _load()))
    for field in ("license", "base_models", "datasets"):
        assert _reason(model, field) is UnavailableReason.NOT_DECLARED


def test_a_commit_the_hub_does_not_return_is_not_confirmed(tmp_path: Path) -> None:
    model = _model(_resolved(tmp_path, Hub({SHA: {"sha": OTHER}}), _load(revision=SHA)))
    assert model.resolved_revision is None
    assert _reason(model, "resolved_revision") is UnavailableReason.MISMATCH
    assert model.revision_pinned is True  # what the code asks for is still fixed


def test_two_requested_versions_have_no_single_confirmed_one(tmp_path: Path) -> None:
    hub = Hub({None: {"sha": SHA, "cardData": CARD}})
    model = _model(_resolved(tmp_path, hub, _load(revision="v1"), _load(revision="v2")))
    assert model.resolved_revision is None
    assert _reason(model, "resolved_revision") is UnavailableReason.MULTIPLE_VERSIONS


def test_the_reason_a_hub_lookup_failed_is_kept(tmp_path: Path) -> None:
    model = _model(_resolved(tmp_path, Hub({}, "not_found"), _load()))
    for field in ("resolved_revision", "license", "base_models", "datasets"):
        assert _reason(model, field) is UnavailableReason.NOT_FOUND


def test_without_resolve_the_reason_is_that_nobody_asked(tmp_path: Path) -> None:
    inventory = _scan(tmp_path, {"a.py": HUB + _load()})
    assert _reason(_model(inventory), "license") is UnavailableReason.NOT_REQUESTED
    assert _reason(_model(inventory), "digest") is UnavailableReason.NOT_DOWNLOADED
    unavailable = _props(_component(inventory), "aibom:unavailable")
    assert "license: not_requested" in unavailable


def test_offline_cache_miss_and_http_errors_have_reasons(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    offline = HFClient(cache_dir=tmp_path, offline=True)
    assert offline.fetch_model("acme/m") is None
    assert offline.failure is UnavailableReason.NOT_CACHED

    error: Exception = ValueError()

    def fail(*_a: Any, **_k: Any) -> Any:
        raise error

    monkeypatch.setattr("urllib.request.urlopen", fail)
    client = HFClient()
    for status, reason in (
        (404, UnavailableReason.NOT_FOUND),
        (401, UnavailableReason.ACCESS_DENIED),
        (403, UnavailableReason.ACCESS_DENIED),
        (429, UnavailableReason.RATE_LIMITED),
        (500, UnavailableReason.NETWORK_ERROR),
    ):
        error = urllib.error.HTTPError("u", status, "m", None, None)  # type: ignore[arg-type]
        assert client.fetch_model("acme/m") is None
        assert client.failure is reason
    error = urllib.error.URLError("no route")
    client.fetch_model("acme/m")
    assert client.failure is UnavailableReason.NETWORK_ERROR
    error = json.JSONDecodeError("bad", "", 0)
    client.fetch_model("acme/m")
    assert client.failure is UnavailableReason.INVALID_RESPONSE


@pytest.mark.parametrize("revision", ["../../whoami", "a?b=1", "a b", "x/../y", "/abs", "a%2f"])
def test_a_revision_from_scanned_code_cannot_change_the_hub_path(
    monkeypatch: pytest.MonkeyPatch, revision: str
) -> None:
    def called(*_a: Any, **_k: Any) -> Any:
        raise AssertionError("must not be requested")

    monkeypatch.setattr("urllib.request.urlopen", called)
    client = HFClient()
    assert client.fetch_model("acme/m", revision) is None
    assert client.failure is UnavailableReason.INVALID_VERSION


def test_cache_keeps_revisions_apart(tmp_path: Path) -> None:
    client = HFClient(cache_dir=tmp_path, offline=True)
    for name, sha in (("acme__m.json", SHA), ("acme__m@v1%2Fx.json", OTHER)):
        _write(tmp_path / "models", {name: json.dumps({"sha": sha})})
    assert (client.fetch_model("acme/m") or {})["sha"] == SHA
    assert (client.fetch_model("acme/m", "v1/x") or {})["sha"] == OTHER


# -- CycloneDX -------------------------------------------------------------------------


def _full() -> Inventory:
    evidence = Evidence(
        file="a.py", line_start=1, line_end=1, snippet="x", matched_pattern="from_pretrained"
    )
    inventory = _inventory(
        Model(name="acme/m", provider="huggingface", source_evidence=[evidence]),
        Dataset(name="acme/data", source="huggingface", source_evidence=[evidence]),
    )
    HuggingFaceResolver(Hub({None: {"sha": SHA, "cardData": CARD}})).resolve(inventory)
    finalize_models(inventory)
    return inventory


def test_lineage_is_schema_valid_and_refers_to_what_is_in_the_bom() -> None:
    schema = pytest.importorskip("cyclonedx.schema")
    validation = pytest.importorskip("cyclonedx.validation.json")
    inventory = _full()
    doc = to_cyclonedx(inventory)
    validator = validation.JsonStrictValidator(schema.SchemaVersion.V1_6)
    assert validator.validate_str(json.dumps(doc)) is None
    assert reference_problems(doc) == []
    datasets = _component(inventory)["modelCard"]["modelParameters"]["datasets"]
    assert datasets == [
        {"ref": inventory.entities[1].id},
        {"type": "dataset", "name": "other/data"},
    ]


def test_broken_references_are_found_everywhere() -> None:
    doc = to_cyclonedx(_full())
    dataset = next(c for c in doc["components"] if c["type"] == "data")
    doc["components"].remove(dataset)
    problems = {(p.kind, p.ref) for p in reference_problems(doc)}
    assert problems == {("dangling", dataset["bom-ref"])}
    assert len(reference_problems(doc)) == 3  # dependsOn, its own entry, the model card
    doc["components"] *= 2
    assert "duplicate" in {p.kind for p in reference_problems(doc)}


def test_external_bom_links_and_malformed_input_are_not_dangling() -> None:
    doc = {
        "dependencies": [{"ref": "urn:cdx:3e671687-395b-41f5-a30f-a58921a69b79/1#x"}, 3],
        "components": None,
        "vulnerabilities": [{"affects": [{"ref": "gone"}]}],
    }
    assert [(p.ref, p.location) for p in reference_problems(doc)] == [
        ("gone", "vulnerabilities[0].affects[0].ref")
    ]


def test_conformance_reports_and_optionally_gates_broken_references(tmp_path: Path) -> None:
    doc = to_cyclonedx(_full())
    good, bad, out = tmp_path / "good.json", tmp_path / "bad.json", tmp_path / "out.json"
    good.write_text(json.dumps(doc))
    doc["dependencies"][0]["dependsOn"].append("model:gone")
    bad.write_text(json.dumps(doc))
    run = CliRunner().invoke
    flag = "--fail-on-broken-references"
    assert run(app, ["conformance", str(good), flag]).exit_code == 0
    shown = run(app, ["conformance", str(bad), "-o", str(out)])
    assert shown.exit_code == 0 and "model:gone" in shown.output
    assert run(app, ["conformance", str(bad), flag]).exit_code == 1
    [problem] = json.loads(out.read_text())["reference_problems"]
    assert problem["ref"] == "model:gone"


# -- compatibility ---------------------------------------------------------------------


def test_json_without_the_new_fields_is_read(tmp_path: Path) -> None:
    inventory = _scan(tmp_path, {"a.py": HUB + _load(revision="main")})
    data = inventory.model_dump(mode="json")
    for entity in data["entities"]:
        for field in ("references", "version_kind", "facts", "digest", "base_models", "datasets"):
            entity.pop(field, None)
        entity["revision_pinned"] = True  # what earlier versions wrote for "main"
    model = _model(load_inventory(json.dumps(data)))
    assert (model.revision, model.version_kind) == ("main", None)
    assert to_cyclonedx(load_inventory(json.dumps(data)))["components"][0].get("version") is None


def test_changing_the_requested_version_is_drift(tmp_path: Path) -> None:
    _write(tmp_path / "a", {"a.py": HUB + _load(revision=SHA)})
    _write(tmp_path / "b", {"a.py": HUB + _load(revision=SHA) + _load(revision="main")})
    report = compare_scan_results(run_scan(tmp_path / "a"), run_scan(tmp_path / "b"))
    assert DriftKind.COMPONENT_CHANGED in {c.kind for c in report.changes}
