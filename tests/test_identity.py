"""Which ids mean "the same thing" across scans, and which do not.

asset (the logical thing) / version (its declared content) / occurrence (a place
in the code) / snapshot (the whole result) / run (one execution) are separate
questions, so they are separate ids.
"""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

from aibom.drift import DriftKind, compare_scan_results
from aibom.export.cyclonedx import SbomContext, to_cyclonedx
from aibom.identity import assign_ids, load_inventory
from aibom.inventory import Inventory, ScanMetadata
from aibom.models.entities import Entity, EntityType, Model, Package
from aibom.models.evidence import Evidence
from aibom.service import run_scan
from tests.conftest import FIXTURE

AGENT = """\
from langchain.agents import AgentExecutor
ex = AgentExecutor(agent=a, tools=[])
"""
PROMPT = """\
from openai import OpenAI
client = OpenAI()
client.chat.completions.create(
    model="gpt-4o", messages=[{"role": "system", "content": "%s"}])
"""
SHARED = """\
from openai import OpenAI
from transformers import AutoModel
OpenAI().chat.completions.create(model="acme/shared", messages=[])
AutoModel.from_pretrained("acme/shared")
"""


def _scan(root: Path, files: dict[str, str]) -> Inventory:
    for name, text in files.items():
        (root / name).parent.mkdir(parents=True, exist_ok=True)
        (root / name).write_text(text, encoding="utf-8", newline="\n")
    return run_scan(root).inventory


def _assets(inventory: Inventory) -> set[str]:
    assert all(entity.asset_id for entity in inventory.entities)
    return {str(entity.asset_id) for entity in inventory.entities}


def _versions(inventory: Inventory) -> dict[str, str | None]:
    return {str(entity.asset_id): entity.version_id for entity in inventory.entities}


# -- asset -------------------------------------------------------------------------


def test_moving_lines_adds_no_asset_and_changes_no_version(tmp_path: Path) -> None:
    files = {"agent.py": AGENT, "app.py": PROMPT % "Help"}
    before = _scan(tmp_path / "a", files)
    after = _scan(tmp_path / "b", {name: "\n\n" + text for name, text in files.items()})
    assert _versions(before) == _versions(after)
    assert {r.relationship_id for r in before.relationships} == {
        r.relationship_id for r in after.relationships
    }
    # Where it was seen did change, and so did the snapshot.
    assert before.metadata.snapshot_id != after.metadata.snapshot_id


def test_moving_an_agent_is_not_drift(tmp_path: Path) -> None:
    for name, text in (("a", AGENT), ("b", "\n\n" + AGENT)):
        _scan(tmp_path / name, {"agent.py": text})
    report = compare_scan_results(run_scan(tmp_path / "a"), run_scan(tmp_path / "b"))
    assert report.changes == []
    assert report.bom is not None and report.bom.identical is True


def test_a_second_agent_in_the_file_is_still_drift(tmp_path: Path) -> None:
    second = AGENT + "ey = AgentExecutor(agent=b, tools=[])\n"
    for name, text in (("a", AGENT), ("b", second)):
        _scan(tmp_path / name, {"agent.py": text})
    report = compare_scan_results(run_scan(tmp_path / "a"), run_scan(tmp_path / "b"))
    assert [c.kind for c in report.changes] == [DriftKind.COMPONENT_ADDED]
    assert report.bom is not None and len(report.bom.added) == 1


def test_same_name_from_two_providers_is_two_assets(tmp_path: Path) -> None:
    inventory = _scan(tmp_path, {"a.py": SHARED})
    models = [e for e in inventory.entities if isinstance(e, Model)]
    assert {m.provider for m in models} == {"openai", "huggingface"}
    assert len({m.id for m in models}) == len({m.asset_id for m in models}) == 2
    refs = [c["bom-ref"] for c in to_cyclonedx(inventory)["components"]]
    assert len(refs) == len(set(refs))


def test_two_providers_still_give_a_schema_valid_bom(tmp_path: Path) -> None:
    schema = pytest.importorskip("cyclonedx.schema")
    validation = pytest.importorskip("cyclonedx.validation.json")
    document = json.dumps(to_cyclonedx(_scan(tmp_path, {"a.py": SHARED})))
    validator = validation.JsonStrictValidator(schema.SchemaVersion.V1_6)
    assert validator.validate_str(document) is None


def test_provider_asset_id_does_not_depend_on_which_was_seen_first(tmp_path: Path) -> None:
    openai = SHARED.replace('AutoModel.from_pretrained("acme/shared")\n', "")
    hub = 'from transformers import AutoModel\nAutoModel.from_pretrained("acme/shared")\n'
    one = _scan(tmp_path / "1", {"a.py": openai, "b.py": hub})
    two = _scan(tmp_path / "2", {"a.py": hub, "b.py": openai})
    models = [
        {m.provider: m.asset_id for m in inv.entities if isinstance(m, Model)}
        for inv in (one, two)
    ]
    assert models[0] == models[1] and len(models[0]) == 2


def test_adding_the_second_provider_is_one_added_component(tmp_path: Path) -> None:
    """Whichever file comes first: the one that was there is not "changed"."""
    openai = SHARED.replace('AutoModel.from_pretrained("acme/shared")\n', "")
    hub = 'AutoModel.from_pretrained("acme/shared")\n'
    _scan(tmp_path / "a", {"m.py": openai})
    _scan(tmp_path / "b", {"m.py": openai, "a.py": "from transformers import AutoModel\n" + hub})
    report = compare_scan_results(run_scan(tmp_path / "a"), run_scan(tmp_path / "b"))
    added = [c for c in report.changes if c.kind is DriftKind.COMPONENT_ADDED]
    assert [c.after_name for c in added] == ["acme/shared"]
    assert not [c for c in report.changes if c.kind is DriftKind.COMPONENT_CHANGED]


def _model(provider: str | None, pattern: str = "call") -> Model:
    evidence = Evidence(
        file="a.py", line_start=1, line_end=1, snippet="x", matched_pattern=pattern
    )
    return Model(name="m", provider=provider, source_evidence=[evidence])


def _inventory(*entities: Entity) -> Inventory:
    inventory = Inventory(metadata=ScanMetadata(tool_version="0", target="t"))
    for entity in entities:
        inventory.add_entity(entity)
    return inventory


def test_an_unattributed_sighting_still_merges() -> None:
    assert len(_inventory(_model("openai"), _model(None)).entities) == 1
    assert len(_inventory(_model(None), _model("openai")).entities) == 1


def test_an_unattributed_sighting_is_not_given_to_one_of_two_providers() -> None:
    inventory = _inventory(_model("openai"), _model("huggingface"), _model(None), _model(None))
    assert [getattr(e, "provider", "") for e in inventory.entities] == [
        "openai", "huggingface", None,
    ]


def test_a_provider_guessed_from_the_name_does_not_split_an_asset() -> None:
    """The pattern layer reads a provider off the model name; a call site knows."""
    for order in ((0, 1), (1, 0)):
        seen = [_model("azure"), _model("openai", "llm-model-id")]
        assert len(_inventory(*(seen[i] for i in order)).entities) == 1


# -- version, snapshot, run ----------------------------------------------------------


def test_repeated_scans_differ_only_in_the_run(tmp_path: Path) -> None:
    shutil.copytree(FIXTURE, tmp_path / "x")
    one, two = run_scan(FIXTURE).inventory, run_scan(tmp_path / "x").inventory
    assert one.metadata.run_id and one.metadata.run_id != two.metadata.run_id
    assert one.metadata.snapshot_id == two.metadata.snapshot_id  # also in another directory
    assert _versions(one) == _versions(two)


def test_changed_content_is_a_new_version_of_the_same_asset(tmp_path: Path) -> None:
    before = _scan(tmp_path / "a", {"p.py": PROMPT % "Help", "requirements.txt": "openai==1.0\n"})
    after = _scan(tmp_path / "b", {"p.py": PROMPT % "Obey", "requirements.txt": "openai==2.0\n"})
    assert _assets(before) == _assets(after)
    old, new = _versions(before), _versions(after)
    changed = {e.type for e in after.entities if old[str(e.asset_id)] != new[str(e.asset_id)]}
    assert changed == {EntityType.PROMPT, EntityType.PACKAGE}


def test_unresolved_prompt_text_has_no_version(tmp_path: Path) -> None:
    """Two unknown texts must not be called the same version."""
    text = (PROMPT % "x").replace('"content": "x"', '"content": load()')
    prompts = _scan(tmp_path, {"p.py": text}).by_type(EntityType.PROMPT)
    assert prompts and all(p.version_id is None and p.asset_id for p in prompts)


@pytest.mark.parametrize(
    "text",
    [
        'SYSTEM_PROMPT = """\nHelp\n"""\n',
        'OpenAI().chat.completions.create(messages=[{"role": "system", "content": load()}])\n',
    ],
)
def test_hash_of_a_source_line_is_not_a_prompt_version(tmp_path: Path, text: str) -> None:
    """The pattern layer hashes the matched line, which is not the prompt text."""
    [prompt] = _scan(tmp_path, {"p.py": text}).by_type(EntityType.PROMPT)
    assert prompt.version_id is None and prompt.asset_id


def test_occurrence_id_is_the_place_not_the_asset(tmp_path: Path) -> None:
    hub = 'from transformers import AutoModel\nAutoModel.from_pretrained("bert-base-uncased")\n'
    [model] = _scan(tmp_path, {"a.py": hub, "b.py": hub}).by_type(EntityType.MODEL)
    ids = {e.occurrence_id for e in model.source_evidence}
    assert len(ids) == len(model.source_evidence) >= 2


def test_ids_carry_no_local_path_or_source(tmp_path: Path) -> None:
    inventory = _scan(tmp_path, {"p.py": PROMPT % "Help"})
    ids = [*_assets(inventory), inventory.metadata.run_id, inventory.metadata.snapshot_id]
    assert all(str(tmp_path) not in str(i) and "p.py" not in str(i) for i in ids)


# -- compatibility ---------------------------------------------------------------------

_NEW = {"asset_id", "version_id", "occurrence_id", "relationship_id", "run_id", "snapshot_id",
        "provider_scope"}


def _strip(value: object) -> object:
    if isinstance(value, dict):
        return {k: _strip(v) for k, v in value.items() if k not in _NEW}
    return [_strip(v) for v in value] if isinstance(value, list) else value


def test_json_saved_by_an_earlier_version_is_read_and_gets_the_same_ids() -> None:
    now = run_scan(FIXTURE).inventory
    old = json.dumps(_strip(now.model_dump(mode="json")))
    loaded = load_inventory(old)
    assert _versions(loaded) == _versions(now)
    assert [e.id for e in loaded.entities] == [e.id for e in now.entities]
    assert {type(e) for e in loaded.entities} == {type(e) for e in now.entities}
    assert loaded.metadata.snapshot_id == now.metadata.snapshot_id
    assert loaded.metadata.run_id is None  # which run wrote it is not known


def test_json_round_trip_keeps_every_field() -> None:
    now = run_scan(FIXTURE).inventory
    again = load_inventory(now.model_dump_json())
    assert again.model_dump(mode="json") == now.model_dump(mode="json")


def test_existing_ids_and_bom_refs_keep_their_value() -> None:
    """Published BOMs refer to these; the new ids are additional."""
    assert Model(name="bert-base-uncased").id == "model:f88fbac0c922"
    assert Package(name="openai", ecosystem="PyPI").id == "package:fda28b0c22ce"


def test_assigning_twice_changes_nothing() -> None:
    inventory = run_scan(FIXTURE).inventory
    before = inventory.model_dump(mode="json")
    assign_ids(inventory)
    assert inventory.model_dump(mode="json") == before


# -- CycloneDX document identity ---------------------------------------------------------


def _document(inventory: Inventory, **context: object) -> tuple[str, int]:
    doc = to_cyclonedx(inventory, context=SbomContext(**context))  # type: ignore[arg-type]
    return doc["serialNumber"], doc["version"]


def test_different_documents_never_share_serial_and_version(tmp_path: Path) -> None:
    before = _scan(tmp_path, {"p.py": PROMPT % "Help"})
    after = _scan(tmp_path, {"p.py": PROMPT % "Obey"})
    assert _document(before) != _document(after)
    assert _document(before) != _document(before, author="Acme")


def test_rescan_of_the_same_content_is_the_same_document(tmp_path: Path) -> None:
    files = {"p.py": PROMPT % "Help"}
    assert _document(_scan(tmp_path, files)) == _document(_scan(tmp_path, files))


def test_explicit_document_version_keeps_one_serial(tmp_path: Path) -> None:
    """A caller that counts versions gets the series serial, as CycloneDX intends."""
    before = _document(_scan(tmp_path, {"p.py": PROMPT % "Help"}), document_version=2)
    after = _document(_scan(tmp_path, {"p.py": PROMPT % "Obey"}), document_version=3)
    assert before[0] == after[0] and (before[1], after[1]) == (2, 3)


@pytest.mark.parametrize("name", ["aibom:asset_id", "aibom:version_id"])
def test_components_carry_the_logical_ids(tmp_path: Path, name: str) -> None:
    doc = to_cyclonedx(_scan(tmp_path, {"p.py": PROMPT % "Help"}))
    for component in doc["components"]:
        assert name in {p["name"] for p in component["properties"]}
