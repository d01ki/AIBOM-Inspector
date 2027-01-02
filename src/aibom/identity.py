"""Ids that stay comparable across scans, added next to ``Entity.id``.

Five questions, five ids:

* ``asset_id`` - is it the same logical thing?  Type, name and provider, or for
  something the code does not name (a prompt, an agent) its place in the file's
  order.  Never a line number, a time or the scan target, so a store must key
  it by project.
* ``version_id`` - is its declared content the same?  Not a claim about what a
  provider serves under that name.  Null when the content is not known.
* ``occurrence_id`` (on evidence) - is it the same place in the code?
* ``snapshot_id`` - is the whole result the same?
* ``run_id`` - is it the same execution?  Random.

``Entity.id`` keeps its published value: it is the CycloneDX ``bom-ref`` and
refers to a component inside one document.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from collections.abc import Iterable
from typing import Any
from uuid import NAMESPACE_URL, uuid4, uuid5

from aibom.inventory import Inventory
from aibom.models.analysis import ValueResolution
from aibom.models.entities import Agent, Entity, Model, Package, Prompt, Service, Tool
from aibom.prompts import ordered_prompts

#: Facts about the hub at scan time, not about the scanned repository.
_VOLATILE = {"downloads", "last_modified"}


def new_run_id() -> str:
    return f"run:{uuid4().hex}"


def series_id(target: str) -> str:
    """One id for every scan of a target: a URL, or an absolute path."""
    return str(uuid5(NAMESPACE_URL, target))


def assign_ids(inventory: Inventory) -> None:
    """Derive the asset, version, relationship and snapshot ids in place."""
    keys = logical_keys(inventory)
    assets: dict[str, str] = {}
    for entity in inventory.entities:
        entity.asset_id = f"asset:{entity.type.value}:{_digest(keys[entity.id])}"
        entity.version_id = _version_id(entity)
        assets[entity.id] = entity.asset_id
    for relationship in inventory.relationships:
        relationship.relationship_id = "rel:" + _digest(
            (
                assets.get(relationship.source_id, relationship.source_id),
                relationship.relationship.value,
                assets.get(relationship.target_id, relationship.target_id),
            )
        )
    inventory.metadata.snapshot_id = _snapshot_id(inventory)


def load_inventory(text: str | bytes) -> Inventory:
    """Read an inventory JSON, including one saved before these ids existed."""
    inventory = Inventory.model_validate_json(text)
    if any(entity.asset_id is None for entity in inventory.entities) or (
        inventory.metadata.snapshot_id is None
    ):
        assign_ids(inventory)
    return inventory


def logical_keys(inventory: Inventory) -> dict[str, tuple[str, ...]]:
    """What makes each entity the thing it is, by ``Entity.id``.

    Prompts and agents have no name in the code.  They are told apart by file,
    kind and order, so inserting one before another shifts the later ones.
    """
    keys: dict[str, tuple[str, ...]] = {}
    for (file, kind, sink), prompts in ordered_prompts(
        entity for entity in inventory.entities if isinstance(entity, Prompt)
    ).items():
        for ordinal, prompt in enumerate(prompts):
            keys[prompt.id] = ("prompt", file, kind, sink, str(ordinal))

    agents: dict[tuple[str, str], list[Agent]] = defaultdict(list)
    for entity in inventory.entities:
        if isinstance(entity, Agent):
            file = entity.source_evidence[0].file if entity.source_evidence else entity.name
            agents[(file, entity.framework or "")].append(entity)
        elif not isinstance(entity, Prompt):
            keys[entity.id] = (
                entity.type.value,
                entity.name.strip().lower(),
                (entity.provider_key() or "").lower(),
            )
    for (file, framework), group in agents.items():
        for ordinal, agent in enumerate(sorted(group, key=_position)):
            keys[agent.id] = ("agent", file, framework, str(ordinal))
    return keys


def declared_fields(entity: Entity) -> dict[str, Any]:
    """The security-relevant content the source declares for a component."""
    if isinstance(entity, Model):
        return {
            "provider": entity.provider,
            "revision": entity.revision,
            "revision_pinned": entity.revision_pinned,
            "formats": sorted(entity.formats),
            "requested_versions": sorted(
                {r.requested_version or r.kind.value for r in entity.references}
            ),
            "deployment_ids": entity.deployment_ids,
            "digest": entity.digest,
        }
    if isinstance(entity, Package):
        return {
            "ecosystem": entity.ecosystem,
            "version": entity.version,
            "version_pinned": entity.version_pinned,
        }
    if isinstance(entity, Service):
        return {"kind": entity.kind, "endpoint": entity.endpoint}
    if isinstance(entity, Agent):
        return {
            "framework": entity.framework,
            "tools": sorted(entity.tools),
            "model_refs": sorted(entity.model_refs),
        }
    if isinstance(entity, Tool):
        # The tool's code, not its reachability: state is behavior and is
        # compared as drift, so an identical BOM stays identical.
        return {"framework": entity.framework, "capabilities": tool_signature(entity)}
    return {}


def tool_signature(tool: Tool) -> list[str]:
    return sorted(
        f"{item.kind}:{item.operation}:{','.join(item.controlled_parameters)}"
        for item in tool.capabilities
    )


def _version_id(entity: Entity) -> str | None:
    content = declared_fields(entity)
    if isinstance(entity, Prompt):
        if (
            entity.content_hash is None
            or entity.value_resolution is ValueResolution.UNRESOLVED
            or _is_line_hash(entity)
        ):
            return None
        content = {"content_hash": entity.content_hash}
    elif isinstance(entity, Model) and entity.provider == "local" and entity.digest is None:
        return None  # a path says nothing about the weights behind it
    elif isinstance(entity, Package):
        content["content_hash"] = entity.content_hash
    return "version:" + _digest((entity.asset_id or "", _canonical(content)))


def _is_line_hash(prompt: Prompt) -> bool:
    """The pattern layer hashes the matched line, not the prompt text.

    The line `SYSTEM_PROMPT = \"\"\"` or `content=load()` stays the same while the
    prompt does not.
    """
    return any(
        evidence.matched_pattern == "system-prompt"
        and f"sha256:{prompt.content_hash}>" in evidence.snippet
        for evidence in prompt.source_evidence
    )


def _snapshot_id(inventory: Inventory) -> str:
    parts = [
        *(
            _canonical(entity.model_dump(mode="json", exclude=_VOLATILE))
            for entity in inventory.entities
        ),
        *(_canonical(item.model_dump(mode="json")) for item in inventory.relationships),
        *(_canonical(item.model_dump(mode="json")) for item in inventory.signals),
    ]
    return "snapshot:" + _digest(sorted(parts), length=64)


def _position(entity: Entity) -> tuple[int, int, str]:
    if not entity.source_evidence:
        return (0, 0, entity.name)
    evidence = entity.source_evidence[0]
    return (evidence.line_start, evidence.column_start or 0, entity.name)


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _digest(parts: Iterable[str], length: int = 16) -> str:
    raw = "\x1f".join(parts)
    return hashlib.sha256(raw.encode("utf-8", "surrogatepass")).hexdigest()[:length]
