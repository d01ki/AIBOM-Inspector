"""Complete each model: one version verdict, and a source or a reason per field."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

from aibom.inventory import Inventory
from aibom.models.analysis import ValueResolution
from aibom.models.entities import Model, is_hf_repo_id
from aibom.models.model_facts import (
    FactStatus,
    ModelFact,
    UnavailableReason,
    VersionKind,
    is_commit,
    revision_kind,
    version_in_name,
)

#: Weight files up to this size are hashed; hashing reads bytes, it loads nothing.
MAX_DIGEST_BYTES = 100_000_000
_MAX_CONFIG_BYTES = 1_000_000
_LFS_HEADER = b"version https://git-lfs.github.com/spec/v1\n"
_RE_LFS_OID = re.compile(rb"^oid sha256:([0-9a-f]{64})$", re.MULTILINE)
_BASE_KEY = "base_model_name_or_path"

_HUB_FIELDS = ("resolved_revision", "license", "base_models", "datasets")
FACT_FIELDS = ("requested_version", "digest", "deployment_id", *_HUB_FIELDS)
_ORDER = list(VersionKind)


def unavailable(reason: UnavailableReason) -> ModelFact:
    return ModelFact(status=FactStatus.UNAVAILABLE, reason=reason)


def finalize_models(inventory: Inventory) -> None:
    """Judge the version over all calls, and explain every field left empty."""
    for entity in inventory.entities:
        if isinstance(entity, Model):
            _finalize(entity)


def _finalize(model: Model) -> None:
    model.version_kind = _version_kind(model)
    # One call that floats is enough for the model to change under the project.
    model.revision_pinned = model.version_kind is VersionKind.COMMIT
    for field in FACT_FIELDS:
        fact = _source_fact(model, field)
        if fact is not None:
            model.facts[field] = fact
        elif field not in model.facts:
            model.facts[field] = unavailable(_reason(model, field))


def _version_kind(model: Model) -> VersionKind:
    if model.value_resolution is ValueResolution.UNRESOLVED:
        return VersionKind.UNRESOLVED
    if model.references:
        return min((item.kind for item in model.references), key=_ORDER.index)
    if model.provider in {"huggingface", "local"}:
        return revision_kind(model.revision)
    return version_in_name(model.name)[1]


def _source_fact(model: Model, field: str) -> ModelFact | None:
    """The fields the calls themselves state."""
    if field == "requested_version":
        found = next((r for r in model.references if r.requested_version), None)
    elif field == "deployment_id":
        found = next((r for r in model.references if r.deployment_id), None)
    else:
        return None
    if found is None:
        return None
    return ModelFact(status=FactStatus.DECLARED, source=f"{found.file}:{found.line}")


def _reason(model: Model, field: str) -> UnavailableReason:
    if model.value_resolution is ValueResolution.UNRESOLVED:
        return UnavailableReason.MODEL_UNRESOLVED
    if field == "requested_version":
        if model.version_kind is VersionKind.UNRESOLVED:
            return UnavailableReason.EXPRESSION_UNRESOLVED
        return UnavailableReason.NOT_DECLARED
    if field == "deployment_id":
        return UnavailableReason.NOT_DECLARED
    if model.provider == "local":
        if field == "resolved_revision":
            return UnavailableReason.NOT_APPLICABLE
        return UnavailableReason.LOCAL_PATH if field == "digest" else UnavailableReason.NOT_DECLARED
    if model.provider == "huggingface":
        if field == "digest":
            return UnavailableReason.NOT_DOWNLOADED
        return UnavailableReason.NOT_REQUESTED
    if model.deployment_ids:
        return UnavailableReason.DEPLOYMENT_ALIAS
    return UnavailableReason.NOT_EXPOSED


def fixed_version(model: Model) -> str | None:
    """The commit, if every call asks for the same one.

    What a branch points to at scan time is ``resolved_revision``; it is not
    the version of the component, which changes with the branch.
    """
    wanted = {item.requested_version for item in model.references} or {model.revision}
    [version] = wanted if len(wanted) == 1 else [None]
    return version if is_commit(version) else None


# -- local weights -------------------------------------------------------------


def describe_weight_file(model: Model, path: Path) -> None:
    """Record the digest, and for an adapter the model it is applied to."""
    try:
        if path.stat().st_size > MAX_DIGEST_BYTES:
            model.facts["digest"] = unavailable(UnavailableReason.FILE_TOO_LARGE)
        else:
            _digest(model, path)
    except OSError:
        model.facts["digest"] = unavailable(UnavailableReason.UNREADABLE)
    if path.name.lower().startswith("adapter_model."):
        _adapter_base(model, path.with_name("adapter_config.json"))


def _digest(model: Model, path: Path) -> None:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        block = handle.read(1 << 20)
        # A Git LFS pointer stands for the file whose digest it contains.
        pointer = _RE_LFS_OID.search(block) if block.startswith(_LFS_HEADER) else None
        if pointer:
            model.digest = pointer.group(1).decode()
            model.facts["digest"] = ModelFact(
                status=FactStatus.DECLARED, source=f"git-lfs pointer {model.name}"
            )
            return
        while block:
            digest.update(block)
            block = handle.read(1 << 20)
    model.digest = digest.hexdigest()
    model.facts["digest"] = ModelFact(status=FactStatus.CONFIRMED, source=f"file {model.name}")


def _adapter_base(model: Model, config: Path) -> None:
    if config.is_symlink() or not config.is_file():
        return
    try:
        if config.stat().st_size > _MAX_CONFIG_BYTES:
            return
        text = config.read_text(encoding="utf-8", errors="replace")
        data = json.loads(text)
    except (OSError, ValueError, RecursionError):
        model.facts["base_models"] = unavailable(UnavailableReason.UNREADABLE)
        return
    base = data.get(_BASE_KEY) if isinstance(data, dict) else None
    if not isinstance(base, str) or not base:
        return
    if not is_hf_repo_id(base):
        model.facts["base_models"] = unavailable(UnavailableReason.LOCAL_PATH)
        return
    line = text.count("\n", 0, text.index(f'"{_BASE_KEY}"')) + 1
    folder = model.name.rpartition("/")[0]
    location = f"{folder}/{config.name}" if folder else config.name
    model.base_models = [base]
    model.facts["base_models"] = ModelFact(
        status=FactStatus.DECLARED, source=f"{location}:{line}"
    )
