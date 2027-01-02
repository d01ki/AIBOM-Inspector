"""Hugging Face resolver — enrich HF model/dataset references with hub metadata.

Given entities discovered by a collector, this queries the public Hugging Face
Hub API (read-only) and fills in license, model-card presence, serialization
formats, author, download counts, gated status, and the resolved commit SHA.

Design constraints:

* **Network-optional.** Any transport error is swallowed; the entity is simply
  left unresolved. A scan must never fail because the hub is unreachable.
* **Cache-backed / offline-friendly.** Responses are cached as JSON on disk, so
  repeated scans and air-gapped runs work against a snapshot.
* **Static.** It reads metadata only. It never downloads or loads weights.
* **Injectable.** ``HuggingFaceResolver`` takes a client, so tests supply a fake
  and never touch the network.
"""

from __future__ import annotations

import http.client
import json
import re
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Protocol
from urllib.parse import quote

from aibom.inventory import Inventory
from aibom.models.analysis import ValueResolution
from aibom.models.entities import Dataset, Model, is_hf_repo_id
from aibom.models.model_facts import (
    FactStatus,
    ModelFact,
    UnavailableReason,
    VersionKind,
    is_commit,
)

_HF_API = "https://huggingface.co/api"
_USER_AGENT = "aibom-inspector (+https://github.com/d01ki/AIBOM-Inspector)"
_DEFAULT_TIMEOUT = 10.0

# filename extension -> serialization format label
_FORMAT_BY_SUFFIX = {
    ".safetensors": "safetensors", ".gguf": "gguf", ".onnx": "onnx", ".h5": "h5",
    ".pt": "pt", ".pth": "pth", ".ckpt": "ckpt", ".pkl": "pickle", ".pickle": "pickle",
    ".msgpack": "msgpack", ".bin": "bin", ".pb": "pb",
}


_HTTP_REASONS = {
    401: UnavailableReason.ACCESS_DENIED,  # also the hub's answer for a repo that does not exist
    403: UnavailableReason.ACCESS_DENIED,
    404: UnavailableReason.NOT_FOUND,
    429: UnavailableReason.RATE_LIMITED,
}
_RE_REVISION = re.compile(r"[A-Za-z0-9][\w.\-]*(?:/[\w\-][\w.\-]*)*", re.ASCII)
_RE_CARD_NAME = re.compile(r"[A-Za-z0-9][\w.\-]*(?:/[\w.\-]+)?", re.ASCII)
_HUB_FIELDS = ("resolved_revision", "license", "base_models", "datasets")


def _is_revision(value: str) -> bool:
    """It comes from scanned code and becomes part of a URL and a cache file name."""
    return len(value) <= 200 and _RE_REVISION.fullmatch(value) is not None


class HubClient(Protocol):
    """Minimal read-only hub client contract (so tests can fake it)."""

    def fetch_model(self, repo_id: str, revision: str | None = None) -> dict[str, Any] | None: ...
    def fetch_dataset(self, repo_id: str) -> dict[str, Any] | None: ...


class HFClient:
    """Read-only Hugging Face Hub API client with an on-disk JSON cache.

    Returns ``None`` for any repo that cannot be fetched (404, offline, timeout),
    which the resolver treats as "leave unresolved".
    """

    def __init__(
        self,
        *,
        cache_dir: str | Path | None = None,
        timeout: float = _DEFAULT_TIMEOUT,
        offline: bool = False,
    ) -> None:
        self.cache_dir = Path(cache_dir).expanduser() if cache_dir else None
        self.timeout = timeout
        self.offline = offline
        #: Why the last fetch returned None.
        self.failure: UnavailableReason | None = None

    def fetch_model(self, repo_id: str, revision: str | None = None) -> dict[str, Any] | None:
        return self._fetch("models", repo_id, revision)

    def fetch_dataset(self, repo_id: str) -> dict[str, Any] | None:
        return self._fetch("datasets", repo_id)

    # -- internals -------------------------------------------------------------

    def _fetch(
        self, kind: str, repo_id: str, revision: str | None = None
    ) -> dict[str, Any] | None:
        self.failure = None
        if revision is not None and not _is_revision(revision):
            return self._failed(UnavailableReason.INVALID_VERSION)
        entry = repo_id if revision is None else f"{repo_id}@{quote(revision, safe='')}"
        cached = self._cache_read(kind, entry)
        if cached is not None:
            return cached
        if self.offline:
            return self._failed(UnavailableReason.NOT_CACHED)
        url = f"{_HF_API}/{kind}/{repo_id}"
        if revision is not None:
            url += f"/revision/{quote(revision, safe='')}"
        req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:  # noqa: S310
                data = json.loads(resp.read().decode("utf-8"))
        except urllib.error.HTTPError as exc:
            return self._failed(_HTTP_REASONS.get(exc.code, UnavailableReason.NETWORK_ERROR))
        except ValueError:
            return self._failed(UnavailableReason.INVALID_RESPONSE)
        except (
            urllib.error.URLError,
            http.client.HTTPException,  # e.g. a reply cut off mid-body
            TimeoutError,
            OSError,
        ):
            return self._failed(UnavailableReason.NETWORK_ERROR)
        if not isinstance(data, dict):
            return self._failed(UnavailableReason.INVALID_RESPONSE)
        self._cache_write(kind, entry, data)
        return data

    def _failed(self, reason: UnavailableReason) -> dict[str, Any] | None:
        self.failure = reason
        return None

    def _cache_path(self, kind: str, repo_id: str) -> Path | None:
        if self.cache_dir is None:
            return None
        safe = repo_id.replace("/", "__")
        return self.cache_dir / kind / f"{safe}.json"

    def _cache_read(self, kind: str, repo_id: str) -> dict[str, Any] | None:
        path = self._cache_path(kind, repo_id)
        if path is None or not path.exists():
            return None
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (ValueError, OSError):
            return None
        return data if isinstance(data, dict) else None

    def _cache_write(self, kind: str, repo_id: str, data: dict[str, Any]) -> None:
        path = self._cache_path(kind, repo_id)
        if path is None:
            return
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(json.dumps(data, indent=2), encoding="utf-8")
        except OSError:
            pass


class HuggingFaceResolver:
    """Enrich HF-provider ``Model`` and ``Dataset`` entities in an inventory."""

    name = "huggingface"

    def __init__(self, client: HubClient | None = None) -> None:
        self.client = client or HFClient()

    def resolve(self, inventory: Inventory) -> None:
        for entity in inventory.entities:
            if isinstance(entity, Model):
                self._resolve_model(entity)
            elif isinstance(entity, Dataset):
                self._resolve_dataset(entity)

    # -- per-entity ------------------------------------------------------------

    def _resolve_model(self, model: Model) -> None:
        if model.provider != "huggingface":
            return
        if model.value_resolution is ValueResolution.UNRESOLVED:
            return
        if not is_hf_repo_id(model.name):
            _unavailable(model, UnavailableReason.UNSUPPORTED_NAME)
            return
        wanted = {
            (r.requested_version, r.kind is VersionKind.UNRESOLVED) for r in model.references
        } or {(model.revision, False)}
        # With several versions, or an unknown one, only the default branch can be asked for.
        revision, unresolved = next(iter(wanted)) if len(wanted) == 1 else (None, False)
        meta = (
            self.client.fetch_model(model.name)
            if revision is None
            else self.client.fetch_model(model.name, revision)
        )
        if meta is None:
            failure = getattr(self.client, "failure", None)
            _unavailable(model, failure or UnavailableReason.NOT_FOUND)
            return
        _record_revision(model, meta, revision, unresolved, several=len(wanted) > 1)
        _record_card(model, meta)
        model.author = model.author or meta.get("author") or model.name.split("/", 1)[0]
        model.downloads = _as_int(meta.get("downloads"))
        model.gated = _as_gated(meta.get("gated"))
        model.last_modified = _as_str(meta.get("lastModified"))
        siblings = _sibling_names(meta)
        model.has_model_card = _has_model_card(meta, siblings)
        for fmt in _formats_from(siblings):
            if fmt not in model.formats:
                model.formats.append(fmt)
        model.resolved = True

    def _resolve_dataset(self, dataset: Dataset) -> None:
        if dataset.source != "huggingface" or not is_hf_repo_id(dataset.name):
            return
        meta = self.client.fetch_dataset(dataset.name)
        if meta is None:
            return
        dataset.author = dataset.author or meta.get("author") or dataset.name.split("/", 1)[0]
        dataset.license = dataset.license or _license_from(meta)
        dataset.downloads = _as_int(meta.get("downloads"))
        dataset.gated = _as_gated(meta.get("gated"))
        dataset.last_modified = _as_str(meta.get("lastModified"))
        if dataset.provenance is None and meta.get("author"):
            dataset.provenance = f"huggingface author: {meta.get('author')}"
        dataset.resolved = True


# ── helpers ──────────────────────────────────────────────────────────────────


def _unavailable(model: Model, reason: UnavailableReason) -> None:
    for field in _HUB_FIELDS:
        model.facts[field] = ModelFact(status=FactStatus.UNAVAILABLE, reason=reason)


def _record_revision(
    model: Model, meta: dict[str, Any], requested: str | None, unresolved: bool, *, several: bool
) -> None:
    sha = _as_str(meta.get("sha"))
    reason = None
    if several:
        reason = UnavailableReason.MULTIPLE_VERSIONS
    elif unresolved:
        reason = UnavailableReason.EXPRESSION_UNRESOLVED
    elif not is_commit(sha):
        reason = UnavailableReason.NOT_REPORTED
    elif is_commit(requested) and sha != requested:
        reason = UnavailableReason.MISMATCH
    if reason is not None:
        model.facts["resolved_revision"] = ModelFact(status=FactStatus.UNAVAILABLE, reason=reason)
        return
    model.resolved_revision = sha
    model.facts["resolved_revision"] = ModelFact(
        status=FactStatus.CONFIRMED, source=f"huggingface:{model.name}@{requested or 'HEAD'}"
    )


def _record_card(model: Model, meta: dict[str, Any]) -> None:
    """License, base models and datasets: what the publisher wrote, not a check of it."""
    raw = meta.get("cardData")
    card = raw if isinstance(raw, dict) else {}
    model.license = model.license or _license_from(meta)
    model.base_models = _card_names(card.get("base_model"))
    model.datasets = _card_names(card.get("datasets"))
    sha = _as_str(meta.get("sha"))
    reported = ModelFact(
        status=FactStatus.REPORTED,
        source=f"huggingface:{model.name}" + (f"@{sha}" if is_commit(sha) else ""),
    )
    missing = ModelFact(status=FactStatus.UNAVAILABLE, reason=UnavailableReason.NOT_DECLARED)
    for field in ("license", "base_models", "datasets"):
        model.facts[field] = reported if getattr(model, field) else missing


def _card_names(value: Any) -> list[str]:
    """Names on a card are free text by a stranger; keep those shaped like a repo id."""
    items = value if isinstance(value, list) else [value]
    return list(
        dict.fromkeys(
            item
            for item in items
            if isinstance(item, str) and len(item) <= 200 and _RE_CARD_NAME.fullmatch(item)
        )
    )


def _sibling_names(meta: dict[str, Any]) -> list[str]:
    siblings = meta.get("siblings")
    if not isinstance(siblings, list):
        return []
    names: list[str] = []
    for s in siblings:
        if isinstance(s, dict) and isinstance(s.get("rfilename"), str):
            names.append(s["rfilename"])
    return names


def _formats_from(filenames: list[str]) -> list[str]:
    out: list[str] = []
    for name in filenames:
        suffix = Path(name).suffix.lower()
        fmt = _FORMAT_BY_SUFFIX.get(suffix)
        if fmt and fmt not in out:
            out.append(fmt)
    return out


def _has_model_card(meta: dict[str, Any], siblings: list[str]) -> bool:
    card = meta.get("cardData")
    if isinstance(card, dict) and card:
        return True
    return any(name.lower() == "readme.md" for name in siblings)


def _license_from(meta: dict[str, Any]) -> str | None:
    card = meta.get("cardData")
    if isinstance(card, dict):
        lic = card.get("license")
        if isinstance(lic, str) and lic:
            return lic
        if isinstance(lic, list) and lic and isinstance(lic[0], str):
            return lic[0]
    # fall back to a ``license:xxx`` tag
    tags = meta.get("tags")
    if isinstance(tags, list):
        for tag in tags:
            if isinstance(tag, str) and tag.startswith("license:"):
                return tag.split(":", 1)[1] or None
    return None


def _as_int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _as_str(value: Any) -> str | None:
    return value if isinstance(value, str) and value else None


def _as_gated(value: Any) -> bool | None:
    # HF reports gated as False or a string ("auto"/"manual").
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.lower() not in {"", "false"}
    return None
