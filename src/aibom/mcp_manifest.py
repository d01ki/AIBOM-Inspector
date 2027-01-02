"""MCP servers as an administrator recorded them, read from a file and compared.

The code that uses a remote MCP server does not change when the server does.
``aibom-mcp.json`` holds what its ``tools/list`` answered, next to what the
client permits.  This module never contacts a server and never calls a tool.

Two rules:

* A list that could not be fetched is not an empty list.  The manifest states
  for itself and for each server whether it is complete, and anything missing
  from an incomplete one is ``review_required``, never removed.
* Descriptions and the values in a schema stay in the manifest.  A description
  is text that a model follows, and a default can hold anything; the report
  says where something changed, not what it says.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from enum import Enum
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from aibom.agent_security.models import SecEvidence
from aibom.agent_security.safeio import InputError, read_bounded, safe_path

DEFAULT_MCP_MANIFEST = "aibom-mcp.json"
MAX_MCP_MANIFEST_BYTES = 1024 * 1024
_MAX_DEPTH = 64
_MAX_DETAILS = 50
_LEVELS = ["info", "low", "medium", "high", "critical"]
_SECRET_KEY = re.compile(
    r"secret|password|passwd|token|api[_-]?key|access[_-]?key|private[_-]?key|credential",
    re.IGNORECASE,
)

Completeness = Literal["complete", "partial", "failed"]
Permission = Literal["deny", "ask", "allow"]
_PERMISSION = {"deny": 0, "ask": 1, "allow": 2}

EXPANDED, REDUCED, CHANGED, UNCONFIRMED = "expanded", "reduced", "changed", "unconfirmed"


# -- the manifest --------------------------------------------------------------------


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class McpAnnotations(BaseModel):
    """Hints of the server about itself, with the defaults of the specification."""

    model_config = ConfigDict(extra="allow", strict=True)

    title: str | None = None
    readOnlyHint: bool = False
    destructiveHint: bool = True
    idempotentHint: bool = False
    openWorldHint: bool = True


class McpTool(BaseModel):
    """An entry of ``tools/list``, as the server sent it."""

    # A field of a later MCP version is compared, not refused.
    model_config = ConfigDict(extra="allow", strict=True)

    name: str = Field(min_length=1, max_length=200)
    title: str | None = None
    description: str | None = None
    inputSchema: dict[str, Any]
    outputSchema: dict[str, Any] | None = None
    annotations: McpAnnotations = Field(default_factory=McpAnnotations)


class McpPermissions(_Strict):
    """What the client permits; not something the server says."""

    default: Permission | None = None
    tools: dict[str, Permission] = Field(default_factory=dict)

    def of(self, tool: str) -> Permission | None:
        return self.tools.get(tool, self.default)


class McpServer(_Strict):
    name: str = Field(min_length=1, max_length=200)
    version: str | None = Field(default=None, max_length=200)
    status: Completeness = Field(description="Whether `tools` is the whole list.")
    retrieved_at: str | None = Field(default=None, max_length=64)
    instructions: str | None = None
    tools: list[McpTool] = Field(default_factory=list, max_length=5000)
    nextCursor: str | None = Field(default=None, description="Left over from a paged list.")
    permissions: McpPermissions = Field(default_factory=McpPermissions)

    @model_validator(mode="after")
    def _consistent(self) -> McpServer:
        if self.status == "complete" and "tools" not in self.model_fields_set:
            raise ValueError("a complete server needs 'tools'; use status 'failed' otherwise")
        if self.status == "failed" and self.tools:
            raise ValueError("a failed server has no 'tools'; use status 'partial'")
        if len({tool.name for tool in self.tools}) != len(self.tools):
            raise ValueError("two tools have the same name")
        return self

    @property
    def complete(self) -> bool:
        return self.status == "complete" and not self.nextCursor


class McpManifest(_Strict):
    schema_version: Literal[1]
    status: Literal["complete", "partial"] = Field(
        description="Whether `servers` names every server that is in use."
    )
    servers: list[McpServer] = Field(max_length=500)
    display: str = Field(default="", exclude=True)

    @model_validator(mode="before")
    @classmethod
    def _no_display(cls, value: Any) -> Any:
        if isinstance(value, dict) and "display" in value:
            raise ValueError("unknown key 'display'")
        return value

    @model_validator(mode="after")
    def _unique(self) -> McpManifest:
        if len({server.name for server in self.servers}) != len(self.servers):
            raise ValueError("two servers have the same name")
        return self


def load_mcp_manifest(path: Path, display: str) -> McpManifest:
    """Read a manifest; ``display`` is the name that reports use for the file."""
    if not path.is_file():
        raise InputError(f"MCP manifest not found: {display}")
    try:
        text = read_bounded(path, MAX_MCP_MANIFEST_BYTES, label="MCP manifest")
        data = json.loads(
            text.removeprefix("\ufeff"),
            object_pairs_hook=_unique_keys,
            parse_constant=_no_constant,
        )
    except json.JSONDecodeError as exc:
        raise InputError(f"{display}: invalid JSON ({exc.msg} at line {exc.lineno})") from None
    except UnicodeDecodeError:
        raise InputError(f"{display}: not UTF-8 text") from None
    except RecursionError:
        raise InputError(f"{display}: nesting too deep") from None
    except InputError as exc:
        raise InputError(f"{display}: {exc}") from None
    except ValueError:
        raise InputError(f"{display}: a number is out of range") from None
    if not isinstance(data, dict):
        raise InputError(f"{display}: top level must be an object")
    if _deeper_than(data, _MAX_DEPTH):
        raise InputError(f"{display}: nesting too deep")
    _reject_credentials(data, display)
    try:
        manifest = McpManifest.model_validate(data)
    except ValidationError as exc:
        first = exc.errors(include_input=False, include_context=False)[0]
        where = ".".join(str(item) for item in first["loc"])
        raise InputError(f"{display}: {_shown(where) or 'top level'}: {first['msg']}") from None
    manifest.display = display
    return manifest


def find_mcp_manifest(root: Path, reference: str) -> McpManifest | None:
    """The manifest inside a scanned revision, or None when it has none."""
    path = safe_path(root, reference, label="MCP manifest")
    return load_mcp_manifest(path, reference.replace("\\", "/")) if path.is_file() else None


def _unique_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Two equal keys would hide one of them from this tool and not from another."""
    found = dict(pairs)
    if len(found) != len(pairs):
        raise InputError("an object has the same key twice")
    return found


def _no_constant(name: str) -> Any:
    raise InputError(f"{name} is not JSON")


def _deeper_than(value: Any, limit: int) -> bool:
    level = [value]
    for _ in range(limit):
        level = [
            child
            for item in level
            if isinstance(item, (dict, list))
            for child in (item.values() if isinstance(item, dict) else item)
        ]
        if not level:
            return False
    return True


def _reject_credentials(data: dict[str, Any], display: str) -> None:
    """Outside of a schema, where a parameter may well be called "token"."""
    servers = data.get("servers")
    for server in servers if isinstance(servers, list) else []:
        tools = server.get("tools") if isinstance(server, dict) else None
        for entry in [server, *(tools if isinstance(tools, list) else [])]:
            for key in entry if isinstance(entry, dict) else []:
                if _SECRET_KEY.search(key):
                    raise InputError(
                        f"{display}: key '{_shown(key)}' looks like a credential; an MCP "
                        "manifest must not contain any"
                    )


# -- JSON Schema -----------------------------------------------------------------------

_SUBSCHEMAS = {
    "additionalProperties", "additionalItems", "unevaluatedItems", "unevaluatedProperties",
    "items", "contains", "propertyNames", "not", "if", "then", "else", "contentSchema",
}  # fmt: skip
_SCHEMA_MAPS = {"properties", "patternProperties", "$defs", "definitions", "dependentSchemas"}
_SCHEMA_SETS = {"anyOf", "oneOf", "allOf"}
_VALUE_SETS = {"required", "enum", "type"}
#: Absent means that everything is accepted.
_OPEN = {
    "additionalProperties", "additionalItems", "unevaluatedItems", "unevaluatedProperties",
    "items", "propertyNames",
}  # fmt: skip
_TYPES = {"string", "number", "integer", "boolean", "object", "array", "null"}
_TEXT = {"title", "description", "$comment"}
_UPPER = {"maximum", "exclusiveMaximum", "maxLength", "maxItems", "maxProperties"}
_LOWER = {"minimum", "exclusiveMinimum", "minLength", "minItems", "minProperties"}
#: Say nothing about what is accepted.
_NOTES = {"default", "examples", "deprecated", "readOnly", "writeOnly", "$schema", "$id"}
_LIMITS = {"pattern", "format", "const", "multipleOf", "uniqueItems"}


class _Effect(str, Enum):
    MORE = "accepts more"
    LESS = "accepts less"
    OTHER = "changed"
    TEXT = "text changed"


class _Difference(BaseModel):
    pointer: str
    effect: _Effect
    note: str

    def line(self, prefix: str = "") -> str:
        return f"{prefix}{self.pointer or '/'}: {self.note}"


def _canonical(value: Any) -> str:
    """Equal for equal JSON data: 1 and 1.0 are, 1 and true are not."""
    return json.dumps(_numbers(value), sort_keys=True, separators=(",", ":"))


def _numbers(value: Any) -> Any:
    if isinstance(value, dict):
        return {key: _numbers(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_numbers(item) for item in value]
    return int(value) if isinstance(value, float) and value.is_integer() else value


def _normal(schema: Any) -> Any:
    """The schema with every list sorted whose order has no meaning.

    Position decides: ``required`` is a keyword in a schema, a name under
    ``properties`` and data inside a ``default``.
    """
    if not isinstance(schema, dict):
        return schema
    found: dict[str, Any] = {}
    for key, value in schema.items():
        if key in _SUBSCHEMAS:
            # A list of item schemas (older drafts) is one schema per position.
            value = [_normal(i) for i in value] if isinstance(value, list) else _normal(value)
        elif key in _SCHEMA_MAPS and isinstance(value, dict):
            value = {name: _normal(item) for name, item in value.items()}
        elif key == "prefixItems" and isinstance(value, list):
            value = [_normal(item) for item in value]
        elif key in _SCHEMA_SETS and isinstance(value, list):
            value = sorted((_normal(item) for item in value), key=_canonical)
        elif key in _VALUE_SETS:
            value = _set(value if isinstance(value, list) else [value])
        elif key in {"dependentRequired", "dependencies"} and isinstance(value, dict):
            value = {
                name: _set(item) if isinstance(item, list) else _normal(item)
                for name, item in value.items()
            }
        found[key] = value
    return found


def _set(values: list[Any]) -> list[Any]:
    return [item for _, item in sorted({_canonical(item): item for item in values}.items())]


def _same(old: Any, new: Any) -> bool:
    return _canonical(old) == _canonical(new)


def compare_schemas(old: Any, new: Any) -> list[_Difference]:
    """Where two schemas differ, and whether the new one accepts more or less."""
    return list(_differences(_normal(old), _normal(new), ""))


def _differences(old: Any, new: Any, at: str) -> Iterable[_Difference]:
    if _same(old, new):
        return
    if not isinstance(old, dict) or not isinstance(new, dict):
        everything: tuple[Any, ...] = (True, {})
        if new is False or old in everything:
            yield _Difference(pointer=at, effect=_Effect.LESS, note="restricted")
        elif old is False or new in everything:
            yield _Difference(pointer=at, effect=_Effect.MORE, note="opened")
        else:
            yield _Difference(pointer=at, effect=_Effect.OTHER, note="changed")
        return
    for key in sorted(old.keys() | new.keys()):
        here = f"{at}/{_escape(key)}"
        before, after = old.get(key), new.get(key)
        if key in old and key in new and _same(before, after):
            continue
        if key in _TEXT:
            yield _Difference(pointer=here, effect=_Effect.TEXT, note="text changed")
        elif key in _OPEN and not isinstance(before, list) and not isinstance(after, list):
            yield from _differences(old.get(key, True), new.get(key, True), here)
        elif key in _SCHEMA_MAPS and isinstance(before or {}, dict) and isinstance(
            after or {}, dict
        ):
            yield from _map_differences(key, before or {}, after or {}, here)
        elif key == "required":
            yield from _required(before or [], after or [], here)
        elif key == "type":
            yield _type(before, after, here)
        elif key == "enum":
            yield _enum(before, after, here)
        elif key in _UPPER | _LOWER:
            yield _limit(key in _UPPER, before, after, here)
        elif key in _LIMITS:
            effect, note = _Effect.OTHER, "changed"
            if key not in old:
                effect, note = _Effect.LESS, "added"
            elif key not in new:
                effect, note = _Effect.MORE, "removed"
            yield _Difference(pointer=here, effect=effect, note=note)
        else:
            note = "added" if key not in old else "removed" if key not in new else "changed"
            yield _Difference(pointer=here, effect=_Effect.OTHER, note=note)


def _map_differences(key: str, old: Any, new: Any, at: str) -> Iterable[_Difference]:
    for name in sorted(old.keys() | new.keys()):
        here = f"{at}/{_escape(name)}"
        if name in old and name in new:
            yield from _differences(old[name], new[name], here)
            continue
        added = name in new
        effect = _Effect.OTHER
        if key == "properties":
            effect = _Effect.MORE if added else _Effect.LESS
        yield _Difference(pointer=here, effect=effect, note="added" if added else "removed")


def _required(old: list[Any], new: list[Any], at: str) -> Iterable[_Difference]:
    for name in _only(new, old):
        yield _Difference(pointer=at, effect=_Effect.LESS, note=f"{_shown(name)} now required")
    for name in _only(old, new):
        yield _Difference(pointer=at, effect=_Effect.MORE, note=f"{_shown(name)} now optional")


def _type(old: Any, new: Any, at: str) -> _Difference:
    # Anything that is no type name is not repeated.
    names = [[i if i in _TYPES else "other" for i in map(str, side or [])] for side in (old, new)]
    note = " -> ".join(", ".join(side) or "any" for side in names)
    wide = [
        {_canonical(item) for item in [*(side or []), *(["integer"] if "number" in names_ else [])]}
        for side, names_ in zip((old, new), names, strict=True)
    ]
    effect = _Effect.OTHER
    if new is None or (old is not None and wide[0] < wide[1]):
        effect = _Effect.MORE
    elif old is None or wide[1] < wide[0]:
        effect = _Effect.LESS
    return _Difference(pointer=at, effect=effect, note=note)


def _enum(old: Any, new: Any, at: str) -> _Difference:
    if old is None:
        return _Difference(pointer=at, effect=_Effect.LESS, note="limited to a list of values")
    if new is None:
        return _Difference(pointer=at, effect=_Effect.MORE, note="no longer a list of values")
    added, removed = len(_only(new, old)), len(_only(old, new))
    effect = _Effect.OTHER if added and removed else _Effect.MORE if added else _Effect.LESS
    return _Difference(
        pointer=at, effect=effect, note=f"{added} value(s) added, {removed} removed"
    )


def _limit(upper: bool, old: Any, new: Any, at: str) -> _Difference:
    sides = [item if _is_number(item) else None for item in (old, new)]
    if (old is not None and sides[0] is None) or (new is not None and sides[1] is None):
        return _Difference(pointer=at, effect=_Effect.OTHER, note="changed")
    before, after = sides
    if before is None or after is None:
        looser = after is None
    else:
        looser = after > before if upper else after < before
    note = " -> ".join("none" if item is None else str(item) for item in sides)
    return _Difference(
        pointer=at, effect=_Effect.MORE if looser else _Effect.LESS, note=note
    )


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def _only(items: list[Any], others: list[Any]) -> list[Any]:
    known = {_canonical(item) for item in others}
    return [item for item in items if _canonical(item) not in known]


def _escape(key: str) -> str:
    return _shown(key.replace("~", "~0").replace("/", "~1"))


# -- comparison ------------------------------------------------------------------------


class McpChange(BaseModel):
    """One difference between two manifests."""

    id: str
    kind: str = Field(
        description="server_added | server_removed | server_changed | tool_added | tool_removed | "
        "description_changed | input_schema_changed | output_schema_changed | "
        "annotation_changed | metadata_changed | permission_weakened | permission_tightened | "
        "default_permission_weakened | default_permission_tightened | review_required"
    )
    direction: str = Field(description="expanded | reduced | changed | unconfirmed")
    severity: str
    server: str | None = None
    tool: str | None = None
    title: str
    description: str
    before: list[str] = Field(default_factory=list)
    after: list[str] = Field(default_factory=list)
    details: list[str] = Field(default_factory=list, description="Where, never the text there.")
    reason: str | None = Field(default=None, description="For review_required: what is missing.")
    confirmed: bool = Field(
        default=True, description="Both manifests have it. Says nothing about the server now."
    )
    gates: bool = Field(default=False, description="Whether it may fail a --fail-on gate.")
    before_evidence: list[SecEvidence] = Field(default_factory=list)
    after_evidence: list[SecEvidence] = Field(default_factory=list)


class McpDriftReport(BaseModel):
    """Comparison of two MCP manifests."""

    status: str = Field(
        description="changed | review_required | no_change | no_change_found (a list was not "
        "complete on both sides alike)"
    )
    changes: list[McpChange] = Field(default_factory=list)
    kind_counts: dict[str, int] = Field(default_factory=dict)
    incomplete: list[str] = Field(
        default_factory=list, description="What the candidate manifest does not have."
    )


def compare_mcp(baseline: McpManifest | None, candidate: McpManifest | None) -> McpDriftReport:
    """Compare two manifests; None is a manifest that is not there."""
    diff = _Diff(baseline, candidate)
    diff.run()
    diff.changes.sort(
        key=lambda c: (-_LEVELS.index(c.severity), c.kind, c.server or "", c.tool or "", c.id)
    )
    counts: dict[str, int] = {}
    for change in diff.changes:
        counts[change.kind] = counts.get(change.kind, 0) + 1
    incomplete = _incomplete(candidate)
    if any(change.confirmed for change in diff.changes):
        status = "changed"
    elif diff.changes:
        status = "review_required"
    else:
        status = "no_change_found" if incomplete or _incomplete(baseline) else "no_change"
    return McpDriftReport(
        status=status,
        changes=diff.changes,
        kind_counts=dict(sorted(counts.items())),
        incomplete=incomplete,
    )


def _incomplete(manifest: McpManifest | None) -> list[str]:
    if manifest is None:
        return ["no MCP manifest"]
    found = ["the list of servers is partial"] if manifest.status != "complete" else []
    return found + [
        f"{_shown(server.name)}: tools {'not retrieved' if failed else 'only in part'}"
        for server in manifest.servers
        if not server.complete
        for failed in [server.status == "failed"]
    ]


_Side = tuple[McpManifest, int]


class _Diff:
    def __init__(self, old: McpManifest | None, new: McpManifest | None) -> None:
        self.old, self.new = old, new
        self.changes: list[McpChange] = []

    def run(self) -> None:
        if self.old is None or self.new is None:
            here = self.old or self.new
            if here is not None:
                side = "candidate" if self.new is None else "baseline"
                self._review(
                    None, None, "MCP manifest missing",
                    f"The {side} has no MCP manifest, so its servers are not known.",
                    "manifest_missing", "medium",
                    old=_at(self.old, "") if self.old else None,
                    new=_at(self.new, "") if self.new else None,
                )  # fmt: skip
            return
        olds = {server.name: index for index, server in enumerate(self.old.servers)}
        news = {server.name: index for index, server in enumerate(self.new.servers)}
        for name in sorted(olds.keys() | news.keys()):
            if name in olds and name in news:
                self._server(olds[name], news[name])
            elif name in olds:
                self._server_gone(olds[name])
            else:
                self._server_new(news[name])

    # -- servers --

    def _server_gone(self, index: int) -> None:
        assert self.old is not None and self.new is not None
        server, place = self.old.servers[index], _at(self.old, f"/servers/{index}")
        text = f"The server had {len(server.tools)} tool(s)."
        if self.new.status != "complete":
            self._review(
                server, None, "Server not in the manifest",
                f"{text} The candidate manifest is partial, so this is no removal.",
                "manifest_incomplete", "medium", old=place,
            )  # fmt: skip
        else:
            self._add(
                "server_removed", REDUCED, "info", server, None, "Server removed", text, old=place
            )

    def _server_new(self, index: int) -> None:
        assert self.old is not None and self.new is not None
        server, place = self.new.servers[index], _at(self.new, f"/servers/{index}")
        names = [f"{_shown(tool.name)}: {_permission(server, tool)}" for tool in server.tools]
        count = len(names) if server.complete else f"at least {len(names)}"
        text = f"The server has {count} tool(s)."
        severity = max(
            ["medium", *(_tool_severity(server, tool) for tool in server.tools)],
            key=_LEVELS.index,
        )
        if self.old.status != "complete":
            self._review(
                None, server, "Server seen for the first time",
                f"{text} The baseline manifest is partial, so it may have been in use before.",
                "baseline_incomplete", severity, new=place, after=names,
            )  # fmt: skip
        else:
            self._add(
                "server_added", EXPANDED, severity, None, server, "Server added", text,
                new=place, after=names,
            )  # fmt: skip

    def _server(self, was: int, now: int) -> None:
        assert self.old is not None and self.new is not None
        old, new = self.old.servers[was], self.new.servers[now]
        places = _at(self.old, f"/servers/{was}"), _at(self.new, f"/servers/{now}")
        fetched = old.status != "failed" and new.status != "failed"
        if fetched and old.version != new.version:
            self._add(
                "server_changed", CHANGED, "info", old, new, "Server version changed",
                "The server reports another version.",
                before=[_shown(old.version or "none")], after=[_shown(new.version or "none")],
                old=_under(places[0], "version"), new=_under(places[1], "version"),
            )  # fmt: skip
        if fetched:
            self._text(
                old, new, None, {"instructions": (old.instructions, new.instructions)}, [], places
            )
        self._default_permission(old, new, places)
        self._tool_permissions(old, new, places)
        if old.status == "failed" and new.status == "failed":
            return
        if new.status == "failed":
            self._review(
                old, new, "Tools of a server could not be retrieved",
                f"The baseline has {len(old.tools)} tool(s). None of them is known to be gone.",
                "not_retrieved", "medium", old=places[0], new=places[1],
            )  # fmt: skip
            return
        if old.status == "failed":
            self._review(
                old, new, "Tools of a server are known for the first time",
                f"The candidate has {len(new.tools)} tool(s). Which of them are new is not "
                "known, because the baseline could not retrieve them.",
                "baseline_not_retrieved",
                max(["medium", *(_tool_severity(new, t) for t in new.tools)], key=_LEVELS.index),
                after=[f"{_shown(t.name)}: {_permission(new, t)}" for t in new.tools],
                old=places[0], new=places[1],
            )  # fmt: skip
            return
        self._tools(old, new, places)

    def _default_permission(
        self, old: McpServer, new: McpServer, places: tuple[SecEvidence, SecEvidence]
    ) -> None:
        was, now = old.permissions.default, new.permissions.default
        if was == now:
            return
        places = (_under(places[0], "permissions"), _under(places[1], "permissions"))
        self._permissions(
            "default_permission", old, new, None, was, now, "medium", places,
            "Applies to every tool without a setting of its own, also to later ones.",
        )  # fmt: skip

    def _tool_permissions(
        self, old: McpServer, new: McpServer, places: tuple[SecEvidence, SecEvidence]
    ) -> None:
        """The client's settings, which are known also when the server did not answer."""
        olds, news = ({tool.name: tool for tool in side.tools} for side in (old, new))
        names = olds.keys() & news.keys() | old.permissions.tools.keys()
        names |= new.permissions.tools.keys()
        if old.complete and new.complete:
            names -= olds.keys() ^ news.keys()  # added or removed, and shown as that
        places = (_under(places[0], "permissions"), _under(places[1], "permissions"))
        for name in sorted(names):
            was, now = old.permissions.of(name), new.permissions.of(name)
            if was == now:
                continue
            tool = news.get(name) or olds.get(name)
            severity = _tool_severity(new, tool) if tool else "medium"
            self._permissions(
                "permission", old, new, name, was, now,
                max("medium", severity, key=_LEVELS.index), places,
                "What the client does when the model asks for this tool.",
            )  # fmt: skip

    # -- tools --

    def _tools(
        self, old: McpServer, new: McpServer, places: tuple[SecEvidence, SecEvidence]
    ) -> None:
        if old.complete and not new.complete:
            self._review(
                old, new, "The tool list of a server is not complete",
                "More tools may be there than the candidate manifest shows.",
                "list_incomplete", "medium", old=places[0], new=places[1],
            )  # fmt: skip
        olds = {tool.name: index for index, tool in enumerate(old.tools)}
        news = {tool.name: index for index, tool in enumerate(new.tools)}
        for name in sorted(olds.keys() | news.keys()):
            was = _under(places[0], f"tools/{olds[name]}") if name in olds else None
            now = _under(places[1], f"tools/{news[name]}") if name in news else None
            if was is not None and now is not None:
                self._tool(old, new, old.tools[olds[name]], new.tools[news[name]], (was, now))
            elif was is not None:
                if new.complete:
                    self._add(
                        "tool_removed", REDUCED, "info", old, new, "Tool removed",
                        "The server no longer offers it.", tool=name, old=was,
                    )  # fmt: skip
                else:
                    self._review(
                        old, new, "A tool is no longer seen",
                        "The candidate's list is not complete, so this is no removal.",
                        "list_incomplete", "low", tool=name, old=was,
                    )  # fmt: skip
            else:
                tool = new.tools[news[name]]
                severity, after = _tool_severity(new, tool), [_permission(new, tool)]
                if old.complete:
                    self._add(
                        "tool_added", EXPANDED, severity, old, new, "Tool added",
                        f"The server says about itself: {_hints(tool)}.",
                        tool=name, after=after, new=now,
                    )  # fmt: skip
                else:
                    self._review(
                        old, new, "A tool is seen for the first time",
                        "The baseline's list is not complete, so it may have been there before.",
                        "baseline_incomplete", severity, tool=name, after=after, new=now,
                    )  # fmt: skip

    def _tool(
        self,
        old_server: McpServer,
        new_server: McpServer,
        old: McpTool,
        new: McpTool,
        places: tuple[SecEvidence, SecEvidence],
    ) -> None:
        servers = old_server, new_server
        input_diff = compare_schemas(old.inputSchema, new.inputSchema)
        output_diff = compare_schemas(old.outputSchema or True, new.outputSchema or True)
        if (old.outputSchema is None) != (new.outputSchema is None) and not output_diff:
            output_diff = [_Difference(pointer="", effect=_Effect.OTHER, note="declared or not")]
        self._text(
            *servers,
            new.name,
            {
                "title": (old.title, new.title),
                "description": (old.description, new.description),
                "annotations/title": (old.annotations.title, new.annotations.title),
            },
            [
                item.line(name)
                for name, diff in (("inputSchema", input_diff), ("outputSchema", output_diff))
                for item in diff
                if item.effect is _Effect.TEXT
            ],
            places,
        )
        self._schema("input", servers, new.name, input_diff, places)
        self._schema("output", servers, new.name, output_diff, places)
        self._annotations(servers, old, new, places)
        self._metadata(servers, old, new, places)

    def _schema(
        self,
        which: str,
        servers: tuple[McpServer, McpServer],
        tool: str,
        differences: list[_Difference],
        places: tuple[SecEvidence, SecEvidence],
    ) -> None:
        found = [item for item in differences if item.effect is not _Effect.TEXT]
        if not found:
            return
        effects = {item.effect for item in found}
        direction = CHANGED
        if which == "input" and effects == {_Effect.MORE}:
            direction = EXPANDED
        elif which == "input" and effects == {_Effect.LESS}:
            direction = REDUCED
        severity = "low"
        if which == "input":
            severity = "info" if direction is REDUCED else "medium"
        text = {
            EXPANDED: "The tool accepts more than before.",
            REDUCED: "The tool accepts less than before.",
            CHANGED: f"The {which} of the tool has another form.",
        }[direction]
        self._add(
            f"{which}_schema_changed", direction, severity, *servers,
            f"{which.capitalize()} schema changed", text, tool=tool,
            details=[item.line() for item in found],
            old=_under(places[0], f"{which}Schema"), new=_under(places[1], f"{which}Schema"),
        )  # fmt: skip

    def _text(
        self,
        old: McpServer,
        new: McpServer,
        tool: str | None,
        fields: dict[str, tuple[str | None, str | None]],
        details: list[str],
        places: tuple[SecEvidence, SecEvidence],
    ) -> None:
        changed = [name for name, (was, now) in fields.items() if was != now]
        if not changed and not details:
            return
        self._add(
            "description_changed", CHANGED, "medium", old, new, "Description changed",
            "A model reads this text when it decides what to do. Read it in the manifest.",
            tool=tool,
            before=[f"{name}: {_digest(fields[name][0])}" for name in changed],
            after=[f"{name}: {_digest(fields[name][1])}" for name in changed],
            details=details, old=places[0], new=places[1],
        )  # fmt: skip

    def _annotations(
        self,
        servers: tuple[McpServer, McpServer],
        old: McpTool,
        new: McpTool,
        places: tuple[SecEvidence, SecEvidence],
    ) -> None:
        was, now = old.annotations, new.annotations
        #: hint, the value that promises less, severity when it is lost
        rules = (
            ("readOnlyHint", False, "high"),
            ("destructiveHint", True, "high"),
            ("openWorldHint", True, "medium"),
            ("idempotentHint", False, "low"),
        )
        changed = [rule for rule in rules if getattr(was, rule[0]) != getattr(now, rule[0])]
        if not changed:
            return
        worse = [rule for rule in changed if getattr(now, rule[0]) is rule[1]]
        direction = REDUCED if not worse else EXPANDED if len(worse) == len(changed) else CHANGED
        severity = max((rule[2] for rule in worse), key=_LEVELS.index, default="info")
        self._add(
            "annotation_changed", direction, severity, *servers, "Annotation changed",
            "What the server says about the tool. It is a hint and not checked.", tool=new.name,
            before=[f"{rule[0]}: {str(getattr(was, rule[0])).lower()}" for rule in changed],
            after=[f"{rule[0]}: {str(getattr(now, rule[0])).lower()}" for rule in changed],
            old=places[0], new=places[1],
        )  # fmt: skip

    def _metadata(
        self,
        servers: tuple[McpServer, McpServer],
        old: McpTool,
        new: McpTool,
        places: tuple[SecEvidence, SecEvidence],
    ) -> None:
        was = {**(old.model_extra or {}), **_prefixed(old.annotations.model_extra)}
        now = {**(new.model_extra or {}), **_prefixed(new.annotations.model_extra)}
        details = [
            f"{_shown(key)}: "
            + ("added" if key not in was else "removed" if key not in now else "changed")
            for key in sorted(was.keys() | now.keys())
            if key not in was or key not in now or not _same(was[key], now[key])
        ]
        if details:
            self._add(
                "metadata_changed", CHANGED, "low", *servers, "Other fields changed",
                "Fields of the tool that this version does not interpret.", tool=new.name,
                details=details, old=places[0], new=places[1],
            )  # fmt: skip

    def _permissions(
        self,
        prefix: str,
        old: McpServer,
        new: McpServer,
        tool: str | None,
        was: Permission | None,
        now: Permission | None,
        severity: str,
        places: tuple[SecEvidence, SecEvidence],
        text: str,
    ) -> None:
        before = [str(was or "not stated")]
        after = [str(now or "not stated")]
        label = "Default permission" if prefix.startswith("default") else "Permission"
        if was is None or now is None:
            self._review(
                old, new, f"{label} is not known", f"{text} One side does not state it.",
                "permission_not_stated", "medium", tool=tool, before=before, after=after,
                old=places[0], new=places[1],
            )  # fmt: skip
            return
        weaker = _PERMISSION[now] > _PERMISSION[was]
        verb = "weakened" if weaker else "tightened"
        self._add(
            f"{prefix}_{verb}", EXPANDED if weaker else REDUCED, severity if weaker else "info",
            old, new, f"{label} {verb}", text, tool=tool, before=before, after=after,
            old=places[0], new=places[1],
        )  # fmt: skip

    # -- results --

    def _review(
        self,
        old_server: McpServer | None,
        new_server: McpServer | None,
        title: str,
        description: str,
        reason: str,
        severity: str,
        **more: Any,
    ) -> None:
        self._add(
            "review_required", UNCONFIRMED, severity, old_server, new_server, title, description,
            reason=reason, **more,
        )  # fmt: skip

    def _add(
        self,
        kind: str,
        direction: str,
        severity: str,
        old_server: McpServer | None,
        new_server: McpServer | None,
        title: str,
        description: str,
        *,
        tool: str | None = None,
        before: list[str] | None = None,
        after: list[str] | None = None,
        details: list[str] | None = None,
        reason: str | None = None,
        old: SecEvidence | None = None,
        new: SecEvidence | None = None,
    ) -> None:
        server = new_server or old_server
        details = details or []
        if len(details) > _MAX_DETAILS:
            details = [*details[:_MAX_DETAILS], f"and {len(details) - _MAX_DETAILS} more"]
        name = _shown(server.name) if server else None
        raw = [kind, name or "", tool or "", reason or "", title, *(before or []), *(after or [])]
        digest = hashlib.sha256("\x1f".join([*raw, *details]).encode("utf-8", "surrogatepass"))
        confirmed = kind != "review_required"
        self.changes.append(
            McpChange(
                id=f"mcp:{digest.hexdigest()[:16]}",
                kind=kind,
                direction=direction,
                severity=severity,
                server=name,
                tool=_shown(tool) if tool is not None else None,
                title=title,
                description=description,
                before=before or [],
                after=after or [],
                details=details,
                reason=reason,
                confirmed=confirmed,
                gates=confirmed and severity != "info" and direction != REDUCED,
                before_evidence=[old] if old else [],
                after_evidence=[new] if new else [],
            )
        )


def _prefixed(extra: dict[str, Any] | None) -> dict[str, Any]:
    return {f"annotations/{key}": value for key, value in (extra or {}).items()}


def _at(manifest: McpManifest, pointer: str) -> SecEvidence:
    return SecEvidence(file=manifest.display, pointer=pointer, kind="mcp_manifest")


def _under(place: SecEvidence, name: str) -> SecEvidence:
    return place.model_copy(update={"pointer": f"{place.pointer}/{name}"})


def _permission(server: McpServer, tool: McpTool) -> str:
    return server.permissions.of(tool.name) or "permission not stated"


def _tool_severity(server: McpServer, tool: McpTool) -> str:
    """Of a new tool.  A hint can raise it; only the client's own setting lowers it."""
    if server.permissions.of(tool.name) == "deny":
        return "low"
    hints = tool.annotations
    stated = "destructiveHint" in hints.model_fields_set and hints.destructiveHint
    return "high" if stated and not hints.readOnlyHint else "medium"


def _hints(tool: McpTool) -> str:
    hints = tool.annotations
    if not hints.model_fields_set & {"readOnlyHint", "destructiveHint"}:
        return "nothing on whether it changes data"
    if hints.readOnlyHint:
        return "read only"
    return "may destroy data" if hints.destructiveHint else "changes data, destroys none"


def _digest(text: str | None) -> str:
    if text is None:
        return "none"
    digest = hashlib.sha256(text.encode("utf-8", "surrogatepass")).hexdigest()
    return f"sha256:{digest[:12]} ({len(text)} characters)"


def _shown(value: object) -> str:
    """Without characters that move the cursor or reverse the text."""
    return "".join(
        char if char.isprintable() else f"\\u{ord(char):04x}" for char in str(value)
    )
