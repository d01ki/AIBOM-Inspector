"""Keep a record of MCP servers up to date from files that an administrator approved.

A job that has access to the servers exports what ``tools/list`` answered; this
module reads the exports, never a server, and never calls a tool.

* The last success is when the server answered, which the export states.  An old
  export that is read again proves nothing about today.
* What could not be read keeps its last known state, and is reported as such.
* Each change makes a new numbered record that is never rewritten, so that
  ``aibom mcp-diff`` gives the same comparison again later.
* A call in an audit log shows that a tool was in use, not that it was wrong.
"""

from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from aibom.agent_security.safeio import InputError, read_bounded, safe_path
from aibom.config import parse_toml
from aibom.mcp_manifest import (
    MAX_MCP_MANIFEST_BYTES,
    McpDriftReport,
    McpManifest,
    McpServer,
    compare_mcp,
    load_mcp_manifest,
)

STATE_FILE = "state.json"
MAX_SOURCES_BYTES = 256 * 1024
MAX_STATE_BYTES = 8 * 1024 * 1024
MAX_AUDIT_BYTES = 20 * 1024 * 1024
MAX_UNLISTED = 200
#: Clocks of two machines differ a little.
CLOCK_SKEW = timedelta(minutes=5)

Freshness = Literal["fresh", "stale", "unknown", "never"]
Result = Literal["updated", "unchanged", "partial", "failed", "outdated", "not_listed"]


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


# -- the approved sources ----------------------------------------------------------------


class Source(_Strict):
    file: str = Field(min_length=1, max_length=500)
    servers: list[str] = Field(min_length=1, max_length=500)
    max_age_hours: float = Field(gt=0, le=24 * 366)


class AuditLog(_Strict):
    file: str = Field(min_length=1, max_length=500)


class Sources(_Strict):
    schema_version: Literal[1]
    status: Literal["complete", "partial"] = Field(
        description="Whether the sources together have every server that is in use."
    )
    sources: list[Source] = Field(min_length=1, max_length=500)
    audit_logs: list[AuditLog] = Field(default_factory=list, max_length=50)

    @model_validator(mode="after")
    def _one_source_each(self) -> Sources:
        names = [name for source in self.sources for name in source.servers]
        if len(set(names)) != len(names):
            raise ValueError("a server has more than one source")
        return self


def load_sources(path: Path) -> Sources:
    try:
        data = parse_toml(read_bounded(path, MAX_SOURCES_BYTES, label="MCP sources"))
    except UnicodeDecodeError:
        raise InputError(f"{path.name}: not UTF-8 text") from None
    if data is None:
        raise InputError(f"{path.name}: invalid TOML")
    sources: Sources = _valid(Sources, data, path.name)
    return sources


# -- what is kept ------------------------------------------------------------------------


class ServerState(_Strict):
    server: str
    source: str
    max_age_hours: float
    last_success: str | None = Field(
        default=None, description="When the server last gave its whole list."
    )
    last_result: Result
    reason: str | None = None


class Record(_Strict):
    number: int
    file: str
    sha256: str
    made_at: str


class State(_Strict):
    schema_version: Literal[1] = 1
    last_run: str
    servers: list[ServerState]
    records: list[Record]


class ServerStatus(ServerState):
    freshness: Freshness
    age_hours: float | None = None


class Unlisted(BaseModel):
    """Something that an audit log shows in use and the record does not have."""

    server: str
    tool: str | None
    reason: str = Field(description="server_not_listed | tool_not_listed | list_not_complete")
    calls: int
    first: str
    last: str
    when: str = Field(
        description="after_listing | before_listing (it may be gone since) | unknown"
    )


class AuditResult(BaseModel):
    file: str
    status: str = Field(description="read | partial (some lines were not usable) | failed")
    reason: str | None = None
    calls: int = 0
    unusable_lines: int = 0
    last: str | None = None


class RefreshReport(BaseModel):
    run_at: str
    record: str | None = Field(description="The current record in the state directory.")
    previous: str | None = Field(default=None, description="The one before, if it changed now.")
    servers: list[ServerStatus]
    not_approved: list[str] = Field(
        default_factory=list, description="In an export, but not approved for it. Not recorded."
    )
    changes: McpDriftReport | None = Field(
        default=None, description="Same as `aibom mcp-diff previous record`."
    )
    not_known: list[str] = Field(
        default_factory=list, description="Servers whose changes `changes` cannot show."
    )
    audit_logs: list[AuditResult] = Field(default_factory=list)
    unlisted: list[Unlisted] = Field(default_factory=list)
    unlisted_omitted: int = 0

    @property
    def stale(self) -> bool:
        return any(server.freshness != "fresh" for server in self.servers)


# -- refresh -----------------------------------------------------------------------------


def refresh(sources_file: Path, directory: Path, now: datetime) -> RefreshReport:
    """Read the approved exports and bring the record in ``directory`` up to date."""
    sources = load_sources(sources_file)
    state = _load_state(directory)
    record = state.records[-1] if state else None
    old = _load_record(directory, record) if record else None
    known = {server.name: server for server in old.servers} if old else {}
    states = {item.server: item for item in state.servers} if state else {}

    root = sources_file.parent
    kept: list[McpServer] = []
    results: list[ServerState] = []
    not_approved: list[str] = []
    for source in sources.sources:
        found, problem = _export(root, source.file)
        not_approved += [
            _shown(name) for name in found if name not in source.servers
        ]
        for name in source.servers:
            before = states.get(name)
            item = ServerState(
                server=name, source=source.file, max_age_hours=source.max_age_hours,
                last_success=before.last_success if before else None,
                last_result="failed", reason=problem,
            )  # fmt: skip
            server = _take(name, found.get(name), known.get(name), item, now)
            if server is not None:
                kept.append(server)
            results.append(item)

    new = McpManifest(
        schema_version=1, status=sources.status, servers=sorted(kept, key=lambda s: s.name)
    )
    text = _text(new)
    if len(text.encode()) > MAX_MCP_MANIFEST_BYTES:
        raise InputError(f"the record would exceed {MAX_MCP_MANIFEST_BYTES} bytes")
    digest = hashlib.sha256(text.encode()).hexdigest()
    number = record.number + 1 if record else 1
    new.display = f"{number:04d}-{digest[:12]}.json"
    changes = compare_mcp(old, new) if old else None
    records = list(state.records) if state else []
    if old is None or (changes and changes.changes) or _outline(old) != _outline(new):
        records.append(
            Record(number=number, file=new.display, sha256=digest, made_at=_stamp(now))
        )
    else:
        new = old
    made = State(last_run=_stamp(now), servers=results, records=records)
    directory.mkdir(parents=True, exist_ok=True)
    if new is not old:
        _write(directory / new.display, text)  # before the state that names it
    _write(directory / STATE_FILE, made.model_dump_json(indent=2) + "\n")

    logs, unlisted = _audit(root, sources.audit_logs, new, results)
    return RefreshReport(
        run_at=_stamp(now),
        record=new.display,
        previous=old.display if old and new is not old else None,
        servers=[_status(item, now) for item in results],
        not_approved=sorted(not_approved),
        changes=changes,
        not_known=[i.server for i in results if i.last_result not in {"updated", "unchanged"}],
        audit_logs=logs,
        unlisted=unlisted[:MAX_UNLISTED],
        unlisted_omitted=max(0, len(unlisted) - MAX_UNLISTED),
    )


def status(directory: Path, now: datetime) -> RefreshReport:
    """How old the record is, without reading any source."""
    state = _load_state(directory)
    if state is None:
        raise InputError(f"no {STATE_FILE} in the state directory; run 'aibom mcp-refresh' first")
    record = _load_record(directory, state.records[-1])
    return RefreshReport(
        run_at=state.last_run, record=record.display,
        servers=[_status(item, now) for item in state.servers],
    )  # fmt: skip


def _export(root: Path, file: str) -> tuple[dict[str, McpServer], str | None]:
    """The servers of one export, or why there are none."""
    try:
        manifest = load_mcp_manifest(safe_path(root, file, label="MCP source"), file)
    except (InputError, OSError) as exc:
        return {}, str(exc) if isinstance(exc, InputError) else f"{file}: cannot be read"
    return {server.name: server for server in manifest.servers}, None


def _take(
    name: str, got: McpServer | None, had: McpServer | None, item: ServerState, now: datetime
) -> McpServer | None:
    """What to record for a server; sets the result and the last success in ``item``."""
    if got is None:
        if item.reason is None:
            item.last_result = "not_listed"
            item.reason = "the export does not name it; it is not known to be gone"
        return had or McpServer(name=name, status="failed")
    at = _time(got.retrieved_at)
    last = _time(item.last_success)
    if got.retrieved_at is not None and at is None:
        item.reason = "retrieved_at is no time with a zone, such as 2027-01-01T09:00:00Z"
        return had or McpServer(name=name, status="failed")
    if at and at > now + CLOCK_SKEW:
        item.reason = "retrieved_at is in the future"
        return had or McpServer(name=name, status="failed")
    if at and last and at < last:
        item.last_result = "outdated"
        item.reason = "the export is older than what is recorded"
        return had
    if got.status == "failed":
        item.reason = "the server did not answer"
        if had is None:
            return got
        # The client knows what it permits, also while the server is away.
        stated = "permissions" in got.model_fields_set
        new = had.model_copy(update={"permissions": got.permissions}) if stated else had
    elif not got.complete:
        item.last_result = "partial"
        item.reason = "only a part of the tools was listed; the others are as before"
        new = _merged(had, got)
    else:
        new = got
        item.last_result = "unchanged"
        if at:
            item.last_success = _stamp(at)
    if had is not None and _same(had, new):
        return had
    if got.complete:
        item.last_result = "updated"
    return new


def _merged(had: McpServer | None, got: McpServer) -> McpServer:
    if had is None:
        return got
    tools = {tool.name: tool for tool in had.tools} | {tool.name: tool for tool in got.tools}
    stated = {field: getattr(got, field) for field in got.model_fields_set}
    merged = had.model_copy(update=stated | {"tools": list(tools.values())})
    # Nothing new in this part: the whole list from before is still the best one.
    whole = merged.model_copy(update={"status": had.status, "nextCursor": had.nextCursor})
    return had if _same(had, whole) else merged


def _same(old: McpServer, new: McpServer) -> bool:
    sides = [McpManifest(schema_version=1, status="complete", servers=[s]) for s in (old, new)]
    return old.complete == new.complete and not compare_mcp(*sides).changes


def _outline(manifest: McpManifest) -> tuple[str, list[tuple[str, str, bool]]]:
    return manifest.status, [(s.name, s.status, s.complete) for s in manifest.servers]


def _status(item: ServerState, now: datetime) -> ServerStatus:
    last = _time(item.last_success)
    age = (now - last).total_seconds() / 3600 if last else None
    freshness: Freshness
    if age is None:
        # A list without a time may be from any day.
        freshness = "unknown" if item.last_result in {"updated", "unchanged"} else "never"
    else:
        freshness = "fresh" if age <= item.max_age_hours else "stale"
    return ServerStatus(
        **item.model_dump(), freshness=freshness,
        age_hours=None if age is None else round(max(age, 0.0), 1),
    )  # fmt: skip


# -- audit logs --------------------------------------------------------------------------


def _audit(
    root: Path, logs: list[AuditLog], record: McpManifest, states: list[ServerState]
) -> tuple[list[AuditResult], list[Unlisted]]:
    """Which servers and tools the logs show that the record does not have.

    Only the time, the server and the tool of a line are used.  Arguments and
    results are neither kept nor shown.
    """
    results: list[AuditResult] = []
    calls: dict[tuple[str, str | None], tuple[int, datetime, datetime]] = {}
    for log in logs:
        result = AuditResult(file=log.file, status="read")
        results.append(result)
        try:
            path = safe_path(root, log.file, label="MCP audit log")
            text = read_bounded(path, MAX_AUDIT_BYTES, label="MCP audit log")
        except UnicodeDecodeError:
            result.status, result.reason = "failed", f"{log.file}: not UTF-8 text"
            continue
        except (InputError, OSError) as exc:
            result.status = "failed"
            result.reason = str(exc) if isinstance(exc, InputError) else "cannot be read"
            continue
        latest: datetime | None = None
        for line in text.split("\n"):
            if not line.strip():
                continue
            call = _call(line)
            if call is None:
                result.unusable_lines += 1
                continue
            at, name, tool = call
            result.calls += 1
            latest = max(latest or at, at)
            count, first, last = calls.get((name, tool), (0, at, at))
            calls[name, tool] = (count + 1, min(first, at), max(last, at))
        result.last = _stamp(latest) if latest else None
        if result.unusable_lines:
            result.status = "partial"
    return results, _unlisted(calls, record, states)


def _call(line: str) -> tuple[datetime, str, str | None] | None:
    try:
        entry = json.loads(line)
    except (ValueError, RecursionError):
        return None
    if not isinstance(entry, dict):
        return None
    at, server, tool = (entry.get(key) for key in ("time", "server", "tool"))
    when = _time(at) if isinstance(at, str) else None
    if when is None or not isinstance(server, str) or not isinstance(tool, (str, type(None))):
        return None
    if not 0 < len(server) <= 200 or not (tool is None or 0 < len(tool) <= 200):
        return None
    return when, server, tool


def _unlisted(
    calls: dict[tuple[str, str | None], tuple[int, datetime, datetime]],
    record: McpManifest, states: list[ServerState],
) -> list[Unlisted]:  # fmt: skip
    servers = {server.name: server for server in record.servers}
    listed_at = {item.server: _time(item.last_success) for item in states}
    found = []
    for (name, tool), (count, first, last) in calls.items():
        server = servers.get(name)
        if server is not None and (tool is None or tool in {t.name for t in server.tools}):
            continue
        reason = "server_not_listed"
        if server is not None:
            reason = "tool_not_listed" if server.complete else "list_not_complete"
        at = listed_at.get(name)
        when = "unknown" if at is None else "after_listing" if last > at else "before_listing"
        found.append(Unlisted(
            server=_shown(name), tool=None if tool is None else _shown(tool), reason=reason,
            calls=count, first=_stamp(first), last=_stamp(last), when=when,
        ))  # fmt: skip
    return sorted(found, key=lambda item: (item.server, item.tool or ""))


# -- files -------------------------------------------------------------------------------


def _load_state(directory: Path) -> State | None:
    path = directory / STATE_FILE
    if not path.exists():
        return None
    try:
        data = json.loads(read_bounded(path, MAX_STATE_BYTES, label="state"))
    except (ValueError, RecursionError) as exc:
        detail = str(exc) if isinstance(exc, InputError) else "not JSON"
        raise InputError(f"{STATE_FILE}: {detail}") from None
    state: State = _valid(State, data, STATE_FILE)
    if not state.records:
        raise InputError(f"{STATE_FILE}: no records")
    return state


def _load_record(directory: Path, record: Record) -> McpManifest:
    """A record that was edited would make a change look like it was there before."""
    path = safe_path(directory, record.file, label="record")
    manifest = load_mcp_manifest(path, record.file)
    if hashlib.sha256(path.read_bytes()).hexdigest() != record.sha256:
        raise InputError(f"{record.file}: changed after it was written; restore it")
    return manifest


def _text(manifest: McpManifest) -> str:
    # Unset fields stay unset: a default hint is not something the server said.
    data = manifest.model_dump(mode="json", exclude_unset=True)
    return json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n"


def _write(path: Path, text: str) -> None:
    """Whole or not at all, with the same bytes on every system."""
    temporary = path.with_name(f"{path.name}.{os.getpid()}.tmp")
    temporary.write_bytes(text.encode())
    os.replace(temporary, path)


def _valid(model: type[Any], data: Any, name: str) -> Any:
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        first = exc.errors(include_input=False, include_context=False)[0]
        where = ".".join(str(item) for item in first["loc"])
        raise InputError(f"{name}: {_shown(where) or 'top level'}: {first['msg']}") from None


def _time(value: str | None) -> datetime | None:
    if value is None:
        return None
    try:
        # Python 3.10 does not know the Z.
        found = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
        return found.astimezone(timezone.utc) if found.tzinfo else None
    except (ValueError, OverflowError):
        return None


def _stamp(at: datetime) -> str:
    return at.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _shown(value: str) -> str:
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in value)
