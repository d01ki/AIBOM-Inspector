"""The changed source lines behind a drift result, for a reader of the comparison.

This is a view for people, not an input of the analysis: nothing here decides
what a change means. Only files that the comparison itself cites are returned,
and only files that the scan already read. Credentials are redacted, and every
limit that was hit is stated in the result instead of hidden.
"""

from __future__ import annotations

import difflib
import re
from collections.abc import Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from aibom.redaction import REDACTED, redact_secrets

MAX_FILE_BYTES = 200_000
MAX_TOTAL_BYTES = 20_000_000
MAX_FILES = 10
MAX_LINES = 120
MAX_LINE_LENGTH = 300
CONTEXT = 3

_KEY_BEGIN = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_KEY_END = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")


@dataclass
class Snapshot:
    """One revision's source text, kept in memory only while two are compared."""

    texts: dict[str, str] = field(default_factory=dict)
    left_out: set[str] = field(default_factory=set)


def snapshot(root: Path, files: Iterable[str]) -> Snapshot:
    """Read ``files``, which the scan of ``root`` already read, up to the limits."""
    taken = Snapshot()
    total = 0
    for name in files:
        path = root / name
        try:
            size = path.stat().st_size
            if size > MAX_FILE_BYTES or total + size > MAX_TOTAL_BYTES:
                taken.left_out.add(name)
                continue
            taken.texts[name] = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            taken.left_out.add(name)
            continue
        total += size
    return taken


def cited_files(changes: Iterable[dict[str, Any]]) -> list[str]:
    """Every file the drift changes cite as evidence or as a step of a path."""
    found: dict[str, None] = {}
    for change in changes:
        details = change.get("details") or {}
        for view in (details, details.get("before") or {}, details.get("after") or {}):
            for node in view.get("nodes") or []:
                if node.get("file"):
                    found[node["file"]] = None
        for side in ("before_evidence", "after_evidence"):
            for evidence in change.get(side) or []:
                found[evidence["file"]] = None
    return list(found)


def _redacted(text: str) -> list[str]:
    """The lines without credentials. Line numbers stay as they are."""
    lines: list[str] = []
    in_key = False
    for line in text.splitlines():
        if in_key or _KEY_BEGIN.search(line):
            in_key = not _KEY_END.search(line)
            lines.append(REDACTED)
            continue
        lines.append(redact_secrets(line)[:MAX_LINE_LENGTH])
    return lines


def _line(kind: str, before: int | None, after: int | None, text: str) -> dict[str, Any]:
    return {"kind": kind, "before": before, "after": after, "text": text}


def _diff(before: str, after: str) -> tuple[list[dict[str, Any]], bool]:
    raw = before.splitlines(), after.splitlines()
    shown = _redacted(before), _redacted(after)
    lines: list[dict[str, Any]] = []
    # Matched on the real text, so that a changed credential still shows as a change.
    groups = difflib.SequenceMatcher(None, *raw, autojunk=False).get_grouped_opcodes(CONTEXT)
    for index, group in enumerate(groups):
        if index:
            lines.append(_line("gap", None, None, ""))
        for tag, i1, i2, j1, j2 in group:
            if tag == "equal":
                lines += [_line("context", i + 1, j1 + i - i1 + 1, shown[0][i])
                          for i in range(i1, i2)]
                continue
            lines += [_line("removed", i + 1, None, shown[0][i]) for i in range(i1, i2)]
            lines += [_line("added", None, j + 1, shown[1][j]) for j in range(j1, j2)]
        if len(lines) > MAX_LINES:
            return lines[:MAX_LINES], True
    return lines, False


def source_changes(before: Snapshot, after: Snapshot, cited: Iterable[str]) -> dict[str, Any]:
    """The changed lines of each cited file, and what could not be shown."""
    files: list[dict[str, Any]] = []
    unchanged: list[str] = []
    not_available: list[str] = []
    wanted = list(dict.fromkeys(cited))
    for name in wanted:
        if name in before.left_out or name in after.left_out:
            not_available.append(name)
            continue
        old, new = before.texts.get(name), after.texts.get(name)
        if old is None and new is None:
            not_available.append(name)
        elif old == new:
            unchanged.append(name)
        elif len(files) >= MAX_FILES:
            not_available.append(name)
        else:
            lines, truncated = _diff(old or "", new or "")
            status = "added" if old is None else "removed" if new is None else "changed"
            files.append({"file": name, "status": status, "lines": lines, "truncated": truncated})
    known = set(wanted)
    others = [name for name in {**before.texts, **after.texts}
              if name not in known and before.texts.get(name) != after.texts.get(name)
              and name not in before.left_out and name not in after.left_out]
    return {"files": files, "unchanged": unchanged, "not_available": not_available,
            "other_changed_files": len(others)}
