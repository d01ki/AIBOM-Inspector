"""Results of earlier scans, kept between runs.  Off unless a directory is given.

Each entry is found by a digest of everything its value depends on, so nothing
has to be invalidated: after a change the key is another one.  A missing,
damaged or unreadable entry means that the file is analyzed again.

Whoever can write to the cache can hide a finding.  It is therefore never taken
from, or placed in, the scanned repository.  Entries are JSON, since reading
one must not be able to run code.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
import sys
import time
from collections.abc import Iterable
from functools import lru_cache
from importlib.metadata import version
from pathlib import Path
from typing import Any

FILE_NAME = "aibom-scan-cache.sqlite"
#: An entry that no scan used for this long is deleted.
KEEP_DAYS = 30


class CacheLocationError(ValueError):
    """The directory is a part of what is scanned."""


@lru_cache(maxsize=1)
def tool_digest() -> str:
    """Every rule and parser: all code of this package, and what runs it."""
    root = Path(__file__).resolve().parent
    digest = hashlib.sha256(f"{sys.version}\0{version('pydantic')}".encode())
    for path in sorted(root.rglob("*.py")):
        digest.update(f"\0{path.relative_to(root).as_posix()}\0".encode() + path.read_bytes())
    return digest.hexdigest()


def key(*parts: object) -> str:
    """A digest of ``parts``, which are told apart by position."""
    return hashlib.sha256(json.dumps([tool_digest(), *parts]).encode()).hexdigest()


def _pack(name: str, text: str) -> str:
    """With a checksum: a damaged result could read as "nothing found"."""
    return hashlib.sha256(f"{name}\0{text}".encode()).hexdigest() + text


def _unpack(name: str, stored: str) -> Any:
    text = stored[64:]
    if _pack(name, text) != stored:
        raise ValueError("damaged entry")
    return json.loads(text)


class ScanCache:
    """A key-value store that never fails a scan: on an error it is just empty."""

    def __init__(self, directory: str | Path, *, targets: Iterable[str | Path] = ()) -> None:
        folder = Path(directory).expanduser().resolve()
        for target in targets:
            root = Path(target).resolve()
            if folder == root or root in folder.parents:
                raise CacheLocationError(
                    "the cache directory must be outside the scanned directory: a repository "
                    "that brings its own cache could hide its findings"
                )
        self.path = folder / FILE_NAME
        #: why the cache was not used, if it was not
        self.error: str | None = None
        self._new: dict[str, str] = {}
        self._used: set[str] = set()
        self._db: sqlite3.Connection | None = None
        try:
            folder.mkdir(parents=True, exist_ok=True)
            self.path.touch(mode=0o600)
            self._db = sqlite3.connect(self.path, timeout=5)
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS entries "
                "(key TEXT PRIMARY KEY, value TEXT NOT NULL, used INTEGER NOT NULL)"
            )
        except (OSError, sqlite3.Error) as exc:
            self._fail(exc)

    def get(self, name: str) -> Any | None:
        if name in self._new:
            return _unpack(name, self._new[name])
        if self._db is None:
            return None
        try:
            row = self._db.execute("SELECT value FROM entries WHERE key = ?", (name,)).fetchone()
            value = _unpack(name, row[0]) if row else None
        except (sqlite3.Error, UnicodeDecodeError) as exc:
            self._fail(exc)
            return None
        except (TypeError, ValueError):
            return None
        if value is not None:
            self._used.add(name)
        return value

    def put(self, name: str, value: Any) -> None:
        self._new[name] = _pack(name, json.dumps(value))

    def save(self) -> None:
        """Write what is new in one transaction, and drop what is no longer used."""
        if self._db is None:
            return
        today = int(time.time() // 86_400)
        try:
            with self._db:
                self._db.executemany(
                    "INSERT OR REPLACE INTO entries VALUES (?, ?, ?)",
                    [(name, value, today) for name, value in self._new.items()],
                )
                self._db.executemany(
                    "UPDATE entries SET used = ? WHERE key = ? AND used <> ?",
                    [(today, name, today) for name in self._used],
                )
                self._db.execute("DELETE FROM entries WHERE used < ?", (today - KEEP_DAYS,))
        except sqlite3.Error as exc:
            self._fail(exc)
            return
        self._used |= self._new.keys()
        self._new = {}

    def close(self) -> None:
        if self._db is not None:
            self._db.close()
            self._db = None

    def _fail(self, exc: Exception) -> None:
        self.error = f"{type(exc).__name__}: {getattr(exc, 'strerror', None) or exc}"
        self.close()
