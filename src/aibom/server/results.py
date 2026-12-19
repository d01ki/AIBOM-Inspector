"""Recent scan results, kept briefly so exports do not re-run the analysis.

Before this, the UI's *HTML report* and *SARIF* buttons sent the repository
URL again and the server cloned and scanned it a second time: double the
work, a second clone that could see a newer commit than the one on screen,
and a second hit against the client's rate limit.

Each scan now returns a ``result_id``: an unguessable token (128 bits) under
which the server keeps the :class:`~aibom.service.ScanResult` for
``AIBOM_RESULT_TTL_SECONDS`` (default 900), at most
``AIBOM_RESULT_CACHE_SIZE`` (default 16) at once, oldest dropped first.
Exports read it back with ``GET /api/results/{id}/report|sarif``. A missing
or expired id is a 404, and the UI falls back to the old re-scan request.
Results live in this process's memory only: nothing is written to disk.
"""

from __future__ import annotations

import os
import secrets
import threading
import time
from collections import OrderedDict
from typing import Any

from aibom.service import ScanResult


def _env_int(name: str, default: int) -> int:
    try:
        return max(1, int(os.environ.get(name, default)))
    except ValueError:
        return default


class ResultCache:
    """A small, thread-safe, TTL-bounded map from token to scan result."""

    def __init__(
        self, *, max_entries: int, ttl_seconds: float, clock: Any = time.monotonic
    ) -> None:
        self.max_entries = max_entries
        self.ttl = ttl_seconds
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[str, tuple[float, ScanResult]] = OrderedDict()

    @classmethod
    def from_env(cls) -> ResultCache:
        return cls(
            max_entries=_env_int("AIBOM_RESULT_CACHE_SIZE", 16),
            ttl_seconds=_env_int("AIBOM_RESULT_TTL_SECONDS", 900),
        )

    def put(self, result: ScanResult) -> str:
        token = secrets.token_urlsafe(16)
        with self._lock:
            self._expire()
            self._entries[token] = (self._clock(), result)
            while len(self._entries) > self.max_entries:
                self._entries.popitem(last=False)
        return token

    def get(self, token: str) -> ScanResult | None:
        with self._lock:
            self._expire()
            entry = self._entries.get(token)
            return entry[1] if entry else None

    def _expire(self) -> None:
        now = self._clock()
        while self._entries:
            token, (stored, _) = next(iter(self._entries.items()))
            if now - stored < self.ttl:
                break
            del self._entries[token]
