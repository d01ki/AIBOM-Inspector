"""Per-client limits and request-size limits for a public instance.

``ScanSlots`` in :mod:`aibom.server.app` caps clone-and-scan work for the whole
server, which still lets one client take every slot. This module adds what a
shared, unauthenticated instance needs on top:

* :class:`ClientLimits`: per client, at most ``AIBOM_MAX_SCANS_PER_CLIENT``
  analyses at once (default 2) and ``AIBOM_SCANS_PER_MINUTE`` analyses started
  in any 60 seconds (default 6). Over either limit is 429 + ``Retry-After``.
  ``0`` turns a limit off.
* :func:`client_key`: who the client is. The socket peer by default. Behind
  a proxy that appends the caller to ``X-Forwarded-For`` (a reverse proxy or
  load balancer), set ``AIBOM_TRUSTED_PROXY_HOPS`` to the number of such proxies;
  only entries those proxies appended are trusted, so a client cannot pick its
  own key by sending the header.
* :class:`BodyLimit`: request bodies over ``AIBOM_MAX_BODY_BYTES`` (default
  64 KiB; real requests are a few hundred bytes) are refused with 413 before
  any endpoint parses them.
"""

from __future__ import annotations

import json
import math
import os
import threading
import time
from collections import deque
from typing import Any

from fastapi import HTTPException, Request

_WINDOW_SECONDS = 60.0
# Clients remembered at once. Idle ones are forgotten first; this only bounds
# memory, it is not a limit anyone should reach.
_MAX_TRACKED_CLIENTS = 10_000


def _env_int(name: str, default: int) -> int:
    try:
        return max(0, int(os.environ.get(name, default)))
    except ValueError:
        return default


class ClientLimits:
    """Concurrent and per-minute analysis limits for each client key."""

    def __init__(
        self,
        *,
        per_minute: int,
        concurrent: int,
        window: float = _WINDOW_SECONDS,
        clock: Any = time.monotonic,
    ) -> None:
        self.per_minute = per_minute
        self.concurrent = concurrent
        self.window = window
        self._clock = clock
        self._lock = threading.Lock()
        self._starts: dict[str, deque[float]] = {}
        self._running: dict[str, int] = {}

    @classmethod
    def from_env(cls) -> ClientLimits:
        return cls(
            per_minute=_env_int("AIBOM_SCANS_PER_MINUTE", 6),
            concurrent=_env_int("AIBOM_MAX_SCANS_PER_CLIENT", 2),
        )

    def acquire(self, client: str) -> None:
        """Count one analysis for ``client``, or raise 429 if it is over a limit."""
        with self._lock:
            now = self._clock()
            starts = self._starts.setdefault(client, deque())
            while starts and now - starts[0] >= self.window:
                starts.popleft()
            running = self._running.get(client, 0)
            if self.concurrent and running >= self.concurrent:
                raise HTTPException(
                    status_code=429,
                    detail=f"you already have {running} analyses running; "
                    "wait for one to finish",
                    headers={"Retry-After": "10"},
                )
            if self.per_minute and len(starts) >= self.per_minute:
                wait = max(1, math.ceil(self.window - (now - starts[0])))
                raise HTTPException(
                    status_code=429,
                    detail=f"too many analyses from this client; try again in {wait} s",
                    headers={"Retry-After": str(wait)},
                )
            starts.append(now)
            self._running[client] = running + 1
            self._forget_idle(now)

    def release(self, client: str, *, refund: bool = False) -> None:
        """End one analysis. ``refund`` also uncounts its start (it never ran)."""
        with self._lock:
            running = self._running.get(client, 0) - 1
            if running > 0:
                self._running[client] = running
            else:
                self._running.pop(client, None)
            starts = self._starts.get(client)
            if refund and starts:
                starts.pop()

    def _forget_idle(self, now: float) -> None:
        if len(self._starts) <= _MAX_TRACKED_CLIENTS:
            return
        for key in list(self._starts):
            starts = self._starts[key]
            if key not in self._running and (not starts or now - starts[-1] >= self.window):
                del self._starts[key]
        # Still too many active clients: drop the oldest idle-in-progress keys.
        overflow = len(self._starts) - _MAX_TRACKED_CLIENTS
        for key in [k for k in self._starts if k not in self._running][:max(0, overflow)]:
            del self._starts[key]


def client_key(request: Request) -> str:
    """The client an analysis is counted against (see the module docstring)."""
    hops = _env_int("AIBOM_TRUSTED_PROXY_HOPS", 0)
    if hops:
        forwarded = [
            part.strip()
            for header in request.headers.getlist("x-forwarded-for")
            for part in header.split(",")
            if part.strip()
        ]
        if len(forwarded) >= hops:
            return forwarded[-hops]
    return request.client.host if request.client else "unknown"


class BodyLimit:
    """Plain ASGI middleware refusing request bodies over a byte limit (413).

    A declared ``Content-Length`` over the limit is refused without reading.
    Otherwise the body is read up to the limit (requests here are small JSON)
    and replayed to the app; later ``receive`` calls go to the real channel,
    so disconnect detection on streamed responses keeps working.
    """

    def __init__(self, app: Any, max_bytes: int | None = None) -> None:
        self.app = app
        self.max_bytes = (
            max_bytes if max_bytes is not None else _env_int("AIBOM_MAX_BODY_BYTES", 64 * 1024)
        )

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http" or scope["method"] not in {"POST", "PUT", "PATCH"}:
            await self.app(scope, receive, send)
            return
        declared = dict(scope.get("headers", [])).get(b"content-length")
        if declared is not None:
            try:
                too_big = int(declared) > self.max_bytes
            except ValueError:
                await _reject(send, 400, "invalid Content-Length")
                return
            if too_big:
                await _reject(send, 413, self._message())
                return
        body = b""
        while True:
            message = await receive()
            if message["type"] != "http.request":  # client went away
                return
            body += message.get("body", b"")
            if len(body) > self.max_bytes:
                await _reject(send, 413, self._message())
                return
            if not message.get("more_body", False):
                break
        replayed = False

        async def replay() -> Any:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": body, "more_body": False}
            return await receive()

        await self.app(scope, replay, send)

    def _message(self) -> str:
        return f"request body too large (limit {self.max_bytes} bytes)"


async def _reject(send: Any, status: int, detail: str) -> None:
    payload = json.dumps({"detail": detail}).encode()
    await send({
        "type": "http.response.start",
        "status": status,
        "headers": [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(payload)).encode()),
        ],
    })
    await send({"type": "http.response.body", "body": payload})
