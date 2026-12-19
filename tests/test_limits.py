"""Per-client analysis limits, client identity behind proxies, and body size."""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from starlette.requests import Request

from aibom.server.app import create_app, get_cloner
from aibom.server.limits import ClientLimits, client_key
from tests.conftest import FIXTURE

BODY = {"repo_url": "https://github.com/a/b", "resolve": False, "vulns": False}


@contextmanager
def _fixture_clone(_url: str, *, ref: str | None = None) -> Iterator[Path]:
    yield FIXTURE


def _client() -> TestClient:
    app = create_app()
    app.dependency_overrides[get_cloner] = lambda: _fixture_clone
    return TestClient(app)


class _Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


# ── ClientLimits ─────────────────────────────────────────────────────────────


def test_a_client_over_its_per_minute_budget_waits_for_the_window() -> None:
    clock = _Clock()
    limits = ClientLimits(per_minute=2, concurrent=0, clock=clock)
    for _ in range(2):
        limits.acquire("a")
        limits.release("a")
    clock.now += 15
    with pytest.raises(HTTPException) as refused:
        limits.acquire("a")
    assert refused.value.status_code == 429
    assert refused.value.headers == {"Retry-After": "45"}
    limits.acquire("b")  # another client is unaffected
    clock.now += 45
    limits.acquire("a")  # the oldest start left the window


def test_a_client_cannot_hold_more_than_its_concurrent_share() -> None:
    limits = ClientLimits(per_minute=0, concurrent=2)
    limits.acquire("a")
    limits.acquire("a")
    with pytest.raises(HTTPException, match="2 analyses running") as refused:
        limits.acquire("a")
    assert refused.value.status_code == 429
    limits.release("a")
    limits.acquire("a")


def test_a_refunded_start_does_not_count_and_zero_disables() -> None:
    limits = ClientLimits(per_minute=1, concurrent=1)
    limits.acquire("a")
    limits.release("a", refund=True)  # e.g. the server was busy
    limits.acquire("a")
    off = ClientLimits(per_minute=0, concurrent=0)
    for _ in range(50):
        off.acquire("a")


# ── client_key ───────────────────────────────────────────────────────────────


def _request(peer: str, *forwarded: str) -> Request:
    headers = [(b"x-forwarded-for", value.encode()) for value in forwarded]
    return Request({"type": "http", "headers": headers, "client": (peer, 1234)})


def test_the_client_is_the_socket_peer_unless_proxies_are_trusted(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("AIBOM_TRUSTED_PROXY_HOPS", raising=False)
    assert client_key(_request("10.0.0.9", "6.6.6.6")) == "10.0.0.9"


def test_only_the_entry_appended_by_a_trusted_proxy_is_believed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIBOM_TRUSTED_PROXY_HOPS", "1")
    # The client sent "6.6.6.6" itself; the proxy appended the real address.
    assert client_key(_request("10.0.0.9", "6.6.6.6, 203.0.113.7")) == "203.0.113.7"
    assert client_key(_request("10.0.0.9", "6.6.6.6", "203.0.113.7")) == "203.0.113.7"
    # Fewer entries than trusted hops: the header is not believed at all.
    assert client_key(_request("10.0.0.9")) == "10.0.0.9"
    monkeypatch.setenv("AIBOM_TRUSTED_PROXY_HOPS", "2")
    assert client_key(_request("10.0.0.9", "6.6.6.6, 198.51.100.1, 10.1.1.1")) == (
        "198.51.100.1"
    )


# ── through the API ──────────────────────────────────────────────────────────


def test_endpoints_refuse_a_client_over_its_budget_with_429(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("AIBOM_SCANS_PER_MINUTE", "2")
    monkeypatch.setenv("AIBOM_TRUSTED_PROXY_HOPS", "1")
    client = _client()
    first = {"X-Forwarded-For": "203.0.113.7"}
    assert client.post("/api/scan", json=BODY, headers=first).status_code == 200
    assert client.post("/api/sarif", json=BODY, headers=first).status_code == 200
    for route in ("/api/scan", "/api/scan/stream", "/api/report", "/api/sarif"):
        refused = client.post(route, json=BODY, headers=first)
        assert refused.status_code == 429, route
        assert int(refused.headers["retry-after"]) > 0
    diff = client.post("/api/diff", headers=first,
                       json={"repo_url": BODY["repo_url"], "base_ref": "a", "head_ref": "b"})
    assert diff.status_code == 429
    # Another client, and the demos (no clone), are unaffected.
    other = {"X-Forwarded-For": "198.51.100.1"}
    assert client.post("/api/scan", json=BODY, headers=other).status_code == 200
    assert client.post("/api/demo", headers=first).status_code == 200


def test_one_client_cannot_take_every_server_slot(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIBOM_MAX_CONCURRENT_SCANS", "4")
    monkeypatch.setenv("AIBOM_MAX_SCANS_PER_CLIENT", "1")
    entered, release = threading.Event(), threading.Event()

    @contextmanager
    def held_clone(_url: str, *, ref: str | None = None) -> Iterator[Path]:
        entered.set()
        release.wait(10)
        yield FIXTURE

    app = create_app()
    app.dependency_overrides[get_cloner] = lambda: held_clone
    client = TestClient(app)
    codes: dict[str, int] = {}
    worker = threading.Thread(
        target=lambda: codes.update(first=client.post("/api/scan", json=BODY).status_code)
    )
    worker.start()
    try:
        assert entered.wait(10)
        refused = client.post("/api/scan", json=BODY)
        assert refused.status_code == 429  # the client's share, not "server busy"
        assert "already have 1" in refused.json()["detail"]
    finally:
        release.set()
        worker.join(30)
    assert codes["first"] == 200
    assert client.post("/api/scan", json=BODY).status_code == 200  # share released


# ── request size ─────────────────────────────────────────────────────────────


def test_an_oversized_body_is_refused_before_parsing(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIBOM_MAX_BODY_BYTES", "1024")
    client = _client()
    big = {**BODY, "padding": "x" * 5000}
    declared = client.post("/api/scan", json=big)
    assert declared.status_code == 413
    assert "too large" in declared.json()["detail"]
    # No Content-Length (chunked upload): counted while reading.
    chunks = (part for part in [b'{"repo_url": "', b"x" * 3000, b'"}'])
    chunked = client.post("/api/scan", content=chunks,
                          headers={"content-type": "application/json"})
    assert chunked.status_code == 413
    # Security headers still apply to the refusal.
    assert declared.headers["x-content-type-options"] == "nosniff"
    assert client.post("/api/scan", json=BODY).status_code == 200


def test_overlong_fields_are_rejected_by_the_schema() -> None:
    client = _client()
    long_url = {**BODY, "repo_url": "https://github.com/a/" + "b" * 3000}
    assert client.post("/api/scan", json=long_url).status_code == 422
    long_ref = {**BODY, "ref": "r" * 300}
    assert client.post("/api/scan", json=long_ref).status_code == 422


def test_rejected_input_costs_no_budget(monkeypatch: pytest.MonkeyPatch) -> None:
    """A typo'd URL or ref is a 400 before any slot or budget is taken."""
    monkeypatch.setenv("AIBOM_SCANS_PER_MINUTE", "1")
    client = _client()
    bad_url = {**BODY, "repo_url": "https://evil.internal/a/b"}
    bad_ref = {**BODY, "ref": "--upload-pack=x"}
    for _ in range(3):
        for route in ("/api/scan", "/api/report", "/api/sarif", "/api/scan/stream"):
            assert client.post(route, json=bad_url).status_code == 400, route
            assert client.post(route, json=bad_ref).status_code == 400, route
        diff = client.post("/api/diff", json={"repo_url": BODY["repo_url"],
                                              "base_ref": "..", "head_ref": "b"})
        assert diff.status_code == 400
    assert client.post("/api/scan", json=BODY).status_code == 200  # budget intact
