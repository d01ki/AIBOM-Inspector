"""Exports read back a kept scan result instead of cloning and scanning again."""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path

from fastapi.testclient import TestClient

from aibom.server.app import create_app, get_cloner
from aibom.server.results import ResultCache
from aibom.service import run_scan
from tests.conftest import FIXTURE

WEB = Path(__file__).resolve().parents[1] / "web"
BODY = {"repo_url": "https://github.com/a/b", "resolve": False, "vulns": False}


class _Clock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_the_cache_expires_entries_and_drops_the_oldest() -> None:
    clock = _Clock()
    cache = ResultCache(max_entries=2, ttl_seconds=60, clock=clock)
    result = run_scan(FIXTURE)
    first, second = cache.put(result), cache.put(result)
    assert first != second and len(first) >= 20  # unguessable tokens
    assert cache.get(first) is result
    third = cache.put(result)
    assert cache.get(first) is None  # over capacity: the oldest goes
    assert cache.get(second) is result and cache.get(third) is result
    clock.now += 61
    assert cache.get(second) is None and cache.get(third) is None
    assert cache.get("not-a-token") is None


def _counting_client() -> tuple[TestClient, list[str]]:
    clones: list[str] = []

    @contextmanager
    def clone(url: str, *, ref: str | None = None) -> Iterator[Path]:
        clones.append(url)
        yield FIXTURE

    app = create_app()
    app.dependency_overrides[get_cloner] = lambda: clone
    return TestClient(app), clones


def test_exports_of_a_scan_do_not_clone_again() -> None:
    client, clones = _counting_client()
    scanned = client.post("/api/scan", json=BODY).json()
    result_id = scanned["result_id"]
    report = client.get(f"/api/results/{result_id}/report")
    assert report.status_code == 200
    assert report.text.startswith("<!DOCTYPE html>")
    assert "script-src 'self'" in report.headers["content-security-policy"]
    sarif = client.get(f"/api/results/{result_id}/sarif").json()
    assert sarif["version"] == "2.1.0"
    rules = {r["ruleId"] for r in sarif["runs"][0]["results"]}
    assert rules == {f["rule_id"] for f in scanned["findings"]}
    assert clones == ["https://github.com/a/b"]  # one clone, for the scan itself


def test_a_streamed_scan_also_returns_a_result_id() -> None:
    client, clones = _counting_client()
    lines = [json.loads(line) for line in
             client.post("/api/scan/stream", json=BODY).text.splitlines()]
    result_id = lines[-1]["result"]["result_id"]
    assert client.get(f"/api/results/{result_id}/report").status_code == 200
    assert len(clones) == 1


def test_an_unknown_or_expired_result_is_a_404() -> None:
    client, _ = _counting_client()
    for kind in ("report", "sarif"):
        resp = client.get(f"/api/results/nope/{kind}")
        assert resp.status_code == 404
        assert "analyze again" in resp.json()["detail"]


def test_the_ui_exports_the_kept_result_and_falls_back_on_404() -> None:
    script = (WEB / "app.js").read_text(encoding="utf-8")
    assert "async function exportFetch(kind)" in script
    assert "/api/results/${encodeURIComponent(id)}/${kind}" in script
    assert "if (resp.status !== 404) return resp;" in script
    assert "the backend re-runs the analysis" not in script
