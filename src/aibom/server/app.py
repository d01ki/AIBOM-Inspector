"""FastAPI application: scan a public repo URL and return an AIBOM + risk report."""

from __future__ import annotations

import asyncio
import functools
import json
import logging
import os
import threading
import time
from collections.abc import AsyncGenerator, AsyncIterator, Callable, Iterator
from contextlib import AbstractContextManager, asynccontextmanager, contextmanager, suppress
from pathlib import Path
from typing import Annotated, Any, NamedTuple

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, StreamingResponse
from pydantic import BaseModel, Field

from aibom import __version__
from aibom.affected import (
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_ITEMS,
    MAX_DEPTH,
    MAX_ITEMS,
    UnknownStart,
    UsageGraph,
    affected_by,
    start_points,
    usage_graph,
)
from aibom.agent_security.analyzer import analyze as analyze_agents
from aibom.agent_security.drift import compare_reports as compare_privileges
from aibom.agent_security.models import AgentSecurityReport
from aibom.agent_security.safeio import InputError
from aibom.agent_security.scenario import SCENARIOS, run_scenario, scenario_root
from aibom.capability_drift import compare_capabilities
from aibom.change_graph import Revision, compare_graphs
from aibom.compliance.minimum_elements import evaluate_cyclonedx
from aibom.data_flows import data_flows
from aibom.data_manifest import DEFAULT_DATA_MANIFEST, load_data_manifest
from aibom.demo import (
    crossfile_drift_demo_paths,
    drift_demo_paths,
    impact_demo_path,
    ts_drift_demo_paths,
)
from aibom.drift import compare_scan_results
from aibom.export.cyclonedx import to_cyclonedx
from aibom.export.sarif import to_sarif
from aibom.graph import build_dependency_list, build_graph
from aibom.impact import build_impact_paths, build_unresolved_impacts
from aibom.mcp_manifest import (
    DEFAULT_MCP_MANIFEST,
    McpManifest,
    compare_mcp,
    find_mcp_manifest,
)
from aibom.policy import production_ai_component_count, production_view
from aibom.report.html import coverage_notes, render_html
from aibom.risk.scoring import headline
from aibom.server.clone import CloneError, clone_repo, normalize_ref, normalize_repo_url
from aibom.server.limits import BodyLimit, ClientLimits, client_key
from aibom.server.results import ResultCache
from aibom.service import ScanResult, run_scan
from aibom.source_changes import cited_files, snapshot, source_changes
from aibom.vuln.osv import group_by_package

# A cloner takes a URL (and optional git ref) and returns a context manager
# yielding the checkout path.
Cloner = Callable[..., AbstractContextManager[Path]]
StartQuery = Annotated[str, Query(max_length=512, description="kind:name or kind:name@version")]
DepthQuery = Annotated[int, Query(ge=1, le=MAX_DEPTH)]
ItemsQuery = Annotated[int, Query(ge=1, le=MAX_ITEMS)]
# Called with a stage id as each scan step starts; raising stops the scan.
Progress = Callable[[str], None]

log = logging.getLogger(__name__)


class CheckoutFacts(NamedTuple):
    """What needs the checkout, which is gone when the payload is built."""

    agents: dict[str, Any]
    usage: UsageGraph
    data_flows: dict[str, Any]


class ScanCancelled(Exception):
    """The client went away; the scan stops at the next stage boundary."""


# The UI and the HTML report run no inline script and load nothing from other
# origins. ``connect-src`` stays open to https because the page may be pointed
# at another backend (``?api=``, the Advanced setting).
_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; connect-src 'self' https: http://localhost:* "
    "http://127.0.0.1:*; object-src 'none'; base-uri 'none'; form-action 'none'; "
    "frame-ancestors 'none'"
)
_SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    # Browsers ignore HSTS on plain-http responses, so local http use is unaffected;
    # behind a TLS front end (a reverse proxy or PaaS) it pins the site to https.
    (b"strict-transport-security", b"max-age=31536000"),
    (b"cross-origin-opener-policy", b"same-origin"),
    (b"permissions-policy", b"camera=(), microphone=(), geolocation=(), payment=()"),
]
# The page, its script and its stylesheet are revalidated on every load (the
# ETag makes that cheap), so a deploy never pairs a new index.html with a
# cached, older app.js.
_REVALIDATE = (b"cache-control", b"no-cache")


class SecurityHeaders:
    """Plain ASGI middleware (streaming and disconnects pass straight through).

    Adds nosniff, no framing, no referrer, HSTS, COOP and a permissions policy
    to every response, a strict Content-Security-Policy to HTML, so an escaping
    bug in the page cannot run an injected inline script, and ``no-cache`` to
    the static UI so a deploy is picked up on the next load.
    """

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        async def with_headers(message: Any) -> None:
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {k.lower() for k, _ in headers}
                headers += [(k, v) for k, v in _SECURITY_HEADERS if k not in present]
                html = dict(headers).get(b"content-type", b"").startswith(b"text/html")
                if html and b"content-security-policy" not in present:
                    headers.append((b"content-security-policy", _CSP.encode()))
                static = not str(scope.get("path", "")).startswith("/api/")
                if static and _REVALIDATE[0] not in present:
                    headers.append(_REVALIDATE)
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, with_headers)


class ScanSlots:
    """Caps concurrent clone-and-scan work across every endpoint that clones.

    A public instance would otherwise start one clone per request without
    limit (disk, CPU and git processes). A request over the cap is refused at
    once with 503 + ``Retry-After`` rather than queued.
    ``AIBOM_MAX_CONCURRENT_SCANS`` sets the cap (default 4).

    Each client is also held to :class:`~aibom.server.limits.ClientLimits`
    (429), checked first, so one client cannot take every slot.
    """

    def __init__(self, limit: int, clients: ClientLimits | None = None) -> None:
        self._slots = threading.BoundedSemaphore(limit)
        self._clients = clients or ClientLimits(per_minute=0, concurrent=0)

    @classmethod
    def from_env(cls) -> ScanSlots:
        try:
            limit = int(os.environ.get("AIBOM_MAX_CONCURRENT_SCANS", "4"))
        except ValueError:
            limit = 4
        return cls(max(1, limit), ClientLimits.from_env())

    def acquire(self, client: str) -> None:
        self._clients.acquire(client)
        if not self._slots.acquire(blocking=False):
            # Refused for the server's sake, not the client's: it does not count.
            self._clients.release(client, refund=True)
            raise HTTPException(
                status_code=503,
                detail="the server is busy with other analyses; try again shortly",
                headers={"Retry-After": "30"},
            )

    def release(self, client: str) -> None:
        self._slots.release()
        self._clients.release(client)

    @contextmanager
    def held(self, client: str) -> Iterator[None]:
        self.acquire(client)
        try:
            yield
        finally:
            self.release(client)


class ScanRequest(BaseModel):
    """Body for ``POST /api/scan`` and ``/api/report``.

    The backend has network by definition (it just cloned the repo), so
    enrichment — HF metadata resolution and OSV vulnerability mapping —
    defaults to on; pass ``resolve: false`` for a purely static scan.
    """

    repo_url: str = Field(
        max_length=2048, description="Public repo URL, e.g. https://github.com/owner/repo"
    )
    ref: str | None = Field(
        default=None,
        max_length=256,
        description="Branch, tag, or commit SHA; the default branch if omitted.",
    )
    resolve: bool = Field(
        default=True, description="Enrich HF models/datasets (license, model card, formats)."
    )
    vulns: bool = Field(
        default=True, description="Map pinned dependencies to known vulnerabilities (OSV)."
    )
    min_confidence: float = Field(default=0.0, ge=0.0, le=1.0)


class DiffRequest(BaseModel):
    """Body for ``POST /api/diff`` — one repository at two revisions.

    This is the web equivalent of ``aibom diff``: it answers whether a revision
    introduced a new untrusted-to-privileged path, even when the component
    inventory is byte-for-byte identical.
    """

    repo_url: str = Field(
        max_length=2048, description="Public repo URL, e.g. https://github.com/owner/repo"
    )
    base_ref: str = Field(max_length=256, description="Baseline branch, tag, or commit SHA.")
    head_ref: str = Field(max_length=256, description="Candidate branch, tag, or commit SHA.")
    min_confidence: float = Field(default=0.0, ge=0.0, le=1.0)


def get_cloner() -> Cloner:
    """Dependency: the real clone implementation (overridden in tests)."""
    return clone_repo


def _cors_origins() -> list[str]:
    """Origins allowed to call the API from another site; none by default.

    The UI is served by this app, so it never needs CORS. A page hosted
    elsewhere (GitHub Pages, another domain) is allowed only when its origin
    is listed in ``AIBOM_CORS_ORIGINS`` (comma-separated). ``*`` must be set
    explicitly: it lets any website use this server as its scanner.
    """
    raw = os.environ.get("AIBOM_CORS_ORIGINS", "").strip()
    return [o.strip().rstrip("/") for o in raw.split(",") if o.strip()]


@asynccontextmanager
async def _lifespan(app: FastAPI) -> AsyncIterator[None]:
    """Tell the human where to point their browser once the app is up.

    ``AIBOM_PORT`` (set by docker-compose to the *host*-side port) wins over
    ``PORT`` (the in-container bind port) so the printed URL is the one that
    actually works from the user's machine.
    """
    port = os.environ.get("AIBOM_PORT") or os.environ.get("PORT") or "8000"
    print(
        f"\n  AIBOM Inspector is ready -- open  http://localhost:{port}  in your browser\n"
        "  Quick demo: click \"Explore demo\" (no URL or network needed)\n"
        "  CLI demo:   docker compose run --rm demo\n"
        f"  (from another machine: http://<this-host's-IP>:{port})\n",
        flush=True,
    )
    yield


def create_app() -> FastAPI:
    app = FastAPI(
        title="AIBOM Inspector API",
        version=__version__,
        summary="Discover, inventory, and risk-analyze AI supply chains from a repo URL.",
        lifespan=_lifespan,
    )
    app.add_middleware(BodyLimit)
    origins = _cors_origins()
    if origins:
        app.add_middleware(
            CORSMiddleware,
            allow_origins=origins,
            allow_methods=["GET", "POST"],
            # The UI sends JSON bodies and nothing else needs a preflight.
            allow_headers=["Content-Type"],
        )
    app.add_middleware(SecurityHeaders)

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, exc: RequestValidationError) -> JSONResponse:
        # FastAPI repeats the input, which may be a URL with a login in it.
        errors = [{key: error[key] for key in ("type", "loc", "msg")} for error in exc.errors()]
        return JSONResponse(status_code=422, content=jsonable_encoder({"detail": errors}))

    slots = ScanSlots.from_env()
    results = ResultCache.from_env()

    @app.get("/api/health")
    def health() -> dict[str, str]:
        return {"status": "ok", "version": __version__}

    @app.post("/api/scan")
    def scan(
        req: ScanRequest,
        cloner: Annotated[Cloner, Depends(get_cloner)],
        client: Annotated[str, Depends(client_key)],
    ) -> dict[str, Any]:
        _validated(req.repo_url, req.ref)  # a typo is a 400 and costs no budget
        with slots.held(client):
            result, facts = _scan_with_agents(req, cloner)
        return _to_payload(req.repo_url, result, facts) | {
            "result_id": results.put(result, facts.usage if facts else None)
        }

    @app.post("/api/scan/stream")
    async def scan_stream(
        req: ScanRequest,
        cloner: Annotated[Cloner, Depends(get_cloner)],
        client: Annotated[str, Depends(client_key)],
    ) -> StreamingResponse:
        """``/api/scan`` as NDJSON: one ``{"stage": id}`` line per step, then
        ``{"result": payload}`` or ``{"error": detail, "status": code}``.

        Disconnecting cancels the work at the next stage boundary.
        """
        _validated(req.repo_url, req.ref)  # a bad URL is a plain 400, before streaming
        slots.acquire(client)  # busy or over a limit: a plain 503/429, before streaming
        return StreamingResponse(
            _stream_scan(req, cloner, release=lambda: slots.release(client), results=results),
            media_type="application/x-ndjson",
        )

    # The bundled demos are deterministic, need no clone and are reachable
    # without a scan slot, so each is computed once per process. Without this,
    # a public instance could be kept busy by repeating a demo request: every
    # call re-ran a full scan on the server's CPU. Keys are validated values
    # only, so the caches stay bounded.
    @functools.lru_cache(maxsize=1)
    def demo_result() -> ScanResult:
        return _run_demo()

    @functools.lru_cache(maxsize=1)
    def demo_payload() -> dict[str, Any]:
        result = demo_result()
        return _to_payload("built-in://impact-demo", result, demo_facts())

    @functools.lru_cache(maxsize=1)
    def demo_facts() -> CheckoutFacts | None:
        path = impact_demo_path()
        if path is None:
            return None
        return _checkout_facts(path, demo_result(), "built-in://impact-demo")

    @app.post("/api/demo")
    def demo_scan() -> dict[str, Any]:
        return demo_payload()

    @app.post("/api/agent-drift/demo")
    def agent_drift_demo(scenario: str = "agent-privilege-drift") -> dict[str, Any]:
        """Offline Baseline -> Candidate -> Fixed privilege drift, as ``aibom demo --scenario``."""
        if scenario not in SCENARIOS:
            raise HTTPException(
                status_code=400, detail=f"scenario must be one of: {', '.join(SCENARIOS)}"
            )
        return agent_drift_payload(scenario)

    @functools.lru_cache(maxsize=len(SCENARIOS))
    def agent_drift_payload(scenario: str) -> dict[str, Any]:
        meta = SCENARIOS[scenario]
        root = scenario_root(scenario)
        if root is None:
            raise HTTPException(
                status_code=503, detail=f"the built-in {scenario} scenario is unavailable"
            )
        outcome = run_scenario(root, scenario)
        return {
            "scenario": {
                "name": meta.name,
                "changed": meta.changed,
                "change": meta.change,
                "fix": meta.fix,
            },
            "revisions": {
                stage: _revision_summary(scan) for stage, scan in outcome.scans.items()
            },
            "reports": {
                stage: report.model_dump(mode="json") for stage, report in outcome.reports.items()
            },
            "introduced": outcome.introduced.model_dump(mode="json"),
            "fixed": outcome.fixed.model_dump(mode="json"),
            "residual": outcome.residual.model_dump(mode="json"),
        }

    @app.post("/api/report", response_class=HTMLResponse)
    def report(
        req: ScanRequest,
        cloner: Annotated[Cloner, Depends(get_cloner)],
        client: Annotated[str, Depends(client_key)],
    ) -> HTMLResponse:
        _validated(req.repo_url, req.ref)  # a typo is a 400 and costs no budget
        with slots.held(client):
            result = _scan(req, cloner)
        html = render_html(result.inventory, result.findings, result.score)
        return HTMLResponse(content=html)

    @app.post("/api/demo/report", response_class=HTMLResponse)
    def demo_report() -> HTMLResponse:
        result = demo_result()
        return HTMLResponse(
            content=render_html(result.inventory, result.findings, result.score)
        )

    @app.post("/api/diff")
    def diff(
        req: DiffRequest,
        cloner: Annotated[Cloner, Depends(get_cloner)],
        client: Annotated[str, Depends(client_key)],
    ) -> dict[str, Any]:
        display = _validated(req.repo_url, req.base_ref, req.head_ref)
        try:
            with slots.held(client), cloner(req.repo_url, ref=req.base_ref) as base_path:
                baseline = run_scan(
                    base_path,
                    min_confidence=req.min_confidence,
                    display_target=f"{display}@{req.base_ref}",
                    ref=req.base_ref,
                )
                base_agents = _agent_report(base_path, baseline, f"{display}@{req.base_ref}")
                base_mcp = _mcp_manifest(base_path)
                base_text = snapshot(base_path, baseline.inventory.stats.files_read)
            with slots.held(client), cloner(req.repo_url, ref=req.head_ref) as head_path:
                candidate = run_scan(
                    head_path,
                    min_confidence=req.min_confidence,
                    display_target=f"{display}@{req.head_ref}",
                    ref=req.head_ref,
                )
                head_agents = _agent_report(head_path, candidate, f"{display}@{req.head_ref}")
                head_mcp = _mcp_manifest(head_path)
                head_text = snapshot(head_path, candidate.inventory.stats.files_read)
        except CloneError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        payload = _to_drift_payload(baseline, candidate)
        payload["agent_privileges"] = _privilege_payload(
            payload, base_agents, head_agents, req
        )
        payload["capabilities"] = _capability_payload(
            baseline, candidate, base_agents, head_agents
        )
        payload["mcp"] = _mcp_payload(base_mcp, head_mcp)
        payload["change_graph"] = compare_graphs(
            Revision(scan=baseline, agents=base_agents, mcp=base_mcp),
            Revision(scan=candidate, agents=head_agents, mcp=head_mcp),
        ).model_dump(mode="json")
        payload["source_changes"] = source_changes(
            base_text, head_text, cited_files(payload["drift"]["changes"])
        )
        return payload

    @app.post("/api/diff/demo")
    def diff_demo(
        language: str = "python", scenario: str = "cross-file", revision: str = "candidate"
    ) -> dict[str, Any]:
        """Offline drift demo.

        ``scenario`` is ``cross-file`` (route, builder, agent and tool in four
        files) or ``same-file``.  ``revision=fixed`` compares the candidate with
        the fixed revision, the last step of the demo.
        """
        if language != "typescript":
            language = "python"  # unknown languages fall back, as before
        if scenario not in {"same-file", "cross-file"}:
            raise HTTPException(status_code=400, detail="scenario must be cross-file or same-file")
        return drift_demo_payload(language, scenario, revision == "fixed")

    @functools.lru_cache(maxsize=8)
    def drift_demo_payload(language: str, scenario: str, fixed_revision: bool) -> dict[str, Any]:
        if scenario == "same-file":
            pair = ts_drift_demo_paths() if language == "typescript" else drift_demo_paths()
        else:
            pair = crossfile_drift_demo_paths(language)
        if pair is None:
            raise HTTPException(
                status_code=503, detail=f"the built-in {language} drift demo is unavailable"
            )
        baseline_path, candidate_path = pair
        prefix = f"built-in://{scenario}/{language}"
        candidate = run_scan(candidate_path, display_target=f"{prefix}/candidate")
        other = "fixed" if fixed_revision else "baseline"
        baseline = run_scan(baseline_path, display_target=f"{prefix}/{other}")
        sides = [
            (baseline, _agent_report(baseline_path, baseline, f"{prefix}/{other}"),
             snapshot(baseline_path, baseline.inventory.stats.files_read)),
            (candidate, _agent_report(candidate_path, candidate, f"{prefix}/candidate"),
             snapshot(candidate_path, candidate.inventory.stats.files_read)),
        ]
        if fixed_revision:
            sides.reverse()
        (old, old_agents, old_text), (new, new_agents, new_text) = sides
        payload = _to_drift_payload(old, new)
        payload["capabilities"] = _capability_payload(old, new, old_agents, new_agents)
        payload["change_graph"] = compare_graphs(
            Revision(scan=old, agents=old_agents), Revision(scan=new, agents=new_agents)
        ).model_dump(mode="json")
        payload["source_changes"] = source_changes(
            old_text, new_text, cited_files(payload["drift"]["changes"])
        )
        return payload

    @app.post("/api/sarif")
    def sarif(
        req: ScanRequest,
        cloner: Annotated[Cloner, Depends(get_cloner)],
        client: Annotated[str, Depends(client_key)],
    ) -> dict[str, Any]:
        _validated(req.repo_url, req.ref)  # a typo is a 400 and costs no budget
        with slots.held(client):
            return to_sarif(_scan(req, cloner).findings)

    def kept(result_id: str) -> ScanResult:
        result = results.get(result_id)
        if result is None:
            raise HTTPException(
                status_code=404,
                detail="this result is no longer kept on the server; analyze again",
            )
        return result

    @app.get("/api/results/{result_id}/report", response_class=HTMLResponse)
    def kept_report(result_id: str) -> HTMLResponse:
        """The HTML report of a recent scan, without cloning or scanning again."""
        result = kept(result_id)
        return HTMLResponse(render_html(result.inventory, result.findings, result.score))

    @app.get("/api/results/{result_id}/sarif")
    def kept_sarif(result_id: str) -> dict[str, Any]:
        """The SARIF log of a recent scan, without cloning or scanning again."""
        return to_sarif(kept(result_id).findings)

    @app.get("/api/results/{result_id}/affected")
    def kept_affected(
        result_id: str, start: StartQuery, max_depth: DepthQuery = DEFAULT_MAX_DEPTH,
        max_items: ItemsQuery = DEFAULT_MAX_ITEMS,
    ) -> dict[str, Any]:
        """What uses a model, MCP server, SDK or dataset of a recent scan."""
        kept(result_id)
        return _affected(results.usage(result_id), start, max_depth, max_items)

    @app.get("/api/demo/affected")
    def demo_affected(
        start: StartQuery, max_depth: DepthQuery = DEFAULT_MAX_DEPTH,
        max_items: ItemsQuery = DEFAULT_MAX_ITEMS,
    ) -> dict[str, Any]:
        facts = demo_facts()
        return _affected(facts.usage if facts else None, start, max_depth, max_items)

    @app.post("/api/demo/sarif")
    def demo_sarif() -> dict[str, Any]:
        return to_sarif(demo_result().findings)

    _mount_frontend(app)
    return app


def _validated(url: str, *refs: str | None) -> str:
    """The normalized URL, after checking the URL and any non-blank refs.

    Runs before a scan slot is taken, so a typo is a 400 that costs the client
    none of its per-minute budget.
    """
    try:
        for ref in refs:
            if ref and ref.strip():
                normalize_ref(ref)
        return normalize_repo_url(url)
    except CloneError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _to_drift_payload(baseline: ScanResult, candidate: ScanResult) -> dict[str, Any]:
    """Drift plus the component counts that prove an inventory stayed identical."""
    report = compare_scan_results(baseline, candidate)
    return {
        "drift": report.model_dump(),
        "baseline": _revision_summary(baseline),
        "candidate": _revision_summary(candidate),
        # Kept for API compatibility; `drift.bom` states the compared scope.
        "components_identical": report.bom.identical if report.bom else False,
        "baseline_paths": _paths_payload(baseline),
        "candidate_paths": _paths_payload(candidate),
    }


def _agent_report(
    path: Path, result: ScanResult, label: str
) -> AgentSecurityReport | str:
    """The revision's agent analysis, or why it could not run."""
    try:
        return analyze_agents(path, result.inventory, display_target=label)
    except (InputError, FileNotFoundError) as exc:
        return str(exc)


def _mcp_manifest(path: Path) -> McpManifest | str | None:
    """The revision's ``aibom-mcp.json``, or why it could not be read."""
    try:
        return find_mcp_manifest(path, DEFAULT_MCP_MANIFEST)
    except (InputError, FileNotFoundError) as exc:
        return str(exc)


def _mcp_payload(
    before: McpManifest | str | None, after: McpManifest | str | None
) -> dict[str, Any]:
    if isinstance(before, str) or isinstance(after, str):
        return {"status": "failed", "reason": before if isinstance(before, str) else str(after)}
    if before is None and after is None:
        return {
            "status": "not_evaluated",
            "reason": f"neither revision has an {DEFAULT_MCP_MANIFEST}",
        }
    return compare_mcp(before, after).model_dump(mode="json")


def _capability_payload(
    baseline: ScanResult,
    candidate: ScanResult,
    before: AgentSecurityReport | str,
    after: AgentSecurityReport | str,
) -> dict[str, Any]:
    """What the agents' tools do on both sides, or the reason it was not compared."""
    if isinstance(before, str) or isinstance(after, str):
        return {"status": "failed", "reason": before if isinstance(before, str) else str(after)}
    return compare_capabilities(
        baseline.inventory, candidate.inventory, before, after
    ).model_dump(mode="json")


def _privilege_payload(
    payload: dict[str, Any],
    before: AgentSecurityReport | str,
    after: AgentSecurityReport | str,
    req: DiffRequest,
) -> dict[str, Any]:
    """Agent privilege drift for a real repository, or the reason it was not evaluated.

    Needs ``aibom-identity.yaml`` (agent -> identity -> policy files) in the
    repository; without it nothing is guessed and the result says so.
    """
    if isinstance(before, str) or isinstance(after, str):
        return {"status": "failed",
                "reason": before if isinstance(before, str) else str(after)}
    if not (before.scope.manifest or after.scope.manifest):
        return {
            "status": "not_evaluated",
            "reason": "neither revision has an aibom-identity.yaml, so agents have no "
            "known identity or policy to compare",
        }
    bom = payload["drift"].get("bom") or {}
    report = compare_privileges(
        before,
        after,
        bom_identical=bom.get("identical"),
        bom_differences=[*bom.get("added", []), *bom.get("removed", []),
                         *bom.get("changed", [])],
        retest_command=f"aibom diff <baseline> <candidate> --agent-privileges "
        f"# {req.base_ref} vs {req.head_ref}",
    )
    return {"status": "evaluated", "report": report.model_dump(mode="json")}


def _paths_payload(result: ScanResult) -> dict[str, Any]:
    """Impact paths (proven and potential) plus unresolved candidates, for the graph."""
    return {
        "impact": [path.model_dump(mode="json") for path in build_impact_paths(result.inventory)],
        "unresolved": [
            path.model_dump(mode="json") for path in build_unresolved_impacts(result.inventory)
        ],
    }


def _revision_summary(result: ScanResult) -> dict[str, Any]:
    inv = result.inventory
    return {
        "target": inv.metadata.target,
        "counts": inv.counts(),
        "production_ai_components": production_ai_component_count(inv),
        "headline": headline(result.findings).model_dump(),
        "score": result.score.model_dump() | {"grade": result.score.grade},
        "findings": len(result.findings),
        # The revision's dependency map, so the drift and compare demos can show
        # what is connected to what, not only what changed.
        "graph": build_graph(inv, result.findings),
    }


def _stream_scan(
    req: ScanRequest,
    cloner: Cloner,
    *,
    release: Callable[[], None],
    results: ResultCache,
) -> AsyncGenerator[str, None]:
    """Start the scan now and return the NDJSON lines it produces.

    The worker starts before the response does, so ``release`` (the scan
    slot) runs in its ``finally`` even if the client never reads the body.
    Lines are handed to the event loop with ``call_soon_threadsafe``: a waiting
    stream holds no thread-pool thread.
    """
    loop = asyncio.get_running_loop()
    cancel = threading.Event()
    lines: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()

    def put(item: dict[str, Any] | None) -> None:
        loop.call_soon_threadsafe(lines.put_nowait, item)

    def report(stage: str) -> None:
        if cancel.is_set():
            raise ScanCancelled
        put({"stage": stage})

    def work() -> None:
        try:
            result, facts = _scan_with_agents(req, cloner, progress=report)
            report("report")
            payload = _to_payload(req.repo_url, result, facts)
            kept = results.put(result, facts.usage if facts else None)
            put({"result": payload | {"result_id": kept}})
        except ScanCancelled:
            pass
        except HTTPException as exc:
            put({"error": exc.detail, "status": exc.status_code})
        except Exception:
            log.exception("streamed scan failed")
            put({"error": "internal error while scanning", "status": 500})
        finally:
            release()
            # RuntimeError: the event loop is gone (server shutting down).
            with suppress(RuntimeError):
                put(None)

    threading.Thread(target=work, name="aibom-scan", daemon=True).start()

    async def lines_out() -> AsyncGenerator[str, None]:
        try:
            while (item := await lines.get()) is not None:
                yield json.dumps(item) + "\n"
        finally:
            # Normal end, or the client disconnected: either way stop the worker.
            cancel.set()

    return lines_out()


def _scan(req: ScanRequest, cloner: Cloner) -> ScanResult:
    return _scan_with_agents(req, cloner, agents=False)[0]


def _affected(
    usage: UsageGraph | None, start: str, max_depth: int, max_items: int
) -> dict[str, Any]:
    if usage is None:
        raise HTTPException(status_code=503, detail="the usage map of this result is unavailable")
    try:
        report = affected_by(usage, start, max_depth=max_depth, max_items=max_items)
    except UnknownStart as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return report.model_dump(mode="json")


def _checkout_facts(path: Path, result: ScanResult, label: str) -> CheckoutFacts:
    """Agent -> MCP -> tool -> operation analysis, or the reason it could not run.

    Uses ``aibom-identity.yaml`` from the target when present (as the CLI does);
    without it every verdict is ``unknown``, never guessed.  Also the map that
    :func:`affected_by` reads, and where classified data can go (``aibom-data.yaml``).
    """
    agents = _agent_report(path, result, label)
    usage = usage_graph(
        Revision(scan=result, agents=agents, mcp=_mcp_manifest(path)), path
    )
    try:
        flows = data_flows(result, agents, load_data_manifest(path, DEFAULT_DATA_MANIFEST), path)
        data = flows.model_dump(mode="json")
    except (InputError, FileNotFoundError) as exc:
        data = {"error": str(exc)}
    return CheckoutFacts(
        agents={"error": agents} if isinstance(agents, str) else agents.model_dump(mode="json"),
        usage=usage,
        data_flows=data,
    )


def _scan_with_agents(
    req: ScanRequest,
    cloner: Cloner,
    *,
    agents: bool = True,
    progress: Progress | None = None,
) -> tuple[ScanResult, CheckoutFacts | None]:
    report = progress or (lambda _stage: None)
    try:
        display = normalize_repo_url(req.repo_url)
    except CloneError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    try:
        report("clone")
        clone_started = time.monotonic()
        ref = req.ref.strip() if req.ref and req.ref.strip() else None
        with (cloner(req.repo_url, ref=ref) if ref else cloner(req.repo_url)) as path:
            clone_ms = int((time.monotonic() - clone_started) * 1000)
            result = run_scan(
                path,
                resolve=req.resolve,
                vulns=req.vulns,
                min_confidence=req.min_confidence,
                display_target=display,
                ref=ref,
                progress=progress,
            )
            result.inventory.stats.clone_ms = clone_ms
            if agents:
                report("agents")
            return result, _checkout_facts(path, result, display) if agents else None
    except CloneError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


def _run_demo() -> ScanResult:
    path = impact_demo_path()
    if path is None:
        raise HTTPException(status_code=503, detail="built-in impact demo is unavailable")
    return run_scan(
        path,
        resolve=False,
        vulns=False,
        display_target="built-in://impact-demo",
    )


def _to_payload(
    repo_url: str,
    result: ScanResult,
    facts: CheckoutFacts | None = None,
) -> dict[str, Any]:
    inv = result.inventory
    policy_inventory = production_view(inv)
    bom = to_cyclonedx(inv)
    return {
        "repo_url": repo_url,
        "metadata": inv.metadata.model_dump(),
        "stats": inv.stats.model_dump(),
        "counts": inv.counts(),
        "analysis_scope": {
            "risk_context": "production",
            "production_counts": policy_inventory.counts(),
            "production_ai_components": production_ai_component_count(inv),
            "excluded_non_production_entities": (
                len(inv.entities) - len(policy_inventory.entities)
            ),
        },
        "headline": headline(result.findings).model_dump(),
        "coverage_notes": coverage_notes(inv),
        "score": result.score.model_dump() | {"grade": result.score.grade},
        "findings": [f.model_dump() for f in result.findings],
        "graph": build_graph(inv, result.findings),
        "dependencies": build_dependency_list(inv, result.findings),
        "vulnerable_packages": group_by_package(result.findings),
        "inventory": inv.model_dump(),
        "cyclonedx": bom,
        "minimum_elements": evaluate_cyclonedx(bom).to_dict(),
        "agent_security": facts.agents if facts else None,
        "data_flows": facts.data_flows if facts else None,
        # Where GET /api/results/{id}/affected can start.
        "usage_starts": [p.model_dump(mode="json") for p in start_points(facts.usage)]
        if facts else [],
    }


def _mount_frontend(app: FastAPI) -> None:
    """Serve the static UI at ``/`` when the bundled web dir is present."""
    web_dir = _find_web_dir()
    if web_dir is None:
        return
    from fastapi.staticfiles import StaticFiles

    app.mount("/", StaticFiles(directory=str(web_dir), html=True), name="web")


def _find_web_dir() -> Path | None:
    here = Path(__file__).resolve()
    env = os.environ.get("AIBOM_WEB_DIR")
    candidates = [
        # Explicit override (Docker image / any custom layout).
        *( [Path(env)] if env else [] ),
        # Installed wheel: web/ shipped inside the package as aibom/web.
        here.parents[1] / "web",
        # Source / editable layout: <root>/web next to <root>/src/aibom/…
        here.parents[3] / "web",
    ]
    for candidate in candidates:
        if (candidate / "index.html").exists():
            return candidate
    return None


# Convenience target for ``uvicorn aibom.server.app:app``.
app = create_app()
