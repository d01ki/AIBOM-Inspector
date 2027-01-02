"""The stored results in a browser on this computer.

There is no login: the page shows what the database login of ``AIBOM_DATABASE_URL`` may
see.  So it listens on the loopback address only, answers only to requests for that
address (a website could otherwise point its own name here), and only reads.
"""

from __future__ import annotations

from collections.abc import Callable
from contextlib import AbstractContextManager
from pathlib import Path
from typing import Annotated, Any

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, JSONResponse

from aibom.server.app import SecurityHeaders, _find_web_dir
from aibom.store.database import NotFound, StoreError
from aibom.store.jobs import Job, JobQueue
from aibom.store.overview import (
    MAX_ASSETS,
    AssetDetail,
    AssetList,
    Criticality,
    EnvironmentStatus,
    FindingList,
    Overview,
)
from aibom.store.results import OrgStore, StoredRun

HOST = "127.0.0.1"
_PAGES = Path(__file__).parent / "web"
_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; "
    "font-src 'self'; "
    "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)
Text = Annotated[str | None, Query(max_length=200)]


class LocalOnly:
    """Refuses requests whose Host is not this computer, and everything but reading."""

    def __init__(self, app: Any, port: int) -> None:
        self.app = app
        self._hosts = {f"{name}:{port}".encode() for name in (HOST, "localhost")}

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            host = [value for name, value in scope["headers"] if name == b"host"]
            if len(host) != 1 or host[0].lower() not in self._hosts:
                await JSONResponse({"detail": "unknown host"}, 421)(scope, receive, send)
                return
            if scope["method"] not in ("GET", "HEAD"):
                await JSONResponse({"detail": "read only"}, 405)(scope, receive, send)
                return
        elif scope["type"] == "websocket":
            return
        await self.app(scope, receive, send)


def create_dashboard(
    open_store: Callable[[], AbstractContextManager[OrgStore]], organization: str, port: int
) -> FastAPI:
    """``open_store`` is called for each request, so access that ends, ends here too."""
    app = FastAPI(title="AIBOM store", docs_url=None, redoc_url=None, openapi_url=None)
    app.add_middleware(SecurityHeaders)
    app.add_middleware(LocalOnly, port=port)

    @app.exception_handler(StoreError)
    async def refused(_request: Request, exc: StoreError) -> JSONResponse:
        return JSONResponse({"detail": str(exc)}, 404 if isinstance(exc, NotFound) else 503)

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        with open_store() as store:
            environments: list[EnvironmentStatus] = Overview(store).environments()
        return {"organization": organization, "environments": environments}

    @app.get("/api/assets")
    def assets(
        q: Annotated[str, Query(max_length=200)] = "", project: Text = None,
        environment: Text = None, type: Text = None, owner: Text = None,
        criticality: Criticality | None = None,
        limit: Annotated[int, Query(ge=1, le=MAX_ASSETS)] = 100,
    ) -> AssetList:
        with open_store() as store:
            return Overview(store).assets(
                search=q, project=project, environment=environment, type=type, owner=owner,
                criticality=criticality, limit=limit,
            )

    @app.get("/api/projects/{project}/assets/{asset_id}")
    def asset(project: str, asset_id: str) -> AssetDetail:
        with open_store() as store:
            return Overview(store).asset(project, asset_id)

    @app.get("/api/projects/{project}/findings")
    def findings(project: str, environment: str = "default") -> FindingList:
        with open_store() as store:
            return Overview(store).findings(project, environment)

    @app.get("/api/projects/{project}/runs")
    def runs(project: str, environment: str = "default") -> list[StoredRun]:
        with open_store() as store:
            return store.history(project, environment=environment, limit=100)

    @app.get("/api/projects/{project}/jobs")
    def jobs(project: str) -> list[Job]:
        with open_store() as store:
            return JobQueue(store).list(project)

    def page(folder: Path | None, name: str, media: str) -> Callable[[], FileResponse]:
        def send() -> FileResponse:
            if folder is None:
                raise HTTPException(404)
            return FileResponse(
                folder / name, media_type=media, headers={"Content-Security-Policy": _CSP}
            )
        return send

    web = _find_web_dir()
    for path, folder, name, media in (
        ("/", _PAGES, "index.html", "text/html"),
        ("/dashboard.js", _PAGES, "dashboard.js", "text/javascript"),
        ("/dashboard.css", _PAGES, "dashboard.css", "text/css"),
        ("/app.css", web, "app.css", "text/css"),  # one look for both pages
        ("/fonts.css", web, "fonts.css", "text/css"),
        *((f"/fonts/{name}", web, f"fonts/{name}", "font/woff2")
          for name in ("Geist-Variable.woff2", "GeistMono-Variable.woff2")),
        ("/favicon.svg", web, "favicon.svg", "image/svg+xml"),
    ):
        app.add_api_route(path, page(folder, name, media), methods=["GET"])
    return app
