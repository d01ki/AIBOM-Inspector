"""Browser check of the store's dashboard, on a temporary PostgreSQL (``verify_ui.py``)."""

from __future__ import annotations

import json
import sys
import tempfile
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
_EVIL = "<img src=x onerror=document.title='injected'>"
_GOOD = (
    "from transformers import AutoModel\nfrom openai import OpenAI\n"
    "m = AutoModel.from_pretrained('org/x')\nc = OpenAI()\n"
    "c.responses.create(model='gpt-4o')\n"
)


def _fill(address: str) -> None:
    """One project scanned four times, one never, one without findings."""
    from aibom.service import run_scan
    from aibom.store.database import connect, create_organization, grant, migrate
    from aibom.store.jobs import JobQueue
    from aibom.store.overview import Overview
    from aibom.store.results import OrgStore

    with connect(address) as db:
        db.execute("CREATE ROLE member LOGIN")
        migrate(db)
        create_organization(db, "acme")
        grant(db, "acme", "member")
    start = datetime(2026, 5, 1, 9, tzinfo=timezone.utc)
    fixed = _GOOD.replace("'org/x'", f"'org/x', revision='{'a' * 40}'")
    with connect(address.replace("user=admin", "user=member")) as db, \
            tempfile.TemporaryDirectory() as tmp:
        store = OrgStore(db, "acme")
        code = Path(tmp) / "a.py"
        for project, day, text in (
            ("shop", 1, _GOOD), ("shop", 2, fixed), ("shop", 3, _GOOD),
            ("broken", 1, _GOOD), ("broken", 2, "def (\n"), ("old", 1, _GOOD),
        ):
            code.write_text(text, encoding="utf-8")
            result = run_scan(tmp)
            document = json.loads(result.inventory.model_dump_json())
            document["metadata"]["created_at"] = (start + timedelta(days=day)).isoformat()
            if project != "old":
                document["findings"] = [f.model_dump(mode="json") for f in result.findings]
            if project == "broken" and day == 1:
                for entity in document["entities"]:
                    if entity["name"] == "gpt-4o":
                        entity["name"] = _EVIL
                        entity["source_evidence"][0]["file"] = f"{_EVIL}.py"
            store.push(project, json.dumps(document), environment="prod", create=True)
        JobQueue(store).submit("new", "dir:new", create=True)
        overview = Overview(store)
        for name, owner, criticality in (("org/x", "ML platform", "high"), (_EVIL, _EVIL, "low")):
            for row in overview.assets(search=name).assets:
                overview.describe(row.project, row.asset_id, owner=owner, criticality=criticality)


@contextmanager
def _dashboard(address: str, port: int) -> Iterator[str]:
    import uvicorn

    from aibom.store.dashboard import create_dashboard
    from aibom.store.database import connect
    from aibom.store.results import OrgStore

    @contextmanager
    def open_store() -> Iterator[OrgStore]:
        with connect(address.replace("user=admin", "user=member")) as db:
            yield OrgStore(db, "acme")

    server = uvicorn.Server(uvicorn.Config(
        create_dashboard(open_store, "acme", port), host="127.0.0.1", port=port,
        log_level="warning",
    ))
    thread = threading.Thread(target=server.run, daemon=True)
    thread.start()
    deadline = time.monotonic() + 20
    while not server.started:
        if time.monotonic() > deadline:
            raise RuntimeError("the dashboard did not start")
        time.sleep(0.05)
    try:
        yield f"http://127.0.0.1:{port}"
    finally:
        server.should_exit = True
        thread.join(10)


def check(page: Any, base: str, out: Path) -> tuple[dict[str, Any], list[str]]:
    """Walk from the projects to a line of code, as a reader would."""
    failures: list[str] = []

    def expect(name: str, held: bool) -> None:
        if not held:
            failures.append(name)

    def opened(heading: str) -> str:
        page.locator("h1", has_text=heading).first.wait_for(timeout=15_000)
        return str(page.locator("#view").inner_text())

    page.goto(base)
    opened("Projects")
    rows = {text.split("\n")[0].split("\t")[0]: text
            for text in page.locator("tbody tr").all_inner_texts()}
    expect("not collected is not zero", "Not collected" in rows["new"] and "unknown" in rows["new"])
    expect("findings not recorded", "Findings not recorded" in rows["old"]
           and rows["old"].count("unknown") == 3)
    expect("partly analyzed", "Partly analyzed" in rows["broken"]
           and rows["broken"].count("at least 0") == 2)
    expect("analyzed", "Analyzed" in rows["shop"])
    page.screenshot(path=str(out / "ui-store.png"), full_page=True)

    page.locator("tr", has_text="shop").locator("a").click()
    text = opened("shop / prod")
    expect("the finding came back", "came back 1×" in text)
    row = page.locator("tr", has_text="TDR-002").filter(has_text="org/x").first
    row.locator("summary").click()
    expect("the finding shows its line", "a.py:3" in row.inner_text())
    page.screenshot(path=str(out / "ui-store-findings.png"), full_page=True)
    row.locator("a", has_text="org/x").click()
    text = opened("org/x")
    expect("the asset shows its line", "a.py:3" in text)
    expect("the asset shows its owner", "ML platform" in text and "High" in text)
    page.screenshot(path=str(out / "ui-store-asset.png"), full_page=True)
    fonts = page.evaluate("async () => { await document.fonts.ready; return [...document.fonts]"
                          ".filter(f => f.status === 'loaded').map(f => f.family); }")
    expect("the page uses its own fonts", set(fonts) == {"Geist", "Geist Mono"})

    page.goto(f"{base}/#/findings/broken/prod")
    text = opened("broken / prod")
    expect("gone is not resolved", "Gone, not confirmed" in text and "Resolved" not in text)

    page.goto(f"{base}/#/assets")
    opened("Assets")
    page.fill("#f-q", "<img")
    page.locator("#filters button").click()
    page.locator("td", has_text="<img").first.wait_for(timeout=15_000)
    page.locator("tbody a", has_text="<img").first.click()
    opened("<img")
    images = page.locator("#view img").count()
    expect("names stay text", images == 0 and page.title() == "AIBOM store")

    page.goto(f"{base}/#/assets?criticality=high")
    opened("Assets")
    found = page.locator("tbody tr").count()
    expect("filter by criticality", found == 3)
    widths = {}
    for width in (403, 1280):
        page.set_viewport_size({"width": width, "height": 900})
        for path in ("", "#/assets", "#/findings/shop/prod"):
            page.goto(f"{base}/{path}")
            page.locator("tbody tr").first.wait_for(timeout=15_000)
            extra = page.evaluate(
                "document.documentElement.scrollWidth - document.documentElement.clientWidth")
            widths[f"{width}{path}"] = extra
            expect(f"no sideways scrolling at {width} {path}", extra <= 0)
        page.screenshot(path=str(out / f"ui-store-{width}.png"), full_page=True)
    return {"projects": len(rows), "critical": found, "overflow": widths}, failures


def run_store(out: Path, port: int, blocked: int) -> int:
    sys.path.insert(0, str(ROOT))
    from tests.postgres import server as postgres

    try:
        from playwright.sync_api import sync_playwright
    except ImportError:
        print("BLOCKED: playwright is not installed", file=sys.stderr)
        return blocked
    out.mkdir(parents=True, exist_ok=True)
    errors: list[str] = []
    with postgres() as address:
        if address is None:
            print("BLOCKED: PostgreSQL (initdb) is not installed", file=sys.stderr)
            return blocked
        _fill(address)
        with _dashboard(address, port) as base, sync_playwright() as pw:
            try:
                browser = pw.chromium.launch()
            except Exception as exc:  # any launch failure is BLOCKED
                print(f"BLOCKED: chromium unavailable: {exc}", file=sys.stderr)
                return blocked
            page = browser.new_page(viewport={"width": 1280, "height": 900})
            page.set_default_timeout(15_000)
            page.on("console",
                    lambda msg: errors.append(msg.text) if msg.type == "error" else None)
            page.on("pageerror", lambda err: errors.append(str(err)))
            checks, failures = check(page, base, out)
            browser.close()
    if errors:
        failures.append("browser console errors")
    report = {"fixture": "store", "status": "FAIL" if failures else "PASS", "checks": checks,
              "console_errors": errors, "failures": failures}
    (out / "ui-store.json").write_text(
        json.dumps(report, indent=2) + "\n", encoding="utf-8", newline="\n")
    print(json.dumps(report))
    return 1 if failures else 0
