"""``aibom store``: the optional PostgreSQL store from the command line."""

from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape

from aibom.inventory import Inventory
from aibom.models.analysis import AnalysisStatus
from aibom.policy import analysis_quality
from aibom.store.database import (
    StoreError,
    connect,
    create_organization,
    grant,
    migrate,
    revoke,
)
from aibom.store.results import MAX_HISTORY, MAX_RESULT_BYTES, OrgStore

store_app = typer.Typer(
    help="Keep scan results in PostgreSQL (optional; docs/store.md). "
    "The address is read from AIBOM_DATABASE_URL.",
    no_args_is_help=True,
)
console = Console()

Organization = Annotated[str, typer.Option("--org", help="Organization.")]
Project = Annotated[str, typer.Option("--project", help="Project.")]
Output = Annotated[Path | None, typer.Option("--output", "-o", help="Write as JSON.")]


@contextmanager
def _errors() -> Iterator[None]:
    try:
        yield
    except (StoreError, OSError) as exc:
        text = exc.strerror or "cannot open the file" if isinstance(exc, OSError) else str(exc)
        console.print(f"[red]error:[/red] {escape(text)}", soft_wrap=True)
        raise typer.Exit(code=2) from None


@store_app.command("migrate")
def migrate_command() -> None:
    """Create or update the tables. Run it as the login that is to own them."""
    with _errors(), connect() as database:
        done = migrate(database)
    console.print("\n".join(f"applied {name}" for name in done) or "up to date")


@store_app.command("org-create")
def org_create(organization: Annotated[str, typer.Argument()]) -> None:
    """Add an organization (owner of the tables only)."""
    with _errors(), connect() as database:
        added = create_organization(database, organization)
    console.print("created" if added else "exists already")


@store_app.command("grant")
def grant_command(
    organization: Annotated[str, typer.Argument()],
    login: Annotated[str, typer.Argument(help="Existing database login.")],
) -> None:
    """Let a database login read and add results of an organization (owner only)."""
    with _errors(), connect() as database:
        grant(database, organization, login)
    console.print(f"{escape(login)} may open {escape(organization)}")


@store_app.command("revoke")
def revoke_command(
    organization: Annotated[str, typer.Argument()],
    login: Annotated[str, typer.Argument()],
) -> None:
    """Take the access of a database login to an organization away (owner only)."""
    with _errors(), connect() as database:
        found = revoke(database, organization, login)
    console.print("revoked" if found else "it had no access")


@store_app.command("push")
def push(
    result: Annotated[Path, typer.Argument(help="JSON of `aibom scan -o --with-findings`.")],
    org: Organization,
    project: Project,
    environment: Annotated[str, typer.Option("--environment", "-e")] = "default",
    create: Annotated[
        bool, typer.Option("--create", help="Add the project and environment if missing.")
    ] = False,
) -> None:
    """Add one scan result. Sending the same one again changes nothing."""
    with _errors():
        if result.stat().st_size > MAX_RESULT_BYTES:
            raise StoreError(f"the result is over {MAX_RESULT_BYTES // 1024 ** 2} MB")
        text = result.read_bytes()
        with connect() as database:
            done = OrgStore(database, org).push(
                project, text, environment=environment, create=create
            )
    console.print(
        f"{done.status.replace('_', ' ')}: {done.run_id} ({done.composition} composition)",
        soft_wrap=True,
    )
    if not done.complete:
        console.print("[yellow]Some source files of this scan were not analyzed.[/yellow]")


@store_app.command("history")
def history(
    org: Organization,
    project: Project,
    environment: Annotated[str | None, typer.Option("--environment", "-e")] = None,
    limit: Annotated[int, typer.Option(min=1, max=MAX_HISTORY)] = 50,
    output: Output = None,
) -> None:
    """List the stored runs of a project, latest scan first."""
    with _errors():
        with connect() as database:
            runs = OrgStore(database, org).history(project, environment=environment, limit=limit)
        if output is not None:
            rows = [run.model_dump(mode="json") for run in runs]
            output.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    for run in runs:
        found = "findings not recorded" if run.findings is None else f"{run.findings} findings"
        console.print(
            f"{run.scanned_at.isoformat(timespec='seconds')}  {escape(run.environment)}  "
            f"{escape(run.run_id)}  {run.snapshot_id[9:21]}  {run.components} components, {found}"
            + ("" if run.complete else ", [yellow]not fully analyzed[/yellow]"),
            soft_wrap=True, highlight=False,
        )
    if not runs:
        console.print("No runs.")


@store_app.command("export")
def export(
    org: Organization,
    project: Project,
    output: Annotated[Path, typer.Option("--output", "-o", help="Write the result here.")],
    run: Annotated[str | None, typer.Option("--run", help="Run id.")] = None,
    at: Annotated[
        str | None,
        typer.Option("--at", help="Time with zone: the run that was the latest one then."),
    ] = None,
    environment: Annotated[
        str, typer.Option("--environment", "-e", help="With --at.")
    ] = "default",
) -> None:
    """Get a stored result back, by run or by time, as JSON of `aibom scan -o`."""
    with _errors():
        if (run is None) == (at is None):
            raise StoreError("give either --run or --at")
        moment = None
        if at is not None:
            try:
                moment = datetime.fromisoformat(at.replace("Z", "+00:00"))
            except ValueError:
                raise StoreError("--at needs a time such as 2027-01-31T12:00:00+00:00") from None
        with connect() as database:
            store = OrgStore(database, org)
            chosen = run or ""
            if moment is not None:
                chosen = store.run_at(project, moment, environment=environment)
            document = store.restore(project, chosen)
        output.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
    if analysis_quality(Inventory.model_validate(document)).status is not AnalysisStatus.COMPLETE:
        console.print("[yellow]Some source files of this scan were not analyzed.[/yellow]")
    console.print(f"written {escape(chosen)} to {escape(str(output))}", soft_wrap=True)
