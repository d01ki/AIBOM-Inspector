"""``aibom store``: the optional PostgreSQL store from the command line."""

from __future__ import annotations

import json
import signal
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated
from uuid import UUID

import typer
from rich.console import Console
from rich.markup import escape

from aibom.inventory import Inventory
from aibom.models.analysis import AnalysisStatus
from aibom.org_policy import Policy, PolicyError, load_policy, render_policy
from aibom.policy import analysis_quality
from aibom.store.access import change_member, members, set_department
from aibom.store.approvals import Approval, ApprovalState
from aibom.store.database import (
    ROLES,
    StoreError,
    connect,
    create_organization,
    grant,
    migrate,
    revoke,
    set_retention,
)
from aibom.store.jobs import JobQueue
from aibom.store.ledger import Ledger, to_csv, to_json
from aibom.store.overview import MAX_ASSETS, Overview
from aibom.store.policies import PolicyBook, set_policy
from aibom.store.results import MAX_HISTORY, MAX_RESULT_BYTES, OrgStore
from aibom.store.worker import Limits, Worker

store_app = typer.Typer(
    help="Keep scan results in PostgreSQL (optional; docs/store.md). "
    "The address is read from AIBOM_DATABASE_URL.",
    no_args_is_help=True,
)
console = Console()

Organization = Annotated[str, typer.Option("--org", help="Organization.")]
Project = Annotated[str, typer.Option("--project", help="Project.")]
Departments = Annotated[
    list[str] | None,
    typer.Option("--department", help="See only its projects; can be repeated."),
]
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
    role: Annotated[
        str | None,
        typer.Option("--role", help=f"{'|'.join(ROLES)}. A new member is a developer."),
    ] = None,
    department: Departments = None,
) -> None:
    """Let a database login open an organization, or change its role (owner only)."""
    with _errors(), connect() as database:
        grant(database, organization, login, role, department)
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


@store_app.command("retention")
def retention(
    organization: Annotated[str, typer.Argument()],
    days: Annotated[int, typer.Argument(min=0, help="Days to keep runs; 0 keeps all.")],
) -> None:
    """Set how long runs of an organization are kept (owner or role admin)."""
    with _errors(), connect() as database:
        set_retention(database, organization, days or None)
    console.print(f"{days} days" if days else "kept without an end")


@store_app.command("prune")
def prune(org: Organization) -> None:
    """Remove runs older than the retention period, but never the latest complete ones."""
    with _errors(), connect() as database:
        removed = OrgStore(database, org).prune()
    console.print(f"removed {removed} run(s)")


@store_app.command("submit")
def submit(
    source: Annotated[
        str, typer.Argument(help="Repository URL, or dir:NAME below the worker's --root.")
    ],
    org: Organization,
    project: Project,
    environment: Annotated[str, typer.Option("--environment", "-e")] = "default",
    ref: Annotated[str | None, typer.Option("--ref", help="Branch, tag or commit.")] = None,
    create: Annotated[
        bool, typer.Option("--create", help="Add the project and environment if missing.")
    ] = False,
    attempts: Annotated[int, typer.Option(min=1, max=10)] = 3,
) -> None:
    """Ask a worker to scan something."""
    with _errors(), connect() as database:
        job = JobQueue(OrgStore(database, org)).submit(
            project, source, ref=ref, environment=environment, create=create,
            max_attempts=attempts,
        )
    console.print(f"{job.state}: {job.job_id}", soft_wrap=True)


@store_app.command("jobs")
def jobs(
    org: Organization,
    project: Annotated[str | None, typer.Option("--project")] = None,
    limit: Annotated[int, typer.Option(min=1, max=1000)] = 50,
    output: Output = None,
) -> None:
    """List jobs, latest first."""
    with _errors():
        with connect() as database:
            found = JobQueue(OrgStore(database, org)).list(project, limit)
        if output is not None:
            rows = [job.model_dump(mode="json") for job in found]
            output.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    for job in found:
        console.print(
            f"{job.job_id}  {job.state}  {escape(job.project)}/{escape(job.environment)}  "
            f"{escape(job.source)}  attempt {job.attempts}/{job.max_attempts}"
            + (f"  {job.reason}" if job.reason else "")
            + (f"  {escape(job.run_id)}" if job.run_id else ""),
            soft_wrap=True, highlight=False,
        )
    if not found:
        console.print("No jobs.")


@store_app.command("cancel")
def cancel(job: Annotated[UUID, typer.Argument()], org: Organization) -> None:
    """Cancel a job; its worker stops within seconds and keeps nothing of it."""
    with _errors(), connect() as database:
        found = JobQueue(OrgStore(database, org)).cancel(job)
    console.print("cancelling" if found.state == "running" else found.state)


@store_app.command("worker")
def worker(
    org: Organization,
    once: Annotated[bool, typer.Option("--once", help="Stop when nothing waits.")] = False,
    root: Annotated[
        Path | None,
        typer.Option("--root", exists=True, file_okay=False,
                     help="Folder that `dir:` jobs may name folders of."),
    ] = None,
    timeout: Annotated[int, typer.Option(min=1, help="Seconds for one scan.")] = 600,
    memory: Annotated[int, typer.Option(min=256, help="Memory for one scan, in MB.")] = 2048,
) -> None:
    """Scan what was submitted in an organization, one job after the other."""
    with _errors(), connect() as database:
        process = Worker(
            JobQueue(OrgStore(database, org)), root=root,
            limits=Limits(seconds=timeout, memory_mb=memory),
        )
        for number in (signal.SIGINT, signal.SIGTERM):
            signal.signal(number, lambda *_: process.stop.set())
        process.run(
            once=once, report=lambda line: console.print(line, soft_wrap=True, highlight=False)
        )


@store_app.command("assets")
def assets(
    org: Organization,
    search: Annotated[str, typer.Option("--search", "-s", help="Part of the name.")] = "",
    project: Annotated[str | None, typer.Option("--project")] = None,
    owner: Annotated[
        str | None, typer.Option("--owner", help='Exact; "" finds assets without an owner.')
    ] = None,
    criticality: Annotated[str | None, typer.Option("--criticality")] = None,
    kind: Annotated[str | None, typer.Option("--type")] = None,
    limit: Annotated[int, typer.Option(min=1, max=MAX_ASSETS)] = 100,
    output: Output = None,
) -> None:
    """Search the assets of an organization."""
    with _errors():
        with connect() as database:
            found = Overview(OrgStore(database, org)).assets(
                search=search, project=project, owner=owner, criticality=criticality, type=kind,
                limit=limit,
            )
        if output is not None:
            output.write_text(found.model_dump_json(indent=2), encoding="utf-8")
    for row in found.assets:
        console.print(
            f"{escape(row.project)}  {row.type}  {escape(row.name)}  {row.asset_id}"
            f"  owner: {escape(row.owner or 'none')}  criticality: {row.criticality or 'not set'}"
            f"  in: {escape(', '.join(row.environments) or 'no latest scan')}",
            soft_wrap=True, highlight=False,
        )
    console.print(f"{found.total} found, {len(found.assets)} shown")


@store_app.command("describe-asset")
def describe_asset(
    asset: Annotated[str, typer.Argument(help="Asset id.")],
    org: Organization,
    project: Project,
    owner: Annotated[str | None, typer.Option("--owner", help='"" clears it.')] = None,
    criticality: Annotated[
        str | None, typer.Option("--criticality", help='low|medium|high|critical; "" clears it.')
    ] = None,
) -> None:
    """Say who is responsible for an asset and how much depends on it."""
    with _errors():
        if owner is None and criticality is None:
            raise StoreError("give --owner or --criticality")
        with connect() as database:
            row = Overview(OrgStore(database, org)).describe(
                project, asset, owner=owner, criticality=criticality
            )
    console.print(
        f"{escape(row.name)}: owner {escape(row.owner or 'none')}, "
        f"criticality {row.criticality or 'not set'}", soft_wrap=True,
    )


@store_app.command("findings")
def findings(
    org: Organization,
    project: Project,
    environment: Annotated[str, typer.Option("--environment", "-e")] = "default",
    output: Output = None,
) -> None:
    """What became of each finding: open, resolved, or gone without a confirmation."""
    with _errors():
        with connect() as database:
            found = Overview(OrgStore(database, org)).findings(project, environment)
        if output is not None:
            output.write_text(found.model_dump_json(indent=2), encoding="utf-8")
    for item in found.findings:
        back = f"  came back {item.reappeared}x" if item.reappeared else ""
        why = f" ({item.reason})" if item.reason else ""
        console.print(
            f"{item.state.value}{why}  {item.finding.severity.value}  {item.finding.rule_id}  "
            f"{escape(item.finding.entity_name or item.finding.title)}  "
            f"since {item.first_seen.date()}{back}",
            soft_wrap=True, highlight=False,
        )
    console.print(f"{found.collection.replace('_', ' ')}, {found.runs} run(s)")


@store_app.command("dashboard")
def dashboard(
    org: Organization,
    port: Annotated[int, typer.Option("--port", "-p", min=1, max=65535)] = 8765,
) -> None:
    """Show the store in a browser on this computer. Read only; not for other computers."""
    with _errors():
        try:
            import uvicorn

            from aibom.store.dashboard import HOST, create_dashboard
        except ModuleNotFoundError:
            raise StoreError('the dashboard needs: pip install "aibom[db,server]"') from None

        @contextmanager
        def open_store() -> Iterator[OrgStore]:
            with connect() as database:
                yield OrgStore(database, org)

        with open_store():  # a wrong address or organization is an error here, not in the page
            pass
        console.print(f"open [bold]http://{HOST}:{port}[/bold] in your browser (Ctrl-C to stop)")
        uvicorn.run(create_dashboard(open_store, org, port), host=HOST, port=port,
                    log_level="warning")


@store_app.command("policy-set")
def policy_set(
    organization: Annotated[str, typer.Argument()],
    policy: Annotated[Path, typer.Argument(help="Policy (TOML).")],
) -> None:
    """Put a policy in force (owner or role admin). Earlier ones are kept."""
    with _errors():
        rules = _policy(policy)
        with connect() as database:
            number = set_policy(database, organization, rules)
    console.print(f"policy {number}: {escape(rules.version)}")


@store_app.command("policy-check")
def policy_check(
    org: Organization,
    project: Annotated[str | None, typer.Option("--project")] = None,
    trial: Annotated[
        Path | None,
        typer.Option("--trial", help="Try this policy (TOML) instead; nothing is kept."),
    ] = None,
    output: Output = None,
) -> None:
    """Check the latest run of every environment. Exits 1 if the policy blocks one."""
    with _errors():
        with connect() as database:
            book = PolicyBook(OrgStore(database, org))
            results = book.check(project) if trial is None else book.trial(_policy(trial), project)
        if output is not None:
            rows = [item.model_dump(mode="json") for item in results]
            output.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    for item in results:
        console.print(f"[bold]{escape(item.project)} / {escape(item.environment)}[/bold]")
        render_policy(console, item.result, rows=10, ids=True)
    hit = sum(any(i.state == "violation" for i in item.result.items) for item in results)
    console.print(f"{hit} of {len(results)} scanned environment(s) "
                  + ("would be affected" if trial else "have violations"))
    if any(item.result.blocked for item in results):
        raise typer.Exit(code=1)


@store_app.command("policy-log")
def policy_log(
    org: Organization,
    project: Annotated[
        str | None, typer.Option("--project", help="Show the checks of this project.")
    ] = None,
) -> None:
    """List the policies of an organization, or what came of the checks of a project."""
    with _errors(), connect() as database:
        book = PolicyBook(OrgStore(database, org))
        if project is None:
            for item in book.versions():
                console.print(
                    f"{item.number}  {escape(item.policy.version)}  {item.policy.digest()[:19]}  "
                    f"{item.created_at.isoformat(timespec='seconds')}  {escape(item.created_by)}",
                    soft_wrap=True, highlight=False,
                )
            return
        for at, result in book.results(project):
            console.print(
                f"{at.isoformat(timespec='seconds')}  {escape(result.environment)}  "
                f"{escape(result.run_id)}  policy {result.policy_number} "
                f"({escape(result.result.policies[0].version)})  {result.result.status}"
                + ("  blocked" if result.result.blocked else ""),
                soft_wrap=True, highlight=False,
            )


@store_app.command("members")
def members_command(org: Organization) -> None:
    """List the members of an organization (role admin)."""
    with _errors(), connect() as database:
        found = members(OrgStore(database, org))
    for item in found:
        console.print(
            escape(f"{item.login}  {item.role}  "
                   f"{', '.join(item.departments or []) or 'all departments'}"),
            soft_wrap=True, highlight=False,
        )


@store_app.command("member-change")
def member_change(
    login: Annotated[str, typer.Argument()],
    org: Organization,
    role: Annotated[str, typer.Option("--role", help="|".join(ROLES))],
    department: Departments = None,
) -> None:
    """Set the role and departments of a member (role admin). No --department: all."""
    with _errors(), connect() as database:
        change_member(OrgStore(database, org), login, role, department)
    console.print("changed")


@store_app.command("project-department")
def project_department(
    project: Annotated[str, typer.Argument()],
    org: Organization,
    department: Annotated[str, typer.Argument(help='"" for none.')],
) -> None:
    """Say which department a project belongs to (role admin)."""
    with _errors(), connect() as database:
        set_department(OrgStore(database, org), project, department or None)
    console.print("changed")


@store_app.command("ledger")
def ledger(
    kind: Annotated[Ledger, typer.Argument()],
    org: Organization,
    output: Annotated[Path, typer.Option("--output", "-o", help="File to write.")],
    form: Annotated[str, typer.Option("--format", help="csv | json")] = "csv",
) -> None:
    """Write a list for an audit, with what this login may see."""
    with _errors():
        if form not in ("csv", "json"):
            raise StoreError("the format is csv or json")
        with connect() as database:
            store = OrgStore(database, org)
            text = to_csv(store, kind) if form == "csv" else to_json(store, kind, org)
        output.write_text(text, encoding="utf-8", newline="")
    console.print(f"written: {escape(str(output))}", soft_wrap=True)


Request = Annotated[UUID, typer.Argument(help="Id of the request.")]
Note = Annotated[str, typer.Option("--note", help="Kept with the decision.")]


@store_app.command("approval-request")
def approval_request(
    item: Annotated[str, typer.Argument(help="Item, as `aibom store policy-check` shows it.")],
    org: Organization,
    project: Project,
    reason: Annotated[str, typer.Option("--reason", help="Why it is acceptable.")],
    until: Annotated[datetime, typer.Option("--until", formats=["%Y-%m-%d"],
                                            help="First day (UTC) without the approval.")],
    environment: Annotated[str, typer.Option("--environment", "-e")] = "default",
) -> None:
    """Ask that one thing which breaks the policy is accepted until a day."""
    with _errors(), connect() as database:
        made = PolicyBook(OrgStore(database, org)).request(
            project, environment, item, reason=reason, until=until.replace(tzinfo=timezone.utc)
        )
    _show_approval(made)


@store_app.command("approvals")
def approvals(
    org: Organization,
    project: Annotated[str | None, typer.Option("--project")] = None,
    state: Annotated[ApprovalState | None, typer.Option("--state")] = None,
    output: Output = None,
) -> None:
    """List requests and approvals, latest first."""
    with _errors():
        with connect() as database:
            found = PolicyBook(OrgStore(database, org)).approvals(project, state)
        if output is not None:
            rows = [item.model_dump(mode="json") for item in found]
            output.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    for item in found:
        _show_approval(item)
    if not found:
        console.print("No requests.")


@store_app.command("approve")
def approve(request: Request, org: Organization, note: Note = "") -> None:
    """Accept a request of somebody else (role approver)."""
    _decide(request, org, ApprovalState.APPROVED, note)


@store_app.command("reject")
def reject(request: Request, org: Organization, note: Note = "") -> None:
    """Refuse a request (role approver)."""
    _decide(request, org, ApprovalState.REJECTED, note)


@store_app.command("withdraw")
def withdraw(request: Request, org: Organization) -> None:
    """Take a request of one's own back."""
    _decide(request, org, ApprovalState.WITHDRAWN, "")


@store_app.command("revoke-approval")
def revoke_approval(request: Request, org: Organization, note: Note = "") -> None:
    """End an approval before its last day (role approver)."""
    _decide(request, org, ApprovalState.REVOKED, note)


def _decide(request: UUID, org: str, decision: ApprovalState, note: str) -> None:
    with _errors(), connect() as database:
        done = PolicyBook(OrgStore(database, org)).decide(request, decision, note)
    _show_approval(done)


def _show_approval(item: Approval) -> None:
    who = f" by {item.revoked_by or item.decided_by}" if item.decided_by else ""
    console.print(
        escape(
            f"{item.request_id}  {item.state.value}{who}  {item.project}/{item.environment}  "
            f"{item.rule}  {item.subject}: {item.finding}  until {item.expires_at.date()}  "
            f"asked by {item.requested_by}: {item.reason}"
        ), soft_wrap=True, highlight=False,
    )


@store_app.command("audit")
def audit(
    org: Organization,
    limit: Annotated[int, typer.Option(min=1, max=100_000)] = 100,
    output: Output = None,
) -> None:
    """Show who did what, latest first (role approver)."""
    with _errors():
        with connect() as database:
            found = PolicyBook(OrgStore(database, org)).audit(limit)
        if output is not None:
            rows = [item.model_dump(mode="json") for item in found]
            output.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    for item in found:
        console.print(
            escape(f"{item.number}  {item.at.isoformat(timespec='seconds')}  {item.login}  "
                   f"{item.action}  {item.target}  {json.dumps(item.details, sort_keys=True)}"),
            soft_wrap=True, highlight=False,
        )


def _policy(path: Path) -> Policy:
    try:
        return load_policy(path, [])
    except PolicyError as exc:
        raise StoreError(str(exc)) from None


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
        str, typer.Option("--environment", "-e", help="With --at and --latest.")
    ] = "default",
    latest: Annotated[
        bool, typer.Option("--latest", help="The latest run that analyzed every source file.")
    ] = False,
) -> None:
    """Get a stored result back, by run or by time, as JSON of `aibom scan -o`."""
    with _errors():
        if (run is not None) + (at is not None) + latest != 1:
            raise StoreError("give one of --run, --at and --latest")
        moment = datetime.now(timezone.utc) if latest else None
        if at is not None:
            try:
                moment = datetime.fromisoformat(at.replace("Z", "+00:00"))
            except ValueError:
                raise StoreError("--at needs a time such as 2027-01-31T12:00:00+00:00") from None
        with connect() as database:
            store = OrgStore(database, org)
            chosen = run or ""
            if moment is not None:
                chosen = store.run_at(project, moment, environment=environment, complete=latest)
            document = store.restore(project, chosen)
        output.write_text(json.dumps(document, indent=2, ensure_ascii=False), encoding="utf-8")
    if analysis_quality(Inventory.model_validate(document)).status is not AnalysisStatus.COMPLETE:
        console.print("[yellow]Some source files of this scan were not analyzed.[/yellow]")
    console.print(f"written {escape(chosen)} to {escape(str(output))}", soft_wrap=True)
