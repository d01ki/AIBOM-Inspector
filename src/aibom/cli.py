"""``aibom`` command-line interface (M1: scan + inventory output).

Static analysis only — running ``aibom scan`` never executes the target code.
"""

from __future__ import annotations

import contextlib
import json
import os
import sys
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from aibom import __version__
from aibom.affected import (
    DEFAULT_MAX_DEPTH,
    DEFAULT_MAX_ITEMS,
    MAX_DEPTH,
    MAX_ITEMS,
    AffectedReport,
    PathStep,
    StartPoint,
    UnknownStart,
    affected_by,
    start_points,
    usage_graph,
)
from aibom.agent_security.analyzer import analyze as analyze_agents
from aibom.agent_security.drift import compare_reports as compare_privileges
from aibom.agent_security.manifest import DEFAULT_MANIFEST
from aibom.agent_security.models import AgentSecurityReport, PrivilegeChange
from aibom.agent_security.render import render_drift as render_privilege_drift
from aibom.agent_security.render import render_report as render_agent_report
from aibom.agent_security.safeio import InputError
from aibom.agent_security.sarif import to_sarif_json as privilege_sarif_json
from aibom.agent_security.scenario import (
    SCENARIOS,
    run_scenario,
    scenario_root,
    write_artifacts,
)
from aibom.bom_import import MAX_BOM_BYTES, BomImport, MissingLibrary, import_bom
from aibom.bom_signature import MAX_KEY_BYTES, SignatureError
from aibom.cache import CacheLocationError, ScanCache
from aibom.capability_drift import (
    CapabilityChange,
    CapabilityDriftReport,
    compare_capabilities,
)
from aibom.change_graph import Revision
from aibom.compliance.governance import governance_report, load_reviews
from aibom.compliance.minimum_elements import (
    ElementOrigin,
    ElementStatus,
    MinimumElementsReport,
    UnsupportedDocument,
    evaluate_cyclonedx,
)
from aibom.config import ConfigError, ScanConfig, load_config
from aibom.coverage import format_ratio
from aibom.data_flows import DataFlowReport, data_flows
from aibom.data_manifest import DEFAULT_DATA_MANIFEST, load_data_manifest
from aibom.demo import crossfile_drift_demo_paths, impact_demo_path
from aibom.drift import DriftChange, DriftReport, compare_scan_results
from aibom.export.cyclonedx import (
    DEFAULT_LIFECYCLE,
    LIFECYCLE_PHASES,
    SbomContext,
    to_cyclonedx,
    to_cyclonedx_json,
)
from aibom.export.sarif import to_sarif_json
from aibom.impact import ImpactPath, build_impact_paths
from aibom.inventory import Inventory
from aibom.mcp_manifest import (
    DEFAULT_MCP_MANIFEST,
    McpChange,
    McpDriftReport,
    McpManifest,
    compare_mcp,
    find_mcp_manifest,
    load_mcp_manifest,
)
from aibom.mcp_refresh import RefreshReport, refresh, status
from aibom.models.analysis import (
    AnalysisCoverage,
    AnalysisFeature,
    AnalysisQuality,
    CoverageCounts,
)
from aibom.models.entities import EntityType
from aibom.models.findings import Finding, SecurityScore, Severity
from aibom.org_policy import (
    PolicyError,
    evaluate,
    load_policy,
    parse_policy,
    policy_facts,
    render_policy,
)
from aibom.policy import analysis_quality, production_view
from aibom.pr_summary import DEFAULT_ROWS, MAX_ROWS, render_markdown, summarize
from aibom.redaction import redact_secrets
from aibom.report.html import render_html
from aibom.risk.scoring import headline
from aibom.service import ScanResult, run_scan
from aibom.store.commands import store_app


def _make_output_encode_safe() -> None:
    """Never crash on a legacy console codepage (e.g. Windows cp932).

    Keeps the console's native encoding but swaps the error handler to
    ``replace`` so characters it cannot encode degrade gracefully instead of
    raising ``UnicodeEncodeError``.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            with contextlib.suppress(ValueError, OSError):  # stream-dependent
                reconfigure(errors="replace")


_make_output_encode_safe()

app = typer.Typer(
    add_completion=False,
    no_args_is_help=False,
    help="AIBOM Inspector - discover & inventory AI supply chains (static, evidence-backed). "
    "Run with no arguments on a terminal for a guided menu.",
)
app.add_typer(store_app, name="store")
console = Console()

_TYPE_STYLE = {
    EntityType.MODEL: "bold cyan",
    EntityType.DATASET: "bold magenta",
    EntityType.PROMPT: "bold yellow",
    EntityType.AGENT: "bold green",
    EntityType.SERVICE: "bold blue",
    EntityType.PACKAGE: "bold white",
    EntityType.LICENSE: "white",
    EntityType.TOOL: "bold red",
}

_SEVERITY_STYLE = {
    Severity.CRITICAL: "bold white on red",
    Severity.HIGH: "bold red",
    Severity.MEDIUM: "bold yellow",
    Severity.LOW: "green",
    Severity.INFO: "dim",
}


def _version_callback(value: bool) -> None:
    if value:
        console.print(f"aibom {__version__}")
        raise typer.Exit()


@app.callback(invoke_without_command=True)
def main(
    ctx: typer.Context,
    _version: Annotated[
        bool | None,
        typer.Option(
            "--version",
            "-V",
            callback=_version_callback,
            is_eager=True,
            help="Show version and exit.",
        ),
    ] = None,
) -> None:
    """AIBOM Inspector CLI. Run with no arguments for a guided menu."""
    if ctx.invoked_subcommand is not None:
        return
    if _stdin_is_tty():
        _menu()
    else:
        console.print(ctx.get_help())


@app.command()
def scan(
    target: Annotated[
        str | None,
        typer.Argument(
            help="Local path or public repo URL (https://github.com/owner/repo). "
            "Omit it to be prompted interactively.",
        ),
    ] = None,
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the full inventory as JSON to this path."),
    ] = None,
    cyclonedx: Annotated[
        Path | None,
        typer.Option(
            "--cyclonedx", "-c", help="Write a CycloneDX 1.6 (ML-BOM) AIBOM to this path."
        ),
    ] = None,
    resolve: Annotated[
        bool,
        typer.Option(
            "--resolve/--no-resolve",
            help="Enrich Hugging Face models/datasets via the hub API (network).",
        ),
    ] = False,
    vulns: Annotated[
        bool | None,
        typer.Option(
            "--vulns/--no-vulns",
            help="Map pinned dependencies to known vulnerabilities via OSV (network). "
            "Defaults to following --resolve.",
        ),
    ] = None,
    cache_dir: Annotated[
        Path | None,
        typer.Option(
            "--cache-dir",
            help="Keep results in this directory and reuse them for unchanged files. "
            "Must be outside of what is scanned.",
        ),
    ] = None,
    hf_cache: Annotated[
        Path | None,
        typer.Option("--hf-cache", help="Directory for cached HF metadata (offline snapshots)."),
    ] = None,
    report: Annotated[
        Path | None,
        typer.Option("--report", "-r", help="Write a self-contained HTML report to this path."),
    ] = None,
    sarif: Annotated[
        Path | None,
        typer.Option(
            "--sarif",
            help="Write findings as SARIF 2.1.0 (GitHub Code Scanning) to this path.",
        ),
    ] = None,
    with_findings: Annotated[
        bool,
        typer.Option(
            "--with-findings",
            help="Adds 'findings' and 'agent_security' (what agents may do) to --output, "
            "for `aibom store push`.",
        ),
    ] = False,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Exit non-zero if any finding is at/above this severity "
            "(info|low|medium|high|critical).",
        ),
    ] = None,
    fail_on_incomplete: Annotated[
        bool | None,
        typer.Option(
            "--fail-on-incomplete/--allow-incomplete",
            help="Exit non-zero if a production Python or JS/TS file could not be analyzed "
            "(syntax error, or over the 2 MB limit). Default: allow, and list the files.",
        ),
    ] = None,
    min_confidence: Annotated[
        float | None,
        typer.Option("--min-confidence", help="Drop entities whose best evidence is below this."),
    ] = None,
    disable_detector: Annotated[
        list[str] | None,
        typer.Option(
            "--disable-detector",
            help="Disable a detector by stable ID; repeat the option to disable several.",
        ),
    ] = None,
    ignore_rule: Annotated[
        list[str] | None,
        typer.Option(
            "--ignore-rule",
            help="Suppress findings by rule ID ('TDR-004', or a family like 'OSV-*'); "
            "repeatable. Suppressed findings are excluded from the score and --fail-on.",
        ),
    ] = None,
    minimum_elements: Annotated[
        Path | None,
        typer.Option(
            "--minimum-elements",
            help="Write the CISA 2026 SBOM minimum-elements conformance report as JSON.",
        ),
    ] = None,
    sbom_author: Annotated[
        str | None,
        typer.Option(
            "--sbom-author",
            help="Entity authoring the SBOM data (CISA 2026 'SBOM Author').",
        ),
    ] = None,
    sbom_supplier: Annotated[
        str | None,
        typer.Option(
            "--sbom-supplier",
            help="Entity producing the scanned software (CISA 2026 'Component Producer').",
        ),
    ] = None,
    sbom_lifecycle: Annotated[
        str | None,
        typer.Option(
            "--sbom-lifecycle",
            help="Lifecycle phase the SBOM is generated in (CISA 2026 'SBOM Generation "
            f"Context'): {' | '.join(LIFECYCLE_PHASES)}. Default: pre-build.",
        ),
    ] = None,
    lockfiles: Annotated[
        bool | None,
        typer.Option(
            "--lockfiles/--no-lockfiles",
            help="Resolve lockfiles for transitive components and artifact digests "
            "(CISA 2026 coverage + Component Hash). Default: on.",
        ),
    ] = None,
    no_config: Annotated[
        bool,
        typer.Option(
            "--no-config",
            help="Ignore aibom.toml / [tool.aibom] in the target; use flags only.",
        ),
    ] = False,
    demo: Annotated[
        bool,
        typer.Option(
            "--demo",
            help="Scan the bundled deliberately-vulnerable demo app (offline, no setup).",
        ),
    ] = False,
    identity_manifest: Annotated[
        Path | None,
        typer.Option(
            "--identity-manifest",
            help="Agent -> identity -> policy mapping (aibom-identity.yaml). Enables "
            "agent capability analysis; the result is added to --output under "
            "'agent_security'. Relative paths resolve inside TARGET.",
        ),
    ] = None,
    agent_registry: Annotated[
        Path | None,
        typer.Option(
            "--agent-registry",
            help="Approved-agent registry (approved_agents.yaml) supplied by you; marks "
            "agents registered/unregistered. Never read from TARGET automatically.",
        ),
    ] = None,
    quiet: Annotated[
        bool, typer.Option("--quiet", "-q", help="Suppress the summary tables.")
    ] = False,
) -> None:
    """Statically scan TARGET for AI supply-chain components and build an inventory.

    TARGET is a local path or a public repository URL (shallow-cloned into a
    temp dir and cleaned up afterwards). With no TARGET on an interactive
    terminal, you are prompted for one.

    Defaults for --fail-on, --min-confidence, --disable-detector, and
    --ignore-rule are read from a local target's aibom.toml (or [tool.aibom] in
    its pyproject.toml); explicit flags override the config. URL targets never
    contribute config — a scanned third-party repo can't set your policy.
    """
    if demo:
        demo_dir = _demo_path()
        if demo_dir is None:
            console.print("[red]error:[/red] the demo app is not bundled in this installation")
            raise typer.Exit(code=2)
        console.print(f"[dim]demo: scanning the bundled vulnerable AI app at {demo_dir}[/dim]")
        target = str(demo_dir)
    if target is None:
        target = _prompt_for_target()

    is_url = target.lower().startswith(("http://", "https://"))
    local_path = Path(target)
    if not is_url and not local_path.exists():
        console.print(f"[red]error:[/red] target does not exist: {redact_secrets(target)}")
        raise typer.Exit(code=2)

    config = (
        ScanConfig() if (no_config or is_url) else _load_config_or_exit(local_path)
    )

    fail_threshold = _parse_severity(fail_on) if fail_on is not None else config.fail_on
    effective_min_confidence = (
        min_confidence if min_confidence is not None else config.min_confidence
    )
    if not 0.0 <= effective_min_confidence <= 1.0:
        console.print("[red]error:[/red] --min-confidence must be between 0 and 1")
        raise typer.Exit(code=2)
    disabled = set(config.disable_detectors) | set(disable_detector or [])
    ignore_rules = config.ignore_rules + [
        r for r in (ignore_rule or []) if r not in config.ignore_rules
    ]
    use_lockfiles = lockfiles if lockfiles is not None else config.lockfiles
    sbom_context = _sbom_context(config, sbom_author, sbom_supplier, sbom_lifecycle)

    cache = _open_cache(cache_dir, [] if is_url else [local_path])

    def _privileges(path: Path, scan: ScanResult) -> AgentSecurityReport | None:
        """For --with-findings; a named manifest that cannot be read is an error instead."""
        if not with_findings or output is None or identity_manifest or agent_registry:
            return None
        if not path.is_dir():  # the analysis would read the files next to it, too
            return None
        try:
            return analyze_agents(path, scan.inventory, display_target=target)
        except InputError as exc:
            Console(stderr=True).print(
                f"[yellow]warning:[/yellow] no 'agent_security' in the output: "
                f"{escape(str(exc))}", soft_wrap=True)
            return None

    def _scan(path: Path, display: str | None = None) -> ScanResult:
        return run_scan(
            path,
            resolve=resolve,
            vulns=vulns,
            hf_cache=hf_cache,
            min_confidence=effective_min_confidence,
            disabled_detectors=disabled,
            ignore_rules=ignore_rules,
            display_target=display,
            lockfiles=use_lockfiles,
            cache=cache,
        )

    if is_url:
        from aibom.server.clone import CloneError, clone_repo

        try:
            with (
                console.status(f"cloning (shallow) and scanning {target} ..."),
                clone_repo(target) as cloned,
            ):
                result = _scan(cloned, display=target)
                stored_agents = _privileges(cloned, result)
        except CloneError as exc:
            console.print(f"[red]error:[/red] {exc}")
            raise typer.Exit(code=2) from None
    else:
        result = _scan(local_path)
        stored_agents = _privileges(local_path, result)
    _close_cache(cache)
    inventory, findings, score = result.inventory, result.findings, result.score
    agent_report = None
    if identity_manifest is not None or agent_registry is not None:
        if is_url:
            console.print(
                "[red]error:[/red] --identity-manifest/--agent-registry need a local TARGET"
            )
            raise typer.Exit(code=2)
        agent_report = _agent_security_or_exit(
            local_path, inventory, identity_manifest, agent_registry
        )

    if not quiet:
        _render(inventory)
        if production_view(inventory).has_ai_components():
            # Same ordering as the web UI: reachable tools first, then findings.
            _render_impacts(build_impact_paths(inventory), empty_note=False)
            _render_risk(findings, score)
        else:
            n_deps = len(inventory.by_type(EntityType.PACKAGE))
            extra = f" ({n_deps} non-AI dependencies catalogued)" if n_deps else ""
            console.print(
                "[dim]Nothing to score: no production AI components were detected"
                f"{extra}. Test/example/docs components remain in the inventory.[/dim]"
            )
        st = inventory.stats
        manifests = f" · manifests: {', '.join(st.manifests_parsed)}" if st.manifests_parsed else ""
        console.print(
            f"[dim]Read {st.files_scanned} files ({st.bytes_scanned // 1024} KB) "
            f"in {st.duration_ms} ms{manifests}[/dim]"
        )
        if st.cache is not None:
            console.print(
                f"[dim]Cache: {st.cache.files_reused} file(s) reused, "
                f"{st.cache.files_analyzed} analyzed[/dim]"
            )
        if st.coverage is not None and st.coverage.rows:
            _render_coverage(st.coverage)
        for label, files in (
            ("Not parsed, so no path was looked for", st.unparsed_files),
            ("Not read (over 2 MB or unreadable)", st.skipped_files),
        ):
            if files:
                more = f" and {len(files) - 5} more" if len(files) > 5 else ""
                console.print(
                    f"[yellow]{label}:[/yellow] {escape(', '.join(files[:5]))}{more}",
                    soft_wrap=True,
                )
        production_inventory = production_view(inventory)
        excluded = len(inventory.entities) - len(production_inventory.entities)
        if excluded:
            console.print(
                f"[dim]Risk scope: production · {excluded} test/example/docs "
                "component(s) remain in inventory but are excluded from findings, "
                "score, and graph.[/dim]"
            )

    if not quiet or minimum_elements is not None:
        elements = evaluate_cyclonedx(to_cyclonedx(inventory, context=sbom_context))
        if not quiet:
            _render_minimum_elements(elements)
        if minimum_elements is not None:
            _write_or_exit(
                minimum_elements,
                json.dumps(elements.to_dict(), indent=2, ensure_ascii=False),
                "SBOM minimum-elements report",
            )

    if agent_report is not None and not quiet:
        render_agent_report(console, agent_report)

    if output is not None:
        payload = inventory.model_dump_json(indent=2)
        if agent_report is not None or with_findings:
            # Additive namespace: every existing inventory key stays as before.
            merged = json.loads(payload)
            if (privileges := agent_report or stored_agents) is not None:
                merged["agent_security"] = privileges.model_dump(mode="json")
            if with_findings:
                merged["findings"] = [finding.model_dump(mode="json") for finding in findings]
            payload = json.dumps(merged, indent=2, ensure_ascii=False)
        _write_or_exit(output, payload, "inventory")

    if cyclonedx is not None:
        _write_or_exit(
            cyclonedx,
            to_cyclonedx_json(inventory, context=sbom_context),
            "CycloneDX AIBOM",
        )

    if report is not None:
        _write_or_exit(
            report,
            render_html(inventory, findings, score, sbom_context=sbom_context),
            "HTML report",
        )

    if sarif is not None:
        _write_or_exit(sarif, to_sarif_json(findings), "SARIF log")

    if fail_threshold is not None and any(f.severity.rank >= fail_threshold.rank for f in findings):
        raise typer.Exit(code=1)
    gate_incomplete = (
        fail_on_incomplete if fail_on_incomplete is not None else config.fail_on_incomplete
    )
    if gate_incomplete and _report_incomplete(analysis_quality(inventory)):
        raise typer.Exit(code=1)


def _render_coverage(coverage: AnalysisCoverage) -> None:
    table = Table(title="Analysis coverage (source files)", show_lines=False)
    table.add_column("Language", style="bold")
    table.add_column("Component detection")
    table.add_column("Path analysis")
    cells: dict[str, dict[AnalysisFeature, CoverageCounts]] = {}
    for row in coverage.rows:
        cells.setdefault(row.language, {})[row.feature] = row
    for language, by_feature in cells.items():
        table.add_row(language, *(_coverage_cell(by_feature[f]) for f in AnalysisFeature))
    table.add_section()
    totals = {total.feature: total for total in coverage.totals}
    table.add_row("All", *(_coverage_cell(totals[f]) for f in AnalysisFeature))
    console.print(table)
    console.print(f"[dim]{coverage.note}[/dim]")


def _coverage_cell(counts: CoverageCounts) -> str:
    """Such as ``67% of 3 (1 failed, 2 excluded)``; never a bare zero for "not covered"."""
    names = ("partial", "unsupported", "failed", "excluded")
    detail = ", ".join(f"{getattr(counts, n)} {n}" for n in names if getattr(counts, n))
    share = format_ratio(counts) + (f" of {counts.eligible}" if counts.eligible else "")
    return share + (f" [dim]({detail})[/dim]" if detail else "")


def _report_incomplete(
    quality: AnalysisQuality, side: str = "", messages: Console | None = None
) -> bool:
    """Say why ``--fail-on-incomplete`` fails; True when it does."""
    if not quality.issues:
        return False
    (messages or console).print(
        f"[red]error:[/red] incomplete analysis{f' of the {side}' if side else ''}: "
        f"{quality.incomplete_files} source file(s) could not be analyzed: "
        f"{_incomplete_files(quality)}",
        soft_wrap=True,
    )
    return True


def _incomplete_files(quality: AnalysisQuality) -> str:
    shown = ", ".join(f"{issue.path} ({issue.reason.value})" for issue in quality.issues[:5])
    more = len(quality.issues) - 5
    return escape(shown) + (f" and {more} more" if more > 0 else "")


def _stdin_is_tty() -> bool:
    """Split out so tests can force the interactive path."""
    return sys.stdin.isatty()


def _output_dir() -> Path:
    """Where interactive runs drop artifacts.

    In the container the source tree is mounted read-only at ``/work``, so
    ``AIBOM_OUTPUT_DIR`` points at the writable ``/out`` bind mount. Outside
    Docker this is just the current directory.
    """
    configured = os.environ.get("AIBOM_OUTPUT_DIR")
    if configured:
        candidate = Path(configured)
        if candidate.is_dir() and os.access(candidate, os.W_OK):
            return candidate
    return Path()


def _demo_path() -> Path | None:
    """Locate the bundled deliberately-vulnerable demo app, if shipped."""
    here = Path(__file__).resolve()
    candidates = [
        here.parent / "demo_app",  # installed wheel / Docker image
        here.parents[2] / "tests" / "fixtures" / "vulnerable-ai-app",  # source checkout
    ]
    for candidate in candidates:
        if (candidate / "requirements.txt").is_file():
            return candidate
    return None


def _menu() -> None:
    """Numbered top-level menu shown when `aibom` runs with no arguments."""
    console.print()
    console.print(
        "[bold]AIBOM Inspector[/bold] - AI supply-chain scanner (static, evidence-backed)"
    )
    console.print()
    console.print(
        "  [bold]1[/bold]) Scan the bundled sample app - untrusted input reaching "
        "an agent tool (offline)"
    )
    console.print("  [bold]2[/bold]) Scan a public repository URL")
    console.print("  [bold]3[/bold]) Scan a local directory")
    console.print("  [bold]4[/bold]) Compare two revisions (behavioral drift)")
    console.print("  [bold]5[/bold]) Start the web UI in your browser")
    console.print("  [bold]q[/bold]) Quit")
    console.print()
    valid = {"1", "2", "3", "4", "5", "q", "quit", "exit"}
    while True:
        choice = str(typer.prompt("Choose", default="1")).strip().lower()
        if choice in valid:
            break
        console.print("[yellow]Please answer 1, 2, 3, 4, 5, or q.[/yellow]")
    if choice in {"q", "quit", "exit"}:
        raise typer.Exit()
    if choice == "5":
        serve()
        return
    if choice == "1":
        demo()
        return
    if choice == "4":
        baseline = Path(str(typer.prompt("Baseline directory")).strip())
        candidate = Path(str(typer.prompt("Candidate directory")).strip())
        diff_scans(baseline=baseline, candidate=candidate)
        return
    if choice == "2":
        target: str | None = str(
            typer.prompt("Repository URL (e.g. https://github.com/owner/repo)")
        ).strip()
    else:
        target = str(typer.prompt("Local directory to scan", default=".")).strip()

    report: Path | None = None
    if typer.confirm("Save a self-contained HTML report?", default=False):
        report = _output_dir() / "report.html"
    scan(target=target, report=report)
    if report is not None:
        console.print(f"[dim]Open {report} in your browser to view the report.[/dim]")


@app.command()
def demo(
    scenario: Annotated[
        str | None,
        typer.Option(
            "--scenario",
            help="Run one scenario: 'agent-privilege-drift' or 'mcp-tool-exposure'. "
            "Default: the impact + behavioral-drift demo.",
        ),
    ] = None,
    output_dir: Annotated[
        Path | None,
        typer.Option(
            "--output-dir",
            help="Save each stage's JSON report and the drift results here "
            "(--scenario only).",
        ),
    ] = None,
) -> None:
    """Run the offline impact + behavioral-drift talk demo."""
    if scenario is not None:
        if scenario not in SCENARIOS:
            console.print(
                f"[red]error:[/red] unknown scenario '{scenario}'. "
                f"Available: {', '.join(SCENARIOS)}"
            )
            raise typer.Exit(code=2)
        _agent_privilege_demo(scenario, output_dir)
        return
    impact_dir = impact_demo_path()
    if impact_dir is None:
        console.print("[red]error:[/red] the sample app is not bundled in this installation")
        raise typer.Exit(code=2)

    console.print(
        "\n[bold]Bundled sample app[/bold] (FastAPI + OpenAI Agents fixture) - "
        "code-proven input -> instructions -> bound tool -> operation"
    )
    console.print(
        "[dim]Static analysis only; the fixture is never imported or executed.[/dim]"
    )
    result = run_scan(impact_dir, display_target="built-in://impact-demo")
    paths = build_impact_paths(result.inventory)
    _render_impacts(paths)
    _render_risk(result.findings, result.score)

    for language in ("python", "typescript"):
        revisions = crossfile_drift_demo_paths(language)
        if revisions is None:
            continue
        _five_step_demo(language, *revisions)


def _agent_privilege_demo(name: str, output_dir: Path | None) -> None:
    """Baseline -> Candidate (one-file change) -> Fixed, with evidence."""
    spec = SCENARIOS[name]
    root = scenario_root(name)
    if root is None:
        console.print(f"[red]error:[/red] the {name} scenario is not bundled")
        raise typer.Exit(code=2)
    console.print(
        f"\n[bold]{name} demo[/bold] - the AI-BOM stays the same; the "
        "agent's potential capabilities change.\n"
        "[dim]Static analysis only: no code, agent, tool or cloud API is executed. "
        "Verdicts cover the supplied identity policy only.[/dim]"
    )
    result = run_scenario(root, name)
    counts = ", ".join(
        f"{count} {kind}"
        for kind, count in sorted(result.scans["baseline"].inventory.counts().items())
        if kind != "prompt"
    )
    console.print(f"\n[bold]1/5 Baseline[/bold] AI-BOM: {counts}")
    render_agent_report(console, result.reports["baseline"])
    console.print(
        f"\n[bold]2/5 Candidate[/bold] only {spec.changed} changed: {spec.change}"
    )
    render_agent_report(console, result.reports["candidate"])
    console.print("\n[bold]3/5 + 4/5 Same AI-BOM, new capability path[/bold]")
    render_privilege_drift(console, result.introduced)
    console.print(f"\n[bold]5/5 Fix -> retest[/bold] {spec.fix}")
    render_privilege_drift(console, result.fixed)
    remaining = [change for change in result.residual.changes if change.gates]
    unknowns = len(result.reports["fixed"].unknowns)
    verdict = "[green]fixed[/green]" if not remaining else "[red]not fixed[/red]"
    note = " (unknowns are never counted as fixed)" if unknowns else ""
    console.print(
        f"  verify (baseline vs fixed): {len(remaining)} privilege addition(s) remain, "
        f"{unknowns} unknown(s) -> {verdict}{note}"
    )
    if output_dir is not None:
        try:
            written = write_artifacts(result, output_dir)
        except OSError as exc:
            console.print(f"[red]error:[/red] cannot write demo artifacts: {exc}")
            raise typer.Exit(code=2) from None
        for path in written:
            console.print(f"[green]written[/green] {path}")


def _agent_security_or_exit(
    target: Path, inventory: Inventory, manifest: Path | None, registry: Path | None = None
) -> AgentSecurityReport:
    """``manifest=None`` uses ``aibom-identity.yaml`` in the target when present."""
    try:
        return analyze_agents(
            target,
            inventory,
            manifest=manifest,
            display_target=str(target),
            registry=registry,
        )
    except (InputError, FileNotFoundError) as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=2) from None


def _five_step_demo(language: str, baseline: Path, candidate: Path) -> None:
    """Baseline -> candidate -> same BOM -> new cross-file path -> fix removes it."""
    title = "Python" if language == "python" else "TypeScript"
    console.print(
        f"\n[bold]Behavioral drift demo ({title}, cross-file)[/bold] - "
        "same models, packages and tools; the attack surface changes"
    )
    before = run_scan(baseline, display_target=f"built-in://xfile/{language}/baseline")
    after = run_scan(candidate, display_target=f"built-in://xfile/{language}/candidate")
    counts = ", ".join(
        f"{count} {kind}"
        for kind, count in sorted(before.inventory.counts().items())
        if count and kind != "prompt"
    )
    console.print(
        f"[bold]1/5 Baseline[/bold] {counts}; "
        f"{len(build_impact_paths(before.inventory))} impact path(s)"
    )
    console.print(
        f"[bold]2/5 Candidate[/bold] {len(build_impact_paths(after.inventory))} impact path(s)"
    )
    report = compare_scan_results(before, after)
    console.print("[bold]3/5 + 4/5 Same AIBOM, new path[/bold]")
    _render_drift(report)
    fixed = compare_scan_results(
        after, run_scan(baseline, display_target=f"built-in://xfile/{language}/fixed")
    )
    removed = sum(1 for change in fixed.changes if change.kind.value == "impact_path_removed")
    console.print(
        f"[bold]5/5 Fix[/bold] rescanning the fixed revision: {removed} path(s) removed; "
        + (
            "security boundary unchanged."
            if not fixed.security_boundary_changed
            else "[red]security boundary still changed.[/red]"
        )
    )


def _open_cache(directory: Path | None, targets: list[Path]) -> ScanCache | None:
    if directory is None:
        return None
    try:
        return ScanCache(directory, targets=targets)
    except CacheLocationError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=2) from None


def _close_cache(cache: ScanCache | None) -> None:
    if cache is None:
        return
    cache.close()
    if cache.error is not None:
        console.print(
            f"[yellow]The scan cache could not be used:[/yellow] {escape(cache.error)}. "
            "The result is complete; delete the cache file if this repeats.",
            soft_wrap=True,
        )


def _prompt_for_target() -> str:
    """Guided entry: ask what to scan when no TARGET argument was given."""
    if not _stdin_is_tty():
        console.print(
            "[red]error:[/red] no scan target given. "
            "Pass a local path or a public repo URL, e.g.:\n"
            "  aibom scan .\n"
            "  aibom scan https://github.com/owner/repo"
        )
        raise typer.Exit(code=2)
    console.print("[bold]What should I scan?[/bold]")
    console.print(
        "[dim]A local directory (e.g. '.') or a public repository URL "
        "(e.g. https://github.com/owner/repo)[/dim]"
    )
    value = str(typer.prompt("Scan target")).strip()
    if not value:
        console.print("[red]error:[/red] empty target")
        raise typer.Exit(code=2)
    return value


def _parse_severity(value: str | None) -> Severity | None:
    if value is None:
        return None
    try:
        return Severity(value.lower())
    except ValueError:
        valid = ", ".join(s.value for s in Severity)
        console.print(f"[red]error:[/red] invalid --fail-on '{value}'. Choose one of: {valid}")
        raise typer.Exit(code=2) from None


def _write_or_exit(
    path: Path, content: str, label: str, messages: Console | None = None
) -> None:
    """Write an artifact, turning OS errors into a clean exit instead of a traceback."""
    try:
        path.write_text(content, encoding="utf-8")
    except OSError as exc:
        (messages or console).print(
            f"[red]error:[/red] cannot write {label} to '{path}': {exc.strerror or exc}"
        )
        raise typer.Exit(code=2) from None
    (messages or console).print(f"[green]written[/green] {label} to [bold]{path}[/bold]")


def _load_config_or_exit(target: Path) -> ScanConfig:
    try:
        return load_config(target)
    except ConfigError as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=2) from None


@app.command("diff")
def diff_scans(
    baseline: Annotated[
        Path,
        typer.Argument(help="Baseline repository or source directory."),
    ],
    candidate: Annotated[
        Path,
        typer.Argument(help="Candidate repository or source directory."),
    ],
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the full drift report as JSON."),
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Exit non-zero for drift at/above this severity "
            "(info|low|medium|high|critical).",
        ),
    ] = None,
    fail_on_incomplete: Annotated[
        bool,
        typer.Option(
            "--fail-on-incomplete",
            help="Exit 1 if a production Python or JS/TS file of either revision could not "
            "be analyzed (syntax error, over the 2 MB limit, unreadable). Reports are "
            "written first. Default: list the files only.",
        ),
    ] = False,
    min_confidence: Annotated[
        float,
        typer.Option(
            "--min-confidence",
            help="Apply the same evidence-confidence floor to both scans.",
        ),
    ] = 0.0,
    cache_dir: Annotated[
        Path | None,
        typer.Option(
            "--cache-dir",
            help="Keep results in this directory and reuse them for unchanged files. "
            "Must be outside of what is scanned.",
        ),
    ] = None,
    quiet: Annotated[
        bool,
        typer.Option("--quiet", "-q", help="Suppress the drift summary table."),
    ] = False,
    capabilities: Annotated[
        bool,
        typer.Option(
            "--capabilities",
            help="Also compare what each agent's tools do (read, write, delete, execute, "
            "network, export, delegate), on what, and whether a person is asked first. "
            "Adds 'capabilities' to --output.",
        ),
    ] = False,
    mcp_manifest: Annotated[
        str | None,
        typer.Option(
            "--mcp-manifest",
            help="Also compare the recorded MCP servers of both revisions: path of the "
            "manifest relative to each of them (usually aibom-mcp.json). Adds 'mcp' to "
            "--output. No server is contacted. For two files, use `aibom mcp-diff`.",
        ),
    ] = None,
    agent_privileges: Annotated[
        bool,
        typer.Option(
            "--agent-privileges",
            help="Also compare agent capability paths (identity manifest + bounded IAM "
            "policy subset). Adds 'agent_privileges' to --output.",
        ),
    ] = False,
    identity_manifest: Annotated[
        str,
        typer.Option(
            "--identity-manifest",
            help="Manifest path relative to each revision (used with --agent-privileges "
            "and --capabilities).",
        ),
    ] = "aibom-identity.yaml",
    agent_registry: Annotated[
        Path | None,
        typer.Option(
            "--agent-registry",
            help="Approved-agent registry applied to both revisions (--agent-privileges).",
        ),
    ] = None,
    agent_sarif: Annotated[
        Path | None,
        typer.Option(
            "--agent-sarif",
            help="Write privilege-drift additions as SARIF 2.1.0 (--agent-privileges).",
        ),
    ] = None,
) -> None:
    """Compare two AIBOM scans, including trust-boundary and usage drift.

    Unlike a component-only BOM diff, this detects a prompt becoming exposed to
    untrusted input even when both revisions use exactly the same SDK and model.
    Prompt bodies are never written to the report; static content is represented
    only by hashes.
    """
    for label, path in (("baseline", baseline), ("candidate", candidate)):
        if not path.exists():
            console.print(f"[red]error:[/red] {label} target does not exist: {path}")
            raise typer.Exit(code=2)
    if not 0.0 <= min_confidence <= 1.0:
        console.print("[red]error:[/red] --min-confidence must be between 0 and 1")
        raise typer.Exit(code=2)

    threshold = _parse_severity(fail_on)
    # Before the scans: a mistake in the manifest should not cost their time.
    mcp_report = None
    if mcp_manifest is not None:
        mcp_report = _compare_manifests(
            lambda root: find_mcp_manifest(root, mcp_manifest), baseline, candidate
        )
    cache = _open_cache(cache_dir, [baseline, candidate])
    baseline_result = run_scan(baseline, min_confidence=min_confidence, cache=cache)
    candidate_result = run_scan(candidate, min_confidence=min_confidence, cache=cache)
    _close_cache(cache)
    report = compare_scan_results(baseline_result, candidate_result)
    privilege_report = None
    capability_report = None
    if agent_privileges or capabilities:
        # Policies are optional for --capabilities, unless a manifest was named.
        manifest = (
            Path(identity_manifest)
            if agent_privileges or identity_manifest != DEFAULT_MANIFEST
            else None
        )
        before = _agent_security_or_exit(
            baseline, baseline_result.inventory, manifest, agent_registry
        )
        after = _agent_security_or_exit(
            candidate, candidate_result.inventory, manifest, agent_registry
        )
        if capabilities:
            capability_report = compare_capabilities(
                baseline_result.inventory, candidate_result.inventory, before, after
            )
        if agent_privileges:
            privilege_report = compare_privileges(
                before,
                after,
                bom_identical=report.bom.identical if report.bom else None,
                bom_differences=(
                    [*report.bom.added, *report.bom.removed, *report.bom.changed]
                    if report.bom
                    else []
                ),
                retest_command=f"aibom diff {baseline} {candidate} --agent-privileges",
            )

    if not quiet:
        _render_drift(report)
        if capability_report is not None:
            _render_capabilities(capability_report)
        if mcp_report is not None:
            _render_mcp(mcp_report)
        if privilege_report is not None:
            render_privilege_drift(console, privilege_report)
    if output is not None:
        payload = report.model_dump_json(indent=2)
        if privilege_report or capability_report or mcp_report:
            merged = json.loads(payload)
            if mcp_report is not None:
                merged["mcp"] = mcp_report.model_dump(mode="json")
            if capability_report is not None:
                merged["capabilities"] = capability_report.model_dump(mode="json")
            if privilege_report is not None:
                merged["agent_privileges"] = privilege_report.model_dump(mode="json")
            payload = json.dumps(merged, indent=2, ensure_ascii=False)
        _write_or_exit(output, payload, "AIBOM drift report")
    if agent_sarif is not None:
        if privilege_report is None:
            console.print("[red]error:[/red] --agent-sarif requires --agent-privileges")
            raise typer.Exit(code=2)
        _write_or_exit(agent_sarif, privilege_sarif_json(privilege_report), "agent SARIF log")
    # Evaluated first so its message is printed even when a severity gate fails too.
    incomplete = False
    if fail_on_incomplete:
        incomplete = _report_incomplete(analysis_quality(baseline_result.inventory), "baseline")
        incomplete |= _report_incomplete(analysis_quality(candidate_result.inventory), "candidate")
    # An `unknown` path change or a `review_required` is shown but never gates: it is no proof.
    if _gates(report.changes, threshold):
        raise typer.Exit(code=1)
    if privilege_report is not None and _gates(privilege_report.changes, threshold):
        raise typer.Exit(code=1)
    if capability_report is not None and _gates(capability_report.changes, threshold):
        raise typer.Exit(code=1)
    if mcp_report is not None and _mcp_gate(mcp_report, threshold):
        raise typer.Exit(code=1)
    if incomplete:
        raise typer.Exit(code=1)


def _compare_manifests(
    load: Callable[[Path], McpManifest | None], baseline: Path, candidate: Path
) -> McpDriftReport:
    try:
        before, after = load(baseline), load(candidate)
        if before is None and after is None:
            raise InputError("MCP manifest not found in either revision")
    except (InputError, FileNotFoundError) as exc:
        console.print(f"[red]error:[/red] {escape(str(exc))}")
        raise typer.Exit(code=2) from None
    return compare_mcp(before, after)


def _mcp_gate(report: McpDriftReport, threshold: Severity | None) -> bool:
    return _gates(report.changes, threshold)


def _gates(
    changes: Sequence[DriftChange | CapabilityChange | McpChange | PrivilegeChange],
    threshold: Severity | None,
) -> bool:
    """Whether a change that is certain enough to fail a build is at or above the threshold."""
    return threshold is not None and any(
        change.gates and Severity(change.severity).rank >= threshold.rank for change in changes
    )


@app.command("pr-summary")
def pr_summary(
    baseline: Annotated[Path, typer.Argument(help="Directory of the target branch.")],
    candidate: Annotated[Path, typer.Argument(help="Directory of the pull request.")],
    markdown: Annotated[
        Path | None,
        typer.Option("--markdown", "-m", help="Write the Markdown here, not to stdout."),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the full result as JSON.")
    ] = None,
    max_changes: Annotated[
        int,
        typer.Option(min=1, max=MAX_ROWS, help="Changes to list in the Markdown."),
    ] = DEFAULT_ROWS,
    mcp_manifest: Annotated[
        str, typer.Option("--mcp-manifest", help="MCP manifest, relative to each revision.")
    ] = DEFAULT_MCP_MANIFEST,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Exit 1 for a change at or above this severity (info|low|medium|high|critical), "
            "by the same rules as `aibom diff`. The summary is written first.",
        ),
    ] = None,
    fail_on_incomplete: Annotated[
        bool,
        typer.Option(
            "--fail-on-incomplete",
            help="Exit 1 if a source file of either revision, or a whole comparison, could "
            "not be analyzed. The summary is written first.",
        ),
    ] = False,
) -> None:
    """Summarize for a pull request what changed for its AI parts, as Markdown.

    Components, paths, agent capabilities, recorded MCP servers and analysis
    coverage in one comment-sized text; --output has all of it. Nothing is
    posted anywhere: docs/pr-summary.md shows how a workflow can do that.
    """
    messages = Console(stderr=True)
    for label, path in (("baseline", baseline), ("candidate", candidate)):
        if not path.exists():
            messages.print(f"[red]error:[/red] no such {label}: {escape(str(path))}")
            raise typer.Exit(code=2)
    threshold = _parse_severity(fail_on)
    # A file that the pull request breaks is a result to show, not a reason to stop.
    mcp: McpDriftReport | str | None
    try:
        old, new = (find_mcp_manifest(root, mcp_manifest) for root in (baseline, candidate))
        mcp = compare_mcp(old, new) if old or new else None
    except (InputError, FileNotFoundError) as exc:
        mcp = str(exc)
    if mcp is None and mcp_manifest != DEFAULT_MCP_MANIFEST:
        messages.print(f"[red]error:[/red] MCP manifest not found: {escape(mcp_manifest)}")
        raise typer.Exit(code=2)
    before, after = run_scan(baseline), run_scan(candidate)
    drift = compare_scan_results(before, after)
    capabilities: CapabilityDriftReport | str
    try:
        profiles = [
            analyze_agents(path, scan.inventory, display_target=path.name)
            for path, scan in ((baseline, before), (candidate, after))
        ]
        capabilities = compare_capabilities(before.inventory, after.inventory, *profiles)
    except (InputError, FileNotFoundError) as exc:
        capabilities = str(exc)
    summary = summarize(before, after, drift, capabilities, mcp)
    text = render_markdown(summary, max_rows=max_changes)
    if markdown is None:
        typer.echo(text, nl=False)
    else:
        _write_or_exit(markdown, text, "Summary", messages)
    if output is not None:
        _write_or_exit(output, summary.model_dump_json(indent=2), "Result", messages)
    failing = False
    if fail_on_incomplete:
        for side, scan in (("baseline", before), ("candidate", after)):
            failing |= _report_incomplete(analysis_quality(scan.inventory), side, messages)
        for reason in summary.failed:
            messages.print(f"[red]error:[/red] {escape(reason)}", soft_wrap=True)
            failing = True
    changes: list[DriftChange | CapabilityChange | McpChange] = [*drift.changes]
    for report in (capabilities, mcp):
        changes += [] if report is None or isinstance(report, str) else report.changes
    if failing or _gates(changes, threshold):
        raise typer.Exit(code=1)


@app.command("policy-check")
def policy_check(
    target: Annotated[Path, typer.Argument(help="Repository or source directory.")],
    policy: Annotated[
        Path,
        typer.Option("--policy", help="Policy of the organization (TOML), from outside of TARGET."),
    ],
    baseline: Annotated[
        Path | None,
        typer.Option("--baseline", help="Earlier revision; needed for new capabilities."),
    ] = None,
    trial: Annotated[
        bool, typer.Option("--trial", help="Report what the policy would block, and exit 0.")
    ] = False,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the result as JSON.")
    ] = None,
) -> None:
    """Check models, destinations, new capabilities and coverage against a policy.

    Exits 1 for a violation of an enforced rule. Rules in the target's own aibom.toml
    ([policy]) are checked as well; nothing in the target can relax the policy.
    """
    roots = [path for path in (target, baseline) if path is not None]
    for path in roots:
        if not path.is_dir():
            console.print(f"[red]error:[/red] no such directory: {escape(str(path))}")
            raise typer.Exit(code=2)
    try:
        organization = load_policy(policy, roots)
        own = load_config(target).policy
        repository = None if own is None else parse_policy(own)
    except (PolicyError, ConfigError) as exc:
        console.print(f"[red]error:[/red] {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from None
    result = evaluate(policy_facts(target, baseline), organization, repository, trial=trial)
    if output is not None:
        _write_or_exit(output, result.model_dump_json(indent=2), "policy result")
    render_policy(console, result)
    if result.blocked:
        raise typer.Exit(code=1)


@app.command("governance")
def governance(
    target: Annotated[Path, typer.Argument(help="Repository or source directory.")],
    framework: Annotated[
        str | None,
        typer.Option("--framework", help="jp-ai-guidelines | nist-ai-rmf | iso-42001"),
    ] = None,
    reviews: Annotated[
        Path | None,
        typer.Option("--reviews", help="What people checked by hand (YAML or JSON)."),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the result as JSON.")
    ] = None,
) -> None:
    """List which evidence for AI governance frameworks exists, and which is missing.

    Not an assessment: it never says that a framework or a law is met. Offline.
    """
    if not target.is_dir():
        console.print(f"[red]error:[/red] no such directory: {escape(str(target))}")
        raise typer.Exit(code=2)
    try:
        today = datetime.now(timezone.utc).date()
        stated = None if reviews is None else load_reviews(reviews, today)
        manifest = load_data_manifest(target, DEFAULT_DATA_MANIFEST)
        scan = run_scan(target)
        agents: AgentSecurityReport | str
        try:
            agents = analyze_agents(target, scan.inventory, display_target=target.name)
        except (InputError, FileNotFoundError) as exc:
            agents = str(exc)
        report = governance_report(
            scan, data_flows(scan, agents, manifest, target), stated, framework)
    except (InputError, FileNotFoundError) as exc:
        console.print(f"[red]error:[/red] {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from None
    if output is not None:
        _write_or_exit(output, report.model_dump_json(indent=2), "Governance evidence")

    def line(text: str, indent: int = 0) -> None:
        console.print(" " * indent + escape(text), soft_wrap=True, highlight=False)

    line(report.notice)
    for item in report.frameworks:
        line("")
        line(f"{item.title}, version {item.version}; items checked on {report.checked_on}")
        line(item.url)
        if item.note:
            line(item.note)
        for result in report.controls:
            if result.control.framework != item.id:
                continue
            line(f"{result.control.id}  {result.control.topic}", 2)
            line(f"by scan: {', '.join(result.control.checks) or 'nothing'}"
                 f"  (item seen in: {result.control.basis.replace('_', ' ')})", 6)
            for check in result.checks:
                line(f"{check.state.replace('_', ' ')}: {check.detail}", 8)
            if result.review:
                line(f"{result.state.replace('_', ' ')}: {result.review.reviewer}, "
                     f"{result.review.reviewed_on}, version {result.review.framework_version}: "
                     f"{result.review.evidence}", 6)
            else:
                line("checked by hand by: nobody", 6)
            for text in result.missing:
                line(f"missing  {text}", 6)


@app.command("affected")
def affected(
    target: Annotated[Path, typer.Argument(help="Repository or source directory.")],
    start: Annotated[
        str | None,
        typer.Option(
            "--from",
            help="Where to start: model:NAME, mcp:NAME, sdk:NAME or dataset:NAME, for a model "
            "or SDK also with @VERSION. Without it, the possible starts are listed.",
        ),
    ] = None,
    max_depth: Annotated[
        int, typer.Option(min=1, max=MAX_DEPTH, help="Steps to follow from the start.")
    ] = DEFAULT_MAX_DEPTH,
    max_items: Annotated[
        int, typer.Option(min=1, max=MAX_ITEMS, help="Items to list.")
    ] = DEFAULT_MAX_ITEMS,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the result as JSON.")
    ] = None,
) -> None:
    """Show what uses a model, an MCP server, an SDK or a dataset.

    Follows the relations the code proves backwards, to agents, prompts, tools and
    files, with the evidence of every step. Offline; nothing is executed.
    """
    if not target.exists():
        console.print(f"[red]error:[/red] no such file or directory: {escape(str(target))}")
        raise typer.Exit(code=2)
    scan = run_scan(target)
    agents: AgentSecurityReport | str
    mcp: McpManifest | str | None
    try:
        agents = analyze_agents(target, scan.inventory, display_target=target.name)
    except (InputError, FileNotFoundError) as exc:
        agents = str(exc)
    try:
        mcp = find_mcp_manifest(target, DEFAULT_MCP_MANIFEST)
    except (InputError, FileNotFoundError) as exc:
        mcp = str(exc)
    graph = usage_graph(Revision(scan=scan, agents=agents, mcp=mcp), target)
    if start is None:
        _render_starts(start_points(graph))
        if output is not None:
            starts = [point.model_dump(mode="json") for point in start_points(graph)]
            _write_or_exit(output, json.dumps({"starts": starts}, indent=2), "Starts")
        return
    try:
        report = affected_by(graph, start, max_depth=max_depth, max_items=max_items)
    except UnknownStart as exc:
        console.print(f"[red]error:[/red] {escape(str(exc))}", soft_wrap=True)
        for line in graph.incomplete:
            console.print(f"  [dim]Not read: {escape(line)}[/dim]", soft_wrap=True)
        raise typer.Exit(code=2) from None
    _render_affected(report)
    if output is not None:
        _write_or_exit(output, report.model_dump_json(indent=2), "Result")


def _render_starts(starts: list[StartPoint]) -> None:
    if not starts:
        console.print("No model, MCP server, SDK or dataset was found.")
        return
    console.print("Start with [bold]--from[/bold] and one of:")
    for point in starts:
        versions = f"  (versions: {', '.join(point.versions)})" if point.versions else ""
        console.print(f"  {escape(point.ref + versions)}", soft_wrap=True, highlight=False)


def _render_affected(report: AffectedReport) -> None:
    counts = report.counts
    kinds = ", ".join(f"{number} {kind}" for kind, number in report.by_type.items())
    console.print(
        f"[bold]{escape(report.start)}[/bold] is used by {counts['total']}: "
        f"{counts['direct']} directly, {counts['indirect']} indirectly"
        + (f" ({escape(kinds)})" if kinds else ""),
        soft_wrap=True,
    )
    for item in report.items:
        word = ("direct" if item.direct else "indirect") + ("" if item.certain else ", possible")
        console.print(
            f"  {word}: [bold]{escape(item.label)}[/bold] ({item.type})", soft_wrap=True
        )
        for step in item.path:
            console.print(f"    [dim]{escape(_step_line(step))}[/dim]", soft_wrap=True)
    for cut in report.truncated:
        what = f"{cut.value} steps" if cut.limit == "depth" else f"{cut.value} items"
        console.print(
            f"[yellow]Stopped at the limit of {what}; at least {cut.left} more not listed.[/yellow]"
            f" Raise --max-{cut.limit}.", soft_wrap=True,
        )
    for gap in report.not_known:
        console.print(f"  [dim]Not known: {escape(f'{gap.label}: {gap.reason}')}[/dim]",
                      soft_wrap=True)
    for line in report.incomplete:
        console.print(f"  [dim]Not read: {escape(line)}[/dim]", soft_wrap=True)
    if not report.items:
        console.print("No use was found in the code." if report.complete else
                      "No use was found, but the search was not complete.")


def _step_line(step: PathStep) -> str:
    places = ", ".join(item.ref() for item in step.evidence[:3])
    more = step.evidence_total - 3
    # A provider's service and its package often have the same name.
    user, used = (
        f"{label} ({kind})" if kind in {"package", "service"} else label
        for label, kind in ((step.user, step.user_type), (step.used, step.used_type))
    )
    return (
        f"{user} {step.relation.replace('_', ' ')} {used}"
        f"  {places}{f' and {more} more' if more > 0 else ''}"
        + (f"  [assumed: {step.assumption}]" if step.assumption else "")
    )


@app.command("data-flows")
def data_flows_command(
    target: Annotated[Path, typer.Argument(help="Repository or source directory.")],
    manifest: Annotated[
        str, typer.Option("--manifest", help="Data manifest, relative to the target.")
    ] = DEFAULT_DATA_MANIFEST,
    as_of: Annotated[
        datetime | None,
        typer.Option(formats=["%Y-%m-%d"], help="Judge approvals for this day (default: today)."),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the result as JSON.")
    ] = None,
) -> None:
    """Show where classified data can be sent, and which controls are confirmed.

    The classification, approvals and records come from `aibom-data.yaml`
    (docs/data-manifest.md). Without it, only the destinations are listed.
    Offline; nothing is executed or contacted.
    """
    if not target.exists():
        console.print(f"[red]error:[/red] no such file or directory: {escape(str(target))}")
        raise typer.Exit(code=2)
    root = target if target.is_dir() else target.parent
    try:
        stated = load_data_manifest(root, manifest)
        if stated is None and manifest != DEFAULT_DATA_MANIFEST:
            raise InputError(f"data manifest not found: {manifest}")
    except (InputError, FileNotFoundError) as exc:
        console.print(f"[red]error:[/red] {escape(str(exc))}", soft_wrap=True)
        raise typer.Exit(code=2) from None
    scan = run_scan(target)
    agents: AgentSecurityReport | str
    try:
        agents = analyze_agents(target, scan.inventory, display_target=target.name)
    except (InputError, FileNotFoundError) as exc:
        agents = str(exc)
    report = data_flows(
        scan, agents, stated, target, as_of=as_of.date() if as_of else None, display=manifest
    )
    _render_data_flows(report)
    if output is not None:
        _write_or_exit(output, report.model_dump_json(indent=2), "Data flows")


_SENDING = {
    "possible": "can be sent",
    "assumed": "can be sent, if the stated assumptions hold",
    "denied_by_policy": "denied by the supplied policy",
    "not_found": "no path in the code",
}


def _render_data_flows(report: DataFlowReport) -> None:
    def line(text: str, indent: int = 4) -> None:
        console.print(f"{' ' * indent}[dim]{escape(text)}[/dim]", soft_wrap=True)

    console.print(f"Data flows: [bold]{report.status.replace('_', ' ')}[/bold]")
    for flow in report.flows:
        console.print(
            f"  [bold]{escape(flow.data)}[/bold] ({flow.classification}) -> "
            f"[bold]{escape(flow.destination)}[/bold] by {escape(flow.agent or 'unknown')}",
            soft_wrap=True,
        )
        seen = flow.observed
        console.print(
            f"    {_SENDING[flow.sending]}; "
            + ("seen in a record" if seen.state == "recorded" else "no record supplied")
            + (f", last {seen.last_seen}" if seen.last_seen else "")
            + (f" ({seen.note})" if seen.note else "")
        )
        for step in flow.steps:
            refs = ", ".join(dict.fromkeys(item.ref() for item in step.evidence[:3]))
            line(f"{step.text}  {refs}"
                 + (f"  [assumed: {step.assumption}]" if step.assumption else ""))
        for control in flow.controls:
            if control.required or control.state != "not_confirmed":
                refs = ", ".join(dict.fromkeys(item.ref() for item in control.evidence[:3]))
                line(f"{control.kind}: {control.state.replace('_', ' ')}"
                     f"{'' if control.required else ' (not required)'}: {control.reason}  {refs}")
    if not report.flows:
        for place in report.destinations:
            console.print(f"  {escape(place.id)} ({place.kind.replace('_', ' ')}): "
                          f"{escape(', '.join(place.agents))}", soft_wrap=True)
    if report.status == "not_classified":
        line(f"No {DEFAULT_DATA_MANIFEST}: it is not known which data is sensitive.", 2)
    if report.flows_left_out:
        line(f"{report.flows_left_out} more flows are left out.", 2)
    for point in report.not_known:
        line(f"Not known: {point.subject}: {point.reason}", 2)
    for text in report.incomplete:
        line(f"Not read: {text}", 2)


@app.command("mcp-diff")
def mcp_diff(
    baseline: Annotated[Path, typer.Argument(help="MCP manifest (JSON) from before.")],
    candidate: Annotated[Path, typer.Argument(help="MCP manifest (JSON) from after.")],
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the comparison as JSON.")
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option(
            "--fail-on",
            help="Exit non-zero if a confirmed change is at or above this severity. "
            "'review required' never fails.",
        ),
    ] = None,
    quiet: Annotated[bool, typer.Option("--quiet", "-q", help="Print nothing.")] = False,
) -> None:
    """Compare two records of MCP servers: tools, descriptions, schemas, permissions.

    The manifests hold what `tools/list` answered (format: docs/mcp-manifest.md).
    No server is contacted and no tool is called. A list that could not be
    retrieved is reported as such, never as removed tools.
    """
    threshold = _parse_severity(fail_on)
    report = _compare_manifests(
        lambda path: load_mcp_manifest(path, path.name), baseline, candidate
    )
    if not quiet:
        _render_mcp(report)
    if output is not None:
        _write_or_exit(output, report.model_dump_json(indent=2), "MCP comparison")
    if _mcp_gate(report, threshold):
        raise typer.Exit(code=1)


_STATE = typer.Option("--state", help="Directory that holds the records and state.json.")
_AS_OF = typer.Option("--as-of", help="Judge the age for this time (ISO 8601, default: now).")
_STALE = typer.Option("--fail-on-stale", help="Exit 1 unless every server is fresh.")


@app.command("mcp-refresh")
def mcp_refresh(
    sources: Annotated[Path, typer.Argument(help="Approved sources (TOML).")],
    state: Annotated[Path, _STATE],
    as_of: Annotated[str | None, _AS_OF] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the result as JSON.")
    ] = None,
    fail_on: Annotated[
        str | None,
        typer.Option("--fail-on", help="Exit 1 if a confirmed change since the last record is "
                     "at or above this severity. The record is updated all the same."),
    ] = None,
    fail_on_stale: Annotated[bool, _STALE] = False,
) -> None:
    """Bring the record of MCP servers up to date from approved exports, and show its age.

    Reads files only: no server is contacted and no tool is called. What could not be read
    keeps its last known state. Run it from a scheduler (docs/mcp-refresh.md).
    """
    threshold = _parse_severity(fail_on)
    now = _instant(as_of)
    report = _refreshed(lambda: refresh(sources, state, now))
    _render_refresh(report)
    if output is not None:
        _write_or_exit(output, report.model_dump_json(indent=2), "MCP refresh")
    gated = report.changes is not None and _mcp_gate(report.changes, threshold)
    if gated or (fail_on_stale and report.stale):
        raise typer.Exit(code=1)


@app.command("mcp-status")
def mcp_status(
    state: Annotated[Path, _STATE],
    as_of: Annotated[str | None, _AS_OF] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write the result as JSON.")
    ] = None,
    fail_on_stale: Annotated[bool, _STALE] = False,
) -> None:
    """Show when each MCP server last gave its whole list, without reading any source.

    Notices a refresh that stopped running, which the refresh itself cannot.
    """
    now = _instant(as_of)
    report = _refreshed(lambda: status(state, now))
    _render_refresh(report)
    if output is not None:
        _write_or_exit(output, report.model_dump_json(indent=2), "MCP status")
    if fail_on_stale and report.stale:
        raise typer.Exit(code=1)


def _instant(value: str | None) -> datetime:
    if value is None:
        return datetime.now(timezone.utc).replace(microsecond=0)
    try:
        found = datetime.fromisoformat(value.removesuffix("Z"))
    except ValueError:
        raise typer.BadParameter("no ISO 8601 time", param_hint="--as-of") from None
    return found if found.tzinfo else found.replace(tzinfo=timezone.utc)


def _refreshed(run: Callable[[], RefreshReport]) -> RefreshReport:
    try:
        return run()
    except InputError as exc:
        console.print(f"[red]error:[/red] {escape(str(exc))}", soft_wrap=True)
    except OSError as exc:
        text = exc.strerror or str(exc)
        console.print(f"[red]error:[/red] cannot read or write: {escape(text)}", soft_wrap=True)
    raise typer.Exit(code=2)


@app.command("import-bom")
def import_bom_command(
    bom: Annotated[Path, typer.Argument(help="CycloneDX JSON document of somebody else.")],
    key: Annotated[
        Path | None,
        typer.Option("--key", help="Public key (PEM) of the publisher, which you got from "
                     "somewhere else than the document. Exits 1 unless it verifies."),
    ] = None,
    signature: Annotated[
        Path | None,
        typer.Option("--signature", help="Signature in a file of its own (needs --key)."),
    ] = None,
    output: Annotated[
        Path | None, typer.Option("--output", "-o", help="Write everything as JSON.")
    ] = None,
) -> None:
    """Read a CycloneDX BOM: is it valid and signed, what does it say, what gets lost.

    Exits 0 if it was read, 1 if a signature is wrong or --key did not verify it, 2 if it
    is malformed. Needs the 'sbom' extra; contacts nobody.
    """
    try:
        for path, limit in ((bom, MAX_BOM_BYTES), (key, MAX_KEY_BYTES),
                            (signature, MAX_KEY_BYTES)):
            if path is not None and path.stat().st_size > limit:
                raise SignatureError(f"{path.name} is too large (limit {limit} bytes)")
        result = import_bom(
            bom.read_bytes(), bom.name, key=key.read_bytes() if key else None,
            signature=signature.read_bytes() if signature else None,
        )
    except OSError as exc:
        name = Path(str(exc.filename)).name
        console.print(f"error: cannot read {name}: {exc.strerror}", markup=False)
        raise typer.Exit(code=2) from None
    except (SignatureError, MissingLibrary) as exc:
        console.print(f"error: {exc}", markup=False, soft_wrap=True)
        raise typer.Exit(code=2) from None
    _render_bom_import(result)
    if output is not None:
        _write_or_exit(output, result.model_dump_json(indent=2), "imported BOM")
    if result.status == "malformed":
        raise typer.Exit(code=2)
    if result.status == "failed" or (key is not None and result.status != "verified"):
        raise typer.Exit(code=1)


def _render_bom_import(result: BomImport, rows: int = 30) -> None:
    def say(text: str) -> None:
        console.print(text, markup=False, highlight=False, soft_wrap=True)

    say(f"{result.file}: {result.status.replace('_', ' ')}")
    for problem in result.problems:
        say(f"  {problem}")
    if result.signature is not None:
        check = result.signature
        about = ", ".join(part for part in (check.form, check.algorithm) if part)
        say(f"  signature: {check.reason}" + (f" ({about})" if about else ""))
    if (made := result.provenance) is not None:
        say("stated by the document" + ("" if made.proven else ", not proven") + ":")
        for label, value in (
            ("about", made.subject), ("made at", made.timestamp),
            ("by", ", ".join([*made.authors, *filter(None, [made.manufacturer])])),
            ("supplier", made.supplier), ("with", ", ".join(made.tools)),
            ("phase", ", ".join(made.lifecycles)),
            ("format", f"CycloneDX {made.spec_version}"),
        ):
            say(f"  {label}: {value or 'not stated'}")
    if result.inventory is None:
        say("nothing was imported")
        return
    counts = Counter(entity.type.value for entity in result.inventory.entities)
    say(f"read: {result.components_read} component(s), {result.services_read} service(s); "
        f"kept: " + (", ".join(f"{n} {kind}" for kind, n in sorted(counts.items())) or "nothing")
        + f"; {len(result.inventory.relationships)} dependencies")
    if result.losses:
        say("not kept:")
    for loss in result.losses[:rows]:
        say(f"  {loss.count}x {loss.what}: {loss.reason} (e.g. {loss.examples[0]})")
    if len(result.losses) > rows:
        say(f"  ... and {len(result.losses) - rows} more; --output has all")


@app.command()
def conformance(
    sbom: Annotated[
        Path,
        typer.Argument(help="CycloneDX JSON SBOM to check (any generator, not just this one)."),
    ],
    output: Annotated[
        Path | None,
        typer.Option("--output", "-o", help="Write the conformance report as JSON."),
    ] = None,
    fail_on_missing: Annotated[
        bool,
        typer.Option(
            "--fail-on-missing",
            help="Exit non-zero if any minimum element is silently missing "
            "(a declared known unknown is not a failure).",
        ),
    ] = False,
    fail_on_broken_references: Annotated[
        bool,
        typer.Option(
            "--fail-on-broken-references",
            help="Exit non-zero if a reference names a component that is not in the SBOM, "
            "or two components share a bom-ref.",
        ),
    ] = False,
) -> None:
    """Check a CycloneDX SBOM against the CISA 2026 SBOM minimum elements.

    The 2026 baseline replaces the 2021 NTIA minimum elements and applies to all
    software, AI systems included. Data the generator could not know conforms
    when it is *declared* — a silent gap does not.
    """
    if not sbom.is_file():
        console.print(f"[red]error:[/red] no such file: {sbom}")
        raise typer.Exit(code=2)
    try:
        doc = json.loads(sbom.read_text(encoding="utf-8", errors="replace"))
    except (OSError, ValueError) as exc:
        console.print(f"[red]error:[/red] cannot read {sbom}: {exc}")
        raise typer.Exit(code=2) from None
    try:
        report = evaluate_cyclonedx(doc)
    except UnsupportedDocument as exc:
        console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(code=2) from None

    _render_minimum_elements(report, detailed=True)
    for problem in report.reference_problems:
        console.print(
            f"{problem.kind} reference: {problem.ref} at {problem.location}", markup=False
        )
    if output is not None:
        _write_or_exit(
            output,
            json.dumps(report.to_dict(), indent=2, ensure_ascii=False),
            "SBOM minimum-elements report",
        )
    if fail_on_broken_references and report.reference_problems:
        raise typer.Exit(code=1)
    if fail_on_missing and not report.conformant:
        raise typer.Exit(code=1)


@app.command()
def serve(
    host: Annotated[
        str | None,
        typer.Option("--host", help="Bind address (default: AIBOM_HOST env or 127.0.0.1)."),
    ] = None,
    port: Annotated[int, typer.Option("--port", "-p", help="Port to listen on.")] = 8000,
) -> None:
    """Run the HTTP API + web UI (requires the 'server' extra)."""
    try:
        import uvicorn
    except ModuleNotFoundError:
        console.print(
            "[red]error:[/red] the server extra is not installed. "
            "Install it with [bold]pip install 'aibom[server]'[/bold]."
        )
        raise typer.Exit(code=2) from None

    # The Docker image sets AIBOM_HOST=0.0.0.0 so menu option 4 / bare `serve`
    # is reachable through the published port, not just inside the container.
    bind = host or os.environ.get("AIBOM_HOST") or "127.0.0.1"
    shown = "localhost" if bind in {"0.0.0.0", "127.0.0.1"} else bind
    console.print(
        f"AIBOM Inspector web UI + API -- open [bold]http://{shown}:{port}[/bold] "
        "in your browser  (Ctrl-C to stop)"
    )
    uvicorn.run("aibom.server.app:app", host=bind, port=port, log_level="info")


def _render(inventory: Inventory) -> None:
    counts = inventory.counts()
    summary = Table(title="AI supply-chain inventory", title_style="bold", show_edge=True)
    summary.add_column("Component", style="bold")
    summary.add_column("Count", justify="right")
    for etype in EntityType:
        if counts.get(etype.value):
            summary.add_row(f"[{_TYPE_STYLE[etype]}]{etype.value}[/]", str(counts[etype.value]))
    summary.add_row("[dim]relationships[/dim]", str(len(inventory.relationships)))
    console.print(summary)

    if not inventory.entities:
        console.print("[yellow]No AI components discovered.[/yellow]")
        return

    detail = Table(title="Discovered components", show_lines=False)
    detail.add_column("Type", style="bold")
    detail.add_column("Name")
    detail.add_column("Provider/Source", style="dim")
    detail.add_column("Evidence", style="dim")
    for entity in sorted(
        inventory.entities,
        key=lambda e: (e.type.value, not getattr(e, "ai", False), e.name),
    ):
        provider = (
            getattr(entity, "provider", None)
            or getattr(entity, "source", None)
            or getattr(entity, "ecosystem", None)
            or ""
        )
        if getattr(entity, "ai", False):
            provider = f"{provider} [bold cyan]· AI[/bold cyan]" if provider else "AI"
        ev = entity.source_evidence[0].location() if entity.source_evidence else ""
        detail.add_row(
            f"[{_TYPE_STYLE[entity.type]}]{entity.type.value}[/]", entity.name, provider, ev
        )
    console.print(detail)


def _render_risk(findings: list[Finding], score: SecurityScore) -> None:
    head = headline(findings)
    style = {"action_required": "bold red", "review": "yellow"}.get(head.status, "green")
    console.print(f"\n[{style}]{head.label}:[/] {head.detail}")
    cats = "  ".join(f"{c.category.value} {c.score}" for c in score.categories)
    grade_style = {"A": "green", "B": "green", "C": "yellow", "D": "red", "F": "bold red"}
    highest = max(findings, key=lambda item: item.severity.rank).severity if findings else None
    severity_note = (
        f"; {highest.value} finding present"
        if highest in {Severity.CRITICAL, Severity.HIGH}
        else ""
    )
    console.print(
        "[bold]Supply-chain hygiene score (secondary):[/bold] "
        f"[{grade_style.get(score.grade, 'white')}]{score.overall}/100 "
        f"(grade {score.grade}{severity_note})[/]   [dim]{cats}[/dim]"
    )

    if not findings:
        console.print("[green]No risk findings.[/green]")
        return

    table = Table(title="Risk findings", show_lines=False)
    table.add_column("Sev", style="bold")
    table.add_column("Rule")
    table.add_column("Finding")
    table.add_column("Where", style="dim")
    for f in findings:
        loc = f.source_evidence[0].location() if f.source_evidence else ""
        where = f"{f.entity_name} @ {loc}" if f.entity_name else loc
        table.add_row(
            f"[{_SEVERITY_STYLE[f.severity]}] {f.severity.value} [/]",
            f.rule_id,
            f.title,
            where,
        )
    console.print(table)


def _sbom_context(
    config: ScanConfig,
    author: str | None,
    supplier: str | None,
    lifecycle: str | None,
) -> SbomContext:
    """Merge SBOM authorship from flags (winning) and config."""
    phase = lifecycle or config.sbom_lifecycle
    if phase is not None and phase not in LIFECYCLE_PHASES:
        console.print(
            f"[red]error:[/red] invalid --sbom-lifecycle '{phase}'. "
            f"Choose one of: {', '.join(LIFECYCLE_PHASES)}"
        )
        raise typer.Exit(code=2)
    return SbomContext(
        author=author or config.sbom_author,
        author_email=config.sbom_author_email,
        supplier=supplier or config.sbom_supplier,
        lifecycle=phase or DEFAULT_LIFECYCLE,
    )


_ELEMENT_STYLE = {
    ElementStatus.SATISFIED: "green",
    ElementStatus.PARTIAL: "yellow",
    ElementStatus.DECLARED_UNKNOWN: "cyan",
    ElementStatus.MISSING: "bold red",
}

_ELEMENT_LABEL = {
    ElementStatus.SATISFIED: "ok",
    ElementStatus.PARTIAL: "partial",
    ElementStatus.DECLARED_UNKNOWN: "declared",
    ElementStatus.MISSING: "MISSING",
}

_ORIGIN_LABEL = {
    ElementOrigin.CARRIED_OVER: "2021",
    ElementOrigin.UPDATED_2026: "2026 upd",
    ElementOrigin.NEW_2026: "2026 new",
}


def _render_minimum_elements(report: MinimumElementsReport, *, detailed: bool = False) -> None:
    """One summary line during a scan; the full table for `aibom conformance`."""
    verdict = (
        "[green]conformant — every gap is declared[/green]"
        if report.conformant
        else f"[bold red]{report.missing} element(s) silently missing[/bold red]"
    )
    console.print(
        f"\n[bold]CISA 2026 SBOM minimum elements:[/bold] {verdict}\n"
        f"[dim]{report.satisfied} satisfied · {report.partial} partial · "
        f"{report.declared_unknown} declared unknown · {report.missing} missing "
        f"of {len(report.elements)} elements[/dim]"
    )
    if not detailed:
        if not report.conformant:
            console.print(
                "[dim]Run `aibom conformance <sbom.json>` for the per-element table.[/dim]"
            )
        return

    table = Table(title="Minimum elements", show_lines=False)
    table.add_column("Status", style="bold")
    table.add_column("Element")
    table.add_column("Since", style="dim")
    table.add_column("Coverage", justify="right")
    table.add_column("Where", style="dim")
    for element in report.elements:
        coverage = (
            f"{element.present}/{element.applicable}"
            if element.applicable > 1
            else ("yes" if element.present else "no")
        )
        if element.declared_unknown:
            coverage += f" (+{element.declared_unknown} declared)"
        table.add_row(
            f"[{_ELEMENT_STYLE[element.status]}]{_ELEMENT_LABEL[element.status]}[/]",
            element.name,
            _ORIGIN_LABEL[element.origin],
            coverage,
            element.cyclonedx_path,
        )
    console.print(table)

    for element in report.elements:
        if element.status is ElementStatus.MISSING:
            examples = ", ".join(element.undeclared_gaps[:5])
            suffix = f" [dim]({examples})[/dim]" if examples else ""
            console.print(f"[red]missing[/red] {element.name}: {element.remediation}{suffix}")
    console.print(
        f"[dim]{report.components} component(s), {report.transitive_components} transitive · "
        f"{report.document_format}[/dim]"
    )


_CAPABILITY_STATUS = {
    "changed": "[yellow]Agent capabilities changed[/yellow]",
    "review_required": "[yellow]Agent capabilities need a review[/yellow]",
    "no_change": "[green]Agent capabilities unchanged[/green]",
    "no_change_found": "[yellow]No capability change found in what could be read[/yellow]",
}


def _render_capabilities(report: CapabilityDriftReport) -> None:
    console.print(f"\n{_CAPABILITY_STATUS[report.status]}")
    _render_changes([(change.agent, change) for change in report.changes], report.incomplete)


_MCP_STATUS = {
    "changed": "[yellow]MCP servers changed[/yellow]",
    "review_required": "[yellow]MCP servers need a review[/yellow]",
    "no_change": "[green]MCP servers unchanged[/green]",
    "no_change_found": "[yellow]No MCP change found in what was retrieved[/yellow]",
}


def _render_mcp(report: McpDriftReport) -> None:
    console.print(f"\n{_MCP_STATUS[report.status]}")
    _render_changes([(change.server, change) for change in report.changes], report.incomplete)


_FRESH = {"fresh": "green", "stale": "yellow", "unknown": "yellow", "never": "red"}


def _render_refresh(report: RefreshReport) -> None:
    console.print(f"\n[bold]MCP record:[/bold] {report.record}  [dim]run {report.run_at}[/dim]")
    for server in report.servers:
        age = "" if server.age_hours is None else f", {server.age_hours:g} h ago"
        console.print(
            f"  [{_FRESH[server.freshness]}]{server.freshness.upper()}[/] "
            f"[bold]{escape(server.server)}[/bold]  last success "
            f"{server.last_success or 'none'}{age} (limit {server.max_age_hours:g} h); "
            f"{server.last_result.replace('_', ' ')}",
            soft_wrap=True,
        )
        if server.reason:
            console.print(f"    [dim]{escape(server.reason)}[/dim]", soft_wrap=True)
    for name in report.not_approved:
        console.print(f"  Not recorded, as its source is not approved for it: {escape(name)}",
                      soft_wrap=True)
    if report.changes is not None:
        _render_mcp(report.changes)
        if report.previous:
            console.print(f"  [dim]Again: aibom mcp-diff {report.previous} {report.record}[/dim]",
                          soft_wrap=True)
    if report.not_known:
        console.print(f"  [yellow]Not known whether these changed:[/yellow] "
                      f"{escape(', '.join(report.not_known))}", soft_wrap=True)
    for log in report.audit_logs:
        text = f"{log.calls} call(s), last {log.last or 'none'}"
        if log.unusable_lines:
            text += f", {log.unusable_lines} line(s) not usable"
        console.print(
            f"\nAudit log {escape(log.file)}: {log.status}; {escape(log.reason or text)}",
            soft_wrap=True,
        )
    for item in report.unlisted:
        where = " / ".join(filter(None, [item.server, item.tool]))
        console.print(
            f"  REVIEW [bold]{escape(where)}[/bold] was in use but is not in the record: "
            f"{item.reason.replace('_', ' ')}; {item.calls} call(s), last {item.last} "
            f"({item.when.replace('_', ' ')})",
            soft_wrap=True,
        )
    if report.unlisted_omitted:
        console.print(f"  ... and {report.unlisted_omitted} more")


def _render_changes(
    changes: Sequence[tuple[str | None, CapabilityChange | McpChange]], incomplete: list[str]
) -> None:
    for owner, change in changes:
        name = change.kind.replace("_", " ")
        where = " / ".join(filter(None, [owner, change.tool]))
        console.print(
            f"  {change.severity.upper()} [bold]{name}[/bold] {escape(where)}", soft_wrap=True
        )
        console.print(f"    {escape(change.description)}", soft_wrap=True)
        if change.before or change.after:
            before, after = (", ".join(side) or "none" for side in (change.before, change.after))
            console.print(f"    [dim]{escape(f'{before} -> {after}')}[/dim]", soft_wrap=True)
        for line in change.details if isinstance(change, McpChange) else []:
            console.print(f"    [dim]{escape(line)}[/dim]", soft_wrap=True)
        cited = change.after_evidence or change.before_evidence
        if cited:
            refs = ", ".join(dict.fromkeys(item.ref() for item in cited))
            console.print(f"    [dim]{escape(refs)}[/dim]", soft_wrap=True)
    for item in incomplete:
        console.print(f"  [dim]Not read in the candidate: {escape(item)}[/dim]", soft_wrap=True)


def _render_drift(report: DriftReport) -> None:
    console.print(
        f"\n[bold]AIBOM behavioral drift:[/bold] {len(report.changes)} change(s)\n"
        f"[dim]{report.baseline_target} -> {report.candidate_target}[/dim]"
    )
    bom = report.bom
    if bom is not None:
        scope = ", ".join(bom.compared_types) or "no components"
        if bom.identical:
            console.print(
                f"[green]Component BOM unchanged[/green] "
                f"[dim](compared {bom.candidate_components} components: {scope}; "
                "prompts are compared as paths)[/dim]"
            )
        else:
            console.print(
                f"[yellow]Component BOM changed[/yellow] [dim](+{len(bom.added)} "
                f"-{len(bom.removed)} ~{len(bom.changed)}; compared: {scope})[/dim]"
            )
    quality = report.analysis_quality
    complete = not report.analysis_incomplete and (quality is None or quality.complete)
    if report.security_boundary_changed:
        console.print("[bold red]Security boundary changed[/bold red]")
    else:
        console.print(
            "[green]Security boundary unchanged[/green]"
            if complete
            else "[yellow]No boundary change found in the files that could be analyzed[/yellow]"
        )
    if quality is not None:
        console.print(
            f"[dim]Source files not analyzed: baseline {quality.baseline.incomplete_files}, "
            f"candidate {quality.candidate.incomplete_files}[/dim]"
        )
        for side, state in (("baseline", quality.baseline), ("candidate", quality.candidate)):
            if state.issues:
                console.print(
                    f"[yellow]Not analyzed in the {side}:[/yellow] {_incomplete_files(state)}",
                    soft_wrap=True,
                )
        for note in quality.notes:
            console.print(f"[yellow]note:[/yellow] {note}", soft_wrap=True)
    if not report.changes and complete:
        console.print("[green]No AI supply-chain or trust-boundary drift detected.[/green]")
    if not report.changes:
        return

    table = Table(title="Security-significant changes", show_lines=False)
    table.add_column("Sev", style="bold")
    table.add_column("Kind", no_wrap=True)
    table.add_column("Change")
    table.add_column("Evidence", style="dim")
    for change in report.changes:
        evidence = change.after_evidence or change.before_evidence
        location = evidence[0].location() if evidence else ""
        level = _EVIDENCE_LABEL.get(change.evidence_level or "")
        table.add_row(
            f"[{_SEVERITY_STYLE[change.severity]}] {change.severity.value} [/]"
            + (f"\n[dim]{level}[/dim]" if level else ""),
            change.kind.value,
            f"{change.title}\n[dim]{change.description}[/dim]",
            location,
        )
    console.print(table)
    unconfirmed = [c for c in report.changes if c.details.get("unconfirmed_files")]
    if unconfirmed:
        files = sorted({file for c in unconfirmed for file in c.details["unconfirmed_files"]})
        console.print(
            f"[yellow]Not confirmed as resolved:[/yellow] {len(unconfirmed)} removed or reduced "
            f"change(s) above run through {escape(', '.join(files))}, which the candidate scan "
            "could not analyze.",
            soft_wrap=True,
        )
    for change in report.changes:
        nodes = change.details.get("nodes") or []
        if change.kind.value not in {"impact_path_added", "impact_path_unresolved"} or not nodes:
            continue
        hops = " -> ".join(
            f"{node['role']}"
            + (f" {node['file']}:{node['line']}" if node.get("file") else "")
            + ("" if node.get("status") == "proven_static" else f" [{node.get('status')}]")
            for node in nodes
        )
        console.print(f"[bold]{change.after_name}[/bold] [dim]{hops}[/dim]")
    console.print(
        "[dim]Evidence level is independent of severity: 'proven statically' means every "
        "hop was resolved, 'potential' relied on an assumption, and 'unknown' never fails "
        "--fail-on.[/dim]"
    )


_EVIDENCE_LABEL = {
    "proven_static": "proven statically",
    "potential": "potential",
    "unknown": "unknown",
}


def _render_impacts(paths: list[ImpactPath], *, empty_note: bool = True) -> None:
    if not paths:
        if empty_note:
            console.print("[yellow]No strongly linked agent capability path detected.[/yellow]")
        return
    table = Table(
        title="Untrusted input reaching a bound tool (direct bindings only)",
        show_lines=True,
    )
    table.add_column("Sev", style="bold")
    table.add_column("Path")
    table.add_column("Potential consequence")
    table.add_column("Evidence", style="dim")
    for path in paths:
        models = ", ".join(path.model_names) or "unresolved model"
        route = (
            f"{path.source_kind} -> {path.route_label} -> {models} -> "
            f"{', '.join(path.tool_names)}\n[dim]{_EVIDENCE_LABEL[path.evidence_level]}"
            f"{' · cross-file' if path.cross_file else ''}[/dim]"
        )
        capability_evidence = [
            evidence
            for capability in path.capabilities
            for evidence in capability.source_evidence
        ]
        locations = ", ".join(item.location() for item in capability_evidence)
        table.add_row(
            f"[{_SEVERITY_STYLE[path.severity]}] {path.severity.value} [/]",
            route,
            path.consequence,
            locations,
        )
    console.print(table)
    console.print(
        "[dim]Meaning: attacker steering is plausible from static code links; "
        "runtime exploit success is not claimed.[/dim]"
    )


if __name__ == "__main__":
    app()
