"""Deterministic risk rules (SPEC §6, TDR-001…010).

Each rule is a pure function ``Inventory -> list[Finding]``. Rules never execute
or load anything; they reason only over the inventory's entities, signals, and
evidence. Findings carry the evidence of whatever they fired on, preserving the
"no evidence, no claim" contract.
"""

from __future__ import annotations

from collections.abc import Callable

from aibom.impact import DIRECT, EXTERNAL, INSTRUCTION, ImpactPath, build_impact_paths
from aibom.inventory import Inventory
from aibom.models.entities import Dataset, EntityType, Model, Package, Prompt, Service
from aibom.models.evidence import Evidence
from aibom.models.findings import Finding, RiskCategory, Severity
from aibom.models.model_facts import VersionKind
from aibom.spdx import is_known_license, is_spdx

Rule = Callable[[Inventory], list[Finding]]

# Pickle-based serialization formats — arbitrary code execution on load.
_PICKLE_FORMATS = {"pickle", "pkl", "bin", "pt", "pth", "ckpt"}

# Popular model families and the orgs that legitimately publish them. A model
# whose name mentions a family but comes from an org outside this set is a
# possible typosquat / impersonation.
_FAMILY_LEGIT_ORGS: dict[str, set[str]] = {
    "llama": {"meta-llama", "meta", "huggyllama"},
    "mistral": {"mistralai"},
    "mixtral": {"mistralai"},
    "gemma": {"google"},
    "qwen": {"qwen"},
    "falcon": {"tiiuae"},
    "deepseek": {"deepseek-ai"},
    "phi": {"microsoft"},
    "stable-diffusion": {"stabilityai", "runwayml", "compvis", "stability-ai"},
}

# Curated set of officially deprecated / superseded model ids.
_DEPRECATED_MODELS = {
    "text-davinci-003", "text-davinci-002", "code-davinci-002",
    "gpt-3.5-turbo-0301", "gpt-4-0314", "text-ada-001", "text-babbage-001",
    "text-curie-001",
}


def _copy_evidence(evidence: list[Evidence]) -> list[Evidence]:
    return [ev.model_copy() for ev in evidence]


def _models(inv: Inventory) -> list[Model]:
    return [e for e in inv.by_type(EntityType.MODEL) if isinstance(e, Model)]


def _datasets(inv: Inventory) -> list[Dataset]:
    return [e for e in inv.by_type(EntityType.DATASET) if isinstance(e, Dataset)]


def _prompts(inv: Inventory) -> list[Prompt]:
    return [e for e in inv.by_type(EntityType.PROMPT) if isinstance(e, Prompt)]


# ── TDR-001 — pickle/.bin weights ────────────────────────────────────────────


def tdr_001_pickle_weights(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    for m in _models(inv):
        pickled = sorted({f.lower() for f in m.formats} & _PICKLE_FORMATS)
        if not pickled:
            continue
        out.append(
            Finding(
                rule_id="TDR-001",
                title="Model uses a pickle-based weight format",
                severity=Severity.HIGH,
                category=RiskCategory.INTEGRITY,
                description=(
                    f"'{m.name}' ships weights as {', '.join(pickled)}. Pickle-based "
                    "formats execute arbitrary code when loaded."
                ),
                remediation="Prefer safetensors; scan the file with picklescan/modelscan first.",
                entity_id=m.id,
                entity_name=m.name,
                source_evidence=_copy_evidence(m.source_evidence),
            )
        )
    return out


# ── TDR-002 — unpinned revision ──────────────────────────────────────────────


def _floating(model: Model) -> str:
    """Name a branch or tag, so that `revision="main"` is not read as a false alarm."""
    named = {
        r.requested_version for r in model.references if r.kind is VersionKind.MUTABLE
    } - {None}
    return f" ({', '.join(sorted(map(repr, named)))} can be moved)" if named else ""


def tdr_002_unpinned_revision(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    for m in _models(inv):
        if m.provider != "huggingface" or m.revision_pinned:
            continue
        out.append(
            Finding(
                rule_id="TDR-002",
                title="Model reference is not pinned to a revision",
                severity=Severity.MEDIUM,
                category=RiskCategory.INTEGRITY,
                description=(
                    f"'{m.name}' is referenced without a pinned revision/commit"
                    f"{_floating(m)}; the resolved weights can change silently upstream."
                ),
                remediation="Pin `revision=<commit-sha>` in the model load call.",
                entity_id=m.id,
                entity_name=m.name,
                source_evidence=_copy_evidence(m.source_evidence),
            )
        )
    return out


# ── TDR-003 — typosquat / family impersonation ───────────────────────────────


def tdr_003_typosquat(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    for m in _models(inv):
        if m.provider != "huggingface" or "/" not in m.name:
            continue
        org, _, name = m.name.partition("/")
        org_l, name_l = org.lower(), name.lower()
        for family, legit in _FAMILY_LEGIT_ORGS.items():
            if family in name_l and org_l not in legit:
                out.append(
                    Finding(
                        rule_id="TDR-003",
                        title="Model name impersonates a popular family",
                        severity=Severity.HIGH,
                        category=RiskCategory.PROVENANCE,
                        description=(
                            f"'{m.name}' mentions the '{family}' family but is published by "
                            f"'{org}', which is not a recognized publisher of it — possible "
                            "typosquat / impersonation."
                        ),
                        remediation=(
                            f"Confirm the intended source (official orgs: "
                            f"{', '.join(sorted(legit))}) before trusting these weights."
                        ),
                        entity_id=m.id,
                        entity_name=m.name,
                        source_evidence=_copy_evidence(m.source_evidence),
                    )
                )
                break
    return out


# ── TDR-004 — missing model card (needs resolution) ──────────────────────────


def tdr_004_missing_model_card(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    for m in _models(inv):
        if not m.resolved or m.has_model_card is not False:
            continue
        out.append(
            Finding(
                rule_id="TDR-004",
                title="Model has no model card",
                severity=Severity.LOW,
                category=RiskCategory.PROVENANCE,
                description=f"'{m.name}' has no model card on the hub — intended use and "
                "limitations are undocumented.",
                remediation="Prefer models with a documented card; document usage internally.",
                entity_id=m.id,
                entity_name=m.name,
                source_evidence=_copy_evidence(m.source_evidence),
            )
        )
    return out


# ── TDR-005 — license issues (needs resolution) ──────────────────────────────


def tdr_005_license(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    for m in _models(inv):
        if not m.resolved:
            continue
        if m.license is None:
            out.append(
                Finding(
                    rule_id="TDR-005",
                    title="Model license is unknown",
                    severity=Severity.MEDIUM,
                    category=RiskCategory.LICENSING,
                    description=f"'{m.name}' declares no license on the hub; redistribution "
                    "and commercial-use terms are unclear.",
                    remediation="Establish the license before shipping; avoid unlicensed weights.",
                    entity_id=m.id,
                    entity_name=m.name,
                    source_evidence=_copy_evidence(m.source_evidence),
                )
            )
        elif not is_spdx(m.license) and not is_known_license(m.license):
            out.append(
                Finding(
                    rule_id="TDR-005",
                    title="Model license is non-SPDX / unrecognized",
                    severity=Severity.LOW,
                    category=RiskCategory.LICENSING,
                    description=f"'{m.name}' uses license '{m.license}', which is not a "
                    "recognized SPDX id — review compatibility manually.",
                    remediation="Map the license to an SPDX id and check repo compatibility.",
                    entity_id=m.id,
                    entity_name=m.name,
                    source_evidence=_copy_evidence(m.source_evidence),
                )
            )
    return out


# ── TDR-006 — unverified author / low downloads (needs resolution) ───────────


def tdr_006_unverified_author(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    for m in _models(inv):
        if not m.resolved or m.downloads is None or m.downloads >= 50:
            continue
        out.append(
            Finding(
                rule_id="TDR-006",
                title="Model has very low adoption",
                severity=Severity.MEDIUM,
                category=RiskCategory.PROVENANCE,
                description=(
                    f"'{m.name}' has only {m.downloads} downloads"
                    f"{f' (author: {m.author})' if m.author else ''} — little community "
                    "scrutiny; verify the author is who you expect."
                ),
                remediation="Verify author identity and prefer widely-used, audited models.",
                entity_id=m.id,
                entity_name=m.name,
                source_evidence=_copy_evidence(m.source_evidence),
            )
        )
    return out


# ── TDR-007 — hardcoded secret near AI call ──────────────────────────────────


def tdr_007_hardcoded_secret(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    ai_files = {
        ev.file
        for e in inv.entities
        for ev in e.source_evidence
    }
    for sig in inv.signals_of("hardcoded_secret"):
        ev = sig.source_evidence[0] if sig.source_evidence else None
        near_ai = ev is not None and ev.file in ai_files
        out.append(
            Finding(
                rule_id="TDR-007",
                title="Hardcoded secret near AI usage"
                if near_ai
                else "Hardcoded secret detected",
                severity=Severity.CRITICAL if near_ai else Severity.HIGH,
                category=RiskCategory.CONFIGURATION,
                description=(
                    f"A secret literal was found at {ev.location() if ev else '<unknown>'}"
                    + (" in a file that also uses AI services/models." if near_ai else ".")
                ),
                remediation="Move the secret to an environment variable or secrets manager; "
                "rotate the exposed credential.",
                source_evidence=_copy_evidence(sig.source_evidence),
            )
        )
    return out


# ── TDR-008 — dataset without provenance ─────────────────────────────────────


def tdr_008_dataset_provenance(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    for d in _datasets(inv):
        if d.provenance:
            continue
        out.append(
            Finding(
                rule_id="TDR-008",
                title="Dataset has no provenance metadata",
                severity=Severity.LOW,
                category=RiskCategory.PROVENANCE,
                description=f"'{d.name}' is used without provenance metadata; poisoned or "
                "mislabeled data would be hard to detect.",
                remediation="Record the dataset source, version, and integrity hash.",
                entity_id=d.id,
                entity_name=d.name,
                source_evidence=_copy_evidence(d.source_evidence),
            )
        )
    return out


# ── TDR-009 — trust_remote_code=True ─────────────────────────────────────────


def tdr_009_trust_remote_code(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    for sig in inv.signals_of("trust_remote_code"):
        ev = sig.source_evidence[0] if sig.source_evidence else None
        out.append(
            Finding(
                rule_id="TDR-009",
                title="trust_remote_code=True enables arbitrary code execution",
                severity=Severity.HIGH,
                category=RiskCategory.CONFIGURATION,
                description=(
                    f"`trust_remote_code=True` at {ev.location() if ev else '<unknown>'} lets "
                    "the model repository run arbitrary code at load time."
                ),
                remediation="Remove trust_remote_code, or pin a reviewed revision and vet the "
                "repo's custom code first.",
                source_evidence=_copy_evidence(sig.source_evidence),
            )
        )
    return out


# ── TDR-010 — deprecated / yanked model ──────────────────────────────────────


def tdr_010_deprecated_model(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    for m in _models(inv):
        if m.name.lower() not in _DEPRECATED_MODELS:
            continue
        out.append(
            Finding(
                rule_id="TDR-010",
                title="Deprecated model referenced",
                severity=Severity.MEDIUM,
                category=RiskCategory.PROVENANCE,
                description=f"'{m.name}' is a deprecated/superseded model and may be removed "
                "or unmaintained.",
                remediation="Migrate to a currently-supported model.",
                entity_id=m.id,
                entity_name=m.name,
                source_evidence=_copy_evidence(m.source_evidence),
            )
        )
    return out


# ── TDR-011 — MCP server implementation (LLM-invokable tool surface) ─────────


def tdr_011_mcp_server_surface(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    for svc in inv.by_type(EntityType.SERVICE):
        if not isinstance(svc, Service) or svc.kind != "mcp":
            continue
        if not svc.name.startswith("mcp-server@"):
            continue  # client configs are covered by inventory, not this rule
        out.append(
            Finding(
                rule_id="TDR-011",
                title="MCP server exposes an LLM-invokable tool surface",
                severity=Severity.LOW,
                category=RiskCategory.CONFIGURATION,
                description=(
                    f"'{svc.name}' implements an MCP server: its tools execute with the "
                    "host's privileges whenever a connected LLM client calls them."
                ),
                remediation="Review each exposed tool for command/path injection, restrict "
                "transports and authentication, and least-privilege the host process.",
                entity_id=svc.id,
                entity_name=svc.name,
                source_evidence=_copy_evidence(svc.source_evidence),
            )
        )
    return out


# ── TDR-012 — AI package without a pinned version ────────────────────────────


def tdr_012_unpinned_package(inv: Inventory) -> list[Finding]:
    out: list[Finding] = []
    for pkg in inv.by_type(EntityType.PACKAGE):
        if not isinstance(pkg, Package) or pkg.version_pinned:
            continue
        if not pkg.ai:
            continue  # the full BOM lists every dep; the AI rules stay AI-scoped
        spec = f" ({pkg.version})" if pkg.version else ""
        out.append(
            Finding(
                rule_id="TDR-012",
                title="AI package version is not pinned",
                severity=Severity.LOW,
                category=RiskCategory.INTEGRITY,
                description=(
                    f"'{pkg.name}'{spec} is declared without an exact version; a compromised "
                    "or breaking upstream release would be installed silently."
                ),
                remediation=f"Pin an exact version (e.g. {pkg.name}==X.Y.Z) or use a lockfile.",
                entity_id=pkg.id,
                entity_name=pkg.name,
                source_evidence=_copy_evidence(pkg.source_evidence),
            )
        )
    return out


# AIBOM-PROMPT-004 - untrusted data in privileged instructions


def aibom_prompt_004_untrusted_instruction(inv: Inventory) -> list[Finding]:
    """Flag a proven untrusted source-to-system/developer prompt path."""
    out: list[Finding] = []
    impact_prompt_ids = {
        path.prompt_id for path in build_impact_paths(inv) if path.path_class == INSTRUCTION
    }
    for prompt in _prompts(inv):
        if prompt.user_controlled is not True or prompt.kind not in {"system", "developer"}:
            continue
        # AIBOM-IMPACT-001 is the more specific form of this same root path.
        # Keep the generic exposure in the graph, but avoid duplicate findings
        # and score deductions when a directly bound consequence is proven.
        if prompt.id in impact_prompt_ids:
            continue
        out.append(
            Finding(
                rule_id="AIBOM-PROMPT-004",
                title="Untrusted input flows into privileged prompt instructions",
                severity=Severity.HIGH,
                category=RiskCategory.CONFIGURATION,
                description=(
                    f"'{prompt.name}' carries {prompt.source_kind or 'external input'} into "
                    f"{prompt.sink_kind or 'a privileged prompt sink'} without a statically "
                    "visible trust-boundary control."
                ),
                remediation=(
                    "Keep untrusted content in a user message; do not concatenate it into "
                    "system or developer instructions. Validate and delimit any required context."
                ),
                entity_id=prompt.id,
                entity_name=prompt.name,
                source_evidence=_copy_evidence(prompt.source_evidence),
                source_kind=prompt.source_kind,
                sink_kind=prompt.sink_kind,
                trust_boundary=prompt.trust_boundary,
                data_flow_path=[step.model_copy() for step in prompt.data_flow_path],
            )
        )
    return out


# AIBOM-IMPACT-001 - untrusted privileged prompt can steer a bound capability


def aibom_impact_001_bound_tool_blast_radius(inv: Inventory) -> list[Finding]:
    """Flag a strongly linked input -> instructions -> agent tool impact path."""
    out: list[Finding] = []
    for path in build_impact_paths(inv):
        if path.path_class != INSTRUCTION:
            continue
        tools = ", ".join(path.tool_names)
        consequences = path.consequence
        parameters = ", ".join(
            sorted(
                {
                    parameter
                    for capability in path.capabilities
                    for parameter in capability.controlled_parameters
                }
            )
        )
        out.append(
            Finding(
                rule_id="AIBOM-IMPACT-001",
                title="Untrusted instructions can steer a privileged agent tool",
                severity=path.severity,
                category=RiskCategory.CONFIGURATION,
                description=(
                    f"Static analysis links {path.source_kind} to privileged agent "
                    f"instructions and directly bound tool(s) {tools}; model-controlled tool "
                    f"parameter(s) {parameters} reach recognized operations that could "
                    f"{consequences}. This is a potential steering path, not proof that "
                    "exploitation succeeds at runtime. Evidence: "
                    + (
                        "every hop proven statically."
                        if path.evidence_level == "proven_static"
                        else "potential (" + "; ".join(path.limitations[:1]) + ")."
                    )
                ),
                remediation=(
                    "Keep untrusted content out of agent instructions; expose only narrowly "
                    "scoped tools, validate tool arguments, and require approval or sandboxing "
                    "for privileged operations."
                ),
                entity_id=path.prompt_id,
                entity_name=path.prompt_name,
                source_evidence=_copy_evidence(path.source_evidence),
                source_kind=path.source_kind,
                sink_kind=path.sink_kind,
                trust_boundary=path.trust_boundary,
                evidence_level=path.evidence_level,
            )
        )
    return out


# AIBOM-IMPACT-002 / -003 - an agent steered without owning its instructions


def aibom_impact_002_user_message(inv: Inventory) -> list[Finding]:
    """Flag a remote user's message to an agent that can act on it.

    A user message is normal; the finding is about the tool behind it.  An
    agent whose instructions are already user-controlled is reported once, by
    the stronger AIBOM-IMPACT-001.
    """
    paths = build_impact_paths(inv)
    owned = {path.agent_site for path in paths if path.path_class == INSTRUCTION}
    return [
        _steering_finding(
            path,
            rule_id="AIBOM-IMPACT-002",
            title="A remote user's message can steer an agent with a sensitive tool",
            cause=f"{path.source_kind} is sent as a message to an agent that binds",
            remediation=(
                "Give this agent only tools its users may use directly: limit the operation to "
                "an allowlist, run it with the user's own permissions, or require approval."
            ),
        )
        for path in _one_per_agent(paths, DIRECT)
        if path.agent_site not in owned
    ]


def aibom_impact_003_external_content(inv: Inventory) -> list[Finding]:
    """Flag an agent that reads outside content and can act on it."""
    return [
        _steering_finding(
            path,
            rule_id="AIBOM-IMPACT-003",
            title="An agent that reads external content has a sensitive tool",
            cause=(
                "a page at an address the user chose is sent to an agent that binds"
                if path.exposure_path_id
                else f"external content ({path.source_kind}) is returned to an agent that binds"
            ),
            remediation=(
                "Read external content in an agent without sensitive tools and pass on only "
                "checked data, restrict which sites can be read, or require approval."
            ),
        )
        for path in _one_per_agent(build_impact_paths(inv), EXTERNAL)
    ]


def _one_per_agent(paths: list[ImpactPath], path_class: str) -> list[ImpactPath]:
    """The most severe path of each agent (``paths`` is sorted by severity)."""
    found: dict[str, ImpactPath] = {}
    for path in paths:
        if path.path_class == path_class:
            found.setdefault(path.agent_site or path.id, path)
    return list(found.values())


def _steering_finding(
    path: ImpactPath, *, rule_id: str, title: str, cause: str, remediation: str
) -> Finding:
    approval = (
        " Every call needs a person's approval, so this is informational."
        if all(item.approval_required for item in path.capabilities)
        else ""
    )
    evidence = (
        "every hop proven statically"
        if path.evidence_level == "proven_static"
        else "potential"
    )
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=path.severity,
        category=RiskCategory.CONFIGURATION,
        description=(
            f"Static analysis shows that {cause} {', '.join(path.tool_names)}; its "
            f"model-controlled parameters reach operations that could {path.consequence}. The "
            "developer's instructions still apply, so this is a potential steering path, not "
            f"proof that exploitation succeeds.{approval} Evidence: {evidence} "
            f"({path.limitations[0].rstrip('.')})."
        ),
        remediation=remediation,
        entity_id=path.prompt_id,
        entity_name=path.prompt_name,
        source_evidence=_copy_evidence(path.source_evidence),
        source_kind=path.source_kind,
        sink_kind=path.sink_kind,
        trust_boundary=path.trust_boundary,
        evidence_level=path.evidence_level,
    )


#: Registry of all rules, evaluated in order.
ALL_RULES: list[Rule] = [
    tdr_001_pickle_weights,
    tdr_002_unpinned_revision,
    tdr_003_typosquat,
    tdr_004_missing_model_card,
    tdr_005_license,
    tdr_006_unverified_author,
    tdr_007_hardcoded_secret,
    tdr_008_dataset_provenance,
    tdr_009_trust_remote_code,
    tdr_010_deprecated_model,
    tdr_011_mcp_server_surface,
    tdr_012_unpinned_package,
    aibom_prompt_004_untrusted_instruction,
    aibom_impact_001_bound_tool_blast_radius,
    aibom_impact_002_user_message,
    aibom_impact_003_external_content,
]
