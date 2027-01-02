"""Evidence-backed blast-radius paths for tool-using AI agents.

An impact path is deliberately stricter than co-location.  It exists only when
an agent directly binds a decorated tool whose body contains a recognized
security-relevant operation, and untrusted text reaches that agent in one of
three ways (``path_class``):

* ``instruction`` — untrusted input is part of the privileged instructions;
* ``direct_input`` — a remote user writes the agent's message;
* ``external_content`` — the agent reads a page the developer does not control:
  through another bound tool, or because the code loads a URL the user chose.

Two properties are kept separate on every path:

* ``severity`` — the *potential* impact class of the operation the tool can
  reach (``critical`` for command execution).  It is never a statement that an
  attack succeeds.
* ``evidence_level`` — how much of the path is proven.  ``proven_static``
  means every hop was resolved statically; ``potential`` means the input is
  user-controlled but some hop relied on an assumption (taint through a call
  the index cannot see, or an unresolved route to an entrypoint).  A potential
  path is reported, but it is never allowed to carry a ``critical`` verdict.

Privileged prompts with a bound capability whose input could not be resolved
either way are returned separately by :func:`build_unresolved_impacts`: they
are worth showing, and they must not be mistaken for either safe or exploitable.
"""

from __future__ import annotations

import hashlib

from pydantic import BaseModel, Field

from aibom.detectors.flow import (
    CROSS_BOUNDARY_OPERATIONS,
    EXTERNAL_CONTENT,
    EXTERNAL_FETCH,
    POTENTIAL_OPERATIONS,
)
from aibom.exposure import PromptSlot, build_exposure_paths, prompt_slots, remote_source
from aibom.inventory import Inventory
from aibom.models.analysis import Reachability, ResolutionStep
from aibom.models.entities import Prompt, ToolCapability, ToolIngestion
from aibom.models.evidence import Evidence
from aibom.models.findings import Severity

PROVEN_STATIC = "proven_static"
POTENTIAL = "potential"
UNKNOWN = "unknown"

INSTRUCTION = "instruction"
DIRECT = "direct_input"
EXTERNAL = "external_content"
ROUTE_LABELS = {
    INSTRUCTION: "privileged instructions",
    DIRECT: "user message",
    EXTERNAL: "external content",
}

_PRIVILEGED = {"system", "developer"}
_ONE_STEP_LOWER = {
    Severity.CRITICAL: Severity.HIGH,
    Severity.HIGH: Severity.MEDIUM,
    Severity.MEDIUM: Severity.LOW,
    Severity.LOW: Severity.LOW,
    Severity.INFO: Severity.INFO,
}
_CONTENT_LIMITATION = (
    "That an attacker can place text on a page the agent reads is assumed, not proven."
)
_STATIC_LIMITATION = (
    "Static path only: the model choosing the tool, the attacker producing the "
    "required arguments, and runtime exploitation are not proven."
)
_MIDDLEWARE_LIMITATION = (
    "Authorization middleware, approvals decided at run time and provider guardrails are "
    "not modeled."
)
_FLOW_HOP_OPERATIONS = CROSS_BOUNDARY_OPERATIONS | {
    "return_value",
    "unresolved_call",
    EXTERNAL_FETCH,
}


class PathNode(BaseModel):
    """One node of an impact path, for graph rendering and audit."""

    role: str = Field(
        description="source | flow | privileged_prompt | prompt | agent | model | tool | operation"
    )
    label: str
    file: str | None = None
    line: int | None = None
    status: str = Field(default=PROVEN_STATIC, description="proven_static | potential | unknown")
    detail: str | None = None


class ImpactPath(BaseModel):
    """A potential attacker-steering path from input to an agent capability."""

    id: str
    path_class: str = Field(
        default=INSTRUCTION, description="instruction | direct_input | external_content"
    )
    route_label: str = Field(
        default=ROUTE_LABELS[INSTRUCTION], description="How the untrusted text gets in."
    )
    agent_site: str = Field(default="", description="Location of the call that binds the tools.")
    exposure_path_id: str
    prompt_anchor: str
    prompt_id: str
    prompt_name: str
    source_kind: str
    sink_kind: str
    trust_boundary: str
    model_names: list[str] = Field(default_factory=list)
    tool_names: list[str] = Field(default_factory=list)
    capabilities: list[ToolCapability] = Field(default_factory=list)
    severity: Severity
    reachable: Reachability
    confidence: float = Field(ge=0.0, le=1.0)
    binding: str = "direct_agent_tool_binding"
    source_evidence: list[Evidence] = Field(default_factory=list)
    evidence_level: str = Field(
        default=PROVEN_STATIC,
        description="proven_static | potential | unknown; independent of severity.",
    )
    impact_severity: Severity | None = Field(
        default=None,
        description="Uncapped impact class of the reachable operation.",
    )
    cross_file: bool = False
    semantic_key: str = Field(
        default="",
        description="Line- and file-insensitive identity used to match paths across revisions.",
    )
    limitations: list[str] = Field(default_factory=list)
    nodes: list[PathNode] = Field(default_factory=list)

    @property
    def consequence(self) -> str:
        return "; ".join(dict.fromkeys(item.impact for item in self.capabilities))


def build_impact_paths(inventory: Inventory) -> list[ImpactPath]:
    """Return only strongly linked prompt-to-capability paths, of every class."""
    slots = prompt_slots(inventory)
    prompts = {slot.prompt.id: slot.prompt for slot in slots}
    paths: list[ImpactPath] = []
    for exposure in build_exposure_paths(inventory):
        prompt = prompts.get(exposure.prompt_id)
        if (
            prompt is None
            or exposure.reachable is Reachability.FALSE
            or not prompt.capabilities
        ):
            continue
        source_kind = exposure.source_kind
        path_class = INSTRUCTION
        if not exposure.privileged:
            remote = remote_source(prompt)
            if remote is None:
                continue  # the operator talking to their own agent
            source_kind = remote
            fetched = any(step.operation == EXTERNAL_FETCH for step in prompt.data_flow_path)
            path_class = EXTERNAL if fetched else DIRECT
        paths.append(
            _path(
                prompt,
                _sorted_capabilities(prompt),
                path_class=path_class,
                identity=exposure.id,
                exposure_path_id=exposure.id,
                prompt_anchor=exposure.prompt_anchor,
                source_kind=source_kind,
                sink_kind=exposure.sink_kind,
                trust_boundary=exposure.trust_boundary,
                model_names=list(exposure.model_names),
                reachable=exposure.reachable,
                evidence=[item.model_copy() for item in exposure.source_evidence],
            )
        )
    paths.extend(_content_paths(slots))
    return sorted(paths, key=lambda path: (-path.severity.rank, path.id))


def _content_paths(slots: list[PromptSlot]) -> list[ImpactPath]:
    """Agents that read outside content with one tool and act with another."""
    agents: dict[str, list[PromptSlot]] = {}
    for slot in slots:
        prompt = slot.prompt
        if (
            prompt.agent_site
            and prompt.ingestions
            and prompt.capabilities
            and prompt.usage.reachable is not Reachability.FALSE
        ):
            agents.setdefault(prompt.agent_site, []).append(slot)
    paths: list[ImpactPath] = []
    for group in agents.values():
        # One path per agent, held by its instructions when it has any.
        host = next((item for item in group if item.prompt.kind in _PRIVILEGED), group[0])
        prompt = host.prompt
        reading = {_location(item.source_evidence) for item in prompt.ingestions}
        capabilities = [
            item
            for item in _sorted_capabilities(prompt)
            # The request that reads the page is not also what the page triggers.
            if _location(item.source_evidence) not in reading
        ]
        if not capabilities:
            continue
        reachable = (
            Reachability.TRUE
            if any(item.prompt.usage.reachable is Reachability.TRUE for item in group)
            else prompt.usage.reachable
        )
        evidence = [
            item.model_copy()
            for item in prompt.source_evidence
            if item.kind in {"sink", "binding"}
        ]
        for ingestion in prompt.ingestions:
            evidence.extend(item.model_copy() for item in ingestion.source_evidence)
        paths.append(
            _path(
                prompt,
                capabilities,
                path_class=EXTERNAL,
                identity=f"content\x1f{host.anchor}",
                exposure_path_id="",
                prompt_anchor=host.anchor,
                source_kind=prompt.ingestions[0].kind,
                sink_kind=prompt.sink_kind or "",
                trust_boundary="external_content_to_agent",
                model_names=list(prompt.model_refs),
                reachable=reachable,
                evidence=evidence,
                ingestions=prompt.ingestions,
            )
        )
    return paths


def _path(
    prompt: Prompt,
    capabilities: list[ToolCapability],
    *,
    path_class: str,
    identity: str,
    exposure_path_id: str,
    prompt_anchor: str,
    source_kind: str,
    sink_kind: str,
    trust_boundary: str,
    model_names: list[str],
    reachable: Reachability,
    evidence: list[Evidence],
    ingestions: list[ToolIngestion] | None = None,
) -> ImpactPath:
    for capability in capabilities:
        evidence.extend(item.model_copy() for item in capability.source_evidence)
    # What a tool returns did not travel along the prompt's own data flow.
    steps = [] if ingestions else prompt.data_flow_path
    level, limitations = _evidence_level(steps, reachable)
    severity = _class_severity(path_class, capabilities)
    if level != PROVEN_STATIC and severity.rank > Severity.HIGH.rank:
        # A potential path is shown, but never as a Critical verdict.
        severity = Severity.HIGH
    if path_class == EXTERNAL:
        limitations.insert(0, _CONTENT_LIMITATION)
    raw = "\x1f".join((identity, _signature(capabilities)))
    return ImpactPath(
        id=f"impact:{hashlib.sha256(raw.encode('utf-8')).hexdigest()[:16]}",
        path_class=path_class,
        route_label=ROUTE_LABELS[path_class],
        agent_site=prompt.agent_site or "",
        exposure_path_id=exposure_path_id,
        prompt_anchor=prompt_anchor,
        prompt_id=prompt.id,
        prompt_name=prompt.name,
        source_kind=source_kind,
        sink_kind=sink_kind,
        trust_boundary=trust_boundary,
        model_names=model_names,
        tool_names=sorted({item.tool_name for item in capabilities}),
        capabilities=capabilities,
        severity=severity,
        reachable=reachable,
        confidence=min((item.confidence for item in evidence), default=0.0),
        source_evidence=_dedupe_evidence(evidence),
        evidence_level=level,
        impact_severity=_max_severity(capabilities),
        cross_file=len({item.file for item in evidence} | {step.file for step in steps}) > 1,
        semantic_key=semantic_key(source_kind, sink_kind, trust_boundary, capabilities),
        limitations=limitations,
        nodes=_nodes(prompt, model_names, capabilities, ingestions or []),
    )


def _class_severity(path_class: str, capabilities: list[ToolCapability]) -> Severity:
    """The operation's impact class, one step lower when the instructions hold.

    A user message or a page competes with the developer's instructions instead
    of replacing them.  Approval lowers those two classes only: whoever owns
    the instructions also writes what the approver gets to read.
    """
    if path_class == INSTRUCTION:
        return _max_severity(capabilities)
    unattended = [item for item in capabilities if not item.approval_required]
    if not unattended:
        return Severity.INFO
    return _ONE_STEP_LOWER[_max_severity(unattended)]


def _location(evidence: list[Evidence]) -> tuple[str, int, int | None] | None:
    if not evidence:
        return None
    return evidence[-1].file, evidence[-1].line_start, evidence[-1].column_start


def build_unresolved_impacts(inventory: Inventory) -> list[ImpactPath]:
    """Privileged prompts with a steerable bound tool and an *unresolved* input.

    These are not findings: the input may well be constant.  They exist so a
    reviewer — and a drift report — can see that the analysis stopped short,
    instead of reading the silence as safety.
    """
    return sorted(
        (
            unresolved_impact(slot)
            for slot in prompt_slots(inventory)
            if slot.prompt.kind in _PRIVILEGED and is_unresolved(slot.prompt)
            if slot.prompt.capabilities
        ),
        key=lambda path: path.id,
    )


def is_unresolved(prompt: Prompt) -> bool:
    """The prompt is in use, and what fills it could not be traced."""
    return prompt.user_controlled is None and prompt.usage.reachable is not Reachability.FALSE


def unresolved_impact(slot: PromptSlot) -> ImpactPath:
    """What a prompt with an unresolved input would reach, for a prompt of any role."""
    prompt = slot.prompt
    path_class = INSTRUCTION if prompt.kind in _PRIVILEGED else DIRECT
    what = "privileged instruction" if path_class == INSTRUCTION else "user message"
    capabilities = _sorted_capabilities(prompt)
    stops = sorted(
        {
            f"{step.operation} at {step.file}:{step.line}"
            for step in prompt.data_flow_path
            if step.operation
            in {
                "unknown_symbol",
                "dynamic_expression",
                "opaque_call",
                EXTERNAL_CONTENT,
                "max_depth",
                "cycle",
            }
            | POTENTIAL_OPERATIONS
        }
    )
    identity = "\x1f".join(("unresolved", slot.anchor, _signature(capabilities)))
    sink = [item.model_copy() for item in prompt.source_evidence if item.kind == "sink"]
    return ImpactPath(
        id=f"impact-unknown:{hashlib.sha256(identity.encode('utf-8')).hexdigest()[:16]}",
        path_class=path_class,
        route_label=ROUTE_LABELS[path_class],
        exposure_path_id="",
        prompt_anchor=slot.anchor,
        prompt_id=prompt.id,
        prompt_name=prompt.name,
        source_kind="unresolved",
        sink_kind=prompt.sink_kind or "",
        trust_boundary="unknown",
        model_names=list(prompt.model_refs),
        tool_names=sorted({item.tool_name for item in capabilities}),
        capabilities=capabilities,
        severity=Severity.INFO,
        reachable=prompt.usage.reachable,
        confidence=0.0,
        source_evidence=sink,
        evidence_level=UNKNOWN,
        impact_severity=_max_severity(capabilities),
        cross_file=_cross_file(prompt, capabilities),
        semantic_key=semantic_key(
            "unresolved", prompt.sink_kind or "", "unknown", capabilities
        ),
        limitations=[
            f"The origin of the {what} could not be resolved "
            "statically; this is neither proven safe nor proven reachable.",
            *(f"Analysis stopped: {stop}." for stop in stops[:5]),
        ],
        nodes=_nodes(prompt, list(prompt.model_refs), capabilities, []),
    )


def semantic_key(
    source_kind: str, sink_kind: str, trust_boundary: str, capabilities: list[ToolCapability]
) -> str:
    """Identity that survives line shifts, file moves and local renames."""
    raw = "\x1f".join((source_kind, sink_kind, trust_boundary, _signature(capabilities)))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def _sorted_capabilities(prompt: Prompt) -> list[ToolCapability]:
    return sorted(
        (item.model_copy(deep=True) for item in prompt.capabilities),
        key=lambda item: (item.tool_name, item.kind, item.operation),
    )


def _max_severity(capabilities: list[ToolCapability]) -> Severity:
    return max((Severity(item.severity) for item in capabilities), key=lambda item: item.rank)


def _signature(capabilities: list[ToolCapability]) -> str:
    return "\x1f".join(
        (
            f"{item.tool_name}:{item.kind}:{item.operation}:"
            f"{','.join(item.controlled_parameters)}"
        )
        for item in capabilities
    )


def _evidence_level(
    steps: list[ResolutionStep], reachable: Reachability
) -> tuple[str, list[str]]:
    limitations: list[str] = []
    for step in steps:
        if step.operation == "unresolved_call":
            limitations.append(
                f"Untrusted input passes through a call that was not resolved "
                f"({step.symbol or 'call'} at {step.file}:{step.line}); propagation is assumed."
            )
        elif step.operation == EXTERNAL_FETCH:
            limitations.append(
                f"The input chooses the address loaded at {step.file}:{step.line}; the page "
                "content is assumed to be the attacker's."
            )
        elif step.operation == "analysis_budget_exhausted":
            limitations.append(
                f"An analysis bound was reached at {step.file}:{step.line}; "
                "the path was not fully explored."
            )
    if reachable is not Reachability.TRUE:
        limitations.append("No resolved route from an application entrypoint to the sink.")
    level = POTENTIAL if limitations else PROVEN_STATIC
    return level, [*dict.fromkeys(limitations), _MIDDLEWARE_LIMITATION, _STATIC_LIMITATION]


def _cross_file(prompt: Prompt, capabilities: list[ToolCapability]) -> bool:
    files = {step.file for step in prompt.data_flow_path}
    files.update(item.file for item in prompt.source_evidence)
    for capability in capabilities:
        files.update(item.file for item in capability.source_evidence)
    return len(files) > 1


def _nodes(
    prompt: Prompt,
    models: list[str],
    capabilities: list[ToolCapability],
    ingestions: list[ToolIngestion],
) -> list[PathNode]:
    """Ordered source -> flow -> prompt -> model -> tool -> operation nodes.

    With ``ingestions`` the text arrives through those tools instead of through
    the prompt's own data flow.
    """
    nodes: list[PathNode] = []
    sink = next((item for item in prompt.source_evidence if item.kind == "sink"), None)
    for ingestion in ingestions:
        read = ingestion.source_evidence[-1] if ingestion.source_evidence else None
        nodes.append(
            PathNode(
                role="source",
                label=f"{ingestion.kind} via {ingestion.tool_name}",
                file=read.file if read else None,
                line=read.line_start if read else None,
                detail=f"{ingestion.operation} returns outside content to the model",
            )
        )
    for item in prompt.source_evidence:
        if item.kind == "source" and not ingestions:
            nodes.append(
                PathNode(
                    role="source",
                    label=prompt.source_kind or "untrusted input",
                    file=item.file,
                    line=item.line_start,
                    detail=prompt.trust_boundary,
                )
            )
    if not any(node.role == "source" for node in nodes):
        nodes.append(PathNode(role="source", label="unresolved input", status=UNKNOWN))
    seen: set[tuple[str, int | None, str]] = set()
    for step in prompt.data_flow_path if not ingestions else ():
        if step.operation not in _FLOW_HOP_OPERATIONS:
            continue
        key = (step.file, step.line, step.operation)
        if key in seen:
            continue
        seen.add(key)
        nodes.append(
            PathNode(
                role="flow",
                label=step.operation.replace("_", " "),
                file=step.file,
                line=step.line,
                status=POTENTIAL if step.operation in POTENTIAL_OPERATIONS else PROVEN_STATIC,
                detail=step.symbol,
            )
        )
    nodes.append(
        PathNode(
            role="privileged_prompt" if prompt.kind in _PRIVILEGED else "prompt",
            label=prompt.sink_kind or prompt.kind,
            file=sink.file if sink else None,
            line=sink.line_start if sink else None,
            detail=(
                f"{prompt.kind} instructions"
                if prompt.kind in _PRIVILEGED
                else f"{prompt.kind} message"
            ),
        )
    )
    nodes.extend(
        PathNode(
            role="agent",
            label="agent constructor",
            file=item.file,
            line=item.line_start,
            detail="binds the tools",
        )
        for item in prompt.source_evidence
        if item.kind == "binding"
    )
    nodes.append(
        PathNode(
            role="model",
            label=", ".join(models) if models else "unresolved model",
            file=sink.file if sink else None,
            line=sink.line_start if sink else None,
            status=PROVEN_STATIC if models else UNKNOWN,
        )
    )
    for capability in capabilities:
        first = capability.source_evidence[0] if capability.source_evidence else None
        last = capability.source_evidence[-1] if capability.source_evidence else None
        nodes.append(
            PathNode(
                role="tool",
                label=capability.tool_name,
                file=first.file if first else None,
                line=first.line_start if first else None,
                detail="explicitly bound; parameters "
                + ", ".join(capability.controlled_parameters)
                + ("; every call needs approval" if capability.approval_required else ""),
            )
        )
        nodes.append(
            PathNode(
                role="operation",
                label=capability.operation,
                file=last.file if last else None,
                line=last.line_start if last else None,
                detail=f"{capability.kind}: {capability.impact}",
            )
        )
    return nodes


def _dedupe_evidence(evidence: list[Evidence]) -> list[Evidence]:
    found: list[Evidence] = []
    seen: set[tuple[str, int, int, str]] = set()
    for item in evidence:
        key = (item.file, item.line_start, item.line_end, item.matched_pattern)
        if key not in seen:
            found.append(item)
            seen.add(key)
    return found
