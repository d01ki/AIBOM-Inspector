"""What each agent can do, in one form for every analysis that knows a part of it.

The inventory knows the operations a tool parameter reaches (Python and
JavaScript/TypeScript).  The agent security analysis knows cloud operations with
their resource, MCP connections, handoffs and what the supplied policies allow.
Nothing is detected here: this module only translates their results, and keeps
what they could *not* read as a gap instead of dropping it.
"""

from __future__ import annotations

import re
from collections import defaultdict
from enum import Enum

from pydantic import BaseModel, Field

from aibom.agent_security.iam import glob_match
from aibom.agent_security.models import (
    AgentRecord,
    AgentSecurityReport,
    CapabilityPath,
    McpConnectionRecord,
    SecEvidence,
    SourceType,
    ToolBinding,
    ToolOperation,
    Verdict,
)
from aibom.agent_security.operations import HAZARD_SEVERITY, hazard_for_action
from aibom.inventory import Inventory
from aibom.models.entities import Prompt, Tool, ToolCapability
from aibom.models.evidence import Evidence
from aibom.policy import entity_in_production_scope


class Effect(str, Enum):
    """What an operation does to its target."""

    READ = "READ"
    WRITE = "WRITE"
    DELETE = "DELETE"
    EXECUTE = "EXECUTE"
    NETWORK = "NETWORK"
    EXPORT = "EXPORT"
    DELEGATE = "DELEGATE"
    #: an operation was found, but its name does not say what it does
    UNCLASSIFIED = "UNCLASSIFIED"


class TargetScope(str, Enum):
    EXACT = "exact"
    #: a wildcard that was written down by someone
    PATTERN = "pattern"
    #: a part is decided at run time; the target is at most this
    AT_MOST = "at_most"
    UNKNOWN = "unknown"


class Target(BaseModel):
    """What an operation acts on."""

    value: str | None = None
    scope: TargetScope = TargetScope.UNKNOWN

    def label(self) -> str:
        if self.value is None:
            return "target unknown"
        return f"at most {self.value}" if self.scope is TargetScope.AT_MOST else self.value


class Authority(BaseModel):
    """One source of knowledge about a permission."""

    state: str
    reasons: list[str] = Field(default_factory=list)
    evidence: list[SecEvidence] = Field(default_factory=list)


class Permission(BaseModel):
    """What is known about being allowed to do it, one field per source.

    These are never merged into one answer: a policy that allows a call, a check
    against the running account and a logged call are three different facts.
    """

    identity: str | None = None
    declared: Authority = Field(
        default_factory=lambda: Authority(state="not_supplied"),
        description="granted | not_granted | not_supplied: what the supplied policies state.",
    )
    grants: list[str] = Field(
        default_factory=list, description="Resources the supplied policies allow the action on."
    )
    possible: Authority = Field(
        default_factory=lambda: Authority(state="not_evaluated"),
        description="Bounded evaluation of those policies; see agent_security.Verdict.",
    )
    effective: Authority = Field(
        default_factory=lambda: Authority(state="not_checked"),
        description="Confirmed with the provider. This tool never asks it.",
    )
    observed: Authority = Field(
        default_factory=lambda: Authority(state="not_checked"),
        description="Seen in an execution log. This tool reads none.",
    )


class Capability(BaseModel):
    """One operation that a tool of an agent performs."""

    effect: Effect
    operation: str
    target: Target = Field(default_factory=Target)
    severity: str = Field(description="As the analysis that found it rates the operation.")
    basis: str = Field(description="observed_static (in the code) | explicit_manifest (stated)")
    controlled_parameters: list[str] = Field(default_factory=list)
    permission: Permission | None = Field(
        default=None, description="Null for an operation that no cloud policy governs."
    )
    evidence: list[SecEvidence] = Field(default_factory=list)

    def key(self) -> tuple[str, str, str]:
        return (self.effect.value, self.operation, self.target.value or "")


class ToolProfile(BaseModel):
    """A tool as one agent has it."""

    name: str
    via: str = Field(default="direct", description="direct | mcp | delegation")
    resolved: bool = Field(default=True, description="False: its code was not found.")
    approval: str | None = Field(
        default=None, description="required | conditional | not_required; null: not known."
    )
    capabilities: list[Capability] = Field(default_factory=list)
    evidence: list[SecEvidence] = Field(default_factory=list)
    tool_id: str | None = Field(
        default=None, exclude=True, description="Inventory id; for aibom.change_graph."
    )

    def effects(self) -> set[Effect]:
        return {item.effect for item in self.capabilities}


class Gap(BaseModel):
    """Something about an agent that could not be read."""

    reason: str
    via: str = Field(description="The kind of tool that may be missing: direct | mcp | delegation")
    detail: str = ""
    evidence: list[SecEvidence] = Field(default_factory=list)


class AgentProfile(BaseModel):
    """An agent, or an MCP server that any client may connect to."""

    kind: str = Field(description="agent | mcp_server")
    label: str
    file: str
    symbol: str | None = Field(
        default=None, description="Variable that holds the agent; null for an unnamed agent."
    )
    name: str | None = Field(
        default=None, description="Manifest reference or variable; null for an unnamed agent."
    )
    tools: list[ToolProfile] = Field(default_factory=list)
    gaps: list[Gap] = Field(default_factory=list)
    evidence: list[SecEvidence] = Field(default_factory=list)
    # For aibom.change_graph; not part of the report.
    record_id: str | None = Field(default=None, exclude=True)
    prompt_ids: list[str] = Field(default_factory=list, exclude=True)
    models: list[str] = Field(default_factory=list, exclude=True)
    model_unresolved: bool = Field(default=False, exclude=True)


#: The detectors' kinds.  A browser or desktop that the model operates does
#: whatever the page offers, so it is not an export to one recipient.
_KINDS: dict[str, tuple[Effect, ...]] = {
    "command_execution": (Effect.EXECUTE,),
    "destructive_filesystem": (Effect.DELETE,),
    "filesystem_write": (Effect.WRITE,),
    "external_action": (Effect.EXPORT,),
    "network_egress": (Effect.NETWORK,),
}
_SDK_EFFECTS: dict[str, tuple[Effect, ...]] = {
    "ComputerTool": (Effect.EXECUTE,),
    "computerTool": (Effect.EXECUTE,),
    "ApplyPatchTool": (Effect.WRITE, Effect.DELETE),
    "applyPatchTool": (Effect.WRITE, Effect.DELETE),
}
_READ_VERBS = (
    "get", "list", "describe", "head", "query", "scan", "batchget", "select", "search",
    "lookup", "download", "view", "check", "read",
)
_EXECUTE_VERBS = ("invoke", "start", "run", "execute", "sendcommand", "restart", "reboot")
_EXPORT_VERBS = ("send", "publish")
_GAP_VIA = {
    "tool_list_unresolved": "direct",
    "delegate_unresolved": "delegation",
}


def effects_of_action(action: str) -> tuple[Effect, ...]:
    """The effects of an IAM action, as far as its name states them."""
    verb = action.lower().rpartition(":")[2]
    if verb == "*":
        return (Effect.READ, Effect.WRITE, Effect.DELETE)
    if verb.startswith(_READ_VERBS):
        return (Effect.READ,)
    if verb.startswith(_EXECUTE_VERBS):
        return (Effect.EXECUTE,)
    if verb.startswith(_EXPORT_VERBS):
        return (Effect.EXPORT,)
    if verb.startswith(("delete", "remove", "terminate", "detach")):
        return (Effect.DELETE,)
    # The hazard of a verb that it does not know is "read", which is a default
    # and not a finding.
    return (Effect.WRITE,) if hazard_for_action(action) in {"write", "admin"} else (
        Effect.UNCLASSIFIED,
    )


def agent_capabilities(
    inventory: Inventory, report: AgentSecurityReport | None = None
) -> list[AgentProfile]:
    """Every production agent and MCP server with its tools, in a stable order."""
    return _Builder(inventory, report).run()


class _Builder:
    def __init__(self, inventory: Inventory, report: AgentSecurityReport | None) -> None:
        self.report = report
        production = [e for e in inventory.entities if entity_in_production_scope(e)]
        self.prompts = [e for e in production if isinstance(e, Prompt)]
        self.tools = {e.id: e for e in production if isinstance(e, Tool)}
        self.names: dict[str, str] = {
            node.id: node.label for node in (report.nodes if report else []) if node.kind == "tool"
        }
        self.names |= {tool.id: tool.tool_name for tool in self.tools.values()}
        # Without the line that an unnamed agent is known by, and the same with
        # or without a manifest that gives the agent another id.
        self.sources = {
            agent.id: re.sub(r"<anonymous@\d+>", "<unnamed>", agent.source)
            for agent in (report.agents if report else [])
        }
        self.operations: dict[str, list[ToolOperation]] = defaultdict(list)
        for operation in report.operations if report else []:
            self.operations[operation.tool_id].append(operation)

    def run(self) -> list[AgentProfile]:
        sites: dict[str, list[Prompt]] = defaultdict(list)
        for prompt in self.prompts:
            if prompt.agent_site is not None:
                sites[prompt.agent_site].append(prompt)
        profiles: list[AgentProfile] = []
        for agent in self.report.agents if self.report else []:
            # Both analyses cite the constructor, one of them without a column.
            prefix = f"{agent.evidence[0].ref()}:" if agent.evidence else None
            known = [site for site in sites if prefix and site.startswith(prefix)]
            prompts = [prompt for site in known for prompt in sites.pop(site)]
            profiles.append(self._agent(agent, prompts))
        profiles.extend(self._call(site, prompts) for site, prompts in sites.items())
        profiles.extend(self._servers())
        for profile in profiles:
            profile.tools.sort(key=lambda tool: (tool.name, tool.via))
            for tool in profile.tools:
                tool.capabilities = _merged(tool.capabilities)
        _number(profiles)
        return sorted(profiles, key=lambda item: (item.kind, item.file, item.label))

    # -- agents ------------------------------------------------------------------

    def _agent(self, agent: AgentRecord, prompts: list[Prompt]) -> AgentProfile:
        assert self.report is not None
        file, _, symbol = agent.source.rpartition(":")
        named = agent.id if agent.id != f"agent:{agent.source}" else symbol
        profile = AgentProfile(
            kind="agent",
            label=file,
            file=file,
            symbol=None if symbol.startswith("<") else symbol,
            name=None if symbol.startswith("<") and named == symbol else named,
            evidence=agent.evidence,
            record_id=agent.id,
            prompt_ids=[prompt.id for prompt in prompts],
        )
        if agent.binding is not None:
            profile.models = agent.binding.model_refs
            profile.model_unresolved = agent.binding.model_stated and not profile.models
        tools: dict[tuple[str, str], ToolProfile] = {}
        for tool_id in agent.tool_ids:
            tool = self._tool(tools, self.names.get(tool_id, tool_id), "direct")
            self._add_operations(tool, tool_id, agent)
            tool.tool_id = tool_id if tool_id in self.tools else None
        for connection in self.report.mcp_connections:
            if connection.client_kind != "agent" or connection.client_ref != agent.id:
                continue
            for tool_id in connection.exposed_tool_ids:
                tool = self._tool(tools, self.names.get(tool_id, tool_id), "mcp")
                tool.approval = _mcp_approval(connection, tool_id)
                tool.evidence = connection.evidence
                self._add_operations(tool, tool_id, agent)
                if tool_id in self.tools:
                    tool.tool_id = tool_id
                    tool.capabilities.extend(_from_inventory(self.tools[tool_id].capabilities))
        for source in [agent.binding] if agent.binding is not None else prompts:
            self._add_binding(tools, source, agent.evidence)
        for delegation in self.report.delegations:
            if delegation.parent_id != agent.id or delegation.child_id is None:
                continue
            child = self.sources.get(delegation.child_id, delegation.child_id)
            tool = self._tool(tools, f"{delegation.mechanism}:{child}", "delegation")
            tool.capabilities.append(
                Capability(
                    effect=Effect.DELEGATE,
                    operation=delegation.mechanism,
                    target=Target(value=child, scope=TargetScope.EXACT),
                    severity="medium",
                    basis=SourceType.OBSERVED_STATIC.value,
                    evidence=delegation.evidence,
                )
            )
        for unknown in self.report.unknowns:
            subject, _, rest = unknown.subject.removeprefix(agent.id).partition(":")
            if subject or not unknown.subject.startswith(f"{agent.id}:"):
                continue
            if unknown.reason == "tool_definition_unresolved":
                self._tool(tools, rest.partition(":")[2], "direct").resolved = False
                continue
            via = _GAP_VIA.get(unknown.reason, "mcp" if rest.startswith("mcp:") else None)
            if via is not None:
                profile.gaps.append(
                    Gap(
                        reason=unknown.reason,
                        via=via,
                        detail=unknown.detail,
                        evidence=unknown.evidence,
                    )
                )
        profile.tools = list(tools.values())
        self._add_gap(profile, prompts)
        return profile

    def _call(self, site: str, prompts: list[Prompt]) -> AgentProfile:
        """A model call with tools that the agent security analysis does not know."""
        file, line, _ = site.rsplit(":", 2)
        tools: dict[tuple[str, str], ToolProfile] = {}
        evidence = [SecEvidence(file=file, line=max(int(line), 1), kind="ast")]
        for prompt in prompts:
            self._add_binding(tools, prompt, evidence)
        profile = AgentProfile(
            kind="agent",
            label=file,
            file=file,
            tools=list(tools.values()),
            evidence=evidence,
            prompt_ids=[prompt.id for prompt in prompts],
            models=sorted({name for prompt in prompts for name in prompt.model_refs}),
        )
        self._add_gap(profile, prompts)
        return profile

    @staticmethod
    def _add_gap(profile: AgentProfile, prompts: list[Prompt]) -> None:
        known = any(gap.reason == "tool_list_unresolved" for gap in profile.gaps)
        if not known and any(prompt.tools_unresolved for prompt in prompts):
            profile.gaps.append(
                Gap(
                    reason="tool_list_unresolved",
                    via="direct",
                    detail="some tools of this agent could not be read from the code",
                    evidence=profile.evidence,
                )
            )

    @staticmethod
    def _tool(
        tools: dict[tuple[str, str], ToolProfile], name: str, via: str
    ) -> ToolProfile:
        return tools.setdefault((name, via), ToolProfile(name=name, via=via))

    def _add_binding(
        self,
        tools: dict[tuple[str, str], ToolProfile],
        prompt: Prompt | ToolBinding,
        evidence: list[SecEvidence],
    ) -> None:
        defined: dict[str, list[Tool]] = defaultdict(list)
        for entity in self.tools.values():
            defined[entity.tool_name].append(entity)
        for name in prompt.tool_refs:
            new = (name, "direct") not in tools
            tool = self._tool(tools, name, "direct")
            own = [item for item in prompt.capabilities if item.tool_name == name]
            if new:
                tool.resolved = bool(own) or name in defined
            if len(defined.get(name, [])) == 1:
                tool.evidence = as_security_evidence(defined[name][0].source_evidence[:1])
                tool.tool_id = tool.tool_id or defined[name][0].id
            tool.approval = tool.approval or prompt.tool_approvals.get(name)
            tool.capabilities.extend(_from_inventory(own))
        for name, approval in prompt.tool_approvals.items():
            if name not in prompt.tool_refs and (name, "direct") not in tools:
                tool = self._tool(tools, name, "direct")
                tool.resolved, tool.approval = False, approval
                tool.evidence = evidence
        for page in prompt.ingestions:
            tool = self._tool(tools, page.tool_name, "direct")
            tool.resolved = True
            tool.capabilities.append(
                Capability(
                    effect=Effect.NETWORK,
                    operation=page.operation,
                    severity="low",
                    basis=SourceType.OBSERVED_STATIC.value,
                    evidence=as_security_evidence(page.source_evidence),
                )
            )

    def _add_operations(
        self, tool: ToolProfile, tool_id: str, agent: AgentRecord | None
    ) -> None:
        paths: dict[tuple[str, str], CapabilityPath] = {}
        if agent is not None and self.report is not None:
            paths = {
                (path.action, path.resource): path
                for path in self.report.capability_paths
                if path.agent_id == agent.id and path.tool_id == tool_id and path.via == tool.via
            }
        for operation in self.operations.get(tool_id, []):
            path = paths.get((operation.action, operation.resource))
            tool.capabilities.extend(
                Capability(
                    effect=effect,
                    operation=operation.action,
                    target=_target(operation),
                    severity=HAZARD_SEVERITY[operation.hazard],
                    basis=operation.source_type.value,
                    permission=self._permission(path),
                    evidence=operation.evidence,
                )
                for effect in effects_of_action(operation.action)
            )

    def _permission(self, path: CapabilityPath | None) -> Permission:
        if path is None or self.report is None:
            return Permission()
        policies = [e for e in path.evidence if e.kind == "iam_policy"]
        possible = Authority(state=path.verdict.value, reasons=path.reasons, evidence=policies)
        if path.identity_id is None:
            return Permission(possible=possible)
        grants = [
            grant
            for grant in self.report.permissions
            if grant.identity_id == path.identity_id
            and grant.effect == "Allow"
            and glob_match(grant.action, path.action, ignore_case=True)
        ]
        # An unread policy may hold the grant, and the evaluation says so.
        state = "granted" if grants else "not_granted"
        if not grants and path.verdict is Verdict.UNKNOWN:
            state = "unknown"
        return Permission(
            identity=path.identity_id,
            declared=Authority(state=state, evidence=[grant.evidence for grant in grants]),
            grants=sorted({grant.resource for grant in grants}),
            possible=possible,
        )

    # -- MCP servers -------------------------------------------------------------

    def _servers(self) -> list[AgentProfile]:
        """Tools on a server, which a client outside of the repository can also call."""
        found: dict[str, AgentProfile] = {}
        for tool_id, entity in self.tools.items():
            if entity.framework != "mcp":
                continue
            file = entity.name.rpartition("@")[2]
            profile = found.setdefault(
                file, AgentProfile(kind="mcp_server", label=file, file=file, name=file)
            )
            evidence = as_security_evidence(entity.source_evidence)
            tool = ToolProfile(
                name=entity.tool_name,
                via="mcp",
                resolved=entity.state != "unknown",
                capabilities=_from_inventory(entity.capabilities),
                evidence=evidence,
            )
            self._add_operations(tool, tool_id, None)
            profile.tools.append(tool)
            profile.evidence = profile.evidence or evidence
        return list(found.values())


def _from_inventory(items: list[ToolCapability]) -> list[Capability]:
    return [
        Capability(
            effect=effect,
            operation=item.operation,
            severity=item.severity,
            basis=SourceType.OBSERVED_STATIC.value,
            controlled_parameters=item.controlled_parameters,
            evidence=as_security_evidence(item.source_evidence),
        )
        for item in items
        for effect in _SDK_EFFECTS.get(
            item.tool_name, _KINDS.get(item.kind, (Effect.UNCLASSIFIED,))
        )
    ]


def _target(operation: ToolOperation) -> Target:
    if operation.resource_resolved:
        return Target(value=operation.resource, scope=TargetScope.EXACT)
    if operation.source_type is SourceType.EXPLICIT_MANIFEST:
        return Target(value=operation.resource, scope=TargetScope.PATTERN)
    # "arn:aws:s3:::*" and "...:table/*" name the service, not a target.
    if operation.resource.rpartition(":")[2].rpartition("/")[0] in {"", "table"}:
        return Target()
    return Target(value=operation.resource_within or operation.resource, scope=TargetScope.AT_MOST)


def _mcp_approval(connection: McpConnectionRecord, tool_id: str) -> str | None:
    if connection.approval == "per_tool":
        return "required" if tool_id in connection.approval_tool_ids else "not_required"
    return {"always": "required", "never": "not_required", "none": "not_required"}.get(
        connection.approval
    )


def as_security_evidence(items: list[Evidence]) -> list[SecEvidence]:
    return [SecEvidence(file=item.file, line=item.line_start, kind=item.kind) for item in items]


def _merged(items: list[Capability]) -> list[Capability]:
    """One entry per effect, operation and target, whichever analysis found it."""
    found: dict[tuple[str, ...], Capability] = {}
    for item in items:
        known = found.setdefault((*item.key(), item.basis), item)
        if known is item:
            continue
        known.permission = known.permission or item.permission
        known.controlled_parameters = sorted(
            {*known.controlled_parameters, *item.controlled_parameters}
        )
        known.evidence = [*known.evidence, *(e for e in item.evidence if e not in known.evidence)]
    return [found[name] for name in sorted(found)]


def _number(profiles: list[AgentProfile]) -> None:
    """Readable labels.  The number of an unnamed agent is no identity."""
    unnamed: dict[str, list[AgentProfile]] = defaultdict(list)
    for profile in profiles:
        if profile.kind == "mcp_server":
            profile.label = f"MCP server {profile.file}"
        elif profile.name is not None:
            profile.label = f"{profile.name} ({profile.file})"
        else:
            unnamed[profile.file].append(profile)
    for file, group in unnamed.items():
        group.sort(key=lambda item: item.evidence[0].line or 0 if item.evidence else 0)
        for number, profile in enumerate(group, start=1):
            suffix = f" {number}" if len(group) > 1 else ""
            profile.label = f"unnamed agent{suffix} ({file})"
