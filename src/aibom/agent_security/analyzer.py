"""Build an :class:`AgentSecurityReport`: agent -> tool -> operation x identity -> policy.

Edges are created only from evidence:

* ``agent -BINDS_TOOL-> tool`` — the explicit ``tools=[...]`` list of an OpenAI
  Agents SDK ``Agent(...)`` constructor, resolved by the same binding analysis
  the AIBOM inventory uses (same tool component IDs);
* ``tool -REACHES_OPERATION-> operation`` — a recognized boto3 call in the tool
  body, or an explicit ``tools:`` declaration in the identity manifest;
* ``agent -RUNS_AS-> identity`` — the identity manifest only, matched by
  ``<file>:<assigned variable>``; never inferred from names;
* ``identity -ATTACHES_POLICY-> policy`` and ``ALLOWS_ACTION``/``DENIES_ACTION``
  — bounded IAM parsing (:mod:`aibom.agent_security.iam`).

Nothing in the scanned repository is imported or executed.
"""

from __future__ import annotations

import ast
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path

from aibom.agent_security import iam
from aibom.agent_security.manifest import (
    DEFAULT_MANIFEST,
    AgentMapping,
    IdentityManifest,
    load_manifest,
)
from aibom.agent_security.mcp import (
    Connection,
    ServerDef,
    agent_connections,
    config_connections,
    find_servers,
)
from aibom.agent_security.models import (
    AgentIdentity,
    AgentRecord,
    AgentSecurityReport,
    AnalysisScope,
    AuthorizationPolicy,
    CapabilityPath,
    DelegateCapabilityPath,
    Delegation,
    GraphEdge,
    GraphNode,
    McpConnectionRecord,
    McpServerRecord,
    McpToolRecord,
    ResolutionStatus,
    SecEvidence,
    SourceType,
    ToolBinding,
    ToolOperation,
    UnknownItem,
    Verdict,
)
from aibom.agent_security.operations import detect_operations, hazard_for_action
from aibom.agent_security.registry import AgentRegistry, load_registry, normalize
from aibom.collectors.repo import RepoCollector
from aibom.detectors.project import ProjectIndex
from aibom.detectors.python.common import argument_node
from aibom.detectors.python.parser import (
    FunctionInfo,
    PythonModule,
    classify_source_context,
)
from aibom.detectors.python.prompt_flow import (
    _OPENAI_AGENT_CONSTRUCTORS,
    _agent_binding,
    _bound_tools,
    tool_framework,
)
from aibom.detectors.python.value_resolver import ValueResolver
from aibom.inventory import Inventory
from aibom.models.analysis import SourceContext
from aibom.models.entities import Prompt, Tool
from aibom.redaction import target_label


@dataclass
class _AgentSite:
    module: PythonModule
    call: ast.Call
    symbol: str | None
    ambiguous: bool = False

    @property
    def source(self) -> str:
        name = self.symbol or f"<anonymous@{self.call.lineno}>"
        return f"{self.module.relative_path}:{name}"


def analyze(
    target: str | Path,
    inventory: Inventory | None = None,
    *,
    manifest: str | Path | None = None,
    auto_manifest: bool = True,
    display_target: str | None = None,
    registry: str | Path | None = None,
) -> AgentSecurityReport:
    """Analyze ``target``; raises :class:`~aibom.agent_security.safeio.InputError`."""
    root = Path(target).resolve()
    if root.is_file():
        root = root.parent
    loaded: IdentityManifest | None = None
    manifest_display: str | None = None
    if manifest is not None:
        loaded, manifest_display = load_manifest(root, manifest)
    elif auto_manifest and (root / DEFAULT_MANIFEST).is_file():
        loaded, manifest_display = load_manifest(root, DEFAULT_MANIFEST)

    approved: AgentRegistry | None = None
    registry_display: str | None = None
    if registry is not None:
        approved, registry_display = load_registry(registry)

    collector = RepoCollector(root)
    project = collector.index_project()
    report = AgentSecurityReport(
        target=target_label(display_target or root),
        scope=AnalysisScope(manifest=manifest_display, registry=registry_display),
    )
    _Builder(root, project, inventory, loaded, report, approved, collector.files()).run()
    return report


class _Builder:
    def __init__(
        self,
        root: Path,
        project: ProjectIndex,
        inventory: Inventory | None,
        manifest: IdentityManifest | None,
        report: AgentSecurityReport,
        registry: AgentRegistry | None = None,
        files: list[Path] | None = None,
    ) -> None:
        self.root = root
        self.files = files or []
        self.servers: dict[str, list[ServerDef]] = {}
        self.connections: list[Connection] = []
        self.registry = registry
        self._pending: list[tuple[str, _AgentSite, str, ast.AST, ast.AST]] = []
        self.project = project
        self.inventory = inventory
        self.manifest = manifest
        self.report = report
        self.tool_ids: dict[str, str] = {}
        self.tool_entities: dict[str, Tool] = {}
        if inventory is not None:
            for entity in inventory.entities:
                if isinstance(entity, Tool):
                    self.tool_ids[entity.name] = entity.id
                    self.tool_entities[entity.id] = entity
        self.nodes: dict[str, GraphNode] = {}
        self.edges: dict[str, GraphEdge] = {}

    # -- orchestration -----------------------------------------------------------

    def run(self) -> None:
        modules = [
            module
            for path, module in sorted(self.project.python.items())
            if classify_source_context(path) is SourceContext.PRODUCTION
        ]
        self.servers = find_servers(modules, self.project)
        operations = self._tool_operations(modules)
        identities, policies = self._identities()
        agents = self._agents(modules, identities)
        self.report.operations = [op for ops in operations.values() for op in ops]
        self.report.identities = list(identities.values())
        self.report.policies = list(policies.values())
        self.report.scope.policies_visible = sorted(
            policy.id for policy in policies.values() if policy.status is ResolutionStatus.RESOLVED
        )
        for identity in identities.values():
            attached = [policies[p] for p in identity.policies if p in policies]
            self.report.permissions.extend(iam.clean_permissions(identity.id, attached))
            self._identity_graph(identity, attached)
        for agent in agents:
            self.report.agents.append(agent)
            self._agent_paths(agent, operations, identities, policies)
        self._delegations(agents)
        self._mcp_records(operations)
        self.report.nodes = sorted(self.nodes.values(), key=lambda n: n.id)
        self.report.edges = sorted(self.edges.values(), key=lambda e: e.id)
        self.report.capability_paths.sort(key=lambda p: p.key)
        self.report.delegate_paths.sort(key=lambda p: p.key)

    # -- tools and operations ----------------------------------------------------

    def _tool_id(self, name: str, relative_path: str) -> str:
        key = f"{name}@{relative_path}"
        return self.tool_ids.get(key) or Tool(name=key, tool_name=name).id

    def _tool_operations(self, modules: list[PythonModule]) -> dict[str, list[ToolOperation]]:
        found: dict[str, list[ToolOperation]] = defaultdict(list)
        for module in modules:
            for info in module.functions.values():
                if tool_framework(module, info.node) is None:
                    continue
                tool_id = self._tool_id(info.name, module.relative_path)
                found[tool_id].extend(
                    detect_operations(module, info.node, tool_id, info.name, self.project)
                )
        for servers in self.servers.values():  # call-style registrations (not decorated)
            for server in servers:
                for tool in server.tools:
                    tool_id = self._tool_id(tool.name, tool.file)
                    owner = self.project.python.get(tool.file)
                    if tool_id in found or owner is None:
                        continue
                    found[tool_id] = detect_operations(
                        owner, tool.info.node, tool_id, tool.name, self.project
                    )
        if self.manifest is None:
            return found
        for declaration in self.manifest.tools:
            file, _, function = declaration.source.rpartition(":")
            declared = self.project.python.get(file)
            if declared is None or not any(
                info.name == function for info in declared.functions.values()
            ):
                self.report.unknowns.append(
                    UnknownItem(
                        subject=f"tool:{declaration.source}",
                        reason="manifest_tool_unresolved",
                        detail="declared tool function not found in the analyzed sources",
                        evidence=[SecEvidence(file=self._manifest_file(), kind="manifest")],
                    )
                )
                continue
            tool_id = self._tool_id(function, file)
            for action in declaration.actions:
                for resource in declaration.resources:
                    found[tool_id].append(
                        ToolOperation(
                            tool_id=tool_id,
                            tool_name=function,
                            tool_file=file,
                            action=action,
                            resource=resource,
                            resource_resolved="*" not in resource and "?" not in resource,
                            hazard=hazard_for_action(action),
                            source_type=SourceType.EXPLICIT_MANIFEST,
                            evidence=[
                                SecEvidence(
                                    file=self._manifest_file(),
                                    kind="manifest",
                                    detail=f"tools[{declaration.source}]",
                                )
                            ],
                        )
                    )
        return found

    def _manifest_file(self) -> str:
        return self.report.scope.manifest or DEFAULT_MANIFEST

    # -- identities --------------------------------------------------------------

    def _identities(
        self,
    ) -> tuple[dict[str, AgentIdentity], dict[str, AuthorizationPolicy]]:
        identities: dict[str, AgentIdentity] = {}
        policies: dict[str, AuthorizationPolicy] = {}
        if self.manifest is None:
            return identities, policies
        for definition in self.manifest.identities:
            refs = [p.replace("\\", "/") for p in definition.policies]
            identities[definition.id] = AgentIdentity(
                id=definition.id,
                provider=definition.provider,
                policies=refs,
                evidence=[
                    SecEvidence(
                        file=self._manifest_file(),
                        kind="manifest",
                        detail=f"identities[{definition.id}]",
                    )
                ],
            )
            for ref in refs:
                if ref not in policies:
                    policy = iam.load_policy(self.root, ref)
                    policies[ref] = policy
                    if policy.status is not ResolutionStatus.RESOLVED:
                        self.report.unknowns.append(
                            UnknownItem(
                                subject=f"policy:{ref}",
                                reason=f"policy_{policy.status.value}",
                                detail=policy.error or "",
                            )
                        )
                    else:
                        for statement in policy.statements:
                            if statement.unsupported:
                                self.report.unknowns.append(
                                    UnknownItem(
                                        subject=f"policy:{ref}#/Statement/{statement.index}",
                                        reason="unsupported_policy_elements",
                                        detail=", ".join(statement.unsupported),
                                        evidence=[iam.statement_evidence(policy, statement)],
                                    )
                                )
        return identities, policies

    # -- agents ------------------------------------------------------------------

    def _agent_sites(self, modules: list[PythonModule]) -> list[_AgentSite]:
        sites: list[_AgentSite] = []
        for module in modules:
            if not module.has_import("agents"):
                continue
            local: list[_AgentSite] = []
            for call in module.calls:
                func = call.func.value if isinstance(call.func, ast.Subscript) else call.func
                if (module.qualified_name(func) or "") not in _OPENAI_AGENT_CONSTRUCTORS:
                    continue
                local.append(_AgentSite(module, call, _assigned_symbol(module, call)))
            counts: dict[str | None, int] = defaultdict(int)
            for site in local:
                counts[site.symbol] += 1
            for site in local:
                site.ambiguous = site.symbol is not None and counts[site.symbol] > 1
            sites.extend(local)
        return sites

    def _agents(
        self, modules: list[PythonModule], identities: dict[str, AgentIdentity]
    ) -> list[AgentRecord]:
        sites = self._agent_sites(modules)
        mappings = {m.source: m for m in self.manifest.agents} if self.manifest else {}
        used: set[str] = set()
        records: list[AgentRecord] = []
        for site in sites:
            mapping = mappings.get(site.source) if site.symbol and not site.ambiguous else None
            if mapping is not None:
                used.add(site.source)
            if site.symbol and site.ambiguous and site.source in mappings:
                used.add(site.source)
                self.report.unknowns.append(
                    UnknownItem(
                        subject=f"agent:{site.source}",
                        reason="agent_source_ambiguous",
                        detail="several Agent(...) assignments share this variable name; "
                        "no identity was bound",
                        evidence=[_ast_evidence(site.module, site.call, "Agent(...)")],
                    )
                )
            records.append(self._agent_record(site, mapping, identities))
        self._appended_handoffs(sites, records)
        for source in sorted(set(mappings) - used):
            self.report.unknowns.append(
                UnknownItem(
                    subject=f"agent:{source}",
                    reason="manifest_agent_unresolved",
                    detail="no Agent(...) assignment with this file:variable was found",
                    evidence=[SecEvidence(file=self._manifest_file(), kind="manifest")],
                )
            )
        return records

    def _appended_handoffs(self, sites: list[_AgentSite], records: list[AgentRecord]) -> None:
        """``x.handoffs.append(handoff(agent=y))`` / ``.extend([...])`` on a known agent."""
        by_source = {
            site.source: (site, record)
            for site, record in zip(sites, records, strict=True)
            if site.symbol and not site.ambiguous
        }
        for module in {site.module.relative_path: site.module for site in sites}.values():
            for call in module.calls:
                func = call.func
                if not (
                    isinstance(func, ast.Attribute)
                    and func.attr in {"append", "extend"}
                    and isinstance(func.value, ast.Attribute)
                    and func.value.attr == "handoffs"
                    and isinstance(func.value.value, ast.Name)
                    and call.args
                ):
                    continue
                owner = by_source.get(f"{module.relative_path}:{func.value.value.id}")
                if owner is None:
                    continue
                site, record = owner
                argument = call.args[0]
                items = (
                    list(argument.elts)
                    if func.attr == "extend" and isinstance(argument, (ast.List, ast.Tuple))
                    else [argument]
                )
                for item in items:
                    target = _handoff_target(module, item)
                    if target is not None:
                        self._pending.append((record.id, site, "handoff", target, call))

    def _agent_record(
        self,
        site: _AgentSite,
        mapping: AgentMapping | None,
        identities: dict[str, AgentIdentity],
    ) -> AgentRecord:
        resolver = ValueResolver(site.module)
        display: str | None = None
        for keyword in site.call.keywords:
            if keyword.arg == "name":
                value = resolver.resolve(keyword.value)
                if value.resolved and isinstance(value.value, str):
                    display = value.value
        evidence = [_ast_evidence(site.module, site.call, "Agent(...)")]
        agent_id = f"agent:{site.source}"
        identity_id: str | None = None
        identity_source = SourceType.UNKNOWN
        if mapping is not None:
            agent_id = mapping.agent_ref
            identity_id = mapping.identity_ref
            identity_source = SourceType.EXPLICIT_MANIFEST
            if identity_id not in identities:
                self.report.unknowns.append(
                    UnknownItem(
                        subject=agent_id,
                        reason="identity_undefined",
                        detail=f"identity_ref '{identity_id}' is not defined under identities",
                    )
                )
        elif not site.ambiguous:
            self.report.unknowns.append(
                UnknownItem(
                    subject=agent_id,
                    reason="identity_unmapped",
                    detail="no identity manifest entry maps this agent; its runtime "
                    "identity is unknown",
                    evidence=evidence,
                )
            )

        tool_ids: list[str] = []
        for mechanism, target, at in _delegate_targets(site.module, site.call):
            self._pending.append((agent_id, site, mechanism, target, at))
        for bound in _bound_tools(
            site.module, _without_agent_tools(site.module, site.call), self.project
        ):
            if bound.function is None:
                self.report.unknowns.append(
                    UnknownItem(
                        subject=f"{agent_id}:tool:{bound.name}",
                        reason="tool_definition_unresolved",
                        detail="bound tool could not be resolved to a function definition",
                        evidence=evidence,
                    )
                )
                continue
            tool_ids.append(self._tool_id(bound.name, bound.module.relative_path))
        binding = _agent_binding(site.module, site.call, "python.prompt-flow.ast", self.project)
        if binding.tools_unresolved:
            self.report.unknowns.append(
                UnknownItem(
                    subject=f"{agent_id}:tools",
                    reason="tool_list_unresolved",
                    detail="some tools of this agent could not be read from the code",
                    evidence=evidence,
                )
            )

        mcp_tool_ids: list[str] = []
        for connection in agent_connections(
            site.module, site.call, agent_id, self.project, self.servers
        ):
            self.connections.append(connection)
            if connection.unresolved_reason is not None:
                self.report.unknowns.append(
                    UnknownItem(
                        subject=f"{agent_id}:mcp:{connection.server_label}",
                        reason=connection.unresolved_reason,
                        detail="MCP server tools could not be enumerated statically",
                        evidence=connection.evidence,
                    )
                )
            if connection.filter_status == "unresolved":
                self.report.unknowns.append(
                    UnknownItem(
                        subject=f"{agent_id}:mcp:{connection.server_label}",
                        reason="mcp_tool_filter_unresolved",
                        detail="tool_filter is not a literal; every server tool is "
                        "treated as potentially exposed",
                        evidence=connection.evidence,
                    )
                )
            for tool_id in self._exposed(connection):
                if tool_id not in mcp_tool_ids:
                    mcp_tool_ids.append(tool_id)

        return AgentRecord(
            id=agent_id,
            source=site.source,
            display_name=display,
            identity_id=identity_id,
            identity_source_type=identity_source,
            tool_ids=tool_ids,
            binding=ToolBinding(
                tool_refs=binding.tool_refs,
                tool_approvals=binding.tool_approvals,
                capabilities=binding.capabilities,
                ingestions=binding.ingestions,
                model_refs=binding.model_refs,
                model_stated=argument_node(site.call, ("model",)) is not None,
            ),
            mcp_tool_ids=mcp_tool_ids,
            external_input=self._external_input(site),
            management_status=self._management_status(agent_id, site.source),
            evidence=evidence,
        )

    def _management_status(self, agent_id: str, source: str) -> str:
        if self.registry is None:
            return "unknown"
        refs = self.registry.refs()
        return "registered" if {normalize(agent_id), normalize(source)} & refs else "unregistered"

    # -- MCP ---------------------------------------------------------------------

    def _server(self, server_id: str | None) -> ServerDef | None:
        for servers in self.servers.values():
            for server in servers:
                if server.id == server_id:
                    return server
        return None

    def _exposed(self, connection: Connection) -> list[str]:
        server = self._server(connection.server_id)
        if server is None:
            return []
        return [
            self._tool_id(tool.name, tool.file)
            for tool in server.tools
            if connection.exposes(tool.name)
        ]

    def _asking(self, connection: Connection) -> list[str]:
        server = self._server(connection.server_id)
        if server is None or connection.approval != "per_tool":
            return []
        return [
            self._tool_id(tool.name, tool.file)
            for tool in server.tools
            if tool.name in connection.approval_tools
        ]

    def _server_identity(self, server: ServerDef) -> str | None:
        if self.manifest is None:
            return None
        for mapping in self.manifest.mcp_servers:
            if mapping.source == server.file:
                return mapping.identity_ref
        return None

    def _mcp_records(self, operations: dict[str, list[ToolOperation]]) -> None:
        configs, problems = config_connections(self.root, self.files, self.project, self.servers)
        for file, reason in problems:
            self.report.unknowns.append(
                UnknownItem(
                    subject=f"mcp-client:{file}",
                    reason=reason,
                    evidence=[SecEvidence(file=file, kind="config")],
                )
            )
        self.connections.extend(configs)
        for connection in self.connections:
            exposed = self._exposed(connection)
            self.report.mcp_connections.append(
                McpConnectionRecord(
                    client_kind=connection.client_kind,
                    client_ref=connection.client_ref,
                    server_label=connection.server_label,
                    transport=connection.transport,
                    launch=connection.launch,
                    server_id=connection.server_id,
                    filter_status=connection.filter_status,
                    approval=connection.approval,
                    exposed_tool_ids=exposed,
                    approval_tool_ids=self._asking(connection),
                    unresolved_reason=connection.unresolved_reason,
                    evidence=connection.evidence,
                )
            )
            if connection.server_id is None:
                continue
            if connection.client_kind == "config":
                self._node(
                    connection.client_ref,
                    "mcp_client",
                    connection.client_ref,
                    SourceType.OBSERVED_STATIC,
                )
                self._edge(
                    connection.client_ref,
                    connection.server_id,
                    "CONFIGURES_MCP",
                    SourceType.OBSERVED_STATIC,
                    evidence=connection.evidence,
                )
            else:
                self._edge(
                    connection.client_ref,
                    connection.server_id,
                    "CONNECTS_MCP",
                    SourceType.OBSERVED_STATIC,
                    evidence=connection.evidence,
                )
        for file in sorted(self.servers):
            for server in self.servers[file]:
                kinds = {c.client_kind for c in self.connections if c.server_id == server.id}
                status = "connected" if "agent" in kinds else "configured" if kinds else "defined"
                identity_id = self._server_identity(server)
                tools: list[McpToolRecord] = []
                self._node(
                    server.id,
                    "mcp_server",
                    server.name or server.id,
                    SourceType.OBSERVED_STATIC,
                    evidence=server.evidence,
                )
                if identity_id is not None:
                    self._edge(
                        server.id,
                        identity_id,
                        "RUNS_AS",
                        SourceType.EXPLICIT_MANIFEST,
                        evidence=[
                            SecEvidence(
                                file=self._manifest_file(),
                                kind="manifest",
                                detail=f"mcp_servers[{server.file}]",
                            )
                        ],
                    )
                for tool in server.tools:
                    info = tool.info
                    tool_id = self._tool_id(info.name, tool.file)
                    entity = self.tool_entities.get(tool_id)
                    capabilities = entity.capabilities if entity is not None else []
                    severities = [c.severity for c in capabilities]
                    tools.append(
                        McpToolRecord(
                            tool_id=tool_id,
                            name=info.name,
                            capability_kinds=sorted({c.kind for c in capabilities}),
                            capability_severity=max(severities, key=_RANK.index)
                            if severities
                            else None,
                        )
                    )
                    self._node(tool_id, "tool", info.name, SourceType.OBSERVED_STATIC)
                    self._edge(
                        server.id,
                        tool_id,
                        "EXPOSES_TOOL",
                        SourceType.OBSERVED_STATIC,
                        evidence=[_ast_evidence_info(tool.file, info)],
                    )
                    for op in operations.get(tool_id, []):
                        self._operation_node(tool_id, op)
                self.report.mcp_servers.append(
                    McpServerRecord(
                        id=server.id,
                        file=server.file,
                        name=server.name,
                        identity_id=identity_id,
                        status=status,
                        tools=tools,
                        evidence=server.evidence,
                    )
                )

    # -- delegation --------------------------------------------------------------

    def _delegations(self, agents: list[AgentRecord]) -> None:
        """One-hop handoff / agent-as-tool edges; capabilities are never merged."""
        counts: dict[str, int] = defaultdict(int)
        for agent in agents:
            counts[agent.source] += 1
        by_source = {agent.source: agent for agent in agents if counts[agent.source] == 1}
        for parent_id, site, mechanism, target, at in self._pending:
            ref = site.module.source_segment(target, limit=80)
            evidence = [_ast_evidence(site.module, at, mechanism)]
            source = _delegate_source(site.module, target, self.project)
            child = by_source.get(source) if source else None
            self.report.delegations.append(
                Delegation(
                    parent_id=parent_id,
                    child_id=child.id if child else None,
                    child_ref=ref,
                    mechanism=mechanism,
                    evidence=evidence,
                )
            )
            if child is None:
                self.report.unknowns.append(
                    UnknownItem(
                        subject=f"{parent_id}:delegate:{ref}",
                        reason="delegate_unresolved",
                        detail=f"{mechanism} target is not a resolvable Agent(...) assignment",
                        evidence=evidence,
                    )
                )
                continue
            self._edge(
                parent_id, child.id, "DELEGATES_TO", SourceType.OBSERVED_STATIC, evidence=evidence
            )
            for path in self.report.capability_paths:
                if path.agent_id != child.id:
                    continue
                self.report.delegate_paths.append(
                    DelegateCapabilityPath(
                        key="|".join(
                            [parent_id, child.id, path.tool_id, path.action, path.resource]
                        ),
                        parent_id=parent_id,
                        child_id=child.id,
                        mechanism=mechanism,
                        tool_id=path.tool_id,
                        tool_name=path.tool_name,
                        action=path.action,
                        resource=path.resource,
                        hazard=path.hazard,
                        child_identity_id=path.identity_id,
                        child_verdict=path.verdict,
                        evidence=[*evidence, *path.evidence],
                    )
                )

    def _external_input(self, site: _AgentSite) -> bool:
        if self.inventory is None:
            return False
        line = site.call.lineno
        for keyword in site.call.keywords:
            if keyword.arg == "instructions":
                line = getattr(keyword.value, "lineno", line)
        name = f"agent-instructions@{site.module.relative_path}:{line}"
        return any(
            isinstance(entity, Prompt) and entity.name == name and entity.user_controlled is True
            for entity in self.inventory.entities
        )

    # -- paths and graph ---------------------------------------------------------

    def _agent_paths(
        self,
        agent: AgentRecord,
        operations: dict[str, list[ToolOperation]],
        identities: dict[str, AgentIdentity],
        policies: dict[str, AuthorizationPolicy],
    ) -> None:
        self._node(
            agent.id,
            "agent",
            agent.display_name or agent.source,
            SourceType.OBSERVED_STATIC,
            evidence=agent.evidence,
        )
        identity = identities.get(agent.identity_id) if agent.identity_id else None
        if agent.identity_id is not None:
            self._node(
                agent.identity_id,
                "identity",
                agent.identity_id,
                SourceType.EXPLICIT_MANIFEST,
                ResolutionStatus.RESOLVED if identity else ResolutionStatus.MISSING,
            )
            self._edge(
                agent.id,
                agent.identity_id,
                "RUNS_AS",
                SourceType.EXPLICIT_MANIFEST,
                evidence=[
                    SecEvidence(
                        file=self._manifest_file(),
                        kind="manifest",
                        detail=f"agents[{agent.source}]",
                    )
                ],
            )
        attached = [policies[p] for p in identity.policies if p in policies] if identity else []

        for tool_id in agent.tool_ids:
            ops = operations.get(tool_id, [])
            tool_name = ops[0].tool_name if ops else tool_id
            self._node(tool_id, "tool", tool_name, SourceType.OBSERVED_STATIC)
            self._edge(
                agent.id, tool_id, "BINDS_TOOL", SourceType.OBSERVED_STATIC, evidence=agent.evidence
            )
            for op in ops:
                self._operation_node(tool_id, op)
                self.report.capability_paths.append(
                    self._path(agent, agent.identity_id, identity, attached, op)
                )

        for connection in self.connections:
            if connection.client_ref != agent.id or connection.client_kind != "agent":
                continue
            server = self._server(connection.server_id)
            if server is None:
                continue
            server_identity_id = self._server_identity(server)
            server_identity = identities.get(server_identity_id) if server_identity_id else None
            server_attached = (
                [policies[p] for p in server_identity.policies if p in policies]
                if server_identity
                else []
            )
            extra = ["mcp-server-identity", "tool-list-static"]
            if connection.filter_status == "unresolved":
                extra.append("tool-filter-unresolved")
            names = {self._tool_id(tool.name, tool.file): tool.name for tool in server.tools}
            for tool_id in self._exposed(connection):
                approved = connection.approval == "always" or (
                    connection.approval == "per_tool"
                    and names.get(tool_id) in connection.approval_tools
                )
                for op in operations.get(tool_id, []):
                    self.report.capability_paths.append(
                        self._path(
                            agent,
                            server_identity_id,
                            server_identity,
                            server_attached,
                            op,
                            via="mcp",
                            server_id=server.id,
                            extra=[*extra, *(["human-approval-required"] if approved else [])],
                            unmapped="mcp_server_identity_unmapped",
                        )
                    )

    def _operation_node(self, tool_id: str, op: ToolOperation) -> None:
        op_id = f"operation:{op.action}|{op.resource}"
        self._node(
            op_id,
            "operation",
            f"{op.action} {op.resource}",
            op.source_type,
            ResolutionStatus.RESOLVED if op.resource_resolved else ResolutionStatus.UNRESOLVED,
        )
        self._edge(tool_id, op_id, "REACHES_OPERATION", op.source_type, evidence=op.evidence)

    def _path(
        self,
        agent: AgentRecord,
        identity_id: str | None,
        identity: AgentIdentity | None,
        attached: list[AuthorizationPolicy],
        op: ToolOperation,
        *,
        via: str = "direct",
        server_id: str | None = None,
        extra: list[str] | None = None,
        unmapped: str = "identity_unmapped",
    ) -> CapabilityPath:
        constraints = [*iam.STANDARD_CONSTRAINTS, *(extra or [])]
        if not op.resource_resolved:
            constraints.append("resource-partially-resolved")
        if op.source_type is SourceType.EXPLICIT_MANIFEST:
            constraints.append("operation-declared-in-manifest")
        if op.derived_action:
            constraints.append("action-derived-from-api-name")
        evidence: list[SecEvidence]
        if identity_id is None:
            verdict, reasons, evidence = Verdict.UNKNOWN, [unmapped], []
        elif identity is None:
            verdict, reasons, evidence = Verdict.UNKNOWN, ["identity_undefined"], []
        else:
            result = iam.evaluate(
                attached, op.action, op.resource, resource_resolved=op.resource_resolved
            )
            verdict, reasons, evidence = result.verdict, result.reasons, result.evidence
        confidence = {
            Verdict.POTENTIALLY_ALLOWED: "conditional",
            Verdict.UNKNOWN: "unknown",
        }.get(verdict, "n/a")
        return CapabilityPath(
            key="|".join([agent.id, op.tool_id, op.action, op.resource]),
            agent_id=agent.id,
            identity_id=identity_id,
            tool_id=op.tool_id,
            tool_name=op.tool_name,
            action=op.action,
            resource=op.resource,
            hazard=op.hazard,
            verdict=verdict,
            confidence_level=confidence,
            constraints=constraints if verdict is Verdict.POTENTIALLY_ALLOWED else [],
            reasons=reasons,
            evidence=[*agent.evidence, *op.evidence, *evidence],
            external_input=agent.external_input,
            via=via,
            mcp_server_id=server_id,
            proven=False,
        )

    def _identity_graph(self, identity: AgentIdentity, attached: list[AuthorizationPolicy]) -> None:
        self._node(identity.id, "identity", identity.id, SourceType.EXPLICIT_MANIFEST)
        for ref in identity.policies:
            policy = next((p for p in attached if p.id == ref), None)
            status = policy.status if policy else ResolutionStatus.MISSING
            self._node(f"policy:{ref}", "policy", ref, SourceType.EXPLICIT_MANIFEST, status)
            self._edge(
                identity.id,
                f"policy:{ref}",
                "ATTACHES_POLICY",
                SourceType.EXPLICIT_MANIFEST,
                status,
            )
            if policy is None:
                continue
            for statement in policy.statements:
                kind = "ALLOWS_ACTION" if statement.effect == "Allow" else "DENIES_ACTION"
                state = (
                    ResolutionStatus.UNSUPPORTED
                    if statement.unsupported
                    else ResolutionStatus.RESOLVED
                )
                for action in statement.actions:
                    perm_id = f"permission:{action}"
                    self._node(perm_id, "permission", action, SourceType.OBSERVED_STATIC)
                    self._edge(
                        f"policy:{ref}",
                        perm_id,
                        kind,
                        SourceType.OBSERVED_STATIC,
                        state,
                        evidence=[iam.statement_evidence(policy, statement)],
                    )
                    for resource in statement.resources:
                        res_id = f"resource:{resource}"
                        self._node(res_id, "resource", resource, SourceType.OBSERVED_STATIC)
                        self._edge(
                            perm_id,
                            res_id,
                            "TARGETS_RESOURCE",
                            SourceType.OBSERVED_STATIC,
                            state,
                            evidence=[iam.statement_evidence(policy, statement)],
                        )

    def _node(
        self,
        node_id: str,
        kind: str,
        label: str,
        source_type: SourceType,
        status: ResolutionStatus = ResolutionStatus.RESOLVED,
        *,
        evidence: list[SecEvidence] | None = None,
    ) -> None:
        if node_id not in self.nodes:
            self.nodes[node_id] = GraphNode(
                id=node_id,
                kind=kind,
                label=label,
                source_type=source_type,
                resolution_status=status,
                evidence=list(evidence or []),
            )

    def _edge(
        self,
        source: str,
        target: str,
        kind: str,
        source_type: SourceType,
        status: ResolutionStatus = ResolutionStatus.RESOLVED,
        *,
        evidence: list[SecEvidence] | None = None,
    ) -> None:
        edge_id = f"{kind}:{source}->{target}"
        existing = self.edges.get(edge_id)
        if existing is not None:
            existing.evidence.extend(e for e in evidence or [] if e not in existing.evidence)
            return
        self.edges[edge_id] = GraphEdge(
            id=edge_id,
            source=source,
            target=target,
            kind=kind,
            source_type=source_type,
            resolution_status=status,
            evidence=list(evidence or []),
        )


def _delegate_targets(module: PythonModule, call: ast.Call) -> list[tuple[str, ast.AST, ast.AST]]:
    """``handoffs=[a, handoff(b)]`` and ``tools=[c.as_tool(...)]`` (inline lists only)."""
    found: list[tuple[str, ast.AST, ast.AST]] = []
    for keyword in call.keywords:
        if not isinstance(keyword.value, (ast.List, ast.Tuple)):
            continue
        for item in keyword.value.elts:
            if keyword.arg == "handoffs":
                target = _handoff_target(module, item)
                if target is not None:
                    found.append(("handoff", target, item))
            elif keyword.arg == "tools":
                as_tool = _as_tool_call(module, item)
                if as_tool is not None:
                    assert isinstance(as_tool.func, ast.Attribute)
                    found.append(("agent_as_tool", as_tool.func.value, as_tool))
    return found


def _handoff_target(module: PythonModule, item: ast.AST) -> ast.AST | None:
    if isinstance(item, ast.Call):
        if not (module.qualified_name(item.func) or "").endswith("handoff"):
            return None
        target = item.args[0] if item.args else None
        for inner in item.keywords:
            if inner.arg == "agent":
                target = inner.value
        return target
    return item


def _as_tool_call(module: PythonModule, item: ast.AST) -> ast.Call | None:
    """``x.as_tool(...)`` inline, or a name assigned from one in the same scope."""
    if isinstance(item, ast.Name):
        assignment = module.assignment_for(item.id, item)
        item = assignment.value if assignment is not None else item
    return item if _is_as_tool(item) else None  # type: ignore[return-value]


def _is_as_tool(item: ast.AST) -> bool:
    return (
        isinstance(item, ast.Call)
        and isinstance(item.func, ast.Attribute)
        and item.func.attr == "as_tool"
    )


def _without_agent_tools(module: PythonModule, call: ast.Call) -> ast.Call:
    """The constructor with ``x.as_tool(...)`` entries removed from an inline ``tools``.

    The binding analysis gives up on a list containing calls; agents-as-tools
    are delegation edges, not function tools, so they are analyzed separately.
    """
    changed = False
    keywords: list[ast.keyword] = []
    for keyword in call.keywords:
        value = keyword.value
        if keyword.arg == "tools" and isinstance(value, (ast.List, ast.Tuple)):
            kept = [item for item in value.elts if _as_tool_call(module, item) is None]
            if len(kept) != len(value.elts):
                changed = True
                value = ast.copy_location(ast.List(elts=kept, ctx=ast.Load()), value)
        keywords.append(ast.copy_location(ast.keyword(arg=keyword.arg, value=value), keyword))
    if not changed:
        return call
    return ast.copy_location(ast.Call(func=call.func, args=call.args, keywords=keywords), call)


def _delegate_source(module: PythonModule, target: ast.AST, project: ProjectIndex) -> str | None:
    if not isinstance(target, ast.Name):
        return None
    if target.id in module.aliases:
        symbol = project.python_symbol(module, target.id)
        return f"{symbol.module.relative_path}:{symbol.name}" if symbol else None
    return f"{module.relative_path}:{target.id}"


def _assigned_symbol(module: PythonModule, call: ast.Call) -> str | None:
    parent = module.parents.get(id(call))
    if isinstance(parent, ast.Assign) and len(parent.targets) == 1:
        target = parent.targets[0]
        if isinstance(target, ast.Name):
            return target.id
    if isinstance(parent, ast.AnnAssign) and isinstance(parent.target, ast.Name):
        return parent.target.id
    return None


_RANK = ["info", "low", "medium", "high", "critical"]


def _ast_evidence_info(file: str, info: FunctionInfo) -> SecEvidence:
    return SecEvidence(file=file, line=info.node.lineno, kind="ast", detail=f"tool {info.name}")


def _ast_evidence(module: PythonModule, node: ast.AST, detail: str) -> SecEvidence:
    return SecEvidence(
        file=module.relative_path, line=getattr(node, "lineno", None), kind="ast", detail=detail
    )
