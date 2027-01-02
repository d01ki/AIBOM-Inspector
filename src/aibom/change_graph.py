"""One dependency map for two revisions: what is connected, and what changed.

Joins what the other modules already decided.  The components and their relations
come from the inventory, the agents from :mod:`aibom.capability`, their identity
and MCP connections from the agent security analysis, and recorded MCP tools from
``aibom-mcp.json``.  Nothing is detected here.

Something that only one revision has is ``added`` or ``removed`` only if the other
revision could have shown it.  If a file, a tool list or a manifest was not read
there, it is ``unconfirmed``.

The result is flat, and no step follows a relation to the next one, so agents that
hand over to each other cannot keep it from ending.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Iterable
from typing import Any

from pydantic import BaseModel, Field

from aibom.agent_security.models import (
    AgentSecurityReport,
    McpConnectionRecord,
    SecEvidence,
)
from aibom.capability import AgentProfile, agent_capabilities, as_security_evidence
from aibom.capability_drift import (
    CapabilityChange,
    compare_capabilities,
    match_agents,
    missed_evidence,
)
from aibom.drift import component_keys, shared_names
from aibom.exposure import prompt_slots
from aibom.graph import drawn_entities, worst_severities
from aibom.identity import declared_fields, is_line_hash
from aibom.inventory import Inventory
from aibom.mcp_manifest import McpChange, McpManifest, compare_mcp
from aibom.models.entities import Entity, Model, Package, Prompt, RelationshipType, Tool
from aibom.policy import production_view, unanalyzed_code
from aibom.service import ScanResult

ADDED, REMOVED, CHANGED = "added", "removed", "changed"
UNCHANGED, UNCONFIRMED = "unchanged", "unconfirmed"

#: Places kept per item and side; ``evidence_total`` has the real number.
MAX_EVIDENCE = 20
_MAX_VALUE = 200

# What an item depends on being read, next to the files it cites.
_AGENTS, _IDENTITY, _MCP, _MCP_LIST = "agents", "identity", "mcp", "mcp:list"


class ItemChange(BaseModel):
    """One difference in something that both revisions have."""

    title: str
    tool: str | None = None
    before: list[str] = Field(default_factory=list)
    after: list[str] = Field(default_factory=list)
    confirmed: bool = True
    before_evidence: list[SecEvidence] = Field(default_factory=list)
    after_evidence: list[SecEvidence] = Field(default_factory=list)


class GraphSide(BaseModel):
    """An item as one revision has it."""

    label: str
    entity_id: str | None = Field(default=None, description="Its id in that revision's inventory.")
    evidence: list[SecEvidence] = Field(default_factory=list)
    evidence_total: int = 0


class _Item(BaseModel):
    id: str = Field(description="Holds no line number.")
    type: str
    change: str = Field(description="added | removed | changed | unchanged | unconfirmed")
    reason: str | None = Field(default=None, description="For unconfirmed: what was not read.")
    changes: list[ItemChange] = Field(default_factory=list)
    before: GraphSide | None = None
    after: GraphSide | None = None


class ChangeNode(_Item):
    """A component, an agent, an identity or an MCP server."""

    label: str
    provider: str | None = None
    severity: str | None = Field(default=None, description="Worst finding, candidate first.")
    notes: list[str] = Field(default_factory=list, description="What is not known about it.")


class ChangeEdge(_Item):
    """A relation, from the one that uses to the one that is used."""

    source: str
    target: str


class ChangeGraph(BaseModel):
    """Both revisions in one graph."""

    status: str = Field(
        description="changed | review_required | no_change | no_change_found (something could "
        "not be read, on both sides alike)"
    )
    nodes: list[ChangeNode] = Field(default_factory=list)
    edges: list[ChangeEdge] = Field(default_factory=list)
    node_counts: dict[str, int] = Field(default_factory=dict)
    edge_counts: dict[str, int] = Field(default_factory=dict)
    incomplete: dict[str, list[str]] = Field(
        default_factory=dict, description="Per side, what could not be read."
    )
    source_url_templates: dict[str, str | None] = Field(
        default_factory=dict, description="Per side, where a cited file and line can be opened."
    )


class Revision(BaseModel):
    """What is known about one revision.  A string is the reason why there is none."""

    model_config = {"arbitrary_types_allowed": True}

    scan: ScanResult
    agents: AgentSecurityReport | str
    mcp: McpManifest | str | None = None


def compare_graphs(baseline: Revision, candidate: Revision) -> ChangeGraph:
    """Lay two revisions over each other."""
    return _Join(baseline, candidate).run()


def one_revision(revision: Revision) -> _Side:
    """The same joined map for one revision, with every package and every place."""
    return _Join(revision, None).joined()


# -- one side ------------------------------------------------------------------------


class Fact(BaseModel):
    """Something in one revision, before the other one is looked at."""

    type: str
    label: str
    entity_id: str | None = None
    provider: str | None = None
    severity: str | None = None
    #: named, but its definition was not found
    unresolved: bool = False
    #: compared between the revisions; None is a value that is not known
    values: dict[str, list[str] | None] = Field(default_factory=dict)
    notes: list[str] = Field(default_factory=list)
    evidence: list[SecEvidence] = Field(default_factory=list)
    #: code without which it would not be known, although it does not say so itself
    through: list[SecEvidence] = Field(default_factory=list)
    scopes: set[str] = Field(default_factory=set)


_EdgeKey = tuple[str, str, str]


class _Side:
    def __init__(self, revision: Revision) -> None:
        self.revision = revision
        self.view: Inventory = production_view(revision.scan.inventory)
        self.entities: dict[str, Entity] = {entity.id: entity for entity in self.view.entities}
        self.missed = unanalyzed_code(revision.scan.inventory)
        report = revision.agents
        self.report = report if isinstance(report, AgentSecurityReport) else None
        self.profiles: list[AgentProfile] = agent_capabilities(self.view, self.report)
        self.keys: dict[str, str] = {}
        #: agent id in the security report -> node key
        self.records: dict[str, str] = {}
        #: scope -> why it says nothing about what is not there
        self.unread: dict[str, str] = {}
        #: the same, for what is often not stated and so is no sign of a failed reading
        self.silent: dict[str, str] = {}
        self.nodes: dict[str, Fact] = {}
        self.edges: dict[_EdgeKey, Fact] = {}

    def node(self, key: str, fact: Fact) -> str:
        known = self.nodes.setdefault(key, fact)
        if known is not fact:
            _extend(known.evidence, fact.evidence)
            _extend(known.notes, fact.notes)
            _extend(known.through, fact.through)
            known.scopes |= fact.scopes
        return key

    def edge(
        self,
        source: str,
        kind: str,
        target: str,
        evidence: list[SecEvidence],
        *,
        scopes: Iterable[str] = (),
        values: dict[str, list[str] | None] | None = None,
    ) -> None:
        if source not in self.nodes or target not in self.nodes:
            return
        known = self.edges.setdefault((source, kind, target), Fact(type=kind, label=kind))
        known.scopes |= set(scopes)
        for name, items in (values or {}).items():
            known.values[name] = sorted({*(known.values.get(name) or []), *(items or [])})
        _extend(known.evidence, evidence)
        _extend(known.through, self.nodes[source].through)

    def why_absent(self, fact: Fact) -> str | None:
        """Why this side could miss something that the other one has."""
        if missed_evidence([*fact.evidence, *fact.through], self.missed):
            return "a file that has it on the other side could not be analyzed"
        reasons = self.silent | self.unread
        return next((reasons[scope] for scope in sorted(fact.scopes) if scope in reasons), None)


# -- both sides ----------------------------------------------------------------------


class _Join:
    def __init__(self, baseline: Revision, candidate: Revision | None) -> None:
        before = _Side(baseline)
        #: one revision alone is both sides, so nothing differs
        self.sides = (before, before if candidate is None else _Side(candidate))
        #: node key -> changes that another comparison found
        self.found: dict[str, list[ItemChange]] = defaultdict(list)
        #: (server key, tool name) -> the tool in that server's code
        self.in_code: dict[tuple[str, str], str] = {}

    def joined(self) -> _Side:
        self._scopes()
        self._inventory()
        self._agents()
        self._mcp_servers()
        return self.sides[0]

    def run(self) -> ChangeGraph:
        self.joined()
        nodes = self._nodes()
        edges = self._edges({node.id: node for node in nodes})
        changes = {item.change for item in [*nodes, *edges]}
        before, after = self.sides
        incomplete = {"baseline": _incomplete(before), "candidate": _incomplete(after)}
        if changes & {ADDED, REMOVED, CHANGED}:
            status = "changed"
        elif UNCONFIRMED in changes:
            status = "review_required"
        else:
            status = "no_change_found" if any(incomplete.values()) else "no_change"
        return ChangeGraph(
            status=status,
            nodes=nodes,
            edges=edges,
            node_counts=_counts(nodes),
            edge_counts=_counts(edges),
            incomplete=incomplete,
            source_url_templates={
                name: side.revision.scan.inventory.metadata.source_url_template
                for name, side in zip(("baseline", "candidate"), self.sides, strict=True)
            },
        )

    def _scopes(self) -> None:
        for side, other in (self.sides, self.sides[::-1]):
            if side.report is None or other.report is None:
                # Without it, the same agent is known by less, so neither side can
                # say that an agent of the other one is new.
                side.unread[_AGENTS] = "the agents of one revision could not be analyzed"
            elif other.report.scope.manifest and not side.report.scope.manifest:
                side.unread[_IDENTITY] = "the revision has no identity manifest"
            manifest = side.revision.mcp
            if isinstance(manifest, str):
                side.unread[_MCP] = "the MCP manifest could not be read"
            elif manifest is None:
                if other.revision.mcp is not None:
                    side.unread[_MCP] = "the revision has no MCP manifest"
            else:
                if manifest.status != "complete":
                    side.unread[_MCP_LIST] = "the recorded list of MCP servers is partial"
                for server in manifest.servers:
                    if not server.complete:
                        side.unread[f"{_MCP}:{server.name}"] = (
                            "the tools of the MCP server were not retrieved completely"
                        )

    # -- components ------------------------------------------------------------------

    def _inventory(self) -> None:
        scans = [side.revision.scan for side in self.sides]
        shared = shared_names(*scans)
        drawn: set[str] = set()
        for side, scan in zip(self.sides, scans, strict=True):
            side.keys = {
                entity_id: _key(*key) for entity_id, key in component_keys(scan, shared).items()
            }
            side.keys |= {
                slot.prompt.id: _key("prompt", slot.anchor) for slot in prompt_slots(side.view)
            }
            # A plain package that only one side draws, because of a finding, is
            # still in the other one.
            flagged = set(worst_severities(scan.findings))
            drawn |= {side.keys[e.id] for e in drawn_entities(side.view, flagged)}
        if self.sides[0] is self.sides[1]:
            drawn = set(self.sides[0].keys.values())
        for side, scan in zip(self.sides, scans, strict=True):
            worst = worst_severities(scan.findings)
            for entity in side.view.entities:
                if side.keys[entity.id] not in drawn:
                    continue
                if isinstance(entity, Prompt):
                    key = side.keys[entity.id]
                    if entity.tools_unresolved:
                        side.unread[f"{key}:{RelationshipType.INVOKES.value}"] = (
                            "some tools of the call could not be read from the code"
                        )
                    if not entity.model_refs:
                        side.silent[f"{key}:{RelationshipType.FLOWS_TO.value}"] = (
                            "the model of the call is not known"
                        )
                severity = worst.get(entity.id)
                side.node(
                    side.keys[entity.id],
                    Fact(
                        type=entity.type.value,
                        label=entity.name,
                        entity_id=entity.id,
                        provider=entity.provider_key(),
                        severity=severity.value if severity else None,
                        values=_values(entity),
                        evidence=as_security_evidence(entity.source_evidence),
                    ),
                )
            for relation in side.view.relationships:
                source, target = (
                    side.keys.get(relation.source_id),
                    side.keys.get(relation.target_id),
                )
                prompt = side.entities.get(relation.source_id)
                scopes: set[str] = set()
                if isinstance(prompt, Prompt) and source:
                    scopes = {f"{source}:{relation.relationship.value}"}
                if source and target:
                    side.edge(
                        source,
                        relation.relationship.value,
                        target,
                        as_security_evidence(relation.source_evidence),
                        scopes=scopes,
                    )

    # -- agents ----------------------------------------------------------------------

    def _agents(self) -> None:
        before, after = self.sides
        labels: tuple[dict[str, str], dict[str, str]] = ({}, {})
        pairs = match_agents(
            *([p for p in side.profiles if p.kind == "agent"] for side in self.sides)
        )
        used: set[str] = set()
        matched: list[tuple[str, tuple[AgentProfile | None, AgentProfile | None]]] = []
        for pair in pairs:
            known = pair[1] or pair[0]
            assert known is not None
            key = _key("agent", known.file, known.symbol or known.name or "")
            number = 1
            while key in used:  # unnamed agents of one file, in their stable order
                number += 1
                key = _key("agent", known.file, known.symbol or known.name or "", str(number))
            used.add(key)
            matched.append((key, pair))
            for side, profile, by_label in zip(self.sides, pair, labels, strict=True):
                if profile is not None:
                    by_label[profile.label] = key
                    if profile.record_id:
                        side.records[profile.record_id] = key
                    side.node(key, self._agent_fact(side, profile))
        for key, pair in matched:
            # A tool whose code only one revision has is still the same tool.
            defined = {
                tool.name: side.keys[tool.tool_id]
                for side, profile in zip(self.sides, pair, strict=True)
                for tool in (profile.tools if profile is not None else [])
                if tool.tool_id is not None
            }
            for side, profile in zip(self.sides, pair, strict=True):
                if profile is not None:
                    self._agent_edges(side, key, profile, defined)
        if before.report is None or after.report is None:
            return
        report = compare_capabilities(before.view, after.view, before.report, after.report)
        for change in report.changes:
            owner = labels[1].get(change.agent) or labels[0].get(change.agent)
            if owner is None and change.agent.startswith("MCP server "):
                name = "mcp-server@" + change.agent.removeprefix("MCP server ")
                owner = _key("service", name.lower())
            if owner is not None:
                self.found[owner].append(_from_change(change))

    @staticmethod
    def _agent_fact(side: _Side, profile: AgentProfile) -> Fact:
        notes = [gap.detail or gap.reason for gap in profile.gaps]
        if profile.model_unresolved:
            notes.append("its model could not be read from the code")
        elif not profile.models:
            notes.append("the code states no model for it")
        identity: list[str] | None = None
        if side.report is not None and side.report.scope.manifest:
            identity = [
                agent.identity_id or "not stated"
                for agent in side.report.agents
                if agent.id == profile.record_id
            ]
        return Fact(
            type="agent",
            label=profile.label,
            notes=notes,
            values={
                "model": None if profile.model_unresolved else profile.models or ["not stated"],
                "runs_as": identity,
            },
            evidence=list(profile.evidence),
            through=list(profile.evidence),
            scopes={_AGENTS},
        )

    def _agent_edges(
        self, side: _Side, key: str, profile: AgentProfile, defined: dict[str, str]
    ) -> None:
        for gap in profile.gaps:
            side.unread[f"{key}:{gap.via}"] = gap.detail or gap.reason
        if profile.model_unresolved:
            side.unread[f"{key}:model"] = "the model could not be read from the code"
        for prompt_id in profile.prompt_ids:
            side.edge(key, "uses_prompt", side.keys[prompt_id], profile.evidence, scopes={_AGENTS})
        for name in profile.models:
            target = self._model(side, name, profile)
            side.edge(
                key, "uses_model", target, profile.evidence, scopes={_AGENTS, f"{key}:model"}
            )
        for tool in profile.tools:
            if tool.via == "delegation":
                continue
            scopes = {_AGENTS, f"{key}:{tool.via}"}
            values: dict[str, list[str] | None] = {"access": [tool.via]}
            if tool.approval:
                values["approval"] = [tool.approval]
            if tool.tool_id is not None:
                target = side.keys[tool.tool_id]
            else:
                notes = [] if tool.resolved else ["its code was not found"]
                target = side.node(
                    defined.get(tool.name) or _key("tool", key, tool.name),
                    Fact(type="tool", label=tool.name, notes=notes, unresolved=not tool.resolved,
                          evidence=tool.evidence or list(profile.evidence), scopes=scopes),
                )
            side.edge(
                key, "invokes", target, profile.evidence, scopes=scopes,
                values=values,
            )
        if side.report is None or profile.record_id is None:
            return
        record = next(a for a in side.report.agents if a.id == profile.record_id)
        self._identity(side, key, record.id, record.identity_id)
        for delegation in side.report.delegations:
            child = side.records.get(delegation.child_id or "")
            if delegation.parent_id == record.id and child is not None:
                side.edge(
                    key, "delegates_to", child, delegation.evidence,
                    scopes={_AGENTS, f"{key}:delegation"},
                    values={"mechanism": [delegation.mechanism]},
                )

    @staticmethod
    def _model(side: _Side, name: str, profile: AgentProfile) -> str:
        """The model of that name; of two providers' models the one in the agent's file."""
        named = [e for e in side.view.entities if isinstance(e, Model) and e.name == name]
        here = [e for e in named if any(v.file == profile.file for v in e.source_evidence)]
        for models in (named, here):
            if len(models) == 1:
                return side.keys[models[0].id]
        note = (
            "two providers have a model of this name, and the code does not say which is meant"
            if named else "only the agent's constructor names it"
        )
        return side.node(
            _key("model", name.lower(), "of an agent"),
            Fact(type="model", label=name, notes=[note], evidence=list(profile.evidence),
                  scopes={_AGENTS}),
        )

    @staticmethod
    def _identity(side: _Side, key: str, record_id: str, identity_id: str | None) -> None:
        if identity_id is None or side.report is None:
            side.nodes[key].notes.append("no identity manifest entry says what it runs as")
            return
        evidence = [
            item
            for edge in side.report.edges
            if edge.kind == "RUNS_AS" and edge.source == record_id and edge.target == identity_id
            for item in edge.evidence
        ]
        target = side.node(
            _key("identity", identity_id),
            Fact(type="identity", label=identity_id, evidence=list(evidence),
                  through=list(side.nodes[key].evidence),
                  scopes={_AGENTS, _IDENTITY}),
        )
        side.edge(key, "runs_as", target, evidence, scopes={_AGENTS, _IDENTITY})

    # -- MCP servers -----------------------------------------------------------------

    def _mcp_servers(self) -> None:
        names: dict[str, str] = {}
        started: dict[str, tuple[str, SecEvidence]] = {}
        for side in self.sides:
            for source, kind, server_key in side.edges:
                entity = side.entities.get(side.nodes[source].entity_id or "")
                if kind == "served_by" and isinstance(entity, Tool):
                    self.in_code.setdefault((server_key, entity.tool_name), source)
        for side in self.sides:
            if side.report is None:
                continue
            files = {server.id: server for server in side.report.mcp_servers}
            for server in side.report.mcp_servers:
                key = _key("service", f"mcp-server@{server.file}".lower())
                if key in side.nodes:
                    self._identity(side, key, server.id, server.identity_id)
            for connection in side.report.mcp_connections:
                known = files.get(connection.server_id or "")
                if known is not None:
                    names[connection.server_label] = _key(
                        "service", f"mcp-server@{known.file}".lower()
                    )
                    started[connection.server_label] = (
                        connection.transport,
                        SecEvidence(file=known.file, kind="ast"),
                    )
        for side in self.sides:
            for connection in side.report.mcp_connections if side.report else []:
                label = connection.server_label
                transport, code = started.get(label, (None, None))
                # Of a server whose file could not be read, only the name is left.
                same = connection.server_id is not None or (
                    code is not None
                    and transport == connection.transport
                    and missed_evidence([code], side.missed)
                )
                self._connection(side, connection, names.get(label) if same else None)
        for side in self.sides:
            self._recorded(side, names)
        manifests = [side.revision.mcp for side in self.sides]
        if all(isinstance(item, McpManifest) for item in manifests):
            before, after = (m if isinstance(m, McpManifest) else None for m in manifests)
            for change in compare_mcp(before, after).changes:
                # Coming and going is what the graph itself shows.
                if change.server is None or change.kind.endswith(("_added", "_removed")):
                    continue
                owner = names.get(change.server) or _key("mcp_server", change.server)
                tool = self._recorded_tool(owner, change.tool) if change.tool else None
                in_both = tool and all(tool in side.nodes for side in self.sides)
                self.found[tool if tool and in_both else owner].append(_from_change(change))

    def _connection(
        self, side: _Side, connection: McpConnectionRecord, in_code: str | None
    ) -> None:
        if side.report is None or connection.client_kind != "agent":
            return
        source = side.records.get(connection.client_ref)
        if source is None:
            return
        target = in_code or _key("mcp_server", connection.server_label)
        if target not in side.nodes:
            side.node(
                target,
                Fact(type="mcp_server", label=connection.server_label,
                      unresolved=in_code is not None,
                      evidence=list(connection.evidence), scopes={_AGENTS}),
            )
        side.edge(
            source, "connects_to", target, connection.evidence,
            scopes={_AGENTS, f"{source}:mcp"}, values={"transport": [connection.transport]},
        )

    def _recorded(self, side: _Side, names: dict[str, str]) -> None:
        manifest = side.revision.mcp
        if not isinstance(manifest, McpManifest):
            return
        for index, server in enumerate(manifest.servers):
            at = SecEvidence(file=manifest.display, pointer=f"/servers/{index}", kind="manifest")
            scopes = {_MCP, _MCP_LIST}
            owner = names.get(server.name)
            if owner is None or owner not in side.nodes:
                owner = side.node(
                    _key("mcp_server", server.name),
                    Fact(type="mcp_server", label=server.name, evidence=[at], scopes=scopes),
                )
            if not server.complete:
                side.nodes[owner].notes.append("its tools were not retrieved completely")
            scopes = scopes | {f"{_MCP}:{server.name}"}
            for number, tool in enumerate(server.tools):
                place = SecEvidence(
                    file=manifest.display, pointer=f"/servers/{index}/tools/{number}",
                    kind="manifest",
                )
                target = side.node(
                    self._recorded_tool(owner, tool.name),
                    Fact(type="tool", label=tool.name, evidence=[place], scopes=scopes),
                )
                side.edge(target, "served_by", owner, [place], scopes=scopes)

    def _recorded_tool(self, server: str, name: str) -> str:
        """The tool in the server's code, if that is in the repository."""
        return self.in_code.get((server, name)) or _key("tool", server, name)

    # -- the result ------------------------------------------------------------------

    def _nodes(self) -> list[ChangeNode]:
        nodes: list[ChangeNode] = []
        before, after = self.sides
        for key in before.nodes.keys() | after.nodes.keys():
            old, new = before.nodes.get(key), after.nodes.get(key)
            known = old if old and new and new.unresolved else new or old
            assert known is not None
            change, reason, changes = self._judge(old, new, self.found.get(key, []))
            nodes.append(
                ChangeNode(
                    id=key,
                    type=known.type,
                    label=known.label,
                    provider=known.provider,
                    severity=known.severity,
                    notes=known.notes,
                    change=change,
                    reason=reason,
                    changes=changes,
                    before=_shown(old),
                    after=_shown(new),
                )
            )
        return sorted(nodes, key=lambda n: (n.type, n.label.lower(), n.id))

    def _edges(self, nodes: dict[str, ChangeNode]) -> list[ChangeEdge]:
        edges: list[ChangeEdge] = []
        before, after = self.sides
        for key in before.edges.keys() | after.edges.keys():
            source, kind, target = key
            old, new = before.edges.get(key), after.edges.get(key)
            change, reason, changes = self._judge(old, new, [])
            if change in {ADDED, REMOVED}:
                # Nothing is known about the relations of an end that may be there.
                lacking = before if change == ADDED else after
                for end in (source, target):
                    fact = lacking.nodes.get(end)
                    if nodes[end].change == UNCONFIRMED and (fact is None or fact.unresolved):
                        change, reason = UNCONFIRMED, nodes[end].reason
            edges.append(
                ChangeEdge(
                    id="rel:" + _digest(key),
                    type=kind,
                    source=source,
                    target=target,
                    change=change,
                    reason=reason,
                    changes=changes,
                    before=_shown(old),
                    after=_shown(new),
                )
            )
        order = {key: number for number, key in enumerate(nodes)}
        return sorted(edges, key=lambda e: (order[e.source], e.type, order[e.target]))

    def _judge(
        self, old: Fact | None, new: Fact | None, found: list[ItemChange]
    ) -> tuple[str, str | None, list[ItemChange]]:
        before, after = self.sides
        if old is None or new is None:
            known, other, change = (new, before, ADDED) if old is None else (old, after, REMOVED)
            assert known is not None
            reason = other.why_absent(known)
            return (change, None, []) if reason is None else (UNCONFIRMED, reason, [])
        if old.unresolved != new.unresolved:
            return UNCONFIRMED, "its code was found in one revision only", []
        # Part of what it says may be in a file that one side could not read.
        places = [*old.evidence, *new.evidence]
        partly = missed_evidence(places, before.missed) or missed_evidence(places, after.missed)
        changes = [
            ItemChange(
                title=name.replace("_", " ").capitalize(),
                before=old.values[name] or [],
                after=new.values[name] or [],
                confirmed=not partly,
            )
            for name in old.values
            if name in new.values
            and old.values[name] != new.values[name]
            and old.values[name] is not None
            and new.values[name] is not None
        ] + found
        if not changes:
            return UNCHANGED, None, []
        if any(change.confirmed for change in changes):
            return CHANGED, None, changes
        return UNCONFIRMED, "a part of it could not be read in one revision", changes


# -- helpers -------------------------------------------------------------------------


def _digest(parts: Iterable[str]) -> str:
    return hashlib.sha256("\x1f".join(parts).encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _key(kind: str, *parts: str) -> str:
    return f"{kind}:{_digest((kind, *parts))}"


def _extend(into: list[Any], items: Iterable[Any]) -> None:
    def same(item: Any) -> Any:
        return tuple(item.__dict__.values()) if isinstance(item, SecEvidence) else item

    seen = {same(item) for item in into}
    for item in items:
        if same(item) not in seen:
            seen.add(same(item))
            into.append(item)


def _text(value: object) -> str:
    text = str(value)
    return text if len(text) <= _MAX_VALUE else text[: _MAX_VALUE - 1] + "…"


def _values(entity: Entity) -> dict[str, list[str] | None]:
    """The declared content, as the component comparison sees it."""
    if isinstance(entity, Prompt):
        known = entity.content_hash is not None and not is_line_hash(entity)
        return {
            "text": [f"sha256:{(entity.content_hash or '')[:12]}"] if known else None,
            "input": [
                f"{entity.source_kind or 'unknown source'} (untrusted)"
                if entity.user_controlled
                else "no untrusted input proven"
            ],
        }
    fields: dict[str, Any] = declared_fields(entity)
    if isinstance(entity, Package):
        fields = {"version": entity.version, **fields}
    values: dict[str, list[str] | None] = {}
    for name, value in fields.items():
        items = value if isinstance(value, list) else [] if value is None else [value]
        values[name] = [_text(item) for item in items]
    return values


def _from_change(change: CapabilityChange | McpChange) -> ItemChange:
    return ItemChange(
        title=change.title,
        tool=change.tool,
        before=change.before,
        after=change.after or getattr(change, "details", []),
        confirmed=change.confirmed,
        before_evidence=change.before_evidence[:MAX_EVIDENCE],
        after_evidence=change.after_evidence[:MAX_EVIDENCE],
    )


def _shown(fact: Fact | None) -> GraphSide | None:
    if fact is None:
        return None
    return GraphSide(
        label=fact.label,
        entity_id=fact.entity_id,
        evidence=fact.evidence[:MAX_EVIDENCE],
        evidence_total=len(fact.evidence),
    )


def _counts(items: Iterable[_Item]) -> dict[str, int]:
    counts = dict.fromkeys((ADDED, REMOVED, CHANGED, UNCONFIRMED, UNCHANGED), 0)
    for item in items:
        counts[item.change] += 1
    return counts


def _incomplete(side: _Side) -> list[str]:
    return [f"{path}: not analyzed" for path in side.missed] + sorted(set(side.unread.values()))
