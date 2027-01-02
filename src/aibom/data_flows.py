"""Where classified data can go: agent, destination, and the controls in between.

The agents, their tools and MCP servers come from :mod:`aibom.capability`, the
classification from ``aibom-data.yaml``.  Three things are kept apart:

* that data *can* be sent: an agent that reads it also has a way out (its model provider,
  a tool that sends, an MCP server).  The code shows both ends, not the value in between;
* that it *was* sent: only a record that the project supplies can show that;
* whether a control is in place, is known to be missing, or is not confirmed.

Nothing is executed and nothing is contacted.
"""

from __future__ import annotations

import ast
import ipaddress
import re
import warnings
from collections import defaultdict, deque
from collections.abc import Iterable
from datetime import date
from pathlib import Path
from urllib.parse import urlsplit

from pydantic import BaseModel, Field

from aibom.agent_security.models import AgentSecurityReport, SecEvidence, Verdict
from aibom.agent_security.safeio import InputError, read_bounded, safe_path
from aibom.capability import (
    AgentProfile,
    Capability,
    Effect,
    TargetScope,
    ToolProfile,
    agent_capabilities,
    as_security_evidence,
)
from aibom.data_manifest import (
    DEFAULT_DATA_MANIFEST,
    DESTINATION_APPROVAL,
    HUMAN_APPROVAL,
    DataManifest,
    DataSet,
    DestinationDefinition,
)
from aibom.models.entities import Model, Prompt, Service, Tool
from aibom.policy import production_view, unanalyzed_code
from aibom.service import ScanResult

# Whether the code allows the transmission.
POSSIBLE, ASSUMED, DENIED, NOT_FOUND = "possible", "assumed", "denied_by_policy", "not_found"
IN_PLACE, MISSING, NOT_CONFIRMED = "in_place", "missing", "not_confirmed"

MAX_FLOWS = 1000
_MAX_SOURCE = 1_000_000
_REMOTE = {"streamable_http", "sse", "http", "hosted"}
#: Their models often run where the code runs.
_OFTEN_LOCAL = {"huggingface", "ollama", "local"}


class FlowStep(BaseModel):
    text: str
    evidence: list[SecEvidence] = Field(default_factory=list)
    assumption: str | None = None


class ControlResult(BaseModel):
    kind: str
    state: str = Field(
        description="in_place (with evidence) | missing (known not to be there) | not_confirmed "
        "(nothing shows either)"
    )
    required: bool = False
    reason: str
    evidence: list[SecEvidence] = Field(default_factory=list)


class Observed(BaseModel):
    """Whether a supplied record shows the transmission."""

    state: str = Field(
        default="not_recorded",
        description="recorded | not_recorded. not_recorded does not mean that nothing was sent.",
    )
    last_seen: date | None = None
    note: str | None = None
    evidence: list[SecEvidence] = Field(default_factory=list)


class DataFlow(BaseModel):
    """One kind of data, one agent, one destination."""

    data: str
    classification: str
    agent: str | None = Field(default=None, description="Null: only a record shows it.")
    destination: str
    external: bool | None = None
    sending: str = Field(
        description="possible | assumed (a step is not shown by the code) | denied_by_policy | "
        "not_found (no path in the code, only a record)"
    )
    steps: list[FlowStep] = Field(default_factory=list)
    observed: Observed = Field(default_factory=Observed)
    controls: list[ControlResult] = Field(default_factory=list)


class Destination(BaseModel):
    """A way out that the code has, whether or not classified data reaches it."""

    id: str
    kind: str = Field(description="model_provider | host | operation | mcp_server | resource | "
                                  "mcp_clients | unknown")
    host: str | None = None
    external: bool | None = Field(default=None, description="Null: not stated.")
    declared: bool = Field(default=False, description="The manifest has it.")
    agents: list[str] = Field(default_factory=list)
    evidence: list[SecEvidence] = Field(default_factory=list)


class OpenPoint(BaseModel):
    subject: str
    reason: str
    evidence: list[SecEvidence] = Field(default_factory=list)


class DataFlowReport(BaseModel):
    status: str = Field(
        description="missing_control | not_confirmed | no_open_control | no_flow_found | "
        "not_classified (there is no data manifest)"
    )
    complete: bool
    as_of: date | None = Field(default=None, description="The day approvals were judged for.")
    flows: list[DataFlow] = Field(default_factory=list)
    destinations: list[Destination] = Field(default_factory=list)
    counts: dict[str, int] = Field(default_factory=dict)
    not_known: list[OpenPoint] = Field(default_factory=list)
    incomplete: list[str] = Field(default_factory=list)
    flows_left_out: int = Field(default=0, description="Over the limit of the report.")
    source_url_template: str | None = None


def data_flows(
    scan: ScanResult,
    agents: AgentSecurityReport | str,
    manifest: DataManifest | None,
    root: str | Path,
    *,
    as_of: date | None = None,
    display: str = DEFAULT_DATA_MANIFEST,
) -> DataFlowReport:
    """Join classified data, agents, destinations and controls.

    ``as_of`` is the day for which an approval must still be valid; default: the scan's.
    """
    return _Flows(scan, agents, manifest, Path(root), as_of, display).run()


# -- internals -------------------------------------------------------------------------


class _Exit(BaseModel):
    """One way out of an agent."""

    id: str
    kind: str
    provider: str | None = None
    host: str | None = None
    operation: str | None = None
    server: str | None = None
    resource: str | None = None
    step: FlowStep
    denied: bool = False
    #: of the tool that sends; the model provider has none
    gate: list[str | None] = Field(default_factory=list)
    gate_evidence: list[SecEvidence] = Field(default_factory=list)


class _Entry(BaseModel):
    """One way in which an agent gets data."""

    step: FlowStep
    denied: bool = False
    gate: list[str | None] = Field(default_factory=list)
    gate_evidence: list[SecEvidence] = Field(default_factory=list)


class _Flows:
    def __init__(
        self, scan: ScanResult, agents: AgentSecurityReport | str,
        manifest: DataManifest | None, root: Path, as_of: date | None, display: str,
    ) -> None:
        self.scan = scan
        self.report = agents if isinstance(agents, AgentSecurityReport) else None
        self.manifest = manifest or DataManifest(schema_version=1)
        self.supplied = manifest is not None
        self.root = root.resolve() if root.is_dir() else root.resolve().parent
        self.display = display
        self.as_of = as_of or _day(scan.inventory.metadata.created_at)
        view = production_view(scan.inventory)
        self.entities = {entity.id: entity for entity in view.entities}
        self.profiles = agent_capabilities(view, self.report)
        self.sites = _Sites(self.root)
        self.not_known: list[OpenPoint] = []
        self.incomplete = [f"{path}: not analyzed" for path in unanalyzed_code(scan.inventory)]
        if isinstance(agents, str):
            self.incomplete.append(f"agents: {agents}")

    def run(self) -> DataFlowReport:
        exits = {profile.label: self._exits(profile) for profile in self.profiles}
        reached = self._reachable()
        flows: list[DataFlow] = []
        for number, data in enumerate(self.manifest.data):
            found = False
            entries = {p.label: self._entries(p, data) for p in self.profiles}
            has: dict[str, list[_Entry]] = defaultdict(list)
            for label, own in entries.items():
                for entry in own:
                    for target, steps in reached[label].items():
                        has[target].append(_through(entry, steps))
            for profile in self.profiles:
                known = has[profile.label]
                if not known:
                    continue
                found = True
                by_place: dict[str, list[_Exit]] = defaultdict(list)
                for way in exits[profile.label]:
                    by_place[self._place(way)].append(way)
                flows += [
                    self._flow(data, profile, place, known, ways)
                    for place, ways in sorted(by_place.items())
                ]
                if profile.kind == "agent" and not any(
                    way.kind == "model_provider" for way in exits[profile.label]
                ):
                    self._open(f"{data.id}: {profile.label}", "it is not known which provider "
                               "its model calls send the data to", profile.evidence)
            if not found:
                self._open(data.id, "nothing in the code was found that gives it to an agent",
                           [self._cite("data", number)])
        flows = self._observed(flows)
        for profile in self.profiles:
            for gap in profile.gaps:
                self._open(profile.label, gap.detail or gap.reason, gap.evidence)
            for tool in profile.tools:
                if not tool.resolved:
                    self._open(f"{profile.label}: {tool.name}", "the code of the tool was not "
                               "found, so it is not known what it reads or sends",
                               tool.evidence or profile.evidence)
        return self._report(flows, exits)

    def _report(self, flows: list[DataFlow], exits: dict[str, list[_Exit]]) -> DataFlowReport:
        flows.sort(key=lambda f: (f.data, f.agent or "", f.destination))
        open_controls = [
            c for f in flows if f.sending != DENIED for c in f.controls if c.required
        ]
        if not self.supplied:
            status = "not_classified"
        elif not flows:
            status = "no_flow_found"
        elif any(control.state == MISSING for control in open_controls):
            status = "missing_control"
        elif any(control.state == NOT_CONFIRMED for control in open_controls):
            status = "not_confirmed"
        else:
            status = "no_open_control"
        counts = {name: sum(f.sending == name for f in flows)
                  for name in (POSSIBLE, ASSUMED, DENIED, NOT_FOUND)}
        counts["recorded"] = sum(f.observed.state == "recorded" for f in flows)
        counts["controls_missing"] = sum(c.state == MISSING for c in open_controls)
        counts["controls_not_confirmed"] = sum(c.state == NOT_CONFIRMED for c in open_controls)
        return DataFlowReport(
            status=status,
            complete=not (self.not_known or self.incomplete or len(flows) > MAX_FLOWS),
            as_of=self.as_of,
            flows=flows[:MAX_FLOWS],
            flows_left_out=max(0, len(flows) - MAX_FLOWS),
            destinations=self._destinations(exits),
            counts=counts,
            not_known=self.not_known,
            incomplete=self.incomplete,
            source_url_template=self.scan.inventory.metadata.source_url_template,
        )

    def _open(self, subject: str, reason: str, evidence: list[SecEvidence]) -> None:
        point = OpenPoint(subject=subject, reason=reason, evidence=evidence[:5])
        if point not in self.not_known:
            self.not_known.append(point)

    def _cite(self, section: str, number: int) -> SecEvidence:
        return SecEvidence(file=self.display, pointer=f"/{section}/{number}", kind="manifest")

    # -- how an agent gets data --------------------------------------------------------

    def _entries(self, profile: AgentProfile, data: DataSet) -> list[_Entry]:
        entries: list[_Entry] = []
        for tool in profile.tools:
            if tool.via == "delegation":
                continue
            if any(self._is_tool(tool, reference) for reference in data.tools):
                entries.append(_entry(tool, f"{tool.name} returns {data.id} (stated)",
                                      tool.evidence or profile.evidence))
                continue
            for capability in tool.capabilities:
                if capability.effect is not Effect.READ or not data.resources:
                    continue
                step = self._reads(profile, tool, capability, data)
                if step is not None:
                    entry = _entry(tool, "", [])
                    entry.step, entry.denied = step, _denied(capability)
                    entries.append(entry)
        for connection in self.report.mcp_connections if self.report else []:
            if connection.client_ref == profile.record_id and (
                connection.server_label in data.mcp_servers
            ):
                entries.append(
                    _Entry(
                        step=FlowStep(
                            text=f"MCP server {connection.server_label} returns {data.id} (stated)",
                            evidence=connection.evidence,
                        ),
                        gate=[_connection_gate(connection.approval)],
                        gate_evidence=connection.evidence,
                    )
                )
        for prompt_id in profile.prompt_ids:
            prompt = self.entities.get(prompt_id)
            if isinstance(prompt, Prompt) and any(
                item.file in data.prompts for item in prompt.source_evidence
            ):
                entries.append(
                    _Entry(step=FlowStep(text=f"the prompt contains {data.id} (stated)",
                                         evidence=as_security_evidence(prompt.source_evidence)))
                )
        return entries

    def _is_tool(self, tool: ToolProfile, reference: str) -> bool:
        file, _, name = reference.rpartition(":")
        if tool.name != name:
            return False
        entity = self.entities.get(tool.tool_id or "")
        cited = entity.source_evidence if isinstance(entity, Tool) else tool.evidence
        places = {item.file for item in cited}
        places |= {item.file for c in tool.capabilities for item in c.evidence}
        return file in places

    def _reads(
        self, profile: AgentProfile, tool: ToolProfile, capability: Capability, data: DataSet
    ) -> FlowStep | None:
        target = capability.target
        if target.value is None:
            service = capability.operation.partition(":")[0]
            if any(r.split(":")[2:3] == [service] or r == "*" for r in data.resources):
                self._open(
                    f"{data.id}: {profile.label}",
                    f"{tool.name} calls {capability.operation} on a target that the code does "
                    "not show, so it may read this data", capability.evidence,
                )
            return None
        if not any(_overlap(target.value, resource) for resource in data.resources):
            return None
        # "At most demo-orders/*" is certain if all of that is this data.
        inside = any(_overlap(r, target.value, literal=True) for r in data.resources)
        why = None if inside or target.scope is TargetScope.EXACT else (
            f"the code shows only that it reads something in {target.value}"
        )
        if _verdict(capability) == Verdict.NO_MATCHING_ALLOW.value:
            why = "; ".join(filter(None, [why, "no supplied policy allows the read"]))
        return FlowStep(
            text=f"{tool.name} reads {data.id} ({capability.operation})",
            evidence=capability.evidence, assumption=why,
        )

    def _reachable(self) -> dict[str, dict[str, list[FlowStep]]]:
        """Agent -> agents that its data can get to, each by a shortest way."""
        by_record = {p.record_id: p.label for p in self.profiles if p.record_id}
        links: dict[str, list[tuple[str, FlowStep]]] = defaultdict(list)
        for item in self.report.delegations if self.report else []:
            parent, child = by_record.get(item.parent_id), by_record.get(item.child_id or "")
            if parent is None or child is None:
                continue
            handoff = item.mechanism == "handoff"
            links[parent].append((child, FlowStep(
                text=f"{parent} {'hands over to' if handoff else 'calls'} {child}",
                evidence=item.evidence,
                assumption="a handoff passes the conversation on, unless a filter removes it"
                if handoff else "the model decides what it passes to the other agent",
            )))
            if not handoff:
                links[child].append((parent, FlowStep(
                    text=f"{child} returns its answer to {parent}", evidence=item.evidence,
                    assumption="the answer may contain the data",
                )))
        result: dict[str, dict[str, list[FlowStep]]] = {}
        for profile in self.profiles:
            ways: dict[str, list[FlowStep]] = {profile.label: []}
            queue = deque([profile.label])
            while queue:
                here = queue.popleft()
                for target, step in links[here]:
                    if target not in ways:
                        ways[target] = [*ways[here], step]
                        queue.append(target)
            result[profile.label] = ways
        return result

    # -- ways out ----------------------------------------------------------------------

    def _exits(self, profile: AgentProfile) -> list[_Exit]:
        if profile.kind == "mcp_server":
            label = f"clients of {profile.label}"
            return [_Exit(id=label, kind="mcp_clients", step=FlowStep(
                text="the server returns it to any client that connects",
                evidence=profile.evidence))]
        exits = self._providers(profile)
        for tool in profile.tools:
            for capability in tool.capabilities:
                way = self._tool_exit(tool, capability)
                if way is not None:
                    exits.append(way)
        for connection in self.report.mcp_connections if self.report else []:
            if connection.client_kind != "agent" or connection.client_ref != profile.record_id:
                continue
            name = connection.server_label
            if connection.transport not in _REMOTE:
                self._open(f"{profile.label}: MCP server {name}", "it runs as a local process; "
                           "what it sends on is not known", connection.evidence)
                continue
            host = self.sites.server_host(connection.evidence)
            exits.append(
                _Exit(
                    id=host or f"MCP server {name}", kind="mcp_server", host=host, server=name,
                    step=FlowStep(
                        text=f"{profile.label} calls tools of the MCP server {name}",
                        evidence=connection.evidence,
                        assumption="the model decides what it passes as an argument",
                    ),
                    gate=[_connection_gate(connection.approval)],
                    gate_evidence=connection.evidence,
                )
            )
        return exits

    def _providers(self, profile: AgentProfile) -> list[_Exit]:
        """Everything in the conversation of an agent goes to its model."""
        exits: dict[str, _Exit] = {}
        models = [e for e in self.entities.values() if isinstance(e, Model)]
        services = [e for e in self.entities.values() if isinstance(e, Service)]
        for name in profile.models:
            named = [m for m in models if m.name == name and m.provider]
            here = [m for m in named if any(v.file == profile.file for v in m.source_evidence)]
            for model in here or named:
                provider = (model.provider or "").lower()
                service = next(
                    (s for s in services if s.kind == "api" and s.name.lower() == provider), None
                )
                own = [
                    s for s in services
                    if s.kind == "api" and s.endpoint and s.name == s.endpoint
                    and any(v.file == profile.file for v in s.source_evidence)
                ]
                why = "the model may run on the same machine" if provider in _OFTEN_LOCAL else None
                if own:
                    why = "the file also sets another endpoint, and the call may use either"
                text = f"{profile.label} sends its conversation to {name}"
                exits.setdefault(provider, _Exit(
                    id=provider, kind="model_provider", provider=provider,
                    host=_host(service.endpoint) if service and service.endpoint else None,
                    step=FlowStep(text=text, evidence=profile.evidence, assumption=why),
                ))
                for other in own:
                    host = _host(other.endpoint or "") or other.name
                    exits.setdefault(host, _Exit(
                        id=host, kind="model_provider", host=host,
                        step=FlowStep(
                            text=text, assumption=why,
                            evidence=[*profile.evidence,
                                      *as_security_evidence(other.source_evidence[:1])],
                        ),
                    ))
        return list(exits.values())

    def _tool_exit(self, tool: ToolProfile, capability: Capability) -> _Exit | None:
        target = capability.target.value
        gate = {"gate": [tool.approval], "gate_evidence": tool.evidence or capability.evidence}
        denied = _denied(capability)
        if capability.effect is Effect.WRITE and target is not None and any(
            d.resource and _overlap(target, d.resource) for d in self.manifest.destinations
        ):
            return _Exit(
                id=target, kind="resource", resource=target, denied=denied, **gate,
                step=FlowStep(text=f"{tool.name} writes to it ({capability.operation})",
                              evidence=capability.evidence,
                              assumption="the model decides what it passes to the tool"),
            )
        if capability.effect not in {Effect.NETWORK, Effect.EXPORT}:
            return None
        host = self.sites.call_host(capability.evidence, capability.operation)
        kind = "host" if host else "operation" if capability.effect is Effect.EXPORT else "unknown"
        why = "the model decides what it passes to the tool"
        if not capability.controlled_parameters:
            why = "whether an argument of the tool reaches the call is not known"
        return _Exit(
            id=host or (capability.operation if kind == "operation"
                        else f"not known ({capability.operation})"),
            kind=kind, host=host, operation=capability.operation, denied=denied, **gate,
            step=FlowStep(text=f"{tool.name} sends over the network ({capability.operation})",
                          evidence=capability.evidence, assumption=why),
        )

    def _definition(self, way: _Exit) -> tuple[int, DestinationDefinition] | None:
        for number, item in enumerate(self.manifest.destinations):
            if (
                (item.provider and item.provider.lower() == way.provider)
                or (item.host and way.host and _host_matches(item.host, way.host))
                or (item.mcp_server and item.mcp_server == way.server)
                or (item.operation and item.operation == way.operation)
                or (item.resource and way.resource and _overlap(item.resource, way.resource))
            ):
                return number, item
        return None

    def _place(self, way: _Exit) -> str:
        known = self._definition(way)
        return known[1].id if known else way.id

    def _external(self, way: _Exit) -> bool | None:
        known = self._definition(way)
        if known and known[1].external is not None:
            return known[1].external
        if way.host and _is_local(way.host):
            return False
        return True if way.provider and way.provider not in _OFTEN_LOCAL else None

    def _destinations(self, exits: dict[str, list[_Exit]]) -> list[Destination]:
        found: dict[str, Destination] = {}
        for label, ways in exits.items():
            for way in ways:
                place = self._place(way)
                item = found.setdefault(place, Destination(
                    id=place, kind=way.kind, host=way.host, external=self._external(way),
                    declared=self._definition(way) is not None,
                ))
                if label not in item.agents:
                    item.agents.append(label)
                item.evidence += [e for e in way.step.evidence if e not in item.evidence]
        return [found[place] for place in sorted(found)]

    # -- one flow ----------------------------------------------------------------------

    def _flow(
        self, data: DataSet, profile: AgentProfile, place: str,
        entries: list[_Entry], ways: list[_Exit],
    ) -> DataFlow:
        routes = [(entry, way) for entry in entries for way in ways]

        def rank(route: tuple[_Entry, _Exit]) -> int:
            entry, way = route
            return 2 if entry.denied or way.denied else int(
                bool(entry.step.assumption or way.step.assumption)
            )

        entry, way = min(routes, key=rank)
        known = self._definition(way)
        return DataFlow(
            data=data.id, classification=data.classification, agent=profile.label,
            destination=place, external=self._external(way),
            sending=(POSSIBLE, ASSUMED, DENIED)[rank((entry, way))],
            steps=[entry.step, way.step],
            controls=self._controls(data, known, [
                route for route in routes if rank(route) < 2
            ] or routes),
        )

    def _controls(
        self, data: DataSet, known: tuple[int, DestinationDefinition] | None,
        routes: list[tuple[_Entry, _Exit]],
    ) -> list[ControlResult]:
        required = {
            kind for rule in self.manifest.required_controls
            if rule.classification == data.classification for kind in rule.controls
        }
        results = [self._approval(data, known)]
        if routes:
            results.append(_human_approval(routes))
        stated: set[str] = set()
        for number, item in enumerate(self.manifest.controls):
            if known is None or item.destination != known[1].id or (
                item.data not in {None, data.id}
            ):
                continue
            stated.add(item.kind)
            cite = [self._cite("controls", number)]
            if item.state == "absent":
                result = ControlResult(kind=item.kind, state=MISSING, evidence=cite,
                                       reason="the manifest states that it is absent")
            else:
                state, reason, more = self._backed(item.evidence, item.reference)
                result = ControlResult(kind=item.kind, state=state, reason=reason,
                                       evidence=cite + more)
            results.append(result)
        for kind in sorted(required - stated - {result.kind for result in results}):
            results.append(ControlResult(kind=kind, state=NOT_CONFIRMED,
                                         reason="nothing is stated about it"))
        for result in results:
            result.required = result.kind in required or (
                result.kind == DESTINATION_APPROVAL and data.classification != "public"
            )
        return _one_per_kind(results)

    def _approval(
        self, data: DataSet, known: tuple[int, DestinationDefinition] | None
    ) -> ControlResult:
        kind = DESTINATION_APPROVAL
        if known is None:
            return ControlResult(kind=kind, state=NOT_CONFIRMED,
                                 reason="the destination is not in the manifest")
        number, item = known
        cite = [self._cite("destinations", number)]
        if item.approved_for is None:
            return ControlResult(kind=kind, state=NOT_CONFIRMED, evidence=cite,
                                 reason="the manifest does not say what it is approved for")
        if data.classification not in item.approved_for:
            allowed = ", ".join(item.approved_for) or "no data"
            return ControlResult(kind=kind, state=MISSING, evidence=cite,
                                 reason=f"approved for {allowed}, not for {data.classification}")
        if item.approval_expires is not None:
            if self.as_of is None:
                return ControlResult(kind=kind, state=NOT_CONFIRMED, evidence=cite,
                                     reason="the approval ends, and the day to judge is unknown")
            if item.approval_expires < self.as_of:
                return ControlResult(kind=kind, state=MISSING, evidence=cite,
                                     reason=f"the approval ended on {item.approval_expires}")
        state, reason, more = self._backed(item.approval_evidence, item.approval_reference)
        return ControlResult(kind=kind, state=state, reason=reason, evidence=cite + more)

    def _backed(
        self, evidence: str | None, reference: str | None
    ) -> tuple[str, str, list[SecEvidence]]:
        """A statement is as good as the file that it names."""
        if evidence is not None:
            if safe_path(self.root, evidence, label="evidence").is_file():
                return IN_PLACE, "stated, with a document of the repository", [
                    SecEvidence(file=evidence.replace("\\", "/"), kind="manifest")
                ]
            return NOT_CONFIRMED, f"stated, but {evidence} does not exist", []
        if reference is not None:
            return NOT_CONFIRMED, f"stated with {reference}, which cannot be opened here", []
        return NOT_CONFIRMED, "stated without evidence", []

    def _observed(self, flows: list[DataFlow]) -> list[DataFlow]:
        for number, item in enumerate(self.manifest.observations):
            cite = self._cite("observations", number)
            if not safe_path(self.root, item.evidence, label="evidence").is_file():
                self._open(f"{item.data} -> {item.destination}",
                           f"a transmission is stated, but {item.evidence} does not exist", [cite])
                continue
            record = SecEvidence(file=item.evidence.replace("\\", "/"), kind="manifest")
            seen = Observed(state="recorded", last_seen=item.last_seen, evidence=[cite, record])
            same = [f for f in flows if (f.data, f.destination) == (item.data, item.destination)]
            if not same:
                data = next(d for d in self.manifest.data if d.id == item.data)
                known = next((n, d) for n, d in enumerate(self.manifest.destinations)
                             if d.id == item.destination)
                same = [DataFlow(
                    data=data.id, classification=data.classification,
                    destination=item.destination, external=known[1].external,
                    sending=NOT_FOUND, controls=self._controls(data, known, []),
                )]
                flows += same
            for flow in same:
                later = flow.observed.last_seen
                flow.observed = Observed(
                    state="recorded",
                    last_seen=max(filter(None, [later, seen.last_seen]), default=None),
                    note="the record does not say which of the agents sent it"
                    if len(same) > 1 else None,
                    evidence=[*flow.observed.evidence, *seen.evidence],
                )
        return flows


# -- helpers ---------------------------------------------------------------------------


def _day(timestamp: str | None) -> date | None:
    try:
        return date.fromisoformat((timestamp or "")[:10])
    except ValueError:
        return None


def _entry(tool: ToolProfile, text: str, evidence: list[SecEvidence]) -> _Entry:
    return _Entry(step=FlowStep(text=text, evidence=evidence), gate=[tool.approval],
                  gate_evidence=tool.evidence)


def _through(entry: _Entry, steps: list[FlowStep]) -> _Entry:
    """The entry as another agent has it, behind the handoffs in between."""
    if not steps:
        return entry
    parts = [entry.step, *steps]
    return entry.model_copy(update={"step": FlowStep(
        text="; ".join(part.text for part in parts),
        evidence=[item for part in parts for item in part.evidence],
        assumption="; ".join(dict.fromkeys(p.assumption for p in parts if p.assumption)) or None,
    )})


def _verdict(capability: Capability) -> str | None:
    return capability.permission.possible.state if capability.permission else None


def _denied(capability: Capability) -> bool:
    return _verdict(capability) == Verdict.EXPLICITLY_DENIED.value


def _connection_gate(approval: str) -> str | None:
    return {"always": "required", "never": "not_required", "none": "not_required",
            "per_tool": "conditional"}.get(approval)


def _human_approval(routes: list[tuple[_Entry, _Exit]]) -> ControlResult:
    """In place only if a person is asked on every route."""
    worst = ControlResult(kind=HUMAN_APPROVAL, state=IN_PLACE,
                          reason="the code asks a person before a tool on the way runs")
    order = (IN_PLACE, NOT_CONFIRMED, MISSING)
    for entry, way in routes:
        gates = [*entry.gate, *way.gate]
        evidence = [*entry.gate_evidence, *way.gate_evidence]
        if "required" in gates:
            state, reason = IN_PLACE, worst.reason
        elif not gates:
            state, reason = NOT_CONFIRMED, "no tool call is involved that could ask a person"
        elif "conditional" in gates:
            state, reason = NOT_CONFIRMED, "whether a person is asked is decided at run time"
        elif None in gates:
            state, reason = NOT_CONFIRMED, "the code does not show whether a person is asked"
        else:
            state, reason = MISSING, "no tool on the way asks a person"
        rank = order.index(state) - order.index(worst.state)
        if rank > 0 or (rank == 0 and not worst.evidence):
            worst = worst.model_copy(
                update={"state": state, "reason": reason, "evidence": evidence}
            )
    return worst


def _one_per_kind(results: list[ControlResult]) -> list[ControlResult]:
    """Of two statements about one control, the worse one."""
    order = (IN_PLACE, NOT_CONFIRMED, MISSING)
    best: dict[str, ControlResult] = {}
    for result in results:
        known = best.get(result.kind)
        if known is None or order.index(result.state) > order.index(known.state):
            best[result.kind] = result
    return [best[kind] for kind in sorted(best)]


def _overlap(one: str, other: str, *, literal: bool = False) -> bool:
    """Whether some text matches both patterns (``*`` any run, ``?`` one character).

    With ``literal``, whether ``one`` matches everything that ``other`` does.
    """
    if literal:
        other = other.replace("*", "\x00").replace("?", "\x00")
    row = [True] + [False] * len(other)
    for index, char in enumerate(other):
        row[index + 1] = row[index] and char == "*"
    for left in one:
        new = [row[0] and left == "*"]
        for index, right in enumerate(other):
            if left == "*" or right == "*":
                new.append(row[index + 1] or new[index] or row[index])
            else:
                new.append(row[index] and (left == right or "?" in (left, right)))
        row = new
    return row[-1]


def _host(url: str) -> str | None:
    """Host and port of a URL; a login in it is dropped."""
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        return None
    if parts.scheme not in {"http", "https", "ws", "wss"} or not parts.hostname:
        return None
    return f"{parts.hostname}:{port}" if port else parts.hostname


def _host_matches(pattern: str, host: str) -> bool:
    pattern, host = pattern.lower(), host.lower()
    if ":" not in pattern:
        host = host.partition(":")[0]
    return host.endswith(pattern[1:]) if pattern.startswith("*.") else host == pattern


def _is_local(host: str) -> bool:
    name = host.rpartition(":")[0] or host
    if name == "localhost":
        return True
    try:
        address = ipaddress.ip_address(name)
    except ValueError:
        return False
    return address.is_loopback or address.is_private


class _Sites:
    """Hosts that are written down at a cited call; the code is parsed, never run."""

    def __init__(self, root: Path) -> None:
        self.root = root
        self.texts: dict[str, str] = {}
        self.trees: dict[str, ast.Module | None] = {}

    def call_host(self, evidence: Iterable[SecEvidence], operation: str) -> str | None:
        """The one host that all cited calls use."""
        name = re.split(r"[.:]", operation)[-1]
        hosts = set()
        for place in evidence:
            if place.line is None:
                return None
            if place.file.endswith(".py"):
                hosts.add(self._python(place, name))
            else:
                hosts.add(self._script(place, name))
        return hosts.pop() if len(hosts) == 1 else None

    def server_host(self, evidence: Iterable[SecEvidence]) -> str | None:
        hosts = set()
        for place in evidence:
            tree = self._tree(place.file)
            for call in _calls(tree, place.line):
                for node in ast.walk(call):
                    values: list[ast.expr | None] = []
                    if isinstance(node, ast.Dict):
                        values = [
                            value for key, value in zip(node.keys, node.values, strict=True)
                            if isinstance(key, ast.Constant) and key.value in {"url", "server_url"}
                        ]
                    elif isinstance(node, ast.keyword) and node.arg in {"url", "server_url"}:
                        values = [node.value]
                    hosts |= {_url(value, _constants(tree)) for value in values}
        return hosts.pop() if len(hosts) == 1 else None

    def _python(self, place: SecEvidence, name: str) -> str | None:
        tree = self._tree(place.file)
        for call in _calls(tree, place.line):
            called = call.func.attr if isinstance(call.func, ast.Attribute) else getattr(
                call.func, "id", None
            )
            if called != name:
                continue
            value = next((k.value for k in call.keywords if k.arg == "url"), None)
            position = 1 if name in {"request", "stream"} else 0
            if value is None and len(call.args) > position:
                value = call.args[position]
            return _url(value, _constants(tree))
        return None

    def _script(self, place: SecEvidence, name: str) -> str | None:
        lines = self._text(place.file).splitlines()
        line = lines[place.line - 1] if place.line and place.line <= len(lines) else ""
        found = re.search(rf"\b{re.escape(name)}\(\s*(['\"`])(https?://[^'\"`$\s]+)(['\"`$])", line)
        if found is None:
            return None
        whole = found[3] != "$"
        return _host(found[2]) if whole or _has_path(found[2]) else None

    def _text(self, file: str) -> str:
        if file not in self.texts:
            try:
                path = safe_path(self.root, file, label="source")
                self.texts[file] = read_bounded(path, _MAX_SOURCE, label="source")
            except (InputError, OSError, UnicodeDecodeError):
                self.texts[file] = ""
        return self.texts[file]

    def _tree(self, file: str) -> ast.Module | None:
        if file not in self.trees:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    self.trees[file] = ast.parse(self._text(file)) if file.endswith(".py") else None
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                self.trees[file] = None
        return self.trees[file]


def _calls(tree: ast.Module | None, line: int | None) -> list[ast.Call]:
    return [
        node for node in ast.walk(tree)
        if isinstance(node, ast.Call) and node.lineno == line
    ] if tree is not None else []


def _constants(tree: ast.Module | None) -> dict[str, str]:
    """Module-level names that are set once, to a text."""
    values: dict[str, str] = {}
    written: dict[str, int] = defaultdict(int)
    for node in ast.walk(tree) if tree is not None else []:
        if isinstance(node, ast.Name) and not isinstance(node.ctx, ast.Load):
            written[node.id] += 1
        elif isinstance(node, ast.arg):  # hides the constant inside of that function
            written[node.arg] += 2
    for statement in tree.body if tree is not None else []:
        if (
            isinstance(statement, ast.Assign) and len(statement.targets) == 1
            and isinstance(statement.targets[0], ast.Name)
            and isinstance(statement.value, ast.Constant)
            and isinstance(statement.value.value, str)
        ):
            values[statement.targets[0].id] = statement.value.value
    return {name: value for name, value in values.items() if written[name] == 1}


def _has_path(url: str) -> bool:
    """A text that goes on after the host: what is added cannot change the host."""
    return "/" in url.partition("://")[2]


def _url(value: ast.expr | None, constants: dict[str, str]) -> str | None:
    text, whole = _text_of(value, constants)
    return _host(text) if whole or _has_path(text) else None


def _text_of(value: ast.expr | None, constants: dict[str, str]) -> tuple[str, bool]:
    """How the text starts, and whether that is all of it."""
    if isinstance(value, ast.Constant) and isinstance(value.value, str):
        return value.value, True
    if isinstance(value, ast.Name) and value.id in constants:
        return constants[value.id], True
    if isinstance(value, ast.FormattedValue) and value.format_spec is None:
        return _text_of(value.value, constants)
    parts: list[ast.expr] = []
    if isinstance(value, ast.JoinedStr):
        parts = value.values
    elif isinstance(value, ast.BinOp) and isinstance(value.op, ast.Add):
        parts = [value.left, value.right]
    start = ""
    for part in parts:
        text, whole = _text_of(part, constants)
        start += text
        if not whole:
            return start, False
    return start, bool(parts)
