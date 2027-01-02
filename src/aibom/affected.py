"""What uses a model, an MCP server, an SDK or a dataset: the map read backwards.

:func:`usage_graph` takes the joined map of one revision (:mod:`aibom.change_graph`)
and adds the source files that name or import a component.  :func:`affected_by` starts
at a component and follows every relation from the used end to the using end.

Each item is listed once, with one path back to the start and the evidence of every
step.  A path that only holds if something is assumed (a call that states no version,
two things that are merely in one file) makes the item ``certain=False`` and says why.
What a limit cut off, and what the code does not tell, is reported next to the items.
"""

from __future__ import annotations

import heapq
import re
from collections import defaultdict
from collections.abc import Iterable
from pathlib import Path

from pydantic import BaseModel, Field

from aibom.agent_security.models import SecEvidence
from aibom.capability import as_security_evidence
from aibom.change_graph import Fact, Revision, one_revision
from aibom.detectors.python.parser import classify_source_context
from aibom.linking import import_places
from aibom.models.analysis import SourceContext, ValueResolution
from aibom.models.entities import Agent, Entity, Model, Package, Service, Tool
from aibom.models.model_facts import FactStatus, ModelReference, VersionKind, is_commit

MODEL, MCP, SDK, DATASET = "model", "mcp", "sdk", "dataset"
KINDS = (MODEL, MCP, SDK, DATASET)

DEFAULT_MAX_DEPTH, MAX_DEPTH = 10, 50
DEFAULT_MAX_ITEMS, MAX_ITEMS = 200, 2000
#: Places kept per step; ``evidence_total`` has the real number.
MAX_EVIDENCE = 20
#: Below this, a relation of the scan is an estimate, e.g. two things in one file.
_ESTIMATE = 0.6

# Found in many files under one name, so a use in one file says nothing about the next.
_SHARED = {"model", "service", "dataset"}

# What is not known about an agent or a call, and which search it matters for.
_GAPS = {
    MODEL: {"model", "flows_to", "delegation"},
    MCP: {"mcp", "direct", "invokes", "delegation"},
    SDK: {"delegation"},
    DATASET: set[str](),
}


class UnknownStart(ValueError):
    """The start is not in the scan, or names no kind."""


class UsageNode(BaseModel):
    id: str
    type: str
    label: str
    kind: str | None = Field(default=None, description="A search can start here.")
    provider: str | None = None
    version: str | None = Field(default=None, description="Of a package.")
    version_pinned: bool = False
    references: list[ModelReference] = Field(default_factory=list)


class UsageEdge(BaseModel):
    source: str = Field(description="The one that uses.")
    target: str
    type: str
    evidence: list[SecEvidence] = Field(default_factory=list)
    assumption: str | None = Field(default=None, description="What must hold for it to be true.")


class UsageGap(BaseModel):
    """Something that could use the start, and the code does not say."""

    label: str
    reason: str
    evidence: list[SecEvidence] = Field(default_factory=list)
    node: str = Field(exclude=True)
    about: str = Field(exclude=True)


class UsageGraph(BaseModel):
    nodes: dict[str, UsageNode] = Field(default_factory=dict)
    edges: list[UsageEdge] = Field(default_factory=list)
    gaps: list[UsageGap] = Field(default_factory=list)
    incomplete: list[str] = Field(default_factory=list)
    outside: list[str] = Field(
        default_factory=list, description="Starts seen only in tests, examples or docs."
    )
    source_url_template: str | None = None


class StartPoint(BaseModel):
    """A component to start at."""

    ref: str = Field(description="What to search for: kind:name")
    kind: str
    name: str
    provider: str | None = None
    versions: list[str] = Field(default_factory=list, description="The versions the code states.")


class PathStep(BaseModel):
    """One relation on the way back to the start: ``user`` uses ``used``."""

    user: str
    user_type: str
    relation: str
    used: str
    used_type: str
    evidence: list[SecEvidence] = Field(default_factory=list)
    evidence_total: int = 0
    assumption: str | None = None


class AffectedItem(BaseModel):
    id: str
    type: str
    label: str
    direct: bool = Field(description="One step from the start.")
    certain: bool = Field(description="False if a step of the path rests on an assumption.")
    path: list[PathStep] = Field(description="From the start to this item.")


class Truncation(BaseModel):
    """A limit that ended the search early."""

    limit: str = Field(description="depth | items")
    value: int
    left: int = Field(description="Users that were seen and not followed; there may be more.")


class AffectedReport(BaseModel):
    """What uses the start, directly or through something else."""

    start: str
    version: str | None = None
    starts: list[StartPoint] = Field(default_factory=list)
    status: str = Field(
        description="affected | possibly_affected | none_found. none_found does not mean unused "
        "unless complete is true."
    )
    complete: bool = Field(description="No limit was hit, and nothing was left unread.")
    counts: dict[str, int] = Field(default_factory=dict)
    by_type: dict[str, int] = Field(default_factory=dict)
    items: list[AffectedItem] = Field(default_factory=list)
    truncated: list[Truncation] = Field(default_factory=list)
    not_known: list[UsageGap] = Field(default_factory=list)
    incomplete: list[str] = Field(default_factory=list)
    source_url_template: str | None = None


# -- the map ---------------------------------------------------------------------------


def usage_graph(revision: Revision, root: str | Path) -> UsageGraph:
    """The map of one revision, with the files that name or import a component.

    Reads the source files under ``root`` once, for imports; nothing is executed.
    """
    side = one_revision(revision)
    graph = UsageGraph(
        source_url_template=revision.scan.inventory.metadata.source_url_template
    )
    for key, fact in side.nodes.items():
        entity = side.entities.get(fact.entity_id or "")
        graph.nodes[key] = UsageNode(
            id=key, type=fact.type, label=fact.label, kind=_kind(fact.type, entity),
            provider=fact.provider,
            version=entity.version if isinstance(entity, Package) else None,
            version_pinned=isinstance(entity, Package) and entity.version_pinned,
            references=entity.references if isinstance(entity, Model) else [],
        )
    estimates = {
        (side.keys[r.source_id], r.relationship.value, side.keys[r.target_id]): best
        for r in side.view.relationships
        if (best := max((e.confidence for e in r.source_evidence), default=0.0)) < _ESTIMATE
    }
    for (source, kind, target), fact in side.edges.items():
        estimate = (source, kind, target) in estimates
        graph.edges.append(
            UsageEdge(
                source=source, target=target, type=kind, evidence=fact.evidence,
                assumption="both are in one file; the code does not show that they are connected"
                if estimate else None,
            )
        )
    _files(graph, side.nodes, side.entities)
    frameworks = dict.fromkeys(side.records.values(), "openai-agents")
    for key, fact in side.nodes.items():
        entity = side.entities.get(fact.entity_id or "")
        if isinstance(entity, (Agent, Tool)) and entity.framework:
            frameworks[key] = entity.framework
    _imports(graph, revision, root, side.keys, side.entities, side.nodes, frameworks)
    _ancestry(graph, side.keys, side.entities)
    _gaps(graph, side.unread | side.silent, side.nodes)
    for entity in side.entities.values():
        if isinstance(entity, Model) and entity.value_resolution is ValueResolution.UNRESOLVED:
            graph.nodes[side.keys[entity.id]].kind = None
            graph.gaps.append(
                UsageGap(
                    label=graph.nodes[side.keys[entity.id]].label,
                    reason="the name of the model could not be read from the code",
                    evidence=as_security_evidence(entity.source_evidence)[:MAX_EVIDENCE],
                    node=side.keys[entity.id], about="model",
                )
            )
    graph.incomplete = [f"{path}: not analyzed" for path in side.missed]
    if isinstance(revision.agents, str):
        graph.incomplete.append(f"agents: {revision.agents}")
    graph.incomplete += sorted(
        reason for scope, reason in side.unread.items()
        if scope == "mcp" or scope.startswith("mcp:")
    )
    inside = {(n.kind, _name(n.kind, n.label)) for n in graph.nodes.values() if n.kind}
    for entity in revision.scan.inventory.entities:
        start = _kind(entity.type.value, entity)
        if start and (start, _name(start, entity.name)) not in inside:
            graph.outside.append(f"{start}:{entity.name}")
    return graph


def _kind(node_type: str, entity: Entity | None) -> str | None:
    if node_type in {"model", "dataset"}:
        return node_type
    if node_type == "mcp_server" or (isinstance(entity, Service) and entity.kind == "mcp"):
        return MCP
    return SDK if isinstance(entity, Package) and entity.ai else None


def _file(graph: UsageGraph, path: str) -> str:
    key = f"file:{path}"
    graph.nodes.setdefault(key, UsageNode(id=key, type="file", label=path))
    return key


def _files(graph: UsageGraph, facts: dict[str, Fact], entities: dict[str, Entity]) -> None:
    """``file -names-> component``, from the places the scan already cites."""
    for key, fact in facts.items():
        entity = entities.get(fact.entity_id or "")
        if fact.type in {"package", "identity", "license"}:
            continue  # a manifest entry or a role mapping is no use of it
        places = fact.evidence
        if isinstance(entity, Model) and entity.references:
            places = [SecEvidence(file=r.file, line=r.line, kind="ast") for r in entity.references]
        by_file: dict[str, list[SecEvidence]] = defaultdict(list)
        for place in places:
            # A weight file is the model, and a recorded tool list does not use the server.
            if place.line is None or place.kind in {"file", "manifest"}:
                continue
            if all(place.line != known.line for known in by_file[place.file]):
                by_file[place.file].append(place)
        for path, evidence in by_file.items():
            if classify_source_context(path) is SourceContext.PRODUCTION:
                graph.edges.append(
                    UsageEdge(
                        source=_file(graph, path), target=key, type="names", evidence=evidence
                    )
                )


def _imports(
    graph: UsageGraph, revision: Revision, root: str | Path, keys: dict[str, str],
    entities: dict[str, Entity], facts: dict[str, Fact], frameworks: dict[str, str],
) -> None:
    """``file -imports-> package``, and the agents and tools built with an imported SDK."""
    packages = {keys[e.id]: e for e in entities.values() if isinstance(e, Package)}
    wanted = {key for key, package in packages.items() if package.ai}
    users = _users(edge for edge in graph.edges if edge.source in packages)
    todo = list(wanted)
    while todo:  # a plain package that needs an SDK brings it into the files importing it
        for edge, _ in users[todo.pop()]:
            if edge.source not in wanted:
                wanted.add(edge.source)
                todo.append(edge.source)
    inventory = revision.scan.inventory
    files = set(inventory.stats.source_files)
    places = import_places(inventory, root, [packages[key] for key in sorted(wanted)])
    built_in: dict[str, list[str]] = defaultdict(list)
    for user in frameworks:
        for path in dict.fromkeys(v.file for v in facts[user].evidence):
            built_in[path].append(user)
    for key in sorted(wanted):
        package = packages[key]
        for place in as_security_evidence(places.get(package.id, [])):
            if classify_source_context(place.file) is not SourceContext.PRODUCTION:
                continue
            graph.edges.append(
                UsageEdge(
                    source=_file(graph, place.file), target=key, type="imports", evidence=[place],
                    assumption=_own_module(package, files),
                )
            )
            for user in built_in[place.file]:
                if _is_sdk_of(package, frameworks[user]):
                    graph.edges.append(
                        UsageEdge(source=user, target=key, type="depends_on", evidence=[place],
                                  assumption=_own_module(package, files))
                    )


def _own_module(package: Package, files: set[str]) -> str | None:
    """``import agents`` may mean the SDK or the folder next to the code."""
    if (package.ecosystem or "").lower() != "pypi":
        return None
    name = "agents" if package.name.lower() == "openai-agents" else (
        package.name.lower().replace("-", "_")
    )
    own = {f"{top}{name}{rest}" for top in ("", "src/") for rest in (".py", "/__init__.py")}
    if own & files:
        return f"the repository has a module named {name} as well"
    return None


def _is_sdk_of(package: Package, framework: str) -> bool:
    name = package.name.lower().replace("_", "-")
    if framework == "openai-agents":
        return name in {"openai-agents", "@openai/agents"}
    if framework == "mcp":
        return name in {"mcp", "fastmcp", "@modelcontextprotocol/sdk"}
    return re.split(r"[-/]", name.removeprefix("@"))[0] == framework.lower()


def _ancestry(graph: UsageGraph, keys: dict[str, str], entities: dict[str, Entity]) -> None:
    """Models made from another model or a dataset, as far as somebody states it."""
    known = {
        (node.type, node.label.lower()): key
        for key, node in graph.nodes.items() if node.type in {"model", "dataset"}
    }
    for model in [e for e in entities.values() if isinstance(e, Model)]:
        for field, kind, relation in (
            ("base_models", "model", "fine_tuned_from"), ("datasets", "dataset", "trained_on")
        ):
            fact = model.facts.get(field)
            evidence = as_security_evidence(model.source_evidence)
            source = re.fullmatch(r"(.+):(\d+)", fact.source or "") if fact else None
            declared = fact is not None and fact.status is FactStatus.DECLARED
            if declared and source:
                evidence = [
                    SecEvidence(file=source[1], line=int(source[2]), kind="manifest")
                ]
            for name in getattr(model, field):
                target = known.setdefault((kind, name.lower()), f"{kind}:{name.lower()}")
                graph.nodes.setdefault(
                    target, UsageNode(id=target, type=kind, label=name, kind=kind)
                )
                graph.edges.append(
                    UsageEdge(
                        source=keys[model.id], target=target, type=relation, evidence=evidence,
                        assumption=None if declared
                        else "only the publisher of the model says so",
                    )
                )


def _gaps(graph: UsageGraph, reasons: dict[str, str], facts: dict[str, Fact]) -> None:
    for scope, reason in sorted(reasons.items()):
        key, _, about = scope.rpartition(":")
        if key in facts:
            graph.gaps.append(
                UsageGap(label=facts[key].label, reason=reason, node=key, about=about,
                         evidence=facts[key].evidence[:MAX_EVIDENCE])
            )
    for key, fact in facts.items():
        silent = "the code states no model for it"
        if fact.type == "agent" and silent in fact.notes:
            graph.gaps.append(
                UsageGap(label=fact.label, reason=silent, node=key, about="model",
                         evidence=fact.evidence[:MAX_EVIDENCE])
            )


def _users(edges: Iterable[UsageEdge]) -> dict[str, list[tuple[UsageEdge, int]]]:
    """By the used end: every relation to it, with its position."""
    users: dict[str, list[tuple[UsageEdge, int]]] = defaultdict(list)
    for position, edge in enumerate(edges):
        users[edge.target].append((edge, position))
    return users


# -- the start -------------------------------------------------------------------------


def start_points(graph: UsageGraph) -> list[StartPoint]:
    """Everything a search can start at, in a stable order."""
    points = [_start(node) for node in graph.nodes.values() if node.kind]
    return sorted(points, key=lambda p: (KINDS.index(p.kind), p.name.lower(), p.provider or ""))


def _start(node: UsageNode) -> StartPoint:
    stated = {r.requested_version for r in node.references} | {node.version}
    return StartPoint(
        ref=f"{node.kind}:{node.label}", kind=node.kind or "", name=node.label,
        provider=node.provider, versions=sorted(v for v in stated if v),
    )


def _name(kind: str | None, name: str) -> str:
    name = name.strip().lower()
    return re.sub(r"[-_.]+", "-", name) if kind == SDK else name


def _find(graph: UsageGraph, start: str) -> tuple[list[UsageNode], str | None]:
    kind, _, name = start.strip().partition(":")
    if kind not in KINDS or not name:
        raise UnknownStart(f"a start is {' | '.join(KINDS)}, a colon and a name, e.g. model:gpt-4o")
    # A name may hold an @ itself (@ai-sdk/openai), so the whole text comes first.
    base, _, version = name.rpartition("@")
    for wanted, asked in ((name, None), (base, version)):
        nodes = [
            node for node in graph.nodes.values()
            if node.kind == kind and wanted and _name(kind, node.label) == _name(kind, wanted)
        ]
        if nodes and asked is None:
            return nodes, None
        if nodes and asked:
            return nodes, asked
    wanted_names = {_name(kind, name), _name(kind, base)}
    for ref in graph.outside:
        if ref.startswith(f"{kind}:") and _name(kind, ref.partition(":")[2]) in wanted_names:
            raise UnknownStart(f"{ref} is used only in tests, examples or docs")
    if kind == SDK and any(
        node.type == "package" and _name(kind, node.label) in wanted_names
        for node in graph.nodes.values()
    ):
        raise UnknownStart(f"{name} is a package of the project, but not a known AI SDK")
    raise UnknownStart(f"no {kind} named {name} was found in the scan")


def _asks_for(reference: ModelReference, version: str) -> str | None | bool:
    """True or False, or what has to be assumed."""
    asked = reference.requested_version
    if asked is not None and asked.lower() == version.lower():
        return True
    if reference.kind is VersionKind.COMMIT:
        return len(version) >= 7 and (asked or "").lower().startswith(version.lower())
    if reference.kind is VersionKind.PROVIDER_SNAPSHOT:
        return False
    if reference.kind is VersionKind.MUTABLE:
        return f"{asked} may point to this version" if is_commit(version) else False
    if reference.kind is VersionKind.UNRESOLVED:
        return "the version the call asks for could not be read"
    return "the call states no version"


def _of_version(edge: UsageEdge, node: UsageNode, version: str) -> UsageEdge | None:
    """The part of a relation to ``node`` that is about ``version``."""
    if node.type == "package":
        if node.version_pinned or node.version is None:
            same = node.version is not None and node.version.lower() == version.lower()
            why = None if node.version else "no version of the package is declared"
            return edge if same else _assume(edge, edge.evidence, why) if why else None
        return _assume(edge, edge.evidence, f"{node.version} is declared, and it is not exact")
    sure: list[SecEvidence] = []
    maybe: list[SecEvidence] = []
    why = ""
    for place in edge.evidence:
        here = [r for r in node.references if r.file == place.file]
        exact = [r for r in here if r.line == place.line] or here
        answers = {_asks_for(reference, version) for reference in exact}
        if answers == {True}:
            sure.append(place)
        elif not answers or answers != {False}:
            maybe.append(place)
            stated = sorted(a for a in answers if isinstance(a, str))
            why = why or (stated[0] if len(answers) == 1 and stated
                          else "it is not known which version is used here")
    if sure:
        return edge.model_copy(update={"evidence": sure})
    return _assume(edge, maybe, why) if maybe or not edge.evidence else None


def _assume(edge: UsageEdge, evidence: list[SecEvidence], why: str) -> UsageEdge:
    return edge.model_copy(
        update={"evidence": evidence, "assumption": "; ".join(filter(None, [why, edge.assumption]))}
    )


# -- the search ------------------------------------------------------------------------


def affected_by(
    graph: UsageGraph,
    start: str,
    *,
    max_depth: int = DEFAULT_MAX_DEPTH,
    max_items: int = DEFAULT_MAX_ITEMS,
) -> AffectedReport:
    """Everything that uses ``start`` (``kind:name`` or ``kind:name@version``)."""
    nodes, version = _find(graph, start)
    kind = nodes[0].kind or ""
    begin = {node.id for node in nodes}
    edges = [edge for edge in graph.edges if edge.source not in begin]
    if version is not None:
        edges = [
            kept for edge in edges
            if (kept := _of_version(edge, graph.nodes[edge.target], version)
                if edge.target in begin else edge)
        ]
        if not any(edge.target in begin for edge in edges) and any(
            edge.target in begin for edge in graph.edges
        ):
            stated = sorted({v for node in nodes for v in _start(node).versions})
            raise UnknownStart(
                f"nothing asks for version {version} of {nodes[0].label}"
                + (f"; stated: {', '.join(stated)}" if stated else "")
            )
    if kind == SDK:
        edges = _in_files_of(graph, begin, edges)

    users = _users(edges)
    order = {key: number for number, key in enumerate(graph.nodes)}
    reached: dict[str, tuple[int, UsageEdge | None]] = {}
    #: assumed first, then depth: a proven path is preferred to a shorter guess
    heap: list[tuple[bool, int, int, str, int]] = [
        (False, 0, order[key], key, -1) for key in sorted(begin)
    ]
    unsure: dict[str, bool] = {}
    cut_depth: set[str] = set()
    truncated: list[Truncation] = []
    heapq.heapify(heap)
    while heap:
        assumed, depth, _, key, number = heapq.heappop(heap)
        if key in reached:
            continue
        if len(reached) - len(begin) >= max_items and key not in begin:
            left = {key, *(item[3] for item in heap)} - reached.keys()
            truncated.append(Truncation(limit="items", value=max_items, left=len(left)))
            break
        reached[key] = (depth, edges[number] if number >= 0 else None)
        unsure[key] = assumed
        for edge, position in users[key]:
            if edge.source in reached:
                continue
            if depth == max_depth:
                cut_depth.add(edge.source)
                continue
            heapq.heappush(
                heap,
                (assumed or edge.assumption is not None, depth + 1, order[edge.source],
                 edge.source, position),
            )
    if left_over := cut_depth - reached.keys():
        truncated.append(Truncation(limit="depth", value=max_depth, left=len(left_over)))

    items = [
        AffectedItem(
            id=key, type=graph.nodes[key].type, label=graph.nodes[key].label,
            direct=depth == 1, certain=not unsure[key], path=_path(graph, reached, key),
        )
        for key, (depth, _) in reached.items() if key not in begin
    ]
    sure = {item.id for item in items if item.certain} | begin
    about = _GAPS[kind]
    not_known = [g for g in graph.gaps if g.about in about and g.node not in sure]
    incomplete = list(graph.incomplete)
    by_type: dict[str, int] = defaultdict(int)
    for item in items:
        by_type[item.type] += 1
    return AffectedReport(
        start=start.strip(),
        version=version,
        starts=sorted((_start(node) for node in nodes), key=lambda p: (p.name, p.provider or "")),
        status="affected" if any(item.certain for item in items)
        else "possibly_affected" if items else "none_found",
        complete=not (truncated or not_known or incomplete),
        counts={
            "total": len(items),
            "direct": sum(item.direct for item in items),
            "indirect": sum(not item.direct for item in items),
            "assumed": sum(not item.certain for item in items),
        },
        by_type=dict(sorted(by_type.items())),
        items=items,
        truncated=truncated,
        not_known=not_known,
        incomplete=incomplete,
        source_url_template=graph.source_url_template,
    )


def _in_files_of(graph: UsageGraph, begin: set[str], edges: list[UsageEdge]) -> list[UsageEdge]:
    """Without the uses of a model in files that do not import the SDK.

    A model that two files call, one of them through another SDK, is one component.
    """
    packages = set(begin)
    users = _users(edge for edge in edges if graph.nodes[edge.source].type == "package")
    todo = list(begin)
    while todo:
        for edge, _ in users[todo.pop()]:
            if edge.source not in packages:
                packages.add(edge.source)
                todo.append(edge.source)
    files = {
        place.file for edge in edges if edge.target in packages and edge.type == "imports"
        for place in edge.evidence
    }
    kept: list[UsageEdge] = []
    for edge in edges:
        if graph.nodes[edge.target].type in _SHARED:
            places = [place for place in edge.evidence if place.file in files]
            if not places:
                continue
            edge = edge.model_copy(update={"evidence": places})
        kept.append(edge)
    return kept


def _path(
    graph: UsageGraph, reached: dict[str, tuple[int, UsageEdge | None]], key: str
) -> list[PathStep]:
    steps: list[PathStep] = []
    edge = reached[key][1]
    while edge is not None:
        user, used = graph.nodes[edge.source], graph.nodes[edge.target]
        steps.append(
            PathStep(
                user=user.label, user_type=user.type, relation=edge.type,
                used=used.label, used_type=used.type,
                evidence=edge.evidence[:MAX_EVIDENCE], evidence_total=len(edge.evidence),
                assumption=edge.assumption,
            )
        )
        edge = reached[edge.target][1]
    return steps[::-1]
