"""Security-significant drift between two evidence-backed AIBOM scans.

Traditional BOM diffs answer whether a component was added or removed.  This
module also compares *behavioral context*: a prompt becoming user-controlled,
crossing a new trust boundary, changing its model target, or moving from merely
declared to invoked/reachable usage.
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from enum import Enum
from pathlib import PurePosixPath
from typing import Any

from pydantic import BaseModel, Field

from aibom.detectors.flow import is_potential
from aibom.exposure import ExposurePath, PromptSlot, build_exposure_paths, prompt_slots
from aibom.identity import declared_fields, logical_keys, tool_signature
from aibom.impact import (
    DIRECT,
    INSTRUCTION,
    ROUTE_LABELS,
    UNKNOWN,
    ImpactPath,
    build_impact_paths,
    build_unresolved_impacts,
    is_unresolved,
    unresolved_impact,
)
from aibom.models.analysis import (
    AnalysisQuality,
    AnalysisStatus,
    IncompleteReason,
    Reachability,
)
from aibom.models.entities import Agent, Entity, EntityType, Package, Prompt, Tool
from aibom.models.evidence import Evidence
from aibom.models.findings import Finding, Severity
from aibom.policy import analysis_quality, unanalyzed_code
from aibom.service import ScanResult


class DriftKind(str, Enum):
    """Stable machine-readable change categories."""

    EXPOSURE_ADDED = "exposure_added"
    EXPOSURE_REMOVED = "exposure_removed"
    EXPOSURE_UNRESOLVED = "exposure_unresolved"
    IMPACT_PATH_ADDED = "impact_path_added"
    IMPACT_PATH_REMOVED = "impact_path_removed"
    IMPACT_PATH_CHANGED = "impact_path_changed"
    IMPACT_PATH_REDUCED = "impact_path_reduced"
    IMPACT_PATH_UNRESOLVED = "impact_path_unresolved"
    TOOL_REACHABILITY_ESCALATED = "tool_reachability_escalated"
    PROMPT_CONTENT_CHANGED = "prompt_content_changed"
    PROMPT_TARGET_CHANGED = "prompt_target_changed"
    TRUST_BOUNDARY_CHANGED = "trust_boundary_changed"
    USAGE_ESCALATED = "usage_escalated"
    COMPONENT_ADDED = "component_added"
    COMPONENT_REMOVED = "component_removed"
    COMPONENT_CHANGED = "component_changed"
    FINDING_ADDED = "finding_added"
    FINDING_RESOLVED = "finding_resolved"
    ANALYSIS_INCOMPLETE = "analysis_incomplete"


class DriftChange(BaseModel):
    """One auditable change between the baseline and candidate scan."""

    id: str
    kind: DriftKind
    severity: Severity
    title: str
    description: str
    entity_type: str | None = None
    before_id: str | None = None
    after_id: str | None = None
    before_name: str | None = None
    after_name: str | None = None
    before_evidence: list[Evidence] = Field(default_factory=list)
    after_evidence: list[Evidence] = Field(default_factory=list)
    evidence_level: str | None = Field(
        default=None,
        description=(
            "For path changes: proven_static | potential | unknown. Independent of "
            "severity; an unknown change never gates."
        ),
    )
    details: dict[str, Any] = Field(default_factory=dict)

    @property
    def gates(self) -> bool:
        """Whether this change may fail a ``--fail-on`` gate."""
        return self.evidence_level != "unknown"


class BomComparison(BaseModel):
    """What "the AIBOM did not change" means for one comparison."""

    identical: bool
    compared_types: list[str] = Field(
        default_factory=list,
        description="Entity types compared (name, version and security metadata).",
    )
    excluded: list[str] = Field(
        default_factory=lambda: ["prompt (behavior; compared as exposure/impact paths)"],
    )
    baseline_components: int = 0
    candidate_components: int = 0
    added: list[str] = Field(default_factory=list)
    removed: list[str] = Field(default_factory=list)
    changed: list[str] = Field(default_factory=list)


class DriftAnalysisQuality(BaseModel):
    """How complete each side of the comparison is, independent of the changes."""

    baseline: AnalysisQuality
    candidate: AnalysisQuality
    notes: list[str] = Field(
        default_factory=list,
        description="What an incomplete side leaves uncertain in this report.",
    )

    @property
    def complete(self) -> bool:
        return (
            self.baseline.status is AnalysisStatus.COMPLETE
            and self.candidate.status is AnalysisStatus.COMPLETE
        )


class DriftReport(BaseModel):
    """Complete deterministic comparison of two scan results."""

    baseline_target: str
    candidate_target: str
    changes: list[DriftChange] = Field(default_factory=list)
    severity_counts: dict[str, int] = Field(default_factory=dict)
    kind_counts: dict[str, int] = Field(default_factory=dict)
    bom: BomComparison | None = None
    security_boundary_changed: bool = Field(
        default=False,
        description="A proven or potential exposure/impact path was added or changed.",
    )
    analysis_incomplete: bool = Field(
        default=False,
        description="Some production source files of the candidate could not be analyzed, so "
        "an unchanged boundary is not established for them.",
    )
    unanalyzed_files: list[str] = Field(default_factory=list)
    analysis_quality: DriftAnalysisQuality | None = Field(
        default=None,
        description="Completion state of both sides; null in reports saved before it existed.",
    )


def compare_scan_results(baseline: ScanResult, candidate: ScanResult) -> DriftReport:
    """Compare two scans, including trust-boundary and usage-state changes."""

    changes: list[DriftChange] = []
    changes.extend(_compare_impacts(baseline, candidate))
    changes.extend(_compare_exposures(baseline, candidate))
    changes.extend(_compare_prompts(baseline, candidate))
    changes.extend(_compare_entities(baseline, candidate))
    changes.extend(_compare_tools(baseline, candidate, changes))
    changes.extend(_compare_findings(baseline, candidate))
    changes.extend(_compare_coverage(baseline, candidate))
    changes.sort(key=lambda change: (-change.severity.rank, change.kind.value, change.id))

    severity_counts = {severity.value: 0 for severity in Severity}
    kind_counts = {kind.value: 0 for kind in DriftKind}
    for change in changes:
        severity_counts[change.severity.value] += 1
        kind_counts[change.kind.value] += 1

    quality = _analysis_quality(baseline, candidate)
    unanalyzed = [issue.path for issue in quality.candidate.issues]
    _mark_unconfirmed(changes, set(unanalyzed))
    # The user message an input was moved to is part of that reduction.
    reduced = {
        change.after_id for change in changes if change.kind is DriftKind.IMPACT_PATH_REDUCED
    }
    return DriftReport(
        analysis_incomplete=bool(unanalyzed),
        unanalyzed_files=unanalyzed,
        analysis_quality=quality,
        baseline_target=baseline.inventory.metadata.target,
        candidate_target=candidate.inventory.metadata.target,
        changes=changes,
        severity_counts=severity_counts,
        kind_counts=kind_counts,
        bom=compare_boms(baseline, candidate),
        security_boundary_changed=any(
            change.kind in _BOUNDARY_KINDS
            and change.gates
            and not (
                change.kind is DriftKind.EXPOSURE_ADDED
                and change.severity is Severity.INFO
                and change.after_id in reduced
            )
            for change in changes
        ),
    )


_BOUNDARY_KINDS = {
    DriftKind.EXPOSURE_ADDED,
    DriftKind.IMPACT_PATH_ADDED,
    DriftKind.IMPACT_PATH_CHANGED,
    DriftKind.TRUST_BOUNDARY_CHANGED,
    DriftKind.TOOL_REACHABILITY_ESCALATED,
}


def _compare_exposures(
    baseline: ScanResult,
    candidate: ScanResult,
) -> list[DriftChange]:
    moves = _SinkMoves(baseline, candidate)
    before = {path.prompt_anchor: path for path in build_exposure_paths(baseline.inventory)}
    after = _pair_relocated(
        before,
        {path.prompt_anchor: path for path in build_exposure_paths(candidate.inventory)},
        moves,
    )
    changes: list[DriftChange] = []

    for anchor in sorted(after.keys() - before.keys()):
        path = after[anchor]
        severity = Severity.HIGH if path.privileged else Severity.INFO
        description = (
            f"Untrusted {path.source_kind} now reaches {path.sink_kind}"
            f"{_model_suffix(path)} across {path.trust_boundary}."
        )
        changes.append(
            _change(
                DriftKind.EXPOSURE_ADDED,
                severity,
                "New privileged prompt exposure"
                if path.privileged
                else "New untrusted prompt input path",
                description,
                entity_type=EntityType.PROMPT.value,
                after_id=path.prompt_id,
                after_name=path.prompt_name,
                after_evidence=path.source_evidence,
                evidence_level=_exposure_level(path),
                details=_exposure_details(path),
            )
        )

    for anchor in sorted(before.keys() - after.keys()):
        path = before[anchor]
        if (slot := moves.unresolved(anchor)) is not None:
            changes.append(
                _change(
                    DriftKind.EXPOSURE_UNRESOLVED,
                    Severity.INFO,
                    "Prompt input can no longer be traced",
                    f"{path.source_kind} reached {path.sink_kind} before. What fills it now "
                    "could not be resolved statically, so this is not a confirmed fix.",
                    entity_type=EntityType.PROMPT.value,
                    before_id=path.prompt_id,
                    after_id=slot.prompt.id,
                    before_name=path.prompt_name,
                    after_name=slot.prompt.name,
                    before_evidence=path.source_evidence,
                    after_evidence=slot.prompt.source_evidence,
                    evidence_level=UNKNOWN,
                    details=_exposure_details(path),
                )
            )
            continue
        changes.append(
            _change(
                DriftKind.EXPOSURE_REMOVED,
                Severity.INFO,
                "Prompt exposure removed",
                f"The previous {path.source_kind} -> {path.sink_kind} path is no longer proven.",
                entity_type=EntityType.PROMPT.value,
                before_id=path.prompt_id,
                before_name=path.prompt_name,
                before_evidence=path.source_evidence,
                details=_exposure_details(path),
            )
        )

    for anchor in sorted(before.keys() & after.keys()):
        old, new = before[anchor], after[anchor]
        if old.trust_boundary != new.trust_boundary:
            changes.append(
                _change(
                    DriftKind.TRUST_BOUNDARY_CHANGED,
                    Severity.MEDIUM,
                    "Prompt trust boundary changed",
                    f"Trust boundary changed from {old.trust_boundary} "
                    f"to {new.trust_boundary}.",
                    entity_type=EntityType.PROMPT.value,
                    before_id=old.prompt_id,
                    after_id=new.prompt_id,
                    before_name=old.prompt_name,
                    after_name=new.prompt_name,
                    before_evidence=old.source_evidence,
                    after_evidence=new.source_evidence,
                    details={
                        "before_trust_boundary": old.trust_boundary,
                        "after_trust_boundary": new.trust_boundary,
                    },
                )
            )
    return changes


class _SinkMoves:
    """Whether a path may be the same path at another sink.

    Two paths with the same shape are not the same path when both sinks exist
    in both revisions: one route was fixed and another one broke.  A sink only
    moved if its old place lost one and its new place gained one, or if the
    same file still serves it from the same route in another order.
    """

    def __init__(self, baseline: ScanResult, candidate: ScanResult) -> None:
        self._before = {slot.anchor: slot for slot in prompt_slots(baseline.inventory)}
        self._after = {slot.anchor: slot for slot in prompt_slots(candidate.inventory)}
        self._count_before = Counter(slot.key for slot in self._before.values())
        self._count_after = Counter(slot.key for slot in self._after.values())

    def candidate_agent(self, anchor: str) -> str | None:
        """The agent that a baseline prompt belongs to in the candidate."""
        slot = self._after.get(anchor)
        return slot.prompt.agent_site if slot is not None else None

    def unresolved(self, anchor: str) -> PromptSlot | None:
        """The candidate prompt of a baseline one, if its input cannot be traced.

        A path that is gone for this reason was not shown to be fixed.
        """
        same = self._after.get(anchor)
        if same is not None:
            return same if is_unresolved(same.prompt) else None
        return next(
            (
                slot
                for slot in self._after.values()
                if slot.key[1:] == self._before[anchor].key[1:]
                and is_unresolved(slot.prompt)
                and self.possible(anchor, slot.anchor)
            ),
            None,
        )

    def possible(self, old_anchor: str, new_anchor: str) -> bool:
        old, new = self._before.get(old_anchor), self._after.get(new_anchor)
        if old is None or new is None:
            return False
        if old.key == new.key:
            return _route(old) == _route(new)
        return (
            self._count_before[old.key] > self._count_after[old.key]
            and self._count_after[new.key] > self._count_before[new.key]
        )


def _route(slot: PromptSlot) -> list[str]:
    return slot.prompt.reachability_path


def _pair_relocated(
    before: dict[str, ExposurePath], after: dict[str, ExposurePath], moves: _SinkMoves
) -> dict[str, ExposurePath]:
    """Re-key a candidate exposure whose sink only moved (file, function, lines).

    Two exposures with the same source kind, sink kind, trust boundary,
    privilege and models are the same exposure when neither has a slot match and
    the sink itself moved.
    """

    def key(path: ExposurePath) -> tuple[object, ...]:
        return (
            path.source_kind,
            path.sink_kind,
            path.trust_boundary,
            path.privileged,
            tuple(path.model_names),
        )

    unmatched_before = [anchor for anchor in sorted(before) if anchor not in after]
    rekeyed = dict(after)
    for anchor in sorted(after.keys() - before.keys()):
        match = next(
            (
                old
                for old in unmatched_before
                if key(before[old]) == key(after[anchor]) and moves.possible(old, anchor)
            ),
            None,
        )
        if match is None:
            continue
        unmatched_before.remove(match)
        rekeyed[match] = rekeyed.pop(anchor)
    return rekeyed


def _compare_impacts(
    baseline: ScanResult,
    candidate: ScanResult,
) -> list[DriftChange]:
    """Compare impact paths, matching first by prompt slot, then semantically.

    The prompt slot is line-insensitive; the semantic key additionally ignores
    which file and function the sink lives in.  A path whose sink moved to
    another file, or whose builder was renamed, is therefore the *same* path —
    not one removal plus one addition.
    """
    before_paths = build_impact_paths(baseline.inventory)
    after_paths = build_impact_paths(candidate.inventory)
    moves = _SinkMoves(baseline, candidate)
    pairs: list[tuple[ImpactPath, ImpactPath]] = []
    added: list[ImpactPath] = []
    removed: list[ImpactPath] = []
    for path_class in ROUTE_LABELS:
        matched = _match_paths(
            [path for path in before_paths if path.path_class == path_class],
            [path for path in after_paths if path.path_class == path_class],
            moves,
        )
        pairs.extend(matched[0])
        added.extend(matched[1])
        removed.extend(matched[2])
    changes: list[DriftChange] = []
    lost_track: set[str] = set()

    for path in added:
        stronger = _replaced_path(path, removed, moves)
        if stronger is not None:
            known = moves.unresolved(stronger.prompt_anchor) is None
            changes.append(
                _reduced_change(
                    stronger,
                    path,
                    "Untrusted input moved out of privileged instructions"
                    if known
                    else "Untrusted input is now a user message; the instructions are unknown",
                    (
                        f"{path.source_kind} no longer reaches the instructions of the agent "
                        f"with {', '.join(path.tool_names)}; it is now a user message."
                        if known
                        else f"{path.source_kind} now reaches the agent with "
                        f"{', '.join(path.tool_names)} as a user message. The origin of its "
                        "instructions is unknown, so they may still be controlled."
                    )
                    + " The tools are still reachable, at lower severity.",
                )
            )
            continue
        changes.append(
            _change(
                DriftKind.IMPACT_PATH_ADDED,
                path.severity,
                _added_title(path),
                (
                    f"Untrusted {path.source_kind} can now reach {_destination(path)} "
                    f"directly bound tool(s) {', '.join(path.tool_names)}, with potential "
                    f"to {path.consequence}."
                ),
                entity_type=EntityType.PROMPT.value,
                after_id=path.prompt_id,
                after_name=path.prompt_name,
                after_evidence=path.source_evidence,
                evidence_level=path.evidence_level,
                details=_impact_details(path),
            )
        )

    for path in removed:
        slot = None
        if path.path_class in (INSTRUCTION, DIRECT):
            slot = moves.unresolved(path.prompt_anchor)
        if slot is not None and slot.prompt.capabilities:
            now = unresolved_impact(slot)
            lost_track.add(now.id)
            changes.append(
                _change(
                    DriftKind.IMPACT_PATH_UNRESOLVED,
                    Severity.INFO,
                    "Agent capability path can no longer be traced",
                    f"{path.source_kind} reached bound tool(s) {', '.join(path.tool_names)} "
                    f"before. {now.sink_kind} still drives {', '.join(now.tool_names)}, but "
                    "its input could not be resolved statically. This is not a confirmed "
                    "fix and is not gated; review it manually.",
                    entity_type=EntityType.PROMPT.value,
                    before_id=path.prompt_id,
                    after_id=now.prompt_id,
                    before_name=path.prompt_name,
                    after_name=now.prompt_name,
                    before_evidence=path.source_evidence,
                    after_evidence=now.source_evidence or slot.prompt.source_evidence,
                    evidence_level=now.evidence_level,
                    details=_impact_details(now) | {"before": _impact_details(path)},
                )
            )
            continue
        changes.append(
            _change(
                DriftKind.IMPACT_PATH_REMOVED,
                Severity.INFO,
                "Agent capability blast radius removed",
                (
                    f"The previous prompt-to-tool path for "
                    f"{', '.join(path.tool_names)} is no longer proven."
                ),
                entity_type=EntityType.PROMPT.value,
                before_id=path.prompt_id,
                before_name=path.prompt_name,
                before_evidence=path.source_evidence,
                evidence_level=path.evidence_level,
                details=_impact_details(path),
            )
        )

    for old, new in pairs:
        same_surface = _impact_signature(old) == _impact_signature(new)
        same_level = old.evidence_level == new.evidence_level
        approval_lost = same_surface and _approved(old) - _approved(new)
        approval_gained = same_surface and _approved(new) - _approved(old)
        if same_surface and same_level and not approval_lost:
            if approval_gained:
                changes.append(
                    _reduced_change(
                        old,
                        new,
                        "Agent tool now requires approval",
                        f"Calls to {_tools_of(approval_gained)} now need a person's approval.",
                    )
                )
            continue
        if approval_lost:
            description = (
                f"Calls to {_tools_of(approval_lost)} no longer need a person's approval."
            )
        elif same_surface:
            description = (
                f"The evidence for the path to {', '.join(new.tool_names)} changed from "
                f"{old.evidence_level} to {new.evidence_level}."
            )
        else:
            description = (
                f"The directly bound impact surface changed from "
                f"{', '.join(old.tool_names)} to {', '.join(new.tool_names)}."
            )
        changes.append(
            _change(
                DriftKind.IMPACT_PATH_CHANGED,
                new.severity,
                "Agent capability blast radius changed",
                description,
                entity_type=EntityType.PROMPT.value,
                before_id=old.prompt_id,
                after_id=new.prompt_id,
                before_name=old.prompt_name,
                after_name=new.prompt_name,
                before_evidence=old.source_evidence,
                after_evidence=new.source_evidence,
                evidence_level=new.evidence_level,
                details={
                    "before": _impact_details(old),
                    "after": _impact_details(new),
                },
            )
        )

    # Unresolved candidates: shown so silence is not read as safety, never gated.
    previous = [
        *(path for path in before_paths if path.path_class == INSTRUCTION),
        *build_unresolved_impacts(baseline.inventory),
    ]
    known_before = {path.prompt_anchor for path in previous}
    known_semantic = {(path.sink_kind, _impact_signature(path)) for path in previous}
    for path in build_unresolved_impacts(candidate.inventory):
        if path.id in lost_track or path.prompt_anchor in known_before or (
            (path.sink_kind, _impact_signature(path)) in known_semantic
        ):
            continue
        changes.append(
            _change(
                DriftKind.IMPACT_PATH_UNRESOLVED,
                Severity.INFO,
                "Unresolved input to a privileged prompt with a bound tool",
                (
                    f"{path.sink_kind} now drives bound tool(s) {', '.join(path.tool_names)} "
                    "but its input could not be resolved statically. This is not a proven "
                    "path and is not gated; review it manually."
                ),
                entity_type=EntityType.PROMPT.value,
                after_id=path.prompt_id,
                after_name=path.prompt_name,
                after_evidence=path.source_evidence,
                evidence_level=path.evidence_level,
                details=_impact_details(path),
            )
        )
    return changes


def _destination(path: ImpactPath) -> str:
    if path.path_class == INSTRUCTION:
        return "privileged instructions for"
    return f"an agent as {'a ' if path.path_class == DIRECT else ''}{path.route_label} next to"


def _replaced_path(
    path: ImpactPath, removed: list[ImpactPath], moves: _SinkMoves
) -> ImpactPath | None:
    """The stronger path of the same agent that this one is what is left of.

    Moving input from the instructions into the user message is the recommended
    fix, so it must not fail a gate.  It only counts when the same agent lost
    the stronger path and its tools did not grow or lose an approval.
    """
    if path.path_class != DIRECT or not path.agent_site:
        return None
    return next(
        (
            old
            for old in removed
            if old.path_class == INSTRUCTION
            and moves.candidate_agent(old.prompt_anchor) == path.agent_site
            and set(_impact_signature(path)) <= set(_impact_signature(old))
            and not (_approved(old) & set(_impact_signature(path))) - _approved(path)
        ),
        None,
    )


def _reduced_change(
    old: ImpactPath, new: ImpactPath, title: str, description: str
) -> DriftChange:
    return _change(
        DriftKind.IMPACT_PATH_REDUCED,
        Severity.INFO,
        title,
        description,
        entity_type=EntityType.PROMPT.value,
        before_id=old.prompt_id,
        after_id=new.prompt_id,
        before_name=old.prompt_name,
        after_name=new.prompt_name,
        before_evidence=old.source_evidence,
        after_evidence=new.source_evidence,
        evidence_level=new.evidence_level,
        details={"before": _impact_details(old), "after": _impact_details(new)},
    )


def _match_paths(
    before: list[ImpactPath], after: list[ImpactPath], moves: _SinkMoves
) -> tuple[list[tuple[ImpactPath, ImpactPath]], list[ImpactPath], list[ImpactPath]]:
    pairs: list[tuple[ImpactPath, ImpactPath]] = []
    after_by_anchor = {path.prompt_anchor: path for path in after}
    remaining_before: list[ImpactPath] = []
    used: set[str] = set()
    for path in before:
        match = after_by_anchor.get(path.prompt_anchor)
        if match is not None and match.id not in used:
            pairs.append((path, match))
            used.add(match.id)
        else:
            remaining_before.append(path)
    remaining_after = [path for path in after if path.id not in used]
    removed: list[ImpactPath] = []
    for path in remaining_before:
        match = next(
            (
                item
                for item in remaining_after
                if item.semantic_key == path.semantic_key
                and moves.possible(path.prompt_anchor, item.prompt_anchor)
            ),
            None,
        )
        if match is None:
            removed.append(path)
            continue
        pairs.append((path, match))
        remaining_after.remove(match)
    return pairs, remaining_after, removed


def _added_title(path: ImpactPath) -> str:
    if path.evidence_level == "proven_static":
        return "New agent capability blast radius"
    return "New potential agent capability blast radius"


def compare_boms(baseline: ScanResult, candidate: ScanResult) -> BomComparison:
    """Whether the two component inventories are identical, and over what scope.

    Prompts are excluded on purpose: they are behavior, compared separately as
    exposure and impact paths.  Packages count whether or not they are AI
    packages, because a changed dependency is a changed BOM.
    """
    shared = shared_names(baseline, candidate)
    before = _component_signature(baseline, shared)
    after = _component_signature(candidate, shared)
    before_keys = {item[:2]: item for item in before}
    after_keys = {item[:2]: item for item in after}
    changed = sorted(
        key for key in before_keys.keys() & after_keys.keys() if before_keys[key] != after_keys[key]
    )
    return BomComparison(
        identical=before == after,
        compared_types=sorted({item[0] for item in [*before, *after]}),
        baseline_components=len(before),
        candidate_components=len(after),
        added=sorted(f"{kind}:{name}" for kind, name in after_keys.keys() - before_keys.keys()),
        removed=sorted(f"{kind}:{name}" for kind, name in before_keys.keys() - after_keys.keys()),
        changed=[f"{kind}:{name}" for kind, name in changed],
    )


def shared_names(*results: ScanResult) -> set[tuple[str, str]]:
    """Names that alone do not tell a component: two providers use them in one scan."""
    shared: set[tuple[str, str]] = set()
    for result in results:
        names = Counter(
            (entity.type.value, entity.name.strip().lower())
            for entity in result.inventory.entities
        )
        shared |= {name for name, count in names.items() if count > 1}
    return shared


def component_keys(
    result: ScanResult, shared: set[tuple[str, str]]
) -> dict[str, tuple[str, str]]:
    """(type, label) per entity id, the same for one component in both revisions."""
    logical = logical_keys(result.inventory)
    keys: dict[str, tuple[str, str]] = {}
    for entity in result.inventory.entities:
        kind, name = entity.type.value, entity.name.strip().lower()
        if isinstance(entity, Agent):
            # Its name holds a line number, which an unrelated edit moves.
            _, file, _, ordinal = logical[entity.id]
            name = f"agent@{file}#{int(ordinal) + 1} ({entity.framework or 'unknown'})"
        elif (kind, name) in shared:
            name = f"{name} ({entity.provider_key() or 'unknown'})"
        keys[entity.id] = (kind, name)
    return keys


def _component_signature(
    result: ScanResult, shared: set[tuple[str, str]]
) -> list[tuple[str, ...]]:
    keys = component_keys(result, shared)
    signature: set[tuple[str, ...]] = set()
    for entity in result.inventory.entities:
        if isinstance(entity, Prompt):
            continue
        fields = declared_fields(entity)
        signature.add(
            (
                *keys[entity.id],
                str(getattr(entity, "version", "") or ""),
                repr(sorted(fields.items())),
            )
        )
    return sorted(signature)


def _compare_prompts(
    baseline: ScanResult,
    candidate: ScanResult,
) -> list[DriftChange]:
    before = {slot.anchor: slot.prompt for slot in prompt_slots(baseline.inventory)}
    after = {slot.anchor: slot.prompt for slot in prompt_slots(candidate.inventory)}
    changes: list[DriftChange] = []
    for anchor in sorted(before.keys() & after.keys()):
        old, new = before[anchor], after[anchor]
        common = {
            "entity_type": EntityType.PROMPT.value,
            "before_id": old.id,
            "after_id": new.id,
            "before_name": old.name,
            "after_name": new.name,
            "before_evidence": old.source_evidence,
            "after_evidence": new.source_evidence,
        }
        if old.content_hash and new.content_hash and old.content_hash != new.content_hash:
            changes.append(
                _change(
                    DriftKind.PROMPT_CONTENT_CHANGED,
                    Severity.LOW,
                    "Prompt content changed",
                    "A statically resolved prompt changed; only its hashes are retained.",
                    details={
                        "before_hash": old.content_hash,
                        "after_hash": new.content_hash,
                    },
                    **common,
                )
            )
        if sorted(old.model_refs) != sorted(new.model_refs):
            changes.append(
                _change(
                    DriftKind.PROMPT_TARGET_CHANGED,
                    Severity.MEDIUM,
                    "Prompt model target changed",
                    "The model consuming this prompt changed.",
                    details={
                        "before_models": sorted(old.model_refs),
                        "after_models": sorted(new.model_refs),
                    },
                    **common,
                )
            )
    return changes


def _compare_entities(
    baseline: ScanResult,
    candidate: ScanResult,
) -> list[DriftChange]:
    shared = shared_names(baseline, candidate)
    keys_baseline = component_keys(baseline, shared)
    keys_candidate = component_keys(candidate, shared)
    before = {
        keys_baseline[entity.id]: entity
        for entity in baseline.inventory.entities
        if not isinstance(entity, Prompt) and _ai_relevant(entity)
    }
    after = {
        keys_candidate[entity.id]: entity
        for entity in candidate.inventory.entities
        if not isinstance(entity, Prompt) and _ai_relevant(entity)
    }
    changes: list[DriftChange] = []

    for key in sorted(after.keys() - before.keys()):
        entity = after[key]
        changes.append(
            _change(
                DriftKind.COMPONENT_ADDED,
                Severity.LOW,
                "AI component added",
                f"'{entity.name}' is new in the candidate AIBOM.",
                entity_type=entity.type.value,
                after_id=entity.id,
                after_name=entity.name,
                after_evidence=entity.source_evidence,
            )
        )
    for key in sorted(before.keys() - after.keys()):
        entity = before[key]
        changes.append(
            _change(
                DriftKind.COMPONENT_REMOVED,
                Severity.INFO,
                "AI component removed",
                f"'{entity.name}' is no longer present in the candidate AIBOM.",
                entity_type=entity.type.value,
                before_id=entity.id,
                before_name=entity.name,
                before_evidence=entity.source_evidence,
            )
        )
    for key in sorted(before.keys() & after.keys()):
        old, new = before[key], after[key]
        old_state, old_rank = _usage_state(old)
        new_state, new_rank = _usage_state(new)
        if new_rank > old_rank:
            severity = Severity.MEDIUM if new_rank >= 4 else Severity.LOW
            changes.append(
                _change(
                    DriftKind.USAGE_ESCALATED,
                    severity,
                    "AI component usage escalated",
                    f"'{new.name}' moved from {old_state} to {new_state}.",
                    entity_type=new.type.value,
                    before_id=old.id,
                    after_id=new.id,
                    before_name=old.name,
                    after_name=new.name,
                    before_evidence=old.source_evidence,
                    after_evidence=new.source_evidence,
                    details={"before_usage": old_state, "after_usage": new_state},
                )
            )

        old_fields = declared_fields(old)
        new_fields = declared_fields(new)
        if old_fields != new_fields:
            changes.append(
                _change(
                    DriftKind.COMPONENT_CHANGED,
                    Severity.MEDIUM,
                    "AI component security metadata changed",
                    "Version, revision, endpoint, or capability metadata changed "
                    f"for '{new.name}'.",
                    entity_type=new.type.value,
                    before_id=old.id,
                    after_id=new.id,
                    before_name=old.name,
                    after_name=new.name,
                    before_evidence=old.source_evidence,
                    after_evidence=new.source_evidence,
                    details={"before": old_fields, "after": new_fields},
                )
            )
    return changes


def _compare_findings(
    baseline: ScanResult,
    candidate: ScanResult,
) -> list[DriftChange]:
    before = _group_findings(baseline.findings)
    after = _group_findings(candidate.findings)
    # A renamed file takes its findings along.
    gone = set(baseline.inventory.stats.files_read) - set(candidate.inventory.stats.files_read)
    for key in sorted(after.keys() - before.keys()):
        rule_id, file, subject = key
        old = next(
            (k for k in sorted(before) if k[0] == rule_id and k[2] == subject and k[1] in gone),
            None,
        )
        if file and old is not None and old not in after:
            before[key] = before.pop(old)
    changes: list[DriftChange] = []
    for key in sorted(after):
        for finding in after[key][len(before.get(key, ())) :]:
            changes.append(
                _change(
                    DriftKind.FINDING_ADDED,
                    finding.severity,
                    "New risk finding",
                    _finding_text(finding),
                    after_id=finding.entity_id,
                    after_name=finding.entity_name,
                    after_evidence=finding.source_evidence,
                    details={"rule_id": finding.rule_id},
                )
            )
    for key in sorted(before):
        for finding in before[key][len(after.get(key, ())) :]:
            changes.append(
                _change(
                    DriftKind.FINDING_RESOLVED,
                    Severity.INFO,
                    "Risk finding resolved",
                    _finding_text(finding),
                    before_id=finding.entity_id,
                    before_name=finding.entity_name,
                    before_evidence=finding.source_evidence,
                    details={"rule_id": finding.rule_id},
                )
            )
    return changes


def _group_findings(findings: list[Finding]) -> dict[tuple[str, str, str], list[Finding]]:
    """Findings by what they are about.

    One about a component is identified by the component.  One about a place in
    the code, such as a hardcoded secret, is identified by the file and what
    was matched there, never the line; a second one is a second finding.
    """
    groups: dict[tuple[str, str, str], list[Finding]] = defaultdict(list)
    for finding in findings:
        if not _drift_finding(finding):
            continue
        key = finding_key(finding)
        if finding.entity_name or finding.entity_id:
            groups[key] = [finding]
        else:
            groups[key].append(finding)
    return groups


def finding_key(finding: Finding) -> tuple[str, str, str]:
    """Rule, file and subject; the file only if the finding is about a place."""
    subject = finding.entity_name or finding.entity_id
    evidence = finding.source_evidence[0] if finding.source_evidence else None
    if subject:
        return (finding.rule_id, "", subject)
    if evidence is not None:
        # A regex match quotes the whole line, which an unrelated edit changes.
        matched = evidence.snippet if evidence.kind == "ast" else evidence.matched_pattern
        return (finding.rule_id, evidence.file, matched)
    return (finding.rule_id, "", "")


def _finding_text(finding: Finding) -> str:
    text = f"{finding.rule_id}: {finding.title}"
    if finding.entity_name or finding.entity_id or not finding.source_evidence:
        return text
    return f"{text} ({finding.source_evidence[0].location()})"


#: Changes that read as an improvement, so they need the candidate to be analyzed.
_IMPROVEMENT_KINDS = {
    DriftKind.EXPOSURE_REMOVED,
    DriftKind.IMPACT_PATH_REMOVED,
    DriftKind.IMPACT_PATH_REDUCED,
    DriftKind.COMPONENT_REMOVED,
    DriftKind.FINDING_RESOLVED,
}


def _analysis_quality(baseline: ScanResult, candidate: ScanResult) -> DriftAnalysisQuality:
    quality = DriftAnalysisQuality(
        baseline=analysis_quality(baseline.inventory),
        candidate=analysis_quality(candidate.inventory),
    )
    if quality.baseline.issues:
        quality.notes.append(
            "The baseline was not fully analyzed: a path reported as new may have existed "
            "before, and what was fixed in those files is not shown."
        )
    if quality.candidate.issues:
        quality.notes.append(
            "The candidate was not fully analyzed: a path, finding or component that is gone "
            "is not confirmed as resolved, and a new path in those files is not shown."
        )
    return quality


def _mark_unconfirmed(changes: list[DriftChange], missed: set[str]) -> None:
    """Name the unanalyzed files an apparent improvement runs through.

    Only files in the change's own evidence are named.  Anything less direct is
    left to the report-level note.
    """
    for change in changes:
        if change.kind not in _IMPROVEMENT_KINDS:
            continue
        files = {evidence.file for evidence in change.before_evidence}
        # A removed path has its hops at the top level, a reduced one under "before".
        path = change.details.get("before", change.details)
        files |= {node["file"] for node in path.get("nodes", []) if node.get("file")}
        if unconfirmed := sorted(files & missed):
            change.details["unconfirmed_files"] = unconfirmed


def _compare_coverage(baseline: ScanResult, candidate: ScanResult) -> list[DriftChange]:
    """Source files the baseline was analyzed in and the candidate was not.

    Without this, breaking the syntax of a file removes every path in it and
    the comparison reads as an improvement.
    """
    known = set(unanalyzed_code(baseline.inventory))
    missed = set(unanalyzed_code(candidate.inventory))
    analyzed = set(baseline.inventory.stats.files_read) - known
    moved = {
        PurePosixPath(file).name
        for file in analyzed - set(candidate.inventory.stats.files_read) - missed
    }
    changes: list[DriftChange] = []
    for file in sorted(missed - known):
        lost = file in analyzed or PurePosixPath(file).name in moved
        unparsed = file in candidate.inventory.stats.unparsed_files
        reason = "has a syntax error" if unparsed else "is over the 2 MB limit or unreadable"
        changes.append(
            _change(
                DriftKind.ANALYSIS_INCOMPLETE,
                Severity.HIGH if lost else Severity.MEDIUM,
                "Source file can no longer be analyzed" if lost else "New file not analyzed",
                f"{file} {reason}, so paths from untrusted input to a tool were not looked "
                "for in it. "
                + (
                    "The baseline version was analyzed; this is lost coverage, not a fix."
                    if lost
                    else "It is not in the baseline."
                ),
                after_name=file,
                after_evidence=[
                    Evidence(
                        file=file,
                        line_start=_error_line(candidate, file),
                        line_end=_error_line(candidate, file),
                        snippet="<not analyzed>",
                        matched_pattern="parse-error" if unparsed else "file-not-read",
                        confidence=1.0,
                        kind="file",
                    )
                ],
                details={
                    "analyzed_in_baseline": lost,
                    "reason": candidate.inventory.stats.incomplete_reasons.get(
                        file, IncompleteReason.UNSPECIFIED
                    ).value,
                },
            )
        )
    return changes


def _error_line(result: ScanResult, file: str) -> int:
    for error in result.inventory.stats.parse_errors:
        if error.startswith(f"{file}:"):
            line = error[len(file) + 1 :].split(":", 1)[0]
            return max(int(line), 1) if line.isdigit() else 1
    return 1


def _change(
    kind: DriftKind,
    severity: Severity,
    title: str,
    description: str,
    **kwargs: Any,
) -> DriftChange:
    identity = "\x1f".join(
        (
            kind.value,
            str(kwargs.get("before_id") or ""),
            str(kwargs.get("after_id") or ""),
            str(kwargs.get("before_name") or ""),
            str(kwargs.get("after_name") or ""),
            description,
        )
    )
    return DriftChange(
        id=f"drift:{hashlib.sha256(identity.encode('utf-8')).hexdigest()[:16]}",
        kind=kind,
        severity=severity,
        title=title,
        description=description,
        **kwargs,
    )


def _exposure_level(path: ExposurePath) -> str:
    if is_potential(path.data_flow_path) or path.reachable is not Reachability.TRUE:
        return "potential"
    return "proven_static"


def _model_suffix(path: ExposurePath) -> str:
    return f" and model(s) {', '.join(path.model_names)}" if path.model_names else ""


def _exposure_details(path: ExposurePath) -> dict[str, Any]:
    return {
        "path_id": path.id,
        "prompt_anchor": path.prompt_anchor,
        "source_kind": path.source_kind,
        "sink_kind": path.sink_kind,
        "trust_boundary": path.trust_boundary,
        "privileged": path.privileged,
        "models": path.model_names,
        "reachable": path.reachable.value,
        "confidence": path.confidence,
        "flow_operations": [step.operation for step in path.data_flow_path],
    }


def _impact_details(path: ImpactPath) -> dict[str, Any]:
    return {
        "path_class": path.path_class,
        "evidence_level": path.evidence_level,
        "impact_severity": (path.impact_severity or path.severity).value,
        "cross_file": path.cross_file,
        "semantic_key": path.semantic_key,
        "changed_boundary": (
            f"untrusted {path.source_kind} -> {path.sink_kind} ({path.trust_boundary})"
        ),
        "potential_consequence": path.consequence,
        "limitations": list(path.limitations),
        "nodes": [node.model_dump() for node in path.nodes],
        "path_id": path.id,
        "exposure_path_id": path.exposure_path_id,
        "prompt_anchor": path.prompt_anchor,
        "source_kind": path.source_kind,
        "sink_kind": path.sink_kind,
        "trust_boundary": path.trust_boundary,
        "models": path.model_names,
        "tools": path.tool_names,
        "severity": path.severity.value,
        "reachable": path.reachable.value,
        "confidence": path.confidence,
        "binding": path.binding,
        "capabilities": [
            {
                "tool": item.tool_name,
                "kind": item.kind,
                "operation": item.operation,
                "impact": item.impact,
                "controlled_parameters": item.controlled_parameters,
                "approval_required": item.approval_required,
            }
            for item in path.capabilities
        ],
    }


def _impact_signature(
    path: ImpactPath,
) -> tuple[tuple[str, str, str, tuple[str, ...]], ...]:
    return tuple(
        sorted(
            (
                item.tool_name,
                item.kind,
                item.operation,
                tuple(item.controlled_parameters),
            )
            for item in path.capabilities
        )
    )


def _approved(path: ImpactPath) -> set[tuple[str, str, str, tuple[str, ...]]]:
    """The part of :func:`_impact_signature` that a person must approve."""
    return set(
        _impact_signature(
            path.model_copy(
                update={
                    "capabilities": [item for item in path.capabilities if item.approval_required]
                }
            )
        )
    )


def _tools_of(signature: set[tuple[str, str, str, tuple[str, ...]]]) -> str:
    return ", ".join(sorted({item[0] for item in signature}))


def _ai_relevant(entity: Entity) -> bool:
    return not isinstance(entity, Package) or entity.ai


def _usage_state(entity: Entity) -> tuple[str, int]:
    usage = entity.usage
    if usage.runtime_observed:
        return ("runtime_observed", 6)
    if usage.reachable.value == "true":
        return ("reachable", 5)
    if usage.invoked:
        return ("invoked", 4)
    if usage.instantiated:
        return ("instantiated", 3)
    if usage.imported:
        return ("imported", 2)
    if usage.declared:
        return ("declared", 1)
    return ("unknown", 0)


def _compare_tools(
    baseline: ScanResult, candidate: ScanResult, earlier: list[DriftChange]
) -> list[DriftChange]:
    """A tool newly reachable from untrusted input, by registration or binding.

    Tools are matched by name and file, then by name and capability signature
    (so moving a tool is not a change).  A bound tool already reported as part
    of a new impact path is not reported twice.
    """
    before = [e for e in baseline.inventory.entities if isinstance(e, Tool)]
    after = [e for e in candidate.inventory.entities if isinstance(e, Tool)]
    covered = {
        name
        for change in earlier
        if change.kind is DriftKind.IMPACT_PATH_ADDED
        for name in change.details.get("tools", [])
    }
    by_key = {tool.natural_key(): tool for tool in before}
    by_shape = {(tool.tool_name, tuple(tool_signature(tool))): tool for tool in before}
    changes: list[DriftChange] = []
    for tool in after:
        old = by_key.get(tool.natural_key()) or by_shape.get(
            (tool.tool_name, tuple(tool_signature(tool)))
        )
        old_state = old.state if old is not None else "absent"
        if tool.state != "potentially_reachable" or old_state == tool.state:
            continue
        if tool.tool_name in covered:
            continue
        worst = max(
            (Severity(item.severity) for item in tool.capabilities),
            key=lambda item: item.rank,
            default=Severity.MEDIUM,
        )
        # Registration proves who chooses the arguments, not that an attack
        # works, so this never reaches Critical on its own.
        severity = Severity.HIGH if worst.rank >= Severity.HIGH.rank else Severity.MEDIUM
        operations = ", ".join(dict.fromkeys(item.impact for item in tool.capabilities))
        changes.append(
            _change(
                DriftKind.TOOL_REACHABILITY_ESCALATED,
                severity,
                "Tool newly reachable from untrusted input",
                (
                    f"{tool.framework or 'agent'} tool '{tool.tool_name}' moved from "
                    f"{old_state} to {tool.state}; a caller-controlled parameter can "
                    f"{operations or 'reach a recognized operation'}."
                ),
                entity_type=EntityType.TOOL.value,
                before_id=old.id if old is not None else None,
                after_id=tool.id,
                before_name=old.name if old is not None else None,
                after_name=tool.name,
                after_evidence=[
                    *tool.source_evidence,
                    *(e for item in tool.capabilities for e in item.source_evidence),
                ],
                evidence_level="proven_static",
                details={
                    "before_state": old_state,
                    "after_state": tool.state,
                    "trust_boundary": tool.trust_boundary,
                    "capabilities": tool_signature(tool),
                },
            )
        )
    return changes


def _drift_finding(finding: Finding) -> bool:
    # These are represented more precisely by path-level changes.
    return finding.rule_id not in {
        "AIBOM-PROMPT-004",
        "AIBOM-IMPACT-001",
        "AIBOM-IMPACT-002",
        "AIBOM-IMPACT-003",
    }
