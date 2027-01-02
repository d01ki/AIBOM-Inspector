"""What changed in what the agents can do, between two revisions.

Compares the common form of :mod:`aibom.capability`.  Different questions stay
different changes: what a tool does (read, write, ...), what it does it to,
whether a person is asked first, and what the supplied policies allow.

Order, line numbers and a moved file are no change.  Where either side could
not be read, the result is ``review_required``: it is never counted as an
addition or as an improvement, and it never fails a ``--fail-on`` gate.
"""

from __future__ import annotations

import hashlib
from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from pathlib import PurePosixPath

from pydantic import BaseModel, Field

from aibom.agent_security.iam import glob_match
from aibom.agent_security.models import AgentSecurityReport, SecEvidence, Verdict
from aibom.capability import (
    AgentProfile,
    Capability,
    Effect,
    Target,
    TargetScope,
    ToolProfile,
    agent_capabilities,
)
from aibom.inventory import Inventory
from aibom.policy import unanalyzed_code

_LEVELS = ["info", "low", "medium", "high", "critical"]
_APPROVAL = {"not_required": 0, "conditional": 1, "required": 2}
_ALLOWED = Verdict.POTENTIALLY_ALLOWED.value
_REFUSED = {Verdict.NO_MATCHING_ALLOW.value, Verdict.EXPLICITLY_DENIED.value}

EXPANDED, REDUCED, CHANGED, UNCONFIRMED = "expanded", "reduced", "changed", "unconfirmed"


class CapabilityChange(BaseModel):
    """One difference in what an agent can do."""

    id: str
    kind: str = Field(
        description="capability_added | capability_removed | access_changed | operation_changed | "
        "scope_widened | scope_narrowed | scope_changed | approval_weakened | "
        "approval_strengthened | permission_changed | grant_widened | grant_narrowed | "
        "grant_changed | tool_added | tool_removed | review_required"
    )
    direction: str = Field(description="expanded | reduced | changed | unconfirmed")
    severity: str
    agent: str
    tool: str | None = None
    via: str | None = None
    title: str
    description: str
    before: list[str] = Field(default_factory=list)
    after: list[str] = Field(default_factory=list)
    reason: str | None = Field(default=None, description="For review_required: what is missing.")
    confirmed: bool = Field(
        default=True, description="Both sides were read. Says nothing about a running system."
    )
    gates: bool = Field(default=False, description="Whether it may fail a --fail-on gate.")
    before_evidence: list[SecEvidence] = Field(default_factory=list)
    after_evidence: list[SecEvidence] = Field(default_factory=list)


class CapabilityDriftReport(BaseModel):
    """Comparison of the capabilities of two revisions, with both sides."""

    status: str = Field(
        description="changed | review_required | no_change | no_change_found (something could "
        "not be read, on both sides alike)"
    )
    changes: list[CapabilityChange] = Field(default_factory=list)
    kind_counts: dict[str, int] = Field(default_factory=dict)
    incomplete: list[str] = Field(
        default_factory=list, description="What could not be read in the candidate."
    )
    baseline: list[AgentProfile] = Field(default_factory=list)
    candidate: list[AgentProfile] = Field(default_factory=list)


def compare_capabilities(
    baseline: Inventory,
    candidate: Inventory,
    baseline_report: AgentSecurityReport | None = None,
    candidate_report: AgentSecurityReport | None = None,
) -> CapabilityDriftReport:
    """Compare what the production agents and MCP servers of two scans can do."""
    before = agent_capabilities(baseline, baseline_report)
    after = agent_capabilities(candidate, candidate_report)
    missed = unanalyzed_code(baseline), unanalyzed_code(candidate)
    changes: list[CapabilityChange] = []
    for old, new in match_agents(before, after):
        changes.extend(_AgentDiff(old, new, *missed).run())
    changes = _without_server_copies(changes, before + after)
    changes.sort(key=lambda c: (-_LEVELS.index(c.severity), c.kind, c.agent, c.tool or "", c.id))
    counts: dict[str, int] = {}
    for change in changes:
        counts[change.kind] = counts.get(change.kind, 0) + 1
    incomplete = [f"{path}: not analyzed" for path in missed[1]]
    for profile in after:
        incomplete += [f"{profile.label}: {gap.detail or gap.reason}" for gap in profile.gaps]
        incomplete += [
            f"{profile.label}: code of tool '{tool.name}' not found"
            for tool in profile.tools
            if not tool.resolved
        ]
    if any(change.confirmed for change in changes):
        status = "changed"
    elif changes:
        status = "review_required"
    else:
        status = "no_change_found" if incomplete or missed[0] else "no_change"
    return CapabilityDriftReport(
        status=status,
        changes=changes,
        kind_counts=dict(sorted(counts.items())),
        incomplete=incomplete,
        baseline=before,
        candidate=after,
    )


# -- which agent is which ------------------------------------------------------------


def match_agents(
    before: list[AgentProfile], after: list[AgentProfile]
) -> list[tuple[AgentProfile | None, AgentProfile | None]]:
    """Pair agents by what the code calls them, then by what they can do.

    An unnamed agent has only its tools to be known by; its place in the file
    would make a reordering look like a change.
    """
    left, right = list(before), list(after)
    pairs: list[tuple[AgentProfile | None, AgentProfile | None]] = []

    def take(old: AgentProfile, new: AgentProfile) -> None:
        left.remove(old)
        right.remove(new)
        pairs.append((old, new))

    def by(key: Callable[[AgentProfile], tuple[object, ...] | None], *, unique: bool) -> None:
        olds, news = _grouped(left, key), _grouped(right, key)
        for name, group in olds.items():
            others = news.get(name, [])
            if unique and not len(group) == len(others) == 1:
                continue
            for old, new in zip(list(group), list(others), strict=False):
                take(old, new)

    by(lambda p: (p.kind, p.file, p.symbol or p.name) if p.symbol or p.name else None, unique=True)
    by(lambda p: (p.kind, p.name) if p.name else None, unique=True)
    # Identical ones are interchangeable, so any pairing of them is right.
    by(lambda p: (p.kind, p.file, _signature(p)), unique=False)
    scored = sorted(
        (
            (-len(shared), old.label, new.label, old, new)
            for old in left
            for new in right
            if old.kind == new.kind
            and old.file == new.file
            and (old.name is None or new.name is None)
            and (shared := {t.name for t in old.tools} & {t.name for t in new.tools})
        ),
        key=lambda item: item[:3],
    )
    for _, _, _, old, new in scored:
        if any(old is item for item in left) and any(new is item for item in right):
            take(old, new)
    by(lambda p: (p.kind, p.file) if p.name is None else None, unique=True)
    by(lambda p: (p.kind, _signature(p)) if p.tools else None, unique=True)
    pairs.extend((old, None) for old in left)
    pairs.extend((None, new) for new in right)
    return pairs


def _grouped(
    profiles: list[AgentProfile], key: Callable[[AgentProfile], tuple[object, ...] | None]
) -> dict[tuple[object, ...], list[AgentProfile]]:
    groups: dict[tuple[object, ...], list[AgentProfile]] = defaultdict(list)
    for profile in profiles:
        name = key(profile)
        if name is not None:
            groups[name].append(profile)
    return groups


def _signature(profile: AgentProfile) -> tuple[object, ...]:
    return tuple(
        (tool.name, tool.via, tool.resolved, tool.approval, tuple(c.key() for c in _items(tool)))
        for tool in profile.tools
    )


def _items(tool: ToolProfile | None) -> list[Capability]:
    return tool.capabilities if tool is not None else []


# -- one agent -----------------------------------------------------------------------


class _AgentDiff:
    def __init__(
        self,
        old: AgentProfile | None,
        new: AgentProfile | None,
        missed_before: list[str],
        missed_after: list[str],
    ) -> None:
        self.old, self.new = old, new
        self.missed_before, self.missed_after = missed_before, missed_after
        self.changes: list[CapabilityChange] = []
        profile = new or old
        assert profile is not None
        self.label = profile.label

    def run(self) -> list[CapabilityChange]:
        if self.new is None and self.old and missed_evidence(self.old.evidence, self.missed_after):
            self._whole_agent(self.old, "can no longer be read", "agent_file_unanalyzed")
            return self.changes
        if self.old is None and self.new and missed_evidence(self.new.evidence, self.missed_before):
            self._whole_agent(self.new, "could not be read in the baseline", "baseline_unanalyzed")
            return self.changes
        if self.old is not None and self.new is not None:
            known = {(gap.reason, gap.via) for gap in self.old.gaps}
            for reason, via in sorted({(g.reason, g.via) for g in self.new.gaps} - known):
                gaps = [g for g in self.new.gaps if (g.reason, g.via) == (reason, via)]
                self._review(
                    None,
                    None,
                    "Part of an agent can no longer be read",
                    gaps[0].detail or reason.replace("_", " "),
                    reason,
                    "medium",
                    {"after_evidence": [item for gap in gaps for item in gap.evidence]},
                )
        for old, new in self._tools():
            self._tool(old, new)
        return self.changes

    def _whole_agent(self, profile: AgentProfile, what: str, reason: str) -> None:
        names = [f"{tool.name}: {_line(item)}" for tool in profile.tools for item in _items(tool)]
        gone = profile is self.old
        self._review(
            None,
            None,
            f"Agent {what}",
            f"A source file of {profile.label} could not be analyzed, so its tools "
            "cannot be compared.",
            reason,
            _worst([item for tool in profile.tools for item in _items(tool)], "medium"),
            sides={
                "before": names if gone else [],
                "after": [] if gone else names,
                "before_evidence": profile.evidence if gone else [],
                "after_evidence": [] if gone else profile.evidence,
            },
        )

    def _tools(self) -> list[tuple[ToolProfile | None, ToolProfile | None]]:
        olds = {(t.name, t.via): t for t in (self.old.tools if self.old else [])}
        news = {(t.name, t.via): t for t in (self.new.tools if self.new else [])}
        pairs: list[tuple[ToolProfile | None, ToolProfile | None]] = [
            (olds.pop(key), news.pop(key)) for key in sorted(olds.keys() & news.keys())
        ]
        # The same tool, now offered through an MCP server (or the reverse).
        for key in list(olds):
            other = [name for name in news if name[0] == key[0]]
            if len(other) == 1:
                pairs.append((olds.pop(key), news.pop(other[0])))
        pairs.extend((old, None) for old in olds.values())
        pairs.extend((None, new) for new in news.values())
        return pairs

    def _tool(self, old: ToolProfile | None, new: ToolProfile | None) -> None:
        if new is None:
            assert old is not None
            self._gone(old)
        elif old is None:
            self._appeared(new)
        elif old.resolved != new.resolved:
            lost = old.resolved
            self._review(
                old,
                new,
                "Code of a tool can no longer be found" if lost else "Code of a tool was found",
                f"What '{new.name}' does is only known for "
                f"{'the baseline' if lost else 'the candidate'}.",
                "tool_unresolved",
                _worst([*_items(old), *_items(new)], "medium"),
            )
        else:
            self._operations(old, new)
            self._approval(old, new)

    # -- a tool on one side only --

    def _gone(self, tool: ToolProfile) -> None:
        gap = self._gap(self.new, tool.via)
        if gap or missed_evidence(_all_evidence(tool), self.missed_after):
            self._review(
                tool,
                None,
                "A tool is no longer seen",
                f"'{tool.name}' is not found, but not everything could be read in the "
                "candidate. This is not a confirmed removal.",
                gap or "file_unanalyzed",
                _worst(tool.capabilities, "low"),
            )
        elif not tool.capabilities:
            self._add(
                "tool_removed", REDUCED, "info", tool, None, "Tool removed",
                f"'{tool.name}' is no longer given to the agent.",
            )  # fmt: skip
        else:
            self._add(
                "capability_removed", REDUCED, "info", tool, None, "Capability removed",
                f"'{tool.name}' is no longer given to the agent.",
            )  # fmt: skip

    def _appeared(self, tool: ToolProfile) -> None:
        gap = self._gap(self.old, tool.via)
        approval = f"Approval: {(tool.approval or 'not known').replace('_', ' ')}."
        if not tool.resolved:
            self._review(
                None, tool, "New tool whose code was not found",
                f"The agent is given '{tool.name}', but what it does could not be read. {approval}",
                "tool_unresolved", "medium",
            )  # fmt: skip
        elif gap or missed_evidence(_all_evidence(tool), self.missed_before):
            self._review(
                None, tool, "A tool is seen for the first time",
                f"'{tool.name}' may have been there before: not everything could be read in "
                f"the baseline. {approval}",
                gap or "baseline_unanalyzed", _worst(tool.capabilities, "low"),
            )  # fmt: skip
        elif not tool.capabilities:
            self._add(
                "tool_added", EXPANDED, "info", None, tool, "Tool added",
                f"The agent is given '{tool.name}'; no operation was recognized in it, which "
                f"does not mean that it has none. {approval}",
            )  # fmt: skip
        else:
            self._add(
                "capability_added", EXPANDED, _severity(tool.capabilities), None, tool,
                "Capability added", f"The agent is given the new tool '{tool.name}'. {approval}",
            )  # fmt: skip

    @staticmethod
    def _gap(profile: AgentProfile | None, via: str) -> str | None:
        return next((g.reason for g in (profile.gaps if profile else []) if g.via == via), None)

    # -- the same tool on both sides --

    def _operations(self, old: ToolProfile, new: ToolProfile) -> None:
        gained, lost = new.effects() - old.effects(), old.effects() - new.effects()
        olds, news = _by_operation(old), _by_operation(new)
        if gained or lost:
            self._effects(old, new, gained, lost)
        for effect in sorted(old.effects() & new.effects(), key=lambda item: item.value):
            self._same_effect(
                old,
                new,
                {name[1]: group for name, group in olds.items() if name[0] is effect},
                {name[1]: group for name, group in news.items() if name[0] is effect},
            )

    def _effects(
        self, old: ToolProfile, new: ToolProfile, gained: set[Effect], lost: set[Effect]
    ) -> None:
        added = [item for item in new.capabilities if item.effect in gained]
        gone = [item for item in old.capabilities if item.effect in lost]
        sides = {"before": _lines(old.capabilities), "after": _lines(new.capabilities)}
        if (gone and missed_evidence(_cited(gone), self.missed_after)) or (
            added and missed_evidence(_cited(added), self.missed_before)
        ):
            self._review(
                old, new, "What a tool does cannot be compared",
                f"Code that '{new.name}' uses could not be analyzed on one side.",
                "file_unanalyzed", _worst([*added, *gone], "medium"), sides=sides,
            )  # fmt: skip
            return
        if added and all(item.effect is Effect.UNCLASSIFIED for item in added):
            self._review(
                old, new, "A tool does something that is not classified",
                f"'{new.name}' calls an operation whose name does not say what it does.",
                "operation_unclassified", _worst(added, "medium"), sides=sides,
            )  # fmt: skip
            return
        evidence = {"before_evidence": _cited(gone), "after_evidence": _cited(added)}
        if not old.capabilities or not new.capabilities:
            kind, direction = (
                ("capability_added", EXPANDED) if added else ("capability_removed", REDUCED)
            )
            title = "Capability added" if added else "Capability removed"
            text = f"'{new.name}' {'now' if added else 'no longer'} performs an operation."
        else:
            kind = "access_changed"
            direction = (
                CHANGED if gained and lost else EXPANDED if gained else REDUCED
            )
            # Writing where it only read before is more, not just something else.
            if old.effects() == {Effect.READ}:
                direction = EXPANDED
            title = "Access changed"
            text = f"'{new.name}' went from {_names(old.effects())} to {_names(new.effects())}."
        severity = _severity(added) if added else "info"
        self._add(kind, direction, severity, old, new, title, text, sides={**sides, **evidence})

    def _same_effect(
        self,
        old: ToolProfile,
        new: ToolProfile,
        olds: dict[str, list[Capability]],
        news: dict[str, list[Capability]],
    ) -> None:
        for name in sorted(olds.keys() & news.keys()):
            self._targets(old, new, olds[name], news[name])
            self._permissions(old, new, olds[name], news[name])
        gone = [item for name in sorted(olds.keys() - news.keys()) for item in olds[name]]
        added = [item for name in sorted(news.keys() - olds.keys()) for item in news[name]]
        if not gone and not added:
            return
        sides = {"before": _lines(gone), "after": _lines(added)}
        evidence = {"before_evidence": _cited(gone), "after_evidence": _cited(added)}
        if (gone and missed_evidence(_cited(gone), self.missed_after)) or (
            added and missed_evidence(_cited(added), self.missed_before)
        ):
            self._review(
                old, new, "What a tool does cannot be compared",
                f"Code that '{new.name}' uses could not be analyzed on one side.",
                "file_unanalyzed", _worst([*added, *gone], "medium"), sides=sides,
            )  # fmt: skip
        elif all(item.permission is None for item in [*gone, *added]) and new.via != "delegation":
            # subprocess.run or os.system: another call to the same end.
            self._add(
                "operation_changed", CHANGED, "info", old, new, "Operation changed",
                f"'{new.name}' uses other calls with the same effect.", sides={**sides, **evidence},
            )  # fmt: skip
        elif added:
            self._add(
                "capability_added", EXPANDED, _severity(added), old, new, "Capability added",
                f"'{new.name}' performs another operation.", sides={**sides, **evidence},
            )  # fmt: skip
        else:
            self._add(
                "capability_removed", REDUCED, "info", old, new, "Capability removed",
                f"'{new.name}' no longer performs an operation.", sides={**sides, **evidence},
            )  # fmt: skip

    def _targets(
        self, old: ToolProfile, new: ToolProfile, olds: list[Capability], news: list[Capability]
    ) -> None:
        before, after = [c.target for c in olds], [c.target for c in news]
        if {t.value for t in before} == {t.value for t in after}:
            return
        operation = news[0].operation
        sides = {"before": [t.label() for t in before], "after": [t.label() for t in after]}
        evidence = {"before_evidence": _cited(olds), "after_evidence": _cited(news)}
        if any(t.scope is TargetScope.UNKNOWN for t in [*before, *after]):
            self._review(
                old, new, "Target of an operation is not known",
                f"What '{new.name}' uses {operation} on could not be read on one side.",
                "target_unresolved", _worst(news, "medium"), sides={**sides, **evidence},
            )  # fmt: skip
            return
        self._reach(
            "scope", old, new, _values(before), _values(after), _severity(news),
            f"{operation} of '{new.name}'", {**sides, **evidence},
        )  # fmt: skip

    def _permissions(
        self, old: ToolProfile, new: ToolProfile, olds: list[Capability], news: list[Capability]
    ) -> None:
        """What the policies say, where the code does the same thing on both sides."""
        was = {c.target.value: c for c in olds}
        for item in news:
            known = was.get(item.target.value)
            if known is None or known.permission is None or item.permission is None:
                continue
            before, after = known.permission, item.permission
            old_state, new_state = before.possible.state, after.possible.state
            evidence = {
                "before_evidence": [*before.possible.evidence, *before.declared.evidence],
                "after_evidence": [*after.possible.evidence, *after.declared.evidence],
            }
            what = f"{item.operation} of '{new.name}'"
            if old_state != new_state:
                sides = {"before": [old_state], "after": [new_state]}
                if {old_state, new_state} <= {_ALLOWED, *_REFUSED}:
                    more = new_state == _ALLOWED
                    less = old_state == _ALLOWED
                    self._add(
                        "permission_changed",
                        EXPANDED if more else REDUCED if less else CHANGED,
                        item.severity if more else "info",
                        old, new, "Permission changed",
                        f"The supplied policies now {'allow' if more else 'do not allow'} {what}. "
                        "The running account was not asked.",
                        sides={**sides, **evidence},
                    )  # fmt: skip
                else:
                    self._review(
                        old, new, "Permission cannot be compared",
                        f"Whether the policies allow {what} is not known on one side.",
                        "permission_unknown", "low", sides={**sides, **evidence},
                    )  # fmt: skip
            elif new_state == _ALLOWED and before.grants != after.grants:
                sides = {"before": before.grants, "after": after.grants}
                self._reach(
                    "grant", old, new, before.grants, after.grants, item.severity,
                    f"What the supplied policies allow for {what}", {**sides, **evidence},
                )  # fmt: skip

    def _reach(
        self,
        prefix: str,
        old: ToolProfile,
        new: ToolProfile,
        before: list[str],
        after: list[str],
        severity: str,
        what: str,
        sides: Mapping[str, object],
    ) -> None:
        """Compare two sets of resource patterns by what they include."""
        more = [item for item in after if not _covered(item, before)]
        less = [item for item in before if not _covered(item, after)]
        if not more and not less:
            return  # written differently, the same reach
        if more and less:
            kind, direction, verb = f"{prefix}_changed", EXPANDED, "moved to other resources"
        elif more:
            kind, direction, verb = f"{prefix}_widened", EXPANDED, "reaches more resources"
        else:
            kind, direction, verb = f"{prefix}_narrowed", REDUCED, "reaches fewer resources"
        title = {"scope": "Target", "grant": "Policy grant"}[prefix]
        title += " " + kind.rpartition("_")[2]
        self._add(
            kind, direction, severity if more else "info", old, new, title, f"{what} {verb}.",
            sides=sides,
        )  # fmt: skip

    def _approval(self, old: ToolProfile, new: ToolProfile) -> None:
        if old.approval == new.approval:
            return
        sides: dict[str, object] = {
            "before": [old.approval or "not known"],
            "after": [new.approval or "not known"],
            # Where the tool is declared, which is where the setting is.
            "before_evidence": old.evidence or _all_evidence(old),
            "after_evidence": new.evidence or _all_evidence(new),
        }
        worst = _worst(new.capabilities, "low")
        if old.approval is None or new.approval is None:
            self._review(
                old, new, "Approval setting is not known",
                f"Whether a person is asked before '{new.name}' runs could not be read on one "
                "side.",
                "approval_unresolved", worst if old.approval == "required" else "low", sides=sides,
            )  # fmt: skip
        elif _APPROVAL[new.approval] < _APPROVAL[old.approval]:
            self._add(
                "approval_weakened", EXPANDED, worst, old, new, "Approval weakened",
                f"A person was asked before '{new.name}' ran; now this is "
                f"{'decided at run time' if new.approval == 'conditional' else 'not required'}."
                if old.approval == "required"
                else f"'{new.name}' could ask for an approval; now it never does.",
                sides=sides,
            )  # fmt: skip
        else:
            self._add(
                "approval_strengthened", REDUCED, "info", old, new, "Approval strengthened",
                f"'{new.name}' now asks for an approval"
                f"{' in some cases' if new.approval == 'conditional' else ' every time'}.",
                sides=sides,
            )  # fmt: skip

    # -- results --

    def _review(
        self,
        old: ToolProfile | None,
        new: ToolProfile | None,
        title: str,
        description: str,
        reason: str,
        severity: str,
        sides: Mapping[str, object] | None = None,
    ) -> None:
        self._add(
            "review_required", UNCONFIRMED, severity, old, new, title, description,
            reason=reason, sides=sides,
        )  # fmt: skip

    def _add(
        self,
        kind: str,
        direction: str,
        severity: str,
        old: ToolProfile | None,
        new: ToolProfile | None,
        title: str,
        description: str,
        *,
        reason: str | None = None,
        sides: Mapping[str, object] | None = None,
    ) -> None:
        tool = new or old
        fields: dict[str, object] = {
            "before": _lines(_items(old)),
            "after": _lines(_items(new)),
            "before_evidence": _all_evidence(old),
            "after_evidence": _all_evidence(new),
            **(sides or {}),
        }
        raw = "\x1f".join(
            [kind, self.label, tool.name if tool else "", reason or "", title]
            + [str(item) for key in ("before", "after") for item in _listed(fields[key])]
        )
        confirmed = kind != "review_required"
        self.changes.append(
            CapabilityChange.model_validate(
                {
                    "id": "capability:" + hashlib.sha256(raw.encode()).hexdigest()[:16],
                    "kind": kind,
                    "direction": direction,
                    "severity": severity,
                    "agent": self.label,
                    "tool": tool.name if tool else None,
                    "via": tool.via if tool else None,
                    "title": title,
                    "description": description,
                    "reason": reason,
                    "confirmed": confirmed,
                    # More than before, or something else that it could not do before.
                    "gates": confirmed and severity != "info" and direction != REDUCED,
                    **fields,
                }
            )
        )


def _without_server_copies(
    changes: list[CapabilityChange], profiles: list[AgentProfile]
) -> list[CapabilityChange]:
    """A change in an MCP server is listed once when an agent here uses the tool."""
    servers = {profile.label for profile in profiles if profile.kind == "mcp_server"}
    shown = {
        (c.tool, ref.file, ref.line)
        for c in changes
        if c.agent not in servers and c.via == "mcp"
        for ref in [*c.before_evidence, *c.after_evidence]
    }
    return [
        change
        for change in changes
        if change.agent not in servers
        or not any(
            (change.tool, ref.file, ref.line) in shown
            for ref in [*change.before_evidence, *change.after_evidence]
        )
    ]


def effects_gained(change: CapabilityChange, candidate: list[AgentProfile]) -> set[str]:
    """The effects that an agent has more of after a change, by the lines it shows.

    For a change that is not about an operation, such as an approval that is no longer
    asked for, it is what the tool can do.
    """
    before, after = (
        {line.partition(" ")[0] for line in lines} & {effect.value for effect in Effect}
        for lines in (change.before, change.after)
    )
    if change.kind == "access_changed":
        return after - before
    if change.direction != EXPANDED:
        return set()
    return after or {
        effect.value
        for profile in candidate if profile.label == change.agent
        for tool in profile.tools if tool.name == change.tool
        for effect in tool.effects()
    }


def _by_operation(tool: ToolProfile) -> dict[tuple[Effect, str], list[Capability]]:
    groups: dict[tuple[Effect, str], list[Capability]] = defaultdict(list)
    for item in tool.capabilities:
        groups[(item.effect, item.operation)].append(item)
    return groups


def _covered(value: str, patterns: list[str]) -> bool:
    return any(glob_match(pattern, value, ignore_case=False) for pattern in patterns)


def _values(targets: list[Target]) -> list[str]:
    return [target.value for target in targets if target.value is not None]


def _line(item: Capability) -> str:
    known = item.target.value is not None
    return f"{item.effect.value} {item.operation}" + (f" on {item.target.label()}" if known else "")


def _lines(items: list[Capability]) -> list[str]:
    return list(dict.fromkeys(_line(item) for item in items))


def _names(effects: set[Effect]) -> str:
    return " + ".join(sorted(effect.value for effect in effects))


def _severity(items: list[Capability]) -> str:
    """Of the worst operation; one that the supplied policies refuse counts as low."""
    return max(
        (
            "low"
            if item.permission is not None and item.permission.possible.state in _REFUSED
            else item.severity
            for item in items
        ),
        key=_LEVELS.index,
        default="low",
    )


def _worst(items: list[Capability], least: str) -> str:
    return max([least, *(item.severity for item in items)], key=_LEVELS.index)


def _cited(items: list[Capability]) -> list[SecEvidence]:
    found: list[SecEvidence] = []
    for item in items:
        found += [evidence for evidence in item.evidence if evidence not in found]
    return found


def _all_evidence(tool: ToolProfile | None) -> list[SecEvidence]:
    if tool is None:
        return []
    return _cited(tool.capabilities) or tool.evidence


def _listed(value: object) -> Iterable[object]:
    return value if isinstance(value, list) else []


def missed_evidence(evidence: list[SecEvidence], files: list[str]) -> bool:
    """Whether a cited file is one that could not be analyzed, also after a move."""
    names = {PurePosixPath(file).name for file in files}
    return any(PurePosixPath(item.file).name in names for item in evidence)
