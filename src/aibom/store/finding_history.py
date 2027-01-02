"""What became of each finding over the runs of one environment.

A finding that is gone is *resolved* only if a later run would have shown it.  A run that
could not analyze a file, did not look up vulnerabilities, or left something out by its
settings says nothing about it, and the finding stays *unconfirmed*.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Sequence
from datetime import datetime
from enum import Enum
from typing import NamedTuple

from pydantic import BaseModel

from aibom.config import ignored
from aibom.drift import finding_key
from aibom.inventory import ScanSettings
from aibom.models.findings import Finding


class FindingState(str, Enum):
    OPEN = "open"
    UNCONFIRMED = "unconfirmed"
    RESOLVED = "resolved"


class ScannedRun(NamedTuple):
    """One run, as far as it matters here."""

    run_id: str
    scanned_at: datetime
    complete: bool
    findings: list[Finding] | None
    vulnerabilities_complete: bool
    settings: ScanSettings
    #: `Entity.id` of the components that findings are about -> their asset
    assets: dict[str, str]
    #: assets whose facts were read from the hub, and all that were found
    looked_up: frozenset[str] = frozenset()
    present: frozenset[str] = frozenset()


class TrackedFinding(BaseModel):
    """A finding and its history; ``finding`` is the latest one seen."""

    key: str
    state: FindingState
    finding: Finding
    asset_id: str | None
    first_seen: datetime
    last_seen: datetime
    last_run: str
    resolved_at: datetime | None = None
    resolved_by: str | None = None  # the run that shows that it is gone
    reappeared: int = 0
    reason: str | None = None  # why it is unconfirmed


def track(runs: Sequence[ScannedRun]) -> list[TrackedFinding]:
    """The findings of ``runs``, which are in the order of their scans."""
    tracked: dict[str, TrackedFinding] = {}
    seen_in: dict[str, ScannedRun] = {}
    for run in runs:
        if run.findings is None:
            for item in tracked.values():
                if item.state is FindingState.OPEN:
                    item.state, item.reason = FindingState.UNCONFIRMED, "findings_not_recorded"
            continue
        found = _keyed(run)
        for key, finding in found.items():
            known = tracked.get(key)
            if known is None:
                known = tracked[key] = TrackedFinding(
                    key=key, state=FindingState.OPEN, finding=finding, asset_id=None,
                    first_seen=run.scanned_at, last_seen=run.scanned_at, last_run=run.run_id,
                )
            elif known.state is FindingState.RESOLVED:
                known.reappeared += 1
            known.state, known.finding, known.reason = FindingState.OPEN, finding, None
            known.asset_id = run.assets.get(finding.entity_id or "")
            known.last_seen, known.last_run = run.scanned_at, run.run_id
            known.resolved_at = known.resolved_by = None
            seen_in[key] = run
        for key, item in tracked.items():
            if key in found or item.state is FindingState.RESOLVED:
                continue
            item.reason = _blind(run, item, seen_in[key])
            if item.reason is None:
                item.state = FindingState.RESOLVED
                item.resolved_at, item.resolved_by = run.scanned_at, run.run_id
            else:
                item.state = FindingState.UNCONFIRMED
    order = list(FindingState)
    return sorted(
        tracked.values(),
        key=lambda item: (order.index(item.state), -item.finding.severity.rank, item.key),
    )


def _keyed(run: ScannedRun) -> dict[str, Finding]:
    """Findings by what they are about, with the asset in place of a name.

    Two at the same subject are counted, so the second one has a history of its own.
    """
    counts: Counter[tuple[str, ...]] = Counter()
    result = {}
    for finding in run.findings or []:
        rule, file, subject = finding_key(finding)
        if finding.entity_id:
            subject = run.assets.get(finding.entity_id, subject)
        base = (rule, file, subject, finding.source_kind or "", finding.sink_kind or "")
        result["|".join((*base, str(counts[base])))] = finding
        counts[base] += 1
    return result


def _blind(run: ScannedRun, item: TrackedFinding, before: ScannedRun) -> str | None:
    """Why ``run`` would not have shown the finding, or None if it would have."""
    finding, now, then = item.finding, run.settings, before.settings
    if not run.complete:
        return "files_not_analyzed"
    names = [finding.rule_id, *(finding.advisory.ids if finding.advisory else [])]
    if any(ignored(name, now.ignore_rules) for name in names):
        return "rule_ignored"
    if finding.advisory is not None and not run.vulnerabilities_complete:
        return "vulnerabilities_not_looked_up"
    if item.asset_id in before.looked_up and item.asset_id in run.present - run.looked_up:
        return "model_not_looked_up"
    if (
        now.min_confidence > then.min_confidence
        or set(now.disabled_detectors) - set(then.disabled_detectors)
        or (then.lockfiles and not now.lockfiles)
    ):
        return "less_was_searched"
    return None
