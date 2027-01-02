"""Check a scan against the policy of an organization.

Judges by the results of the existing analyses: models from the inventory, destinations
from :mod:`aibom.data_flows`, new capabilities from :mod:`aibom.capability_drift`.

The policy comes from outside of the scanned code.  A repository may have a ``[policy]``
of its own in ``aibom.toml``; both are evaluated, each alone, so the one of the repository
can add to the one of the organization and never take from it.  The repository's other
settings, such as ``ignore_rules``, play no part here.

What the code does not tell is ``not_known`` and never counted as a violation or as met.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterable
from datetime import datetime
from enum import Enum
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator
from rich.console import Console
from rich.markup import escape

from aibom.agent_security.iam import glob_match
from aibom.agent_security.models import AgentSecurityReport, SecEvidence
from aibom.capability import Effect, as_security_evidence
from aibom.capability_drift import CapabilityDriftReport, effects_gained
from aibom.data_flows import DataFlowReport
from aibom.inventory import Inventory
from aibom.models.analysis import AnalysisStatus, ValueResolution
from aibom.models.entities import Model
from aibom.policy import analysis_quality, production_view

SCHEMA_VERSION = 1
MAX_POLICY_BYTES = 256 * 1024
#: Providers that are no recipient: the weights are loaded and run in the program.
_NOT_SENT_TO = {"local", "huggingface"}
#: Destinations of which the code does not say who it is.
_UNNAMED = {"operation", "unknown", "mcp_clients"}


class PolicyError(ValueError):
    """A policy that cannot be used."""


class Mode(str, Enum):
    ENFORCE = "enforce"
    TRIAL = "trial"  # reported, fails nothing


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid")

    mode: Mode | None = Field(default=None, description="Default: the one of the policy.")


class ModelRule(_Section):
    allow: list[str] = Field(description="provider/name, with * as a wildcard.")


class EgressRule(_Section):
    allow: list[str] = Field(description="Providers, hosts or destination ids, with *.")


class CapabilityRule(_Section):
    deny_added: list[Effect] = Field(description="Effects that no agent may gain.")


class AnalysisRule(_Section):
    require_complete: bool = Field(
        default=True, description="Every production source file must have been analyzed."
    )
    unknown: Literal["report", "deny"] = Field(
        default="report", description="What becomes of a rule that could not be decided."
    )


class Policy(BaseModel):
    """Every section is optional; a missing one is not checked."""

    model_config = ConfigDict(extra="forbid")

    version: str = Field(min_length=1, max_length=100, description="Shown with every result.")
    mode: Mode = Mode.ENFORCE
    models: ModelRule | None = None
    egress: EgressRule | None = None
    capabilities: CapabilityRule | None = None
    analysis: AnalysisRule | None = None

    @field_validator("version")
    @classmethod
    def _printable(cls, value: str) -> str:
        if not value.isprintable():
            raise ValueError("must be printable")
        return value

    def digest(self) -> str:
        """Of the rules, so that two policies of one version can be told apart."""
        raw = json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
        return "sha256:" + hashlib.sha256(raw.encode()).hexdigest()


class AppliedPolicy(BaseModel):
    source: Literal["organization", "repository"]
    version: str
    digest: str


class ItemApproval(BaseModel):
    """An approval of this item, or why an earlier one does not count any more."""

    request_id: str
    state: str = Field(description="approved | expired | revoked | changed (the item did)")
    approved_by: str
    expires_at: datetime


class PolicyItem(BaseModel):
    """One thing that breaks a rule, or that a rule could not decide."""

    source: Literal["organization", "repository"]
    rule: Literal["models", "egress", "capabilities", "analysis"]
    mode: Mode
    state: Literal["violation", "not_known"]
    blocks: bool = Field(description="Fails the check.")
    subject: str
    reason: str
    evidence: list[SecEvidence] = Field(default_factory=list)
    fingerprint: str = Field(
        default="", description="Of the exact thing: another version, other capabilities or "
        "another sending agent give another one. Lines are not part of it."
    )
    approval: ItemApproval | None = None

    @property
    def approved(self) -> bool:
        return self.approval is not None and self.approval.state == "approved"


class NotEvaluated(BaseModel):
    source: Literal["organization", "repository"]
    rule: str
    reason: str
    blocks: bool


class PolicyResult(BaseModel):
    schema_version: int = SCHEMA_VERSION
    policies: list[AppliedPolicy]
    status: Literal["violated", "trial_violations", "not_decided", "met_with_approvals", "met"]
    blocked: bool
    counts: dict[str, dict[str, int]] = Field(
        description="By rule: violation (enforced), trial, not_known, approved."
    )
    items: list[PolicyItem]
    not_evaluated: list[NotEvaluated]


class Facts(BaseModel):
    """What the analyses found; a ``str`` is why one of them is not there."""

    inventory: Inventory
    destinations: DataFlowReport | str
    capabilities: CapabilityDriftReport | str
    capability_gap: str | None = Field(
        default=None, description="Why ``capabilities`` cannot show every new capability.")


def parse_policy(table: object, where: str = "policy") -> Policy:
    try:
        return Policy.model_validate(table)
    except ValidationError as exc:
        first = exc.errors()[0]
        at = ".".join(str(part) for part in first["loc"])
        raise PolicyError(f"invalid {where}: {at}: {first['msg']}") from None


def load_policy(path: Path, scanned: Iterable[Path]) -> Policy:
    """Read the organization's policy, which must not be part of the scanned code."""
    from aibom.config import parse_toml

    real = path.resolve()
    if any(real.is_relative_to(root.resolve()) for root in scanned):
        raise PolicyError(
            "the policy file is inside of the scanned code, where the change under review "
            "could weaken it; keep it elsewhere, or use [policy] in aibom.toml for rules of "
            "the repository's own"
        )
    try:
        if path.stat().st_size > MAX_POLICY_BYTES:
            raise PolicyError("the policy file is too large")
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        reason = exc.strerror if isinstance(exc, OSError) else "not UTF-8"
        raise PolicyError(f"cannot read the policy file: {reason}") from None
    table = parse_toml(text)
    if table is None:
        raise PolicyError("the policy file is not valid TOML")
    return parse_policy(table)


def evaluate(
    facts: Facts, organization: Policy | None, repository: Policy | None = None,
    *, trial: bool = False,
) -> PolicyResult:
    """Apply each policy alone.  ``trial`` reports everything and blocks nothing."""
    items: list[PolicyItem] = []
    skipped: list[NotEvaluated] = []
    applied = []
    sources: tuple[tuple[Literal["organization", "repository"], Policy | None], ...] = (
        ("organization", organization), ("repository", repository),
    )
    for source, policy in sources:
        if policy is None:
            continue
        applied.append(AppliedPolicy(source=source, version=policy.version,
                                     digest=policy.digest()))
        check = _Check(facts, policy, source, trial)
        check.run()
        items += check.items
        skipped += check.skipped
    return summarized(applied, items, skipped)


def summarized(
    applied: list[AppliedPolicy], items: list[PolicyItem], skipped: list[NotEvaluated]
) -> PolicyResult:
    """The answer for these items; an approved one counts on its own."""
    items.sort(key=lambda i: (not i.blocks, i.state, i.source, i.rule, i.subject, i.reason))
    counts: dict[str, dict[str, int]] = {}
    for item in items:
        row = counts.setdefault(
            item.rule, {"violation": 0, "trial": 0, "not_known": 0, "approved": 0})
        name = "approved" if item.approved else "not_known" if item.state == "not_known" else (
            "trial" if item.mode is Mode.TRIAL else "violation")
        row[name] += 1
    blocked = any(i.blocks for i in items) or any(s.blocks for s in skipped)
    violations = [i for i in items if i.state == "violation" and not i.approved]
    return PolicyResult(
        policies=applied,
        status="violated" if any(i.mode is Mode.ENFORCE for i in violations)
        else "trial_violations" if violations
        else "not_decided" if skipped or any(not i.approved for i in items)
        else "met_with_approvals" if items else "met",
        blocked=blocked, counts=counts, items=items, not_evaluated=skipped,
    )


def policy_facts(target: Path, baseline: Path | None) -> Facts:
    """Scan, without the settings that the scanned repository has for its own scans."""
    from aibom.agent_security.analyzer import analyze
    from aibom.agent_security.safeio import InputError
    from aibom.capability_drift import compare_capabilities
    from aibom.data_flows import data_flows
    from aibom.service import run_scan

    scan = run_scan(target)
    agents: AgentSecurityReport | str
    try:
        agents = analyze(target, scan.inventory, display_target=target.name)
    except (InputError, FileNotFoundError) as exc:
        agents = str(exc)
    # Without the data manifest of the repository: it could call a destination internal.
    destinations = data_flows(scan, agents, None, target)
    capabilities: CapabilityDriftReport | str
    if baseline is None:
        capabilities = "no baseline to compare with (--baseline)"
    else:
        before = run_scan(baseline)
        try:
            capabilities = agents if isinstance(agents, str) else compare_capabilities(
                before.inventory, scan.inventory,
                analyze(baseline, before.inventory, display_target=baseline.name), agents,
            )
        except (InputError, FileNotFoundError) as exc:
            capabilities = f"baseline: {exc}"
    return Facts(
        inventory=scan.inventory, destinations=destinations, capabilities=capabilities
    )


def render_policy(
    console: Console, result: PolicyResult, rows: int = 50, *, ids: bool = False
) -> None:
    for applied in result.policies:
        console.print(
            f"{applied.source} policy {escape(applied.version)} ({applied.digest[:19]})",
            highlight=False,
        )
    for rule, counts in result.counts.items():
        console.print(
            f"  {rule}: {counts['violation']} violation(s), {counts['trial']} in trial, "
            f"{counts['not_known']} not known"
            + (f", {counts['approved']} approved" if counts["approved"] else ""),
            highlight=False,
        )
    for item in result.items[:rows]:
        kind = "not known" if item.state == "not_known" else (
            "trial" if item.mode is Mode.TRIAL else "violation")
        if item.approval:
            kind += f" ({_approval_text(item.approval)})"
        where = f" [{item.evidence[0].ref()}]" if item.evidence else ""
        console.print(
            f"{'BLOCKS' if item.blocks else 'note  '} {kind}  {item.rule}  "
            + escape(f"{item.subject}: {item.reason}{where}"
                     + (f"  item {item.fingerprint}" if ids else "")),
            soft_wrap=True, highlight=False,
        )
    if len(result.items) > rows:
        console.print(f"... and {len(result.items) - rows} more; --output has all")
    for skipped in result.not_evaluated:
        console.print(
            f"{'BLOCKS' if skipped.blocks else 'note  '} not evaluated  {skipped.rule}  "
            + escape(skipped.reason), soft_wrap=True, highlight=False,
        )
    console.print(f"result: {result.status.replace('_', ' ')}")


def _approval_text(approval: ItemApproval) -> str:
    until = approval.expires_at.date().isoformat()
    return {
        "approved": f"approved by {approval.approved_by} until {until}",
        "expired": f"approval ended {until}",
        "revoked": "approval revoked",
    }.get(approval.state, "changed since it was approved")


class _Check:
    def __init__(
        self, facts: Facts, policy: Policy, source: Literal["organization", "repository"],
        trial: bool,
    ) -> None:
        self.facts, self.policy, self.source, self.trial = facts, policy, source, trial
        self.items: list[PolicyItem] = []
        self.skipped: list[NotEvaluated] = []
        self.deny_unknown = bool(policy.analysis and policy.analysis.unknown == "deny")

    def run(self) -> None:
        for name in ("models", "egress", "capabilities"):
            section = getattr(self.policy, name)
            if section is not None and (left_out := _left_out(self.facts.inventory)):
                self._skip(name, section, f"the scan was told to leave out: {left_out}")
        if self.policy.models:
            self._models(self.policy.models)
        if self.policy.egress:
            self._egress(self.policy.egress)
        if self.policy.capabilities:
            self._capabilities(self.policy.capabilities)
        if self.policy.analysis and self.policy.analysis.require_complete:
            self._analysis(self.policy.analysis)

    def _mode(self, section: _Section) -> Mode:
        return Mode.TRIAL if self.trial else section.mode or self.policy.mode

    def _add(
        self, rule: Literal["models", "egress", "capabilities", "analysis"], section: _Section,
        subject: str, reason: str, evidence: list[SecEvidence], *, known: bool = True,
        exact: Iterable[str | None] = (),
    ) -> None:
        mode = self._mode(section)
        raw = json.dumps([self.source, rule, known, subject, reason, *exact])
        self.items.append(PolicyItem(
            source=self.source, rule=rule, mode=mode, state="violation" if known else "not_known",
            blocks=mode is Mode.ENFORCE and (known or self.deny_unknown),
            subject=subject, reason=reason, evidence=evidence[:20],
            fingerprint=hashlib.sha256(raw.encode()).hexdigest()[:16],
        ))

    def _skip(self, rule: str, section: _Section, reason: str) -> None:
        self.skipped.append(NotEvaluated(
            source=self.source, rule=rule, reason=reason,
            blocks=self._mode(section) is Mode.ENFORCE and self.deny_unknown,
        ))

    def _models(self, rule: ModelRule) -> None:
        for model in _models(self.facts.inventory):
            provider = (model.provider_key() or "").lower()
            evidence = as_security_evidence(model.source_evidence)
            label = f"{provider or 'unknown'}/{model.name}"
            if model.value_resolution is ValueResolution.UNRESOLVED:
                self._add("models", rule, label, "the code does not say which model this is",
                          evidence, known=False, exact=[model.version_id])
            elif _allowed([label], rule.allow):
                continue
            elif not provider and _allowed(
                [model.name], [pattern.partition("/")[2] for pattern in rule.allow]
            ):
                self._add("models", rule, label, "allowed at some provider, and the code does "
                          "not say at which one it is used", evidence, known=False,
                          exact=[model.version_id])
            else:
                self._add("models", rule, label, "the model is not on the list", evidence,
                          exact=[model.version_id])

    def _egress(self, rule: EgressRule) -> None:
        report = self.facts.destinations
        seen: set[str] = set()
        if isinstance(report, str):
            self._skip("egress", rule, report)
        else:
            for place in report.destinations:
                seen.add(place.id.lower())
                names = [name for name in (place.id, place.host) if name]
                if place.external is False or _allowed(names, rule.allow):
                    continue
                if place.kind in _UNNAMED:
                    self._add("egress", rule, place.id, "the code does not say who receives it",
                              place.evidence, known=False, exact=sorted(place.agents))
                else:
                    self._add("egress", rule, place.id, "the destination is not on the list",
                              place.evidence, exact=sorted(place.agents))
            for point in report.not_known:
                self._add("egress", rule, point.subject, point.reason, point.evidence,
                          known=False)
        # Calls outside of an agent send to the provider as well.
        for model in _models(self.facts.inventory):
            provider = (model.provider_key() or "").lower()
            if not provider or provider in _NOT_SENT_TO | seen:
                continue
            seen.add(provider)
            if not _allowed([provider], rule.allow):
                self._add("egress", rule, provider, "the provider of a model is not on the list",
                          as_security_evidence(model.source_evidence))

    def _capabilities(self, rule: CapabilityRule) -> None:
        report = self.facts.capabilities
        if isinstance(report, str):
            self._skip("capabilities", rule, report)
            return
        if self.facts.capability_gap:
            self._skip("capabilities", rule, self.facts.capability_gap)
        denied = {effect.value for effect in rule.deny_added}
        for change in report.changes:
            subject = change.agent + (f": {change.tool}" if change.tool else "")
            evidence = change.after_evidence or change.before_evidence
            exact = [change.kind, *sorted(change.before), "->", *sorted(change.after)]
            if not change.confirmed or change.kind == "tool_added":  # unknown what it does
                self._add("capabilities", rule, subject, f"{change.title}: {change.description}",
                          evidence, known=False, exact=exact)
            elif gained := sorted(effects_gained(change, report.candidate) & denied):
                self._add("capabilities", rule, subject,
                          f"{change.title} ({', '.join(gained)})", evidence, exact=exact)

    def _analysis(self, rule: AnalysisRule) -> None:
        quality = analysis_quality(self.facts.inventory)
        if quality.status is AnalysisStatus.COMPLETE:
            return
        for issue in quality.issues:
            self._add("analysis", rule, issue.path, f"not analyzed: {issue.reason.value}",
                      [SecEvidence(file=issue.path, kind="source")])


def _left_out(inventory: Inventory) -> str:
    """Settings of a stored scan, possibly the scanned repository's, that hide components."""
    settings = inventory.stats.settings
    if settings is None:
        return ""
    found = list(settings.disabled_detectors)
    if settings.min_confidence > 0:
        found.append(f"confidence below {settings.min_confidence}")
    return ", ".join(found)


def _models(inventory: Inventory) -> list[Model]:
    return [e for e in production_view(inventory).entities if isinstance(e, Model)]


def _allowed(names: list[str], patterns: list[str]) -> bool:
    return any(
        glob_match(pattern.lower(), name.lower(), ignore_case=True)
        for name in names for pattern in patterns
    )
