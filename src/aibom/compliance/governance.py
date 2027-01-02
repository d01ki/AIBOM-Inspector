"""Which evidence for governance frameworks a scan has, and which a person must add.

This never says that a framework or a law is met.  A scan sees a repository; the items here
are about an organization.  So an item has what was found in the code, what is missing,
what no scan can show, and who checked the rest by hand.

The topics are in our own words.  ``basis`` says how each item was compared with its source;
:data:`CHECKED_ON` is the day.  A correction is a one-line edit of :data:`CONTROLS`.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import date
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from aibom.agent_security.safeio import InputError, load_structured, read_bounded
from aibom.data_flows import DataFlowReport
from aibom.models.analysis import AnalysisStatus
from aibom.models.entities import Dataset, Model
from aibom.policy import analysis_quality, production_view
from aibom.redaction import redact_secrets
from aibom.service import ScanResult

SCHEMA_VERSION = 1
CHECKED_ON = date(2027, 1, 2)
MAX_REVIEWS_BYTES = 1024 * 1024
NOTICE = (
    "This is a list of evidence, not an assessment. It does not say that a framework, a "
    "standard or a law is met."
)
#: Official: the number or heading and its subject were seen in text from the publisher's
#: own document.  Secondary: in descriptions by others, as the standard is not public.
Basis = Literal["official_text_excerpt", "secondary_description"]
CheckId = Literal["inventory", "models", "datasets", "vulnerabilities", "findings", "data_flows"]
CheckState = Literal["found", "incomplete", "nothing_found", "not_collected"]


class Framework(BaseModel):
    id: str
    title: str
    version: str
    url: str
    note: str = ""


class Control(BaseModel):
    framework: str
    id: str
    topic: str
    checks: list[CheckId] = Field(description="What a scan can contribute.")
    by_hand: list[str] = Field(description="What a scan cannot show.")
    basis: Basis


FRAMEWORKS = [
    Framework(
        id="jp-ai-guidelines", title="AI事業者ガイドライン 本編 (総務省・経済産業省)",
        version="1.2 (2026-03-31)", url="https://www.soumu.go.jp/main_content/001099163.pdf",
    ),
    Framework(
        id="nist-ai-rmf", title="NIST AI Risk Management Framework (NIST AI 100-1)",
        version="1.0 (2023-01)", url="https://nvlpubs.nist.gov/nistpubs/ai/nist.ai.100-1.pdf",
        note="A draft of version 2.0 under another name (NIST SP 2400-101) was published for "
        "comments on 2026-12-09. It is not used here.",
    ),
    Framework(
        id="iso-42001", title="ISO/IEC 42001 (AI management system), Annex A",
        version="2023, edition 1", url="https://www.iso.org/standard/42001",
        note="The text is not public. Compare the numbers and topics with your copy.",
    ),
]

_J, _N, _I = (framework.id for framework in FRAMEWORKS)
CONTROLS = [
    Control(
        framework=_J, id="共通の指針: プライバシー保護",
        topic="Measures against a violation of privacy", checks=["data_flows"],
        by_hand=["privacy policy and its publication", "legal basis for the use of the data"],
        basis="official_text_excerpt",
    ),
    Control(
        framework=_J, id="共通の指針: セキュリティ確保",
        topic="Reasonable measures, by the state of the art, for confidentiality, integrity "
        "and availability", checks=["findings", "vulnerabilities"],
        by_hand=["measures in operation", "handling of incidents"],
        basis="official_text_excerpt",
    ),
    Control(
        framework=_J, id="共通の指針: 透明性",
        topic="Verifiability, and information on abilities and limits", checks=["inventory"],
        by_hand=["information given to stakeholders", "logs of inputs and outputs in operation"],
        basis="official_text_excerpt",
    ),
    Control(
        framework=_J, id="共通の指針: アカウンタビリティ",
        topic="Traceability of data and decisions, and documents that are kept",
        checks=["inventory", "models", "datasets"],
        by_hand=["decisions and who made them", "how long documents are kept",
                 "how harm to stakeholders is handled"],
        basis="official_text_excerpt",
    ),
    Control(
        framework=_N, id="GOVERN 1.6", topic="An inventory of AI systems",
        checks=["inventory"],
        by_hand=["AI systems outside of this repository", "resources given by risk priority"],
        basis="official_text_excerpt",
    ),
    Control(
        framework=_N, id="GOVERN 6.1", topic="Policies for AI risks of third parties",
        checks=["models"], by_hand=["the policies", "rights to third-party content"],
        basis="official_text_excerpt",
    ),
    Control(
        framework=_N, id="MAP 4.1",
        topic="Technology and legal risks of components, third-party data and software included",
        checks=["models", "datasets"], by_hand=["the approach", "the legal assessment"],
        basis="official_text_excerpt",
    ),
    Control(
        framework=_N, id="MAP 4.2",
        topic="Internal risk controls for components, third-party ones included",
        checks=["inventory", "findings"], by_hand=["the controls and who owns them"],
        basis="official_text_excerpt",
    ),
    Control(
        framework=_N, id="MANAGE 3.1", topic="Regular monitoring of third-party resources",
        checks=["models", "vulnerabilities"], by_hand=["how often it is done, and by whom"],
        basis="official_text_excerpt",
    ),
    Control(
        framework=_N, id="MANAGE 3.2", topic="Monitoring of pre-trained models",
        checks=["models"], by_hand=["performance and trustworthiness in operation"],
        basis="official_text_excerpt",
    ),
    Control(
        framework=_I, id="A.4.2", topic="Documentation of the resources of AI systems",
        checks=["inventory", "models", "datasets"], by_hand=["people and computing resources"],
        basis="secondary_description",
    ),
    Control(
        framework=_I, id="A.6.2.8", topic="Recording of event logs", checks=[],
        by_hand=["which events are recorded, in which phases, and for how long"],
        basis="secondary_description",
    ),
    Control(
        framework=_I, id="A.7.5", topic="Provenance of data", checks=["datasets"],
        by_hand=["the process, and the origin of data that the code does not name"],
        basis="secondary_description",
    ),
    Control(
        framework=_I, id="A.10.3", topic="Suppliers", checks=["models", "vulnerabilities"],
        by_hand=["assessment of suppliers", "contracts"], basis="secondary_description",
    ),
]


class CheckResult(BaseModel):
    check: CheckId
    state: CheckState
    detail: str
    evidence: list[str] = Field(default_factory=list, description="file:line, at most five.")


class Review(BaseModel):
    """What somebody says to have checked.  A statement; nobody verified it here."""

    model_config = ConfigDict(extra="forbid")

    framework: str
    framework_version: str
    control: str
    reviewer: str = Field(min_length=1, max_length=200)
    reviewed_on: date
    evidence: str = Field(min_length=1, max_length=1000, description="Where it can be seen.")

    @model_validator(mode="after")
    def _known(self) -> Review:
        if (self.framework, self.control) not in {(c.framework, c.id) for c in CONTROLS}:
            raise ValueError(f"no item '{self.control}' of '{self.framework}'")
        if not all(text.isprintable() for text in (self.reviewer, self.evidence)):
            raise ValueError("must be printable")
        return self


class Reviews(BaseModel):
    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    reviews: list[Review] = Field(max_length=1000)


class ControlResult(BaseModel):
    control: Control
    state: Literal["reviewed", "review_outdated", "needs_review"] = Field(
        description="Of the manual part. None of them means that the item is met."
    )
    checks: list[CheckResult]
    missing: list[str] = Field(description="Evidence that neither the scan nor a person gave.")
    review: Review | None = None


class GovernanceReport(BaseModel):
    schema_version: int = SCHEMA_VERSION
    notice: str = NOTICE
    checked_on: date = CHECKED_ON
    scanned_at: str
    frameworks: list[Framework]
    controls: list[ControlResult]


def load_reviews(path: Path, today: date) -> Reviews:
    try:
        text = read_bounded(path, MAX_REVIEWS_BYTES, label="reviews")
        raw = load_structured(text, label=path.name)
    except (UnicodeDecodeError, RecursionError, OSError):
        raise InputError("reviews: cannot be read") from None
    if redact_secrets(text) != text:
        raise InputError("reviews: holds something that looks like a credential")
    try:
        found = Reviews.model_validate(raw)
    except ValidationError as exc:
        first = exc.errors(include_input=False, include_context=False)[0]
        where = ".".join(str(item) for item in first["loc"]) or "top level"
        raise InputError(f"reviews: {where}: {first['msg']}") from None
    for item in found.reviews:
        if item.reviewed_on > today:
            raise InputError(f"reviews: {item.control}: reviewed_on is in the future")
    return found


def governance_report(
    scan: ScanResult, flows: DataFlowReport, reviews: Reviews | None = None,
    framework: str | None = None,
) -> GovernanceReport:
    chosen = [item for item in FRAMEWORKS if framework in (None, item.id)]
    if not chosen:
        raise InputError(f"a framework is one of: {', '.join(f.id for f in FRAMEWORKS)}")
    versions = {item.id: item.version for item in chosen}
    known: dict[CheckId, CheckResult] = {name: run(scan, flows) for name, run in _CHECKS.items()}
    results = []
    for control in CONTROLS:
        if control.framework not in versions:
            continue
        said = [r for r in (reviews.reviews if reviews else [])
                if (r.framework, r.control) == (control.framework, control.id)]
        review = max(said, key=lambda r: r.reviewed_on, default=None)
        checks = [known[name] for name in control.checks]
        missing = [f"{c.check}: {c.detail}" for c in checks if c.state != "found"]
        current = review is not None and review.framework_version == versions[control.framework]
        if not current:
            missing += [f"by hand: {text}" for text in control.by_hand]
        results.append(ControlResult(
            control=control, checks=checks, missing=missing, review=review,
            state="reviewed" if current else "review_outdated" if review else "needs_review",
        ))
    return GovernanceReport(
        scanned_at=str(scan.inventory.metadata.created_at), frameworks=chosen, controls=results
    )


# -- what a scan can show --------------------------------------------------------------


def _complete(scan: ScanResult) -> bool:
    return analysis_quality(scan.inventory).status is AnalysisStatus.COMPLETE


def _result(
    check: CheckId, scan: ScanResult, count: int, detail: str, evidence: list[str],
    *, whole: bool = True,
) -> CheckResult:
    complete = _complete(scan)
    if not complete:
        detail += "; not every file could be analyzed"
    state: CheckState = (
        "incomplete" if not (complete and whole) else "found" if count else "nothing_found"
    )
    return CheckResult(check=check, state=state, detail=detail, evidence=evidence[:5])


def _inventory(scan: ScanResult, _: DataFlowReport) -> CheckResult:
    found = production_view(scan.inventory).entities
    return _result("inventory", scan, len(found), f"{len(found)} component(s) listed",
                   [e.source_evidence[0].location() for e in found if e.source_evidence])


def _models(scan: ScanResult, _: DataFlowReport) -> CheckResult:
    found = [e for e in production_view(scan.inventory).entities if isinstance(e, Model)]
    loose = {f.entity_id for f in scan.findings if f.rule_id == "TDR-002"}
    open_ = [e for e in found if e.id in loose]
    return _result(
        "models", scan, len(found),
        f"{len(found)} model(s) listed, {len(open_)} reported without a pinned revision (TDR-002)",
        [e.source_evidence[0].location() for e in open_ or found if e.source_evidence],
        whole=not open_,
    )


def _datasets(scan: ScanResult, _: DataFlowReport) -> CheckResult:
    found = [e for e in production_view(scan.inventory).entities if isinstance(e, Dataset)]
    bare = [e for e in found if not e.provenance]
    return _result(
        "datasets", scan, len(found),
        f"{len(found)} dataset(s) listed, {len(bare)} without a stated provenance",
        [e.source_evidence[0].location() for e in bare or found if e.source_evidence],
        whole=not bare,
    )


def _vulnerabilities(scan: ScanResult, _: DataFlowReport) -> CheckResult:
    lookup = scan.inventory.stats.vuln_lookup
    if not lookup.requested:
        return CheckResult(check="vulnerabilities", state="not_collected",
                           detail="known vulnerabilities were not looked up")
    whole = lookup.status == "complete" and not lookup.not_queried_unpinned
    return _result(
        "vulnerabilities", scan, lookup.queried,
        f"{lookup.queried} package(s) looked up at {lookup.source}, status {lookup.status}, "
        f"{lookup.not_queried_unpinned} without an exact version", [], whole=whole,
    )


def _findings(scan: ScanResult, _: DataFlowReport) -> CheckResult:
    """That a check was made is the evidence, whatever it found."""
    found = scan.findings
    return _result("findings", scan, 1, f"checked; {len(found)} finding(s)",
                   [f.source_evidence[0].location() for f in found if f.source_evidence])


def _data_flows(scan: ScanResult, flows: DataFlowReport) -> CheckResult:
    if flows.status == "not_classified":
        return CheckResult(
            check="data_flows", state="not_collected",
            detail="no data manifest says which data is personal or confidential",
        )
    return _result(
        "data_flows", scan, len(flows.flows),
        f"{len(flows.flows)} flow(s) of classified data, {flows.status.replace('_', ' ')}",
        [e.ref() for f in flows.flows for s in f.steps for e in s.evidence],
        whole=flows.complete and flows.status not in ("missing_control", "not_confirmed"),
    )


_CHECKS: dict[CheckId, Callable[[ScanResult, DataFlowReport], CheckResult]] = {
    "inventory": _inventory, "models": _models, "datasets": _datasets,
    "vulnerabilities": _vulnerabilities, "findings": _findings, "data_flows": _data_flows,
}
