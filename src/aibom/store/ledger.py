"""Lists for an auditor, as CSV or JSON.

They are read like everything else, by the login of who asks, so they hold what that login
may see and nothing more.  Every text goes through the redaction again.
"""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Sequence
from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel

from aibom.redaction import redact_secrets
from aibom.store.access import members
from aibom.store.overview import Overview
from aibom.store.policies import PolicyBook
from aibom.store.results import OrgStore

MAX_AUDIT = 100_000


class Ledger(str, Enum):
    ASSETS = "assets"
    FINDINGS = "findings"
    POLICY = "policy"
    APPROVALS = "approvals"
    AUDIT = "audit"
    MEMBERS = "members"


_COLUMNS: dict[Ledger, tuple[str, ...]] = {
    Ledger.ASSETS: (
        "project", "type", "name", "asset_id", "owner", "criticality", "environments",
        "unconfirmed",
    ),
    Ledger.FINDINGS: (
        "project", "environment", "collection", "scanned_at", "state", "state_reason",
        "severity", "rule_id", "title", "component", "first_seen", "last_seen", "location",
    ),
    Ledger.POLICY: (
        "project", "environment", "run_id", "run_complete", "policy", "status", "blocked",
        "source", "rule", "state", "subject", "reason", "approval", "location",
    ),
    Ledger.APPROVALS: (
        "request_id", "state", "project", "environment", "rule", "subject", "finding", "reason",
        "requested_by", "requested_at", "expires_at", "decided_by", "decided_at", "note",
        "revoked_by", "revoked_at", "policy_number", "run_id", "item",
    ),
    Ledger.AUDIT: ("number", "at", "login", "action", "target", "details"),
    Ledger.MEMBERS: ("login", "role", "departments", "since"),
}


def rows(store: OrgStore, kind: Ledger) -> list[dict[str, Any]]:
    found: list[dict[str, Any]]
    if kind is Ledger.ASSETS:
        found = _dump(Overview(store).assets(limit=None).assets)
    elif kind is Ledger.FINDINGS:
        found = _findings(store)
    elif kind is Ledger.POLICY:
        found = _policy(store)
    elif kind is Ledger.APPROVALS:
        found = _dump(PolicyBook(store).approvals())
    elif kind is Ledger.AUDIT:
        found = _dump(PolicyBook(store).audit(MAX_AUDIT))
    else:
        found = _dump(members(store))
    return [{name: _masked(row.get(name)) for name in _COLUMNS[kind]} for row in found]


def to_json(store: OrgStore, kind: Ledger, organization: str) -> str:
    found = rows(store, kind)
    return json.dumps(
        {
            "schema_version": 1, "ledger": kind.value, "organization": organization,
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "created_by": store.login, "role": store.role(),
            # A member of some departments gets a part of the organization.
            "all_departments": store.all_departments(),
            "truncated": kind is Ledger.AUDIT and len(found) >= MAX_AUDIT,
            "rows": found,
        },
        indent=2, ensure_ascii=False,
    )


def to_csv(store: OrgStore, kind: Ledger) -> str:
    out = io.StringIO()
    writer = csv.writer(out, lineterminator="\r\n")
    writer.writerow(_COLUMNS[kind])
    for row in rows(store, kind):
        writer.writerow([_cell(row[name]) for name in _COLUMNS[kind]])
    return out.getvalue()


def _cell(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, list):
        value = "; ".join(str(item) for item in value)
    elif isinstance(value, dict):
        value = json.dumps(value, sort_keys=True, ensure_ascii=False)
    text = str(value)
    # A name from a scanned repository must not be a formula in a spreadsheet.
    return f"'{text}" if text.lstrip()[:1] in ("=", "+", "-", "@") or text[:1] in "\t\r" else text


def _masked(value: Any) -> Any:
    if isinstance(value, str):
        return redact_secrets(value)
    if isinstance(value, list):
        return [_masked(item) for item in value]
    if isinstance(value, dict):
        return {key: _masked(item) for key, item in value.items()}
    return value


def _dump(items: Sequence[BaseModel]) -> list[dict[str, Any]]:
    return [item.model_dump(mode="json") for item in items]


def _findings(store: OrgStore) -> list[dict[str, Any]]:
    """An environment without a finding has a row as well, which says why."""
    view = Overview(store)
    result = []
    for place in view.environments():
        about = {
            "project": place.project, "environment": place.environment,
            "collection": place.collection,
            "scanned_at": place.scanned_at and place.scanned_at.isoformat(),
        }
        found = []
        if place.environment is not None and place.run_id is not None:
            found = view.findings(place.project, place.environment).findings
        for item in found:
            evidence = item.finding.source_evidence
            result.append({
                **about, "state": item.state.value, "state_reason": item.reason,
                "severity": item.finding.severity.value, "rule_id": item.finding.rule_id,
                "title": item.finding.title, "component": item.finding.entity_name,
                "first_seen": item.first_seen.isoformat(),
                "last_seen": item.last_seen.isoformat(),
                "location": evidence[0].location() if evidence else None,
            })
        if not found:
            result.append(about)
    return result


def _policy(store: OrgStore) -> list[dict[str, Any]]:
    """The latest kept check of each environment; what was never checked says so."""
    book = PolicyBook(store)
    result: list[dict[str, Any]] = []
    for place in Overview(store).environments():
        about: dict[str, Any] = {"project": place.project, "environment": place.environment}
        kept = [r for _, r in book.results(place.project, 1000)
                if r.environment == place.environment]
        if not kept:
            result.append({**about, "status": "not_checked"})
            continue
        run = kept[0]
        about |= {
            "run_id": run.run_id, "run_complete": run.complete,
            "policy": ", ".join(p.version for p in run.result.policies),
            "status": run.result.status if run.run_id == place.run_id
            else "not_checked_since_the_latest_run",
            "blocked": run.result.blocked,
        }
        result += [
            {
                **about, "source": i.source, "rule": i.rule, "state": i.state,
                "subject": i.subject, "reason": i.reason,
                "approval": i.approval and f"{i.approval.state} ({i.approval.approved_by}, "
                f"until {i.approval.expires_at.date()})",
                "location": i.evidence[0].ref() if i.evidence else None,
            }
            for i in run.result.items
        ]
        result += [
            {**about, "source": s.source, "rule": s.rule, "state": "not_evaluated",
             "reason": s.reason}
            for s in run.result.not_evaluated
        ]
        if not run.result.items and not run.result.not_evaluated:
            result.append(about)
    return result
