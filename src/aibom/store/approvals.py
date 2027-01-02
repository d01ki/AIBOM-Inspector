"""Approvals of single items that break the policy: for one thing, and until a day.

The database decides who may approve and writes the names (migration 0005).  This module
says what an approval covers: the exact item, in one project and environment.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import TYPE_CHECKING, Any
from uuid import UUID

from pydantic import BaseModel

from aibom.org_policy import ItemApproval, PolicyResult, summarized

if TYPE_CHECKING:
    import psycopg

MAX_DAYS = 366


class ApprovalState(str, Enum):
    PENDING = "pending"
    APPROVED = "approved"
    REJECTED = "rejected"
    WITHDRAWN = "withdrawn"
    REVOKED = "revoked"
    EXPIRED = "expired"


class Approval(BaseModel):
    request_id: UUID
    project: str
    environment: str
    rule: str
    subject: str
    item: str
    finding: str
    policy_number: int
    run_id: str
    reason: str
    expires_at: datetime
    requested_at: datetime
    requested_by: str
    state: ApprovalState
    decided_by: str | None = None
    decided_at: datetime | None = None
    note: str = ""
    revoked_by: str | None = None
    revoked_at: datetime | None = None


_QUERY = """
SELECT r.request_id, p.slug, e.slug, r.rule, r.subject, r.item, r.finding, r.policy_number,
    r.run_id, r.reason, r.expires_at, r.requested_at, r.requested_by::text,
    CASE WHEN x.decision IS NOT NULL THEN x.decision
         WHEN d.decision IN ('rejected', 'withdrawn') THEN d.decision
         WHEN r.expires_at <= now() THEN 'expired'
         ELSE coalesce(d.decision, 'pending') END,
    d.decided_by::text, d.decided_at, coalesce(x.note, d.note, ''),
    x.decided_by::text, x.decided_at
FROM aibom.approval_requests r
JOIN aibom.projects p USING (org_id, project_id)
JOIN aibom.environments e USING (org_id, project_id, environment_id)
LEFT JOIN aibom.approval_decisions d
    ON d.org_id = r.org_id AND d.request_id = r.request_id AND d.step = 1
LEFT JOIN aibom.approval_decisions x
    ON x.org_id = r.org_id AND x.request_id = r.request_id AND x.step = 2
WHERE r.org_id = %s AND (%s::text IS NULL OR p.slug = %s)
ORDER BY r.requested_at DESC, r.request_id
"""


def load(db: psycopg.Connection[Any], org: Any, project: str | None) -> list[Approval]:
    """All requests, latest first; the time is the one of the database."""
    names = list(Approval.model_fields)
    return [
        Approval.model_validate(dict(zip(names, row, strict=True)))
        for row in db.execute(_QUERY, (org, project, project)).fetchall()
    ]


def cover(result: PolicyResult, approvals: list[Approval]) -> PolicyResult:
    """Take approved items out of what blocks; say why an earlier approval does not count.

    ``approvals`` are those of the project and environment of the result.
    """
    items = []
    for item in result.items:
        known = [a for a in approvals if (a.rule, a.subject) == (item.rule, item.subject)
                 and a.decided_by and a.state is not ApprovalState.REJECTED]
        same = [a for a in known if a.item == item.fingerprint]
        found = next((a for a in same if a.state is ApprovalState.APPROVED), None)
        if found:
            item = item.model_copy(update={"blocks": False, "approval": _mark(found, "approved")})
        elif same:
            item = item.model_copy(
                update={"approval": _mark(same[0], same[0].state.value)})
        elif known:  # approved for another version, or for fewer capabilities
            item = item.model_copy(update={"approval": _mark(known[0], "changed")})
        items.append(item)
    return summarized(result.policies, items, result.not_evaluated)


def _mark(approval: Approval, state: str) -> ItemApproval:
    return ItemApproval(
        request_id=str(approval.request_id), state=state,
        approved_by=approval.decided_by or "", expires_at=approval.expires_at,
    )
