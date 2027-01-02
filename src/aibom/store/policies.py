"""The policy of an organization in the store: its versions, a trial, and its results."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timedelta, timezone
from typing import TYPE_CHECKING, Any
from uuid import UUID

from pydantic import BaseModel

from aibom.agent_security.models import AgentSecurityReport
from aibom.capability_drift import CapabilityChange, CapabilityDriftReport, compare_capabilities
from aibom.inventory import Inventory
from aibom.org_policy import Facts, Policy, PolicyItem, PolicyResult, evaluate
from aibom.redaction import redact_secrets
from aibom.store.approvals import MAX_DAYS, Approval, ApprovalState, cover, load
from aibom.store.database import NotFound, StoreError, check_schema, driver, open_as_admin
from aibom.store.results import OrgStore

if TYPE_CHECKING:
    import psycopg

_NO_HOSTS = (
    "a stored result does not name the hosts that tools send to; only model providers were "
    "checked. Use `aibom policy-check` on the code for the rest"
)
_NO_PRIVILEGES = (
    "{} has no analysis of what its agents may do, so new operations and permissions can be "
    "missed. Scan with `aibom scan --with-findings` of this version, or use "
    "`aibom policy-check` on the code"
)


class StoredPolicy(BaseModel):
    number: int
    policy: Policy
    created_at: datetime
    created_by: str


class RunResult(BaseModel):
    project: str
    environment: str
    run_id: str
    baseline_run: str | None
    complete: bool
    policy_number: int | None  # None: a trial of a policy that is not in force
    result: PolicyResult


class AuditEntry(BaseModel):
    number: int
    at: datetime
    login: str
    action: str
    target: str
    details: dict[str, Any]


def set_policy(connection: psycopg.Connection[Any], slug: str, policy: Policy) -> int:
    """Put a policy in force, as the owner of the tables or an admin.

    Earlier ones stay, and the same one is not added again.
    """
    from psycopg.types.json import Jsonb

    check_schema(connection)
    with connection.transaction():
        row = connection.execute(
            "SELECT org_id FROM aibom.organizations WHERE slug = %s", (slug,)
        ).fetchone()
        if row is None:
            raise NotFound(f"no organization '{slug}'")
        open_as_admin(connection, row[0])
        # One after the other, so that the number is the next one.
        connection.execute(
            "SELECT pg_advisory_xact_lock(hashtextextended('policy ' || %s, 0))", (str(row[0]),)
        )
        latest = connection.execute(
            "SELECT number, digest FROM aibom.policies WHERE org_id = %s"
            " ORDER BY number DESC LIMIT 1", (row[0],)
        ).fetchone()
        if latest and latest[1] == policy.digest():
            return int(latest[0])
        if connection.execute(
            "SELECT 1 FROM aibom.policies WHERE org_id = %s AND version = %s",
            (row[0], policy.version),
        ).fetchone():
            raise StoreError(
                f"version '{policy.version}' is stored already, with other rules or as an "
                "earlier one; give the policy a new version"
            )
        number = int(latest[0]) + 1 if latest else 1
        connection.execute(
            "INSERT INTO aibom.policies (org_id, number, version, digest, body)"
            " VALUES (%s, %s, %s, %s, %s)",
            (row[0], number, policy.version, policy.digest(),
             Jsonb(policy.model_dump(mode="json"))),
        )
    return number


def _what(change: CapabilityChange) -> tuple[object, ...]:
    """Without the agent, which has a name only if its privileges were analyzed."""
    places = tuple((e.file, e.line) for e in change.after_evidence or change.before_evidence)
    return change.kind, change.tool, tuple(change.before), tuple(change.after), places


class PolicyBook:
    """The policies of the organization that ``store`` has open."""

    def __init__(self, store: OrgStore) -> None:
        self._store = store
        self._org = store.organization_id

    def versions(self) -> list[StoredPolicy]:
        """Latest first; the first one is in force."""
        with self._store.transaction() as db:
            rows = db.execute(
                "SELECT number, body, created_at, created_by::text FROM aibom.policies"
                " WHERE org_id = %s ORDER BY number DESC", (self._org,)
            ).fetchall()
        return [
            StoredPolicy(number=n, policy=Policy.model_validate(body), created_at=at, created_by=by)
            for n, body, at, by in rows
        ]

    def check(self, project: str | None = None) -> list[RunResult]:
        """Apply the policy in force to the latest runs, and keep what came of it."""
        versions = self.versions()
        if not versions:
            raise NotFound("this organization has no policy")
        self._store.need("developer")
        current = versions[0]
        results = self._evaluate(current.policy, project, current.number)
        jsonb = driver().types.json.Jsonb
        with self._store.transaction() as db:
            for item in results:
                key = (self._org, self._store.place(item.project, None)[0], item.run_id,
                       current.number)
                body = item.result.model_dump(mode="json")
                last = db.execute(
                    "SELECT result FROM aibom.policy_results WHERE org_id = %s"
                    " AND project_id = %s AND run_id = %s AND policy_number = %s"
                    " ORDER BY evaluated_at DESC, check_id LIMIT 1", key
                ).fetchone()
                if last is None or last[0] != body:
                    db.execute(
                        "INSERT INTO aibom.policy_results (org_id, project_id, run_id,"
                        " policy_number, baseline_run, blocked, result)"
                        " VALUES (%s, %s, %s, %s, %s, %s, %s)",
                        (*key, item.baseline_run, item.result.blocked, jsonb(body)),
                    )
        return results

    def trial(self, policy: Policy, project: str | None = None) -> list[RunResult]:
        """What a policy would do to the latest runs.  Nothing is stored or blocked."""
        return self._evaluate(policy, project, None)

    def _evaluate(
        self, policy: Policy, project: str | None, number: int | None
    ) -> list[RunResult]:
        with self._store.transaction() as db:
            if project is not None:
                self._store.place(project, None)
            places = db.execute(
                "SELECT p.slug, e.slug FROM aibom.projects p JOIN aibom.environments e"
                " USING (org_id, project_id) WHERE p.org_id = %s"
                " AND (%s::text IS NULL OR p.slug = %s) ORDER BY 1, 2",
                (self._org, project, project),
            ).fetchall()
            approvals = load(db, self._org, project)
        results = []
        for name, environment in places:
            runs = self._store.history(name, environment=environment, limit=1)
            if not runs:
                continue
            latest = runs[0]
            before = self._accepted(name, environment, latest.run_id)
            inventory, agents = self._load(name, latest.run_id)
            capabilities: CapabilityDriftReport | str
            gap = None if agents else _NO_PRIVILEGES.format("the latest run")
            if before is None:
                capabilities = "there is no earlier complete run to compare with"
            else:
                old, old_agents = self._load(name, before)
                both = agents is not None and old_agents is not None
                capabilities = compare_capabilities(
                    old, inventory,
                    # One side alone would show what that analysis adds as new.
                    *((old_agents, agents) if both else (None, None)),
                )
                if agents is not None and not both:
                    fuller = self._accepted(name, environment, latest.run_id, privileges=True)
                    if fuller is None:
                        gap = _NO_PRIVILEGES.format("every earlier complete run")
                    else:
                        # Both, or what was new since the first one would pass here.
                        since = capabilities.changes
                        before = fuller
                        old, old_agents = self._load(name, before)
                        capabilities = compare_capabilities(old, inventory, old_agents, agents)
                        known = Counter(map(_what, capabilities.changes))
                        earlier = Counter(map(_what, since))
                        capabilities.changes += [
                            c for c in since if earlier[_what(c)] > known[_what(c)]]
            results.append(RunResult(
                project=name, environment=environment, run_id=latest.run_id,
                baseline_run=before, complete=latest.complete,
                policy_number=number,
                result=cover(
                    evaluate(
                        Facts(inventory=inventory, destinations=_NO_HOSTS,
                              capabilities=capabilities, capability_gap=gap),
                        policy, trial=number is None,
                    ),
                    [a for a in approvals if (a.project, a.environment) == (name, environment)],
                ),
            ))
        return results

    def _accepted(
        self, project: str, environment: str, latest: str, *, privileges: bool = False
    ) -> str | None:
        """The run to compare capabilities with.

        The last one that gained nothing by a check, so that a new capability does not pass
        because the next run has it, too.  Without such a check: the oldest one.
        ``privileges``: only among runs that say what their agents may do.
        """
        with self._store.transaction() as db:
            place = self._store.place(project, environment)
            row = db.execute(
                "SELECT r.run_id FROM aibom.runs r JOIN aibom.runs l"
                "  ON l.org_id = r.org_id AND l.project_id = r.project_id AND l.run_id = %(latest)s"
                " CROSS JOIN LATERAL (SELECT EXISTS ("
                "  SELECT 1 FROM aibom.policy_results q JOIN aibom.policies p"
                "   ON p.org_id = q.org_id AND p.number = q.policy_number"
                "  WHERE q.org_id = r.org_id AND q.project_id = r.project_id"
                "   AND q.run_id = r.run_id AND jsonb_typeof(p.body->'capabilities') = 'object'"
                "   AND NOT jsonb_path_exists(q.result,"
                "    '$.items[*] ? (@.rule == \"capabilities\")')"
                "   AND NOT jsonb_path_exists(q.result,"
                "    '$.not_evaluated[*] ? (@.rule == \"capabilities\")')) AS passed) c"
                " WHERE r.org_id = %(org)s AND r.project_id = %(project)s"
                "  AND r.environment_id = %(environment)s AND r.complete"
                "  AND (r.agent_security IS NOT NULL OR NOT %(privileges)s)"
                "  AND (r.scanned_at, r.received_at, r.run_id)"
                "   < (l.scanned_at, l.received_at, l.run_id)"
                " ORDER BY c.passed DESC,"
                "  CASE WHEN c.passed THEN r.scanned_at END DESC, r.scanned_at, r.run_id LIMIT 1",
                {"org": self._org, "project": place[0], "environment": place[1],
                 "latest": latest, "privileges": privileges},
            ).fetchone()
        return None if row is None else str(row[0])

    def _load(self, project: str, run_id: str) -> tuple[Inventory, AgentSecurityReport | None]:
        document = self._store.restore(project, run_id)
        agents = document.get("agent_security")
        return (
            Inventory.model_validate(document),
            None if agents is None else AgentSecurityReport.model_validate(agents),
        )

    def results(self, project: str, limit: int = 50) -> list[tuple[datetime, RunResult]]:
        """What came of earlier checks, with the policy that was in force then."""
        with self._store.transaction() as db:
            project_id = self._store.place(project, None)[0]
            rows = db.execute(
                "SELECT q.evaluated_at, e.slug, q.run_id, q.baseline_run, r.complete,"
                " q.policy_number, q.result FROM aibom.policy_results q"
                " JOIN aibom.runs r USING (org_id, project_id, run_id)"
                " JOIN aibom.environments e USING (org_id, project_id, environment_id)"
                " WHERE q.org_id = %s AND q.project_id = %s"
                " ORDER BY q.evaluated_at DESC, q.run_id, q.policy_number DESC LIMIT %s",
                (self._org, project_id, max(1, min(limit, 1000))),
            ).fetchall()
        return [
            (at.astimezone(timezone.utc), RunResult(
                project=project, environment=environment, run_id=run, baseline_run=before,
                complete=complete, policy_number=number,
                result=PolicyResult.model_validate(result),
            ))
            for at, environment, run, before, complete, number, result in rows
        ]

    # -- approvals -------------------------------------------------------------------

    def approvals(
        self, project: str | None = None, state: ApprovalState | None = None
    ) -> list[Approval]:
        with self._store.transaction() as db:
            if project is not None:
                self._store.place(project, None)
            found = load(db, self._org, project)
        return [item for item in found if state is None or item.state is state]

    def request(
        self, project: str, environment: str, item: str, *, reason: str, until: datetime
    ) -> Approval:
        """Ask that one item of the latest run is accepted until a time."""
        self._store.need("developer")
        reason = redact_secrets(" ".join(reason.split()))
        if not 10 <= len(reason) <= 2000 or not reason.isprintable():
            raise StoreError("give a reason of 10 to 2000 printable characters")
        ahead = until - datetime.now(timezone.utc)
        if not timedelta(0) < ahead <= timedelta(days=MAX_DAYS):
            raise StoreError(f"the end must be in the next {MAX_DAYS} days")
        run, found = self._current(project, environment, item)
        with self._store.transaction() as db:
            place = self._store.place(project, environment)
            row = db.execute(
                "INSERT INTO aibom.approval_requests (org_id, project_id, environment_id, rule,"
                " subject, item, finding, policy_number, run_id, reason, expires_at)"
                " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING request_id",
                (self._org, *place, found.rule, found.subject, found.fingerprint, found.reason,
                 run.policy_number, run.run_id, reason, until),
            ).fetchone()
        assert row is not None
        return self.approval(row[0])

    def approval(self, request_id: UUID) -> Approval:
        found = [a for a in self.approvals() if a.request_id == request_id]
        if not found:
            raise NotFound(f"no request '{request_id}' in this organization")
        return found[0]

    def decide(self, request_id: UUID, decision: ApprovalState, note: str = "") -> Approval:
        """Approve, reject, withdraw or revoke.  The database checks the same again."""
        known = self.approval(request_id)
        mine = known.requested_by == self._store.login
        if decision is ApprovalState.WITHDRAWN:
            if not mine:
                raise StoreError("only the one who asked can withdraw a request")
        else:
            self._store.need("approver")
        expected = (ApprovalState.APPROVED if decision is ApprovalState.REVOKED
                    else ApprovalState.PENDING)
        if known.state is not expected:
            raise StoreError(f"the request is {known.state.value}")
        if decision is ApprovalState.APPROVED:
            if mine:
                raise StoreError("nobody can approve their own request")
            # What is approved must be what the policy finds now, not what the request says.
            _, item = self._current(known.project, known.environment, known.item)
            if (item.rule, item.subject, item.reason) != (
                known.rule, known.subject, known.finding
            ):
                raise StoreError("the request does not describe the item that it names")
        with self._store.transaction() as db:
            db.execute(
                "INSERT INTO aibom.approval_decisions (org_id, request_id, decision, note)"
                " VALUES (%s, %s, %s, %s)", (self._org, request_id, decision.value,
                 redact_secrets(" ".join(note.split()))[:2000]),
            )
        return self.approval(request_id)

    def _current(
        self, project: str, environment: str, item: str
    ) -> tuple[RunResult, PolicyItem]:
        versions = self.versions()
        if not versions:
            raise NotFound("this organization has no policy")
        for run in self._evaluate(versions[0].policy, project, versions[0].number):
            for found in run.result.items:
                if run.environment == environment and found.fingerprint == item:
                    return run, found
        raise NotFound(f"the latest run of {project}/{environment} has no item '{item}'")

    def audit(self, limit: int = 100) -> list[AuditEntry]:
        """Who did what, latest first."""
        self._store.need("approver")
        with self._store.transaction() as db:
            rows = db.execute(
                "SELECT number, at, login::text, action, target, details FROM aibom.audit_log"
                " WHERE org_id = %s ORDER BY number DESC LIMIT %s",
                (self._org, max(1, min(limit, 100_000))),
            ).fetchall()
        return [
            AuditEntry(number=n, at=at, login=login, action=action, target=target, details=details)
            for n, at, login, action, target, details in rows
        ]
