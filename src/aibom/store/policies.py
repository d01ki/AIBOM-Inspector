"""The policy of an organization in the store: its versions, a trial, and its results."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any

from pydantic import BaseModel

from aibom.agent_security.models import AgentSecurityReport
from aibom.capability_drift import CapabilityDriftReport, compare_capabilities
from aibom.inventory import Inventory
from aibom.org_policy import Facts, Policy, PolicyResult, evaluate
from aibom.store.database import NotFound, StoreError, check_schema, driver
from aibom.store.results import OrgStore

if TYPE_CHECKING:
    import psycopg

_NO_HOSTS = (
    "a stored result does not name the hosts that tools send to; only model providers were "
    "checked. Use `aibom policy-check` on the code for the rest"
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


def set_policy(connection: psycopg.Connection[Any], slug: str, policy: Policy) -> int:
    """Put a policy in force, as the owner.  Earlier ones stay; the same one is not added."""
    from psycopg.types.json import Jsonb

    check_schema(connection)
    with connection.transaction():
        row = connection.execute(
            "SELECT org_id FROM aibom.organizations WHERE slug = %s FOR UPDATE", (slug,)
        ).fetchone()
        if row is None:
            raise NotFound(f"no organization '{slug}'")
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
        current = versions[0]
        results = self._evaluate(current.policy, project, current.number)
        jsonb = driver().types.json.Jsonb
        with self._store.transaction() as db:
            for item in results:
                db.execute(
                    "INSERT INTO aibom.policy_results (org_id, project_id, run_id,"
                    " policy_number, baseline_run, blocked, result)"
                    " VALUES (%s, %s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                    (self._org, self._store.place(item.project, None)[0], item.run_id,
                     current.number, item.baseline_run, item.result.blocked,
                     jsonb(item.result.model_dump(mode="json"))),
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
        results = []
        for name, environment in places:
            runs = self._store.history(name, environment=environment, limit=1000)
            if not runs:
                continue
            latest = runs[0]
            before = next((run for run in runs[1:] if run.complete), None)
            inventory, agents = self._load(name, latest.run_id)
            capabilities: CapabilityDriftReport | str
            if before is None:
                capabilities = "there is no earlier complete run to compare with"
            else:
                old, old_agents = self._load(name, before.run_id)
                capabilities = compare_capabilities(
                    old, inventory,
                    # One side alone would show what that analysis adds as new.
                    *((old_agents, agents) if old_agents and agents else (None, None)),
                )
            results.append(RunResult(
                project=name, environment=environment, run_id=latest.run_id,
                baseline_run=before.run_id if before else None, complete=latest.complete,
                policy_number=number,
                result=evaluate(
                    Facts(inventory=inventory, destinations=_NO_HOSTS, capabilities=capabilities),
                    policy, trial=number is None,
                ),
            ))
        return results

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
