"""The queue of scans: who asked for what, who works on it, and how it ended."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any, NamedTuple
from uuid import UUID

from pydantic import BaseModel

from aibom.server.clone import CloneError, normalize_ref, normalize_repo_url
from aibom.store.database import NotFound, StoreError
from aibom.store.results import OrgStore, Pushed

#: How long a worker may be silent before another one takes the job.
LEASE_SECONDS = 60
_RETRY_SECONDS = 30
#: Worth another attempt.  The others would end the same way again.
TRANSIENT = {"source_unavailable", "timeout", "worker_lost"}
_FOLDER = re.compile(r"dir:[\w.\-]+(/[\w.\-]+)*")
_COLUMNS = (
    "j.job_id, p.slug, e.slug, j.source, j.ref, j.state, j.attempts, j.max_attempts,"
    " j.cancel_requested, j.reason, j.run_id, j.created_at, j.finished_at"
)
_JOINED = (
    "aibom.jobs j JOIN aibom.projects p USING (org_id, project_id)"
    " JOIN aibom.environments e USING (org_id, project_id, environment_id)"
)


class Job(BaseModel):
    job_id: UUID
    project: str
    environment: str
    source: str
    ref: str | None
    state: str
    attempts: int
    max_attempts: int
    cancel_requested: bool
    reason: str | None
    run_id: str | None
    created_at: datetime
    finished_at: datetime | None


class Claim(NamedTuple):
    job: Job
    lease: UUID


class LeaseLost(StoreError):
    """Another worker has the job, or it is over."""


def check_source(source: str) -> str:
    """A repository of an allowed host, or a folder below the one a worker offers."""
    if source.startswith("dir:"):
        if not _FOLDER.fullmatch(source) or ".." in source.split(":", 1)[1].split("/"):
            raise StoreError("a folder is named as dir:name or dir:name/name")
        return source
    try:
        return normalize_repo_url(source)
    except CloneError as exc:
        raise StoreError(str(exc)) from None


class JobQueue:
    """The jobs of the organization that ``store`` has open."""

    def __init__(self, store: OrgStore) -> None:
        self._store = store
        self._org = store.organization_id

    def submit(
        self, project: str, source: str, *, ref: str | None = None,
        environment: str = "default", create: bool = False, max_attempts: int = 3,
    ) -> Job:
        """Ask for a scan.  One that waits already is returned, not added again."""
        self._store.need("developer")
        source = check_source(source)
        if ref is not None:
            if source.startswith("dir:"):
                raise StoreError("a folder has no ref")
            try:
                ref = normalize_ref(ref)
            except CloneError as exc:
                raise StoreError(str(exc)) from None
        if not 1 <= max_attempts <= 10:
            raise StoreError("1 to 10 attempts are possible")
        with self._store.transaction() as db:
            project_id, environment_id = self._store.place(project, environment, create)
            db.execute(
                "INSERT INTO aibom.jobs (org_id, project_id, environment_id, source, ref,"
                " max_attempts) VALUES (%s, %s, %s, %s, %s, %s) ON CONFLICT DO NOTHING",
                (self._org, project_id, environment_id, source, ref, max_attempts),
            )
            row = db.execute(
                f"SELECT {_COLUMNS} FROM {_JOINED} WHERE j.org_id = %s AND j.project_id = %s"
                " AND j.environment_id = %s AND j.source = %s"
                " AND j.ref IS NOT DISTINCT FROM %s ORDER BY j.state = 'queued' DESC,"
                " j.created_at DESC LIMIT 1",
                (self._org, project_id, environment_id, source, ref),
            ).fetchone()
        assert row is not None
        return _job(row)

    def list(self, project: str | None = None, limit: int = 50) -> list[Job]:
        with self._store.transaction() as db:
            rows = db.execute(
                f"SELECT {_COLUMNS} FROM {_JOINED} WHERE j.org_id = %s"
                " AND (%s::text IS NULL OR p.slug = %s)"
                " ORDER BY j.created_at DESC, j.job_id LIMIT %s",
                (self._org, project, project, max(1, min(limit, 1000))),
            ).fetchall()
        return [_job(row) for row in rows]

    def get(self, job_id: UUID) -> Job:
        with self._store.transaction() as db:
            row = db.execute(
                f"SELECT {_COLUMNS} FROM {_JOINED} WHERE j.org_id = %s AND j.job_id = %s",
                (self._org, job_id),
            ).fetchone()
        if row is None:
            raise NotFound(f"no job '{job_id}' in this organization")
        return _job(row)

    def cancel(self, job_id: UUID) -> Job:
        """A waiting job ends at once, a running one when its worker sees it."""
        self._store.need("developer")
        with self._store.transaction() as db:
            db.execute(
                "UPDATE aibom.jobs SET cancel_requested = true,"
                " state = CASE state WHEN 'queued' THEN 'cancelled' ELSE state END,"
                " finished_at = CASE state WHEN 'queued' THEN now() END"
                " WHERE org_id = %s AND job_id = %s AND state IN ('queued', 'running')",
                (self._org, job_id),
            )
        return self.get(job_id)

    # -- for a worker ----------------------------------------------------------------

    def check_role(self) -> None:
        """For a worker, which would else wait for jobs that it can never have."""
        self._store.need("developer")

    def claim(self) -> Claim | None:
        """The next job for this worker, or None."""
        with self._store.transaction() as db:
            lost = db.execute(
                "SELECT job_id FROM aibom.jobs WHERE org_id = %s AND state = 'running'"
                " AND lease_until < now() FOR UPDATE SKIP LOCKED", (self._org,)
            ).fetchall()
            for (job_id,) in lost:
                self._end(db, job_id, "worker_lost")
            row = db.execute(
                "UPDATE aibom.jobs SET state = 'running', attempts = attempts + 1,"
                " lease = gen_random_uuid(), lease_until = now() + make_interval(secs => %s),"
                " reason = NULL WHERE org_id = %s AND job_id = ("
                "  SELECT job_id FROM aibom.jobs WHERE org_id = %s AND state = 'queued'"
                "  AND not_before <= now() ORDER BY not_before, created_at, job_id"
                "  LIMIT 1 FOR UPDATE SKIP LOCKED) RETURNING job_id, lease",
                (LEASE_SECONDS, self._org, self._org),
            ).fetchone()
        return None if row is None else Claim(self.get(row[0]), row[1])

    def renew(self, claim: Claim) -> bool:
        """Keep the job; True if somebody asked to cancel it."""
        with self._store.transaction() as db:
            row = db.execute(
                "UPDATE aibom.jobs SET lease_until = now() + make_interval(secs => %s)"
                " WHERE org_id = %s AND job_id = %s AND lease = %s RETURNING cancel_requested",
                (LEASE_SECONDS, self._org, claim.job.job_id, claim.lease),
            ).fetchone()
        if row is None:
            raise LeaseLost("another worker took the job")
        return bool(row[0])

    def finish(self, claim: Claim, result: bytes) -> Pushed:
        """Store the result and end the job, both or none."""
        job = claim.job
        with self._store.transaction() as db:
            self._hold(db, claim)
            pushed = self._store.push(job.project, result, environment=job.environment)
            db.execute(
                "UPDATE aibom.jobs SET state = %s, run_id = %s, lease = NULL, lease_until = NULL,"
                " finished_at = now() WHERE org_id = %s AND job_id = %s",
                ("succeeded" if pushed.complete else "incomplete", pushed.run_id, self._org,
                 job.job_id),
            )
        return pushed

    def fail(self, claim: Claim, reason: str) -> None:
        """Nothing is stored.  The job waits for another attempt if that can help."""
        with self._store.transaction() as db:
            self._hold(db, claim)
            self._end(db, claim.job.job_id, reason)

    def give_back(self, claim: Claim) -> None:
        """The worker stops; this was not an attempt."""
        with self._store.transaction() as db:
            self._hold(db, claim)
            db.execute(
                "UPDATE aibom.jobs SET attempts = attempts - 1 WHERE org_id = %s AND job_id = %s",
                (self._org, claim.job.job_id),
            )
            self._end(db, claim.job.job_id, "worker_stopped")

    def _hold(self, db: Any, claim: Claim) -> None:
        if db.execute(
            "SELECT 1 FROM aibom.jobs WHERE org_id = %s AND job_id = %s AND lease = %s FOR UPDATE",
            (self._org, claim.job.job_id, claim.lease),
        ).fetchone() is None:
            raise LeaseLost("another worker took the job")

    def _end(self, db: Any, job_id: UUID, reason: str) -> None:
        attempts, allowed, cancelled, duplicate = db.execute(
            "SELECT j.attempts, j.max_attempts, j.cancel_requested, EXISTS ("
            " SELECT 1 FROM aibom.jobs o WHERE o.org_id = j.org_id AND o.state = 'queued'"
            " AND o.project_id = j.project_id AND o.environment_id = j.environment_id"
            " AND o.source = j.source AND o.ref IS NOT DISTINCT FROM j.ref)"
            " FROM aibom.jobs j WHERE j.org_id = %s AND j.job_id = %s", (self._org, job_id)
        ).fetchone()
        again = reason in TRANSIENT | {"worker_stopped"} and attempts < allowed
        if cancelled:
            state = "cancelled"
        elif again and duplicate:  # the same scan waits already
            state, reason = "cancelled", "replaced"
        else:
            state = "queued" if again else "failed"
        wait = 0 if reason == "worker_stopped" else _RETRY_SECONDS * 2 ** max(0, attempts - 1)
        db.execute(
            "UPDATE aibom.jobs SET state = %s, reason = %s, lease = NULL, lease_until = NULL,"
            " not_before = now() + make_interval(secs => %s),"
            " finished_at = CASE WHEN %s THEN NULL ELSE now() END"
            " WHERE org_id = %s AND job_id = %s",
            (state, None if cancelled else reason, wait, state == "queued", self._org, job_id),
        )


def _job(row: Any) -> Job:
    return Job(**dict(zip(Job.model_fields, row, strict=True)))
