"""Scan results of one organization: add one, list them, and get one back.

:class:`OrgStore` is the only way to them.  It opens one organization, and PostgreSQL
checks for every row that the login is a member of it (see the first migration), so a
mistake in a query here cannot reach another organization.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import TYPE_CHECKING, Any, Literal

from pydantic import BaseModel, ValidationError

from aibom.agent_security.models import AgentSecurityReport
from aibom.identity import assign_ids, declared_fields, load_inventory
from aibom.inventory import Inventory
from aibom.models.analysis import AnalysisStatus
from aibom.models.evidence import Evidence
from aibom.models.findings import Finding
from aibom.policy import analysis_quality
from aibom.redaction import target_label
from aibom.store.database import (
    ROLES,
    Conflict,
    NotFound,
    StoreError,
    check_schema,
    check_slug,
    driver,
)

if TYPE_CHECKING:
    import psycopg

MAX_RESULT_BYTES = 64 * 1024 * 1024
MAX_HISTORY = 1000
#: Facts about the hub at scan time.  Not part of a snapshot, so kept with the run.
_VOLATILE = ("downloads", "last_modified")


class Pushed(BaseModel):
    run_id: str
    snapshot_id: str
    status: Literal["stored", "already_stored"]
    composition: Literal["new", "known"]
    complete: bool


class StoredRun(BaseModel):
    run_id: str
    environment: str
    snapshot_id: str
    scanned_at: datetime
    received_at: datetime
    complete: bool
    commit: str | None = None
    components: int
    findings: int | None = None  # None: the result had no findings, so it is not known


class OrgStore:
    """One open organization.  Every method is one transaction."""

    def __init__(self, connection: psycopg.Connection[Any], organization: str) -> None:
        self._db = connection
        check_schema(connection)
        role = connection.execute(
            "SELECT rolsuper OR rolbypassrls FROM pg_roles WHERE rolname IN"
            " (session_user, current_user) ORDER BY 1 DESC LIMIT 1"
        ).fetchone()
        if role is None or role[0]:
            raise StoreError(
                "this login is not bound by row-level security; use the login of a member"
            )
        name = connection.execute("SELECT session_user::text").fetchone()
        self.login = str(name[0]) if name else ""
        row = connection.execute(
            "SELECT org_id FROM aibom.organizations WHERE slug = %s AND aibom.is_member(org_id)",
            (organization,),
        ).fetchone()
        if row is None:  # the same words for both, so that names cannot be tried out
            raise NotFound(f"no organization '{organization}' that this login may open")
        self._org = row[0]

    @property
    def organization_id(self) -> Any:
        return self._org

    def role(self) -> str:
        """What this login may do here; see aibom.store.database.ROLES."""
        with self.transaction() as db:
            row = db.execute("SELECT aibom.current_role_name()").fetchone()
        if row is None or row[0] is None:
            raise NotFound("this login may not open the organization any more")
        return str(row[0])

    def all_departments(self) -> bool:
        with self.transaction() as db:
            row = db.execute("SELECT aibom.own_department() IS NULL").fetchone()
        return bool(row and row[0])

    def need(self, role: str) -> None:
        """A clear message; the database refuses it in any case."""
        mine = self.role()
        if ROLES.index(mine) < ROLES.index(role):
            raise StoreError(f"this needs the role {role}, and '{self.login}' is {mine}")

    @contextmanager
    def transaction(self) -> Iterator[psycopg.Connection[Any]]:
        with self._db.transaction():
            self._db.execute("SELECT set_config('aibom.org', %s, true)", (str(self._org),))
            yield self._db

    # -- add -------------------------------------------------------------------------

    def push(
        self, project: str, text: str | bytes, *, environment: str = "default",
        create: bool = False,
    ) -> Pushed:
        """Add the JSON of ``aibom scan -o``.  Sending it again changes nothing."""
        result = _parse(text)
        inventory = result.inventory
        meta = inventory.metadata
        self.need("developer")
        with self.transaction() as db:
            # Shared among senders; keeps prune() from removing a composition in use.
            db.execute(
                "SELECT pg_advisory_xact_lock_shared(hashtextextended(%s, 0))", (str(self._org),)
            )
            project_id, environment_id = self.place(project, environment, create)
            key = (self._org, project_id, meta.snapshot_id)
            fresh = db.execute(
                "INSERT INTO aibom.snapshots VALUES (%s, %s, %s) ON CONFLICT DO NOTHING", key
            ).rowcount == 1
            if fresh:
                self._add_composition(key, inventory)
            volatile = {
                entity.id: values
                for entity in inventory.entities
                if (values := {
                    name: getattr(entity, name) for name in _VOLATILE
                    if getattr(entity, name, None) is not None
                })
            }
            complete = analysis_quality(inventory).status is AnalysisStatus.COMPLETE
            added = db.execute(
                "INSERT INTO aibom.runs (org_id, project_id, run_id, environment_id, snapshot_id,"
                " scanned_at, complete, payload_digest, metadata, stats, volatile, findings,"
                " agent_security) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)"
                " ON CONFLICT DO NOTHING",
                (self._org, project_id, meta.run_id, environment_id, meta.snapshot_id,
                 result.scanned_at, complete, result.digest, _json(meta.model_dump(mode="json")),
                 _json(inventory.stats.model_dump(mode="json")), _json(volatile),
                 None if result.findings is None
                 else _json([item.model_dump(mode="json") for item in result.findings]),
                 None if result.agent_security is None
                 else _json(result.agent_security.model_dump(mode="json"))),
            ).rowcount == 1
            if not added:
                known = db.execute(
                    "SELECT payload_digest, environment_id FROM aibom.runs"
                    " WHERE org_id = %s AND project_id = %s AND run_id = %s",
                    (self._org, project_id, meta.run_id),
                ).fetchone()
                if known != (result.digest, environment_id):
                    raise Conflict(
                        f"{meta.run_id} is stored with another content or environment; "
                        "a stored run is not changed"
                    )
        return Pushed(
            run_id=str(meta.run_id), snapshot_id=str(meta.snapshot_id),
            status="stored" if added else "already_stored",
            composition="new" if fresh else "known", complete=complete,
        )

    def place(
        self, project: str, environment: str | None, create: bool = False
    ) -> tuple[Any, Any]:
        """The ids of a project and its environment, inside of an open transaction."""
        project_id = self._project(project, create)
        if environment is None:
            return project_id, None
        return project_id, self._environment(project_id, environment, create)

    def _project(self, slug: str, create: bool = False) -> Any:
        if create:
            self._db.execute(
                "INSERT INTO aibom.projects (org_id, slug) VALUES (%s, %s) ON CONFLICT DO NOTHING",
                (self._org, check_slug(slug, "a project")),
            )
        row = self._db.execute(
            "SELECT project_id FROM aibom.projects WHERE org_id = %s AND slug = %s",
            (self._org, slug),
        ).fetchone()
        if row is None:
            raise NotFound(f"no project '{slug}' in this organization")
        return row[0]

    def _environment(self, project_id: Any, slug: str, create: bool = False) -> Any:
        if create:
            self._db.execute(
                "INSERT INTO aibom.environments (org_id, project_id, slug) VALUES (%s, %s, %s)"
                " ON CONFLICT DO NOTHING",
                (self._org, project_id, check_slug(slug, "an environment")),
            )
        row = self._db.execute(
            "SELECT environment_id FROM aibom.environments"
            " WHERE org_id = %s AND project_id = %s AND slug = %s",
            (self._org, project_id, slug),
        ).fetchone()
        if row is None:
            raise NotFound(f"no environment '{slug}' in this project")
        return row[0]

    def _add_composition(self, key: tuple[Any, Any, Any], inventory: Inventory) -> None:
        org, project, _ = key
        by_id = {entity.id: entity for entity in inventory.entities}
        # Sorted, so that two writers wait for each other and do not deadlock.
        assets = sorted({str(e.asset_id): e for e in reversed(inventory.entities)}.items())
        versions = sorted({e.version_id: e for e in by_id.values() if e.version_id}.items())
        holders: list[tuple[str, list[list[Evidence]]]] = [
            ("component", [entity.source_evidence for entity in inventory.entities]),
            ("relationship", [edge.source_evidence for edge in inventory.relationships]),
        ]
        evidence = [
            (*key, owner, index, position, item.occurrence_id, item.file,
             item.line_start, _json(item.model_dump(mode="json")))
            for owner, lists in holders
            for index, items in enumerate(lists)
            for position, item in enumerate(items)
        ]
        ends = {name: entity.asset_id for name, entity in by_id.items()}
        rows: list[tuple[str, int, list[tuple[Any, ...]]]] = [
            ("assets", 5, [
                (org, project, asset, entity.type.value, entity.name)
                for asset, entity in assets
            ]),
            ("asset_versions", 5, [
                (org, project, version, entity.asset_id, _json(declared_fields(entity)))
                for version, entity in versions
            ]),
            ("snapshot_components", 7, [
                (*key, index, entity.asset_id, entity.version_id,
                 _json(entity.model_dump(mode="json", exclude={"source_evidence", *_VOLATILE})))
                for index, entity in enumerate(inventory.entities)
            ]),
            ("snapshot_relationships", 9, [
                (*key, index, edge.relationship_id, edge.relationship.value,
                 ends.get(edge.source_id), ends.get(edge.target_id),
                 _json(edge.model_dump(mode="json", exclude={"source_evidence"})))
                for index, edge in enumerate(inventory.relationships)
            ]),
            ("snapshot_signals", 5, [
                (*key, index, _json(signal.model_dump(mode="json")))
                for index, signal in enumerate(inventory.signals)
            ]),
            ("evidence", 10, evidence),
        ]
        sql = driver().sql
        with self._db.cursor() as cursor:
            for table, width, values in rows:
                shared = table in {"assets", "asset_versions"}
                cursor.executemany(
                    sql.SQL("INSERT INTO {} VALUES ({}){}").format(
                        sql.Identifier("aibom", table),
                        sql.SQL(", ").join([sql.Placeholder()] * width),
                        sql.SQL(" ON CONFLICT DO NOTHING" if shared else ""),
                    ),
                    values,
                )

    # -- read ------------------------------------------------------------------------

    def history(
        self, project: str, *, environment: str | None = None, limit: int = 50
    ) -> list[StoredRun]:
        """The runs, latest scan first."""
        with self.transaction() as db:
            project_id = self._project(project)
            chosen = None if environment is None else self._environment(project_id, environment)
            rows = db.execute(
                "SELECT r.run_id, e.slug, r.snapshot_id, r.scanned_at, r.received_at, r.complete,"
                " r.metadata->>'commit', jsonb_array_length(r.findings),"
                " (SELECT count(*) FROM aibom.snapshot_components c WHERE c.org_id = r.org_id"
                "  AND c.project_id = r.project_id AND c.snapshot_id = r.snapshot_id)"
                " FROM aibom.runs r JOIN aibom.environments e"
                " USING (org_id, project_id, environment_id)"
                " WHERE r.org_id = %s AND r.project_id = %s"
                " AND (%s::uuid IS NULL OR r.environment_id = %s)"
                " ORDER BY r.scanned_at DESC, r.received_at DESC, r.run_id LIMIT %s",
                (self._org, project_id, chosen, chosen, max(1, min(limit, MAX_HISTORY))),
            ).fetchall()
        return [
            StoredRun(
                run_id=row[0], environment=row[1], snapshot_id=row[2], scanned_at=row[3],
                received_at=row[4], complete=row[5], commit=row[6], findings=row[7],
                components=row[8],
            )
            for row in rows
        ]

    def run_at(
        self, project: str, moment: datetime, *, environment: str = "default",
        complete: bool = False,
    ) -> str:
        """The run that was the latest one at a point in time, by the time of the scan.

        ``complete`` passes over scans in which files could not be analyzed.
        """
        if moment.tzinfo is None:
            raise StoreError("the time needs a time zone, such as 2027-01-31T12:00:00+00:00")
        with self.transaction() as db:
            project_id = self._project(project)
            row = db.execute(
                "SELECT run_id FROM aibom.runs WHERE org_id = %s AND project_id = %s"
                " AND environment_id = %s AND scanned_at <= %s AND (complete OR NOT %s)"
                " ORDER BY scanned_at DESC, received_at DESC, run_id LIMIT 1",
                (self._org, project_id, self._environment(project_id, environment), moment,
                 complete),
            ).fetchone()
        if row is None:
            raise NotFound(f"no run of '{project}' in '{environment}' at or before that time")
        return str(row[0])

    def prune(self) -> int:
        """Remove runs over the period that the owner set; returns how many."""
        with self.transaction() as db:
            row = db.execute("SELECT aibom.prune()").fetchone()
        return int(row[0]) if row else 0

    def restore(self, project: str, run_id: str) -> dict[str, Any]:
        """The result as it was sent, in the form of ``aibom scan -o``."""
        with self.transaction() as db:
            project_id = self._project(project)
            run = db.execute(
                "SELECT snapshot_id, metadata, stats, volatile, findings, agent_security"
                " FROM aibom.runs WHERE org_id = %s AND project_id = %s AND run_id = %s",
                (self._org, project_id, run_id),
            ).fetchone()
            if run is None:
                raise NotFound(f"no run '{run_id}' in this project")
            snapshot, metadata, stats, volatile, findings, agents = run
            where = " WHERE org_id = %s AND project_id = %s AND snapshot_id = %s"
            key = (self._org, project_id, snapshot)
            parts = {
                name: [
                    body for (body,) in db.execute(
                        f"SELECT body FROM aibom.snapshot_{table}{where} ORDER BY position", key
                    )
                ]
                for name, table in (
                    ("component", "components"), ("relationship", "relationships"),
                    ("signal", "signals"),
                )
            }
            for body in (*parts["component"], *parts["relationship"]):
                body["source_evidence"] = []
            for owner, position, body in db.execute(
                f"SELECT owner, owner_position, body FROM aibom.evidence{where}"
                " ORDER BY owner, owner_position, position", key
            ):
                parts[owner][position]["source_evidence"].append(body)
        for body in parts["component"]:
            body.update(volatile.get(body["id"], {}))
        # Through the model, which gives the fields their order and their defaults.
        document = json.loads(
            Inventory.model_validate({
                "metadata": metadata, "stats": stats, "entities": parts["component"],
                "relationships": parts["relationship"], "signals": parts["signal"],
            }).model_dump_json()
        )
        if findings is not None:
            document["findings"] = findings
        if agents is not None:
            document["agent_security"] = agents
        return dict(document)


class _Result(BaseModel):
    inventory: Inventory
    findings: list[Finding] | None
    agent_security: AgentSecurityReport | None
    scanned_at: datetime
    digest: str


def _parse(text: str | bytes) -> _Result:
    """Check a result; the message never quotes what is in it."""
    if len(text) > MAX_RESULT_BYTES:
        raise StoreError(f"the result is over {MAX_RESULT_BYTES // 1024 ** 2} MB")
    try:
        raw = _clean(json.loads(text))  # first, because the ids are made from it
        if not isinstance(raw, dict):
            raise StoreError("the result is not the JSON of `aibom scan -o`")
        inventory = load_inventory(json.dumps(raw))
        findings = raw.get("findings")
        agents = raw.get("agent_security")
        result = _Result(
            inventory=inventory,
            findings=None if findings is None
            else [Finding.model_validate(item) for item in findings],
            agent_security=None if agents is None
            else AgentSecurityReport.model_validate(agents),
            scanned_at=datetime.fromisoformat(
                inventory.metadata.created_at.replace("Z", "+00:00")
            ),
            digest=hashlib.sha256(
                json.dumps(raw, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest(),
        )
    except (ValueError, TypeError, RecursionError) as exc:  # a ValidationError is a ValueError
        where = ""
        if isinstance(exc, ValidationError):
            where = ": " + ".".join(str(part) for part in exc.errors()[0]["loc"])
        raise StoreError(f"the result is not the JSON of `aibom scan -o`{where}") from None
    if not inventory.metadata.run_id:
        raise StoreError("the result has no run_id; scan again with this version of aibom")
    if result.scanned_at.tzinfo is None:
        result.scanned_at = result.scanned_at.replace(tzinfo=timezone.utc)
    inventory.metadata.target = target_label(inventory.metadata.target)  # was a path once
    if result.agent_security is not None:
        result.agent_security.target = target_label(result.agent_security.target)
    assign_ids(inventory)  # not taken from the file: the ids must fit the content
    return result


def _clean(value: Any) -> Any:
    """PostgreSQL has no NUL character and no lone surrogates."""
    if isinstance(value, str):
        return value.replace("\x00", "\ufffd").encode("utf-8", "replace").decode("utf-8")
    if isinstance(value, list):
        return [_clean(item) for item in value]
    if isinstance(value, dict):
        return {_clean(key): _clean(item) for key, item in value.items()}
    return value


def _json(value: Any) -> Any:
    from psycopg.types.json import Jsonb

    return Jsonb(value)
