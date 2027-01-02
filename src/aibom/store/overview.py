"""The stored results of an organization at a glance: what there is, whose it is, what is open.

Reads only, but for :meth:`Overview.describe`, which keeps what people say about an asset.
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

from aibom.inventory import ScanSettings, VulnLookup
from aibom.models.evidence import Evidence
from aibom.models.findings import Finding
from aibom.redaction import redact_secrets
from aibom.store.database import NotFound, StoreError
from aibom.store.finding_history import FindingState, ScannedRun, TrackedFinding, track
from aibom.store.results import OrgStore

#: Runs of one environment that the history of findings goes back.
MAX_RUNS = 100
MAX_ASSETS = 500
MAX_EVIDENCE = 200
Criticality = Literal["low", "medium", "high", "critical"]
CRITICALITIES = ("low", "medium", "high", "critical")


class EnvironmentStatus(BaseModel):
    """``collection`` keeps "nothing was found" apart from "nobody looked"."""

    project: str
    environment: str | None = Field(description="None for a project without an environment.")
    collection: Literal["not_collected", "findings_not_recorded", "incomplete", "complete"]
    run_id: str | None = None
    scanned_at: datetime | None = None
    commit: str | None = None
    components: int | None = None
    open: dict[str, int] | None = Field(default=None, description="By severity; None: unknown.")
    unconfirmed: int = 0
    reappeared: int = 0
    last_job: str | None = Field(default=None, description="State of the latest job.")
    last_job_reason: str | None = None


class AssetRow(BaseModel):
    project: str
    asset_id: str
    type: str
    name: str
    owner: str | None
    criticality: str | None
    environments: list[str] = Field(description="Whose latest run has it.")
    unconfirmed: list[str] = Field(
        description="Whose latest complete run has it, while a later incomplete one does not."
    )


class AssetList(BaseModel):
    total: int
    assets: list[AssetRow]


class AssetVersion(BaseModel):
    version_id: str | None
    declared: dict[str, Any] | None
    first_seen: datetime
    last_seen: datetime


class RelatedAsset(BaseModel):
    direction: Literal["uses", "used_by"]
    kind: str
    asset_id: str
    type: str
    name: str
    evidence: list[Evidence]


class AssetPlace(BaseModel):
    """The asset in the latest run of an environment that has it."""

    environment: str
    run_id: str
    scanned_at: datetime
    latest: bool = Field(description="False if a later run does not have it.")
    version_id: str | None
    source_url_template: str | None
    evidence: list[Evidence]
    evidence_total: int
    related: list[RelatedAsset]


class AssetDetail(AssetRow):
    versions: list[AssetVersion]
    places: list[AssetPlace]
    findings: dict[str, list[TrackedFinding]] = Field(description="By environment.")


class FindingList(BaseModel):
    project: str
    environment: str
    collection: str
    runs: int = Field(description="Runs the history is made of.")
    truncated: bool = Field(description="There are older runs; `first_seen` may be too late.")
    source_url_templates: dict[str, str] = Field(description="By run.")
    findings: list[TrackedFinding]


class Overview:
    """One open organization, as :class:`OrgStore` has it."""

    def __init__(self, store: OrgStore) -> None:
        self._store = store
        self._org = store.organization_id

    def environments(self) -> list[EnvironmentStatus]:
        with self._store.transaction() as db:
            rows = db.execute(
                "SELECT p.slug, e.slug FROM aibom.projects p LEFT JOIN aibom.environments e"
                " USING (org_id, project_id) WHERE p.org_id = %s ORDER BY 1, 2", (self._org,)
            ).fetchall()
            return [self._status(db, project, environment) for project, environment in rows]

    def _status(self, db: Any, project: str, environment: str | None) -> EnvironmentStatus:
        if environment is None:
            return EnvironmentStatus(
                project=project, environment=None, collection="not_collected"
            )
        project_id, environment_id = self._store.place(project, environment)
        where = (self._org, project_id, environment_id)
        job = db.execute(
            "SELECT state, reason FROM aibom.jobs WHERE org_id = %s AND project_id = %s"
            " AND environment_id = %s ORDER BY created_at DESC, job_id LIMIT 1", where
        ).fetchone() or (None, None)
        latest = db.execute(
            "SELECT r.run_id, r.scanned_at, r.metadata->>'commit', r.complete,"
            " r.findings IS NULL, (SELECT count(*) FROM aibom.snapshot_components c"
            "  WHERE c.org_id = r.org_id AND c.project_id = r.project_id"
            "  AND c.snapshot_id = r.snapshot_id)"
            " FROM aibom.runs r WHERE r.org_id = %s AND r.project_id = %s"
            " AND r.environment_id = %s"
            " ORDER BY r.scanned_at DESC, r.received_at DESC, r.run_id LIMIT 1", where
        ).fetchone()
        status = EnvironmentStatus(
            project=project, environment=environment, collection="not_collected",
            last_job=job[0], last_job_reason=job[1],
        )
        if latest is None:
            return status
        status.run_id, status.scanned_at, status.commit, complete, missing, count = latest
        status.components = count
        status.collection = (
            "findings_not_recorded" if missing else "complete" if complete else "incomplete"
        )
        history = track(self._runs(db, project_id, environment_id))
        status.unconfirmed = sum(i.state is FindingState.UNCONFIRMED for i in history)
        found = [item for item in history if item.state is FindingState.OPEN]
        status.reappeared = sum(item.reappeared > 0 for item in found)
        if not missing:
            status.open = dict(Counter(item.finding.severity.value for item in found))
        return status

    def _runs(self, db: Any, project_id: Any, environment_id: Any) -> list[ScannedRun]:
        """The latest ``MAX_RUNS`` runs, oldest first."""
        rows = db.execute(
            "SELECT run_id, scanned_at, complete, findings, stats->'vuln_lookup',"
            " stats->'settings', snapshot_id FROM aibom.runs"
            " WHERE org_id = %s AND project_id = %s AND environment_id = %s"
            " ORDER BY scanned_at DESC, received_at DESC, run_id LIMIT %s",
            (self._org, project_id, environment_id, MAX_RUNS),
        ).fetchall()
        about = sorted({
            item["entity_id"] for row in rows for item in row[3] or [] if item.get("entity_id")
        })
        components: dict[str, list[tuple[str, str, bool]]] = {}
        for snapshot, entity, asset, looked_up in db.execute(
            "SELECT snapshot_id, body->>'id', asset_id,"
            " coalesce((body->>'resolved')::boolean, false) FROM aibom.snapshot_components"
            " WHERE org_id = %s AND project_id = %s AND snapshot_id = ANY(%s)"
            " AND body->>'id' = ANY(%s)",
            (self._org, project_id, sorted({row[6] for row in rows}), about),
        ):
            components.setdefault(snapshot, []).append((entity, asset, looked_up))
        runs = []
        for run_id, at, complete, findings, lookup, settings, snapshot in reversed(rows):
            known = components.get(snapshot, [])
            runs.append(ScannedRun(
                run_id=run_id, scanned_at=at, complete=complete,
                findings=None if findings is None
                else [Finding.model_validate(item) for item in findings],
                vulnerabilities_complete=(
                    VulnLookup.model_validate(lookup or {}).status == "complete"
                ),
                settings=ScanSettings.model_validate(settings or {}),
                assets={entity: asset for entity, asset, _ in known},
                looked_up=frozenset(asset for _, asset, looked_up in known if looked_up),
                present=frozenset(asset for _, asset, _ in known),
            ))
        return runs

    def findings(self, project: str, environment: str = "default") -> FindingList:
        with self._store.transaction() as db:
            project_id, environment_id = self._store.place(project, environment)
            status = self._status(db, project, environment)
            runs = self._runs(db, project_id, environment_id)
            counted = db.execute(
                "SELECT count(*) FROM aibom.runs WHERE org_id = %s AND project_id = %s"
                " AND environment_id = %s", (self._org, project_id, environment_id)
            ).fetchone()
            total = int(counted[0]) if counted else 0
            tracked = track(runs)
            templates = dict(db.execute(
                "SELECT run_id, metadata->>'source_url_template' FROM aibom.runs"
                " WHERE org_id = %s AND project_id = %s AND run_id = ANY(%s)"
                " AND metadata->>'source_url_template' IS NOT NULL",
                (self._org, project_id, sorted({item.last_run for item in tracked})),
            ).fetchall())
        return FindingList(
            project=project, environment=environment, collection=status.collection,
            runs=len(runs), truncated=total > len(runs), source_url_templates=templates,
            findings=tracked,
        )

    # -- assets ----------------------------------------------------------------------

    def assets(
        self, *, search: str = "", project: str | None = None, environment: str | None = None,
        type: str | None = None, owner: str | None = None, criticality: str | None = None,
        limit: int | None = 100, asset_id: str | None = None,
    ) -> AssetList:
        """Assets by part of a name and by what is known of them, critical ones first.

        ``owner=""`` finds those without an owner; ``limit=None`` is for a list of all.
        """
        with self._store.transaction() as db:
            rows = db.execute(
                "WITH latest AS ("
                "  SELECT DISTINCT ON (r.project_id, r.environment_id, c.any_run)"
                "   r.project_id, r.environment_id, c.any_run, r.snapshot_id FROM aibom.runs r"
                "  CROSS JOIN (VALUES (true), (false)) AS c(any_run)"
                "  WHERE r.org_id = %(org)s AND (c.any_run OR r.complete)"
                "  ORDER BY r.project_id, r.environment_id, c.any_run, r.scanned_at DESC,"
                "   r.received_at DESC, r.run_id),"
                " places AS ("
                "  SELECT c.project_id, c.asset_id, e.slug, bool_or(l.any_run) AS now"
                "  FROM latest l JOIN aibom.snapshot_components c ON c.org_id = %(org)s"
                "   AND c.project_id = l.project_id AND c.snapshot_id = l.snapshot_id"
                "  JOIN aibom.environments e ON e.org_id = %(org)s"
                "   AND e.environment_id = l.environment_id"
                "  GROUP BY 1, 2, 3),"
                " summary AS ("
                "  SELECT project_id, asset_id,"
                "   coalesce(array_agg(slug ORDER BY slug) FILTER (WHERE now), '{}') AS present,"
                "   coalesce(array_agg(slug ORDER BY slug) FILTER (WHERE NOT now), '{}') AS unsure"
                "  FROM places GROUP BY 1, 2)"
                " SELECT p.slug, a.asset_id, a.type, a.name, d.owner, d.criticality,"
                "  coalesce(s.present, '{}'), coalesce(s.unsure, '{}'), count(*) OVER ()"
                " FROM aibom.assets a JOIN aibom.projects p USING (org_id, project_id)"
                " LEFT JOIN aibom.asset_details d USING (org_id, project_id, asset_id)"
                " LEFT JOIN summary s USING (project_id, asset_id)"
                " WHERE a.org_id = %(org)s"
                " AND (%(asset)s::text IS NULL OR a.asset_id = %(asset)s)"
                " AND strpos(lower(a.name), lower(%(search)s)) > 0"
                " AND (%(project)s::text IS NULL OR p.slug = %(project)s)"
                " AND (%(environment)s::text IS NULL"
                "  OR %(environment)s = ANY(s.present || s.unsure))"
                " AND (%(type)s::text IS NULL OR a.type = %(type)s)"
                " AND (%(owner)s::text IS NULL OR coalesce(d.owner, '') = %(owner)s)"
                " AND (%(criticality)s::text IS NULL OR d.criticality = %(criticality)s)"
                " ORDER BY array_position(ARRAY['critical', 'high', 'medium', 'low'],"
                "  d.criticality) NULLS LAST, a.type = 'package', lower(a.name), p.slug,"
                "  a.asset_id LIMIT %(limit)s",
                {"org": self._org, "search": search.replace("\x00", ""), "project": project,
                 "environment": environment, "type": type, "owner": owner,
                 "criticality": criticality, "asset": asset_id,
                 "limit": None if limit is None else max(1, min(limit, MAX_ASSETS))},
            ).fetchall()
        return AssetList(
            total=rows[0][8] if rows else 0,
            assets=[
                AssetRow(
                    project=row[0], asset_id=row[1], type=row[2], name=row[3], owner=row[4],
                    criticality=row[5], environments=row[6], unconfirmed=row[7],
                )
                for row in rows
            ],
        )

    def asset(self, project: str, asset_id: str) -> AssetDetail:
        """One asset down to the lines that show it."""
        found = self.assets(project=project, asset_id=asset_id).assets
        if not found:
            raise NotFound(f"no asset '{asset_id}' in this project")
        with self._store.transaction() as db:
            project_id = self._store.place(project, None)[0]
            key = (self._org, project_id, asset_id)
            versions = db.execute(
                "SELECT c.version_id, v.declared, min(r.scanned_at), max(r.scanned_at)"
                " FROM aibom.snapshot_components c JOIN aibom.runs r"
                "  USING (org_id, project_id, snapshot_id)"
                " LEFT JOIN aibom.asset_versions v USING (org_id, project_id, version_id)"
                " WHERE c.org_id = %s AND c.project_id = %s AND c.asset_id = %s"
                " GROUP BY 1, 2 ORDER BY 4 DESC, 3 DESC, 1", key
            ).fetchall()
            places = db.execute(
                "SELECT DISTINCT ON (e.slug) e.slug, r.run_id, r.scanned_at, c.version_id,"
                " r.metadata->>'source_url_template', c.position, c.snapshot_id,"
                " NOT EXISTS (SELECT 1 FROM aibom.runs o WHERE o.org_id = r.org_id"
                "  AND o.project_id = r.project_id AND o.environment_id = r.environment_id"
                "  AND (o.scanned_at, o.received_at) > (r.scanned_at, r.received_at))"
                " FROM aibom.snapshot_components c"
                " JOIN aibom.runs r USING (org_id, project_id, snapshot_id)"
                " JOIN aibom.environments e USING (org_id, project_id, environment_id)"
                " WHERE c.org_id = %s AND c.project_id = %s AND c.asset_id = %s"
                " ORDER BY e.slug, r.scanned_at DESC, r.received_at DESC, r.run_id, c.position",
                key,
            ).fetchall()
            shown = [
                AssetPlace(
                    environment=row[0], run_id=row[1], scanned_at=row[2], version_id=row[3],
                    source_url_template=row[4], latest=row[7],
                    related=self._related(db, project_id, row[6], asset_id),
                    **self._evidence(db, project_id, row[6], "component", row[5]),
                )
                for row in places
            ]
        history = {
            place.environment: [
                item for item in self.findings(project, place.environment).findings
                if item.asset_id == asset_id
            ]
            for place in shown
        }
        return AssetDetail(
            **found[0].model_dump(),
            versions=[
                AssetVersion(version_id=v, declared=d, first_seen=first, last_seen=last)
                for v, d, first, last in versions
            ],
            places=shown,
            findings=history,
        )

    def _evidence(
        self, db: Any, project_id: Any, snapshot: str, owner: str, position: int
    ) -> dict[str, Any]:
        rows = db.execute(
            "SELECT body, count(*) OVER () FROM aibom.evidence WHERE org_id = %s"
            " AND project_id = %s AND snapshot_id = %s AND owner = %s AND owner_position = %s"
            " ORDER BY position LIMIT %s",
            (self._org, project_id, snapshot, owner, position, MAX_EVIDENCE),
        ).fetchall()
        return {
            "evidence": [Evidence.model_validate(row[0]) for row in rows],
            "evidence_total": rows[0][1] if rows else 0,
        }

    def _related(
        self, db: Any, project_id: Any, snapshot: str, asset_id: str
    ) -> list[RelatedAsset]:
        rows = db.execute(
            "SELECT r.position, r.kind, r.source_asset = %(asset)s, a.asset_id, a.type, a.name"
            " FROM aibom.snapshot_relationships r JOIN aibom.assets a ON a.org_id = r.org_id"
            " AND a.project_id = r.project_id AND a.asset_id ="
            "  CASE WHEN r.source_asset = %(asset)s THEN r.target_asset ELSE r.source_asset END"
            " WHERE r.org_id = %(org)s AND r.project_id = %(project)s"
            " AND r.snapshot_id = %(snapshot)s"
            " AND %(asset)s IN (r.source_asset, r.target_asset)"
            " ORDER BY 3, a.type, a.name, r.position LIMIT %(limit)s",
            {"asset": asset_id, "org": self._org, "project": project_id, "snapshot": snapshot,
             "limit": MAX_EVIDENCE},
        ).fetchall()
        return [
            RelatedAsset(
                direction="uses" if row[2] else "used_by", kind=row[1], asset_id=row[3],
                type=row[4], name=row[5],
                evidence=self._evidence(
                    db, project_id, snapshot, "relationship", row[0]
                )["evidence"],
            )
            for row in rows
        ]

    def describe(
        self, project: str, asset_id: str, *, owner: str | None = None,
        criticality: str | None = None,
    ) -> AssetRow:
        """Set who is responsible and how much depends on it; "" clears, None keeps."""
        self._store.need("developer")
        if owner is not None:
            owner = redact_secrets(" ".join(owner.split()))
            if len(owner) > 200 or not owner.isprintable():
                raise StoreError("an owner must be up to 200 printable characters")
        if criticality not in (None, "", *CRITICALITIES):
            raise StoreError(f"criticality must be one of: {', '.join(CRITICALITIES)}")
        if not self.assets(project=project, asset_id=asset_id).assets:
            raise NotFound(f"no asset '{asset_id}' in this project")
        with self._store.transaction() as db:
            project_id = self._store.place(project, None)[0]
            db.execute(
                "INSERT INTO aibom.asset_details AS d"
                " (org_id, project_id, asset_id, owner, criticality)"
                " VALUES (%(org)s, %(project)s, %(asset)s, nullif(%(owner)s, ''),"
                "  nullif(%(criticality)s, ''))"
                " ON CONFLICT (org_id, project_id, asset_id) DO UPDATE SET"
                " owner = CASE WHEN %(owner)s::text IS NULL THEN d.owner"
                "  ELSE excluded.owner END,"
                " criticality = CASE WHEN %(criticality)s::text IS NULL THEN d.criticality"
                "  ELSE excluded.criticality END,"
                " updated_at = now(), updated_by = session_user",
                {"org": self._org, "project": project_id, "asset": asset_id, "owner": owner,
                 "criticality": criticality},
            )
        return self.assets(project=project, asset_id=asset_id).assets[0]
