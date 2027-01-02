-- Scans to be done by a worker, and how long results are kept.

CREATE TABLE aibom.jobs (
    org_id            uuid NOT NULL,
    project_id        uuid NOT NULL,
    environment_id    uuid NOT NULL,
    job_id            uuid NOT NULL DEFAULT gen_random_uuid(),
    source            text NOT NULL,
    ref               text,
    max_attempts      integer NOT NULL CHECK (max_attempts BETWEEN 1 AND 10),
    created_at        timestamptz NOT NULL DEFAULT now(),
    state             text NOT NULL DEFAULT 'queued' CHECK (state IN
        ('queued', 'running', 'succeeded', 'incomplete', 'failed', 'cancelled')),
    attempts          integer NOT NULL DEFAULT 0,
    not_before        timestamptz NOT NULL DEFAULT now(),
    cancel_requested  boolean NOT NULL DEFAULT false,
    -- Who works on it, until when.  A worker that lost its lease cannot store a result.
    lease             uuid,
    lease_until       timestamptz,
    reason            text,
    run_id            text,
    finished_at       timestamptz,
    PRIMARY KEY (org_id, job_id),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES aibom.environments,
    CHECK ((state = 'running') = (lease IS NOT NULL))
);
-- The same scan waits once, however often it is asked for.
CREATE UNIQUE INDEX jobs_waiting ON aibom.jobs
    (org_id, project_id, environment_id, source, coalesce(ref, '')) WHERE state = 'queued';
CREATE INDEX ON aibom.jobs (org_id, state, not_before);

ALTER TABLE aibom.jobs ENABLE ROW LEVEL SECURITY;
ALTER TABLE aibom.jobs FORCE ROW LEVEL SECURITY;
CREATE POLICY own ON aibom.jobs USING (org_id = (SELECT aibom.current_org()))
    WITH CHECK (org_id = (SELECT aibom.current_org()));

-- Null: results are kept.  Only the owner of the tables sets it.
ALTER TABLE aibom.organizations ADD COLUMN retention_days integer CHECK (retention_days > 0);

-- Logins cannot delete.  They can only start this, and it follows the period above.
-- Age is the time of arrival, which a sender does not choose.  The latest complete run
-- of each environment stays, however old it is.
CREATE FUNCTION aibom.prune() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    org uuid := aibom.current_org();
    days integer;
    removed integer;
BEGIN
    SELECT o.retention_days INTO days FROM aibom.organizations o WHERE o.org_id = org;
    IF days IS NULL THEN RETURN 0; END IF;
    -- Waits for results that are being stored, which may share a composition.
    PERFORM pg_advisory_xact_lock(hashtextextended(org::text, 0));
    DELETE FROM aibom.runs r
    WHERE r.org_id = org AND r.received_at < now() - make_interval(days => days)
      AND r.run_id NOT IN (
        SELECT DISTINCT ON (k.project_id, k.environment_id) k.run_id FROM aibom.runs k
        WHERE k.org_id = org AND k.complete
        ORDER BY k.project_id, k.environment_id, k.scanned_at DESC, k.received_at DESC, k.run_id
      );
    GET DIAGNOSTICS removed = ROW_COUNT;
    DELETE FROM aibom.jobs j
    WHERE j.org_id = org AND j.finished_at < now() - make_interval(days => days);
    IF removed > 0 THEN
        CREATE TEMPORARY TABLE unused ON COMMIT DROP AS
            SELECT s.project_id, s.snapshot_id FROM aibom.snapshots s
            WHERE s.org_id = org AND NOT EXISTS (
                SELECT 1 FROM aibom.runs r WHERE r.org_id = org
                AND r.project_id = s.project_id AND r.snapshot_id = s.snapshot_id);
        DELETE FROM aibom.evidence t USING pg_temp.unused u WHERE t.org_id = org
            AND t.project_id = u.project_id AND t.snapshot_id = u.snapshot_id;
        DELETE FROM aibom.snapshot_components t USING pg_temp.unused u WHERE t.org_id = org
            AND t.project_id = u.project_id AND t.snapshot_id = u.snapshot_id;
        DELETE FROM aibom.snapshot_relationships t USING pg_temp.unused u WHERE t.org_id = org
            AND t.project_id = u.project_id AND t.snapshot_id = u.snapshot_id;
        DELETE FROM aibom.snapshot_signals t USING pg_temp.unused u WHERE t.org_id = org
            AND t.project_id = u.project_id AND t.snapshot_id = u.snapshot_id;
        DELETE FROM aibom.snapshots t USING pg_temp.unused u WHERE t.org_id = org
            AND t.project_id = u.project_id AND t.snapshot_id = u.snapshot_id;
        DROP TABLE pg_temp.unused;
        DELETE FROM aibom.asset_versions v WHERE v.org_id = org AND NOT EXISTS (
            SELECT 1 FROM aibom.snapshot_components c WHERE c.org_id = org
            AND c.project_id = v.project_id AND c.version_id = v.version_id);
        DELETE FROM aibom.assets a WHERE a.org_id = org AND NOT EXISTS (
            SELECT 1 FROM aibom.snapshot_components c WHERE c.org_id = org
            AND c.project_id = a.project_id AND c.asset_id = a.asset_id);
    END IF;
    RETURN removed;
END $$;
CREATE INDEX ON aibom.snapshot_components (org_id, project_id, version_id);
CREATE INDEX ON aibom.runs (org_id, project_id, snapshot_id);
CREATE INDEX ON aibom.snapshot_relationships (org_id, project_id, source_asset);

REVOKE ALL ON FUNCTION aibom.prune() FROM PUBLIC;
