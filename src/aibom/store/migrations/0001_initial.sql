-- Results of scans, by organization, project and environment.
--
-- Every row has the organization in its key and in its references, so a row of one
-- organization cannot point to one of another.  Row-level security decides what a login
-- sees and writes: only the organization it opened, and only if it is a member.
-- Logins get SELECT and INSERT; what was stored is never changed.

CREATE TABLE aibom.organizations (
    org_id      uuid PRIMARY KEY DEFAULT gen_random_uuid(),
    slug        text NOT NULL UNIQUE CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    created_at  timestamptz NOT NULL DEFAULT now()
);

-- Which database login may open which organization.  Not readable by those logins.
CREATE TABLE aibom.memberships (
    org_id      uuid NOT NULL REFERENCES aibom.organizations,
    login       name NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, login)
);

-- session_user is the login even inside of a SECURITY DEFINER function.
CREATE FUNCTION aibom.is_member(org uuid) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM aibom.memberships m WHERE m.org_id = org AND m.login = session_user
    )
$$;

-- The opened organization; null if none is, or if the login is not a member of it.
CREATE FUNCTION aibom.current_org() RETURNS uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.org_id FROM aibom.memberships m
    WHERE m.login = session_user
      AND m.org_id::text = current_setting('aibom.org', true)
$$;

CREATE TABLE aibom.projects (
    org_id      uuid NOT NULL REFERENCES aibom.organizations,
    project_id  uuid NOT NULL DEFAULT gen_random_uuid(),
    slug        text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    created_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, project_id),
    UNIQUE (org_id, slug)
);

CREATE TABLE aibom.environments (
    org_id          uuid NOT NULL,
    project_id      uuid NOT NULL,
    environment_id  uuid NOT NULL DEFAULT gen_random_uuid(),
    slug            text NOT NULL CHECK (slug ~ '^[a-z0-9][a-z0-9-]{0,62}$'),
    created_at      timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, project_id, environment_id),
    UNIQUE (org_id, project_id, slug),
    FOREIGN KEY (org_id, project_id) REFERENCES aibom.projects
);

-- The logical component, and its declared content over time.
CREATE TABLE aibom.assets (
    org_id      uuid NOT NULL,
    project_id  uuid NOT NULL,
    asset_id    text NOT NULL,
    type        text NOT NULL,
    name        text NOT NULL,
    PRIMARY KEY (org_id, project_id, asset_id),
    FOREIGN KEY (org_id, project_id) REFERENCES aibom.projects
);

CREATE TABLE aibom.asset_versions (
    org_id      uuid NOT NULL,
    project_id  uuid NOT NULL,
    version_id  text NOT NULL,
    asset_id    text NOT NULL,
    declared    jsonb NOT NULL,
    PRIMARY KEY (org_id, project_id, version_id),
    FOREIGN KEY (org_id, project_id, asset_id) REFERENCES aibom.assets
);

-- One composition.  Runs with the same result share it.
CREATE TABLE aibom.snapshots (
    org_id       uuid NOT NULL,
    project_id   uuid NOT NULL,
    snapshot_id  text NOT NULL,
    PRIMARY KEY (org_id, project_id, snapshot_id),
    FOREIGN KEY (org_id, project_id) REFERENCES aibom.projects
);

CREATE TABLE aibom.snapshot_components (
    org_id       uuid NOT NULL,
    project_id   uuid NOT NULL,
    snapshot_id  text NOT NULL,
    position     integer NOT NULL,
    asset_id     text NOT NULL,
    version_id   text,
    body         jsonb NOT NULL,
    PRIMARY KEY (org_id, project_id, snapshot_id, position),
    FOREIGN KEY (org_id, project_id, snapshot_id) REFERENCES aibom.snapshots,
    FOREIGN KEY (org_id, project_id, asset_id) REFERENCES aibom.assets,
    FOREIGN KEY (org_id, project_id, version_id) REFERENCES aibom.asset_versions
);
CREATE INDEX ON aibom.snapshot_components (org_id, project_id, asset_id);

CREATE TABLE aibom.snapshot_relationships (
    org_id           uuid NOT NULL,
    project_id       uuid NOT NULL,
    snapshot_id      text NOT NULL,
    position         integer NOT NULL,
    relationship_id  text NOT NULL,
    kind             text NOT NULL,
    source_asset     text,
    target_asset     text,
    body             jsonb NOT NULL,
    PRIMARY KEY (org_id, project_id, snapshot_id, position),
    FOREIGN KEY (org_id, project_id, snapshot_id) REFERENCES aibom.snapshots,
    FOREIGN KEY (org_id, project_id, source_asset) REFERENCES aibom.assets,
    FOREIGN KEY (org_id, project_id, target_asset) REFERENCES aibom.assets
);
CREATE INDEX ON aibom.snapshot_relationships (org_id, project_id, target_asset);

CREATE TABLE aibom.snapshot_signals (
    org_id       uuid NOT NULL,
    project_id   uuid NOT NULL,
    snapshot_id  text NOT NULL,
    position     integer NOT NULL,
    body         jsonb NOT NULL,
    PRIMARY KEY (org_id, project_id, snapshot_id, position),
    FOREIGN KEY (org_id, project_id, snapshot_id) REFERENCES aibom.snapshots
);

-- Where a component or a relationship was seen.
CREATE TABLE aibom.evidence (
    org_id          uuid NOT NULL,
    project_id      uuid NOT NULL,
    snapshot_id     text NOT NULL,
    owner           text NOT NULL CHECK (owner IN ('component', 'relationship')),
    owner_position  integer NOT NULL,
    position        integer NOT NULL,
    occurrence_id   text NOT NULL,
    file            text NOT NULL,
    line_start      integer NOT NULL,
    body            jsonb NOT NULL,
    PRIMARY KEY (org_id, project_id, snapshot_id, owner, owner_position, position),
    FOREIGN KEY (org_id, project_id, snapshot_id) REFERENCES aibom.snapshots
);

-- One execution.  `findings` and `agent_security` are null if the result did not have
-- them, which is not the same as an empty list.
CREATE TABLE aibom.runs (
    org_id          uuid NOT NULL,
    project_id      uuid NOT NULL,
    run_id          text NOT NULL,
    environment_id  uuid NOT NULL,
    snapshot_id     text NOT NULL,
    scanned_at      timestamptz NOT NULL,
    received_at     timestamptz NOT NULL DEFAULT now(),
    complete        boolean NOT NULL,
    payload_digest  text NOT NULL,
    metadata        jsonb NOT NULL,
    stats           jsonb NOT NULL,
    volatile        jsonb NOT NULL,
    findings        jsonb,
    agent_security  jsonb,
    PRIMARY KEY (org_id, project_id, run_id),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES aibom.environments,
    FOREIGN KEY (org_id, project_id, snapshot_id) REFERENCES aibom.snapshots
);
CREATE INDEX ON aibom.runs (org_id, project_id, environment_id, scanned_at DESC);

-- Administrators own these two tables and manage them; logins see their organizations only.
ALTER TABLE aibom.organizations ENABLE ROW LEVEL SECURITY;
CREATE POLICY own ON aibom.organizations FOR SELECT USING (aibom.is_member(org_id));
ALTER TABLE aibom.memberships ENABLE ROW LEVEL SECURITY;

-- FORCE: the policy binds the owner of the tables too.
DO $$
DECLARE item text;
BEGIN
    FOREACH item IN ARRAY ARRAY[
        'projects', 'environments', 'assets', 'asset_versions', 'snapshots',
        'snapshot_components', 'snapshot_relationships', 'snapshot_signals', 'evidence', 'runs'
    ] LOOP
        EXECUTE format('ALTER TABLE aibom.%I ENABLE ROW LEVEL SECURITY', item);
        EXECUTE format('ALTER TABLE aibom.%I FORCE ROW LEVEL SECURITY', item);
        EXECUTE format(
            'CREATE POLICY own ON aibom.%I USING (org_id = (SELECT aibom.current_org())) '
            'WITH CHECK (org_id = (SELECT aibom.current_org()))', item);
    END LOOP;
END $$;

REVOKE ALL ON FUNCTION aibom.is_member(uuid), aibom.current_org() FROM PUBLIC;
