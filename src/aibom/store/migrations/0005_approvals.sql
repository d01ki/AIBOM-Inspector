-- Who may do what, approvals with an end, and a log of who did it.
--
-- The names in here are database logins (session_user).  They are set by the database, so a
-- client cannot give another one.

ALTER TABLE aibom.memberships ADD COLUMN role text NOT NULL DEFAULT 'developer'
    CHECK (role IN ('viewer', 'developer', 'approver', 'admin'));

-- The role in the opened organization; null if none is open.
CREATE FUNCTION aibom.current_role_name() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.role FROM aibom.memberships m
    WHERE m.login = session_user AND m.org_id = aibom.current_org()
$$;

-- A viewer adds and changes nothing.
DO $$
DECLARE item text;
BEGIN
    FOREACH item IN ARRAY ARRAY[
        'projects', 'environments', 'assets', 'asset_versions', 'snapshots',
        'snapshot_components', 'snapshot_relationships', 'snapshot_signals', 'evidence', 'runs',
        'jobs', 'asset_details', 'policy_results'
    ] LOOP
        EXECUTE format(
            'CREATE POLICY writer ON aibom.%I AS RESTRICTIVE FOR INSERT WITH CHECK '
            '((SELECT aibom.current_role_name()) <> ''viewer'')', item);
        EXECUTE format(
            'CREATE POLICY changer ON aibom.%I AS RESTRICTIVE FOR UPDATE USING '
            '((SELECT aibom.current_role_name()) <> ''viewer'')', item);
    END LOOP;
END $$;

-- The same run is checked again when an approval ended, so it can have several results.
ALTER TABLE aibom.policy_results DROP CONSTRAINT policy_results_pkey;
ALTER TABLE aibom.policy_results
    ADD COLUMN check_id uuid NOT NULL DEFAULT gen_random_uuid(),
    ADD COLUMN evaluated_by name NOT NULL DEFAULT session_user,
    ADD PRIMARY KEY (org_id, check_id);
CREATE INDEX ON aibom.policy_results (org_id, project_id, run_id, policy_number);

-- Somebody asks that one thing which breaks the policy is accepted until a day.
CREATE TABLE aibom.approval_requests (
    org_id          uuid NOT NULL,
    request_id      uuid NOT NULL DEFAULT gen_random_uuid(),
    project_id      uuid NOT NULL,
    environment_id  uuid NOT NULL,
    rule            text NOT NULL,
    subject         text NOT NULL,
    -- Of the exact thing: another version or other capabilities give another one.
    item            text NOT NULL,
    finding         text NOT NULL,
    policy_number   integer NOT NULL,
    run_id          text NOT NULL,
    reason          text NOT NULL CHECK (length(btrim(reason)) BETWEEN 10 AND 2000),
    expires_at      timestamptz NOT NULL,
    requested_at    timestamptz NOT NULL DEFAULT now(),
    requested_by    name NOT NULL DEFAULT session_user,
    PRIMARY KEY (org_id, request_id),
    FOREIGN KEY (org_id, project_id, environment_id) REFERENCES aibom.environments,
    FOREIGN KEY (org_id, policy_number) REFERENCES aibom.policies,
    CHECK (expires_at > requested_at AND expires_at <= requested_at + interval '366 days')
);
CREATE INDEX ON aibom.approval_requests (org_id, project_id, environment_id, item);

-- At most one answer, and one end of an approval.
CREATE TABLE aibom.approval_decisions (
    org_id      uuid NOT NULL,
    request_id  uuid NOT NULL,
    decision    text NOT NULL
        CHECK (decision IN ('approved', 'rejected', 'withdrawn', 'revoked')),
    step        integer NOT NULL
        GENERATED ALWAYS AS (CASE WHEN decision = 'revoked' THEN 2 ELSE 1 END) STORED,
    note        text NOT NULL DEFAULT '' CHECK (length(note) <= 2000),
    decided_at  timestamptz NOT NULL DEFAULT now(),
    decided_by  name NOT NULL DEFAULT session_user,
    PRIMARY KEY (org_id, request_id, step),
    FOREIGN KEY (org_id, request_id) REFERENCES aibom.approval_requests
);

-- Nobody approves what they asked for, whatever their role is.
CREATE FUNCTION aibom.may_decide(request uuid, decision text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM aibom.approval_requests r
        WHERE r.org_id = aibom.current_org() AND r.request_id = request AND CASE decision
            WHEN 'withdrawn' THEN r.requested_by = session_user
            WHEN 'rejected' THEN aibom.current_role_name() IN ('approver', 'admin')
            WHEN 'approved' THEN aibom.current_role_name() IN ('approver', 'admin')
                AND r.requested_by <> session_user AND r.expires_at > now()
            WHEN 'revoked' THEN aibom.current_role_name() IN ('approver', 'admin')
                AND EXISTS (
                    SELECT 1 FROM aibom.approval_decisions d WHERE d.org_id = r.org_id
                    AND d.request_id = r.request_id AND d.decision = 'approved')
            ELSE false END
    )
$$;

DO $$
DECLARE item text;
BEGIN
    FOREACH item IN ARRAY ARRAY['approval_requests', 'approval_decisions'] LOOP
        EXECUTE format('ALTER TABLE aibom.%I ENABLE ROW LEVEL SECURITY', item);
        EXECUTE format('ALTER TABLE aibom.%I FORCE ROW LEVEL SECURITY', item);
        EXECUTE format(
            'CREATE POLICY own ON aibom.%I USING (org_id = (SELECT aibom.current_org())) '
            'WITH CHECK (org_id = (SELECT aibom.current_org()))', item);
        EXECUTE format(
            'CREATE POLICY writer ON aibom.%I AS RESTRICTIVE FOR INSERT WITH CHECK '
            '((SELECT aibom.current_role_name()) <> ''viewer'')', item);
    END LOOP;
END $$;
CREATE POLICY decider ON aibom.approval_decisions AS RESTRICTIVE FOR INSERT
    WITH CHECK (aibom.may_decide(request_id, decision));

-- Who did what.  Written by triggers only; no login may write or change it.
CREATE TABLE aibom.audit_log (
    org_id   uuid NOT NULL,
    number   bigint GENERATED ALWAYS AS IDENTITY,
    at       timestamptz NOT NULL DEFAULT clock_timestamp(),
    login    name NOT NULL DEFAULT session_user,
    action   text NOT NULL,
    target   text NOT NULL,
    details  jsonb NOT NULL,
    PRIMARY KEY (org_id, number)
);
ALTER TABLE aibom.audit_log ENABLE ROW LEVEL SECURITY;
CREATE POLICY own ON aibom.audit_log FOR SELECT USING (
    org_id = (SELECT aibom.current_org())
    AND (SELECT aibom.current_role_name()) IN ('approver', 'admin'));

-- Arguments: the action, the column that names the target, and the columns to keep.
CREATE FUNCTION aibom.write_audit() RETURNS trigger
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE
    new_row jsonb := CASE WHEN TG_OP = 'DELETE' THEN NULL ELSE to_jsonb(NEW) END;
    old_row jsonb := CASE WHEN TG_OP = 'INSERT' THEN NULL ELSE to_jsonb(OLD) END;
    kept text[] := TG_ARGV[2:];
    now_kept jsonb := (SELECT jsonb_object_agg(k, new_row -> k) FROM unnest(kept) k);
    old_kept jsonb := (SELECT jsonb_object_agg(k, old_row -> k) FROM unnest(kept) k);
BEGIN
    IF TG_OP = 'UPDATE' AND now_kept = old_kept THEN RETURN NULL; END IF;
    INSERT INTO aibom.audit_log (org_id, action, target, details) VALUES (
        (coalesce(new_row, old_row) ->> 'org_id')::uuid,
        TG_ARGV[0] || '.' || CASE TG_OP
            WHEN 'INSERT' THEN 'added' WHEN 'UPDATE' THEN 'changed' ELSE 'removed' END,
        coalesce(new_row, old_row) ->> TG_ARGV[1],
        CASE TG_OP WHEN 'UPDATE' THEN jsonb_build_object('before', old_kept, 'after', now_kept)
            WHEN 'DELETE' THEN old_kept ELSE now_kept END);
    RETURN NULL;
END $$;

CREATE TRIGGER audit AFTER INSERT OR UPDATE OR DELETE ON aibom.memberships FOR EACH ROW
    EXECUTE FUNCTION aibom.write_audit('member', 'login', 'role');
CREATE TRIGGER audit AFTER INSERT OR UPDATE ON aibom.organizations FOR EACH ROW
    EXECUTE FUNCTION aibom.write_audit('organization', 'slug', 'retention_days');
CREATE TRIGGER audit AFTER INSERT OR UPDATE OR DELETE ON aibom.policies FOR EACH ROW
    EXECUTE FUNCTION aibom.write_audit('policy', 'number', 'version', 'digest');
CREATE TRIGGER audit AFTER INSERT OR UPDATE ON aibom.asset_details FOR EACH ROW
    EXECUTE FUNCTION aibom.write_audit('asset_details', 'asset_id', 'project_id', 'owner',
        'criticality');
CREATE TRIGGER audit AFTER INSERT ON aibom.runs FOR EACH ROW
    EXECUTE FUNCTION aibom.write_audit('run', 'run_id', 'project_id', 'environment_id',
        'complete', 'payload_digest');
CREATE TRIGGER audit AFTER INSERT ON aibom.policy_results FOR EACH ROW
    EXECUTE FUNCTION aibom.write_audit('policy_result', 'run_id', 'project_id', 'check_id',
        'policy_number', 'blocked');
CREATE TRIGGER audit AFTER INSERT OR UPDATE OR DELETE ON aibom.approval_requests FOR EACH ROW
    EXECUTE FUNCTION aibom.write_audit('approval_request', 'request_id', 'project_id',
        'environment_id', 'rule', 'subject', 'item', 'reason', 'expires_at');
CREATE TRIGGER audit AFTER INSERT OR UPDATE OR DELETE ON aibom.approval_decisions FOR EACH ROW
    EXECUTE FUNCTION aibom.write_audit('approval_decision', 'request_id', 'decision', 'note');

-- As before, with a role and an entry in the log.
ALTER FUNCTION aibom.prune() RENAME TO prune_rows;
CREATE FUNCTION aibom.prune() RETURNS integer
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
DECLARE removed integer;
BEGIN
    IF aibom.current_role_name() IS NULL OR aibom.current_role_name() = 'viewer' THEN
        RAISE EXCEPTION 'this needs the role developer or above';
    END IF;
    removed := aibom.prune_rows();
    IF removed > 0 THEN
        INSERT INTO aibom.audit_log (org_id, action, target, details)
        VALUES (aibom.current_org(), 'run.pruned', 'runs', jsonb_build_object('count', removed));
    END IF;
    RETURN removed;
END $$;

-- Members had the right to what is now only the inner part.
DO $$
DECLARE member name;
BEGIN
    FOR member IN SELECT DISTINCT m.login FROM aibom.memberships m
        JOIN pg_catalog.pg_roles r ON r.rolname = m.login
    LOOP
        EXECUTE format('REVOKE ALL ON FUNCTION aibom.prune_rows() FROM %I', member);
    END LOOP;
END $$;
REVOKE ALL ON FUNCTION aibom.prune(), aibom.prune_rows(), aibom.current_role_name(),
    aibom.may_decide(uuid, text), aibom.write_audit() FROM PUBLIC;
