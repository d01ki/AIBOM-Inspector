-- Logins that see the projects of their departments only, and what an admin may do.

-- Null: seen by members of all departments only.
ALTER TABLE aibom.projects ADD COLUMN department text
    CHECK (department ~ '^[a-z0-9][a-z0-9-]{0,62}$');
-- Null: every project.
ALTER TABLE aibom.memberships ADD COLUMN departments text[]
    CHECK (cardinality(departments) BETWEEN 1 AND 100);

CREATE FUNCTION aibom.sees_department(department text) RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT EXISTS (
        SELECT 1 FROM aibom.memberships m
        WHERE m.login = session_user AND m.org_id = aibom.current_org()
          AND (m.departments IS NULL OR department = ANY (m.departments)))
$$;

-- For a new project: the first department of who adds it, or none.
CREATE FUNCTION aibom.own_department() RETURNS text
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.departments[1] FROM aibom.memberships m
    WHERE m.login = session_user AND m.org_id = aibom.current_org()
$$;
ALTER TABLE aibom.projects ALTER COLUMN department SET DEFAULT aibom.own_department();

CREATE FUNCTION aibom.open_projects() RETURNS SETOF uuid
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT p.project_id FROM aibom.projects p
    WHERE p.org_id = aibom.current_org() AND aibom.sees_department(p.department)
$$;

CREATE POLICY department ON aibom.projects AS RESTRICTIVE
    USING (aibom.sees_department(department)) WITH CHECK (aibom.sees_department(department));
CREATE POLICY admin_only ON aibom.projects AS RESTRICTIVE FOR UPDATE
    USING ((SELECT aibom.current_role_name()) = 'admin');
DO $$
DECLARE item text;
BEGIN
    FOREACH item IN ARRAY ARRAY[
        'environments', 'assets', 'asset_versions', 'snapshots', 'snapshot_components',
        'snapshot_relationships', 'snapshot_signals', 'evidence', 'runs', 'jobs',
        'asset_details', 'policy_results', 'approval_requests'
    ] LOOP
        EXECUTE format(
            'CREATE POLICY department ON aibom.%I AS RESTRICTIVE '
            'USING (project_id IN (SELECT aibom.open_projects())) '
            'WITH CHECK (project_id IN (SELECT aibom.open_projects()))', item);
    END LOOP;
END $$;
-- The requests in here are those that the policy above shows.
CREATE POLICY department ON aibom.approval_decisions AS RESTRICTIVE
    USING (request_id IN (SELECT r.request_id FROM aibom.approval_requests r));
-- The log is about the whole organization.
CREATE POLICY department ON aibom.audit_log AS RESTRICTIVE FOR SELECT
    USING ((SELECT aibom.own_department()) IS NULL);

-- An admin of all departments sets the policy, the retention period and the members.
CREATE FUNCTION aibom.is_admin() RETURNS boolean
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT coalesce(aibom.current_role_name() = 'admin' AND aibom.own_department() IS NULL, false)
$$;
CREATE POLICY admin_adds ON aibom.policies FOR INSERT
    WITH CHECK (org_id = (SELECT aibom.current_org()) AND (SELECT aibom.is_admin()));
CREATE POLICY admin_changes ON aibom.organizations FOR UPDATE
    USING (org_id = (SELECT aibom.current_org()) AND (SELECT aibom.is_admin()));

CREATE FUNCTION aibom.members()
RETURNS TABLE (login text, role text, departments text[], since timestamptz)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
    SELECT m.login::text, m.role, m.departments, m.created_at FROM aibom.memberships m
    WHERE m.org_id = aibom.current_org() AND aibom.is_admin() ORDER BY 1
$$;

-- Of a member that is one already: a new one needs rights that only the owner can give.
-- Nobody changes their own role, so an organization cannot lose its last admin this way.
CREATE FUNCTION aibom.change_member(who text, new_role text, new_departments text[])
RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, pg_temp AS $$
BEGIN
    IF NOT aibom.is_admin() THEN
        RAISE EXCEPTION 'this needs the role admin for all departments';
    END IF;
    IF who = session_user THEN
        RAISE EXCEPTION 'nobody can change their own role';
    END IF;
    UPDATE aibom.memberships m SET role = new_role, departments = new_departments
    WHERE m.org_id = aibom.current_org() AND m.login = who;
    RETURN FOUND;
END $$;

DROP TRIGGER audit ON aibom.memberships;
CREATE TRIGGER audit AFTER INSERT OR UPDATE OR DELETE ON aibom.memberships FOR EACH ROW
    EXECUTE FUNCTION aibom.write_audit('member', 'login', 'role', 'departments');
CREATE TRIGGER audit AFTER INSERT OR UPDATE ON aibom.projects FOR EACH ROW
    EXECUTE FUNCTION aibom.write_audit('project', 'project_id', 'slug', 'department');

REVOKE ALL ON FUNCTION aibom.sees_department(text), aibom.own_department(),
    aibom.open_projects(), aibom.is_admin(), aibom.members(),
    aibom.change_member(text, text, text[]) FROM PUBLIC;
