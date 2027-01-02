-- The policy of an organization, every version of it, and what came of applying them.

-- Written by the owner of the tables only; members read it.
CREATE TABLE aibom.policies (
    org_id      uuid NOT NULL REFERENCES aibom.organizations,
    number      integer NOT NULL CHECK (number > 0),
    version     text NOT NULL,
    digest      text NOT NULL,
    body        jsonb NOT NULL,
    created_at  timestamptz NOT NULL DEFAULT now(),
    created_by  name NOT NULL DEFAULT session_user,
    PRIMARY KEY (org_id, number)
);
ALTER TABLE aibom.policies ENABLE ROW LEVEL SECURITY;
CREATE POLICY own ON aibom.policies FOR SELECT USING (org_id = (SELECT aibom.current_org()));

-- One result for each run and policy.  Goes with the run when that is pruned.
CREATE TABLE aibom.policy_results (
    org_id        uuid NOT NULL,
    project_id    uuid NOT NULL,
    run_id        text NOT NULL,
    policy_number integer NOT NULL,
    baseline_run  text,
    blocked       boolean NOT NULL,
    result        jsonb NOT NULL,
    evaluated_at  timestamptz NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, project_id, run_id, policy_number),
    FOREIGN KEY (org_id, project_id, run_id) REFERENCES aibom.runs ON DELETE CASCADE,
    FOREIGN KEY (org_id, policy_number) REFERENCES aibom.policies
);
ALTER TABLE aibom.policy_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE aibom.policy_results FORCE ROW LEVEL SECURITY;
CREATE POLICY own ON aibom.policy_results USING (org_id = (SELECT aibom.current_org()))
    WITH CHECK (org_id = (SELECT aibom.current_org()));
