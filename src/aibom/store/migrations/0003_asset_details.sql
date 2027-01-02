-- What people say about an asset.  Not part of any scan, so it may change, and it stays
-- when the asset is gone for a while (no reference to aibom.assets, which prune() clears).

CREATE TABLE aibom.asset_details (
    org_id       uuid NOT NULL,
    project_id   uuid NOT NULL,
    asset_id     text NOT NULL,
    owner        text CHECK (length(owner) BETWEEN 1 AND 200),
    criticality  text CHECK (criticality IN ('low', 'medium', 'high', 'critical')),
    updated_at   timestamptz NOT NULL DEFAULT now(),
    updated_by   name NOT NULL DEFAULT session_user,
    PRIMARY KEY (org_id, project_id, asset_id),
    FOREIGN KEY (org_id, project_id) REFERENCES aibom.projects
);

ALTER TABLE aibom.asset_details ENABLE ROW LEVEL SECURITY;
ALTER TABLE aibom.asset_details FORCE ROW LEVEL SECURITY;
CREATE POLICY own ON aibom.asset_details USING (org_id = (SELECT aibom.current_org()))
    WITH CHECK (org_id = (SELECT aibom.current_org()));
