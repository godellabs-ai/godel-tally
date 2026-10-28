-- Keep historical evidence, but replace unbounded snapshot arrays with indexed membership.
ALTER TABLE oauth_inventory_snapshots
    ADD COLUMN run_id UUID,
    ADD COLUMN provider TEXT,
    ADD COLUMN tenant_id TEXT,
    ADD COLUMN scope_role TEXT NOT NULL DEFAULT 'unknown',
    ADD COLUMN scope_present BOOLEAN NOT NULL DEFAULT true,
    ADD COLUMN manifest_digest TEXT,
    ADD COLUMN pages BIGINT NOT NULL DEFAULT 1,
    ADD COLUMN matched BIGINT NOT NULL DEFAULT 0;

CREATE TABLE oauth_inventory_members (
    installation_id UUID NOT NULL,
    connector_instance_id UUID NOT NULL,
    scope_key TEXT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    entity_key TEXT NOT NULL,
    PRIMARY KEY(installation_id,connector_instance_id,scope_key,observed_at,entity_key),
    FOREIGN KEY(installation_id,connector_instance_id,scope_key,observed_at)
        REFERENCES oauth_inventory_snapshots ON DELETE CASCADE
);
INSERT INTO oauth_inventory_members
    SELECT installation_id,connector_instance_id,scope_key,observed_at,unnest(entity_keys)
    FROM oauth_inventory_snapshots;
UPDATE oauth_inventory_snapshots SET matched=cardinality(entity_keys),
    scope_role=CASE WHEN parent_scope_key IS NOT NULL THEN 'application'
                    WHEN dataset='user_grants' THEN 'principal' ELSE 'unknown' END;
-- Recover only explicit provider/tenant references in retained source facts. Do not guess hashes.
UPDATE oauth_inventory_snapshots s SET provider=f.provider,tenant_id=f.tenant_id
FROM (SELECT DISTINCT installation_id,connector_instance_id,
    context#>>'{oauth,scope_key}' AS scope_key,context#>>'{oauth,provider}' AS provider,
    context#>>'{oauth,tenant_id}' AS tenant_id FROM resource_identity_facts
    WHERE context#>>'{oauth,scope_key}' IS NOT NULL) f
WHERE s.installation_id=f.installation_id AND s.connector_instance_id=f.connector_instance_id AND s.scope_key=f.scope_key;
ALTER TABLE oauth_inventory_snapshots DROP COLUMN entity_keys;

CREATE TABLE oauth_collection_runs (
    installation_id UUID NOT NULL REFERENCES installations ON DELETE CASCADE,
    connector_instance_id UUID NOT NULL REFERENCES connector_states ON DELETE CASCADE,
    run_id UUID NOT NULL,
    provider TEXT NOT NULL,
    tenant_id TEXT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    next_sequence BIGINT NOT NULL DEFAULT 0 CHECK(next_sequence>=0),
    digest TEXT,
    status TEXT NOT NULL CHECK(status IN ('running','complete','incomplete','cancelled')),
    received_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY(installation_id,connector_instance_id,run_id)
);
CREATE INDEX oauth_collection_runs_latest ON oauth_collection_runs(installation_id,connector_instance_id,observed_at DESC);
CREATE TABLE oauth_collection_steps (
    installation_id UUID NOT NULL,
    connector_instance_id UUID NOT NULL,
    run_id UUID NOT NULL,
    sequence BIGINT NOT NULL,
    digest TEXT NOT NULL,
    PRIMARY KEY(installation_id,connector_instance_id,run_id,sequence),
    FOREIGN KEY(installation_id,connector_instance_id,run_id) REFERENCES oauth_collection_runs ON DELETE CASCADE
);
CREATE TABLE oauth_snapshot_scopes (
    installation_id UUID NOT NULL,
    connector_instance_id UUID NOT NULL,
    run_id UUID NOT NULL,
    scope_key TEXT NOT NULL,
    dataset TEXT NOT NULL,
    scope_role TEXT NOT NULL CHECK(scope_role IN ('tenant','application','principal','placeholder')),
    parent_scope_key TEXT,
    parent_entity_key TEXT,
    signature_version TEXT NOT NULL,
    window_start TIMESTAMPTZ,
    window_end TIMESTAMPTZ,
    next_page BIGINT NOT NULL DEFAULT 0,
    digest TEXT,
    status TEXT NOT NULL DEFAULT 'collecting' CHECK(status IN ('collecting','complete','incomplete','access_denied','unsupported','not_collected')),
    examined BIGINT NOT NULL DEFAULT 0,
    matched BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY(installation_id,connector_instance_id,run_id,scope_key),
    FOREIGN KEY(installation_id,connector_instance_id,run_id) REFERENCES oauth_collection_runs ON DELETE CASCADE
);
CREATE TABLE oauth_snapshot_pages (
    installation_id UUID NOT NULL,
    connector_instance_id UUID NOT NULL,
    run_id UUID NOT NULL,
    scope_key TEXT NOT NULL,
    page_number BIGINT NOT NULL,
    source_page_key TEXT NOT NULL,
    digest TEXT NOT NULL,
    PRIMARY KEY(installation_id,connector_instance_id,run_id,scope_key,page_number),
    UNIQUE(installation_id,connector_instance_id,run_id,scope_key,source_page_key),
    FOREIGN KEY(installation_id,connector_instance_id,run_id,scope_key) REFERENCES oauth_snapshot_scopes ON DELETE CASCADE
);
CREATE TABLE oauth_snapshot_members (
    installation_id UUID NOT NULL,
    connector_instance_id UUID NOT NULL,
    run_id UUID NOT NULL,
    scope_key TEXT NOT NULL,
    entity_key TEXT NOT NULL,
    observation_id UUID NOT NULL,
    digest TEXT NOT NULL,
    PRIMARY KEY(installation_id,connector_instance_id,run_id,scope_key,entity_key),
    FOREIGN KEY(installation_id,connector_instance_id,run_id,scope_key) REFERENCES oauth_snapshot_scopes ON DELETE CASCADE
);
-- Only the next bounded, projected AI page is held for crash-safe retry. No raw provider response.
CREATE TABLE oauth_collection_outbox (
    installation_id UUID NOT NULL REFERENCES installations ON DELETE CASCADE,
    connector_instance_id UUID PRIMARY KEY REFERENCES connector_states ON DELETE CASCADE,
    cursor_before TEXT NOT NULL,
    cursor_after TEXT NOT NULL,
    projection JSONB NOT NULL CHECK(pg_column_size(projection)<=16777216),
    expires_at TIMESTAMPTZ NOT NULL
);

CREATE VIEW oauth_scope_attempts AS
    SELECT installation_id,connector_instance_id,scope_key,dataset,observed_at,received_at,status,
        examined,signature_version,window_start,window_end,parent_scope_key,parent_entity_key,
        run_id,provider,tenant_id,scope_role,scope_present,pages,matched
    FROM oauth_inventory_snapshots
    UNION ALL
    SELECT s.installation_id,s.connector_instance_id,s.scope_key,s.dataset,r.observed_at,r.updated_at,
        CASE WHEN r.expires_at<=now() OR r.status IN ('incomplete','cancelled') THEN 'incomplete' ELSE 'collecting' END,
        s.examined,s.signature_version,s.window_start,s.window_end,s.parent_scope_key,s.parent_entity_key,
        s.run_id,r.provider,r.tenant_id,s.scope_role,true,s.next_page,s.matched
    FROM oauth_snapshot_scopes s JOIN oauth_collection_runs r USING(installation_id,connector_instance_id,run_id)
    WHERE s.status='collecting';
