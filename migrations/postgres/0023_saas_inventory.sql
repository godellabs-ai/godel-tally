-- Typed SaaS snapshots share the observation/job/admission lifecycle. No activity is synthesized.
CREATE TABLE saas_collection_runs (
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
CREATE INDEX saas_collection_runs_latest ON saas_collection_runs(installation_id,connector_instance_id,observed_at DESC);
CREATE TABLE saas_collection_steps (
    installation_id UUID NOT NULL, connector_instance_id UUID NOT NULL, run_id UUID NOT NULL,
    sequence BIGINT NOT NULL, digest TEXT NOT NULL,
    PRIMARY KEY(installation_id,connector_instance_id,run_id,sequence),
    FOREIGN KEY(installation_id,connector_instance_id,run_id) REFERENCES saas_collection_runs ON DELETE CASCADE
);
CREATE TABLE saas_snapshot_scopes (
    installation_id UUID NOT NULL, connector_instance_id UUID NOT NULL, run_id UUID NOT NULL,
    scope_key TEXT NOT NULL, dataset TEXT NOT NULL, scope_kind TEXT NOT NULL, scope_id TEXT NOT NULL,
    signature_version TEXT NOT NULL,
    next_page BIGINT NOT NULL DEFAULT 0, digest TEXT,
    status TEXT NOT NULL DEFAULT 'collecting' CHECK(status IN ('collecting','complete','incomplete','access_denied','unsupported','not_collected')),
    examined BIGINT NOT NULL DEFAULT 0, matched BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY(installation_id,connector_instance_id,run_id,scope_key),
    FOREIGN KEY(installation_id,connector_instance_id,run_id) REFERENCES saas_collection_runs ON DELETE CASCADE
);
CREATE TABLE saas_snapshot_pages (
    installation_id UUID NOT NULL, connector_instance_id UUID NOT NULL, run_id UUID NOT NULL,
    scope_key TEXT NOT NULL, page_number BIGINT NOT NULL, source_page_key TEXT NOT NULL, digest TEXT NOT NULL,
    PRIMARY KEY(installation_id,connector_instance_id,run_id,scope_key,page_number),
    UNIQUE(installation_id,connector_instance_id,run_id,scope_key,source_page_key),
    FOREIGN KEY(installation_id,connector_instance_id,run_id,scope_key) REFERENCES saas_snapshot_scopes ON DELETE CASCADE
);
CREATE TABLE saas_snapshot_members (
    installation_id UUID NOT NULL, connector_instance_id UUID NOT NULL, run_id UUID NOT NULL,
    scope_key TEXT NOT NULL, entity_key TEXT NOT NULL, observation_id UUID NOT NULL, digest TEXT NOT NULL,
    PRIMARY KEY(installation_id,connector_instance_id,run_id,scope_key,entity_key),
    FOREIGN KEY(installation_id,connector_instance_id,run_id,scope_key) REFERENCES saas_snapshot_scopes ON DELETE CASCADE
);
CREATE TABLE saas_inventory_snapshots (
    installation_id UUID NOT NULL REFERENCES installations ON DELETE CASCADE,
    connector_instance_id UUID NOT NULL REFERENCES connector_states ON DELETE CASCADE,
    scope_key TEXT NOT NULL, dataset TEXT NOT NULL, scope_kind TEXT NOT NULL, scope_id TEXT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL, received_at TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('complete','incomplete','access_denied','unsupported','not_collected')),
    examined BIGINT NOT NULL CHECK(examined>=0), matched BIGINT NOT NULL CHECK(matched>=0),
    signature_version TEXT NOT NULL, run_id UUID NOT NULL, provider TEXT NOT NULL, tenant_id TEXT NOT NULL,
    scope_present BOOLEAN NOT NULL DEFAULT true, manifest_digest TEXT NOT NULL, pages BIGINT NOT NULL,
    PRIMARY KEY(installation_id,connector_instance_id,scope_key,observed_at),
    CHECK(status='complete' OR matched=0)
);
CREATE INDEX saas_inventory_latest_complete ON saas_inventory_snapshots(installation_id,connector_instance_id,scope_key,observed_at DESC) WHERE status='complete';
CREATE TABLE saas_inventory_members (
    installation_id UUID NOT NULL, connector_instance_id UUID NOT NULL, scope_key TEXT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL, entity_key TEXT NOT NULL,
    PRIMARY KEY(installation_id,connector_instance_id,scope_key,observed_at,entity_key),
    FOREIGN KEY(installation_id,connector_instance_id,scope_key,observed_at) REFERENCES saas_inventory_snapshots ON DELETE CASCADE
);
-- Only one bounded allowlisted projection survives acquisition/admission interruption.
CREATE TABLE saas_collection_outbox (
    installation_id UUID NOT NULL REFERENCES installations ON DELETE CASCADE,
    connector_instance_id UUID PRIMARY KEY REFERENCES connector_states ON DELETE CASCADE,
    cursor_before TEXT NOT NULL, cursor_after TEXT NOT NULL,
    projection JSONB NOT NULL CHECK(pg_column_size(projection)<=16777216), expires_at TIMESTAMPTZ NOT NULL
);
CREATE VIEW saas_scope_attempts AS
    SELECT installation_id,connector_instance_id,scope_key,dataset,scope_kind,scope_id,
        observed_at,received_at,status,examined,matched,signature_version,run_id,provider,tenant_id,
        scope_present,pages FROM saas_inventory_snapshots
    UNION ALL
    SELECT s.installation_id,s.connector_instance_id,s.scope_key,s.dataset,s.scope_kind,s.scope_id,
        r.observed_at,r.updated_at,
        CASE WHEN r.expires_at<=now() OR r.status IN ('incomplete','cancelled') THEN 'incomplete' ELSE 'collecting' END,
        s.examined,s.matched,s.signature_version,s.run_id,r.provider,r.tenant_id,true,s.next_page
    FROM saas_snapshot_scopes s JOIN saas_collection_runs r USING(installation_id,connector_instance_id,run_id)
    WHERE s.status='collecting';
