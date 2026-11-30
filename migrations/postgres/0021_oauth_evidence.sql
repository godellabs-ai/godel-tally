-- Independent OAuth datasets: a failed read cannot replace complete membership.
CREATE TABLE oauth_inventory_snapshots (
    installation_id UUID NOT NULL REFERENCES installations(installation_id) ON DELETE CASCADE,
    connector_instance_id UUID NOT NULL REFERENCES connector_states(connector_instance_id) ON DELETE CASCADE,
    scope_key TEXT NOT NULL,
    dataset TEXT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('complete','not_collected','unsupported','access_denied','incomplete')),
    entity_keys TEXT[] NOT NULL,
    examined BIGINT NOT NULL CHECK(examined >= 0),
    signature_version TEXT NOT NULL,
    window_start TIMESTAMPTZ,
    window_end TIMESTAMPTZ,
    parent_scope_key TEXT,
    parent_entity_key TEXT,
    PRIMARY KEY(installation_id,connector_instance_id,scope_key,observed_at),
    CHECK(status='complete' OR cardinality(entity_keys)=0),
    CHECK((window_start IS NULL AND window_end IS NULL) OR (window_start < window_end AND window_end <= observed_at AND window_end-window_start <= interval '7 days')),
    CHECK((parent_scope_key IS NULL) = (parent_entity_key IS NULL))
);
CREATE INDEX oauth_inventory_latest_complete ON oauth_inventory_snapshots
    (installation_id,connector_instance_id,scope_key,observed_at DESC) WHERE status='complete';
