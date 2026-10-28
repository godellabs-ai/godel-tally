-- Software membership is independent of device check-in, ownership and actual AI usage.
CREATE TABLE software_inventory_snapshots (
    installation_id UUID NOT NULL REFERENCES installations(installation_id) ON DELETE CASCADE,
    connector_instance_id UUID NOT NULL REFERENCES connector_states(connector_instance_id) ON DELETE CASCADE,
    source_scope TEXT NOT NULL,
    device_key TEXT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('complete','not_collected','unsupported','access_denied','incomplete')),
    application_keys TEXT[] NOT NULL,
    examined BIGINT NOT NULL CHECK(examined >= 0),
    signature_version TEXT NOT NULL,
    PRIMARY KEY(installation_id,connector_instance_id,source_scope,device_key,observed_at),
    CHECK(status='complete' OR cardinality(application_keys)=0)
);
CREATE INDEX software_inventory_latest_complete ON software_inventory_snapshots
    (installation_id,connector_instance_id,source_scope,device_key,observed_at DESC)
    WHERE status='complete';
