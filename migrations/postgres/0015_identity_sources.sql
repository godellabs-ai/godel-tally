-- Embedding applications may contribute complete identity snapshots without pretending to be
-- configurable/pollable connectors. These sources never create usage, findings or response targets.
CREATE TABLE identity_source_snapshots (
    installation_id UUID NOT NULL,
    source_id UUID NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (installation_id, source_id)
);

CREATE VIEW identity_evidence_sources AS
SELECT installation_id, connector_instance_id FROM connector_states
UNION
SELECT installation_id, source_id AS connector_instance_id FROM identity_source_snapshots;
