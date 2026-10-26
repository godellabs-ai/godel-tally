-- Configuration associations are separate from request actors and device ownership.
-- Keep empty snapshots too: removal of an identity must supersede the previous claim.
CREATE TABLE resource_identity_facts (
    installation_id UUID NOT NULL,
    connector_instance_id UUID NOT NULL,
    observation_id UUID NOT NULL,
    resource_ref TEXT NOT NULL,
    observed_at TIMESTAMPTZ NOT NULL,
    valid_until TIMESTAMPTZ NOT NULL,
    retired BOOLEAN NOT NULL,
    context JSONB NOT NULL,
    PRIMARY KEY (installation_id, connector_instance_id, observation_id)
);
CREATE INDEX resource_identity_lookup ON resource_identity_facts
    (installation_id, resource_ref, connector_instance_id, observed_at DESC);
