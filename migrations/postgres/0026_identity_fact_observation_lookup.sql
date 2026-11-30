-- Attribution joins source facts back to the original observation. Scanning the
-- connector's entire history for each device or user gets slower on every page.
CREATE INDEX identity_facts_observation
    ON identity_facts (installation_id, connector_instance_id, observation_id, entity_kind);
