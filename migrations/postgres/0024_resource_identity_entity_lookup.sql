-- Published OAuth and SaaS inventory lifecycle reads one fact by connector, snapshot time,
-- scope and entity. Without these, each read scans and detoasts every fact for the connector.
CREATE INDEX IF NOT EXISTS resource_identity_oauth_entity ON resource_identity_facts (
    installation_id,
    connector_instance_id,
    observed_at,
    (context #>> '{oauth,scope_key}'),
    (context #>> '{oauth,entity_key}')
);
CREATE INDEX IF NOT EXISTS resource_identity_saas_entity ON resource_identity_facts (
    installation_id,
    connector_instance_id,
    observed_at,
    (context #>> '{saas_inventory,scope_key}'),
    (context #>> '{saas_inventory,entity_key}')
);
