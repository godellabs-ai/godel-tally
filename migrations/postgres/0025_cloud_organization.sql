-- Discovered scopes have independent ingestion cursors and share their parent's lifecycle.
ALTER TABLE connector_states ADD COLUMN organization_parent_id uuid
    REFERENCES connector_states(connector_instance_id) ON DELETE CASCADE;
CREATE INDEX connector_states_organization_parent ON connector_states(organization_parent_id)
    WHERE organization_parent_id IS NOT NULL;
