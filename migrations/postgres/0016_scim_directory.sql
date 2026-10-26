-- Directory provisioning is independent of console authentication and AI observations.
CREATE TABLE tally_directory_connections (
    installation_id UUID NOT NULL,
    id UUID NOT NULL,
    name TEXT NOT NULL,
    enabled BOOLEAN NOT NULL DEFAULT true,
    token_hash TEXT,
    token_prefix TEXT,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    last_seen_at TIMESTAMPTZ,
    PRIMARY KEY (installation_id, id),
    UNIQUE (token_hash)
);
CREATE TABLE tally_directory_resources (
    installation_id UUID NOT NULL,
    connection_id UUID NOT NULL,
    id UUID NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('User', 'Group')),
    name TEXT NOT NULL,
    external_id TEXT,
    document JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    deleted_at TIMESTAMPTZ,
    PRIMARY KEY (installation_id, connection_id, id),
    FOREIGN KEY (installation_id, connection_id)
        REFERENCES tally_directory_connections(installation_id, id) ON DELETE CASCADE
);
CREATE UNIQUE INDEX tally_directory_resource_name ON tally_directory_resources
    (installation_id, connection_id, kind, lower(name)) WHERE deleted_at IS NULL;
CREATE UNIQUE INDEX tally_directory_resource_external ON tally_directory_resources
    (installation_id, connection_id, kind, external_id) WHERE external_id IS NOT NULL AND deleted_at IS NULL;
-- Exact normalized email/UPN matches only. Names, IP addresses and groups never identify actors.
CREATE TABLE tally_directory_user_aliases (
    installation_id UUID NOT NULL,
    connection_id UUID NOT NULL,
    user_id UUID NOT NULL,
    alias TEXT NOT NULL,
    PRIMARY KEY (installation_id, connection_id, user_id, alias),
    FOREIGN KEY (installation_id, connection_id, user_id)
        REFERENCES tally_directory_resources(installation_id, connection_id, id) ON DELETE CASCADE
);
CREATE INDEX tally_directory_alias_lookup ON tally_directory_user_aliases(installation_id, alias);
CREATE TABLE tally_directory_memberships (
    installation_id UUID NOT NULL,
    connection_id UUID NOT NULL,
    group_id UUID NOT NULL,
    user_id UUID NOT NULL,
    PRIMARY KEY (installation_id, connection_id, group_id, user_id),
    FOREIGN KEY (installation_id, connection_id, group_id)
        REFERENCES tally_directory_resources(installation_id, connection_id, id) ON DELETE CASCADE,
    FOREIGN KEY (installation_id, connection_id, user_id)
        REFERENCES tally_directory_resources(installation_id, connection_id, id) ON DELETE CASCADE
);
