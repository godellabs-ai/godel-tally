-- Policy metadata only. Unknown servers use installation-local pseudonyms; no URLs or content.
CREATE TABLE tally_mcp_decisions (
    installation_id UUID NOT NULL REFERENCES installations(installation_id) ON DELETE CASCADE,
    server_key TEXT NOT NULL CHECK (length(server_key) BETWEEN 1 AND 256),
    tool_name TEXT NOT NULL DEFAULT '' CHECK (length(tool_name) <= 128),
    sanctioned BOOLEAN NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (installation_id, server_key, tool_name)
);
