-- Per-computer upload credentials for `tally scan --watch`. A credential is bound to one
-- local-host source, can only send snapshots and heartbeats for it, and is stored as a hash.

CREATE TABLE tally_local_host_credentials (
    credential_id UUID DEFAULT gen_random_uuid() NOT NULL,
    token_hash BYTEA NOT NULL,
    source_id UUID NOT NULL,
    created_by UUID NOT NULL,
    created_at TIMESTAMPTZ DEFAULT now() NOT NULL,
    last_used_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    CONSTRAINT tally_local_host_credentials_pkey PRIMARY KEY (credential_id),
    CONSTRAINT tally_local_host_credentials_token_key UNIQUE (token_hash),
    CONSTRAINT tally_local_host_credentials_created_by_fkey FOREIGN KEY (created_by) REFERENCES tally_auth_users(user_id) ON DELETE CASCADE
);

-- One active credential per computer and account; minting another revokes the previous one.
CREATE UNIQUE INDEX tally_local_host_credentials_active_idx ON tally_local_host_credentials (source_id)
    WHERE revoked_at IS NULL;
