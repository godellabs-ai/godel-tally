-- Browser sign-in for the terminal. `tally login` asks for a short-lived request, the person
-- approves it in the web console while signed in there, and the terminal then collects its own
-- session. The secret polling code is stored as a hash; the short code shown to people is not
-- a credential on its own (approving it needs a signed-in web session).

CREATE TABLE tally_auth_device_codes (
    device_hash BYTEA NOT NULL,
    user_code TEXT NOT NULL,
    status TEXT DEFAULT 'pending' NOT NULL,
    user_id UUID,
    label TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    created_at TIMESTAMPTZ DEFAULT now() NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    CONSTRAINT tally_auth_device_codes_pkey PRIMARY KEY (device_hash),
    CONSTRAINT tally_auth_device_codes_user_code_key UNIQUE (user_code),
    CONSTRAINT tally_auth_device_codes_status_check CHECK (status IN ('pending', 'approved', 'denied', 'used')),
    CONSTRAINT tally_auth_device_codes_user_id_fkey FOREIGN KEY (user_id) REFERENCES tally_auth_users(user_id) ON DELETE CASCADE
);

CREATE INDEX tally_auth_device_codes_expires_idx ON tally_auth_device_codes (expires_at);
