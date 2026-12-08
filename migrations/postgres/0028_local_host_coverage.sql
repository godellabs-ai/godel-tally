-- What the latest scan of each computer could and could not read, per collector (for example
-- "browser history (chrome): access denied"). Counts and statuses only; no findings, paths or
-- content. Replaced by every scan and heartbeat, and removed with the computer's source.
CREATE TABLE local_host_coverage (
    connector_instance_id UUID PRIMARY KEY REFERENCES connector_states ON DELETE CASCADE,
    installation_id UUID NOT NULL,
    os TEXT NOT NULL,
    collected_at TIMESTAMPTZ NOT NULL,
    collectors JSONB NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX local_host_coverage_installation ON local_host_coverage (installation_id);
