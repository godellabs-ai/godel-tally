-- Point lookups by observation id (event stream, activity, inventory detail) cannot use the sort
-- key (installation, observed_at, observation_id). A bloom-filter skip index lets them read a few
-- granules instead of the whole installation. Existing parts are indexed by a background mutation.
ALTER TABLE tally_ai_events ADD INDEX IF NOT EXISTS observation_lookup observation_id TYPE bloom_filter(0.01) GRANULARITY 1;
ALTER TABLE tally_ai_events MATERIALIZE INDEX observation_lookup;
