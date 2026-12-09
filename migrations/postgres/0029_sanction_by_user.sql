-- Whether a person made or changed a provider's or model's sanction decision, as opposed to
-- Tally's built-in default. The console shows a small "default" marker only while this is false.
ALTER TABLE ai_providers ADD COLUMN sanction_by_user BOOLEAN NOT NULL DEFAULT FALSE;
ALTER TABLE ai_models ADD COLUMN sanction_by_user BOOLEAN NOT NULL DEFAULT FALSE;

-- A decision that already differs from the built-in one can only have been made by a person.
UPDATE ai_providers
   SET sanction_by_user = (sanctioned IS DISTINCT FROM (catalog AND tally_default_provider_sanction(key)));
UPDATE ai_models
   SET sanction_by_user = (sanctioned IS DISTINCT FROM (catalog AND tally_default_provider_sanction(
        (SELECT key FROM ai_providers WHERE provider_id = ai_models.owner_provider_id))));
