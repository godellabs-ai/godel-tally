CREATE OR REPLACE FUNCTION tally_default_provider_sanction(provider_key TEXT) RETURNS BOOLEAN
LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT COALESCE(provider_key IN (
        'openai',
        'anthropic',
        'google',
        'google-vertex-ai',
        'azure-ai',
        'microsoft',
        'microsoft-365-copilot',
        'github',
        'aws-bedrock',
        'cohere',
        'mistral',
        'databricks',
        'snowflake',
        'ibm-watsonx',
        'xai'
    ), FALSE)
$$;

-- A sanction edit updates updated_at, even if the operator reaffirmed the
-- old default. Retain touched rows when their decision history is ambiguous.
UPDATE ai_providers
SET sanctioned = TRUE
WHERE key = 'xai' AND catalog AND sanctioned IS FALSE AND updated_at = created_at
  AND NOT EXISTS (
      SELECT 1 FROM audit_log WHERE action = 'registry.sanction.updated'
      AND detail->'provider_ids' ? ai_providers.provider_id::text
  );

UPDATE ai_models m
SET sanctioned = TRUE
FROM ai_providers p
WHERE p.key = 'xai' AND m.owner_provider_id = p.provider_id
  AND m.catalog AND m.sanctioned IS FALSE AND m.updated_at = m.created_at
  AND NOT EXISTS (
      SELECT 1 FROM audit_log WHERE action = 'registry.sanction.updated'
      AND detail->'model_ids' ? m.model_id::text
  );
