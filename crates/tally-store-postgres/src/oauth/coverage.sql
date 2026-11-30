WITH latest AS (
    SELECT DISTINCT ON(connector_instance_id,scope_key) *,
        max(observed_at) FILTER(WHERE status='complete') OVER(PARTITION BY connector_instance_id,scope_key) AS last_complete
    FROM oauth_scope_attempts WHERE installation_id=$1
    ORDER BY connector_instance_id,scope_key,observed_at DESC
), active AS (
    SELECT l.* FROM latest l
    LEFT JOIN LATERAL(
        SELECT observed_at FROM oauth_inventory_snapshots p
        WHERE p.installation_id=$1 AND p.connector_instance_id=l.connector_instance_id
            AND p.scope_key=l.parent_scope_key AND p.status='complete'
        ORDER BY p.observed_at DESC LIMIT 1
    ) parent ON true
    WHERE l.scope_present
        AND (l.parent_scope_key IS NULL OR parent.observed_at IS NULL OR EXISTS(
            SELECT 1 FROM oauth_inventory_members m WHERE m.installation_id=$1
                AND m.connector_instance_id=l.connector_instance_id AND m.scope_key=l.parent_scope_key
                AND m.observed_at=parent.observed_at AND m.entity_key=l.parent_entity_key
        ))
        AND NOT (l.scope_role='placeholder' AND EXISTS(
            SELECT 1 FROM latest concrete WHERE concrete.connector_instance_id=l.connector_instance_id
                AND concrete.provider=l.provider AND concrete.tenant_id=l.tenant_id
                AND concrete.dataset=l.dataset AND concrete.scope_role<>'placeholder'
                AND concrete.observed_at>=l.observed_at
        ))
)
SELECT connector_instance_id,dataset,count(*) AS scopes,
    count(*) FILTER(WHERE status='complete') AS complete,
    count(*) FILTER(WHERE status='collecting') AS collecting,
    sum(pages)::bigint AS pages,
    count(*) FILTER(WHERE status='access_denied') AS access_denied,
    count(*) FILTER(WHERE status='incomplete') AS incomplete,
    count(*) FILTER(WHERE status='not_collected') AS not_collected,
    count(*) FILTER(WHERE status='unsupported') AS unsupported,
    count(*) FILTER(WHERE COALESCE(last_complete,observed_at)<now()-interval '7 days') AS stale,
    sum(examined)::bigint AS examined,sum(matched)::bigint AS matched,
    max(observed_at) AS last_attempt,max(last_complete) AS last_complete
FROM active GROUP BY connector_instance_id,dataset ORDER BY connector_instance_id,dataset
