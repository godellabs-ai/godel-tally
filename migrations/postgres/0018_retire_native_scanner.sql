-- Native scan execution has been withdrawn. Preserve existing receipts and evidence,
-- and terminate unfinished jobs so they cannot block a later upgrade's writer drain.
WITH retired AS (
    UPDATE scan_jobs
    SET status = 'failed', finished_at = now(), error_code = 'native_scanner_removed'
    WHERE status IN ('planned', 'running', 'cancel_requested')
    RETURNING scan_id
)
INSERT INTO audit_log (audit_id, at, actor, action, entity_type, entity_id, detail)
SELECT gen_random_uuid(), now(), 'system:tally-migration', 'scan.failed', 'scan',
       scan_id::text,
       jsonb_build_object('error_code', 'native_scanner_removed', 'content_retained', false)
FROM retired;
