use chrono::{DateTime, Utc};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::{ConnectorJobView, PostgresStore, PostgresStoreError, audit_actor};

impl PostgresStore {
    /// Pause/resume the existing schedule without reading or replacing its credentials.
    /// An active lease is never cancelled behind a worker's back.
    ///
    /// # Errors
    /// Returns an error for an unknown installation/source, active lease or database failure.
    pub async fn set_connector_paused(
        &self,
        installation: Uuid,
        connector: Uuid,
        paused: bool,
        at: DateTime<Utc>,
    ) -> Result<ConnectorJobView, PostgresStoreError> {
        let mut tx = self.pool.begin().await?;
        let (job_id,lease_until,kind)=sqlx::query_as::<_,(Uuid,Option<DateTime<Utc>>,Option<String>)>(
            "SELECT j.job_id,j.lease_until,j.config_refs->>'kind' FROM connector_jobs j JOIN connector_states s USING(connector_instance_id) WHERE s.installation_id=$1 AND s.connector_instance_id=$2 FOR UPDATE OF j")
            .bind(installation).bind(connector).fetch_optional(&mut *tx).await?.ok_or(PostgresStoreError::ConnectorJobNotFound)?;
        if lease_until.is_some_and(|until| until > at) {
            return Err(PostgresStoreError::ConnectorJobLeased);
        }
        let value=sqlx::query_scalar::<_,Value>("UPDATE connector_jobs SET status=$2,next_run_at=$3,updated_at=$4 WHERE job_id=$1 RETURNING connector_job_json(connector_jobs)")
            .bind(job_id).bind(if paused {"paused"}else{"enabled"}).bind(if paused {None}else{Some(at)}).bind(at).fetch_one(&mut *tx).await?;
        if paused
            && matches!(
                kind.as_deref(),
                Some("oauth_inventory_v1" | "saas_inventory_v1")
            )
        {
            cancel_inventory_acquisition(&mut tx, connector, at).await?;
        }
        sqlx::query("INSERT INTO identity_replay_jobs(installation_id) VALUES($1) ON CONFLICT(installation_id) DO UPDATE SET requested_generation=identity_replay_jobs.requested_generation+1,updated_at=now()")
            .bind(installation).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO audit_log(audit_id,at,actor,action,entity_type,entity_id,detail) VALUES($1,$2,$3,'connector.schedule.state','connector_job',$4,$5)")
            .bind(Uuid::now_v7()).bind(at).bind(audit_actor()).bind(job_id.to_string()).bind(json!({"connector_instance_id":connector,"paused":paused,"content_retained":false})).execute(&mut *tx).await?;
        let view = serde_json::from_value(value)?;
        tx.commit().await?;
        Ok(view)
    }

    /// Read a bounded page of durable run receipts, including failed and empty polls.
    /// The cursor is scoped to this installation and connector; acquisition tokens are omitted.
    ///
    /// # Errors
    /// Returns an error for an unknown source/cursor, invalid limit or database failure.
    pub async fn connector_run_history(
        &self,
        installation: Uuid,
        connector: Uuid,
        limit: u16,
        before: Option<Uuid>,
    ) -> Result<Value, PostgresStoreError> {
        if !(1..=500).contains(&limit) {
            return Err(PostgresStoreError::UnsafeConnectorJob);
        }
        let exists=sqlx::query_scalar::<_,bool>("SELECT EXISTS(SELECT 1 FROM connector_states WHERE installation_id=$1 AND connector_instance_id=$2)").bind(installation).bind(connector).fetch_one(&self.pool).await?;
        if !exists {
            return Err(PostgresStoreError::ConnectorNotFound);
        }
        let boundary = if let Some(before) = before {
            Some(sqlx::query_scalar::<_,DateTime<Utc>>("SELECT completed_at FROM connector_runs WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3")
                .bind(installation).bind(connector).bind(before).fetch_optional(&self.pool).await?.ok_or(PostgresStoreError::ConnectorNotFound)?)
        } else {
            None
        };
        let mut items=sqlx::query_scalar::<_,Value>("SELECT jsonb_build_object('run_id',run_id,'connector_instance_id',connector_instance_id,'status',status,'started_at',started_at,'completed_at',completed_at,'first_source_at',first_source_at,'last_source_at',last_source_at,'records_read',records_read,'accepted',accepted,'ignored',ignored,'rejected',rejected,'deduplicated',deduplicated,'error_code',error_code,'batch_id',batch_id) FROM connector_runs WHERE installation_id=$1 AND connector_instance_id=$2 AND ($3::timestamptz IS NULL OR (completed_at,run_id)<($3,$4::uuid)) ORDER BY completed_at DESC,run_id DESC LIMIT $5")
            .bind(installation).bind(connector).bind(boundary).bind(before).bind(i64::from(limit)+1).fetch_all(&self.pool).await?;
        let more = items.len() > usize::from(limit);
        items.truncate(usize::from(limit));
        let next = if more {
            items.last().and_then(|v| v.get("run_id")).cloned()
        } else {
            None
        };
        Ok(json!({"items":items,"next_cursor":next,"content_retained":false}))
    }
}

// Both configuration edits and direct schedule controls cancel the same durable acquisition.
pub(super) async fn cancel_inventory_acquisition(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    connector: Uuid,
    at: DateTime<Utc>,
) -> Result<(), PostgresStoreError> {
    sqlx::query("UPDATE oauth_collection_runs SET status='cancelled',updated_at=$2 WHERE connector_instance_id=$1 AND status='running'").bind(connector).bind(at).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM oauth_collection_outbox WHERE connector_instance_id=$1")
        .bind(connector)
        .execute(&mut **tx)
        .await?;
    sqlx::query("UPDATE saas_collection_runs SET status='cancelled',updated_at=$2 WHERE connector_instance_id=$1 AND status='running'").bind(connector).bind(at).execute(&mut **tx).await?;
    sqlx::query("DELETE FROM saas_collection_outbox WHERE connector_instance_id=$1")
        .bind(connector)
        .execute(&mut **tx)
        .await?;
    sqlx::query("UPDATE connector_states SET cursor_value='' WHERE connector_instance_id=$1")
        .bind(connector)
        .execute(&mut **tx)
        .await?;
    Ok(())
}
