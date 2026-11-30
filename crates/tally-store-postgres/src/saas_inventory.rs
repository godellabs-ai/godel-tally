//! Typed installation/assignment lifecycle within the existing inventory store.
mod paging;
use crate::{PostgresStore, PostgresStoreError};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tally_core::{
    Observation, SaasInventoryEvidence as Evidence, SaasInventoryObservation as Payload,
    SaasResourceStatus,
};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SaasInventoryContext {
    pub state: String,
    pub collection_status: String,
    pub last_attempt: Option<DateTime<Utc>>,
    pub last_complete: Option<DateTime<Utc>>,
    pub run_id: Option<Uuid>,
    pub pages: i64,
    pub examined: i64,
    pub matched: i64,
    pub as_of: DateTime<Utc>,
}
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct SaasInventoryCoverage {
    pub connector_instance_id: Uuid,
    pub dataset: String,
    pub scopes: i64,
    pub complete: i64,
    pub collecting: i64,
    pub incomplete: i64,
    pub access_denied: i64,
    pub unsupported: i64,
    pub not_collected: i64,
    pub stale: i64,
    pub pages: i64,
    pub examined: i64,
    pub matched: i64,
    pub last_attempt: DateTime<Utc>,
    pub last_complete: Option<DateTime<Utc>>,
}
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct SaasInventoryRun {
    pub connector_instance_id: Uuid,
    pub run_id: Uuid,
    pub provider: String,
    pub status: String,
    pub started_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
    pub pages: i64,
    pub scopes: i64,
    pub complete_scopes: i64,
    pub failed_scopes: i64,
    pub examined: i64,
    pub matched: i64,
}
#[derive(sqlx::FromRow)]
struct Snapshot {
    observed_at: DateTime<Utc>,
    status: String,
    contains_entity: bool,
    run_id: Uuid,
    pages: i64,
    examined: i64,
    matched: i64,
    signature_version: String,
}
impl PostgresStore {
    pub(crate) async fn record_saas_snapshots(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        observations: &[Observation],
    ) -> Result<(), PostgresStoreError> {
        let mut runs = std::collections::BTreeMap::new();
        for o in observations {
            if let Some(p) = &o.saas_inventory {
                runs.entry((
                    o.installation_id,
                    o.connector.instance_id,
                    p.collection_run_id,
                ))
                .or_insert_with(Vec::new)
                .push(o);
            }
        }
        for observations in runs.into_values() {
            Self::record_saas_pages(tx, &observations).await?;
        }
        Ok(())
    }
    async fn saas_snapshot(
        &self,
        installation: Uuid,
        connector: Uuid,
        scope: &str,
        as_of: DateTime<Utc>,
        complete: bool,
        entity: Option<&str>,
    ) -> Result<Option<Snapshot>, PostgresStoreError> {
        Ok(sqlx::query_as("SELECT s.observed_at,s.status,s.run_id,s.pages,s.examined,s.matched,s.signature_version,EXISTS(SELECT 1 FROM saas_inventory_members m WHERE m.installation_id=s.installation_id AND m.connector_instance_id=s.connector_instance_id AND m.scope_key=s.scope_key AND m.observed_at=s.observed_at AND m.entity_key=$6) AS contains_entity FROM saas_scope_attempts s WHERE s.installation_id=$1 AND s.connector_instance_id=$2 AND s.scope_key=$3 AND s.observed_at<=$4 AND s.received_at<=$4 AND (NOT $5 OR s.status='complete') ORDER BY s.observed_at DESC LIMIT 1")
            .bind(installation).bind(connector).bind(scope).bind(as_of).bind(complete).bind(entity).fetch_optional(self.pool()).await?)
    }
    /// Current, as-of membership never turns an assignment into a request actor or use count.
    /// # Errors
    /// Returns database errors. Expired/missing source metadata remains explicitly unknown.
    #[allow(clippy::too_many_lines)] // Keep as-of membership, collection status and source state together.
    pub async fn saas_inventory_context(
        &self,
        installation: Uuid,
        connector: Uuid,
        p: &Payload,
        as_of: DateTime<Utc>,
    ) -> Result<SaasInventoryContext, PostgresStoreError> {
        let mut context = SaasInventoryContext {
            state: "unknown".into(),
            collection_status: "not_collected".into(),
            last_attempt: None,
            last_complete: None,
            run_id: None,
            pages: 0,
            examined: 0,
            matched: 0,
            as_of,
        };
        if let Some(s) = self
            .saas_snapshot(
                installation,
                connector,
                &p.scope_key,
                as_of,
                false,
                p.entity_key.as_deref(),
            )
            .await?
        {
            context.last_attempt = Some(s.observed_at);
            context.run_id = Some(s.run_id);
            context.collection_status = s.status;
            context.pages = s.pages;
            context.examined = s.examined;
            context.matched = s.matched;
        }
        if let Some(s) = self
            .saas_snapshot(
                installation,
                connector,
                &p.scope_key,
                as_of,
                true,
                p.entity_key.as_deref(),
            )
            .await?
        {
            context.last_complete = Some(s.observed_at);
            context.state = if let Evidence::Record(record) = &p.evidence {
                if !s.contains_entity {
                    if record.application().signature_version == s.signature_version {
                        "no_longer_reported"
                    } else {
                        "identification_changed"
                    }
                } else if as_of - s.observed_at > Duration::days(7) {
                    "stale"
                } else {
                    "reported_present"
                }
            } else {
                "collection_status"
            }
            .into();
            // Displayed immutable evidence can be older than current inventory; use the published revision.
            if s.contains_entity {
                let latest:Option<sqlx::types::Json<Payload>>=sqlx::query_scalar("SELECT context->'saas_inventory' FROM resource_identity_facts WHERE installation_id=$1 AND connector_instance_id=$2 AND observed_at=$3 AND context#>>'{saas_inventory,scope_key}'=$4 AND context#>>'{saas_inventory,entity_key}'=$5 ORDER BY observation_id LIMIT 1")
                    .bind(installation).bind(connector).bind(s.observed_at).bind(&p.scope_key).bind(&p.entity_key).fetch_optional(self.pool()).await?;
                let latest = latest
                    .as_ref()
                    .map(|v| &v.0)
                    .or_else(|| (p.collection_run_id == s.run_id).then_some(p));
                if let Some(Payload {
                    evidence: Evidence::Record(record),
                    ..
                }) = latest
                {
                    match record.status() {
                        SaasResourceStatus::Removed => context.state = "reported_removed".into(),
                        SaasResourceStatus::Suspended => {
                            context.state = "reported_suspended".into();
                        }
                        SaasResourceStatus::Disabled => context.state = "reported_disabled".into(),
                        SaasResourceStatus::Failed => context.state = "reported_failed".into(),
                        _ => (),
                    }
                }
            }
        }
        if p.entity_key.is_some()
            && context.run_id == Some(p.collection_run_id)
            && context.collection_status != "complete"
            && context.last_complete != context.last_attempt
        {
            context.state = if context.collection_status == "collecting" {
                "collection_in_progress"
            } else {
                "collection_incomplete"
            }
            .into();
        }
        let active=sqlx::query_scalar::<_,bool>("SELECT COALESCE(j.status='enabled',true) FROM connector_states s LEFT JOIN connector_jobs j USING(connector_instance_id) WHERE s.installation_id=$1 AND s.connector_instance_id=$2").bind(installation).bind(connector).fetch_optional(self.pool()).await?;
        match active {
            None => context.state = "source_deleted".into(),
            Some(false) => context.state = "source_disabled".into(),
            Some(true) => (),
        }
        Ok(context)
    }
    /// # Errors
    /// Returns database errors. Failed or uncollected scopes are not equivalent to empty inventory.
    pub async fn saas_inventory_coverage(
        &self,
        installation: Uuid,
    ) -> Result<Vec<SaasInventoryCoverage>, PostgresStoreError> {
        Ok(sqlx::query_as("WITH latest AS(SELECT DISTINCT ON(connector_instance_id,scope_key) * FROM saas_scope_attempts WHERE installation_id=$1 ORDER BY connector_instance_id,scope_key,observed_at DESC), complete AS(SELECT connector_instance_id,scope_key,max(observed_at) AS last_complete FROM saas_inventory_snapshots WHERE installation_id=$1 AND status='complete' GROUP BY connector_instance_id,scope_key) SELECT l.connector_instance_id,l.dataset,count(*) AS scopes,count(*) FILTER(WHERE status='complete') AS complete,count(*) FILTER(WHERE status='collecting') AS collecting,count(*) FILTER(WHERE status='incomplete') AS incomplete,count(*) FILTER(WHERE status='access_denied') AS access_denied,count(*) FILTER(WHERE status='unsupported') AS unsupported,count(*) FILTER(WHERE status='not_collected') AS not_collected,count(*) FILTER(WHERE c.last_complete<now()-interval '7 days') AS stale,sum(pages)::bigint AS pages,sum(examined)::bigint AS examined,sum(matched)::bigint AS matched,max(observed_at) AS last_attempt,max(c.last_complete) AS last_complete FROM latest l LEFT JOIN complete c USING(connector_instance_id,scope_key) WHERE l.scope_present GROUP BY l.connector_instance_id,l.dataset ORDER BY l.connector_instance_id,l.dataset")
            .bind(installation).fetch_all(self.pool()).await?)
    }
    /// # Errors
    /// Returns a database error. An expired acquisition remains visible as incomplete coverage.
    pub async fn saas_inventory_runs(
        &self,
        installation: Uuid,
    ) -> Result<Vec<SaasInventoryRun>, PostgresStoreError> {
        Ok(sqlx::query_as("SELECT r.connector_instance_id,r.run_id,r.provider,CASE WHEN r.status='running' AND r.expires_at<=now() THEN 'expired' WHEN r.status='running' AND j.status='paused' THEN 'paused' ELSE r.status END AS status,r.observed_at AS started_at,r.updated_at,COALESCE(s.pages,0)::bigint AS pages,COALESCE(s.scopes,0)::bigint AS scopes,COALESCE(s.complete_scopes,0)::bigint AS complete_scopes,COALESCE(s.failed_scopes,0)::bigint AS failed_scopes,COALESCE(s.examined,0)::bigint AS examined,COALESCE(s.matched,0)::bigint AS matched FROM(SELECT DISTINCT ON(connector_instance_id) * FROM saas_collection_runs WHERE installation_id=$1 ORDER BY connector_instance_id,observed_at DESC) r LEFT JOIN connector_jobs j USING(connector_instance_id) LEFT JOIN LATERAL(SELECT sum(next_page)::bigint AS pages,count(*) AS scopes,count(*) FILTER(WHERE status='complete') AS complete_scopes,count(*) FILTER(WHERE status IN ('incomplete','access_denied')) AS failed_scopes,sum(examined)::bigint AS examined,sum(matched)::bigint AS matched FROM saas_snapshot_scopes s WHERE s.installation_id=r.installation_id AND s.connector_instance_id=r.connector_instance_id AND s.run_id=r.run_id) s ON true ORDER BY r.connector_instance_id")
            .bind(installation).fetch_all(self.pool()).await?)
    }
}
