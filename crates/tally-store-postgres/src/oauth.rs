//! Source/tenant/dataset-scoped OAuth membership. Consent and authentication are not AI usage.
use crate::{PostgresStore, PostgresStoreError};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tally_core::{OAuthEvidence, OAuthObservation, Observation};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct OAuthContext {
    pub state: String,
    pub collection_status: String,
    pub last_attempt: Option<DateTime<Utc>>,
    pub last_complete: Option<DateTime<Utc>>,
    pub window_start: Option<DateTime<Utc>>,
    pub window_end: Option<DateTime<Utc>>,
    pub parent_state: Option<String>,
    pub as_of: DateTime<Utc>,
}
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct OAuthCoverage {
    pub connector_instance_id: Uuid,
    pub dataset: String,
    pub scopes: i64,
    pub complete: i64,
    pub access_denied: i64,
    pub incomplete: i64,
    pub not_collected: i64,
    pub unsupported: i64,
    pub stale: i64,
    pub examined: i64,
    pub matched: i64,
    pub last_attempt: DateTime<Utc>,
    pub last_complete: Option<DateTime<Utc>>,
}
#[derive(sqlx::FromRow)]
struct Snapshot {
    observed_at: DateTime<Utc>,
    status: String,
    entity_keys: Vec<String>,
    signature_version: String,
    window_start: Option<DateTime<Utc>>,
    window_end: Option<DateTime<Utc>>,
}
impl PostgresStore {
    /// Previously reported AI grant subjects allow complete directory scans to retire absent users.
    /// The query remains installation/source/provider/tenant scoped and retains no directory census.
    /// Expired history is not reconstructed: evidence with no surviving subject remains stale.
    /// # Errors
    /// Returns a database error. Callers must fail incomplete if the bounded result is too large.
    pub async fn oauth_known_grant_subjects(
        &self,
        installation: Uuid,
        connector: Uuid,
        provider: &str,
        tenant: &str,
    ) -> Result<Vec<String>, PostgresStoreError> {
        Ok(sqlx::query_scalar("SELECT DISTINCT context#>>'{oauth,evidence,principal,source_id}' FROM resource_identity_facts f JOIN LATERAL(SELECT observed_at,entity_keys FROM oauth_inventory_snapshots s WHERE s.installation_id=f.installation_id AND s.connector_instance_id=f.connector_instance_id AND s.scope_key=f.context#>>'{oauth,scope_key}' AND s.status='complete' ORDER BY s.observed_at DESC LIMIT 1) current ON current.observed_at=f.observed_at AND (f.context#>>'{oauth,entity_key}')=ANY(current.entity_keys) WHERE f.installation_id=$1 AND f.connector_instance_id=$2 AND context#>>'{oauth,provider}'=$3 AND context#>>'{oauth,tenant_id}'=$4 AND context#>>'{oauth,dataset}'='user_grants' AND context#>>'{oauth,evidence,type}'='grant' AND context#>>'{oauth,evidence,principal,kind}'='user' ORDER BY 1 LIMIT 1901").bind(installation).bind(connector).bind(provider).bind(tenant).fetch_all(self.pool()).await?)
    }
    /// Persist only validated snapshots after observation admission succeeds.
    /// # Errors
    /// Returns a database error or a conflicting same-time snapshot error.
    pub(super) async fn record_oauth_snapshots(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        observations: &[Observation],
    ) -> Result<(), PostgresStoreError> {
        for o in observations {
            let Some(payload) = &o.oauth else {
                continue;
            };
            let OAuthEvidence::Snapshot(snapshot) = &payload.evidence else {
                continue;
            };
            let status = serde_json::to_value(snapshot.status)?
                .as_str()
                .unwrap_or("incomplete")
                .to_owned();
            let dataset = serde_json::to_value(payload.dataset)?
                .as_str()
                .unwrap_or_default()
                .to_owned();
            let inserted=sqlx::query_scalar::<_,bool>("INSERT INTO oauth_inventory_snapshots(installation_id,connector_instance_id,scope_key,dataset,observed_at,received_at,status,entity_keys,examined,signature_version,window_start,window_end,parent_scope_key,parent_entity_key) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14) ON CONFLICT(installation_id,connector_instance_id,scope_key,observed_at) DO UPDATE SET received_at=LEAST(oauth_inventory_snapshots.received_at,EXCLUDED.received_at) WHERE (oauth_inventory_snapshots.dataset,oauth_inventory_snapshots.status,oauth_inventory_snapshots.entity_keys,oauth_inventory_snapshots.examined,oauth_inventory_snapshots.signature_version,oauth_inventory_snapshots.window_start,oauth_inventory_snapshots.window_end,oauth_inventory_snapshots.parent_scope_key,oauth_inventory_snapshots.parent_entity_key) IS NOT DISTINCT FROM (EXCLUDED.dataset,EXCLUDED.status,EXCLUDED.entity_keys,EXCLUDED.examined,EXCLUDED.signature_version,EXCLUDED.window_start,EXCLUDED.window_end,EXCLUDED.parent_scope_key,EXCLUDED.parent_entity_key) RETURNING xmax=0")
                .bind(o.installation_id).bind(o.connector.instance_id).bind(&payload.scope_key).bind(dataset).bind(o.observed_at).bind(o.received_at).bind(status).bind(&snapshot.entity_keys).bind(i64::from(snapshot.examined)).bind(&snapshot.signature_version).bind(snapshot.window_start).bind(snapshot.window_end).bind(payload.parent_application.as_ref().map(|p|&p.scope_key)).bind(payload.parent_application.as_ref().map(|p|&p.entity_key)).fetch_optional(&mut **tx).await?;
            if inserted.is_none() {
                return Err(PostgresStoreError::InvalidEntityResolution);
            }
            if inserted == Some(true) {
                sqlx::query("INSERT INTO identity_replay_jobs(installation_id) VALUES($1) ON CONFLICT(installation_id) DO UPDATE SET requested_generation=identity_replay_jobs.requested_generation+1,updated_at=now()").bind(o.installation_id).execute(&mut **tx).await?;
            }
        }
        Ok(())
    }
    async fn oauth_snapshot(
        &self,
        installation: Uuid,
        connector: Uuid,
        scope: &str,
        as_of: DateTime<Utc>,
        complete: bool,
    ) -> Result<Option<Snapshot>, PostgresStoreError> {
        Ok(sqlx::query_as("SELECT observed_at,status,entity_keys,signature_version,window_start,window_end FROM oauth_inventory_snapshots WHERE installation_id=$1 AND connector_instance_id=$2 AND scope_key=$3 AND observed_at<=$4 AND received_at<=$4 AND (NOT $5 OR status='complete') ORDER BY observed_at DESC LIMIT 1").bind(installation).bind(connector).bind(scope).bind(as_of).bind(complete).fetch_optional(self.pool()).await?)
    }
    /// Resolve durable estate or event evidence without relying on log retention.
    /// # Errors
    /// Returns database errors. Missing membership is explicitly unknown.
    #[allow(clippy::too_many_lines)] // Keep shared lifecycle precedence explicit in one place.
    pub async fn oauth_context(
        &self,
        installation: Uuid,
        connector: Uuid,
        payload: &OAuthObservation,
        as_of: DateTime<Utc>,
    ) -> Result<OAuthContext, PostgresStoreError> {
        let mut context = OAuthContext {
            state: "unknown".into(),
            collection_status: "not_collected".into(),
            last_attempt: None,
            last_complete: None,
            window_start: None,
            window_end: None,
            parent_state: None,
            as_of,
        };
        if let Some(snapshot) = self
            .oauth_snapshot(installation, connector, &payload.scope_key, as_of, false)
            .await?
        {
            context.last_attempt = Some(snapshot.observed_at);
            context.collection_status = snapshot.status;
            context.window_start = snapshot.window_start;
            context.window_end = snapshot.window_end;
        }
        if let Some(snapshot) = self
            .oauth_snapshot(installation, connector, &payload.scope_key, as_of, true)
            .await?
        {
            context.last_complete = Some(snapshot.observed_at);
            context.state = if let Some(entity) = &payload.entity_key {
                if !snapshot.entity_keys.contains(entity) {
                    if payload
                        .application
                        .as_ref()
                        .is_some_and(|a| a.signature_version != snapshot.signature_version)
                    {
                        "identification_changed"
                    } else {
                        "no_longer_reported"
                    }
                } else if as_of - snapshot.observed_at > Duration::days(7) {
                    "stale"
                } else {
                    "reported_present"
                }
            } else {
                "collection_status"
            }
            .into();
        }
        if let Some(parent) = &payload.parent_application {
            let parent_state = self
                .oauth_snapshot(installation, connector, &parent.scope_key, as_of, true)
                .await?
                .map_or("unknown", |snapshot| {
                    if !snapshot.entity_keys.contains(&parent.entity_key) {
                        "application_no_longer_reported"
                    } else if as_of - snapshot.observed_at > Duration::days(7) {
                        "stale"
                    } else {
                        "reported_present"
                    }
                });
            context.parent_state = Some(parent_state.into());
            if parent_state != "reported_present" {
                context.state = parent_state.into();
            }
        }
        let latest = self
            .oauth_latest_metadata(installation, connector, payload, context.last_complete)
            .await?;
        match latest.as_ref().unwrap_or(&payload.evidence) {
            OAuthEvidence::Grant(grant)
                if grant.revoked_at.is_some_and(|at| at <= as_of)
                    || grant.reported_status == Some(tally_core::OAuthReportedStatus::Revoked) =>
            {
                context.state = "explicitly_revoked".into();
            }
            OAuthEvidence::TokenMetadata(token)
                if token.reported_status == tally_core::OAuthReportedStatus::Revoked =>
            {
                context.state = "explicitly_revoked".into();
            }
            OAuthEvidence::TokenMetadata(token)
                if token.expires_at.is_some_and(|at| at <= as_of) =>
            {
                context.state = "token_expired".into();
            }
            OAuthEvidence::SignIn(sign_in) => {
                context.state = if sign_in.succeeded {
                    "sign_in_succeeded"
                } else {
                    "sign_in_failed"
                }
                .into();
            }
            OAuthEvidence::Snapshot(_) => context.state = "collection_status".into(),
            _ => (),
        }
        let active=sqlx::query_scalar::<_,bool>("SELECT COALESCE(j.status='enabled',true) FROM connector_states s LEFT JOIN connector_jobs j USING(connector_instance_id) WHERE s.installation_id=$1 AND s.connector_instance_id=$2").bind(installation).bind(connector).fetch_optional(self.pool()).await?;
        match active {
            None => context.state = "source_deleted".into(),
            Some(false) => context.state = "source_disabled".into(),
            Some(true) => (),
        }
        Ok(context)
    }
    /// Current membership can refer to a newer revision than the displayed event.
    async fn oauth_latest_metadata(
        &self,
        installation: Uuid,
        connector: Uuid,
        payload: &OAuthObservation,
        complete_at: Option<DateTime<Utc>>,
    ) -> Result<Option<OAuthEvidence>, PostgresStoreError> {
        if !matches!(
            payload.evidence,
            OAuthEvidence::Grant(_) | OAuthEvidence::TokenMetadata(_)
        ) {
            return Ok(None);
        }
        Ok(sqlx::query_scalar::<_,sqlx::types::Json<OAuthObservation>>("SELECT context->'oauth' FROM resource_identity_facts WHERE installation_id=$1 AND connector_instance_id=$2 AND observed_at=$3 AND context#>>'{oauth,scope_key}'=$4 AND context#>>'{oauth,entity_key}'=$5 ORDER BY observation_id LIMIT 1")
                .bind(installation).bind(connector).bind(complete_at).bind(&payload.scope_key).bind(&payload.entity_key).fetch_optional(self.pool()).await?.map(|value|value.0.evidence))
    }
    /// Per-dataset coverage includes successful empty scans and unavailable datasets.
    /// # Errors
    /// Returns a database error.
    pub async fn oauth_coverage(
        &self,
        installation: Uuid,
    ) -> Result<Vec<OAuthCoverage>, PostgresStoreError> {
        Ok(sqlx::query_as("WITH latest AS (SELECT DISTINCT ON(connector_instance_id,scope_key) *, max(observed_at) FILTER(WHERE status='complete') OVER(PARTITION BY connector_instance_id,scope_key) AS last_complete FROM oauth_inventory_snapshots WHERE installation_id=$1 ORDER BY connector_instance_id,scope_key,observed_at DESC), active AS (SELECT l.* FROM latest l LEFT JOIN LATERAL(SELECT entity_keys FROM oauth_inventory_snapshots p WHERE p.installation_id=$1 AND p.connector_instance_id=l.connector_instance_id AND p.scope_key=l.parent_scope_key AND p.status='complete' ORDER BY p.observed_at DESC LIMIT 1) parent ON true WHERE l.parent_scope_key IS NULL OR parent.entity_keys IS NULL OR l.parent_entity_key=ANY(parent.entity_keys)) SELECT connector_instance_id,dataset,count(*) AS scopes,count(*) FILTER(WHERE status='complete') AS complete,count(*) FILTER(WHERE status='access_denied') AS access_denied,count(*) FILTER(WHERE status='incomplete') AS incomplete,count(*) FILTER(WHERE status='not_collected') AS not_collected,count(*) FILTER(WHERE status='unsupported') AS unsupported,count(*) FILTER(WHERE COALESCE(last_complete,observed_at)<now()-interval '7 days') AS stale,sum(examined)::bigint AS examined,sum(cardinality(entity_keys))::bigint AS matched,max(observed_at) AS last_attempt,max(last_complete) AS last_complete FROM active GROUP BY connector_instance_id,dataset ORDER BY connector_instance_id,dataset").bind(installation).fetch_all(self.pool()).await?)
    }
}
