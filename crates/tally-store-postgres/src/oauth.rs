//! Source/tenant/dataset-scoped OAuth membership. Consent and authentication are not AI usage.
mod paging;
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
    pub run_id: Option<Uuid>,
    pub scope_role: Option<String>,
    pub pages: i64,
    pub examined: i64,
    pub matched: i64,
    pub as_of: DateTime<Utc>,
}
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct OAuthCoverage {
    pub connector_instance_id: Uuid,
    pub dataset: String,
    pub scopes: i64,
    pub complete: i64,
    pub collecting: i64,
    pub pages: i64,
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
#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct OAuthRunView {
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
    run_id: Option<Uuid>,
    scope_role: String,
    pages: i64,
    examined: i64,
    matched: i64,
    signature_version: String,
    window_start: Option<DateTime<Utc>>,
    window_end: Option<DateTime<Utc>>,
}
impl PostgresStore {
    /// Latest collection per source, including expiration and interruption between pages.
    /// # Errors
    /// Returns a database error.
    pub async fn oauth_runs(
        &self,
        installation: Uuid,
    ) -> Result<Vec<OAuthRunView>, PostgresStoreError> {
        Ok(sqlx::query_as("SELECT r.connector_instance_id,r.run_id,r.provider,CASE WHEN r.status='running' AND r.expires_at<=now() THEN 'expired' WHEN r.status='running' AND j.status='paused' THEN 'paused' ELSE r.status END AS status,r.observed_at AS started_at,r.updated_at,COALESCE(s.pages,0)::bigint AS pages,COALESCE(s.scopes,0)::bigint AS scopes,COALESCE(s.complete_scopes,0)::bigint AS complete_scopes,COALESCE(s.failed_scopes,0)::bigint AS failed_scopes,COALESCE(s.examined,0)::bigint AS examined,COALESCE(s.matched,0)::bigint AS matched FROM (SELECT DISTINCT ON(connector_instance_id) * FROM oauth_collection_runs WHERE installation_id=$1 ORDER BY connector_instance_id,observed_at DESC) r LEFT JOIN connector_jobs j USING(connector_instance_id) LEFT JOIN LATERAL(SELECT sum(next_page)::bigint AS pages,count(*) AS scopes,count(*) FILTER(WHERE status='complete') AS complete_scopes,count(*) FILTER(WHERE status IN ('incomplete','access_denied')) AS failed_scopes,sum(examined)::bigint AS examined,sum(matched)::bigint AS matched FROM oauth_snapshot_scopes s WHERE s.installation_id=r.installation_id AND s.connector_instance_id=r.connector_instance_id AND s.run_id=r.run_id) s ON true ORDER BY r.connector_instance_id")
            .bind(installation).fetch_all(self.pool()).await?)
    }
    /// Previously reported AI grant subjects allow complete directory scans to retire absent users.
    /// The query remains installation/source/provider/tenant scoped and retains no directory census.
    /// Expired history is not reconstructed: evidence with no surviving subject remains stale.
    /// # Errors
    /// Returns a database error. Each page is limited to 500 source IDs; resume after the last ID.
    pub async fn oauth_known_grant_subjects(
        &self,
        installation: Uuid,
        connector: Uuid,
        provider: &str,
        tenant: &str,
        after: Option<&str>,
    ) -> Result<Vec<String>, PostgresStoreError> {
        Ok(sqlx::query_scalar("SELECT DISTINCT context#>>'{oauth,evidence,principal,source_id}' FROM resource_identity_facts f JOIN LATERAL(SELECT observed_at FROM oauth_inventory_snapshots s WHERE s.installation_id=f.installation_id AND s.connector_instance_id=f.connector_instance_id AND s.scope_key=f.context#>>'{oauth,scope_key}' AND s.status='complete' ORDER BY s.observed_at DESC LIMIT 1) current ON current.observed_at=f.observed_at AND EXISTS(SELECT 1 FROM oauth_inventory_members m WHERE m.installation_id=f.installation_id AND m.connector_instance_id=f.connector_instance_id AND m.scope_key=f.context#>>'{oauth,scope_key}' AND m.observed_at=current.observed_at AND m.entity_key=f.context#>>'{oauth,entity_key}') WHERE f.installation_id=$1 AND f.connector_instance_id=$2 AND context#>>'{oauth,provider}'=$3 AND context#>>'{oauth,tenant_id}'=$4 AND context#>>'{oauth,dataset}'='user_grants' AND context#>>'{oauth,evidence,type}'='grant' AND context#>>'{oauth,evidence,principal,kind}'='user' AND ($5::text IS NULL OR context#>>'{oauth,evidence,principal,source_id}'>$5) ORDER BY 1 LIMIT 500").bind(installation).bind(connector).bind(provider).bind(tenant).bind(after).fetch_all(self.pool()).await?)
    }
    /// Persist only validated snapshots after observation admission succeeds.
    /// # Errors
    /// Returns a database error or a conflicting same-time snapshot error.
    pub(super) async fn record_oauth_snapshots(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        observations: &[Observation],
    ) -> Result<(), PostgresStoreError> {
        if observations.iter().any(|o| {
            o.oauth
                .as_ref()
                .is_some_and(|p| p.collection_run_id.is_none())
        }) {
            return Err(PostgresStoreError::InvalidEntityResolution);
        }
        let mut runs = std::collections::BTreeMap::new();
        for observation in observations {
            if let Some(run) = observation.oauth.as_ref().and_then(|p| p.collection_run_id) {
                runs.entry((
                    observation.installation_id,
                    observation.connector.instance_id,
                    run,
                ))
                .or_insert_with(Vec::new)
                .push(observation);
            }
        }
        for observations in runs.into_values() {
            Self::record_oauth_pages(tx, &observations).await?;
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
        entity: Option<&str>,
    ) -> Result<Option<Snapshot>, PostgresStoreError> {
        Ok(sqlx::query_as("SELECT s.observed_at,s.status,s.signature_version,s.window_start,s.window_end,s.run_id,s.scope_role,s.pages,s.examined,s.matched,EXISTS(SELECT 1 FROM oauth_inventory_members m WHERE m.installation_id=s.installation_id AND m.connector_instance_id=s.connector_instance_id AND m.scope_key=s.scope_key AND m.observed_at=s.observed_at AND m.entity_key=$6) AS contains_entity FROM oauth_scope_attempts s WHERE s.installation_id=$1 AND s.connector_instance_id=$2 AND s.scope_key=$3 AND s.observed_at<=$4 AND s.received_at<=$4 AND (NOT $5 OR s.status='complete') ORDER BY s.observed_at DESC LIMIT 1").bind(installation).bind(connector).bind(scope).bind(as_of).bind(complete).bind(entity).fetch_optional(self.pool()).await?)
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
            run_id: None,
            scope_role: None,
            pages: 0,
            examined: 0,
            matched: 0,
            as_of,
        };
        if let Some(snapshot) = self
            .oauth_snapshot(
                installation,
                connector,
                &payload.scope_key,
                as_of,
                false,
                payload.entity_key.as_deref(),
            )
            .await?
        {
            context.run_id = snapshot.run_id;
            context.scope_role = Some(snapshot.scope_role);
            context.pages = snapshot.pages;
            context.examined = snapshot.examined;
            context.matched = snapshot.matched;
            context.last_attempt = Some(snapshot.observed_at);
            context.collection_status = snapshot.status;
            context.window_start = snapshot.window_start;
            context.window_end = snapshot.window_end;
        }
        if let Some(snapshot) = self
            .oauth_snapshot(
                installation,
                connector,
                &payload.scope_key,
                as_of,
                true,
                payload.entity_key.as_deref(),
            )
            .await?
        {
            context.last_complete = Some(snapshot.observed_at);
            context.state = if payload.entity_key.is_some() {
                if !snapshot.contains_entity {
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
                .oauth_snapshot(
                    installation,
                    connector,
                    &parent.scope_key,
                    as_of,
                    true,
                    Some(&parent.entity_key),
                )
                .await?
                .map_or("unknown", |snapshot| {
                    if !snapshot.contains_entity {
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
            OAuthEvidence::Snapshot(_)
            | OAuthEvidence::SnapshotPage(_)
            | OAuthEvidence::CollectionProgress(_) => context.state = "collection_status".into(),
            _ => (),
        }
        if payload.entity_key.is_some()
            && payload.collection_run_id.is_some()
            && context.run_id == payload.collection_run_id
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
        Ok(sqlx::query_as(include_str!("oauth/coverage.sql"))
            .bind(installation)
            .fetch_all(self.pool())
            .await?)
    }
}
