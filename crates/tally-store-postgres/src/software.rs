//! Source-scoped software membership. A missing/failed dataset never proves absence.
use crate::{PostgresStore, PostgresStoreError};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use tally_core::Observation;

/// Source identity retained in the estate independently of the observation log's TTL.
#[derive(Debug)]
pub struct SoftwareSubject<'a> {
    pub installation_id: uuid::Uuid,
    pub connector_id: uuid::Uuid,
    pub scope: &'a str,
    pub device: &'a str,
    pub app: &'a tally_core::SoftwareObservation,
}

#[derive(Debug, Clone, Serialize, Deserialize, utoipa::ToSchema)]
pub struct SoftwareContext {
    pub state: String,
    pub collection_status: String,
    pub last_attempt: Option<DateTime<Utc>>,
    pub last_complete: Option<DateTime<Utc>>,
    pub as_of: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize, sqlx::FromRow, utoipa::ToSchema)]
pub struct SoftwareCoverage {
    pub connector_instance_id: uuid::Uuid,
    pub devices: i64,
    pub complete: i64,
    pub access_denied: i64,
    pub incomplete: i64,
    pub not_collected: i64,
    pub unsupported: i64,
    pub stale: i64,
    pub last_device_snapshot: DateTime<Utc>,
}

impl PostgresStore {
    /// Dataset coverage remains visible even when no AI software was identified.
    /// # Errors
    /// Returns a database error.
    pub async fn software_coverage(
        &self,
        installation: uuid::Uuid,
    ) -> Result<Vec<SoftwareCoverage>, PostgresStoreError> {
        Ok(sqlx::query_as("WITH latest AS (SELECT DISTINCT ON(connector_instance_id,source_scope,device_key) connector_instance_id,device_key,status,observed_at,max(observed_at) FILTER(WHERE status='complete') OVER(PARTITION BY connector_instance_id,source_scope,device_key) AS last_complete FROM software_inventory_snapshots WHERE installation_id=$1 ORDER BY connector_instance_id,source_scope,device_key,observed_at DESC), active AS (SELECT l.* FROM latest l JOIN inventory_source_presence p USING(connector_instance_id,device_key) WHERE p.installation_id=$1 AND p.retired_at IS NULL) SELECT c.connector_instance_id,i.device_count AS devices,count(a.device_key) FILTER(WHERE a.status='complete') AS complete,count(a.device_key) FILTER(WHERE a.status='access_denied') AS access_denied,count(a.device_key) FILTER(WHERE a.status='incomplete') AS incomplete,GREATEST(0,i.device_count-count(a.device_key))+count(a.device_key) FILTER(WHERE a.status='not_collected') AS not_collected,count(a.device_key) FILTER(WHERE a.status='unsupported') AS unsupported,count(a.device_key) FILTER(WHERE COALESCE(a.last_complete,a.observed_at)<now()-interval '7 days') AS stale,i.completed_at AS last_device_snapshot FROM connector_states c JOIN inventory_sync_status i USING(installation_id,connector_instance_id) LEFT JOIN active a USING(connector_instance_id) WHERE c.installation_id=$1 AND c.connector_type IN('intune_inventory_v1','jamf_inventory_v1','iru_inventory_v1','addigy_inventory_v1') GROUP BY c.connector_instance_id,i.device_count,i.completed_at ORDER BY c.connector_instance_id")
            .bind(installation).fetch_all(self.pool()).await?)
    }
    /// Publish software membership only after the immutable observation append succeeds.
    /// # Errors
    /// Returns database or invalid snapshot errors; receipts permit idempotent retry.
    pub(super) async fn record_software_snapshots(
        tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
        observations: &[Observation],
    ) -> Result<(), PostgresStoreError> {
        for o in observations {
            let (Some(snapshot), Some(device), Some(at)) = (
                &o.inventory.software_snapshot,
                &o.actor.device_key,
                o.inventory.snapshot_at,
            ) else {
                continue;
            };
            let scope = o.saas.tenant_key.as_deref().unwrap_or("source");
            let status = serde_json::to_value(snapshot.status)?
                .as_str()
                .unwrap_or("incomplete")
                .to_owned();
            // User associations can repeat a device snapshot. A conflicting same-time snapshot
            // must fail, rather than select a nondeterministic winner.
            let rows = sqlx::query("INSERT INTO software_inventory_snapshots(installation_id,connector_instance_id,source_scope,device_key,observed_at,received_at,status,application_keys,examined,signature_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) ON CONFLICT(installation_id,connector_instance_id,source_scope,device_key,observed_at) DO UPDATE SET received_at=LEAST(software_inventory_snapshots.received_at,EXCLUDED.received_at) WHERE software_inventory_snapshots.status=EXCLUDED.status AND software_inventory_snapshots.application_keys=EXCLUDED.application_keys AND software_inventory_snapshots.examined=EXCLUDED.examined AND software_inventory_snapshots.signature_version=EXCLUDED.signature_version")
                .bind(o.installation_id).bind(o.connector.instance_id).bind(scope).bind(device).bind(at).bind(o.received_at).bind(status).bind(&snapshot.application_keys).bind(i64::from(snapshot.examined)).bind(&snapshot.signature_version).execute(&mut **tx).await?.rows_affected();
            if rows != 1 {
                return Err(PostgresStoreError::InvalidEntityResolution);
            }
        }
        Ok(())
    }

    /// Current source membership accompanying immutable historical installation evidence.
    /// # Errors
    /// Returns a database error. Missing coverage is returned explicitly as unknown.
    pub async fn software_context(
        &self,
        o: &Observation,
        as_of: DateTime<Utc>,
    ) -> Result<SoftwareContext, PostgresStoreError> {
        let (Some(app), Some(device)) = (&o.software, &o.actor.device_key) else {
            return Ok(SoftwareContext {
                state: "unknown".into(),
                collection_status: "not_collected".into(),
                last_attempt: None,
                last_complete: None,
                as_of,
            });
        };
        self.software_subject_context(
            SoftwareSubject {
                installation_id: o.installation_id,
                connector_id: o.connector.instance_id,
                scope: o.saas.tenant_key.as_deref().unwrap_or("source"),
                device,
                app,
            },
            as_of,
        )
        .await
    }

    /// Resolve durable estate evidence without requiring the original observation to survive TTL.
    /// # Errors
    /// Returns database errors; missing membership is explicitly unknown.
    pub async fn software_subject_context(
        &self,
        subject: SoftwareSubject<'_>,
        as_of: DateTime<Utc>,
    ) -> Result<SoftwareContext, PostgresStoreError> {
        let mut context = SoftwareContext {
            state: "unknown".into(),
            collection_status: "not_collected".into(),
            last_attempt: None,
            last_complete: None,
            as_of,
        };
        let SoftwareSubject {
            installation_id,
            connector_id,
            scope,
            device,
            app,
        } = subject;
        let latest = sqlx::query_as::<_, (DateTime<Utc>, String)>("SELECT observed_at,status FROM software_inventory_snapshots WHERE installation_id=$1 AND connector_instance_id=$2 AND source_scope=$3 AND device_key=$4 AND observed_at<=$5 AND received_at<=$5 ORDER BY observed_at DESC LIMIT 1")
            .bind(installation_id).bind(connector_id).bind(scope).bind(device).bind(as_of).fetch_optional(self.pool()).await?;
        if let Some((at, status)) = latest {
            context.last_attempt = Some(at);
            context.collection_status = status;
        }
        let complete = sqlx::query_as::<_, (DateTime<Utc>, bool, String)>("SELECT observed_at,$6=ANY(application_keys),signature_version FROM software_inventory_snapshots WHERE installation_id=$1 AND connector_instance_id=$2 AND source_scope=$3 AND device_key=$4 AND observed_at<=$5 AND received_at<=$5 AND status='complete' ORDER BY observed_at DESC LIMIT 1")
            .bind(installation_id).bind(connector_id).bind(scope).bind(device).bind(as_of).bind(&app.key).fetch_optional(self.pool()).await?;
        if let Some((at, present, signature_version)) = complete {
            context.last_complete = Some(at);
            context.state = if !present && signature_version != app.signature_version {
                "identification_changed"
            } else if !present {
                "no_longer_reported"
            } else if as_of - at > chrono::Duration::days(7) {
                "stale"
            } else {
                "reported_installed"
            }
            .into();
        }
        let active = sqlx::query_scalar::<_, bool>("SELECT COALESCE(j.status='enabled',true) FROM connector_states s LEFT JOIN connector_jobs j USING(connector_instance_id) WHERE s.installation_id=$1 AND s.connector_instance_id=$2")
            .bind(installation_id).bind(connector_id).fetch_optional(self.pool()).await?;
        let present = sqlx::query_scalar::<_, bool>("SELECT present FROM inventory_presence_events WHERE installation_id=$1 AND connector_instance_id=$2 AND device_key=$3 AND observed_at<=$4 ORDER BY observed_at DESC LIMIT 1")
            .bind(installation_id).bind(connector_id).bind(device).bind(as_of).fetch_optional(self.pool()).await?;
        if present == Some(false) {
            context.state = "device_no_longer_reported".into();
        }
        match active {
            None => context.state = "source_deleted".into(),
            Some(false) => context.state = "source_disabled".into(),
            Some(true) => (),
        }
        Ok(context)
    }
}
