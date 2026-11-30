//! Validate page chains in the same transaction as identity facts. Only final scopes are current.
use crate::{PostgresStore, PostgresStoreError};
use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use sqlx::{Postgres, Transaction};
use tally_core::{
    OAuthCollectionProgress, OAuthEvidence, OAuthObservation, OAuthSnapshotPage, Observation,
    SnapshotRunStatus, snapshot_digest,
};
use uuid::Uuid;

type Tx<'a> = Transaction<'a, Postgres>;
fn invalid() -> PostgresStoreError {
    PostgresStoreError::InvalidEntityResolution
}
fn name(value: impl serde::Serialize) -> Result<String, PostgresStoreError> {
    serde_json::to_value(value)?
        .as_str()
        .map(str::to_owned)
        .ok_or_else(invalid)
}
#[derive(sqlx::FromRow)]
struct Run {
    provider: String,
    tenant_id: String,
    observed_at: DateTime<Utc>,
    next_sequence: i64,
    digest: Option<String>,
    status: String,
    expires_at: DateTime<Utc>,
}
#[derive(sqlx::FromRow)]
struct StoredScope {
    dataset: String,
    scope_role: String,
    parent_scope_key: Option<String>,
    parent_entity_key: Option<String>,
    signature_version: String,
    window_start: Option<DateTime<Utc>>,
    window_end: Option<DateTime<Utc>>,
    next_page: i64,
    digest: Option<String>,
    status: String,
}

fn checked_members(
    payload: &OAuthObservation,
    page: &OAuthSnapshotPage,
    observations: &[&Observation],
) -> Result<Vec<(String, String, Uuid)>, PostgresStoreError> {
    let scope = &payload.scope_key;
    let mut records = Vec::new();
    for o in observations {
        if let Some(p) = o.oauth.as_ref().filter(|p| p.scope_key == *scope)
            && let Some(entity) = &p.entity_key
        {
            records.push((
                entity.clone(),
                snapshot_digest(&(o.observed_at, p))?,
                o.observation_id,
            ));
        }
    }
    records.sort();
    let manifest: Vec<_> = records
        .iter()
        .map(|(key, digest, _)| (key.clone(), digest.clone()))
        .collect();
    if records
        .iter()
        .map(|(key, _, _)| key)
        .ne(page.snapshot.entity_keys.iter())
        || page.compute_digest(scope, &manifest)? != page.digest
    {
        return Err(invalid());
    }
    Ok(records)
}

impl PostgresStore {
    /// # Errors
    /// Returns database or invalid collection state errors.
    pub async fn oauth_scope_progress(
        &self,
        installation: Uuid,
        connector: Uuid,
        run: Uuid,
        scope: &str,
    ) -> Result<Option<(i64, Option<String>, String)>, PostgresStoreError> {
        Ok(sqlx::query_as("SELECT next_page,digest,status FROM oauth_snapshot_scopes WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND scope_key=$4")
            .bind(installation).bind(connector).bind(run).bind(scope).fetch_optional(self.pool()).await?)
    }
    /// Resume only an exact durable checkpoint; deletion/reset must start fresh acquisition.
    /// # Errors
    /// Returns a database error.
    pub async fn oauth_run_resumable(
        &self,
        installation: Uuid,
        connector: Uuid,
        run: Uuid,
        sequence: u32,
        digest: Option<&str>,
    ) -> Result<bool, PostgresStoreError> {
        Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM oauth_collection_runs WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND status='running' AND expires_at>now() AND next_sequence=$4 AND digest IS NOT DISTINCT FROM $5)")
            .bind(installation).bind(connector).bind(run).bind(i64::from(sequence)).bind(digest).fetch_one(self.pool()).await?)
    }
    /// Detect source churn that would change a member already admitted in this run.
    /// # Errors
    /// Returns database or invalid projected record errors.
    pub async fn oauth_member_conflicts(
        &self,
        observations: &[Observation],
    ) -> Result<bool, PostgresStoreError> {
        let mut members = Vec::new();
        for o in observations {
            if let Some(p) = &o.oauth
                && let (Some(run), Some(entity)) = (p.collection_run_id, &p.entity_key)
            {
                members.push(serde_json::json!({"installation_id":o.installation_id,"connector_instance_id":o.connector.instance_id,"run_id":run,"scope_key":p.scope_key,"entity_key":entity,"digest":snapshot_digest(&(o.observed_at,p))?}));
            }
        }
        if members.is_empty() {
            return Ok(false);
        }
        Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jsonb_to_recordset($1) AS candidate(installation_id uuid,connector_instance_id uuid,run_id uuid,scope_key text,entity_key text,digest text) JOIN oauth_snapshot_members m USING(installation_id,connector_instance_id,run_id,scope_key,entity_key) WHERE m.digest<>candidate.digest)")
            .bind(serde_json::json!(members)).fetch_one(self.pool()).await?)
    }
    /// Check the durable visited-page set without retaining provider URLs.
    /// # Errors
    /// Returns database or invalid collection state errors.
    pub async fn oauth_source_page_seen(
        &self,
        installation: Uuid,
        connector: Uuid,
        run: Uuid,
        scope: &str,
        page: &str,
    ) -> Result<bool, PostgresStoreError> {
        Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM oauth_snapshot_pages WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND scope_key=$4 AND source_page_key=$5)")
            .bind(installation).bind(connector).bind(run).bind(scope).bind(page).fetch_one(self.pool()).await?)
    }
    /// # Errors
    /// Returns database or invalid collection state errors.
    pub async fn oauth_scope_known(
        &self,
        installation: Uuid,
        connector: Uuid,
        scope: &str,
    ) -> Result<bool, PostgresStoreError> {
        Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM oauth_inventory_snapshots WHERE installation_id=$1 AND connector_instance_id=$2 AND scope_key=$3)")
            .bind(installation).bind(connector).bind(scope).fetch_one(self.pool()).await?)
    }
    /// # Errors
    /// Returns database or invalid collection state errors.
    pub async fn oauth_google_clients(
        &self,
        installation: Uuid,
        connector: Uuid,
        run: Uuid,
        after: &str,
    ) -> Result<Vec<(Value, i64)>, PostgresStoreError> {
        Ok(sqlx::query_as("SELECT min((f.context#>'{oauth,application}')::text)::jsonb,count(DISTINCT (f.context#>'{oauth,application}')::text) FROM oauth_snapshot_members m JOIN oauth_snapshot_scopes s USING(installation_id,connector_instance_id,run_id,scope_key) JOIN resource_identity_facts f ON f.installation_id=m.installation_id AND f.connector_instance_id=m.connector_instance_id AND f.observation_id=m.observation_id WHERE m.installation_id=$1 AND m.connector_instance_id=$2 AND m.run_id=$3 AND s.dataset='user_grants' AND s.status='complete' AND f.context#>>'{oauth,application,source_id}'>$4 GROUP BY f.context#>>'{oauth,application,source_id}' ORDER BY f.context#>>'{oauth,application,source_id}' LIMIT 500")
            .bind(installation).bind(connector).bind(run).bind(after).fetch_all(self.pool()).await?)
    }
    #[allow(clippy::too_many_lines)] // Validate one run manifest before publishing any of its scopes.
    pub(super) async fn record_oauth_pages(
        tx: &mut Tx<'_>,
        observations: &[&Observation],
    ) -> Result<(), PostgresStoreError> {
        let controls: Vec<_> = observations
            .iter()
            .filter_map(|o| {
                let payload = o.oauth.as_ref()?;
                if let OAuthEvidence::CollectionProgress(progress) = &payload.evidence {
                    Some((o, payload, progress))
                } else {
                    None
                }
            })
            .collect();
        if controls.is_empty() {
            if observations.iter().any(|o| {
                o.oauth
                    .as_ref()
                    .is_some_and(|p| p.collection_run_id.is_some())
            }) {
                return Err(invalid());
            }
            return Ok(());
        }
        let [(control, payload, progress)] = controls.as_slice() else {
            return Err(invalid());
        };
        let installation = control.installation_id;
        let connector = control.connector.instance_id;
        let run_id = progress.run_id;
        let mut pages = Vec::new();
        let mut manifests = Vec::new();
        for o in observations {
            let p = o.oauth.as_ref().ok_or_else(invalid)?;
            if o.installation_id != installation
                || o.connector.instance_id != connector
                || p.provider != payload.provider
                || p.tenant_id != payload.tenant_id
                || p.collection_run_id != Some(run_id)
                || !p.valid_for(o)
            {
                return Err(invalid());
            }
            if let OAuthEvidence::SnapshotPage(page) = &p.evidence {
                if o.observed_at != control.observed_at {
                    return Err(invalid());
                }
                // Validate records even on replay, before trusting a previously accepted manifest.
                checked_members(p, page, observations)?;
                manifests.push((p.scope_key.clone(), page.digest.clone()));
                pages.push((p, page));
            }
        }
        manifests.sort();
        if manifests.len() != progress.scope_pages as usize
            || manifests.windows(2).any(|w| w[0].0 == w[1].0)
            || progress.compute_digest(&manifests)? != progress.digest
        {
            return Err(invalid());
        }
        // Every projected record must occur in exactly one page's checked membership.
        if observations
            .iter()
            .filter_map(|o| o.oauth.as_ref())
            .any(|p| {
                p.entity_key.is_some() && !manifests.iter().any(|(scope, _)| scope == &p.scope_key)
            })
        {
            return Err(invalid());
        }
        sqlx::query("INSERT INTO oauth_collection_runs(installation_id,connector_instance_id,run_id,provider,tenant_id,observed_at,status,received_at,updated_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,'running',$7,$7,$8) ON CONFLICT DO NOTHING")
            .bind(installation).bind(connector).bind(run_id).bind(name(payload.provider)?).bind(&payload.tenant_id).bind(control.observed_at).bind(control.received_at).bind(control.received_at+Duration::hours(72)).execute(&mut **tx).await?;
        let run: Run = sqlx::query_as("SELECT provider,tenant_id,observed_at,next_sequence,digest,status,expires_at FROM oauth_collection_runs WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 FOR UPDATE")
            .bind(installation).bind(connector).bind(run_id).fetch_one(&mut **tx).await?;
        if run.provider != name(payload.provider)?
            || run.tenant_id != payload.tenant_id
            || run.observed_at.timestamp_micros() != control.observed_at.timestamp_micros()
        {
            return Err(invalid());
        }
        if i64::from(progress.sequence) < run.next_sequence {
            let prior: Option<String> = sqlx::query_scalar("SELECT digest FROM oauth_collection_steps WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND sequence=$4")
                .bind(installation).bind(connector).bind(run_id).bind(i64::from(progress.sequence)).fetch_optional(&mut **tx).await?;
            return if prior.as_deref() == Some(progress.digest.as_str()) {
                Ok(())
            } else {
                Err(invalid())
            };
        }
        if run.status != "running"
            || run.expires_at < control.received_at
            || i64::from(progress.sequence) != run.next_sequence
            || progress.previous_digest != run.digest
        {
            return Err(invalid());
        }
        for (p, page) in pages {
            Self::record_oauth_page(tx, control, p, page, observations).await?;
        }
        if progress.status == SnapshotRunStatus::Complete {
            let unfinished: bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM oauth_snapshot_scopes WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND status='collecting')")
                .bind(installation).bind(connector).bind(run_id).fetch_one(&mut **tx).await?;
            if unfinished {
                return Err(invalid());
            }
            Self::retire_oauth_scopes(tx, control, payload, progress).await?;
        }
        sqlx::query("UPDATE oauth_inventory_snapshots SET scope_role='placeholder',provider=$3,tenant_id=$4 WHERE installation_id=$1 AND connector_instance_id=$2 AND scope_key=ANY($5)")
            .bind(installation).bind(connector).bind(name(payload.provider)?).bind(&payload.tenant_id).bind(&progress.placeholder_scopes).execute(&mut **tx).await?;
        sqlx::query("INSERT INTO oauth_collection_steps(installation_id,connector_instance_id,run_id,sequence,digest) VALUES($1,$2,$3,$4,$5)")
            .bind(installation).bind(connector).bind(run_id).bind(i64::from(progress.sequence)).bind(&progress.digest).execute(&mut **tx).await?;
        sqlx::query("UPDATE oauth_collection_runs SET next_sequence=next_sequence+1,digest=$4,status=$5,updated_at=GREATEST(updated_at,$6) WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3")
            .bind(installation).bind(connector).bind(run_id).bind(&progress.digest).bind(name(progress.status)?).bind(control.received_at).execute(&mut **tx).await?;
        sqlx::query("INSERT INTO identity_replay_jobs(installation_id) VALUES($1) ON CONFLICT(installation_id) DO UPDATE SET requested_generation=identity_replay_jobs.requested_generation+1,updated_at=now()")
            .bind(installation).execute(&mut **tx).await?;
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // Metadata, chain and exact membership must validate together.
    async fn record_oauth_page(
        tx: &mut Tx<'_>,
        control: &Observation,
        payload: &OAuthObservation,
        page: &OAuthSnapshotPage,
        observations: &[&Observation],
    ) -> Result<(), PostgresStoreError> {
        let installation = control.installation_id;
        let connector = control.connector.instance_id;
        let run = page.run_id;
        let scope = &payload.scope_key;
        let records = checked_members(payload, page, observations)?;
        let parent_scope = payload.parent_application.as_ref().map(|p| &p.scope_key);
        let parent_entity = payload.parent_application.as_ref().map(|p| &p.entity_key);
        let snap = &page.snapshot;
        sqlx::query("INSERT INTO oauth_snapshot_scopes(installation_id,connector_instance_id,run_id,scope_key,dataset,scope_role,parent_scope_key,parent_entity_key,signature_version,window_start,window_end) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) ON CONFLICT DO NOTHING")
            .bind(installation).bind(connector).bind(run).bind(scope).bind(name(payload.dataset)?).bind(name(page.scope_role)?).bind(parent_scope).bind(parent_entity).bind(&snap.signature_version).bind(snap.window_start).bind(snap.window_end).execute(&mut **tx).await?;
        let prior: StoredScope=sqlx::query_as("SELECT dataset,scope_role,parent_scope_key,parent_entity_key,signature_version,window_start,window_end,next_page,digest,status FROM oauth_snapshot_scopes WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND scope_key=$4 FOR UPDATE")
            .bind(installation).bind(connector).bind(run).bind(scope).fetch_one(&mut **tx).await?;
        if prior.dataset != name(payload.dataset)?
            || prior.scope_role != name(page.scope_role)?
            || prior.parent_scope_key.as_ref() != parent_scope
            || prior.parent_entity_key.as_ref() != parent_entity
            || prior.signature_version != snap.signature_version
            || prior.window_start.map(|at| at.timestamp_micros())
                != snap.window_start.map(|at| at.timestamp_micros())
            || prior.window_end.map(|at| at.timestamp_micros())
                != snap.window_end.map(|at| at.timestamp_micros())
            || prior.status != "collecting"
            || prior.next_page != i64::from(page.page_number)
            || prior.digest != page.previous_digest
        {
            return Err(invalid());
        }
        let mut added = 0_i64;
        for (entity, digest, id) in records {
            let inserted: Option<bool>=sqlx::query_scalar("INSERT INTO oauth_snapshot_members(installation_id,connector_instance_id,run_id,scope_key,entity_key,observation_id,digest) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(installation_id,connector_instance_id,run_id,scope_key,entity_key) DO UPDATE SET digest=EXCLUDED.digest WHERE oauth_snapshot_members.digest=EXCLUDED.digest RETURNING xmax=0")
                .bind(installation).bind(connector).bind(run).bind(scope).bind(entity).bind(id).bind(digest).fetch_optional(&mut **tx).await?;
            match inserted {
                Some(true) => added += 1,
                Some(false) => (),
                None => return Err(invalid()),
            }
        }
        sqlx::query("INSERT INTO oauth_snapshot_pages(installation_id,connector_instance_id,run_id,scope_key,page_number,digest,source_page_key) VALUES($1,$2,$3,$4,$5,$6,$7)")
            .bind(installation).bind(connector).bind(run).bind(scope).bind(i64::from(page.page_number)).bind(&page.digest).bind(&page.source_page_key).execute(&mut **tx).await?;
        sqlx::query("UPDATE oauth_snapshot_scopes SET next_page=next_page+1,digest=$5,examined=examined+$6,matched=matched+$7,status=$8 WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND scope_key=$4")
            .bind(installation).bind(connector).bind(run).bind(scope).bind(&page.digest).bind(i64::from(snap.examined)).bind(added).bind(if page.final_page {name(snap.status)?}else{"collecting".into()}).execute(&mut **tx).await?;
        if page.final_page {
            Self::publish_oauth_scope(tx, installation, connector, run, scope, control.received_at)
                .await?;
        }
        Ok(())
    }

    async fn publish_oauth_scope(
        tx: &mut Tx<'_>,
        installation: Uuid,
        connector: Uuid,
        run: Uuid,
        scope: &str,
        received: DateTime<Utc>,
    ) -> Result<(), PostgresStoreError> {
        let inserted: Option<bool>=sqlx::query_scalar("INSERT INTO oauth_inventory_snapshots(installation_id,connector_instance_id,scope_key,dataset,observed_at,received_at,status,examined,signature_version,window_start,window_end,parent_scope_key,parent_entity_key,run_id,provider,tenant_id,scope_role,pages,matched,manifest_digest) SELECT s.installation_id,s.connector_instance_id,s.scope_key,s.dataset,r.observed_at,$5,s.status,s.examined,s.signature_version,s.window_start,s.window_end,s.parent_scope_key,s.parent_entity_key,s.run_id,r.provider,r.tenant_id,s.scope_role,s.next_page,CASE WHEN s.status='complete' THEN s.matched ELSE 0 END,s.digest FROM oauth_snapshot_scopes s JOIN oauth_collection_runs r USING(installation_id,connector_instance_id,run_id) WHERE s.installation_id=$1 AND s.connector_instance_id=$2 AND s.run_id=$3 AND s.scope_key=$4 ON CONFLICT(installation_id,connector_instance_id,scope_key,observed_at) DO UPDATE SET received_at=LEAST(oauth_inventory_snapshots.received_at,EXCLUDED.received_at) WHERE oauth_inventory_snapshots.run_id=EXCLUDED.run_id AND oauth_inventory_snapshots.manifest_digest=EXCLUDED.manifest_digest RETURNING xmax=0")
            .bind(installation).bind(connector).bind(run).bind(scope).bind(received).fetch_optional(&mut **tx).await?;
        if inserted.is_none() {
            return Err(invalid());
        }
        sqlx::query("INSERT INTO oauth_inventory_members(installation_id,connector_instance_id,scope_key,observed_at,entity_key) SELECT m.installation_id,m.connector_instance_id,m.scope_key,r.observed_at,m.entity_key FROM oauth_snapshot_members m JOIN oauth_collection_runs r USING(installation_id,connector_instance_id,run_id) JOIN oauth_snapshot_scopes s USING(installation_id,connector_instance_id,run_id,scope_key) WHERE m.installation_id=$1 AND m.connector_instance_id=$2 AND m.run_id=$3 AND m.scope_key=$4 AND s.status='complete' ON CONFLICT DO NOTHING")
            .bind(installation).bind(connector).bind(run).bind(scope).execute(&mut **tx).await?;
        Ok(())
    }

    async fn retire_oauth_scopes(
        tx: &mut Tx<'_>,
        control: &Observation,
        payload: &OAuthObservation,
        progress: &OAuthCollectionProgress,
    ) -> Result<(), PostgresStoreError> {
        for traversal in &progress.completed_traversals {
            use tally_core::{OAuthDataset as D, OAuthProvider as P, OAuthScopeRole as R};
            let root = match (payload.provider, traversal.dataset, traversal.scope_role) {
                (P::Okta, D::ApplicationGrants | D::RefreshTokens, R::Application) => {
                    D::ApplicationRegistrations
                }
                (
                    P::Entra,
                    D::DelegatedGrants | D::AppRoleAssignments | D::UserSignIns,
                    R::Application,
                ) => D::ServicePrincipals,
                (P::GoogleWorkspace, D::UserGrants, R::Principal) => D::PrincipalTraversal,
                _ => return Err(invalid()),
            };
            let witnessed:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM oauth_snapshot_scopes WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND dataset=$4 AND scope_role='tenant' AND status='complete')")
                .bind(control.installation_id).bind(control.connector.instance_id).bind(progress.run_id).bind(name(root)?).fetch_one(&mut **tx).await?;
            if !witnessed {
                return Err(invalid());
            }
            sqlx::query("INSERT INTO oauth_inventory_snapshots(installation_id,connector_instance_id,scope_key,dataset,observed_at,received_at,status,examined,signature_version,window_start,window_end,parent_scope_key,parent_entity_key,run_id,provider,tenant_id,scope_role,scope_present,pages,matched,manifest_digest) SELECT DISTINCT ON(old.scope_key) old.installation_id,old.connector_instance_id,old.scope_key,old.dataset,$6,$7,'complete',0,old.signature_version,CASE WHEN old.window_start IS NOT NULL THEN $6-(old.window_end-old.window_start) END,CASE WHEN old.window_end IS NOT NULL THEN $6 END,old.parent_scope_key,old.parent_entity_key,$3,old.provider,old.tenant_id,old.scope_role,false,0,0,$8 FROM oauth_inventory_snapshots old WHERE old.installation_id=$1 AND old.connector_instance_id=$2 AND old.provider=$9 AND old.tenant_id=$10 AND old.dataset=$4 AND old.scope_role=$5 AND old.observed_at<$6 AND NOT EXISTS(SELECT 1 FROM oauth_snapshot_scopes current WHERE current.installation_id=old.installation_id AND current.connector_instance_id=old.connector_instance_id AND current.run_id=$3 AND current.scope_key=old.scope_key) ORDER BY old.scope_key,old.observed_at DESC ON CONFLICT DO NOTHING")
                .bind(control.installation_id).bind(control.connector.instance_id).bind(progress.run_id).bind(name(traversal.dataset)?).bind(name(traversal.scope_role)?).bind(control.observed_at).bind(control.received_at).bind(&progress.digest).bind(name(payload.provider)?).bind(&payload.tenant_id).execute(&mut **tx).await?;
        }
        Ok(())
    }

    /// Discard an expired acquisition checkpoint; published complete scopes remain available.
    /// # Errors
    /// Returns database or invalid collection state errors.
    pub async fn abandon_oauth_collection(
        &self,
        installation: Uuid,
        connector: Uuid,
    ) -> Result<(), PostgresStoreError> {
        let mut tx = self.pool().begin().await?;
        sqlx::query("UPDATE oauth_collection_runs SET status='incomplete',updated_at=now() WHERE installation_id=$1 AND connector_instance_id=$2 AND status='running'")
            .bind(installation).bind(connector).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM oauth_collection_outbox WHERE installation_id=$1 AND connector_instance_id=$2")
            .bind(installation).bind(connector).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }

    /// Only one bounded projected page survives a crash between acquisition and API admission.
    /// # Errors
    /// Returns database or invalid collection state errors.
    pub async fn oauth_pending_page(
        &self,
        installation: Uuid,
        connector: Uuid,
        cursor: &str,
    ) -> Result<Option<(Value, String)>, PostgresStoreError> {
        sqlx::query("DELETE FROM oauth_collection_outbox WHERE installation_id=$1 AND connector_instance_id=$2 AND (cursor_after=$3 OR expires_at<=now())")
            .bind(installation).bind(connector).bind(cursor).execute(self.pool()).await?;
        let row:Option<(Value,String,String)>=sqlx::query_as("SELECT projection,cursor_before,cursor_after FROM oauth_collection_outbox WHERE installation_id=$1 AND connector_instance_id=$2")
            .bind(installation).bind(connector).fetch_optional(self.pool()).await?;
        row.map(|(projection, before, after)| {
            if before == cursor {
                Ok((projection, after))
            } else {
                Err(invalid())
            }
        })
        .transpose()
    }
    /// # Errors
    /// Returns database or invalid collection state errors.
    pub async fn queue_oauth_page(
        &self,
        installation: Uuid,
        connector: Uuid,
        before: &str,
        after: &str,
        projection: &Value,
    ) -> Result<(), PostgresStoreError> {
        if before.len() > 65_536
            || after.len() > 65_536
            || serde_json::to_vec(projection)?.len() > 16_777_216
        {
            return Err(invalid());
        }
        // The durable outbox accepts only typed AI projections, never raw API bodies or a directory census.
        let page: tally_connectors::oauth::PagedCollection =
            serde_json::from_value(projection.clone())?;
        if page.pages.len() > 32
            || page.pages.iter().any(|p| {
                p.collection.records.len() > tally_core::SNAPSHOT_PAGE_SIZE
                    || p.collection.records.iter().any(|record| {
                        use tally_connectors::oauth::SourceRecord;
                        let app = match record {
                            SourceRecord::Application { app }
                            | SourceRecord::Grant { app, .. }
                            | SourceRecord::TokenMetadata { app, .. }
                            | SourceRecord::SignIn { app, .. } => app,
                        };
                        tally_connectors::oauth::identify(app).is_none()
                    })
            })
        {
            return Err(invalid());
        }
        let written: Option<bool>=sqlx::query_scalar("INSERT INTO oauth_collection_outbox(installation_id,connector_instance_id,cursor_before,cursor_after,projection,expires_at) VALUES($1,$2,$3,$4,$5,now()+interval '72 hours') ON CONFLICT(connector_instance_id) DO UPDATE SET expires_at=oauth_collection_outbox.expires_at WHERE oauth_collection_outbox.installation_id=EXCLUDED.installation_id AND oauth_collection_outbox.cursor_before=EXCLUDED.cursor_before AND oauth_collection_outbox.cursor_after=EXCLUDED.cursor_after AND oauth_collection_outbox.projection=EXCLUDED.projection RETURNING true")
            .bind(installation).bind(connector).bind(before).bind(after).bind(projection).fetch_optional(self.pool()).await?;
        if written.is_none() {
            return Err(invalid());
        }
        Ok(())
    }
}
