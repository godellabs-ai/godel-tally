//! Adapt the existing OAuth page admission rules to typed `SaaS` resources.
//! All state changes use the same inventory transaction and connector job/outbox lifecycle.
use crate::{PostgresStore, PostgresStoreError};
use chrono::{DateTime, Duration, Utc};
use serde_json::Value;
use sqlx::{Postgres, Transaction};
use tally_core::{
    Observation, SaasCollectionProgress, SaasInventoryEvidence as Evidence,
    SaasInventoryObservation as Payload, SaasSnapshotPage, SnapshotRunStatus, snapshot_digest,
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
    scope_kind: String,
    scope_id: String,
    signature_version: String,
    next_page: i64,
    digest: Option<String>,
    status: String,
}

// Validate exact record binding before any replay shortcut can admit immutable observations.
fn members(
    payload: &Payload,
    page: &SaasSnapshotPage,
    observations: &[&Observation],
) -> Result<Vec<(String, String, Uuid)>, PostgresStoreError> {
    let mut records = Vec::new();
    for o in observations {
        let p = o.saas_inventory.as_ref().ok_or_else(invalid)?;
        if p.scope_key == payload.scope_key
            && let Some(entity) = &p.entity_key
        {
            if p.dataset != payload.dataset
                || p.scope_kind != payload.scope_kind
                || p.scope_id != payload.scope_id
            {
                return Err(invalid());
            }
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
        .map(|(k, d, _)| (k.clone(), d.clone()))
        .collect();
    if records
        .iter()
        .map(|(k, _, _)| k)
        .ne(page.snapshot.entity_keys.iter())
        || page.compute_digest(&payload.scope_key, &manifest)? != page.digest
    {
        return Err(invalid());
    }
    Ok(records)
}
impl PostgresStore {
    /// # Errors
    /// Returns database errors while reading the last admitted scope checkpoint.
    pub async fn saas_scope_progress(
        &self,
        installation: Uuid,
        connector: Uuid,
        run: Uuid,
        scope: &str,
    ) -> Result<Option<(i64, Option<String>, String)>, PostgresStoreError> {
        Ok(sqlx::query_as("SELECT next_page,digest,status FROM saas_snapshot_scopes WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND scope_key=$4").bind(installation).bind(connector).bind(run).bind(scope).fetch_optional(self.pool()).await?)
    }
    /// Reject repeated members across freshly acquired pages before queuing the outbox.
    /// Exact outbox replay is handled before acquisition and never calls this check.
    /// # Errors
    /// Returns database or serialization errors.
    pub async fn saas_members_seen(
        &self,
        observations: &[Observation],
    ) -> Result<bool, PostgresStoreError> {
        let mut members = Vec::new();
        for o in observations {
            if let Some(p) = &o.saas_inventory
                && let Some(entity) = &p.entity_key
            {
                members.push(serde_json::json!({"installation_id":o.installation_id,"connector_instance_id":o.connector.instance_id,"run_id":p.collection_run_id,"scope_key":p.scope_key,"entity_key":entity}));
            }
        }
        if members.is_empty() {
            return Ok(false);
        }
        Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM jsonb_to_recordset($1) AS candidate(installation_id uuid,connector_instance_id uuid,run_id uuid,scope_key text,entity_key text) JOIN saas_snapshot_members m USING(installation_id,connector_instance_id,run_id,scope_key,entity_key))").bind(serde_json::json!(members)).fetch_one(self.pool()).await?)
    }

    pub(super) async fn record_saas_pages(
        tx: &mut Tx<'_>,
        observations: &[&Observation],
    ) -> Result<(), PostgresStoreError> {
        let controls: Vec<_> = observations
            .iter()
            .filter_map(|o| {
                let p = o.saas_inventory.as_ref()?;
                if let Evidence::CollectionProgress(progress) = &p.evidence {
                    Some((o, p, progress))
                } else {
                    None
                }
            })
            .collect();
        let [(control, payload, progress)] = controls.as_slice() else {
            return Err(invalid());
        };
        let installation = control.installation_id;
        let connector = control.connector.instance_id;
        let run_id = payload.collection_run_id;
        let mut pages = Vec::new();
        let mut manifests = Vec::new();
        for o in observations {
            let p = o.saas_inventory.as_ref().ok_or_else(invalid)?;
            if o.installation_id != installation
                || o.connector.instance_id != connector
                || p.provider != payload.provider
                || p.tenant_id != payload.tenant_id
                || p.collection_run_id != run_id
                || o.observed_at != control.observed_at
                || !p.valid_for(o)
            {
                return Err(invalid());
            }
            if let Evidence::SnapshotPage(page) = &p.evidence {
                let records = members(p, page, observations)?;
                manifests.push((p.scope_key.clone(), page.digest.clone()));
                pages.push((p, page, records));
            }
        }
        manifests.sort();
        if manifests.len() != progress.scope_pages as usize
            || manifests.windows(2).any(|w| w[0].0 == w[1].0)
            || progress.compute_digest(&manifests)? != progress.digest
            || observations
                .iter()
                .filter_map(|o| o.saas_inventory.as_ref())
                .any(|p| {
                    p.entity_key.is_some() && !manifests.iter().any(|(s, _)| s == &p.scope_key)
                })
        {
            return Err(invalid());
        }
        sqlx::query("INSERT INTO saas_collection_runs(installation_id,connector_instance_id,run_id,provider,tenant_id,observed_at,status,received_at,updated_at,expires_at) VALUES($1,$2,$3,$4,$5,$6,'running',$7,$7,$8) ON CONFLICT DO NOTHING")
            .bind(installation).bind(connector).bind(run_id).bind(name(payload.provider)?).bind(&payload.tenant_id).bind(control.observed_at).bind(control.received_at).bind(control.received_at+Duration::hours(72)).execute(&mut **tx).await?;
        let run:Run=sqlx::query_as("SELECT provider,tenant_id,observed_at,next_sequence,digest,status,expires_at FROM saas_collection_runs WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 FOR UPDATE")
            .bind(installation).bind(connector).bind(run_id).fetch_one(&mut **tx).await?;
        if run.provider != name(payload.provider)?
            || run.tenant_id != payload.tenant_id
            || run.observed_at.timestamp_micros() != control.observed_at.timestamp_micros()
        {
            return Err(invalid());
        }
        if i64::from(progress.sequence) < run.next_sequence {
            let prior:Option<String>=sqlx::query_scalar("SELECT digest FROM saas_collection_steps WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND sequence=$4").bind(installation).bind(connector).bind(run_id).bind(i64::from(progress.sequence)).fetch_optional(&mut **tx).await?;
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
        for (p, page, records) in pages {
            Self::record_saas_page(tx, control, p, page, &records).await?;
        }
        if progress.status == SnapshotRunStatus::Complete {
            let unfinished:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM saas_snapshot_scopes WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND status='collecting')").bind(installation).bind(connector).bind(run_id).fetch_one(&mut **tx).await?;
            if unfinished {
                return Err(invalid());
            }
            Self::retire_saas_scopes(tx, control, payload, progress).await?;
        }
        sqlx::query("INSERT INTO saas_collection_steps(installation_id,connector_instance_id,run_id,sequence,digest) VALUES($1,$2,$3,$4,$5)").bind(installation).bind(connector).bind(run_id).bind(i64::from(progress.sequence)).bind(&progress.digest).execute(&mut **tx).await?;
        sqlx::query("UPDATE saas_collection_runs SET next_sequence=next_sequence+1,digest=$4,status=$5,updated_at=GREATEST(updated_at,$6) WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3").bind(installation).bind(connector).bind(run_id).bind(&progress.digest).bind(name(progress.status)?).bind(control.received_at).execute(&mut **tx).await?;
        sqlx::query("INSERT INTO identity_replay_jobs(installation_id) VALUES($1) ON CONFLICT(installation_id) DO UPDATE SET requested_generation=identity_replay_jobs.requested_generation+1,updated_at=now()").bind(installation).execute(&mut **tx).await?;
        Ok(())
    }
    async fn record_saas_page(
        tx: &mut Tx<'_>,
        control: &Observation,
        p: &Payload,
        page: &SaasSnapshotPage,
        records: &[(String, String, Uuid)],
    ) -> Result<(), PostgresStoreError> {
        let installation = control.installation_id;
        let connector = control.connector.instance_id;
        let run = p.collection_run_id;
        let scope = &p.scope_key;
        let snap = &page.snapshot;
        sqlx::query("INSERT INTO saas_snapshot_scopes(installation_id,connector_instance_id,run_id,scope_key,dataset,scope_kind,scope_id,signature_version) VALUES($1,$2,$3,$4,$5,$6,$7,$8) ON CONFLICT DO NOTHING")
            .bind(installation).bind(connector).bind(run).bind(scope).bind(name(p.dataset)?).bind(name(p.scope_kind)?).bind(&p.scope_id).bind(&snap.signature_version).execute(&mut **tx).await?;
        let prior:StoredScope=sqlx::query_as("SELECT dataset,scope_kind,scope_id,signature_version,next_page,digest,status FROM saas_snapshot_scopes WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND scope_key=$4 FOR UPDATE").bind(installation).bind(connector).bind(run).bind(scope).fetch_one(&mut **tx).await?;
        if prior.dataset != name(p.dataset)?
            || prior.scope_kind != name(p.scope_kind)?
            || prior.scope_id != p.scope_id
            || prior.signature_version != snap.signature_version
            || prior.status != "collecting"
            || prior.next_page != i64::from(page.page_number)
            || prior.digest != page.previous_digest
        {
            return Err(invalid());
        }
        let mut added = 0_i64;
        for (entity, digest, observation) in records {
            let inserted:Option<bool>=sqlx::query_scalar("INSERT INTO saas_snapshot_members(installation_id,connector_instance_id,run_id,scope_key,entity_key,digest,observation_id) VALUES($1,$2,$3,$4,$5,$6,$7) ON CONFLICT(installation_id,connector_instance_id,run_id,scope_key,entity_key) DO UPDATE SET digest=saas_snapshot_members.digest WHERE saas_snapshot_members.digest=EXCLUDED.digest AND saas_snapshot_members.observation_id=EXCLUDED.observation_id RETURNING xmax=0")
                .bind(installation).bind(connector).bind(run).bind(scope).bind(entity).bind(digest).bind(observation).fetch_optional(&mut **tx).await?;
            match inserted {
                Some(true) => added += 1,
                Some(false) => (),
                None => return Err(invalid()),
            }
        }
        sqlx::query("INSERT INTO saas_snapshot_pages(installation_id,connector_instance_id,run_id,scope_key,page_number,source_page_key,digest) VALUES($1,$2,$3,$4,$5,$6,$7)").bind(installation).bind(connector).bind(run).bind(scope).bind(i64::from(page.page_number)).bind(&page.source_page_key).bind(&page.digest).execute(&mut **tx).await?;
        sqlx::query("UPDATE saas_snapshot_scopes SET next_page=next_page+1,digest=$5,examined=examined+$6,matched=matched+$7,status=$8 WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND scope_key=$4").bind(installation).bind(connector).bind(run).bind(scope).bind(&page.digest).bind(i64::from(snap.examined)).bind(added).bind(if page.final_page{name(snap.status)?}else{"collecting".into()}).execute(&mut **tx).await?;
        if page.final_page {
            Self::publish_saas_scope(tx, installation, connector, run, scope, control.received_at)
                .await?;
        }
        Ok(())
    }
    async fn publish_saas_scope(
        tx: &mut Tx<'_>,
        installation: Uuid,
        connector: Uuid,
        run: Uuid,
        scope: &str,
        received: DateTime<Utc>,
    ) -> Result<(), PostgresStoreError> {
        let inserted:Option<bool>=sqlx::query_scalar("INSERT INTO saas_inventory_snapshots(installation_id,connector_instance_id,scope_key,dataset,scope_kind,scope_id,observed_at,received_at,status,examined,matched,signature_version,run_id,provider,tenant_id,pages,manifest_digest) SELECT s.installation_id,s.connector_instance_id,s.scope_key,s.dataset,s.scope_kind,s.scope_id,r.observed_at,$5,s.status,s.examined,CASE WHEN s.status='complete' THEN s.matched ELSE 0 END,s.signature_version,s.run_id,r.provider,r.tenant_id,s.next_page,s.digest FROM saas_snapshot_scopes s JOIN saas_collection_runs r USING(installation_id,connector_instance_id,run_id) WHERE s.installation_id=$1 AND s.connector_instance_id=$2 AND s.run_id=$3 AND s.scope_key=$4 ON CONFLICT(installation_id,connector_instance_id,scope_key,observed_at) DO UPDATE SET received_at=LEAST(saas_inventory_snapshots.received_at,EXCLUDED.received_at) WHERE saas_inventory_snapshots.run_id=EXCLUDED.run_id AND saas_inventory_snapshots.manifest_digest=EXCLUDED.manifest_digest RETURNING xmax=0")
            .bind(installation).bind(connector).bind(run).bind(scope).bind(received).fetch_optional(&mut **tx).await?;
        if inserted.is_none() {
            return Err(invalid());
        }
        sqlx::query("INSERT INTO saas_inventory_members(installation_id,connector_instance_id,scope_key,observed_at,entity_key) SELECT m.installation_id,m.connector_instance_id,m.scope_key,r.observed_at,m.entity_key FROM saas_snapshot_members m JOIN saas_collection_runs r USING(installation_id,connector_instance_id,run_id) JOIN saas_snapshot_scopes s USING(installation_id,connector_instance_id,run_id,scope_key) WHERE m.installation_id=$1 AND m.connector_instance_id=$2 AND m.run_id=$3 AND m.scope_key=$4 AND s.status='complete' ON CONFLICT DO NOTHING")
            .bind(installation).bind(connector).bind(run).bind(scope).execute(&mut **tx).await?;
        Ok(())
    }
    async fn retire_saas_scopes(
        tx: &mut Tx<'_>,
        control: &Observation,
        p: &Payload,
        progress: &SaasCollectionProgress,
    ) -> Result<(), PostgresStoreError> {
        use tally_core::{
            SaasInventoryDataset as D, SaasInventoryProvider as P, SaasInventoryScopeKind as K,
        };
        for traversal in &progress.completed_traversals {
            let root = match (p.provider, traversal.dataset, traversal.scope_kind) {
                (P::Teams, D::Applications, K::Group) => D::GroupTraversal,
                (P::Teams, D::Applications, K::User) => D::UserTraversal,
                _ => return Err(invalid()),
            };
            let witnessed:bool=sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM saas_snapshot_scopes WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND dataset=$4 AND scope_kind='tenant' AND status='complete')").bind(control.installation_id).bind(control.connector.instance_id).bind(p.collection_run_id).bind(name(root)?).fetch_one(&mut **tx).await?;
            if !witnessed {
                return Err(invalid());
            }
            sqlx::query("INSERT INTO saas_inventory_snapshots(installation_id,connector_instance_id,scope_key,dataset,scope_kind,scope_id,observed_at,received_at,status,examined,matched,signature_version,run_id,provider,tenant_id,scope_present,pages,manifest_digest) SELECT DISTINCT ON(old.scope_key) old.installation_id,old.connector_instance_id,old.scope_key,old.dataset,old.scope_kind,old.scope_id,$6,$7,'complete',0,0,old.signature_version,$3,old.provider,old.tenant_id,false,0,$8 FROM saas_inventory_snapshots old WHERE old.installation_id=$1 AND old.connector_instance_id=$2 AND old.provider=$9 AND old.tenant_id=$10 AND old.dataset=$4 AND old.scope_kind=$5 AND old.observed_at<$6 AND NOT EXISTS(SELECT 1 FROM saas_snapshot_scopes current WHERE current.installation_id=old.installation_id AND current.connector_instance_id=old.connector_instance_id AND current.run_id=$3 AND current.scope_key=old.scope_key) ORDER BY old.scope_key,old.observed_at DESC ON CONFLICT DO NOTHING")
                .bind(control.installation_id).bind(control.connector.instance_id).bind(p.collection_run_id).bind(name(traversal.dataset)?).bind(name(traversal.scope_kind)?).bind(control.observed_at).bind(control.received_at).bind(&progress.digest).bind(name(p.provider)?).bind(&p.tenant_id).execute(&mut **tx).await?;
        }
        Ok(())
    }
    /// # Errors
    /// Returns database errors while checking the committed result for a single inventory run.
    pub async fn saas_run_complete(
        &self,
        installation: Uuid,
        connector: Uuid,
        run: Uuid,
    ) -> Result<bool, PostgresStoreError> {
        Ok(sqlx::query_scalar(
            "SELECT r.status = 'complete' AND NOT EXISTS (
                SELECT 1 FROM saas_snapshot_scopes s
                WHERE s.installation_id = r.installation_id AND s.connector_instance_id = r.connector_instance_id
                  AND s.run_id = r.run_id AND s.status <> 'complete'
            ) FROM saas_collection_runs r
            WHERE r.installation_id = $1 AND r.connector_instance_id = $2 AND r.run_id = $3"
        ).bind(installation).bind(connector).bind(run).fetch_one(self.pool()).await?)
    }

    /// # Errors
    /// Returns a database error. Only an exact durable checkpoint may resume a run.
    pub async fn saas_run_resumable(
        &self,
        installation: Uuid,
        connector: Uuid,
        run: Uuid,
        sequence: u32,
        digest: Option<&str>,
    ) -> Result<bool, PostgresStoreError> {
        Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM saas_collection_runs WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND status='running' AND expires_at>now() AND next_sequence=$4 AND digest IS NOT DISTINCT FROM $5)").bind(installation).bind(connector).bind(run).bind(i64::from(sequence)).bind(digest).fetch_one(self.pool()).await?)
    }
    /// # Errors
    /// Returns a database error; no raw provider URL is retained.
    pub async fn saas_source_page_seen(
        &self,
        installation: Uuid,
        connector: Uuid,
        run: Uuid,
        scope: &str,
        page: &str,
    ) -> Result<bool, PostgresStoreError> {
        Ok(sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM saas_snapshot_pages WHERE installation_id=$1 AND connector_instance_id=$2 AND run_id=$3 AND scope_key=$4 AND source_page_key=$5)").bind(installation).bind(connector).bind(run).bind(scope).bind(page).fetch_one(self.pool()).await?)
    }
    /// # Errors
    /// Returns database errors. Published complete membership survives abandonment.
    pub async fn abandon_saas_collection(
        &self,
        installation: Uuid,
        connector: Uuid,
    ) -> Result<(), PostgresStoreError> {
        let mut tx = self.pool().begin().await?;
        sqlx::query("UPDATE saas_collection_runs SET status='incomplete',updated_at=now() WHERE installation_id=$1 AND connector_instance_id=$2 AND status='running'").bind(installation).bind(connector).execute(&mut *tx).await?;
        sqlx::query("DELETE FROM saas_collection_outbox WHERE installation_id=$1 AND connector_instance_id=$2").bind(installation).bind(connector).execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(())
    }
    /// # Errors
    /// Returns database or checkpoint mismatch errors.
    pub async fn saas_pending_page(
        &self,
        installation: Uuid,
        connector: Uuid,
        cursor: &str,
    ) -> Result<Option<(Value, String)>, PostgresStoreError> {
        sqlx::query("DELETE FROM saas_collection_outbox WHERE installation_id=$1 AND connector_instance_id=$2 AND (cursor_after=$3 OR expires_at<=now())").bind(installation).bind(connector).bind(cursor).execute(self.pool()).await?;
        let row:Option<(Value,String,String)>=sqlx::query_as("SELECT projection,cursor_before,cursor_after FROM saas_collection_outbox WHERE installation_id=$1 AND connector_instance_id=$2").bind(installation).bind(connector).fetch_optional(self.pool()).await?;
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
    /// Returns database or invalid projection errors. Only bounded typed AI metadata is queued.
    pub async fn queue_saas_page(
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
        let page: tally_connectors::saas_inventory::PagedCollection =
            serde_json::from_value(projection.clone())?;
        if page.pages.len() > 32
            || page.pages.iter().any(|p| {
                p.records.len() > tally_core::SNAPSHOT_PAGE_SIZE
                    || p.records
                        .iter()
                        .any(|r| tally_connectors::saas_inventory::identify(r.app()).is_none())
            })
        {
            return Err(invalid());
        }
        let identity = self.get_or_create_installation_identity().await?;
        if identity.installation_id != installation {
            return Err(invalid());
        }
        tally_connectors::saas_inventory::import_json(
            &serde_json::to_vec(&page)?,
            page.provider,
            &tally_connectors::VendorImportConfig {
                installation_id: installation,
                connector_instance_id: connector,
                implementation_version: env!("CARGO_PKG_VERSION").into(),
                source_lineage_id: None,
                received_at: Utc::now(),
                checkpoint: tally_connectors::Cursor(after.into()),
                pseudonymization_key: tally_connectors::PseudonymizationKey::new(
                    identity.pseudonymization_key(),
                )
                .map_err(|_| invalid())?,
            },
        )
        .map_err(|_| invalid())?;
        let written:Option<bool>=sqlx::query_scalar("INSERT INTO saas_collection_outbox(installation_id,connector_instance_id,cursor_before,cursor_after,projection,expires_at) VALUES($1,$2,$3,$4,$5,now()+interval '72 hours') ON CONFLICT(connector_instance_id) DO UPDATE SET expires_at=saas_collection_outbox.expires_at WHERE saas_collection_outbox.installation_id=EXCLUDED.installation_id AND saas_collection_outbox.cursor_before=EXCLUDED.cursor_before AND saas_collection_outbox.cursor_after=EXCLUDED.cursor_after AND saas_collection_outbox.projection=EXCLUDED.projection RETURNING true").bind(installation).bind(connector).bind(before).bind(after).bind(projection).fetch_optional(self.pool()).await?;
        if written.is_none() {
            return Err(invalid());
        }
        Ok(())
    }
}
