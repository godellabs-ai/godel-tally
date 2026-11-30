//! One current import contract: bounded pages with explicit scope roles and chained manifests.
use super::{
    BTreeSet, CollectedDataset, Collection, DateTime, Deserialize, Digest, Duration, OAuthDataset,
    OAuthEvidence, OAuthObservation, OAuthProvider, ObservationBatch, RedactionProof, Serialize,
    Sha256, SnapshotCollectionStatus, Utc, VendorImportConfig, VendorImportError,
    VendorImportOutcome, VendorImportStats, canonical_entra_ids, connector_type, identifier,
    invalid, key, observation, okta_origin, project_scopes,
};
use tally_core::{
    OAuthCollectionProgress, OAuthScopeRole, OAuthScopeTraversal, OAuthSnapshotPage,
    SNAPSHOT_PAGE_SIZE, SnapshotRunStatus, snapshot_digest,
};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScopePage {
    pub scope_role: OAuthScopeRole,
    pub page_number: u32,
    pub source_page_key: String,
    pub previous_digest: Option<String>,
    pub final_page: bool,
    pub collection: CollectedDataset,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PagedCollection {
    pub provider: OAuthProvider,
    pub tenant_id: String,
    pub observed_at: DateTime<Utc>,
    pub run_id: Uuid,
    pub sequence: u32,
    pub previous_digest: Option<String>,
    pub status: SnapshotRunStatus,
    pub completed_traversals: Vec<OAuthScopeTraversal>,
    pub pages: Vec<ScopePage>,
}

pub fn scope_role(provider: OAuthProvider, dataset: OAuthDataset, scope: &str) -> OAuthScopeRole {
    if scope == "unqueried" {
        OAuthScopeRole::Placeholder
    } else if scope == "tenant" {
        OAuthScopeRole::Tenant
    } else if provider == OAuthProvider::GoogleWorkspace && dataset == OAuthDataset::UserGrants {
        OAuthScopeRole::Principal
    } else {
        OAuthScopeRole::Application
    }
}
/// HMAC a provider, tenant, dataset and native scope using the installation key.
/// # Errors
/// Returns a serialization error when forming the scoped identity.
pub fn scope_key(
    config: &VendorImportConfig,
    provider: OAuthProvider,
    tenant: &str,
    dataset: OAuthDataset,
    scope: &str,
) -> Result<String, VendorImportError> {
    key(config, "oauth_scope", (provider, tenant, dataset, scope))
}
impl PagedCollection {
    /// A small export is a one-step run under the same paged protocol.
    pub fn single(collection: Collection) -> Self {
        let tenant = if collection.provider == OAuthProvider::Entra {
            Uuid::parse_str(&collection.tenant_id)
                .map_or_else(|_| collection.tenant_id.clone(), |id| id.to_string())
        } else {
            collection.tenant_id.clone()
        };
        let run_id = Uuid::new_v5(
            &Uuid::NAMESPACE_URL,
            format!(
                "tally-oauth:{:?}:{}:{}",
                collection.provider, tenant, collection.observed_at
            )
            .as_bytes(),
        );
        Self {
            provider: collection.provider,
            tenant_id: collection.tenant_id,
            observed_at: collection.observed_at,
            run_id,
            sequence: 0,
            previous_digest: None,
            status: SnapshotRunStatus::Complete,
            completed_traversals: vec![],
            pages: collection
                .datasets
                .into_iter()
                .map(|dataset| ScopePage {
                    scope_role: scope_role(collection.provider, dataset.dataset, &dataset.scope_id),
                    page_number: 0,
                    source_page_key: hex::encode(Sha256::digest(b"single-page")),
                    previous_digest: None,
                    final_page: true,
                    collection: dataset,
                })
                .collect(),
        }
    }
}

/// Project bounded scope pages; PostgreSQL checks their chain against previously admitted pages.
/// # Errors
/// Rejects malformed metadata, mismatched scopes or an invalid manifest before admission.
#[allow(clippy::too_many_lines)]
pub fn import_json(
    input: &[u8],
    provider: OAuthProvider,
    config: &VendorImportConfig,
) -> Result<VendorImportOutcome, VendorImportError> {
    if input.len() > crate::MAX_IMPORT_BYTES {
        return Err(VendorImportError::ImportTooLarge(input.len()));
    }
    let page: PagedCollection =
        serde_json::from_slice(input).map_err(|_| VendorImportError::MalformedRecord { row: 1 })?;
    if page.provider != provider
        || page.run_id.is_nil()
        || page.pages.len() > 32
        || !identifier(&page.tenant_id)
        || page.observed_at > config.received_at + Duration::minutes(5)
        || page.pages.iter().any(|p| {
            p.collection.records.len() > SNAPSHOT_PAGE_SIZE
                || p.scope_role
                    != scope_role(provider, p.collection.dataset, &p.collection.scope_id)
                || p.collection.dataset == OAuthDataset::CollectionProgress
        })
    {
        return Err(invalid());
    }
    let mut collection = Collection {
        provider,
        tenant_id: page.tenant_id.clone(),
        observed_at: page.observed_at,
        datasets: page.pages.iter().map(|p| p.collection.clone()).collect(),
    };
    canonical_entra_ids(&mut collection)?;
    if provider == OAuthProvider::Okta {
        collection.tenant_id = okta_origin(&collection.tenant_id).ok_or_else(invalid)?;
    }
    let mut observations = Vec::new();
    let mut scope_digests = Vec::new();
    let mut examined = 0_u64;
    let mut scopes = BTreeSet::new();
    for (source, dataset) in page.pages.iter().zip(&collection.datasets) {
        if !scopes.insert((dataset.dataset, &dataset.scope_id)) {
            return Err(invalid());
        }
        let projected = project_scopes(
            Collection {
                datasets: vec![dataset.clone()],
                ..collection.clone()
            },
            provider,
            config,
        )?;
        examined += projected.stats.records_read;
        let mut members = Vec::new();
        let mut snapshot_payload = None;
        for mut o in projected.batch.observations {
            let mut payload = o.oauth.take().ok_or_else(invalid)?;
            payload.collection_run_id = Some(page.run_id);
            if matches!(payload.evidence, OAuthEvidence::Snapshot(_)) {
                snapshot_payload = Some(payload);
            } else {
                members.push((
                    payload.entity_key.clone().ok_or_else(invalid)?,
                    snapshot_digest(&(o.observed_at, &payload))
                        .map_err(|_| VendorImportError::Serialization)?,
                ));
                observations.push(observation(
                    &collection,
                    dataset,
                    payload,
                    o.observed_at,
                    config,
                )?);
            }
        }
        members.sort();
        let mut payload = snapshot_payload.ok_or_else(invalid)?;
        let OAuthEvidence::Snapshot(snapshot) = payload.evidence else {
            return Err(invalid());
        };
        let mut evidence = OAuthSnapshotPage {
            run_id: page.run_id,
            scope_role: source.scope_role,
            page_number: source.page_number,
            source_page_key: source.source_page_key.clone(),
            previous_digest: source.previous_digest.clone(),
            digest: String::new(),
            final_page: source.final_page,
            snapshot,
        };
        evidence.digest = evidence
            .compute_digest(&payload.scope_key, &members)
            .map_err(|_| VendorImportError::Serialization)?;
        scope_digests.push((payload.scope_key.clone(), evidence.digest.clone()));
        payload.evidence = OAuthEvidence::SnapshotPage(evidence);
        observations.push(observation(
            &collection,
            dataset,
            payload,
            collection.observed_at,
            config,
        )?);
    }
    scope_digests.sort();
    let mut progress = OAuthCollectionProgress {
        run_id: page.run_id,
        sequence: page.sequence,
        previous_digest: page.previous_digest,
        digest: String::new(),
        status: page.status,
        scope_pages: u32::try_from(page.pages.len()).map_err(|_| invalid())?,
        placeholder_scopes: Vec::new(),
        completed_traversals: page.completed_traversals,
    };
    for dataset in [
        OAuthDataset::DelegatedGrants,
        OAuthDataset::AppRoleAssignments,
        OAuthDataset::ApplicationGrants,
        OAuthDataset::RefreshTokens,
        OAuthDataset::UserGrants,
        OAuthDataset::UserSignIns,
    ] {
        progress.placeholder_scopes.push(key(
            config,
            "oauth_scope",
            (provider, &collection.tenant_id, dataset, "unqueried"),
        )?);
    }
    progress.digest = progress
        .compute_digest(&scope_digests)
        .map_err(|_| VendorImportError::Serialization)?;
    let control = CollectedDataset {
        dataset: OAuthDataset::CollectionProgress,
        scope_id: "tenant".into(),
        status: SnapshotCollectionStatus::Complete,
        examined: 0,
        records: vec![],
        window_start: None,
        window_end: None,
    };
    let payload = OAuthObservation {
        collection_run_id: Some(page.run_id),
        parent_application: None,
        provider,
        tenant_id: collection.tenant_id.clone(),
        dataset: control.dataset,
        scope_key: key(
            config,
            "oauth_scope",
            (provider, &collection.tenant_id, control.dataset, "tenant"),
        )?,
        entity_key: None,
        application_key: None,
        application: None,
        evidence: OAuthEvidence::CollectionProgress(progress),
    };
    observations.push(observation(
        &collection,
        &control,
        payload,
        collection.observed_at,
        config,
    )?);
    let accepted = observations.len() as u64;
    Ok(VendorImportOutcome {
        batch: ObservationBatch::build(observations, config.checkpoint.clone())?,
        stats: VendorImportStats {
            records_read: examined,
            accepted,
            ignored: 0,
            rejected: 0,
        },
        redaction: RedactionProof {
            connector_type: connector_type(provider).into(),
            pseudonymization: "hmac_sha256_installation_key_v1".into(),
            discarded_fields: vec![
                "tokens, credentials, raw responses, unrelated applications and directory census"
                    .into(),
            ],
            source_bytes_retained: false,
        },
    })
}
