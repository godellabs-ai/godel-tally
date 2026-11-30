//! Resumable OAuth collection in the existing leased job and authenticated import pipeline.
mod entra;
mod google;
#[cfg(test)]
mod native_tests;
mod okta;
#[cfg(test)]
mod scale_tests;
#[cfg(test)]
pub(crate) mod testing;
use crate::{JobCredentials, PreparedJob, VendorAdapter};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tally_connectors::{
    Cursor, PseudonymizationKey, VendorImportConfig,
    oauth::{self, CollectedDataset, PagedCollection, ScopePage, SourceApplication},
};
use tally_core::{
    OAuthDataset as Dataset, OAuthEvidence, OAuthProvider as Provider, OAuthScopeRole,
    OAuthScopeTraversal, SnapshotCollectionStatus as Status, SnapshotRunStatus,
};
use tally_store_postgres::{LeasedConnectorJob, PostgresStore};
use uuid::Uuid;

const PREFIX: &str = "oauth-page:";
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RunCursor {
    provider: Provider,
    signature_version: String,
    configuration_digest: String,
    tenant: String,
    run_id: Uuid,
    observed_at: DateTime<Utc>,
    sequence: u32,
    previous_digest: Option<String>,
    done: bool,
    state: SourceCursor,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(
    tag = "provider",
    content = "cursor",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum SourceCursor {
    Entra(AppCursor),
    Okta(AppCursor),
    GoogleWorkspace(google::GoogleCursor),
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum AppPhase {
    Registrations,
    Applications,
    Grants,
    Roles,
    Tokens,
    SignIns,
    Finish,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AppCursor {
    phase: AppPhase,
    next_apps: Option<String>,
    next_metadata: Option<String>,
    metadata_offset: usize,
    metadata_digest: Option<String>,
    apps: Vec<SourceApplication>,
    index: usize,
    applications_status: Status,
    matched: u64,
}
impl AppCursor {
    fn new(provider: Provider) -> Self {
        Self {
            phase: if provider == Provider::Entra {
                AppPhase::Registrations
            } else {
                AppPhase::Applications
            },
            next_apps: None,
            next_metadata: None,
            metadata_offset: 0,
            metadata_digest: None,
            apps: vec![],
            index: 0,
            applications_status: Status::Complete,
            matched: 0,
        }
    }
    fn next_application(&mut self) {
        self.next_metadata = None;
        self.metadata_offset = 0;
        self.metadata_digest = None;
        self.index += 1;
        if self.index < self.apps.len() {
            self.phase = AppPhase::Grants;
        } else {
            self.apps.clear();
            self.index = 0;
            self.phase = if self.next_apps.is_some() {
                AppPhase::Applications
            } else {
                AppPhase::Finish
            };
        }
    }
}
impl RunCursor {
    fn new(provider: Provider, tenant: &str) -> Self {
        Self {
            provider,
            signature_version: oauth::signature_version().into(),
            configuration_digest: String::new(),
            tenant: tenant.into(),
            run_id: Uuid::now_v7(),
            observed_at: Utc::now(),
            sequence: 0,
            previous_digest: None,
            done: false,
            state: match provider {
                Provider::Entra => SourceCursor::Entra(AppCursor::new(provider)),
                Provider::Okta => SourceCursor::Okta(AppCursor::new(provider)),
                Provider::GoogleWorkspace => {
                    SourceCursor::GoogleWorkspace(google::GoogleCursor::default())
                }
            },
        }
    }
    fn encode(&self) -> Result<String> {
        let encoded = format!(
            "{PREFIX}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(self)?)
        );
        ensure!(encoded.len() <= 65_536, "OAuth checkpoint bound");
        Ok(encoded)
    }
    fn decode(value: &str) -> Result<Option<Self>> {
        let Some(value) = value.strip_prefix(PREFIX) else {
            return Ok(None);
        };
        ensure!(value.len() <= 65_536, "OAuth checkpoint bound");
        let cursor: Self = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(value)?)?;
        ensure!(
            !cursor.run_id.is_nil() && cursor.sequence <= tally_core::SNAPSHOT_MAX_RUN_STEPS,
            "OAuth checkpoint identity"
        );
        Ok(Some(cursor))
    }
}
pub(crate) fn cursor_has_more(value: &str) -> bool {
    RunCursor::decode(value)
        .ok()
        .flatten()
        .is_some_and(|cursor| !cursor.done)
}

pub(super) struct Session<'a> {
    store: &'a PostgresStore,
    config: VendorImportConfig,
    cursor: RunCursor,
    collection: PagedCollection,
}
impl Session<'_> {
    fn key(&self, dataset: Dataset, scope: &str) -> Result<String> {
        Ok(oauth::scope_key(
            &self.config,
            self.cursor.provider,
            &self.cursor.tenant,
            dataset,
            scope,
        )?)
    }
    async fn known(&self, dataset: Dataset, scope: &str) -> Result<bool> {
        Ok(self
            .store
            .oauth_scope_known(
                self.config.installation_id,
                self.config.connector_instance_id,
                &self.key(dataset, scope)?,
            )
            .await?)
    }
    async fn finished_scope(&self, dataset: Dataset, scope: &str) -> Result<bool> {
        Ok(self
            .store
            .oauth_scope_progress(
                self.config.installation_id,
                self.config.connector_instance_id,
                self.cursor.run_id,
                &self.key(dataset, scope)?,
            )
            .await?
            .is_some_and(|(_, _, status)| status != "collecting"))
    }
    async fn add(
        &mut self,
        dataset: CollectedDataset,
        final_page: bool,
        source_page: &str,
    ) -> Result<()> {
        if self.collection.status == SnapshotRunStatus::Incomplete {
            return Ok(());
        }
        let source_page_key = tally_core::snapshot_digest(&source_page)?;
        if self
            .store
            .oauth_source_page_seen(
                self.config.installation_id,
                self.config.connector_instance_id,
                self.cursor.run_id,
                &self.key(dataset.dataset, &dataset.scope_id)?,
                &source_page_key,
            )
            .await?
        {
            // A provider cycle invalidates the remaining traversal. Prior complete scopes survive.
            self.collection.pages.clear();
            self.collection.completed_traversals.clear();
            self.collection.status = SnapshotRunStatus::Incomplete;
            self.cursor.done = true;
            return Ok(());
        }
        let progress = self
            .store
            .oauth_scope_progress(
                self.config.installation_id,
                self.config.connector_instance_id,
                self.cursor.run_id,
                &self.key(dataset.dataset, &dataset.scope_id)?,
            )
            .await?;
        let (page_number, previous_digest, status) =
            progress.unwrap_or((0, None, "collecting".into()));
        ensure!(status == "collecting", "OAuth scope already finalized");
        self.collection.pages.push(ScopePage {
            scope_role: oauth::scope_role(self.cursor.provider, dataset.dataset, &dataset.scope_id),
            page_number: u32::try_from(page_number)?,
            source_page_key,
            previous_digest,
            final_page,
            collection: dataset,
        });
        Ok(())
    }
    fn dataset(&self, kind: Dataset, scope: &str, status: Status) -> CollectedDataset {
        crate::oauth::dataset(kind, scope, status, self.cursor.observed_at, 86400)
    }
    fn traversal(&mut self, dataset: Dataset, scope_role: OAuthScopeRole) {
        self.collection
            .completed_traversals
            .push(OAuthScopeTraversal {
                dataset,
                scope_role,
            });
    }
}

/// A queued page is replayed without re-fetching credentials or changing vendor data.
#[allow(clippy::too_many_lines)]
pub(crate) async fn prepare(
    store: &PostgresStore,
    credentials: &JobCredentials,
    client: &reqwest::Client,
    job: &LeasedConnectorJob,
    provider: Provider,
    tenant: &str,
) -> Result<PreparedJob> {
    ensure!(
        job.connector_type == oauth::connector_type(provider),
        "OAuth source type"
    );
    let identity = store.get_or_create_installation_identity().await?;
    let before = store
        .connector_cursor(job.connector_instance_id)
        .await?
        .unwrap_or_default();
    let configuration_digest = tally_core::snapshot_digest(&job.config_refs)?;
    let mut config = VendorImportConfig {
        installation_id: identity.installation_id,
        connector_instance_id: job.connector_instance_id,
        implementation_version: env!("CARGO_PKG_VERSION").into(),
        source_lineage_id: Some(format!("oauth:{}", oauth::provider_name(provider))),
        received_at: Utc::now(),
        checkpoint: Cursor(String::new()),
        pseudonymization_key: PseudonymizationKey::new(identity.pseudonymization_key())?,
    };
    if let Some((projection, after)) = store
        .oauth_pending_page(identity.installation_id, job.connector_instance_id, &before)
        .await?
    {
        let page: PagedCollection = serde_json::from_value(projection)?;
        ensure!(
            page.provider == provider && page.tenant_id == tenant,
            "OAuth queued source mismatch"
        );
        if Utc::now() - page.observed_at < Duration::hours(71)
            && RunCursor::decode(&after)?.is_some_and(|c| {
                c.signature_version == oauth::signature_version()
                    && c.configuration_digest == configuration_digest
            })
        {
            config.checkpoint = Cursor(after);
            return prepared(&serde_json::to_vec(&page)?, provider, &config);
        }
        store
            .abandon_oauth_collection(identity.installation_id, job.connector_instance_id)
            .await?;
    }
    let mut cursor = match RunCursor::decode(&before)? {
        Some(cursor)
            if !cursor.done
                && Utc::now() - cursor.observed_at < Duration::hours(71)
                && cursor.signature_version == oauth::signature_version()
                && cursor.configuration_digest == configuration_digest =>
        {
            ensure!(
                cursor.provider == provider && cursor.tenant == tenant,
                "OAuth checkpoint source mismatch"
            );
            if store
                .oauth_run_resumable(
                    identity.installation_id,
                    job.connector_instance_id,
                    cursor.run_id,
                    cursor.sequence,
                    cursor.previous_digest.as_deref(),
                )
                .await?
            {
                cursor
            } else {
                store
                    .abandon_oauth_collection(identity.installation_id, job.connector_instance_id)
                    .await?;
                RunCursor::new(provider, tenant)
            }
        }
        _ => {
            store
                .abandon_oauth_collection(identity.installation_id, job.connector_instance_id)
                .await?;
            RunCursor::new(provider, tenant)
        }
    };
    cursor.configuration_digest = configuration_digest;
    let collection = PagedCollection {
        provider,
        tenant_id: tenant.into(),
        observed_at: cursor.observed_at,
        run_id: cursor.run_id,
        sequence: cursor.sequence,
        previous_digest: cursor.previous_digest.clone(),
        status: SnapshotRunStatus::Running,
        completed_traversals: vec![],
        pages: vec![],
    };
    let mut session = Session {
        store,
        config: config.clone(),
        cursor,
        collection,
    };
    if Utc::now() - session.cursor.observed_at > Duration::hours(71)
        || session.cursor.sequence >= tally_core::SNAPSHOT_MAX_RUN_STEPS - 1
    {
        session.cursor.done = true;
        session.collection.status = SnapshotRunStatus::Incomplete;
    } else {
        match provider {
            Provider::Entra => entra::step(&mut session, credentials, client, job).await?,
            Provider::Okta => okta::step(&mut session, credentials, client).await?,
            Provider::GoogleWorkspace => google::step(&mut session, credentials, client).await?,
        }
        if session.cursor.done && session.collection.status == SnapshotRunStatus::Running {
            session.collection.status = SnapshotRunStatus::Complete;
        }
    }
    if session.cursor.encode().is_err() {
        session.cursor.done = true;
        session.collection.status = SnapshotRunStatus::Incomplete;
        session.collection.pages.clear();
        session.collection.completed_traversals.clear();
    }
    if session.cursor.done {
        session.cursor.state = RunCursor::new(provider, tenant).state;
    }
    let (input, outcome) = project_step(&mut session).await?;
    let progress = outcome
        .batch
        .observations
        .iter()
        .find_map(|o| match &o.oauth.as_ref()?.evidence {
            OAuthEvidence::CollectionProgress(p) => Some(p),
            _ => None,
        })
        .context("OAuth collection manifest")?;
    session.cursor.previous_digest = Some(progress.digest.clone());
    session.cursor.sequence += 1;
    config.checkpoint = Cursor(session.cursor.encode()?);
    store
        .queue_oauth_page(
            identity.installation_id,
            job.connector_instance_id,
            &before,
            &config.checkpoint.0,
            &serde_json::to_value(&session.collection)?,
        )
        .await?;
    prepared(&input, provider, &config)
}
/// Persist a failed attempt even when a provider returns malformed metadata; do not retry the
/// same poisoned page forever or publish any of its partially parsed records.
async fn project_step(
    session: &mut Session<'_>,
) -> Result<(Vec<u8>, tally_connectors::VendorImportOutcome)> {
    let mut input = serde_json::to_vec(&session.collection)?;
    let projected = if input.len() <= 16_777_216 {
        oauth::import_json(&input, session.cursor.provider, &session.config)
    } else {
        Err(tally_connectors::VendorImportError::ImportTooLarge(
            input.len(),
        ))
    };
    let outcome = if let Ok(outcome) = projected {
        if session
            .store
            .oauth_member_conflicts(&outcome.batch.observations)
            .await?
        {
            None
        } else {
            Some(outcome)
        }
    } else {
        None
    };
    let outcome = if let Some(outcome) = outcome {
        outcome
    } else {
        session.cursor.done = true;
        session.cursor.state =
            RunCursor::new(session.cursor.provider, &session.cursor.tenant).state;
        session.collection.status = SnapshotRunStatus::Incomplete;
        session.collection.pages.clear();
        session.collection.completed_traversals.clear();
        input = serde_json::to_vec(&session.collection)?;
        oauth::import_json(&input, session.cursor.provider, &session.config)?
    };
    Ok((input, outcome))
}

fn prepared(input: &[u8], provider: Provider, config: &VendorImportConfig) -> Result<PreparedJob> {
    let outcome = oauth::import_json(input, provider, config)?;
    Ok(PreparedJob::Source {
        descriptor: oauth::descriptor(provider),
        adapter: match provider {
            Provider::Entra => VendorAdapter::EntraOAuth,
            Provider::Okta => VendorAdapter::OktaOAuth,
            Provider::GoogleWorkspace => VendorAdapter::GoogleWorkspaceOAuth,
        },
        input: input.to_vec(),
        checkpoint: config.checkpoint.0.clone(),
        source_lineage_id: config.source_lineage_id.clone().context("OAuth lineage")?,
        expected_canonical_digest: outcome.batch.receipt.canonical_digest,
        cloud: None,
        casb_account_id: None,
    })
}

fn scoped_url(origin: &str, path: &str, next: Option<&str>) -> Result<reqwest::Url> {
    let base = reqwest::Url::parse(origin)?;
    let url = next
        .map(reqwest::Url::parse)
        .transpose()?
        .unwrap_or(base.join(path)?);
    ensure!(
        url.origin() == base.origin()
            && url.path() == path
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
            && url.as_str().len() <= 8192,
        "OAuth pagination scope"
    );
    Ok(url)
}
