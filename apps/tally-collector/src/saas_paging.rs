//! Resumable `SaaS` acquisition in the existing leased job and authenticated import pipeline.
mod agentcore;
#[cfg(test)]
mod agentcore_tests;
mod github;
#[cfg(test)]
mod github_tests;
#[cfg(test)]
mod native_tests;
mod teams;
#[cfg(test)]
mod tests;
mod vertex;
#[cfg(test)]
mod vertex_tests;
use crate::{JobCredentials, PreparedJob, VendorAdapter};
use anyhow::{Context, Result, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};
use tally_connectors::{
    Cursor, PseudonymizationKey, VendorImportConfig,
    saas_inventory::{self as inventory, PagedCollection, ScopePage},
};
use tally_core::{
    SaasInventoryDataset as Dataset, SaasInventoryEvidence as Evidence,
    SaasInventoryProvider as Provider, SaasInventoryScopeKind as ScopeKind, SnapshotRunStatus,
};
use tally_store_postgres::{LeasedConnectorJob, PostgresStore};
use uuid::Uuid;
const PREFIX: &str = "saas-page:";
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RunCursor {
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
#[serde(untagged)]
enum SourceCursor {
    Teams(teams::TeamsCursor),
    GitHub(github::GitHubCursor),
    AgentCore(agentcore::AgentCoreCursor),
    Vertex(vertex::VertexCursor),
}
impl SourceCursor {
    fn new(provider: Provider) -> Self {
        match provider {
            Provider::GitHub => Self::GitHub(github::GitHubCursor::default()),
            Provider::AwsAgentCore => Self::AgentCore(agentcore::AgentCoreCursor::default()),
            Provider::VertexAgentEngine => Self::Vertex(vertex::VertexCursor::default()),
            _ => Self::Teams(teams::TeamsCursor::default()),
        }
    }
}
impl RunCursor {
    fn new(provider: Provider, tenant: &str) -> Self {
        Self {
            provider,
            signature_version: inventory::signature_version().into(),
            configuration_digest: String::new(),
            tenant: tenant.into(),
            run_id: Uuid::now_v7(),
            observed_at: Utc::now(),
            sequence: 0,
            previous_digest: None,
            done: false,
            state: SourceCursor::new(provider),
        }
    }
    fn encode(&self) -> Result<String> {
        let encoded = format!(
            "{PREFIX}{}",
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(self)?)
        );
        ensure!(encoded.len() <= 65_536, "SaaS checkpoint bound");
        Ok(encoded)
    }
    fn decode(value: &str) -> Result<Option<Self>> {
        let Some(value) = value.strip_prefix(PREFIX) else {
            return Ok(None);
        };
        ensure!(value.len() <= 65_536, "SaaS checkpoint bound");
        let cursor: Self = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(value)?)?;
        ensure!(
            !cursor.run_id.is_nil() && cursor.sequence <= tally_core::SNAPSHOT_MAX_RUN_STEPS,
            "SaaS checkpoint identity"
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

/// Wait for every page, then surface a denied or partial inventory scope to its parent.
pub(super) async fn organization_snapshot_complete(
    store: &PostgresStore,
    job: &LeasedConnectorJob,
) -> Result<bool> {
    let checkpoint = store
        .connector_cursor(job.connector_instance_id)
        .await?
        .context("missing committed inventory checkpoint")?;
    let cursor = RunCursor::decode(&checkpoint)?.context("invalid inventory checkpoint")?;
    if !cursor.done {
        return Ok(false);
    }
    ensure!(
        store
            .saas_run_complete(
                job.installation_id,
                job.connector_instance_id,
                cursor.run_id
            )
            .await?,
        "incomplete organization inventory scope"
    );
    Ok(true)
}

struct Session<'a> {
    store: &'a PostgresStore,
    config: VendorImportConfig,
    cursor: RunCursor,
    collection: PagedCollection,
}
impl Session<'_> {
    fn key(&self, dataset: Dataset, kind: ScopeKind, scope: &str) -> Result<String> {
        Ok(inventory::scope_key(
            &self.config,
            self.cursor.provider,
            &self.cursor.tenant,
            dataset,
            kind,
            scope,
        )?)
    }
    async fn finished_scope(&self, dataset: Dataset, kind: ScopeKind, scope: &str) -> Result<bool> {
        Ok(self
            .store
            .saas_scope_progress(
                self.config.installation_id,
                self.config.connector_instance_id,
                self.cursor.run_id,
                &self.key(dataset, kind, scope)?,
            )
            .await?
            .is_some_and(|(_, _, status)| status != "collecting"))
    }
    async fn add(&mut self, mut page: ScopePage, source_page: &str) -> Result<()> {
        if self.collection.status == SnapshotRunStatus::Incomplete {
            return Ok(());
        }
        let scope = self.key(page.dataset, page.scope_kind, &page.scope_id)?;
        page.source_page_key = tally_core::snapshot_digest(&source_page)?;
        if self
            .store
            .saas_source_page_seen(
                self.config.installation_id,
                self.config.connector_instance_id,
                self.cursor.run_id,
                &scope,
                &page.source_page_key,
            )
            .await?
        {
            self.collection.pages.clear();
            self.collection.completed_traversals.clear();
            self.collection.status = SnapshotRunStatus::Incomplete;
            self.cursor.done = true;
            return Ok(());
        }
        let (number, digest, status) = self
            .store
            .saas_scope_progress(
                self.config.installation_id,
                self.config.connector_instance_id,
                self.cursor.run_id,
                &scope,
            )
            .await?
            .unwrap_or((0, None, "collecting".into()));
        ensure!(status == "collecting", "SaaS scope already finalized");
        page.page_number = u32::try_from(number)?;
        page.previous_digest = digest;
        self.collection.pages.push(page);
        Ok(())
    }
}
fn configuration_digest(
    refs: &serde_json::Value,
    tenant: &str,
    organization: Option<&str>,
) -> Result<String> {
    Ok(tally_core::snapshot_digest(&(refs, tenant, organization))?)
}
pub(crate) async fn prepare(
    store: &PostgresStore,
    credentials: &JobCredentials,
    client: &reqwest::Client,
    job: &LeasedConnectorJob,
) -> Result<PreparedJob, &'static str> {
    let tenant = credentials
        .require("tenant_id")
        .map_err(|_| "saas_configuration_invalid")?;
    let provider = match job.config_refs["provider"].as_str() {
        Some("teams") => Provider::Teams,
        Some("github") => Provider::GitHub,
        Some("aws_agent_core") => Provider::AwsAgentCore,
        Some("vertex_agent_engine") => Provider::VertexAgentEngine,
        _ => return Err("saas_configuration_invalid"),
    };
    prepare_inner(store, credentials, client, job, provider, tenant)
        .await
        .map_err(|error| {
            eprintln!(
                "SaaS inventory collection failed for connector {}: {error}",
                job.connector_instance_id
            );
            crate::pull_failure::code(&error, "saas_collection_failed")
        })
}
/// A queued page is replayed without re-fetching credentials or changing vendor data.
#[allow(clippy::too_many_lines)]
async fn prepare_inner(
    store: &PostgresStore,
    credentials: &JobCredentials,
    client: &reqwest::Client,
    job: &LeasedConnectorJob,
    provider: Provider,
    tenant: &str,
) -> Result<PreparedJob> {
    ensure!(
        job.connector_type == inventory::connector_type(provider),
        "SaaS source type"
    );
    ensure!(
        matches!(
            provider,
            Provider::Teams
                | Provider::GitHub
                | Provider::AwsAgentCore
                | Provider::VertexAgentEngine
        ),
        "SaaS provider mismatch"
    );
    let identity = store.get_or_create_installation_identity().await?;
    let before = store
        .connector_cursor(job.connector_instance_id)
        .await?
        .unwrap_or_default();
    let configuration_digest = configuration_digest(
        &job.config_refs,
        tenant,
        credentials.0.get("organization").map(String::as_str),
    )?;
    let mut config = VendorImportConfig {
        installation_id: identity.installation_id,
        connector_instance_id: job.connector_instance_id,
        implementation_version: env!("CARGO_PKG_VERSION").into(),
        source_lineage_id: Some(format!(
            "saas:{}",
            serde_json::to_value(provider)?
                .as_str()
                .context("SaaS provider")?
        )),
        received_at: Utc::now(),
        checkpoint: Cursor(String::new()),
        pseudonymization_key: PseudonymizationKey::new(identity.pseudonymization_key())?,
    };
    if let Some((projection, after)) = store
        .saas_pending_page(identity.installation_id, job.connector_instance_id, &before)
        .await?
    {
        let page: PagedCollection = serde_json::from_value(projection)?;
        if page.provider == provider
            && page.tenant_id == tenant
            && Utc::now() - page.observed_at < Duration::hours(71)
            && RunCursor::decode(&after)?.is_some_and(|c| {
                c.signature_version == inventory::signature_version()
                    && c.configuration_digest == configuration_digest
            })
        {
            config.checkpoint = Cursor(after);
            return prepared(&serde_json::to_vec(&page)?, provider, &config);
        }
        store
            .abandon_saas_collection(identity.installation_id, job.connector_instance_id)
            .await?;
    }
    let mut cursor = match RunCursor::decode(&before)? {
        Some(cursor)
            if !cursor.done
                && cursor.provider == provider
                && cursor.tenant == tenant
                && Utc::now() - cursor.observed_at < Duration::hours(71)
                && cursor.signature_version == inventory::signature_version()
                && cursor.configuration_digest == configuration_digest
                && store
                    .saas_run_resumable(
                        identity.installation_id,
                        job.connector_instance_id,
                        cursor.run_id,
                        cursor.sequence,
                        cursor.previous_digest.as_deref(),
                    )
                    .await? =>
        {
            cursor
        }
        _ => {
            store
                .abandon_saas_collection(identity.installation_id, job.connector_instance_id)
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
            Provider::Teams => teams::step(&mut session, credentials, client, job).await?,
            Provider::GitHub => github::step(&mut session, credentials, client, job).await?,
            Provider::VertexAgentEngine => {
                vertex::step(&mut session, credentials, client, job).await?;
            }
            Provider::AwsAgentCore => {
                agentcore::step(&mut session, credentials, client, job).await?;
            }
            _ => anyhow::bail!("SaaS acquisition provider"),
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
        .find_map(|o| match &o.saas_inventory.as_ref()?.evidence {
            Evidence::CollectionProgress(p) => Some(p),
            _ => None,
        })
        .context("SaaS collection manifest")?;
    session.cursor.previous_digest = Some(progress.digest.clone());
    session.cursor.sequence += 1;
    config.checkpoint = Cursor(session.cursor.encode()?);
    store
        .queue_saas_page(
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
        inventory::import_json(&input, session.cursor.provider, &session.config)
    } else {
        Err(tally_connectors::VendorImportError::ImportTooLarge(
            input.len(),
        ))
    };
    let outcome = if let Ok(outcome) = projected {
        if session
            .store
            .saas_members_seen(&outcome.batch.observations)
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
        inventory::import_json(&input, session.cursor.provider, &session.config)?
    };
    Ok((input, outcome))
}

fn prepared(input: &[u8], provider: Provider, config: &VendorImportConfig) -> Result<PreparedJob> {
    let outcome = inventory::import_json(input, provider, config)?;
    Ok(PreparedJob::Source {
        descriptor: inventory::descriptor(provider),
        adapter: match provider {
            Provider::Teams => VendorAdapter::TeamsInventory,
            Provider::GitHub => VendorAdapter::GithubInventory,
            Provider::AwsAgentCore => VendorAdapter::AwsAgentcoreInventory,
            Provider::VertexAgentEngine => VendorAdapter::VertexAgentInventory,
            _ => anyhow::bail!("SaaS acquisition provider"),
        },
        input: input.to_vec(),
        checkpoint: config.checkpoint.0.clone(),
        source_lineage_id: config.source_lineage_id.clone().context("SaaS lineage")?,
        expected_canonical_digest: outcome.batch.receipt.canonical_digest,
        cloud: None,
        casb_account_id: None,
    })
}
