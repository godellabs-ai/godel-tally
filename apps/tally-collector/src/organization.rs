//! One leased organization schedule, with separate ingestion state for each discovered scope.
use super::{
    ConnectorRunStatus, ImportDestination, JobCredentials, LeasedConnectorJob, PostgresStore,
    PreparedJob, SecretCipher, VendorAdapter, finish_pull, prepare_scheduled_cloud,
    prepare_scheduled_cloud_network, saas_paging,
};
use anyhow::{Context, Result, ensure};
use chrono::Utc;
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use uuid::Uuid;

mod aws;
mod azure;
mod gcp;

const MAX_TARGETS: usize = 100_000;

#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
struct Target(BTreeMap<String, String>);

impl Target {
    fn account(id: &str) -> Self {
        Self(BTreeMap::from([("account_id".into(), id.into())]))
    }
    fn field(mut self, name: &str, value: &str) -> Self {
        self.0.insert(name.into(), value.into());
        self
    }
    fn child_id(&self, parent: Uuid, scope: &str, region: &str) -> Result<Uuid> {
        Ok(Uuid::new_v5(
            &parent,
            &serde_json::to_vec(&(scope, region, &self.0))?,
        ))
    }
}

#[derive(Default)]
struct Pages(BTreeSet<String>);

impl Pages {
    fn next(&mut self, token: Option<&str>) -> Result<Option<String>> {
        let Some(token) = token.filter(|t| !t.is_empty()) else {
            return Ok(None);
        };
        ensure!(
            self.0.len() < 10_000 && token.len() <= 100_000 && self.0.insert(token.into()),
            "invalid organization pagination"
        );
        Ok(Some(token.into()))
    }
}

pub(super) async fn json_page(response: reqwest::Response) -> Result<Value> {
    let bytes = crate::pull_support::bounded_response(response, "organization discovery").await?;
    Ok(serde_json::from_slice(&bytes)?)
}

struct Run<'a> {
    store: &'a PostgresStore,
    client: &'a reqwest::Client,
    destination: ImportDestination<'a>,
    parent: &'a LeasedConnectorJob,
    adapter: VendorAdapter,
    region: &'a str,
    scope: &'a str,
    lease_seconds: u16,
}

impl Run<'_> {
    async fn collect(&self, target: &Target, auth: &JobCredentials) -> Result<()> {
        let mut job = self.parent.clone();
        job.credentials = None;
        job.connector_instance_id =
            target.child_id(self.parent.connector_instance_id, self.scope, self.region)?;
        let mut credentials = JobCredentials(auth.0.clone());
        credentials.0.extend(target.0.clone());
        let account = credentials
            .require("account_id")
            .map_err(anyhow::Error::msg)?;
        let resource = credentials
            .get("network_id")
            .or_else(|| credentials.get("scope_id"));
        let label = resource.map_or_else(
            || account.to_owned(),
            |id| format!("{account} / {}", id.rsplit('/').next().unwrap_or(id)),
        );
        self.store
            .register_organization_scope(self.parent, job.connector_instance_id, &label)
            .await?;
        let key = self.adapter.key();
        let paged = matches!(
            self.adapter,
            VendorAdapter::AwsAgentcoreInventory | VendorAdapter::VertexAgentInventory
        );
        job.config_refs = if paged {
            let provider = if matches!(self.adapter, VendorAdapter::AwsAgentcoreInventory) {
                "aws_agent_core"
            } else {
                "vertex_agent_engine"
            };
            json!({"kind":"saas_inventory_v1","provider":provider,"region":self.region})
        } else if self.adapter.is_native_cloud_network() {
            json!({"kind":"cloud_network_api_v1","adapter":key,"source_lineage_id":format!("{key}:native"),"region":self.region,"backfill_seconds":self.parent.config_refs["backfill_seconds"]})
        } else {
            json!({"kind":"cloud_api_v1","adapter":key,"region":self.region,"source_lineage_id":format!("{key}:native")})
        };
        for _ in 0..tally_core::SNAPSHOT_MAX_RUN_STEPS {
            let started = Utc::now();
            let prepared = if paged {
                saas_paging::prepare(self.store, &credentials, self.client, &job).await
            } else if self.adapter.is_native_cloud_network() {
                prepare_scheduled_cloud_network(self.store, &credentials, self.client, &job).await
            } else {
                prepare_scheduled_cloud(self.store, &credentials, self.client, &job, true).await
            };
            let outcome = finish_pull(
                self.store,
                self.client,
                self.destination,
                &job,
                started,
                self.lease_seconds,
                prepared,
                0,
            )
            .await?;
            ensure!(
                matches!(
                    outcome,
                    Ok(ConnectorRunStatus::Completed | ConnectorRunStatus::Duplicate)
                ),
                "target pull failed: {outcome:?}"
            );
            let more = if paged {
                !saas_paging::organization_snapshot_complete(self.store, &job).await?
            } else if self.adapter.is_native_cloud_network() {
                self.store
                    .connector_cursor(job.connector_instance_id)
                    .await?
                    .as_deref()
                    .is_some_and(crate::flow_paging::has_more)
            } else {
                false
            };
            if !more {
                return Ok(());
            }
        }
        anyhow::bail!("organization target exceeded snapshot page limit")
    }

    // One inaccessible target must not suppress discovery from healthy accounts.
    async fn collect_targets(
        &self,
        targets: BTreeSet<Target>,
        auth: &JobCredentials,
    ) -> Result<()> {
        let mut pulls = stream::iter(targets)
            .map(|target| async move { self.collect(&target, auth).await })
            .buffer_unordered(4);
        let mut failed = 0;
        while let Some(result) = pulls.next().await {
            if let Err(error) = result {
                eprintln!(
                    "organization {} scope failed: {error}",
                    self.parent.connector_instance_id
                );
                failed += 1;
            }
        }
        ensure!(failed == 0, "{failed} organization scopes failed");
        Ok(())
    }

    async fn execute(&self, auth: &JobCredentials) -> Result<()> {
        match self.parent.config_refs["provider"].as_str() {
            Some("aws") => aws::collect(self, auth).await,
            Some("azure") => {
                self.collect_targets(azure::targets(self, auth).await?, auth)
                    .await
            }
            Some("gcp") => {
                self.collect_targets(gcp::targets(self, auth).await?, auth)
                    .await
            }
            _ => anyhow::bail!("unknown organization provider"),
        }
    }
}

pub(super) async fn run(
    store: &PostgresStore,
    cipher: &SecretCipher,
    client: &reqwest::Client,
    destination: ImportDestination<'_>,
    parent: &LeasedConnectorJob,
    lease_seconds: u16,
) -> Result<PreparedJob, &'static str> {
    let auth = JobCredentials::open(cipher, parent)?;
    let scope = auth.require("organization_scope")?;
    let adapter = parent.config_refs["adapter"]
        .as_str()
        .and_then(VendorAdapter::from_key)
        .ok_or("connector_adapter_invalid")?;
    let region = parent.config_refs["region"]
        .as_str()
        .ok_or("connector_config_invalid")?;
    let run = Run {
        store,
        client,
        destination,
        parent,
        adapter,
        region,
        scope,
        lease_seconds,
    };
    run.execute(&auth).await.map_err(|error| {
        eprintln!(
            "organization discovery {}: {error}",
            parent.connector_instance_id
        );
        crate::pull_failure::code(&error, "organization_discovery_failed")
    })?;
    let cursor_before = store
        .connector_cursor(parent.connector_instance_id)
        .await
        .map_err(|_| "connector_cursor_unavailable")?
        .unwrap_or_default();
    Ok(PreparedJob::EmptyPoll {
        descriptor: adapter.descriptor(),
        cursor_before,
        cursor_after: format!("organization-{}", Utc::now().timestamp_millis()),
    })
}

fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key]
        .as_str()
        .filter(|s| !s.is_empty() && s.len() <= 2048 && !s.chars().any(char::is_control))
        .context("missing organization resource field")
}

#[cfg(test)]
mod tests {
    use super::{Pages, Target, Uuid};

    #[test]
    fn independent_cursors_survive_reordering_and_credential_rotation() {
        let parent = Uuid::now_v7();
        let id = |target: &Target| target.child_id(parent, "management", "us-east-1").unwrap();
        let target = Target::account("123456789012")
            .field("network_id", "vpc-1")
            .field("log_group", "group1");
        assert_eq!(
            id(&target),
            id(&Target::account("123456789012")
                .field("log_group", "group1")
                .field("network_id", "vpc-1"))
        );
        assert_ne!(
            id(&target),
            id(&target.clone().field("account_id", "234567890123"))
        );
        assert_ne!(
            id(&target),
            id(&target.clone().field("log_group", "group2"))
        );
        assert_ne!(
            id(&target),
            target.child_id(parent, "management", "us-west-2").unwrap()
        );
    }

    #[test]
    fn organization_pagination_rejects_repeated_tokens() {
        let mut pages = Pages::default();
        assert!(pages.next(Some("second")).unwrap().is_some());
        assert!(pages.next(Some("second")).is_err());
        assert_eq!(pages.next(None).unwrap(), None);
    }

    #[tokio::test]
    #[ignore = "requires TALLY_POSTGRES_URL pointing at a disposable database"]
    #[allow(clippy::too_many_lines)]
    async fn organization_children_follow_parent_lease_and_lifecycle() {
        use super::super::{
            ConnectorJobCompletion, ConnectorJobMode, ConnectorJobSpec, ConnectorJobStatus,
            ConnectorRunStatus, PostgresStore, VendorAdapter,
        };
        use chrono::Utc;
        let store = PostgresStore::connect(&std::env::var("TALLY_POSTGRES_URL").unwrap())
            .await
            .unwrap();
        store.migrate().await.unwrap();
        let install = store
            .get_or_create_installation_identity()
            .await
            .unwrap()
            .installation_id;
        let parent = Uuid::now_v7();
        let first = Uuid::now_v7();
        let second = Uuid::now_v7();
        store
            .register_connector(
                install,
                parent,
                &VendorAdapter::AwsCloudFlowApi.descriptor(),
            )
            .await
            .unwrap();
        let owner = Uuid::now_v7();
        store
            .put_connector_job(&ConnectorJobSpec {
                job_id: parent,
                connector_instance_id: parent,
                mode: ConnectorJobMode::Scheduled,
                status: ConnectorJobStatus::Enabled,
                schedule_seconds: Some(60),
                next_run_at: Some(Utc::now()),
                config_refs: serde_json::json!({"kind":"cloud_organization_v1"}),
                credentials: None,
                updated_at: Utc::now(),
            })
            .await
            .unwrap();
        let job = store
            .lease_due_connector_jobs(owner, Utc::now(), 120, 1)
            .await
            .unwrap()
            .remove(0);
        for child in [first, second, first] {
            store
                .register_organization_scope(&job, child, "member")
                .await
                .unwrap();
        }
        assert!(store.is_organization_scope(first).await.unwrap());
        assert!(store.is_organization_scope(second).await.unwrap());
        assert!(!store.is_organization_scope(parent).await.unwrap());
        for (child, checkpoint) in [(first, "west"), (second, "east")] {
            let mut child_job = job.clone();
            child_job.connector_instance_id = child;
            super::super::record_empty_poll(
                &store,
                &child_job,
                Utc::now(),
                VendorAdapter::AwsCloudFlowApi.descriptor(),
                String::new(),
                checkpoint.into(),
                0,
            )
            .await
            .unwrap();
        }
        assert_eq!(
            store.connector_cursor(first).await.unwrap().as_deref(),
            Some("west")
        );
        assert_eq!(
            store.connector_cursor(second).await.unwrap().as_deref(),
            Some("east")
        );
        store
            .complete_connector_job(&ConnectorJobCompletion {
                job_id: parent,
                lease_owner: owner,
                outcome: ConnectorRunStatus::Completed,
                error_code: None,
                finished_at: Utc::now(),
                catch_up: false,
            })
            .await
            .unwrap();
        assert!(
            store
                .register_organization_scope(&job, Uuid::now_v7(), "unleased")
                .await
                .is_err()
        );
        let deletion = store
            .delete_connector(install, parent, Utc::now())
            .await
            .unwrap();
        assert_eq!(deletion.runs_deleted, 2);
        assert!(!store.is_organization_scope(first).await.unwrap());
        assert!(!store.is_organization_scope(second).await.unwrap());
    }
}
