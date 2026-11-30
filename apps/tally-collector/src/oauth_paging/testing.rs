//! HTTP fixtures exercise the production page state machine against real PostgreSQL.
use super::*;
use std::collections::BTreeMap;
use tally_connectors::oauth::{Collection, SourceGrant, SourcePrincipal, SourceRecord};

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
pub(crate) async fn collect(
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    provider: Provider,
    tenant: &str,
    at: DateTime<Utc>,
    sign_ins: bool,
    window: i64,
    known: &[String],
) -> Collection {
    let url = std::env::var("TALLY_OAUTH_PAGES_TEST_POSTGRES_URL")
        .expect("isolated paged OAuth PostgreSQL URL");
    assert!(url.ends_with("/tally_oauth_pages_test"));
    let store = PostgresStore::connect(&url).await.unwrap();
    store.migrate().await.unwrap();
    let identity = store.get_or_create_installation_identity().await.unwrap();
    let connector = Uuid::now_v7();
    store
        .register_connector(
            identity.installation_id,
            connector,
            &oauth::descriptor(provider),
        )
        .await
        .unwrap();
    let tenant = if provider == Provider::Okta {
        "https://fixture.okta.com"
    } else {
        tenant
    };
    let config = VendorImportConfig {
        installation_id: identity.installation_id,
        connector_instance_id: connector,
        implementation_version: "fixture".into(),
        source_lineage_id: Some("paging-http-fixture".into()),
        received_at: Utc::now(),
        checkpoint: Cursor("fixture".into()),
        pseudonymization_key: PseudonymizationKey::new(identity.pseudonymization_key()).unwrap(),
    };
    if !known.is_empty() {
        let datasets = known
            .iter()
            .map(|id| CollectedDataset {
                dataset: Dataset::UserGrants,
                scope_id: id.clone(),
                status: Status::Complete,
                examined: 1,
                window_start: None,
                window_end: None,
                records: vec![SourceRecord::Grant {
                    app: SourceApplication {
                        id: "known-client".into(),
                        client_id: Some("known-client".into()),
                        protocol: Some(tally_core::ApplicationProtocol::OAuth2),
                        name: "ChatGPT".into(),
                        publisher: None,
                        enabled: None,
                        domains: vec![],
                    },
                    grant: SourceGrant {
                        id: "known-client".into(),
                        principal: SourcePrincipal {
                            kind: tally_core::OAuthPrincipalKind::User,
                            id: id.clone(),
                            email: None,
                        },
                        resource_id: None,
                        permissions: vec!["openid".into()],
                        revoked_at: None,
                        reported_status: None,
                    },
                }],
            })
            .collect();
        let seed = PagedCollection::single(Collection {
            provider,
            tenant_id: tenant.into(),
            observed_at: at - Duration::hours(1),
            datasets,
        });
        let rows = oauth::import_json(&serde_json::to_vec(&seed).unwrap(), provider, &config)
            .unwrap()
            .batch
            .observations;
        store.record_identity_observations(&rows).await.unwrap();
    }
    let mut cursor = RunCursor::new(provider, tenant);
    cursor.observed_at = at;
    let mut summaries: BTreeMap<(Dataset, String), CollectedDataset> = BTreeMap::new();
    for _ in 0..20_000 {
        let collection = PagedCollection {
            provider,
            tenant_id: tenant.into(),
            observed_at: at,
            run_id: cursor.run_id,
            sequence: cursor.sequence,
            previous_digest: cursor.previous_digest.clone(),
            status: SnapshotRunStatus::Running,
            completed_traversals: vec![],
            pages: vec![],
        };
        let mut session = Session {
            store: &store,
            config: config.clone(),
            cursor,
            collection,
        };
        match provider {
            Provider::Entra => {
                entra::step_with_token(&mut session, client, origin, token, sign_ins, window)
                    .await
                    .unwrap();
            }
            Provider::Okta => okta::step_with_token(&mut session, client, origin, token)
                .await
                .unwrap(),
            Provider::GoogleWorkspace => {
                google::step_with_token(&mut session, client, origin, token)
                    .await
                    .unwrap();
            }
        }
        if session.cursor.done && session.collection.status == SnapshotRunStatus::Running {
            session.collection.status = SnapshotRunStatus::Complete;
        }
        assert!(session.collection.pages.len() <= 32);
        assert!(
            session
                .collection
                .pages
                .iter()
                .all(|p| p.collection.records.len() <= 500)
        );
        assert!(session.cursor.encode().unwrap().len() <= 65536);
        let (_, outcome) = project_step(&mut session).await.unwrap();
        let rows = outcome.batch.observations;
        for _ in 0..2 {
            store.record_identity_observations(&rows).await.unwrap();
        }
        for page in session.collection.pages {
            let part = page.collection;
            let summary = summaries
                .entry((part.dataset, part.scope_id.clone()))
                .or_insert_with(|| CollectedDataset {
                    records: vec![],
                    examined: 0,
                    ..part.clone()
                });
            summary.examined += part.examined;
            summary.status = part.status;
            if part.status == Status::Complete {
                summary.records.extend(part.records);
            } else {
                summary.records.clear();
            }
        }
        let digest = rows
            .iter()
            .find_map(|o| match &o.oauth.as_ref()?.evidence {
                OAuthEvidence::CollectionProgress(p) => Some(p.digest.clone()),
                _ => None,
            })
            .unwrap();
        session.cursor.previous_digest = Some(digest);
        session.cursor.sequence += 1;
        cursor = RunCursor::decode(&session.cursor.encode().unwrap())
            .unwrap()
            .unwrap();
        if cursor.done {
            break;
        }
    }
    assert!(cursor.done, "fixture exceeded the page budget");
    for id in known {
        if summaries.contains_key(&(Dataset::UserGrants, id.clone())) {
            continue;
        }
        let scope = oauth::scope_key(&config, provider, tenant, Dataset::UserGrants, id).unwrap();
        let current:Option<(bool,DateTime<Utc>)>=sqlx::query_as("SELECT scope_present,observed_at FROM oauth_inventory_snapshots WHERE installation_id=$1 AND connector_instance_id=$2 AND scope_key=$3 AND status='complete' ORDER BY observed_at DESC LIMIT 1")
            .bind(identity.installation_id).bind(connector).bind(scope).fetch_optional(store.pool()).await.unwrap();
        let retired = current.is_some_and(|(present, seen)| {
            !present && seen.timestamp_micros() == at.timestamp_micros()
        });
        summaries.insert(
            (Dataset::UserGrants, id.clone()),
            crate::oauth::dataset(
                Dataset::UserGrants,
                id,
                if retired {
                    Status::Complete
                } else {
                    Status::NotCollected
                },
                at,
                window,
            ),
        );
    }
    Collection {
        provider,
        tenant_id: tenant.into(),
        observed_at: at,
        datasets: summaries.into_values().collect(),
    }
}
