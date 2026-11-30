use super::{
    Context, Dataset, Deserialize, JobCredentials, OAuthScopeRole, Result, Serialize, Session,
    SourceApplication, SourceCursor, Status, ensure, oauth, scoped_url,
};
use gcp_auth::TokenProvider;
use tally_connectors::oauth::SourceRecord;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    Users,
    Aggregate,
    Finish,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GoogleCursor {
    phase: Phase,
    page_token: Option<String>,
    page_digest: Option<String>,
    user_index: usize,
    grant_offset: usize,
    grant_digest: Option<String>,
    users_examined: u64,
    grant_failures: u64,
    directory_status: Status,
    aggregate_after: String,
}
impl Default for GoogleCursor {
    fn default() -> Self {
        Self {
            phase: Phase::Users,
            page_token: None,
            page_digest: None,
            user_index: 0,
            grant_offset: 0,
            grant_digest: None,
            users_examined: 0,
            grant_failures: 0,
            directory_status: Status::Complete,
            aggregate_after: String::new(),
        }
    }
}
pub(super) async fn step(
    session: &mut Session<'_>,
    credentials: &JobCredentials,
    client: &reqwest::Client,
) -> Result<()> {
    let service_account = credentials
        .require("service_account_json")
        .map_err(anyhow::Error::msg)?;
    let subject = credentials
        .require("admin_email")
        .map_err(anyhow::Error::msg)?;
    ensure!(
        oauth::valid_google_configuration(&session.cursor.tenant, subject, service_account),
        "Google delegated configuration"
    );
    let auth =
        gcp_auth::CustomServiceAccount::from_json(service_account)?.with_subject(subject.into());
    let token = tokio::time::timeout(
        std::time::Duration::from_secs(30),
        auth.token(crate::google_oauth::SCOPES),
    )
    .await??;
    step_with_token(
        session,
        client,
        "https://admin.googleapis.com",
        token.as_str(),
    )
    .await
}
async fn users(
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    customer: &str,
    page_token: Option<&str>,
) -> Result<(Vec<(String, String)>, Option<String>)> {
    let mut url = scoped_url(origin, "/admin/directory/v1/users", None)?;
    url.query_pairs_mut().extend_pairs([
        ("customer", customer),
        ("maxResults", "500"),
        ("projection", "basic"),
        ("orderBy", "email"),
        ("sortOrder", "ASCENDING"),
        (
            "fields",
            "kind,users(id,primaryEmail,customerId),nextPageToken",
        ),
    ]);
    if let Some(page) = page_token {
        ensure!(page.len() <= 8192, "Google page token bound");
        url.query_pairs_mut().append_pair("pageToken", page);
    }
    let value = crate::google_oauth::get(client, url, token, &mut 3, &mut 0).await?;
    ensure!(
        value["kind"] == "admin#directory#users",
        "Google directory envelope"
    );
    let mut users = Vec::new();
    let mut ids = std::collections::BTreeSet::new();
    if let Some(rows) = value.get("users") {
        let rows = rows.as_array().context("Google directory rows")?;
        ensure!(rows.len() <= 500, "Google directory page bound");
        for row in rows {
            let id = crate::oauth::text(row, "id", 256)?;
            let email = crate::oauth::text(row, "primaryEmail", 256)?;
            ensure!(
                crate::google_oauth::native_id(&id)
                    && oauth::principal_email(&email).is_some()
                    && row["customerId"] == customer
                    && ids.insert(id.clone()),
                "Google scoped principal metadata"
            );
            users.push((id, email));
        }
    }
    let next = value
        .get("nextPageToken")
        .map(|v| v.as_str().context("Google next-page token"))
        .transpose()?
        .map(str::to_owned);
    ensure!(
        next.as_ref()
            .is_none_or(|p| !p.is_empty() && p.len() <= 8192 && Some(p.as_str()) != page_token),
        "Google pagination cycle/token"
    );
    Ok((users, next))
}

#[allow(clippy::too_many_lines)] // One bounded chunk, with directory identities retained only transiently.
async fn user_step(
    session: &mut Session<'_>,
    state: &mut GoogleCursor,
    client: &reqwest::Client,
    origin: &str,
    token: &str,
) -> Result<()> {
    let start_index = state.user_index;
    let start_offset = state.grant_offset;
    let page_key = format!(
        "directory:{}:{start_index}:{start_offset}",
        state.page_token.as_deref().unwrap_or("first")
    );
    let fetched = async {
        let (users, next) = users(
            client,
            origin,
            token,
            &session.cursor.tenant,
            state.page_token.as_deref(),
        )
        .await?;
        let digest = tally_core::snapshot_digest(&users)?;
        ensure!(
            state
                .page_digest
                .as_ref()
                .is_none_or(|prior| prior == &digest),
            "Google directory page changed during traversal"
        );
        ensure!(
            state.user_index <= users.len(),
            "Google directory checkpoint index"
        );
        Ok::<_, anyhow::Error>((users, next, digest))
    }
    .await;
    let (users, next, digest) = match fetched {
        Ok(value) => value,
        Err(error) => {
            state.directory_status = crate::oauth::failure(&error);
            state.phase = Phase::Aggregate;
            session
                .add(
                    session.dataset(
                        Dataset::PrincipalTraversal,
                        "tenant",
                        state.directory_status,
                    ),
                    true,
                    &format!("failed:{page_key}"),
                )
                .await?;
            return Ok(());
        }
    };
    state.page_digest = Some(digest);
    let mut completed = 0_u32;
    let mut emitted = 0;
    while state.user_index < users.len() && completed < 25 && emitted < 2000 {
        if state.users_examined >= 1_000_000 {
            state.directory_status = Status::Incomplete;
            state.phase = Phase::Aggregate;
            session
                .add(
                    session.dataset(Dataset::PrincipalTraversal, "tenant", Status::Incomplete),
                    true,
                    &format!("ceiling:{page_key}"),
                )
                .await?;
            return Ok(());
        }
        let (user, email) = &users[state.user_index];
        if state.grant_offset == 0 && session.finished_scope(Dataset::UserGrants, user).await? {
            state.directory_status = Status::Incomplete;
            state.phase = Phase::Aggregate;
            session
                .add(
                    session.dataset(Dataset::PrincipalTraversal, "tenant", Status::Incomplete),
                    true,
                    &format!("duplicate:{page_key}"),
                )
                .await?;
            return Ok(());
        }
        let result = crate::google_oauth::grants(client, origin, token, user, email, &mut 3).await;
        let mut dataset = session.dataset(Dataset::UserGrants, user, Status::Complete);
        let source_page = format!("grants:{user}:{}", state.grant_offset);
        let projected = match result {
            Ok((mut records, examined)) => {
                records.sort_by(|a, b| record_id(a).cmp(record_id(b)));
                let digest = tally_core::snapshot_digest(&records)?;
                if state
                    .grant_digest
                    .as_ref()
                    .is_some_and(|prior| prior != &digest)
                    || state.grant_offset > records.len()
                {
                    Err(anyhow::anyhow!(
                        "Google grant response changed during paging"
                    ))
                } else {
                    Ok((records, examined, digest))
                }
            }
            Err(error) => Err(error),
        };
        let final_page = match projected {
            Ok((records, examined, digest)) => {
                let end = (state.grant_offset + tally_core::SNAPSHOT_PAGE_SIZE).min(records.len());
                dataset.records = records[state.grant_offset..end].to_vec();
                dataset.examined = u32::try_from(dataset.records.len())?;
                if state.grant_offset == 0 {
                    dataset.examined += examined - u32::try_from(records.len())?;
                }
                let final_page = end == records.len();
                if !dataset.records.is_empty()
                    || state.grant_offset > 0
                    || session.known(Dataset::UserGrants, user).await?
                {
                    emitted += dataset.records.len();
                    session.add(dataset, final_page, &source_page).await?;
                }
                state.grant_offset = end;
                state.grant_digest = Some(digest);
                final_page
            }
            Err(error) => {
                state.grant_failures += 1;
                dataset.status = crate::oauth::failure(&error);
                if state.grant_offset > 0 || session.known(Dataset::UserGrants, user).await? {
                    session
                        .add(dataset, true, &format!("failed:{source_page}"))
                        .await?;
                }
                true
            }
        };
        if !final_page {
            break;
        }
        state.user_index += 1;
        state.users_examined += 1;
        completed += 1;
        state.grant_offset = 0;
        state.grant_digest = None;
    }
    let page_finished = state.user_index == users.len();
    let directory_finished = page_finished && next.is_none();
    let mut traversal = session.dataset(Dataset::PrincipalTraversal, "tenant", Status::Complete);
    traversal.examined = completed;
    session
        .add(traversal, directory_finished, &page_key)
        .await?;
    if page_finished {
        state.page_token = next;
        state.user_index = 0;
        state.page_digest = None;
        if directory_finished {
            state.phase = Phase::Aggregate;
        }
    }
    Ok(())
}
fn record_id(record: &SourceRecord) -> &str {
    match record {
        SourceRecord::Grant { grant, .. } => &grant.id,
        _ => "",
    }
}

#[allow(clippy::too_many_lines)]
pub(super) async fn step_with_token(
    session: &mut Session<'_>,
    client: &reqwest::Client,
    origin: &str,
    token: &str,
) -> Result<()> {
    let SourceCursor::GoogleWorkspace(mut state) = session.cursor.state.clone() else {
        anyhow::bail!("Google checkpoint type")
    };
    match state.phase {
        Phase::Users => user_step(session, &mut state, client, origin, token).await?,
        Phase::Aggregate => {
            let mut dataset =
                session.dataset(Dataset::ClientApplications, "tenant", Status::Complete);
            let key = format!("client-aggregation:{}", state.aggregate_after);
            let final_page =
                if state.directory_status != Status::Complete || state.grant_failures > 0 {
                    dataset.status = if state.directory_status == Status::Complete {
                        Status::Incomplete
                    } else {
                        state.directory_status
                    };
                    true
                } else {
                    let rows = session
                        .store
                        .oauth_google_clients(
                            session.config.installation_id,
                            session.config.connector_instance_id,
                            session.cursor.run_id,
                            &state.aggregate_after,
                        )
                        .await?;
                    if rows.iter().any(|(_, variants)| *variants != 1) {
                        dataset.status = Status::Incomplete;
                        true
                    } else {
                        let final_page = rows.len() < tally_core::SNAPSHOT_PAGE_SIZE;
                        for (value, _) in rows {
                            let app: tally_core::OAuthApplication = serde_json::from_value(value)?;
                            state.aggregate_after.clone_from(&app.source_id);
                            dataset.records.push(SourceRecord::Application {
                                app: SourceApplication {
                                    id: app.source_id,
                                    client_id: app.client_id,
                                    protocol: app.protocol,
                                    name: app.name,
                                    publisher: app.publisher,
                                    enabled: app.enabled,
                                    domains: vec![],
                                },
                            });
                        }
                        dataset.examined = u32::try_from(dataset.records.len())?;
                        final_page
                    }
                };
            session.add(dataset, final_page, &key).await?;
            if final_page {
                state.phase = Phase::Finish;
            }
        }
        Phase::Finish => {
            let status = if state.directory_status != Status::Complete {
                Status::NotCollected
            } else if state.grant_failures > 0 {
                Status::Incomplete
            } else {
                Status::Complete
            };
            session
                .add(
                    session.dataset(Dataset::UserGrants, "tenant", status),
                    true,
                    "coverage",
                )
                .await?;
            session
                .add(
                    session.dataset(Dataset::UserSignIns, "tenant", Status::Unsupported),
                    true,
                    "coverage",
                )
                .await?;
            if state.directory_status == Status::Complete {
                session.traversal(Dataset::UserGrants, OAuthScopeRole::Principal);
            }
            session.cursor.done = true;
        }
    }
    session.cursor.state = SourceCursor::GoogleWorkspace(state);
    Ok(())
}
