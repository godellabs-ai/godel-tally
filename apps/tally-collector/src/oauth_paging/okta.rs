use super::{
    AppPhase, Context, Dataset, JobCredentials, OAuthScopeRole, Result, Session, SourceCursor,
    Status, Utc, ensure, oauth, scoped_url,
};
use tally_connectors::oauth::SourceRecord;

pub(super) async fn step(
    session: &mut Session<'_>,
    credentials: &JobCredentials,
    client: &reqwest::Client,
) -> Result<()> {
    let token = crate::okta_oauth::access_token(
        client,
        &session.cursor.tenant,
        credentials
            .require("client_id")
            .map_err(anyhow::Error::msg)?,
        credentials.require("key_id").map_err(anyhow::Error::msg)?,
        credentials
            .require("private_key_pem")
            .map_err(anyhow::Error::msg)?,
        Utc::now(),
    )
    .await?;
    let origin = session.cursor.tenant.clone();
    step_with_token(session, client, &origin, &token).await
}

async fn fetch(
    client: &reqwest::Client,
    origin: &str,
    path: &str,
    next: Option<&str>,
    token: &str,
) -> Result<(Vec<serde_json::Value>, Option<String>, String)> {
    let mut url = scoped_url(origin, path, next)?;
    if next.is_none() {
        url.query_pairs_mut().append_pair("limit", "20");
        if path == "/api/v1/apps" {
            url.query_pairs_mut()
                .append_pair("includeNonDeleted", "true");
        }
    }
    let response = crate::okta_oauth::page(client, &url, token, &mut 3).await?;
    let next =
        crate::okta_oauth::next_page(response.headers(), &reqwest::Url::parse(origin)?, path)?;
    ensure!(next.as_ref() != Some(&url), "Okta pagination cycle");
    let body = crate::pull_support::bounded_response(response, "Okta page").await?;
    let rows: Vec<serde_json::Value> = serde_json::from_slice(&body)?;
    ensure!(
        rows.len() <= tally_core::SNAPSHOT_PAGE_SIZE,
        "Okta page row bound"
    );
    Ok((rows, next.map(String::from), url.into()))
}

// Okta's app-grant endpoint has no documented `after`/`limit` parameters. Read one
// bounded response transiently, then validate a stable projection while paging admission.
async fn grant_chunk(
    client: &reqwest::Client,
    origin: &str,
    path: &str,
    token: &str,
    app: &super::SourceApplication,
    state: &mut super::AppCursor,
) -> Result<(Vec<SourceRecord>, bool, String)> {
    let url = scoped_url(origin, path, None)?;
    let response = crate::okta_oauth::page(client, &url, token, &mut 3).await?;
    ensure!(
        crate::okta_oauth::next_page(response.headers(), &reqwest::Url::parse(origin)?, path)?
            .is_none(),
        "Undocumented Okta grant pagination"
    );
    let body = crate::pull_support::bounded_response(response, "Okta application grants").await?;
    let rows: Vec<serde_json::Value> = serde_json::from_slice(&body)?;
    ensure!(rows.len() <= 100_000, "Okta grant response row bound");
    let mut records = rows
        .iter()
        .map(|row| crate::okta_oauth::metadata(row, app, Dataset::ApplicationGrants))
        .collect::<Result<Vec<_>>>()?;
    records.sort_by(|a, b| grant_id(a).cmp(grant_id(b)));
    ensure!(
        records
            .windows(2)
            .all(|w| grant_id(&w[0]) != grant_id(&w[1])),
        "Duplicate Okta grant ID"
    );
    let digest = tally_core::snapshot_digest(&records)?;
    ensure!(
        state.metadata_offset <= records.len()
            && state
                .metadata_digest
                .as_ref()
                .is_none_or(|prior| prior == &digest),
        "Okta grant response changed during collection"
    );
    let start = state.metadata_offset;
    let end = (start + tally_core::SNAPSHOT_PAGE_SIZE).min(records.len());
    let final_page = end == records.len();
    state.metadata_offset = end;
    state.metadata_digest = Some(digest);
    Ok((
        records[start..end].to_vec(),
        final_page,
        format!("{path}:chunk:{start}"),
    ))
}
fn grant_id(record: &SourceRecord) -> &str {
    if let SourceRecord::Grant { grant, .. } = record {
        &grant.id
    } else {
        ""
    }
}

#[allow(clippy::too_many_lines)] // One step emits at most one vendor page or bounded terminal coverage.
pub(super) async fn step_with_token(
    session: &mut Session<'_>,
    client: &reqwest::Client,
    origin: &str,
    token: &str,
) -> Result<()> {
    let SourceCursor::Okta(mut state) = session.cursor.state.clone() else {
        anyhow::bail!("Okta cursor type")
    };
    match state.phase {
        AppPhase::Applications => {
            let mut dataset = session.dataset(
                Dataset::ApplicationRegistrations,
                "tenant",
                Status::Complete,
            );
            let fetched = async {
                let (rows, next, key) = fetch(
                    client,
                    origin,
                    "/api/v1/apps",
                    state.next_apps.as_deref(),
                    token,
                )
                .await?;
                ensure!(rows.len() <= 20, "Okta application page bound");
                let apps = rows
                    .iter()
                    .map(crate::okta_oauth::application)
                    .collect::<Result<Vec<_>>>()?
                    .into_iter()
                    .filter(|app| oauth::identify(app).is_some())
                    .collect::<Vec<_>>();
                Ok::<_, anyhow::Error>((rows.len(), apps, next, key))
            }
            .await;
            let (final_page, key) = match fetched {
                Ok((examined, apps, next, key)) => {
                    dataset.examined = u32::try_from(examined)?;
                    dataset.records = apps
                        .iter()
                        .cloned()
                        .map(|app| SourceRecord::Application { app })
                        .collect();
                    state.matched += apps.len() as u64;
                    state.apps = apps;
                    state.index = 0;
                    state.next_apps = next;
                    state.phase = if state.apps.is_empty() {
                        if state.next_apps.is_some() {
                            AppPhase::Applications
                        } else {
                            AppPhase::Finish
                        }
                    } else {
                        AppPhase::Grants
                    };
                    (state.next_apps.is_none(), key)
                }
                Err(error) => {
                    dataset.status = crate::oauth::failure(&error);
                    state.applications_status = dataset.status;
                    state.phase = AppPhase::Finish;
                    (
                        true,
                        format!("failed:{}", state.next_apps.as_deref().unwrap_or("apps")),
                    )
                }
            };
            session.add(dataset, final_page, &key).await?;
        }
        AppPhase::Grants | AppPhase::Tokens => {
            let app = state
                .apps
                .get(state.index)
                .context("Okta current application")?;
            let kind = if state.phase == AppPhase::Grants {
                Dataset::ApplicationGrants
            } else {
                Dataset::RefreshTokens
            };
            let mut dataset = session.dataset(kind, &app.id, Status::Complete);
            let path = format!(
                "/api/v1/apps/{}/{}",
                app.id,
                if kind == Dataset::ApplicationGrants {
                    "grants"
                } else {
                    "tokens"
                }
            );
            let (final_page, key) = if app
                .protocol
                .is_some_and(tally_core::ApplicationProtocol::is_oauth)
            {
                let app = app.clone();
                let fetched = async {
                    if kind == Dataset::ApplicationGrants {
                        let (records, final_page, key) =
                            grant_chunk(client, origin, &path, token, &app, &mut state).await?;
                        Ok::<_, anyhow::Error>((records, final_page, key))
                    } else {
                        let (rows, next, key) =
                            fetch(client, origin, &path, state.next_metadata.as_deref(), token)
                                .await?;
                        let records = rows
                            .iter()
                            .map(|row| crate::okta_oauth::metadata(row, &app, kind))
                            .collect::<Result<Vec<_>>>()?;
                        state.next_metadata = next;
                        Ok((records, state.next_metadata.is_none(), key))
                    }
                }
                .await;
                match fetched {
                    Ok((records, final_page, key)) => {
                        dataset.examined = u32::try_from(records.len())?;
                        dataset.records = records;
                        (final_page, key)
                    }
                    Err(error) => {
                        dataset.status = crate::oauth::failure(&error);
                        (
                            true,
                            format!(
                                "failed:{}:{}",
                                state.next_metadata.as_deref().unwrap_or(&path),
                                state.metadata_offset
                            ),
                        )
                    }
                }
            } else {
                dataset.status = Status::Unsupported;
                (true, "non-oauth-application".into())
            };
            session.add(dataset, final_page, &key).await?;
            if final_page {
                if state.phase == AppPhase::Grants {
                    state.phase = AppPhase::Tokens;
                    state.next_metadata = None;
                    state.metadata_offset = 0;
                    state.metadata_digest = None;
                } else {
                    state.next_application();
                }
            }
        }
        AppPhase::Finish => {
            if state.matched == 0 {
                for kind in [Dataset::ApplicationGrants, Dataset::RefreshTokens] {
                    let status = if state.applications_status == Status::Complete {
                        Status::NotCollected
                    } else {
                        state.applications_status
                    };
                    session
                        .add(session.dataset(kind, "unqueried", status), true, "coverage")
                        .await?;
                }
            }
            for kind in [Dataset::UserSignIns, Dataset::ServicePrincipalSignIns] {
                session
                    .add(
                        session.dataset(kind, "tenant", Status::Unsupported),
                        true,
                        "coverage",
                    )
                    .await?;
            }
            if state.applications_status == Status::Complete {
                for kind in [Dataset::ApplicationGrants, Dataset::RefreshTokens] {
                    session.traversal(kind, OAuthScopeRole::Application);
                }
            }
            session.cursor.done = true;
        }
        _ => anyhow::bail!("Okta checkpoint phase"),
    }
    session.cursor.state = SourceCursor::Okta(state);
    Ok(())
}
