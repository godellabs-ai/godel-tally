use super::{
    AppPhase, Context, Dataset, Duration, JobCredentials, LeasedConnectorJob, OAuthScopeRole,
    Result, Session, SourceCursor, Status, ensure, oauth, scoped_url,
};
use serde_json::Value;
use tally_connectors::oauth::SourceRecord;

pub(super) async fn step(
    session: &mut Session<'_>,
    credentials: &JobCredentials,
    client: &reqwest::Client,
    job: &LeasedConnectorJob,
) -> Result<()> {
    let token = crate::graph::application_token(
        client,
        &session.cursor.tenant,
        credentials
            .require("client_id")
            .map_err(anyhow::Error::msg)?,
        credentials
            .require("client_secret")
            .map_err(anyhow::Error::msg)?,
    )
    .await?;
    let enabled = job.config_refs["collect_sign_ins"]
        .as_bool()
        .unwrap_or(false);
    let window = job.config_refs["sign_in_window_seconds"]
        .as_i64()
        .unwrap_or(86400);
    ensure!((300..=604_800).contains(&window), "Entra sign-in window");
    step_with_token(
        session,
        client,
        "https://graph.microsoft.com",
        &token,
        enabled,
        window,
    )
    .await
}
async fn fetch(
    client: &reqwest::Client,
    origin: &str,
    path: &str,
    query: &[(&str, String)],
    next: Option<&str>,
    token: &str,
) -> Result<(Vec<Value>, Option<String>, String)> {
    let mut url = scoped_url(origin, path, next)?;
    if next.is_none() {
        url.query_pairs_mut()
            .extend_pairs(query.iter().map(|(k, v)| (*k, v)));
        url.query_pairs_mut().append_pair("$top", "20");
    }
    for attempt in 0..3 {
        let response = client.get(url.clone()).bearer_auth(token).send().await?;
        if (response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
            || response.status().is_server_error())
            && attempt < 2
        {
            let delay = response
                .headers()
                .get("retry-after")
                .and_then(|h| h.to_str().ok())
                .and_then(|v| v.parse::<u64>().ok())
                .unwrap_or(1 << attempt)
                .clamp(1, 30);
            tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
            continue;
        }
        let body =
            crate::pull_support::bounded_response(response.error_for_status()?, "Entra OAuth page")
                .await?;
        let value: Value = serde_json::from_slice(&body)?;
        let rows = value["value"]
            .as_array()
            .context("Entra page rows")?
            .clone();
        ensure!(
            rows.len() <= tally_core::SNAPSHOT_PAGE_SIZE,
            "Entra page row bound"
        );
        let next = value
            .get("@odata.nextLink")
            .filter(|v| !v.is_null())
            .map(|v| scoped_url(origin, path, Some(v.as_str().context("Entra page link")?)))
            .transpose()?;
        ensure!(next.as_ref() != Some(&url), "Entra pagination cycle");
        return Ok((rows, next.map(String::from), url.into()));
    }
    anyhow::bail!("Entra retry budget")
}
#[allow(clippy::too_many_lines)]
pub(super) async fn step_with_token(
    session: &mut Session<'_>,
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    sign_ins: bool,
    window: i64,
) -> Result<()> {
    let SourceCursor::Entra(mut state) = session.cursor.state.clone() else {
        anyhow::bail!("Entra cursor type")
    };
    match state.phase {
        AppPhase::Registrations | AppPhase::Applications => {
            let registrations = state.phase == AppPhase::Registrations;
            let kind = if registrations {
                Dataset::ApplicationRegistrations
            } else {
                Dataset::ServicePrincipals
            };
            let path = if registrations {
                "/v1.0/applications"
            } else {
                "/v1.0/servicePrincipals"
            };
            let fields = if registrations {
                "id,appId,displayName,publisherDomain,web"
            } else {
                "id,appId,displayName,publisherName,homepage,accountEnabled"
            };
            let mut dataset = session.dataset(kind, "tenant", Status::Complete);
            let result = async {
                let (rows, next, key) = fetch(
                    client,
                    origin,
                    path,
                    &[("$select", fields.into())],
                    state.next_apps.as_deref(),
                    token,
                )
                .await?;
                ensure!(rows.len() <= 20, "Entra application page bound");
                let apps = rows
                    .iter()
                    .map(crate::oauth::app)
                    .collect::<Result<Vec<_>>>()?
                    .into_iter()
                    .filter(|app| oauth::identify(app).is_some())
                    .collect::<Vec<_>>();
                Ok::<_, anyhow::Error>((rows.len(), apps, next, key))
            }
            .await;
            let (final_page, key) = match result {
                Ok((examined, apps, next, key)) => {
                    dataset.examined = u32::try_from(examined)?;
                    dataset.records = apps
                        .iter()
                        .cloned()
                        .map(|app| SourceRecord::Application { app })
                        .collect();
                    state.next_apps = next;
                    let final_page = state.next_apps.is_none();
                    if registrations {
                        if final_page {
                            state.phase = AppPhase::Applications;
                        }
                    } else {
                        state.matched += apps.len() as u64;
                        state.apps = apps;
                        state.index = 0;
                        state.phase = if state.apps.is_empty() {
                            if final_page {
                                AppPhase::Finish
                            } else {
                                AppPhase::Applications
                            }
                        } else {
                            AppPhase::Grants
                        };
                    }
                    (final_page, key)
                }
                Err(error) => {
                    dataset.status = crate::oauth::failure(&error);
                    let key = format!("failed:{}", state.next_apps.as_deref().unwrap_or(path));
                    state.next_apps = None;
                    if registrations {
                        state.phase = AppPhase::Applications;
                    } else {
                        state.applications_status = dataset.status;
                        state.phase = AppPhase::Finish;
                    }
                    (true, key)
                }
            };
            session.add(dataset, final_page, &key).await?;
        }
        AppPhase::Grants | AppPhase::Roles | AppPhase::SignIns => {
            let app = state
                .apps
                .get(state.index)
                .context("Entra current application")?;
            let kind = match state.phase {
                AppPhase::Grants => Dataset::DelegatedGrants,
                AppPhase::Roles => Dataset::AppRoleAssignments,
                _ => Dataset::UserSignIns,
            };
            let scope = if kind.is_authentication() {
                app.client_id.as_deref().context("Entra client ID")?
            } else {
                &app.id
            };
            if kind.is_authentication() && session.finished_scope(kind, scope).await? {
                state.next_application();
                session.cursor.state = SourceCursor::Entra(state);
                return Ok(());
            }
            let mut dataset = crate::oauth::dataset(
                kind,
                scope,
                Status::Complete,
                session.cursor.observed_at,
                window,
            );
            let (path, query) = match kind {
                Dataset::DelegatedGrants => (
                    "/v1.0/oauth2PermissionGrants".to_owned(),
                    vec![("$filter", format!("clientId eq '{}'", app.id))],
                ),
                Dataset::AppRoleAssignments => (
                    format!("/v1.0/servicePrincipals/{}/appRoleAssignments", app.id),
                    vec![],
                ),
                _ => (
                    "/v1.0/auditLogs/signIns".into(),
                    vec![(
                        "$filter",
                        format!(
                            "createdDateTime ge {} and createdDateTime le {} and appId eq '{}'",
                            (session.cursor.observed_at - Duration::seconds(window)).to_rfc3339(),
                            session.cursor.observed_at.to_rfc3339(),
                            scope
                        ),
                    )],
                ),
            };
            let (final_page, key) = if kind.is_authentication() && !sign_ins {
                dataset.status = Status::NotCollected;
                (true, "disabled".into())
            } else {
                let result = async {
                    let (rows, next, key) = fetch(
                        client,
                        origin,
                        &path,
                        &query,
                        state.next_metadata.as_deref(),
                        token,
                    )
                    .await?;
                    let records = if kind.is_authentication() {
                        crate::oauth::project_sign_ins(&rows, app)?
                    } else {
                        crate::oauth::project_grants(
                            &rows,
                            app,
                            kind,
                            &session.cursor.tenant,
                            &std::collections::BTreeMap::new(),
                        )?
                    };
                    Ok::<_, anyhow::Error>((rows.len(), records, next, key))
                }
                .await;
                match result {
                    Ok((examined, records, next, key)) => {
                        dataset.examined = u32::try_from(examined)?;
                        dataset.records = records;
                        state.next_metadata = next;
                        (state.next_metadata.is_none(), key)
                    }
                    Err(error) => {
                        dataset.status = crate::oauth::failure(&error);
                        (
                            true,
                            format!("failed:{}", state.next_metadata.as_deref().unwrap_or(&path)),
                        )
                    }
                }
            };
            session.add(dataset, final_page, &key).await?;
            if final_page {
                state.next_metadata = None;
                match state.phase {
                    AppPhase::Grants => state.phase = AppPhase::Roles,
                    AppPhase::Roles => state.phase = AppPhase::SignIns,
                    _ => state.next_application(),
                }
            }
        }
        AppPhase::Finish => {
            if state.matched == 0 {
                for kind in [
                    Dataset::DelegatedGrants,
                    Dataset::AppRoleAssignments,
                    Dataset::UserSignIns,
                ] {
                    let status = if state.applications_status == Status::Complete {
                        Status::NotCollected
                    } else {
                        state.applications_status
                    };
                    session
                        .add(
                            crate::oauth::dataset(
                                kind,
                                "unqueried",
                                status,
                                session.cursor.observed_at,
                                window,
                            ),
                            true,
                            "coverage",
                        )
                        .await?;
                }
            }
            session
                .add(
                    crate::oauth::dataset(
                        Dataset::ServicePrincipalSignIns,
                        "tenant",
                        Status::Unsupported,
                        session.cursor.observed_at,
                        window,
                    ),
                    true,
                    "coverage",
                )
                .await?;
            if state.applications_status == Status::Complete {
                for kind in [
                    Dataset::DelegatedGrants,
                    Dataset::AppRoleAssignments,
                    Dataset::UserSignIns,
                ] {
                    session.traversal(kind, OAuthScopeRole::Application);
                }
            }
            session.cursor.done = true;
        }
        AppPhase::Tokens => anyhow::bail!("Entra checkpoint phase"),
    }
    session.cursor.state = SourceCursor::Entra(state);
    Ok(())
}
