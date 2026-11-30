//! Project/region-scoped Vertex reasoning engine inventory; no data-plane requests.
use super::{Dataset, JobCredentials, LeasedConnectorJob, Result, ScopeKind, Session, ensure};
use anyhow::Context;
use chrono::{DateTime, Utc};
use gcp_auth::TokenProvider;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tally_connectors::saas_inventory::{
    self as inventory, ScopePage, SourceApplication, SourceRecord,
};
use tally_core::{ManagedAgentKind, SaasResourceStatus, SnapshotCollectionStatus as Status};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct VertexCursor {
    next_page_token: Option<String>,
    finished: bool,
}
pub(super) async fn step(
    session: &mut Session<'_>,
    credentials: &JobCredentials,
    client: &reqwest::Client,
    job: &LeasedConnectorJob,
) -> Result<()> {
    if matches!(&session.cursor.state, super::SourceCursor::Vertex(state) if state.finished) {
        session.cursor.done = true;
        return Ok(());
    }
    let region = job.config_refs["region"]
        .as_str()
        .context("Vertex region missing")?;
    ensure!(
        inventory::valid_vertex_region(region),
        "Vertex region invalid"
    );
    let scope = ["https://www.googleapis.com/auth/cloud-platform"];
    let token = if let Some(key) =
        crate::gcp_service_account_credentials(credentials).map_err(anyhow::Error::msg)?
    {
        ensure!(
            inventory::valid_vertex_service_account(&key.json),
            "Vertex service-account configuration"
        );
        gcp_auth::CustomServiceAccount::from_json(&key.json)
            .map_err(|_| anyhow::anyhow!("Vertex service-account key invalid"))?
            .token(&scope)
            .await
            .map_err(|error| {
                crate::pull_failure::gcp_token(&error, "Vertex authentication failed")
            })?
    } else {
        crate::ambient_identity::ensure_allowed("Google Cloud")?;
        gcp_auth::provider()
            .await
            .map_err(|_| anyhow::anyhow!("Vertex default credentials unavailable"))?
            .token(&scope)
            .await
            .map_err(|error| {
                crate::pull_failure::gcp_token(&error, "Vertex authentication failed")
            })?
    };
    step_with_token(
        session,
        client,
        &format!("https://{region}-aiplatform.googleapis.com"),
        region,
        token.as_str(),
    )
    .await
}
pub(super) async fn step_with_token(
    session: &mut Session<'_>,
    client: &reqwest::Client,
    origin: &str,
    region: &str,
    token: &str,
) -> Result<()> {
    let super::SourceCursor::Vertex(mut state) = session.cursor.state.clone() else {
        anyhow::bail!("Vertex checkpoint type");
    };
    if state.finished {
        session.cursor.done = true;
        return Ok(());
    }
    let source_page = format!(
        "reasoning-engines:{region}:{}",
        state.next_page_token.as_deref().unwrap_or("")
    );
    let mut page = ScopePage {
        dataset: Dataset::ManagedAgents,
        scope_kind: ScopeKind::Tenant,
        scope_id: format!("reasoning-engines:{region}"),
        page_number: 0,
        previous_digest: None,
        source_page_key: String::new(),
        final_page: true,
        status: Status::Complete,
        examined: 0,
        records: vec![],
    };
    match acquire(
        session,
        client,
        origin,
        region,
        token,
        state.next_page_token.as_deref(),
    )
    .await
    {
        Ok((records, next)) => {
            page.examined = u32::try_from(records.len())?;
            page.records = records;
            page.final_page = next.is_none();
            state.finished = next.is_none();
            state.next_page_token = next;
        }
        Err(error) => {
            page.status = crate::oauth::failure(&error);
            state.finished = true;
        }
    }
    session.add(page, &source_page).await?;
    session.cursor.state = super::SourceCursor::Vertex(state);
    Ok(())
}
async fn acquire(
    session: &Session<'_>,
    client: &reqwest::Client,
    origin: &str,
    region: &str,
    token: &str,
    continuation: Option<&str>,
) -> Result<(Vec<SourceRecord>, Option<String>)> {
    let project = &session.cursor.tenant;
    ensure!(
        inventory::valid_vertex_project(project) && inventory::valid_vertex_region(region),
        "Vertex scope invalid"
    );
    let mut url = reqwest::Url::parse(origin)?.join(&format!(
        "/v1/projects/{project}/locations/{region}/reasoningEngines"
    ))?;
    url.query_pairs_mut()
        .append_pair("pageSize", "100")
        .append_pair(
            "fields",
            "reasoningEngines(name,displayName,updateTime),nextPageToken",
        );
    if let Some(value) = continuation {
        ensure!(valid_token(value), "Vertex checkpoint token");
        url.query_pairs_mut().append_pair("pageToken", value);
    }
    let value = fetch(client, url, token).await?;
    let object = value.as_object().context("Vertex page must be an object")?;
    ensure!(!object.contains_key("error"), "Vertex error envelope");
    // Protobuf JSON omits empty repeated fields. An empty response object is a valid empty list.
    let rows = match object.get("reasoningEngines") {
        Some(value) => value
            .as_array()
            .context("Vertex engine list type")?
            .as_slice(),
        None if object.keys().all(|key| key == "nextPageToken") => &[],
        None => anyhow::bail!("Vertex missing engine list"),
    };
    ensure!(rows.len() <= 100, "Vertex page bound");
    let next = object
        .get("nextPageToken")
        .map(|v| {
            let next = v.as_str().context("Vertex token type")?;
            if next.is_empty() {
                return Ok(None);
            }
            ensure!(
                valid_token(next) && Some(next) != continuation,
                "Vertex invalid/repeated token"
            );
            Ok::<_, anyhow::Error>(Some(next.to_owned()))
        })
        .transpose()?
        .flatten();
    let records = rows
        .iter()
        .map(|row| runtime(row, project, region))
        .collect::<Result<Vec<_>>>()?;
    Ok((records, next))
}
async fn fetch(client: &reqwest::Client, url: reqwest::Url, token: &str) -> Result<Value> {
    for attempt in 0..3 {
        let response = client
            .get(url.clone())
            .bearer_auth(token)
            .header("accept", "application/json")
            .send()
            .await?;
        if (response.status() == reqwest::StatusCode::TOO_MANY_REQUESTS
            || response.status().is_server_error())
            && attempt < 2
        {
            let delay = response
                .headers()
                .get("retry-after")
                .and_then(|h| h.to_str().ok())
                .and_then(|h| h.parse::<u64>().ok())
                .unwrap_or(1 << attempt)
                .clamp(1, 30);
            tokio::time::sleep(std::time::Duration::from_secs(delay)).await;
            continue;
        }
        let response = response.error_for_status()?;
        ensure!(
            response.status() == reqwest::StatusCode::OK,
            "Vertex unexpected status"
        );
        let body =
            crate::pull_support::bounded_response(response, "Vertex runtime metadata").await?;
        return Ok(serde_json::from_slice(&body)?);
    }
    anyhow::bail!("Vertex retry budget")
}
fn valid_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 8192
        && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}
fn runtime(row: &Value, project: &str, region: &str) -> Result<SourceRecord> {
    let id = crate::oauth::text(row, "name", 512)?;
    ensure!(
        inventory::valid_vertex_resource(&id, project, region),
        "Vertex resource scope mismatch"
    );
    let updated = DateTime::parse_from_rfc3339(&crate::oauth::text(row, "updateTime", 64)?)?
        .with_timezone(&Utc);
    Ok(SourceRecord::ManagedAgent {
        id,
        name: crate::oauth::text(row, "displayName", 256)?,
        app: SourceApplication {
            id: "google_vertex_agent_engine".into(),
            name: "Google Vertex AI Agent Engine".into(),
            publisher: None,
            version: None,
            domains: vec![],
        },
        kind: ManagedAgentKind::AgentRuntime,
        status: SaasResourceStatus::Configured,
        configured_model: None,
        updated_at: Some(updated),
    })
}
