//! Account/region-scoped `AgentCore` control-plane runtime inventory. No data-plane calls.
use super::{Dataset, JobCredentials, LeasedConnectorJob, Result, ScopeKind, Session, ensure};
use anyhow::Context;
use aws_credential_types::provider::ProvideCredentials;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tally_connectors::saas_inventory::{
    self as inventory, ScopePage, SourceApplication, SourceRecord,
};
use tally_core::{ManagedAgentKind, SaasResourceStatus, SnapshotCollectionStatus as Status};

#[derive(Deserialize)]
struct IdentityResponse {
    #[serde(rename = "GetCallerIdentityResult")]
    result: Identity,
}
#[derive(Deserialize)]
struct Identity {
    #[serde(rename = "Account")]
    account: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct AgentCoreCursor {
    next_token: Option<String>,
    finished: bool,
}

pub(super) async fn step(
    session: &mut Session<'_>,
    credentials: &JobCredentials,
    client: &reqwest::Client,
    job: &LeasedConnectorJob,
) -> Result<()> {
    if matches!(&session.cursor.state, super::SourceCursor::AgentCore(state) if state.finished) {
        session.cursor.done = true;
        return Ok(());
    }
    let region = job.config_refs["region"]
        .as_str()
        .context("AgentCore region missing")?;
    ensure!(
        inventory::valid_agentcore_region(region),
        "AgentCore region invalid"
    );
    let builder = aws_config::defaults(aws_config::BehaviorVersion::latest())
        .region(aws_config::Region::new(region.to_owned()))
        .timeout_config(
            aws_config::timeout::TimeoutConfig::builder()
                .connect_timeout(std::time::Duration::from_secs(10))
                .operation_timeout(std::time::Duration::from_secs(30))
                .build(),
        );
    let shared = if let Some(keys) =
        crate::aws_static_credentials(credentials).map_err(anyhow::Error::msg)?
    {
        builder
            .credentials_provider(aws_credential_types::Credentials::new(
                keys.access_key_id,
                keys.secret_access_key,
                keys.session_token,
                None,
                "tally-agentcore",
            ))
            .load()
            .await
    } else {
        crate::ambient_identity::ensure_allowed("AWS")?;
        builder.load().await
    };
    // Freeze one resolved identity for both STS and inventory, including an empty page.
    let resolved = shared
        .credentials_provider()
        .context("AWS credential provider unavailable")?
        .provide_credentials()
        .await
        .map_err(|_| anyhow::anyhow!("AWS credentials unavailable"))?;
    let shared = shared
        .into_builder()
        .credentials_provider(
            aws_credential_types::provider::SharedCredentialsProvider::new(resolved),
        )
        .build();
    step_with_endpoints(
        session,
        client,
        &shared,
        region,
        &format!("https://sts.{region}.amazonaws.com/"),
        &format!("https://bedrock-agentcore-control.{region}.amazonaws.com"),
    )
    .await
}

pub(super) async fn step_with_endpoints(
    session: &mut Session<'_>,
    client: &reqwest::Client,
    shared: &aws_config::SdkConfig,
    region: &str,
    sts: &str,
    origin: &str,
) -> Result<()> {
    let super::SourceCursor::AgentCore(mut state) = session.cursor.state.clone() else {
        anyhow::bail!("AgentCore checkpoint type");
    };
    if state.finished {
        session.cursor.done = true;
        return Ok(());
    }
    let source_page = format!(
        "runtimes:{region}:{}",
        state.next_token.as_deref().unwrap_or("")
    );
    let mut page = ScopePage {
        dataset: Dataset::ManagedAgents,
        scope_kind: ScopeKind::Tenant,
        scope_id: format!("runtimes:{region}"),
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
        shared,
        region,
        sts,
        origin,
        state.next_token.as_deref(),
    )
    .await
    {
        Ok((records, next)) => {
            ensure!(
                next.is_none() || next != state.next_token,
                "AgentCore repeated continuation"
            );
            page.examined = u32::try_from(records.len())?;
            page.records = records;
            page.final_page = next.is_none();
            state.finished = next.is_none();
            state.next_token = next;
        }
        Err(error) => {
            page.status = crate::oauth::failure(&error);
            state.finished = true;
        }
    }
    session.add(page, &source_page).await?;
    session.cursor.state = super::SourceCursor::AgentCore(state);
    Ok(())
}
#[allow(clippy::too_many_arguments)]
async fn acquire(
    session: &Session<'_>,
    client: &reqwest::Client,
    shared: &aws_config::SdkConfig,
    region: &str,
    sts: &str,
    origin: &str,
    token: Option<&str>,
) -> Result<(Vec<SourceRecord>, Option<String>)> {
    ensure!(
        inventory::valid_aws_account(&session.cursor.tenant)
            && inventory::valid_agentcore_region(region),
        "AgentCore scope"
    );
    let response = crate::aws::signed_post(
        client,
        shared,
        &crate::aws::SignedPost {
            endpoint: sts,
            region,
            service: "sts",
            content_type: "application/x-www-form-urlencoded",
            signed_headers: &[],
            body: b"Action=GetCallerIdentity&Version=2011-06-15",
            operation: "AgentCore account check",
        },
    )
    .await?
    .error_for_status()?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "STS unexpected status"
    );
    let body = crate::pull_support::bounded_response(response, "AWS account identity").await?;
    let identity: IdentityResponse = quick_xml::de::from_reader(body.as_slice())?;
    ensure!(
        identity.result.account == session.cursor.tenant,
        "AgentCore credential account mismatch"
    );
    let mut url = reqwest::Url::parse(origin)?.join("/runtimes/")?;
    url.query_pairs_mut().append_pair("maxResults", "100");
    if let Some(token) = token {
        ensure!(valid_token(token), "AgentCore checkpoint token");
        url.query_pairs_mut().append_pair("nextToken", token);
    }
    let response = crate::aws::signed_post(
        client,
        shared,
        &crate::aws::SignedPost {
            endpoint: url.as_str(),
            region,
            service: "bedrock-agentcore",
            content_type: "application/json",
            signed_headers: &[],
            body: b"",
            operation: "AgentCore runtime inventory",
        },
    )
    .await?
    .error_for_status()?;
    ensure!(
        response.status() == reqwest::StatusCode::OK,
        "AgentCore unexpected status"
    );
    let body =
        crate::pull_support::bounded_response(response, "AgentCore runtime metadata").await?;
    let value: Value = serde_json::from_slice(&body)?;
    let rows = value["agentRuntimes"]
        .as_array()
        .context("AgentCore missing runtime page")?;
    ensure!(rows.len() <= 100, "AgentCore page bound");
    let next = value
        .get("nextToken")
        .filter(|v| !v.is_null())
        .map(|v| {
            let next = v.as_str().context("AgentCore continuation type")?;
            ensure!(
                valid_token(next) && Some(next) != token,
                "AgentCore invalid/repeated continuation"
            );
            Ok::<_, anyhow::Error>(next.to_owned())
        })
        .transpose()?;
    let records = rows
        .iter()
        .map(|row| runtime(row, &session.cursor.tenant, region))
        .collect::<Result<Vec<_>>>()?;
    Ok((records, next))
}
fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 2048
        && !token.chars().any(|c| c.is_whitespace() || c.is_control())
}
fn runtime(row: &Value, account: &str, region: &str) -> Result<SourceRecord> {
    let arn = crate::oauth::text(row, "agentRuntimeArn", 512)?;
    let id = crate::oauth::text(row, "agentRuntimeId", 128)?;
    ensure!(
        inventory::valid_agentcore_arn(&arn, account, region)
            && arn.rsplit('/').next() == Some(id.as_str()),
        "AgentCore runtime scope mismatch"
    );
    // DateTimestamp is explicitly ISO-8601 in the AWS service model, unlike default rest-json timestamps.
    let updated = DateTime::parse_from_rfc3339(&crate::oauth::text(row, "lastUpdatedAt", 64)?)?
        .with_timezone(&Utc);
    Ok(SourceRecord::ManagedAgent {
        id: arn,
        name: crate::oauth::text(row, "agentRuntimeName", 256)?,
        app: SourceApplication {
            id: "amazon_bedrock_agentcore".into(),
            name: "Amazon Bedrock AgentCore".into(),
            publisher: None,
            version: None,
            domains: vec![],
        },
        kind: ManagedAgentKind::AgentRuntime,
        // ListAgentRuntimes status: CREATING, CREATE_FAILED, UPDATING, UPDATE_FAILED, READY,
        // DELETING. A failed create or update exists but does not run; anything else, including
        // a status AWS adds later, stays configured.
        status: match row["status"].as_str() {
            Some("CREATE_FAILED" | "UPDATE_FAILED") => SaasResourceStatus::Failed,
            _ => SaasResourceStatus::Configured,
        },
        configured_model: None,
        updated_at: Some(updated),
    })
}

#[cfg(test)]
mod status_tests {
    use super::*;

    #[test]
    fn failed_runtimes_are_reported_failed_not_configured() {
        // F-019: both runtimes were CREATE_FAILED in AWS, but Tally showed plain "configured".
        let account = "123456789012";
        let row = |status: &str| serde_json::json!({"agentRuntimeArn":format!("arn:aws:bedrock-agentcore:us-east-1:{account}:runtime/Runtime_1-0123456789"),"agentRuntimeId":"Runtime_1-0123456789","agentRuntimeName":"Runtime_1","status":status,"lastUpdatedAt":"2026-10-01T10:00:00.123456Z"});
        let status = |value: &str| match runtime(&row(value), account, "us-east-1").unwrap() {
            SourceRecord::ManagedAgent { status, .. } => status,
            _ => panic!("managed agent"),
        };
        for failed in ["CREATE_FAILED", "UPDATE_FAILED"] {
            assert_eq!(status(failed), SaasResourceStatus::Failed, "{failed}");
        }
        for configured in ["READY", "CREATING", "UPDATING", "DELETING", "SOMETHING_NEW"] {
            assert_eq!(
                status(configured),
                SaasResourceStatus::Configured,
                "{configured}"
            );
        }
    }
}
