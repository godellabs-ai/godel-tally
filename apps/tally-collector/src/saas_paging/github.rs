//! GitHub.com organization installation and billed-seat metadata; no repository access.
use super::{
    Dataset, JobCredentials, LeasedConnectorJob, Result, ScopeKind, Session, ensure, inventory,
};
use anyhow::Context;
use chrono::{DateTime, NaiveDate, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;
use tally_connectors::saas_inventory::{ScopePage, SourceApplication, SourceRecord, SourceSubject};
use tally_core::{SaasResourceStatus, SaasSubjectKind, SnapshotCollectionStatus as Status};

const API_VERSION: &str = "2026-03-10";
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    #[default]
    Installations,
    Seats,
    Finish,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GitHubCursor {
    phase: Phase,
    page: u32,
    total: Option<u64>,
    examined: u64,
}
impl Default for GitHubCursor {
    fn default() -> Self {
        Self {
            phase: Phase::Installations,
            page: 1,
            total: None,
            examined: 0,
        }
    }
}
impl GitHubCursor {
    fn advance(&mut self) {
        self.phase = if self.phase == Phase::Installations {
            Phase::Seats
        } else {
            Phase::Finish
        };
        self.page = 1;
        self.total = None;
        self.examined = 0;
    }
}
pub(super) async fn step(
    session: &mut Session<'_>,
    credentials: &JobCredentials,
    client: &reqwest::Client,
    job: &LeasedConnectorJob,
) -> Result<()> {
    let organization = credentials
        .require("organization")
        .map_err(anyhow::Error::msg)?;
    let token = credentials
        .require("api_token")
        .map_err(anyhow::Error::msg)?;
    step_with_token(
        session,
        client,
        "https://api.github.com",
        organization,
        token,
        job.config_refs["collect_copilot_seats"]
            .as_bool()
            .unwrap_or(false),
    )
    .await
}
pub(super) async fn step_with_token(
    session: &mut Session<'_>,
    client: &reqwest::Client,
    origin: &str,
    organization: &str,
    token: &str,
    seats: bool,
) -> Result<()> {
    let super::SourceCursor::GitHub(mut state) = session.cursor.state.clone() else {
        anyhow::bail!("GitHub checkpoint type");
    };
    if state.phase == Phase::Finish {
        session.cursor.done = true;
        return Ok(());
    }
    ensure!(
        tally_connectors::saas_inventory::valid_github_organization(organization),
        "GitHub organization"
    );
    let apps = state.phase == Phase::Installations;
    let path = if apps {
        format!("/orgs/{organization}/installations")
    } else {
        format!("/orgs/{organization}/copilot/billing/seats")
    };
    let mut page = ScopePage {
        dataset: if apps {
            Dataset::Applications
        } else {
            Dataset::Seats
        },
        scope_kind: ScopeKind::Tenant,
        scope_id: "tenant".into(),
        page_number: 0,
        previous_digest: None,
        source_page_key: String::new(),
        final_page: true,
        status: Status::Complete,
        examined: 0,
        records: vec![],
    };
    let key = format!("{path}?per_page=100&page={}", state.page);
    if !apps && !seats {
        page.status = Status::NotCollected;
        state.advance();
    } else {
        let result = acquire_page(
            session,
            &mut state,
            client,
            origin,
            organization,
            token,
            &path,
        )
        .await;
        match result {
            Ok((records, examined, more)) => {
                page.records = records;
                page.examined = examined;
                page.final_page = !more;
                if more {
                    state.page = state.page.checked_add(1).context("GitHub page bound")?;
                } else {
                    state.advance();
                }
            }
            Err(error) => {
                page.status = crate::oauth::failure(&error);
                state.advance();
            }
        }
    }
    session.add(page, &key).await?;
    session.cursor.state = super::SourceCursor::GitHub(state);
    Ok(())
}
#[allow(clippy::too_many_arguments)]
async fn acquire_page(
    session: &Session<'_>,
    state: &mut GitHubCursor,
    client: &reqwest::Client,
    origin: &str,
    organization: &str,
    token: &str,
    path: &str,
) -> Result<(Vec<SourceRecord>, u32, bool)> {
    let org_url = reqwest::Url::parse(origin)?.join(&format!("/orgs/{organization}"))?;
    let (org, _) = fetch(client, org_url, token).await?;
    ensure!(
        org["type"] == "Organization" && id(&org, "id")? == session.cursor.tenant,
        "GitHub organization identity mismatch"
    );
    ensure!(
        crate::oauth::text(&org, "login", 39)?.eq_ignore_ascii_case(organization),
        "GitHub organization login mismatch"
    );
    let mut url = reqwest::Url::parse(origin)?.join(path)?;
    url.query_pairs_mut()
        .append_pair("per_page", "100")
        .append_pair("page", &state.page.to_string());
    let (value, links) = fetch(client, url.clone(), token).await?;
    let apps = state.phase == Phase::Installations;
    let total = value[if apps { "total_count" } else { "total_seats" }]
        .as_u64()
        .context("GitHub total missing")?;
    let rows = value[if apps { "installations" } else { "seats" }]
        .as_array()
        .context("GitHub page rows missing")?;
    ensure!(
        rows.len() <= 100
            && total <= 10_000_000
            && state.total.is_none_or(|previous| previous == total),
        "GitHub changed total or page bound"
    );
    let seen = state
        .examined
        .checked_add(u64::try_from(rows.len())?)
        .context("GitHub count bound")?;
    ensure!(
        seen <= total && (!rows.is_empty() || total == 0),
        "GitHub inconsistent page count"
    );
    let more = next_page(&links, &url, state.page)?;
    ensure!(
        more == (seen < total),
        "GitHub pagination disagrees with total"
    );
    let mut ids = BTreeSet::new();
    let mut records = Vec::new();
    for row in rows {
        let record = if apps {
            installation(row, &session.cursor.tenant)?
        } else {
            seat(row)?
        };
        let record_id = match &record {
            SourceRecord::ApplicationInstallation { id, .. }
            | SourceRecord::SeatAssignment { id, .. } => id,
            SourceRecord::ManagedAgent { .. } => unreachable!(),
        };
        ensure!(
            ids.insert(record_id.clone()),
            "GitHub duplicate page member"
        );
        if inventory::identify(record.app()).is_some() {
            records.push(record);
        }
    }
    state.total = Some(total);
    state.examined = seen;
    Ok((records, u32::try_from(rows.len())?, more))
}
async fn fetch(
    client: &reqwest::Client,
    url: reqwest::Url,
    token: &str,
) -> Result<(Value, Vec<String>)> {
    for attempt in 0..3 {
        let response = client
            .get(url.clone())
            .bearer_auth(token)
            .header("accept", "application/vnd.github+json")
            .header("x-github-api-version", API_VERSION)
            .header("user-agent", "godel-tally-inventory")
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
            "GitHub unexpected status"
        );
        let links = response
            .headers()
            .get_all("link")
            .iter()
            .map(|h| h.to_str().map(str::to_owned))
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let body =
            crate::pull_support::bounded_response(response, "GitHub inventory metadata").await?;
        return Ok((serde_json::from_slice(&body)?, links));
    }
    anyhow::bail!("GitHub retry budget")
}
fn next_page(headers: &[String], current: &reqwest::Url, page: u32) -> Result<bool> {
    let mut next = false;
    ensure!(
        headers.iter().map(String::len).sum::<usize>() <= 8192,
        "GitHub Link header bound"
    );
    for link in headers.iter().flat_map(|h| h.split(',')) {
        let mut parts = link.trim().split(';');
        let address = parts.next().context("GitHub Link address")?.trim();
        let relation = parts.find_map(|part| part.trim().strip_prefix("rel="));
        let Some(relation) = relation else {
            anyhow::bail!("GitHub Link relation");
        };
        if !relation
            .trim_matches('"')
            .split_ascii_whitespace()
            .any(|rel| rel == "next")
        {
            continue;
        }
        ensure!(!next, "GitHub duplicate next link");
        let url = reqwest::Url::parse(
            address
                .strip_prefix('<')
                .and_then(|s| s.strip_suffix('>'))
                .context("GitHub Link syntax")?,
        )?;
        ensure!(
            url.origin() == current.origin()
                && url.path() == current.path()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none(),
            "GitHub pagination scope"
        );
        let pairs: Vec<_> = url.query_pairs().collect();
        ensure!(
            pairs.len() == 2
                && pairs
                    .iter()
                    .filter(|(k, v)| k == "per_page" && v == "100")
                    .count()
                    == 1
                && pairs
                    .iter()
                    .filter(|(k, v)| k == "page" && v.parse::<u32>().ok() == page.checked_add(1))
                    .count()
                    == 1,
            "GitHub pagination sequence"
        );
        next = true;
    }
    Ok(next)
}
fn id(row: &Value, key: &str) -> Result<String> {
    let id = row[key]
        .as_u64()
        .filter(|id| *id > 0)
        .context("GitHub numeric ID missing")?;
    Ok(id.to_string())
}
fn date(row: &Value, key: &str) -> Result<Option<DateTime<Utc>>> {
    row.get(key)
        .filter(|v| !v.is_null())
        .map(|v| {
            Ok(
                DateTime::parse_from_rfc3339(v.as_str().context("GitHub timestamp")?)?
                    .with_timezone(&Utc),
            )
        })
        .transpose()
}
fn installation(row: &Value, tenant: &str) -> Result<SourceRecord> {
    ensure!(
        row["target_type"] == "Organization"
            && row["account"]["type"] == "Organization"
            && id(row, "target_id")? == tenant
            && id(&row["account"], "id")? == tenant,
        "GitHub installation target mismatch"
    );
    Ok(SourceRecord::ApplicationInstallation {
        id: id(row, "id")?,
        app: SourceApplication {
            id: id(row, "app_id")?,
            name: crate::oauth::text(row, "app_slug", 256)?,
            publisher: None,
            version: None,
            domains: vec![],
        },
        subject: None,
        status: if date(row, "suspended_at")?.is_some() {
            SaasResourceStatus::Suspended
        } else {
            SaasResourceStatus::Installed
        },
        created_at: date(row, "created_at")?,
        updated_at: date(row, "updated_at")?,
    })
}
fn seat(row: &Value) -> Result<SourceRecord> {
    let subject = &row["assignee"];
    ensure!(subject["type"] == "User", "GitHub seat subject type");
    let user = id(subject, "id")?;
    let cancellation = row
        .get("pending_cancellation_date")
        .filter(|v| !v.is_null())
        .map(|v| {
            let s = v.as_str().context("GitHub cancellation date")?;
            let date = NaiveDate::parse_from_str(s, "%Y-%m-%d")?;
            ensure!(
                date.format("%Y-%m-%d").to_string() == s,
                "GitHub cancellation date format"
            );
            Ok::<_, anyhow::Error>(date)
        })
        .transpose()?;
    let plan = row
        .get("plan_type")
        .filter(|v| !v.is_null())
        .map(|_| crate::oauth::text(row, "plan_type", 128))
        .transpose()?;
    Ok(SourceRecord::SeatAssignment {
        id: user.clone(),
        app: SourceApplication {
            id: "github_copilot".into(),
            name: "GitHub Copilot".into(),
            publisher: None,
            version: None,
            domains: vec![],
        },
        subject: SourceSubject {
            kind: SaasSubjectKind::User,
            id: user,
            email: None,
            label: Some(crate::oauth::text(subject, "login", 256)?),
        },
        plan,
        status: SaasResourceStatus::Assigned,
        assigned_at: date(row, "created_at")?,
        pending_cancellation_date: cancellation,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn continuation_requires_exact_origin_resource_and_next_number() {
        let current = reqwest::Url::parse(
            "https://api.github.com/orgs/example/installations?per_page=100&page=1",
        )
        .unwrap();
        assert!(!next_page(&[], &current, 1).unwrap());
        assert!(next_page(&["<https://api.github.com/orgs/example/installations?page=2&per_page=100>; rel=\"next\", <https://api.github.com/orgs/example/installations?page=3&per_page=100>; rel=\"last\"".into()],&current,1).unwrap());
        for url in [
            "https://attacker.invalid/orgs/example/installations?page=2&per_page=100",
            "https://api.github.com/orgs/other/installations?page=2&per_page=100",
            "https://api.github.com/orgs/example/installations?page=1&per_page=100",
            "https://api.github.com/orgs/example/installations?page=3&per_page=100",
            "https://api.github.com/orgs/example/installations?page=2&per_page=50",
            "https://api.github.com/orgs/example/installations?page=2&per_page=100&token=CANARY",
        ] {
            assert!(next_page(&[format!("<{url}>; rel=\"next\"")], &current, 1).is_err());
        }
    }
}
