//! Microsoft Graph global-cloud installations; catalog availability is not installation.
use super::{
    Dataset, JobCredentials, LeasedConnectorJob, Result, ScopeKind, Session, ensure, inventory,
};
use anyhow::Context;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tally_connectors::saas_inventory::{ScopePage, SourceApplication, SourceRecord, SourceSubject};
use tally_core::{
    SaasResourceStatus, SaasScopeTraversal, SaasSubjectKind, SnapshotCollectionStatus as Status,
};

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Phase {
    #[default]
    Groups,
    GroupApps,
    Users,
    UserApps,
    Finish,
}
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TeamsCursor {
    phase: Phase,
    next_roots: Option<String>,
    next_apps: Option<String>,
    subjects: Vec<String>,
    index: usize,
    groups_complete: bool,
    users_complete: bool,
    offset: usize,
    response_digest: Option<String>,
}
impl TeamsCursor {
    fn advance_subject(&mut self) {
        self.index += 1;
        self.offset = 0;
        self.response_digest = None;
        self.next_apps = None;
        if self.index == self.subjects.len() {
            self.subjects.clear();
            self.index = 0;
            self.phase = match (self.phase, self.next_roots.is_some()) {
                (Phase::GroupApps, true) => Phase::Groups,
                (Phase::GroupApps, false) | (Phase::UserApps, true) => Phase::Users,
                _ => Phase::Finish,
            };
        }
    }
}
fn page(dataset: Dataset, kind: ScopeKind, scope: &str) -> ScopePage {
    ScopePage {
        dataset,
        scope_kind: kind,
        scope_id: scope.into(),
        page_number: 0,
        previous_digest: None,
        source_page_key: String::new(),
        final_page: true,
        status: Status::Complete,
        examined: 0,
        records: vec![],
    }
}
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
    step_with_token(
        session,
        client,
        "https://graph.microsoft.com",
        &token,
        job.config_refs["collect_user_apps"]
            .as_bool()
            .unwrap_or(false),
    )
    .await
}
pub(super) async fn step_with_token(
    session: &mut Session<'_>,
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    collect_users: bool,
) -> Result<()> {
    let super::SourceCursor::Teams(mut state) = session.cursor.state.clone() else {
        anyhow::bail!("Teams checkpoint type");
    };
    match state.phase {
        Phase::Groups | Phase::Users => {
            roots(session, &mut state, client, origin, token, collect_users).await?;
        }
        Phase::GroupApps | Phase::UserApps => {
            apps(session, &mut state, client, origin, token).await?;
        }
        Phase::Finish => {
            for (complete, scope_kind) in [
                (state.groups_complete, ScopeKind::Group),
                (state.users_complete, ScopeKind::User),
            ] {
                if complete {
                    session
                        .collection
                        .completed_traversals
                        .push(SaasScopeTraversal {
                            dataset: Dataset::Applications,
                            scope_kind,
                        });
                }
            }
            session.cursor.done = true;
        }
    }
    session.cursor.state = super::SourceCursor::Teams(state);
    Ok(())
}
async fn roots(
    session: &mut Session<'_>,
    state: &mut TeamsCursor,
    client: &reqwest::Client,
    origin: &str,
    token: &str,
    collect_users: bool,
) -> Result<()> {
    let groups = state.phase == Phase::Groups;
    let dataset = if groups {
        Dataset::GroupTraversal
    } else {
        Dataset::UserTraversal
    };
    let path = if groups { "/v1.0/teams" } else { "/v1.0/users" };
    let mut result_page = page(dataset, ScopeKind::Tenant, "tenant");
    if !groups && !collect_users {
        result_page.status = Status::NotCollected;
        session.add(result_page, "user-apps-disabled").await?;
        state.phase = Phase::Finish;
        return Ok(());
    }
    let result = async {
        let (rows, next, key) = crate::graph::list_page(
            client,
            origin,
            path,
            &[("$select", "id".into()), ("$top", "20".into())],
            state.next_roots.as_deref(),
            token,
            20,
        )
        .await?;
        let ids = rows
            .iter()
            .map(|row| uuid(row, "id"))
            .collect::<Result<Vec<_>>>()?;
        ensure!(
            ids.iter().collect::<std::collections::BTreeSet<_>>().len() == ids.len(),
            "duplicate Teams subjects"
        );
        Ok::<_, anyhow::Error>((ids, next, key))
    }
    .await;
    let key = match result {
        Ok((ids, next, key)) => {
            result_page.examined = u32::try_from(ids.len())?;
            result_page.final_page = next.is_none();
            state.next_roots = next;
            if groups {
                state.groups_complete = result_page.final_page;
            } else {
                state.users_complete = result_page.final_page;
            }
            state.subjects = ids;
            state.index = 0;
            state.phase = if state.subjects.is_empty() {
                if state.next_roots.is_some() {
                    state.phase
                } else if groups {
                    Phase::Users
                } else {
                    Phase::Finish
                }
            } else if groups {
                Phase::GroupApps
            } else {
                Phase::UserApps
            };
            key
        }
        Err(error) => {
            result_page.status = crate::oauth::failure(&error);
            let key = format!("failed:{}", state.next_roots.as_deref().unwrap_or(path));
            state.next_roots = None;
            if groups {
                state.groups_complete = false;
                state.phase = Phase::Users;
            } else {
                state.users_complete = false;
                state.phase = Phase::Finish;
            }
            key
        }
    };
    session.add(result_page, &key).await
}
async fn apps(
    session: &mut Session<'_>,
    state: &mut TeamsCursor,
    client: &reqwest::Client,
    origin: &str,
    token: &str,
) -> Result<()> {
    let groups = state.phase == Phase::GroupApps;
    let kind = if groups {
        ScopeKind::Group
    } else {
        ScopeKind::User
    };
    let subject = state
        .subjects
        .get(state.index)
        .context("Teams subject cursor")?
        .clone();
    if session
        .finished_scope(Dataset::Applications, kind, &subject)
        .await?
    {
        state.advance_subject();
        return Ok(());
    }
    let path = if groups {
        format!("/v1.0/teams/{subject}/installedApps")
    } else {
        format!("/v1.0/users/{subject}/teamwork/installedApps")
    };
    let mut result_page = page(Dataset::Applications, kind, &subject);
    let result = async {
        // The installedApps endpoints do not document $top. Split a bounded response into
        // durable chunks; re-fetching a chunked response must preserve its content digest.
        let (rows, next, key) = crate::graph::list_page(
            client,
            origin,
            &path,
            &[("$expand", "teamsApp,teamsAppDefinition".into())],
            state.next_apps.as_deref(),
            token,
            10_000,
        )
        .await?;
        let digest = tally_core::snapshot_digest(&rows)?;
        ensure!(
            state.offset <= rows.len()
                && (state.offset == 0 || state.response_digest.as_ref() == Some(&digest)),
            "Teams page changed during chunking"
        );
        let end = state
            .offset
            .saturating_add(tally_core::SNAPSHOT_PAGE_SIZE)
            .min(rows.len());
        let records = rows[state.offset..end]
            .iter()
            .map(|row| project(row, &subject, groups))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .filter(|record| inventory::identify(record.app()).is_some())
            .collect();
        Ok::<_, anyhow::Error>((
            end - state.offset,
            records,
            next,
            format!("{key}:{}", state.offset),
            digest,
            end,
            rows.len(),
        ))
    }
    .await;
    let key = match result {
        Ok((examined, records, next, key, digest, end, total)) => {
            result_page.examined = u32::try_from(examined)?;
            result_page.records = records;
            result_page.final_page = end == total && next.is_none();
            if end < total {
                state.offset = end;
                state.response_digest = Some(digest);
            } else if let Some(next) = next {
                state.offset = 0;
                state.response_digest = None;
                state.next_apps = Some(next);
            } else {
                state.advance_subject();
            }
            key
        }
        Err(error) => {
            result_page.status = crate::oauth::failure(&error);
            let key = format!(
                "failed:{}:{}",
                state.next_apps.as_deref().unwrap_or(&path),
                state.offset
            );
            state.advance_subject();
            key
        }
    };
    session.add(result_page, &key).await
}
fn text(row: &Value, key: &str, max: usize) -> Result<String> {
    crate::oauth::text(row, key, max)
}
fn uuid(row: &Value, key: &str) -> Result<String> {
    let id = uuid::Uuid::parse_str(&text(row, key, 36)?)?;
    ensure!(!id.is_nil(), "Teams empty UUID");
    Ok(id.to_string())
}
fn project(row: &Value, subject: &str, group: bool) -> Result<SourceRecord> {
    let app = &row["teamsApp"];
    let definition = &row["teamsAppDefinition"];
    let version = definition
        .get("version")
        .filter(|v| !v.is_null())
        .map(|_| text(definition, "version", 128))
        .transpose()?;
    Ok(SourceRecord::ApplicationInstallation {
        id: text(row, "id", 512)?,
        app: SourceApplication {
            id: text(app, "id", 512)?,
            name: text(app, "displayName", 256)?,
            publisher: None,
            version,
            domains: vec![],
        },
        subject: Some(SourceSubject {
            kind: if group {
                SaasSubjectKind::Group
            } else {
                SaasSubjectKind::User
            },
            id: subject.into(),
            email: None,
            label: None,
        }),
        status: SaasResourceStatus::Installed,
        created_at: None,
        updated_at: None,
    })
}
