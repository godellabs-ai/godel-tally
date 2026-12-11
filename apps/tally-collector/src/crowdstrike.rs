//! Falcon API access for the Falcon EDR connector: `OAuth`, Next-Gen SIEM event search,
//! and the DNS, network and process-start pull. Embedding products reuse [`FalconApi`] for their
//! own Falcon calls, so every caller authenticates and classifies failures the same way.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use reqwest::{Url, header::HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use tally_connectors::{
    CROWDSTRIKE_EDR_DNS_PROJECTION_SCHEMA_VERSION, MAX_BATCH_OBSERVATIONS, MAX_IMPORT_BYTES,
    ProcessCandidate,
};

use crate::pull_support::{NativeEnterpriseSnapshot, bounded_response};

const SEARCH_REPOSITORY: &str = "search-all";
const MAX_SEARCH_POLLS: usize = 20;
const SEARCH_PAGE_SIZE: usize = 200;
#[cfg(not(test))]
const SEARCH_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(1_500);
#[cfg(test)]
const SEARCH_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_millis(5);
/// How far before a window a DNS or connection event's process start is looked up. Older
/// processes keep the image name Falcon reports on the event itself.
const PROCESS_LOOKBACK_HOURS: i64 = 24;
/// Distinct processes looked up per window; the rest keep the image name from the event.
const MAX_PROCESS_LOOKUPS: usize = 200;

/// A Falcon cloud and its fixed API origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FalconCloud {
    Us1,
    Us2,
    Us3,
    Eu1,
    UsGov1,
    UsGov2,
}

impl FalconCloud {
    pub const ALL: [Self; 6] = [
        Self::Us1,
        Self::Us2,
        Self::Us3,
        Self::Eu1,
        Self::UsGov1,
        Self::UsGov2,
    ];

    /// The cloud for a configured key.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|cloud| cloud.key() == value)
    }

    /// The cloud Falcon's `X-Cs-Region` token-response header names.
    fn from_region_header(value: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|cloud| cloud.key().eq_ignore_ascii_case(value.trim()))
    }

    #[must_use]
    pub const fn key(self) -> &'static str {
        match self {
            Self::Us1 => "us-1",
            Self::Us2 => "us-2",
            Self::Us3 => "us-3",
            Self::Eu1 => "eu-1",
            Self::UsGov1 => "us-gov-1",
            Self::UsGov2 => "us-gov-2",
        }
    }

    /// The API origin, as the `FalconPy` SDK from `CrowdStrike` lists it for each cloud.
    #[must_use]
    pub const fn api_base(self) -> &'static str {
        match self {
            Self::Us1 => "https://api.crowdstrike.com/",
            Self::Us2 => "https://api.us-2.crowdstrike.com/",
            Self::Us3 => "https://api.us-3.crowdstrike.com/",
            Self::Eu1 => "https://api.eu-1.crowdstrike.com/",
            Self::UsGov1 => "https://api.laggar.gcw.crowdstrike.com/",
            Self::UsGov2 => "https://api.us-gov-2.crowdstrike.mil/",
        }
    }

    const fn wrong_cloud_code(self) -> &'static str {
        match self {
            Self::Us1 => "crowdstrike_cloud_is_us_1",
            Self::Us2 => "crowdstrike_cloud_is_us_2",
            Self::Us3 => "crowdstrike_cloud_is_us_3",
            Self::Eu1 => "crowdstrike_cloud_is_eu_1",
            Self::UsGov1 => "crowdstrike_cloud_is_us_gov_1",
            Self::UsGov2 => "crowdstrike_cloud_is_us_gov_2",
        }
    }
}

/// A Falcon failure that needs Falcon-specific advice on the connector card. Its code is the
/// connector's stored error; it never carries a response body or a credential.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FalconError {
    /// Falcon OAuth refused the client ID and secret.
    CredentialsRejected,
    /// The API client belongs to this other cloud, as Falcon's `X-Cs-Region` header reports.
    WrongCloud(FalconCloud),
    /// The API client lacks the NGSIEM read and write scopes that event search needs.
    SearchPermissionDenied,
    /// The tenant offers no Next-Gen SIEM event search to this client.
    SearchUnavailable,
}

impl FalconError {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::CredentialsRejected => "crowdstrike_credentials_rejected",
            Self::WrongCloud(cloud) => cloud.wrong_cloud_code(),
            Self::SearchPermissionDenied => "crowdstrike_search_permission_denied",
            Self::SearchUnavailable => "crowdstrike_search_unavailable",
        }
    }
}

impl fmt::Display for FalconError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.code())
    }
}

impl std::error::Error for FalconError {}

/// The Falcon-specific code for `error`, when a Falcon call classified it.
#[must_use]
pub fn failure_code(error: &anyhow::Error) -> Option<&'static str> {
    error
        .chain()
        .find_map(|cause| cause.downcast_ref::<FalconError>())
        .map(|failure| failure.code())
}

#[derive(Deserialize)]
struct FalconOAuthResponse {
    access_token: String,
    #[serde(default)]
    token_type: Option<String>,
}

#[derive(Deserialize)]
struct SearchStarted {
    id: String,
}

#[derive(Deserialize)]
struct SearchStatus {
    #[serde(default)]
    done: bool,
    #[serde(default)]
    events: Vec<SearchEvent>,
}

/// One event from a completed Next-Gen SIEM query job.
#[derive(Debug, Deserialize)]
pub struct SearchEvent {
    #[serde(default)]
    pub timestamp: Option<Value>,
    #[serde(default)]
    pub attributes: Map<String, Value>,
}

impl SearchEvent {
    /// A bounded, single-line string attribute.
    #[must_use]
    pub fn text(&self, names: &[&str]) -> Option<String> {
        projected_string(&self.attributes, names)
    }

    /// A bounded identifier attribute, which Falcon sends as a string or a number.
    #[must_use]
    pub fn token(&self, names: &[&str]) -> Option<String> {
        attribute_value(&self.attributes, names)
            .and_then(|v| {
                v.as_str()
                    .map(str::to_owned)
                    .or_else(|| v.as_u64().map(|v| v.to_string()))
            })
            .filter(|v| bounded_value(v, 128))
    }
}

/// An authenticated Falcon API session for one cloud. Its token prints as `Sensitive`.
#[derive(Debug)]
pub struct FalconApi {
    base: Url,
    authorization: HeaderValue,
}

impl FalconApi {
    /// Exchanges an API client's credentials for a bearer token on `cloud`.
    ///
    /// # Errors
    ///
    /// Fails with [`FalconError::CredentialsRejected`] when Falcon refuses the client,
    /// [`FalconError::WrongCloud`] when the client belongs to another cloud, or a classified
    /// transport error.
    pub async fn connect(
        cloud: FalconCloud,
        client_id: &str,
        client_secret: &str,
        client: &reqwest::Client,
    ) -> Result<Self> {
        let base = Url::parse(cloud.api_base()).context("invalid fixed Falcon API origin")?;
        Self::connect_at(base, cloud, client_id, client_secret, client).await
    }

    /// [`FalconApi::connect`] against `base` instead of the cloud's origin, for a local Falcon
    /// stand-in in tests.
    ///
    /// # Errors
    ///
    /// As [`FalconApi::connect`].
    #[doc(hidden)]
    pub async fn connect_at(
        base: Url,
        cloud: FalconCloud,
        client_id: &str,
        client_secret: &str,
        client: &reqwest::Client,
    ) -> Result<Self> {
        ensure!(
            safe_credential(client_id, 512) && safe_credential(client_secret, 2_048),
            "invalid Falcon OAuth credential"
        );
        let oauth_url = base
            .join("oauth2/token")
            .context("build fixed Falcon OAuth URL")?;
        let oauth_form = url::form_urlencoded::Serializer::new(String::new())
            .append_pair("client_id", client_id)
            .append_pair("client_secret", client_secret)
            .finish();
        let oauth_response = client
            .post(oauth_url)
            .header(reqwest::header::ACCEPT, "application/json")
            .header(
                reqwest::header::CONTENT_TYPE,
                "application/x-www-form-urlencoded",
            )
            .body(oauth_form)
            .send()
            .await
            .map_err(|error| {
                crate::pull_failure::transport(&error, "Falcon OAuth request failed")
            })?;
        if matches!(oauth_response.status().as_u16(), 400 | 401 | 403) {
            return Err(FalconError::CredentialsRejected.into());
        }
        // Falcon names the client's home cloud on every token response. A client created in
        // another cloud is refused by that cloud's APIs, so say which cloud to choose instead.
        let home = oauth_response
            .headers()
            .get("x-cs-region")
            .and_then(|value| value.to_str().ok())
            .and_then(FalconCloud::from_region_header);
        let oauth_bytes = bounded_response(oauth_response, "Falcon OAuth").await?;
        if let Some(home) = home.filter(|home| *home != cloud) {
            return Err(FalconError::WrongCloud(home).into());
        }
        let oauth: FalconOAuthResponse =
            serde_json::from_slice(&oauth_bytes).context("invalid Falcon OAuth response")?;
        drop(oauth_bytes);
        ensure!(
            !oauth.access_token.is_empty()
                && oauth.access_token.len() <= 8_192
                && oauth
                    .token_type
                    .as_deref()
                    .is_none_or(|token_type| token_type.eq_ignore_ascii_case("bearer")),
            "invalid Falcon OAuth token"
        );
        let mut authorization = HeaderValue::from_str(&format!("Bearer {}", oauth.access_token))
            .context("invalid Falcon OAuth token")?;
        authorization.set_sensitive(true);
        Ok(Self {
            base,
            authorization,
        })
    }

    /// The API origin every Falcon path is joined to.
    #[must_use]
    pub const fn base(&self) -> &Url {
        &self.base
    }

    /// The sensitive `Authorization` header for this session.
    #[must_use]
    pub const fn authorization(&self) -> &HeaderValue {
        &self.authorization
    }

    /// Runs a Next-Gen SIEM query over `[start, end)` and reads up to `fetch_limit` events from
    /// every result page.
    ///
    /// # Errors
    ///
    /// Fails with [`FalconError::SearchPermissionDenied`] or [`FalconError::SearchUnavailable`]
    /// when Falcon refuses the search, or when it does not complete within 30 seconds.
    pub async fn search(
        &self,
        client: &reqwest::Client,
        query: &str,
        start: DateTime<Utc>,
        end: DateTime<Utc>,
        fetch_limit: usize,
    ) -> Result<Vec<SearchEvent>> {
        let search_url = self
            .base
            .join(&format!(
                "humio/api/v1/repositories/{SEARCH_REPOSITORY}/queryjobs"
            ))
            .context("build fixed Falcon NGSIEM search URL")?;
        let search_response = client
            .post(search_url.clone())
            .header(reqwest::header::AUTHORIZATION, self.authorization.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .json(&serde_json::json!({
                "queryString": query,
                "start": start.timestamp_millis(),
                "end": end.timestamp_millis(),
                "isLive": false,
            }))
            .send()
            .await
            .map_err(|error| {
                crate::pull_failure::transport(&error, "Falcon NGSIEM search request failed")
            })?;
        match search_response.status().as_u16() {
            401 | 403 => return Err(FalconError::SearchPermissionDenied.into()),
            404 => return Err(FalconError::SearchUnavailable.into()),
            _ => {}
        }
        let started_bytes = bounded_response(search_response, "Falcon NGSIEM search").await?;
        let started: SearchStarted = serde_json::from_slice(&started_bytes)
            .context("invalid Falcon NGSIEM search response")?;
        drop(started_bytes);
        ensure!(safe_search_id(&started.id), "invalid Falcon search job ID");
        let status_url = search_url
            .join(&format!("queryjobs/{}", started.id))
            .context("build fixed Falcon NGSIEM status URL")?;
        read_search_events(&status_url, &self.authorization, fetch_limit, client).await
    }
}

#[derive(Serialize)]
struct EdrDnsProjection {
    schema_version: &'static str,
    customer_ref: String,
    observed_at: DateTime<Utc>,
    events: Vec<EdrDnsProjectionEvent>,
}

#[derive(Serialize)]
struct EdrDnsProjectionEvent {
    #[serde(skip_serializing_if = "Option::is_none")]
    event_kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    executable: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    candidate: Option<ProcessCandidate>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_unique_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_executable: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    parent_unique_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    source_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_ip: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    protocol: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    remote_port: Option<u16>,
    #[serde(skip_serializing_if = "Option::is_none")]
    process_started_at: Option<DateTime<Utc>>,
    id: String,
    observed_at: DateTime<Utc>,
    #[serde(skip_serializing_if = "Option::is_none")]
    user_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    destination_domain: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    agent_id: Option<String>,
}

pub(crate) struct EdrDnsPullOutcome {
    pub snapshot: NativeEnterpriseSnapshot,
    pub window_end: DateTime<Utc>,
    pub result_limit_reached: bool,
}

/// Pulls one search window of DNS, connection and process-start events through `api`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn pull_edr_dns(
    api: &FalconApi,
    customer_ref: &str,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
    record_limit: usize,
    client: &reqwest::Client,
    filter: &mut crate::pull_support::NetworkFilter<'_>,
) -> Result<EdrDnsPullOutcome> {
    ensure!(window_start < window_end, "invalid EDR search window");
    ensure!(
        (1..=5_000).contains(&record_limit) && record_limit <= MAX_BATCH_OBSERVATIONS,
        "invalid EDR result limit"
    );
    let fetch_limit = record_limit.saturating_add(1);
    let events = api
        .search(
            client,
            &edr_dns_query(fetch_limit),
            window_start,
            window_end,
            fetch_limit,
        )
        .await?;
    let result_limit_reached = events.len() > record_limit;
    let window_events = &events[..events.len().min(record_limit)];
    let mut projected = window_events
        .iter()
        .filter_map(|event| project_event(event, window_start, window_end))
        .collect::<Vec<_>>();
    // A truncated window is discarded and retried smaller, so only a window that will be
    // committed pays for the process lookup.
    if !result_limit_reached {
        attribute_processes(
            api,
            client,
            window_events,
            &mut projected,
            filter,
            window_start,
            window_end,
        )
        .await;
    }
    projected.retain(|e| {
        e.candidate.is_some()
            || e.destination_domain
                .as_deref()
                .is_some_and(|h| filter.matches_vendor_host(h))
    });
    let record_count = projected.len();
    if !result_limit_reached {
        filter.count_skipped(events.len() - record_count);
    }
    let data = serde_json::to_vec(&EdrDnsProjection {
        schema_version: CROWDSTRIKE_EDR_DNS_PROJECTION_SCHEMA_VERSION,
        customer_ref: customer_ref.to_owned(),
        observed_at: window_end,
        events: projected,
    })?;
    ensure!(
        data.len() <= MAX_IMPORT_BYTES,
        "EDR projection is too large"
    );
    Ok(EdrDnsPullOutcome {
        snapshot: NativeEnterpriseSnapshot { data, record_count },
        window_end,
        result_limit_reached,
    })
}

/// The process behind one Falcon process ID, from its `ProcessRollup2` start event.
#[derive(Clone)]
struct ProcessStart {
    executable: Option<String>,
    candidate: Option<ProcessCandidate>,
    process_id: Option<String>,
    parent_executable: Option<String>,
    parent_unique_id: Option<String>,
    started_at: Option<DateTime<Utc>>,
    user_id: Option<String>,
}

/// Falcon's DNS and connection events carry only the context process's ID and image name. Their
/// process start adds the PID, parent and start time, and its command line, read here and then
/// discarded, identifies agents that run under a shared runtime such as `node` or `python`.
/// Starts inside the window come from the window's own results; older ones from one bounded
/// lookup, which serves lookups of AI services first. A failed lookup leaves the events with the
/// image name Falcon reported.
async fn attribute_processes(
    api: &FalconApi,
    client: &reqwest::Client,
    window_events: &[SearchEvent],
    projected: &mut [EdrDnsProjectionEvent],
    filter: &crate::pull_support::NetworkFilter<'_>,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
) {
    let wanted = projected
        .iter()
        .filter_map(context_process_key)
        .collect::<BTreeSet<_>>();
    if wanted.is_empty() {
        return;
    }
    let mut starts = process_starts(window_events, &wanted);
    let vendor_lookup = |event: &&EdrDnsProjectionEvent| {
        event
            .destination_domain
            .as_deref()
            .is_some_and(|host| filter.matches_vendor_host(host))
    };
    let (first, rest): (Vec<_>, Vec<_>) = projected.iter().partition(vendor_lookup);
    let mut seen = BTreeSet::new();
    let missing = first
        .into_iter()
        .chain(rest)
        .filter_map(context_process_key)
        .filter(|key| !starts.contains_key(key))
        .filter_map(|(_, process)| seen.insert(process.clone()).then_some(process))
        .take(MAX_PROCESS_LOOKUPS)
        .collect::<Vec<_>>();
    let missing = missing.iter().map(String::as_str).collect::<Vec<_>>();
    if !missing.is_empty() {
        let fetch_limit = missing.len().saturating_mul(2).saturating_add(1);
        let lookback_start = window_start - chrono::Duration::hours(PROCESS_LOOKBACK_HOURS);
        match api
            .search(
                client,
                &process_start_query(&missing, fetch_limit),
                lookback_start,
                window_end,
                fetch_limit,
            )
            .await
        {
            Ok(events) => {
                for (key, start) in process_starts(&events, &wanted) {
                    starts.entry(key).or_insert(start);
                }
            }
            Err(error) => eprintln!(
                "crowdstrike_edr_process_lookup_failed: {}",
                failure_code(&error).unwrap_or("falcon_search_failed")
            ),
        }
    }
    for event in projected.iter_mut() {
        let Some(start) = context_process_key(event).and_then(|key| starts.get(&key)) else {
            continue;
        };
        if start.executable.is_some() {
            event.executable.clone_from(&start.executable);
        }
        if start.candidate.is_some() {
            event.candidate.clone_from(&start.candidate);
        }
        event.process_id.clone_from(&start.process_id);
        event.parent_executable.clone_from(&start.parent_executable);
        event.parent_unique_id.clone_from(&start.parent_unique_id);
        event.process_started_at = start.started_at;
        if event.user_id.is_none() {
            event.user_id.clone_from(&start.user_id);
        }
    }
}

/// `(agent ID, Falcon process ID)` of a DNS or connection event's context process.
fn context_process_key(event: &EdrDnsProjectionEvent) -> Option<(String, String)> {
    if event.event_kind.as_deref() == Some("ProcessRollup2") {
        return None;
    }
    let process = event
        .process_unique_id
        .as_deref()
        .filter(|id| falcon_process_id(id))?;
    Some((event.agent_id.clone()?, process.to_owned()))
}

/// Falcon process IDs (`TargetProcessId`, `ContextProcessId`) are decimal, which also keeps them
/// safe to place inside a query.
fn falcon_process_id(value: &str) -> bool {
    (1..=32).contains(&value.len()) && value.bytes().all(|b| b.is_ascii_digit())
}

fn process_starts(
    events: &[SearchEvent],
    wanted: &BTreeSet<(String, String)>,
) -> BTreeMap<(String, String), ProcessStart> {
    let mut starts = BTreeMap::new();
    for event in events {
        if event
            .text(&["#event_simpleName", "event_simpleName"])
            .as_deref()
            != Some("ProcessRollup2")
        {
            continue;
        }
        let (Some(agent), Some(process)) =
            (event.text(&["aid"]), event.token(&["TargetProcessId"]))
        else {
            continue;
        };
        let key = (agent, process);
        if !wanted.contains(&key) {
            continue;
        }
        let executable = event
            .text(&["ImageFileName", "FileName"])
            .as_deref()
            .and_then(tally_core::ProcessObservation::executable_basename);
        let command = attribute_value(&event.attributes, &["CommandLine"])
            .and_then(Value::as_str)
            .unwrap_or_default();
        starts.entry(key).or_insert_with(|| ProcessStart {
            candidate: ProcessCandidate::identify(
                executable.as_deref().unwrap_or_default(),
                command,
            ),
            executable,
            process_id: event.token(&["RawProcessId"]),
            parent_executable: event
                .text(&["ParentBaseFileName"])
                .as_deref()
                .and_then(tally_core::ProcessObservation::executable_basename),
            parent_unique_id: event.token(&["ParentProcessId"]),
            started_at: attribute_value(&event.attributes, &["ProcessStartTime"])
                .and_then(parse_process_timestamp),
            user_id: event.text(&["UserName"]),
        });
    }
    starts
}

fn process_start_query(processes: &[&str], record_limit: usize) -> String {
    let values = processes
        .iter()
        .map(|id| format!("\"{id}\""))
        .collect::<Vec<_>>()
        .join(", ");
    format!(
        r#"#repo=base_sensor #event_simpleName=ProcessRollup2
| in(field="TargetProcessId", values=[{values}])
| sort(@timestamp, order=asc, limit={record_limit})
| select([@id, @timestamp, #event_simpleName, aid, TargetProcessId, RawProcessId, ParentProcessId, ImageFileName, FileName, ParentBaseFileName, CommandLine, ProcessStartTime, UserName])"#
    )
}

async fn read_search_events(
    status_url: &Url,
    authorization: &HeaderValue,
    fetch_limit: usize,
    client: &reqwest::Client,
) -> Result<Vec<SearchEvent>> {
    let page_size = fetch_limit.min(SEARCH_PAGE_SIZE);
    let page_url = |offset: usize| {
        let mut url = (*status_url).clone();
        url.query_pairs_mut()
            .append_pair("paginationLimit", &page_size.to_string())
            .append_pair("paginationOffset", &offset.to_string());
        url
    };
    let mut events = None;
    for _ in 0..MAX_SEARCH_POLLS {
        tokio::time::sleep(SEARCH_POLL_INTERVAL).await;
        let response = client
            .get(page_url(0))
            .header(reqwest::header::AUTHORIZATION, authorization.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .context("Falcon NGSIEM status request failed")?;
        let status_bytes = bounded_response(response, "Falcon NGSIEM status").await?;
        let status: SearchStatus = serde_json::from_slice(&status_bytes)
            .context("invalid Falcon NGSIEM status response")?;
        drop(status_bytes);
        ensure!(
            status.events.len() <= page_size,
            "Falcon NGSIEM response exceeded the requested page size"
        );
        if status.done {
            events = Some(status.events);
            break;
        }
    }
    let mut events = events.context("Falcon NGSIEM search did not complete within 30 seconds")?;
    // The query-job endpoint returns a page, not the full sorted result. Page through the
    // completed query before advancing its time cursor; otherwise a busy window silently loses
    // every event after the first page.
    while events.len() < fetch_limit && events.len() % page_size == 0 {
        let offset = events.len();
        let response = client
            .get(page_url(offset))
            .header(reqwest::header::AUTHORIZATION, authorization.clone())
            .header(reqwest::header::ACCEPT, "application/json")
            .send()
            .await
            .context("Falcon NGSIEM page request failed")?;
        let page_bytes = bounded_response(response, "Falcon NGSIEM page").await?;
        let page: SearchStatus =
            serde_json::from_slice(&page_bytes).context("invalid Falcon NGSIEM page response")?;
        ensure!(page.done, "Falcon NGSIEM query changed while paging");
        ensure!(
            page.events.len() <= page_size,
            "Falcon NGSIEM page exceeded the requested size"
        );
        if page.events.is_empty() {
            break;
        }
        events.extend(page.events.into_iter().take(fetch_limit - offset));
    }
    Ok(events)
}

fn edr_dns_query(record_limit: usize) -> String {
    format!(
        r"#repo=base_sensor
| (#event_simpleName=DnsRequest OR #event_simpleName=NetworkConnectIP4 OR #event_simpleName=NetworkConnectIP6 OR #event_simpleName=ProcessRollup2)
| sort(@timestamp, order=asc, limit={record_limit})
| select([@id, @timestamp, #event_simpleName, DomainName, ComputerName, UserName, aid, ContextProcessId, TargetProcessId, RawProcessId, ParentProcessId, ImageFileName, FileName, ContextBaseFileName, ParentBaseFileName, CommandLine, ProcessStartTime, LocalAddressIP4, LocalAddressIP6, RemoteAddressIP4, RemoteAddressIP6, RemotePort, Protocol])"
    )
}

fn project_event(
    event: &SearchEvent,
    window_start: DateTime<Utc>,
    window_end: DateTime<Utc>,
) -> Option<EdrDnsProjectionEvent> {
    let observed_at = attribute_value(&event.attributes, &["@timestamp"])
        .or(event.timestamp.as_ref())
        .and_then(parse_timestamp)?;
    if observed_at < window_start || observed_at >= window_end {
        return None;
    }
    let process_started_at =
        attribute_value(&event.attributes, &["ProcessStartTime"]).and_then(parse_process_timestamp);
    let event_kind = event.text(&["#event_simpleName", "event_simpleName"]);
    let process_start = event_kind.as_deref() == Some("ProcessRollup2");
    let native_process_field = if process_start {
        "TargetProcessId"
    } else {
        "ContextProcessId"
    };
    // A process start names its own image; DNS and connection events name the image of the
    // process that made them in ContextBaseFileName.
    let executable = if process_start {
        event.text(&["ImageFileName", "FileName"])
    } else {
        event.text(&["ImageFileName", "ContextBaseFileName"])
    }
    .as_deref()
    .and_then(tally_core::ProcessObservation::executable_basename);
    let candidate = ProcessCandidate::identify(
        executable.as_deref().unwrap_or_default(),
        if process_start {
            attribute_value(&event.attributes, &["CommandLine"])
                .and_then(serde_json::Value::as_str)
                .unwrap_or_default()
        } else {
            ""
        },
    );
    let mut projected = EdrDnsProjectionEvent {
        candidate,
        event_kind,
        executable,
        process_id: event.token(&["RawProcessId"]),
        process_unique_id: event.token(&[native_process_field]),
        parent_executable: event
            .text(&["ParentBaseFileName"])
            .as_deref()
            .and_then(tally_core::ProcessObservation::executable_basename),
        parent_unique_id: event.token(&["ParentProcessId"]),
        source_ip: event.text(&["LocalAddressIP4", "LocalAddressIP6"]),
        remote_ip: event.text(&["RemoteAddressIP4", "RemoteAddressIP6"]),
        protocol: event.token(&["Protocol"]),
        remote_port: event.token(&["RemotePort"]).and_then(|v| v.parse().ok()),
        process_started_at,

        id: attribute_string(&event.attributes, &["@id", "id", "event_id"])
            .filter(|value| bounded_value(value, 512))
            .unwrap_or_default(),
        observed_at,
        user_id: event.text(&["UserName"]),
        hostname: event.text(&["ComputerName"]),
        destination_domain: event.text(&["DomainName"]),
        agent_id: event.text(&["aid"]),
    };
    if projected.id.is_empty() {
        let bytes = serde_json::to_vec(&projected).ok()?;
        projected.id = hex::encode(Sha256::digest(bytes));
    }
    Some(projected)
}

fn attribute_value<'a>(attributes: &'a Map<String, Value>, paths: &[&str]) -> Option<&'a Value> {
    paths.iter().find_map(|path| {
        attributes.get(*path).or_else(|| {
            let mut segments = path.split('.');
            let first = segments.next()?;
            let mut value = attributes.get(first)?;
            for segment in segments {
                value = value.as_object()?.get(segment)?;
            }
            Some(value)
        })
    })
}

fn attribute_string(attributes: &Map<String, Value>, paths: &[&str]) -> Option<String> {
    attribute_value(attributes, paths)
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
}

fn projected_string(attributes: &Map<String, Value>, paths: &[&str]) -> Option<String> {
    attribute_string(attributes, paths).filter(|value| bounded_value(value, 512))
}

fn parse_process_timestamp(value: &Value) -> Option<DateTime<Utc>> {
    let raw = value
        .as_str()
        .map(str::to_owned)
        .or_else(|| value.as_number().map(ToString::to_string))?;
    if let Ok(timestamp) = raw.parse::<DateTime<Utc>>() {
        return Some(timestamp);
    }
    if let Some((seconds, fraction)) = raw.split_once('.') {
        if fraction.len() > 9 || !fraction.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        let nanos = format!("{fraction:0<9}").parse().ok()?;
        return DateTime::from_timestamp(seconds.parse().ok()?, nanos);
    }
    let epoch = raw.parse::<i64>().ok()?;
    if (1_000_000_000_000..10_000_000_000_000).contains(&epoch) {
        DateTime::from_timestamp_millis(epoch)
    } else if (1_000_000_000..10_000_000_000).contains(&epoch) {
        DateTime::from_timestamp(epoch, 0)
    } else {
        None
    }
}

fn parse_timestamp(value: &Value) -> Option<DateTime<Utc>> {
    if let Some(millis) = value.as_i64() {
        return DateTime::from_timestamp_millis(millis);
    }
    let value = value.as_str()?;
    value.parse::<DateTime<Utc>>().ok().or_else(|| {
        value
            .parse::<i64>()
            .ok()
            .and_then(DateTime::from_timestamp_millis)
    })
}

fn bounded_value(value: &str, max_len: usize) -> bool {
    !value.is_empty() && value.len() <= max_len && !value.chars().any(char::is_control)
}

fn safe_credential(value: &str, max_len: usize) -> bool {
    value.trim() == value && bounded_value(value, max_len)
}

fn safe_search_id(value: &str) -> bool {
    bounded_value(value, 512)
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
}

pub(crate) fn customer_ref(cloud: FalconCloud, client_id: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"godel-tally:crowdstrike-customer:v1\0");
    hasher.update(cloud.key().as_bytes());
    hasher.update(b"\0");
    hasher.update(client_id.as_bytes());
    format!("cs1_{}", hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        extract::{Form, Path, Query, State},
        http::{HeaderMap, StatusCode},
        response::{IntoResponse, Response},
        routing::{get, post},
    };
    use std::sync::{Arc, Mutex};

    #[test]
    fn query_requests_dns_network_and_process_events_with_allowlisted_fields() {
        let query = edr_dns_query(500);
        assert!(query.contains("#repo=base_sensor"));
        assert!(query.contains("#event_simpleName=DnsRequest"));
        assert!(query.contains("limit=500"));
        assert!(query.contains("DomainName"));
        assert!(query.contains("CommandLine"));
        assert!(query.contains("ImageFileName"));
        assert!(query.contains("ContextProcessId"));
        assert!(query.contains("ProcessRollup2"));
    }

    #[test]
    fn projects_only_allowlisted_edr_dns_fields_from_search_events() {
        let event: SearchEvent = serde_json::from_value(serde_json::json!({
            "timestamp": 1_788_775_200_000_i64,
            "attributes": {
                "@id": "evt-1",
                "DomainName": "chatgpt.com",
                "ComputerName": "laptop.example.com",
                "UserName": "analyst@example.com",
                "aid": "agent-7",
                "CommandLine": "must never survive",
                "SHA256HashData": "secret"
            }
        }))
        .expect("search event");
        let start = "2026-09-07T09:00:00Z".parse().expect("start");
        let end = "2026-09-07T11:00:00Z".parse().expect("end");
        let projected = project_event(&event, start, end).expect("projection");
        let value = serde_json::to_value(projected).expect("serialize");
        let serialized = value.to_string();
        assert!(serialized.contains("analyst@example.com"));
        assert!(!serialized.contains("must never survive"));
        assert!(!serialized.contains("SHA256HashData"));
    }

    #[test]
    fn process_and_connection_events_share_native_process_keys_without_commands() {
        let start = "2026-09-07T09:00:00Z".parse().unwrap();
        let end = "2026-09-07T11:00:00Z".parse().unwrap();
        let project = |kind: &str, native: &str| {
            let mut attributes = serde_json::json!({"@id":kind,"#event_simpleName":kind,"aid":"sensor-1","ComputerName":"host-1","RawProcessId":"42","ParentProcessId":"parent-1","ImageFileName":"/usr/bin/curl","ProcessStartTime":"1788775200.123","LocalAddressIP4":"10.0.0.8","RemoteAddressIP4":"10.0.0.9","RemotePort":"443","CommandLine":"PRIVATE-COMMAND"});
            attributes[native] = serde_json::json!("native-7");
            let event: SearchEvent = serde_json::from_value(
                serde_json::json!({"timestamp":1_788_775_200_000_i64,"attributes":attributes}),
            )
            .unwrap();
            project_event(&event, start, end).unwrap()
        };
        let process = serde_json::to_value(project("ProcessRollup2", "TargetProcessId")).unwrap();
        let network =
            serde_json::to_value(project("NetworkConnectIP4", "ContextProcessId")).unwrap();
        assert_eq!(process["process_unique_id"], network["process_unique_id"]);
        assert_eq!(process["process_id"], "42");
        assert_eq!(process["executable"], "curl");
        assert!(!process.to_string().contains("PRIVATE-COMMAND"));
    }

    #[tokio::test]
    async fn completed_search_reads_every_result_page_before_checkpointing() {
        let app = Router::new().route(
            "/queryjobs/test",
            get(|Query(query): Query<BTreeMap<String, String>>| async move {
                let offset: usize = query["paginationOffset"].parse().expect("offset");
                let size: usize = query["paginationLimit"].parse().expect("page size");
                let events = (offset..(offset + size).min(650))
                    .map(|id| serde_json::json!({"attributes":{"@id":format!("event-{id}")}}))
                    .collect::<Vec<_>>();
                Json(serde_json::json!({"done":true,"events":events}))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind local search fixture");
        let url = Url::parse(&format!(
            "http://{}/queryjobs/test",
            listener.local_addr().expect("local address")
        ))
        .expect("fixture URL");
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let client = reqwest::Client::new();
        let authorization = HeaderValue::from_static("Bearer test");
        let limited = read_search_events(&url, &authorization, 501, &client)
            .await
            .expect("read through the limit probe");
        assert_eq!(limited.len(), 501);
        assert_eq!(limited[500].attributes["@id"], "event-500");
        let complete = read_search_events(&url, &authorization, 700, &client)
            .await
            .expect("read complete search");
        assert_eq!(complete.len(), 650);
        assert_eq!(complete[649].attributes["@id"], "event-649");
        server.abort();
    }

    #[test]
    fn every_falcon_cloud_round_trips_and_names_its_own_wrong_cloud_code() {
        for cloud in FalconCloud::ALL {
            assert_eq!(FalconCloud::parse(cloud.key()), Some(cloud));
            assert!(cloud.api_base().starts_with("https://api."));
            assert!(
                FalconError::WrongCloud(cloud)
                    .code()
                    .ends_with(&cloud.key().replace('-', "_"))
            );
        }
        assert_eq!(FalconCloud::parse("US-GOV-1"), None);
        assert_eq!(
            FalconCloud::from_region_header("US-GOV-1"),
            Some(FalconCloud::UsGov1)
        );
        assert_eq!(FalconCloud::parse("us-gov-3"), None);
        assert_eq!(
            FalconCloud::UsGov1.api_base(),
            "https://api.laggar.gcw.crowdstrike.com/"
        );
    }

    #[test]
    fn dns_events_name_their_context_process_image() {
        let event: SearchEvent = serde_json::from_value(serde_json::json!({
            "timestamp": 1_788_775_200_000_i64,
            "attributes": {
                "#event_simpleName": "DnsRequest",
                "@id": "dns-1",
                "DomainName": "github.com",
                "aid": "sensor-1",
                "ContextProcessId": "200",
                "ContextBaseFileName": "Cursor.exe"
            }
        }))
        .unwrap();
        let start = "2026-09-07T09:00:00Z".parse().unwrap();
        let end = "2026-09-07T11:00:00Z".parse().unwrap();
        let projected = project_event(&event, start, end).unwrap();
        assert_eq!(projected.executable.as_deref(), Some("Cursor.exe"));
        assert_eq!(
            projected
                .candidate
                .map(|candidate| candidate.name)
                .as_deref(),
            Some("Cursor")
        );
        let query = process_start_query(&["100", "300"], 5);
        assert!(query.contains(r#"in(field="TargetProcessId", values=["100", "300"])"#));
        assert!(query.contains("limit=5"));
        assert!(!falcon_process_id("1) | delete"));
    }

    /// A stand-in for the Falcon API: OAuth, then Next-Gen SIEM query jobs that answer the
    /// window query and the process-start lookup separately.
    #[derive(Clone, Default)]
    struct MockFalcon {
        region: &'static str,
        oauth_status: Option<u16>,
        search_status: Option<u16>,
        window: Vec<serde_json::Value>,
        lookup: Vec<serde_json::Value>,
        queries: Arc<Mutex<Vec<String>>>,
    }

    async fn oauth(
        State(mock): State<MockFalcon>,
        Form(form): Form<std::collections::BTreeMap<String, String>>,
    ) -> Response {
        if let Some(status) = mock.oauth_status {
            return StatusCode::from_u16(status).unwrap().into_response();
        }
        assert_eq!(form["client_id"], "client-1");
        assert_eq!(form["client_secret"], "secret-1");
        let mut headers = HeaderMap::new();
        headers.insert("x-cs-region", mock.region.parse().unwrap());
        (
            StatusCode::CREATED,
            headers,
            Json(serde_json::json!({"access_token":"token-1","token_type":"bearer","expires_in":1799})),
        )
            .into_response()
    }

    async fn start_search(
        State(mock): State<MockFalcon>,
        headers: HeaderMap,
        Json(body): Json<serde_json::Value>,
    ) -> Response {
        if let Some(status) = mock.search_status {
            return StatusCode::from_u16(status).unwrap().into_response();
        }
        assert_eq!(headers["authorization"], "Bearer token-1");
        assert_eq!(body["isLive"], false);
        let query = body["queryString"].as_str().unwrap().to_owned();
        let id = if query.contains("in(field=\"TargetProcessId\"") {
            "lookup"
        } else {
            "window"
        };
        mock.queries.lock().unwrap().push(query);
        Json(serde_json::json!({ "id": id })).into_response()
    }

    async fn search_page(
        State(mock): State<MockFalcon>,
        Path(id): Path<String>,
        Query(query): Query<std::collections::BTreeMap<String, String>>,
    ) -> Json<serde_json::Value> {
        let events = if id == "lookup" {
            mock.lookup
        } else {
            mock.window
        };
        let offset: usize = query["paginationOffset"].parse().unwrap();
        let events = events.into_iter().skip(offset).collect::<Vec<_>>();
        Json(serde_json::json!({"done":true,"events":events}))
    }

    async fn serve(mock: MockFalcon) -> (Url, tokio::task::JoinHandle<std::io::Result<()>>) {
        let jobs = "/humio/api/v1/repositories/search-all/queryjobs";
        let app = Router::new()
            .route("/oauth2/token", post(oauth))
            .route(jobs, post(start_search))
            .route(&format!("{jobs}/{{id}}"), get(search_page))
            .with_state(mock);
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        (
            base,
            tokio::spawn(async move { axum::serve(listener, app).await }),
        )
    }

    fn falcon_event(timestamp: &str, attributes: serde_json::Value) -> serde_json::Value {
        let mut attributes = attributes;
        attributes["@timestamp"] = serde_json::json!(timestamp);
        serde_json::json!({ "attributes": attributes })
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn dns_lookups_are_attributed_to_the_process_that_made_them() {
        let mock = MockFalcon {
            region: "us-gov-1",
            window: vec![
                // An agent started before the window, running under node.
                falcon_event(
                    "2026-09-07T10:00:00Z",
                    serde_json::json!({
                        "@id":"dns-vendor","#event_simpleName":"DnsRequest","aid":"sensor-1",
                        "ComputerName":"laptop-1","UserName":"alice","ContextProcessId":"100",
                        "ContextBaseFileName":"node","DomainName":"api.anthropic.com"
                    }),
                ),
                falcon_event(
                    "2026-09-07T10:00:01Z",
                    serde_json::json!({
                        "@id":"dns-agent-other-host","#event_simpleName":"DnsRequest","aid":"sensor-1",
                        "ContextProcessId":"100","ContextBaseFileName":"node",
                        "DomainName":"registry.npmjs.org"
                    }),
                ),
                // An agent started inside the window: no lookup needed.
                falcon_event(
                    "2026-09-07T10:00:02Z",
                    serde_json::json!({
                        "@id":"cursor-start","#event_simpleName":"ProcessRollup2","aid":"sensor-1",
                        "TargetProcessId":"200","RawProcessId":"777",
                        "ImageFileName":"/Applications/Cursor.app/Contents/MacOS/Cursor",
                        "CommandLine":"Cursor --private-flag","UserName":"alice"
                    }),
                ),
                falcon_event(
                    "2026-09-07T10:00:03Z",
                    serde_json::json!({
                        "@id":"dns-cursor","#event_simpleName":"DnsRequest","aid":"sensor-1",
                        "ContextProcessId":"200","ContextBaseFileName":"Cursor",
                        "DomainName":"github.com"
                    }),
                ),
                // Not AI: dropped, though its process is still looked up.
                falcon_event(
                    "2026-09-07T10:00:04Z",
                    serde_json::json!({
                        "@id":"dns-curl","#event_simpleName":"DnsRequest","aid":"sensor-1",
                        "ContextProcessId":"300","ContextBaseFileName":"curl",
                        "DomainName":"example.org"
                    }),
                ),
            ],
            lookup: vec![
                falcon_event(
                    "2026-09-07T08:30:00Z",
                    serde_json::json!({
                        "@id":"node-start","#event_simpleName":"ProcessRollup2","aid":"sensor-1",
                        "TargetProcessId":"100","RawProcessId":"4242","ParentProcessId":"90",
                        "ImageFileName":"/usr/local/bin/node","ParentBaseFileName":"zsh",
                        "CommandLine":"node /usr/local/bin/npx @anthropic-ai/claude-code --print SECRET-PROMPT",
                        "ProcessStartTime":"1788769800.5","UserName":"alice"
                    }),
                ),
                // Same process ID on another sensor: not this process.
                falcon_event(
                    "2026-09-07T08:31:00Z",
                    serde_json::json!({
                        "@id":"other-sensor","#event_simpleName":"ProcessRollup2","aid":"sensor-2",
                        "TargetProcessId":"300","ImageFileName":"/usr/local/bin/codex",
                        "RawProcessId":"1"
                    }),
                ),
            ],
            ..MockFalcon::default()
        };
        let queries = mock.queries.clone();
        let (base, server) = serve(mock).await;
        let client = reqwest::Client::new();
        let api = FalconApi::connect_at(base, FalconCloud::UsGov1, "client-1", "secret-1", &client)
            .await
            .expect("connect");
        let matches = |_: &str| false;
        let mut filter = crate::pull_support::NetworkFilter {
            matches: &matches,
            skipped: 0,
        };
        let outcome = pull_edr_dns(
            &api,
            &customer_ref(FalconCloud::UsGov1, "client-1"),
            "2026-09-07T09:00:00Z".parse().unwrap(),
            "2026-09-07T11:00:00Z".parse().unwrap(),
            100,
            &client,
            &mut filter,
        )
        .await
        .expect("pull");
        server.abort();

        let queries = queries.lock().unwrap().clone();
        assert_eq!(queries.len(), 2, "one window query and one process lookup");
        assert!(
            queries[1].contains(r#"values=["100", "300"]"#),
            "{}",
            queries[1]
        );
        assert!(!outcome.result_limit_reached);
        assert_eq!(filter.skipped, 1, "only the curl lookup is dropped");
        let projection: serde_json::Value = serde_json::from_slice(&outcome.snapshot.data).unwrap();
        let serialized = projection.to_string();
        assert!(!serialized.contains("SECRET-PROMPT"));
        assert!(!serialized.contains("private-flag"));
        assert!(!serialized.contains("example.org"));
        let events = projection["events"].as_array().unwrap();
        let ids = events
            .iter()
            .map(|event| event["id"].as_str().unwrap())
            .collect::<Vec<_>>();
        assert_eq!(
            ids,
            [
                "dns-vendor",
                "dns-agent-other-host",
                "cursor-start",
                "dns-cursor"
            ]
        );
        assert_eq!(events[0]["executable"], "node");
        assert_eq!(events[0]["candidate"]["name"], "@anthropic-ai/claude-code");
        assert_eq!(events[0]["process_id"], "4242");
        assert_eq!(events[0]["parent_executable"], "zsh");
        assert_eq!(events[0]["process_started_at"], "2026-09-07T08:30:00.500Z");
        assert_eq!(events[1]["user_id"], "alice", "user from the process start");
        assert_eq!(events[3]["process_id"], "777");

        let imported = tally_connectors::import_crowdstrike_edr_dns_json(
            &outcome.snapshot.data,
            &tally_connectors::VendorImportConfig {
                installation_id: uuid::Uuid::from_u128(1),
                connector_instance_id: uuid::Uuid::from_u128(2),
                implementation_version: "test".to_owned(),
                source_lineage_id: Some("crowdstrike_edr:ngsiem_dns".to_owned()),
                received_at: "2026-09-07T11:00:00Z".parse().unwrap(),
                checkpoint: tally_connectors::Cursor("ca1:1788778800000".to_owned()),
                pseudonymization_key: tally_connectors::PseudonymizationKey::new(&[7_u8; 32])
                    .unwrap(),
            },
        )
        .expect("import");
        let mut agents = imported
            .batch
            .observations
            .iter()
            .map(|observation| {
                (
                    observation.agent.name.clone().unwrap_or_default(),
                    observation.agent.key.clone().unwrap_or_default(),
                )
            })
            .collect::<Vec<_>>();
        agents.sort();
        let names = agents
            .iter()
            .map(|(name, _)| name.as_str())
            .collect::<Vec<_>>();
        assert_eq!(
            names,
            [
                "@anthropic-ai/claude-code",
                "@anthropic-ai/claude-code",
                "Cursor",
                "Cursor"
            ]
        );
        assert_eq!(
            agents[0].1, agents[1].1,
            "both lookups belong to one agent process"
        );
    }

    #[tokio::test]
    async fn falcon_failures_carry_codes_the_console_can_explain() {
        let client = reqwest::Client::new();
        let connect = |mock: MockFalcon| {
            let client = client.clone();
            async move {
                let (base, server) = serve(mock).await;
                let result =
                    FalconApi::connect_at(base, FalconCloud::Us1, "client-1", "secret-1", &client)
                        .await;
                (result, server)
            }
        };
        for status in [400, 401, 403] {
            let (result, server) = connect(MockFalcon {
                region: "us-1",
                oauth_status: Some(status),
                ..MockFalcon::default()
            })
            .await;
            server.abort();
            let error = result.expect_err("refused");
            assert_eq!(
                failure_code(&error),
                Some("crowdstrike_credentials_rejected")
            );
        }
        let (result, server) = connect(MockFalcon {
            region: "eu-1",
            ..MockFalcon::default()
        })
        .await;
        server.abort();
        let error = result.expect_err("wrong cloud");
        assert_eq!(failure_code(&error), Some("crowdstrike_cloud_is_eu_1"));

        for (status, code) in [
            (403, "crowdstrike_search_permission_denied"),
            (404, "crowdstrike_search_unavailable"),
        ] {
            let (result, server) = connect(MockFalcon {
                region: "us-1",
                search_status: Some(status),
                ..MockFalcon::default()
            })
            .await;
            let api = result.expect("connect");
            let error = api
                .search(
                    &client,
                    "#repo=base_sensor",
                    "2026-09-07T09:00:00Z".parse().unwrap(),
                    "2026-09-07T11:00:00Z".parse().unwrap(),
                    10,
                )
                .await
                .expect_err("refused search");
            server.abort();
            assert_eq!(failure_code(&error), Some(code));
        }
    }

    #[tokio::test]
    async fn failed_process_lookup_keeps_the_window() {
        let mock = MockFalcon {
            region: "us-1",
            window: vec![falcon_event(
                "2026-09-07T10:00:00Z",
                serde_json::json!({
                    "@id":"dns-1","#event_simpleName":"DnsRequest","aid":"sensor-1",
                    "ContextProcessId":"100","ContextBaseFileName":"node",
                    "DomainName":"api.anthropic.com"
                }),
            )],
            ..MockFalcon::default()
        };
        let (base, server) = serve(mock.clone()).await;
        let client = reqwest::Client::new();
        let api = FalconApi::connect_at(base, FalconCloud::Us1, "client-1", "secret-1", &client)
            .await
            .unwrap();
        // The lookup answers with a job ID the client refuses to follow.
        let rejecting = Router::new().route(
            "/humio/api/v1/repositories/search-all/queryjobs",
            post(|| async { Json(serde_json::json!({"id":"../escape"})) }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let rejecting_base =
            Url::parse(&format!("http://{}/", listener.local_addr().unwrap())).unwrap();
        let rejecting_server = tokio::spawn(async move { axum::serve(listener, rejecting).await });
        let rejecting_api = FalconApi {
            base: rejecting_base,
            authorization: api.authorization().clone(),
        };
        let window_events = api
            .search(
                &client,
                &edr_dns_query(10),
                "2026-09-07T09:00:00Z".parse().unwrap(),
                "2026-09-07T11:00:00Z".parse().unwrap(),
                10,
            )
            .await
            .unwrap();
        server.abort();
        let start = "2026-09-07T09:00:00Z".parse().unwrap();
        let end = "2026-09-07T11:00:00Z".parse().unwrap();
        let mut projected = window_events
            .iter()
            .filter_map(|event| project_event(event, start, end))
            .collect::<Vec<_>>();
        let matches = |_: &str| false;
        let filter = crate::pull_support::NetworkFilter {
            matches: &matches,
            skipped: 0,
        };
        attribute_processes(
            &rejecting_api,
            &client,
            &window_events,
            &mut projected,
            &filter,
            start,
            end,
        )
        .await;
        rejecting_server.abort();
        assert_eq!(projected.len(), 1);
        assert_eq!(projected[0].executable.as_deref(), Some("node"));
        assert!(projected[0].process_id.is_none());
    }
}
