use crate::VendorAdapter;
use anyhow::{Context, Result, bail, ensure};
use chrono::{DateTime, Utc};
use reqwest::Response;
use tally_connectors::SecurityLogSource;
use tally_connectors::{
    AwsStaticCredentials, AzureServicePrincipalCredentials, GcpServiceAccountCredentials,
};
use tally_store_postgres::LeasedConnectorJob;

const MAX_PAGE_BYTES: usize = 16 * 1_024 * 1_024;

pub(crate) fn report_due_age(job: &LeasedConnectorJob, now: DateTime<Utc>) {
    let age_seconds = (now - job.next_run_at).num_seconds();
    if age_seconds > 60 {
        eprintln!(
            "tally_connector_due_age_seconds job_id={} seconds={age_seconds}",
            job.job_id
        );
    }
}

pub(crate) struct NetworkFilter<'a> {
    pub matches: &'a (dyn Fn(&str) -> bool + Sync),
    pub skipped: u32,
}

impl NetworkFilter<'_> {
    pub(crate) fn matches_vendor_host(&self, host: &str) -> bool {
        (self.matches)(host) || tally_connectors::recognized_vendor_destination(host)
    }

    pub(crate) fn count_skipped(&mut self, count: usize) {
        self.skipped += u32::try_from(count).expect("provider page is bounded");
    }
}

/// Only these pulls have a durable checkpoint describing work left in this collection.
pub(crate) enum Paging {
    Saas,
    OAuth,
    ManagedAgents,
    NextDns,
    Cato,
    Logpush,
    GatewayWithLogpush,
    CloudNetwork,
    SecurityLog(SecurityLogSource),
    EventWindow(&'static str),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Backlog {
    Page,
    HistoricalWindow,
}

impl Paging {
    pub(crate) fn for_kind(kind: &str) -> Option<Self> {
        Some(match kind {
            "saas_inventory_v1" => Self::Saas,
            "oauth_inventory_v1" => Self::OAuth,
            "managed_agents_v1" => Self::ManagedAgents,
            "cloud_network_api_v1" => Self::CloudNetwork,
            "nextdns_api_v1" => Self::NextDns,
            "cato_networks_events_feed_v1" => Self::Cato,
            "cloudflare_gateway_logpush_s3_v1" => Self::Logpush,
            "cloudflare_zero_trust_gateway_v1" => Self::GatewayWithLogpush,
            "rapid7_edr_insightidr_api_v1" => Self::SecurityLog(SecurityLogSource::Rapid7Edr),
            "rapid7_process_start_api_v1" => Self::SecurityLog(SecurityLogSource::Rapid7Processes),
            "netskope_events_api_v1" => Self::SecurityLog(SecurityLogSource::Netskope),
            "crowdstrike_edr_ngsiem_api_v1" => Self::EventWindow("ca1:"),
            "microsoft_defender_graph_hunting_v1" => Self::EventWindow("microsoft-defender-v1:"),
            "litellm_api_v1" => Self::EventWindow("litellm2:"),
            "ai_gateway_api_v1" => Self::EventWindow("aigw1:"),
            _ => return None,
        })
    }

    pub(crate) fn backlog(&self, cursor: &str, now: DateTime<Utc>) -> Option<Backlog> {
        let has_page = match self {
            Self::CloudNetwork => crate::flow_paging::has_more(cursor),
            Self::Saas => crate::saas_paging::cursor_has_more(cursor),
            Self::OAuth => crate::oauth_paging::cursor_has_more(cursor),
            Self::ManagedAgents => crate::managed_agents::cursor_has_more(cursor),
            Self::Cato => crate::parse_cato_networks_cursor(cursor)
                .is_some_and(|c| c.backlog_hint && c.marker.is_some()),
            Self::Logpush => crate::s3_logpush::cursor_has_more(cursor),
            Self::GatewayWithLogpush => cursor
                .strip_prefix("cfzt1:")
                .is_some_and(crate::s3_logpush::cursor_has_more),
            Self::NextDns => {
                let cursor = crate::nextdns::parse_cursor(cursor)?;
                if cursor.page_cursor.is_none() {
                    return historical_window(now, cursor.from_millis, 60);
                }
                true
            }
            Self::SecurityLog(source) if crate::security_logs::has_page(*source, cursor) => true,
            Self::SecurityLog(source) => {
                return settled_window(cursor, source.cursor_prefix(), now);
            }
            Self::EventWindow(prefix) => return settled_window(cursor, prefix, now),
        };
        has_page.then_some(Backlog::Page)
    }
}

fn settled_window(cursor: &str, prefix: &str, now: DateTime<Utc>) -> Option<Backlog> {
    historical_window(
        now,
        cursor.strip_prefix(prefix)?.parse().ok()?,
        crate::EVENT_SETTLE_SECONDS + 60,
    )
}

fn historical_window(now: DateTime<Utc>, through: i64, delay_seconds: i64) -> Option<Backlog> {
    ((now - DateTime::from_timestamp_millis(through)?).num_seconds() > delay_seconds)
        .then_some(Backlog::HistoricalWindow)
}

#[derive(Debug)]
pub(crate) struct NativeCloudSnapshot {
    pub data: Vec<u8>,
    pub record_count: usize,
    /// The provider's own location for the configured account, when it was read. Azure only:
    /// the region a person typed into the form is a label and can be wrong (F-027).
    pub region: Option<String>,
}

#[derive(Debug)]
pub(crate) struct NativeNetworkSnapshot {
    pub data: Vec<u8>,
    pub record_count: usize,
    pub cursor_after: String,
}

#[derive(Debug)]
pub(crate) struct NativeNetworkPull<'a> {
    pub adapter: VendorAdapter,
    pub account_id: &'a str,
    pub network_id: &'a str,
    pub region: &'a str,
    pub log_group: Option<&'a str>,
    pub workspace_resource: Option<&'a str>,
    pub cursor_before: &'a str,
    pub initial_lookback_seconds: u32,
    pub now: DateTime<Utc>,
    pub credentials: NativeNetworkCredentials,
}

#[derive(Debug, Default)]
pub(crate) struct NativeNetworkCredentials {
    pub aws: Option<AwsStaticCredentials>,
    pub azure: Option<AzureServicePrincipalCredentials>,
    pub gcp: Option<GcpServiceAccountCredentials>,
}

#[derive(Debug)]
pub(crate) struct NativeEnterpriseSnapshot {
    pub data: Vec<u8>,
    pub record_count: usize,
}

pub(crate) async fn bounded_response(
    mut response: Response,
    source: &'static str,
) -> Result<Vec<u8>> {
    let status = response.status();
    if !status.is_success() {
        return Err(crate::pull_failure::error(
            crate::pull_failure::Reason::from_status(status),
            format!("{source} request was unsuccessful (HTTP {status})"),
        ));
    }
    if response
        .content_length()
        .is_some_and(|length| length > u64::try_from(MAX_PAGE_BYTES).unwrap_or(u64::MAX))
    {
        bail!("{source} response is too large");
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .context("read bounded provider response")?
    {
        ensure!(
            bytes.len().saturating_add(chunk.len()) <= MAX_PAGE_BYTES,
            "{source} response is too large"
        );
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn durable_continuations_distinguish_pages_and_settled_history_from_finished_polls() {
        let now = DateTime::from_timestamp_millis(1_800_000_000_000).unwrap();
        for (kind, pending, finished) in [
            ("managed_agents_v1", "agents-v1:100", "agents-v1:"),
            (
                "nextdns_api_v1",
                "nd1:1800000000000:next",
                "nd1:1800000000000:-",
            ),
            (
                "cloudflare_gateway_logpush_s3_v1",
                "s3-backlog1:cfs31:61",
                "cfs31:61",
            ),
            (
                "cloudflare_zero_trust_gateway_v1",
                "cfzt1:s3-backlog1:cfs31:61",
                "cfzt1:cfs31:61",
            ),
        ] {
            let paging = Paging::for_kind(kind).unwrap();
            assert_eq!(paging.backlog(pending, now), Some(Backlog::Page));
            assert_eq!(paging.backlog(finished, now), None);
            assert_eq!(paging.backlog("garbage", now), None);
        }
        for kind in [
            "cloud_api_v1",
            "cloud_organization_v1",
            "mdm_inventory_v1",
            "file_env_v1",
            "kubernetes_api_v1",
            "casb_api_v1",
        ] {
            assert!(Paging::for_kind(kind).is_none());
        }
        for (kind, prefix) in [
            ("crowdstrike_edr_ngsiem_api_v1", "ca1:"),
            (
                "microsoft_defender_graph_hunting_v1",
                "microsoft-defender-v1:",
            ),
            ("litellm_api_v1", "litellm2:"),
            ("ai_gateway_api_v1", "aigw1:"),
        ] {
            let paging = Paging::for_kind(kind).unwrap();
            let settled = now.timestamp_millis() - 300_000;
            assert_eq!(paging.backlog(&format!("{prefix}{settled}"), now), None);
            assert_eq!(
                paging.backlog(&format!("{prefix}{}", settled - 120_000), now),
                Some(Backlog::HistoricalWindow)
            );
        }
    }
}
