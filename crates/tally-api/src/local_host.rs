//! Local-host scanner endpoints. Members may scan their own computer, so these routes sit
//! outside the administrator-only import routes while reusing the same admission pipeline.
//!
//! Browser AI use is written to inventory only. It is never appended to the event store.
use axum::{
    Extension, Json, Router,
    extract::{DefaultBodyLimit, State},
    http::StatusCode,
    routing::{get, post},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tally_connectors::{Cursor, PseudonymizationKey, VendorImportConfig, local_host};
use tally_core::{
    LOCAL_HOST_CONTRACT_VERSION, LocalHostBrowserProduct, LocalHostHostMatcher, LocalHostRecord,
    LocalHostScanMode, LocalHostSignatureVersions, LocalHostSignatures, LocalHostSnapshot,
    local_host_source_id,
};
use tally_registry_lib::{MatcherRule, RegistryBundle};
use utoipa::ToSchema;
use uuid::Uuid;

use crate::{
    ApiError, AppState, ImportAdapterInput, ImportCommitRequest, ImportPreviewRequest,
    commit_admitted_import, normalize_import,
};

const BROWSER_SURFACE: &str = "browser_application";

pub(crate) fn routes(max_upload_bytes: usize) -> Router<AppState> {
    Router::new()
        .route("/api/v1/tally/local-host/signatures", get(signatures))
        .route(
            "/api/v1/tally/local-host/self-scan",
            get(self_scan_status).post(self_scan),
        )
        .route(
            "/api/v1/tally/local-host/snapshots",
            post(upload).layer(DefaultBodyLimit::max(max_upload_bytes)),
        )
        .route("/api/v1/tally/local-host/heartbeat", post(heartbeat))
}

/// Set by the server's authentication layer when a request carries a computer credential
/// instead of a login: the one local-host source that credential may write to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalHostUploadScope(pub Uuid);

fn check_scope(
    scope: Option<Extension<LocalHostUploadScope>>,
    source_id: Uuid,
) -> Result<(), ApiError> {
    match scope {
        Some(Extension(LocalHostUploadScope(allowed))) if allowed != source_id => Err(
            ApiError::new(StatusCode::FORBIDDEN, "local_host_credential_scope"),
        ),
        _ => Ok(()),
    }
}

/// The UUID namespace for this installation's per-computer source IDs.
#[must_use]
pub fn source_namespace(installation_id: Uuid) -> Uuid {
    Uuid::new_v5(&installation_id, b"godel-tally:local-host-sources:v1")
}

fn device_salt(key: &PseudonymizationKey) -> String {
    let pseudonym = key.pseudonym_exact("local_host_device_salt", "v1");
    pseudonym.trim_start_matches("p1_").to_owned()
}

fn browser_products(registry: &RegistryBundle) -> Vec<LocalHostBrowserProduct> {
    registry
        .entries
        .iter()
        .filter(|entry| {
            entry
                .surfaces
                .iter()
                .any(|surface| surface == BROWSER_SURFACE)
        })
        .filter_map(|entry| {
            let hosts = entry
                .matchers
                .iter()
                .filter_map(|matcher| match &matcher.rule {
                    MatcherRule::HostExact { value } => Some(LocalHostHostMatcher {
                        host: value.clone(),
                        suffix: false,
                    }),
                    MatcherRule::HostSuffix { value } => Some(LocalHostHostMatcher {
                        host: value.clone(),
                        suffix: true,
                    }),
                    _ => None,
                })
                .collect::<Vec<_>>();
            (!hosts.is_empty()).then(|| LocalHostBrowserProduct {
                product_id: entry.id.clone(),
                name: entry.name.clone(),
                hosts,
            })
        })
        .collect()
}

fn signature_versions(registry: &RegistryBundle) -> LocalHostSignatureVersions {
    LocalHostSignatureVersions {
        registry: registry.version.clone(),
        software: tally_connectors::software_signature_version().to_owned(),
        process: local_host::PROCESS_SIGNATURE_VERSION.to_owned(),
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/tally/local-host/signatures",
    responses((status = 200, body = LocalHostSignatures))
)]
pub(crate) async fn signatures(
    State(state): State<AppState>,
) -> Result<Json<LocalHostSignatures>, ApiError> {
    issue_signatures(&state).await.map(Json)
}

async fn issue_signatures(state: &AppState) -> Result<LocalHostSignatures, ApiError> {
    let identity = state
        .postgres
        .get_or_create_installation_identity()
        .await
        .map_err(ApiError::dependency)?;
    let key = PseudonymizationKey::new(identity.pseudonymization_key())
        .map_err(|_| ApiError::dependency_message("installation_key_invalid"))?;
    let registry = state.registry.snapshot();
    Ok(LocalHostSignatures {
        contract_version: LOCAL_HOST_CONTRACT_VERSION.into(),
        device_salt: device_salt(&key),
        source_namespace: source_namespace(identity.installation_id),
        signature_versions: signature_versions(&registry),
        browser_products: browser_products(&registry),
        applications: tally_connectors::software_rules()
            .iter()
            .map(|rule| tally_core::LocalHostApplicationSignature {
                signature_id: rule.id.clone(),
                name: rule.name.clone(),
                names: rule.names.clone(),
                bundle_ids: rule.bundle_ids.clone(),
            })
            .collect(),
        extensions: local_host::extension_signatures(),
        processes: local_host::process_signatures(),
        model_servers: local_host::model_server_signatures(),
    })
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostUploadRequest {
    pub source_id: Uuid,
    pub snapshot: LocalHostSnapshot,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LocalHostUploadResponse {
    pub source_id: Uuid,
    pub run_id: Uuid,
    pub status: String,
    /// Records stored as evidence.
    pub accepted: u64,
    /// Browser products written to inventory only.
    pub browser_products: u64,
    /// Records in the snapshot.
    pub records: u64,
    pub canonical_digest: String,
}

#[utoipa::path(
    post,
    path = "/api/v1/tally/local-host/snapshots",
    request_body = LocalHostUploadRequest,
    responses(
        (status = 200, body = LocalHostUploadResponse),
        (status = 422, body = crate::ProblemDetails)
    )
)]
pub(crate) async fn upload(
    State(state): State<AppState>,
    scope: Option<Extension<LocalHostUploadScope>>,
    Json(body): Json<LocalHostUploadRequest>,
) -> Result<Json<LocalHostUploadResponse>, ApiError> {
    check_scope(scope, body.source_id)?;
    let _estate_change = crate::ai_inventory::EstateChange;
    admit(&state, body.source_id, body.snapshot).await.map(Json)
}

#[derive(Debug, Deserialize, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct LocalHostHeartbeatRequest {
    pub source_id: Uuid,
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LocalHostHeartbeatResponse {
    /// `live`, or `paused` when an administrator paused this computer's scans.
    pub status: &'static str,
}

/// A watching scanner whose findings have not changed reports that it is still running. The
/// time is the server's; nothing else is recorded.
#[utoipa::path(
    post,
    path = "/api/v1/tally/local-host/heartbeat",
    request_body = LocalHostHeartbeatRequest,
    responses(
        (status = 200, body = LocalHostHeartbeatResponse),
        (status = 404, body = crate::ProblemDetails)
    )
)]
pub(crate) async fn heartbeat(
    State(state): State<AppState>,
    scope: Option<Extension<LocalHostUploadScope>>,
    Json(body): Json<LocalHostHeartbeatRequest>,
) -> Result<Json<LocalHostHeartbeatResponse>, ApiError> {
    check_scope(scope, body.source_id)?;
    let installation_id = state
        .postgres
        .get_or_create_installation_identity()
        .await
        .map_err(ApiError::dependency)?
        .installation_id;
    let health = state
        .postgres
        .touch_local_host_source(installation_id, body.source_id, Utc::now())
        .await
        .map_err(ApiError::dependency)?
        .ok_or_else(|| ApiError::new(StatusCode::NOT_FOUND, "local_host_source_unknown"))?;
    Ok(Json(LocalHostHeartbeatResponse {
        status: if health == "paused" { "paused" } else { "live" },
    }))
}

async fn admit(
    state: &AppState,
    source_id: Uuid,
    snapshot: LocalHostSnapshot,
) -> Result<LocalHostUploadResponse, ApiError> {
    let now = Utc::now();
    let invalid = |code: &'static str| ApiError::new(StatusCode::UNPROCESSABLE_ENTITY, code);
    snapshot
        .validate(now)
        .map_err(|_| invalid("local_host_snapshot_invalid"))?;
    let identity = state
        .postgres
        .get_or_create_installation_identity()
        .await
        .map_err(ApiError::dependency)?;
    if source_id
        != local_host_source_id(
            source_namespace(identity.installation_id),
            &snapshot.device.device_key,
            &snapshot.account.name,
        )
    {
        return Err(invalid("local_host_source_mismatch"));
    }
    let registry = state.registry.snapshot();
    if let Some(code) = unknown_signature(&snapshot, &registry) {
        return Err(invalid(code));
    }
    let friendly_name: String = format!("{} · {}", snapshot.device.label, snapshot.account.name)
        .chars()
        .take(120)
        .collect();
    let preview = ImportPreviewRequest {
        adapter: ImportAdapterInput::LocalHost,
        connector_instance_id: Some(source_id),
        friendly_name: Some(friendly_name.trim().to_owned()),
        source_lineage_id: None,
        checkpoint: format!("local-host:{}", snapshot.run_id),
        observed_at: None,
        cloud_scope: None,
        casb_account_id: None,
        data: serde_json::to_string(&snapshot).map_err(ApiError::dependency)?,
    };
    let (_, outcome) = normalize_import(&preview, &identity)?;
    let digest = outcome.batch.receipt.canonical_digest.clone();
    let browser = outcome.stats.ignored;
    let Json(committed) = commit_admitted_import(
        state.clone(),
        ImportCommitRequest {
            preview,
            confirm_canonical_digest: digest,
        },
    )
    .await?;
    let config = VendorImportConfig {
        installation_id: identity.installation_id,
        connector_instance_id: source_id,
        implementation_version: env!("CARGO_PKG_VERSION").to_owned(),
        source_lineage_id: None,
        received_at: now,
        checkpoint: Cursor(format!("local-host:{}", snapshot.run_id)),
        pseudonymization_key: PseudonymizationKey::new(identity.pseudonymization_key())
            .map_err(|_| ApiError::dependency_message("installation_key_invalid"))?,
    };
    let records = local_host::browser_observations(&snapshot, &config)
        .map_err(|_| invalid("local_host_snapshot_invalid"))?
        .iter()
        .flat_map(tally_observation_buffer::estate::project_browser_use)
        .collect::<Vec<_>>();
    state
        .observations
        .write_inventory(&records)
        .await
        .map_err(ApiError::dependency)?;
    Ok(LocalHostUploadResponse {
        source_id,
        run_id: committed.run_id,
        status: committed.status,
        accepted: committed.accepted,
        browser_products: browser,
        records: snapshot.records.len() as u64,
        canonical_digest: committed.canonical_digest,
    })
}

#[derive(Debug, Serialize, ToSchema)]
pub struct LocalHostSelfScanStatus {
    /// Whether this server can scan the computer it runs on.
    pub available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
}

/// A container's filesystem is not the person's computer, so self-scan is offered only to
/// native installations.
fn self_scan_unavailable() -> Option<&'static str> {
    if tally_host_sensor::current_os().is_none() {
        Some("unsupported_os")
    } else if std::path::Path::new("/.dockerenv").exists()
        || std::path::Path::new("/run/.containerenv").exists()
        || std::env::var_os("container").is_some()
    {
        Some("container")
    } else if std::env::var("TALLY_LOCAL_HOST_SELF_SCAN").is_ok_and(|v| v == "disabled") {
        Some("disabled")
    } else {
        None
    }
}

#[utoipa::path(
    get,
    path = "/api/v1/tally/local-host/self-scan",
    responses((status = 200, body = LocalHostSelfScanStatus))
)]
pub(crate) async fn self_scan_status() -> Json<LocalHostSelfScanStatus> {
    let reason = self_scan_unavailable();
    Json(LocalHostSelfScanStatus {
        available: reason.is_none(),
        reason,
    })
}

/// Scans the computer this server runs on, for the account it runs as. Clicking the button is
/// the consent; administrators only.
#[utoipa::path(
    post,
    path = "/api/v1/tally/local-host/self-scan",
    responses(
        (status = 200, body = LocalHostUploadResponse),
        (status = 409, body = crate::ProblemDetails)
    )
)]
pub(crate) async fn self_scan(
    State(state): State<AppState>,
) -> Result<Json<LocalHostUploadResponse>, ApiError> {
    if let Some(reason) = self_scan_unavailable() {
        return Err(ApiError::new(StatusCode::CONFLICT, reason));
    }
    let signatures = issue_signatures(&state).await?;
    let options = tally_host_sensor::ScanOptions::current(LocalHostScanMode::Initial)
        .map_err(|_| ApiError::new(StatusCode::CONFLICT, "local_host_unavailable"))?;
    let output = tally_host_sensor::scan(&options, &signatures)
        .await
        .map_err(|_| ApiError::new(StatusCode::CONFLICT, "local_host_scan_failed"))?;
    admit(&state, output.source_id, output.snapshot)
        .await
        .map(Json)
}

/// This computer's local-host source, when the server can scan the computer it runs on.
pub async fn self_source_id(state: &AppState) -> Option<Uuid> {
    if self_scan_unavailable().is_some() {
        return None;
    }
    let signatures = issue_signatures(state).await.ok()?;
    tally_host_sensor::source_id(&signatures).ok()
}

/// One round of watching the computer this server runs on: scans, stores the snapshot when
/// its findings differ from `last`, and otherwise records a heartbeat.
///
/// # Errors
///
/// Returns why the scan or its admission failed; `last` is then left unchanged so the next
/// round sends again.
pub async fn self_watch(state: &AppState, last: &mut Option<String>) -> Result<(), String> {
    watch_round(state, last).await.map_err(|e| format!("{e:?}"))
}

async fn watch_round(state: &AppState, last: &mut Option<String>) -> Result<(), ApiError> {
    let signatures = issue_signatures(state).await?;
    let options = tally_host_sensor::ScanOptions::current(LocalHostScanMode::Live)
        .map_err(|_| ApiError::new(StatusCode::CONFLICT, "local_host_unavailable"))?;
    let output = tally_host_sensor::scan(&options, &signatures)
        .await
        .map_err(|_| ApiError::new(StatusCode::CONFLICT, "local_host_scan_failed"))?;
    let key = output.snapshot.findings_key();
    if last.as_deref() == Some(key.as_str()) {
        let installation_id = state
            .postgres
            .get_or_create_installation_identity()
            .await
            .map_err(ApiError::dependency)?
            .installation_id;
        state
            .postgres
            .touch_local_host_source(installation_id, output.source_id, Utc::now())
            .await
            .map_err(ApiError::dependency)?;
    } else {
        admit(state, output.source_id, output.snapshot).await?;
        *last = Some(key);
    }
    Ok(())
}

/// Every product, signature and fingerprint must be one this server issued.
fn unknown_signature(
    snapshot: &LocalHostSnapshot,
    registry: &RegistryBundle,
) -> Option<&'static str> {
    let products = browser_products(registry);
    let extensions = local_host::extension_signatures();
    let processes = local_host::process_signatures();
    for record in &snapshot.records {
        let known = match record {
            LocalHostRecord::BrowserAiUse { product_id, .. } => {
                products.iter().any(|p| &p.product_id == product_id)
            }
            LocalHostRecord::InstalledApplication { signature_id, .. } => {
                tally_connectors::software_rules()
                    .iter()
                    .any(|r| &r.id == signature_id)
            }
            LocalHostRecord::Extension { signature_id, .. } => {
                extensions.iter().any(|e| &e.signature_id == signature_id)
            }
            LocalHostRecord::RunningProcess { kind, name } => {
                processes.iter().any(|p| &p.kind == kind && &p.name == name)
            }
            LocalHostRecord::ModelServer { fingerprint_id, .. } => registry
                .fingerprints
                .iter()
                .any(|f| &f.id == fingerprint_id),
            LocalHostRecord::ModelArtifact { .. } | LocalHostRecord::McpServer { .. } => true,
        };
        if !known {
            return Some("local_host_unknown_signature");
        }
    }
    None
}
