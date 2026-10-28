//! MDM installation evidence is distinct from process activity or AI invocation.
use chrono::{DateTime, Utc};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareCollectionStatus {
    Complete,
    NotCollected,
    Unsupported,
    AccessDenied,
    Incomplete,
}

/// Bounded, AI-relevant metadata only. Presence does not prove execution or configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SoftwareObservation {
    pub key: String,
    pub source_id: String,
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub bundle_id: Option<String>,
    pub signature_id: String,
    pub signature_version: String,
    pub match_basis: String,
    /// Software report time, never substituted with the device's last check-in.
    pub reported_at: Option<DateTime<Utc>>,
}

/// Membership in a source's software dataset, not a claim to see every installed package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SoftwareSnapshot {
    pub status: SoftwareCollectionStatus,
    pub application_keys: Vec<String>,
    pub examined: u32,
    pub signature_version: String,
}
