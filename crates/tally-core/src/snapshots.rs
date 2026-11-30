//! Shared collection state and immutable page-chain rules for typed inventory families.
use chrono::{DateTime, Utc};
use schemars::JsonSchema;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;

pub const SNAPSHOT_PAGE_SIZE: usize = 500;
pub const SNAPSHOT_MAX_SCOPE_PAGES: u32 = 100_000;
pub const SNAPSHOT_MAX_RUN_STEPS: u32 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotCollectionStatus {
    Complete,
    NotCollected,
    Unsupported,
    AccessDenied,
    Incomplete,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotRunStatus {
    Running,
    Complete,
    Incomplete,
    Cancelled,
}

/// Hash canonical manifest metadata, never raw vendor payloads.
/// # Errors
/// Returns serialization errors from the supplied manifest.
pub fn snapshot_digest(value: &impl Serialize) -> Result<String, serde_json::Error> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(value)?)))
}

pub fn valid_snapshot_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}

pub fn valid_snapshot_chain(index: u32, previous: Option<&str>, digest: &str, max: u32) -> bool {
    index < max
        && valid_snapshot_digest(digest)
        && if index == 0 {
            previous.is_none()
        } else {
            previous.is_some_and(valid_snapshot_digest)
        }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct SnapshotManifest {
    pub status: SnapshotCollectionStatus,
    pub entity_keys: Vec<String>,
    pub examined: u32,
    pub signature_version: String,
    /// Sign-in completeness is bounded by this source-time interval, not an inventory claim.
    pub window_start: Option<DateTime<Utc>>,
    pub window_end: Option<DateTime<Utc>>,
}
