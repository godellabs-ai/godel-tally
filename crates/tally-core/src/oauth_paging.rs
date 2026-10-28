//! Bounded, immutable OAuth pages and their collection manifest.
use crate::{OAuthCollectionStatus, OAuthDataset, OAuthSnapshot};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use utoipa::ToSchema;
use uuid::Uuid;

pub const OAUTH_PAGE_SIZE: usize = 500;
pub const OAUTH_MAX_SCOPE_PAGES: u32 = 100_000;
pub const OAUTH_MAX_RUN_STEPS: u32 = 1_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OAuthScopeRole {
    Tenant,
    Application,
    Principal,
    Placeholder,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OAuthRunStatus {
    Running,
    Complete,
    Incomplete,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OAuthSnapshotPage {
    pub run_id: Uuid,
    pub scope_role: OAuthScopeRole,
    pub page_number: u32,
    pub source_page_key: String,
    pub previous_digest: Option<String>,
    pub digest: String,
    pub final_page: bool,
    pub snapshot: OAuthSnapshot,
}

/// A completed source traversal may retire only the specified class of absent scopes.
/// This is not inferred from a successful child/grant page.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OAuthScopeTraversal {
    pub dataset: OAuthDataset,
    pub scope_role: OAuthScopeRole,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct OAuthCollectionProgress {
    pub run_id: Uuid,
    pub sequence: u32,
    pub previous_digest: Option<String>,
    pub digest: String,
    pub status: OAuthRunStatus,
    pub scope_pages: u32,
    /// HMAC scope keys of provider-defined coverage placeholders, never principal IDs.
    pub placeholder_scopes: Vec<String>,
    pub completed_traversals: Vec<OAuthScopeTraversal>,
}

/// Compute a canonical manifest hash.
/// # Errors
/// Returns serialization errors from the supplied manifest.
pub fn oauth_digest(value: &impl Serialize) -> Result<String, serde_json::Error> {
    Ok(hex::encode(Sha256::digest(serde_json::to_vec(value)?)))
}
pub fn valid_oauth_digest(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
}
fn valid_chain(index: u32, previous: Option<&str>, digest: &str, max: u32) -> bool {
    index < max
        && valid_oauth_digest(digest)
        && if index == 0 {
            previous.is_none()
        } else {
            previous.is_some_and(valid_oauth_digest)
        }
}
impl OAuthSnapshotPage {
    pub fn is_valid(&self) -> bool {
        !self.run_id.is_nil()
            && valid_oauth_digest(&self.source_page_key)
            && valid_chain(
                self.page_number,
                self.previous_digest.as_deref(),
                &self.digest,
                OAUTH_MAX_SCOPE_PAGES,
            )
            && self.snapshot.entity_keys.len() <= OAUTH_PAGE_SIZE
            && (self.final_page || self.snapshot.status == OAuthCollectionStatus::Complete)
            && (self.scope_role != OAuthScopeRole::Placeholder
                || (self.final_page
                    && self.page_number == 0
                    && self.snapshot.entity_keys.is_empty()))
    }
    /// Hash the exact ordered membership and metadata, including record revisions.
    /// # Errors
    /// Returns a serialization error if the manifest cannot be encoded.
    pub fn compute_digest(
        &self,
        scope: &str,
        records: &[(String, String)],
    ) -> Result<String, serde_json::Error> {
        let mut manifest = self.clone();
        manifest.digest.clear();
        oauth_digest(&(scope, manifest, records))
    }
}
impl OAuthCollectionProgress {
    pub fn is_valid(&self) -> bool {
        !self.run_id.is_nil()
            && valid_chain(
                self.sequence,
                self.previous_digest.as_deref(),
                &self.digest,
                OAUTH_MAX_RUN_STEPS,
            )
            && self.scope_pages <= 32
            && self.placeholder_scopes.len() <= 16
            && self
                .placeholder_scopes
                .iter()
                .all(|key| key.strip_prefix("p1_").is_some_and(valid_oauth_digest))
            && self.completed_traversals.len() <= 16
            && (self.completed_traversals.is_empty() || self.status == OAuthRunStatus::Complete)
            && self.completed_traversals.iter().all(|t| {
                matches!(
                    t.scope_role,
                    OAuthScopeRole::Application | OAuthScopeRole::Principal
                )
            })
    }
    /// # Errors
    /// Returns a serialization error if the manifest cannot be encoded.
    pub fn compute_digest(&self, pages: &[(String, String)]) -> Result<String, serde_json::Error> {
        let mut manifest = self.clone();
        manifest.digest.clear();
        oauth_digest(&(manifest, pages))
    }
}
