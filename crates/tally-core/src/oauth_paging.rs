//! Bounded, immutable OAuth pages and their collection manifest.
use crate::{
    OAuthDataset, SNAPSHOT_MAX_RUN_STEPS, SNAPSHOT_MAX_SCOPE_PAGES, SNAPSHOT_PAGE_SIZE,
    SnapshotCollectionStatus, SnapshotManifest, SnapshotRunStatus, snapshot_digest,
    valid_snapshot_chain, valid_snapshot_digest,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(rename_all = "snake_case")]
pub enum OAuthScopeRole {
    Tenant,
    Application,
    Principal,
    Placeholder,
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
    pub snapshot: SnapshotManifest,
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
    pub status: SnapshotRunStatus,
    pub scope_pages: u32,
    /// HMAC scope keys of provider-defined coverage placeholders, never principal IDs.
    pub placeholder_scopes: Vec<String>,
    pub completed_traversals: Vec<OAuthScopeTraversal>,
}

impl OAuthSnapshotPage {
    pub fn is_valid(&self) -> bool {
        !self.run_id.is_nil()
            && valid_snapshot_digest(&self.source_page_key)
            && valid_snapshot_chain(
                self.page_number,
                self.previous_digest.as_deref(),
                &self.digest,
                SNAPSHOT_MAX_SCOPE_PAGES,
            )
            && self.snapshot.entity_keys.len() <= SNAPSHOT_PAGE_SIZE
            && (self.final_page || self.snapshot.status == SnapshotCollectionStatus::Complete)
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
        snapshot_digest(&(scope, manifest, records))
    }
}
impl OAuthCollectionProgress {
    pub fn is_valid(&self) -> bool {
        !self.run_id.is_nil()
            && valid_snapshot_chain(
                self.sequence,
                self.previous_digest.as_deref(),
                &self.digest,
                SNAPSHOT_MAX_RUN_STEPS,
            )
            && self.scope_pages <= 32
            && self.placeholder_scopes.len() <= 16
            && self
                .placeholder_scopes
                .iter()
                .all(|key| key.strip_prefix("p1_").is_some_and(valid_snapshot_digest))
            && self.completed_traversals.len() <= 16
            && (self.completed_traversals.is_empty() || self.status == SnapshotRunStatus::Complete)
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
        snapshot_digest(&(manifest, pages))
    }
}
