//! Optional host policy for the authorization shown on MCP observations.
use std::{collections::BTreeMap, future::Future, pin::Pin};

use crate::{PostgresStore, PostgresStoreError};

/// The empty tool key represents the server decision. Named entries contain effective tool
/// decisions. A host server approval applies only to tools the host has explicitly resolved.
#[derive(Debug, Default)]
pub struct HostMcpPolicy {
    pub effective: BTreeMap<String, BTreeMap<String, bool>>,
    pub tool_overrides: BTreeMap<String, BTreeMap<String, bool>>,
}

pub type HostMcpPolicyFuture<'a> =
    Pin<Box<dyn Future<Output = Result<HostMcpPolicy, PostgresStoreError>> + Send + 'a>>;
pub type HostMcpPolicyLoader = fn(&PostgresStore) -> HostMcpPolicyFuture<'_>;

impl PostgresStore {
    #[must_use]
    pub fn with_mcp_policy(mut self, load: HostMcpPolicyLoader) -> Self {
        self.mcp_policy = Some(load);
        self
    }

    #[must_use]
    pub fn host_mcp_policy(&self) -> Option<HostMcpPolicyFuture<'_>> {
        self.mcp_policy.map(|load| load(self))
    }
}
