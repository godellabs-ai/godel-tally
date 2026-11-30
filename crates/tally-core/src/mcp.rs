//! Content-free MCP evidence. Tool arguments, results, schemas and credentials are excluded.
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use utoipa::ToSchema;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
#[serde(deny_unknown_fields)]
pub struct McpObservation {
    /// Canonical catalog ID, or an installation-local pseudonym for an unknown server.
    pub server_key: String,
    pub server_name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub catalog_id: Option<String>,
    pub evidence: McpEvidence,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub method: Option<McpMethod>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
}

#[derive(
    Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum McpEvidence {
    /// DNS/SNI contact with a dedicated catalog host. Does not confirm MCP or a tool call.
    #[default]
    CatalogContact,
    /// A path-shaped hint from proxy telemetry; MCP has not been confirmed.
    PathHeuristic,
    Configuration,
    ProcessSignature,
    Protocol,
    ToolListed,
    ToolCall,
    /// Source rejected the request before dispatch. It does not prove tool execution.
    ToolDenied,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, ToSchema)]
pub enum McpMethod {
    #[serde(rename = "initialize")]
    Initialize,
    #[serde(rename = "server/discover")]
    ServerDiscover,
    #[serde(rename = "tools/list")]
    ToolsList,
    #[serde(rename = "tools/call")]
    ToolsCall,
    #[serde(rename = "resources/list")]
    ResourcesList,
    #[serde(rename = "resources/read")]
    ResourcesRead,
    #[serde(rename = "prompts/list")]
    PromptsList,
    #[serde(rename = "prompts/get")]
    PromptsGet,
    #[serde(rename = "notifications/initialized")]
    Initialized,
}

/// MCP tool names are identifiers, never free-form content or URLs.
#[must_use]
pub fn valid_mcp_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
}

impl McpObservation {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        !self.server_key.is_empty()
            && self.server_key.len() <= 256
            && self
                .server_key
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
            && !self.server_name.is_empty()
            && self.server_name.len() <= 256
            && !self.server_name.chars().any(char::is_control)
            && self.tool_name.as_deref().is_none_or(valid_mcp_identifier)
            && self
                .catalog_id
                .as_ref()
                .is_none_or(|id| id == &self.server_key && id.starts_with("mcp."))
            && (!matches!(
                self.evidence,
                McpEvidence::ToolCall | McpEvidence::ToolDenied | McpEvidence::ToolListed
            ) || self.tool_name.is_some())
            && (!matches!(
                self.evidence,
                McpEvidence::ToolCall | McpEvidence::ToolDenied
            ) || self.method == Some(McpMethod::ToolsCall))
    }
}
