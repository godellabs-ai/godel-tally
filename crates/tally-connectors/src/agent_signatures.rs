//! Versioned, bounded process signatures. Raw command lines are never retained.
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProcessCandidate {
    pub kind: String,
    pub name: String,
}

impl ProcessCandidate {
    #[must_use]
    pub fn identify(executable: &str, command: &str) -> Option<Self> {
        crate::agent_signatures::identify(executable, command).map(|(kind, name)| Self {
            kind: kind.into(),
            name,
        })
    }

    pub(crate) fn valid_for(&self, executable: &str) -> bool {
        let identified = Self::identify(executable, "").or_else(|| Self::identify("", &self.name));
        identified.is_some_and(|value| value.kind == self.kind && value.name == self.name)
            || matches!(
                (self.kind.as_str(), self.name.as_str()),
                ("mcp_server", "MCP server (process signature)")
                    | (
                        "agent",
                        "LangChain application" | "CrewAI application" | "AutoGen application"
                    )
            )
            || (self.kind == "mcp_server"
                && crate::mcp::catalog()
                    .entries
                    .iter()
                    .any(|entry| entry.id == self.name))
    }
}

pub const SIGNATURE_VERSION: &str = "tally-process-signatures/2026.10.28";

/// Preserve the process-start evidence boundary and scope candidate keys to this source/process.
pub(crate) fn mark_process_start(
    observation: &mut tally_core::Observation,
    config: &crate::VendorImportConfig,
) {
    observation.kind = tally_core::ObservationKind::ProcessStart;
    observation.network.request_count = None;
    observation.service.ai_request = false;
    observation.service.ai_request_evaluated = false;
    observation.service.declared_model_id = None;
    observation.inventory.user_role = Some(tally_core::IdentityRole::ProcessAccount);
    if observation.agent.key.is_some() {
        let process = &observation.process;
        let process_key = process
            .unique_id
            .clone()
            .or_else(|| {
                Some(format!(
                    "{}:{}",
                    process.pid.as_deref()?,
                    process.started_at?
                ))
            })
            .unwrap_or_else(|| observation.observation_id.to_string());
        let key = |identity: &str, kind: Option<&str>, name: Option<&str>| {
            let value = serde_json::to_string(&(
                observation.installation_id,
                observation.connector.instance_id,
                &observation.connector.source_lineage_id,
                &observation.actor.device_key,
                identity,
                kind,
                name,
            ))
            .expect("scalar process identity serializes");
            config
                .pseudonymization_key
                .pseudonym_exact("process_candidate", &value)
        };
        observation.agent.key = Some(key(
            &process_key,
            observation.agent.kind.as_deref(),
            observation.agent.name.as_deref(),
        ));
        if observation.agent.parent_key.is_some() {
            // A PID alone can be reused. An unqualified parent stays local to this report.
            let identity = process
                .parent_unique_id
                .clone()
                .unwrap_or_else(|| format!("parent:{}", observation.observation_id));
            observation.agent.parent_key = Some(key(
                &identity,
                Some("agent"),
                observation.agent.parent_name.as_deref(),
            ));
        }

        observation.agent.state = Some("start_reported".into());
        observation.agent.attribution_basis = Some(format!(
            "{SIGNATURE_VERSION}: source-reported executable/package candidate; process start does not establish AI usage"
        ));
        observation.agent.attribution_confidence = Some("inferred".into());
    }
}

#[must_use]
pub fn identify(file: &str, command: &str) -> Option<(&'static str, String)> {
    let file = file
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(file)
        .to_ascii_lowercase();
    // Classification is transient and bounded; never scan a truncated secret or argument.
    let command = if command.len() <= 32_768 { command } else { "" };
    let cmd = command.to_ascii_lowercase();
    let name = match file.as_str() {
        "claude" | "claude.exe" => Some("Claude Code"),
        "claude desktop" | "claude.app" => Some("Claude Desktop"),
        "codex" | "codex.exe" => Some("Codex"),
        "cursor" | "cursor.exe" => Some("Cursor"),
        "windsurf" | "windsurf.exe" => Some("Windsurf"),
        "aider" | "aider.exe" => Some("Aider"),
        "gemini" | "gemini.exe" => Some("Gemini CLI"),
        "copilot" | "copilot.exe" => Some("GitHub Copilot CLI"),
        _ => None,
    };
    if let Some(name) = name {
        return Some(("agent", name.into()));
    }
    if matches!(
        file.as_str(),
        "docker" | "docker.exe" | "podman" | "podman.exe"
    ) && command
        .split_whitespace()
        .any(|token| matches!(token, "run" | "create"))
    {
        for token in command.split_whitespace().take(512) {
            if let Some(entry) = crate::mcp::match_image(token.trim_matches(['\'', '"'])) {
                return Some(("mcp_server", entry.id.clone()));
            }
        }
    }
    for token in cmd.split_whitespace().take(512) {
        let token = token.trim_matches(['\'', '"']);
        if (token.starts_with("@modelcontextprotocol/server-")
            || token.starts_with("@anthropic-ai/claude-code")
            || token.starts_with("@openai/codex")
            || token.starts_with("mcp-server-")
            || token.starts_with("mcp_server_"))
            && token.len() <= 160
            && token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"@/._-".contains(&b))
        {
            return Some((
                if token.contains("claude-code") || token.contains("codex") {
                    "agent"
                } else {
                    "mcp_server"
                },
                token.into(),
            ));
        }
    }
    if cmd
        .split_whitespace()
        .any(|s| matches!(s, "--mcp" | "mcp-server" | "mcp_server"))
    {
        return Some(("mcp_server", "MCP server (process signature)".into()));
    }
    for (signature, name) in [
        ("langchain", "LangChain application"),
        ("crewai", "CrewAI application"),
        ("autogen", "AutoGen application"),
    ] {
        if cmd
            .split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
            .any(|s| s == signature)
        {
            return Some(("agent", name.into()));
        }
    }
    None
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credentials_never_become_labels() {
        let (_, name) = identify(
            "node",
            "npx @modelcontextprotocol/server-filesystem --token sk-secret /private/project",
        )
        .unwrap();
        assert_eq!(name, "@modelcontextprotocol/server-filesystem");
        assert!(identify("curl", "curl --token sk-secret https://example.org").is_none());
        assert!(identify("node", "npx @modelcontextprotocol/server-foo?token=secret").is_none());
    }
}
