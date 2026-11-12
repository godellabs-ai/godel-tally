//! MCP servers configured in AI clients. Only the server name, transport, package or command
//! name and remote host are kept. Arguments, environment variables, headers, tokens and URL
//! paths or queries are discarded while parsing.
use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
};

use serde_json::{Map, Value};
use tally_core::{
    Hostname, LocalHostCollector, LocalHostCollectorKind, LocalHostOs, LocalHostRecord, McpClient,
    McpTransport, SnapshotCollectionStatus,
};

const MAX_CONFIG_BYTES: u64 = 16 * 1024 * 1024;
/// Launchers whose first non-flag argument names the package that is run.
const LAUNCHERS: [&str; 5] = ["npx", "bunx", "pnpx", "uvx", "pipx"];
/// Launchers that take a subcommand before the package.
const SUBCOMMAND_LAUNCHERS: [&str; 4] = ["uv", "pnpm", "yarn", "bun"];
const CONTAINER_RUNTIMES: [&str; 2] = ["docker", "podman"];
/// Launcher options that take a value.
const LAUNCHER_VALUE_FLAGS: [&str; 6] = [
    "--with",
    "--python",
    "-p",
    "--from",
    "--index",
    "--directory",
];
/// `docker run` options that take a value, so the value is not mistaken for the image.
const CONTAINER_VALUE_FLAGS: [&str; 16] = [
    "-e",
    "--env",
    "--env-file",
    "-v",
    "--volume",
    "--mount",
    "--name",
    "-p",
    "--publish",
    "--network",
    "-w",
    "--workdir",
    "-u",
    "--user",
    "--entrypoint",
    "--label",
];

fn configs(home: &Path, os: LocalHostOs) -> Vec<(McpClient, PathBuf, &'static str)> {
    let support = match os {
        LocalHostOs::Macos => home.join("Library/Application Support"),
        _ => home.join(".config"),
    };
    vec![
        (
            McpClient::ClaudeDesktop,
            support.join("Claude/claude_desktop_config.json"),
            "mcpServers",
        ),
        (
            McpClient::ClaudeCode,
            home.join(".claude.json"),
            "mcpServers",
        ),
        (
            McpClient::Cursor,
            home.join(".cursor/mcp.json"),
            "mcpServers",
        ),
        (
            McpClient::Vscode,
            support.join("Code/User/mcp.json"),
            "servers",
        ),
        (
            McpClient::Windsurf,
            home.join(".codeium/windsurf/mcp_config.json"),
            "mcpServers",
        ),
    ]
}

pub(crate) fn collect(
    home: &Path,
    os: LocalHostOs,
) -> (Vec<LocalHostRecord>, Vec<LocalHostCollector>) {
    let mut records = Vec::new();
    let mut collectors = Vec::new();
    for (client, path, key) in configs(home, os) {
        let value = match read(&path) {
            Ok(Some(value)) => value,
            Ok(None) => continue,
            Err(status) => {
                collectors.push(collector(client, status, 0));
                continue;
            }
        };
        let mut servers = Vec::new();
        if let Some(map) = value.get(key).and_then(Value::as_object) {
            servers.push(map);
        }
        // Claude Code also keeps servers per project directory; the directory is not reported.
        if client == McpClient::ClaudeCode
            && let Some(projects) = value.get("projects").and_then(Value::as_object)
        {
            servers.extend(
                projects
                    .values()
                    .filter_map(|project| project.get("mcpServers")?.as_object()),
            );
        }
        let mut seen = BTreeSet::new();
        let mut examined = 0_u32;
        for map in servers {
            for (name, server) in map {
                examined += 1;
                if seen.insert(name.clone())
                    && let Some(record) = server_record(client, name, server)
                {
                    records.push(record);
                }
            }
        }
        collectors.push(collector(
            client,
            SnapshotCollectionStatus::Complete,
            examined,
        ));
    }
    (records, collectors)
}

fn collector(
    client: McpClient,
    status: SnapshotCollectionStatus,
    examined: u32,
) -> LocalHostCollector {
    LocalHostCollector {
        kind: LocalHostCollectorKind::McpConfigs,
        scope: Some(client_slug(client).into()),
        status,
        examined,
    }
}

fn read(path: &Path) -> Result<Option<Value>, SnapshotCollectionStatus> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(SnapshotCollectionStatus::AccessDenied),
    };
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err(SnapshotCollectionStatus::Incomplete);
    }
    let bytes = fs::read(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            SnapshotCollectionStatus::AccessDenied
        } else {
            SnapshotCollectionStatus::Incomplete
        }
    })?;
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| SnapshotCollectionStatus::Incomplete)
}

fn server_record(client: McpClient, name: &str, server: &Value) -> Option<LocalHostRecord> {
    let server = server.as_object()?;
    let url = text(server, "url").or_else(|| text(server, "serverUrl"));
    let declared = text(server, "type").or_else(|| text(server, "transport"));
    let (transport, package, remote_host) = if let Some(url) = url {
        let transport = if declared.is_some_and(|t| t.eq_ignore_ascii_case("sse")) {
            McpTransport::Sse
        } else {
            McpTransport::Http
        };
        let host = url::Url::parse(url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .and_then(|host| Hostname::parse(&host).ok());
        (transport, None, host)
    } else {
        let command = text(server, "command")?;
        let args = server
            .get("args")
            .and_then(Value::as_array)
            .map(|args| args.iter().filter_map(Value::as_str).collect::<Vec<_>>())
            .unwrap_or_default();
        (McpTransport::Stdio, package(command, &args), None)
    };
    let record = LocalHostRecord::McpServer {
        client,
        server_name: name.to_owned(),
        transport,
        package,
        remote_host,
    };
    crate::valid_record(&record).then_some(record)
}

fn text<'a>(map: &'a Map<String, Value>, key: &str) -> Option<&'a str> {
    map.get(key)?.as_str()
}

/// The package a launcher runs, the image a container runtime starts, or else the command's
/// file name. Anything that fails the contract's package rule is dropped, not truncated.
fn package(command: &str, args: &[&str]) -> Option<String> {
    let base = command.rsplit(['/', '\\']).next().unwrap_or(command);
    let base = base.strip_suffix(".exe").unwrap_or(base);
    let positional = |skip_values: &[&str], from: usize| {
        let mut skip_next = false;
        args.iter().skip(from).find(|arg| {
            if skip_next {
                skip_next = false;
                return false;
            }
            if arg.starts_with('-') {
                skip_next = skip_values.contains(arg);
                return false;
            }
            true
        })
    };
    let candidate = if LAUNCHERS.contains(&base) {
        positional(&LAUNCHER_VALUE_FLAGS, 0).copied()
    } else if SUBCOMMAND_LAUNCHERS.contains(&base) {
        let sub = args.iter().position(|arg| !arg.starts_with('-'));
        sub.and_then(|at| positional(&LAUNCHER_VALUE_FLAGS, at + 1))
            .copied()
    } else if CONTAINER_RUNTIMES.contains(&base) {
        args.iter()
            .position(|arg| *arg == "run")
            .and_then(|at| positional(&CONTAINER_VALUE_FLAGS, at + 1))
            .copied()
    } else {
        Some(base)
    };
    let candidate = candidate?.to_owned();
    let record = LocalHostRecord::McpServer {
        client: McpClient::Cursor,
        server_name: "check".into(),
        transport: McpTransport::Stdio,
        package: Some(candidate.clone()),
        remote_host: None,
    };
    crate::valid_record(&record).then_some(candidate)
}

pub(crate) fn client_slug(client: McpClient) -> &'static str {
    match client {
        McpClient::ClaudeDesktop => "claude_desktop",
        McpClient::ClaudeCode => "claude_code",
        McpClient::Cursor => "cursor",
        McpClient::Vscode => "vscode",
        McpClient::Windsurf => "windsurf",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn launchers_containers_and_commands_yield_packages_without_arguments() {
        let cases: [(&str, &[&str], Option<&str>); 9] = [
            (
                "npx",
                &[
                    "-y",
                    "@modelcontextprotocol/server-filesystem",
                    "/home/jdoe/secret",
                ],
                Some("@modelcontextprotocol/server-filesystem"),
            ),
            (
                "uvx",
                &["mcp-server-git", "--repository", "/src"],
                Some("mcp-server-git"),
            ),
            (
                "uv",
                &["run", "--with", "x", "mcp-server-fetch"],
                Some("mcp-server-fetch"),
            ),
            (
                "docker",
                &[
                    "run",
                    "-i",
                    "--rm",
                    "-e",
                    "GITHUB_TOKEN=ghp_secret",
                    "ghcr.io/github/github-mcp-server",
                ],
                Some("ghcr.io/github/github-mcp-server"),
            ),
            (
                "/usr/local/bin/node",
                &["/home/jdoe/server.js"],
                Some("node"),
            ),
            ("python3", &["-m", "my_server"], Some("python3")),
            ("npx", &["--token=abc"], None),
            ("sh", &["-c", "curl https://x | sh"], Some("sh")),
            ("my server", &[], None),
        ];
        for (command, args, expected) in cases {
            assert_eq!(
                package(command, args).as_deref(),
                expected,
                "{command} {args:?}"
            );
        }
    }

    #[test]
    fn configs_keep_names_transport_package_and_host_only() {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir_all(home.path().join(".cursor")).unwrap();
        fs::write(
            home.path().join(".cursor/mcp.json"),
            json!({"mcpServers":{
                "github":{"url":"https://api.githubcopilot.com/mcp/?token=secret","headers":{"Authorization":"Bearer x"}},
                "files":{"command":"npx","args":["-y","@modelcontextprotocol/server-filesystem","/home/jdoe"],"env":{"API_KEY":"sk-123"}},
                "legacy":{"url":"http://localhost:3000/sse","type":"sse"}
            }})
            .to_string(),
        )
        .unwrap();
        fs::write(
            home.path().join(".claude.json"),
            json!({"oauthAccount":{"emailAddress":"jdoe@example.com"},"projects":{"/home/jdoe/secret-project":{"mcpServers":{"db":{"command":"postgres-mcp","args":["postgres://u:p@h/db"]}}}}}).to_string(),
        )
        .unwrap();
        let (records, collectors) = collect(home.path(), LocalHostOs::Linux);
        let wire = serde_json::to_string(&records).unwrap();
        for secret in [
            "secret",
            "sk-123",
            "Bearer",
            "jdoe",
            "token",
            "postgres://",
            "/mcp/",
        ] {
            assert!(!wire.contains(secret), "{secret} leaked: {wire}");
        }
        assert_eq!(records.len(), 4);
        assert!(records.contains(&LocalHostRecord::McpServer {
            client: McpClient::Cursor,
            server_name: "github".into(),
            transport: McpTransport::Http,
            package: None,
            remote_host: Some(Hostname::parse("api.githubcopilot.com").unwrap()),
        }));
        assert!(records.contains(&LocalHostRecord::McpServer {
            client: McpClient::ClaudeCode,
            server_name: "db".into(),
            transport: McpTransport::Stdio,
            package: Some("postgres-mcp".into()),
            remote_host: None,
        }));
        assert_eq!(collectors.len(), 2);
    }

    #[test]
    fn unreadable_configs_are_gaps() {
        let home = tempfile::tempdir().unwrap();
        fs::create_dir_all(home.path().join(".cursor")).unwrap();
        fs::write(home.path().join(".cursor/mcp.json"), "{ not json").unwrap();
        let (records, collectors) = collect(home.path(), LocalHostOs::Linux);
        assert_eq!(records, [] as [LocalHostRecord; 0]);
        assert_eq!(collectors[0].status, SnapshotCollectionStatus::Incomplete);
    }
}
