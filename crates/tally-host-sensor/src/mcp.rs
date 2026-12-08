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

/// Where one client keeps MCP servers.
enum Source {
    /// A JSON file with the servers under `key`.
    Json(PathBuf, &'static str),
    /// `.mcp.json` files of installed Claude Code plugins under this folder.
    Plugins(PathBuf),
    /// Codex's `config.toml`, `[mcp_servers.<name>]` tables.
    CodexToml(PathBuf),
}

/// VS Code and the editors built on it, by their folder under the OS settings directory.
const VSCODE_FAMILY: [&str; 9] = [
    "Code",
    "Code - Insiders",
    "Cursor",
    "Windsurf",
    "Antigravity",
    "Antigravity IDE",
    "Kiro",
    "Trae",
    "VSCodium",
];
const CLINE_SETTINGS: &str =
    "globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json";
const MAX_PLUGIN_FILES: usize = 256;

fn configs(home: &Path, os: LocalHostOs) -> Vec<(McpClient, Source)> {
    let support = match os {
        LocalHostOs::Macos => home.join("Library/Application Support"),
        _ => home.join(".config"),
    };
    let json = |path: PathBuf, key| Source::Json(path, key);
    let mut configs = vec![
        (
            McpClient::ClaudeDesktop,
            json(
                support.join("Claude/claude_desktop_config.json"),
                "mcpServers",
            ),
        ),
        (
            McpClient::ClaudeCode,
            json(home.join(".claude.json"), "mcpServers"),
        ),
        (
            McpClient::ClaudeCode,
            Source::Plugins(home.join(".claude/plugins")),
        ),
        (
            McpClient::Cursor,
            json(home.join(".cursor/mcp.json"), "mcpServers"),
        ),
        (
            McpClient::Vscode,
            json(support.join("Code/User/mcp.json"), "servers"),
        ),
        (
            McpClient::Vscode,
            json(support.join("Code - Insiders/User/mcp.json"), "servers"),
        ),
        (
            McpClient::Windsurf,
            json(home.join(".codeium/windsurf/mcp_config.json"), "mcpServers"),
        ),
        (
            McpClient::Codex,
            Source::CodexToml(home.join(".codex/config.toml")),
        ),
        (
            McpClient::GeminiCli,
            json(home.join(".gemini/settings.json"), "mcpServers"),
        ),
        (
            McpClient::Antigravity,
            json(
                home.join(".gemini/antigravity/mcp_config.json"),
                "mcpServers",
            ),
        ),
        (
            McpClient::Antigravity,
            json(support.join("Antigravity/User/mcp.json"), "servers"),
        ),
        (
            McpClient::Antigravity,
            json(support.join("Antigravity IDE/User/mcp.json"), "servers"),
        ),
        (
            McpClient::Kiro,
            json(home.join(".kiro/settings/mcp.json"), "mcpServers"),
        ),
        (
            McpClient::CopilotCli,
            json(home.join(".copilot/mcp-config.json"), "mcpServers"),
        ),
    ];
    for editor in VSCODE_FAMILY {
        configs.push((
            McpClient::Cline,
            json(
                support.join(editor).join("User").join(CLINE_SETTINGS),
                "mcpServers",
            ),
        ));
    }
    configs
}

pub(crate) fn collect(
    home: &Path,
    os: LocalHostOs,
) -> (Vec<LocalHostRecord>, Vec<LocalHostCollector>) {
    let mut records = Vec::new();
    // One collector per client, however many files it keeps servers in.
    let mut clients: Vec<(McpClient, SnapshotCollectionStatus, u32, BTreeSet<String>)> = Vec::new();
    for (client, source) in configs(home, os) {
        let maps = match load(&source) {
            Ok(None) => continue,
            Ok(Some(maps)) => Ok(maps),
            Err(status) => Err(status),
        };
        let at = clients
            .iter()
            .position(|(c, ..)| *c == client)
            .unwrap_or_else(|| {
                clients.push((
                    client,
                    SnapshotCollectionStatus::Complete,
                    0,
                    BTreeSet::new(),
                ));
                clients.len() - 1
            });
        let (_, status, examined, seen) = &mut clients[at];
        let maps = match maps {
            Ok(maps) => maps,
            Err(next) => {
                if *status == SnapshotCollectionStatus::Complete {
                    *status = next;
                }
                continue;
            }
        };
        for map in &maps {
            for (name, server) in map {
                *examined += 1;
                if seen.insert(name.clone())
                    && let Some(record) = server_record(client, name, server)
                {
                    records.push(record);
                }
            }
        }
    }
    let collectors = clients
        .into_iter()
        .map(|(client, status, examined, _)| collector(client, status, examined))
        .collect();
    (records, collectors)
}

/// The server maps a source holds: `None` when it does not exist on this computer.
fn load(source: &Source) -> Result<Option<Vec<Map<String, Value>>>, SnapshotCollectionStatus> {
    match source {
        Source::Json(path, key) => {
            let Some(value) = read(path)? else {
                return Ok(None);
            };
            let mut maps = Vec::new();
            if let Some(map) = value.get(*key).and_then(Value::as_object) {
                maps.push(map.clone());
            }
            // Claude Code also keeps servers per project directory; the directory is not reported.
            if let Some(projects) = value.get("projects").and_then(Value::as_object)
                && *key == "mcpServers"
                && path.file_name().is_some_and(|name| name == ".claude.json")
            {
                maps.extend(
                    projects
                        .values()
                        .filter_map(|project| project.get("mcpServers")?.as_object().cloned()),
                );
            }
            Ok(Some(maps))
        }
        Source::Plugins(root) => {
            if let Some(status) = crate::blocked(root) {
                return Err(status);
            }
            if !root.is_dir() {
                return Ok(None);
            }
            let mut maps = Vec::new();
            for file in installed_plugin_files(root) {
                // One broken plugin does not hide the others.
                if let Ok(Some(value)) = read(&file) {
                    maps.extend(plugin_servers(&value));
                }
            }
            Ok(Some(maps))
        }
        Source::CodexToml(path) => {
            let Some(text) = read_text(path)? else {
                return Ok(None);
            };
            Ok(Some(vec![codex_servers(&text)]))
        }
    }
}

/// MCP files of plugins that are installed, never of plugins a marketplace merely offers:
/// `plugins/marketplaces` holds whole catalogs. Installed plugins are the folders listed in
/// `installed_plugins.json` (inside `plugins/`), plus plugins synced from the account.
fn installed_plugin_files(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let listed = read(&root.join("installed_plugins.json"))
        .ok()
        .flatten()
        .and_then(|value| value.get("plugins").cloned());
    let mut install_paths = Vec::new();
    if let Some(Value::Object(plugins)) = listed {
        for entry in plugins.values() {
            // Version 2 lists installs per scope; version 1 has one object per plugin.
            let installs = match entry {
                Value::Array(installs) => installs.iter().collect::<Vec<_>>(),
                other => vec![other],
            };
            install_paths.extend(
                installs
                    .into_iter()
                    .filter_map(|install| install.get("installPath")?.as_str())
                    .map(PathBuf::from),
            );
        }
    }
    install_paths.sort();
    install_paths.dedup();
    for path in install_paths {
        let inside = path.is_absolute()
            && path.starts_with(root)
            && !path
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir));
        if inside && found.len() < MAX_PLUGIN_FILES {
            found.push(path.join(".mcp.json"));
            found.push(path.join(".claude-plugin/plugin.json"));
        }
    }
    plugin_files(&root.join("synced"), 0, &mut found);
    found
}

/// `.mcp.json` files a few levels deep. Deleted plugins are skipped.
fn plugin_files(dir: &Path, depth: usize, found: &mut Vec<PathBuf>) {
    if depth > 6 || found.len() >= MAX_PLUGIN_FILES {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut entries = entries.flatten().map(|e| e.path()).collect::<Vec<_>>();
    entries.sort();
    for path in entries {
        let name = path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if path.is_dir() {
            if name != ".trash" && name != "node_modules" && name != ".git" {
                plugin_files(&path, depth + 1, found);
            }
        } else if name == ".mcp.json" && found.len() < MAX_PLUGIN_FILES {
            found.push(path);
        }
    }
}

/// A plugin's `.mcp.json` holds servers under `mcpServers`, or as its top-level entries; its
/// `plugin.json` may hold them under `mcpServers`.
fn plugin_servers(value: &Value) -> Option<Map<String, Value>> {
    if let Some(servers) = value.get("mcpServers") {
        return servers.as_object().cloned();
    }
    // A plugin manifest without servers is not a server list.
    if value.get("name").is_some_and(Value::is_string) {
        return None;
    }
    let servers = value
        .as_object()?
        .iter()
        .filter(|(_, server)| {
            server
                .as_object()
                .is_some_and(|s| s.contains_key("command") || s.contains_key("url"))
        })
        .map(|(name, server)| (name.clone(), server.clone()))
        .collect::<Map<_, _>>();
    (!servers.is_empty()).then_some(servers)
}

/// `[mcp_servers.<name>]` tables of Codex's TOML settings. Only `command`, `args`, `url` and
/// `type` are kept; nested tables such as `[mcp_servers.<name>.env]` are skipped unread.
fn codex_servers(text: &str) -> Map<String, Value> {
    let mut servers = Map::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('#') || line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            current = line
                .strip_prefix('[')
                .and_then(|l| l.strip_suffix(']'))
                .and_then(|table| table.trim().strip_prefix("mcp_servers."))
                .and_then(toml_key);
            if let Some(name) = &current {
                servers
                    .entry(name.clone())
                    .or_insert_with(|| Value::Object(Map::new()));
            }
            continue;
        }
        let Some(name) = &current else { continue };
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if !["command", "args", "url", "type"].contains(&key) {
            continue;
        }
        // TOML basic strings and one-line arrays of them are also JSON.
        if let Ok(value) = serde_json::from_str::<Value>(value.trim())
            && let Some(Value::Object(server)) = servers.get_mut(name)
        {
            server.insert(key.to_owned(), value);
        }
    }
    servers
}

/// One TOML key: bare (`github`) or quoted (`"my.server"`). A dotted key is a nested table.
fn toml_key(key: &str) -> Option<String> {
    let key = key.trim();
    if let Some(quoted) = key.strip_prefix('"') {
        let (name, rest) = quoted.split_once('"')?;
        return rest.trim().is_empty().then(|| name.to_owned());
    }
    (!key.is_empty() && !key.contains('.') && !key.contains('"')).then(|| key.to_owned())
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
    // Some clients create an empty file before any server is added.
    if bytes.iter().all(u8::is_ascii_whitespace) {
        return Ok(Some(Value::Object(Map::new())));
    }
    serde_json::from_slice(&bytes)
        .map(Some)
        .map_err(|_| SnapshotCollectionStatus::Incomplete)
}

fn read_text(path: &Path) -> Result<Option<String>, SnapshotCollectionStatus> {
    let metadata = match fs::metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err(SnapshotCollectionStatus::AccessDenied),
    };
    if metadata.len() > MAX_CONFIG_BYTES {
        return Err(SnapshotCollectionStatus::Incomplete);
    }
    fs::read_to_string(path).map(Some).map_err(|error| {
        if error.kind() == std::io::ErrorKind::PermissionDenied {
            SnapshotCollectionStatus::AccessDenied
        } else {
            SnapshotCollectionStatus::Incomplete
        }
    })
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
        McpClient::Codex => "codex",
        McpClient::GeminiCli => "gemini_cli",
        McpClient::Antigravity => "antigravity",
        McpClient::Kiro => "kiro",
        McpClient::CopilotCli => "copilot_cli",
        McpClient::Cline => "cline",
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
    #[allow(clippy::too_many_lines)]
    fn more_clients_plugins_and_codex_settings_are_read() {
        let home = tempfile::tempdir().unwrap();
        let h = home.path();
        let write = |rel: &str, text: &str| {
            let path = h.join(rel);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        };
        write(
            ".codex/config.toml",
            "model = \"x\"\n[mcp_servers.node_repl]\ncommand = \"node\"\nargs = [\"/home/jdoe/repl.js\"]\n\n[mcp_servers.node_repl.env]\nAPI_KEY = \"sk-secret\"\n\n[mcp_servers.\"docs.search\"]\nurl = \"https://mcp.example.com/sse?token=secret\"\n",
        );
        write(
            ".gemini/settings.json",
            r#"{"security":{},"mcpServers":{"github":{"command":"npx","args":["-y","@modelcontextprotocol/server-github"]}}}"#,
        );
        // Antigravity creates an empty file before any server is added.
        write(".gemini/antigravity/mcp_config.json", "");
        write(
            ".claude/plugins/synced/a/b/.mcp.json",
            r#"{"linear":{"url":"https://mcp.linear.app/mcp"}}"#,
        );
        // A marketplace catalog offers plugins; none of these is installed.
        write(
            ".claude/plugins/marketplaces/official/plugins/notion/.mcp.json",
            r#"{"notion":{"url":"https://mcp.notion.com/mcp"}}"#,
        );
        write(
            ".claude/plugins/cache/official/sentry/1.0.0/.mcp.json",
            r#"{"mcpServers":{"sentry":{"url":"https://mcp.sentry.dev/mcp"}}}"#,
        );
        write(
            ".claude/plugins/cache/official/unused/1.0.0/.mcp.json",
            r#"{"unused":{"command":"unused"}}"#,
        );
        write(
            ".claude/plugins/installed_plugins.json",
            &json!({"version":2,"plugins":{
                "sentry@official":[{"scope":"user","installPath":h.join(".claude/plugins/cache/official/sentry/1.0.0")}],
                "outside@x":[{"scope":"user","installPath":"/etc"}]
            }})
            .to_string(),
        );
        write(
            ".claude/plugins/.trash/old/.mcp.json",
            r#"{"mcpServers":{"gone":{"command":"gone"}}}"#,
        );
        write(".claude/plugins/synced/c/.mcp.json", "{ broken");
        write(
            ".config/Cursor/User/globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json",
            r#"{"mcpServers":{"fetch":{"command":"uvx","args":["mcp-server-fetch"]}}}"#,
        );
        let (records, collectors) = collect(h, LocalHostOs::Linux);
        let wire = serde_json::to_string(&records).unwrap();
        for secret in ["sk-secret", "token", "jdoe", "gone", "notion", "unused"] {
            assert!(!wire.contains(secret), "{secret} leaked: {wire}");
        }
        let found = records
            .iter()
            .filter_map(|r| match r {
                LocalHostRecord::McpServer {
                    client,
                    server_name,
                    package,
                    remote_host,
                    ..
                } => Some((
                    *client,
                    server_name.as_str(),
                    package
                        .clone()
                        .or(remote_host.as_ref().map(|h| h.as_str().to_owned())),
                )),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert!(
            found.contains(&(McpClient::Codex, "node_repl", Some("node".into()))),
            "{found:?}"
        );
        assert!(
            found.contains(&(
                McpClient::Codex,
                "docs.search",
                Some("mcp.example.com".into())
            )),
            "{found:?}"
        );
        assert!(
            found.contains(&(
                McpClient::GeminiCli,
                "github",
                Some("@modelcontextprotocol/server-github".into())
            )),
            "{found:?}"
        );
        assert!(
            found.contains(&(
                McpClient::ClaudeCode,
                "linear",
                Some("mcp.linear.app".into())
            )),
            "{found:?}"
        );
        assert!(
            found.contains(&(McpClient::Cline, "fetch", Some("mcp-server-fetch".into()))),
            "{found:?}"
        );
        assert!(
            found.contains(&(
                McpClient::ClaudeCode,
                "sentry",
                Some("mcp.sentry.dev".into())
            )),
            "{found:?}"
        );
        assert_eq!(found.len(), 6, "only installed plugins count: {found:?}");
        let status = |client: &str| {
            collectors
                .iter()
                .find(|c| c.scope.as_deref() == Some(client))
                .map(|c| c.status)
        };
        assert_eq!(
            status("antigravity"),
            Some(SnapshotCollectionStatus::Complete)
        );
        assert_eq!(
            status("claude_code"),
            Some(SnapshotCollectionStatus::Complete)
        );
        let unique = collectors
            .iter()
            .map(|c| c.scope.clone())
            .collect::<BTreeSet<_>>();
        assert_eq!(unique.len(), collectors.len(), "one collector per client");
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
