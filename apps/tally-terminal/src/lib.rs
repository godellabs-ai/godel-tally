//! Terminal operations use the same authenticated HTTP APIs as the console.
mod client;
mod model;
mod scan;
mod session;
mod tui;
mod watch;

use std::{
    ffi::OsString,
    io::{IsTerminal, Read, Write},
    path::PathBuf,
};

use anyhow::{Context, Result, ensure};
use chrono::Utc;
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use client::Api;
use session::Session;

#[derive(Debug, Parser)]
#[command(
    name = "tally",
    bin_name = "tallyd cli",
    version,
    about = "Operate Tally through its existing authenticated API. Output is JSON."
)]
struct Cli {
    #[arg(
        long,
        global = true,
        env = "TALLY_CLIENT_URL",
        default_value = "https://localhost:2357"
    )]
    url: String,
    /// Trust this PEM CA in addition to the system roots; certificate validation remains enabled.
    #[arg(long, global = true)]
    ca_cert: Option<PathBuf>,
    #[arg(long, global = true, env = "TALLY_SESSION_FILE")]
    session_file: Option<PathBuf>,
    /// Confirm an explicitly requested mutation without an interactive prompt.
    #[arg(long, global = true)]
    yes: bool,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Sign in using the existing standalone account and 12-hour session.
    Login {
        #[arg(long)]
        email: Option<String>,
        /// Read the password from redirected stdin, never a command-line argument.
        #[arg(long)]
        password_stdin: bool,
    },
    /// Revoke the current standalone session and remove the local credential.
    Logout,
    /// Find AI on this computer and send it to Tally, then keep watching for changes. Asks
    /// once before reading anything.
    Scan {
        /// Print the exact request that would be sent, without sending it.
        #[arg(long)]
        dry_run: bool,
        /// Print the snapshot and server response as JSON, then exit.
        #[arg(long)]
        json: bool,
        /// Name shown for this computer in Tally; defaults to the hostname.
        #[arg(long)]
        label: Option<String>,
        /// Exit after the first scan instead of watching.
        #[arg(long, conflicts_with_all = ["watch", "install"])]
        once: bool,
        /// Watch for changes (the default; kept for scripts and the background service).
        #[arg(long, visible_alias = "live")]
        watch: bool,
        /// Seconds between scans while watching.
        #[arg(long, default_value_t = 60, value_parser = clap::value_parser!(u64).range(15..=3600))]
        interval: u64,
        /// Keep watching in the background: a systemd user service or a macOS `LaunchAgent`.
        #[arg(long, conflicts_with = "uninstall")]
        install: bool,
        /// Remove the background service. The credential stays until revoked in Tally.
        #[arg(long)]
        uninstall: bool,
    },
    /// Remove only the local credential; does not revoke a host browser session.
    SessionForget,
    /// Import an already authorized host cookie from stdin; does not create a token or bypass host RBAC.
    SessionImport {
        #[arg(long, default_value_t=1, value_parser=clap::value_parser!(u16).range(1..=12))]
        hours: u16,
    },
    /// Show the signed-in account and role.
    Whoami,
    /// Interactive console. Tab switches views; ? shows controls.
    Tui {
        #[arg(long, default_value_t=15, value_parser=clap::value_parser!(u64).range(5..=3600))]
        refresh_seconds: u64,
    },
    /// Summarize sources, findings and evidence freshness.
    Overview,
    /// List configured connectors and their current state.
    Connectors,
    /// List the connector types this Tally can run.
    Capabilities,
    /// Show completed ingestion receipts; the connector view separately shows the current job.
    History {
        connector: Uuid,
        #[arg(long, default_value_t=100, value_parser=clap::value_parser!(u16).range(1..=500))]
        limit: u16,
        #[arg(long)]
        before: Option<Uuid>,
    },
    /// Search retained AI activity events.
    Events(EventArgs),
    /// Backend-grouped AI inventory: one row per AI item and location, exact totals.
    AiInventory(AiInventoryArgs),
    /// Investigation context for one AI inventory row (evidence, identities, timeline).
    AiItem {
        key: String,
        #[arg(long, default_value_t=30, value_parser=clap::value_parser!(u16).range(1..=365))]
        window_days: u16,
    },
    /// Raw estate projection records (nodes and edges), as used by embedding hosts.
    Inventory {
        #[arg(long, default_value_t=100, value_parser=clap::value_parser!(u16).range(1..=2000))]
        limit: u16,
        #[arg(long)]
        after: Option<Uuid>,
    },
    /// List findings with their evidence.
    Findings,
    /// List providers, models or discovered MCP servers and their decisions.
    Registry {
        #[arg(value_enum)]
        kind: RegistryKind,
    },
    /// Run a connector now, or every connector with --all.
    Sync {
        connector: Option<Uuid>,
        #[arg(long, conflicts_with = "connector")]
        all: bool,
    },
    /// Pause an unleased schedule and cancel its unfinished paged acquisition.
    Pause { connector: Uuid },
    /// Resume a paused connector schedule.
    Resume { connector: Uuid },
    /// Create/update a connector using the same JSON schema as POST /connectors/schedules.
    Configure {
        #[arg(long)]
        file: PathBuf,
    },
    /// Record a provider/model decision through the shared governance API.
    Decide {
        #[arg(value_enum)]
        kind: DecisionKind,
        /// Registry key (for example `openai`), exact name, or UUID.
        id: String,
        #[arg(value_enum)]
        decision: Decision,
    },
    /// Record a discovered MCP server/tool decision; clear restores inheritance or review.
    McpDecide {
        server: String,
        #[arg(long)]
        tool: Option<String>,
        #[arg(value_enum)]
        decision: McpDecision,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RegistryKind {
    Providers,
    Models,
    Mcp,
}
#[derive(Debug, Clone, Copy, ValueEnum)]
enum DecisionKind {
    Provider,
    Model,
}
#[derive(Debug, Clone, Copy, ValueEnum)]
enum Decision {
    Allow,
    Deny,
}
#[derive(Debug, Clone, Copy, ValueEnum)]
enum McpDecision {
    Allow,
    Deny,
    Clear,
}

#[derive(Debug, Args, Default)]
struct EventArgs {
    #[arg(long)]
    query: Option<String>,
    #[arg(long)]
    kind: Option<String>,
    #[arg(long)]
    connector: Option<Uuid>,
    #[arg(long, default_value="all", value_parser=["all","sanctioned","unsanctioned","authorization_queue"])]
    status: String,
    #[arg(long, default_value_t=1, value_parser=clap::value_parser!(u64).range(1..))]
    page: u64,
    #[arg(long, default_value_t=100, value_parser=clap::value_parser!(u16).range(1..=200))]
    page_size: u16,
    /// Unix milliseconds, inclusive.
    #[arg(long)]
    from: Option<i64>,
    #[arg(long)]
    until: Option<i64>,
    /// Reuse the response cutoff when fetching another page.
    #[arg(long)]
    snapshot: Option<i64>,
}

#[derive(Debug, Args)]
struct AiInventoryArgs {
    /// Search AI, location, provider, source name or reported identity.
    #[arg(long)]
    query: Option<String>,
    /// Comma-separated surfaces, e.g. `device_app,network`.
    #[arg(long)]
    surface: Option<String>,
    /// Comma-separated evidence states, e.g. `installed,request_observed`.
    #[arg(long)]
    evidence: Option<String>,
    #[arg(long, value_parser=["sanctioned","unsanctioned","authorization_queue","unreviewed","flagged"])]
    review: Option<String>,
    #[arg(long, default_value_t=30, value_parser=clap::value_parser!(u16).range(1..=365))]
    window_days: u16,
    #[arg(long, default_value_t=50, value_parser=clap::value_parser!(u16).range(1..=100))]
    limit: u16,
    /// `next_cursor` from a previous response.
    #[arg(long)]
    cursor: Option<String>,
}

impl AiInventoryArgs {
    fn query(&self) -> Vec<(String, String)> {
        let mut fields = vec![
            ("window_days".into(), self.window_days.to_string()),
            ("limit".into(), self.limit.to_string()),
        ];
        for (key, value) in [
            ("q", &self.query),
            ("surface", &self.surface),
            ("evidence", &self.evidence),
            ("review", &self.review),
            ("cursor", &self.cursor),
        ] {
            if let Some(value) = value {
                fields.push((key.into(), value.clone()));
            }
        }
        fields
    }
}

impl EventArgs {
    fn query(&self) -> Vec<(String, String)> {
        let mut fields = vec![
            ("page".into(), self.page.to_string()),
            ("page_size".into(), self.page_size.to_string()),
            ("status".into(), self.status.clone()),
            ("include_identity".into(), "true".into()),
        ];
        for (key, value) in [
            ("q", self.query.clone()),
            ("kind", self.kind.clone()),
            ("connector_id", self.connector.map(|v| v.to_string())),
            ("from", self.from.map(|v| v.to_string())),
            ("until", self.until.map(|v| v.to_string())),
            ("snapshot", self.snapshot.map(|v| v.to_string())),
        ] {
            if let Some(value) = value {
                fields.push((key.into(), value));
            }
        }
        fields
    }
}

/// Run either the standalone `tally` client or `tallyd cli` without server initialization.
///
/// # Errors
/// Returns an error for failed authentication, denied operations, invalid input or transport errors.
#[allow(clippy::too_many_lines)]
pub async fn run_cli<I, T>(args: I) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match Cli::try_parse_from(args) {
        Ok(cli) => cli,
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            error.print()?;
            return Ok(());
        }
        // Usage errors print clap's own message and exit 2, the convention for bad invocations.
        Err(error) => error.exit(),
    };
    let origin = client::origin(&cli.url)?;
    let origin_name = origin.origin().ascii_serialization();
    let session_file = match cli.session_file {
        Some(path) => path,
        None => session::default_path(&origin_name)?,
    };
    let mut api = Api::new(origin, cli.ca_cert.as_deref())?;
    let command = cli.command.unwrap_or(Command::Tui {
        refresh_seconds: 15,
    });
    match command {
        Command::SessionForget => {
            Session::remove(&session_file)?;
            return print_json(
                &json!({"local_session_removed":true,"server_session_revoked":false}),
            );
        }
        Command::Login {
            email,
            password_stdin,
        } => {
            let email = match email {
                Some(email) => email,
                None => prompt("Email: ")?,
            };
            let password = if password_stdin {
                ensure!(
                    !std::io::stdin().is_terminal(),
                    "Redirect password input or use the hidden interactive prompt"
                );
                let mut value = String::new();
                std::io::stdin().take(4097).read_to_string(&mut value)?;
                ensure!(value.len() <= 4096, "Password input too long");
                Zeroizing::new(value.trim_end_matches(['\r', '\n']).to_owned())
            } else {
                Zeroizing::new(rpassword::prompt_password("Password: ")?)
            };
            let (user, headers) = api
                .exchange(
                    reqwest::Method::POST,
                    "/api/v1/auth/login",
                    &[],
                    Some(&json!({"email":email,"password":password.as_str()})),
                )
                .await?;
            let cookie=headers.get_all(reqwest::header::SET_COOKIE).iter().filter_map(|v|v.to_str().ok()).find_map(|v|v.split(';').next().filter(|v|v.starts_with("tally_session="))).context("Server did not issue a standalone Tally session; use the host's login and session-import for an embedding host")?;
            Session {
                origin: origin_name,
                cookie: cookie.into(),
                expires_at: Utc::now() + chrono::Duration::hours(12),
            }
            .save(&session_file)?;
            return print_json(&user);
        }
        Command::SessionImport { hours } => {
            ensure!(
                !std::io::stdin().is_terminal(),
                "Read the existing host cookie from redirected stdin, not command-line arguments"
            );
            let mut cookie = Zeroizing::new(String::new());
            std::io::stdin().take(8193).read_to_string(&mut cookie)?;
            let session = Session {
                origin: origin_name,
                cookie: cookie.trim().into(),
                expires_at: Utc::now() + chrono::Duration::hours(i64::from(hours)),
            };
            session.validate(&session.origin)?;
            api.set_cookie(&session.cookie)?;
            api.get("/api/v1/tally/overview", &[])
                .await
                .context("Host session did not authorize inventory access")?;
            session.save(&session_file)?;
            return print_json(&json!({"saved":true,"expires_at":session.expires_at}));
        }
        Command::Scan {
            dry_run,
            json,
            label,
            once,
            watch: _,
            interval,
            install,
            uninstall,
        } => {
            let run = if uninstall {
                scan::ScanRun::Uninstall
            } else if dry_run {
                scan::ScanRun::DryRun
            } else if json {
                scan::ScanRun::Json
            } else if once {
                scan::ScanRun::Once
            } else if install {
                scan::ScanRun::Install
            } else {
                scan::ScanRun::Watch
            };
            let args = scan::ScanArgs {
                run,
                label,
                yes: cli.yes,
                interval: std::time::Duration::from_secs(interval),
                ca_cert: cli.ca_cert.clone(),
            };
            return scan::run(api, &origin_name, &session_file, args).await;
        }
        _ => {}
    }
    let session = Session::load(&session_file, &origin_name)?;
    api.set_cookie(&session.cookie)?;
    let result = match command {
        Command::Login { .. }
        | Command::SessionImport { .. }
        | Command::SessionForget
        | Command::Scan { .. } => {
            unreachable!()
        }
        Command::Logout => {
            api.post("/api/v1/auth/logout", None).await?;
            Session::remove(&session_file)?;
            json!({"signed_out":true})
        }
        Command::Whoami => api.get("/api/v1/auth/status", &[]).await?,
        Command::Tui { refresh_seconds } => return tui::run(api, refresh_seconds).await,
        Command::Overview => api.get("/api/v1/tally/overview", &[]).await?,
        Command::Connectors => api.get("/api/v1/tally/connectors", &[]).await?,
        Command::Capabilities => {
            api.get("/api/v1/tally/connectors/capabilities", &[])
                .await?
        }
        Command::History {
            connector,
            limit,
            before,
        } => {
            let mut query = vec![("limit".into(), limit.to_string())];
            if let Some(before) = before {
                query.push(("before".into(), before.to_string()));
            }
            api.get(
                &format!("/api/v1/tally/connectors/{connector}/runs"),
                &query,
            )
            .await?
        }
        Command::Events(args) => api.get("/api/v1/tally/event-stream", &args.query()).await?,
        Command::AiInventory(args) => api.get("/api/v1/tally/ai-inventory", &args.query()).await?,
        Command::AiItem { key, window_days } => {
            ensure!(
                !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "An inventory key contains only letters, digits, '-' or '_'"
            );
            api.get(
                &format!("/api/v1/tally/ai-inventory/{key}"),
                &[("window_days".into(), window_days.to_string())],
            )
            .await?
        }
        Command::Inventory { limit, after } => {
            let mut query = vec![("limit".into(), limit.to_string())];
            if let Some(after) = after {
                query.push(("after".into(), after.to_string()));
            }
            api.get("/api/v1/tally/estate", &query).await?
        }
        Command::Findings => api.get("/api/v1/tally/findings", &[]).await?,
        Command::Registry { kind } => {
            api.get(
                match kind {
                    RegistryKind::Providers => "/api/v1/tally/registry/providers",
                    RegistryKind::Models => "/api/v1/tally/registry/models",
                    RegistryKind::Mcp => "/api/v1/tally/registry/mcp",
                },
                &[],
            )
            .await?
        }
        Command::Sync { connector, all } => {
            ensure!(
                connector.is_some() || all,
                "Supply a connector UUID or --all"
            );
            let path = connector.map_or_else(
                || "/api/v1/tally/connectors/sync".into(),
                |id| format!("/api/v1/tally/connectors/{id}/sync"),
            );
            api.post(&path, None).await?
        }
        Command::Pause { connector } | Command::Resume { connector } => {
            let paused = matches!(command, Command::Pause { .. });
            confirm(
                cli.yes,
                &format!(
                    "{} schedule {connector}?",
                    if paused { "Pause" } else { "Resume" }
                ),
            )?;
            api.post(
                &format!("/api/v1/tally/connectors/{connector}/schedule-state"),
                Some(&json!({"paused":paused})),
            )
            .await?
        }
        Command::Configure { file } => {
            let mut bytes = Zeroizing::new(Vec::new());
            std::fs::File::open(file)?
                .take(1_048_577)
                .read_to_end(&mut bytes)?;
            ensure!(bytes.len() <= 1_048_576, "Configuration exceeds 1 MiB");
            let body: Value = serde_json::from_slice(&bytes).context("Invalid connector JSON")?;
            confirm(cli.yes, "Save this connector configuration and schedule?")?;
            api.post("/api/v1/tally/connectors/schedules", Some(&body))
                .await?
        }
        Command::Decide { kind, id, decision } => {
            let allowed = matches!(decision, Decision::Allow);
            let (id, label) = resolve_registry_id(&api, kind, &id).await?;
            confirm(
                cli.yes,
                &format!("Record {decision:?} for {kind:?} {label}?"),
            )?;
            api.post("/api/v1/tally/registry/sanctions",Some(&json!({"provider_ids":if matches!(kind,DecisionKind::Provider){vec![id]}else{vec![]},"model_ids":if matches!(kind,DecisionKind::Model){vec![id]}else{vec![]},"sanctioned":allowed}))).await?
        }
        Command::McpDecide {
            server,
            tool,
            decision,
        } => {
            confirm(
                cli.yes,
                &format!(
                    "Record {decision:?} for MCP {}?",
                    client::terminal_text(&server, 256)
                ),
            )?;
            let sanctioned = match decision {
                McpDecision::Allow => Some(true),
                McpDecision::Deny => Some(false),
                McpDecision::Clear => None,
            };
            let registry = api.get("/api/v1/tally/registry/mcp", &[]).await?;
            if registry.get("server_policy").is_some() {
                ensure!(
                    sanctioned.is_some(),
                    "Gate's current MCP API does not support clearing decisions"
                );
                let body = if let Some(tool) = tool {
                    json!({"scope":"tool","server":server,"tool":tool,"operation":null,"sanctioned":sanctioned})
                } else {
                    json!({"scope":"server","server":server,"sanctioned":sanctioned})
                };
                return print_json(&api.post("/api/v1/tally/registry/mcp", Some(&body)).await?);
            }
            ensure!(
                registry.get("catalog_version").is_some(),
                "Unrecognized MCP registry contract; no decision submitted"
            );
            api.post(
                "/api/v1/tally/registry/mcp/sanctions",
                Some(&json!({"server_keys":[server],"tool_name":tool,"sanctioned":sanctioned})),
            )
            .await?
        }
    };
    print_json(&result)
}

/// Resolve a registry key or name to its UUID so operators need not copy identifiers.
async fn resolve_registry_id(
    api: &Api,
    kind: DecisionKind,
    wanted: &str,
) -> Result<(Uuid, String)> {
    if let Ok(id) = Uuid::parse_str(wanted) {
        return Ok((id, id.to_string()));
    }
    let (noun, path, id_field) = match kind {
        DecisionKind::Provider => (
            "provider",
            "/api/v1/tally/registry/providers",
            "provider_id",
        ),
        DecisionKind::Model => ("model", "/api/v1/tally/registry/models", "model_id"),
    };
    let list = api.get(path, &[]).await?;
    let matches: Vec<(Uuid, String)> = list
        .as_array()
        .into_iter()
        .flatten()
        .filter(|item| {
            ["key", "name"].iter().any(|field| {
                item.get(field)
                    .and_then(Value::as_str)
                    .is_some_and(|value| value.eq_ignore_ascii_case(wanted))
            })
        })
        .filter_map(|item| {
            let id = item.get(id_field)?.as_str()?.parse().ok()?;
            let name = item.get("name").and_then(Value::as_str).unwrap_or(wanted);
            Some((id, client::terminal_text(name, 80)))
        })
        .collect();
    match matches.as_slice() {
        [(id, name)] => Ok((*id, format!("{name} ({id})"))),
        [] => anyhow::bail!(
            "No {noun} matches \"{}\". List them with `tallyd cli registry {noun}s`.",
            client::terminal_text(wanted, 80)
        ),
        _ => anyhow::bail!(
            "More than one {noun} matches \"{}\"; use its UUID from `tallyd cli registry {noun}s`.",
            client::terminal_text(wanted, 80)
        ),
    }
}

fn print_json(value: &Value) -> Result<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)?;
    writeln!(out)?;
    Ok(())
}

fn prompt(message: &str) -> Result<String> {
    ensure!(
        std::io::stdin().is_terminal(),
        "Interactive input required; supply the explicit command options"
    );
    eprint!("{message}");
    std::io::stderr().flush()?;
    let mut input = String::new();
    std::io::stdin().read_line(&mut input)?;
    Ok(input.trim().into())
}

fn confirm(yes: bool, message: &str) -> Result<()> {
    if !yes {
        ensure!(
            prompt(&format!("{message} [y/N] "))?.eq_ignore_ascii_case("y"),
            "No change submitted"
        );
    }
    Ok(())
}
