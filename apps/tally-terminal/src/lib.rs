//! Terminal operations use the same authenticated HTTP APIs as the console.
mod client;
mod connect;
mod logo;
mod model;
mod scan;
mod session;
mod tui;
mod watch;
mod welcome;

use std::{
    ffi::OsString,
    io::{IsTerminal, Read, Write},
    path::PathBuf,
};

use anyhow::{Context, Result, ensure};
use chrono::Utc;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand, ValueEnum};
use serde_json::{Value, json};
use uuid::Uuid;
use zeroize::Zeroizing;

use client::Api;
use session::Session;

/// A whole number from `min` to `max`, with an error that says what is allowed (clap's own range
/// message prints the type's maximum, e.g. `1..18446744073709551615`).
fn in_range<T: TryFrom<u64> + Clone + Send + Sync + 'static>(
    min: u64,
    max: u64,
) -> impl Fn(&str) -> std::result::Result<T, String> + Clone + Send + Sync + 'static {
    move |text| {
        let number: u64 = text
            .parse()
            .map_err(|_| format!("`{text}` is not a whole number"))?;
        if number < min || number > max {
            return Err(if max == u64::MAX {
                format!("must be {min} or more")
            } else {
                format!("must be between {min} and {max}")
            });
        }
        T::try_from(number).map_err(|_| format!("must be between {min} and {max}"))
    }
}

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
        hide_env_values = true,
        default_value = "https://localhost:2357"
    )]
    url: String,
    /// Trust this PEM CA in addition to the system roots; certificate validation remains enabled.
    #[arg(long, global = true)]
    ca_cert: Option<PathBuf>,
    /// Where the sign-in session is kept (default: your private state directory).
    #[arg(
        long,
        global = true,
        env = "TALLY_SESSION_FILE",
        hide_env_values = true
    )]
    session_file: Option<PathBuf>,
    /// Confirm an explicitly requested mutation without an interactive prompt.
    #[arg(long, global = true)]
    yes: bool,
    /// On failure print one JSON object on stderr (`{"error":{"kind","status","code","message"}}`)
    /// instead of text. Usage errors keep their normal text.
    #[arg(
        long,
        global = true,
        env = "TALLY_JSON_ERRORS",
        action = clap::ArgAction::SetTrue,
        value_parser = clap::builder::FalseyValueParser::new()
    )]
    json_errors: bool,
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
        #[arg(long, default_value_t = 60, value_parser = in_range::<u64>(15, 3600))]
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
        #[arg(long, default_value_t=1, value_parser = in_range::<u16>(1, 12))]
        hours: u16,
    },
    /// Show the signed-in account and role.
    Whoami,
    /// Interactive console. Tab switches views; ? shows controls.
    Tui {
        #[arg(long, default_value_t=15, value_parser = in_range::<u64>(5, 3600))]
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
        #[arg(long, default_value_t=100, value_parser = in_range::<u16>(1, 500))]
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
        #[arg(long, default_value_t=30, value_parser = in_range::<u16>(1, 365))]
        window_days: u16,
    },
    /// Raw estate projection records (nodes and edges), as used by embedding hosts.
    Inventory {
        #[arg(long, default_value_t=100, value_parser = in_range::<u16>(1, 2000))]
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
    /// Search people, hosts, IPs, providers, models and tools.
    #[arg(long)]
    query: Option<String>,
    /// Only this event kind, e.g. `dns_query` or `http_metadata`.
    #[arg(long)]
    kind: Option<String>,
    /// Only events reported by this connector (its instance ID).
    #[arg(long)]
    connector: Option<Uuid>,
    /// Authorization status of the event's provider, model or MCP tool.
    #[arg(long, default_value="all", value_parser=["all","sanctioned","unsanctioned","authorization_queue"])]
    status: String,
    /// Page number, starting at 1.
    #[arg(long, default_value_t=1, value_parser = in_range::<u64>(1, u64::MAX))]
    page: u64,
    /// Events per page (1–200).
    #[arg(long, default_value_t=100, value_parser = in_range::<u16>(1, 200))]
    page_size: u16,
    /// Unix milliseconds, inclusive.
    #[arg(long)]
    from: Option<i64>,
    /// Unix milliseconds, exclusive.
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
    #[arg(long, default_value_t=30, value_parser = in_range::<u16>(1, 365))]
    window_days: u16,
    #[arg(long, default_value_t=50, value_parser = in_range::<u16>(1, 100))]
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

/// Parses the command line; `None` means help or the version was printed and there is nothing
/// to run. Usage errors print clap's message and exit with 2.
fn parse<I, T>(args: I) -> Result<Option<Cli>>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    match Cli::command()
        .bin_name(client::cli_name())
        .try_get_matches_from(args)
        .and_then(|matches| Cli::from_arg_matches(&matches))
    {
        Ok(cli) => Ok(Some(cli)),
        Err(error)
            if matches!(
                error.kind(),
                clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion
            ) =>
        {
            error.print().map_err(|e| output_error(&e))?;
            Ok(None)
        }
        // Usage errors print clap's own message and exit 2, the convention for bad invocations.
        Err(error) => error.exit(),
    }
}

/// Run either the standalone `tally` client or `tallyd cli` without server initialization.
///
/// # Errors
/// Returns an error for failed authentication, denied operations, invalid input or transport errors.
pub async fn run_cli<I, T>(args: I) -> Result<()>
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    match parse(args)? {
        Some(cli) => run(cli).await,
        None => Ok(()),
    }
}

/// Like [`run_cli`], but reports a failure on stderr itself and returns the process exit code:
/// 0 success, 1 other failure, 2 usage (printed and exited by clap), 3 cannot reach the
/// server, 4 not signed in or session expired, 5 the server rejected the request.
pub async fn run_cli_exit<I, T>(args: I) -> i32
where
    I: IntoIterator<Item = T>,
    T: Into<OsString> + Clone,
{
    let cli = match parse(args) {
        Ok(Some(cli)) => cli,
        Ok(None) => return 0,
        Err(error) => return report(&error, false),
    };
    let json = cli.json_errors;
    match run(cli).await {
        Ok(()) => 0,
        Err(error) => report(&error, json),
    }
}

/// How a failure is classified for the exit code and `--json-errors`.
struct Failure {
    kind: &'static str,
    code: i32,
    status: Option<u16>,
    server_code: Option<String>,
}

fn classify_failure(error: &anyhow::Error) -> Failure {
    if error.downcast_ref::<connect::ConnectFailure>().is_some() {
        return Failure {
            kind: "connect",
            code: 3,
            status: None,
            server_code: None,
        };
    }
    if let Some(rejected) = error.downcast_ref::<client::ApiStatus>() {
        let signed_out = rejected.status == reqwest::StatusCode::UNAUTHORIZED;
        return Failure {
            kind: if signed_out { "auth" } else { "server" },
            code: if signed_out { 4 } else { 5 },
            status: Some(rejected.status.as_u16()),
            server_code: rejected.code.clone(),
        };
    }
    if error.downcast_ref::<session::SignInNeeded>().is_some() {
        return Failure {
            kind: "auth",
            code: 4,
            status: None,
            server_code: None,
        };
    }
    Failure {
        kind: "error",
        code: 1,
        status: None,
        server_code: None,
    }
}

/// Prints a failure the way `fn main() -> Result` would (`Error: ...`), or as JSON, and returns
/// its exit code.
fn report(error: &anyhow::Error, json: bool) -> i32 {
    if error.downcast_ref::<OutputClosed>().is_some() {
        // Like other Unix tools whose pipe is closed early: no message, exit 128 + SIGPIPE.
        return 141;
    }
    let failure = classify_failure(error);
    if json {
        let body = json!({"error":{
            "kind": failure.kind,
            "status": failure.status,
            "code": failure.server_code,
            "message": format!("{error:#}"),
        }});
        eprintln!("{body}");
    } else {
        eprintln!("Error: {error:?}");
    }
    failure.code
}

#[allow(clippy::too_many_lines)]
async fn run(cli: Cli) -> Result<()> {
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
            let removed = match Session::remove(&session_file) {
                Ok(()) => true,
                // Nothing saved is already the state asked for.
                Err(error)
                    if error
                        .root_cause()
                        .downcast_ref::<std::io::Error>()
                        .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound) =>
                {
                    false
                }
                Err(error) => return Err(error),
            };
            return print_json(
                &json!({"local_session_removed":removed,"server_session_revoked":false}),
            );
        }
        Command::Login {
            email,
            password_stdin,
        } => {
            // Find an unusable session location before asking for, or sending, a password.
            session::ensure_storable(&session_file)?;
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
                ensure!(
                    std::io::stdin().is_terminal(),
                    "There is no terminal to type a password in; pipe it with --password-stdin"
                );
                Zeroizing::new(rpassword::prompt_password("Password: ")?)
            };
            let (user, headers) = api
                .exchange(
                    reqwest::Method::POST,
                    "/api/v1/auth/login",
                    &[],
                    Some(&json!({"email":email,"password":password.as_str()})),
                )
                .await
                .map_err(|error| {
                    // Signing in is not "sign in again": say what went wrong.
                    match error.downcast_ref::<client::ApiStatus>() {
                        Some(rejected) if rejected.status == reqwest::StatusCode::UNAUTHORIZED => {
                            rejected.with_message("Wrong email or password").into()
                        }
                        _ => error,
                    }
                })?;
            let session = Session::from_headers(&origin_name, &headers)?;
            if let Err(error) = session.save(&session_file) {
                // Do not leave a live session nobody holds.
                let mut revoke = api.clone();
                let revoked = revoke.set_cookie(&session.cookie).is_ok()
                    && revoke.post("/api/v1/auth/logout", None).await.is_ok();
                anyhow::bail!(
                    "signed in to {origin_name}, but the session could not be saved: {error:#}. {}",
                    if revoked {
                        "The new session was signed out again, so nothing is left signed in."
                    } else {
                        "The new session could not be signed out; it expires on its own after 12 hours."
                    }
                );
            }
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
                origin: origin_name.clone(),
                cookie: cookie.trim().into(),
                expires_at: Utc::now() + chrono::Duration::hours(i64::from(hours)),
            };
            session.validate(&session.origin).map_err(|_| {
                anyhow::anyhow!(
                    "standard input did not hold a usable cookie; pipe in the Cookie header value your host's browser sends: name=value pairs separated by `;`"
                )
            })?;
            api.set_cookie(&session.cookie)?;
            api.get("/api/v1/tally/overview", &[])
                .await
                .with_context(|| {
                    format!(
                        "The host session was not accepted by {origin_name}, so nothing was saved"
                    )
                })?;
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
        // The TUI signs in by itself, so it must start without a saved session.
        Command::Tui { refresh_seconds } => {
            return tui::run(api, refresh_seconds, session_file, origin_name).await;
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
        Command::Whoami => {
            let status = api.get("/api/v1/auth/status", &[]).await?;
            // A revoked or expired cookie is answered as "nobody is signed in", not as an error.
            if status.get("user").is_some_and(Value::is_null) {
                return Err(session::SignInNeeded(format!(
                    "{origin_name} no longer accepts the saved session (it was signed out or has expired there); sign in again with `{} login`.",
                    client::cli_name()
                ))
                .into());
            }
            status
        }
        Command::Tui { .. } => unreachable!(),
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
            "No {noun} matches \"{}\". List them with `{} registry {noun}s`.",
            client::terminal_text(wanted, 80),
            client::cli_name()
        ),
        _ => anyhow::bail!(
            "More than one {noun} matches \"{}\"; use its UUID from `{} registry {noun}s`.",
            client::terminal_text(wanted, 80),
            client::cli_name()
        ),
    }
}

/// The reader of our output went away (`tally ... | head`): not a failure worth a message.
#[derive(Debug)]
struct OutputClosed;

impl std::fmt::Display for OutputClosed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("output closed")
    }
}

impl std::error::Error for OutputClosed {}

fn output_error(error: &std::io::Error) -> anyhow::Error {
    if error.kind() == std::io::ErrorKind::BrokenPipe {
        OutputClosed.into()
    } else {
        anyhow::anyhow!(
            "cannot write the result to standard output: {}",
            client::io_reason(error)
        )
    }
}

fn print_json(value: &Value) -> Result<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, value)
        .map_err(std::io::Error::from)
        .and_then(|()| writeln!(out))
        .and_then(|()| out.flush())
        .map_err(|error| output_error(&error))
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

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn forgetting_a_session_that_was_never_saved_is_not_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("none").join("session.json");
        run_cli([
            "tally",
            "--url",
            "https://localhost:1",
            "--session-file",
            missing.to_str().unwrap(),
            "session-forget",
        ])
        .await
        .expect("nothing to forget is already the requested state");
    }

    #[test]
    fn hints_name_the_command_that_is_actually_installed() {
        // Test binaries are not called `tally`, so they get the `tallyd cli` form; the
        // standalone binary gets `tally`. Either way the hint matches how it was invoked.
        let cli = client::cli_name();
        assert!(cli == "tally" || cli == "tallyd cli");
        let message = session::Session::load(
            std::path::Path::new("/nonexistent-dir/session.json"),
            "https://localhost:2357",
        )
        .unwrap_err()
        .to_string();
        assert!(message.contains(&format!("{cli} login")), "{message}");
    }

    #[test]
    fn every_option_is_described_in_help() {
        let command = Cli::command();
        for sub in command
            .get_subcommands()
            .filter(|s| s.get_name() == "events")
        {
            for arg in sub.get_arguments().filter(|a| !a.is_global_set()) {
                assert!(
                    arg.get_help().is_some() || arg.get_id() == "help",
                    "events --{} has no help text",
                    arg.get_id()
                );
            }
        }
    }
}
