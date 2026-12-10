//! Terminal operations use the same authenticated HTTP APIs as the console.
mod browser_login;
mod client;
mod config;
mod connect;
mod logo;
mod model;
mod output;
mod scan;
mod service;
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
use output::Out;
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
    version,
    about = "Use Tally from your terminal: sign in once, then explore your AI inventory, connectors and decisions."
)]
struct Cli {
    #[arg(
        long,
        global = true,
        env = "TALLY_CLIENT_URL",
        hide_env_values = true,
        help = "Tally's address. Default: the server you last signed in to, else https://localhost:2357."
    )]
    url: Option<String>,
    /// Trust this PEM CA as well as the system roots (certificates are always checked).
    #[arg(long, global = true, env = "TALLY_CA_CERT", hide_env_values = true)]
    ca_cert: Option<PathBuf>,
    /// Where the sign-in session is kept (default: your private state directory).
    #[arg(
        long,
        global = true,
        env = "TALLY_SESSION_FILE",
        hide_env_values = true
    )]
    session_file: Option<PathBuf>,
    /// Skip the confirmation prompt for commands that change something.
    #[arg(long, short = 'y', global = true)]
    yes: bool,
    /// Print JSON. This is already the default when output is piped or redirected.
    #[arg(long, global = true)]
    json: bool,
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
    /// Sign in to Tally. The session lasts 12 hours.
    Login {
        #[arg(long)]
        email: Option<String>,
        /// Read the password from redirected stdin, never a command-line argument.
        #[arg(long)]
        password_stdin: bool,
        /// Sign in through the browser even without a terminal (the default in a terminal).
        #[arg(long, conflicts_with_all = ["password", "email", "password_stdin"])]
        browser: bool,
        /// Type your email and password here instead of signing in through the browser.
        #[arg(long)]
        password: bool,
        /// Show the sign-in link without opening a browser.
        #[arg(long)]
        no_browser: bool,
    },
    /// Sign out and remove the saved session.
    Logout,
    /// Check the server address, the connection and your sign-in, in one go.
    Status,
    /// Summary of your AI estate: decisions, providers, users and connectors.
    Overview,
    /// List the AI found across your estate by surface, or show one item's evidence.
    #[command(
        after_help = "Examples:\n  tally ai\n  tally ai --surface coding,models\n  tally ai --query cursor --review unsanctioned\n  tally ai 3f9c1a7e2b4d    (a KEY from the list: its evidence and timeline)\n\nSurfaces: coding, mcp, models, browser, framework, apps."
    )]
    Ai(AiArgs),
    /// Search the activity events Tally has kept.
    Events(EventArgs),
    /// List connectors; also show, delete, or start a new configuration.
    #[command(
        after_help = "Examples:\n  tally connectors\n  tally connectors show 361e89bb\n  tally connectors template litellm > litellm.json\n  tally connectors delete \"Old proxy\""
    )]
    Connectors {
        #[command(subcommand)]
        action: Option<ConnectorAction>,
    },
    /// Sanction or unsanction a provider or model, or allow or deny an MCP server.
    #[command(
        after_help = "Examples:\n  tally decide provider openai allow\n  tally decide model gpt-4o deny\n  tally decide mcp github deny\n  tally decide mcp github allow --tool create_issue\n  tally decide provider openai clear\n  tally decide mcp github clear\n\nProvider and model names: tally registry providers | models.\nAn MCP server is named as `tally ai --surface mcp` shows it, or by its key.\nclear sets a provider or model to Awaiting decision; it does not restore Tally's default."
    )]
    Decide {
        #[arg(value_enum)]
        kind: DecisionKind,
        /// Registry key (for example `openai`), exact name or UUID; for `mcp`, the server name.
        id: String,
        #[arg(value_enum)]
        decision: Decision,
        /// MCP only: decide for one tool of the server instead of the whole server.
        #[arg(long)]
        tool: Option<String>,
    },
    /// Find AI on this computer and send it to Tally (asks before reading anything).
    Scan {
        /// Print the exact request that would be sent, without sending it.
        #[arg(long)]
        dry_run: bool,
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
    /// Start Tally in the background and wait until it is ready.
    Start,
    /// Stop Tally and its private databases. Your data is kept.
    Stop,
    /// Stop Tally and start it again.
    Restart,
    /// Open the interactive terminal console.
    Tui {
        #[arg(long, default_value_t=15, value_parser = in_range::<u64>(5, 3600))]
        refresh_seconds: u64,
    },
    #[command(hide = true)]
    /// Show the signed-in account, its role and when the session expires.
    Whoami,
    #[command(hide = true)]
    /// List the AI found across your estate, one row per AI and location.
    AiInventory(AiInventoryArgs),
    #[command(hide = true)]
    /// Show one AI item's evidence, identities and timeline.
    AiItem {
        key: String,
        #[arg(long, default_value_t=30, value_parser = in_range::<u16>(1, 365))]
        window_days: u16,
    },
    #[command(hide = true)]
    /// AI use by provider and model, with its decision.
    Findings,
    #[command(hide = true)]
    /// List providers, models or MCP servers and their decisions.
    Registry {
        #[arg(value_enum)]
        kind: RegistryKind,
    },
    #[command(hide = true)]
    /// Run a connector now (or all of them); --wait shows the result.
    #[command(after_help = "Examples:\n  tally sync 361e89bb --wait\n  tally sync --all")]
    Sync {
        /// Connector ID (the first 8 characters are enough) or its name.
        connector: Option<String>,
        #[arg(long, conflicts_with = "connector")]
        all: bool,
        /// Wait for the run to finish and print its outcome.
        #[arg(long, requires = "connector")]
        wait: bool,
        /// Seconds to wait with --wait.
        #[arg(long, default_value_t = 120, value_parser = in_range::<u64>(10, 1800), requires = "wait")]
        timeout: u64,
    },
    #[command(hide = true)]
    /// Show a connector's recent runs: when, outcome, records read, and any error.
    History {
        /// Connector ID (the first 8 characters are enough) or its name.
        connector: String,
        #[arg(long, default_value_t=100, value_parser = in_range::<u16>(1, 500))]
        limit: u16,
        /// `next_cursor` from a previous page.
        #[arg(long, alias = "before")]
        cursor: Option<String>,
    },
    #[command(hide = true)]
    /// Pause a connector's schedule (any unfinished paged collection is cancelled).
    Pause {
        /// Connector ID (the first 8 characters are enough) or its name.
        connector: String,
    },
    #[command(hide = true)]
    /// Resume a paused connector's schedule.
    Resume {
        /// Connector ID (the first 8 characters are enough) or its name.
        connector: String,
    },
    #[command(hide = true)]
    /// Create or update a connector from a JSON file (start from `connectors template`).
    #[command(
        after_help = "Examples:\n  tally connectors template litellm > litellm.json\n  tally configure --file litellm.json --dry-run\n  tally configure --file litellm.json"
    )]
    Configure {
        #[arg(long)]
        file: PathBuf,
        /// Check the file and show what would be saved, without saving it.
        #[arg(long)]
        dry_run: bool,
    },
    #[command(hide = true)]
    /// List the connector types this server can run.
    Capabilities,
    #[command(hide = true)]
    /// Allow, deny or clear the decision for an MCP server or tool.
    McpDecide {
        server: String,
        #[arg(long)]
        tool: Option<String>,
        #[arg(value_enum)]
        decision: McpDecision,
    },
    #[command(hide = true)]
    /// Raw estate records (nodes and edges) for integrations.
    Inventory {
        #[arg(long, default_value_t=100, value_parser = in_range::<u16>(1, 2000))]
        limit: u16,
        /// `next_cursor` from a previous page.
        #[arg(long, alias = "after")]
        cursor: Option<String>,
    },
    #[command(hide = true)]
    /// Use a session from a host such as Gödel Gate (Cookie header on stdin).
    SessionImport {
        #[arg(long, default_value_t=1, value_parser = in_range::<u16>(1, 12))]
        hours: u16,
    },
    #[command(hide = true)]
    /// Remove the saved session from this computer only (it stays valid on the server).
    SessionForget,
    #[command(hide = true)]
    /// Print a shell completion script, e.g. `source <(tally completions bash)`.
    #[command(
        after_help = "Turn on Tab completion now:\n  source <(tally completions bash)\n\nKeep it for every new shell by adding that line to ~/.bashrc\n(zsh: ~/.zshrc with `source <(tally completions zsh)`)."
    )]
    Completions {
        #[arg(value_enum)]
        shell: clap_complete::Shell,
    },
}

#[derive(Debug, Subcommand)]
enum ConnectorAction {
    /// List connectors and their health (the default).
    #[command(visible_alias = "ls")]
    List,
    /// Show one connector's saved configuration (secrets are never returned).
    Show {
        /// Connector ID (the first 8 characters are enough) or its name.
        connector: String,
    },
    /// Delete a connector. Evidence it already collected is kept.
    Delete {
        /// Connector ID (the first 8 characters are enough) or its name.
        connector: String,
    },
    /// Print a starting `configure` file for a connector type; without a type, list the types.
    Template {
        /// A connector type from the list, e.g. `litellm`.
        kind: Option<String>,
    },
    /// Run a connector now (or all of them); --wait shows the result.
    #[command(
        after_help = "Examples:\n  tally connectors sync 361e89bb --wait\n  tally connectors sync --all"
    )]
    Sync {
        /// Connector ID (the first 8 characters are enough) or its name.
        connector: Option<String>,
        #[arg(long, conflicts_with = "connector")]
        all: bool,
        /// Wait for the run to finish and print its outcome.
        #[arg(long, requires = "connector")]
        wait: bool,
        /// Seconds to wait with --wait.
        #[arg(long, default_value_t = 120, value_parser = in_range::<u64>(10, 1800), requires = "wait")]
        timeout: u64,
    },
    /// Show a connector's recent runs: when, outcome, records read, and any error.
    History {
        /// Connector ID (the first 8 characters are enough) or its name.
        connector: String,
        #[arg(long, default_value_t=100, value_parser = in_range::<u16>(1, 500))]
        limit: u16,
        /// `next_cursor` from a previous page.
        #[arg(long, alias = "before")]
        cursor: Option<String>,
    },
    /// Pause a connector's schedule (any unfinished paged collection is cancelled).
    Pause {
        /// Connector ID (the first 8 characters are enough) or its name.
        connector: String,
    },
    /// Resume a paused connector's schedule.
    Resume {
        /// Connector ID (the first 8 characters are enough) or its name.
        connector: String,
    },
    /// Create or update a connector from a JSON file (start from `connectors template`).
    #[command(
        after_help = "Examples:\n  tally connectors template litellm > litellm.json\n  tally connectors configure --file litellm.json --dry-run\n  tally connectors configure --file litellm.json"
    )]
    Configure {
        #[arg(long)]
        file: PathBuf,
        /// Check the file and show what would be saved, without saving it.
        #[arg(long)]
        dry_run: bool,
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
    Mcp,
}
#[derive(Debug, Clone, Copy, ValueEnum)]
enum Decision {
    Allow,
    Deny,
    /// Remove the decision: an MCP server loses its override, a provider or model is set to Awaiting decision.
    Clear,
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

/// The surfaces AI is grouped under, as the Overview names them.
const SURFACES: [&str; 6] = ["coding", "mcp", "models", "browser", "framework", "apps"];

fn surfaces(text: &str) -> std::result::Result<String, String> {
    for part in text.split(',') {
        if !SURFACES.contains(&part.trim()) {
            return Err(format!(
                "`{part}` is not a surface; use {}",
                SURFACES.join(", ")
            ));
        }
    }
    Ok(text.replace(' ', ""))
}

#[derive(Debug, Args)]
struct AiArgs {
    /// An AI item's KEY from the list: show its evidence, identities and timeline.
    key: Option<String>,
    /// Search AI, location, provider, source name or reported identity.
    #[arg(long)]
    query: Option<String>,
    /// Comma-separated surfaces: coding, mcp, models, browser, framework, apps.
    #[arg(long, value_parser = surfaces)]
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
    /// Set by `tally ai --surface`; not a flag of its own.
    #[arg(skip)]
    category: Option<String>,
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
            ("category", &self.category),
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
    match top_level_command()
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

/// Run the `tally` command line without server initialization.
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
    if let Some(Exit(code)) = error.downcast_ref::<Exit>() {
        // The command already printed what happened.
        return *code;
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
        let label = if std::io::stderr().is_terminal() && std::env::var_os("NO_COLOR").is_none() {
            "\x1b[31mError:\x1b[0m"
        } else {
            "Error:"
        };
        eprintln!("{label} {error:?}");
    }
    failure.code
}

/// Asks a question on the terminal, offering `default` when the answer is left empty.
fn ask(question: &str, default: Option<&str>) -> Result<String> {
    let shown = default.map_or_else(
        || format!("  {question}: "),
        |d| format!("  {question} [{d}]: "),
    );
    let answer = prompt(&shown)?;
    Ok(if answer.is_empty() {
        default.unwrap_or_default().to_owned()
    } else {
        answer
    })
}

/// `~/x` as a path in the home folder.
fn expand_home(path: &str) -> PathBuf {
    match (path.strip_prefix("~/"), std::env::var_os("HOME")) {
        (Some(rest), Some(home)) => PathBuf::from(home).join(rest),
        _ => PathBuf::from(path),
    }
}

/// Interactive part of `login`: confirm the address, check it answers, and when its certificate
/// is not trusted, take the CA file. Leaves `server` pointing at an address that works.
async fn guide_to_server(out: &Out, server: &mut config::Server, url_given: bool) -> Result<()> {
    if !url_given {
        // Most people run Tally on this computer: if it answers at the address we already know,
        // there is nothing to ask.
        if reach(server).await.is_ok() {
            eprintln!("  {}", out.ok(&format!("Signing in to {}", server.url)));
            return Ok(());
        }
        eprintln!(
            "  Tally is not answering at {}.\n  Enter the web address you open Tally at in your browser, for example https://tally.example.com.\n  (Running Tally on this computer? Press Ctrl+C, run `{} start`, then try again.)\n",
            server.url,
            client::cli_name()
        );
        let url = ask_address("Tally web address", Some(&server.url), out)?;
        if url != server.url {
            // A new address: reuse a remembered CA only if it was remembered for this server.
            *server = config::resolve(Some(url), None);
        }
    }
    loop {
        let failure = match reach(server).await {
            Ok(()) => {
                eprintln!("  {}", out.ok(&format!("Connected to {}", server.url)));
                return Ok(());
            }
            // Any HTTP answer proves the address and certificate are right.
            Err(error) if error.downcast_ref::<client::ApiStatus>().is_some() => return Ok(()),
            Err(error) => error,
        };
        eprintln!("  {}", out.fail(&format!("{failure:#}")));
        let untrusted = failure
            .downcast_ref::<connect::ConnectFailure>()
            .is_some_and(|f| f.kind == connect::ConnectKind::UntrustedCertificate);
        if untrusted {
            let path = ask(
                "Path to your server's CA certificate (PEM), or Enter to stop",
                None,
            )?;
            if path.is_empty() {
                return Err(failure);
            }
            server.ca_cert = Some(config::absolute(&expand_home(&path)));
        } else {
            let Some(url) = ask_address_or_stop(out)? else {
                return Err(failure);
            };
            *server = config::resolve(Some(url), None);
        }
    }
}

/// Whether Tally answers at `server`'s address. Any HTTP answer proves the address and
/// certificate are right.
async fn reach(server: &config::Server) -> Result<()> {
    let origin = client::origin(&server.url)?;
    let api = Api::new(origin, server.ca_cert.as_deref())?;
    match api.get("/api/v1/tally/health/ready", &[]).await {
        Ok(_) => Ok(()),
        Err(error) if error.downcast_ref::<client::ApiStatus>().is_some() => Ok(()),
        Err(error) => Err(error),
    }
}

/// A web address typed by a person: what they mean, or a plain reason it is not one.
fn web_address(input: &str) -> std::result::Result<String, String> {
    let input = input.trim();
    if input.contains('@') && !input.contains("://") {
        return Err("That looks like an email address. This asks for the web address you open Tally at in your browser, for example https://localhost:2357. You sign in with your email next.".to_owned());
    }
    if input.is_empty() || input.contains(char::is_whitespace) {
        return Err("Enter a web address such as https://localhost:2357.".to_owned());
    }
    let full = if input.contains("://") {
        input.to_owned()
    } else {
        format!("https://{input}")
    };
    let trimmed = full.trim_end_matches('/').to_owned();
    client::origin(&trimmed)
        .map(|_| trimmed)
        .map_err(|_| "That is not a web address Tally can use. Use the form https://host:port, for example https://localhost:2357.".to_owned())
}

/// Asks until a usable web address is given; Enter keeps `default`.
fn ask_address(label: &str, default: Option<&str>, out: &Out) -> Result<String> {
    loop {
        let typed = ask(label, default)?;
        match web_address(&typed) {
            Ok(url) => return Ok(url),
            Err(reason) => eprintln!("  {}", out.fail(&reason)),
        }
    }
}

/// Like [`ask_address`], but an empty answer means stop.
fn ask_address_or_stop(out: &Out) -> Result<Option<String>> {
    loop {
        let typed = ask("Tally web address, or Enter to stop", None)?;
        if typed.trim().is_empty() {
            return Ok(None);
        }
        match web_address(&typed) {
            Ok(url) => return Ok(Some(url)),
            Err(reason) => eprintln!("  {}", out.fail(&reason)),
        }
    }
}

/// The password: hidden at the terminal, or from redirected input with `--password-stdin`;
/// never from an argument.
fn read_password(password_stdin: bool, interactive: bool) -> Result<Zeroizing<String>> {
    if password_stdin {
        ensure!(
            !std::io::stdin().is_terminal(),
            "Redirect password input or use the hidden interactive prompt"
        );
        let mut value = String::new();
        std::io::stdin().take(4097).read_to_string(&mut value)?;
        ensure!(value.len() <= 4096, "Password input too long");
        return Ok(Zeroizing::new(
            value.trim_end_matches(['\r', '\n']).to_owned(),
        ));
    }
    ensure!(
        std::io::stdin().is_terminal(),
        "There is no terminal to type a password in; pipe it with --password-stdin"
    );
    Ok(Zeroizing::new(rpassword::prompt_password(
        if interactive {
            "  Password: "
        } else {
            "Password: "
        },
    )?))
}

/// The signed-in account for the welcome screen, if a saved session is still accepted.
async fn signed_in_user(
    server: &config::Server,
    session_file: Option<PathBuf>,
) -> Option<(Value, chrono::DateTime<Utc>)> {
    let origin = client::origin(&server.url).ok()?;
    let origin_name = origin.origin().ascii_serialization();
    let path = session_file.or_else(|| session::default_path(&origin_name).ok())?;
    let session = Session::load(&path, &origin_name).ok()?;
    let mut api = Api::new(origin, server.ca_cert.as_deref()).ok()?;
    api.set_cookie(&session.cookie).ok()?;
    let status = api.get("/api/v1/auth/status", &[]).await.ok()?;
    let user = status.get("user").filter(|u| !u.is_null())?.clone();
    Some((user, session.expires_at))
}

/// What `login` was asked for.
#[allow(clippy::struct_excessive_bools)] // One flag each, as typed.
struct LoginWay {
    email: Option<String>,
    password_stdin: bool,
    browser: bool,
    password: bool,
    no_browser: bool,
}

/// `login`: in a terminal a short guided sign-in (logo, address, certificate, email,
/// password); otherwise the same with flags and `--password-stdin`. Remembers the server.
#[allow(clippy::too_many_lines)]
async fn login(
    out: &Out,
    url: Option<String>,
    ca_cert: Option<PathBuf>,
    session_file: Option<PathBuf>,
    way: LoginWay,
) -> Result<()> {
    let LoginWay {
        email,
        password_stdin,
        browser,
        password,
        no_browser,
    } = way;
    let cli = client::cli_name();
    let interactive = !password_stdin && !out.json && std::io::stdin().is_terminal();
    let url_given = url.is_some();
    let mut server = config::resolve(url, ca_cert);
    if interactive {
        eprintln!("{}\n\n  {}\n", out.logo(), out.title("Sign in to Tally"));
        guide_to_server(out, &mut server, url_given).await?;
    }
    let origin = client::origin(&server.url)?;
    let origin_name = origin.origin().ascii_serialization();
    let custom_session = session_file.is_some();
    let session_file = match session_file {
        Some(path) => path,
        None => session::default_path(&origin_name)?,
    };
    let api = Api::new(origin, server.ca_cert.as_deref())?;
    // Find an unusable session location before asking for, or sending, a password.
    session::ensure_storable(&session_file)?;
    // In a terminal, sign in through the browser: nothing to type, and no password in the
    // terminal. An email, a piped password or `--password` keep the password way.
    let mut signed_in_by_browser = None;
    if browser_login::choose(
        interactive,
        email.is_some(),
        password_stdin,
        browser,
        password,
    ) == browser_login::Way::Browser
    {
        signed_in_by_browser = browser_login::sign_in(out, &api, &origin_name, !no_browser).await?;
        if signed_in_by_browser.is_none() {
            anyhow::ensure!(
                !browser,
                "This Tally server cannot sign in through the browser yet. Use `{cli} login` and type your email and password."
            );
            eprintln!(
                "  This Tally server cannot sign in through the browser, so it will ask for your email and password.\n"
            );
        }
    }
    let (user, headers) = if let Some(done) = signed_in_by_browser {
        done
    } else {
        let email = match email {
            Some(email) => email,
            None if interactive => ask("Email", None)?,
            None => prompt("Email: ")?,
        };
        let password = read_password(password_stdin, interactive)?;
        api.exchange(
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
        })?
    };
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
    let remembered = !custom_session
        && config::remember(&config::Remembered {
            url: origin_name.clone(),
            ca_cert: server.ca_cert.as_deref().map(config::absolute),
        })
        .is_ok();
    if interactive {
        eprintln!();
    }
    out.emit(&user, |o, v| {
        let user = v.get("user").unwrap_or(v);
        let mut lines = vec![o.ok(&format!(
            "Signed in to {origin_name} as {} ({})",
            output::field(user, &["display_name"]),
            output::field(user, &["role"])
        ))];
        lines.push(o.hint(&format!(
            "  The session lasts 12 hours.{}",
            if remembered {
                " Later commands use this server, no flags needed."
            } else {
                ""
            }
        )));
        lines.push(String::new());
        lines.push(format!("  {}", o.bold("Try next")));
        for (command, what) in [
            (
                "scan",
                "find AI on this computer (asks before reading anything)",
            ),
            ("overview", "your AI estate at a glance"),
            ("ai", "the AI found across your estate"),
            ("connectors", "your sources and their health"),
            ("tui", "the interactive console"),
        ] {
            lines.push(format!(
                "    {:<24}{}",
                format!("{cli} {command}"),
                o.dim(what)
            ));
        }
        lines.join("\n")
    })
}

/// A bare `tally` in a terminal: the logo, whether you are signed in, and what to run next.
/// The shell to name in the Tab completion hint: zsh when that is the login shell, else bash.
fn login_shell() -> &'static str {
    if std::env::var("SHELL").is_ok_and(|shell| shell.ends_with("zsh")) {
        "zsh"
    } else {
        "bash"
    }
}

async fn welcome(
    out: &Out,
    url: Option<String>,
    ca_cert: Option<PathBuf>,
    session_file: Option<PathBuf>,
) -> Result<()> {
    let cli = client::cli_name();
    let server = config::resolve(url, ca_cert);
    let mut lines = vec![
        out.logo(),
        String::new(),
        format!(
            "  {}  {}",
            out.title(&format!("Gödel Tally {}", env!("CARGO_PKG_VERSION"))),
            out.dim("AI discovery, inventory and governance, from your terminal")
        ),
        String::new(),
    ];
    // Only ask the server anything when there is a saved session to check.
    let signed_in = signed_in_user(&server, session_file).await;
    if let Some((user, expires)) = &signed_in {
        lines.push(format!(
            "  {} Signed in to {} as {} ({}) · session expires {}",
            out.green("●"),
            server.url,
            output::field(user, &["display_name"]),
            output::field(user, &["role"]),
            output::until(*expires)
        ));
        lines.push(String::new());
        lines.push(format!("  {}", out.bold("Try")));
        for (command, what) in [
            ("scan", "find AI on this computer"),
            ("overview", "your AI estate at a glance"),
            ("ai", "the AI found across your estate, by surface"),
            ("events", "what Tally has seen happen"),
            ("connectors", "your sources and their health"),
            ("status", "connection and sign-in check"),
            ("tui", "the interactive console"),
        ] {
            lines.push(format!(
                "    {:<24}{}",
                format!("{cli} {command}"),
                out.dim(what)
            ));
        }
    } else {
        lines.push(format!("  {} Not signed in.", out.yellow("○")));
        lines.push(String::new());
        lines.push(format!("  {}", out.bold("Get started")));
        lines.push(format!(
            "    1  {:<26}{}",
            format!("{cli} login"),
            out.dim("sign in through your browser")
        ));
        lines.push(format!(
            "    2  {:<26}{}",
            format!("{cli} status"),
            out.dim("check the connection and your sign-in")
        ));
        lines.push(format!(
            "    3  {:<26}{}",
            format!("{cli} overview"),
            out.dim("your AI estate at a glance")
        ));
    }
    lines.push(String::new());
    lines.push(out.hint(&format!(
        "  Help: {cli} --help · {cli} <command> --help · Tab completion: source <({cli} completions {})",
        login_shell()
    )));
    out.text(&lines.join("\n"))
}

/// Exit with this code without printing anything more: the command already said what happened.
#[derive(Debug)]
struct Exit(i32);

impl std::fmt::Display for Exit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "exit {}", self.0)
    }
}

impl std::error::Error for Exit {}

/// The "Get started" block under `--help`, naming the command as it was invoked.
fn after_help(name: &str) -> String {
    format!(
        "Start and stop Tally on this computer:\n  {name} start | stop | restart\n\nGet started:\n  {name} login --url https://tally.example.com --email you@example.com\n  {name} scan                 # find AI on this computer first\n  {name} overview\n\nOutput is readable in a terminal and JSON when piped (add --json to force JSON).\nExit codes: 0 ok · 1 error · 2 usage · 3 cannot reach the server · 4 not signed in · 5 rejected by the server"
    )
}

fn top_level_command() -> clap::Command {
    let name = client::cli_name();
    Cli::command().bin_name(name).after_help(after_help(name))
}

/// Rewrites the simpler commands (`ai`, `connectors sync`, `decide mcp`) into the ones that do
/// the work, so each action has one implementation.
fn canonical(command: Command) -> Command {
    match command {
        Command::Ai(args) => match args.key {
            Some(key) => Command::AiItem {
                key,
                window_days: args.window_days,
            },
            None => Command::AiInventory(AiInventoryArgs {
                query: args.query,
                surface: None,
                category: args.surface,
                evidence: args.evidence,
                review: args.review,
                window_days: args.window_days,
                limit: args.limit,
                cursor: args.cursor,
            }),
        },
        Command::Connectors {
            action: Some(action),
        } => match action {
            ConnectorAction::Sync {
                connector,
                all,
                wait,
                timeout,
            } => Command::Sync {
                connector,
                all,
                wait,
                timeout,
            },
            ConnectorAction::History {
                connector,
                limit,
                cursor,
            } => Command::History {
                connector,
                limit,
                cursor,
            },
            ConnectorAction::Pause { connector } => Command::Pause { connector },
            ConnectorAction::Resume { connector } => Command::Resume { connector },
            ConnectorAction::Configure { file, dry_run } => Command::Configure { file, dry_run },
            other => Command::Connectors {
                action: Some(other),
            },
        },
        Command::Decide {
            kind: DecisionKind::Mcp,
            id,
            decision,
            tool,
        } => Command::McpDecide {
            server: id,
            tool,
            decision: match decision {
                Decision::Allow => McpDecision::Allow,
                Decision::Deny => McpDecision::Deny,
                Decision::Clear => McpDecision::Clear,
            },
        },
        other => other,
    }
}

#[allow(clippy::too_many_lines)]
async fn run(cli: Cli) -> Result<()> {
    let Cli {
        url,
        ca_cert,
        session_file,
        yes,
        json,
        json_errors: _,
        command,
    } = cli;
    let out = Out::detect(json);
    let cli = client::cli_name();
    let command = match command {
        Some(command) => canonical(command),
        // With no terminal there is nobody to drive the console, so explain the command line.
        None if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() => {
            return top_level_command()
                .print_help()
                .map_err(|error| output_error(&error));
        }
        // In a terminal, a bare `tally` greets you: the logo, your sign-in, and what to run.
        None => return welcome(&out, url, ca_cert, session_file).await,
    };
    // Commands that need no server.
    match &command {
        Command::Completions { shell } => {
            // Generated into memory first: clap_complete panics when stdout is a closed pipe.
            let mut script = Vec::new();
            clap_complete::generate(*shell, &mut Cli::command(), "tally", &mut script);
            let mut stdout = std::io::stdout().lock();
            return stdout
                .write_all(&script)
                .and_then(|()| stdout.flush())
                .map_err(|error| output_error(&error));
        }
        Command::Connectors {
            action: Some(ConnectorAction::Template { kind }),
        } => return connector_template(&out, kind.as_deref()),
        // Controlling the local service needs no sign-in, and the server may well be stopped.
        Command::Start => return service::run(&out, service::Action::Start, url, ca_cert).await,
        Command::Stop => return service::run(&out, service::Action::Stop, url, ca_cert).await,
        Command::Restart => {
            return service::run(&out, service::Action::Restart, url, ca_cert).await;
        }
        _ => {}
    }
    let command = match command {
        Command::Login {
            email,
            password_stdin,
            browser,
            password,
            no_browser,
        } => {
            return login(
                &out,
                url,
                ca_cert,
                session_file,
                LoginWay {
                    email,
                    password_stdin,
                    browser,
                    password,
                    no_browser,
                },
            )
            .await;
        }
        other => other,
    };
    let server = config::resolve(url, ca_cert);
    let origin = client::origin(&server.url)?;
    let origin_name = origin.origin().ascii_serialization();
    let session_file = match session_file {
        Some(path) => path,
        None => session::default_path(&origin_name)?,
    };
    let mut api = Api::new(origin, server.ca_cert.as_deref())?;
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
            return out.emit(
                &json!({"local_session_removed":removed,"server_session_revoked":false}),
                |o, _| {
                    if removed {
                        o.ok(&format!(
                            "Forgot the saved session for {origin_name}. To also end it on the server, use `{cli} logout`."
                        ))
                    } else {
                        o.ok(&format!("There was no saved session for {origin_name}."))
                    }
                },
            );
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
            return out.emit(
                &json!({"saved":true,"expires_at":session.expires_at}),
                |o, _| {
                    o.ok(&format!(
                        "Saved the host session for {origin_name}; it expires {}.",
                        output::until(session.expires_at)
                    ))
                },
            );
        }
        Command::Scan {
            dry_run,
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
                yes,
                interval: std::time::Duration::from_secs(interval),
                ca_cert: server.ca_cert.clone(),
            };
            return scan::run(api, &origin_name, &session_file, args).await;
        }
        // The TUI signs in by itself, so it must start without a saved session.
        Command::Tui { refresh_seconds } => {
            let local_cert = server.local_cert.then(|| server.ca_cert.clone()).flatten();
            return tui::run(api, refresh_seconds, session_file, origin_name, local_cert).await;
        }
        Command::Status => {
            return status(&out, &mut api, &server, &origin_name, &session_file).await;
        }
        // Checking a file needs no server and no sign-in.
        Command::Configure {
            file,
            dry_run: true,
        } => return configure(&out, &api, yes, &file, true).await,
        _ => {}
    }
    let session = Session::load(&session_file, &origin_name)?;
    api.set_cookie(&session.cookie)?;
    match command {
        Command::Login { .. }
        | Command::SessionImport { .. }
        | Command::SessionForget
        | Command::Scan { .. }
        | Command::Tui { .. }
        | Command::Status
        | Command::Completions { .. }
        | Command::Start
        | Command::Stop
        | Command::Restart
        | Command::Ai(_) => unreachable!(),
        Command::Logout => {
            api.post("/api/v1/auth/logout", None).await?;
            Session::remove(&session_file)?;
            out.emit(&json!({"signed_out":true}), |o, _| {
                o.ok(&format!("Signed out of {origin_name}."))
            })
        }
        Command::Whoami => {
            let status = api.get("/api/v1/auth/status", &[]).await?;
            // A revoked or expired cookie is answered as "nobody is signed in", not as an error.
            if status.get("user").is_some_and(Value::is_null) {
                return Err(session::SignInNeeded(format!(
                    "{origin_name} no longer accepts the saved session (it was signed out or has expired there); sign in again with `{cli} login`."
                ))
                .into());
            }
            out.emit(&status, |o, v| {
                output::whoami(o, v, &origin_name, Some(session.expires_at))
            })
        }
        Command::Overview => {
            let mut value = api.get("/api/v1/tally/overview", &[]).await?;
            // The web Overview counts AI items from the inventory (what `tally ai` lists), while
            // this endpoint counts registry findings. Show the same numbers as the web, so a
            // script and the console agree. If the inventory cannot be read, keep the summary.
            let query = [("window_days", "30"), ("limit", "1")]
                .map(|(key, value)| (key.to_owned(), value.to_owned()));
            if let Ok(inventory) = api.get("/api/v1/tally/ai-inventory", &query).await {
                output::use_inventory_review_counts(&mut value, &inventory);
            }
            out.emit(&value, |o, v| output::overview(o, v, &origin_name))
        }
        Command::Connectors { action } => match action.unwrap_or(ConnectorAction::List) {
            ConnectorAction::List => {
                let value = api.get("/api/v1/tally/connectors", &[]).await?;
                out.emit(&value, output::connectors)
            }
            ConnectorAction::Show { connector } => {
                let (id, name) = resolve_connector(&api, &connector, true).await?;
                // A well-formed ID is accepted without a lookup, so check it exists here;
                // otherwise a script sees exit 0 and a record full of nulls.
                let list = api.get("/api/v1/tally/connectors", &[]).await?;
                anyhow::ensure!(
                    find_connector(&list, id).is_some(),
                    "No connector matches \"{}\". List them with `{} connectors`.",
                    client::terminal_text(&connector, 80),
                    client::cli_name()
                );
                // Connectors without settings stored on the server (evaluation data, for one)
                // answer 404 here; that is "no saved settings", not "no such connector".
                let configuration = match api
                    .get(&format!("/api/v1/tally/connectors/{id}/configuration"), &[])
                    .await
                {
                    Ok(value) => value,
                    Err(error)
                        if client::status_of(&error) == Some(reqwest::StatusCode::NOT_FOUND) =>
                    {
                        Value::Null
                    }
                    Err(error) => return Err(error),
                };
                let value = json!({
                    "connector": find_connector(&list, id),
                    "job": list.get("jobs").and_then(Value::as_array).and_then(|jobs| jobs.iter().find(|j| j.get("connector_instance_id").and_then(Value::as_str) == Some(&id.to_string()))),
                    "configuration": configuration,
                });
                out.emit(&value, |o, v| show_connector(o, v, &name, id))
            }
            ConnectorAction::Delete { connector } => {
                let (id, name) = resolve_connector(&api, &connector, !out.json).await?;
                confirm(
                    yes,
                    &format!("Delete connector {name}? Evidence it already collected is kept."),
                )?;
                let value = api
                    .request(
                        reqwest::Method::DELETE,
                        &format!("/api/v1/tally/connectors/{id}"),
                        &[],
                        None,
                    )
                    .await?;
                out.emit(&value, |o, _| {
                    o.ok(&format!(
                        "Deleted connector {name}. Evidence it already collected is kept."
                    ))
                })
            }
            ConnectorAction::Template { .. }
            | ConnectorAction::Sync { .. }
            | ConnectorAction::History { .. }
            | ConnectorAction::Pause { .. }
            | ConnectorAction::Resume { .. }
            | ConnectorAction::Configure { .. } => unreachable!("rewritten before dispatch"),
        },
        Command::Capabilities => {
            let value = api
                .get("/api/v1/tally/connectors/capabilities", &[])
                .await?;
            out.emit(&value, output::capabilities)
        }
        Command::History {
            connector,
            limit,
            cursor,
        } => {
            let (id, _) = resolve_connector(&api, &connector, false).await?;
            let mut query = vec![("limit".into(), limit.to_string())];
            if let Some(cursor) = cursor {
                query.push(("before".into(), cursor));
            }
            let value = api
                .get(&format!("/api/v1/tally/connectors/{id}/runs"), &query)
                .await?;
            out.emit(&value, |o, v| output::history(o, v, &id.to_string()))
        }
        Command::Events(args) => {
            let value = api.get("/api/v1/tally/event-stream", &args.query()).await?;
            out.emit(&value, output::events)
        }
        Command::AiInventory(args) => {
            let value = api.get("/api/v1/tally/ai-inventory", &args.query()).await?;
            out.emit(&value, output::ai_inventory)
        }
        Command::AiItem { key, window_days } => {
            ensure!(
                !key.is_empty()
                    && key
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
                "An inventory key contains only letters, digits, '-' or '_'"
            );
            let value = api
                .get(
                    &format!("/api/v1/tally/ai-inventory/{key}"),
                    &[("window_days".into(), window_days.to_string())],
                )
                .await?;
            out.emit(&value, output::ai_item)
        }
        Command::Inventory { limit, cursor } => {
            let mut query = vec![("limit".into(), limit.to_string())];
            if let Some(cursor) = cursor {
                query.push(("after".into(), cursor));
            }
            let value = api.get("/api/v1/tally/estate", &query).await?;
            out.emit(&value, output::inventory)
        }
        Command::Findings => {
            let value = api.get("/api/v1/tally/findings", &[]).await?;
            out.emit(&value, output::findings)
        }
        Command::Registry { kind } => {
            let (path, render): (&str, fn(&Out, &Value) -> String) = match kind {
                RegistryKind::Providers => (
                    "/api/v1/tally/registry/providers",
                    output::registry_providers,
                ),
                RegistryKind::Models => ("/api/v1/tally/registry/models", output::registry_models),
                RegistryKind::Mcp => ("/api/v1/tally/registry/mcp", output::registry_mcp),
            };
            let value = api.get(path, &[]).await?;
            out.emit(&value, render)
        }
        Command::Sync {
            connector,
            all,
            wait,
            timeout,
        } => sync(&out, &api, connector, all, wait, timeout).await,
        Command::Pause { connector } => set_paused(&out, &api, yes, &connector, true).await,
        Command::Resume { connector } => set_paused(&out, &api, yes, &connector, false).await,
        Command::Configure { file, dry_run } => configure(&out, &api, yes, &file, dry_run).await,
        Command::Decide {
            kind,
            id,
            decision,
            tool,
        } => {
            ensure!(
                tool.is_none(),
                "--tool applies to MCP servers: tally decide mcp <server> allow --tool <tool>"
            );
            // Clear sends `null`: the provider or model goes back to Awaiting decision.
            let allowed = match decision {
                Decision::Allow => Some(true),
                Decision::Deny => Some(false),
                Decision::Clear => None,
            };
            let (id, label) = resolve_registry_id(&api, kind, &id).await?;
            let noun = match kind {
                DecisionKind::Provider => "provider",
                DecisionKind::Model => "model",
                DecisionKind::Mcp => unreachable!("rewritten to mcp-decide"),
            };
            confirm(
                yes,
                &format!(
                    "{} {noun} {label}?",
                    match allowed {
                        Some(true) => "Sanction",
                        Some(false) => "Unsanction",
                        None => "Return to Awaiting decision:",
                    }
                ),
            )?;
            let name = label
                .rsplit_once(" (")
                .map_or(label.as_str(), |(name, _)| name)
                .to_owned();
            let value = api.post("/api/v1/tally/registry/sanctions",Some(&json!({"provider_ids":if matches!(kind,DecisionKind::Provider){vec![id]}else{vec![]},"model_ids":if matches!(kind,DecisionKind::Model){vec![id]}else{vec![]},"sanctioned":allowed}))).await?;
            out.emit(&value, |o, _| {
                o.ok(&format!(
                    "{name} is now {}.",
                    match allowed {
                        Some(true) => "sanctioned",
                        Some(false) => "unsanctioned",
                        None => "awaiting a decision",
                    }
                ))
            })
        }
        Command::McpDecide {
            server,
            tool,
            decision,
        } => {
            let registry = api.get("/api/v1/tally/registry/mcp", &[]).await?;
            // A server is named by its key or, as `tally ai` shows it, by its name.
            // The question and the result name the server as it was typed; the request uses its key.
            let shown = client::terminal_text(&server, 256);
            let server = mcp_server_key(&registry, &server)?;
            let target = tool.as_ref().map_or_else(
                || format!("MCP server {shown}"),
                |tool| {
                    format!(
                        "tool {} on MCP server {shown}",
                        client::terminal_text(tool, 128)
                    )
                },
            );
            let verb = match decision {
                McpDecision::Allow => "Allow",
                McpDecision::Deny => "Deny",
                McpDecision::Clear => "Clear the decision for",
            };
            confirm(yes, &format!("{verb} {target}?"))?;
            let sanctioned = match decision {
                McpDecision::Allow => Some(true),
                McpDecision::Deny => Some(false),
                McpDecision::Clear => None,
            };
            let value = if registry.get("server_policy").is_some() {
                ensure!(
                    sanctioned.is_some(),
                    "Gate's current MCP API does not support clearing decisions"
                );
                let body = if let Some(tool) = &tool {
                    json!({"scope":"tool","server":server,"tool":tool,"operation":null,"sanctioned":sanctioned})
                } else {
                    json!({"scope":"server","server":server,"sanctioned":sanctioned})
                };
                api.post("/api/v1/tally/registry/mcp", Some(&body)).await?
            } else {
                ensure!(
                    registry.get("catalog_version").is_some(),
                    "Unrecognized MCP registry contract; no decision submitted"
                );
                api.post(
                    "/api/v1/tally/registry/mcp/sanctions",
                    Some(&json!({"server_keys":[server],"tool_name":tool,"sanctioned":sanctioned})),
                )
                .await?
            };
            out.emit(&value, |o, _| {
                o.ok(&match decision {
                    McpDecision::Allow => format!("Allowed {target}."),
                    McpDecision::Deny => format!("Denied {target}."),
                    McpDecision::Clear => format!("Cleared the decision for {target}."),
                })
            })
        }
    }
}

/// One connector from a `/connectors` listing.
fn find_connector(list: &Value, id: Uuid) -> Option<Value> {
    let id = id.to_string();
    list.get("items")
        .and_then(Value::as_array)?
        .iter()
        .find(|c| c.get("connector_instance_id").and_then(Value::as_str) == Some(id.as_str()))
        .cloned()
}

/// A connector by full ID, unique ID prefix (4+ characters) or exact name, so people can type
/// `tally sync 361e89bb` or `tally sync "Corporate proxy"`. A full ID needs no lookup unless a
/// display name is wanted for the message.
async fn resolve_connector(api: &Api, wanted: &str, want_name: bool) -> Result<(Uuid, String)> {
    let cli = client::cli_name();
    if let Ok(id) = Uuid::parse_str(wanted.trim()) {
        if !want_name {
            return Ok((id, output::short_id(&id.to_string())));
        }
        let list = api.get("/api/v1/tally/connectors", &[]).await?;
        let name = find_connector(&list, id)
            .and_then(|c| {
                c.get("friendly_name")
                    .and_then(Value::as_str)
                    .map(|n| client::terminal_text(n, 120))
            })
            .unwrap_or_else(|| output::short_id(&id.to_string()));
        return Ok((id, name));
    }
    let needle = wanted.trim().to_lowercase();
    ensure!(
        !needle.is_empty(),
        "Name a connector by its ID or name. List them with `{cli} connectors`."
    );
    let list = api.get("/api/v1/tally/connectors", &[]).await?;
    let candidates: Vec<(Uuid, String)> = list
        .get("items")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .filter_map(|c| {
            let id = c.get("connector_instance_id")?.as_str()?;
            let name = c.get("friendly_name").and_then(Value::as_str).unwrap_or("");
            let display = c.get("display_name").and_then(Value::as_str).unwrap_or("");
            let hit = (needle.len() >= 4 && id.to_lowercase().starts_with(&needle))
                || name.eq_ignore_ascii_case(wanted.trim())
                || display.eq_ignore_ascii_case(wanted.trim());
            hit.then(|| Some((id.parse().ok()?, client::terminal_text(name, 120))))
                .flatten()
        })
        .collect();
    // Nothing exact: accept a unique partial name ("okta" for "Okta OAuth discovery").
    let candidates = if candidates.is_empty() {
        list.get("items")
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
            .iter()
            .filter_map(|c| {
                let id = c.get("connector_instance_id")?.as_str()?;
                let name = c.get("friendly_name").and_then(Value::as_str).unwrap_or("");
                name.to_lowercase()
                    .contains(&needle)
                    .then(|| Some((id.parse().ok()?, client::terminal_text(name, 120))))
                    .flatten()
            })
            .collect()
    } else {
        candidates
    };
    match candidates.as_slice() {
        [(id, name)] => Ok((*id, name.clone())),
        [] => anyhow::bail!(
            "No connector matches \"{}\". List them with `{cli} connectors`.",
            client::terminal_text(wanted, 80)
        ),
        many => anyhow::bail!(
            "\"{}\" matches {} connectors ({}); use more of the name, or the ID.",
            client::terminal_text(wanted, 80),
            many.len(),
            many.iter()
                .take(5)
                .map(|(id, name)| format!("{} {name}", output::short_id(&id.to_string())))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

/// `pause` / `resume`: change a connector's schedule state.
async fn set_paused(out: &Out, api: &Api, yes: bool, connector: &str, paused: bool) -> Result<()> {
    let cli = client::cli_name();
    let (id, name) = resolve_connector(api, connector, !out.json).await?;
    confirm(
        yes,
        &format!("{} {name}?", if paused { "Pause" } else { "Resume" }),
    )?;
    let value = api
        .post(
            &format!("/api/v1/tally/connectors/{id}/schedule-state"),
            Some(&json!({"paused":paused})),
        )
        .await?;
    out.emit(&value, |o, _| {
        if paused {
            o.ok(&format!(
                "Paused {name}. Resume it with `{cli} connectors resume {}`.",
                output::short_id(&id.to_string())
            ))
        } else {
            o.ok(&format!("Resumed {name}; it runs on its schedule again."))
        }
    })
}

/// Polls until the connector reports a poll newer than `before`, with a spinner in a terminal.
async fn wait_for_poll(
    out: &Out,
    api: &Api,
    id: Uuid,
    name: &str,
    before: Option<&Value>,
    timeout: u64,
) -> Result<Value> {
    let cli = client::cli_name();
    let short = output::short_id(&id.to_string());
    let started = std::time::Instant::now();
    let spinner = !out.json && std::io::stderr().is_terminal();
    let frames = ['⠋', '⠙', '⠹', '⠸', '⠼', '⠴', '⠦', '⠧', '⠇', '⠏'];
    let mut tick = 0usize;
    let entry = loop {
        tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
        let list = api.get("/api/v1/tally/connectors", &[]).await?;
        if let Some(entry) = find_connector(&list, id) {
            let polled = entry.get("last_poll_at").filter(|v| !v.is_null());
            if polled.is_some() && polled != before {
                break entry;
            }
        }
        if started.elapsed().as_secs() >= timeout {
            if spinner {
                eprint!("\r\x1b[2K");
            }
            anyhow::bail!(
                "{name} has not finished after {timeout} seconds. Check later with `{cli} connectors history {short}`."
            );
        }
        if spinner {
            eprint!(
                "\r{} Syncing {name}… {}s",
                frames[tick % frames.len()],
                started.elapsed().as_secs()
            );
            let _ = std::io::stderr().flush();
            tick += 1;
        }
    };
    if spinner {
        eprint!("\r\x1b[2K");
    }
    Ok(entry)
}

/// `sync`: queue a run; with `--wait`, follow it until the connector reports a new poll.
async fn sync(
    out: &Out,
    api: &Api,
    connector: Option<String>,
    all: bool,
    wait: bool,
    timeout: u64,
) -> Result<()> {
    let cli = client::cli_name();
    if all {
        let value = api.post("/api/v1/tally/connectors/sync", None).await?;
        return out.emit(&value, |o, _| {
            o.ok(&format!(
                "Sync queued for every connector. Watch progress with `{cli} connectors`."
            ))
        });
    }
    let Some(connector) = connector else {
        anyhow::bail!(
            "Name a connector (its ID or name), or use --all. List them with `{cli} connectors`."
        );
    };
    let (id, name) = resolve_connector(api, &connector, wait || !out.json).await?;
    let short = output::short_id(&id.to_string());
    let before = if wait {
        let list = api.get("/api/v1/tally/connectors", &[]).await?;
        find_connector(&list, id).and_then(|c| c.get("last_poll_at").cloned())
    } else {
        None
    };
    let queued = api
        .post(&format!("/api/v1/tally/connectors/{id}/sync"), None)
        .await?;
    if !wait {
        return out.emit(&queued, |o, _| {
            format!(
                "{}\n{}",
                o.ok(&format!("Sync queued for {name}.")),
                o.hint(&format!(
                    "See the outcome: {cli} connectors sync {short} --wait  ·  {cli} connectors history {short}"
                ))
            )
        });
    }
    let started = std::time::Instant::now();
    let entry = wait_for_poll(out, api, id, &name, before.as_ref(), timeout).await?;
    let run = api
        .get(
            &format!("/api/v1/tally/connectors/{id}/runs"),
            &[("limit".into(), "1".into())],
        )
        .await
        .ok()
        .and_then(|runs| runs.get("items").and_then(|items| items.get(0)).cloned());
    let status = run
        .as_ref()
        .and_then(|r| r.get("status"))
        .and_then(Value::as_str)
        .or_else(|| entry.get("health").and_then(Value::as_str))
        .unwrap_or("")
        .to_owned();
    let error_code = run
        .as_ref()
        .and_then(|r| r.get("error_code"))
        .and_then(Value::as_str)
        .or_else(|| entry.get("last_error_code").and_then(Value::as_str))
        .map(|code| client::terminal_text(code, 120));
    let seconds = started.elapsed().as_secs();
    let result = json!({"connector": entry, "run": run});
    if matches!(status.as_str(), "failed" | "error") {
        if out.json {
            print_json(&result)?;
        }
        anyhow::bail!(
            "{name}: the sync failed{} after {seconds}s. Details: `{cli} connectors history {short}`.",
            error_code.map(|c| format!(" ({c})")).unwrap_or_default()
        );
    }
    let count = |key: &str| {
        run.as_ref()
            .and_then(|r| r.get(key))
            .and_then(Value::as_u64)
            .unwrap_or(0)
    };
    out.emit(&result, |o, _| {
        o.ok(&format!(
            "{name} synced in {seconds}s: {} records read, {} accepted.",
            count("records_read"),
            count("accepted")
        ))
    })
}

/// Field names whose values are never shown in a preview.
fn is_secret(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    [
        "key",
        "secret",
        "token",
        "password",
        "credential",
        "private",
        "_json",
        "cookie",
    ]
    .iter()
    .any(|word| name.contains(word))
}

/// What `configure` is about to save, with secrets hidden.
fn configure_preview(out: &Out, body: &serde_json::Map<String, Value>) -> String {
    let text = |key: &str| {
        body.get(key)
            .map(|v| v.as_str().map_or_else(|| v.to_string(), str::to_owned))
            .map(|v| client::terminal_text(&v, 200))
            .unwrap_or_default()
    };
    let heading = match body.get("connector_instance_id").and_then(Value::as_str) {
        Some(id) => format!("Update connector {}", output::short_id(id)),
        None => "Connector".into(),
    };
    let mut lines = vec![
        format!(
            "{}  {}  {}",
            out.bold(&heading),
            text("friendly_name"),
            out.dim(&format!("({})", text("source_kind")))
        ),
        format!(
            "  {:<10}every {}s · {}",
            "Schedule",
            text("interval_seconds"),
            if body.get("paused") == Some(&json!(true)) {
                "starts paused"
            } else {
                "starts active"
            }
        ),
    ];
    let skip = [
        "source_kind",
        "friendly_name",
        "interval_seconds",
        "paused",
        "acknowledge_source_access",
        "connector_instance_id",
        "adapter",
    ];
    let mut first = true;
    for (key, value) in body.iter().filter(|(k, _)| !skip.contains(&k.as_str())) {
        let shown = if is_secret(key) {
            "••••••".to_owned()
        } else {
            client::terminal_text(
                &value
                    .as_str()
                    .map_or_else(|| value.to_string(), str::to_owned),
                120,
            )
        };
        lines.push(format!(
            "  {:<10}{} = {shown}",
            if first { "Settings" } else { "" },
            client::terminal_text(key, 60)
        ));
        first = false;
    }
    lines.join("\n")
}

/// Reads a `configure` file and checks it is complete enough to send.
fn read_connector_file(file: &std::path::Path) -> Result<Value> {
    let cli = client::cli_name();
    let mut bytes = Zeroizing::new(Vec::new());
    std::fs::File::open(file)
        .with_context(|| format!("cannot open {}", file.display()))?
        .take(1_048_577)
        .read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 1_048_576, "Configuration exceeds 1 MiB");
    let body: Value = serde_json::from_slice(&bytes)
        .with_context(|| format!("{} is not valid JSON", file.display()))?;
    let object = body
        .as_object()
        .with_context(|| format!("{} must hold one JSON object", file.display()))?;
    ensure!(
        object
            .get("source_kind")
            .and_then(Value::as_str)
            .is_some_and(|kind| !kind.is_empty()),
        "The file has no \"source_kind\". Start from a template: `{cli} connectors template <type>` (list the types with `{cli} connectors template`)."
    );
    ensure!(
        object
            .get("interval_seconds")
            .and_then(Value::as_u64)
            .is_some_and(|seconds| seconds > 0),
        "\"interval_seconds\" must be a whole number of seconds, for example 300."
    );
    ensure!(
        object.get("acknowledge_source_access") == Some(&json!(true)),
        "Set \"acknowledge_source_access\": true to confirm Tally may read this source with the access listed for it."
    );
    if let Some((key, _)) = object.iter().find(|(_, value)| {
        value
            .as_str()
            .is_some_and(|text| text.starts_with('<') && text.ends_with('>'))
    }) {
        anyhow::bail!(
            "\"{}\" still holds a placeholder from the template; replace it with the real value.",
            client::terminal_text(key, 60)
        );
    }
    Ok(body)
}

/// `configure`: check the file, show what will be saved, then save it.
async fn configure(
    out: &Out,
    api: &Api,
    yes: bool,
    file: &std::path::Path,
    dry_run: bool,
) -> Result<()> {
    let cli = client::cli_name();
    let body = read_connector_file(file)?;
    let object = body.as_object().expect("checked by read_connector_file");
    let preview = configure_preview(out, object);
    if dry_run {
        if out.json {
            let masked: serde_json::Map<String, Value> = object
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        if is_secret(k) {
                            json!("••••••")
                        } else {
                            v.clone()
                        },
                    )
                })
                .collect();
            return print_json(&json!({"valid": true, "saved": false, "configuration": masked}));
        }
        return out.text(&format!(
            "{preview}\n\n{}",
            out.hint("Dry run: the file looks complete. Nothing was saved.")
        ));
    }
    if !yes {
        eprintln!("{preview}\n");
    }
    confirm(yes, "Save this connector?")?;
    // Without a connector_instance_id the server uses the type's default connector, so a save
    // can replace an existing one; compare before and after to say which happened.
    let existing: Vec<String> = api
        .get("/api/v1/tally/connectors", &[])
        .await
        .ok()
        .and_then(|list| list.get("items").and_then(Value::as_array).cloned())
        .unwrap_or_default()
        .iter()
        .filter_map(|c| {
            c.get("connector_instance_id")
                .and_then(Value::as_str)
                .map(str::to_owned)
        })
        .collect();
    let value = api
        .post("/api/v1/tally/connectors/schedules", Some(&body))
        .await?;
    let updated = value
        .get("connector_instance_id")
        .and_then(Value::as_str)
        .is_some_and(|id| existing.iter().any(|known| known == id));
    let chose_id = object.contains_key("connector_instance_id");
    let id = value
        .get("connector_instance_id")
        .and_then(Value::as_str)
        .map(output::short_id)
        .unwrap_or_default();
    let name = object
        .get("friendly_name")
        .and_then(Value::as_str)
        .map_or_else(
            || "the connector".to_owned(),
            |n| client::terminal_text(n, 120),
        );
    out.emit(&value, |o, _| {
        let mut lines = vec![o.ok(&if updated {
            format!("Updated the existing connector {id}; it is now named {name}.")
        } else {
            format!("Created {name} ({id}).")
        })];
        if updated && !chose_id {
            lines.push(o.hint(
                "Each type has one default connector. To add another, put a new UUID in \"connector_instance_id\".",
            ));
        }
        lines.push(o.hint(&format!("Test it now: {cli} connectors sync {id} --wait")));
        lines.join("\n")
    })
}

/// `connectors show`: name, schedule and saved settings (the server never returns secrets).
fn show_connector(out: &Out, v: &Value, name: &str, id: Uuid) -> String {
    let connector = v.get("connector").unwrap_or(&Value::Null);
    let job = v.get("job").unwrap_or(&Value::Null);
    let schedule = job
        .get("schedule_seconds")
        .and_then(Value::as_u64)
        .map_or_else(|| "—".into(), |s| format!("every {s}s"));
    let mut lines = vec![
        out.title(name),
        format!("  {:<12}{id}", "ID"),
        format!(
            "  {:<12}{}",
            "Type",
            output::field(connector, &["connector_type"])
        ),
        format!(
            "  {:<12}{}",
            "Health",
            output::field(connector, &["health"]).replace('_', " ")
        ),
        format!(
            "  {:<12}{}",
            "Schedule",
            if job.is_null() {
                "none (no schedule is stored on the server)".to_owned()
            } else {
                format!("{schedule} · {}", output::field(job, &["status"]))
            }
        ),
        format!(
            "  {:<12}{}",
            "Last run",
            output::ago(output::time(connector.get("last_poll_at")))
        ),
        format!(
            "  {:<12}{}",
            "Next run",
            output::ago(output::time(job.get("next_run_at"))).replace(" ago", "")
        ),
    ];
    if let Some(code) = connector.get("last_error_code").and_then(Value::as_str) {
        lines.push(format!(
            "  {:<12}{}",
            "Last error",
            out.red(&client::terminal_text(code, 120))
        ));
    }
    if let Some(fields) = v
        .pointer("/configuration/fields")
        .and_then(Value::as_object)
    {
        lines.push(String::new());
        lines.push(out.bold("Settings"));
        for (key, value) in fields {
            let shown = if is_secret(key) {
                "••••••".to_owned()
            } else {
                client::terminal_text(
                    &value
                        .as_str()
                        .map_or_else(|| value.to_string(), str::to_owned),
                    160,
                )
            };
            lines.push(format!("  {:<26}{shown}", client::terminal_text(key, 60)));
        }
    }
    if v.get("configuration").is_none_or(Value::is_null) {
        lines.push(String::new());
        lines.push(out.dim("  No settings are stored on the server for this connector."));
    }
    if v.pointer("/configuration/credential_reentry_required") == Some(&json!(true)) {
        lines.push(out.yellow("  Its saved credentials must be entered again."));
    }
    lines.push(String::new());
    lines.push(out.hint(&format!(
        "Secrets are never shown. Run it: {0} connectors sync {1} --wait · runs: {0} connectors history {1}",
        client::cli_name(),
        output::short_id(&id.to_string())
    )));
    lines.join("\n")
}

/// `connectors template`: list the types, or print a starting file for one.
fn connector_template(out: &Out, kind: Option<&str>) -> Result<()> {
    let cli = client::cli_name();
    let Some(kind) = kind else {
        let types = tui::connector_types();
        if out.json {
            return print_json(&json!(types.iter().map(|t| json!({"id": t.id, "title": t.title, "category": t.category, "import_only": t.import_only})).collect::<Vec<_>>()));
        }
        let rows: Vec<Vec<output::Cell>> = types
            .iter()
            .map(|t| {
                vec![
                    output::cell(&t.id),
                    output::cell(&t.title),
                    output::styled(
                        if t.import_only {
                            "file import (use the TUI or web console)"
                        } else {
                            &t.category
                        },
                        if t.import_only {
                            output::Style::Dim
                        } else {
                            output::Style::Plain
                        },
                    ),
                ]
            })
            .collect();
        return out.text(&format!(
            "{}\n\n{}",
            out.table(&["TYPE", "NAME", "CATEGORY"], &rows, &[1, 2]),
            out.hint(&format!(
                "Create one: {cli} connectors template <TYPE> > connector.json, fill it in, then {cli} connectors configure --file connector.json"
            ))
        ));
    };
    let template = tui::connector_template(kind).map_err(|message| {
        anyhow::anyhow!("{message} List the types with `{cli} connectors template`.")
    })?;
    // Always JSON: this is the file you edit.
    print_json(&template)
}

/// `status`: the server address and where it came from, the connection, and the sign-in.
#[allow(clippy::too_many_lines)]
async fn status(
    out: &Out,
    api: &mut Api,
    server: &config::Server,
    origin_name: &str,
    session_file: &std::path::Path,
) -> Result<()> {
    let cli = client::cli_name();
    let connection = api.get("/api/v1/tally/health/ready", &[]).await;
    let (reachable, connection_error) = match &connection {
        Ok(_) => (true, None),
        // An HTTP answer, even an error, proves the address and certificate are right.
        Err(error) if error.downcast_ref::<client::ApiStatus>().is_some() => {
            (true, Some(format!("{error:#}")))
        }
        Err(error) => (false, Some(format!("{error:#}"))),
    };
    let mut signed_in: Option<Value> = None;
    let mut session_error: Option<String> = None;
    let mut expires_at = None;
    if reachable {
        match Session::load(session_file, origin_name) {
            Ok(session) => {
                expires_at = Some(session.expires_at);
                api.set_cookie(&session.cookie)?;
                match api.get("/api/v1/auth/status", &[]).await {
                    Ok(status) if status.get("user").is_some_and(|u| !u.is_null()) => {
                        signed_in = status.get("user").cloned();
                    }
                    Ok(_) => {
                        session_error = Some(format!(
                            "The server no longer accepts the saved session. Run `{cli} login`."
                        ));
                    }
                    Err(error) => session_error = Some(format!("{error:#}")),
                }
            }
            Err(error) => session_error = Some(format!("{error:#}")),
        }
    }
    // Only a server on this computer can be this computer's service.
    let service = config::is_local_address(&server.url)
        .then(|| service::report(&service::Places::detect(), &service::System))
        .flatten();
    let mut report = json!({
        "client_version": env!("CARGO_PKG_VERSION"),
        "server": {"url": origin_name, "source": format!("{:?}", server.source).to_lowercase(), "ca_cert": server.ca_cert},
        "connection": {"ok": reachable && connection_error.is_none(), "reachable": reachable, "error": connection_error},
        "session": {"signed_in": signed_in.is_some(), "user": signed_in, "expires_at": expires_at, "error": session_error},
    });
    if let (Some(service), Some(object)) = (&service, report.as_object_mut()) {
        object.insert("service".to_owned(), service.clone());
    }
    out.emit(&report, |o, _| {
        let mut lines = vec![
            o.dim(&format!("tally {}", env!("CARGO_PKG_VERSION"))),
            format!("  {:<12}{origin_name}  {}", "Server", o.dim(&format!("({})", server.source.describe()))),
        ];
        lines.push(format!(
            "  {:<12}{}",
            "Connection",
            match (&connection_error, reachable) {
                (None, _) => o.ok("reachable, certificate trusted"),
                (Some(error), true) => o.fail(&format!("reachable, but not ready: {error}")),
                (Some(error), false) => o.fail(error),
            }
        ));
        if reachable {
            lines.push(format!(
                "  {:<12}{}",
                "Signed in",
                match (&signed_in, &session_error) {
                    (Some(user), _) => o.ok(&format!(
                        "{} ({}) · session expires {}",
                        output::field(user, &["display_name"]),
                        output::field(user, &["role"]),
                        expires_at.map_or_else(|| "—".into(), output::until)
                    )),
                    (None, Some(error)) => o.fail(error),
                    (None, None) => o.fail(&format!("no. Run `{cli} login`.")),
                }
            ));
        }
        let service_state = service
            .as_ref()
            .and_then(|s| s.get("state"))
            .and_then(Value::as_str);
        if let Some(service) = &service {
            let (kind, text) = match (service["kind"].as_str(), service_state) {
                (Some("service"), Some("running")) => (true, "running in the background".to_owned()),
                (Some("service"), Some(state)) => (false, format!("{state}. Start it with `{cli} start`.")),
                (Some("manual"), _) => (true, "installed for manual startup".to_owned()),
                _ => (true, "runs in containers".to_owned()),
            };
            lines.push(format!(
                "  {:<12}{}",
                "Service",
                if kind { o.ok(&text) } else { o.fail(&text) }
            ));
        }
        if service_state == Some("running")
            && service.as_ref().is_some_and(|s| s["stops_at_logout"] == true) {
            lines.push(o.hint("              It stops when you log out. To keep it running: loginctl enable-linger"));
        }
        // A stopped service already says how to start it on its own row above.
        if server.source == config::Source::Default && !reachable && service_state.is_none() {
            lines.push(String::new());
            lines.push(o.hint(&format!(
                "Point the CLI at your server: {cli} login --url https://your-tally --email you@example.com"
            )));
        }
        lines.join("\n")
    })?;
    match (reachable, signed_in.is_some()) {
        (false, _) => Err(Exit(3).into()),
        (true, false) => Err(Exit(4).into()),
        _ => Ok(()),
    }
}

/// Resolve a registry key or name to its UUID so operators need not copy identifiers.
/// The key of the MCP server `wanted` names: its key, or its name when only one server has it.
/// Anything else is passed on unchanged, and the server explains what it does not know.
fn mcp_server_key(registry: &Value, wanted: &str) -> Result<String> {
    let items = registry
        .get("items")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let field =
        |item: &Value, name: &str| item.get(name).and_then(Value::as_str).map(str::to_owned);
    if items
        .iter()
        .any(|item| field(item, "server_key").as_deref() == Some(wanted))
    {
        return Ok(wanted.to_owned());
    }
    let named: Vec<String> = items
        .iter()
        .filter(|item| field(item, "name").is_some_and(|name| name.eq_ignore_ascii_case(wanted)))
        .filter_map(|item| field(item, "server_key"))
        .collect();
    match named.as_slice() {
        [key] => Ok(key.clone()),
        [] => Ok(wanted.to_owned()),
        keys => anyhow::bail!(
            "More than one MCP server is named \"{}\"; use its key: {}.",
            client::terminal_text(wanted, 80),
            keys.iter()
                .map(|key| client::terminal_text(key, 80))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    }
}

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
        DecisionKind::Mcp => {
            unreachable!("MCP decisions do not use the provider or model registry")
        }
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
    // Closed input (Ctrl-D) is no answer, never the default one.
    ensure!(
        std::io::stdin().read_line(&mut input)? > 0,
        "No answer was given, so nothing was done."
    );
    Ok(input.trim().into())
}

fn confirm(yes: bool, message: &str) -> Result<()> {
    if yes {
        return Ok(());
    }
    ensure!(
        std::io::stdin().is_terminal(),
        "This changes something, so it asks first, but there is no terminal to ask in. Add --yes to go ahead."
    );
    let answer = prompt(&format!("{message} [y/N] "))?;
    ensure!(
        matches!(answer.to_ascii_lowercase().as_str(), "y" | "yes"),
        "Cancelled. Nothing was changed."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_web_address_is_understood_or_explained() {
        assert_eq!(
            web_address("https://localhost:2357/").unwrap(),
            "https://localhost:2357"
        );
        assert_eq!(
            web_address(" localhost:2357 ").unwrap(),
            "https://localhost:2357"
        );
        assert_eq!(
            web_address("tally.example.com").unwrap(),
            "https://tally.example.com"
        );
        assert_eq!(
            web_address("http://127.0.0.1:2357").unwrap(),
            "http://127.0.0.1:2357"
        );
        let email = web_address("someone@example.com").unwrap_err();
        assert!(
            email.contains("email address") && email.contains("https://localhost:2357"),
            "{email}"
        );
        assert!(web_address("").is_err() && web_address("two words").is_err());
        assert!(web_address("https://tally.example.com/some/path").is_err());
    }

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
    fn an_mcp_server_is_found_by_its_key_or_its_name() {
        let registry = json!({"items": [
            {"server_key": "p1_abc", "name": "node_repl"},
            {"server_key": "mcp.github", "name": "GitHub"},
            {"server_key": "p1_one", "name": "twin"},
            {"server_key": "p1_two", "name": "twin"},
        ]});
        assert_eq!(mcp_server_key(&registry, "p1_abc").unwrap(), "p1_abc");
        assert_eq!(mcp_server_key(&registry, "node_repl").unwrap(), "p1_abc");
        assert_eq!(mcp_server_key(&registry, "github").unwrap(), "mcp.github");
        // Unknown names go to the server, which says it has not seen them.
        assert_eq!(mcp_server_key(&registry, "unseen").unwrap(), "unseen");
        let error = mcp_server_key(&registry, "twin").unwrap_err().to_string();
        assert!(
            error.contains("p1_one") && error.contains("p1_two"),
            "{error}"
        );
    }

    #[test]
    fn hints_name_the_tally_command() {
        // `tally` is the only command name, whatever file the program was started from.
        let cli = client::cli_name();
        assert_eq!(cli, "tally");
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
