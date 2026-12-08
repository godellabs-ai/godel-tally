//! `tally scan`: finds AI on this computer and sends the result to Tally.
//!
//! Nothing is read before the person agrees once on this computer. The exact bytes sent are
//! shown by `--dry-run` and kept as a private local receipt after every upload.
use std::{
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tally_core::{
    LocalHostRecord, LocalHostScanMode, LocalHostSignatures, LocalHostSnapshot,
    SnapshotCollectionStatus,
};
use tally_host_sensor::{ScanOptions, scan};

use crate::{
    client::Api,
    session::Session,
    watch::{Credential, Watch},
};

/// What `tally scan` does after reading the computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum ScanRun {
    /// Print the request without sending it.
    DryRun,
    /// Send once and print JSON.
    Json,
    /// Send once.
    Once,
    /// Send, then keep watching (the default).
    #[default]
    Watch,
    /// Send, then hand watching to a background service.
    Install,
    /// Remove the background service; nothing is read.
    Uninstall,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct ScanArgs {
    pub run: ScanRun,
    pub label: Option<String>,
    pub yes: bool,
    pub interval: Duration,
    pub ca_cert: Option<PathBuf>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Consent {
    agreed_at: DateTime<Utc>,
    contract_version: String,
    /// Servers this computer agreed to send scans to. Agreement is per server: sending a scan to
    /// a server you have not agreed to is not covered by an earlier yes. A file written before
    /// this field existed has none, so it asks once per server.
    #[serde(default)]
    origins: Vec<String>,
}

const CONSENT_TEXT: &str = "Tally will look for AI on this computer for your account:
  - browser history, reduced here to AI products and the days they were used
    (no URLs, page titles or visit times leave this computer)
  - installed AI apps and editor extensions, running AI processes
  - local model servers (127.0.0.1 only) and model folders
  - MCP servers configured in AI clients (names only; no arguments or keys)
Details: https://github.com/godellabs-ai/godel-tally/blob/main/docs/local-host-privacy.md";

pub(crate) fn state_dir() -> Result<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .context("Set HOME or XDG_STATE_HOME")?;
    ensure!(base.is_absolute(), "State directory must be absolute");
    Ok(base.join("godel-tally"))
}

fn ensure_consent(args: &ScanArgs, dir: &Path, origin: &str) -> Result<()> {
    let path = dir.join("local-host-consent.json");
    let known = std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Consent>(&bytes).ok())
        .filter(|consent| consent.contract_version == tally_core::LOCAL_HOST_CONTRACT_VERSION);
    if known
        .as_ref()
        .is_some_and(|consent| consent.origins.iter().any(|known| known == origin))
    {
        return Ok(());
    }
    if !args.yes {
        ensure!(
            std::io::stdin().is_terminal(),
            "Scanning needs your agreement once per server. Run `tally scan` in a terminal, or pass --yes"
        );
        eprintln!("{CONSENT_TEXT}\n\nThe result is sent to {origin}.\n");
        let answer = crate::prompt("Scan this computer for AI? [Y/n] ")?;
        ensure!(
            answer.is_empty()
                || answer.eq_ignore_ascii_case("y")
                || answer.eq_ignore_ascii_case("yes"),
            "Nothing was read. Run `tally scan` again if you change your mind"
        );
    }
    let mut origins = known.map(|consent| consent.origins).unwrap_or_default();
    origins.push(origin.to_owned());
    let consent = Consent {
        agreed_at: Utc::now(),
        contract_version: tally_core::LOCAL_HOST_CONTRACT_VERSION.into(),
        origins,
    };
    crate::session::write_private(&path, &serde_json::to_vec_pretty(&consent)?)
}

/// Scans, sends the result, then keeps watching unless `--once`. A computer that already has
/// a credential for this server needs no login; otherwise the person's session is used once
/// to send the first scan and obtain the credential.
pub(crate) async fn run(
    mut api: Api,
    origin: &str,
    session_file: &Path,
    args: ScanArgs,
) -> Result<()> {
    if args.run == ScanRun::Uninstall {
        println!("{}", crate::watch::uninstall()?);
        return Ok(());
    }
    let dir = state_dir()?;
    ensure_consent(&args, &dir, origin)?;
    let mut credential = Credential::load(origin)?;
    match &credential {
        Some(credential) => api.set_credential(&credential.token)?,
        None => api.set_cookie(&Session::load(session_file, origin)?.cookie)?,
    }
    let started = Instant::now();
    let signatures: LocalHostSignatures = serde_json::from_value(
        api.get("/api/v1/tally/local-host/signatures", &[])
            .await
            .context("Fetch AI signatures from Tally")?,
    )
    .context("This Tally server uses a different scanner version; update the client")?;
    let mut options = ScanOptions::current(LocalHostScanMode::Initial)?;
    options.device_label = args.label.clone();
    let output = scan(&options, &signatures).await?;
    let body = json!({"source_id": output.source_id, "snapshot": output.snapshot});
    if args.run == ScanRun::DryRun {
        // The exact request body; nothing has been sent.
        return crate::print_json(&body);
    }
    let watching = matches!(args.run, ScanRun::Watch | ScanRun::Install);
    let sent = match api
        .post("/api/v1/tally/local-host/snapshots", Some(&body))
        .await
    {
        Ok(response) => {
            crate::session::write_private(
                &dir.join("local-host-last-upload.json"),
                &serde_json::to_vec_pretty(
                    &json!({"sent_at": Utc::now(), "origin": origin, "request": body, "response": response}),
                )?,
            )?;
            if args.run == ScanRun::Json {
                return crate::print_json(
                    &json!({"snapshot": output.snapshot, "response": response}),
                );
            }
            print_summary(
                &output.snapshot,
                &signatures,
                origin,
                started.elapsed().as_secs_f32(),
                &response,
            )?;
            Some(output.snapshot.clone())
        }
        // A watcher with a credential retries; anything else reports the failure.
        Err(error)
            if watching
                && credential.is_some()
                && crate::client::status_of(&error) != Some(reqwest::StatusCode::UNAUTHORIZED) =>
        {
            eprintln!("{error:#}; retrying in {}s", args.interval.as_secs());
            None
        }
        Err(error) => return Err(error.context("Send scan results to Tally")),
    };
    if !watching {
        return Ok(());
    }
    let credential = if let Some(credential) = credential.take() {
        credential
    } else {
        let minted = Credential::mint(&api, origin, output.source_id, &output.snapshot).await?;
        api.set_credential(&minted.token)?;
        minted
    };
    if args.run == ScanRun::Install {
        println!(
            "{}",
            crate::watch::install(origin, args.ca_cert.as_deref(), args.interval)?
        );
        return Ok(());
    }
    println!(
        "Watching for changes every {}s; press Ctrl-C to stop. `tally scan --install` keeps watching in the background.",
        args.interval.as_secs()
    );
    Watch {
        api: &api,
        origin,
        options,
        signatures,
        interval: args.interval,
        sent,
    }
    .run(credential.source_id)
    .await
}

/// The scan that happens without being asked for: the first time this computer signs in to a
/// server (`tally login`, or `tally tui` with a saved session), scan it once so there is data
/// to show. It still asks for the one-time agreement before reading anything, never runs
/// without a terminal, and never fails the caller. It runs once per server and computer;
/// `tally scan` does it again, and `TALLY_NO_AUTO_SCAN=1` (or `tally login --no-scan`) turns it
/// off.
pub(crate) async fn first_scan(
    api: Api,
    origin: &str,
    session_file: &Path,
    ca_cert: Option<PathBuf>,
) {
    let off = std::env::var_os("TALLY_NO_AUTO_SCAN").is_some_and(|v| !v.is_empty() && v != "0");
    if off || !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return;
    }
    let Ok(dir) = state_dir() else { return };
    let marker = dir.join(format!(
        "first-scan-{}",
        origin
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect::<String>()
    ));
    if marker.exists() || Credential::load(origin).ok().flatten().is_some() {
        return;
    }
    eprintln!("\n  Finding AI on this computer, so there is something to see.");
    let args = ScanArgs {
        run: ScanRun::Once,
        label: None,
        yes: false,
        interval: Duration::from_secs(60),
        ca_cert,
    };
    match run(api, origin, session_file, args).await {
        Ok(()) => {
            let _ = crate::session::write_private(&marker, b"done\n");
            eprintln!("  Run `tally scan --install` to keep this computer up to date.");
        }
        Err(error) => eprintln!(
            "  Skipped the first scan: {error:#}\n  Run `tally scan` to try again, or set TALLY_NO_AUTO_SCAN=1 to turn this off."
        ),
    }
}

/// Findings grouped under the headings the summary prints, in order.
pub(crate) fn sections(
    snapshot: &LocalHostSnapshot,
    signatures: &LocalHostSignatures,
) -> [(&'static str, Vec<String>); 5] {
    let product = |id: &str| {
        signatures
            .browser_products
            .iter()
            .find(|p| p.product_id == id)
            .map_or_else(|| id.to_owned(), |p| p.name.clone())
    };
    let mut browser = Vec::new();
    let mut apps = Vec::new();
    let mut running = Vec::new();
    let mut models = Vec::new();
    let mut mcp = Vec::new();
    for record in &snapshot.records {
        match record {
            LocalHostRecord::BrowserAiUse {
                product_id,
                browser: family,
                last_active_day,
                active_days_30,
            } => browser.push(format!(
                "{:<22} {:<9} {}",
                product(product_id),
                format!("{family:?}"),
                if *active_days_30 > 0 {
                    format!("used on {active_days_30} of the last 30 days, last {last_active_day}")
                } else {
                    format!("last used {last_active_day}")
                }
            )),
            LocalHostRecord::InstalledApplication { name, version, .. } => apps.push(format!(
                "{name}{}",
                version
                    .as_deref()
                    .map(|v| format!(" {v}"))
                    .unwrap_or_default()
            )),
            LocalHostRecord::Extension {
                host, extension_id, ..
            } => apps.push(format!("{extension_id} ({} extension)", host.label())),
            LocalHostRecord::RunningProcess { name, .. } => running.push(name.clone()),
            LocalHostRecord::ModelServer {
                fingerprint_id,
                port,
                models: list,
                loaded_models,
            } => {
                let server = signatures
                    .model_servers
                    .iter()
                    .find(|s| &s.fingerprint_id == fingerprint_id && s.port == *port)
                    .map_or("Model server", |s| s.name.as_str());
                running.push(format!("{server} server on 127.0.0.1:{port}"));
                for model in list {
                    if loaded_models.contains(model) {
                        running.push(format!("{model} (loaded in {server})"));
                    } else {
                        models.push(format!("{model} (available in {server})"));
                    }
                }
            }
            LocalHostRecord::ModelArtifact { store, model } => {
                models.push(format!("{model} ({} files)", store.label()));
            }
            LocalHostRecord::McpServer {
                client,
                server_name,
                package,
                remote_host,
                ..
            } => mcp.push(format!(
                "{server_name} in {client:?}{}",
                package
                    .as_deref()
                    .or(remote_host.as_ref().map(tally_core::Hostname::as_str))
                    .map(|v| format!(" · {v}"))
                    .unwrap_or_default()
            )),
        }
    }
    // Only what was seen running is listed as running; installed apps and model files are not.
    [
        ("Running now", running),
        ("AI in the browser (last 90 days)", browser),
        ("Installed AI apps and extensions", apps),
        ("Models on disk", models),
        ("MCP servers configured", mcp),
    ]
}

/// Collectors that could not read everything, e.g. "browser history (safari): access denied".
fn gaps(snapshot: &LocalHostSnapshot) -> Vec<String> {
    snapshot
        .collectors
        .iter()
        .filter(|c| c.status != SnapshotCollectionStatus::Complete)
        .map(|c| {
            format!(
                "{}{}: {}",
                serde_json::to_value(c.kind)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default()
                    .replace('_', " "),
                c.scope
                    .as_deref()
                    .map(|s| format!(" ({s})"))
                    .unwrap_or_default(),
                match c.status {
                    SnapshotCollectionStatus::AccessDenied => "access denied",
                    SnapshotCollectionStatus::Unsupported => "unsupported",
                    SnapshotCollectionStatus::NotCollected => "not collected",
                    _ => "incomplete",
                }
            )
        })
        .collect()
}

/// How to let the scan read what the OS refused, when it refused something.
fn permission_hint(snapshot: &LocalHostSnapshot) -> Option<&'static str> {
    let denied = snapshot
        .collectors
        .iter()
        .any(|c| c.status == SnapshotCollectionStatus::AccessDenied);
    match (denied, snapshot.device.os) {
        (true, tally_core::LocalHostOs::Macos) => Some(
            "macOS did not allow some reads. Give the app you run this from (for example Terminal) \
             Full Disk Access in System Settings > Privacy & Security > Full Disk Access, then \
             run `tallyd cli scan` again.",
        ),
        (true, _) => Some("Some files could not be read by this account."),
        _ => None,
    }
}

fn print_summary(
    snapshot: &LocalHostSnapshot,
    signatures: &LocalHostSignatures,
    origin: &str,
    seconds: f32,
    response: &Value,
) -> Result<()> {
    let mut out = std::io::stdout().lock();
    writeln!(
        out,
        "\nScanned {} ({}) in {seconds:.1}s\n",
        snapshot.device.label, snapshot.account.name
    )?;
    for (title, lines) in sections(snapshot, signatures) {
        if lines.is_empty() {
            continue;
        }
        writeln!(out, "{title}")?;
        for line in lines {
            writeln!(out, "  {line}")?;
        }
        writeln!(out)?;
    }
    if snapshot.records.is_empty() {
        writeln!(out, "No AI found on this computer for this account.\n")?;
    }
    let gaps = gaps(snapshot);
    if !gaps.is_empty() {
        writeln!(out, "Not fully covered: {}\n", gaps.join("; "))?;
        if let Some(hint) = permission_hint(snapshot) {
            writeln!(out, "{hint}\n")?;
        }
    }
    writeln!(
        out,
        "Sent {} records to {origin} ({}). Open {origin}/ to explore.",
        snapshot.records.len(),
        response["status"].as_str().unwrap_or("accepted"),
    )?;
    Ok(())
}

#[cfg(test)]
mod consent_tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tally-consent-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        // The state folder must be private, as it is for a real user.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        dir
    }

    fn yes() -> ScanArgs {
        ScanArgs {
            yes: true,
            ..ScanArgs::default()
        }
    }

    fn origins(dir: &Path) -> Vec<String> {
        let consent: Consent =
            serde_json::from_slice(&std::fs::read(dir.join("local-host-consent.json")).unwrap())
                .unwrap();
        consent.origins
    }

    #[test]
    fn agreement_is_recorded_per_server() {
        let dir = temp_dir("per-server");
        ensure_consent(&yes(), &dir, "https://localhost:2357").unwrap();
        ensure_consent(&yes(), &dir, "https://localhost:2358").unwrap();
        assert_eq!(
            origins(&dir),
            ["https://localhost:2357", "https://localhost:2358"]
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_agreement_for_one_server_does_not_cover_another() {
        let dir = temp_dir("not-covered");
        ensure_consent(&yes(), &dir, "https://localhost:2357").unwrap();
        // Without --yes and without a terminal, a server with no agreement must refuse
        // instead of reading the computer.
        let refused = ensure_consent(&ScanArgs::default(), &dir, "https://localhost:2358");
        assert!(refused.is_err());
        // The server that was agreed to is still fine, and nothing was added for the other.
        ensure_consent(&ScanArgs::default(), &dir, "https://localhost:2357").unwrap();
        assert_eq!(origins(&dir), ["https://localhost:2357"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_older_consent_file_without_servers_asks_again() {
        let dir = temp_dir("older");
        std::fs::write(
            dir.join("local-host-consent.json"),
            format!(
                r#"{{"agreed_at":"2026-11-23T00:00:00Z","contract_version":"{}"}}"#,
                tally_core::LOCAL_HOST_CONTRACT_VERSION
            ),
        )
        .unwrap();
        assert!(ensure_consent(&ScanArgs::default(), &dir, "https://localhost:2357").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
