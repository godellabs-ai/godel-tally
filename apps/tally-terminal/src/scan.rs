//! `tally scan`: finds AI on this computer and sends the result to Tally.
//!
//! Nothing is read before the person agrees once on this computer. The exact bytes sent are
//! shown by `--dry-run` and kept as a private local receipt after every upload.
use std::{
    io::{IsTerminal, Write},
    path::{Path, PathBuf},
    time::Instant,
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

use crate::client::Api;

#[derive(Debug, Clone, Default)]
pub(crate) struct ScanArgs {
    pub dry_run: bool,
    pub json: bool,
    pub label: Option<String>,
    pub yes: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Consent {
    agreed_at: DateTime<Utc>,
    contract_version: String,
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

fn ensure_consent(args: &ScanArgs, dir: &Path) -> Result<()> {
    let path = dir.join("local-host-consent.json");
    if std::fs::read(&path)
        .ok()
        .and_then(|bytes| serde_json::from_slice::<Consent>(&bytes).ok())
        .is_some_and(|consent| consent.contract_version == tally_core::LOCAL_HOST_CONTRACT_VERSION)
    {
        return Ok(());
    }
    if !args.yes {
        ensure!(
            std::io::stdin().is_terminal(),
            "Scanning needs your agreement once. Run `tally scan` in a terminal, or pass --yes"
        );
        eprintln!("{CONSENT_TEXT}\n");
        let answer = crate::prompt("Scan this computer for AI? [Y/n] ")?;
        ensure!(
            answer.is_empty()
                || answer.eq_ignore_ascii_case("y")
                || answer.eq_ignore_ascii_case("yes"),
            "Nothing was read. Run `tally scan` again if you change your mind"
        );
    }
    let consent = Consent {
        agreed_at: Utc::now(),
        contract_version: tally_core::LOCAL_HOST_CONTRACT_VERSION.into(),
    };
    crate::session::write_private(&path, &serde_json::to_vec_pretty(&consent)?)
}

pub(crate) async fn run(api: &Api, origin: &str, args: ScanArgs) -> Result<()> {
    let dir = state_dir()?;
    ensure_consent(&args, &dir)?;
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
    if args.dry_run {
        // The exact request body; nothing has been sent.
        return crate::print_json(&body);
    }
    let response = api
        .post("/api/v1/tally/local-host/snapshots", Some(&body))
        .await
        .context("Send scan results to Tally")?;
    crate::session::write_private(
        &dir.join("local-host-last-upload.json"),
        &serde_json::to_vec_pretty(
            &json!({"sent_at": Utc::now(), "origin": origin, "request": body, "response": response}),
        )?,
    )?;
    if args.json {
        return crate::print_json(&json!({"snapshot": output.snapshot, "response": response}));
    }
    print_summary(
        &output.snapshot,
        &signatures,
        origin,
        started.elapsed().as_secs_f32(),
        &response,
    )
}

/// Findings grouped under the headings the summary prints, in order.
fn sections(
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
    }
    writeln!(
        out,
        "Sent {} records to {origin} ({}). Open {origin}/ to explore.",
        snapshot.records.len(),
        response["status"].as_str().unwrap_or("accepted"),
    )?;
    Ok(())
}
