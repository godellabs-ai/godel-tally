//! `tally scan` keeps watching after the first scan. It rescans on an interval and sends a
//! snapshot only when what it finds changes, and a heartbeat otherwise, using a credential
//! bound to this computer so it does not depend on a 12-hour login.
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use chrono::Utc;
use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use tally_core::{LocalHostScanMode, LocalHostSignatures, LocalHostSnapshot};
use tally_host_sensor::{ScanOptions, scan};
use uuid::Uuid;

use crate::client::{Api, status_of};

const SIGNATURE_REFRESH: Duration = Duration::from_secs(3600);

/// This computer's upload credential for one Tally server, kept in a private file.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Credential {
    origin: String,
    pub source_id: Uuid,
    pub token: String,
}

impl Credential {
    fn path(origin: &str) -> Result<PathBuf> {
        Ok(crate::scan::state_dir()?.join(format!(
            "local-host-{}.json",
            hex::encode(Sha256::digest(origin.as_bytes()))
        )))
    }

    pub fn load(origin: &str) -> Result<Option<Self>> {
        let path = Self::path(origin)?;
        if std::fs::symlink_metadata(&path).is_err() {
            return Ok(None);
        }
        let credential: Self = serde_json::from_slice(&crate::session::read_private(&path)?)
            .context("Invalid computer credential file")?;
        Ok((credential.origin == origin).then_some(credential))
    }

    fn remove(origin: &str) -> Result<()> {
        let path = Self::path(origin)?;
        if std::fs::symlink_metadata(&path).is_ok() {
            std::fs::remove_file(path)?;
        }
        Ok(())
    }

    /// Asks the server for this computer's credential using the person's login. The device key
    /// and account prove it is this computer: they hash to `source_id`.
    pub async fn mint(
        api: &Api,
        origin: &str,
        source_id: Uuid,
        snapshot: &LocalHostSnapshot,
    ) -> Result<Self> {
        let minted = api
            .post(
                "/api/v1/auth/local-host/credentials",
                Some(&json!({
                    "source_id": source_id,
                    "device_key": snapshot.device.device_key,
                    "account": snapshot.account.name,
                })),
            )
            .await
            .context("Get a credential for this computer")?;
        let credential = Self {
            origin: origin.to_owned(),
            source_id,
            token: minted["token"]
                .as_str()
                .context("Tally did not return a credential")?
                .to_owned(),
        };
        crate::session::write_private(
            &Self::path(origin)?,
            &serde_json::to_vec_pretty(&credential)?,
        )?;
        Ok(credential)
    }
}

/// Lines added and removed between two scans, under the summary's headings.
fn changes(
    before: &LocalHostSnapshot,
    after: &LocalHostSnapshot,
    signatures: &LocalHostSignatures,
) -> Vec<String> {
    let old = crate::scan::sections(before, signatures);
    let new = crate::scan::sections(after, signatures);
    let mut lines = Vec::new();
    for ((title, was), (_, now)) in old.iter().zip(new.iter()) {
        lines.extend(
            now.iter()
                .filter(|l| !was.contains(l))
                .map(|l| format!("+ {title}: {l}")),
        );
        lines.extend(
            was.iter()
                .filter(|l| !now.contains(l))
                .map(|l| format!("- {title}: {l}")),
        );
    }
    lines
}

fn stamp() -> String {
    Utc::now().format("%H:%M:%S").to_string()
}

pub(crate) struct Watch<'a> {
    pub api: &'a Api,
    pub origin: &'a str,
    pub options: ScanOptions,
    pub signatures: LocalHostSignatures,
    pub interval: Duration,
    /// The last snapshot the server accepted, if any.
    pub sent: Option<LocalHostSnapshot>,
}

impl Watch<'_> {
    /// Runs until this computer's credential is revoked. Network and server errors are retried
    /// at the next interval; a snapshot that failed to send is sent again.
    pub async fn run(mut self, source_id: Uuid) -> Result<()> {
        self.options.mode = LocalHostScanMode::Live;
        let mut signatures_at = Instant::now();
        let mut paused = false;
        let mut first = self.sent.is_none();
        loop {
            if !first {
                tokio::time::sleep(self.interval).await;
            }
            first = false;
            if signatures_at.elapsed() >= SIGNATURE_REFRESH
                && let Ok(value) = self
                    .api
                    .get("/api/v1/tally/local-host/signatures", &[])
                    .await
                && let Ok(signatures) = serde_json::from_value(value)
            {
                self.signatures = signatures;
                signatures_at = Instant::now();
            }
            self.options.now = Utc::now();
            let output = match scan(&self.options, &self.signatures).await {
                Ok(output) => output,
                Err(error) => {
                    eprintln!("{} Scan failed: {error:#}", stamp());
                    continue;
                }
            };
            let changed = self
                .sent
                .as_ref()
                .is_none_or(|sent| sent.findings_key() != output.snapshot.findings_key());
            let result = if changed && !paused {
                self.api
                    .post(
                        "/api/v1/tally/local-host/snapshots",
                        Some(&json!({"source_id": source_id, "snapshot": output.snapshot})),
                    )
                    .await
            } else {
                self.api
                    .post(
                        "/api/v1/tally/local-host/heartbeat",
                        Some(&json!({"source_id": source_id})),
                    )
                    .await
            };
            match result {
                Ok(response) if changed && !paused => {
                    let lines = self.sent.as_ref().map_or_else(
                        || {
                            let count = output.snapshot.records.len();
                            vec![format!(
                                "Sent {count} record{}",
                                if count == 1 { "" } else { "s" }
                            )]
                        },
                        |sent| changes(sent, &output.snapshot, &self.signatures),
                    );
                    for line in lines {
                        println!("{} {line}", stamp());
                    }
                    let _ = response;
                    self.sent = Some(output.snapshot);
                }
                Ok(response) => {
                    let now_paused = response["status"] == "paused";
                    if now_paused != paused {
                        println!(
                            "{} {}",
                            stamp(),
                            if now_paused {
                                "Paused in Tally; changes are not sent until it is resumed"
                            } else {
                                "Resumed in Tally"
                            }
                        );
                    }
                    paused = now_paused;
                }
                Err(error) if status_of(&error) == Some(StatusCode::UNAUTHORIZED) => {
                    Credential::remove(self.origin)?;
                    println!(
                        "{} Scanning this computer was stopped in Tally; its credential was removed here.",
                        stamp()
                    );
                    return Ok(());
                }
                Err(error) => eprintln!("{} {error:#}; retrying", stamp()),
            }
        }
    }
}

/// The background service: a systemd user unit on Linux, a `LaunchAgent` on macOS. It runs
/// `tally scan --watch` with this computer's credential.
pub(crate) fn install(origin: &str, ca_cert: Option<&Path>, interval: Duration) -> Result<String> {
    let exe = command_path(std::env::current_exe().context("Locate this program")?);
    let mut args = vec![exe.display().to_string(), "--url".into(), origin.to_owned()];
    if let Some(ca) = ca_cert {
        args.extend([
            "--ca-cert".into(),
            std::path::absolute(ca)?.display().to_string(),
        ]);
    }
    args.extend([
        "scan".into(),
        "--watch".into(),
        "--yes".into(),
        "--interval".into(),
        interval.as_secs().to_string(),
    ]);
    let state = std::env::var_os("XDG_STATE_HOME").map(PathBuf::from);
    match tally_host_sensor::current_os() {
        Some(tally_core::LocalHostOs::Linux) => linux::install(&args, state.as_deref()),
        Some(tally_core::LocalHostOs::Macos) => macos::install(&args, state.as_deref()),
        _ => bail!("Background scanning is available on Linux and macOS"),
    }
}

/// The path the service starts. An installed Tally is one program, `tallyd`, that is the command
/// line when started as `tally`; the installer puts a `tally` link beside it. The operating
/// system reports the link's target, so use that link to start the command line, not the server.
fn command_path(exe: PathBuf) -> PathBuf {
    let link = exe.with_file_name("tally");
    if exe.file_stem().is_some_and(|name| name == "tallyd") && link.exists() {
        link
    } else {
        exe
    }
}

pub(crate) fn uninstall() -> Result<String> {
    match tally_host_sensor::current_os() {
        Some(tally_core::LocalHostOs::Linux) => linux::uninstall(),
        Some(tally_core::LocalHostOs::Macos) => macos::uninstall(),
        _ => bail!("Background scanning is available on Linux and macOS"),
    }
}

fn home() -> Result<PathBuf> {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .filter(|home| home.is_absolute())
        .context("Set HOME")
}

/// Runs a clean-up step whose failure only means there was nothing to clean up, so its
/// output (launchctl's "Boot-out failed: 3: No such process", say) is not shown.
fn run_quietly(program: &str, args: &[&str]) {
    let _ = std::process::Command::new(program)
        .args(args)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

fn run(program: &str, args: &[&str]) -> Result<()> {
    let status = std::process::Command::new(program)
        .args(args)
        .status()
        .with_context(|| format!("Run {program}"))?;
    anyhow::ensure!(status.success(), "{program} {} failed", args.join(" "));
    Ok(())
}

mod linux {
    use super::{Path, PathBuf, Result, home, run, run_quietly};

    const UNIT: &str = "tally-scan.service";

    fn unit_path() -> Result<PathBuf> {
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|p| p.is_absolute())
            .map_or_else(|| home().map(|h| h.join(".config")), Ok)?;
        Ok(config.join("systemd/user").join(UNIT))
    }

    /// systemd splits `ExecStart` on spaces and expands `%` and `$`; quote each argument.
    fn quote(arg: &str) -> String {
        format!(
            "\"{}\"",
            arg.replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('%', "%%")
                .replace('$', "$$")
        )
    }

    pub(super) fn unit(args: &[String], state: Option<&Path>) -> String {
        let exec = args.iter().map(|a| quote(a)).collect::<Vec<_>>().join(" ");
        let environment = state
            .map(|s| {
                format!(
                    "Environment={}\n",
                    quote(&format!("XDG_STATE_HOME={}", s.display()))
                )
            })
            .unwrap_or_default();
        format!(
            "[Unit]\nDescription=Tally: find AI on this computer\nAfter=network-online.target\n\n[Service]\nExecStart={exec}\n{environment}Restart=on-failure\nRestartSec=60\n\n[Install]\nWantedBy=default.target\n"
        )
    }

    pub(super) fn install(args: &[String], state: Option<&Path>) -> Result<String> {
        let path = unit_path()?;
        std::fs::create_dir_all(path.parent().unwrap_or(Path::new("/")))?;
        std::fs::write(&path, unit(args, state))?;
        run("systemctl", &["--user", "daemon-reload"])?;
        run("systemctl", &["--user", "enable", "--now", UNIT])?;
        Ok(format!(
            "Installed {} and started it. Logs: journalctl --user -u {UNIT}. To keep it running while you are logged out: loginctl enable-linger",
            path.display()
        ))
    }

    pub(super) fn uninstall() -> Result<String> {
        let path = unit_path()?;
        run_quietly("systemctl", &["--user", "disable", "--now", UNIT]);
        if !path.exists() {
            return Ok("The background scan is not installed; nothing to remove.".to_owned());
        }
        std::fs::remove_file(&path)?;
        run_quietly("systemctl", &["--user", "daemon-reload"]);
        Ok(format!("Removed {}", path.display()))
    }
}

mod macos {
    use super::{Path, PathBuf, Result, home, run, run_quietly};

    const LABEL: &str = "ai.godel.tally-scan";

    fn plist_path() -> Result<PathBuf> {
        Ok(home()?
            .join("Library/LaunchAgents")
            .join(format!("{LABEL}.plist")))
    }

    fn domain() -> Result<String> {
        let output = std::process::Command::new("id").arg("-u").output()?;
        Ok(format!(
            "gui/{}",
            String::from_utf8_lossy(&output.stdout).trim()
        ))
    }

    pub(super) fn plist(args: &[String], state: Option<&Path>, log: &Path) -> Result<Vec<u8>> {
        let mut agent = plist::Dictionary::new();
        agent.insert("Label".into(), LABEL.into());
        agent.insert(
            "ProgramArguments".into(),
            plist::Value::Array(args.iter().map(|a| a.clone().into()).collect()),
        );
        if let Some(state) = state {
            let mut environment = plist::Dictionary::new();
            environment.insert("XDG_STATE_HOME".into(), state.display().to_string().into());
            agent.insert("EnvironmentVariables".into(), environment.into());
        }
        agent.insert("RunAtLoad".into(), true.into());
        // Restart after a failure, not after the watcher stops because it was revoked.
        let mut keep_alive = plist::Dictionary::new();
        keep_alive.insert("SuccessfulExit".into(), false.into());
        agent.insert("KeepAlive".into(), keep_alive.into());
        agent.insert("ThrottleInterval".into(), 60.into());
        agent.insert("StandardOutPath".into(), log.display().to_string().into());
        agent.insert("StandardErrorPath".into(), log.display().to_string().into());
        let mut bytes = Vec::new();
        plist::Value::Dictionary(agent).to_writer_xml(&mut bytes)?;
        Ok(bytes)
    }

    pub(super) fn install(args: &[String], state: Option<&Path>) -> Result<String> {
        let path = plist_path()?;
        let log = home()?.join("Library/Logs/tally-scan.log");
        std::fs::create_dir_all(path.parent().unwrap_or(Path::new("/")))?;
        std::fs::create_dir_all(log.parent().unwrap_or(Path::new("/")))?;
        let domain = domain()?;
        run_quietly("launchctl", &["bootout", &format!("{domain}/{LABEL}")]);
        std::fs::write(&path, plist(args, state, &log)?)?;
        run(
            "launchctl",
            &["bootstrap", &domain, &path.display().to_string()],
        )?;
        Ok(format!(
            "Installed {} and started it. Logs: {}",
            path.display(),
            log.display()
        ))
    }

    pub(super) fn uninstall() -> Result<String> {
        let path = plist_path()?;
        run_quietly("launchctl", &["bootout", &format!("{}/{LABEL}", domain()?)]);
        if !path.exists() {
            return Ok("The background scan is not installed; nothing to remove.".to_owned());
        }
        std::fs::remove_file(&path)?;
        Ok(format!("Removed {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    #[test]
    fn an_installed_tallyd_starts_the_service_through_its_tally_link() {
        let dir = tempfile::tempdir().unwrap();
        let tallyd = dir.path().join("tallyd");
        std::fs::write(&tallyd, "").unwrap();
        // No link yet: keep the program itself.
        assert_eq!(command_path(tallyd.clone()), tallyd);
        std::fs::write(dir.path().join("tally"), "").unwrap();
        assert_eq!(command_path(tallyd), dir.path().join("tally"));
        // The standalone client is already `tally`.
        let standalone = PathBuf::from("/opt/bin/tally");
        assert_eq!(command_path(standalone.clone()), standalone);
    }

    #[test]
    fn the_systemd_unit_quotes_arguments_and_escapes_specifiers() {
        let unit = linux::unit(
            &[
                "/opt/my tally/tally".into(),
                "--url".into(),
                "https://t.example/".into(),
                "100%".into(),
            ],
            Some(Path::new("/home/a/state")),
        );
        assert!(
            unit.contains(
                r#"ExecStart="/opt/my tally/tally" "--url" "https://t.example/" "100%%""#
            )
        );
        assert!(unit.contains(r#"Environment="XDG_STATE_HOME=/home/a/state""#));
        assert!(unit.contains("Restart=on-failure"));
    }

    #[test]
    fn the_launch_agent_restarts_only_after_a_failure() {
        let bytes = macos::plist(
            &["/Users/a/tally".into(), "scan".into()],
            None,
            Path::new("/Users/a/Library/Logs/tally-scan.log"),
        )
        .unwrap();
        let value = plist::Value::from_reader_xml(bytes.as_slice()).unwrap();
        let agent = value.as_dictionary().unwrap();
        assert_eq!(
            agent["KeepAlive"].as_dictionary().unwrap()["SuccessfulExit"].as_boolean(),
            Some(false)
        );
        assert_eq!(agent["ProgramArguments"].as_array().unwrap().len(), 2);
    }

    #[test]
    fn changes_list_what_started_and_stopped() {
        let snapshot = |names: &[&str]| -> LocalHostSnapshot {
            serde_json::from_value(json!({
                "contract_version": "local-host/1",
                "run_id": Uuid::nil(),
                "collected_at": "2026-11-12T10:00:00Z",
                "mode": "live",
                "device": {"device_key": format!("lh1_{}", "ab".repeat(32)), "label": "Laptop", "os": "linux", "os_version": "24.04"},
                "account": {"name": "jdoe", "kind": "person"},
                "signature_versions": {"registry": "r", "software": "s", "process": "p"},
                "collectors": [],
                "records": names.iter().map(|n| json!({"type": "running_process", "kind": "agent", "name": n})).collect::<Vec<Value>>()
            }))
            .unwrap()
        };
        let signatures: LocalHostSignatures = serde_json::from_value(json!({
            "contract_version": "local-host/1",
            "device_salt": "00",
            "source_namespace": Uuid::nil(),
            "signature_versions": {"registry": "r", "software": "s", "process": "p"},
            "browser_products": [], "applications": [], "extensions": [], "processes": [], "model_servers": []
        }))
        .unwrap();
        let before = snapshot(&["Claude Code", "Codex"]);
        let after = snapshot(&["Claude Code", "Cursor"]);
        assert_eq!(
            changes(&before, &after, &signatures),
            ["+ Running now: Cursor", "- Running now: Codex"]
        );
        assert_ne!(before.findings_key(), after.findings_key());
        let processes = |examined: u32| {
            serde_json::from_value(json!([{"kind": "processes", "scope": null, "status": "complete", "examined": examined}]))
                .unwrap()
        };
        let mut earlier = before.clone();
        earlier.collectors = processes(398);
        let mut later = before.clone();
        later.run_id = Uuid::from_u128(1);
        later.collectors = processes(412);
        assert_eq!(
            earlier.findings_key(),
            later.findings_key(),
            "a new run or a different process count is not a change"
        );
    }
}
