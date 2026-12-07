//! `start`, `stop` and `restart`: control the Tally this computer's installer set up, so nobody
//! has to remember `systemctl --user …` or the `launchctl` incantations.
//!
//! The installer registers one background service per installation: a `systemd` user unit
//! `tally-server[-hHASH].service` on Linux, a `LaunchAgent` `ai.godel.tally.server[-hHASH]` on
//! macOS. This module finds that service, drives it with the platform's own tool, and (for
//! `start`) waits until the server answers its readiness check.
//!
//! It never guesses: a container, a manual-start or a source-checkout install is named and the
//! exact command is printed instead of being run.

use std::{
    path::{Path, PathBuf},
    process::{Command as Process, Stdio},
    time::Duration,
};

use anyhow::{Result, bail};
use serde_json::{Value, json};

use crate::{client, config, output::Out};

/// What the user asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Action {
    Start,
    Stop,
    Restart,
}

impl Action {
    fn word(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
        }
    }
}

/// The platform's service manager.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Systemd,
    Launchd,
}

/// A service the installer registered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Service {
    pub kind: Kind,
    /// The unit name (`tally-server.service`) or the launchd label (`ai.godel.tally.server`).
    pub name: String,
    /// The `LaunchAgent` file, which `launchctl bootstrap` needs.
    pub plist: Option<PathBuf>,
    /// `TALLY_URL` from the installation's settings, when it can be read.
    pub url: Option<String>,
    /// Where to look when it does not start.
    pub log_hint: String,
}

/// What this computer has.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Found {
    Service(Service),
    /// Installed with `--no-service`: started by hand with this script.
    Manual {
        script: PathBuf,
    },
    /// The folder holds Tally's compose file.
    Container {
        dir: PathBuf,
    },
    Nothing,
    Unsupported(&'static str),
}

/// The running state of a service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum State {
    Running,
    /// Starting up, or between automatic restarts.
    Starting,
    Stopped,
    Failed,
}

impl State {
    pub fn word(self) -> &'static str {
        match self {
            Self::Running => "running",
            Self::Starting => "starting",
            Self::Stopped => "stopped",
            Self::Failed => "failed",
        }
    }
}

/// Where an installation can be, read from the environment once so discovery can be tested.
#[derive(Debug, Default, Clone)]
pub(crate) struct Places {
    pub os: &'static str,
    pub home: Option<PathBuf>,
    /// `TALLY_HOME`: selects an installation when several exist.
    pub tally_home: Option<PathBuf>,
    pub xdg_config: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
}

impl Places {
    pub fn detect() -> Self {
        let var = |name: &str| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        Self {
            os: std::env::consts::OS,
            home: var("HOME"),
            tally_home: var("TALLY_HOME"),
            xdg_config: var("XDG_CONFIG_HOME"),
            cwd: std::env::current_dir().ok(),
        }
    }

    fn install_home(&self) -> Option<PathBuf> {
        self.tally_home
            .clone()
            .or_else(|| self.home.as_ref().map(|home| home.join(".godel-tally")))
    }

    fn config_dir(&self) -> Option<PathBuf> {
        self.xdg_config
            .clone()
            .or_else(|| self.home.as_ref().map(|home| home.join(".config")))
    }

    /// The installation's `tally.env`, in the new place or (older installs) the legacy one.
    fn env_file(&self) -> Option<PathBuf> {
        let current = self.install_home()?.join("config/tally.env");
        if current.is_file() {
            return Some(current);
        }
        let legacy = self.config_dir()?.join("godel-tally/tally.env");
        legacy.is_file().then_some(legacy)
    }

    pub(crate) fn setting(&self, key: &str) -> Option<String> {
        let text = std::fs::read_to_string(self.env_file()?).ok()?;
        text.lines().find_map(|line| {
            let (name, value) = line.split_once('=')?;
            (name == key).then(|| value.trim().to_owned())
        })
    }
}

/// `""` or the `-h` + 8 hex digits the installer derives from a custom `TALLY_HOME`.
fn valid_suffix(suffix: &str) -> bool {
    suffix.is_empty()
        || suffix
            .strip_prefix("-h")
            .is_some_and(|hash| hash.len() == 8 && hash.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Suffixes of the services found in `dir`: files named `{prefix}{suffix}{extension}`.
fn suffixes_in(dir: &Path, prefix: &str, extension: &str) -> Vec<String> {
    let mut found: Vec<String> = std::fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().into_string().ok()?;
            let suffix = name.strip_prefix(prefix)?.strip_suffix(extension)?;
            valid_suffix(suffix).then(|| suffix.to_owned())
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

/// Look for this computer's Tally.
pub(crate) fn discover(places: &Places) -> Result<Found> {
    let (kind, dir, prefix, extension) = match places.os {
        "linux" => (
            Kind::Systemd,
            places.config_dir().map(|dir| dir.join("systemd/user")),
            "tally-server",
            ".service",
        ),
        "macos" => (
            Kind::Launchd,
            places
                .home
                .as_ref()
                .map(|home| home.join("Library/LaunchAgents")),
            "ai.godel.tally.server",
            ".plist",
        ),
        "windows" => return Ok(Found::Unsupported("Windows")),
        _ => return Ok(Found::Unsupported("this operating system")),
    };
    let dir = dir.unwrap_or_default();
    let suffixes = suffixes_in(&dir, prefix, extension);
    let suffix = match suffixes.as_slice() {
        [] => None,
        [only] => Some(only.clone()),
        several => {
            // More than one installation: `TALLY_HOME` names the one, else the default one.
            let chosen = places
                .tally_home
                .as_ref()
                .and_then(|_| places.setting("TALLY_SERVICE_SUFFIX"))
                .filter(|suffix| several.contains(suffix))
                .or_else(|| several.iter().find(|s| s.is_empty()).cloned());
            match chosen {
                Some(suffix) => Some(suffix),
                None => bail!(
                    "More than one Tally is installed on this computer. Set TALLY_HOME to the one you mean, then run this again."
                ),
            }
        }
    };
    if let Some(suffix) = suffix {
        let file = format!("{prefix}{suffix}{extension}");
        let (name, plist) = match kind {
            Kind::Systemd => (file, None),
            Kind::Launchd => (format!("{prefix}{suffix}"), Some(dir.join(&file))),
        };
        let log_hint = match kind {
            Kind::Systemd => format!("journalctl --user -u {name} -n 50 --no-pager"),
            Kind::Launchd => places.install_home().map_or_else(
                || "tail -n 50 ~/.godel-tally/data/server.log".to_owned(),
                |home| format!("tail -n 50 {}", home.join("data/server.log").display()),
            ),
        };
        return Ok(Found::Service(Service {
            kind,
            name,
            plist,
            url: places.setting("TALLY_URL"),
            log_hint,
        }));
    }
    if let Some(script) = places
        .install_home()
        .map(|home| home.join("app/tally.sh"))
        .filter(|script| script.is_file())
    {
        return Ok(Found::Manual { script });
    }
    if let Some(dir) = places.cwd.as_ref().filter(|dir| {
        ["docker-compose.yml", "compose.yaml", "compose.yml"]
            .iter()
            .any(|file| {
                std::fs::read_to_string(dir.join(file))
                    .is_ok_and(|text| text.lines().any(|l| l.trim() == "name: godel-tally"))
            })
    }) {
        return Ok(Found::Container { dir: dir.clone() });
    }
    Ok(Found::Nothing)
}

/// The output of a finished program.
#[derive(Debug, Clone, Default)]
pub(crate) struct Captured {
    pub ok: bool,
    pub stdout: String,
    pub stderr: String,
}

/// Runs the platform tools. A trait so tests can see exactly which commands would run.
pub(crate) trait Runner {
    /// `None` when the program cannot be started at all (not installed).
    fn run(&self, program: &str, args: &[&str]) -> Option<Captured>;
    fn pause(&self, how_long: Duration);
}

pub(crate) struct System;

impl Runner for System {
    fn run(&self, program: &str, args: &[&str]) -> Option<Captured> {
        let output = Process::new(program)
            .args(args)
            .stdin(Stdio::null())
            .output()
            .ok()?;
        Some(Captured {
            ok: output.status.success(),
            stdout: String::from_utf8_lossy(&output.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    fn pause(&self, how_long: Duration) {
        std::thread::sleep(how_long);
    }
}

fn first_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("no details were given")
        .to_owned()
}

/// A manager that works: systemd's user manager answers, or `launchctl` exists. Returns the
/// numeric user id launchd needs.
fn check_manager(service: &Service, runner: &dyn Runner) -> Result<String> {
    match service.kind {
        Kind::Systemd => match runner.run("systemctl", &["--user", "show-environment"]) {
            Some(done) if done.ok => Ok(String::new()),
            Some(_) => bail!(
                "Cannot reach this account's service manager. Open a normal login session for this account (not through sudo or su), then try again."
            ),
            None => {
                bail!("Tally's background service needs systemd, and `systemctl` was not found.")
            }
        },
        Kind::Launchd => {
            let uid = runner
                .run("id", &["-u"])
                .filter(|done| done.ok)
                .map(|done| done.stdout.trim().to_owned())
                .filter(|uid| !uid.is_empty() && uid.bytes().all(|b| b.is_ascii_digit()));
            match uid {
                Some(uid) => Ok(uid),
                None => {
                    bail!("Could not find your user id, which macOS needs to control the service.")
                }
            }
        }
    }
}

fn target(service: &Service, uid: &str) -> String {
    format!("gui/{uid}/{}", service.name)
}

/// The current state of the service.
pub(crate) fn state(service: &Service, runner: &dyn Runner) -> Result<State> {
    let uid = check_manager(service, runner)?;
    match service.kind {
        Kind::Systemd => {
            let done = runner
                .run("systemctl", &["--user", "is-active", &service.name])
                .unwrap_or_default();
            match done.stdout.trim() {
                "active" => Ok(State::Running),
                "activating" | "reloading" => Ok(State::Starting),
                "failed" => Ok(State::Failed),
                "inactive" | "deactivating" => Ok(State::Stopped),
                other => bail!(
                    "The service manager gave an unexpected answer for {}: \"{}\".",
                    service.name,
                    if other.is_empty() { "nothing" } else { other }
                ),
            }
        }
        Kind::Launchd => {
            let done = runner
                .run("launchctl", &["print", &target(service, &uid)])
                .unwrap_or_default();
            if !done.ok {
                Ok(State::Stopped)
            } else if done.stdout.contains("state = running") {
                Ok(State::Running)
            } else {
                Ok(State::Starting)
            }
        }
    }
}

fn require(done: Option<Captured>, what: &str) -> Result<()> {
    match done {
        Some(done) if done.ok => Ok(()),
        Some(done) => bail!("Could not {what}: {}", first_line(&done.stderr)),
        None => bail!("Could not {what}: the service tool did not start."),
    }
}

fn stop_service(service: &Service, runner: &dyn Runner, uid: &str) -> Result<()> {
    match service.kind {
        Kind::Systemd => require(
            runner.run("systemctl", &["--user", "stop", &service.name]),
            "stop Tally",
        ),
        Kind::Launchd => {
            require(
                runner.run("launchctl", &["bootout", &target(service, uid)]),
                "stop Tally",
            )?;
            // launchd forgets the job a moment later; starting before then fails.
            for _ in 0..120 {
                let loaded = runner
                    .run("launchctl", &["print", &target(service, uid)])
                    .is_some_and(|done| done.ok);
                if !loaded {
                    return Ok(());
                }
                runner.pause(Duration::from_secs(1));
            }
            bail!(
                "Tally was asked to stop but is still shutting down. Wait a minute, then try again."
            )
        }
    }
}

fn start_service(service: &Service, runner: &dyn Runner, uid: &str) -> Result<()> {
    match service.kind {
        Kind::Systemd => require(
            runner.run("systemctl", &["--user", "start", &service.name]),
            "start Tally",
        ),
        Kind::Launchd => {
            let loaded = runner
                .run("launchctl", &["print", &target(service, uid)])
                .is_some_and(|done| done.ok);
            if !loaded {
                let Some(plist) = service.plist.as_ref().and_then(|p| p.to_str()) else {
                    bail!("Tally's service file was not found, so it cannot be started.");
                };
                let domain = format!("gui/{uid}");
                let mut last = None;
                for attempt in 0..10 {
                    let done = runner.run("launchctl", &["bootstrap", &domain, plist]);
                    if done.as_ref().is_some_and(|done| done.ok) {
                        last = None;
                        break;
                    }
                    last = done;
                    if attempt < 9 {
                        runner.pause(Duration::from_secs(1));
                    }
                }
                if last.is_some() {
                    require(last, "start Tally")?;
                }
            }
            require(
                runner.run("launchctl", &["kickstart", &target(service, uid)]),
                "start Tally",
            )
        }
    }
}

/// What a request did to the service, before readiness is checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Change {
    /// Nothing to do: it was already in the requested state.
    Unchanged,
    Done,
}

/// Apply `action`. Pure with respect to the service manager: only `runner` is touched.
pub(crate) fn apply(service: &Service, action: Action, runner: &dyn Runner) -> Result<Change> {
    let uid = check_manager(service, runner)?;
    let now = state(service, runner)?;
    match action {
        Action::Start => {
            if now == State::Running {
                return Ok(Change::Unchanged);
            }
            start_service(service, runner, &uid)?;
        }
        Action::Stop => {
            if now == State::Stopped {
                return Ok(Change::Unchanged);
            }
            stop_service(service, runner, &uid)?;
        }
        Action::Restart => match service.kind {
            Kind::Systemd => require(
                runner.run("systemctl", &["--user", "restart", &service.name]),
                "restart Tally",
            )?,
            Kind::Launchd => {
                if now != State::Stopped {
                    stop_service(service, runner, &uid)?;
                }
                start_service(service, runner, &uid)?;
            }
        },
    }
    Ok(Change::Done)
}

/// Linux only: a user service stops when the last login ends unless lingering is on.
pub(crate) fn lingering_off(service: &Service, runner: &dyn Runner) -> bool {
    if service.kind != Kind::Systemd {
        return false;
    }
    let Some(user) = runner
        .run("id", &["-un"])
        .filter(|done| done.ok)
        .map(|done| done.stdout.trim().to_owned())
        .filter(|user| !user.is_empty())
    else {
        return false;
    };
    runner
        .run(
            "loginctl",
            &["show-user", &user, "--property=Linger", "--value"],
        )
        .filter(|done| done.ok)
        .is_some_and(|done| done.stdout.trim() == "no")
}

/// `tally start`-style text for `sub`, matching how this program was invoked.
pub(crate) fn command(sub: &str) -> String {
    format!("{} {sub}", client::cli_name())
}

/// What to say when there is no service to control.
fn not_controllable(found: &Found, action: Action) -> anyhow::Error {
    let word = action.word();
    match found {
        Found::Unsupported(os) => anyhow::anyhow!(
            "`{} {word}` does not work on {os}. Tally's installer supports Linux and macOS; on {os}, run Tally in containers instead (see the installation guide).",
            client::cli_name()
        ),
        Found::Manual { script } => anyhow::anyhow!(
            "Tally was installed for manual startup, so there is no background service to {word}. Start it in a terminal with:\n    bash {}\nStop it with Ctrl+C in that terminal.",
            script.display()
        ),
        Found::Container { dir } => {
            let how = match action {
                Action::Start => "docker compose up -d --wait",
                Action::Stop => "docker compose stop",
                Action::Restart => "docker compose restart",
            };
            anyhow::anyhow!(
                "Tally runs in containers here. In {}, run:\n    {how}",
                dir.display()
            )
        }
        _ => anyhow::anyhow!(
            "No installed Tally was found on this computer. If Tally runs on another computer, use that computer's address (`--url https://host:port`) and run `{} start` there. To install it, see https://github.com/godellabs-ai/godel-tally#try-tally.",
            client::cli_name()
        ),
    }
}

/// How long `start` waits for the server to answer its readiness check.
const READY_SECONDS: u64 = 120;

async fn wait_until_ready(
    out: &Out,
    service: &Service,
    url: Option<String>,
    ca_cert: Option<PathBuf>,
) -> Result<config::Server> {
    // The address the installer configured beats the client's default, so a port chosen at
    // install time just works.
    let server = match (url, &service.url) {
        (Some(url), _) => config::resolve(Some(url), ca_cert),
        (None, Some(configured)) => config::resolve(Some(configured.clone()), ca_cert),
        (None, None) => config::resolve(None, ca_cert),
    };
    let origin = client::origin(&server.url)?;
    let api = client::Api::new(origin, server.ca_cert.as_deref())?;
    if !out.json {
        eprintln!("Waiting for Tally to be ready (this can take up to a minute)…");
    }
    for _ in 0..READY_SECONDS {
        if api.get("/api/v1/tally/health/ready", &[]).await.is_ok() {
            return Ok(server);
        }
        tokio::time::sleep(Duration::from_secs(1)).await;
    }
    bail!(
        "Tally was started but did not become ready within {READY_SECONDS} seconds. See why with:\n    {}",
        service.log_hint
    )
}

fn open_lines(out: &Out, server: &config::Server) -> Vec<String> {
    vec![
        format!("  {:<18}{}", "Web console", server.url),
        format!("  {:<18}{}", "Terminal console", command("tui")),
        format!("  {:<18}{}", "Command line", command("login")),
        out.dim("  Each one signs in separately."),
    ]
}

/// `tally start`, `stop` and `restart`.
pub(crate) async fn run(
    out: &Out,
    action: Action,
    url: Option<String>,
    ca_cert: Option<PathBuf>,
) -> Result<()> {
    let places = Places::detect();
    let found = discover(&places)?;
    let Found::Service(service) = found else {
        return Err(not_controllable(&found, action));
    };
    let runner = System;
    if !out.json {
        match action {
            Action::Start => eprintln!("Starting Tally…"),
            Action::Stop => {
                eprintln!("Stopping Tally and its private databases (this can take a moment)…");
            }
            Action::Restart => eprintln!("Restarting Tally…"),
        }
    }
    let change = apply(&service, action, &runner)?;
    let mut server = None;
    if action != Action::Stop {
        server = Some(wait_until_ready(out, &service, url, ca_cert).await?);
    }
    let lingering_off = action != Action::Stop && lingering_off(&service, &runner);
    let report = json!({
        "action": action.word(),
        "service": service.name,
        "changed": change == Change::Done,
        "state": if action == Action::Stop { "stopped" } else { "running" },
        "url": server.as_ref().map(|s| s.url.clone()),
    });
    out.emit(&report, |o, _| {
        let mut lines = Vec::new();
        match (action, change) {
            (Action::Stop, Change::Unchanged) => lines.push(o.ok("Tally is already stopped.")),
            (Action::Stop, Change::Done) => {
                lines.push(o.ok("Tally is stopped."));
                lines.push(format!(
                    "  The web console, `{}` and `{}` will not answer until you run `{}`.",
                    command("tui"),
                    command("login"),
                    command("start")
                ));
                lines.push(o.dim(
                    "  Your data is kept. Tally also starts by itself the next time you log in.",
                ));
            }
            (_, Change::Unchanged) => lines.push(o.ok("Tally is already running.")),
            (_, Change::Done) => lines.push(o.ok("Tally is running.")),
        }
        if let Some(server) = &server {
            lines.extend(open_lines(o, server));
        }
        if lingering_off {
            lines.push(String::new());
            lines.push(
                o.hint("  It stops when you log out. To keep it running: loginctl enable-linger"),
            );
        }
        lines.join("\n")
    })
}

/// What `status` shows: the local service, read-only. `None` when there is nothing local to
/// report (no installation, or a platform without one).
pub(crate) fn report(places: &Places, runner: &dyn Runner) -> Option<Value> {
    match discover(places).ok()? {
        Found::Service(service) => {
            let state = state(&service, runner).ok()?;
            let lingering_off = state == State::Running && lingering_off(&service, runner);
            Some(json!({
                "installed": true,
                "kind": "service",
                "name": service.name,
                "state": state.word(),
                "stops_at_logout": lingering_off,
            }))
        }
        Found::Manual { .. } => Some(json!({"installed": true, "kind": "manual"})),
        Found::Container { .. } => Some(json!({"installed": true, "kind": "container"})),
        Found::Nothing | Found::Unsupported(_) => None,
    }
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;

    use super::*;

    /// Replays canned answers by command line and records what was run.
    #[derive(Default)]
    struct Fake {
        answers: Vec<(String, Captured)>,
        ran: RefCell<Vec<String>>,
        /// `launchctl print` answers in order, then the last repeats.
        prints: RefCell<Vec<Captured>>,
    }

    fn ok(stdout: &str) -> Captured {
        Captured {
            ok: true,
            stdout: stdout.to_owned(),
            stderr: String::new(),
        }
    }

    fn failed(stderr: &str) -> Captured {
        Captured {
            ok: false,
            stdout: String::new(),
            stderr: stderr.to_owned(),
        }
    }

    impl Fake {
        fn answer(mut self, line: &str, answer: Captured) -> Self {
            self.answers.push((line.to_owned(), answer));
            self
        }
        fn ran(&self) -> Vec<String> {
            self.ran.borrow().clone()
        }
    }

    impl Runner for Fake {
        fn run(&self, program: &str, args: &[&str]) -> Option<Captured> {
            let line = format!("{program} {}", args.join(" "));
            self.ran.borrow_mut().push(line.clone());
            if program == "launchctl" && args.first() == Some(&"print") {
                let mut prints = self.prints.borrow_mut();
                if !prints.is_empty() {
                    return Some(if prints.len() > 1 {
                        prints.remove(0)
                    } else {
                        prints[0].clone()
                    });
                }
            }
            self.answers
                .iter()
                .find(|(wanted, _)| *wanted == line)
                .map(|(_, answer)| answer.clone())
        }
        fn pause(&self, _: Duration) {}
    }

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tally-service-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn touch(path: &Path, text: &str) {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }

    fn linux(home: &Path) -> Places {
        Places {
            os: "linux",
            home: Some(home.to_owned()),
            ..Places::default()
        }
    }

    fn systemd_service() -> Service {
        Service {
            kind: Kind::Systemd,
            name: "tally-server.service".into(),
            plist: None,
            url: None,
            log_hint: String::new(),
        }
    }

    fn manager_up() -> Fake {
        Fake::default().answer("systemctl --user show-environment", ok("HOME=/h"))
    }

    #[test]
    fn a_linux_installation_is_found_with_its_address() {
        let home = scratch("linux");
        touch(&home.join(".config/systemd/user/tally-server.service"), "");
        touch(
            &home.join(".godel-tally/config/tally.env"),
            "TALLY_URL=https://localhost:2400\nOTHER=1\n",
        );
        let Found::Service(service) = discover(&linux(&home)).unwrap() else {
            panic!("expected a service");
        };
        assert_eq!(service.name, "tally-server.service");
        assert_eq!(service.url.as_deref(), Some("https://localhost:2400"));
        assert!(
            service
                .log_hint
                .contains("journalctl --user -u tally-server.service")
        );
    }

    #[test]
    fn a_macos_installation_is_found_by_its_launch_agent() {
        let home = scratch("mac");
        touch(
            &home.join("Library/LaunchAgents/ai.godel.tally.server.plist"),
            "",
        );
        touch(
            &home.join("Library/LaunchAgents/ai.godel.tally.postgres.plist"),
            "",
        );
        let places = Places {
            os: "macos",
            home: Some(home.clone()),
            ..Places::default()
        };
        let Found::Service(service) = discover(&places).unwrap() else {
            panic!("expected a service");
        };
        assert_eq!(service.name, "ai.godel.tally.server");
        assert!(
            service
                .plist
                .unwrap()
                .ends_with("ai.godel.tally.server.plist")
        );
        assert!(service.log_hint.contains("data/server.log"));
    }

    #[test]
    fn unrelated_unit_names_are_not_mistaken_for_tally() {
        let home = scratch("lookalike");
        touch(
            &home.join(".config/systemd/user/tally-server-extra.service"),
            "",
        );
        touch(&home.join(".config/systemd/user/tally-scan.service"), "");
        assert_eq!(discover(&linux(&home)).unwrap(), Found::Nothing);
    }

    #[test]
    fn two_installations_need_tally_home_to_choose() {
        let home = scratch("two");
        touch(&home.join(".config/systemd/user/tally-server.service"), "");
        touch(
            &home.join(".config/systemd/user/tally-server-h0123abcd.service"),
            "",
        );
        // The default installation wins when nothing says otherwise.
        let Found::Service(default) = discover(&linux(&home)).unwrap() else {
            panic!("service");
        };
        assert_eq!(default.name, "tally-server.service");
        // TALLY_HOME picks the other one through its saved suffix.
        let other = home.join("other");
        touch(
            &other.join("config/tally.env"),
            "TALLY_SERVICE_SUFFIX=-h0123abcd\n",
        );
        let mut places = linux(&home);
        places.tally_home = Some(other);
        let Found::Service(chosen) = discover(&places).unwrap() else {
            panic!("service");
        };
        assert_eq!(chosen.name, "tally-server-h0123abcd.service");
        // Neither default nor TALLY_HOME: refuse to guess.
        std::fs::remove_file(home.join(".config/systemd/user/tally-server.service")).unwrap();
        touch(
            &home.join(".config/systemd/user/tally-server-hffffffff.service"),
            "",
        );
        let error = discover(&linux(&home)).unwrap_err().to_string();
        assert!(error.contains("TALLY_HOME"), "{error}");
    }

    #[test]
    fn installs_without_a_service_are_named_not_guessed() {
        let home = scratch("manual");
        touch(&home.join(".godel-tally/app/tally.sh"), "");
        assert!(matches!(
            discover(&linux(&home)).unwrap(),
            Found::Manual { .. }
        ));

        let compose = scratch("compose");
        touch(
            &compose.join("docker-compose.yml"),
            "name: godel-tally\nservices: {}\n",
        );
        let mut places = linux(&scratch("empty-home"));
        places.cwd = Some(compose.clone());
        assert_eq!(
            discover(&places).unwrap(),
            Found::Container { dir: compose }
        );

        // A compose file for something else is not Tally.
        let other = scratch("other-compose");
        touch(&other.join("docker-compose.yml"), "name: something-else\n");
        places.cwd = Some(other);
        assert_eq!(discover(&places).unwrap(), Found::Nothing);

        let mut windows = linux(&home);
        windows.os = "windows";
        assert!(matches!(discover(&windows).unwrap(), Found::Unsupported(_)));
    }

    #[test]
    fn starting_a_stopped_service_runs_exactly_one_start() {
        let fake = manager_up()
            .answer(
                "systemctl --user is-active tally-server.service",
                ok("inactive\n"),
            )
            .answer("systemctl --user start tally-server.service", ok(""));
        let change = apply(&systemd_service(), Action::Start, &fake).unwrap();
        assert_eq!(change, Change::Done);
        assert!(
            fake.ran()
                .contains(&"systemctl --user start tally-server.service".to_owned())
        );
    }

    #[test]
    fn starting_a_running_service_changes_nothing() {
        let fake = manager_up().answer(
            "systemctl --user is-active tally-server.service",
            ok("active\n"),
        );
        assert_eq!(
            apply(&systemd_service(), Action::Start, &fake).unwrap(),
            Change::Unchanged
        );
        assert!(
            fake.ran().iter().all(|line| !line.contains(" start ")),
            "{:?}",
            fake.ran()
        );
    }

    #[test]
    fn stopping_a_stopped_service_is_not_an_error_and_runs_no_stop() {
        let fake = manager_up().answer(
            "systemctl --user is-active tally-server.service",
            ok("inactive\n"),
        );
        assert_eq!(
            apply(&systemd_service(), Action::Stop, &fake).unwrap(),
            Change::Unchanged
        );
        assert!(fake.ran().iter().all(|line| !line.contains(" stop ")));
    }

    #[test]
    fn a_failed_service_can_be_started_again() {
        let fake = manager_up()
            .answer(
                "systemctl --user is-active tally-server.service",
                ok("failed\n"),
            )
            .answer("systemctl --user start tally-server.service", ok(""));
        assert_eq!(
            apply(&systemd_service(), Action::Start, &fake).unwrap(),
            Change::Done
        );
    }

    #[test]
    fn the_service_managers_own_complaint_is_shown() {
        let fake = manager_up()
            .answer(
                "systemctl --user is-active tally-server.service",
                ok("inactive\n"),
            )
            .answer(
                "systemctl --user start tally-server.service",
                failed("Failed to start tally-server.service: Unit is masked.\n"),
            );
        let error = apply(&systemd_service(), Action::Start, &fake)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("Could not start Tally") && error.contains("masked"),
            "{error}"
        );
    }

    #[test]
    fn no_user_manager_and_no_systemctl_get_plain_explanations() {
        let down = Fake::default().answer(
            "systemctl --user show-environment",
            failed("Failed to connect to bus"),
        );
        let error = apply(&systemd_service(), Action::Start, &down)
            .unwrap_err()
            .to_string();
        assert!(
            error.contains("service manager") && error.contains("login session"),
            "{error}"
        );
        let missing = Fake::default();
        let error = apply(&systemd_service(), Action::Start, &missing)
            .unwrap_err()
            .to_string();
        assert!(error.contains("needs systemd"), "{error}");
    }

    #[test]
    fn restart_on_linux_is_one_restart_even_when_stopped() {
        let fake = manager_up()
            .answer(
                "systemctl --user is-active tally-server.service",
                ok("inactive\n"),
            )
            .answer("systemctl --user restart tally-server.service", ok(""));
        assert_eq!(
            apply(&systemd_service(), Action::Restart, &fake).unwrap(),
            Change::Done
        );
        assert!(
            fake.ran()
                .contains(&"systemctl --user restart tally-server.service".to_owned())
        );
    }

    fn launchd_service() -> Service {
        Service {
            kind: Kind::Launchd,
            name: "ai.godel.tally.server".into(),
            plist: Some(PathBuf::from(
                "/Users/me/Library/LaunchAgents/ai.godel.tally.server.plist",
            )),
            url: None,
            log_hint: String::new(),
        }
    }

    #[test]
    fn macos_start_registers_the_agent_then_kickstarts_it() {
        let fake = Fake::default()
            .answer("id -u", ok("501\n"))
            .answer("launchctl bootstrap gui/501 /Users/me/Library/LaunchAgents/ai.godel.tally.server.plist", ok(""))
            .answer("launchctl kickstart gui/501/ai.godel.tally.server", ok(""));
        *fake.prints.borrow_mut() = vec![failed("Could not find service")];
        assert_eq!(
            apply(&launchd_service(), Action::Start, &fake).unwrap(),
            Change::Done
        );
        let ran = fake.ran();
        let bootstrap = ran
            .iter()
            .position(|l| l.starts_with("launchctl bootstrap"))
            .unwrap();
        let kick = ran
            .iter()
            .position(|l| l.starts_with("launchctl kickstart"))
            .unwrap();
        assert!(bootstrap < kick, "{ran:?}");
    }

    #[test]
    fn macos_running_agent_is_not_started_twice() {
        let fake = Fake::default().answer("id -u", ok("501\n"));
        *fake.prints.borrow_mut() = vec![ok("state = running\n")];
        assert_eq!(
            apply(&launchd_service(), Action::Start, &fake).unwrap(),
            Change::Unchanged
        );
        assert!(
            fake.ran()
                .iter()
                .all(|l| !l.contains("bootstrap") && !l.contains("kickstart"))
        );
    }

    #[test]
    fn macos_stop_waits_until_launchd_has_forgotten_the_job() {
        let fake = Fake::default()
            .answer("id -u", ok("501\n"))
            .answer("launchctl bootout gui/501/ai.godel.tally.server", ok(""));
        // running (state check), still loaded after bootout, then gone.
        *fake.prints.borrow_mut() = vec![
            ok("state = running\n"),
            ok("state = running\n"),
            failed("gone"),
        ];
        assert_eq!(
            apply(&launchd_service(), Action::Stop, &fake).unwrap(),
            Change::Done
        );
        let prints = fake
            .ran()
            .iter()
            .filter(|l| l.starts_with("launchctl print"))
            .count();
        assert_eq!(prints, 3, "{:?}", fake.ran());
    }

    #[test]
    fn macos_restart_stops_then_starts() {
        let fake = Fake::default()
            .answer("id -u", ok("501\n"))
            .answer("launchctl bootout gui/501/ai.godel.tally.server", ok(""))
            .answer("launchctl bootstrap gui/501 /Users/me/Library/LaunchAgents/ai.godel.tally.server.plist", ok(""))
            .answer("launchctl kickstart gui/501/ai.godel.tally.server", ok(""));
        *fake.prints.borrow_mut() = vec![
            ok("state = running\n"), // state check
            failed("gone"),          // forgotten after bootout
            failed("gone"),          // not loaded before start
        ];
        assert_eq!(
            apply(&launchd_service(), Action::Restart, &fake).unwrap(),
            Change::Done
        );
        let ran = fake.ran();
        let boot = ran.iter().position(|l| l.contains("bootout")).unwrap();
        let kick = ran.iter().position(|l| l.contains("kickstart")).unwrap();
        assert!(boot < kick, "{ran:?}");
    }

    #[test]
    fn lingering_is_reported_only_when_it_is_off() {
        let off = Fake::default().answer("id -un", ok("sam\n")).answer(
            "loginctl show-user sam --property=Linger --value",
            ok("no\n"),
        );
        assert!(lingering_off(&systemd_service(), &off));
        let on = Fake::default().answer("id -un", ok("sam\n")).answer(
            "loginctl show-user sam --property=Linger --value",
            ok("yes\n"),
        );
        assert!(!lingering_off(&systemd_service(), &on));
        // No loginctl, or macOS: say nothing rather than something wrong.
        assert!(!lingering_off(
            &systemd_service(),
            &Fake::default().answer("id -un", ok("sam\n"))
        ));
        assert!(!lingering_off(&launchd_service(), &off));
    }

    #[test]
    fn the_messages_for_other_installs_give_the_exact_command() {
        let manual = not_controllable(
            &Found::Manual {
                script: PathBuf::from("/h/.godel-tally/app/tally.sh"),
            },
            Action::Start,
        )
        .to_string();
        assert!(manual.contains("bash /h/.godel-tally/app/tally.sh") && manual.contains("Ctrl+C"));
        let container = not_controllable(
            &Found::Container {
                dir: PathBuf::from("/srv/tally"),
            },
            Action::Stop,
        )
        .to_string();
        assert!(container.contains("/srv/tally") && container.contains("docker compose stop"));
        let none = not_controllable(&Found::Nothing, Action::Start).to_string();
        assert!(none.contains("No installed Tally") && none.contains("--url"));
        let windows = not_controllable(&Found::Unsupported("Windows"), Action::Start).to_string();
        assert!(windows.contains("Windows") && windows.contains("containers"));
    }

    #[test]
    fn status_reports_the_service_and_stays_silent_when_there_is_none() {
        let home = scratch("report");
        assert!(report(&linux(&home), &Fake::default()).is_none());
        touch(&home.join(".config/systemd/user/tally-server.service"), "");
        let fake = manager_up().answer(
            "systemctl --user is-active tally-server.service",
            ok("inactive\n"),
        );
        let value = report(&linux(&home), &fake).unwrap();
        assert_eq!(value["installed"], true);
        assert_eq!(value["state"], "stopped");
    }
}
