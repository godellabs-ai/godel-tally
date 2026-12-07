//! `tally login` through the browser: no password is typed into the terminal.
//!
//! The terminal asks the server for a sign-in request and shows a link and a short code. The
//! person opens the link where they are already signed in to the web console, checks the code
//! matches, and approves. The terminal polls until the server hands it a session, exactly as a
//! password sign-in would. It also works over SSH: open the link on any computer.

use std::{
    process::{Command as Process, Stdio},
    time::{Duration, Instant},
};

use anyhow::{Result, anyhow, bail};
use reqwest::{Method, StatusCode, header::HeaderMap};
use serde_json::{Value, json};

use crate::{
    client::{Api, ApiStatus},
    output::Out,
};

/// What the sign-in produced, in the same shape as a password sign-in.
pub(crate) type SignedIn = (Value, HeaderMap);

/// How a terminal should sign in, given what the person asked for and what is possible.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Way {
    Browser,
    Password,
}

/// Browser sign-in is the default in a terminal; an email, a piped password or the
/// `--password` flag keep the password way, and `--browser` insists on the browser.
#[allow(clippy::fn_params_excessive_bools)] // The flags are the question being answered.
pub(crate) fn choose(
    interactive: bool,
    email_given: bool,
    password_stdin: bool,
    browser: bool,
    password: bool,
) -> Way {
    if browser {
        Way::Browser
    } else if password || email_given || password_stdin || !interactive {
        Way::Password
    } else {
        Way::Browser
    }
}

/// The page to open: this server's address plus the path it gave, and only that. A path that
/// could point elsewhere (`//host`, a scheme, a backslash) is refused.
pub(crate) fn verification_url(origin: &str, path: &str) -> Result<String> {
    if !path.starts_with('/') || path.starts_with("//") || path.contains(['\\', '\n', '\r', ' ']) {
        bail!("The server sent a sign-in link that cannot be used");
    }
    Ok(format!("{}{path}", origin.trim_end_matches('/')))
}

/// Opening a browser only makes sense on a computer you are sitting at: not over SSH, and on
/// Linux only with a desktop.
fn can_open_browser(env: impl Fn(&str) -> bool, os: &str) -> bool {
    if env("SSH_CONNECTION") || env("SSH_TTY") || env("SSH_CLIENT") {
        return false;
    }
    match os {
        "macos" => true,
        "linux" => env("DISPLAY") || env("WAYLAND_DISPLAY"),
        _ => false,
    }
}

fn open_browser(url: &str) -> bool {
    let present = |name: &str| std::env::var_os(name).is_some_and(|value| !value.is_empty());
    if !can_open_browser(present, std::env::consts::OS) {
        return false;
    }
    let program = if std::env::consts::OS == "macos" {
        "open"
    } else {
        "xdg-open"
    };
    Process::new(program)
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}

/// This computer's name for the approval page, so the person can tell which terminal asked.
fn computer_name() -> String {
    Process::new("hostname")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()
        .filter(|done| done.status.success())
        .and_then(|done| String::from_utf8(done.stdout).ok())
        .map(|name| name.trim().to_owned())
        .filter(|name| !name.is_empty())
        .or_else(|| std::env::var("HOSTNAME").ok())
        .or_else(|| std::env::var("COMPUTERNAME").ok())
        .unwrap_or_default()
}

/// `1:05` for 65 seconds.
fn clock(seconds: u64) -> String {
    format!("{}:{:02}", seconds / 60, seconds % 60)
}

/// The words for a refusal while waiting, never a status code.
fn refusal(error: &ApiStatus) -> String {
    match error.status {
        StatusCode::FORBIDDEN => {
            "The sign-in was denied in the browser. If that was a mistake, run the command again."
                .to_owned()
        }
        StatusCode::GONE | StatusCode::NOT_FOUND => {
            "The sign-in link expired or was already used. Run the command again to get a new one."
                .to_owned()
        }
        StatusCode::TOO_MANY_REQUESTS => {
            "Too many sign-in requests are waiting. Wait a few minutes, then try again.".to_owned()
        }
        _ => error.message.clone(),
    }
}

#[allow(clippy::too_many_lines)] // Ask, show the link, then wait: one sequence.
/// Signs in through the browser. `Ok(None)` when the server is too old to offer it.
pub(crate) async fn sign_in(
    out: &Out,
    api: &Api,
    origin: &str,
    open: bool,
) -> Result<Option<SignedIn>> {
    let started = api
        .exchange(
            Method::POST,
            "/api/v1/auth/device",
            &[],
            Some(&json!({ "label": computer_name() })),
        )
        .await;
    let (body, _) = match started {
        Ok(answer) => answer,
        // An older Tally has no such route.
        Err(error)
            if error.downcast_ref::<ApiStatus>().is_some_and(|e| {
                matches!(
                    e.status,
                    StatusCode::NOT_FOUND | StatusCode::METHOD_NOT_ALLOWED
                )
            }) =>
        {
            return Ok(None);
        }
        Err(error) => {
            return Err(match error.downcast_ref::<ApiStatus>() {
                // Refused before anyone could see a link: nobody denied anything in a browser.
                Some(status) if status.status == StatusCode::FORBIDDEN => anyhow!(
                    "The server did not accept this address ({}). Use the address you open Tally at in your browser, for example https://localhost:8080.",
                    status.message
                ),
                Some(status) => anyhow!(refusal(status)),
                None => error,
            });
        }
    };
    let text = |key: &str| {
        body.get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| anyhow!("The server's sign-in answer was incomplete"))
    };
    let (device_code, user_code, path) = (
        text("device_code")?,
        text("user_code")?,
        text("verification_path")?,
    );
    let url = verification_url(origin, &path)?;
    let lifetime = body
        .get("expires_in")
        .and_then(Value::as_u64)
        .unwrap_or(600);
    let interval = Duration::from_secs(
        body.get("interval")
            .and_then(Value::as_u64)
            .unwrap_or(2)
            .clamp(1, 10),
    );

    eprintln!("  To sign in, open this link in your browser:\n");
    eprintln!("    {}\n", out.title(&url));
    eprintln!(
        "  Your code is {}. Check that the page shows the same code.",
        out.title(&user_code)
    );
    if open && open_browser(&url) {
        eprintln!("  {}", out.dim("Opening your browser…"));
    } else if open {
        eprintln!(
            "  {}",
            out.dim("Open the link on any computer where you can sign in to Tally.")
        );
    }
    eprintln!();

    let began = Instant::now();
    let deadline = Duration::from_secs(lifetime + 10);
    let live = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let mut failures = 0_u32;
    loop {
        let waited = began.elapsed();
        if waited > deadline {
            bail!("The sign-in link expired. Run the command again to get a new one.");
        }
        if live {
            let left = lifetime.saturating_sub(waited.as_secs());
            eprint!(
                "\r  Waiting for you to approve in the browser… {} left  ",
                clock(left)
            );
        }
        tokio::time::sleep(interval).await;
        let answer = api
            .exchange(
                Method::POST,
                "/api/v1/auth/device/token",
                &[],
                Some(&json!({ "device_code": device_code })),
            )
            .await;
        match answer {
            Ok((body, headers)) if body.get("user").is_some() => {
                if live {
                    eprint!("\r{:<80}\r", "");
                }
                return Ok(Some((body, headers)));
            }
            // Still waiting.
            Ok(_) => failures = 0,
            Err(error) => {
                if let Some(status) = error.downcast_ref::<ApiStatus>() {
                    if live {
                        eprintln!();
                    }
                    return Err(anyhow!(refusal(status)));
                }
                // A dropped connection while waiting is not the end: try a few more times.
                failures += 1;
                if failures >= 5 {
                    if live {
                        eprintln!();
                    }
                    return Err(error);
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_terminal_signs_in_through_the_browser_unless_asked_otherwise() {
        // interactive, email, password_stdin, browser, password
        assert_eq!(choose(true, false, false, false, false), Way::Browser);
        assert_eq!(
            choose(true, true, false, false, false),
            Way::Password,
            "an email means the password way"
        );
        assert_eq!(
            choose(true, false, false, false, true),
            Way::Password,
            "--password"
        );
        assert_eq!(
            choose(false, false, true, false, false),
            Way::Password,
            "a piped password"
        );
        assert_eq!(
            choose(false, false, false, false, false),
            Way::Password,
            "no terminal: scripts keep their flags"
        );
        assert_eq!(
            choose(false, false, false, true, false),
            Way::Browser,
            "--browser insists"
        );
    }

    #[test]
    fn the_link_is_this_servers_address_and_nothing_else() {
        assert_eq!(
            verification_url("https://localhost:2357", "/connect-terminal?code=WDJB-MJHT").unwrap(),
            "https://localhost:2357/connect-terminal?code=WDJB-MJHT"
        );
        assert_eq!(
            verification_url("https://localhost:2357/", "/x").unwrap(),
            "https://localhost:2357/x"
        );
        for bad in [
            "//evil.example/x",
            "https://evil.example/x",
            "x",
            "/a b",
            "/a\\b",
            "/a\nb",
            "",
        ] {
            assert!(
                verification_url("https://localhost:2357", bad).is_err(),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn a_browser_is_opened_only_where_a_person_is_sitting() {
        let none = |_: &str| false;
        assert!(can_open_browser(none, "macos"));
        assert!(
            !can_open_browser(none, "linux"),
            "a Linux server has no desktop"
        );
        assert!(can_open_browser(|k| k == "DISPLAY", "linux"));
        assert!(can_open_browser(|k| k == "WAYLAND_DISPLAY", "linux"));
        for ssh in ["SSH_CONNECTION", "SSH_TTY", "SSH_CLIENT"] {
            assert!(
                !can_open_browser(|k| k == ssh || k == "DISPLAY", "linux"),
                "{ssh}"
            );
            assert!(!can_open_browser(|k| k == ssh, "macos"), "{ssh}");
        }
        assert!(!can_open_browser(|_| true, "windows"));
    }

    #[test]
    fn time_left_reads_as_minutes_and_seconds() {
        assert_eq!(clock(600), "10:00");
        assert_eq!(clock(65), "1:05");
        assert_eq!(clock(0), "0:00");
    }

    #[test]
    fn refusals_are_sentences_not_status_codes() {
        let make = |status| ApiStatus {
            status,
            code: None,
            message: "HTTP x".into(),
        };
        assert!(refusal(&make(StatusCode::FORBIDDEN)).contains("denied"));
        assert!(refusal(&make(StatusCode::GONE)).contains("expired"));
        assert!(refusal(&make(StatusCode::TOO_MANY_REQUESTS)).contains("Too many"));
        assert_eq!(refusal(&make(StatusCode::BAD_GATEWAY)), "HTTP x");
    }
}
