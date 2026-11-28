//! The server the command line talks to when none is given: remembered by `login`, so later
//! commands need no `--url` or `--ca-cert`. Stored next to the saved sessions, owner-only.

use std::path::{Path, PathBuf};

use anyhow::Result;
use serde::{Deserialize, Serialize};

use crate::session;

pub(crate) const DEFAULT_URL: &str = "https://localhost:2357";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) struct Remembered {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ca_cert: Option<PathBuf>,
}

/// Where the server address came from, shown by `status`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Source {
    /// `--url` or `TALLY_CLIENT_URL`.
    Given,
    /// Remembered by an earlier `login`.
    Remembered,
    /// Nothing was set: the local default.
    Default,
}

impl Source {
    pub fn describe(self) -> &'static str {
        match self {
            Self::Given => "from --url or TALLY_CLIENT_URL",
            Self::Remembered => "remembered from your last login",
            Self::Default => "default",
        }
    }
}

/// The resolved server: its address, the CA to trust, and where the address came from.
pub(crate) struct Server {
    pub url: String,
    pub ca_cert: Option<PathBuf>,
    pub source: Source,
}

fn path() -> Option<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state"))
        })?;
    Some(base.join("godel-tally").join("client.json"))
}

fn load() -> Option<Remembered> {
    let bytes = session::read_private(&path()?).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Remembers `server` as the default for later commands.
pub(crate) fn remember(server: &Remembered) -> Result<()> {
    let Some(path) = path() else {
        return Ok(());
    };
    session::write_private(&path, &serde_json::to_vec_pretty(server)?)
}

/// `--url` (or `TALLY_CLIENT_URL`) wins, then the remembered server, then the local default.
/// A remembered CA certificate is reused only for the server it was remembered with, so it
/// never leaks to another address.
pub(crate) fn resolve(url: Option<String>, ca_cert: Option<PathBuf>) -> Server {
    let remembered = load();
    let (url, source) = match url {
        Some(url) => (url, Source::Given),
        None => match &remembered {
            Some(saved) => (saved.url.clone(), Source::Remembered),
            None => (DEFAULT_URL.to_owned(), Source::Default),
        },
    };
    let ca_cert = ca_cert.or_else(|| {
        remembered
            .filter(|saved| same_server(&saved.url, &url))
            .and_then(|saved| saved.ca_cert)
    });
    Server {
        url,
        ca_cert,
        source,
    }
}

fn same_server(a: &str, b: &str) -> bool {
    a.trim_end_matches('/')
        .eq_ignore_ascii_case(b.trim_end_matches('/'))
}

/// An absolute form of a user-supplied path, so a remembered CA still works from another folder.
pub(crate) fn absolute(path: &Path) -> PathBuf {
    std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_same_server_ignores_case_and_a_trailing_slash() {
        assert!(same_server(
            "https://Tally.example.com/",
            "https://tally.example.com"
        ));
        assert!(!same_server(
            "https://tally.example.com",
            "https://other.example.com"
        ));
    }
}
