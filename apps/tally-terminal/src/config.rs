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
    /// Nothing was set: the address this computer's own installation was set up with.
    Installed,
    /// Nothing was set: the local default.
    Default,
}

impl Source {
    pub fn describe(self) -> &'static str {
        match self {
            Self::Given => "from --url or TALLY_CLIENT_URL",
            Self::Remembered => "remembered from your last login",
            Self::Installed => "this computer's Tally installation",
            Self::Default => "default",
        }
    }
}

/// The resolved server: its address, the CA to trust, and where the address came from.
pub(crate) struct Server {
    pub url: String,
    pub ca_cert: Option<PathBuf>,
    pub source: Source,
    /// `ca_cert` was not given or remembered: it is this computer's own Tally certificate,
    /// found because the server is on this computer.
    pub local_cert: bool,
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
            None => match installed_url() {
                Some(url) => (url, Source::Installed),
                None => (DEFAULT_URL.to_owned(), Source::Default),
            },
        },
    };
    let ca_cert = ca_cert.or_else(|| {
        remembered
            .filter(|saved| same_server(&saved.url, &url))
            .and_then(|saved| saved.ca_cert)
    });
    // Nothing named a CA: a server on this computer is almost always this install's own, whose
    // self-signed certificate lives in a known place. Trusted for this address only.
    let (ca_cert, local_cert) = match ca_cert {
        Some(path) => (Some(path), false),
        None => match local_certificate(&url, &LocalPlaces::from_env()) {
            Some(path) => (Some(path), true),
            None => (None, false),
        },
    };
    Server {
        url,
        ca_cert,
        source,
        local_cert,
    }
}

/// Where this computer's own Tally certificate can be, read from the environment once so the
/// lookup itself can be tested.
#[derive(Debug, Default)]
pub(crate) struct LocalPlaces {
    /// `TALLY_TLS_CERT_FILE`, as `prod-run.sh` and the installer set it.
    pub cert_file: Option<PathBuf>,
    /// `TALLY_TLS_DIR`.
    pub tls_dir: Option<PathBuf>,
    /// `TALLY_DATA_DIR`.
    pub data_dir: Option<PathBuf>,
    /// `TALLY_HOME`, else `~/.godel-tally`.
    pub home: Option<PathBuf>,
    /// The folder the command was run from (a source checkout keeps `.local/tls` there).
    pub cwd: Option<PathBuf>,
}

impl LocalPlaces {
    fn from_env() -> Self {
        let var = |name: &str| {
            std::env::var_os(name)
                .filter(|value| !value.is_empty())
                .map(PathBuf::from)
        };
        Self {
            cert_file: var("TALLY_TLS_CERT_FILE"),
            tls_dir: var("TALLY_TLS_DIR"),
            data_dir: var("TALLY_DATA_DIR"),
            home: var("TALLY_HOME").or_else(|| {
                var("HOME")
                    .or_else(|| var("USERPROFILE"))
                    .map(|home| home.join(".godel-tally"))
            }),
            cwd: std::env::current_dir().ok(),
        }
    }

    /// Candidate files, most specific first.
    fn candidates(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        found.extend(self.cert_file.clone());
        found.extend(self.tls_dir.as_ref().map(|dir| dir.join("tally.crt")));
        found.extend(self.data_dir.as_ref().map(|dir| dir.join("tls/tally.crt")));
        found.extend(
            self.cwd
                .as_ref()
                .map(|dir| dir.join(".local/tls/tally.crt")),
        );
        found.extend(self.home.as_ref().map(|dir| dir.join("data/tls/tally.crt")));
        found
    }
}

/// True for `localhost` and loopback addresses only.
pub(crate) fn is_local_address(url: &str) -> bool {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|url| url.host_str().map(str::to_owned))
        .is_some_and(|host| {
            host.eq_ignore_ascii_case("localhost")
                || host
                    .trim_matches(['[', ']'])
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        })
}

/// This install's own certificate, for a server on this computer. Only an existing, readable
/// file is returned, and never for another host.
fn local_certificate(url: &str, places: &LocalPlaces) -> Option<PathBuf> {
    if !is_local_address(url) {
        return None;
    }
    places
        .candidates()
        .into_iter()
        .find(|path| {
            std::fs::File::open(path).is_ok_and(|file| file.metadata().is_ok_and(|m| m.is_file()))
        })
        .map(|path| absolute(&path))
}

/// The address the installer configured on this computer (`TALLY_URL` in its settings), so a
/// Tally installed on another port works without `--url`. Only a plain local HTTPS or HTTP
/// origin is used; anything else is ignored.
fn installed_url() -> Option<String> {
    let url = crate::service::Places::detect().setting("TALLY_URL")?;
    (is_local_address(&url) && crate::client::origin(&url).is_ok()).then_some(url)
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

    fn scratch(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tally-config-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn a_checkout_certificate_is_found_for_a_local_server() {
        let cwd = scratch("cwd");
        std::fs::create_dir_all(cwd.join(".local/tls")).unwrap();
        std::fs::write(cwd.join(".local/tls/tally.crt"), "pem").unwrap();
        let places = LocalPlaces {
            cwd: Some(cwd.clone()),
            ..LocalPlaces::default()
        };
        for url in [
            "https://localhost:2357",
            "https://127.0.0.1:2357",
            "https://[::1]:2357",
        ] {
            let found = local_certificate(url, &places).expect(url);
            assert!(found.ends_with(".local/tls/tally.crt"), "{found:?}");
        }
    }

    #[test]
    fn a_remote_server_never_gets_a_local_certificate() {
        let cwd = scratch("remote");
        std::fs::create_dir_all(cwd.join(".local/tls")).unwrap();
        std::fs::write(cwd.join(".local/tls/tally.crt"), "pem").unwrap();
        let places = LocalPlaces {
            cwd: Some(cwd),
            ..LocalPlaces::default()
        };
        for url in [
            "https://tally.example.com",
            "https://localhost.example.com",
            "https://10.0.0.5:2357",
            "not a url",
        ] {
            assert!(local_certificate(url, &places).is_none(), "{url}");
        }
    }

    #[test]
    fn nothing_is_returned_when_no_file_exists_or_it_is_a_folder() {
        let cwd = scratch("none");
        std::fs::create_dir_all(cwd.join(".local/tls/tally.crt")).unwrap();
        let places = LocalPlaces {
            cwd: Some(cwd),
            cert_file: Some(PathBuf::from("/definitely/not/here.crt")),
            ..LocalPlaces::default()
        };
        assert!(local_certificate("https://localhost:2357", &places).is_none());
    }

    #[test]
    fn the_environment_certificate_beats_the_checkout_and_the_installer_copy() {
        let root = scratch("order");
        let write = |rel: &str| {
            let path = root.join(rel);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, "pem").unwrap();
            path
        };
        let env_cert = write("env/tally.crt");
        write("cwd/.local/tls/tally.crt");
        write("home/data/tls/tally.crt");
        let places = LocalPlaces {
            cert_file: Some(env_cert.clone()),
            cwd: Some(root.join("cwd")),
            home: Some(root.join("home")),
            ..LocalPlaces::default()
        };
        assert_eq!(
            local_certificate("https://localhost:2357", &places).unwrap(),
            absolute(&env_cert)
        );
        let places = LocalPlaces {
            cwd: Some(root.join("elsewhere")),
            home: Some(root.join("home")),
            ..LocalPlaces::default()
        };
        assert!(
            local_certificate("https://localhost:2357", &places)
                .unwrap()
                .ends_with("home/data/tls/tally.crt")
        );
    }
}
