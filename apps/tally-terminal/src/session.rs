use std::{
    io::{Read, Write},
    path::{Path, PathBuf},
};

use anyhow::{Context, Result, ensure};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Session {
    pub origin: String,
    pub cookie: String,
    pub expires_at: DateTime<Utc>,
}

/// The person has no usable sign-in for this address: nothing saved, expired, or for another
/// address. Kept as its own type so the process can exit with its own code.
#[derive(Debug)]
pub(crate) struct SignInNeeded(pub String);

impl std::fmt::Display for SignInNeeded {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SignInNeeded {}

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("origin", &self.origin)
            .field("expires_at", &self.expires_at)
            .finish_non_exhaustive()
    }
}

pub(crate) fn default_path(origin: &str) -> Result<PathBuf> {
    let base = std::env::var_os("XDG_STATE_HOME")
        .map(PathBuf::from)
        .or_else(|| std::env::var_os("HOME").map(|home| PathBuf::from(home).join(".local/state")))
        .context("Set --session-file or HOME/XDG_STATE_HOME")?;
    ensure!(
        base.is_absolute(),
        "Session base directory must be absolute"
    );
    Ok(base.join("godel-tally").join(format!(
        "{}.json",
        hex::encode(Sha256::digest(origin.as_bytes()))
    )))
}

#[cfg(unix)]
#[allow(clippy::verbose_bit_mask)] // Express the Unix group/other permission boundary directly.
fn validate_metadata(path: &Path, metadata: &std::fs::Metadata, directory: bool) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let (noun, private) = if directory {
        ("Session folder", "chmod 700")
    } else {
        ("Session file", "chmod 600")
    };
    let shown = path.display();
    ensure!(
        if directory {
            metadata.is_dir()
        } else {
            metadata.is_file()
        },
        "{noun} {shown} must be a regular {}, not a link or another kind of file",
        if directory { "folder" } else { "file" }
    );
    ensure!(
        metadata.uid() == nix::unistd::geteuid().as_raw(),
        "{noun} {shown} belongs to another user; use a {} you own with --session-file",
        if directory { "folder" } else { "file" }
    );
    let mode = metadata.permissions().mode() & 0o777;
    ensure!(
        mode & 0o077 == 0,
        "{noun} {shown} is not private (mode {mode:04o}); make it private: {private} {shown}"
    );
    ensure!(
        directory || metadata.nlink() == 1,
        "Session file {shown} has more than one hard link; remove the extra links or use another --session-file"
    );
    Ok(())
}

#[cfg(not(unix))]
fn validate_metadata(_: &Path, _: &std::fs::Metadata, _: bool) -> Result<()> {
    anyhow::bail!("Protected session-file storage currently requires Linux or macOS")
}

pub(crate) fn parent(path: &Path, create: bool) -> Result<&Path> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .context("Use a session file with an explicit directory")?;
    if create && !parent.exists() {
        let mut builder = std::fs::DirBuilder::new();
        builder.recursive(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        builder.create(parent).map_err(|error| {
            anyhow::anyhow!(
                "cannot create the session folder {}: {}",
                parent.display(),
                crate::client::io_reason(&error)
            )
        })?;
    }
    validate_metadata(
        parent,
        &std::fs::symlink_metadata(parent).map_err(|error| {
            anyhow::Error::new(error).context(format!(
                "cannot read the session folder {}",
                parent.display()
            ))
        })?,
        true,
    )?;
    Ok(parent)
}

/// "cannot write the session file in <dir>: <reason>", instead of the raw temporary-file path.
fn write_failure(directory: &Path, error: &std::io::Error) -> anyhow::Error {
    anyhow::anyhow!(
        "cannot write the session file in {}: {}",
        directory.display(),
        crate::client::io_reason(error)
    )
}

/// Fails early, with the fix, if a session could not be saved at `path`. `login` calls this
/// before it asks for a password, so an unsafe or read-only folder is found first.
pub(crate) fn ensure_storable(path: &Path) -> Result<()> {
    let directory = parent(path, true)?;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        validate_metadata(path, &metadata, false)?;
    }
    // Create and drop a temporary file, the same first step `save` takes.
    tempfile::NamedTempFile::new_in(directory).map_err(|error| write_failure(directory, &error))?;
    Ok(())
}

/// Writes an owner-only file atomically in an owner-only directory.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let directory = parent(path, true)?;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        validate_metadata(path, &metadata, false)?;
    }
    let mut file = tempfile::NamedTempFile::new_in(directory)
        .map_err(|error| write_failure(directory, &error))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)
        .and_then(|()| file.as_file().sync_all())
        .map_err(|error| write_failure(directory, &error))?;
    file.persist(path)
        .map_err(|error| write_failure(directory, &error.error))?;
    Ok(())
}

/// Reads a private file written by [`write_private`]: no symlinks, owner-only, at most 16 KiB.
pub(crate) fn read_private(path: &Path) -> Result<Vec<u8>> {
    parent(path, false)?;
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(nix::libc::O_NOFOLLOW);
    }
    let mut file = options.open(path)?;
    validate_metadata(path, &file.metadata()?, false)?;
    let mut bytes = Vec::new();
    (&mut file).take(16_385).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 16_384, "Private file is too large");
    Ok(bytes)
}

impl Session {
    /// Builds the 12-hour standalone session from a login or registration response.
    pub fn from_headers(origin: &str, headers: &reqwest::header::HeaderMap) -> Result<Self> {
        let cookie = headers
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find_map(|v| {
                v.split(';')
                    .next()
                    .filter(|v| v.starts_with("tally_session="))
            })
            .context("Server did not issue a standalone Tally session; use the host's login and session-import for an embedding host")?;
        Ok(Self {
            origin: origin.to_owned(),
            cookie: cookie.into(),
            expires_at: Utc::now() + chrono::Duration::hours(12),
        })
    }

    pub fn load(path: &Path, origin: &str) -> Result<Self> {
        let cli = crate::client::cli_name();
        let bytes = read_private(path).map_err(|error| {
            if error
                .root_cause()
                .downcast_ref::<std::io::Error>()
                .is_some_and(|e| e.kind() == std::io::ErrorKind::NotFound)
            {
                // The default file name is a hash, which tells people nothing; a file they chose
                // with --session-file is worth naming.
                let custom = default_path(origin).map_or(true, |default| default != path);
                anyhow::Error::new(SignInNeeded(if custom {
                    format!(
                        "You're not signed in to {origin}: there is no session at {}. Run `{cli} login`.",
                        path.display()
                    )
                } else {
                    format!("You're not signed in to {origin}. Run `{cli} login`.")
                }))
            } else if error.downcast_ref::<std::io::Error>().is_some() {
                error.context(format!("cannot read the saved session {}", path.display()))
            } else {
                error
            }
        })?;
        let session: Self = serde_json::from_slice(&bytes).with_context(|| {
            format!(
                "the saved session {} is damaged; sign in again with `{cli} login`",
                path.display()
            )
        })?;
        session.validate(origin)?;
        Ok(session)
    }

    pub fn validate(&self, origin: &str) -> Result<()> {
        let cli = crate::client::cli_name();
        if self.origin != origin {
            return Err(SignInNeeded(format!(
                "The saved session is for {}, not {origin}; sign in to this address with `{cli} login`.",
                self.origin
            ))
            .into());
        }
        if self.expires_at <= Utc::now() {
            return Err(SignInNeeded(format!(
                "Your saved session for {origin} expired on {}; sign in again with `{cli} login`.",
                self.expires_at.format("%Y-%m-%d %H:%M UTC")
            ))
            .into());
        }
        ensure!(
            self.cookie.len() <= 8192 && !self.cookie.is_empty(),
            "Invalid session cookie"
        );
        for part in self.cookie.split(';') {
            let (name, value) = part
                .trim()
                .split_once('=')
                .context("Invalid session cookie")?;
            ensure!(
                !name.is_empty()
                    && name
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                    && !value.is_empty()
                    && value
                        .bytes()
                        .all(|b| (0x21..=0x7e).contains(&b) && !b"\";,\\".contains(&b)),
                "Invalid session cookie"
            );
        }
        Ok(())
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        self.validate(&self.origin)?;
        let directory = parent(path, true)?;
        if let Ok(metadata) = std::fs::symlink_metadata(path) {
            validate_metadata(path, &metadata, false)?;
        }
        let mut file = tempfile::NamedTempFile::new_in(directory)
            .map_err(|error| write_failure(directory, &error))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        serde_json::to_writer(file.as_file_mut(), self)
            .map_err(std::io::Error::from)
            .and_then(|()| file.flush())
            .and_then(|()| file.as_file().sync_all())
            .map_err(|error| write_failure(directory, &error))?;
        file.persist(path)
            .map_err(|error| write_failure(directory, &error.error))?;
        Ok(())
    }

    pub fn remove(path: &Path) -> Result<()> {
        parent(path, false)?;
        validate_metadata(path, &std::fs::symlink_metadata(path)?, false)?;
        std::fs::remove_file(path)?;
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn sessions_are_private_origin_bound_expiring_and_reject_symlinks() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let path = dir.path().join("session.json");
        let mut s = Session {
            origin: "https://tally.example".into(),
            cookie: "tally_session=secret-canary".into(),
            expires_at: Utc::now() + chrono::Duration::hours(1),
        };
        s.save(&path).unwrap();
        assert!(Session::load(&path, &s.origin).is_ok());
        assert!(Session::load(&path, "https://other.example").is_err());
        assert!(!format!("{s:?}").contains("secret-canary"));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Session::load(&path, &s.origin).is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        symlink(&path, dir.path().join("link")).unwrap();
        assert!(Session::load(&dir.path().join("link"), &s.origin).is_err());
        assert!(s.save(&dir.path().join("link")).is_err());
        s.expires_at = Utc::now() - chrono::Duration::seconds(1);
        assert!(s.validate(&s.origin).is_err());
    }
}
