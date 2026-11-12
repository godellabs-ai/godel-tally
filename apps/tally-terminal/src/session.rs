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
fn validate_metadata(metadata: &std::fs::Metadata, directory: bool) -> Result<()> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    ensure!(
        metadata.uid() == nix::unistd::geteuid().as_raw()
            && metadata.permissions().mode() & 0o077 == 0,
        "Session storage must be owned by you and private (directory 0700, file 0600)"
    );
    ensure!(
        if directory {
            metadata.is_dir()
        } else {
            metadata.is_file() && metadata.nlink() == 1
        },
        "Unsafe session storage type"
    );
    Ok(())
}

#[cfg(not(unix))]
fn validate_metadata(_: &std::fs::Metadata, _: bool) -> Result<()> {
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
        builder.create(parent).context("Create session directory")?;
    }
    validate_metadata(
        &std::fs::symlink_metadata(parent).context("Read session directory")?,
        true,
    )?;
    Ok(parent)
}

/// Writes an owner-only file atomically in an owner-only directory.
pub(crate) fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let directory = parent(path, true)?;
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        validate_metadata(&metadata, false)?;
    }
    let mut file = tempfile::NamedTempFile::new_in(directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.as_file()
            .set_permissions(std::fs::Permissions::from_mode(0o600))?;
    }
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).context("Save file atomically")?;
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
    validate_metadata(&file.metadata()?, false)?;
    let mut bytes = Vec::new();
    (&mut file).take(16_385).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 16_384, "Private file is too large");
    Ok(bytes)
}

impl Session {
    pub fn load(path: &Path, origin: &str) -> Result<Self> {
        let bytes =
            read_private(path).context("No usable session; run `tallyd cli login` first")?;
        let session: Self = serde_json::from_slice(&bytes).context("Invalid session file")?;
        session.validate(origin)?;
        Ok(session)
    }

    pub fn validate(&self, origin: &str) -> Result<()> {
        ensure!(
            self.origin == origin,
            "Session belongs to a different origin; sign in to the requested server"
        );
        ensure!(
            self.expires_at > Utc::now(),
            "Session expired; run `tallyd cli login` again"
        );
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
            validate_metadata(&metadata, false)?;
        }
        let mut file = tempfile::NamedTempFile::new_in(directory)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            file.as_file()
                .set_permissions(std::fs::Permissions::from_mode(0o600))?;
        }
        serde_json::to_writer(file.as_file_mut(), self)?;
        file.flush()?;
        file.as_file().sync_all()?;
        file.persist(path).context("Save session atomically")?;
        Ok(())
    }

    pub fn remove(path: &Path) -> Result<()> {
        parent(path, false)?;
        validate_metadata(&std::fs::symlink_metadata(path)?, false)?;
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
