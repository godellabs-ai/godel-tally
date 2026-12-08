//! Local-host AI discovery: finds AI used or installed on this computer and reduces it to a
//! [`LocalHostSnapshot`]. See `docs/local-host-privacy.md` for what is read and sent.
//!
//! The scanner reads only the scanning account's own files, needs no administrator rights and
//! never sends anything itself; the caller uploads the snapshot it returns.
mod apps;
mod browser;
mod extensions;
mod mcp;
mod models;
mod processes;
mod sqlite;

use std::path::PathBuf;

use chrono::{DateTime, Utc};
use hmac::{KeyInit, Mac};
use sha2::Sha256;
use tally_core::{
    LOCAL_HOST_CONTRACT_VERSION, LOCAL_HOST_MAX_RECORDS, LocalHostAccount, LocalHostAccountKind,
    LocalHostContractError, LocalHostDevice, LocalHostOs, LocalHostRecord, LocalHostScanMode,
    LocalHostSignatures, LocalHostSnapshot, local_host_source_id,
};
use uuid::Uuid;

pub use browser::HISTORY_FILES;

#[derive(Debug, Clone)]
pub struct ScanOptions {
    pub home: PathBuf,
    pub os: LocalHostOs,
    pub mode: LocalHostScanMode,
    /// Shown in the console; defaults to the hostname.
    pub device_label: Option<String>,
    pub now: DateTime<Utc>,
}

impl ScanOptions {
    /// Options for the current user on this computer.
    ///
    /// # Errors
    ///
    /// Returns an error on an unsupported operating system or without a home directory.
    pub fn current(mode: LocalHostScanMode) -> Result<Self, ScanError> {
        Ok(Self {
            home: std::env::var_os("HOME")
                .map(PathBuf::from)
                .filter(|home| home.is_absolute())
                .ok_or(ScanError::NoHome)?,
            os: current_os().ok_or(ScanError::UnsupportedOs)?,
            mode,
            device_label: None,
            now: Utc::now(),
        })
    }
}

#[derive(Debug, Clone)]
pub struct ScanOutput {
    pub snapshot: LocalHostSnapshot,
    /// The source this computer and account upload to.
    pub source_id: Uuid,
}

#[derive(Debug, thiserror::Error)]
pub enum ScanError {
    #[error("this operating system is not supported yet")]
    UnsupportedOs,
    #[error("the home directory is not set")]
    NoHome,
    #[error("the machine ID could not be read")]
    MachineId,
    #[error("the server's signatures are for a different scanner version")]
    SignatureVersion,
    #[error("the signed-in account could not be identified")]
    Account,
    #[error("the scan did not satisfy the upload contract: {0}")]
    Contract(#[from] LocalHostContractError),
}

#[must_use]
pub fn current_os() -> Option<LocalHostOs> {
    match std::env::consts::OS {
        "linux" => Some(LocalHostOs::Linux),
        "macos" => Some(LocalHostOs::Macos),
        _ => None,
    }
}

/// Scans this computer for the current account.
///
/// # Errors
///
/// Returns an error when the computer or account cannot be identified, or when the result
/// would not pass the server's contract validation.
pub async fn scan(
    options: &ScanOptions,
    signatures: &LocalHostSignatures,
) -> Result<ScanOutput, ScanError> {
    if signatures.contract_version != LOCAL_HOST_CONTRACT_VERSION {
        return Err(ScanError::SignatureVersion);
    }
    let machine_id = machine_uid::get().map_err(|_| ScanError::MachineId)?;
    let device_key = device_key(&machine_id, &signatures.device_salt)?;
    let account = account()?;
    let label = options
        .device_label
        .clone()
        .or_else(|| sysinfo::System::host_name().ok())
        .map(|label| {
            label
                .chars()
                .filter(|c| !c.is_control())
                .take(64)
                .collect::<String>()
        })
        .filter(|label| !label.trim().is_empty())
        .unwrap_or_else(|| "This computer".into());

    let mut records = Vec::new();
    let mut collectors = Vec::new();
    let (found, mut gaps) = browser::collect(
        &options.home,
        options.os,
        &signatures.browser_products,
        options.now,
    );
    records.extend(found);
    collectors.append(&mut gaps);
    let (found, gap) = apps::collect(&options.home, options.os, &signatures.applications);
    records.extend(found);
    collectors.push(gap);
    let (found, mut gaps) = extensions::collect(&options.home, options.os, &signatures.extensions);
    records.extend(found);
    collectors.append(&mut gaps);
    let (found, gap) = processes::collect(&signatures.processes);
    records.extend(found);
    collectors.push(gap);
    let (found, gap) = models::servers(&signatures.model_servers).await;
    records.extend(found);
    collectors.push(gap);
    let (found, gap) = models::artifacts(&options.home);
    records.extend(found);
    collectors.push(gap);
    let (found, mut gaps) = mcp::collect(&options.home, options.os);
    records.extend(found);
    collectors.append(&mut gaps);

    let today = options.now.date_naive();
    records.retain(|record| record.validate(today).is_ok());
    records.truncate(LOCAL_HOST_MAX_RECORDS);
    let source_id = local_host_source_id(signatures.source_namespace, &device_key, &account.name);
    let snapshot = LocalHostSnapshot {
        contract_version: LOCAL_HOST_CONTRACT_VERSION.into(),
        run_id: Uuid::now_v7(),
        collected_at: options.now,
        mode: options.mode,
        device: LocalHostDevice {
            device_key,
            label,
            os: options.os,
            os_version: sysinfo::System::os_version()
                .ok()
                .filter(|version| version.len() <= 64)
                .filter(|version| {
                    version
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-+ ()".contains(&b))
                }),
        },
        account,
        signature_versions: signatures.signature_versions.clone(),
        collectors,
        records,
    };
    snapshot.validate(options.now)?;
    Ok(ScanOutput {
        snapshot,
        source_id,
    })
}

/// The source this computer and account upload to, without scanning. A server that watches
/// the computer it runs on uses this to check whether watching is enabled.
///
/// # Errors
///
/// Returns an error when the machine ID or account cannot be read, or the salt is not hex.
pub fn source_id(signatures: &LocalHostSignatures) -> Result<Uuid, ScanError> {
    let machine_id = machine_uid::get().map_err(|_| ScanError::MachineId)?;
    let device_key = device_key(&machine_id, &signatures.device_salt)?;
    Ok(local_host_source_id(
        signatures.source_namespace,
        &device_key,
        &account()?.name,
    ))
}

/// `lh1_` and the HMAC-SHA256 of the machine ID under the installation's salt. The machine ID
/// itself never leaves the computer.
///
/// # Errors
///
/// Returns an error when the salt is not hex.
pub fn device_key(machine_id: &str, salt_hex: &str) -> Result<String, ScanError> {
    let salt = hex::decode(salt_hex).map_err(|_| ScanError::SignatureVersion)?;
    let mut mac =
        hmac::Hmac::<Sha256>::new_from_slice(&salt).map_err(|_| ScanError::SignatureVersion)?;
    mac.update(b"godel-tally:local-host-device:v1\0");
    mac.update(machine_id.trim().as_bytes());
    Ok(format!("lh1_{}", hex::encode(mac.finalize().into_bytes())))
}

#[cfg(unix)]
fn account() -> Result<LocalHostAccount, ScanError> {
    let uid = nix::unistd::getuid();
    let user = nix::unistd::User::from_uid(uid)
        .ok()
        .flatten()
        .ok_or(ScanError::Account)?;
    let system_floor = if cfg!(target_os = "macos") { 500 } else { 1000 };
    Ok(LocalHostAccount {
        name: user.name,
        kind: if uid.as_raw() == 0 || uid.as_raw() < system_floor {
            LocalHostAccountKind::System
        } else {
            LocalHostAccountKind::Person
        },
    })
}

#[cfg(not(unix))]
fn account() -> Result<LocalHostAccount, ScanError> {
    Err(ScanError::Account)
}

/// `Some(AccessDenied)` when `path` exists but this process is not allowed to see it, as
/// macOS answers for protected folders. A missing path is not a gap.
pub(crate) fn blocked(path: &std::path::Path) -> Option<tally_core::SnapshotCollectionStatus> {
    match std::fs::read_dir(path) {
        Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            Some(tally_core::SnapshotCollectionStatus::AccessDenied)
        }
        _ => None,
    }
}

fn valid_record(record: &LocalHostRecord) -> bool {
    record.validate(Utc::now().date_naive()).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tally_core::{LocalHostSignatureVersions, SnapshotCollectionStatus};

    pub(crate) fn signatures() -> LocalHostSignatures {
        LocalHostSignatures {
            contract_version: LOCAL_HOST_CONTRACT_VERSION.into(),
            device_salt: "00".repeat(32),
            source_namespace: Uuid::from_u128(7),
            signature_versions: LocalHostSignatureVersions {
                registry: "2026.11.1".into(),
                software: "2026-10-28.1".into(),
                process: "2026.10.28".into(),
            },
            browser_products: Vec::new(),
            applications: Vec::new(),
            extensions: Vec::new(),
            processes: Vec::new(),
            model_servers: Vec::new(),
        }
    }

    #[test]
    fn device_keys_are_salted_and_stable() {
        let a = device_key("4c4c4544-0042", &"00".repeat(32)).unwrap();
        assert_eq!(a, device_key("4c4c4544-0042\n", &"00".repeat(32)).unwrap());
        assert_ne!(a, device_key("4c4c4544-0042", &"01".repeat(32)).unwrap());
        assert!(a.starts_with("lh1_") && a.len() == 68 && !a.contains("4c4c4544"));
        assert!(device_key("x", "not hex").is_err());
    }

    #[tokio::test]
    async fn an_empty_home_produces_a_valid_snapshot_with_coverage() {
        let home = tempfile::tempdir().unwrap();
        let options = ScanOptions {
            home: home.path().into(),
            os: LocalHostOs::Linux,
            mode: LocalHostScanMode::Initial,
            device_label: Some("Build box".into()),
            now: Utc::now(),
        };
        let output = scan(&options, &signatures()).await.unwrap();
        let snapshot = &output.snapshot;
        assert_eq!(snapshot.device.label, "Build box");
        assert!(
            snapshot
                .collectors
                .iter()
                .any(|c| c.status == SnapshotCollectionStatus::Complete)
        );
        assert_eq!(
            output.source_id,
            local_host_source_id(
                Uuid::from_u128(7),
                &snapshot.device.device_key,
                &snapshot.account.name
            )
        );
        let mut wrong = signatures();
        wrong.contract_version = "local-host/0".into();
        assert!(matches!(
            scan(&options, &wrong).await,
            Err(ScanError::SignatureVersion)
        ));
    }
}
