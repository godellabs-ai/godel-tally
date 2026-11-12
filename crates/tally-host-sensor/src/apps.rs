//! Installed AI applications, matched by exact name or bundle identifier. Non-matching
//! applications are counted but never reported.
use std::{
    fs,
    path::{Path, PathBuf},
};

use tally_core::{
    LocalHostApplicationSignature, LocalHostCollector, LocalHostCollectorKind, LocalHostOs,
    LocalHostRecord, SnapshotCollectionStatus,
};

pub(crate) struct Candidate {
    pub name: String,
    pub version: Option<String>,
    pub bundle_id: Option<String>,
    /// Executable file names are case-sensitive: `claude` (Claude Code) is not `Claude`.
    pub exact_case: bool,
}

pub(crate) fn collect(
    home: &Path,
    os: LocalHostOs,
    signatures: &[LocalHostApplicationSignature],
) -> (Vec<LocalHostRecord>, LocalHostCollector) {
    let candidates = match os {
        LocalHostOs::Linux => linux(home),
        LocalHostOs::Macos => macos(home),
        LocalHostOs::Windows => Vec::new(),
    };
    let mut records = Vec::new();
    for candidate in &candidates {
        if let Some(signature) = identify(candidate, signatures) {
            records.push(LocalHostRecord::InstalledApplication {
                signature_id: signature.signature_id.clone(),
                name: signature.name.clone(),
                version: candidate.version.clone(),
                publisher: None,
                bundle_id: candidate.bundle_id.clone(),
            });
        }
    }
    records.sort_by_key(|record| format!("{record:?}"));
    records.dedup_by(|a, b| same_application(a, b));
    let collector = LocalHostCollector {
        kind: LocalHostCollectorKind::InstalledApplications,
        scope: None,
        status: SnapshotCollectionStatus::Complete,
        examined: u32::try_from(candidates.len()).unwrap_or(u32::MAX),
    };
    (records, collector)
}

fn same_application(a: &LocalHostRecord, b: &LocalHostRecord) -> bool {
    matches!(
        (a, b),
        (
            LocalHostRecord::InstalledApplication { signature_id: x, bundle_id: bx, .. },
            LocalHostRecord::InstalledApplication { signature_id: y, bundle_id: by, .. },
        ) if x == y && bx == by
    )
}

/// Same rule as MDM software: exact bundle identifier, else exact normalized name.
pub(crate) fn identify<'a>(
    candidate: &Candidate,
    signatures: &'a [LocalHostApplicationSignature],
) -> Option<&'a LocalHostApplicationSignature> {
    if let Some(bundle) = &candidate.bundle_id
        && let Some(signature) = signatures.iter().find(|s| {
            s.bundle_ids
                .iter()
                .any(|id| id.eq_ignore_ascii_case(bundle))
        })
    {
        return Some(signature);
    }
    if candidate.exact_case {
        return signatures
            .iter()
            .find(|s| s.names.contains(&candidate.name));
    }
    let name = normalized(&candidate.name);
    signatures.iter().find(|s| {
        s.names
            .iter()
            .any(|candidate| normalized(candidate) == name)
    })
}

fn normalized(value: &str) -> String {
    let name = value.trim().to_ascii_lowercase();
    name.strip_suffix(".app")
        .or_else(|| name.strip_suffix(".exe"))
        .unwrap_or(&name)
        .to_owned()
}

/// Desktop entries and executables on the standard system and user paths. The PATH variable
/// is not used, so a project directory never widens the scan.
fn linux(home: &Path) -> Vec<Candidate> {
    let mut found = Vec::new();
    for dir in [
        PathBuf::from("/usr/share/applications"),
        PathBuf::from("/usr/local/share/applications"),
        PathBuf::from("/var/lib/flatpak/exports/share/applications"),
        PathBuf::from("/var/lib/snapd/desktop/applications"),
        home.join(".local/share/applications"),
        home.join(".local/share/flatpak/exports/share/applications"),
    ] {
        for path in files(&dir, "desktop") {
            if let Some(name) = desktop_name(&path) {
                found.push(Candidate {
                    name,
                    version: None,
                    bundle_id: path
                        .file_stem()
                        .and_then(|stem| stem.to_str())
                        .map(str::to_owned),
                    exact_case: false,
                });
            }
        }
    }
    for dir in [
        PathBuf::from("/usr/bin"),
        PathBuf::from("/usr/local/bin"),
        PathBuf::from("/opt"),
        home.join(".local/bin"),
        home.join("bin"),
        home.join("Applications"),
    ] {
        if let Ok(entries) = fs::read_dir(&dir) {
            for entry in entries.flatten() {
                if let Some(name) = entry.file_name().to_str() {
                    let name = name.strip_suffix(".AppImage").unwrap_or(name);
                    found.push(Candidate {
                        name: name.to_owned(),
                        version: None,
                        bundle_id: None,
                        exact_case: true,
                    });
                }
            }
        }
    }
    found
}

fn files(dir: &Path, extension: &str) -> Vec<PathBuf> {
    fs::read_dir(dir)
        .map(|entries| {
            entries
                .flatten()
                .map(|entry| entry.path())
                .filter(|path| path.extension().is_some_and(|e| e == extension))
                .collect()
        })
        .unwrap_or_default()
}

/// The untranslated `Name=` of the `[Desktop Entry]` group.
fn desktop_name(path: &Path) -> Option<String> {
    let text = fs::read_to_string(path).ok()?;
    let mut in_entry = false;
    for line in text.lines().take(512) {
        let line = line.trim();
        if line.starts_with('[') {
            in_entry = line == "[Desktop Entry]";
        } else if in_entry && let Some(name) = line.strip_prefix("Name=") {
            return Some(name.trim().to_owned());
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn macos(home: &Path) -> Vec<Candidate> {
    let mut found = Vec::new();
    for dir in [PathBuf::from("/Applications"), home.join("Applications")] {
        for bundle in files(&dir, "app") {
            let info = bundle.join("Contents/Info.plist");
            let Ok(plist::Value::Dictionary(info)) = plist::Value::from_file(&info) else {
                continue;
            };
            let text = |key: &str| {
                info.get(key)
                    .and_then(plist::Value::as_string)
                    .map(str::to_owned)
            };
            let name = bundle
                .file_name()
                .and_then(|name| name.to_str())
                .map(str::to_owned)
                .or_else(|| text("CFBundleName"));
            if let Some(name) = name {
                found.push(Candidate {
                    name,
                    version: text("CFBundleShortVersionString"),
                    bundle_id: text("CFBundleIdentifier"),
                    exact_case: false,
                });
            }
        }
    }
    found
}

#[cfg(not(target_os = "macos"))]
fn macos(_home: &Path) -> Vec<Candidate> {
    Vec::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn signatures() -> Vec<LocalHostApplicationSignature> {
        vec![LocalHostApplicationSignature {
            signature_id: "cursor".into(),
            name: "Cursor".into(),
            names: vec!["Cursor.app".into(), "Cursor".into()],
            bundle_ids: vec!["com.todesktop.230313mzl4w4u92".into()],
        }]
    }

    #[test]
    fn exact_names_and_bundles_match_and_lookalikes_do_not() {
        let candidate = |name: &str, bundle: Option<&str>| Candidate {
            name: name.into(),
            version: None,
            bundle_id: bundle.map(Into::into),
            exact_case: false,
        };
        let binary = |name: &str| Candidate {
            name: name.into(),
            version: None,
            bundle_id: None,
            exact_case: true,
        };
        let signatures = signatures();
        assert!(identify(&candidate("Cursor", None), &signatures).is_some());
        assert!(identify(&candidate("cursor.app", None), &signatures).is_some());
        assert!(
            identify(
                &candidate("Editor", Some("com.todesktop.230313mzl4w4u92")),
                &signatures
            )
            .is_some()
        );
        assert!(identify(&binary("Cursor"), &signatures).is_some());
        assert!(identify(&binary("cursor"), &signatures).is_none());
        for name in ["Cursor Utilities", "cursor-theme", "evil.Cursor"] {
            assert!(
                identify(&candidate(name, None), &signatures).is_none(),
                "{name}"
            );
        }
    }

    #[test]
    fn desktop_entries_are_read_from_the_user_directory() {
        let home = tempfile::tempdir().unwrap();
        let apps = home.path().join(".local/share/applications");
        fs::create_dir_all(&apps).unwrap();
        fs::write(
            apps.join("cursor.desktop"),
            "[Desktop Action new]\nName=New Window\n[Desktop Entry]\nName=Cursor\nExec=/opt/cursor --secret\n",
        )
        .unwrap();
        fs::write(apps.join("gimp.desktop"), "[Desktop Entry]\nName=GIMP\n").unwrap();
        let (records, collector) = collect(home.path(), LocalHostOs::Linux, &signatures());
        assert!(records.contains(&LocalHostRecord::InstalledApplication {
            signature_id: "cursor".into(),
            name: "Cursor".into(),
            version: None,
            publisher: None,
            bundle_id: Some("cursor".into()),
        }));
        assert!(!format!("{records:?}").contains("GIMP"));
        assert!(collector.examined >= 2);
    }
}
