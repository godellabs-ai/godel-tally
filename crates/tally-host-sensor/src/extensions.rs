//! AI extensions in code editors and browsers, matched by extension ID. Only the manifest's
//! identity and version are read; extension storage and settings are not.
use std::{
    fs,
    path::{Path, PathBuf},
};

use tally_core::{
    ExtensionHost, LocalHostCollector, LocalHostCollectorKind, LocalHostExtensionSignature,
    LocalHostOs, LocalHostRecord, SnapshotCollectionStatus,
};

/// Editor and browser extensions, reported as two collectors (`editor`, `browser`) so a browser
/// folder the OS blocks does not make editor extensions look unread.
pub(crate) fn collect(
    home: &Path,
    os: LocalHostOs,
    signatures: &[LocalHostExtensionSignature],
) -> (Vec<LocalHostRecord>, Vec<LocalHostCollector>) {
    let mut records = Vec::new();
    let mut editor = (SnapshotCollectionStatus::Complete, 0_u32);
    for (host, dir) in editor_dirs(home) {
        editor.0 = crate::blocked(&dir).unwrap_or(editor.0);
        for (id, version) in editor_extensions(&dir) {
            editor.1 += 1;
            push(&mut records, signatures, host, &id, version);
        }
    }
    let mut browser = (SnapshotCollectionStatus::Complete, 0_u32);
    for (host, root) in browser_roots(home, os) {
        browser.0 = crate::blocked(&root).unwrap_or(browser.0);
        for (id, version) in browser_extensions(&root) {
            browser.1 += 1;
            push(&mut records, signatures, host, &id, version);
        }
    }
    records.sort_by_key(|record| format!("{record:?}"));
    records.dedup_by(|a, b| key(a) == key(b));
    let collectors = [("editor", editor), ("browser", browser)]
        .into_iter()
        .map(|(scope, (status, examined))| LocalHostCollector {
            kind: LocalHostCollectorKind::Extensions,
            scope: Some(scope.into()),
            status,
            examined,
        })
        .collect();
    (records, collectors)
}

fn key(record: &LocalHostRecord) -> Option<(ExtensionHost, &str)> {
    match record {
        LocalHostRecord::Extension {
            host, extension_id, ..
        } => Some((*host, extension_id)),
        _ => None,
    }
}

fn push(
    records: &mut Vec<LocalHostRecord>,
    signatures: &[LocalHostExtensionSignature],
    host: ExtensionHost,
    id: &str,
    version: Option<String>,
) {
    if let Some(signature) = signatures.iter().find(|s| {
        s.hosts.contains(&host)
            && s.extension_ids
                .iter()
                .any(|known| known.eq_ignore_ascii_case(id))
    }) {
        records.push(LocalHostRecord::Extension {
            host,
            extension_id: id.to_ascii_lowercase(),
            version,
            signature_id: signature.signature_id.clone(),
        });
    }
}

fn editor_dirs(home: &Path) -> Vec<(ExtensionHost, PathBuf)> {
    vec![
        (ExtensionHost::Vscode, home.join(".vscode/extensions")),
        (
            ExtensionHost::Vscode,
            home.join(".vscode-insiders/extensions"),
        ),
        (
            ExtensionHost::Vscode,
            home.join(".vscode-server/extensions"),
        ),
        (ExtensionHost::Cursor, home.join(".cursor/extensions")),
        (ExtensionHost::Windsurf, home.join(".windsurf/extensions")),
        // VS Code forks keep their extensions under the home directory on every OS.
        (
            ExtensionHost::Antigravity,
            home.join(".antigravity/extensions"),
        ),
        // Antigravity IDE, the renamed app, keeps a folder of its own.
        (
            ExtensionHost::Antigravity,
            home.join(".antigravity-ide/extensions"),
        ),
        // Windsurf's successor app from the same company.
        (ExtensionHost::Windsurf, home.join(".devin/extensions")),
        (ExtensionHost::Kiro, home.join(".kiro/extensions")),
        (ExtensionHost::Trae, home.join(".trae/extensions")),
        (ExtensionHost::Vscodium, home.join(".vscode-oss/extensions")),
    ]
}

/// `publisher.name` and version from each extension's `package.json`.
fn editor_extensions(dir: &Path) -> Vec<(String, Option<String>)> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Vec::new();
    };
    entries
        .flatten()
        .filter_map(|entry| {
            let manifest = fs::read(entry.path().join("package.json")).ok()?;
            let value: serde_json::Value = serde_json::from_slice(&manifest).ok()?;
            let publisher = value.get("publisher")?.as_str()?;
            let name = value.get("name")?.as_str()?;
            let version = value
                .get("version")
                .and_then(|v| v.as_str())
                .map(str::to_owned);
            Some((format!("{publisher}.{name}"), version))
        })
        .collect()
}

fn browser_roots(home: &Path, os: LocalHostOs) -> Vec<(ExtensionHost, PathBuf)> {
    match os {
        LocalHostOs::Linux => {
            let config = home.join(".config");
            vec![
                (ExtensionHost::Chrome, config.join("google-chrome")),
                (ExtensionHost::Chrome, config.join("chromium")),
                (ExtensionHost::Edge, config.join("microsoft-edge")),
                (
                    ExtensionHost::Brave,
                    config.join("BraveSoftware/Brave-Browser"),
                ),
            ]
        }
        LocalHostOs::Macos => {
            let support = home.join("Library/Application Support");
            vec![
                (ExtensionHost::Chrome, support.join("Google/Chrome")),
                (ExtensionHost::Chrome, support.join("Chromium")),
                (ExtensionHost::Edge, support.join("Microsoft Edge")),
                (
                    ExtensionHost::Brave,
                    support.join("BraveSoftware/Brave-Browser"),
                ),
            ]
        }
        LocalHostOs::Windows => Vec::new(),
    }
}

/// Chromium keeps each extension under `<profile>/Extensions/<id>/<version>/`. Only the
/// directory names are read.
fn browser_extensions(root: &Path) -> Vec<(String, Option<String>)> {
    let Ok(profiles) = fs::read_dir(root) else {
        return Vec::new();
    };
    let mut found = Vec::new();
    for profile in profiles.flatten() {
        let Ok(extensions) = fs::read_dir(profile.path().join("Extensions")) else {
            continue;
        };
        for extension in extensions.flatten() {
            let Some(id) = extension.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if id.len() != 32 || !id.bytes().all(|b| (b'a'..=b'p').contains(&b)) {
                continue;
            }
            let version = fs::read_dir(extension.path()).ok().and_then(|versions| {
                versions
                    .flatten()
                    .filter_map(|v| v.file_name().into_string().ok())
                    .max()
            });
            found.push((
                id,
                version.map(|v| v.split('_').next().unwrap_or(&v).to_owned()),
            ));
        }
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn editor_and_browser_extensions_match_by_id_and_host() {
        let home = tempfile::tempdir().unwrap();
        let copilot = home
            .path()
            .join(".vscode/extensions/github.copilot-1.250.0");
        fs::create_dir_all(&copilot).unwrap();
        fs::write(
            copilot.join("package.json"),
            r#"{"publisher":"GitHub","name":"copilot","version":"1.250.0","contributes":{}}"#,
        )
        .unwrap();
        let other = home
            .path()
            .join(".cursor/extensions/esbenp.prettier-vscode-11.0.0");
        fs::create_dir_all(&other).unwrap();
        fs::write(
            other.join("package.json"),
            r#"{"publisher":"esbenp","name":"prettier-vscode","version":"11.0.0"}"#,
        )
        .unwrap();
        let grammarly = home.path().join(
            ".config/google-chrome/Default/Extensions/kbfnbcaeplbcioakkpcpgfkobkghlhen/14.1.0_0",
        );
        fs::create_dir_all(&grammarly).unwrap();
        let signatures = vec![
            LocalHostExtensionSignature {
                signature_id: "extension.github.copilot".into(),
                name: "GitHub Copilot".into(),
                hosts: vec![ExtensionHost::Vscode, ExtensionHost::Cursor],
                extension_ids: vec!["github.copilot".into()],
            },
            LocalHostExtensionSignature {
                signature_id: "extension.grammarly".into(),
                name: "Grammarly".into(),
                hosts: vec![ExtensionHost::Chrome],
                extension_ids: vec!["kbfnbcaeplbcioakkpcpgfkobkghlhen".into()],
            },
        ];
        let (records, collectors) = collect(home.path(), LocalHostOs::Linux, &signatures);
        assert_eq!(
            collectors.iter().map(|c| c.examined).collect::<Vec<_>>(),
            [2, 1],
            "editor, then browser"
        );
        assert_eq!(
            records,
            vec![
                LocalHostRecord::Extension {
                    host: ExtensionHost::Chrome,
                    extension_id: "kbfnbcaeplbcioakkpcpgfkobkghlhen".into(),
                    version: Some("14.1.0".into()),
                    signature_id: "extension.grammarly".into(),
                },
                LocalHostRecord::Extension {
                    host: ExtensionHost::Vscode,
                    extension_id: "github.copilot".into(),
                    version: Some("1.250.0".into()),
                    signature_id: "extension.github.copilot".into(),
                },
            ]
        );
    }

    #[test]
    fn vscode_forks_are_read_from_their_own_home_folders() {
        let home = tempfile::tempdir().unwrap();
        for (folder, label) in [
            (".antigravity/extensions", "antigravity"),
            (".kiro/extensions", "kiro"),
            (".trae/extensions", "trae"),
            (".vscode-oss/extensions", "vscodium"),
        ] {
            let dir = home
                .path()
                .join(folder)
                .join(format!("{label}-copilot-1.0.0"));
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("package.json"),
                r#"{"publisher":"GitHub","name":"copilot","version":"1.0.0"}"#,
            )
            .unwrap();
        }
        let signatures = vec![LocalHostExtensionSignature {
            signature_id: "extension.github.copilot".into(),
            name: "GitHub Copilot".into(),
            hosts: vec![
                ExtensionHost::Antigravity,
                ExtensionHost::Kiro,
                ExtensionHost::Trae,
                ExtensionHost::Vscodium,
            ],
            extension_ids: vec!["github.copilot".into()],
        }];
        let (records, _) = collect(home.path(), LocalHostOs::Linux, &signatures);
        let mut hosts = records
            .iter()
            .filter_map(|record| match record {
                LocalHostRecord::Extension { host, .. } => Some(*host),
                _ => None,
            })
            .collect::<Vec<_>>();
        hosts.sort();
        assert_eq!(
            hosts,
            [
                ExtensionHost::Antigravity,
                ExtensionHost::Kiro,
                ExtensionHost::Trae,
                ExtensionHost::Vscodium
            ]
        );
    }

    #[test]
    fn antigravity_ide_and_devin_folders_are_read() {
        let home = tempfile::tempdir().unwrap();
        for folder in [".antigravity-ide/extensions", ".devin/extensions"] {
            let dir = home
                .path()
                .join(folder)
                .join("anthropic.claude-code-2.1.339");
            fs::create_dir_all(&dir).unwrap();
            fs::write(
                dir.join("package.json"),
                r#"{"publisher":"Anthropic","name":"claude-code","version":"2.1.339"}"#,
            )
            .unwrap();
        }
        let signatures = vec![LocalHostExtensionSignature {
            signature_id: "extension.anthropic.claude-code".into(),
            name: "Claude Code".into(),
            hosts: vec![ExtensionHost::Antigravity, ExtensionHost::Windsurf],
            extension_ids: vec!["anthropic.claude-code".into()],
        }];
        let (records, _) = collect(home.path(), LocalHostOs::Macos, &signatures);
        let hosts = records
            .iter()
            .filter_map(|record| match record {
                LocalHostRecord::Extension { host, .. } => Some(*host),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(hosts, [ExtensionHost::Antigravity, ExtensionHost::Windsurf]);
    }
}
