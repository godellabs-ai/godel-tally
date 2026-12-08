//! Read-only package identification. Signature data is not executable scanner code.
use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
use tally_core::SnapshotCollectionStatus;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MdmApplication {
    pub id: String,
    pub name: String,
    pub version: Option<String>,
    pub publisher: Option<String>,
    pub bundle_id: Option<String>,
    pub reported_at: Option<chrono::DateTime<chrono::Utc>>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MdmSoftwareInventory {
    pub status: SnapshotCollectionStatus,
    pub examined: u32,
    pub applications: Vec<MdmApplication>,
}

#[derive(Deserialize)]
struct Catalog {
    version: String,
    rules: Vec<Rule>,
}
/// The surface an identified product is shown under: what it is for, not how it was found.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SoftwareCategory {
    /// Coding agents, AI editors and AI command-line tools.
    Coding,
    /// Local model runtimes and model apps.
    Models,
    /// AI browsers and AI browser extensions.
    Browser,
    /// Every other AI application.
    Apps,
}

impl SoftwareCategory {
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Coding => "coding",
            Self::Models => "models",
            Self::Browser => "browser",
            Self::Apps => "apps",
        }
    }
}

#[derive(Debug, Deserialize)]
pub struct Rule {
    pub id: String,
    pub name: String,
    pub category: SoftwareCategory,
    pub names: Vec<String>,
    pub bundle_ids: Vec<String>,
}
fn catalog() -> &'static Catalog {
    static CATALOG: OnceLock<Catalog> = OnceLock::new();
    CATALOG.get_or_init(|| {
        serde_json::from_str(include_str!(
            "../../../registry-data/software-signatures.json"
        ))
        .expect("embedded software signatures validated by tests")
    })
}
pub fn software_rules() -> &'static [Rule] {
    &catalog().rules
}
pub fn software_signature_version() -> &'static str {
    &catalog().version
}

/// Exact application/bundle names only. Never fold arbitrary publisher prefixes or words.
pub fn identify_software(app: &MdmApplication) -> Option<(&'static Rule, &'static str)> {
    if let Some(bundle) = &app.bundle_id
        && let Some(rule) = catalog().rules.iter().find(|r| {
            r.bundle_ids
                .iter()
                .any(|id| id.eq_ignore_ascii_case(bundle))
        })
    {
        return Some((rule, "bundle_identifier"));
    }
    let name = application_name(&app.name);
    catalog().rules.iter().find_map(|rule| {
        rule.names
            .iter()
            .any(|candidate| {
                let candidate = application_name(candidate);
                name == candidate
                    || app.version.as_ref().is_some_and(|version| {
                        !version.is_empty()
                            && version.len() <= 128
                            && version
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b))
                            && (name.eq_ignore_ascii_case(&format!("{candidate} {version}"))
                                || name.eq_ignore_ascii_case(&format!("{candidate} v{version}")))
                    })
            })
            .then_some((rule, "application_name"))
    })
}

fn application_name(value: &str) -> String {
    let name = value.trim().to_ascii_lowercase();
    name.strip_suffix(".app")
        .or_else(|| name.strip_suffix(".exe"))
        .unwrap_or(&name)
        .to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn signatures_do_not_collapse_unrelated_names_or_versions() {
        let mut app = MdmApplication {
            id: "source-id".into(),
            name: "Cursor".into(),
            version: Some("0.48.1".into()),
            publisher: None,
            bundle_id: None,
            reported_at: None,
        };
        assert_eq!(identify_software(&app).unwrap().0.id, "cursor");
        app.name = "Grok Build.app".into();
        assert_eq!(identify_software(&app).unwrap().0.id, "cursor");
        app.name = "Cursor 0.48.1".into();
        assert!(identify_software(&app).is_some());
        for name in [
            "Cursor 2024 Backup Utility",
            "evil.Cursor",
            "Microsoft 365",
            "Cursor Utilities",
            "Cursor 9.9",
        ] {
            app.name = name.into();
            assert!(identify_software(&app).is_none(), "{name}");
        }
        app.bundle_id = Some("com.todesktop.230313mzl4w4u92".into());
        assert_eq!(identify_software(&app).unwrap().1, "bundle_identifier");
        let mut ids = std::collections::BTreeSet::new();
        for rule in &catalog().rules {
            assert!(ids.insert(&rule.id));
            assert!(!rule.names.is_empty() || !rule.bundle_ids.is_empty());
        }
    }
}
