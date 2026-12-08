//! Browser history, reduced on the device to registry products and active days.
//!
//! Only the history database itself is opened (see [`HISTORY_FILES`]). Each URL is reduced to
//! its host, matched against the registry and dropped; titles are never selected. What leaves
//! this module is one record per product and browser: last active day and active days in 30.
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
};

use chrono::{DateTime, Duration, NaiveDate, Utc};
use tally_core::{
    BrowserFamily, LOCAL_HOST_ACTIVE_WINDOW_DAYS, LOCAL_HOST_BROWSER_LOOKBACK_DAYS,
    LocalHostBrowserProduct, LocalHostCollector, LocalHostCollectorKind, LocalHostOs,
    LocalHostRecord, SnapshotCollectionStatus,
};

use crate::sqlite::{SqliteError, open_in_memory};

/// The only browser files the scanner opens. Cookies, saved passwords, autofill, sessions,
/// local storage, cache and bookmarks are never read.
pub const HISTORY_FILES: [&str; 3] = ["History", "places.sqlite", "History.db"];

/// Microseconds between 1601-01-01 (Chromium) and the Unix epoch.
const CHROMIUM_EPOCH_OFFSET_MICROS: i64 = 11_644_473_600_000_000;
/// Seconds between the Unix epoch and 2001-01-01 (Safari).
const SAFARI_EPOCH_OFFSET_SECONDS: f64 = 978_307_200.0;
const MAX_VISITS_PER_PROFILE: i64 = 2_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Chromium,
    Firefox,
    Safari,
}

struct Install {
    family: BrowserFamily,
    format: Format,
    root: PathBuf,
}

fn installs(home: &Path, os: LocalHostOs) -> Vec<Install> {
    let chromium = |family, root: PathBuf| Install {
        family,
        format: Format::Chromium,
        root,
    };
    let firefox = |root: PathBuf| Install {
        family: BrowserFamily::Firefox,
        format: Format::Firefox,
        root,
    };
    match os {
        LocalHostOs::Linux => {
            let config = home.join(".config");
            vec![
                chromium(BrowserFamily::Chrome, config.join("google-chrome")),
                chromium(BrowserFamily::Chrome, config.join("google-chrome-beta")),
                chromium(BrowserFamily::Chromium, config.join("chromium")),
                chromium(
                    BrowserFamily::Chromium,
                    home.join("snap/chromium/common/chromium"),
                ),
                chromium(BrowserFamily::Edge, config.join("microsoft-edge")),
                chromium(
                    BrowserFamily::Brave,
                    config.join("BraveSoftware/Brave-Browser"),
                ),
                chromium(BrowserFamily::Vivaldi, config.join("vivaldi")),
                chromium(BrowserFamily::Opera, config.join("opera")),
                firefox(home.join(".mozilla/firefox")),
                firefox(home.join("snap/firefox/common/.mozilla/firefox")),
                firefox(home.join(".var/app/org.mozilla.firefox/.mozilla/firefox")),
            ]
        }
        LocalHostOs::Macos => {
            let support = home.join("Library/Application Support");
            vec![
                chromium(BrowserFamily::Chrome, support.join("Google/Chrome")),
                chromium(BrowserFamily::Chromium, support.join("Chromium")),
                chromium(BrowserFamily::Edge, support.join("Microsoft Edge")),
                chromium(
                    BrowserFamily::Brave,
                    support.join("BraveSoftware/Brave-Browser"),
                ),
                chromium(BrowserFamily::Arc, support.join("Arc/User Data")),
                chromium(BrowserFamily::Vivaldi, support.join("Vivaldi")),
                chromium(
                    BrowserFamily::Opera,
                    support.join("com.operasoftware.Opera"),
                ),
                chromium(
                    BrowserFamily::Opera,
                    support.join("com.operasoftware.OperaGX"),
                ),
                chromium(BrowserFamily::Comet, support.join("Comet")),
                chromium(BrowserFamily::Dia, support.join("Dia/User Data")),
                firefox(support.join("Firefox/Profiles")),
                Install {
                    family: BrowserFamily::Safari,
                    format: Format::Safari,
                    root: home.join("Library/Safari"),
                },
            ]
        }
        LocalHostOs::Windows => Vec::new(),
    }
}

/// History databases under one browser install: Chromium `Default` and `Profile N`, every
/// Firefox profile, or Safari's single database.
fn databases(install: &Install) -> std::io::Result<Vec<PathBuf>> {
    match install.format {
        Format::Safari => Ok(candidate(install.root.join(HISTORY_FILES[2]))
            .into_iter()
            .collect()),
        Format::Chromium | Format::Firefox => {
            let file = if install.format == Format::Chromium {
                HISTORY_FILES[0]
            } else {
                HISTORY_FILES[1]
            };
            let mut found = Vec::new();
            // Opera keeps its profile in the root folder itself; others use subfolders.
            if let Some(path) = candidate(install.root.join(file)) {
                found.push(path);
            }
            for entry in fs::read_dir(&install.root)? {
                if let Some(path) = candidate(entry?.path().join(file)) {
                    found.push(path);
                }
            }
            found.sort();
            Ok(found)
        }
    }
}

/// A history file to open: present, or present but blocked. Only a missing file is skipped,
/// so a file the OS refuses to show is opened, fails, and is reported as access denied.
fn candidate(path: PathBuf) -> Option<PathBuf> {
    match fs::metadata(&path) {
        Ok(metadata) => metadata.is_file().then_some(path),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) if error.kind() == std::io::ErrorKind::NotADirectory => None,
        Err(_) => Some(path),
    }
}

#[derive(Default)]
struct Days(BTreeMap<String, BTreeSet<NaiveDate>>);

impl Days {
    fn record(&mut self, products: &[LocalHostBrowserProduct], url: &str, at: DateTime<Utc>) {
        let Some(host) = host(url) else {
            return;
        };
        if let Some(product) = products
            .iter()
            .find(|product| product.hosts.iter().any(|matcher| matcher.matches(&host)))
        {
            self.0
                .entry(product.product_id.clone())
                .or_default()
                .insert(at.date_naive());
        }
    }
}

/// Scheme and host only; the rest of the URL is never retained.
fn host(url: &str) -> Option<String> {
    let parsed = url::Url::parse(url).ok()?;
    matches!(parsed.scheme(), "http" | "https")
        .then(|| parsed.host_str().map(str::to_ascii_lowercase))
        .flatten()
}

pub(crate) fn collect(
    home: &Path,
    os: LocalHostOs,
    products: &[LocalHostBrowserProduct],
    now: DateTime<Utc>,
) -> (Vec<LocalHostRecord>, Vec<LocalHostCollector>) {
    let since = now - Duration::days(LOCAL_HOST_BROWSER_LOOKBACK_DAYS - 1);
    let mut per_family: BTreeMap<BrowserFamily, (SnapshotCollectionStatus, u32)> = BTreeMap::new();
    let mut days = BTreeMap::<(String, BrowserFamily), BTreeSet<NaiveDate>>::new();
    for install in installs(home, os) {
        // A folder the OS will not let this process see is a gap, not an absent browser:
        // `Path::exists` answers false for both, which hid blocked browsers entirely.
        match fs::metadata(&install.root) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                let entry = per_family
                    .entry(install.family)
                    .or_insert((SnapshotCollectionStatus::Complete, 0));
                entry.0 = worse(entry.0, status_for_io(&error));
                continue;
            }
        }
        let entry = per_family
            .entry(install.family)
            .or_insert((SnapshotCollectionStatus::Complete, 0));
        let databases = match databases(&install) {
            Ok(databases) => databases,
            Err(error) => {
                entry.0 = worse(entry.0, status_for_io(&error));
                continue;
            }
        };
        for database in databases {
            let mut found = Days::default();
            match read(&database, install.format, products, since, &mut found) {
                Ok(()) => entry.1 += 1,
                Err(error) => {
                    entry.0 = worse(
                        entry.0,
                        if error.access_denied() {
                            SnapshotCollectionStatus::AccessDenied
                        } else {
                            SnapshotCollectionStatus::Incomplete
                        },
                    );
                }
            }
            for (product, dates) in found.0 {
                days.entry((product, install.family))
                    .or_default()
                    .extend(dates);
            }
        }
    }
    let today = now.date_naive();
    let window = i64::from(LOCAL_HOST_ACTIVE_WINDOW_DAYS);
    let records = days
        .into_iter()
        .filter_map(|((product_id, browser), dates)| {
            let last_active_day = *dates.iter().next_back()?;
            let active_days_30 = dates
                .iter()
                .filter(|day| (0..window).contains(&(today - **day).num_days()))
                .count();
            Some(LocalHostRecord::BrowserAiUse {
                product_id,
                browser,
                last_active_day,
                active_days_30: u8::try_from(active_days_30)
                    .unwrap_or(LOCAL_HOST_ACTIVE_WINDOW_DAYS),
            })
        })
        .collect();
    let collectors = per_family
        .into_iter()
        .map(|(family, (status, examined))| LocalHostCollector {
            kind: LocalHostCollectorKind::BrowserHistory,
            scope: Some(family_slug(family).into()),
            status,
            examined,
        })
        .collect();
    (records, collectors)
}

fn read(
    database: &Path,
    format: Format,
    products: &[LocalHostBrowserProduct],
    since: DateTime<Utc>,
    days: &mut Days,
) -> Result<(), SqliteError> {
    let connection = open_in_memory(database)?;
    match format {
        Format::Chromium => {
            let threshold = since.timestamp_micros() + CHROMIUM_EPOCH_OFFSET_MICROS;
            let mut statement = connection.prepare(
                "SELECT u.url, v.visit_time FROM visits v JOIN urls u ON u.id = v.url
                 WHERE v.visit_time >= ?1 ORDER BY v.visit_time DESC LIMIT ?2",
            )?;
            let rows = statement.query_map((threshold, MAX_VISITS_PER_PROFILE), |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
            })?;
            for row in rows {
                let (url, micros) = row?;
                if let Some(at) =
                    DateTime::from_timestamp_micros(micros - CHROMIUM_EPOCH_OFFSET_MICROS)
                {
                    days.record(products, &url, at);
                }
            }
        }
        Format::Firefox => {
            let mut statement = connection.prepare(
                "SELECT p.url, v.visit_date FROM moz_historyvisits v
                 JOIN moz_places p ON p.id = v.place_id
                 WHERE v.visit_date >= ?1 ORDER BY v.visit_date DESC LIMIT ?2",
            )?;
            let rows = statement
                .query_map((since.timestamp_micros(), MAX_VISITS_PER_PROFILE), |row| {
                    Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
                })?;
            for row in rows {
                let (url, micros) = row?;
                if let Some(at) = DateTime::from_timestamp_micros(micros) {
                    days.record(products, &url, at);
                }
            }
        }
        Format::Safari => {
            #[allow(clippy::cast_precision_loss)]
            let threshold = since.timestamp() as f64 - SAFARI_EPOCH_OFFSET_SECONDS;
            let mut statement = connection.prepare(
                "SELECT i.url, v.visit_time FROM history_visits v
                 JOIN history_items i ON i.id = v.history_item
                 WHERE v.visit_time >= ?1 ORDER BY v.visit_time DESC LIMIT ?2",
            )?;
            let rows = statement.query_map((threshold, MAX_VISITS_PER_PROFILE), |row| {
                Ok((row.get::<_, String>(0)?, row.get::<_, f64>(1)?))
            })?;
            for row in rows {
                let (url, seconds) = row?;
                #[allow(clippy::cast_possible_truncation)]
                let unix = (seconds + SAFARI_EPOCH_OFFSET_SECONDS) as i64;
                if let Some(at) = DateTime::from_timestamp(unix, 0) {
                    days.record(products, &url, at);
                }
            }
        }
    }
    Ok(())
}

fn status_for_io(error: &std::io::Error) -> SnapshotCollectionStatus {
    if error.kind() == std::io::ErrorKind::PermissionDenied {
        SnapshotCollectionStatus::AccessDenied
    } else {
        SnapshotCollectionStatus::Incomplete
    }
}

fn worse(
    current: SnapshotCollectionStatus,
    next: SnapshotCollectionStatus,
) -> SnapshotCollectionStatus {
    if current == SnapshotCollectionStatus::Complete {
        next
    } else {
        current
    }
}

pub(crate) fn family_slug(family: BrowserFamily) -> &'static str {
    match family {
        BrowserFamily::Chrome => "chrome",
        BrowserFamily::Edge => "edge",
        BrowserFamily::Brave => "brave",
        BrowserFamily::Arc => "arc",
        BrowserFamily::Opera => "opera",
        BrowserFamily::Vivaldi => "vivaldi",
        BrowserFamily::Chromium => "chromium",
        BrowserFamily::Firefox => "firefox",
        BrowserFamily::Comet => "comet",
        BrowserFamily::Dia => "dia",
        BrowserFamily::Safari => "safari",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rusqlite::Connection;
    use tally_core::LocalHostHostMatcher;

    fn products() -> Vec<LocalHostBrowserProduct> {
        vec![
            LocalHostBrowserProduct {
                product_id: "app.openai.chatgpt".into(),
                name: "ChatGPT".into(),
                hosts: vec![LocalHostHostMatcher {
                    host: "chatgpt.com".into(),
                    suffix: true,
                }],
            },
            LocalHostBrowserProduct {
                product_id: "app.anthropic.claude".into(),
                name: "Claude".into(),
                hosts: vec![LocalHostHostMatcher {
                    host: "claude.ai".into(),
                    suffix: false,
                }],
            },
        ]
    }

    fn now() -> DateTime<Utc> {
        "2026-11-12T10:00:00Z".parse().unwrap()
    }

    fn chromium_profile(home: &Path, dir: &str, visits: &[(&str, &str)]) {
        let profile = home.join(dir);
        fs::create_dir_all(&profile).unwrap();
        let db = Connection::open(profile.join("History")).unwrap();
        db.execute_batch(
            "CREATE TABLE urls(id INTEGER PRIMARY KEY, url TEXT, title TEXT);
             CREATE TABLE visits(id INTEGER PRIMARY KEY, url INTEGER, visit_time INTEGER);
             CREATE TABLE cookies(value TEXT); INSERT INTO cookies VALUES ('secret');",
        )
        .unwrap();
        for (index, (url, at)) in (0_i64..).zip(visits) {
            let at: DateTime<Utc> = at.parse().unwrap();
            db.execute(
                "INSERT INTO urls VALUES (?1, ?2, 'Private conversation title')",
                (index, url),
            )
            .unwrap();
            db.execute(
                "INSERT INTO visits(url, visit_time) VALUES (?1, ?2)",
                (index, at.timestamp_micros() + CHROMIUM_EPOCH_OFFSET_MICROS),
            )
            .unwrap();
        }
    }

    #[test]
    fn chromium_and_firefox_history_reduce_to_products_and_days() {
        let home = tempfile::tempdir().unwrap();
        chromium_profile(
            home.path(),
            ".config/google-chrome/Default",
            &[
                ("https://chatgpt.com/c/123-private", "2026-11-12T09:00:00Z"),
                ("https://chatgpt.com/c/456", "2026-11-12T08:00:00Z"),
                ("https://chatgpt.com/", "2026-11-03T08:00:00Z"),
                ("https://example.com/claude.ai", "2026-11-11T08:00:00Z"),
                ("https://claude.ai.evil.example/", "2026-11-11T08:00:00Z"),
                ("https://chatgpt.com/", "2026-07-01T08:00:00Z"),
            ],
        );
        chromium_profile(
            home.path(),
            ".config/google-chrome/Profile 2",
            &[("https://claude.ai/new", "2026-09-20T08:00:00Z")],
        );
        let firefox = home.path().join(".mozilla/firefox/abc.default");
        fs::create_dir_all(&firefox).unwrap();
        let db = Connection::open(firefox.join("places.sqlite")).unwrap();
        db.execute_batch(
            "PRAGMA journal_mode=WAL;
             CREATE TABLE moz_places(id INTEGER PRIMARY KEY, url TEXT, title TEXT);
             CREATE TABLE moz_historyvisits(id INTEGER PRIMARY KEY, place_id INTEGER, visit_date INTEGER);
             INSERT INTO moz_places VALUES (1, 'https://www.chatgpt.com/g/x', 't');",
        )
        .unwrap();
        let at: DateTime<Utc> = "2026-11-10T08:00:00Z".parse().unwrap();
        db.execute(
            "INSERT INTO moz_historyvisits(place_id, visit_date) VALUES (1, ?1)",
            [at.timestamp_micros()],
        )
        .unwrap();

        let (records, collectors) = collect(home.path(), LocalHostOs::Linux, &products(), now());
        drop(db);
        let day = |value: &str| value.parse::<NaiveDate>().unwrap();
        assert_eq!(
            records,
            vec![
                LocalHostRecord::BrowserAiUse {
                    product_id: "app.anthropic.claude".into(),
                    browser: BrowserFamily::Chrome,
                    last_active_day: day("2026-09-20"),
                    active_days_30: 0,
                },
                LocalHostRecord::BrowserAiUse {
                    product_id: "app.openai.chatgpt".into(),
                    browser: BrowserFamily::Chrome,
                    last_active_day: day("2026-11-12"),
                    active_days_30: 2,
                },
                LocalHostRecord::BrowserAiUse {
                    product_id: "app.openai.chatgpt".into(),
                    browser: BrowserFamily::Firefox,
                    last_active_day: day("2026-11-10"),
                    active_days_30: 1,
                },
            ]
        );
        assert_eq!(collectors.len(), 2);
        assert!(
            collectors
                .iter()
                .all(|c| c.status == SnapshotCollectionStatus::Complete)
        );
        assert_eq!(collectors[0].scope.as_deref(), Some("chrome"));
        assert_eq!(collectors[0].examined, 2);
        let wire = serde_json::to_string(&records).unwrap();
        assert!(!wire.contains("chatgpt.com") && !wire.contains("title") && !wire.contains("123"));
    }

    #[test]
    fn unreadable_profiles_are_reported_as_gaps() {
        let home = tempfile::tempdir().unwrap();
        let profile = home.path().join(".config/chromium/Default");
        fs::create_dir_all(&profile).unwrap();
        fs::write(profile.join("History"), b"not a database").unwrap();
        let (records, collectors) = collect(home.path(), LocalHostOs::Linux, &products(), now());
        assert_eq!(records, [] as [LocalHostRecord; 0]);
        assert_eq!(collectors[0].status, SnapshotCollectionStatus::Incomplete);
        assert_eq!(collectors[0].examined, 0);
    }

    /// macOS answers "not permitted" for browser data the process may not read. A blocked
    /// profile or browser folder must show as access denied, never as an absent browser.
    #[cfg(unix)]
    #[test]
    fn blocked_profiles_and_browsers_are_access_denied_not_missing() {
        use std::os::unix::fs::PermissionsExt;
        if nix::unistd::geteuid().is_root() {
            return;
        }
        let home = tempfile::tempdir().unwrap();
        chromium_profile(
            home.path(),
            ".config/google-chrome/Default",
            &[("https://claude.ai/new", "2026-10-20T09:00:00Z")],
        );
        let profile = home.path().join(".config/google-chrome/Default");
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o000)).unwrap();
        fs::create_dir_all(home.path().join(".config/blocked")).unwrap();
        let (records, collectors) = collect(home.path(), LocalHostOs::Linux, &products(), now());
        fs::set_permissions(&profile, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(records, [] as [LocalHostRecord; 0]);
        let chrome = collectors
            .iter()
            .find(|c| c.scope.as_deref() == Some("chrome"))
            .expect("a blocked Chrome profile is reported");
        assert_eq!(chrome.status, SnapshotCollectionStatus::AccessDenied);

        let config = home.path().join(".config");
        fs::set_permissions(&config, fs::Permissions::from_mode(0o000)).unwrap();
        let (_, collectors) = collect(home.path(), LocalHostOs::Linux, &products(), now());
        fs::set_permissions(&config, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(
            collectors
                .iter()
                .any(|c| c.scope.as_deref() == Some("chrome")
                    && c.status == SnapshotCollectionStatus::AccessDenied),
            "a browser folder that cannot be seen is a gap: {collectors:?}"
        );
    }

    #[test]
    fn a_profile_in_the_browser_folder_itself_is_read() {
        let home = tempfile::tempdir().unwrap();
        chromium_profile(
            home.path(),
            ".config/opera",
            &[("https://chatgpt.com/", "2026-10-20T09:00:00Z")],
        );
        let (records, _) = collect(home.path(), LocalHostOs::Linux, &products(), now());
        assert_eq!(records.len(), 1, "{records:?}");
    }

    #[test]
    fn only_history_databases_are_ever_opened() {
        assert_eq!(HISTORY_FILES, ["History", "places.sqlite", "History.db"]);
        let source = include_str!("browser.rs");
        for forbidden in [
            "Cookies",
            "Login Data",
            "Web Data",
            "cookies.sqlite",
            "logins.json",
        ] {
            assert_eq!(
                source.matches(&format!("\"{forbidden}\"")).count(),
                1,
                "{forbidden} may appear only in this test"
            );
        }
    }
}
