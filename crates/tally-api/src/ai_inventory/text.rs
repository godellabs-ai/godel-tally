//! Plain-language conclusions shared by every client. Each sentence states only what its evidence
//! establishes: installed is not running, a grant is not use, an owner is not an actor.

use serde::Serialize;

use super::model::EvidenceState;

#[must_use]
pub fn state_label(state: EvidenceState) -> &'static str {
    match state {
        EvidenceState::RequestObserved => "Request observed",
        EvidenceState::Running => "Running",
        EvidenceState::NetworkContact => "Network contact",
        EvidenceState::BrowserVisit => "Browser visit",
        EvidenceState::DnsLookup => "DNS lookup",
        EvidenceState::ActivityReported => "Activity reported",
        EvidenceState::ProcessStart => "Process start reported",
        EvidenceState::Stopped => "Not running now",
        EvidenceState::Configured => "Configured",
        EvidenceState::Installed => "Installed",
        EvidenceState::FilesOnDisk => "Files on disk",
        EvidenceState::SeatAssigned => "Seat assigned",
        EvidenceState::AccessGranted => "Access granted",
        EvidenceState::Reported => "Reported",
    }
}

fn caveat(state: EvidenceState) -> &'static str {
    match state {
        EvidenceState::RequestObserved => "a past request, not proof it is running now",
        EvidenceState::Running => "seen running when the computer was scanned, not proof of AI use",
        EvidenceState::NetworkContact => "destination contact, not necessarily an AI request",
        EvidenceState::BrowserVisit => {
            "a page visit recorded by the browser, not a prompt or request"
        }
        EvidenceState::DnsLookup => "a lookup only; no connection or request established",
        EvidenceState::ActivityReported | EvidenceState::ProcessStart => "current liveness unknown",
        EvidenceState::Stopped => "seen running at an earlier scan, not at the latest one",
        EvidenceState::Configured => "execution not established",
        EvidenceState::Installed => "execution unknown",
        EvidenceState::FilesOnDisk => "not seen running; use not established",
        EvidenceState::SeatAssigned => "use not established",
        EvidenceState::AccessGranted => "device and use not established",
        EvidenceState::Reported => "activity not established",
    }
}

fn verb(state: EvidenceState) -> &'static str {
    match state {
        EvidenceState::RequestObserved => "reported an AI request",
        EvidenceState::Running => "saw this running",
        EvidenceState::NetworkContact => "reported destination contact",
        EvidenceState::BrowserVisit => "recorded browser visits",
        EvidenceState::DnsLookup => "reported a DNS lookup",
        EvidenceState::ActivityReported => "reported activity",
        EvidenceState::ProcessStart => "reported a process start",
        EvidenceState::Stopped => "saw this running earlier",
        EvidenceState::Configured => "reports this as configured",
        EvidenceState::Installed => "reports this application installed",
        EvidenceState::FilesOnDisk => "found these model files",
        EvidenceState::SeatAssigned => "reports a seat assignment",
        EvidenceState::AccessGranted => "reports granted access",
        EvidenceState::Reported => "reported this resource",
    }
}

/// Network activity comes from an address; a process or a browser visit is on the computer.
fn preposition(state: EvidenceState) -> &'static str {
    match state {
        EvidenceState::Running | EvidenceState::Stopped | EvidenceState::BrowserVisit => "on",
        _ if state.is_activity() => "from",
        _ => "on",
    }
}

/// Collapses source lifecycle states into the overview's vocabulary.
#[must_use]
pub fn lifecycle(state: Option<&str>) -> &'static str {
    match state {
        Some("reported_installed" | "reported_present") => "current",
        Some("stale") => "stale",
        Some("no_longer_reported" | "device_no_longer_reported") => "no_longer_reported",
        Some("identification_changed") => "identification_changed",
        Some("collection_in_progress" | "collection_incomplete" | "not_collected") => "incomplete",
        Some(_) | None => "unknown",
    }
}

#[must_use]
pub fn lifecycle_label(lifecycle: &str) -> &'static str {
    match lifecycle {
        "current" => "Currently reported",
        "stale" => "Stale",
        "no_longer_reported" => "No longer reported",
        "identification_changed" => "Identification changed",
        "incomplete" => "Incomplete coverage",
        "not_applicable" => "Activity evidence only",
        _ => "Inventory state unknown",
    }
}

/// e.g. "Installed; execution unknown" or "No longer reported; last reported installed".
#[must_use]
pub fn evidence_summary(state: EvidenceState, lifecycle: &str) -> String {
    let label = state_label(state);
    if state.is_activity() {
        return format!("{label}; {}", caveat(state));
    }
    match lifecycle {
        "no_longer_reported" => {
            format!("No longer reported; last reported {}", label.to_lowercase())
        }
        "identification_changed" => {
            format!("{label}; identification changed, not confirmed removed")
        }
        "stale" | "incomplete" => format!(
            "{label}; {} ({})",
            caveat(state),
            lifecycle_label(lifecycle).to_lowercase()
        ),
        _ => format!("{label}; {}", caveat(state)),
    }
}

/// "grant subject" → "grant subjects"; phrases keep their qualifier singular.
pub fn plural(label: &str) -> String {
    match label.split_once(' ') {
        Some(("user", rest)) => format!("users {rest}"),
        _ => format!("{label}s"),
    }
}

/// Several records of one kind from one source, e.g. every user's grant to one application.
#[must_use]
pub fn evidence_group_sentence(
    state: EvidenceState,
    source: &str,
    location: Option<&str>,
    count: usize,
) -> String {
    let what = match state {
        EvidenceState::AccessGranted => "user grants (consent to this app)",
        EvidenceState::SeatAssigned => "seat assignments",
        EvidenceState::Installed => "installations",
        EvidenceState::FilesOnDisk => "model file records",
        EvidenceState::Running => "running records",
        EvidenceState::Stopped => "earlier running records",
        EvidenceState::Configured => "configuration records",
        EvidenceState::ProcessStart => "process starts",
        EvidenceState::NetworkContact => "network contacts",
        EvidenceState::BrowserVisit => "browser visit records",
        EvidenceState::DnsLookup => "DNS lookups",
        EvidenceState::RequestObserved => "observed requests",
        EvidenceState::ActivityReported | EvidenceState::Reported => "reports",
    };
    let place = location
        .map(|l| format!(" {} {l}", preposition(state)))
        .unwrap_or_default();
    format!(
        "{source} reports {count} {what}{place}. {}.",
        capitalise(caveat(state))
    )
}

/// What a row means in plain words, for rows whose evidence is easy to misread.
#[must_use]
pub fn meaning(
    name: &str,
    location: Option<&str>,
    states: &[(EvidenceState, usize)],
    people: usize,
) -> Option<String> {
    let count = |s: EvidenceState| {
        states
            .iter()
            .find(|(state, _)| *state == s)
            .map_or(0, |(_, n)| *n)
    };
    let place = location.unwrap_or("this tenant");
    let registered = count(EvidenceState::Configured) > 0;
    if count(EvidenceState::AccessGranted) > 0 {
        return Some(format!(
            "{name} is {}connected to {place}, and {people} {} consented to let it access their account data (delegated OAuth permissions). Consent shows who connected the app, not who uses it or how often.",
            if registered {
                "registered as an application and "
            } else {
                ""
            },
            if people == 1 {
                "user has"
            } else {
                "users have"
            },
        ));
    }
    if count(EvidenceState::SeatAssigned) > 0 {
        return Some(format!(
            "{people} {} assigned a {name} seat in {place}. A seat is a licence, not proof of use.",
            if people == 1 {
                "person is"
            } else {
                "people are"
            },
        ));
    }
    if registered && place.contains("tenant") {
        return Some(format!(
            "{name} is registered as an application in {place}. No user consent was reported, so nobody is shown as using it."
        ));
    }
    None
}

/// One sentence naming the reporting source and only what it established.
#[must_use]
pub fn evidence_sentence(
    state: EvidenceState,
    source: &str,
    location: Option<&str>,
    outcome: Option<&str>,
) -> String {
    let place = location
        .map(|l| format!(" {} {l}", preposition(state)))
        .unwrap_or_default();
    let outcome = outcome
        .map(|o| format!("; latest reported action: {o}"))
        .unwrap_or_default();
    format!(
        "{source} {}{place}{outcome}. {}.",
        verb(state),
        capitalise(caveat(state))
    )
}

/// The relationship shown beside a name. Grants and seats describe a subject, never an actor.
#[must_use]
pub fn role_label(role: &str, state: Option<EvidenceState>) -> String {
    match (role, state) {
        ("associated_user", Some(EvidenceState::AccessGranted)) | ("grant_subject", _) => {
            "user who consented".into()
        }
        ("associated_user", Some(EvidenceState::SeatAssigned)) | ("seat_assignee", _) => {
            "seat assignee".into()
        }
        ("request_actor", _) => "authenticated request user".into(),
        ("source_reported_user", _) => "user reported with this evidence".into(),
        ("process_account", _) => "reported process account".into(),
        ("assigned_owner", _) => "assigned device owner".into(),
        ("primary_user", _) => "primary device user".into(),
        ("enrolled_by", _) => "enrolled the device".into(),
        ("last_logged_in", _) => "last logged-in user".into(),
        ("associated_user", _) => "associated user".into(),
        ("associated_group", _) => "associated group".into(),
        ("service_principal", _) => "service identity".into(),
        ("cloud_principal", _) => "cloud workload identity".into(),
        ("creator", _) => "creator".into(),
        ("key_owner", _) => "key owner".into(),
        (other, _) => other.replace('_', " "),
    }
}

/// Only these roles describe someone who did something with this evidence.
#[must_use]
pub fn is_actor_role(role: &str) -> bool {
    matches!(
        role,
        "request_actor" | "process_account" | "source_reported_user"
    )
}

#[must_use]
pub fn is_service_role(role: &str) -> bool {
    matches!(role, "service_principal" | "cloud_principal")
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Association {
    pub role: String,
    pub label: Option<String>,
    /// `observed`, `correlated`, `ambiguous`, `unresolved` or `expired`.
    pub status: String,
    pub source: Option<String>,
    pub basis: String,
    pub valid_until: Option<String>,
    pub observation_id: Option<uuid::Uuid>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct IdentitySummary {
    /// `single`, `multiple`, `ambiguous`, `unknown` or `expired`.
    pub kind: &'static str,
    pub label: String,
    pub detail: String,
}

/// Summarises associations without choosing a latest or universal owner.
#[must_use]
pub fn identity_summary(
    associations: &[Association],
    state: Option<EvidenceState>,
    truncated: bool,
) -> IdentitySummary {
    let current: Vec<&Association> = associations
        .iter()
        .filter(|a| a.status != "expired" && a.status != "unresolved")
        .collect();
    if current.iter().any(|a| a.status == "ambiguous")
        && !current.iter().any(|a| a.status == "observed")
    {
        return IdentitySummary {
            kind: "ambiguous",
            label: "Ambiguous identity".into(),
            detail: "Sources report conflicting or multiple candidates; none is chosen.".into(),
        };
    }
    let mut people: Vec<(&str, Vec<&Association>)> = Vec::new();
    for association in current.iter().filter(|a| a.status != "ambiguous") {
        let Some(label) = association.label.as_deref() else {
            continue;
        };
        match people.iter_mut().find(|(name, _)| *name == label) {
            Some((_, items)) => items.push(association),
            None => people.push((label, vec![association])),
        }
    }
    let more = if truncated { " · more not shown" } else { "" };
    if let [(label, items)] = people.as_slice() {
        let mut roles: Vec<&str> = items.iter().map(|a| a.role.as_str()).collect();
        roles.dedup();
        let proven = roles.iter().any(|r| is_actor_role(r) || is_service_role(r));
        let mut sources: Vec<&str> = items.iter().filter_map(|a| a.source.as_deref()).collect();
        sources.sort_unstable();
        sources.dedup();
        let roles = roles
            .iter()
            .map(|r| role_label(r, state))
            .collect::<Vec<_>>()
            .join(", ");
        return IdentitySummary {
            kind: "single",
            label: (*label).to_owned(),
            detail: format!(
                "{}{}{}{more}",
                capitalise(&roles),
                if proven { "" } else { ", not a proven user" },
                if sources.is_empty() {
                    String::new()
                } else {
                    format!(" · {}", sources.join(", "))
                }
            ),
        };
    }
    if people.len() > 1 {
        let mut roles: Vec<&str> = people
            .iter()
            .flat_map(|(_, items)| items.iter().map(|a| a.role.as_str()))
            .collect();
        roles.sort_unstable();
        roles.dedup();
        return IdentitySummary {
            kind: "multiple",
            label: if let [role] = roles.as_slice() {
                format!("{} {}", people.len(), plural(&role_label(role, state)))
            } else {
                format!("{} associated identities", people.len())
            },
            detail: match roles.as_slice() {
                ["grant_subject"] => {
                    format!("Each consented to this app; consent is not proof of use{more}")
                }
                ["seat_assignee"] => format!("Each holds a seat; a seat is not proof of use{more}"),
                [role] => format!("Same role: {}{more}", role_label(role, state)),
                _ => format!("Roles differ; open for the basis of each{more}"),
            },
        };
    }
    if associations.iter().any(|a| a.status == "expired") {
        return IdentitySummary {
            kind: "expired",
            label: "Association expired".into(),
            detail: "A previous association is no longer valid for this evidence.".into(),
        };
    }
    IdentitySummary {
        kind: "unknown",
        label: "Not reported".into(),
        detail: if matches!(
            state,
            Some(EvidenceState::NetworkContact | EvidenceState::DnsLookup)
        ) {
            "The source did not report a user for this contact.".into()
        } else {
            "No source reports an associated identity.".into()
        },
    }
}

/// The name shown for a place AI was found. A bare address is called what it is, an unidentified
/// source, instead of posing as a device; a computer's fully qualified name is shortened to its
/// host name (the full name stays in the detail view); cloud and tenant names are shown as given.
#[must_use]
pub fn location_display(kind: &str, label: &str) -> String {
    let label = label.trim();
    match (kind, label) {
        ("source_address", "") => "Unidentified source".into(),
        ("source_address", label) => format!("Unidentified source · {label}"),
        (_, "") => "Location not reported".into(),
        ("device", label) if label.parse::<std::net::IpAddr>().is_ok() => {
            format!("Unidentified source · {label}")
        }
        ("device", label) => short_host(label).to_owned(),
        ("tenant", label) => short_tenant(label),
        (_, label) => label.to_owned(),
    }
}

/// The place as the map's Location column words it: a word for the kind of place, then its name
/// (`Device · nw-lt-1000`, `Cloud · Microsoft Entra · 734a9822…`, `Network · 10.100.12.41`).
#[must_use]
pub fn map_label(kind: &str, label: &str) -> String {
    let label = label.trim();
    let shown = location_display(kind, label);
    let ip = label.parse::<std::net::IpAddr>().is_ok();
    match kind {
        "source_address" if label.is_empty() => "Network".into(),
        "source_address" => format!("Network · {label}"),
        "device" if ip => format!("Network · {label}"),
        "device" if label.is_empty() => shown,
        "device" => format!("Device · {shown}"),
        "tenant" if !label.is_empty() => {
            let name: Vec<&str> = shown
                .split_whitespace()
                .filter(|word| !word.eq_ignore_ascii_case("tenant"))
                .collect();
            format!("Cloud · {}", name.join(" "))
        }
        _ => shown,
    }
}

/// A tenant name as people read it: a repeated word is dropped ("GitHub · tenant tenant" is
/// "GitHub · tenant") and a long native ID is cut to its first characters.
fn short_tenant(label: &str) -> String {
    let mut words: Vec<String> = Vec::new();
    for word in label.split_whitespace() {
        let id_like = word.len() > 16 && word.chars().all(|c| c.is_ascii_hexdigit() || c == '-');
        let word = if id_like {
            format!("{}…", word.chars().take(8).collect::<String>())
        } else {
            word.to_owned()
        };
        if words
            .last()
            .is_none_or(|last| !last.eq_ignore_ascii_case(&word))
        {
            words.push(word);
        }
    }
    words.join(" ")
}

/// `nw-lt-1000.corp.example.com` shows as `nw-lt-1000`. Anything with spaces, or that starts with a
/// number (an address), is not a host name and is left alone.
fn short_host(label: &str) -> &str {
    let host = label.split('.').next().unwrap_or(label);
    if label.contains(char::is_whitespace)
        || host.is_empty()
        || host.chars().all(|c| c.is_ascii_digit())
    {
        label
    } else {
        host
    }
}

/// The full name behind a shortened display name, for a tooltip or detail view.
#[must_use]
pub fn location_full(kind: &str, label: &str) -> Option<String> {
    let label = label.trim();
    (location_display(kind, label) != label && !label.is_empty()).then(|| label.to_owned())
}

/// A source address can be a proxy or NAT; it never identifies a unique device.
#[must_use]
pub fn location_note(kind: &str) -> Option<&'static str> {
    (kind == "source_address")
        .then_some("A network address can be a proxy or NAT; it does not identify one device.")
}

fn capitalise(value: &str) -> String {
    let mut chars = value.chars();
    chars
        .next()
        .map(|first| first.to_uppercase().chain(chars).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn association(role: &str, label: Option<&str>, status: &str) -> Association {
        Association {
            role: role.into(),
            label: label.map(str::to_owned),
            status: status.into(),
            source: None,
            basis: String::new(),
            valid_until: None,
            observation_id: None,
        }
    }

    #[test]
    fn inventory_states_never_read_as_running_or_used() {
        assert_eq!(
            evidence_summary(EvidenceState::Installed, "current"),
            "Installed; execution unknown"
        );
        assert_eq!(
            evidence_summary(EvidenceState::Configured, "current"),
            "Configured; execution not established"
        );
        assert_eq!(
            evidence_summary(EvidenceState::SeatAssigned, "current"),
            "Seat assigned; use not established"
        );
        assert_eq!(
            evidence_summary(EvidenceState::AccessGranted, "current"),
            "Access granted; device and use not established"
        );
        assert_eq!(
            evidence_summary(EvidenceState::ProcessStart, "current"),
            "Process start reported; current liveness unknown"
        );
        for state in [
            EvidenceState::Installed,
            EvidenceState::Configured,
            EvidenceState::ProcessStart,
            EvidenceState::SeatAssigned,
            EvidenceState::AccessGranted,
        ] {
            let text = evidence_summary(state, "current").to_lowercase();
            assert!(
                !text.contains("running") && !text.contains("stopped") && !text.contains("in use"),
                "{text}"
            );
        }
        assert_eq!(
            evidence_summary(EvidenceState::RequestObserved, "current"),
            "Request observed; a past request, not proof it is running now"
        );
    }

    #[test]
    fn no_longer_reported_is_not_uninstalled() {
        let text = evidence_summary(
            EvidenceState::Installed,
            lifecycle(Some("no_longer_reported")),
        );
        assert_eq!(text, "No longer reported; last reported installed");
        assert!(!text.contains("uninstall") && !text.contains("removed"));
        assert_eq!(
            evidence_summary(EvidenceState::Installed, lifecycle(Some("stale"))),
            "Installed; execution unknown (stale)"
        );
        assert_eq!(
            lifecycle(Some("device_no_longer_reported")),
            "no_longer_reported"
        );
        assert_eq!(lifecycle(Some("collection_incomplete")), "incomplete");
        assert_eq!(lifecycle(Some("reported_installed")), "current");
        assert!(
            evidence_summary(
                EvidenceState::Installed,
                lifecycle(Some("identification_changed"))
            )
            .contains("not confirmed removed")
        );
    }

    #[test]
    fn sentences_name_the_source_and_keep_a_blocked_outcome() {
        assert_eq!(
            evidence_sentence(
                EvidenceState::NetworkContact,
                "Zscaler",
                Some("LAP-042"),
                Some("Blocked")
            ),
            "Zscaler reported destination contact from LAP-042; latest reported action: Blocked. Destination contact, not necessarily an AI request."
        );
        assert_eq!(
            evidence_sentence(EvidenceState::Installed, "Jamf", Some("MBP-017"), None),
            "Jamf reports this application installed on MBP-017. Execution unknown."
        );
        assert_eq!(
            evidence_sentence(
                EvidenceState::Running,
                "MBP-017 · jdoe",
                Some("MBP-017"),
                None
            ),
            "MBP-017 · jdoe saw this running on MBP-017. Seen running when the computer was scanned, not proof of AI use."
        );
    }

    #[test]
    fn owners_grant_subjects_and_seats_are_not_proven_users() {
        let mut owner = association("assigned_owner", Some("Bob"), "correlated");
        owner.source = Some("Intune".into());
        assert_eq!(
            identity_summary(&[owner], Some(EvidenceState::Installed), false),
            IdentitySummary {
                kind: "single",
                label: "Bob".into(),
                detail: "Assigned device owner, not a proven user · Intune".into()
            }
        );
        assert_eq!(
            identity_summary(
                &[association("associated_user", Some("Dana"), "observed")],
                Some(EvidenceState::AccessGranted),
                false
            )
            .detail,
            "User who consented, not a proven user"
        );
        assert_eq!(
            role_label("associated_user", Some(EvidenceState::SeatAssigned)),
            "seat assignee"
        );
        assert_eq!(
            identity_summary(
                &[association("request_actor", Some("Alice"), "observed")],
                None,
                false
            )
            .detail,
            "Authenticated request user"
        );
    }

    #[test]
    fn iam_roles_are_service_identities() {
        let summary = identity_summary(
            &[association(
                "cloud_principal",
                Some("runtime-role"),
                "correlated",
            )],
            Some(EvidenceState::Configured),
            false,
        );
        assert_eq!(summary.detail, "Cloud workload identity");
        assert!(!summary.detail.to_lowercase().contains("user"));
    }

    #[test]
    fn shared_devices_keep_every_user() {
        let both = [
            association("last_logged_in", Some("Ann"), "correlated"),
            association("last_logged_in", Some("Raj"), "correlated"),
        ];
        assert_eq!(
            identity_summary(&both, None, false),
            IdentitySummary {
                kind: "multiple",
                label: "2 last logged-in users".into(),
                detail: "Same role: last logged-in user".into()
            }
        );
        let mixed = [
            association("assigned_owner", Some("Ann"), "correlated"),
            association("request_actor", Some("Raj"), "observed"),
        ];
        assert_eq!(
            identity_summary(&mixed, None, false).detail,
            "Roles differ; open for the basis of each"
        );
        let same = [
            association("assigned_owner", Some("Ann"), "correlated"),
            association("primary_user", Some("Ann"), "correlated"),
        ];
        assert_eq!(
            identity_summary(&same, None, false).detail,
            "Assigned device owner, primary device user, not a proven user"
        );
        assert!(
            identity_summary(&both, None, true)
                .detail
                .contains("more not shown")
        );
    }

    #[test]
    fn unknown_ambiguous_and_expired_stay_explicit() {
        assert_eq!(
            identity_summary(
                &[association("assigned_owner", Some("Ann"), "ambiguous")],
                None,
                false
            )
            .kind,
            "ambiguous"
        );
        assert_eq!(
            identity_summary(
                &[association("request_actor", None, "unresolved")],
                Some(EvidenceState::NetworkContact),
                false
            )
            .detail,
            "The source did not report a user for this contact."
        );
        let expired = identity_summary(
            &[association("assigned_owner", Some("Ann"), "expired")],
            None,
            false,
        );
        assert_eq!(expired.kind, "expired");
        assert_ne!(expired.label, "Ann");
        assert_eq!(identity_summary(&[], None, false).label, "Not reported");
    }

    #[test]
    fn source_addresses_are_not_devices() {
        assert_eq!(
            location_display("source_address", "10.0.0.5"),
            "Unidentified source · 10.0.0.5"
        );
        assert_eq!(
            location_display("device", "10.0.0.5"),
            "Unidentified source · 10.0.0.5"
        );
        assert_eq!(location_display("device", "  "), "Location not reported");
        assert!(location_note("source_address").is_some() && location_note("device").is_none());
    }

    #[test]
    fn computers_show_their_short_host_name() {
        assert_eq!(
            location_display("device", "nw-lt-1000.corp.example.com"),
            "nw-lt-1000"
        );
        assert_eq!(
            location_full("device", "nw-lt-1000.corp.example.com").as_deref(),
            Some("nw-lt-1000.corp.example.com")
        );
        assert_eq!(location_display("device", "MBP-017"), "MBP-017");
        assert_eq!(location_full("device", "MBP-017"), None);
        assert_eq!(
            location_display("device", "AWS instance at 10.100.12.41"),
            "AWS instance at 10.100.12.41"
        );
        assert_eq!(
            location_display("account", "AWS · us-east-1"),
            "AWS · us-east-1"
        );
        assert_eq!(
            location_display("tenant", "AWS AgentCore · tenant runtimes:us-east-1"),
            "AWS AgentCore · tenant runtimes:us-east-1"
        );
        assert_eq!(
            location_display(
                "tenant",
                "Microsoft Entra · tenant 734a9822-652b-4efe-a23e-13afcb6e5578"
            ),
            "Microsoft Entra · tenant 734a9822…"
        );
        assert_eq!(
            map_label("device", "nw-lt-1000.corp.example.com"),
            "Device · nw-lt-1000"
        );
        assert_eq!(map_label("device", "10.0.0.5"), "Network · 10.0.0.5");
        assert_eq!(
            map_label("source_address", "10.0.0.5"),
            "Network · 10.0.0.5"
        );
        assert_eq!(map_label("device", ""), "Location not reported");
        assert_eq!(
            map_label(
                "tenant",
                "Microsoft Entra · tenant 734a9822-652b-4efe-a23e-13afcb6e5578"
            ),
            "Cloud · Microsoft Entra · 734a9822…"
        );
        assert_eq!(
            map_label("tenant", "SaaS inventory · tenant northwind.example"),
            "Cloud · SaaS inventory · northwind.example"
        );
    }

    #[test]
    fn many_grants_read_as_consent_not_use() {
        assert_eq!(plural("grant subject"), "grant subjects");
        assert_eq!(plural("user who consented"), "users who consented");
        assert_eq!(
            plural("user reported with this evidence"),
            "users reported with this evidence"
        );
        let sentence = evidence_group_sentence(
            EvidenceState::AccessGranted,
            "Entra ID",
            Some("Microsoft Entra · tenant t"),
            500,
        );
        assert!(sentence.starts_with("Entra ID reports 500 user grants (consent to this app) on Microsoft Entra · tenant t."), "{sentence}");
        let text = meaning(
            "Notion",
            Some("Microsoft Entra · tenant t"),
            &[
                (EvidenceState::Configured, 1),
                (EvidenceState::AccessGranted, 500),
            ],
            500,
        )
        .unwrap();
        assert!(text.contains("registered as an application"), "{text}");
        assert!(text.contains("500 users have consented"), "{text}");
        assert!(text.contains("not who uses it"), "{text}");
        assert!(
            meaning(
                "Cursor",
                Some("hlc-wl-1"),
                &[(EvidenceState::Installed, 1)],
                1
            )
            .is_none()
        );
        let summary = identity_summary(
            &(0..3)
                .map(|n| Association {
                    role: "grant_subject".into(),
                    label: Some(format!("p{n}")),
                    status: "observed".into(),
                    source: None,
                    basis: String::new(),
                    valid_until: None,
                    observation_id: None,
                })
                .collect::<Vec<_>>(),
            Some(EvidenceState::Configured),
            false,
        );
        assert_eq!(summary.label, "3 users who consented");
        assert!(summary.detail.contains("not proof of use"));
    }
}
