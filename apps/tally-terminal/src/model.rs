use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Dashboard,
    Inventory,
    Connectors,
    Events,
    Providers,
    Models,
    Mcp,
    Users,
    Audit,
}
impl Tab {
    /// Sidebar sections, named as in the web console. Providers, Models and MCP share
    /// "AI Registry"; the last two are administrator-only.
    pub const SECTIONS: [(&'static str, Self); 6] = [
        ("Start", Self::Dashboard),
        ("Overview", Self::Inventory),
        ("Connectors", Self::Connectors),
        ("AI Registry", Self::Providers),
        ("Users", Self::Users),
        ("Audit logs", Self::Audit),
    ];
    /// Sections everyone sees; administrators also get the rest.
    pub const MEMBER_SECTIONS: usize = 4;
    /// The sections a person can open.
    pub fn sections(admin: bool) -> &'static [(&'static str, Self)] {
        &Self::SECTIONS[..if admin {
            Self::SECTIONS.len()
        } else {
            Self::MEMBER_SECTIONS
        }]
    }
    pub const fn label(self) -> &'static str {
        match self {
            Self::Dashboard => "Start",
            Self::Inventory => "AI inventory",
            Self::Connectors => "Connectors",
            Self::Events => "Events",
            Self::Providers => "Providers",
            Self::Models => "Models",
            Self::Mcp => "MCP",
            Self::Users => "Users",
            Self::Audit => "Audit logs",
        }
    }
    /// Index into [`Self::SECTIONS`].
    pub const fn section(self) -> usize {
        match self {
            Self::Dashboard => 0,
            Self::Inventory | Self::Events => 1,
            Self::Connectors => 2,
            Self::Providers | Self::Models | Self::Mcp => 3,
            Self::Users => 4,
            Self::Audit => 5,
        }
    }
    /// The line under the page title, as in the web console.
    pub const fn subtitle(self) -> &'static str {
        match self {
            Self::Dashboard => "Set up Tally, learn how it works and find your way around.",
            Self::Inventory | Self::Events => {
                "AI findings, authorization decisions and connections across your estate."
            }
            Self::Connectors => "Add and manage discovery sources.",
            Self::Providers | Self::Models | Self::Mcp => {
                "Manage provider, model and MCP sanctions."
            }
            Self::Users => "Manage Tally console access.",
            Self::Audit => "Administrative and operational changes.",
        }
    }
    pub const fn path(self) -> &'static str {
        match self {
            Self::Dashboard => "/api/v1/tally/overview",
            Self::Inventory => "/api/v1/tally/ai-inventory",
            Self::Connectors => "/api/v1/tally/connectors",
            Self::Events => "/api/v1/tally/event-stream",
            Self::Providers => "/api/v1/tally/registry/providers",
            Self::Models => "/api/v1/tally/registry/models",
            Self::Mcp => "/api/v1/tally/registry/mcp",
            Self::Users => "/api/v1/auth/users",
            Self::Audit => "/api/v1/tally/audit",
        }
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Row {
    pub key: String,
    pub title: String,
    pub kind: String,
    pub state: String,
    pub seen: String,
    pub detail: Value,
}
fn text(value: &Value, path: &str) -> String {
    value.pointer(path).filter(|v| !v.is_null()).map_or_else(
        || "—".into(),
        |v| v.as_str().map_or_else(|| v.to_string(), str::to_owned),
    )
}
fn list(value: &Value, key: &str) -> Vec<Value> {
    value
        .get(key)
        .and_then(Value::as_array)
        .cloned()
        .unwrap_or_default()
}
fn decision(value: &Value) -> String {
    match value.as_bool() {
        Some(true) => "sanctioned",
        Some(false) => "unsanctioned",
        None => "authorization queue",
    }
    .into()
}

#[allow(clippy::too_many_lines)] // One explicit projection per existing API view; no inferred evidence.
pub(crate) fn rows(tab: Tab, value: &Value, history: bool) -> Vec<Row> {
    // Gate owns this route when embedding Tally. Its current registry is a tool page,
    // with decisions stored in Gate's tables; do not reinterpret it as standalone servers.
    if tab == Tab::Mcp && value.get("server_policy").is_some() {
        return list(value, "items").into_iter().map(|v| Row {
            key: text(&v, "/tool_id"),
            title: format!("{} / {}", text(&v, "/server_key"), text(&v, "/tool_name")),
            kind: "Gate MCP tool".into(),
            state: text(&v, "/status"),
            seen: "—".into(),
            detail: json!({"host_governance":"gate", "server_key":v["server_key"], "tool_name":v["tool_name"], "tool":v}),
        }).collect();
    }
    if history {
        return list(value, "items")
            .into_iter()
            .map(|v| Row {
                key: text(&v, "/run_id"),
                title: text(&v, "/run_id"),
                kind: format!(
                    "{} accepted / {} read",
                    text(&v, "/accepted"),
                    text(&v, "/records_read")
                ),
                state: text(&v, "/status"),
                seen: text(&v, "/completed_at"),
                detail: v,
            })
            .collect();
    }
    match tab {
        Tab::Dashboard => list(&value["inventory"], "items")
            .iter()
            .map(inventory_row)
            .collect(),
        Tab::Connectors => list(value, "items")
            .into_iter()
            .map(|v| {
                let id = text(&v, "/connector_instance_id");
                let job = list(value, "jobs")
                    .into_iter()
                    .find(|j| j["connector_instance_id"] == id);
                let mut detail = v.clone();
                detail["job"] = json!(job);
                for field in [
                    "software_coverage",
                    "oauth_coverage",
                    "oauth_runs",
                    "saas_inventory_coverage",
                    "saas_inventory_runs",
                ] {
                    detail[field] = json!(
                        list(value, field)
                            .into_iter()
                            .filter(|c| c["connector_instance_id"] == id)
                            .collect::<Vec<_>>()
                    );
                }
                Row {
                    key: id,
                    title: v["friendly_name"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .unwrap_or(v["display_name"].as_str().unwrap_or("Connector"))
                        .into(),
                    kind: coverage_summary(&detail, false)
                        .unwrap_or_else(|| text(&v, "/connector_type").replace('_', " ")),
                    state: if job.as_ref().is_some_and(|j| j["status"] == "paused") {
                        "paused".into()
                    } else {
                        text(&v, "/health")
                    },
                    seen: ago(&v["last_success_at"], chrono::Utc::now().timestamp_millis()),
                    detail,
                }
            })
            .collect(),
        Tab::Inventory => list(value, "items").iter().map(inventory_row).collect(),
        Tab::Events => list(value, "items")
            .into_iter()
            .map(|v| {
                let id = text(&v, "/observation_id");
                let mut detail = json!({"observation":v});
                for field in [
                    "identities",
                    "software_states",
                    "oauth_states",
                    "saas_inventory_states",
                    "mcp_decisions",
                ] {
                    if let Some(context) = value[field].get(&id) {
                        detail[field] = context.clone();
                    }
                }
                detail["findings"] = json!(
                    list(value, "findings")
                        .into_iter()
                        .filter(|f| f["observation_id"] == id)
                        .collect::<Vec<_>>()
                );
                let title = [
                    "/saas_inventory/evidence/value/name",
                    "/saas_inventory/evidence/value/application/name",
                    "/oauth/application/name",
                    "/software/name",
                    "/mcp/server_name",
                    "/agent/name",
                    "/process/executable",
                    "/destination/host",
                    "/destination/ip",
                ]
                .iter()
                .find_map(|p| v.pointer(p).and_then(Value::as_str))
                .unwrap_or("Collection evidence")
                .into();
                Row {
                    key: id,
                    title,
                    kind: text(&v, "/kind"),
                    state: v
                        .pointer("/saas_inventory/evidence/value/type")
                        .or_else(|| v.pointer("/saas_inventory/evidence/type"))
                        .or_else(|| v.pointer("/oauth/evidence/type"))
                        .or_else(|| v.pointer("/outcome/action"))
                        .and_then(Value::as_str)
                        .unwrap_or("reported")
                        .into(),
                    seen: when(&v["observed_at"]),
                    detail,
                }
            })
            .collect(),
        Tab::Users => list(value, "users")
            .into_iter()
            .map(|v| {
                let name = [text(&v, "/display_name"), text(&v, "/email")]
                    .into_iter()
                    .find(|n| n != "—")
                    .unwrap_or_else(|| "—".into());
                Row {
                    key: [text(&v, "/id"), text(&v, "/email")]
                        .into_iter()
                        .find(|k| k != "—")
                        .unwrap_or_default(),
                    title: name,
                    kind: text(&v, "/role"),
                    state: text(&v, "/email"),
                    seen: when(&v["created_at"]),
                    detail: v,
                }
            })
            .collect(),
        Tab::Audit => list(value, "items")
            .into_iter()
            .map(|v| Row {
                key: text(&v, "/audit_id"),
                title: text(&v, "/action"),
                kind: text(&v, "/actor"),
                state: format!("{} {}", text(&v, "/entity_type"), text(&v, "/entity_id")),
                seen: when(&v["at"]),
                detail: v,
            })
            .collect(),
        Tab::Providers | Tab::Models => value
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| Row {
                key: text(
                    v,
                    if tab == Tab::Providers {
                        "/provider_id"
                    } else {
                        "/model_id"
                    },
                ),
                title: text(v, "/name"),
                kind: text(
                    v,
                    if tab == Tab::Providers {
                        "/category"
                    } else {
                        "/family"
                    },
                ),
                state: decision(&v["sanctioned"]),
                seen: when(&v["last_used_at"]),
                detail: v.clone(),
            })
            .collect(),
        Tab::Mcp => list(value, "items")
            .into_iter()
            .flat_map(|server| {
                let key = text(&server, "/server_key");
                let name = text(&server, "/name");
                let mut rows = vec![Row {
                    key: key.clone(),
                    title: name.clone(),
                    kind: "MCP server".into(),
                    state: decision(&server["decision"]["sanctioned"]),
                    seen: text(&server, "/last_seen"),
                    detail: server.clone(),
                }];
                for tool in list(&server, "tools") {
                    let tool_name = text(&tool, "/name");
                    rows.push(Row {
                        key: format!("{key}/{tool_name}"),
                        title: format!("{name} / {tool_name}"),
                        kind: "MCP tool".into(),
                        state: decision(&tool["decision"]["sanctioned"]),
                        seen: text(&tool, "/last_seen"),
                        detail: json!({"server_key":key,"tool_name":tool_name,"tool":tool}),
                    });
                }
                rows
            })
            .collect(),
    }
}

/// A short, sortable time: "2026-10-29 07:00 UTC". Accepts epoch milliseconds or RFC 3339.
pub(crate) fn when(value: &Value) -> String {
    let time = value
        .as_i64()
        .and_then(chrono::DateTime::from_timestamp_millis)
        .or_else(|| {
            value
                .as_str()
                .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
                .map(|v| v.to_utc())
        });
    time.map_or_else(
        || "—".into(),
        |t| t.format("%Y-%m-%d %H:%M UTC").to_string(),
    )
}

/// One AI inventory row: AI, where, strongest evidence (with lifecycle) and identity summary.
pub(crate) fn inventory_row(item: &Value) -> Row {
    let lifecycle = item["lifecycle"]["value"].as_str().unwrap_or("unknown");
    let state = text(item, "/state/label");
    Row {
        key: text(item, "/key"),
        title: text(item, "/name"),
        kind: format!(
            "{} · {}",
            text(item, "/surface/label"),
            item.pointer("/location/display")
                .and_then(Value::as_str)
                .unwrap_or("location not reported")
        ),
        state: if matches!(lifecycle, "current" | "unknown" | "not_applicable") {
            state
        } else {
            format!("{state} · {}", text(item, "/lifecycle/label"))
        },
        seen: ago(
            &item["last_activity"],
            chrono::Utc::now().timestamp_millis(),
        ),
        detail: item.clone(),
    }
}

/// Collection coverage problems for one source, or None when its datasets are complete.
/// `unsupported` (a dataset the source cannot provide) is a limitation, not a failure, and is
/// listed only when `limitations` is set.
pub(crate) fn coverage_summary(detail: &Value, limitations: bool) -> Option<String> {
    let mut problems = Vec::new();
    for (field, label) in [
        ("software_coverage", "software"),
        ("oauth_coverage", "applications"),
        ("saas_inventory_coverage", "SaaS inventory"),
    ] {
        for coverage in list(detail, field) {
            let issues: Vec<String> = [
                ("access_denied", "denied"),
                ("incomplete", "incomplete"),
                ("not_collected", "not collected"),
                ("stale", "stale"),
                ("unsupported", "unsupported"),
            ]
            .iter()
            .filter(|(key, _)| limitations || *key != "unsupported")
            .filter_map(|(key, name)| {
                coverage[*key]
                    .as_u64()
                    .filter(|n| *n > 0)
                    .map(|n| format!("{n} {name}"))
            })
            .collect();
            if !issues.is_empty() {
                let dataset = coverage["dataset"]
                    .as_str()
                    .map(|d| format!(" ({})", d.replace('_', " ")))
                    .unwrap_or_default();
                problems.push(format!("{label}{dataset}: {}", issues.join(", ")));
            }
        }
    }
    problems.dedup();
    (!problems.is_empty()).then(|| problems.join(" · "))
}

/// "9h ago" style age for tables; detail views show absolute times.
pub(crate) fn ago(value: &Value, now: i64) -> String {
    let Some(time) = value.as_i64().or_else(|| {
        value
            .as_str()
            .and_then(|v| chrono::DateTime::parse_from_rfc3339(v).ok())
            .map(|v| v.timestamp_millis())
    }) else {
        return "—".into();
    };
    let minutes = (now - time).max(0) / 60_000;
    match minutes {
        0 => "just now".into(),
        1..=59 => format!("{minutes}m ago"),
        60..=1439 => format!("{}h ago", minutes / 60),
        _ => format!("{}d ago", minutes / 1440),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tone {
    Heading,
    Text,
    Muted,
    Warn,
}

/// The drawer's progressive sections as terminal lines; raw JSON stays one key away.
#[allow(clippy::too_many_lines)] // One linear rendering of the investigation sections.
pub(crate) fn item_lines(detail: &Value) -> Vec<(Tone, String)> {
    let item = &detail["item"];
    let mut out = vec![
        (Tone::Heading, text(item, "/name")),
        (
            Tone::Muted,
            format!(
                "{} · {}",
                text(item, "/surface/label"),
                item.pointer("/location/display")
                    .and_then(Value::as_str)
                    .unwrap_or("Location not reported")
            ),
        ),
        (Tone::Text, String::new()),
        (
            Tone::Text,
            format!("Evidence   {}", text(item, "/state/summary")),
        ),
        (
            Tone::Text,
            format!("Inventory  {}", text(item, "/lifecycle/label")),
        ),
        (
            Tone::Text,
            format!(
                "Identity   {} — {}",
                text(item, "/identity/summary/label"),
                text(item, "/identity/summary/detail")
            ),
        ),
        (
            Tone::Text,
            format!(
                "Review     {}{}",
                match item["review"]["status"].as_str() {
                    Some("sanctioned") => "sanctioned",
                    Some("unsanctioned") => "unsanctioned",
                    Some("authorization_queue") => "awaiting decision (authorization queue)",
                    Some(_) => "no decision applies (neutral inventory)",
                    None => "not reported",
                },
                if item["review"]["flagged"] == true {
                    " · flagged"
                } else {
                    ""
                }
            ),
        ),
    ];
    if item["lifecycle"]["value"] != "not_applicable" {
        out.insert(
            4,
            (
                Tone::Text,
                format!("Inventory  {}", text(item, "/lifecycle/label")),
            ),
        );
    }
    if item["location"]["hostname_keyed"] == true {
        out.push((
            Tone::Muted,
            "           Device matched by the hostname the source reported.".into(),
        ));
    }
    if let Some(meaning) = detail["meaning"].as_str() {
        out.push((Tone::Text, String::new()));
        out.push((Tone::Heading, "What this means".into()));
        out.push((Tone::Text, meaning.to_owned()));
    }
    let evidence = list(detail, "evidence");
    out.push((Tone::Text, String::new()));
    out.push((
        Tone::Heading,
        match detail["evidence_total"].as_u64() {
            Some(total) if total > evidence.len() as u64 => {
                format!(
                    "Evidence chain ({} kinds · {total} records)",
                    evidence.len()
                )
            }
            _ => format!("Evidence chain ({})", evidence.len()),
        },
    ));
    for (index, e) in evidence.iter().enumerate() {
        out.push((
            if e["in_scope"] == false {
                Tone::Muted
            } else {
                Tone::Text
            },
            format!(
                "{:>2}. [{}] {}",
                index + 1,
                text(e, "/state/label"),
                text(e, "/sentence")
            ),
        ));
        out.push((
            Tone::Muted,
            format!(
                "    First {} · last {}{}{}",
                when(&e["first_seen"]),
                when(&e["last_seen"]),
                e.pointer("/related/name")
                    .and_then(Value::as_str)
                    .map(|name| format!(" · {name}"))
                    .unwrap_or_default(),
                if e["in_scope"] == false {
                    " · outside the activity window"
                } else {
                    ""
                }
            ),
        ));
    }
    let associations = list(&item["identity"], "associations");
    out.push((Tone::Text, String::new()));
    out.push((Tone::Heading, "Associated identities".into()));
    // Grants and seats can name thousands of people: show counts by role and a preview.
    let total = item["identity"]["total"].as_u64().unwrap_or(0);
    if total > associations.len() as u64 {
        let roles: Vec<String> = list(&item["identity"], "roles")
            .iter()
            .map(|r| format!("{} {}", r["count"], text(r, "/role_label")))
            .collect();
        out.push((
            Tone::Text,
            format!(
                "{} · showing {} of {total}",
                roles.join(" · "),
                associations.len()
            ),
        ));
    }
    if associations.is_empty() {
        out.push((
            Tone::Muted,
            "No source reports an associated person or service identity.".into(),
        ));
    }
    for a in &associations {
        let status = a["status"].as_str().unwrap_or("observed");
        out.push((
            if status == "ambiguous" {
                Tone::Warn
            } else {
                Tone::Text
            },
            format!(
                "• {} · {}{}",
                a["label"].as_str().unwrap_or("Identity not reported"),
                text(a, "/role_label"),
                if status == "observed" {
                    String::new()
                } else {
                    format!(" ({status})")
                }
            ),
        ));
        out.push((Tone::Muted, format!("  {}", text(a, "/basis"))));
    }
    if item["identity"]["truncated"] == true {
        out.push((
            Tone::Muted,
            "Only the newest supporting observations were resolved.".into(),
        ));
    }
    out.push((
        Tone::Muted,
        "An owner, a user who consented or a seat assignee is an association, not proof of use."
            .into(),
    ));
    out.push((Tone::Text, String::new()));
    out.push((Tone::Heading, "Timeline".into()));
    out.push((
        Tone::Text,
        format!(
            "First observed  {}",
            when(&detail["timeline"]["first_observed"])
        ),
    ));
    out.push((
        Tone::Text,
        format!(
            "Last observed   {}",
            when(&detail["timeline"]["last_observed"])
        ),
    ));
    for note in list(&detail["timeline"], "notes") {
        out.push((
            Tone::Muted,
            format!("  {}", note.as_str().unwrap_or_default()),
        ));
    }
    out.push((
        Tone::Text,
        format!(
            "Created by      {}",
            if detail["creator"]["reported"] == true {
                list(&detail["creator"], "associations")
                    .iter()
                    .filter_map(|a| a["label"].as_str().map(str::to_owned))
                    .collect::<Vec<_>>()
                    .join(", ")
            } else {
                "Not reported".into()
            }
        ),
    ));
    let related = list(detail, "related_items");
    if !related.is_empty() {
        out.push((Tone::Text, String::new()));
        out.push((Tone::Heading, "Other AI at this location".into()));
        for r in related {
            out.push((
                Tone::Text,
                format!(
                    "• {} · {} · {}",
                    text(&r, "/name"),
                    text(&r, "/surface"),
                    text(&r, "/state")
                ),
            ));
        }
    }
    out
}

/// Which decision a reviewer can record on an inventory record, routed to its existing authority.
pub(crate) fn review_change(record: &Value, action: &str) -> Option<(String, Value)> {
    let detail = &record["detail"];
    let kind = detail["kind"].as_str().unwrap_or_default();
    let neutral = detail.get("software").is_some_and(|v| !v.is_null())
        || detail.get("oauth").is_some_and(|v| !v.is_null())
        || detail.get("saas_inventory").is_some_and(|v| !v.is_null())
        || kind.starts_with("oauth_")
        || kind == "software";
    let id = record["id"].as_str()?;
    if action == "flag" || action == "clear_flag" {
        return Some((
            "/api/v1/tally/registry/estate-reviews".into(),
            json!({"entity_id": id, "action": action}),
        ));
    }
    let sanctioned = match action {
        "sanction" => true,
        "unsanction" => false,
        _ => return None,
    };
    if let (Some(server), "mcp_server" | "mcp_tool") = (detail["mcp_server_key"].as_str(), kind) {
        return Some((
            "/api/v1/tally/registry/mcp/sanctions".into(),
            json!({"server_keys":[server], "tool_name": if kind == "mcp_tool" { detail["mcp_tool_name"].clone() } else { Value::Null }, "sanctioned": sanctioned}),
        ));
    }
    if let Some(registry) = record["registry_id"].as_str() {
        let model = kind == "model";
        return Some((
            "/api/v1/tally/registry/sanctions".into(),
            json!({"provider_ids": if model { vec![] } else { vec![registry] }, "model_ids": if model { vec![registry] } else { vec![] }, "sanctioned": sanctioned}),
        ));
    }
    let reviewable = [
        "agent",
        "workflow",
        "mcp_server",
        "mcp_tool",
        "mcp_config",
        "endpoint",
        "workload",
    ]
    .contains(&kind);
    (!neutral && record["decision_managed"] != true && reviewable).then(|| {
        (
            "/api/v1/tally/registry/estate-reviews".into(),
            json!({"entity_id": id, "action": action}),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn saas_inventory_keeps_assignment_and_coverage_context() {
        let data = json!({"items":[{"observation_id":"seat","kind":"saas_inventory","saas_inventory":{"evidence":{"type":"record","value":{"type":"seat_assignment","application":{"name":"GitHub Copilot"}}}}}],"saas_inventory_states":{"seat":{"state":"reported_present","collection_status":"access_denied"}}});
        let result = rows(Tab::Events, &data, false);
        assert_eq!(result[0].title, "GitHub Copilot");
        assert_eq!(result[0].state, "seat_assignment");
        assert_eq!(
            result[0].detail["saas_inventory_states"]["collection_status"],
            "access_denied"
        );
        let sources = json!({"items":[{"connector_instance_id":"source","display_name":"SaaS"}],"saas_inventory_coverage":[{"connector_instance_id":"source","incomplete":1}],"saas_inventory_runs":[{"connector_instance_id":"source","status":"incomplete"}]});
        let result = rows(Tab::Connectors, &sources, false);
        assert_eq!(
            result[0].detail["saas_inventory_coverage"][0]["incomplete"],
            1
        );
        assert_eq!(
            result[0].detail["saas_inventory_runs"][0]["status"],
            "incomplete"
        );
    }
    #[test]
    fn installation_and_process_evidence_keep_context_and_never_become_usage() {
        let data = json!({"items":[{"observation_id":"installation","kind":"software_inventory","software":{"name":"AI editor"}},{"observation_id":"process","kind":"process_start","process":{"executable":"editor"}}],"software_states":{"installation":{"state":"no_longer_reported"}},"identities":{"process":{"request_actor_inferred":false}}});
        let result = rows(Tab::Events, &data, false);
        assert_eq!(result[0].kind, "software_inventory");
        assert_eq!(
            result[0].detail["software_states"]["state"],
            "no_longer_reported"
        );
        assert_eq!(result[1].kind, "process_start");
        assert_eq!(
            result[1].detail["identities"]["request_actor_inferred"],
            false
        );
        assert!(!result.iter().any(|r| r.state == "usage"));
    }
}
