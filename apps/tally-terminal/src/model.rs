use serde_json::{Value, json};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Tab {
    Overview,
    Connectors,
    Inventory,
    Events,
    Findings,
    Providers,
    Models,
    Mcp,
}
impl Tab {
    pub const ALL: [Self; 8] = [
        Self::Overview,
        Self::Connectors,
        Self::Inventory,
        Self::Events,
        Self::Findings,
        Self::Providers,
        Self::Models,
        Self::Mcp,
    ];
    pub const fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Connectors => "Connectors",
            Self::Inventory => "Inventory",
            Self::Events => "Events",
            Self::Findings => "Findings",
            Self::Providers => "Providers",
            Self::Models => "Models",
            Self::Mcp => "MCP",
        }
    }
    pub const fn path(self) -> &'static str {
        match self {
            Self::Overview => "/api/v1/tally/overview",
            Self::Connectors => "/api/v1/tally/connectors",
            Self::Inventory => "/api/v1/tally/estate",
            Self::Events => "/api/v1/tally/event-stream",
            Self::Findings => "/api/v1/tally/findings",
            Self::Providers => "/api/v1/tally/registry/providers",
            Self::Models => "/api/v1/tally/registry/models",
            Self::Mcp => "/api/v1/tally/registry/mcp",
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
        Tab::Overview => value
            .as_object()
            .into_iter()
            .flatten()
            .map(|(key, v)| Row {
                key: key.clone(),
                title: key.replace('_', " "),
                kind: "summary".into(),
                state: if v.is_null() {
                    "—".into()
                } else {
                    v.to_string()
                },
                seen: String::new(),
                detail: json!({key:v}),
            })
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
                    kind: text(&v, "/connector_type"),
                    state: if job.as_ref().is_some_and(|j| j["status"] == "paused") {
                        "paused".into()
                    } else {
                        text(&v, "/health")
                    },
                    seen: text(&v, "/last_success_at"),
                    detail,
                }
            })
            .collect(),
        Tab::Inventory => list(value, "records")
            .into_iter()
            .filter(|v| v["record_type"] == "node")
            .map(|v| Row {
                key: text(&v, "/id"),
                title: text(&v, "/detail/name"),
                kind: text(&v, "/detail/kind"),
                state: text(&v, "/detail/state"),
                seen: text(&v, "/last_seen"),
                detail: v,
            })
            .collect(),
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
                    seen: text(&v, "/observed_at"),
                    detail,
                }
            })
            .collect(),
        Tab::Findings => ["unsanctioned", "authorization_queue", "sanctioned"]
            .into_iter()
            .flat_map(|group| list(value, group))
            .map(|v| Row {
                key: text(&v, "/finding_id"),
                title: text(&v, "/provider/name"),
                kind: text(&v, "/evidence_kind"),
                state: text(&v, "/status"),
                seen: text(&v, "/last_used_at"),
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
                seen: text(v, "/last_used_at"),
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
