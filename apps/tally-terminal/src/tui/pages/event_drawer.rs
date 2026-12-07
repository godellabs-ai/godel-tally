//! An opened Events row, laid out like the web console's event drawer: a title with the
//! authorization badge, then Summary, Authorization, Person & endpoint, AI service &
//! destination, Activity & evidence and Source references as separated sections. The raw
//! record stays one key away (`x`).

use ratatui::{
    style::{Color, Style},
    text::{Line, Span},
};
use serde_json::Value;

use super::{Tone, badge, event_status, hanging, humanize, s, safe, section};
use crate::model;

const LABEL: usize = 20;

fn dim() -> Style {
    Style::new().fg(Color::Rgb(130, 130, 150))
}

/// Adds `label  value` rows; a value that is missing is left out unless `required`.
fn rows(out: &mut Vec<Line<'static>>, width: usize, fields: &[(&str, Option<String>, bool)]) {
    for (label, value, required) in fields {
        let value = match value {
            Some(v) if !v.is_empty() => v.clone(),
            _ if *required => "Not reported".into(),
            _ => continue,
        };
        out.extend(hanging(
            vec![Span::styled(format!("{label:<LABEL$}"), dim())],
            LABEL,
            &safe(&value),
            Style::new(),
            width,
        ));
    }
}

fn note(out: &mut Vec<Line<'static>>, width: usize, text: &str) {
    out.push(Line::raw(""));
    out.extend(hanging(vec![], 0, text, dim(), width));
}

fn text(value: &Value, path: &str) -> Option<String> {
    s(value, path).map(str::to_owned)
}

fn number(value: &Value, path: &str) -> Option<String> {
    value
        .pointer(path)
        .and_then(Value::as_u64)
        .map(|n| n.to_string())
}

fn present<'a>(value: &'a Value, key: &str) -> Option<&'a Value> {
    value.get(key).filter(|v| !v.is_null())
}

/// "Provider" and "Model" names the event's findings link, without repeats.
fn names(row: &Value, entity: &str) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for finding in row["findings"].as_array().into_iter().flatten() {
        if let Some(name) = s(finding, &format!("/{entity}/name"))
            && !out.iter().any(|known| known == name)
        {
            out.push(name.to_owned());
        }
    }
    out
}

/// What the event is, in the web console's words.
pub(super) fn activity(row: &Value) -> String {
    let event = &row["observation"];
    if let Some(saas) = present(event, "saas_inventory") {
        return match s(saas, "/evidence/value/type") {
            Some(kind) => format!("{} reported", humanize(kind)),
            None => "SaaS collection status".into(),
        };
    }
    if event["kind"] == "process_start" {
        return "Process start reported".into();
    }
    if let Some(oauth) = present(event, "oauth") {
        return match s(oauth, "/evidence/type") {
            Some("sign_in") if oauth["evidence"]["succeeded"] == true => "Sign-in succeeded",
            Some("sign_in") => "Sign-in failed",
            Some("grant") => "OAuth consent reported",
            Some("token_metadata") => "Refresh-token metadata reported",
            _ => "Application configuration reported",
        }
        .into();
    }
    if present(event, "software").is_some() {
        return "Software installation reported".into();
    }
    if let Some(mcp) = present(event, "mcp") {
        return match s(mcp, "/method") {
            Some("tools/call") => "MCP tool call",
            Some("tools/list") => "MCP tool advertised",
            _ => match s(mcp, "/evidence") {
                Some("configuration") => "MCP configuration",
                Some("process_signature") => "MCP process observed",
                Some("catalog_contact") => "MCP catalog contact",
                _ => "MCP activity",
            },
        }
        .into();
    }
    if event["service"]["ai_request"] == true
        || row["findings"]
            .as_array()
            .into_iter()
            .flatten()
            .any(|f| f["evidence_kind"] == "ai_usage")
    {
        return "AI request".into();
    }
    humanize(s(event, "/kind").unwrap_or("activity"))
}

/// Why the event has the authorization it has.
fn reason(row: &Value) -> String {
    let event = &row["observation"];
    if present(event, "saas_inventory").is_some() {
        return "Installation, assignment and configuration do not establish execution, AI requests or MCP invocation. Associated subjects are not request actors.".into();
    }
    if present(event, "oauth").is_some() {
        return "Application configuration, consent, token metadata and authentication do not establish AI requests, enabled AI features, or Tally authorization.".into();
    }
    if present(event, "software").is_some() {
        return "Installation identifies an AI-capable application. It does not establish enabled AI features, execution, or a sanctioned provider.".into();
    }
    if present(event, "mcp").is_some() {
        let source = if row["mcp_decisions"]["decision_source"] == "tool_override" {
            "uses a tool override"
        } else {
            "inherits the server decision"
        };
        let next = match row["mcp_decisions"]["sanctioned"].as_bool() {
            None => "An admin decision is required.",
            Some(_) => "Tally records the decision; enforcement is performed elsewhere.",
        };
        return format!("MCP authorization {source} in AI Registry → MCP. {next}");
    }
    let mut rejected: Vec<String> = Vec::new();
    for finding in row["findings"].as_array().into_iter().flatten() {
        for entity in ["provider", "model"] {
            if finding[entity]["sanctioned"] == false
                && let Some(name) = s(finding, &format!("/{entity}/name"))
                && !rejected.iter().any(|known| known == name)
            {
                rejected.push(name.to_owned());
            }
        }
    }
    if !rejected.is_empty() {
        let verb = if rejected.len() == 1 { "is" } else { "are" };
        return format!(
            "{} {verb} marked unsanctioned in AI Registry.",
            rejected.join(", ")
        );
    }
    if row["findings"].as_array().is_none_or(Vec::is_empty) {
        return "This event has no linked provider or model decision yet. Review the destination and source evidence to identify the AI service.".into();
    }
    match model::event_decision(row) {
        Some(None) => {
            "A linked provider or model is awaiting an authorization decision in AI Registry."
                .into()
        }
        _ => "The linked provider and model decisions permit this usage in AI Registry.".into(),
    }
}

/// The drawer's lines. `sources` is the page's `{connector_id, label}` list.
#[allow(clippy::too_many_lines)] // One linear rendering of the web drawer's sections.
pub(in crate::tui) fn event_drawer(
    row: &Value,
    sources: &Value,
    width: usize,
) -> Vec<Line<'static>> {
    let event = &row["observation"];
    let providers = names(row, "provider");
    let models = names(row, "model");
    let connector = sources
        .as_array()
        .into_iter()
        .flatten()
        .find(|c| c["connector_id"] == event["connector"]["instance_id"])
        .and_then(|c| text(c, "/label"));
    let person = text(event, "/actor/identity/email")
        .or_else(|| text(event, "/actor/identity/source_subject"))
        .or_else(|| text(event, "/actor/identity/display_label"));
    let mut addresses: Vec<String> = Vec::new();
    for address in std::iter::once(text(event, "/actor/source_ip")).chain(
        event["actor"]["additional_source_ips"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|v| v.as_str().map(str::to_owned)),
    ) {
        if let Some(address) = address
            && !addresses.contains(&address)
        {
            addresses.push(address);
        }
    }
    let destination = text(event, "/destination/host")
        .or_else(|| text(event, "/service/tls_server_name"))
        .or_else(|| text(event, "/destination/ip"));
    let what = activity(row);
    let neutral = ["saas_inventory", "oauth", "software"]
        .iter()
        .any(|k| present(event, k).is_some())
        || event["kind"] == "process_start";

    let title = if providers.is_empty() {
        text(event, "/mcp/server_name")
            .or_else(|| text(event, "/software/name"))
            .or_else(|| text(event, "/oauth/application/name"))
            .or_else(|| destination.clone())
            .unwrap_or_else(|| "AI activity".into())
    } else {
        let mut title = providers.join(", ");
        if !models.is_empty() {
            title = format!("{title} · {}", models.join(", "));
        }
        title
    };
    let mut out = vec![
        Line::from(Span::styled(safe(&title), Style::new().bold())),
        Line::from(vec![
            event_status(row),
            Span::styled(
                format!("  {what} · {}", model::when(&event["observed_at"])),
                dim(),
            ),
        ]),
    ];

    out.extend(section("Summary", width));
    rows(
        &mut out,
        width,
        &[
            ("Person", person.clone(), false),
            (
                "Endpoint",
                text(event, "/actor/hostname").or_else(|| addresses.first().cloned()),
                false,
            ),
            (
                "AI provider",
                (!providers.is_empty()).then(|| providers.join(", ")),
                false,
            ),
            (
                "Model",
                (!models.is_empty()).then(|| models.join(", ")),
                false,
            ),
            ("Destination", destination.clone(), false),
            (
                "Connector",
                connector
                    .clone()
                    .or_else(|| text(event, "/connector/connector_type")),
                false,
            ),
        ],
    );

    if !neutral {
        out.extend(section("Authorization", width));
        out.extend(hanging(vec![], 0, &reason(row), Style::new().bold(), width));
        note(
            &mut out,
            width,
            "These are the current registry decisions. The source-reported action below describes what happened when the event was recorded.",
        );
        let findings: Vec<&Value> = row["findings"].as_array().into_iter().flatten().collect();
        if present(event, "mcp").is_none() && !findings.is_empty() {
            out.push(Line::raw(""));
            for finding in findings {
                for (kind, entity) in [
                    ("Provider", &finding["provider"]),
                    ("Model", &finding["model"]),
                ] {
                    if !entity.is_object() {
                        continue;
                    }
                    out.push(Line::from(vec![
                        Span::styled(format!("{kind:<LABEL$}"), dim()),
                        Span::styled(safe(s(entity, "/name").unwrap_or("—")), Style::new().bold()),
                        Span::raw("  "),
                        match entity["sanctioned"].as_bool() {
                            Some(true) => badge("● Sanctioned", Tone::Good),
                            Some(false) => badge("● Unsanctioned", Tone::Bad),
                            None => badge("● Awaiting decision", Tone::Warn),
                        },
                    ]));
                }
            }
        }
    } else if event["kind"] == "process_start" {
        out.extend(section("Process-start evidence", width));
        out.extend(hanging(
            vec![],
            0,
            "The source reports process creation. This does not establish that it is still running, that an AI request occurred, or who initiated it.",
            Style::new(),
            width,
        ));
    }

    if let Some(software) = present(event, "software") {
        out.extend(section("Installed software", width));
        rows(
            &mut out,
            width,
            &[
                ("Application", text(software, "/name"), true),
                ("Version", text(software, "/version"), true),
                ("Publisher", text(software, "/publisher"), true),
                ("Bundle identifier", text(software, "/bundle_id"), false),
                (
                    "Match basis",
                    text(software, "/match_basis").map(|v| humanize(&v)),
                    false,
                ),
            ],
        );
        note(
            &mut out,
            width,
            "“No longer reported” describes absence from a complete source snapshot, not confirmed uninstallation.",
        );
    }
    if let Some(oauth) = present(event, "oauth") {
        out.extend(section("OAuth evidence", width));
        rows(
            &mut out,
            width,
            &[
                ("Application", text(oauth, "/application/name"), false),
                ("Publisher", text(oauth, "/application/publisher"), false),
                (
                    "Dataset",
                    text(oauth, "/dataset").map(|v| humanize(&v)),
                    false,
                ),
                (
                    "Evidence",
                    text(oauth, "/evidence/type").map(|v| humanize(&v)),
                    false,
                ),
                (
                    "Provider",
                    text(oauth, "/provider").map(|v| humanize(&v)),
                    false,
                ),
                (
                    "Permissions",
                    oauth["evidence"]["permissions"].as_array().map(|list| {
                        list.iter()
                            .filter_map(Value::as_str)
                            .collect::<Vec<_>>()
                            .join(", ")
                    }),
                    false,
                ),
            ],
        );
    }
    if let Some(saas) = present(event, "saas_inventory") {
        out.extend(section("SaaS inventory", width));
        let record = &saas["evidence"]["value"];
        rows(
            &mut out,
            width,
            &[
                ("Application", text(record, "/application/name"), false),
                (
                    "Record type",
                    text(record, "/type").map(|v| humanize(&v)),
                    false,
                ),
                (
                    "Status",
                    text(record, "/status").map(|v| humanize(&v)),
                    false,
                ),
                (
                    "Dataset",
                    text(saas, "/dataset").map(|v| humanize(&v)),
                    false,
                ),
                (
                    "Provider",
                    text(saas, "/provider").map(|v| humanize(&v)),
                    false,
                ),
                ("Scope", text(saas, "/scope_id"), false),
            ],
        );
    }

    if !(present(event, "saas_inventory").is_some() || present(event, "oauth").is_some()) {
        let title = if event["kind"] == "process_start" {
            "Process account & endpoint"
        } else {
            "Person & endpoint"
        };
        out.extend(section(title, width));
        if person.is_none() {
            out.extend(hanging(
                vec![],
                0,
                "This source did not identify a person. Use the hostname, source IP, or workload to investigate ownership.",
                dim(),
                width,
            ));
        }
        rows(
            &mut out,
            width,
            &[
                ("Person", person.clone(), true),
                (
                    "Source user ID",
                    text(event, "/actor/identity/source_subject")
                        .filter(|v| Some(v) != person.as_ref()),
                    false,
                ),
                (
                    "Identity source",
                    text(event, "/actor/identity/authority").map(|v| humanize(&v)),
                    false,
                ),
                ("Hostname", text(event, "/actor/hostname"), true),
                (
                    "Source IP",
                    (!addresses.is_empty()).then(|| addresses.join(" · ")),
                    true,
                ),
                (
                    "Workload",
                    text(event, "/actor/workload/workload_name"),
                    false,
                ),
                (
                    "Client / framework",
                    text(event, "/actor/request_client/name"),
                    false,
                ),
            ],
        );
        if event.get("process").is_some_and(Value::is_object) || event["kind"] == "process_start" {
            out.extend(section("Process & attribution", width));
            rows(
                &mut out,
                width,
                &[
                    ("Executable", text(event, "/process/executable"), true),
                    ("Process ID", text(event, "/process/pid"), false),
                    (
                        "Parent executable",
                        text(event, "/process/parent_executable"),
                        false,
                    ),
                    ("Process started", text(event, "/process/started_at"), false),
                ],
            );
        }
    }

    if let Some(mcp) = present(event, "mcp") {
        out.extend(section("MCP server & tool", width));
        rows(
            &mut out,
            width,
            &[
                ("MCP server", text(mcp, "/server_name"), true),
                ("MCP tool", text(mcp, "/tool_name"), true),
                ("Method", text(mcp, "/method"), false),
                (
                    "MCP evidence",
                    text(mcp, "/evidence").map(|v| humanize(&v)),
                    false,
                ),
            ],
        );
        note(
            &mut out,
            width,
            "Tools inherit the server decision. An explicit tool override takes precedence.",
        );
    } else if !neutral {
        out.extend(section("AI service & destination", width));
        rows(
            &mut out,
            width,
            &[
                (
                    "Provider",
                    (!providers.is_empty()).then(|| providers.join(", ")),
                    true,
                ),
                (
                    "Model",
                    (!models.is_empty()).then(|| models.join(", ")),
                    true,
                ),
                (
                    "Reported model ID",
                    text(event, "/service/declared_model_id"),
                    false,
                ),
                ("Destination host", text(event, "/destination/host"), false),
                (
                    "TLS server name",
                    text(event, "/service/tls_server_name"),
                    false,
                ),
                ("Destination IP", text(event, "/destination/ip"), false),
                ("Port", number(event, "/destination/port"), false),
                (
                    "Path prefix",
                    text(event, "/destination/path_prefix"),
                    false,
                ),
            ],
        );
    }

    out.extend(section("Activity & evidence", width));
    rows(
        &mut out,
        width,
        &[
            ("Activity", Some(what), true),
            ("Observed", Some(model::when(&event["observed_at"])), true),
            (
                "Received",
                Some(model::when(&event["received_at"])).filter(|v| v != "—"),
                false,
            ),
            ("Connector", connector, false),
            (
                "Source action",
                text(event, "/outcome/action").map(|v| humanize(&v)),
                false,
            ),
            (
                "Source result",
                text(event, "/outcome/result").map(|v| humanize(&v)),
                false,
            ),
            ("Protocol", text(event, "/network/protocol"), false),
        ],
    );

    out.extend(section("Source references", width));
    rows(
        &mut out,
        width,
        &[
            ("Event ID", text(event, "/observation_id"), true),
            (
                "Source record ID",
                text(event, "/source/source_record_id"),
                false,
            ),
            ("Connector ID", text(event, "/connector/instance_id"), false),
            ("Probe ID", text(event, "/source/probe_id"), false),
            (
                "Source type",
                text(event, "/source/type").map(|v| humanize(&v)),
                false,
            ),
        ],
    );
    out
}
