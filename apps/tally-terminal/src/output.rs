//! Readable output for the command line. In a terminal, commands print a short summary or a table;
//! when standard output is piped, or with `--json`, they print the API's JSON unchanged so scripts
//! keep working. Every server-supplied string is passed through [`terminal_text`] before display.

use std::io::{IsTerminal, Write};

use anyhow::Result;
use chrono::{DateTime, TimeZone, Utc};
use serde_json::Value;

use crate::client::{cli_name, terminal_text};

/// How results are written: JSON for programs, or text for people.
pub(crate) struct Out {
    pub json: bool,
    color: bool,
    width: usize,
}

impl Out {
    /// JSON when asked for, or when standard output is not a terminal (piped or redirected).
    pub fn detect(force_json: bool) -> Self {
        let tty = std::io::stdout().is_terminal();
        let color = tty
            && std::env::var_os("NO_COLOR").is_none()
            && std::env::var("TERM").map_or(true, |term| term != "dumb");
        // COLUMNS first (set by shells and by people), then the terminal itself.
        let width = std::env::var("COLUMNS")
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|columns| *columns > 0)
            .or_else(|| {
                crossterm::terminal::size()
                    .ok()
                    .map(|(columns, _)| usize::from(columns))
                    .filter(|columns| *columns > 0)
            })
            .unwrap_or(120)
            .clamp(60, 240);
        Self {
            json: force_json || !tty,
            color,
            width,
        }
    }

    fn paint(&self, code: &str, text: &str) -> String {
        if self.color {
            format!("\x1b[{code}m{text}\x1b[0m")
        } else {
            text.to_owned()
        }
    }
    pub fn bold(&self, text: &str) -> String {
        self.paint("1", text)
    }
    pub fn dim(&self, text: &str) -> String {
        self.paint("2", text)
    }
    pub fn green(&self, text: &str) -> String {
        self.paint("32", text)
    }
    pub fn red(&self, text: &str) -> String {
        self.paint("31", text)
    }
    pub fn yellow(&self, text: &str) -> String {
        self.paint("33", text)
    }
    /// Tally's brand purple.
    pub fn purple(&self, text: &str) -> String {
        self.paint("38;2;106;75;255", text)
    }
    /// A heading: bold, in the brand colour.
    pub fn title(&self, text: &str) -> String {
        self.paint("1;38;2;106;75;255", text)
    }

    /// The Gödel Tally wordmark: the console's half-block art in a colour terminal wide enough
    /// for it (light or dark to suit the terminal), else the name in text.
    pub fn logo(&self) -> String {
        let terminal = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        if !self.color || !terminal || self.width < 64 {
            return format!("  {}{}", self.bold("gödel"), self.purple("tally"));
        }
        // Ask the terminal for its background, as the console does (needs raw mode briefly).
        if crossterm::terminal::enable_raw_mode().is_ok() {
            crate::logo::detect_background();
            let _ = crossterm::terminal::disable_raw_mode();
        }
        let art = if crate::logo::light_terminal() {
            include_str!("../assets/logo/godel-tally-light-60.ansi")
        } else {
            include_str!("../assets/logo/godel-tally-dark-60.ansi")
        };
        art.trim_end()
            .lines()
            .map(|line| format!("  {line}"))
            .collect::<Vec<_>>()
            .join("\n")
    }
    /// A one-line success message: `✓ text`.
    pub fn ok(&self, text: &str) -> String {
        format!("{} {text}", self.green("✓"))
    }
    /// A one-line failure in a summary: `✗ text`.
    pub fn fail(&self, text: &str) -> String {
        format!("{} {text}", self.red("✗"))
    }
    /// A follow-up suggestion, dimmed: `  Next: tally …`.
    pub fn hint(&self, text: &str) -> String {
        self.dim(text)
    }

    /// Writes `value` as JSON, or the readable form produced by `human`.
    pub fn emit(&self, value: &Value, human: impl FnOnce(&Self, &Value) -> String) -> Result<()> {
        if self.json {
            crate::print_json(value)
        } else {
            self.text(&human(self, value))
        }
    }

    /// Writes text followed by a newline, treating a closed pipe like other Unix tools do.
    #[allow(clippy::unused_self)] // a method, so every write goes through the chosen output
    pub fn text(&self, text: &str) -> Result<()> {
        let mut out = std::io::stdout().lock();
        writeln!(out, "{}", text.trim_end_matches('\n'))
            .and_then(|()| out.flush())
            .map_err(|error| crate::output_error(&error))
    }

    /// A table that fits the terminal. Only the `flex` columns (long free text such as names) are
    /// shortened, widest first and never below 12 characters; short columns such as status, time
    /// and counts always show in full. If it still does not fit, lines are left to wrap.
    pub fn table(&self, headers: &[&str], rows: &[Vec<Cell>], flex: &[usize]) -> String {
        if rows.is_empty() {
            return self.dim("  (none)");
        }
        let gap = 2;
        let mut widths: Vec<usize> = headers.iter().map(|h| h.chars().count()).collect();
        for row in rows {
            for (i, cell) in row.iter().enumerate() {
                widths[i] = widths[i].max(cell.text.chars().count());
            }
        }
        let budget = self.width.saturating_sub(gap * (headers.len() - 1));
        while widths.iter().sum::<usize>() > budget {
            let Some(&widest) = flex
                .iter()
                .filter(|&&i| widths[i] > 12)
                .max_by_key(|&&i| widths[i])
            else {
                break;
            };
            widths[widest] -= 1;
        }
        let mut lines = Vec::with_capacity(rows.len() + 1);
        let header: Vec<String> = headers
            .iter()
            .zip(&widths)
            .map(|(h, w)| self.dim(&pad(h, *w)))
            .collect();
        lines.push(header.join(&" ".repeat(gap)).trim_end().to_owned());
        for row in rows {
            let cells: Vec<String> = row
                .iter()
                .zip(&widths)
                .map(|(cell, w)| cell.style.apply(self, &pad(&fit(&cell.text, *w), *w)))
                .collect();
            lines.push(cells.join(&" ".repeat(gap)).trim_end().to_owned());
        }
        lines.join("\n")
    }
}

/// One table cell: sanitized text plus an optional colour.
pub(crate) struct Cell {
    text: String,
    style: Style,
}

#[derive(Clone, Copy)]
pub(crate) enum Style {
    Plain,
    Dim,
    Green,
    Red,
    Yellow,
}

impl Style {
    fn apply(self, out: &Out, text: &str) -> String {
        match self {
            Self::Plain => text.to_owned(),
            Self::Dim => out.dim(text),
            Self::Green => out.green(text),
            Self::Red => out.red(text),
            Self::Yellow => out.yellow(text),
        }
    }
}

/// A plain cell from server text (sanitized, single line).
pub(crate) fn cell(text: impl AsRef<str>) -> Cell {
    styled(text, Style::Plain)
}
pub(crate) fn styled(text: impl AsRef<str>, style: Style) -> Cell {
    Cell {
        text: terminal_text(text.as_ref(), 400),
        style,
    }
}

fn pad(text: &str, width: usize) -> String {
    let count = text.chars().count();
    if count >= width {
        text.to_owned()
    } else {
        format!("{text}{}", " ".repeat(width - count))
    }
}

fn fit(text: &str, width: usize) -> String {
    if text.chars().count() <= width {
        text.to_owned()
    } else {
        let mut cut: String = text.chars().take(width.saturating_sub(1)).collect();
        cut.push('…');
        cut
    }
}

/// A field as display text (sanitized), or `—` when absent.
pub(crate) fn field(value: &Value, path: &[&str]) -> String {
    let mut current = value;
    for key in path {
        match current.get(key) {
            Some(next) => current = next,
            None => return "—".into(),
        }
    }
    match current {
        Value::Null => "—".into(),
        Value::String(text) if text.is_empty() => "—".into(),
        Value::String(text) => terminal_text(text, 400),
        other => terminal_text(&other.to_string(), 400),
    }
}

fn number(value: &Value, key: &str) -> u64 {
    value.get(key).and_then(Value::as_u64).unwrap_or(0)
}

/// An RFC 3339 string or Unix milliseconds as a time.
pub(crate) fn time(value: Option<&Value>) -> Option<DateTime<Utc>> {
    match value? {
        Value::String(text) => DateTime::parse_from_rfc3339(text)
            .ok()
            .map(|t| t.with_timezone(&Utc)),
        Value::Number(n) => n
            .as_i64()
            .and_then(|ms| Utc.timestamp_millis_opt(ms).single()),
        _ => None,
    }
}

/// `just now`, `5m ago`, `3h ago`, `2d ago`, or the date for anything older than a month.
pub(crate) fn ago(when: Option<DateTime<Utc>>) -> String {
    let Some(when) = when else {
        return "—".into();
    };
    let seconds = (Utc::now() - when).num_seconds();
    match seconds {
        s if s < 0 => when.format("%Y-%m-%d %H:%M").to_string(),
        0..60 => "just now".into(),
        60..3600 => format!("{}m ago", seconds / 60),
        3600..86_400 => format!("{}h ago", seconds / 3600),
        86_400..2_592_000 => format!("{}d ago", seconds / 86_400),
        _ => when.format("%Y-%m-%d").to_string(),
    }
}

/// `in 11h 52m`, `in 4m`, or `expired`.
pub(crate) fn until(when: DateTime<Utc>) -> String {
    let minutes = (when - Utc::now()).num_minutes();
    match minutes {
        m if m <= 0 => "expired".into(),
        m if m < 60 => format!("in {m}m"),
        m => format!("in {}h {}m", m / 60, m % 60),
    }
}

/// The first 8 characters of an identifier: enough to type, and accepted by every command.
pub(crate) fn short_id(id: &str) -> String {
    id.chars().take(8).collect()
}

fn items(value: &Value) -> &[Value] {
    value
        .get("items")
        .and_then(Value::as_array)
        .or_else(|| value.as_array())
        .map_or(&[], Vec::as_slice)
}

fn next_page(
    out: &Out,
    shown: usize,
    total: Option<u64>,
    next: Option<&str>,
    command: &str,
) -> String {
    let mut line = match total {
        Some(total) => format!("Showing {shown} of {total}"),
        None => format!("Showing {shown}"),
    };
    // The next-page command can be long (it carries a cursor), so it gets its own line.
    if let Some(cursor) = next.filter(|c| !c.is_empty()) {
        line = format!(
            "{line}\nNext page: {} {command} --cursor {}",
            cli_name(),
            terminal_text(cursor, 120)
        );
    }
    out.hint(&line)
}

fn health(text: &str) -> Cell {
    let style = match text {
        "healthy" | "ok" | "succeeded" | "success" => Style::Green,
        "error" | "failed" | "degraded" => Style::Red,
        "paused" | "never_run" | "pending" | "running" => Style::Yellow,
        _ => Style::Plain,
    };
    styled(text.replace('_', " "), style)
}

fn decision(sanctioned: Option<bool>) -> Cell {
    match sanctioned {
        Some(true) => styled("Sanctioned", Style::Green),
        Some(false) => styled("Unsanctioned", Style::Red),
        None => styled("Awaiting decision", Style::Yellow),
    }
}

/// A registry decision, with "· Tally default" while it is still Tally's built-in one.
fn decision_marked(sanctioned: Option<bool>, tally_default: bool) -> Cell {
    let mut cell = decision(sanctioned);
    if tally_default && sanctioned.is_some() {
        cell.text.push_str(" · Tally default");
    }
    cell
}

/// An AI item's decision: "Not applicable" where nothing can be sanctioned, "Awaiting decision"
/// while it is flagged, else the decision with its Tally-default mark.
fn review_decision(item: &Value) -> Cell {
    let review = item.get("review").unwrap_or(&Value::Null);
    if review.get("decidable") == Some(&Value::Bool(false)) {
        return styled("Not applicable", Style::Dim);
    }
    let sanctioned = review.get("sanctioned").and_then(Value::as_bool);
    if review.get("flagged") == Some(&Value::Bool(true)) {
        return decision(None);
    }
    decision_marked(
        sanctioned,
        review.get("source").and_then(Value::as_str) == Some("default"),
    )
}

// ---------------------------------------------------------------------------------------------
// Renderers, one per command. Each returns the whole text to print.
// ---------------------------------------------------------------------------------------------

/// Replaces the overview's decision counts with the inventory's review counts, which are the
/// numbers the web Overview shows. The overview endpoint counts registry findings instead
/// (providers and models with a decision), so the two used to disagree on the same data.
pub(crate) fn use_inventory_review_counts(overview: &mut Value, inventory: &Value) {
    let Some(facets) = inventory
        .pointer("/facets/review")
        .and_then(Value::as_array)
    else {
        return;
    };
    let Some(fields) = overview.as_object_mut() else {
        return;
    };
    for key in ["sanctioned", "unsanctioned", "authorization_queue"] {
        let count = facets
            .iter()
            .find(|facet| facet.get("value").and_then(Value::as_str) == Some(key))
            .and_then(|facet| facet.get("count").and_then(Value::as_u64))
            .unwrap_or(0);
        fields.insert(key.to_owned(), Value::from(count));
    }
}

pub(crate) fn overview(out: &Out, v: &Value, server: &str) -> String {
    let row = |label: &str, value: String| format!("  {label:<20}{value}");
    let empty = [
        "sanctioned",
        "unsanctioned",
        "authorization_queue",
        "providers_observed",
        "models_observed",
        "users",
        "hosts",
        "connectors",
    ]
    .iter()
    .all(|key| number(v, key) == 0);
    [
        out.title(&format!("AI estate on {server}")),
        row(
            "Sanctioned",
            out.green(&number(v, "sanctioned").to_string()),
        ),
        row(
            "Unsanctioned",
            out.red(&number(v, "unsanctioned").to_string()),
        ),
        row(
            "Awaiting decision",
            out.yellow(&number(v, "authorization_queue").to_string()),
        ),
        row(
            "Providers · models",
            format!(
                "{} · {}",
                number(v, "providers_observed"),
                number(v, "models_observed")
            ),
        ),
        row(
            "Users · hosts",
            format!("{} · {}", number(v, "users"), number(v, "hosts")),
        ),
        row("Connectors", number(v, "connectors").to_string()),
        row("Last activity", ago(time(v.get("last_used_at")))),
        String::new(),
        if empty {
            out.hint(&format!(
                "No AI found yet. Find AI on this computer with `{0} scan` (it asks before reading anything),\nor connect a source with `{0} connectors`.",
                cli_name()
            ))
        } else {
            out.hint(&format!(
                "Next: {0} ai · {0} connectors · {0} events",
                cli_name()
            ))
        },
    ]
    .join("\n")
}

pub(crate) fn connectors(out: &Out, v: &Value) -> String {
    let rows: Vec<Vec<Cell>> = items(v)
        .iter()
        .map(|c| {
            vec![
                styled(short_id(&field(c, &["connector_instance_id"])), Style::Dim),
                cell(field(c, &["friendly_name"])),
                health(&field(c, &["health"])),
                cell(ago(time(c.get("last_poll_at")))),
                cell(number(c, "records_read_total").to_string()),
                styled(
                    c.get("last_error_code")
                        .and_then(Value::as_str)
                        .unwrap_or(""),
                    Style::Red,
                ),
            ]
        })
        .collect();
    let count = rows.len();
    format!(
        "{}\n\n{}",
        out.table(&["ID", "NAME", "HEALTH", "LAST RUN", "RECORDS", "ERROR"], &rows, &[1, 5]),
        out.hint(&format!(
            "{count} connector{plural} · run one: {0} connectors sync <ID> --wait · details: {0} connectors show <ID>",
            cli_name(),
            plural = if count == 1 { "" } else { "s" }
        ))
    )
}

pub(crate) fn capabilities(out: &Out, v: &Value) -> String {
    let catalog = v
        .pointer("/register/catalog")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    let rows: Vec<Vec<Cell>> = catalog
        .iter()
        .map(|entry| {
            vec![
                cell(field(entry, &["name"])),
                styled(field(entry, &["catalog_id"]), Style::Dim),
            ]
        })
        .collect();
    format!(
        "{}\n\n{}",
        out.table(&["CONNECTOR TYPE", "ID"], &rows, &[0]),
        out.hint(&format!(
            "{} types · start a configuration: {} connectors template <ID>",
            rows.len(),
            cli_name()
        ))
    )
}

pub(crate) fn history(out: &Out, v: &Value, connector: &str) -> String {
    let rows: Vec<Vec<Cell>> = items(v)
        .iter()
        .map(|run| {
            vec![
                cell(ago(time(run.get("started_at")))),
                health(&field(run, &["status"])),
                cell(number(run, "records_read").to_string()),
                cell(number(run, "accepted").to_string()),
                styled(
                    run.get("error_code").and_then(Value::as_str).unwrap_or(""),
                    Style::Red,
                ),
            ]
        })
        .collect();
    let next = v.get("next_cursor").and_then(Value::as_str);
    format!(
        "{}\n\n{}",
        out.table(
            &["STARTED", "STATUS", "READ", "ACCEPTED", "ERROR"],
            &rows,
            &[4]
        ),
        next_page(
            out,
            rows.len(),
            None,
            next,
            &format!("history {}", short_id(connector))
        )
    )
}

pub(crate) fn events(out: &Out, v: &Value) -> String {
    let rows: Vec<Vec<Cell>> = items(v)
        .iter()
        .map(|e| {
            vec![
                cell(ago(time(e.get("observed_at")))),
                cell(field(e, &["kind"]).replace('_', " ")),
                cell(field(e, &["connector", "connector_type"])),
            ]
        })
        .collect();
    let (page, pages) = (number(v, "page"), number(v, "total_pages"));
    let mut footer = format!("Page {page} of {pages} · {} events", number(v, "total"));
    if page < pages {
        footer = format!(
            "{footer} · next: {} events --page {} --snapshot {}",
            cli_name(),
            page + 1,
            field(v, &["snapshot"])
        );
    }
    format!(
        "{}\n\n{}",
        out.table(&["WHEN", "KIND", "CONNECTOR TYPE"], &rows, &[2, 1]),
        out.hint(&footer)
    )
}

pub(crate) fn ai_inventory(out: &Out, v: &Value) -> String {
    let rows: Vec<Vec<Cell>> = items(v)
        .iter()
        .map(|item| {
            vec![
                cell(field(item, &["name"])),
                cell(field(item, &["category", "label"])),
                cell(field(item, &["location", "display"])),
                cell(field(item, &["state", "label"])),
                review_decision(item),
                cell(ago(time(item.get("last_seen")))),
                styled(field(item, &["key"]), Style::Dim),
            ]
        })
        .collect();
    let next = v.get("next_cursor").and_then(Value::as_str);
    if rows.is_empty() && v.get("total").and_then(Value::as_u64) == Some(0) {
        return out.hint(&format!(
            "No AI found yet.\nFind AI on this computer with `{0} scan` (it asks before reading anything),\nor connect a source with `{0} connectors`.",
            cli_name()
        ));
    }
    format!(
        "{}\n\n{}",
        out.table(
            &[
                "AI",
                "SURFACE",
                "LOCATION",
                "EVIDENCE",
                "DECISION",
                "LAST SEEN",
                "KEY"
            ],
            &rows,
            &[0, 2, 3, 6],
        ),
        next_page(
            out,
            rows.len(),
            v.get("total").and_then(Value::as_u64),
            next,
            "ai"
        ) + &out.hint(&format!("\nDetails: {} ai <KEY>", cli_name()))
    )
}

pub(crate) fn ai_item(out: &Out, v: &Value) -> String {
    let item = v.get("item").unwrap_or(&Value::Null);
    let review = review_decision(item);
    let mut lines = vec![
        out.title(&field(item, &["name"])),
        format!("  {:<12}{}", "Surface", field(item, &["category", "label"])),
        format!(
            "  {:<12}{}",
            "Location",
            field(item, &["location", "display"])
        ),
        format!("  {:<12}{}", "Evidence", field(item, &["state", "label"])),
        format!(
            "  {:<12}{}",
            "Decision",
            review.style.apply(out, &review.text)
        ),
        format!("  {:<12}{}", "Last seen", ago(time(item.get("last_seen")))),
        String::new(),
    ];
    let evidence = v
        .get("evidence")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice);
    // As the web console's evidence chain counts it: kinds listed, then records behind them.
    let total = usize::try_from(number(v, "evidence_total")).unwrap_or(0);
    lines.push(out.bold(&if total > evidence.len() {
        format!(
            "Evidence ({} {} · {total} records)",
            evidence.len(),
            if evidence.len() == 1 { "kind" } else { "kinds" }
        )
    } else {
        format!("Evidence ({})", evidence.len())
    }));
    for evidence in evidence.iter().take(8) {
        lines.push(format!("  • {}", field(evidence, &["sentence"])));
    }
    lines.push(String::new());
    lines.push(out.hint("Full record: add --json"));
    lines.join("\n")
}

pub(crate) fn inventory(out: &Out, v: &Value) -> String {
    let rows: Vec<Vec<Cell>> = v
        .get("records")
        .and_then(Value::as_array)
        .map_or(&[][..], Vec::as_slice)
        .iter()
        .map(|r| {
            vec![
                cell(field(r, &["record_type"])),
                decision(r.get("sanctioned").and_then(Value::as_bool)),
                cell(ago(time(r.get("last_seen")))),
                styled(short_id(&field(r, &["id"])), Style::Dim),
            ]
        })
        .collect();
    let next = v.get("next_cursor").and_then(Value::as_str);
    format!(
        "{}\n\n{}",
        out.table(&["RECORD", "DECISION", "LAST SEEN", "ID"], &rows, &[0]),
        next_page(out, rows.len(), None, next, "inventory")
            + &out.hint(
                "\nThese are raw estate records for embedding hosts; add --json for every field."
            )
    )
}

pub(crate) fn findings(out: &Out, v: &Value) -> String {
    let group = |key: &str| {
        v.get(key)
            .and_then(Value::as_array)
            .map_or(&[][..], Vec::as_slice)
    };
    let mut all: Vec<(&Value, Option<bool>)> = Vec::new();
    for (key, sanctioned) in [
        ("unsanctioned", Some(false)),
        ("authorization_queue", None),
        ("sanctioned", Some(true)),
    ] {
        all.extend(group(key).iter().map(|f| (f, sanctioned)));
    }
    all.sort_by_key(|(f, _)| std::cmp::Reverse(number(f, "usage_count")));
    let rows: Vec<Vec<Cell>> = all
        .iter()
        .take(20)
        .map(|(f, sanctioned)| {
            vec![
                cell(field(f, &["provider", "name"])),
                cell(field(f, &["model", "name"])),
                decision(*sanctioned),
                cell(number(f, "usage_count").to_string()),
                cell(number(f, "users_total").to_string()),
                cell(ago(time(f.get("last_used_at")))),
            ]
        })
        .collect();
    format!(
        "{}  {}  {}\n\n{}\n\n{}",
        out.green(&format!("{} sanctioned", group("sanctioned").len())),
        out.red(&format!("{} unsanctioned", group("unsanctioned").len())),
        out.yellow(&format!(
            "{} awaiting decision",
            group("authorization_queue").len()
        )),
        out.table(
            &[
                "PROVIDER",
                "MODEL",
                "DECISION",
                "USES",
                "USERS",
                "LAST USED"
            ],
            &rows,
            &[0, 1],
        ),
        out.hint(&format!(
            "Top {} by use · decide: {} decide provider <KEY> allow|deny",
            rows.len(),
            cli_name()
        ))
    )
}

pub(crate) fn registry_providers(out: &Out, v: &Value) -> String {
    let rows: Vec<Vec<Cell>> = items(v)
        .iter()
        .map(|p| {
            vec![
                cell(field(p, &["name"])),
                styled(field(p, &["key"]), Style::Dim),
                cell(field(p, &["category"]).replace('_', " ")),
                decision_marked(
                    p.get("sanctioned").and_then(Value::as_bool),
                    p.get("sanction_default") == Some(&Value::Bool(true)),
                ),
                cell(number(p, "finding_count").to_string()),
            ]
        })
        .collect();
    format!(
        "{}\n\n{}",
        out.table(
            &["PROVIDER", "KEY", "CATEGORY", "DECISION", "FINDINGS"],
            &rows,
            &[0, 1, 2],
        ),
        out.hint(&format!(
            "{} providers · decide: {} decide provider <KEY> allow|deny|clear",
            rows.len(),
            cli_name()
        ))
    )
}

pub(crate) fn registry_models(out: &Out, v: &Value) -> String {
    let rows: Vec<Vec<Cell>> = items(v)
        .iter()
        .map(|m| {
            let providers = m
                .get("provider_names")
                .and_then(Value::as_array)
                .map(|names| {
                    names
                        .iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                })
                .unwrap_or_default();
            vec![
                cell(field(m, &["name"])),
                styled(field(m, &["key"]), Style::Dim),
                cell(providers),
                decision_marked(
                    m.get("sanctioned").and_then(Value::as_bool),
                    m.get("sanction_default") == Some(&Value::Bool(true)),
                ),
                cell(number(m, "finding_count").to_string()),
            ]
        })
        .collect();
    format!(
        "{}\n\n{}",
        out.table(
            &["MODEL", "KEY", "PROVIDERS", "DECISION", "FINDINGS"],
            &rows,
            &[2, 0, 1],
        ),
        out.hint(&format!(
            "{} models · decide: {} decide model <KEY> allow|deny|clear",
            rows.len(),
            cli_name()
        ))
    )
}

pub(crate) fn registry_mcp(out: &Out, v: &Value) -> String {
    let rows: Vec<Vec<Cell>> = items(v)
        .iter()
        .map(|s| {
            let sanctioned = s.pointer("/decision/sanctioned").and_then(Value::as_bool);
            vec![
                cell(field(s, &["name"])),
                styled(field(s, &["server_key"]), Style::Dim),
                decision(sanctioned),
                cell(
                    if s.get("observed").and_then(Value::as_bool) == Some(true) {
                        ago(time(s.get("last_seen")))
                    } else {
                        "not observed".into()
                    },
                ),
                cell(
                    s.get("tools")
                        .and_then(Value::as_array)
                        .map_or(0, Vec::len)
                        .to_string(),
                ),
            ]
        })
        .collect();
    format!(
        "{}\n\n{}",
        out.table(
            &["MCP SERVER", "KEY", "DECISION", "LAST SEEN", "TOOLS"],
            &rows,
            &[0, 1],
        ),
        out.hint(&format!(
            "{} servers · decide: {} decide mcp <KEY> allow|deny|clear",
            rows.len(),
            cli_name()
        ))
    )
}

/// The signed-in account, with the server and how long the saved session lasts.
pub(crate) fn whoami(out: &Out, v: &Value, server: &str, expires: Option<DateTime<Utc>>) -> String {
    let user = v.get("user").unwrap_or(&Value::Null);
    [
        format!(
            "{}  {}",
            out.title(&field(user, &["display_name"])),
            out.dim(&field(user, &["email"]))
        ),
        format!("  {:<10}{}", "Role", field(user, &["role"])),
        format!("  {:<10}{server}", "Server"),
        format!(
            "  {:<10}{}",
            "Session",
            expires.map_or_else(|| "—".into(), |t| format!("expires {}", until(t)))
        ),
    ]
    .join("\n")
}

#[cfg(test)]
mod overview_counts_tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn decisions_say_when_tally_decided_and_when_nothing_applies() {
        let marked = |sanctioned: Option<bool>, default| decision_marked(sanctioned, default).text;
        assert_eq!(marked(Some(true), true), "Sanctioned · Tally default");
        assert_eq!(marked(Some(false), false), "Unsanctioned");
        assert_eq!(
            marked(None, true),
            "Awaiting decision",
            "nothing decided, nothing to mark"
        );
        let item = |review| review_decision(&json!({ "review": review })).text;
        assert_eq!(
            item(json!({"decidable": false, "sanctioned": null})),
            "Not applicable"
        );
        assert_eq!(
            item(json!({"decidable": true, "sanctioned": true, "flagged": true})),
            "Awaiting decision"
        );
        assert_eq!(
            item(json!({"decidable": true, "sanctioned": false, "source": "default"})),
            "Unsanctioned · Tally default"
        );
        assert_eq!(
            item(json!({"decidable": true, "sanctioned": false, "source": "you"})),
            "Unsanctioned"
        );
    }

    #[test]
    fn decision_counts_come_from_the_inventory_the_web_shows() {
        let mut overview =
            json!({"sanctioned": 32, "unsanctioned": 20, "authorization_queue": 0, "users": 6});
        let inventory = json!({"facets": {"review": [
            {"value": "sanctioned", "label": "Sanctioned", "count": 82},
            {"value": "unsanctioned", "label": "Unsanctioned", "count": 42},
            {"value": "authorization_queue", "label": "Awaiting decision", "count": 120},
            {"value": "not_applicable", "label": "Inventory", "count": 14}
        ]}});
        use_inventory_review_counts(&mut overview, &inventory);
        assert_eq!(overview["sanctioned"], 82);
        assert_eq!(overview["unsanctioned"], 42);
        assert_eq!(overview["authorization_queue"], 120);
        assert_eq!(overview["users"], 6, "other fields are left alone");
    }

    #[test]
    fn an_inventory_without_review_facets_changes_nothing() {
        let mut overview = json!({"sanctioned": 32, "unsanctioned": 20, "authorization_queue": 0});
        let before = overview.clone();
        use_inventory_review_counts(&mut overview, &json!({"items": []}));
        assert_eq!(overview, before);
    }

    #[test]
    fn a_missing_review_state_counts_as_zero() {
        let mut overview = json!({"sanctioned": 32, "unsanctioned": 20, "authorization_queue": 7});
        use_inventory_review_counts(
            &mut overview,
            &json!({"facets": {"review": [{"value": "sanctioned", "count": 3}]}}),
        );
        assert_eq!(overview["sanctioned"], 3);
        assert_eq!(overview["unsanctioned"], 0);
        assert_eq!(overview["authorization_queue"], 0);
    }
}
