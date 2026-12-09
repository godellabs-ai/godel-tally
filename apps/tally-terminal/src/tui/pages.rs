//! The console pages, laid out like the web console: Start, Overview (list and events),
//! Connectors, AI Registry, Users and Audit logs. Every chip, tab, card and row is clickable.

// Each page draws top to bottom in one function, mirroring one web component.
#![allow(clippy::too_many_lines)]

use std::sync::LazyLock;

use ratatui::{
    Frame,
    layout::{Alignment, Constraint, Flex, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Block, BorderType, Cell, Clear, Paragraph, Row as TableRow, Table, Wrap},
};
mod event_drawer;
pub(super) use event_drawer::event_drawer;

use serde::Deserialize;
use serde_json::Value;

use super::{App, Click, Filter, TableGeometry, WINDOWS, safe};
use crate::{
    client::terminal_text,
    model::Tab,
    welcome::{PURPLE, PURPLE_HI, hovered},
};

const BORDER: Color = Color::Rgb(58, 58, 80);
const MUTED: Color = Color::Rgb(150, 150, 170);
const SELECTED: Color = Color::Rgb(44, 40, 78);

// ───────────────────────────── shared pieces ─────────────────────────────

#[derive(Clone, Copy)]
pub(super) enum Tone {
    Good,
    Bad,
    Warn,
    Info,
    Neutral,
}

/// A rounded pill, like the web console's badges.
pub(super) fn badge(text: &str, tone: Tone) -> Span<'static> {
    let (fg, bg) = match tone {
        Tone::Good => (Color::Rgb(110, 231, 160), Color::Rgb(18, 58, 40)),
        Tone::Bad => (Color::Rgb(252, 140, 140), Color::Rgb(72, 24, 30)),
        Tone::Warn => (Color::Rgb(250, 204, 90), Color::Rgb(70, 54, 14)),
        Tone::Info => (Color::Rgb(125, 211, 252), Color::Rgb(18, 50, 70)),
        Tone::Neutral => (Color::Rgb(205, 205, 220), Color::Rgb(46, 46, 62)),
    };
    Span::styled(format!(" {text} "), Style::new().fg(fg).bg(bg).bold())
}

// ───────────────────────────── the item drawer ─────────────────────────────

/// Greedy word wrap to `width` columns (a word longer than the line stays whole).
fn wrap_words(text: &str, width: usize) -> Vec<String> {
    let width = width.max(8);
    let mut rows = vec![String::new()];
    for word in text.split_whitespace() {
        let row = rows.last_mut().expect("one row");
        if !row.is_empty() && row.chars().count() + 1 + word.chars().count() > width {
            rows.push(word.to_owned());
        } else {
            if !row.is_empty() {
                row.push(' ');
            }
            row.push_str(word);
        }
    }
    rows
}

/// A paragraph whose wrapped lines hang under `indent` columns; `lead` fills the first line's
/// indent (a bullet, a label) and must be exactly `indent` columns wide.
fn hanging(
    lead: Vec<Span<'static>>,
    indent: usize,
    text: &str,
    style: Style,
    width: usize,
) -> Vec<Line<'static>> {
    let mut rows = wrap_words(text, width.saturating_sub(indent)).into_iter();
    let mut first = lead;
    first.push(Span::styled(rows.next().unwrap_or_default(), style));
    let mut out = vec![Line::from(first)];
    out.extend(rows.map(|row| Line::from(Span::styled(format!("{:indent$}{row}", ""), style))));
    out
}

fn section(title: &str, width: usize) -> Vec<Line<'static>> {
    let rule = width.saturating_sub(title.chars().count() + 1);
    vec![
        Line::raw(""),
        Line::from(vec![
            Span::styled(title.to_owned(), Style::new().fg(super::PURPLE_HI).bold()),
            Span::styled(
                format!(" {}", "─".repeat(rule)),
                Style::new().fg(super::PANEL_EDGE),
            ),
        ]),
        Line::raw(""),
    ]
}

fn state_badge(state: &Value) -> Span<'static> {
    let label = s(state, "/label").unwrap_or("—");
    if state["value"] == "running" {
        badge(&format!("● {label}"), Tone::Good)
    } else if state["activity"] == true {
        badge(label, Tone::Info)
    } else {
        badge(label, Tone::Neutral)
    }
}

/// An opened AI item, laid out like the web console's drawer: title, status chips, a summary
/// table, then the evidence, identities and timeline as separated sections.
#[allow(clippy::too_many_lines)] // One linear rendering of the investigation sections.
pub(super) fn item_drawer(detail: &Value, width: usize) -> Vec<Line<'static>> {
    let item = &detail["item"];
    let dim = Style::new().fg(Color::Rgb(130, 130, 150));
    let list = |value: &Value, key: &str| -> Vec<Value> {
        value
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    let when = |value: &Value| crate::model::when(value);
    let clean = |value: Option<&str>, fallback: &str| safe(value.unwrap_or(fallback));
    let mut out = vec![
        Line::from(Span::styled(
            clean(s(item, "/name"), "—"),
            Style::new().bold(),
        )),
        Line::from(Span::styled(
            format!(
                "{} · {}",
                clean(s(item, "/category/label"), "—"),
                clean(s(item, "/location/display"), "Location not reported")
            ),
            dim,
        )),
        Line::raw(""),
    ];
    let mut chips = vec![state_badge(&item["state"])];
    if let Some(review) = match item["review"]["status"].as_str() {
        Some("sanctioned") => Some(badge("● Sanctioned", Tone::Good)),
        Some("unsanctioned") => Some(badge("● Unsanctioned", Tone::Bad)),
        Some("authorization_queue") => Some(badge("● Awaiting decision", Tone::Warn)),
        _ => None,
    } {
        chips.extend([Span::raw("  "), review]);
    }
    out.push(Line::from(chips));

    // Summary: aligned label and value rows; long values hang under the value column.
    out.extend(section("Summary", width));
    let review = match item["review"]["status"].as_str() {
        Some("authorization_queue")
            if item["review"]["flagged"] == true && item["review"]["sanctioned"].is_boolean() =>
        {
            if item["review"]["sanctioned"] == true {
                "Awaiting decision: flagged for review, currently Sanctioned"
            } else {
                "Awaiting decision: flagged for review, currently Unsanctioned"
            }
        }
        Some("sanctioned") => "Sanctioned",
        Some("unsanctioned") => "Unsanctioned",
        Some("authorization_queue") => "Awaiting decision (authorization queue)",
        Some(_) => "Not applicable (installed software has nothing to sanction)",
        None => "Not reported",
    };
    let identity = format!(
        "{} — {}",
        clean(s(item, "/identity/summary/label"), "—"),
        clean(s(item, "/identity/summary/detail"), "—")
    );
    let mut rows = vec![
        ("Evidence", clean(s(item, "/state/summary"), "—")),
        ("Inventory", clean(s(item, "/lifecycle/label"), "—")),
        ("Identity", identity),
        ("Review", review.to_owned()),
    ];
    if item["location"]["hostname_keyed"] == true {
        rows.push((
            "Device",
            "Matched by the hostname the source reported".into(),
        ));
    }
    for (label, value) in rows {
        out.extend(hanging(
            vec![Span::styled(format!("{label:<16}"), dim)],
            16,
            &value,
            Style::new(),
            width,
        ));
    }
    if let Some(meaning) = detail["meaning"].as_str() {
        out.extend(section("What this means", width));
        out.extend(hanging(vec![], 0, &safe(meaning), Style::new(), width));
    }

    let evidence = list(detail, "evidence");
    let title = match detail["evidence_total"].as_u64() {
        Some(total) if total > evidence.len() as u64 => {
            format!(
                "Evidence chain ({} kinds · {total} records)",
                evidence.len()
            )
        }
        _ => format!("Evidence chain ({})", evidence.len()),
    };
    out.extend(section(&title, width));
    for (index, e) in evidence.iter().enumerate() {
        if index > 0 {
            out.push(Line::raw(""));
        }
        let muted = e["in_scope"] == false;
        let mut head = vec![
            Span::styled(format!("{:>2}  ", index + 1), dim),
            state_badge(&e["state"]),
        ];
        if muted {
            head.extend([
                Span::raw(" "),
                badge("Outside the activity window", Tone::Neutral),
            ]);
        }
        out.push(Line::from(head));
        let sentence_style = if muted { dim } else { Style::new() };
        out.extend(hanging(
            vec![Span::raw("    ")],
            4,
            &clean(s(e, "/sentence"), "—"),
            sentence_style,
            width,
        ));
        let related = s(e, "/related/name")
            .map(|name| format!(" · {}", safe(name)))
            .unwrap_or_default();
        out.extend(hanging(
            vec![Span::raw("    ")],
            4,
            &format!(
                "First seen {} · last seen {}{related}",
                when(&e["first_seen"]),
                when(&e["last_seen"])
            ),
            dim,
            width,
        ));
    }
    if evidence.is_empty() {
        out.push(Line::from(Span::styled(
            "No evidence retained for this item.",
            dim,
        )));
    }

    let associations = list(&item["identity"], "associations");
    out.extend(section("Associated identities", width));
    let total = item["identity"]["total"].as_u64().unwrap_or(0);
    if total > associations.len() as u64 {
        let roles: Vec<String> = list(&item["identity"], "roles")
            .iter()
            .map(|r| format!("{} {}", r["count"], clean(s(r, "/role_label"), "—")))
            .collect();
        out.push(Line::from(Span::styled(
            format!(
                "{} · showing {} of {total}",
                roles.join(" · "),
                associations.len()
            ),
            dim,
        )));
        out.push(Line::raw(""));
    }
    if associations.is_empty() {
        out.push(Line::from(Span::styled(
            "No source reports an associated person or service identity.",
            dim,
        )));
    }
    for (index, a) in associations.iter().enumerate() {
        if index > 0 {
            out.push(Line::raw(""));
        }
        let status = a["status"].as_str().unwrap_or("observed");
        let mut head = vec![
            Span::styled("●  ", Style::new().fg(super::PURPLE_HI)),
            Span::styled(
                clean(s(a, "/label"), "Identity not reported"),
                Style::new().bold(),
            ),
            Span::styled(
                format!(" · {}", clean(s(a, "/role_label"), "—")),
                Style::new(),
            ),
        ];
        if status != "observed" {
            head.extend([
                Span::raw("  "),
                badge(
                    status,
                    if status == "ambiguous" {
                        Tone::Warn
                    } else {
                        Tone::Neutral
                    },
                ),
            ]);
        }
        out.push(Line::from(head));
        out.extend(hanging(
            vec![Span::raw("   ")],
            3,
            &clean(s(a, "/basis"), ""),
            dim,
            width,
        ));
    }
    if item["identity"]["truncated"] == true {
        out.push(Line::raw(""));
        out.push(Line::from(Span::styled(
            "Only the newest supporting observations were resolved.",
            dim,
        )));
    }
    out.push(Line::raw(""));
    out.extend(hanging(
        vec![],
        0,
        "An owner, a user who consented or a seat assignee is an association, not proof of use.",
        dim,
        width,
    ));

    out.extend(section("Timeline", width));
    let created = if detail["creator"]["reported"] == true {
        list(&detail["creator"], "associations")
            .iter()
            .filter_map(|a| a["label"].as_str().map(safe))
            .collect::<Vec<_>>()
            .join(", ")
    } else {
        "Not reported".into()
    };
    for (label, value) in [
        (
            "First observed",
            when(&detail["timeline"]["first_observed"]),
        ),
        ("Last observed", when(&detail["timeline"]["last_observed"])),
        ("Created by", created),
    ] {
        out.extend(hanging(
            vec![Span::styled(format!("{label:<16}"), dim)],
            16,
            &value,
            Style::new(),
            width,
        ));
    }
    for note in list(&detail["timeline"], "notes") {
        out.extend(hanging(
            vec![],
            0,
            &safe(note.as_str().unwrap_or_default()),
            dim,
            width,
        ));
    }

    let related = list(detail, "related_items");
    if !related.is_empty() {
        out.extend(section("Other AI at this location", width));
        for r in related {
            out.push(Line::from(vec![
                Span::styled("•  ", dim),
                Span::styled(clean(s(&r, "/name"), "—"), Style::new().bold()),
                Span::styled(
                    format!(
                        " · {} · {}",
                        clean(s(&r, "/surface"), "—"),
                        clean(s(&r, "/state"), "—")
                    ),
                    dim,
                ),
            ]));
        }
    }
    out
}

/// The decision badge: only items that take a decision carry one.
fn decision(sanctioned: &Value) -> Span<'static> {
    match sanctioned.as_bool() {
        Some(true) => badge("● Sanctioned", Tone::Good),
        Some(false) => badge("● Unsanctioned", Tone::Bad),
        None => badge("● Awaiting decision", Tone::Warn),
    }
}

fn s<'a>(value: &'a Value, path: &str) -> Option<&'a str> {
    value
        .pointer(path)
        .and_then(Value::as_str)
        .filter(|v| !v.is_empty())
}

fn n(value: &Value, path: &str) -> String {
    value
        .pointer(path)
        .and_then(Value::as_u64)
        .map_or_else(|| "—".into(), |v| v.to_string())
}

fn clip(text: &str, width: usize) -> String {
    let text = terminal_text(text, 512);
    if text.chars().count() <= width {
        text
    } else {
        let mut out: String = text.chars().take(width.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

/// A clickable "more above / more below" hint on one row, right-aligned in `row`. `above` and
/// `below` are how many entries are hidden; each shows only when there are some.
pub(super) fn scroll_hint(frame: &mut Frame, app: &mut App, row: Rect, above: usize, below: usize) {
    use crossterm::event::KeyCode;
    let mut right = row.right();
    for (count, text, key) in [
        (
            below,
            format!("  ▾ {below} more below  "),
            KeyCode::PageDown,
        ),
        (above, format!("  ▴ {above} more above  "), KeyCode::PageUp),
    ] {
        if count == 0 {
            continue;
        }
        let w = width(&text);
        if right < row.x + w {
            break;
        }
        let rect = Rect::new(right - w, row.y, w, 1);
        frame.render_widget(
            Paragraph::new(text).style(if hovered(rect, app.mouse) {
                Style::new().bg(PURPLE_HI).fg(Color::White).bold()
            } else {
                Style::new()
                    .bg(Color::Rgb(46, 46, 70))
                    .fg(Color::White)
                    .bold()
            }),
            rect,
        );
        app.hits.add(rect, Click::Key(key));
        right = rect.x.saturating_sub(1);
    }
}

/// `registry.sanction_changed` → "Registry sanction changed".
fn humanize(value: &str) -> String {
    let mut out = value.replace(['_', '.'], " ");
    if let Some(first) = out.get(0..1) {
        let upper = first.to_uppercase();
        out.replace_range(0..1, &upper);
    }
    out
}

pub(super) fn width(text: &str) -> u16 {
    u16::try_from(text.chars().count()).unwrap_or(u16::MAX)
}

/// A web-style card: rounded border, bold title and a muted description. Returns the inside.
fn card(frame: &mut Frame, area: Rect, title: &str, subtitle: &str) -> Rect {
    frame.render_widget(
        Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(BORDER)),
        area,
    );
    let inner = Rect::new(
        area.x + 2,
        area.y + 1,
        area.width.saturating_sub(4),
        area.height.saturating_sub(2),
    );
    if title.is_empty() {
        return inner;
    }
    frame.render_widget(
        Paragraph::new(vec![
            Line::styled(title.to_owned(), Style::new().bold()),
            Line::styled(subtitle.to_owned(), Style::new().fg(MUTED)),
        ]),
        Rect::new(inner.x, inner.y, inner.width, 2.min(inner.height)),
    );
    let rule = Rect::new(area.x + 1, inner.y + 2, area.width.saturating_sub(2), 1);
    if rule.y < area.bottom().saturating_sub(1) {
        frame.render_widget(
            Paragraph::new("─".repeat(usize::from(rule.width))).style(Style::new().fg(BORDER)),
            rule,
        );
    }
    Rect::new(
        inner.x,
        inner.y + 3,
        inner.width,
        inner.height.saturating_sub(3),
    )
}

/// A clickable chip. Returns the next free x.
#[allow(clippy::too_many_arguments)] // Position, look and target of one chip.
fn chip(
    frame: &mut Frame,
    app: &mut App,
    x: u16,
    y: u16,
    limit: u16,
    label: &str,
    active: bool,
    target: Click,
) -> u16 {
    let text = format!("  {label}  ");
    let w = width(&text);
    if x + w > limit {
        return x;
    }
    let rect = Rect::new(x, y, w, 1);
    let style = if active {
        Style::new().bg(PURPLE).fg(Color::White).bold()
    } else if hovered(rect, app.mouse) {
        Style::new().bg(Color::Rgb(46, 46, 70)).fg(Color::White)
    } else {
        Style::new().bg(Color::Rgb(32, 32, 46)).fg(Color::Gray)
    };
    frame.render_widget(Paragraph::new(text).style(style), rect);
    app.hits.add(rect, target);
    x + w + 2
}

/// A table that looks like the web console's: uppercase muted headers, two-line rows with a
/// gap, a highlighted selection. Rows are clickable (see `TableGeometry`).
fn table(
    frame: &mut Frame,
    app: &mut App,
    area: Rect,
    headers: &[(&str, Constraint)],
    rows: Vec<Vec<Text<'static>>>,
    row_height: u16,
) {
    table_with(frame, app, area, headers, rows, row_height, None);
}

/// Width of the three-way switch: three three-column segments.
pub(super) const SWITCH_WIDTH: u16 = 9;

/// The web console's switch: `✕ ⚑ ✓`. The segment for the current decision is filled (red,
/// amber or green); the others are dim. `None` is Awaiting decision, the middle segment.
pub(super) fn segments(state: Option<bool>) -> Vec<Span<'static>> {
    [("✕", Some(false)), ("⚑", None), ("✓", Some(true))]
        .into_iter()
        .map(|(glyph, value)| {
            Span::styled(
                format!(" {glyph} "),
                segment_style(value, state == value, false),
            )
        })
        .collect()
}

/// One segment of the switch: filled red, amber or green when it is the decision in effect,
/// lit when the pointer is over it (it can be clicked), dim otherwise.
pub(super) fn segment_style(value: Option<bool>, active: bool, hot: bool) -> Style {
    let color = match value {
        Some(false) => Color::Rgb(252, 140, 140),
        None => Color::Rgb(250, 204, 90),
        Some(true) => Color::Rgb(110, 231, 160),
    };
    if active {
        Style::new().fg(Color::Rgb(20, 20, 30)).bg(color).bold()
    } else if hot {
        Style::new().fg(color).bg(Color::Rgb(58, 52, 96)).bold()
    } else {
        Style::new().fg(MUTED).bg(DIM_SEGMENT)
    }
}

/// The background of a switch segment that is neither on nor under the pointer.
const DIM_SEGMENT: Color = Color::Rgb(32, 32, 46);

fn word(state: Option<bool>) -> (&'static str, Color) {
    match state {
        Some(true) => ("Sanctioned", Color::Rgb(110, 231, 160)),
        Some(false) => ("Unsanctioned", Color::Rgb(252, 140, 140)),
        None => ("Awaiting decision", Color::Rgb(250, 204, 90)),
    }
}

/// The switch with its decision beside it. A click on a segment decides that way; Space moves
/// to the next one (✕, flag, ✓, back to ✕).
pub(super) fn switch(state: Option<bool>) -> Line<'static> {
    let (text, color) = word(state);
    let mut spans = segments(state);
    spans.push(Span::styled(format!(" {text}"), Style::new().fg(color)));
    Line::from(spans)
}

/// [`switch`], followed by a dim `?` while the decision is still Tally's built-in one. The `?`
/// takes its room whether or not it shows, so a row never changes width when someone decides.
pub(super) fn switch_marked(state: Option<bool>, tally_default: bool) -> Line<'static> {
    let mut line = switch(state);
    line.spans.push(Span::styled(
        if tally_default && state.is_some() {
            " ?"
        } else {
            "  "
        },
        Style::new().fg(MUTED),
    ));
    line
}

/// A table like [`table`], whose `toggle` column holds a switch: `(column, decidable rows)`.
/// Every decidable visible row's switch is a click target that flips that row's decision.
fn table_with(
    frame: &mut Frame,
    app: &mut App,
    area: Rect,
    headers: &[(&str, Constraint)],
    rows: Vec<Vec<Text<'static>>>,
    row_height: u16,
    toggle: Option<(usize, Vec<bool>)>,
) {
    // The last row is kept for the "more below" hint.
    let (area, hint_row) = (
        Rect::new(area.x, area.y, area.width, area.height.saturating_sub(1)),
        Rect::new(area.x, area.bottom().saturating_sub(1), area.width, 1),
    );
    let total = rows.len();
    // The selected row's highlight is painted over its cells, which would hide the switch's
    // colours; this copy of the cell is drawn again on top of the highlight below.
    let selected_switch = toggle.as_ref().and_then(|(column, _)| {
        let index = app.selection.selected()?;
        Some((index, rows.get(index)?.get(*column)?.clone()))
    });
    let constraints: Vec<Constraint> = headers.iter().map(|(_, c)| *c).collect();
    let header = TableRow::new(headers.iter().map(|(h, _)| {
        Cell::from(h.to_uppercase()).style(Style::new().fg(MUTED).add_modifier(Modifier::BOLD))
    }))
    .bottom_margin(1);
    let body = rows.into_iter().map(|cells| {
        TableRow::new(cells.into_iter().map(Cell::from))
            .height(row_height)
            .bottom_margin(1)
    });
    frame.render_stateful_widget(
        Table::new(body, constraints.clone())
            .header(header)
            .column_spacing(2)
            .row_highlight_style(Style::new().bg(SELECTED))
            .highlight_symbol(Line::styled("▌", Style::new().fg(PURPLE_HI)))
            .highlight_spacing(ratatui::widgets::HighlightSpacing::Always),
        area,
        &mut app.selection,
    );
    app.table = Some(TableGeometry {
        area,
        first_row: area.y + 2,
        stride: row_height + 1,
    });
    let visible = usize::from(area.height.saturating_sub(2) / (row_height + 1)).max(1);
    let offset = app.selection.offset();
    if let Some((column, decidable)) = toggle {
        // The highlight symbol takes one column; the rest is laid out like the table does.
        let inside = Rect::new(area.x + 1, area.y, area.width.saturating_sub(1), 1);
        let columns = Layout::horizontal(&constraints)
            .spacing(2)
            .flex(Flex::Start)
            .split(inside);
        if let Some(column) = columns.get(column) {
            if let Some((index, cell)) = selected_switch
                && (offset..total.min(offset + visible)).contains(&index)
            {
                let y = area.y + 2 + u16::try_from(index - offset).unwrap_or(0) * (row_height + 1);
                let height = row_height.min(area.bottom().saturating_sub(y));
                frame.render_widget(
                    Paragraph::new(cell).style(Style::new().bg(SELECTED)),
                    Rect::new(column.x, y, column.width, height),
                );
            }
            for index in offset..total.min(offset + visible) {
                let y = area.y + 2 + u16::try_from(index - offset).unwrap_or(0) * (row_height + 1);
                if decidable.get(index) == Some(&true) && y < area.bottom() {
                    // Each segment decides that way; the words beside the switch step to the next.
                    for (offset, key, value) in
                        [(0, 'd', Some(false)), (3, 'f', None), (6, 'a', Some(true))]
                    {
                        let rect = Rect::new(column.x + offset, y, 3.min(column.width), 1);
                        app.hits.add(rect, Click::Decide(index, key));
                        // The segment under the pointer lights up in its colour, unless it is on.
                        let buffer = frame.buffer_mut();
                        if hovered(rect, app.mouse)
                            && rect.right() <= buffer.area.right()
                            && buffer[(rect.x, rect.y)].bg == DIM_SEGMENT
                        {
                            buffer.set_style(rect, segment_style(value, false, true));
                        }
                    }
                    if column.width > SWITCH_WIDTH {
                        app.hits.add(
                            Rect::new(
                                column.x + SWITCH_WIDTH,
                                y,
                                column.width.min(25) - SWITCH_WIDTH,
                                1,
                            ),
                            Click::Toggle(index),
                        );
                    }
                }
            }
        }
    }
    scroll_hint(
        frame,
        app,
        hint_row,
        offset,
        total.saturating_sub(offset + visible),
    );
}

fn empty(frame: &mut Frame, area: Rect, title: &str, text: &str) {
    let area = Rect::new(
        area.x,
        area.y + area.height / 3,
        area.width,
        3.min(area.height),
    );
    frame.render_widget(
        Paragraph::new(vec![
            Line::styled(title.to_owned(), Style::new().bold()),
            Line::styled(text.to_owned(), Style::new().fg(MUTED)),
        ])
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true }),
        area,
    );
}

/// "Showing 1–25 of 241 AI items" with Previous / Next buttons.
fn pager(frame: &mut Frame, app: &mut App, area: Rect, status: &str, more: bool) {
    frame.render_widget(
        Paragraph::new(status.to_owned()).style(Style::new().fg(MUTED)),
        area,
    );
    let right = area.right();
    let next = " Next › ";
    let previous = " ‹ Previous ";
    let next_rect = Rect::new(right.saturating_sub(width(next)), area.y, width(next), 1);
    let previous_rect = Rect::new(
        next_rect.x.saturating_sub(width(previous) + 1),
        area.y,
        width(previous),
        1,
    );
    for (rect, label, enabled, key) in [
        (previous_rect, previous, app.page > 1, 'b'),
        (next_rect, next, more, 'n'),
    ] {
        let style = if !enabled {
            Style::new().fg(Color::DarkGray)
        } else if hovered(rect, app.mouse) {
            Style::new().bg(PURPLE_HI).fg(Color::White).bold()
        } else {
            Style::new().bg(Color::Rgb(32, 32, 46)).fg(Color::White)
        };
        frame.render_widget(Paragraph::new(label).style(style), rect);
        if enabled {
            app.hits
                .add(rect, Click::Key(crossterm::event::KeyCode::Char(key)));
        }
    }
}

// ───────────────────────────────── Start ─────────────────────────────────

struct Step {
    title: &'static str,
    text: &'static str,
    target: Tab,
    admin: bool,
    done: bool,
}

const RESOURCES: [(&str, &str, &str); 3] = [
    (
        "Documentation",
        "Install and configure Tally",
        "https://godel-labs.ai/docs/tally/installation",
    ),
    (
        "Blog",
        "Guides, news and best practices",
        "https://godel-labs.ai/blog",
    ),
    (
        "Community",
        "Ask questions and share feedback",
        "https://discord.com/invite/HGXeCxJ532",
    ),
];

/// The Start page: setup progress, the next step and getting-started steps, as on the web.
pub(super) fn start(frame: &mut Frame, app: &mut App, area: Rect) {
    let data = &app.data;
    let real: Vec<&Value> = data["connectors"]["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["sample"] != true)
        .collect();
    let scanned = real.iter().any(|c| c["connector_type"] == "local_host_v1");
    let sources = real.iter().any(|c| c["connector_type"] != "local_host_v1");
    let decided = data["overview"]["sanctioned"].as_u64().unwrap_or(0)
        + data["overview"]["unsanctioned"].as_u64().unwrap_or(0);
    let steps: Vec<Step> = [
        Step { title: "Connect a discovery source", text: "Okta, Microsoft, Google, your network or an MDM.", target: Tab::Connectors, admin: true, done: sources },
        Step { title: "Scan this computer", text: "Find installed AI apps, local models and MCP configuration. Run `tally scan` in a terminal.", target: Tab::Connectors, admin: true, done: scanned },
        Step { title: "Review findings", text: "The list and events for your AI estate.", target: Tab::Inventory, admin: false, done: data["inventory"]["total"].as_u64().unwrap_or(0) > 0 },
        Step { title: "Decide what is sanctioned", text: "Approve providers and models. Flag the rest.", target: Tab::Providers, admin: true, done: decided > 0 },
    ]
    .into_iter()
    .filter(|step| !step.admin || app.who.admin)
    .collect();
    let finished = steps.iter().filter(|s| s.done).count();
    let next = steps.iter().find(|s| !s.done);
    let first = app
        .who
        .name
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .to_owned();

    // The Gödel Tally wordmark, large, then the welcome and the next step.
    let logo = crate::logo::pick(area.width, area.height + 10, area.height.saturating_sub(20));
    let logo_height = logo.map_or(1, |l| l.height);
    let [hero, rest] =
        Layout::vertical([Constraint::Length(logo_height + 9), Constraint::Min(1)]).areas(area);
    if let Some(logo) = logo {
        frame.render_widget(
            Paragraph::new(logo.lines.clone()),
            super::welcome::centered(
                Rect::new(hero.x, hero.y + 1, hero.width, logo.height),
                logo.width,
                logo.height,
            ),
        );
    } else {
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled("gödel ", Style::new().bold()),
                Span::styled("tally", Style::new().fg(PURPLE_HI).bold()),
            ]))
            .alignment(Alignment::Center),
            Rect::new(hero.x, hero.y + 1, hero.width, 1),
        );
    }
    let text_y = hero.y + 1 + logo_height + 1;
    let bar_width = 24_usize;
    let filled = if steps.is_empty() {
        0
    } else {
        finished * bar_width / steps.len()
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::styled(
                    if first.is_empty() { "Welcome. ".to_owned() } else { format!("Welcome, {first}. ") },
                    Style::new().bold(),
                ),
                Span::styled("See the AI your people use.", Style::new().fg(PURPLE_HI).bold()),
            ]),
            Line::styled(
                "Connect a source and Tally maps your AI estate, shows who is using what, and lets you decide what is sanctioned.",
                Style::new().fg(MUTED),
            ),
            Line::raw(""),
            Line::from(vec![
                Span::styled("█".repeat(filled), Style::new().fg(PURPLE_HI)),
                Span::styled("░".repeat(bar_width - filled), Style::new().fg(BORDER)),
                Span::styled(format!("  {finished} of {} setup steps complete", steps.len()), Style::new().fg(MUTED)),
            ]),
        ])
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true }),
        Rect::new(hero.x, text_y, hero.width, 4),
    );
    let primary = next.map_or_else(
        || "Open Overview →".to_owned(),
        |n| format!("Next: {} →", n.title),
    );
    let target = next.map_or(Tab::Inventory, |n| n.target);
    let skip = "Skip to Overview";
    let total = width(&primary) + 4 + 2 + width(skip) + 4;
    let y = text_y + 5;
    let next_rect = Rect::new(
        hero.x + hero.width.saturating_sub(total) / 2,
        y,
        width(&primary) + 4,
        1,
    );
    frame.render_widget(
        Paragraph::new(format!("  {primary}  ")).style(if hovered(next_rect, app.mouse) {
            Style::new().bg(PURPLE_HI).fg(Color::White).bold()
        } else {
            Style::new().bg(PURPLE).fg(Color::White).bold()
        }),
        next_rect,
    );
    app.hits.add(next_rect, Click::Go(target));
    let skip_rect = Rect::new(next_rect.right() + 2, y, width(skip) + 4, 1);
    frame.render_widget(
        Paragraph::new(format!("  {skip}  ")).style(if hovered(skip_rect, app.mouse) {
            Style::new().bg(Color::Rgb(46, 46, 70)).fg(Color::White)
        } else {
            Style::new().bg(Color::Rgb(32, 32, 46)).fg(Color::White)
        }),
        skip_rect,
    );
    app.hits.add(skip_rect, Click::Go(Tab::Inventory));

    // Getting started and resources.
    let [steps_area, resources_area] =
        Layout::horizontal([Constraint::Percentage(64), Constraint::Percentage(36)])
            .spacing(1)
            .areas(Rect::new(
                rest.x,
                rest.y + 1,
                rest.width,
                rest.height.saturating_sub(1),
            ));
    let inner = card(
        frame,
        steps_area,
        &format!("Getting started   {finished} of {} done", steps.len()),
        "Each step is done when what it asks for exists in Tally.",
    );
    let mut y = inner.y;
    for step in &steps {
        if y + 2 > inner.bottom() {
            break;
        }
        let line = Rect::new(inner.x, y, inner.width, 2);
        let hot = hovered(line, app.mouse);
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(vec![
                    if step.done {
                        Span::styled("✓ ", Style::new().fg(Color::Rgb(110, 231, 160)).bold())
                    } else {
                        Span::styled("○ ", Style::new().fg(PURPLE_HI))
                    },
                    Span::styled(
                        step.title,
                        if step.done {
                            Style::new().fg(MUTED).add_modifier(Modifier::CROSSED_OUT)
                        } else {
                            Style::new().bold()
                        },
                    ),
                    Span::styled(if hot { "  →" } else { "" }, Style::new().fg(PURPLE_HI)),
                ]),
                Line::styled(format!("  {}", step.text), Style::new().fg(MUTED)),
            ])
            .style(if hot {
                Style::new().bg(Color::Rgb(34, 34, 52))
            } else {
                Style::new()
            }),
            line,
        );
        app.hits.add(line, Click::Go(step.target));
        y += 3;
    }
    let inner = card(
        frame,
        resources_area,
        "Resources",
        "Learn more about Tally.",
    );
    let lines: Vec<Line> = RESOURCES
        .iter()
        .flat_map(|(label, text, url)| {
            [
                Line::styled(*label, Style::new().bold()),
                Line::styled(*text, Style::new().fg(MUTED)),
                Line::styled(*url, Style::new().fg(PURPLE_HI)),
                Line::raw(""),
            ]
        })
        .collect();
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

// ───────────────────────────── right-hand panels ─────────────────────────────

/// Widest window that still lists the page full width; wider ones get a side panel.
const PANEL_FROM: u16 = 118;
const PANEL_WIDTH: u16 = 40;

/// Splits a content area into the page and its right-hand panel, when there is room.
fn with_panel(area: Rect) -> (Rect, Option<Rect>) {
    if area.width < PANEL_FROM {
        return (area, None);
    }
    (
        Rect::new(area.x, area.y, area.width - PANEL_WIDTH - 2, area.height),
        Some(Rect::new(
            area.right() - PANEL_WIDTH,
            area.y,
            PANEL_WIDTH,
            area.height,
        )),
    )
}

/// A labelled bar: `name  ████░░░░  count`.
fn bar_line(name: &str, count: u64, max: u64, width: u16, color: Color) -> Line<'static> {
    let name_width = 17_usize;
    let bar = usize::from(width)
        .saturating_sub(name_width + 7)
        .clamp(4, 14);
    let filled = if max == 0 {
        0
    } else {
        usize::try_from((count * u64::try_from(bar).unwrap_or(1)).div_ceil(max.max(1)))
            .unwrap_or(bar)
            .min(bar)
    };
    Line::from(vec![
        Span::styled(
            format!("{:<name_width$}", clip(name, name_width - 1)),
            Style::new().fg(Color::Rgb(205, 205, 220)),
        ),
        Span::styled("█".repeat(filled), Style::new().fg(color)),
        Span::styled("░".repeat(bar - filled), Style::new().fg(BORDER)),
        Span::styled(format!(" {count:>4}"), Style::new().bold()),
    ])
}

fn heading(text: &str) -> Line<'static> {
    Line::styled(
        text.to_uppercase(),
        Style::new().fg(MUTED).add_modifier(Modifier::BOLD),
    )
}

/// Overview → List: the estate at a glance, from the inventory's own totals and facets.
fn estate_panel(frame: &mut Frame, app: &App, area: Rect) {
    let inner = card(frame, area, "Estate summary", "From the inventory above.");
    let data = &app.data;
    let total = data["total"].as_u64();
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                total.map_or_else(|| "—".to_owned(), |t| t.to_string()),
                Style::new().bold().fg(Color::White),
            ),
            Span::styled("  AI items present or observed", Style::new().fg(MUTED)),
        ]),
        Line::raw(""),
        heading("Decisions"),
        Line::raw(""),
    ];
    let count = |value: &str| {
        data["facets"]["review"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|f| f["value"] == value)
            .and_then(|f| f["count"].as_u64())
            .unwrap_or(0)
    };
    let decisions = [
        ("Sanctioned", count("sanctioned"), Color::Rgb(110, 231, 160)),
        (
            "Unsanctioned",
            count("unsanctioned"),
            Color::Rgb(252, 140, 140),
        ),
        (
            "Awaiting decision",
            count("authorization_queue"),
            Color::Rgb(250, 204, 90),
        ),
    ];
    let max = decisions.iter().map(|d| d.1).max().unwrap_or(0);
    for (name, n, color) in decisions {
        lines.push(bar_line(name, n, max, inner.width, color));
    }
    for (title, facet, color) in [
        ("By surface", "category", PURPLE_HI),
        ("By evidence", "evidence", Color::Rgb(125, 211, 252)),
    ] {
        let rows: Vec<(String, u64)> = data["facets"][facet]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|f| Some((f["label"].as_str()?.to_owned(), f["count"].as_u64()?)))
            .filter(|(_, c)| *c > 0)
            .take(7)
            .collect();
        if rows.is_empty() {
            continue;
        }
        lines.push(Line::raw(""));
        lines.push(heading(title));
        lines.push(Line::raw(""));
        let max = rows.iter().map(|r| r.1).max().unwrap_or(0);
        for (name, n) in rows {
            lines.push(bar_line(&name, n, max, inner.width, color));
        }
    }
    lines.push(Line::raw(""));
    lines.push(Line::styled(
        "Installed, configured or granted is not proof of use.",
        Style::new().fg(MUTED),
    ));
    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: true }), inner);
}

/// Overview → Events: which connectors reported the events listed.
fn sources_panel(frame: &mut Frame, app: &App, area: Rect) {
    let inner = card(
        frame,
        area,
        "Sources reporting",
        "Connectors behind these events.",
    );
    let sources: Vec<&Value> = app.data["sources"]
        .as_array()
        .into_iter()
        .flatten()
        .collect();
    let mut lines = vec![
        Line::from(vec![
            Span::styled(n(&app.data, "/total"), Style::new().bold().fg(Color::White)),
            Span::styled("  retained events", Style::new().fg(MUTED)),
        ]),
        Line::raw(""),
        heading("Connectors"),
        Line::raw(""),
    ];
    if sources.is_empty() {
        lines.push(Line::styled(
            "No source has reported yet.",
            Style::new().fg(MUTED),
        ));
    }
    for source in sources.iter().take(12) {
        let name = s(source, "/label")
            .or_else(|| s(source, "/name"))
            .or_else(|| s(source, "/friendly_name"))
            .or_else(|| s(source, "/display_name"))
            .unwrap_or("Connector");
        lines.push(Line::from(vec![
            Span::styled("● ", Style::new().fg(PURPLE_HI)),
            Span::styled(
                clip(name, usize::from(inner.width).saturating_sub(2)),
                Style::new().bold(),
            ),
        ]));
        lines.push(Line::styled(
            format!(
                "  {}",
                humanize(
                    s(source, "/connector_type")
                        .unwrap_or("")
                        .trim_end_matches("_v1")
                )
            ),
            Style::new().fg(MUTED),
        ));
    }
    frame.render_widget(Paragraph::new(lines), inner);
}

// ──────────────────────────────── Overview ────────────────────────────────

const DECISIONS: [(&str, &str, Option<Tone>); 4] = [
    ("", "All", None),
    ("sanctioned", "Sanctioned", Some(Tone::Good)),
    ("unsanctioned", "Unsanctioned", Some(Tone::Bad)),
    ("authorization_queue", "Awaiting decision", Some(Tone::Warn)),
];

/// The Overview's view switch, as in the web console (the map does not fit a terminal).
fn view_switch(frame: &mut Frame, app: &mut App, x: u16, y: u16, limit: u16) -> u16 {
    let mut x = x;
    for (label, tab) in [("List", Tab::Inventory), ("Events", Tab::Events)] {
        x = chip(
            frame,
            app,
            x,
            y,
            limit,
            label,
            app.tab == tab,
            Click::View(tab),
        );
    }
    x + 2
}

fn search_box(frame: &mut Frame, app: &mut App, y: u16, right: u16, placeholder: &str) {
    let w = 34.min(right.saturating_sub(2));
    let rect = Rect::new(right.saturating_sub(w), y, w, 1);
    let text = if app.filter.is_empty() {
        Line::from(vec![Span::styled(
            format!(" {placeholder}"),
            Style::new().fg(MUTED),
        )])
    } else {
        Line::from(vec![
            Span::raw(" "),
            Span::styled(
                clip(&app.filter, usize::from(w).saturating_sub(8)),
                Style::new().fg(Color::White),
            ),
        ])
    };
    frame.render_widget(
        Paragraph::new(text).style(Style::new().bg(if hovered(rect, app.mouse) {
            Color::Rgb(46, 46, 70)
        } else {
            Color::Rgb(32, 32, 46)
        })),
        rect,
    );
    frame.render_widget(
        Paragraph::new(" / ").style(Style::new().fg(MUTED).bg(Color::Rgb(46, 46, 62))),
        Rect::new(rect.right().saturating_sub(3), y, 3, 1),
    );
    app.hits
        .add(rect, Click::Key(crossterm::event::KeyCode::Char('/')));
}

fn facet_label(app: &App, facet: &str, value: &str) -> String {
    app.data["facets"][facet]
        .as_array()
        .into_iter()
        .flatten()
        .find(|f| f["value"] == value)
        .and_then(|f| f["label"].as_str())
        .map_or_else(|| value.replace('_', " "), str::to_owned)
}

/// Overview → List: toolbar, the AI inventory card and its pager.
pub(super) fn overview_list(frame: &mut Frame, app: &mut App, area: Rect) {
    let [toolbar, active, body] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(4),
    ])
    .areas(area);
    let (body, panel) = with_panel(body);
    if let Some(panel) = panel {
        estate_panel(frame, app, panel);
    }
    let mut x = view_switch(frame, app, toolbar.x, toolbar.y, toolbar.right());
    let review = app.review.clone().unwrap_or_default();
    for (value, label, tone) in DECISIONS {
        let count = app.data["facets"]["review"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|f| f["value"] == value)
            .and_then(|f| f["count"].as_u64());
        let count = if value.is_empty() {
            app.data["total"].as_u64()
        } else {
            count
        };
        let dot = if tone.is_some() { "● " } else { "" };
        let text = count.map_or_else(|| format!("{dot}{label}"), |c| format!("{dot}{label} {c}"));
        let before = x;
        x = chip(
            frame,
            app,
            x,
            toolbar.y,
            toolbar.right().saturating_sub(36),
            &text,
            review == value,
            Click::Review(value),
        );
        if let (Some(tone), true) = (tone, x > before && review != value) {
            let color = match tone {
                Tone::Good => Color::Rgb(110, 231, 160),
                Tone::Bad => Color::Rgb(252, 140, 140),
                _ => Color::Rgb(250, 204, 90),
            };
            frame.render_widget(
                Paragraph::new("●").style(Style::new().fg(color).bg(Color::Rgb(32, 32, 46))),
                Rect::new(before + 2, toolbar.y, 1, 1),
            );
        }
    }
    let count = usize::from(app.surface.is_some())
        + usize::from(app.evidence.is_some())
        + usize::from(app.window != WINDOWS[0]);
    let label = if count > 0 {
        format!("Filters {count}")
    } else {
        "Filters".into()
    };
    chip(
        frame,
        app,
        x + 1,
        toolbar.y,
        toolbar.right().saturating_sub(36),
        &label,
        app.filters_open,
        Click::Key(crossterm::event::KeyCode::Char('F')),
    );
    search_box(
        frame,
        app,
        toolbar.y,
        toolbar.right(),
        "Find AI, device, user…",
    );

    // Active filters, each removable with a click.
    let mut x = active.x;
    let mut items: Vec<(String, Filter)> = Vec::new();
    if !app.filter.is_empty() {
        items.push((
            format!("Search: {} ✕", clip(&app.filter, 30)),
            Filter::Search,
        ));
    }
    if let Some(v) = &app.surface {
        items.push((
            format!("{} ✕", facet_label(app, "category", v)),
            Filter::Surface,
        ));
    }
    if let Some(v) = &app.evidence {
        items.push((
            format!("{} ✕", facet_label(app, "evidence", v)),
            Filter::Evidence,
        ));
    }
    if app.window != WINDOWS[0] {
        items.push((
            format!("Activity: last {} days ✕", app.window),
            Filter::Window,
        ));
    }
    for (text, filter) in items {
        x = chip(
            frame,
            app,
            x,
            active.y,
            active.right(),
            &text,
            false,
            Click::Clear(filter),
        );
    }

    let inner = card(
        frame,
        body,
        "AI inventory",
        "Every AI item your connected sources report, with its evidence and associated identity.",
    );
    let [list, footer] = Layout::vertical([Constraint::Min(2), Constraint::Length(1)]).areas(inner);
    if app.rows.is_empty() && !app.data.is_null() {
        let filtered = !app.filter.is_empty()
            || app.surface.is_some()
            || app.evidence.is_some()
            || app.review.is_some();
        if filtered {
            empty(
                frame,
                list,
                "No AI matches these filters",
                "Try removing a filter or widening your search.",
            );
        } else {
            empty(
                frame,
                list,
                "No AI evidence from connected sources yet",
                "No AI found yet. In a terminal run `tally scan` to find AI on this computer, or connect a source on the Connectors tab. This reflects what sources report, not proof that no AI is present.",
            );
        }
        return;
    }
    let rows: Vec<Vec<Text>> = app
        .rows
        .iter()
        .map(|row| inventory_cells(&row.detail, &row.seen))
        .collect();
    let decidable = app
        .rows
        .iter()
        .map(|row| inventory_decision(&row.detail).is_some())
        .collect();
    table_with(
        frame,
        app,
        list,
        &[
            ("AI and where", Constraint::Percentage(25)),
            ("Evidence", Constraint::Percentage(26)),
            ("Associated identity", Constraint::Percentage(18)),
            ("Decision", Constraint::Length(25)),
            ("Last evidence", Constraint::Percentage(10)),
        ],
        rows,
        2,
        Some((3, decidable)),
    );
    let total = app.data["total"].as_u64().unwrap_or(0);
    let start = (app.page - 1) * 100;
    let shown = app.rows.len() as u64;
    let status = if shown == 0 {
        String::new()
    } else {
        format!(
            "Showing {}–{} of {total} AI {}",
            start + 1,
            start + shown,
            if total == 1 { "item" } else { "items" }
        )
    };
    let more = app
        .data
        .get("next_cursor")
        .and_then(Value::as_str)
        .is_some();
    pager(frame, app, footer, &status, more);
}

fn inventory_cells(item: &Value, seen: &str) -> Vec<Text<'static>> {
    let name = s(item, "/name").unwrap_or("—").to_owned();
    let place = format!(
        "{} · {}",
        s(item, "/category/label").unwrap_or("—"),
        s(item, "/location/display").unwrap_or("Location not reported")
    );
    let mut badges = Vec::new();
    let state = s(item, "/state/label").unwrap_or("—");
    badges.push(if item["state"]["value"] == "running" {
        badge(&format!("● {state}"), Tone::Good)
    } else if item["state"]["activity"] == true {
        badge(state, Tone::Info)
    } else {
        badge(state, Tone::Neutral)
    });
    if matches!(
        item["lifecycle"]["value"].as_str(),
        Some("no_longer_reported" | "stale" | "incomplete" | "identification_changed")
    ) {
        badges.push(Span::raw(" "));
        badges.push(badge(
            s(item, "/lifecycle/label").unwrap_or("—"),
            Tone::Warn,
        ));
    }
    let unknown = matches!(
        item["identity"]["summary"]["kind"].as_str(),
        Some("unknown" | "expired")
    );
    vec![
        Text::from(vec![
            Line::styled(safe(&name), Style::new().bold()),
            Line::styled(safe(&place), Style::new().fg(MUTED)),
        ]),
        Text::from(vec![
            Line::from(badges),
            Line::styled(
                safe(s(item, "/state/summary").unwrap_or_default()),
                Style::new().fg(MUTED),
            ),
        ]),
        Text::from(vec![
            Line::styled(
                safe(s(item, "/identity/summary/label").unwrap_or("—")),
                if unknown {
                    Style::new().fg(MUTED)
                } else {
                    Style::new().bold()
                },
            ),
            Line::styled(
                safe(s(item, "/identity/summary/detail").unwrap_or_default()),
                Style::new().fg(MUTED),
            ),
        ]),
        Text::from(vec![
            match (inventory_decision(item), item["review"]["flagged"] == true) {
                (None, _) => Line::styled("Not applicable", Style::new().fg(MUTED)),
                (Some(state), false) => switch_marked(state, item["review"]["source"] == "default"),
                // Flagged: the middle segment is on, as on the web; it waits for ✕ or ✓.
                (Some(_), true) => switch(None),
            },
        ]),
        Text::from(Line::styled(seen.to_owned(), Style::new().fg(MUTED)))
            .alignment(Alignment::Right),
    ]
}

/// What an inventory item's switch shows: `None` when no decision applies to it.
#[allow(clippy::option_option)] // Three states: no switch, awaiting a decision, decided.
pub(super) fn inventory_decision(item: &Value) -> Option<Option<bool>> {
    if item["review"]["decidable"] == false {
        return None;
    }
    // The decision it has today: a flagged item waits in the queue whatever that is.
    match item["review"]["status"].as_str() {
        Some("sanctioned" | "unsanctioned" | "authorization_queue") => {
            Some(item["review"]["sanctioned"].as_bool())
        }
        _ => None,
    }
}

/// One group of the Filters dialog: its title, filter and `(value, label)` options.
type Section = (&'static str, Filter, Vec<(String, String)>);

/// The Filters popover of the web toolbar, as a dialog with clickable options.
pub(super) fn filters_dialog(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    let dialog = super::welcome::centered(
        area,
        72.min(area.width.saturating_sub(4)),
        22.min(area.height.saturating_sub(2)),
    );
    frame.render_widget(Clear, dialog);
    frame.render_widget(
        Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(PURPLE))
            .title(Line::styled(" Filters ", Style::new().bold())),
        dialog,
    );
    app.hits.clear();
    let inner = Rect::new(
        dialog.x + 2,
        dialog.y + 1,
        dialog.width.saturating_sub(4),
        dialog.height.saturating_sub(2),
    );
    let mut y = inner.y;
    let sections: [Section; 3] = [
        ("Surface", Filter::Surface, facet_options(app, "category")),
        ("Evidence", Filter::Evidence, facet_options(app, "evidence")),
        (
            "Activity window",
            Filter::Window,
            [7, 30, 90]
                .iter()
                .map(|d| (d.to_string(), format!("Last {d} days")))
                .collect(),
        ),
    ];
    for (title, filter, options) in sections {
        if y + 2 > inner.bottom() {
            break;
        }
        frame.render_widget(
            Paragraph::new(title).style(Style::new().fg(MUTED).bold()),
            Rect::new(inner.x, y, inner.width, 1),
        );
        y += 1;
        let mut x = inner.x;
        for (index, (value, label)) in options.iter().enumerate() {
            let selected = match filter {
                Filter::Surface => app.surface.as_deref() == Some(value.as_str()),
                Filter::Evidence => app.evidence.as_deref() == Some(value.as_str()),
                _ => app.window.to_string() == *value,
            };
            let w = width(label) + 6;
            if x + w > inner.right() {
                x = inner.x;
                y += 1;
                if y >= inner.bottom().saturating_sub(3) {
                    break;
                }
            }
            x = chip(
                frame,
                app,
                x,
                y,
                inner.right(),
                label,
                selected,
                Click::Facet(filter, index),
            );
        }
        y += 2;
    }
    frame.render_widget(
        Paragraph::new("Installed, configured, seat and access evidence is not limited by the activity window.")
            .style(Style::new().fg(MUTED))
            .wrap(Wrap { trim: true }),
        Rect::new(inner.x, inner.bottom().saturating_sub(3), inner.width, 2),
    );
    let y = inner.bottom().saturating_sub(1);
    let x = chip(
        frame,
        app,
        inner.x,
        y,
        inner.right(),
        "Clear filters",
        false,
        Click::Clear(Filter::All),
    );
    let _ = x;
    let done = " Done ";
    chip(
        frame,
        app,
        inner.right().saturating_sub(width(done) + 2),
        y,
        inner.right(),
        "Done",
        true,
        Click::Key(crossterm::event::KeyCode::Esc),
    );
}

/// The options a facet offers, from the server's counts (empty surfaces are left out).
pub(super) fn facet_options(app: &App, facet: &str) -> Vec<(String, String)> {
    app.data["facets"][facet]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| facet != "category" || f["count"].as_u64().unwrap_or(0) > 0)
        .map(|f| {
            let value = f["value"].as_str().unwrap_or_default().to_owned();
            let label = f["label"].as_str().unwrap_or(&value).to_owned();
            let label = f["count"]
                .as_u64()
                .map_or(label.clone(), |c| format!("{label} {c}"));
            (value, label)
        })
        .collect()
}

const EVENT_STATUSES: [(&str, &str, Option<Tone>); 4] = [
    ("", "All", None),
    ("unsanctioned", "● Unsanctioned", Some(Tone::Bad)),
    (
        "authorization_queue",
        "● Authorization Queue",
        Some(Tone::Warn),
    ),
    ("sanctioned", "● Sanctioned", Some(Tone::Good)),
];

/// Overview → Events: the web console's "Findings" table of retained AI activity.
pub(super) fn overview_events(frame: &mut Frame, app: &mut App, area: Rect) {
    let [toolbar, _, body] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(4),
    ])
    .areas(area);
    let (body, panel) = with_panel(body);
    if let Some(panel) = panel {
        sources_panel(frame, app, panel);
    }
    let mut x = view_switch(frame, app, toolbar.x, toolbar.y, toolbar.right());
    let review = app.review.clone().unwrap_or_default();
    for (value, label, _) in EVENT_STATUSES {
        x = chip(
            frame,
            app,
            x,
            toolbar.y,
            toolbar.right().saturating_sub(36),
            label,
            review == value,
            Click::Review(value),
        );
    }
    search_box(
        frame,
        app,
        toolbar.y,
        toolbar.right(),
        "Find person, host, IP, model, tool…",
    );
    let inner = card(
        frame,
        body,
        "Findings",
        "Investigate AI activity by person, endpoint, and service.",
    );
    let [list, footer] = Layout::vertical([Constraint::Min(2), Constraint::Length(1)]).areas(inner);
    if app.rows.is_empty() && !app.data.is_null() {
        empty(
            frame,
            list,
            "No events match",
            "Retained AI activity appears here as connected sources report it.",
        );
        return;
    }
    let sources = app.data["sources"].clone();
    let rows: Vec<Vec<Text>> = app
        .rows
        .iter()
        .map(|row| event_cells(&row.detail, &sources))
        .collect();
    let decidable = app
        .rows
        .iter()
        .map(|row| crate::model::event_decision(&row.detail).is_some())
        .collect();
    table_with(
        frame,
        app,
        list,
        &[
            ("Date", Constraint::Length(13)),
            ("Authorization", Constraint::Length(22)),
            ("Person", Constraint::Percentage(18)),
            ("Endpoint", Constraint::Percentage(16)),
            ("AI provider / Model", Constraint::Percentage(18)),
            ("Destination", Constraint::Percentage(16)),
            ("Connector", Constraint::Percentage(14)),
        ],
        rows,
        2,
        Some((1, decidable)),
    );
    let total = app.data["total"].as_u64().unwrap_or(0);
    let pages = app.data["total_pages"].as_u64().unwrap_or(1);
    let status = format!("Page {} of {pages} · {total} events", app.page);
    pager(frame, app, footer, &status, app.page < pages);
}

fn unique(values: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for value in values {
        if !value.is_empty() && !out.contains(&value) {
            out.push(value);
        }
    }
    out
}

/// The authorization badge, as the web console's `eventStatus` decides it. `row` is the
/// model's event row: `{observation, findings, mcp_decisions, …}`.
fn event_status(row: &Value) -> Span<'static> {
    let event = &row["observation"];
    let findings: Vec<&Value> = row["findings"].as_array().into_iter().flatten().collect();
    if event.get("saas_inventory").is_some_and(|v| !v.is_null()) {
        return badge("SaaS inventory", Tone::Neutral);
    }
    if event["kind"] == "process_start" {
        return badge("Process start", Tone::Neutral);
    }
    if let Some(oauth) = event.get("oauth").filter(|v| !v.is_null()) {
        return badge(
            match oauth["evidence"]["type"].as_str() {
                Some("sign_in") => "Authentication",
                Some("token_metadata") => "Token metadata",
                _ => "OAuth configuration",
            },
            Tone::Info,
        );
    }
    if event.get("software").is_some_and(|v| !v.is_null()) {
        return badge("Installation", Tone::Neutral);
    }
    if event.get("mcp").is_some_and(|v| !v.is_null()) {
        return decision(&row["mcp_decisions"]["sanctioned"]);
    }
    if findings.iter().any(|f| f["status"] == "unsanctioned") {
        badge("● Unsanctioned", Tone::Bad)
    } else if findings.is_empty()
        || findings
            .iter()
            .any(|f| f["status"] == "authorization_queue")
    {
        badge("● Authorization Queue", Tone::Warn)
    } else {
        badge("● Sanctioned", Tone::Good)
    }
}

fn two(primary: Option<String>, fallback: &str, secondary: Option<String>) -> Text<'static> {
    let first = match primary.filter(|p| !p.is_empty()) {
        Some(p) => Line::styled(safe(&p), Style::new().bold()),
        None => Line::styled(fallback.to_owned(), Style::new().fg(MUTED)),
    };
    Text::from(vec![
        first,
        Line::styled(safe(&secondary.unwrap_or_default()), Style::new().fg(MUTED)),
    ])
}

fn event_cells(row: &Value, sources: &Value) -> Vec<Text<'static>> {
    let event = &row["observation"];
    let time = event["observed_at"]
        .as_str()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.to_utc())
        .or_else(|| {
            event["observed_at"]
                .as_i64()
                .and_then(chrono::DateTime::from_timestamp_millis)
        });
    let date = time.map_or_else(
        || Text::raw("—"),
        |t| {
            Text::from(vec![
                Line::styled(t.format("%b %-d, %Y").to_string(), Style::new().bold()),
                Line::styled(t.format("%H:%M:%S UTC").to_string(), Style::new().fg(MUTED)),
            ])
        },
    );
    let person = s(event, "/actor/identity/email")
        .or_else(|| s(event, "/actor/identity/source_subject"))
        .or_else(|| s(event, "/actor/identity/display_label"))
        .map(str::to_owned);
    let addresses = unique(
        std::iter::once(
            s(event, "/actor/source_ip")
                .map(str::to_owned)
                .unwrap_or_default(),
        )
        .chain(
            event["actor"]["additional_source_ips"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(|v| v.as_str().map(str::to_owned)),
        ),
    );
    let host = s(event, "/actor/hostname").map(str::to_owned);
    let endpoint = if host.is_some() {
        two(
            host,
            "Endpoint not reported",
            Some(if addresses.is_empty() {
                "IP not reported".into()
            } else {
                addresses.join(" · ")
            }),
        )
    } else {
        two(
            addresses.first().cloned(),
            "Endpoint not reported",
            s(event, "/actor/workload/workload_name").map(str::to_owned),
        )
    };
    let findings: Vec<&Value> = row["findings"].as_array().into_iter().flatten().collect();
    let providers: Vec<String> =
        if let Some(saas) = event.get("saas_inventory").filter(|v| !v.is_null()) {
            vec![s(saas, "/evidence/value/application/name").map_or_else(
                || humanize(s(saas, "/dataset").unwrap_or("SaaS")),
                str::to_owned,
            )]
        } else if let Some(oauth) = event.get("oauth").filter(|v| !v.is_null()) {
            vec![s(oauth, "/application/name").map_or_else(
                || humanize(s(oauth, "/dataset").unwrap_or("OAuth")),
                str::to_owned,
            )]
        } else if let Some(name) = s(event, "/software/name") {
            vec![name.to_owned()]
        } else if let Some(name) = s(event, "/mcp/server_name") {
            vec![name.to_owned()]
        } else {
            unique(
                findings
                    .iter()
                    .filter_map(|f| s(f, "/provider/name").map(str::to_owned)),
            )
        };
    let simple = ["saas_inventory", "oauth", "software", "mcp"]
        .iter()
        .any(|k| event.get(*k).is_some_and(|v| !v.is_null()))
        || event["kind"] == "process_start";
    let models: Vec<String> = if event.get("mcp").is_some_and(|v| !v.is_null()) {
        vec![
            s(event, "/mcp/tool_name")
                .unwrap_or("Tool not reported")
                .to_owned(),
        ]
    } else if simple {
        Vec::new()
    } else {
        let mut models = unique(
            findings
                .iter()
                .filter_map(|f| s(f, "/model/name").map(str::to_owned)),
        );
        if models.is_empty() {
            models.extend(s(event, "/service/declared_model_id").map(str::to_owned));
        }
        models
    };
    let destination = s(event, "/destination/host")
        .or_else(|| s(event, "/service/tls_server_name"))
        .or_else(|| s(event, "/destination/ip"))
        .map(str::to_owned);
    let port = event["destination"]["port"]
        .as_u64()
        .map(|p| format!("Port {p}"));
    // The server names an event's connector `instance_id`; its `sources` list is
    // `{connector_id, label}`.
    let connector_id = event["connector"]["instance_id"].as_str();
    let connector = sources
        .as_array()
        .into_iter()
        .flatten()
        .find(|c| connector_id.is_some() && c["connector_id"].as_str() == connector_id)
        .and_then(|c| s(c, "/label"))
        .map(str::to_owned);
    vec![
        date,
        match crate::model::event_decision(row) {
            Some(state) => Text::from(vec![
                Line::from(event_status(row)),
                Line::from({
                    let mut spans = segments(state);
                    spans.push(Span::styled(" Space: next", Style::new().fg(MUTED)));
                    spans
                }),
            ]),
            None => Text::from(Line::from(event_status(row))),
        },
        two(person, "Not identified", None),
        endpoint,
        two(
            Some(providers.join(", ")),
            "Provider not identified",
            Some(if models.is_empty() && !simple {
                "Model not reported".into()
            } else {
                models.join(", ")
            }),
        ),
        two(destination, "Not reported", port),
        two(
            connector,
            "—",
            s(event, "/connector/connector_type").map(|t| humanize(t.trim_end_matches("_v1"))),
        ),
    ]
}

// ─────────────────────────────── Connectors ───────────────────────────────

#[derive(Deserialize)]
pub(super) struct Catalog {
    pub categories: Vec<Category>,
    pub items: Vec<Integration>,
}
#[derive(Deserialize)]
pub(super) struct Category {
    pub id: String,
    pub label: String,
    pub description: String,
}
#[derive(Deserialize)]
pub(super) struct Integration {
    pub schema_id: String,
    pub title: String,
    pub description: String,
    pub category: String,
    pub connector_types: Vec<String>,
}

/// The web console's integration catalog (`apps/web/lib/connector-catalog.ts`).
pub(super) static CATALOG: LazyLock<Catalog> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../assets/connector-catalog.json"))
        .expect("bundled connector catalog is valid")
});

/// Catalog indexes in one category, in catalog order.
pub(super) fn category_items(category: usize) -> Vec<usize> {
    let id = CATALOG
        .categories
        .get(category)
        .map(|c| c.id.as_str())
        .unwrap_or_default();
    CATALOG
        .items
        .iter()
        .enumerate()
        .filter(|(_, item)| item.category == id)
        .map(|(index, _)| index)
        .collect()
}

/// Configured connectors of one catalog entry.
pub(super) fn configured<'a>(data: &'a Value, item: &Integration) -> Vec<&'a Value> {
    data["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| {
            c["connector_type"]
                .as_str()
                .is_some_and(|t| item.connector_types.iter().any(|x| x == t))
        })
        .collect()
}

/// Connectors: category tabs with counts, Sync all, and a grid of integration cards.
pub(super) fn connectors(frame: &mut Frame, app: &mut App, area: Rect) {
    let (mut x, mut y) = (area.x, area.y);
    let mut right = area.right().saturating_sub(16); // Keep Sync all on the first row.
    for (index, category) in CATALOG.categories.iter().enumerate() {
        let count = CATALOG
            .items
            .iter()
            .filter(|i| i.category == category.id)
            .count();
        let label = format!("{} {count}", category.label);
        if x + width(&label) + 4 > right {
            x = area.x;
            y += 1;
            right = area.right();
        }
        x = chip(
            frame,
            app,
            x,
            y,
            right,
            &label,
            app.hub_category == index,
            Click::Category(index),
        );
    }
    chip(
        frame,
        app,
        area.right().saturating_sub(14),
        area.y,
        area.right(),
        "Sync all",
        false,
        Click::Key(crossterm::event::KeyCode::Char('S')),
    );
    let [_, heading, grid] = Layout::vertical([
        Constraint::Length(y - area.y + 1),
        Constraint::Length(4),
        Constraint::Min(4),
    ])
    .areas(area);
    let category = &CATALOG.categories[app.hub_category.min(CATALOG.categories.len() - 1)];
    let sample = app.data["items"]
        .as_array()
        .into_iter()
        .flatten()
        .any(|c| c["sample"] == true);
    frame.render_widget(
        Paragraph::new(vec![
            Line::styled(category.label.clone(), Style::new().bold()),
            Line::styled(category.description.clone(), Style::new().fg(MUTED)),
            if sample {
                Line::styled(
                    "Evaluation data is installed. Connect a source to collect live activity.",
                    Style::new().fg(MUTED),
                )
            } else {
                Line::raw("")
            },
        ]),
        Rect::new(heading.x, heading.y + 1, heading.width, 3),
    );

    let items = category_items(app.hub_category);
    let columns = (grid.width / 44).clamp(1, 3);
    app.grid_columns = usize::from(columns);
    let card_width = (grid.width - (columns - 1)) / columns;
    let card_height = 9;
    let visible_rows = (grid.height.saturating_sub(1) / card_height).max(1);
    let selected_row = u16::try_from(app.card / app.grid_columns).unwrap_or(0);
    let first_row = selected_row.saturating_sub(visible_rows - 1);
    for (position, &index) in items.iter().enumerate() {
        let row = u16::try_from(position / app.grid_columns).unwrap_or(0);
        if row < first_row || row >= first_row + visible_rows {
            continue;
        }
        let column = u16::try_from(position % app.grid_columns).unwrap_or(0);
        let rect = Rect::new(
            grid.x + column * (card_width + 1),
            grid.y + (row - first_row) * card_height,
            card_width,
            card_height - 1,
        );
        integration_card(frame, app, rect, index, position == app.card);
        app.hits.add(rect, Click::Card(position));
    }

    let first = usize::from(first_row);
    let shown = usize::from(visible_rows);
    let hint = Rect::new(grid.x, grid.bottom().saturating_sub(1), grid.width, 1);
    scroll_hint(
        frame,
        app,
        hint,
        first * app.grid_columns,
        items
            .len()
            .saturating_sub((first + shown) * app.grid_columns),
    );
}

fn integration_card(frame: &mut Frame, app: &App, area: Rect, index: usize, selected: bool) {
    let item = &CATALOG.items[index];
    let matching = configured(&app.data, item);
    let real: Vec<&&Value> = matching.iter().filter(|c| c["sample"] != true).collect();
    let samples = matching.iter().any(|c| c["sample"] == true);
    let healthy = real.iter().any(|c| c["health"] == "healthy");
    let attention = real.iter().any(|c| c["health"] == "error");
    let hot = hovered(area, app.mouse);
    frame.render_widget(
        Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(if selected {
                PURPLE_HI
            } else if hot {
                Color::Rgb(100, 100, 130)
            } else {
                BORDER
            })),
        area,
    );
    let inner = Rect::new(
        area.x + 2,
        area.y + 1,
        area.width.saturating_sub(4),
        area.height.saturating_sub(2),
    );
    let status = if !real.is_empty() {
        if attention {
            Line::styled(
                "● Needs attention",
                Style::new().fg(Color::Rgb(252, 140, 140)),
            )
        } else if healthy {
            Line::styled("● Connected", Style::new().fg(Color::Rgb(110, 231, 160)))
        } else {
            Line::styled("● Configured", Style::new().fg(MUTED))
        }
    } else if samples {
        Line::styled("○ Evaluation data available", Style::new().fg(MUTED))
    } else {
        Line::styled("○ Ready to connect", Style::new().fg(MUTED))
    };
    let title_style = if selected || hot {
        Style::new().fg(PURPLE_HI).bold()
    } else {
        Style::new().bold()
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::styled(clip(&item.title, usize::from(inner.width)), title_style),
            status,
        ]),
        Rect::new(inner.x, inner.y, inner.width, 2),
    );
    frame.render_widget(
        Paragraph::new(item.description.clone())
            .style(Style::new().fg(MUTED))
            .wrap(Wrap { trim: true }),
        Rect::new(
            inner.x,
            inner.y + 2,
            inner.width,
            3.min(inner.height.saturating_sub(3)),
        ),
    );
    let category = CATALOG
        .categories
        .iter()
        .find(|c| c.id == item.category)
        .map_or("", |c| c.label.as_str());
    let footer = Rect::new(inner.x, inner.bottom().saturating_sub(1), inner.width, 1);
    frame.render_widget(
        Paragraph::new(Line::from(badge(category, Tone::Neutral))),
        footer,
    );
    let right = if real.is_empty() {
        Line::styled("Connect →", Style::new().fg(PURPLE_HI).bold())
    } else if attention {
        Line::styled(
            format!("! {} configured", real.len()),
            Style::new().fg(Color::Rgb(252, 140, 140)),
        )
    } else {
        Line::styled(
            format!("✓ {} configured", real.len()),
            Style::new().fg(Color::Rgb(110, 231, 160)),
        )
    };
    frame.render_widget(Paragraph::new(right).alignment(Alignment::Right), footer);
}

/// An opened integration card: its configured connectors with health and actions.
pub(super) fn connector_instances(frame: &mut Frame, app: &mut App, area: Rect, index: usize) {
    let item = &CATALOG.items[index];
    let inner = card(frame, area, &format!("‹ {}", item.title), &item.description);
    app.hits.add(
        Rect::new(area.x + 2, area.y + 1, width(&item.title) + 2, 1),
        Click::Key(crossterm::event::KeyCode::Esc),
    );
    let [actions, list] =
        Layout::vertical([Constraint::Length(2), Constraint::Min(2)]).areas(inner);
    let x = chip(
        frame,
        app,
        actions.x,
        actions.y,
        actions.right(),
        "+ New connection",
        true,
        Click::Key(crossterm::event::KeyCode::Char('N')),
    );
    frame.render_widget(
        Paragraph::new("Enter edits the selected connection · s sync · p pause/resume · h run history · D delete")
            .style(Style::new().fg(MUTED)),
        Rect::new(x + 2, actions.y, actions.right().saturating_sub(x + 2), 1),
    );
    let inner = list;
    if app.rows.is_empty() {
        empty(
            frame,
            inner,
            "No connections yet",
            "Add one with + New connection.",
        );
        return;
    }
    let rows = app
        .rows
        .iter()
        .map(|row| {
            let health = row.state.as_str();
            let tone = match health {
                "healthy" => Tone::Good,
                "error" => Tone::Bad,
                "paused" => Tone::Warn,
                _ => Tone::Neutral,
            };
            vec![
                two(
                    Some(row.title.clone()),
                    "Connector",
                    Some(humanize(
                        row.detail["connector_type"]
                            .as_str()
                            .unwrap_or_default()
                            .trim_end_matches("_v1"),
                    )),
                ),
                Text::from(Line::from(badge(&humanize(health), tone))),
                Text::from(vec![Line::styled(safe(&row.kind), Style::new().fg(MUTED))]),
                Text::from(Line::styled(row.seen.clone(), Style::new().fg(MUTED)))
                    .alignment(Alignment::Right),
            ]
        })
        .collect();
    table(
        frame,
        app,
        inner,
        &[
            ("Connector", Constraint::Percentage(32)),
            ("Health", Constraint::Length(14)),
            ("Coverage", Constraint::Percentage(40)),
            ("Last success", Constraint::Percentage(16)),
        ],
        rows,
        2,
    );
}

// ─────────────────────────────── AI Registry ───────────────────────────────

pub(super) const CATEGORIES: [(&str, &str); 6] = [
    ("direct_provider", "Direct providers"),
    ("enterprise_application", "Enterprise apps"),
    ("managed_platform", "Managed AI"),
    ("ai_gateway", "AI gateways"),
    ("local_runtime", "Local AI"),
    ("inference_server", "Inference servers"),
];

/// AI Registry: provider categories, AI Models and MCP servers as tabs, then the table.
pub(super) fn registry(frame: &mut Frame, app: &mut App, area: Rect) {
    let [tabs, note, body] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(2),
        Constraint::Min(4),
    ])
    .areas(area);
    let mut x = tabs.x;
    for (index, (_, label)) in CATEGORIES.iter().enumerate() {
        let count = app.provider_counts[index];
        if app.provider_counts.iter().any(|c| *c > 0) && count == 0 {
            continue; // As on the web, only categories with providers are shown.
        }
        let text = if app.provider_counts.iter().any(|c| *c > 0) {
            format!("{label} {count}")
        } else {
            (*label).to_owned()
        };
        x = chip(
            frame,
            app,
            x,
            tabs.y,
            tabs.right(),
            &text,
            app.tab == Tab::Providers && app.category == index,
            Click::Category(index),
        );
    }
    let models = app
        .model_count
        .map_or_else(|| "AI Models".to_owned(), |c| format!("AI Models {c}"));
    x = chip(
        frame,
        app,
        x,
        tabs.y,
        tabs.right(),
        &models,
        app.tab == Tab::Models,
        Click::View(Tab::Models),
    );
    chip(
        frame,
        app,
        x,
        tabs.y,
        tabs.right(),
        "MCP servers",
        app.tab == Tab::Mcp,
        Click::View(Tab::Mcp),
    );
    if app.tab != Tab::Mcp {
        frame.render_widget(
            Paragraph::new("Providers and models start unsanctioned, except for the enterprise provider defaults. Sanction decisions can be changed below.")
                .style(Style::new().fg(MUTED))
                .wrap(Wrap { trim: true }),
            Rect::new(note.x, note.y + 1, note.width, 1),
        );
    }
    let gate = app.data.get("server_policy").is_some();
    let (title, subtitle) = match app.tab {
        Tab::Models => (
            "AI Models",
            "Models seen across providers, with their sanction status.",
        ),
        Tab::Mcp => (
            "MCP servers",
            "Discovered MCP servers and reported tools, with their registry decision (a/d sanction, c clear).",
        ),
        _ => (
            CATEGORIES[app.category].1,
            "Providers in this category and their registry decision.",
        ),
    };
    let inner = card(frame, body, title, subtitle);
    if app.rows.is_empty() && !app.data.is_null() {
        empty(
            frame,
            inner,
            "Nothing here yet",
            "Entries appear as the registry catalog and connected sources report them.",
        );
        return;
    }
    let (headers, rows): (Vec<(&str, Constraint)>, Vec<Vec<Text>>) = match app.tab {
        Tab::Providers => (
            vec![
                ("Provider", Constraint::Percentage(34)),
                ("Type", Constraint::Percentage(20)),
                ("Models", Constraint::Length(8)),
                ("Observed", Constraint::Length(10)),
                ("Registry decision", Constraint::Percentage(22)),
            ],
            app.rows
                .iter()
                .map(|row| {
                    let p = &row.detail;
                    vec![
                        two(
                            s(p, "/name").map(str::to_owned),
                            "—",
                            s(p, "/key").map(str::to_owned),
                        ),
                        Text::from(Line::from(badge(
                            CATEGORIES
                                .iter()
                                .find(|c| p["category"] == c.0)
                                .map_or_else(
                                    || humanize(s(p, "/category").unwrap_or("—")),
                                    |c| c.1.to_owned(),
                                )
                                .as_str(),
                            Tone::Neutral,
                        ))),
                        Text::styled(n(p, "/model_count"), Style::new().bold()),
                        Text::styled(n(p, "/finding_count"), Style::new().bold()),
                        Text::from(switch_marked(
                            p["sanctioned"].as_bool(),
                            p["sanction_default"] == true,
                        )),
                    ]
                })
                .collect(),
        ),
        Tab::Models => (
            vec![
                ("Model", Constraint::Percentage(30)),
                ("Providers", Constraint::Percentage(22)),
                ("Capabilities", Constraint::Percentage(22)),
                ("Observed", Constraint::Length(10)),
                ("Sanction status", Constraint::Percentage(20)),
            ],
            app.rows
                .iter()
                .map(|row| {
                    let m = &row.detail;
                    let providers: Vec<&str> = m["provider_names"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .collect();
                    let summary = match providers.len() {
                        0 => "—".to_owned(),
                        1 | 2 => providers.join(", "),
                        more => format!("{}, {} +{}", providers[0], providers[1], more - 2),
                    };
                    let mut capabilities = Vec::new();
                    for capability in m["capabilities"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                        .take(2)
                    {
                        capabilities.push(badge(&capability.replace('_', " "), Tone::Neutral));
                        capabilities.push(Span::raw(" "));
                    }
                    vec![
                        two(
                            s(m, "/name").map(str::to_owned),
                            "—",
                            s(m, "/family").map(str::to_owned),
                        ),
                        Text::styled(safe(&summary), Style::new().fg(MUTED)),
                        Text::from(Line::from(capabilities)),
                        Text::styled(n(m, "/finding_count"), Style::new().bold()),
                        Text::from(switch_marked(
                            m["sanctioned"].as_bool(),
                            m["sanction_default"] == true,
                        )),
                    ]
                })
                .collect(),
        ),
        _ if gate => (
            vec![
                ("Tool", Constraint::Percentage(50)),
                ("State", Constraint::Percentage(50)),
            ],
            app.rows
                .iter()
                .map(|row| {
                    vec![
                        Text::styled(safe(&row.title), Style::new().bold()),
                        Text::raw(safe(&row.state)),
                    ]
                })
                .collect(),
        ),
        _ => (
            vec![
                ("MCP server", Constraint::Percentage(30)),
                ("Evidence", Constraint::Percentage(24)),
                ("Tools", Constraint::Length(7)),
                ("Catalog reference", Constraint::Percentage(20)),
                ("Registry decision", Constraint::Percentage(20)),
            ],
            app.rows.iter().map(mcp_cells).collect(),
        ),
    };
    // The last column is a switch on every registry list except Gate's tool page.
    let toggle = (!gate || app.tab != Tab::Mcp).then(|| (4, vec![true; app.rows.len()]));
    table_with(frame, app, inner, &headers, rows, 2, toggle);
}

fn mcp_cells(row: &super::Row) -> Vec<Text<'static>> {
    let tool = row.detail.get("tool").filter(|t| t.is_object());
    let evidence = |v: &Value| -> String {
        v.as_array().map_or_else(
            || v.as_str().map(humanize).unwrap_or_default(),
            |list| {
                list.iter()
                    .filter_map(Value::as_str)
                    .map(humanize)
                    .collect::<Vec<_>>()
                    .join(", ")
            },
        )
    };
    if let Some(tool) = tool {
        let source = if tool["decision"]["decision_source"] == "tool_override" {
            "Tool override"
        } else {
            "Inherited from server"
        };
        return vec![
            two(
                Some(format!("  ↳ {}", s(tool, "/name").unwrap_or("—"))),
                "—",
                s(&row.detail, "/server_key").map(str::to_owned),
            ),
            two(
                Some(evidence(&tool["evidence"])),
                "—",
                Some(super::model::when(&tool["last_seen"])),
            ),
            Text::raw(""),
            Text::raw(""),
            Text::from(vec![
                switch(tool["decision"]["sanctioned"].as_bool()),
                Line::styled(source, Style::new().fg(MUTED)),
            ]),
        ];
    }
    let server = &row.detail;
    let hosts: Vec<&str> = server["catalog"]["endpoints"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|e| e["host"].as_str())
        .collect();
    let detail = if hosts.is_empty() {
        "Uncatalogued server · source-scoped identity".to_owned()
    } else {
        hosts.join(", ")
    };
    let catalog = if server["catalog"].is_object() {
        server["catalog"]["popularity_rank"].as_u64().map_or_else(
            || "Published remote endpoint".to_owned(),
            |rank| format!("#{rank} by Docker pulls"),
        )
    } else {
        "Not in catalog".to_owned()
    };
    let observed = if server["observed"] == false {
        "Catalog only · not discovered".to_owned()
    } else {
        evidence(&server["evidence"])
    };
    vec![
        two(s(server, "/name").map(str::to_owned), "—", Some(detail)),
        two(
            Some(observed),
            "—",
            Some(super::model::when(&server["last_seen"])),
        ),
        Text::styled(
            server["tools"].as_array().map_or(0, Vec::len).to_string(),
            Style::new().bold(),
        ),
        Text::styled(catalog, Style::new().fg(MUTED)),
        Text::from(switch(server["decision"]["sanctioned"].as_bool())),
    ]
}

// ───────────────────────────── Users and Audit ─────────────────────────────

/// Users: console users and pending invitations, as on the web (read-only here).
pub(super) fn users(frame: &mut Frame, app: &mut App, area: Rect) {
    let invitations: Vec<Value> = app.data["invitations"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    let invite_height = if invitations.is_empty() {
        0
    } else {
        u16::try_from(invitations.len()).unwrap_or(4).min(4) * 2 + 5
    };
    let [heading, pending, people] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Length(invite_height),
        Constraint::Min(5),
    ])
    .areas(area);
    frame.render_widget(
        Paragraph::new(vec![
            Line::styled("Console users", Style::new().bold()),
            Line::styled(
                "The first user is an administrator. Other people join through an invitation, as a member or an administrator. Invite and change access in the web console.",
                Style::new().fg(MUTED),
            ),
        ])
        .wrap(Wrap { trim: true }),
        heading,
    );
    if !invitations.is_empty() {
        let inner = card(
            frame,
            pending,
            "Pending invitations",
            "Invitations that have not been accepted yet.",
        );
        let lines: Vec<Line> = invitations
            .iter()
            .flat_map(|i| {
                [
                    Line::styled(safe(s(i, "/email").unwrap_or("—")), Style::new().bold()),
                    Line::styled(
                        format!(
                            "{} · expires {}{}",
                            if i["role"] == "admin" {
                                "Administrator"
                            } else {
                                "Member"
                            },
                            super::model::when(&i["expires_at"]),
                            s(i, "/invited_by")
                                .map(|b| format!(" · invited by {b}"))
                                .unwrap_or_default()
                        ),
                        Style::new().fg(MUTED),
                    ),
                ]
            })
            .collect();
        frame.render_widget(Paragraph::new(lines), inner);
    }
    let inner = card(
        frame,
        people,
        "People with access",
        "Everyone who can sign in to this Tally.",
    );
    let rows = app
        .rows
        .iter()
        .map(|row| {
            let u = &row.detail;
            let mut access = vec![badge(
                if u["role"] == "admin" {
                    "Administrator"
                } else {
                    "Member"
                },
                if u["role"] == "admin" {
                    Tone::Info
                } else {
                    Tone::Neutral
                },
            )];
            if u["disabled"] == true {
                access.extend([Span::raw(" "), badge("Disabled", Tone::Bad)]);
            }
            if u["has_password"] == false {
                access.extend([Span::raw(" "), badge("No password set", Tone::Warn)]);
            }
            vec![
                two(
                    Some(row.title.clone()),
                    "—",
                    s(u, "/email").map(str::to_owned),
                ),
                Text::from(Line::from(access)),
                Text::styled(row.seen.clone(), Style::new().fg(MUTED)).alignment(Alignment::Right),
            ]
        })
        .collect();
    table(
        frame,
        app,
        inner,
        &[
            ("Person", Constraint::Percentage(50)),
            ("Access", Constraint::Percentage(32)),
            ("Joined", Constraint::Percentage(18)),
        ],
        rows,
        2,
    );
}

/// "key: value · key: value" for the audit detail column.
fn summarize(detail: &Value) -> String {
    detail.as_object().map_or_else(
        || detail.as_str().unwrap_or_default().to_owned(),
        |map| {
            map.iter()
                .filter(|(_, v)| !v.is_null())
                .take(4)
                .map(|(k, v)| {
                    format!(
                        "{}: {}",
                        k.replace('_', " "),
                        v.as_str().map_or_else(|| v.to_string(), str::to_owned)
                    )
                })
                .collect::<Vec<_>>()
                .join(" · ")
        },
    )
}

/// Audit logs: search and the audit table, as on the web.
pub(super) fn audit(frame: &mut Frame, app: &mut App, area: Rect) {
    let [toolbar, _, body] = Layout::vertical([
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Min(4),
    ])
    .areas(area);
    search_box(
        frame,
        app,
        toolbar.y,
        toolbar.right(),
        "Search action, actor, entity ID…",
    );
    let inner = card(frame, body, "", "");
    let [list, footer] = Layout::vertical([Constraint::Min(2), Constraint::Length(1)]).areas(inner);
    if app.rows.is_empty() && !app.data.is_null() {
        empty(
            frame,
            list,
            "No audit events yet",
            "Administrative and operational changes will appear here as they happen.",
        );
        return;
    }
    let rows = app
        .rows
        .iter()
        .map(|row| {
            let e = &row.detail;
            let id: String = s(e, "/audit_id")
                .unwrap_or_default()
                .chars()
                .take(14)
                .collect();
            vec![
                two(
                    Some(humanize(s(e, "/action").unwrap_or("—"))),
                    "—",
                    Some(format!("{id}…")),
                ),
                two(
                    s(e, "/entity_type").map(str::to_owned),
                    "—",
                    s(e, "/entity_id").map(str::to_owned),
                ),
                Text::from(Line::from(badge(
                    &safe(s(e, "/actor").unwrap_or("—")),
                    Tone::Neutral,
                ))),
                Text::styled(safe(&summarize(&e["detail"])), Style::new().fg(MUTED)),
                Text::styled(super::model::when(&e["at"]), Style::new().fg(MUTED))
                    .alignment(Alignment::Right),
            ]
        })
        .collect();
    table(
        frame,
        app,
        list,
        &[
            ("Action & lifecycle", Constraint::Percentage(24)),
            ("Target entity", Constraint::Percentage(18)),
            ("Actor identity", Constraint::Percentage(18)),
            ("Event detail metadata", Constraint::Percentage(24)),
            ("Timestamp", Constraint::Percentage(16)),
        ],
        rows,
        2,
    );
    let more = app
        .data
        .get("next_cursor")
        .and_then(Value::as_str)
        .is_some();
    let status = format!("{} events on this page", app.rows.len());
    pager(frame, app, footer, &status, more);
}
