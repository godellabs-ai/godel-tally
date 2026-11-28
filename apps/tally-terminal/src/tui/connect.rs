//! Connector setup, as in the web console's connector dialog: the same fields, help, required
//! permissions, credentials, friendly name, sync interval and pause — or, for file-based sources,
//! a file import with a preview to approve. Driven by `assets/connector-schemas.json`, which is
//! extracted from `apps/web/components/connector-config-modal.tsx`.

// The dialog builds and draws one form top to bottom, like the web component.
#![allow(clippy::too_many_lines)]

use std::{collections::HashMap, sync::LazyLock};

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, Paragraph},
};
use serde::Deserialize;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{App, Click, Fetch, pages};
use crate::welcome::{PURPLE, PURPLE_HI, hovered};

const MUTED: Color = Color::Rgb(150, 150, 170);
const FIELD: Color = Color::Rgb(32, 32, 46);
const FIELD_ON: Color = Color::Rgb(50, 44, 96);
const MAX_UPLOAD_BYTES: u64 = 64 * 1024 * 1024;

#[derive(Deserialize)]
pub(super) struct Schema {
    pub source_kind: String,
    pub adapter: Option<String>,
    pub upload_adapter: Option<String>,
    pub permissions: Vec<String>,
    pub authentication: Option<Authentication>,
    pub fields: Vec<FieldDef>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct Authentication {
    pub credential_fields: Vec<String>,
    pub credential_label: String,
    pub collector_identity_label: String,
    pub collector_identity_help: String,
}

#[derive(Deserialize)]
pub(super) struct FieldDef {
    pub name: String,
    pub label: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub options: Vec<Choice>,
    pub default: Option<Value>,
    pub help: Option<String>,
    pub placeholder: Option<String>,
    pub optional: bool,
    pub hidden: bool,
    pub max_bytes: Option<u64>,
}

#[derive(Deserialize)]
pub(super) struct Choice {
    pub value: String,
    pub label: String,
}

/// The web console's connector schemas, by catalog `schema_id`.
pub(super) static SCHEMAS: LazyLock<HashMap<String, Schema>> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../assets/connector-schemas.json"))
        .expect("bundled connector schemas are valid")
});

/// One focusable thing in the dialog, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Control {
    Name,
    Authentication,
    Field(usize),
    Interval,
    Paused,
    File,
    Authorize,
    Primary,
    Cancel,
}

#[allow(clippy::struct_excessive_bools)] // Independent switches and states of one form.
pub(super) struct Setup {
    pub catalog: usize,
    pub schema_id: String,
    /// The connector being edited; `None` for a new connection.
    pub editing: Option<String>,
    pub loading: bool,
    pub values: Vec<Zeroizing<String>>,
    pub name: String,
    pub interval: String,
    pub paused: bool,
    /// Managed cloud sources: use the collector's own identity instead of stored keys.
    pub collector_identity: bool,
    pub focus: usize,
    pub reveal: bool,
    pub error: String,
    pub busy: bool,
    /// File-based sources: the path, the server's preview and the approval of that batch.
    pub file: String,
    pub preview: Option<Value>,
    pub upload: Option<(String, String)>,
    pub authorized: bool,
    /// Rows scrolled off the top of the form.
    pub scroll: u16,
    /// The required-access notes are shown on request (F2), to keep the form short.
    pub show_access: bool,
}

impl Setup {
    pub(super) fn new(catalog: usize, editing: Option<String>, name: Option<String>) -> Self {
        let item = &pages::CATALOG.items[catalog];
        let schema = &SCHEMAS[&item.schema_id];
        let values = schema
            .fields
            .iter()
            .map(|f| {
                Zeroizing::new(match &f.default {
                    Some(Value::String(s)) => s.clone(),
                    Some(Value::Null) | None => {
                        if f.kind == "boolean" {
                            "false".into()
                        } else {
                            String::new()
                        }
                    }
                    Some(other) => other.to_string(),
                })
            })
            .collect();
        Self {
            catalog,
            schema_id: item.schema_id.clone(),
            loading: editing.is_some() && schema.upload_adapter.is_none(),
            editing,
            values,
            name: name.unwrap_or_else(|| item.title.clone()),
            interval: "300".into(),
            paused: false,
            collector_identity: schema.authentication.is_some(),
            focus: 0,
            reveal: false,
            error: String::new(),
            busy: false,
            file: String::new(),
            preview: None,
            upload: None,
            authorized: false,
            scroll: 0,
            show_access: false,
        }
    }

    pub(super) fn schema(&self) -> &'static Schema {
        &SCHEMAS[&self.schema_id]
    }

    /// After a preview, the next step is approving it: put the cursor there.
    pub(super) fn focus_authorize(&mut self) {
        if let Some(at) = self
            .controls()
            .iter()
            .position(|c| *c == Control::Authorize)
        {
            self.focus = at;
        }
    }

    pub(super) fn is_import(&self) -> bool {
        self.upload()
    }

    fn upload(&self) -> bool {
        self.schema().upload_adapter.is_some()
    }

    fn credential(&self, name: &str) -> bool {
        self.schema()
            .authentication
            .as_ref()
            .is_some_and(|a| a.credential_fields.iter().any(|f| f == name))
    }

    pub(super) fn controls(&self) -> Vec<Control> {
        let schema = self.schema();
        let mut out = vec![Control::Name];
        if schema.authentication.is_some() {
            out.push(Control::Authentication);
        }
        for (index, field) in schema.fields.iter().enumerate() {
            if field.hidden || field.name == "platform" {
                continue;
            }
            if self.collector_identity && self.credential(&field.name) {
                continue;
            }
            out.push(Control::Field(index));
        }
        if self.upload() {
            out.push(Control::File);
            if self.preview.is_some() {
                out.push(Control::Authorize);
            }
        } else {
            out.extend([Control::Interval, Control::Paused]);
        }
        out.extend([Control::Primary, Control::Cancel]);
        out
    }

    fn focused(&self) -> Control {
        let controls = self.controls();
        controls[self.focus.min(controls.len() - 1)]
    }

    /// Fills the form from `/connectors/{id}/configuration` (secrets are never returned).
    pub(super) fn apply_config(&mut self, config: &Value) {
        let fields = &config["fields"];
        for (index, field) in self.schema().fields.iter().enumerate() {
            if field.kind == "secret" {
                continue;
            }
            if let Some(value) = fields.get(&field.name).and_then(Value::as_str) {
                *self.values[index] = value.to_owned();
            }
        }
        if let Some(auth) = &self.schema().authentication {
            let stored = auth
                .credential_fields
                .iter()
                .any(|f| fields.get(f).is_some())
                || fields["credential_mode"] == "access_keys"
                || fields["credential_mode"] == "service_account_key";
            self.collector_identity = !stored;
        }
        if config["credential_reentry_required"] == true {
            self.error = "Re-enter the credentials: the stored ones can no longer be used.".into();
        }
        self.loading = false;
    }

    fn text_mut(&mut self) -> Option<&mut String> {
        match self.focused() {
            Control::Name => Some(&mut self.name),
            Control::Interval => Some(&mut self.interval),
            Control::File => Some(&mut self.file),
            Control::Field(i)
                if !matches!(self.schema().fields[i].kind.as_str(), "boolean" | "select") =>
            {
                Some(&mut self.values[i])
            }
            _ => None,
        }
    }

    pub(super) fn insert(&mut self, text: &str) {
        if let Some(value) = self.text_mut() {
            for c in text.chars().filter(|c| !c.is_control()) {
                if value.chars().count() < 16_384 {
                    value.push(c);
                }
            }
        }
        if self.focused() == Control::File {
            self.preview = None;
            self.authorized = false;
        }
    }

    /// Toggles a switch or steps a choice; `true` when the focused control is one.
    fn toggle(&mut self, forward: bool) -> bool {
        match self.focused() {
            Control::Paused => self.paused = !self.paused,
            Control::Authorize => self.authorized = !self.authorized,
            Control::Authentication => self.collector_identity = !self.collector_identity,
            Control::Field(i) => {
                let field = &self.schema().fields[i];
                match field.kind.as_str() {
                    "boolean" => {
                        let on = self.values[i].as_str() == "true";
                        *self.values[i] = if on { "false" } else { "true" }.into();
                    }
                    "select" if !field.options.is_empty() => {
                        let count = field.options.len();
                        let at = field
                            .options
                            .iter()
                            .position(|o| o.value == *self.values[i])
                            .unwrap_or(0);
                        let next = if forward {
                            (at + 1) % count
                        } else {
                            (at + count - 1) % count
                        };
                        *self.values[i] = field.options[next].value.clone();
                    }
                    _ => return false,
                }
            }
            _ => return false,
        }
        true
    }

    /// The request body for `/connectors/schedules`, as the web dialog builds it.
    fn payload(&self) -> Result<Value, String> {
        let schema = self.schema();
        let name = self.name.trim();
        if name.is_empty() {
            return Err("Enter a friendly name for this connection.".into());
        }
        let interval: u64 = self
            .interval
            .trim()
            .parse()
            .map_err(|_| "Enter the sync interval in seconds.".to_owned())?;
        let mut body = json!({
            "source_kind": schema.source_kind,
            "interval_seconds": interval,
            "paused": self.paused,
            "acknowledge_source_access": true,
            "friendly_name": name,
        });
        if let Some(adapter) = &schema.adapter {
            body["adapter"] = json!(adapter);
        }
        for (index, field) in schema.fields.iter().enumerate() {
            if self.collector_identity && self.credential(&field.name) {
                continue;
            }
            let raw = self.values[index].trim();
            if raw.is_empty() {
                let required = !field.optional
                    && !field.hidden
                    && field.kind != "secret"
                    && field.kind != "file";
                if required && self.editing.is_none() {
                    return Err(format!("Enter {}.", field.label));
                }
                if field.kind == "secret"
                    && self.editing.is_none()
                    && !field.optional
                    && !self.credential(&field.name)
                {
                    return Err(format!("Enter {}.", field.label));
                }
                continue;
            }
            body[&field.name] = match field.kind.as_str() {
                "boolean" => json!(raw == "true"),
                "number" => json!(
                    raw.parse::<f64>()
                        .map_err(|_| format!("{} must be a number.", field.label))?
                ),
                "file" => {
                    let path = std::path::Path::new(raw);
                    let size = std::fs::metadata(path)
                        .map_err(|e| format!("{}: {e}", field.label))?
                        .len();
                    if size == 0 || size > field.max_bytes.unwrap_or(MAX_UPLOAD_BYTES) {
                        return Err(format!("Choose a non-empty {} file.", field.label));
                    }
                    json!(
                        std::fs::read_to_string(path)
                            .map_err(|e| format!("{}: {e}", field.label))?
                    )
                }
                _ => json!(raw),
            };
        }
        if let Some(id) = &self.editing {
            body["connector_instance_id"] = json!(id);
        }
        if matches!(
            self.schema_id.as_str(),
            "aws_agentcore_inventory" | "vertex_agent_inventory"
        ) {
            body["use_collector_identity"] = json!(self.collector_identity);
        }
        Ok(body)
    }

    /// Reads the export to upload and asks the server for a preview.
    fn preview_request(&mut self) -> Result<Fetch, String> {
        let path = std::path::Path::new(self.file.trim());
        let metadata = std::fs::metadata(path)
            .map_err(|e| format!("Choose a JSON or NDJSON export to upload: {e}"))?;
        if metadata.len() == 0 || metadata.len() > MAX_UPLOAD_BYTES {
            return Err("Choose a non-empty file no larger than 64 MiB.".into());
        }
        let data = std::fs::read_to_string(path).map_err(|e| format!("Read the export: {e}"))?;
        let modified = metadata
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_millis());
        let checkpoint = format!("terminal-upload:{}:{modified}", metadata.len());
        let mut body = json!({"adapter": self.schema().upload_adapter, "checkpoint": checkpoint, "data": data});
        if let Some(id) = &self.editing {
            body["connector_instance_id"] = json!(id);
        }
        self.upload = Some((data, checkpoint));
        Ok(Fetch::Preview(body))
    }

    fn import_request(&self) -> Result<Fetch, String> {
        let (Some(preview), Some((data, checkpoint))) = (&self.preview, &self.upload) else {
            return Err("Preview the file first.".into());
        };
        if !self.authorized {
            return Err("Review the preview and authorize this exact upload first.".into());
        }
        Ok(Fetch::Save(
            "/api/v1/tally/imports".into(),
            json!({
                "adapter": self.schema().upload_adapter,
                "connector_instance_id": preview["connector_instance_id"],
                "checkpoint": checkpoint,
                "data": data,
                "friendly_name": self.name.trim(),
                "confirm_canonical_digest": preview["canonical_digest"],
            }),
        ))
    }

    /// The primary button: save, preview or import.
    fn submit(&mut self) -> Fetch {
        self.error.clear();
        let result = if !self.upload() {
            self.payload()
                .map(|body| Fetch::Save("/api/v1/tally/connectors/schedules".into(), body))
        } else if self.preview.is_some() {
            self.import_request()
        } else {
            self.preview_request()
        };
        match result {
            Ok(fetch) => {
                self.busy = true;
                fetch
            }
            Err(error) => {
                self.error = error;
                Fetch::None
            }
        }
    }
}

/// Keys while the dialog is open. Returns what to fetch, and whether to close it.
pub(super) fn key(app: &mut App, key: KeyEvent) -> Fetch {
    let Some(setup) = app.setup.as_mut() else {
        return Fetch::None;
    };
    if setup.busy || setup.loading {
        if key.code == KeyCode::Esc {
            app.setup = None;
        }
        return Fetch::None;
    }
    let count = setup.controls().len();
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match key.code {
        KeyCode::Esc => {
            app.setup = None;
            return Fetch::None;
        }
        KeyCode::Tab | KeyCode::Down => setup.focus = (setup.focus + 1) % count,
        KeyCode::BackTab | KeyCode::Up => setup.focus = (setup.focus + count - 1) % count,
        KeyCode::Char('t') if ctrl => setup.reveal = !setup.reveal,
        KeyCode::F(2) => setup.show_access = !setup.show_access,
        KeyCode::Char('u') if ctrl => {
            if let Some(value) = setup.text_mut() {
                value.clear();
            }
        }
        KeyCode::Left => {
            setup.toggle(false);
        }
        KeyCode::Right => {
            setup.toggle(true);
        }
        KeyCode::Char(' ') if setup.toggle(true) => {}
        KeyCode::Enter => match setup.focused() {
            Control::Primary => return setup.submit(),
            Control::Cancel => app.setup = None,
            _ if setup.toggle(true) => {}
            _ => setup.focus = (setup.focus + 1) % count,
        },
        KeyCode::Backspace => {
            if let Some(value) = setup.text_mut() {
                value.pop();
            }
            if setup.focused() == Control::File {
                setup.preview = None;
            }
        }
        KeyCode::Char(c) if !ctrl => setup.insert(c.encode_utf8(&mut [0; 4])),
        _ => {}
    }
    Fetch::None
}

/// A click on control `index`: focus it, and press it if it is a button or switch.
pub(super) fn click(app: &mut App, index: usize) -> Fetch {
    let Some(setup) = app.setup.as_mut() else {
        return Fetch::None;
    };
    setup.focus = index;
    match setup.focused() {
        Control::Primary if !setup.busy => setup.submit(),
        Control::Cancel => {
            app.setup = None;
            Fetch::None
        }
        _ => {
            setup.toggle(true);
            Fetch::None
        }
    }
}

// ───────────────────────────────── drawing ─────────────────────────────────

/// Widest an input grows; the form stays a comfortable column on wide windows.
const FIELD_WIDTH: usize = 64;

fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut rows = Vec::new();
    let mut row = String::new();
    for word in text.split_whitespace() {
        if !row.is_empty() && row.chars().count() + 1 + word.chars().count() > width.max(10) {
            rows.push(std::mem::take(&mut row));
        }
        if !row.is_empty() {
            row.push(' ');
        }
        row.push_str(word);
    }
    if !row.is_empty() {
        rows.push(row);
    }
    rows
}

/// One drawn row of the form.
struct Row {
    control: Control,
    line: Line<'static>,
    /// A click on this row focuses (or presses) its control.
    clickable: bool,
    /// Where the text cursor goes on this row, as an offset from the form's left edge.
    cursor: Option<u16>,
}

fn fill(width: usize, focused: bool) -> Line<'static> {
    Line::from(Span::styled(
        " ".repeat(width),
        Style::new().bg(if focused { FIELD_ON } else { FIELD }),
    ))
}

/// A 3-row input: padding above and below the text, which sits on the middle row.
fn input(
    control: Control,
    value: &str,
    placeholder: &str,
    focused: bool,
    width: usize,
    out: &mut Vec<Row>,
) {
    let bg = if focused { FIELD_ON } else { FIELD };
    let lead = 3;
    let room = width.saturating_sub(lead + 2);
    let (shown, style) = if value.is_empty() {
        (
            placeholder.chars().take(room).collect::<String>(),
            Style::new().fg(MUTED).bg(bg),
        )
    } else {
        let count = value.chars().count();
        (
            value.chars().skip(count.saturating_sub(room)).collect(),
            Style::new().fg(Color::White).bg(bg),
        )
    };
    let typed = if value.is_empty() {
        0
    } else {
        shown.chars().count()
    };
    let pad = width.saturating_sub(lead + shown.chars().count());
    let text = Line::from(Span::styled(
        format!("{}{shown}{}", " ".repeat(lead), " ".repeat(pad)),
        style,
    ));
    out.push(Row {
        control,
        line: fill(width, focused),
        clickable: true,
        cursor: None,
    });
    out.push(Row {
        control,
        line: text,
        clickable: true,
        cursor: Some(u16::try_from(lead + typed).unwrap_or(0)),
    });
    out.push(Row {
        control,
        line: fill(width, focused),
        clickable: true,
        cursor: None,
    });
}

/// A switch or choice: one row, a pill and a plain-words state.
fn pill(control: Control, on: Option<bool>, text: &str, focused: bool, out: &mut Vec<Row>) {
    let mut spans = Vec::new();
    match on {
        Some(true) => spans.push(Span::styled(
            "  ●  On   ",
            Style::new()
                .fg(Color::White)
                .bg(PURPLE)
                .add_modifier(Modifier::BOLD),
        )),
        Some(false) => spans.push(Span::styled(
            "  ○  Off  ",
            Style::new()
                .fg(MUTED)
                .bg(if focused { FIELD_ON } else { FIELD }),
        )),
        None => spans.push(Span::styled(
            format!("  ‹  {text}  ›  "),
            Style::new()
                .fg(Color::White)
                .bg(if focused { FIELD_ON } else { FIELD }),
        )),
    }
    if on.is_some() && !text.is_empty() {
        spans.push(Span::styled(
            format!("   {text}"),
            Style::new().fg(if focused { Color::White } else { MUTED }),
        ));
    }
    out.push(Row {
        control,
        line: Line::from(spans),
        clickable: true,
        cursor: None,
    });
}

fn label(control: Control, text: &str, optional: bool, focused: bool, out: &mut Vec<Row>) {
    let mut spans = vec![Span::styled(
        text.to_owned(),
        if focused {
            Style::new().fg(PURPLE_HI).add_modifier(Modifier::BOLD)
        } else {
            Style::new().fg(Color::Rgb(205, 205, 220))
        },
    )];
    if optional {
        spans.push(Span::styled("   optional", Style::new().fg(MUTED)));
    }
    out.push(Row {
        control,
        line: Line::from(spans),
        clickable: true,
        cursor: None,
    });
}

fn gap(control: Control, out: &mut Vec<Row>) {
    out.push(Row {
        control,
        line: Line::raw(""),
        clickable: false,
        cursor: None,
    });
}

fn help(control: Control, text: &str, width: usize, out: &mut Vec<Row>) {
    for row in wrap(text, width).into_iter().take(3) {
        out.push(Row {
            control,
            line: Line::styled(row, Style::new().fg(MUTED)),
            clickable: false,
            cursor: None,
        });
    }
}

/// Every control as a group of rows: label, input, help (only for the one being edited), gap.
fn rows(setup: &Setup, width: usize) -> Vec<Row> {
    let schema = setup.schema();
    let controls = setup.controls();
    let focus = controls[setup.focus.min(controls.len() - 1)];
    let width = width.min(FIELD_WIDTH);
    let mut out = Vec::new();
    for control in controls {
        let focused = control == focus;
        match control {
            Control::Name => {
                label(control, "Name", false, focused, &mut out);
                input(
                    control,
                    &setup.name,
                    "A name you will recognise",
                    focused,
                    width,
                    &mut out,
                );
                if focused {
                    help(
                        control,
                        "Shown in Tally wherever this connection appears.",
                        width,
                        &mut out,
                    );
                }
            }
            Control::Authentication => {
                let auth = schema.authentication.as_ref().expect("authentication");
                label(control, "Authentication", false, focused, &mut out);
                pill(
                    control,
                    Some(setup.collector_identity),
                    if setup.collector_identity {
                        &auth.collector_identity_label
                    } else {
                        &auth.credential_label
                    },
                    focused,
                    &mut out,
                );
                if focused && setup.collector_identity {
                    help(control, &auth.collector_identity_help, width, &mut out);
                }
            }
            Control::Field(index) => {
                let field = &schema.fields[index];
                let value = setup.values[index].as_str();
                label(control, &field.label, field.optional, focused, &mut out);
                match field.kind.as_str() {
                    "boolean" => pill(control, Some(value == "true"), "", focused, &mut out),
                    "select" => {
                        let shown = field
                            .options
                            .iter()
                            .find(|o| o.value == value)
                            .map_or(value, |o| o.label.as_str());
                        pill(control, None, shown, focused, &mut out);
                    }
                    "secret" => {
                        let masked = if setup.reveal {
                            value.to_owned()
                        } else {
                            "•".repeat(value.chars().count())
                        };
                        let hint = if setup.editing.is_some() {
                            "Unchanged · stored encrypted"
                        } else {
                            "Enter the secret"
                        };
                        input(control, &masked, hint, focused, width, &mut out);
                    }
                    "file" => input(
                        control,
                        value,
                        "Path to the file on this computer",
                        focused,
                        width,
                        &mut out,
                    ),
                    _ => input(
                        control,
                        value,
                        field.placeholder.as_deref().unwrap_or(""),
                        focused,
                        width,
                        &mut out,
                    ),
                }
                if focused && let Some(text) = &field.help {
                    help(control, text, width, &mut out);
                }
            }
            Control::Interval => {
                label(control, "Sync every (seconds)", false, focused, &mut out);
                input(
                    control,
                    &setup.interval,
                    "300",
                    focused,
                    width.min(20),
                    &mut out,
                );
                if focused {
                    help(
                        control,
                        "How often the collector reads this source.",
                        width,
                        &mut out,
                    );
                }
            }
            Control::Paused => {
                label(control, "Schedule", false, focused, &mut out);
                pill(
                    control,
                    Some(!setup.paused),
                    if setup.paused {
                        "Paused: saved, not synced"
                    } else {
                        "Active: syncs on schedule"
                    },
                    focused,
                    &mut out,
                );
            }
            Control::File => {
                label(control, "Export file", false, focused, &mut out);
                input(
                    control,
                    &setup.file,
                    "Path to a JSON or NDJSON export",
                    focused,
                    width,
                    &mut out,
                );
                if focused {
                    help(
                        control,
                        "Read from this computer when you preview; Tally does not keep the file.",
                        width,
                        &mut out,
                    );
                }
            }
            Control::Authorize => {
                label(control, "Approve this batch", false, focused, &mut out);
                pill(
                    control,
                    Some(setup.authorized),
                    "I am authorized to import it",
                    focused,
                    &mut out,
                );
            }
            Control::Primary | Control::Cancel => continue,
        }
        gap(control, &mut out);
    }
    out
}

/// The dialog, drawn over the Connectors page like the web console's modal.
pub(super) fn render(frame: &mut Frame, app: &mut App, area: Rect) {
    let Some(setup) = app.setup.as_ref() else {
        return;
    };
    let item = &pages::CATALOG.items[setup.catalog];
    let schema = setup.schema();
    let mouse = app.mouse;
    let dialog = area;
    frame.render_widget(Clear, dialog);
    frame.render_widget(
        Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(PURPLE)),
        dialog,
    );
    // A centred column, whatever the window width.
    let column = dialog.width.saturating_sub(12).min(88);
    let inner = Rect::new(
        dialog.x + (dialog.width - column) / 2,
        dialog.y + 2,
        column,
        dialog.height.saturating_sub(4),
    );
    let badge = if setup.editing.is_some() {
        pages::badge("Editing", pages::Tone::Info)
    } else {
        pages::badge("New connection", pages::Tone::Neutral)
    };
    let description: String = item
        .description
        .chars()
        .take(usize::from(inner.width))
        .collect();
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(vec![
                Span::styled(
                    item.title.clone(),
                    Style::new().add_modifier(Modifier::BOLD),
                ),
                Span::raw("   "),
                badge,
            ]),
            Line::raw(""),
            Line::styled(description, Style::new().fg(MUTED)),
        ]),
        Rect::new(inner.x, inner.y, inner.width, 3),
    );
    let close = Rect::new(dialog.right().saturating_sub(13), dialog.y, 11, 1);
    frame.render_widget(
        Paragraph::new("  ✕ Close  ").style(if hovered(close, mouse) {
            Style::new().bg(PURPLE_HI).fg(Color::White)
        } else {
            Style::new().fg(Color::Gray)
        }),
        close,
    );
    // "Required access" opens the permission notes instead of always showing them.
    let access_label = if setup.show_access {
        "  ▾  Required access   F2  "
    } else {
        "  ▸  Required access   F2  "
    };
    let access = Rect::new(
        inner.x,
        inner.y + 4,
        u16::try_from(access_label.chars().count()).unwrap_or(24),
        1,
    );
    frame.render_widget(
        Paragraph::new(access_label).style(if hovered(access, mouse) || setup.show_access {
            Style::new().fg(Color::White).bg(Color::Rgb(46, 46, 70))
        } else {
            Style::new().fg(PURPLE_HI).bg(FIELD)
        }),
        access,
    );
    let mut notes_height = 0;
    if setup.show_access {
        let mut notes: Vec<Line> = Vec::new();
        for permission in &schema.permissions {
            for (i, text) in wrap(permission, usize::from(inner.width.saturating_sub(4)))
                .into_iter()
                .enumerate()
            {
                notes.push(Line::from(vec![
                    Span::styled(
                        if i == 0 { "  • " } else { "    " },
                        Style::new().fg(PURPLE_HI),
                    ),
                    Span::styled(text, Style::new().fg(Color::Gray)),
                ]));
            }
            notes.push(Line::raw(""));
        }
        notes.push(Line::styled(
            if setup.upload() {
                "    Tally does not retain the uploaded file."
            } else {
                "    Credentials are encrypted at rest and never shown again."
            },
            Style::new().fg(MUTED),
        ));
        notes_height = u16::try_from(notes.len())
            .unwrap_or(0)
            .min(inner.height / 3);
        frame.render_widget(
            Paragraph::new(notes),
            Rect::new(inner.x, inner.y + 6, inner.width, notes_height),
        );
    }

    let body_top = inner.y
        + 7
        + if notes_height > 0 {
            notes_height + 1
        } else {
            0
        };
    let body = Rect::new(
        inner.x,
        body_top,
        inner.width,
        inner.bottom().saturating_sub(body_top),
    );
    let [form, preview_area, message, _, buttons] = Layout::vertical([
        Constraint::Min(5),
        Constraint::Length(if setup.preview.is_some() { 4 } else { 0 }),
        Constraint::Length(1),
        Constraint::Length(1),
        Constraint::Length(3),
    ])
    .areas(body);
    let all = rows(setup, usize::from(form.width));
    let controls = setup.controls();
    let focus = controls[setup.focus.min(controls.len() - 1)];
    // Keep the focused control (its label to its last row) in view.
    let first = all.iter().position(|r| r.control == focus).unwrap_or(0);
    let last = all.iter().rposition(|r| r.control == focus).unwrap_or(0);
    let height = usize::from(form.height);
    let mut scroll = usize::from(setup.scroll);
    if last + 1 >= scroll + height {
        scroll = (last + 2).saturating_sub(height);
    }
    if first < scroll {
        scroll = first;
    }
    let mut hits = Vec::new();
    let mut cursor = None;
    let total = all.len();
    for (offset, row) in all.into_iter().skip(scroll).take(height).enumerate() {
        let rect = Rect::new(
            form.x,
            form.y + u16::try_from(offset).unwrap_or(0),
            form.width,
            1,
        );
        if row.clickable {
            let index = controls.iter().position(|c| *c == row.control).unwrap_or(0);
            hits.push((rect, index));
        }
        if let (Some(at), true) = (row.cursor, row.control == focus) {
            cursor = Some((form.x + at, rect.y));
        }
        frame.render_widget(Paragraph::new(row.line), rect);
    }
    // Drawn after the click targets are reset, below.
    let hint = (total > height).then(|| {
        (
            Rect::new(form.x, form.bottom().saturating_sub(1), form.width, 1),
            scroll,
            total.saturating_sub(scroll + height),
        )
    });

    if let Some(preview) = &setup.preview {
        let facts: Vec<String> = preview
            .as_object()
            .into_iter()
            .flatten()
            .filter(|(_, v)| v.is_number() || v.is_boolean())
            .take(6)
            .map(|(k, v)| format!("{}: {v}", k.replace('_', " ")))
            .collect();
        frame.render_widget(
            Paragraph::new(vec![
                Line::styled("Preview", Style::new().add_modifier(Modifier::BOLD)),
                Line::raw(""),
                Line::styled(facts.join("   ·   "), Style::new().fg(Color::Gray)),
            ]),
            preview_area,
        );
    }
    let text = if setup.loading {
        Line::styled("Loading the current settings…", Style::new().fg(PURPLE_HI))
    } else if setup.busy {
        Line::styled("Working…", Style::new().fg(PURPLE_HI))
    } else if !setup.error.is_empty() {
        Line::styled(
            format!("✕ {}", setup.error),
            Style::new().fg(Color::Rgb(252, 140, 140)),
        )
    } else {
        Line::styled(
            "Tab next  ·  Space toggle  ·  Ctrl-T show secrets  ·  Esc close",
            Style::new().fg(MUTED),
        )
    };
    frame.render_widget(Paragraph::new(text), message);

    let primary = if !setup.upload() {
        if setup.editing.is_some() {
            "Save changes"
        } else {
            "Connect"
        }
    } else if setup.preview.is_some() {
        "Import batch"
    } else {
        "Preview"
    };
    let mut x = buttons.x;
    for (control, text) in [(Control::Primary, primary), (Control::Cancel, "Cancel")] {
        let rect = Rect::new(x, buttons.y, 22, 3);
        let lit = focus == control || hovered(rect, mouse);
        crate::welcome::solid_button(frame, rect, text, control == Control::Primary, lit);
        hits.push((
            rect,
            controls.iter().position(|c| *c == control).unwrap_or(0),
        ));
        x += 26;
    }

    // Only the dialog is clickable while it is open.
    app.hits.clear();
    app.table = None;
    app.hits.add(close, Click::Key(KeyCode::Esc));
    app.hits.add(access, Click::Key(KeyCode::F(2)));
    for (rect, index) in hits {
        app.hits.add(rect, Click::Setup(index));
    }
    let busy = setup.busy || setup.loading;
    if let Some((row, above, below)) = hint {
        pages::scroll_hint(frame, app, row, above, below);
    }
    if let Some(setup) = app.setup.as_mut() {
        setup.scroll = u16::try_from(scroll).unwrap_or(0);
    }
    if let Some(position) = cursor.filter(|_| !busy) {
        frame.set_cursor_position(position);
    }
}

/// A connector type the setup form knows: its catalog id, title and category label.
pub(crate) struct ConnectorType {
    pub id: String,
    pub title: String,
    pub category: String,
    /// Imported from export files (preview, then import) rather than polled on a schedule.
    pub import_only: bool,
}

/// Every connector type in the web console's catalog, in catalog order.
pub(crate) fn connector_types() -> Vec<ConnectorType> {
    pages::CATALOG
        .items
        .iter()
        .filter_map(|item| {
            let schema = SCHEMAS.get(&item.schema_id)?;
            let category = pages::CATALOG
                .categories
                .iter()
                .find(|c| c.id == item.category)
                .map_or_else(|| item.category.clone(), |c| c.label.clone());
            Some(ConnectorType {
                id: item.schema_id.clone(),
                title: item.title.clone(),
                category,
                import_only: schema.upload_adapter.is_some(),
            })
        })
        .collect()
}

/// A starting `configure` file for one connector type, built from the same field definitions as
/// the web console's form: defaults filled in, anything you must supply shown as `<…>`.
pub(crate) fn connector_template(wanted: &str) -> Result<Value, String> {
    let item = pages::CATALOG
        .items
        .iter()
        .find(|item| {
            item.schema_id.eq_ignore_ascii_case(wanted)
                || SCHEMAS
                    .get(&item.schema_id)
                    .is_some_and(|s| s.source_kind.eq_ignore_ascii_case(wanted))
        })
        .ok_or_else(|| {
            format!(
                "There is no connector type \"{}\".",
                crate::client::terminal_text(wanted, 80)
            )
        })?;
    let schema = &SCHEMAS[&item.schema_id];
    if schema.upload_adapter.is_some() {
        return Err(format!(
            "{} is imported from export files (preview, then import), not configured on a schedule. Use `{} tui` (Connectors) or the web console.",
            item.title,
            crate::client::cli_name()
        ));
    }
    let mut body = serde_json::Map::new();
    body.insert("source_kind".into(), json!(schema.source_kind));
    if let Some(adapter) = &schema.adapter {
        body.insert("adapter".into(), json!(adapter));
    }
    body.insert("friendly_name".into(), json!(item.title));
    body.insert("interval_seconds".into(), json!(300));
    body.insert("paused".into(), json!(true));
    body.insert("acknowledge_source_access".into(), json!(true));
    for field in schema.fields.iter().filter(|f| !f.hidden) {
        let value = match (&field.default, field.kind.as_str()) {
            (Some(default), _) => default.clone(),
            (None, _) if field.optional => continue,
            (None, "boolean") => json!(false),
            (None, "secret") => json!(format!("<{}>", field.label)),
            (None, "file") => json!(format!("<contents of the {} file>", field.label)),
            (None, _) => json!(
                field
                    .placeholder
                    .clone()
                    .unwrap_or_else(|| format!("<{}>", field.label))
            ),
        };
        body.insert(field.name.clone(), value);
    }
    if matches!(
        item.schema_id.as_str(),
        "aws_agentcore_inventory" | "vertex_agent_inventory"
    ) {
        body.insert("use_collector_identity".into(), json!(false));
    }
    Ok(Value::Object(body))
}
