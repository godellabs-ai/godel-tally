use std::{io::IsTerminal, path::PathBuf, time::Duration};

use anyhow::{Result, bail, ensure};
use crossterm::{
    event::{
        DisableBracketedPaste, DisableMouseCapture, EnableBracketedPaste, EnableMouseCapture,
        Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent,
        MouseEventKind,
    },
    execute,
};
use futures_util::StreamExt;
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span, Text},
    widgets::{Block, Borders, Clear, Paragraph, Row as TableRow, Table, TableState, Wrap},
};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use crate::{
    client::{Api, status_of, terminal_text},
    model::{self, Row, Tab, Tone},
    session::Session,
    welcome::{self, Hits, PURPLE, PURPLE_HI, Who, contains, hovered},
};

const WINDOWS: [u16; 3] = [30, 7, 90];

mod connect;
mod pages;

pub(crate) use connect::{connector_template, connector_types};

/// Something on screen that a click can trigger.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Click {
    /// Behaves exactly like pressing this key.
    Key(KeyCode),
    /// An Overview decision or event status chip ("" is All).
    Review(&'static str),
    /// Another view of the same section: Overview list/events, AI Models, MCP servers.
    View(Tab),
    /// A provider category in AI Registry, or a catalog category in Connectors.
    Category(usize),
    /// Remove one Overview filter (or all of them).
    Clear(Filter),
    /// Pick an option in the Filters dialog.
    Facet(Filter, usize),
    /// A Connectors catalog card, by position in its category.
    Card(usize),
    /// Open a section (Start page steps and buttons).
    Go(Tab),
    /// A control in the connector setup dialog, by position.
    Setup(usize),
    /// The words beside a row's switch (by row index): step to the next decision.
    Toggle(usize),
    /// One segment of a row's switch: the row index and the key that decides that way
    /// (`d` ✕, `f` flag, `a` ✓).
    Decide(usize, char),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Filter {
    Search,
    Surface,
    Evidence,
    Window,
    All,
}

impl std::fmt::Debug for connect::Setup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Setup")
            .field("schema", &self.schema_id)
            .field("editing", &self.editing)
            .finish_non_exhaustive()
    }
}

/// Where a drawn table's rows are, so a click can find its row.
#[derive(Clone, Copy, Debug)]
struct TableGeometry {
    area: Rect,
    first_row: u16,
    /// Lines per row, including the gap after it.
    stride: u16,
}

/// What a mouse event asks for.
#[derive(Debug, PartialEq, Eq)]
enum Pointer {
    Key(KeyEvent),
    Fetch(Fetch),
    Nothing,
}

#[derive(Debug)]
enum Input {
    Filter(String),
    Export(String),
}
#[derive(Debug)]
struct Change {
    /// Sent in order once the first request is accepted: the item's other records, then
    /// clearing the review flags of an item that was decided.
    after: Vec<(String, Value)>,
    /// Sent as DELETE instead of POST.
    delete: bool,
    label: String,
    path: String,
    body: Option<Value>,
}

/// An opened item. AI inventory items load their investigation context from the server;
/// other rows show their structured source record.
#[derive(Debug)]
struct Detail {
    key: String,
    row: Row,
    data: Option<Value>,
    raw: bool,
    scroll: u16,
    /// The furthest `scroll` reaches, measured at the last draw: the last line sits at the bottom.
    last: u16,
}

#[derive(Debug)]
#[allow(clippy::struct_excessive_bools)] // Independent overlays and flags of one screen.
struct App {
    tab: Tab,
    data: Value,
    rows: Vec<Row>,
    selection: TableState,
    filter: String,
    surface: Option<String>,
    evidence: Option<String>,
    review: Option<String>,
    window: u16,
    input: Option<Input>,
    confirm: Option<Change>,
    message: String,
    detail: Option<Detail>,
    /// Inventory item to return to after following its evidence into Events.
    return_to: Option<Row>,
    page: u64,
    cursors: Vec<Option<String>>,
    snapshot: Option<i64>,
    history: Option<String>,
    help: bool,
    last_refresh: String,
    /// Who is signed in; shown in the sidebar, and decides whether admin sections appear.
    who: Who,
    /// The sidebar's state this session (`None`: open, the default).
    sidebar: Option<bool>,
    /// Window width at the last draw.
    width: u16,
    /// Click targets and the pointer, rebuilt on every draw.
    hits: Hits<Click>,
    mouse: Option<(u16, u16)>,
    table: Option<TableGeometry>,
    /// The Overview's Filters dialog is open.
    filters_open: bool,
    /// Connectors: the catalog category shown, the selected card, the opened card (catalog
    /// index) and how many cards fit in a row.
    hub_category: usize,
    card: usize,
    card_open: Option<usize>,
    grid_columns: usize,
    /// AI Registry: the provider category shown, provider counts per category, model count.
    category: usize,
    provider_counts: [usize; 6],
    model_count: Option<usize>,
    /// The connector setup dialog, when open.
    setup: Option<connect::Setup>,
    /// A switch was clicked on an inventory row: ask to confirm it once the item has loaded.
    toggle_after: Option<char>,
    /// The change waiting in `confirm` came from the decision switch: like the web, it is sent
    /// at once, without asking.
    instant: bool,
}
impl Default for App {
    fn default() -> Self {
        Self {
            tab: Tab::Dashboard,
            data: Value::Null,
            rows: Vec::new(),
            selection: TableState::default().with_selected(0),
            filter: String::new(),
            surface: None,
            evidence: None,
            review: None,
            window: WINDOWS[0],
            input: None,
            confirm: None,
            message: String::new(),
            detail: None,
            return_to: None,
            page: 1,
            cursors: vec![None],
            snapshot: None,
            history: None,
            help: false,
            last_refresh: "not loaded".into(),
            who: Who::default(),
            sidebar: None,
            width: 0,
            hits: Hits::default(),
            mouse: None,
            table: None,
            filters_open: false,
            hub_category: 0,
            card: 0,
            card_open: None,
            grid_columns: 1,
            category: 0,
            provider_counts: [0; 6],
            model_count: None,
            setup: None,
            toggle_after: None,
            instant: false,
        }
    }
}

impl App {
    fn sidebar_open(&self) -> bool {
        self.sidebar.unwrap_or(true)
    }
    fn selected(&self) -> Option<&Row> {
        self.selection.selected().and_then(|i| self.rows.get(i))
    }
    fn reset_page(&mut self) {
        self.page = 1;
        self.cursors = vec![None];
        self.snapshot = None;
        self.selection.select(Some(0));
    }
    fn switch(&mut self, tab: Tab) {
        self.tab = tab;
        self.card_open = None;
        self.filters_open = false;
        self.history = None;
        self.detail = None;
        self.toggle_after = None;
        self.return_to = None;
        self.filter.clear();
        self.surface = None;
        self.evidence = None;
        self.reset_page();
        self.data = Value::Null;
        self.rows.clear();
        self.message = "Loading…".into();
    }
    fn loaded(&mut self, data: Value) {
        let selected = self.selected().map(|r| r.key.clone());
        self.snapshot = data["snapshot"].as_i64();
        self.data = data;
        self.shape_rows();
        // An opened event shows its current decision after a change reloads the page.
        if let Some(detail) = self.detail.as_mut()
            && detail.data.is_none()
            && let Some(row) = self.rows.iter().find(|r| r.key == detail.key)
        {
            detail.row = row.clone();
        }
        let index = selected
            .and_then(|key| self.rows.iter().position(|r| r.key == key))
            .unwrap_or(0);
        self.selection.select(Some(index));
        self.last_refresh = chrono::Local::now().format("%H:%M:%S").to_string();
    }
    /// Builds the visible rows from the loaded data: the registry category, the opened
    /// connector card and the page filter all narrow what the server returned.
    fn shape_rows(&mut self) {
        self.rows = model::rows(self.tab, &self.data, self.history.is_some());
        if self.history.is_none() {
            match self.tab {
                Tab::Providers => {
                    let mut counts = [0; 6];
                    for row in &self.rows {
                        if let Some(i) = pages::CATEGORIES
                            .iter()
                            .position(|c| row.detail["category"] == c.0)
                        {
                            counts[i] += 1;
                        }
                    }
                    self.provider_counts = counts;
                    if counts[self.category] == 0
                        && let Some(first) = counts.iter().position(|c| *c > 0)
                    {
                        self.category = first;
                    }
                    let category = pages::CATEGORIES[self.category].0;
                    self.rows.retain(|r| r.detail["category"] == category);
                }
                Tab::Models => self.model_count = Some(self.rows.len()),
                Tab::Connectors => {
                    if let Some(open) = self.card_open {
                        let types = &pages::CATALOG.items[open].connector_types;
                        self.rows.retain(|r| {
                            r.detail["connector_type"]
                                .as_str()
                                .is_some_and(|t| types.iter().any(|x| x == t))
                        });
                    }
                }
                _ => {}
            }
        }
        // Inventory and events search on the server; the other lists filter the page shown.
        if !matches!(self.tab, Tab::Events | Tab::Inventory | Tab::Dashboard)
            || self.history.is_some()
        {
            let query = self.filter.to_lowercase();
            self.rows.retain(|r| {
                format!("{} {} {} {} {}", r.key, r.title, r.kind, r.state, r.detail)
                    .to_lowercase()
                    .contains(&query)
            });
        }
    }
    fn cursor(&self) -> Option<String> {
        self.cursors.last().cloned().flatten()
    }
    fn request(&self) -> (String, Vec<(String, String)>) {
        if let Some(connector) = &self.history {
            let mut query = vec![("limit".into(), "100".into())];
            if let Some(cursor) = self.cursor() {
                query.push(("before".into(), cursor));
            }
            return (format!("/api/v1/tally/connectors/{connector}/runs"), query);
        }
        let query = match self.tab {
            Tab::Inventory => {
                let mut q = vec![
                    ("limit".into(), "100".into()),
                    ("window_days".into(), self.window.to_string()),
                ];
                for (key, value) in [
                    ("q", Some(&self.filter).filter(|f| !f.is_empty())),
                    ("category", self.surface.as_ref()),
                    ("evidence", self.evidence.as_ref()),
                    ("review", self.review.as_ref()),
                ] {
                    if let Some(value) = value {
                        q.push((key.into(), value.clone()));
                    }
                }
                if let Some(cursor) = self.cursor() {
                    q.push(("cursor".into(), cursor));
                }
                q
            }
            Tab::Audit => {
                let mut q = vec![("limit".into(), "100".into())];
                if let Some(cursor) = self.cursor() {
                    q.push(("cursor".into(), cursor));
                }
                q
            }
            Tab::Mcp => {
                let mut q = vec![("limit".into(), "100".into())];
                if let Some(cursor) = self.cursor() {
                    q.push(("after".into(), cursor));
                }
                q
            }
            Tab::Events => {
                let mut q = vec![
                    ("page".into(), self.page.to_string()),
                    ("page_size".into(), "100".into()),
                    ("include_identity".into(), "true".into()),
                    ("q".into(), self.filter.clone()),
                    ("sort".into(), "newest".into()),
                    (
                        "status".into(),
                        self.review.clone().unwrap_or_else(|| "all".into()),
                    ),
                ];
                if let Some(snapshot) = self.snapshot {
                    q.push(("snapshot".into(), snapshot.to_string()));
                }
                q
            }
            _ => vec![],
        };
        (self.tab.path().into(), query)
    }
    /// The next value of an inventory facet filter, cycling through values the server reported.
    fn cycle(&self, facet: &str, current: Option<&String>) -> Option<String> {
        let values: Vec<String> = self.data["facets"][facet]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|f| {
                f["value"] != ""
                    && (f["count"].as_u64().unwrap_or(0) > 0
                        || current.is_some_and(|c| f["value"] == c.as_str()))
            })
            .filter_map(|f| f["value"].as_str().map(str::to_owned))
            .collect();
        let next = current
            .and_then(|c| values.iter().position(|v| v == c))
            .map_or(0, |i| i + 1);
        values.get(next).cloned()
    }
    /// The primary inventory record of the opened item, with its governance enrichment.
    fn primary_record(&self) -> Option<&Value> {
        let data = self.detail.as_ref()?.data.as_ref()?;
        let id = data["item"]["ai_ids"][0].as_str()?;
        data["records"].as_array()?.iter().find(|r| r["id"] == id)
    }
    /// The switch on the selected (or opened) row: `None` when it has none, `Some(None)` while
    /// it awaits a decision.
    #[allow(clippy::option_option)] // Three states: no switch, awaiting a decision, decided.
    fn switch_state(&self) -> Option<Option<bool>> {
        let row = self
            .detail
            .as_ref()
            .map(|d| &d.row)
            .or_else(|| self.selected())?;
        match self.tab {
            Tab::Providers | Tab::Models => Some(row.detail["sanctioned"].as_bool()),
            Tab::Mcp if row.detail["host_governance"] == "gate" => {
                match row.detail["status"]
                    .as_str()
                    .map(str::to_lowercase)
                    .as_deref()
                {
                    Some("allowed" | "allow") => Some(Some(true)),
                    Some("denied" | "deny") => Some(Some(false)),
                    _ => Some(None),
                }
            }
            Tab::Mcp if row.detail["tool"].is_object() => {
                Some(row.detail["tool"]["decision"]["sanctioned"].as_bool())
            }
            Tab::Mcp => Some(row.detail["decision"]["sanctioned"].as_bool()),
            Tab::Events => model::event_decision(&row.detail),
            Tab::Inventory => pages::inventory_decision(&row.detail),
            _ => None,
        }
    }
    /// What the switch on the selected row shows: [`Self::switch_state`], except that a flagged
    /// inventory item shows Awaiting decision, as the web does.
    #[allow(clippy::option_option)] // Three states: no switch, awaiting a decision, decided.
    fn display_state(&self) -> Option<Option<bool>> {
        let state = self.switch_state()?;
        let row = self
            .detail
            .as_ref()
            .map(|d| &d.row)
            .or_else(|| self.selected())?;
        if self.tab == Tab::Inventory && row.detail["review"]["flagged"] == true {
            return Some(None);
        }
        Some(state)
    }
    /// Whether the selected row's switch has a working middle (flag) segment.
    /// As on the web: providers, models and AI items always; an MCP server only once it has its
    /// own decision (⚑ clears it); never an MCP tool (`c` makes it inherit the server instead) or
    /// an event.
    fn can_flag(&self) -> bool {
        match self.tab {
            Tab::Providers | Tab::Models | Tab::Inventory => true,
            Tab::Mcp => self.selected().is_some_and(|row| {
                row.detail["host_governance"] != "gate"
                    && !row.detail["tool"].is_object()
                    && !row.detail["decision"]["server_sanctioned"].is_null()
            }),
            _ => false,
        }
    }
    /// Why the flag cannot be chosen on the selected row: the web's words where it has them.
    fn flag_locked(&self) -> &'static str {
        match self.tab {
            Tab::Mcp
                if self
                    .selected()
                    .is_some_and(|row| row.detail["tool"].is_object()) =>
            {
                "A tool has no flag: choose ✕ or ✓, or press c to inherit the server decision."
            }
            Tab::Mcp => "Not decided yet. Choose ✕ or ✓.",
            _ => "Choose ✕ or ✓; this row has no flag.",
        }
    }
    /// The opened item's decision, made the way the web's Overview list makes it: on every
    /// record of the item (see [`model::item_requests`]).
    fn item_change(&self, key: char) -> Option<Change> {
        let detail = self.detail.as_ref()?;
        let data = detail.data.as_ref()?;
        let item = &data["item"];
        let own: Vec<&Value> = data["records"]
            .as_array()?
            .iter()
            .filter(|record| {
                item["ai_ids"]
                    .as_array()
                    .is_some_and(|ids| ids.contains(&record["id"]))
            })
            .collect();
        let flagged = item["review"]["flagged"] == true;
        let action = match key {
            'a' => "sanction",
            'd' => "unsanction",
            // A flagged item already waits; deciding it with ✕ or ✓ is what clears the flag.
            'f' if flagged => return None,
            'f' => "flag",
            _ => return None,
        };
        let mut requests = model::item_requests(&own, action, flagged).into_iter();
        let (path, body) = requests.next()?;
        Some(Change {
            after: requests.collect(),
            delete: false,
            label: format!(
                "{} {}?",
                match action {
                    "sanction" => "Sanction",
                    "unsanction" => "Mark unsanctioned",
                    _ => "Flag for review:",
                },
                detail.row.title
            ),
            path,
            body: Some(body),
        })
    }
    #[allow(clippy::too_many_lines)] // One routing table from a key to the change it asks for.
    fn change(&self, key: char) -> Option<Change> {
        if self.detail.as_ref().is_some_and(|d| d.data.is_some()) {
            return self.item_change(key);
        }
        let row = self.selected()?;
        if self.tab == Tab::Connectors && self.history.is_none() {
            if row.detail["sample"] == true || row.detail["job"].is_null() {
                return None;
            }
            return match key {
                's' => Some(Change {
                    after: Vec::new(),
                    delete: false,
                    label: format!("Queue sync for {}?", row.title),
                    path: format!("/api/v1/tally/connectors/{}/sync", row.key),
                    body: None,
                }),
                'p' => {
                    let paused = row.detail["job"]["status"] != "paused";
                    Some(Change {
                        after: Vec::new(),
                        delete: false,
                        label: format!(
                            "{} {}? An active lease must finish first.",
                            if paused { "Pause" } else { "Resume" },
                            row.title
                        ),
                        path: format!("/api/v1/tally/connectors/{}/schedule-state", row.key),
                        body: Some(json!({"paused":paused})),
                    })
                }
                _ => None,
            };
        }
        if self.tab == Tab::Events {
            let row = self
                .detail
                .as_ref()
                .map(|d| &d.row)
                .or_else(|| self.selected())?;
            let (label, path, body) = model::event_change(
                &row.detail,
                match key {
                    'a' => true,
                    'd' => false,
                    _ => return None,
                },
            )?;
            return Some(Change {
                after: Vec::new(),
                delete: false,
                label,
                path,
                body: Some(body),
            });
        }
        // A provider or model returns to Awaiting decision with c or f, as the web's flag does.
        let awaiting_key =
            matches!(self.tab, Tab::Providers | Tab::Models | Tab::Mcp) && key == 'f';
        if !['a', 'd', 'c'].contains(&key) && !awaiting_key {
            return None;
        }
        let sanctioned = match key {
            'a' => Some(true),
            'd' => Some(false),
            _ => None,
        };
        let label = format!(
            "{} {}?",
            match key {
                'a' => "Sanction",
                'd' => "Mark unsanctioned",
                _ if matches!(self.tab, Tab::Providers | Tab::Models) =>
                    "Return to Awaiting decision:",
                _ => "Clear decision for",
            },
            row.title
        );
        if self.tab == Tab::Mcp && sanctioned.is_none() {
            // Clearing needs a decision of the row's own: a tool's override, a server's decision.
            let explicit = if row.detail["tool"].is_object() {
                &row.detail["tool"]["decision"]["tool_override"]
            } else {
                &row.detail["decision"]["server_sanctioned"]
            };
            if explicit.is_null() {
                return None;
            }
        }
        if self.tab == Tab::Mcp && row.detail["host_governance"] == "gate" {
            return sanctioned.map(|allowed| Change {
 after: Vec::new(),
 delete: false,
                label,
                path: "/api/v1/tally/registry/mcp".into(),
                body: Some(json!({"scope":"tool","server":row.detail["server_key"],"tool":row.detail["tool_name"],"operation":null,"sanctioned":allowed})),
            });
        }
        match self.tab {
            Tab::Providers | Tab::Models => Some(Change {
                after: Vec::new(),
                delete: false,
                label,
                path: "/api/v1/tally/registry/sanctions".into(),
                body: Some(
                    json!({"provider_ids":if self.tab==Tab::Providers{vec![&row.key]}else{vec![]},"model_ids":if self.tab==Tab::Models{vec![&row.key]}else{vec![]},"sanctioned":sanctioned}),
                ),
            }),
            Tab::Mcp => Some(Change {
                after: Vec::new(),
                delete: false,
                label,
                path: "/api/v1/tally/registry/mcp/sanctions".into(),
                body: Some(
                    json!({"server_keys":[row.detail["server_key"]],"tool_name":row.detail.get("tool_name"),"sanctioned":sanctioned}),
                ),
            }),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Read,
    Detail,
    /// An AI item's records, loaded quietly to decide it from the list.
    Records,
    Mutation,
    Config,
    Preview,
}
#[derive(Debug)]
struct Pending {
    task: JoinHandle<Result<Value>>,
    kind: Kind,
}

/// Console users and, when the server allows it, pending invitations.
async fn users_page(api: Api) -> Result<Value> {
    let (users, invitations) = tokio::join!(
        api.get("/api/v1/auth/users", &[]),
        api.get("/api/v1/auth/invitations", &[]),
    );
    let users = users?;
    let invitations = invitations
        .ok()
        .and_then(|v| {
            v.get("invitations")
                .cloned()
                .or_else(|| v.is_array().then_some(v))
        })
        .unwrap_or_else(|| json!([]));
    Ok(json!({"users": users["users"], "invitations": invitations}))
}

/// The dashboard combines existing read APIs; one failed panel does not hide the others.
async fn dashboard(api: Api) -> Result<Value> {
    let recent = [
        ("limit".into(), "12".into()),
        ("window_days".into(), "30".into()),
    ];
    let (overview, inventory, connectors) = tokio::join!(
        api.get("/api/v1/tally/overview", &[]),
        api.get("/api/v1/tally/ai-inventory", &recent),
        api.get("/api/v1/tally/connectors", &[]),
    );
    let mut errors = Vec::new();
    let mut causes = Vec::new();
    let mut part = |name: &str, value: Result<Value>| {
        value.unwrap_or_else(|error| {
            causes.push(error.to_string());
            errors.push(format!("{name}: {error}"));
            Value::Null
        })
    };
    let overview = part("summary", overview);
    let inventory = part("AI inventory", inventory);
    let connectors = part("sources", connectors);
    if overview.is_null() && inventory.is_null() && connectors.is_null() {
        // One failing server fails all three requests the same way; say it once.
        let detail = if causes.windows(2).all(|pair| pair[0] == pair[1]) {
            causes.swap_remove(0)
        } else {
            errors.join("; ")
        };
        bail!("The dashboard could not load: {detail}");
    }
    Ok(
        json!({"overview": overview, "inventory": inventory, "connectors": connectors, "errors": errors}),
    )
}

fn load(api: &Api, app: &App) -> Pending {
    let api = api.clone();
    if app.tab == Tab::Dashboard && app.history.is_none() {
        return Pending {
            task: tokio::spawn(dashboard(api)),
            kind: Kind::Read,
        };
    }
    if app.tab == Tab::Users {
        return Pending {
            task: tokio::spawn(users_page(api)),
            kind: Kind::Read,
        };
    }
    let (path, query) = app.request();
    Pending {
        task: tokio::spawn(async move { api.get(&path, &query).await }),
        kind: Kind::Read,
    }
}

fn load_detail(api: &Api, key: &str, window: u16) -> Pending {
    let api = api.clone();
    let path = format!("/api/v1/tally/ai-inventory/{}", url_segment(key));
    let query = vec![("window_days".into(), window.to_string())];
    Pending {
        task: tokio::spawn(async move { api.get(&path, &query).await }),
        kind: Kind::Detail,
    }
}

fn url_segment(value: &str) -> String {
    value
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_'))
        .collect()
}

/// Why the console closed.
#[derive(Debug, PartialEq, Eq)]
enum Leave {
    Quit,
    SignOut,
    /// The server stopped accepting the saved session.
    Expired,
}

const MIN_WIDTH: u16 = 80;
const MIN_HEIGHT: u16 = 24;

/// Opens a full-screen terminal with mouse support, then runs the sign-in screens and console.
pub(crate) async fn run(
    api: Api,
    refresh_seconds: u64,
    session_file: PathBuf,
    origin_name: String,
    local_cert: Option<PathBuf>,
) -> Result<()> {
    ensure!(
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        "The TUI requires a terminal. Run `{} --help` to see the commands that print JSON.",
        crate::client::cli_name()
    );
    let mut terminal = ratatui::init();
    crate::logo::detect_background();
    // Put the mouse and paste modes back even if something panics.
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = execute!(
            std::io::stdout(),
            DisableMouseCapture,
            DisableBracketedPaste
        );
        previous(info);
    }));
    let _ = execute!(std::io::stdout(), EnableMouseCapture, EnableBracketedPaste);
    let result = session_loop(
        &mut terminal,
        api,
        refresh_seconds,
        &session_file,
        &origin_name,
        local_cert.as_deref(),
    )
    .await;
    let _ = execute!(
        std::io::stdout(),
        DisableMouseCapture,
        DisableBracketedPaste
    );
    ratatui::restore();
    result
}

async fn session_loop(
    terminal: &mut ratatui::DefaultTerminal,
    mut api: Api,
    refresh_seconds: u64,
    session_file: &std::path::Path,
    origin_name: &str,
    local_cert: Option<&std::path::Path>,
) -> Result<()> {
    let mut notice = None;
    loop {
        let who = match welcome::run(
            terminal,
            &mut api,
            session_file,
            origin_name,
            notice.take(),
            local_cert,
        )
        .await?
        {
            welcome::Exit::Quit => return Ok(()),
            welcome::Exit::SignedIn(who) => who,
        };

        match event_loop(terminal, api.clone(), refresh_seconds, who).await? {
            Leave::Quit => return Ok(()),
            Leave::SignOut => {
                // Revoke on the server when we can; the local credential goes either way.
                let _ = api.post("/api/v1/auth/logout", None).await;
                notice = Some("You are signed out.".to_owned());
            }
            Leave::Expired => notice = Some("Your session ended. Sign in to continue.".to_owned()),
        }
        api.clear_cookie();
        let _ = Session::remove(session_file);
    }
}

/// What a key press asks the event loop to fetch next.
#[derive(PartialEq, Eq)]
enum Fetch {
    None,
    List,
    Detail(String),
    /// An item's records for a decision made from the list, without opening the item.
    Records(String),
    /// A connector's stored, non-secret configuration.
    Config(String),
    /// A file import preview.
    Preview(Value),
    /// Save a connector or import a batch (a change, like a confirmed one).
    Save(String, Value),
}

/// Never prints request bodies: connector saves carry credentials.
impl std::fmt::Debug for Fetch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::List => f.write_str("List"),
            Self::Detail(key) => f.debug_tuple("Detail").field(key).finish(),
            Self::Records(key) => f.debug_tuple("Records").field(key).finish(),
            Self::Config(id) => f.debug_tuple("Config").field(id).finish(),
            Self::Preview(_) => f.write_str("Preview(..)"),
            Self::Save(path, _) => f.debug_tuple("Save").field(path).finish_non_exhaustive(),
        }
    }
}

#[allow(clippy::too_many_lines)]
async fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    api: Api,
    refresh_seconds: u64,
    who: Who,
) -> Result<Leave> {
    let mut leave = Leave::Quit;
    let mut app = App {
        who,
        sidebar: None,
        ..App::default()
    };
    let mut pending = Some(load(&api, &app));
    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut next_refresh = tokio::time::Instant::now() + Duration::from_secs(refresh_seconds);
    // Draw only when something changed; keep each page's last data to show it at once.
    let mut dirty = true;
    let mut cache: std::collections::HashMap<String, Value> = std::collections::HashMap::new();
    loop {
        // A decision from the switch is saved at once, as on the web: no confirmation box.
        if app.instant && pending.as_ref().is_none_or(|p| p.kind == Kind::Read) {
            app.instant = false;
            if let Some(change) = app.confirm.take() {
                if let Some(old) = pending.take() {
                    old.task.abort();
                }
                app.message = format!("Saving: {}…", change.label.trim_end_matches('?'));
                pending = Some(submit(&api, change));
                dirty = true;
            }
        }
        if dirty {
            terminal.draw(|frame| render(frame, &mut app, pending.is_some()))?;
            dirty = false;
        }
        tokio::select! {
            event=events.next()=>{
                let Some(event)=event else{break;};
                dirty=true;
                let key=match event? {
                    Event::Key(key) if key.kind==KeyEventKind::Press=>key,
                    Event::Mouse(mouse)=>{
                        let before=app.mouse.and_then(|(x,y)|app.hits.at(x,y));
                        let outcome=pointer(&mut app,mouse);
                        if mouse.kind==MouseEventKind::Moved && before==app.hits.at(mouse.column,mouse.row){dirty=false;}
                        match outcome{
                        Pointer::Key(key)=>key,
                        Pointer::Fetch(fetch)=>{warm(&mut app,&cache,&fetch);replace(&api,&app,&mut pending,&fetch);continue;}
                        Pointer::Nothing=>continue,
                    }},
                    Event::Paste(text)=>{
                        if let Some(setup)=app.setup.as_mut(){setup.insert(&text);continue;}
                        if let Some(Input::Filter(s)|Input::Export(s))=app.input.as_mut(){
                            for c in text.chars().filter(|c|!c.is_control()){if s.len()<256{s.push(c);}}
                        }
                        continue;
                    }
                    _=>continue,
                };
                if key.code==KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL){
                    if pending.as_ref().is_some_and(|p|p.kind==Kind::Mutation){app.message="Waiting for the submitted change before exiting; refresh if its outcome is unknown.".into();continue;}
                    break;
                }
                if let Some(input)=app.input.as_mut(){
                    match key.code {
                        KeyCode::Esc=>{app.input=None;}
                        KeyCode::Enter=>{
                            match app.input.take().expect("input exists"){
                                Input::Filter(query)=>{app.filter=query;app.reset_page();replace(&api,&app,&mut pending,&Fetch::List);}
                                Input::Export(path)=>{app.message=match export(&path,app.detail.as_ref().and_then(|d|d.data.as_ref()).unwrap_or(&app.data)){Ok(())=>format!("Exported to {path}"),Err(error)=>error.to_string()};}
                            }
                        }
                        KeyCode::Backspace=>{match input{Input::Filter(s)|Input::Export(s)=>{s.pop();}}}
                        KeyCode::Char(c) if !c.is_control()=>{match input{Input::Filter(s)|Input::Export(s)=>if s.len()<256{s.push(c);}}}
                        _=>{}
                    }continue;
                }
                if let Some(change)=app.confirm.take(){
                    if key.code==KeyCode::Char('y') && pending.is_none(){
                        pending=Some(submit(&api,change));app.message="Submitting change…".into();
                    }else{app.message="No change submitted".into();}
                    continue;
                }
                if app.help{app.help=false;continue;}
                if app.setup.is_some(){
                    if pending.as_ref().is_some_and(|p|p.kind==Kind::Mutation){continue;}
                    let fetch=connect::key(&mut app,key);
                    replace(&api,&app,&mut pending,&fetch);
                    continue;
                }
                let fetch=handle_key(&mut app,key,pending.as_ref().is_some_and(|p|p.kind==Kind::Mutation));
                if app.message=="__sidebar__"{app.message.clear();continue;}
                if app.message=="__quit__"{break;}
                if app.message=="__signout__"{leave=Leave::SignOut;break;}
                warm(&mut app,&cache,&fetch);
                replace(&api,&app,&mut pending,&fetch);
            }
            _=tick.tick()=>{
                if pending.as_ref().is_some_and(|p|p.task.is_finished()){
                    dirty=true;
                    let finished=pending.take().expect("pending task");
                    match (finished.kind, finished.task.await?){
                        (Kind::Config, Ok(config))=>{if let Some(setup)=app.setup.as_mut(){setup.apply_config(&config);}}
                        (Kind::Preview, Ok(preview))=>{if let Some(setup)=app.setup.as_mut(){setup.busy=false;setup.preview=Some(preview);setup.authorized=false;setup.focus_authorize();}}
                        (Kind::Mutation | Kind::Config | Kind::Preview, Err(error)) if app.setup.is_some() && status_of(&error)!=Some(reqwest::StatusCode::UNAUTHORIZED)=>{
                            if let Some(setup)=app.setup.as_mut(){setup.busy=false;setup.loading=false;setup.error=error.to_string();}
                        }
                        (Kind::Mutation, Ok(_)) if app.setup.is_some()=>{
                            let imported=app.setup.as_ref().is_some_and(connect::Setup::is_import);
                            app.setup=None;
                            app.message=if imported{"Batch imported. Its evidence appears in Overview within seconds.".into()}else{"Connector saved. The collector picks it up within seconds.".into()};
                            pending=Some(load(&api,&app));
                        }
                        (Kind::Mutation, Ok(_))=>{
                            app.message="Change accepted by the server".into();
                            pending=Some(match &app.detail{Some(d) if d.data.is_some()=>load_detail(&api,&d.key,app.window),_=>load(&api,&app)});
                        }
                        (Kind::Records, Ok(data))=>{
                            if let (Some(key),Some(row))=(app.toggle_after.take(),app.selected().cloned()){
                                app.detail=Some(Detail{key:row.key.clone(),row,data:Some(data),raw:false,scroll:0,last:u16::MAX});
                                app.confirm=app.change(key);app.detail=None;app.instant=app.confirm.is_some();
                                if app.confirm.is_none(){app.message="Nothing to change: no record of this item takes that decision.".into();}
                            }
                        }
                        (Kind::Detail, Ok(data))=>{
                            if let Some(detail)=app.detail.as_mut(){detail.data=Some(data);}
                            app.message.clear();
                            if let Some(key)=app.toggle_after.take(){
                                app.confirm=app.change(key);app.instant=app.confirm.is_some();
                                if app.confirm.is_none(){app.message="No sanction decision applies to this item here. Neutral inventory can be flagged with f.".into();}
                            }
                        }
                        (_, Ok(data))=>{cache.insert(cache_key(&app),data.clone());app.loaded(data);if app.message=="Loading…"{app.message.clear();}}
                        (_, Err(error)) if status_of(&error)==Some(reqwest::StatusCode::UNAUTHORIZED)=>{leave=Leave::Expired;break;}
                        (_, Err(error))=>{app.toggle_after=None;app.message=format!("{}. Showing the last successful response, if any.",error.to_string().trim_end_matches('.'));}
                    }
                    next_refresh=tokio::time::Instant::now()+Duration::from_secs(refresh_seconds);
                }
                if pending.is_none() && app.input.is_none() && app.confirm.is_none() && app.detail.is_none() && app.setup.is_none() && tokio::time::Instant::now()>=next_refresh{
                    pending=Some(load(&api,&app));next_refresh=tokio::time::Instant::now()+Duration::from_secs(refresh_seconds);dirty=true;
                }
            }
        }
    }
    if let Some(pending) = pending {
        pending.task.abort();
    }
    Ok(leave)
}

/// Which page a cached response belongs to.
fn cache_key(app: &App) -> String {
    format!("{:?}|{:?}", app.tab, app.request())
}

/// Shows a page's last response straight away while the fresh one loads.
fn warm(app: &mut App, cache: &std::collections::HashMap<String, Value>, fetch: &Fetch) {
    if *fetch == Fetch::List
        && app.data.is_null()
        && let Some(data) = cache.get(&cache_key(app))
    {
        app.loaded(data.clone());
        app.message = "Loading…".into();
    }
}

/// Turns a mouse event into a key press, a fetch, or a change handled here.
fn pointer(app: &mut App, mouse: MouseEvent) -> Pointer {
    app.mouse = Some((mouse.column, mouse.row));
    let key = |code| Pointer::Key(KeyEvent::new(code, KeyModifiers::NONE));
    let modal = app.input.is_some()
        || app.confirm.is_some()
        || app.help
        || app.filters_open
        || app.setup.is_some();
    match mouse.kind {
        MouseEventKind::ScrollDown if !modal => key(KeyCode::Down),
        MouseEventKind::ScrollUp if !modal => key(KeyCode::Up),
        MouseEventKind::Down(MouseButton::Left) => {
            if let Some(click) = app.hits.at(mouse.column, mouse.row) {
                return click_action(app, click);
            }
            if app.help {
                return key(KeyCode::Esc);
            }
            if modal || app.detail.is_some() {
                return Pointer::Nothing;
            }
            // A table row: the first click selects it, a click on the selected row opens it.
            let Some(table) = app.table else {
                return Pointer::Nothing;
            };
            if contains(table.area, mouse.column, mouse.row) && mouse.row >= table.first_row {
                let index = app.selection.offset()
                    + usize::from((mouse.row - table.first_row) / table.stride.max(1));
                if index < app.rows.len() {
                    if app.selection.selected() == Some(index) {
                        return key(KeyCode::Enter);
                    }
                    app.selection.select(Some(index));
                }
            }
            Pointer::Nothing
        }
        _ => Pointer::Nothing,
    }
}

/// What a click on a chip, tab, card or button does.
#[allow(clippy::too_many_lines)] // One arm per kind of click.
fn click_action(app: &mut App, click: Click) -> Pointer {
    let list = Pointer::Fetch(Fetch::List);
    match click {
        Click::Key(code) => Pointer::Key(KeyEvent::new(code, KeyModifiers::NONE)),
        Click::Review(value) => {
            app.review = if value.is_empty() || app.review.as_deref() == Some(value) {
                None
            } else {
                Some(value.to_owned())
            };
            app.reset_page();
            list
        }
        Click::View(tab) if tab == app.tab => Pointer::Nothing,
        Click::View(tab) => {
            // List and events share the authorization status, as on the web.
            let review = app.review.take();
            app.switch(tab);
            if matches!(tab, Tab::Inventory | Tab::Events) {
                app.review = review;
            }
            list
        }
        Click::Category(index) if app.tab == Tab::Connectors => {
            app.hub_category = index;
            app.card = 0;
            app.card_open = None;
            app.shape_rows();
            Pointer::Nothing
        }
        Click::Category(index) if app.tab == Tab::Providers => {
            app.category = index;
            app.shape_rows();
            app.selection.select(Some(0));
            Pointer::Nothing
        }
        Click::Category(index) => {
            app.switch(Tab::Providers);
            app.category = index;
            list
        }
        Click::Clear(filter) => {
            match filter {
                Filter::Search => app.filter.clear(),
                Filter::Surface => app.surface = None,
                Filter::Evidence => app.evidence = None,
                Filter::Window => app.window = WINDOWS[0],
                Filter::All => {
                    app.surface = None;
                    app.evidence = None;
                    app.window = WINDOWS[0];
                }
            }
            app.reset_page();
            list
        }
        Click::Facet(filter, index) => {
            match filter {
                Filter::Surface | Filter::Evidence => {
                    let facet = if filter == Filter::Surface {
                        "category"
                    } else {
                        "evidence"
                    };
                    if let Some((value, _)) =
                        pages::facet_options(app, facet).into_iter().nth(index)
                    {
                        let slot = if filter == Filter::Surface {
                            &mut app.surface
                        } else {
                            &mut app.evidence
                        };
                        *slot = (slot.as_deref() != Some(value.as_str())).then_some(value);
                    }
                }
                Filter::Window => {
                    let days = [7, 30, 90].get(index).copied().unwrap_or(WINDOWS[0]);
                    app.window = if app.window == days { WINDOWS[0] } else { days };
                }
                _ => {}
            }
            app.reset_page();
            list
        }
        Click::Card(position) if app.card == position => {
            Pointer::Key(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE))
        }
        Click::Card(position) => {
            app.card = position;
            Pointer::Nothing
        }
        Click::Setup(index) => Pointer::Fetch(connect::click(app, index)),
        Click::Toggle(index) => {
            app.selection.select(Some(index));
            Pointer::Key(KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE))
        }
        Click::Decide(index, key) => {
            app.selection.select(Some(index));
            Pointer::Fetch(decide(app, key))
        }
        Click::Go(tab) if tab == app.tab => Pointer::Nothing,
        Click::Go(tab) => {
            app.switch(tab);
            list
        }
    }
}

/// The registry's tabs in order: provider categories (0–5), AI Models (6), MCP servers (7).
fn registry_step(app: &mut App, forward: bool) -> Fetch {
    let any = app.provider_counts.iter().any(|c| *c > 0);
    let visible: Vec<usize> = (0..6)
        .filter(|i| !any || app.provider_counts[*i] > 0)
        .chain([6, 7])
        .collect();
    let current = match app.tab {
        Tab::Providers => app.category,
        Tab::Models => 6,
        _ => 7,
    };
    let position = visible.iter().position(|v| *v == current).unwrap_or(0);
    let next = visible[(position + if forward { 1 } else { visible.len() - 1 }) % visible.len()];
    match next {
        6 => {
            app.switch(Tab::Models);
            Fetch::List
        }
        7 => {
            app.switch(Tab::Mcp);
            Fetch::List
        }
        category if app.tab == Tab::Providers => {
            app.category = category;
            app.shape_rows();
            app.selection.select(Some(0));
            Fetch::None
        }
        category => {
            app.switch(Tab::Providers);
            app.category = category;
            Fetch::List
        }
    }
}

/// Keys for the Connectors catalog grid; `None` when the key is not the grid's.
fn grid_key(app: &mut App, key: KeyEvent) -> Option<Fetch> {
    let items = pages::category_items(app.hub_category);
    let last = items.len().saturating_sub(1);
    let columns = app.grid_columns.max(1);
    match key.code {
        KeyCode::PageDown => app.card = (app.card + columns * 2).min(last),
        KeyCode::PageUp => app.card = app.card.saturating_sub(columns * 2),
        KeyCode::Right | KeyCode::Char('l') => app.card = (app.card + 1).min(last),
        KeyCode::Left | KeyCode::Char('h') => app.card = app.card.saturating_sub(1),
        KeyCode::Down | KeyCode::Char('j') => app.card = (app.card + columns).min(last),
        KeyCode::Up | KeyCode::Char('k') => app.card = app.card.saturating_sub(columns),
        KeyCode::Enter => {
            let Some(&index) = items.get(app.card) else {
                return Some(Fetch::None);
            };
            // As on the web: an unconnected card opens setup; a connected one lists its
            // connections, where another can be added.
            if pages::configured(&app.data, &pages::CATALOG.items[index]).is_empty() {
                app.setup = Some(connect::Setup::new(index, None, None));
            } else {
                app.card_open = Some(index);
                app.shape_rows();
                app.selection.select(Some(0));
            }
        }
        KeyCode::Char(c @ ('[' | ']')) => {
            let count = pages::CATALOG.categories.len();
            app.hub_category = if c == ']' {
                (app.hub_category + 1) % count
            } else {
                (app.hub_category + count - 1) % count
            };
            app.card = 0;
        }
        _ => return None,
    }
    Some(Fetch::None)
}

/// Sends a change: its request, then the ones that follow it.
fn submit(api: &Api, change: Change) -> Pending {
    let api = api.clone();
    Pending {
        kind: Kind::Mutation,
        task: tokio::spawn(async move {
            if change.delete {
                api.request(reqwest::Method::DELETE, &change.path, &[], None)
                    .await
            } else {
                let done = api.post(&change.path, change.body.as_ref()).await?;
                for (path, body) in &change.after {
                    api.post(path, Some(body)).await?;
                }
                Ok(done)
            }
        }),
    }
}

fn replace(api: &Api, app: &App, pending: &mut Option<Pending>, fetch: &Fetch) {
    if *fetch == Fetch::None || pending.as_ref().is_some_and(|p| p.kind == Kind::Mutation) {
        return;
    }
    if let Some(old) = pending.take() {
        old.task.abort();
    }
    let api = api.clone();
    *pending = Some(match fetch {
        Fetch::Detail(key) => load_detail(&api, key, app.window),
        Fetch::Records(key) => Pending {
            kind: Kind::Records,
            ..load_detail(&api, key, app.window)
        },
        Fetch::Config(id) => {
            let path = format!("/api/v1/tally/connectors/{}/configuration", url_segment(id));
            Pending {
                kind: Kind::Config,
                task: tokio::spawn(async move { api.get(&path, &[]).await }),
            }
        }
        Fetch::Preview(body) => {
            let body = body.clone();
            Pending {
                kind: Kind::Preview,
                task: tokio::spawn(async move {
                    api.post("/api/v1/tally/imports/preview", Some(&body)).await
                }),
            }
        }
        Fetch::Save(path, body) => {
            let (path, body) = (path.clone(), body.clone());
            Pending {
                kind: Kind::Mutation,
                task: tokio::spawn(async move { api.post(&path, Some(&body)).await }),
            }
        }
        _ => load(&api, app),
    });
}

/// Steps the switch on the selected row (Space, Enter in the registry, a click on the words
/// beside it): ✕ goes to the flag, the flag to ✓, ✓ back to ✕. Where a row cannot be flagged
/// (events and gate-managed MCP tools) it goes straight from ✕ to ✓. Confirmed first, like every
/// change made here.
fn toggle(app: &mut App) -> Fetch {
    let Some(state) = app.display_state() else {
        app.message = "Not applicable: nothing to sanction on this row.".into();
        return Fetch::None;
    };
    let flaggable = app.can_flag();
    let key = match state {
        Some(false) if flaggable => 'f',
        Some(false) | None => 'a',
        Some(true) => 'd',
    };
    decide(app, key)
}

/// Decides the selected row the way one switch segment says: `d` ✕, `f` flag, `a` ✓. Choosing
/// the segment that is already on changes nothing.
fn decide(app: &mut App, key: char) -> Fetch {
    let Some(state) = app.display_state() else {
        app.message = "Not applicable: nothing to sanction on this row.".into();
        return Fetch::None;
    };
    let target = match key {
        'd' => Some(false),
        'a' => Some(true),
        _ => None,
    };
    if app.tab == Tab::Mcp && !app.who.admin {
        app.message = "Only administrators decide MCP servers and tools.".into();
        return Fetch::None;
    }
    if key == 'f' && !app.can_flag() {
        app.message = app.flag_locked().into();
        return Fetch::None;
    }
    if state == target {
        app.message = "That is already the decision.".into();
        return Fetch::None;
    }
    if app.tab == Tab::Inventory && app.detail.is_none() {
        // The decision is made on the item's own records: load them quietly, then save, like
        // the web list; the item does not open.
        let Some((title, item)) = app
            .selected()
            .map(|row| (row.title.clone(), row.key.clone()))
        else {
            return Fetch::None;
        };
        app.message = format!("Saving {title}…");
        app.toggle_after = Some(key);
        return Fetch::Records(item);
    }
    app.confirm = app.change(key);
    app.instant = app.confirm.is_some();
    if app.confirm.is_none() {
        app.message =
            "Nothing to change: no provider or model here awaits a different decision.".into();
    }
    Fetch::None
}

/// Opens the selected row. Inventory and dashboard items fetch their investigation context.
fn open(app: &mut App) -> Fetch {
    let Some(row) = app.selected().cloned() else {
        return Fetch::None;
    };
    let item = matches!(app.tab, Tab::Inventory | Tab::Dashboard) && app.history.is_none();
    app.detail = Some(Detail {
        key: row.key.clone(),
        row: row.clone(),
        data: None,
        raw: false,
        scroll: 0,
        last: u16::MAX,
    });
    if item {
        app.message = "Loading evidence and identity context…".into();
        Fetch::Detail(row.key)
    } else {
        Fetch::None
    }
}

#[allow(clippy::too_many_lines)] // Keep keyboard actions and their mutation guards in one dispatch.
fn handle_key(app: &mut App, key: KeyEvent, mutating: bool) -> Fetch {
    if mutating
        && !matches!(
            key.code,
            KeyCode::Up | KeyCode::Down | KeyCode::Char('j' | 'k' | '?')
        )
    {
        app.message = "Waiting for the submitted change…".into();
        return Fetch::None;
    }
    if key.code == KeyCode::Char('L') {
        app.message = "__signout__".into();
        return Fetch::None;
    }
    // Number keys jump to a section from anywhere.
    if key.code == KeyCode::Char('T') {
        crate::logo::toggle_theme();
        app.message = "__sidebar__".into();
        return Fetch::None;
    }
    if key.code == KeyCode::Char('B') {
        app.sidebar = Some(!app.sidebar_open());
        app.message = "__sidebar__".into();
        return Fetch::None;
    }
    if let KeyCode::Char(c @ '1'..='8') = key.code {
        if let Some((_, tab)) = Tab::sections(app.who.admin).get((c as usize) - ('1' as usize)) {
            app.switch(*tab);
            return Fetch::List;
        }
        return Fetch::None;
    }
    if app.filters_open {
        match key.code {
            KeyCode::Esc | KeyCode::Enter | KeyCode::Char('F') => {
                app.filters_open = false;
                return Fetch::None;
            }
            KeyCode::Char('f' | 'v' | 'g' | 'w' | 'x') => {}
            _ => return Fetch::None,
        }
    }
    if app.detail.is_none() {
        match key.code {
            KeyCode::Char('F') if app.tab == Tab::Inventory => {
                app.filters_open = true;
                return Fetch::None;
            }
            KeyCode::Char('V') if matches!(app.tab, Tab::Inventory | Tab::Events) => {
                let other = if app.tab == Tab::Inventory {
                    Tab::Events
                } else {
                    Tab::Inventory
                };
                return match click_action(app, Click::View(other)) {
                    Pointer::Fetch(fetch) => fetch,
                    _ => Fetch::None,
                };
            }
            KeyCode::Char('S') if app.tab == Tab::Connectors => {
                app.confirm = Some(Change {
 after: Vec::new(),
 delete: false,
                    label: "Queue a sync of every connector now? Paused and running connectors are skipped.".into(),
                    path: "/api/v1/tally/connectors/sync".into(),
                    body: None,
                });
                return Fetch::None;
            }
            KeyCode::Char('N') if app.tab == Tab::Connectors && app.history.is_none() => {
                if let Some(index) = app.card_open.or_else(|| {
                    pages::category_items(app.hub_category)
                        .get(app.card)
                        .copied()
                }) {
                    app.setup = Some(connect::Setup::new(index, None, None));
                }
                return Fetch::None;
            }
            KeyCode::Enter
                if app.tab == Tab::Connectors
                    && app.history.is_none()
                    && app.card_open.is_some() =>
            {
                let (Some(index), Some(row)) = (app.card_open, app.selected().cloned()) else {
                    return Fetch::None;
                };
                app.setup = Some(connect::Setup::new(
                    index,
                    Some(row.key.clone()),
                    Some(row.title),
                ));
                return Fetch::Config(row.key);
            }
            KeyCode::Char('D')
                if app.tab == Tab::Connectors
                    && app.history.is_none()
                    && app.card_open.is_some() =>
            {
                if let Some(row) = app.selected() {
                    app.confirm = Some(Change {
                        after: Vec::new(),
                        delete: true,
                        label: format!(
                            "Delete {} and its sync receipts? Existing findings remain, but are no longer linked to it.",
                            row.title
                        ),
                        path: format!("/api/v1/tally/connectors/{}", url_segment(&row.key)),
                        body: None,
                    });
                }
                return Fetch::None;
            }
            KeyCode::Esc | KeyCode::Backspace
                if app.tab == Tab::Connectors
                    && app.history.is_none()
                    && app.card_open.is_some() =>
            {
                app.card_open = None;
                app.shape_rows();
                return Fetch::None;
            }
            _ => {}
        }
        if app.tab == Tab::Connectors
            && app.history.is_none()
            && app.card_open.is_none()
            && let Some(fetch) = grid_key(app, key)
        {
            return fetch;
        }
    }
    if let Some(detail) = app.detail.as_mut() {
        match key.code {
            KeyCode::Esc | KeyCode::Backspace | KeyCode::Left | KeyCode::Char('h') => {
                app.detail = None;
                app.message.clear();
            }
            KeyCode::Down | KeyCode::Char('j') => {
                detail.scroll = detail.scroll.saturating_add(1).min(detail.last);
            }
            KeyCode::Up | KeyCode::Char('k') => detail.scroll = detail.scroll.saturating_sub(1),
            KeyCode::PageDown | KeyCode::Char(' ') => {
                detail.scroll = detail.scroll.saturating_add(10).min(detail.last);
            }
            KeyCode::PageUp => detail.scroll = detail.scroll.saturating_sub(10),
            KeyCode::Char('x') => {
                detail.raw = !detail.raw;
                (detail.scroll, detail.last) = (0, u16::MAX);
            }
            KeyCode::Char('o') => {
                // Follow the newest evidence into the raw event stream; Esc comes back.
                let observation = detail.data.as_ref().and_then(|d| {
                    d["evidence"]
                        .as_array()?
                        .iter()
                        .max_by_key(|e| e["last_seen"].as_i64())
                        .and_then(|e| e["observation_id"].as_str())
                        .map(str::to_owned)
                });
                if let Some(observation) = observation {
                    let back = detail.row.clone();
                    app.switch(Tab::Events);
                    app.filter = observation;
                    app.return_to = Some(back);
                    return Fetch::List;
                }
            }
            KeyCode::Char('r') if detail.data.is_some() => {
                return Fetch::Detail(detail.key.clone());
            }
            KeyCode::Char('?') => app.help = true,
            KeyCode::Char('e') => app.input = Some(Input::Export(String::new())),
            KeyCode::Char('q') => app.message = "__quit__".into(),
            KeyCode::Char(c @ ('a' | 'd' | 'f')) if app.switch_state().is_some() => {
                return decide(app, c);
            }
            KeyCode::Char(c) => {
                app.confirm = app.change(c);
                if app.confirm.is_none() && matches!(c, 'a' | 'd' | 'f') {
                    app.message = "Not applicable: nothing on this item takes a decision.".into();
                }
            }
            _ => {}
        }
        return Fetch::None;
    }
    match key.code {
        KeyCode::Char('q') => app.message = "__quit__".into(),
        KeyCode::Tab | KeyCode::BackTab => {
            let sections = Tab::sections(app.who.admin);
            let section = app.tab.section();
            let next = if key.code == KeyCode::Tab {
                (section + 1) % sections.len()
            } else {
                (section + sections.len() - 1) % sections.len()
            };
            app.switch(sections[next].1);
            return Fetch::List;
        }
        KeyCode::Char(c @ ('[' | ']'))
            if matches!(app.tab, Tab::Providers | Tab::Models | Tab::Mcp) =>
        {
            return registry_step(app, c == ']');
        }
        KeyCode::Down | KeyCode::Char('j') => {
            app.selection.select(Some(
                app.selection
                    .selected()
                    .unwrap_or(0)
                    .saturating_add(1)
                    .min(app.rows.len().saturating_sub(1)),
            ));
        }
        KeyCode::Up | KeyCode::Char('k') => {
            app.selection.select(Some(
                app.selection.selected().unwrap_or(0).saturating_sub(1),
            ));
        }
        KeyCode::PageDown => {
            let last = app.rows.len().saturating_sub(1);
            app.selection
                .select(Some((app.selection.selected().unwrap_or(0) + 6).min(last)));
        }
        KeyCode::PageUp => {
            app.selection.select(Some(
                app.selection.selected().unwrap_or(0).saturating_sub(6),
            ));
        }
        KeyCode::Enter
            if matches!(app.tab, Tab::Providers | Tab::Models | Tab::Mcp)
                && app.switch_state().is_some() =>
        {
            return toggle(app);
        }
        KeyCode::Char(' ')
            if matches!(
                app.tab,
                Tab::Providers | Tab::Models | Tab::Mcp | Tab::Events | Tab::Inventory
            ) =>
        {
            return toggle(app);
        }
        KeyCode::Enter | KeyCode::Right | KeyCode::Char('l') => return open(app),
        KeyCode::Esc | KeyCode::Backspace => {
            if let Some(row) = app.return_to.take() {
                app.switch(Tab::Inventory);
                app.detail = Some(Detail {
                    key: row.key.clone(),
                    row: row.clone(),
                    data: None,
                    raw: false,
                    scroll: 0,
                    last: u16::MAX,
                });
                return Fetch::Detail(row.key);
            }
            if app.history.take().is_some() {
                app.reset_page();
                return Fetch::List;
            }
        }
        KeyCode::Char('?') => app.help = true,
        KeyCode::Char('/') => app.input = Some(Input::Filter(app.filter.clone())),
        KeyCode::Char('e') => app.input = Some(Input::Export(String::new())),
        KeyCode::Char('r') => {
            app.reset_page();
            app.message = "Loading…".into();
            return Fetch::List;
        }
        KeyCode::Char('i') if app.tab == Tab::Dashboard => {
            app.switch(Tab::Inventory);
            return Fetch::List;
        }
        KeyCode::Char('f') if app.tab == Tab::Inventory => {
            app.surface = app.cycle("category", app.surface.as_ref());
            app.reset_page();
            return Fetch::List;
        }
        KeyCode::Char('v') if app.tab == Tab::Inventory => {
            app.evidence = app.cycle("evidence", app.evidence.as_ref());
            app.reset_page();
            return Fetch::List;
        }
        KeyCode::Char('g') if app.tab == Tab::Inventory => {
            app.review = app.cycle("review", app.review.as_ref());
            app.reset_page();
            return Fetch::List;
        }
        KeyCode::Char('w') if app.tab == Tab::Inventory => {
            let index = WINDOWS.iter().position(|w| *w == app.window).unwrap_or(0);
            app.window = WINDOWS[(index + 1) % WINDOWS.len()];
            app.reset_page();
            return Fetch::List;
        }
        KeyCode::Char('x') if app.tab == Tab::Inventory => {
            app.filter.clear();
            app.surface = None;
            app.evidence = None;
            app.review = None;
            app.window = WINDOWS[0];
            app.reset_page();
            return Fetch::List;
        }
        KeyCode::Char('h') if app.tab == Tab::Connectors && app.history.is_none() => {
            if let Some(row) = app.selected() {
                app.history = Some(row.key.clone());
                app.reset_page();
                app.filter.clear();
                app.rows.clear();
                return Fetch::List;
            }
        }
        KeyCode::Char('n') => {
            if app.history.is_some() || matches!(app.tab, Tab::Inventory | Tab::Mcp | Tab::Audit) {
                if let Some(next) = app
                    .data
                    .get("next_cursor")
                    .or_else(|| app.data.get("next"))
                    .and_then(Value::as_str)
                {
                    app.cursors.push(Some(next.into()));
                    app.page += 1;
                    return Fetch::List;
                }
            } else if app.tab == Tab::Events
                && app.page < app.data["total_pages"].as_u64().unwrap_or(1)
            {
                app.page += 1;
                return Fetch::List;
            }
        }
        KeyCode::Char('b') if app.page > 1 => {
            app.page -= 1;
            if app.cursors.len() > 1 {
                app.cursors.pop();
            }
            return Fetch::List;
        }
        KeyCode::Char(key @ ('a' | 'd' | 'f'))
            if matches!(
                app.tab,
                Tab::Providers | Tab::Models | Tab::Mcp | Tab::Events
            ) || (app.tab == Tab::Inventory && key != 'f') =>
        {
            return decide(app, key);
        }
        KeyCode::Char(key) => {
            app.confirm = app.change(key);
            if key == 'c'
                && app
                    .selected()
                    .is_some_and(|row| row.detail["host_governance"] == "gate")
            {
                app.message =
                    "Gate's current MCP API supports allow/deny decisions, not clearing them."
                        .into();
            }
        }
        _ => {}
    }
    Fetch::None
}

fn export(path: &str, value: &Value) -> Result<()> {
    use std::io::Write;
    ensure!(!path.trim().is_empty(), "Provide an export path");
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    writeln!(file)?;
    Ok(())
}

fn tone(style: Tone) -> Style {
    match style {
        Tone::Heading => Style::new().cyan().bold(),
        Tone::Muted => Style::new().fg(Color::DarkGray),
        Tone::Warn => Style::new().yellow(),
    }
}

fn safe(value: &str) -> String {
    terminal_text(value, 1024)
}

fn detail_text(detail: &Detail, sources: &Value, width: u16) -> Text<'static> {
    // An opened event reads like the web console's event drawer; `x` shows the raw record.
    if !detail.raw && detail.data.is_none() && detail.row.detail.get("observation").is_some() {
        return Text::from(pages::event_drawer(
            &detail.row.detail,
            sources,
            usize::from(width),
        ));
    }
    if detail.raw || detail.data.is_none() {
        let value = detail.data.as_ref().unwrap_or(&detail.row.detail);
        let mut lines = vec![
            Line::from(Span::styled(safe(&detail.row.title), tone(Tone::Heading))),
            Line::from(Span::styled(
                safe(&format!(
                    "{} · {} · {}",
                    detail.row.kind, detail.row.state, detail.row.seen
                )),
                tone(Tone::Muted),
            )),
        ];
        if let Some(coverage) = model::coverage_summary(&detail.row.detail, true) {
            lines.push(Line::from(Span::styled(
                safe(&format!("Coverage: {coverage}")),
                tone(Tone::Warn),
            )));
        }
        lines.push(Line::raw(""));
        lines.extend(
            serde_json::to_string_pretty(value)
                .unwrap_or_default()
                .lines()
                .map(|l| Line::raw(safe(l))),
        );
        return Text::from(lines);
    }
    Text::from(pages::item_drawer(
        detail.data.as_ref().expect("loaded detail"),
        usize::from(width),
    ))
}

#[allow(clippy::too_many_lines)]
const SIDEBAR_WIDE: u16 = 28;
const SIDEBAR_NARROW: u16 = 10;

const PANEL: Color = Color::Rgb(20, 20, 31);
const PANEL_EDGE: Color = Color::Rgb(46, 46, 66);
const ACTIVE: Color = Color::Rgb(48, 40, 112);
const HOVER: Color = Color::Rgb(34, 34, 52);

/// "Ada Lovelace" → "AL".
fn initials(name: &str) -> String {
    let letters: String = name
        .split(|c: char| c.is_whitespace() || "@._-".contains(c))
        .filter_map(|part| part.chars().next())
        .take(2)
        .flat_map(char::to_uppercase)
        .collect();
    if letters.is_empty() {
        "?".into()
    } else {
        letters
    }
}

/// The left navigation panel, as in the web console: brand, numbered sections, admin
/// sections and the signed-in account. Collapses to numbers; every row is
/// a click target.
#[allow(clippy::too_many_lines)] // One panel, drawn top to bottom.
fn render_sidebar(frame: &mut Frame, app: &mut App, area: Rect) {
    let open = area.width >= SIDEBAR_WIDE;
    let mouse = app.mouse;
    frame.render_widget(
        Block::new()
            .style(Style::new().bg(PANEL))
            .borders(Borders::RIGHT)
            .border_style(Style::new().fg(PANEL_EDGE).bg(PANEL)),
        area,
    );
    let inner = Rect::new(area.x, area.y, area.width.saturating_sub(1), area.height);
    let base = Style::new().bg(PANEL);

    // Brand: the name when open; the toggle sits on the right (or alone when collapsed).
    if open {
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled("gödel", Style::new().fg(Color::White).bold()),
                Span::styled("tally", Style::new().fg(PURPLE_HI).bold()),
            ]))
            .style(base),
            Rect::new(inner.x + 3, inner.y + 2, 11, 1),
        );
    }
    let toggle = if open {
        Rect::new(inner.right().saturating_sub(5), inner.y + 2, 4, 1)
    } else {
        Rect::new(
            inner.x + (inner.width.saturating_sub(4)) / 2,
            inner.y + 2,
            4,
            1,
        )
    };
    frame.render_widget(
        Paragraph::new(if open { " « " } else { " » " }).style(if hovered(toggle, mouse) {
            Style::new().bg(PURPLE_HI).fg(Color::White).bold()
        } else {
            Style::new()
                .bg(Color::Rgb(40, 40, 58))
                .fg(Color::Rgb(200, 200, 215))
        }),
        toggle,
    );
    app.hits.add(toggle, Click::Key(KeyCode::Char('B')));
    frame.render_widget(
        Paragraph::new("─".repeat(usize::from(inner.width.saturating_sub(2))))
            .style(base.fg(PANEL_EDGE)),
        Rect::new(inner.x + 1, inner.y + 4, inner.width.saturating_sub(2), 1),
    );

    // Sections: a number badge and the name; the current one is a filled pill. Tall
    // terminals get 3-row pills with group labels and breathing room; short ones stay tight.
    let tall = inner.height >= 40;
    let roomy = inner.height >= 26;
    let item_h: u16 = if tall { 3 } else { 1 };
    let gap: u16 = if inner.height >= 48 {
        1
    } else if tall {
        0
    } else {
        u16::from(roomy)
    };
    let footer_rows: u16 = if tall { 11 } else { 6 };
    let label_style = base.fg(Color::Rgb(110, 110, 135)).bold();
    let mut y = inner.y + 6;
    if tall && open {
        frame.render_widget(
            Paragraph::new("  WORKSPACE").style(label_style),
            Rect::new(inner.x, y, inner.width, 1),
        );
        y += 1;
    }
    let sections = Tab::sections(app.who.admin);
    for (index, (label, _)) in sections.iter().enumerate() {
        if index == Tab::MEMBER_SECTIONS {
            y += 1;
            let text = if open {
                "  ADMIN".to_owned()
            } else {
                format!(
                    " {}",
                    "─".repeat(usize::from(inner.width.saturating_sub(2)))
                )
            };
            frame.render_widget(
                Paragraph::new(text).style(label_style),
                Rect::new(inner.x, y, inner.width, 1),
            );
            y += if roomy && !tall { 2 } else { 1 };
        }
        if y + item_h > inner.bottom().saturating_sub(footer_rows) {
            break;
        }
        let rect = Rect::new(inner.x + 1, y, inner.width.saturating_sub(2), item_h);
        let active = index == app.tab.section();
        let hot = hovered(rect, mouse);
        let row = if active {
            Style::new().bg(ACTIVE).fg(Color::White).bold()
        } else if hot {
            Style::new().bg(HOVER).fg(Color::White)
        } else {
            base.fg(Color::Rgb(190, 190, 205))
        };
        let number = Span::styled(
            format!(" {} ", index + 1),
            if active {
                Style::new().bg(PURPLE_HI).fg(Color::White).bold()
            } else {
                Style::new()
                    .bg(Color::Rgb(40, 40, 58))
                    .fg(Color::Rgb(200, 200, 215))
            },
        );
        let accent = if active && tall {
            Span::styled("▌", Style::new().fg(PURPLE_HI).bg(ACTIVE))
        } else {
            Span::raw(" ")
        };
        let line = if open {
            Line::from(vec![
                accent.clone(),
                Span::raw(if tall { "  " } else { " " }),
                number,
                Span::raw("  "),
                Span::raw(*label),
            ])
        } else {
            Line::from(vec![Span::raw("   "), number])
        };
        let lines = if tall {
            vec![Line::from(accent.clone()), line, Line::from(accent)]
        } else {
            vec![line]
        };
        frame.render_widget(Paragraph::new(lines).style(row), rect);
        let digit = char::from_digit(u32::try_from(index + 1).unwrap_or(1), 10).unwrap_or('1');
        app.hits.add(rect, Click::Key(KeyCode::Char(digit)));
        y += item_h + gap;
    }

    // The signed-in account and Sign out. Tall terminals separate them with a rule and
    // leave a blank row between each button.
    let bottom = inner.bottom();
    if bottom < inner.y + 16 {
        return;
    }
    let (card_y, out_y, theme_y) = if tall {
        (bottom - 8, bottom - 5, bottom - 3)
    } else {
        (bottom - 5, bottom - 3, bottom - 2)
    };
    if tall {
        frame.render_widget(
            Paragraph::new("─".repeat(usize::from(inner.width.saturating_sub(2))))
                .style(base.fg(PANEL_EDGE)),
            Rect::new(inner.x + 1, bottom - 10, inner.width.saturating_sub(2), 1),
        );
    }
    let card = Rect::new(inner.x + 1, card_y, inner.width.saturating_sub(2), 2);
    let avatar = Span::styled(
        format!(" {} ", initials(&app.who.name)),
        Style::new().bg(PURPLE).fg(Color::White).bold(),
    );
    if open {
        let name: String = safe(&app.who.name)
            .chars()
            .take(usize::from(card.width.saturating_sub(7)))
            .collect();
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(vec![
                    Span::raw(" "),
                    avatar,
                    Span::raw("  "),
                    Span::styled(name, Style::new().fg(Color::White).bold()),
                ]),
                Line::styled(
                    format!(
                        "       {}",
                        if app.who.admin {
                            "Administrator"
                        } else {
                            "Member"
                        }
                    ),
                    Style::new().fg(Color::Rgb(130, 130, 150)),
                ),
            ])
            .style(base),
            card,
        );
    } else {
        frame.render_widget(
            Paragraph::new(Line::from(vec![Span::raw("   "), avatar])).style(base),
            card,
        );
    }
    let rect = Rect::new(inner.x + 1, out_y, inner.width.saturating_sub(2), 1);
    let style = if hovered(rect, mouse) {
        Style::new().fg(Color::White).bg(Color::Rgb(120, 40, 50))
    } else {
        base.fg(Color::Rgb(170, 170, 185))
    };
    frame.render_widget(
        Paragraph::new(if open { "  ⏻  Sign out" } else { "    ⏻" }).style(style),
        rect,
    );
    app.hits.add(rect, Click::Key(KeyCode::Char('L')));

    // Last: switch between the light and the dark look.
    let theme = Rect::new(inner.x + 1, theme_y, inner.width.saturating_sub(2), 1);
    let light = crate::logo::light_terminal();
    let label = match (open, light) {
        (true, true) => "  ◑  Dark mode",
        (true, false) => "  ◐  Light mode",
        (false, true) => "    ◑",
        (false, false) => "    ◐",
    };
    frame.render_widget(
        Paragraph::new(label).style(if hovered(theme, mouse) {
            Style::new().fg(Color::White).bg(PURPLE_HI).bold()
        } else {
            base.fg(Color::Rgb(170, 170, 185))
        }),
        theme,
    );
    app.hits.add(theme, Click::Key(KeyCode::Char('T')));
}

/// Page title and subtitle, as in the web console's top bar.
fn render_page_header(frame: &mut Frame, app: &mut App, area: Rect, busy: bool) {
    let section = Tab::SECTIONS[app.tab.section()];
    let status = format!(
        "{}refreshed {}",
        if busy { "loading… · " } else { "" },
        app.last_refresh
    );
    let width = u16::try_from(status.chars().count()).unwrap_or(0);
    frame.render_widget(
        Paragraph::new(Line::styled(section.0, Style::new().bold())),
        Rect::new(area.x + 1, area.y, area.width.saturating_sub(2), 1),
    );
    if area.width > width + 24 {
        frame.render_widget(
            Paragraph::new(status)
                .style(Style::new().fg(Color::DarkGray))
                .alignment(ratatui::layout::Alignment::Right),
            Rect::new(area.x + 1, area.y, area.width.saturating_sub(2), 1),
        );
    }
    frame.render_widget(
        Paragraph::new(app.tab.subtitle()).style(Style::new().fg(Color::Gray)),
        Rect::new(area.x + 1, area.y + 1, area.width.saturating_sub(2), 1),
    );
}

/// The actions available here, as clickable chips. Each behaves like pressing its key.
fn actions(app: &App) -> Vec<(&'static str, &'static str, KeyCode)> {
    let c = KeyCode::Char;
    let mut chips: Vec<(&'static str, &'static str, KeyCode)> = Vec::new();
    if app.setup.is_some() {
        return vec![
            ("Esc", "Close", KeyCode::Esc),
            ("Tab", "Next field", KeyCode::Tab),
            ("Space", "Toggle", c(' ')),
        ];
    }
    if let Some(detail) = &app.detail {
        chips.push(("Esc", "Close", KeyCode::Esc));
        if detail.data.is_some() {
            chips.push(("o", "Source event", c('o')));
            for (key, label) in [("a", "Sanction"), ("d", "Unsanction"), ("f", "Flag")] {
                let ch = key.chars().next().unwrap_or('a');
                if app.change(ch).is_some() {
                    chips.push((key, label, c(ch)));
                }
            }
            chips.push(("r", "Reload", c('r')));
        }
        if detail.data.is_none() && app.tab == Tab::Events {
            for (key, label) in [("a", "Sanction"), ("d", "Unsanction")] {
                let ch = key.chars().next().unwrap_or('a');
                if app.change(ch).is_some() {
                    chips.push((key, label, c(ch)));
                }
            }
        }
        chips.push(("x", "Raw JSON", c('x')));
        chips.push(("e", "Export", c('e')));
    } else {
        match app.tab {
            Tab::Dashboard => chips.push(("2", "Overview", c('2'))),
            Tab::Inventory => chips.extend([
                ("Enter", "Open", KeyCode::Enter),
                ("Space", "Decide", c(' ')),
                ("/", "Search", c('/')),
                ("F", "Filters", c('F')),
                ("V", "Events", c('V')),
            ]),
            Tab::Events => chips.extend([
                ("Enter", "Open", KeyCode::Enter),
                ("Space", "Decide", c(' ')),
                ("/", "Search", c('/')),
                ("V", "List", c('V')),
            ]),
            Tab::Connectors if app.history.is_some() => chips.push(("Esc", "Back", KeyCode::Esc)),
            Tab::Connectors if app.card_open.is_some() => chips.extend([
                ("Esc", "Back", KeyCode::Esc),
                ("N", "New connection", c('N')),
                ("Enter", "Edit", KeyCode::Enter),
                ("D", "Delete", c('D')),
                ("s", "Sync", c('s')),
                ("p", "Pause/resume", c('p')),
                ("h", "Run history", c('h')),
            ]),
            Tab::Connectors => chips.extend([
                ("Enter", "Connect", KeyCode::Enter),
                ("[ ]", "Category", c(']')),
                ("S", "Sync all", c('S')),
            ]),
            Tab::Providers | Tab::Models | Tab::Mcp => {
                chips.extend([
                    ("[ ]", "Next tab", c(']')),
                    ("Space", "Next", c(' ')),
                    ("d", "✕ Unsanction", c('d')),
                    ("f", "⚑ Flag", c('f')),
                    ("a", "✓ Sanction", c('a')),
                ]);
                chips.push(("/", "Filter", c('/')));
            }
            _ => chips.extend([
                ("Enter", "Details", KeyCode::Enter),
                ("/", "Search", c('/')),
            ]),
        }
        if app.page > 1 {
            chips.push(("b", "Previous", c('b')));
        }
        if matches!(
            app.tab,
            Tab::Inventory | Tab::Events | Tab::Mcp | Tab::Audit
        ) || app.history.is_some()
        {
            chips.push(("n", "Next", c('n')));
        }
        chips.push(("r", "Refresh", c('r')));
    }
    chips.push(("?", "Help", c('?')));
    chips.push(("q", "Quit", c('q')));
    chips
}

/// Rows the footer's note line needs: a long message (a connection error names the address and
/// the fix) wraps onto up to three lines instead of being cut off after the first.
fn footer_note_rows(message: &str, width: u16) -> u16 {
    let width = usize::from(width.max(1));
    let (mut rows, mut used) = (1usize, 0usize);
    for word in terminal_text(message, 1024).split_whitespace() {
        let len = word.chars().count();
        if used > 0 && used + 1 + len > width {
            rows += 1;
            used = len;
        } else {
            used += usize::from(used > 0) + len;
        }
        if len > width {
            rows += (len - 1) / width;
            used = len % width;
        }
    }
    u16::try_from(rows.min(3)).unwrap_or(3)
}

fn render_footer(frame: &mut Frame, app: &mut App, area: Rect) {
    let block = Block::default().borders(Borders::TOP);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let [chip_row, note] =
        Layout::vertical([Constraint::Length(1), Constraint::Min(1)]).areas(inner);
    let mouse = app.mouse;
    let mut x = chip_row.x;
    for (key, label, code) in actions(app) {
        let text = format!(" {key} ");
        let name = format!("  {label}  ");
        let width = u16::try_from(text.chars().count() + name.chars().count()).unwrap_or(0);
        if x + width > chip_row.right() {
            break;
        }
        let rect = Rect::new(x, chip_row.y, width, 1);
        let hot = hovered(rect, mouse);
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::styled(
                    text,
                    Style::new()
                        .bg(if hot { PURPLE_HI } else { PURPLE })
                        .fg(Color::White)
                        .bold(),
                ),
                Span::styled(
                    name,
                    if hot {
                        Style::new().fg(Color::White).bg(Color::Rgb(44, 44, 70))
                    } else {
                        Style::new().fg(Color::Gray)
                    },
                ),
            ])),
            rect,
        );
        app.hits.add(rect, Click::Key(code));
        x += width + 2;
    }
    let text = if app.message.is_empty() {
        "Click a row to select it, click it again to open · scroll wheel moves · ? shows every key"
            .to_owned()
    } else {
        app.message.clone()
    };
    frame.render_widget(
        Paragraph::new(terminal_text(&text, 1024))
            .style(if app.message.is_empty() {
                Style::new().fg(Color::DarkGray)
            } else {
                Style::new()
            })
            .wrap(Wrap { trim: false }),
        note,
    );
}

/// Lists without a web counterpart of their own (findings, connector run history).
fn render_plain_table(frame: &mut Frame, app: &mut App, body: Rect) {
    let mut crumbs = vec![app.tab.label().to_owned()];
    if app.history.is_some() {
        crumbs = vec!["Connectors".into(), "Run history".into()];
    }
    let title = format!(
        " {} · page {} · filter: {} ",
        crumbs.join(" › "),
        app.page,
        if app.filter.is_empty() {
            "none"
        } else {
            &app.filter
        }
    );
    let rows = app.rows.iter().map(|row| {
        TableRow::new([&row.title, &row.kind, &row.state, &row.seen].map(|v| terminal_text(v, 256)))
    });
    let header = if app.history.is_some() {
        ["Run", "Records", "Status", "Completed"]
    } else {
        ["Name", "Type", "State", "Last seen"]
    };
    frame.render_stateful_widget(
        Table::new(
            rows,
            [
                Constraint::Percentage(35),
                Constraint::Percentage(30),
                Constraint::Percentage(15),
                Constraint::Percentage(20),
            ],
        )
        .header(TableRow::new(header).bold())
        .row_highlight_style(Style::new().bg(Color::Rgb(44, 40, 78)))
        .highlight_symbol("▌ ")
        .block(
            Block::bordered()
                .border_type(ratatui::widgets::BorderType::Rounded)
                .border_style(Style::new().fg(Color::Rgb(58, 58, 80)))
                .title(safe(&title)),
        ),
        body,
        &mut app.selection,
    );
    app.table = Some(TableGeometry {
        area: body,
        first_row: body.y + 2,
        stride: 1,
    });
}

/// What the opened drawer's decision bar shows.
#[derive(Clone, Copy)]
struct Decision {
    /// What the switch shows: `None` is Awaiting decision (a flagged item waits there).
    state: Option<bool>,
    /// Flagged for review: a note says it waits until ✕ or ✓ is chosen.
    flagged: bool,
}

/// The drawer's switch, as on the web: only for a record that takes a decision.
fn drawer_decision(app: &App) -> Option<Decision> {
    let detail = app.detail.as_ref()?;
    if detail.raw {
        return None;
    }
    if let Some(data) = &detail.data {
        let record = app.primary_record()?;
        model::review_change(record, "sanction")?;
        let flagged = data["item"]["review"]["flagged"] == true;
        let state = data["item"]["review"]["sanctioned"]
            .as_bool()
            .filter(|_| !flagged);
        return Some(Decision { state, flagged });
    }
    app.display_state().map(|state| Decision {
        state,
        flagged: false,
    })
}

/// The drawer's decision bar: the web's three-way switch with each choice named, the one in
/// effect filled. Each is a button that acts like its key; a note follows while it is flagged.
fn render_decision_bar(frame: &mut Frame, app: &mut App, row: Rect, decision: Decision) {
    frame.render_widget(
        Paragraph::new("Decision").style(Style::new().fg(Color::Rgb(130, 130, 150))),
        Rect::new(row.x, row.y, 8.min(row.width), 1),
    );
    let mut x = row.x + 10;
    for (text, key, value) in [
        (" ✕ Unsanctioned ", 'd', Some(false)),
        (" ⚑ Awaiting decision ", 'f', None),
        (" ✓ Sanctioned ", 'a', Some(true)),
    ] {
        let rect = Rect::new(x, row.y, pages::width(text), 1);
        if rect.right() > row.right() {
            return;
        }
        let style = pages::segment_style(value, decision.state == value, hovered(rect, app.mouse));
        frame.render_widget(Paragraph::new(text).style(style), rect);
        app.hits.add(rect, Click::Key(KeyCode::Char(key)));
        x = rect.right();
    }
    let note = if decision.flagged {
        "  Flagged: choose ✕ or ✓ to decide."
    } else {
        ""
    };
    if x < row.right() {
        frame.render_widget(
            Paragraph::new(note).style(Style::new().fg(Color::Rgb(250, 204, 90))),
            Rect::new(x, row.y, row.right() - x, 1),
        );
    }
}

fn render_drawer(frame: &mut Frame, app: &mut App, body: Rect) {
    if app.detail.is_none() {
        return;
    }
    let decision = drawer_decision(app);
    // Only the drawer (and the footer drawn after it) is clickable while it is open.
    app.hits.clear();
    app.table = None;
    let Some(detail) = &app.detail else {
        return;
    };
    let width = (body.width * 3 / 5).max(64.min(body.width));
    let area = Rect::new(
        body.right().saturating_sub(width),
        body.y,
        width,
        body.height,
    );
    let mut title = detail.row.title.clone();
    if let Some(back) = &app.return_to {
        title = format!("{} › {title}", back.title);
    }
    frame.render_widget(Clear, area);
    let block = Block::bordered()
        .border_type(ratatui::widgets::BorderType::Rounded)
        .border_style(Style::new().fg(PURPLE))
        .title(Line::styled(
            format!(" {} ", safe(&title)),
            Style::new().bold(),
        ));
    let inner = block.inner(area);
    frame.render_widget(block, area);
    // The decision bar takes the bottom of the drawer: a rule, then the buttons.
    let bar = if decision.is_some() && inner.height > 8 {
        3
    } else {
        0
    };
    let text_area = Rect::new(
        inner.x + 2,
        inner.y + 1,
        inner.width.saturating_sub(4),
        inner.height.saturating_sub(2 + bar),
    );
    let text = Paragraph::new(detail_text(detail, &app.data["sources"], text_area.width))
        .wrap(Wrap { trim: false });
    // Scrolling stops at the last line: the wheel and j/PgDn never run on into empty space.
    let (total, shown) = (
        text.line_count(text_area.width),
        usize::from(text_area.height),
    );
    let last = u16::try_from(total.saturating_sub(shown)).unwrap_or(u16::MAX);
    let scroll = detail.scroll.min(last);
    if let Some(detail) = app.detail.as_mut() {
        (detail.scroll, detail.last) = (scroll, last);
    }
    frame.render_widget(text.scroll((scroll, 0)), text_area);
    let scrolled = usize::from(scroll);
    let close = Rect::new(area.right().saturating_sub(12), area.y, 10, 1);
    frame.render_widget(
        Paragraph::new(" ✕ Close ").style(if hovered(close, app.mouse) {
            Style::new().bg(PURPLE_HI).fg(Color::White).bold()
        } else {
            Style::new().fg(Color::Gray)
        }),
        close,
    );
    app.hits.add(close, Click::Key(KeyCode::Esc));
    if bar > 0
        && let Some(decision) = decision
    {
        let top = inner.bottom().saturating_sub(bar + 1);
        frame.render_widget(
            Paragraph::new("─".repeat(usize::from(inner.width.saturating_sub(4))))
                .style(Style::new().fg(PANEL_EDGE)),
            Rect::new(inner.x + 2, top, inner.width.saturating_sub(4), 1),
        );
        render_decision_bar(
            frame,
            app,
            Rect::new(inner.x + 2, top + 1, inner.width.saturating_sub(4), 1),
            decision,
        );
    }
    // How much of the item is off screen (wrapped lines counted).
    pages::scroll_hint(
        frame,
        app,
        Rect::new(
            area.x + 2,
            area.bottom().saturating_sub(1),
            area.width.saturating_sub(4),
            1,
        ),
        scrolled,
        total.saturating_sub(scrolled + shown),
    );
}

/// Draws the console, then neutralises anything a server could have smuggled into the frame.
fn render(frame: &mut Frame, app: &mut App, busy: bool) {
    render_screen(frame, app, busy);
    welcome::scrub(frame);
}

#[allow(clippy::too_many_lines)] // One screen; sections draw in order.
fn render_screen(frame: &mut Frame, app: &mut App, busy: bool) {
    app.hits.clear();
    app.table = None;
    if welcome::too_small(frame, MIN_WIDTH, MIN_HEIGHT) {
        return;
    }
    app.width = frame.area().width;
    let [side, main] = Layout::horizontal([
        Constraint::Length(if app.sidebar_open() {
            SIDEBAR_WIDE
        } else {
            SIDEBAR_NARROW
        }),
        Constraint::Min(1),
    ])
    .areas(frame.area());
    // A one-cell gutter keeps the panels off the sidebar's edge.
    let main = Rect::new(
        main.x + 1,
        main.y,
        main.width.saturating_sub(2),
        main.height,
    );
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(1),
        Constraint::Length(2 + footer_note_rows(&app.message, main.width)),
    ])
    .areas(main);
    render_sidebar(frame, app, side);
    render_page_header(frame, app, header, busy);
    match app.tab {
        Tab::Dashboard => pages::start(frame, app, body),
        Tab::Inventory => pages::overview_list(frame, app, body),
        Tab::Events => pages::overview_events(frame, app, body),
        Tab::Connectors if app.history.is_none() => match app.card_open {
            Some(index) => pages::connector_instances(frame, app, body, index),
            None => pages::connectors(frame, app, body),
        },
        Tab::Providers | Tab::Models | Tab::Mcp => pages::registry(frame, app, body),
        Tab::Users => pages::users(frame, app, body),
        Tab::Audit => pages::audit(frame, app, body),
        Tab::Connectors => render_plain_table(frame, app, body),
    }
    if app.detail.is_some() {
        render_drawer(frame, app, body);
    }
    if app.setup.is_some() {
        connect::render(frame, app, body);
    }
    render_footer(frame, app, footer);
    if app.filters_open {
        pages::filters_dialog(frame, app);
    }
    let modal = app.confirm.as_ref().map(|c| (format!("{}\nPress y to submit; any other key cancels.", terminal_text(&c.label, 512)), "Confirm change"))
        .or_else(|| app.input.as_ref().map(|input| match input {
            Input::Filter(v) => (format!("{}\nEnter to apply · Esc cancel", terminal_text(v, 256)), if matches!(app.tab, Tab::Inventory | Tab::Events) { "Search on the server" } else { "Filter this page" }),
            Input::Export(v) => (format!("{}\nNew file only; exports what is on screen as JSON. Enter to save · Esc cancel", terminal_text(v, 256)), "Export JSON path"),
        }))
        .or_else(|| app.help.then(|| (HELP.into(), "Controls")));
    if let Some((text, title)) = modal {
        let area = frame.area();
        let width = area.width.saturating_sub(4).min(92);
        // Tall enough for the wrapped text, the border and the button row below it.
        let paragraph = Paragraph::new(text).wrap(Wrap { trim: false });
        let text_rows =
            u16::try_from(paragraph.line_count(width.saturating_sub(2))).unwrap_or(u16::MAX);
        let height = area
            .height
            .saturating_sub(2)
            .min(text_rows.saturating_add(4));
        let modal = Rect::new(
            area.x + (area.width - width) / 2,
            area.y + (area.height - height) / 2,
            width,
            height,
        );
        frame.render_widget(Clear, modal);
        let block = Block::bordered().title(title);
        let inner = block.inner(modal);
        frame.render_widget(block, modal);
        // The buttons take the last two rows; the text never runs under them.
        frame.render_widget(
            paragraph,
            Rect {
                height: inner.height.saturating_sub(2),
                ..inner
            },
        );
        // While a dialog is open, only the dialog is clickable.
        app.hits.clear();
        let choices: &[(&str, KeyCode)] = if app.confirm.is_some() {
            &[
                (" y  Yes, submit ", KeyCode::Char('y')),
                (" Esc  Cancel ", KeyCode::Esc),
            ]
        } else if app.input.is_some() {
            &[
                (" Enter  Apply ", KeyCode::Enter),
                (" Esc  Cancel ", KeyCode::Esc),
            ]
        } else {
            &[(" Click anywhere or press any key to close ", KeyCode::Esc)]
        };
        let mut x = modal.x + 2;
        let y = modal.bottom().saturating_sub(2);
        for (label, code) in choices {
            let width = u16::try_from(label.chars().count()).unwrap_or(0);
            if x + width > modal.right().saturating_sub(1) {
                break;
            }
            let rect = Rect::new(x, y, width, 1);
            let style = if hovered(rect, app.mouse) {
                Style::new().bg(PURPLE_HI).fg(Color::White).bold()
            } else {
                Style::new().bg(PURPLE).fg(Color::White).bold()
            };
            frame.render_widget(Paragraph::new(*label).style(style), rect);
            app.hits.add(rect, Click::Key(*code));
            x += width + 2;
        }
    }
}

const HELP: &str =
    "Move: 1–4 (5–6 for administrators) or Tab/Shift-Tab between sections · B hides/shows the sidebar · T switches light/dark · ↑↓ or j/k select · Enter open · Esc back
Overview: totals by surface and evidence, source health, review backlog, recent AI
AI inventory: / search (server-wide) · f surface · v evidence · g decision · w activity window · x clear
  Enter investigates an item: evidence chain, identities and their basis, timeline
  In an item: o follows its newest evidence into Events (Esc returns) · x raw JSON
  a/d record a sanction decision where one applies · f flags for review
Connectors: Enter connects a card or lists its connections · N new · Enter edit · D delete · s sync · p pause/resume · h run history · S sync all
AI Registry: [ ] Providers / Models / MCP · the switch is ✕ ⚑ ✓: d ✕ unsanction · f ⚑ awaiting decision (c does the same) · a ✓ sanction · Space steps to the next · click a segment
  A ? beside a decision means it is still Tally's built-in default; it goes once someone decides
r refresh · e export JSON · ? help · q or Ctrl-C quit · L sign out
Users and Audit logs (administrators): read-only lists\nMouse: click a sidebar section, the « » button or any action at the bottom · click a row to select it, again to open · scroll wheel moves
A decision from the switch is saved at once, as on the web; other changes ask first. The server applies the same permissions as the console.
Installed, configured or granted is not proof of use; owners are not request actors.";

#[cfg(test)]
mod tests {
    use super::*;

    fn press(app: &mut App, code: KeyCode) -> Fetch {
        handle_key(app, KeyEvent::new(code, KeyModifiers::NONE), false)
    }
    fn screen(app: &mut App) -> String {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(220, 48)).unwrap();
        terminal.draw(|frame| render(frame, app, false)).unwrap();
        let buffer = terminal.backend().buffer();
        let text = (0..buffer.area.height)
            .map(|y| {
                (0..buffer.area.width)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n");
        if std::env::var_os("DUMP_SCREEN").is_some() {
            eprintln!("{text}");
        }
        text
    }
    #[test]
    fn the_help_fits_its_box_and_the_close_button_does_not_cover_it() {
        let mut app = overview();
        app.help = true;
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(120, 36)).unwrap();
        terminal
            .draw(|frame| render(frame, &mut app, false))
            .unwrap();
        let buffer = terminal.backend().buffer();
        let rows: Vec<String> = (0..buffer.area.height)
            .map(|y| {
                (0..buffer.area.width)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect()
            })
            .collect();
        let text = rows.join("\n");
        // The last line of the help is shown, not cut off.
        assert!(text.contains("owners are not request actors."), "{text}");
        // The close button has a row of its own.
        let button = rows
            .iter()
            .find(|row| row.contains("Click anywhere or press any key to close"))
            .expect("close button");
        assert!(
            !button.contains("Installed") && !button.contains("permissions"),
            "{button}"
        );
    }

    fn item(key: &str, name: &str, surface: &str, state: &str, summary: &str) -> Value {
        json!({"key":key,"name":name,"category":{"value":surface,"label":"AI apps"},"location":{"display":"MBP-017","kind":"device","hostname_keyed":false},
            "state":{"value":state,"label":"Installed","summary":summary,"activity":false},"lifecycle":{"value":"current","label":"Currently reported"},
            "identity":{"summary":{"kind":"single","label":"Bob","detail":"Assigned device owner, not a proven user · Intune"},"associations":[{"role":"assigned_owner","role_label":"assigned device owner","label":"Bob","status":"correlated","basis":"Bob is associated with MBP-017 as its assigned device owner according to Intune."}]},
            "review":{"sanctioned":null,"flagged":false,"status":"authorization_queue"},"ai_ids":["record-1"],"last_activity":1_793_260_000_000_i64})
    }
    fn page() -> Value {
        json!({"total":42,"items":[item("claude","Claude","apps","installed","Installed; execution unknown"),item("cursor","Cursor","apps","installed","Installed"),item("copilot","Copilot","apps","installed","Installed")],"next_cursor":"c1",
            "facets":{"category":[{"value":"apps","label":"AI apps","count":30},{"value":"browser","label":"Browsers","count":12},{"value":"models","label":"Models","count":0}],
                      "evidence":[{"value":"installed","label":"Installed","count":30},{"value":"dns_lookup","label":"DNS lookup","count":12}],
                      "review":[{"value":"sanctioned","label":"Sanctioned","count":9},{"value":"unsanctioned","label":"Unsanctioned","count":2},{"value":"authorization_queue","label":"Awaiting decision","count":5}]}})
    }
    fn overview() -> App {
        App {
            tab: Tab::Inventory,
            ..App::default()
        }
    }
    fn admin() -> Who {
        Who {
            name: "Ada Lovelace".into(),
            admin: true,
        }
    }
    fn pointer_at(app: &mut App, column: u16, row: u16) -> Pointer {
        pointer(
            app,
            MouseEvent {
                kind: MouseEventKind::Down(MouseButton::Left),
                column,
                row,
                modifiers: KeyModifiers::NONE,
            },
        )
    }
    fn target(app: &App, wanted: Click) -> (u16, u16) {
        (0..48)
            .flat_map(|y| (0..220).map(move |x| (x, y)))
            .find(|&(x, y)| app.hits.at(x, y) == Some(wanted))
            .unwrap_or_else(|| panic!("{wanted:?} is drawn"))
    }
    fn click(app: &mut App, wanted: Click) -> Pointer {
        let (x, y) = target(app, wanted);
        pointer_at(app, x, y)
    }
    fn key(code: KeyCode) -> Pointer {
        Pointer::Key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    #[test]
    fn overview_is_the_default_and_lists_the_inventory_like_the_web() {
        let mut app = overview();
        app.loaded(page());
        let text = screen(&mut app);
        for expected in [
            "Overview",
            "AI findings, authorization decisions and connections across your estate.",
            "List",
            "Events",
            "All 42",
            "Sanctioned 9",
            "Awaiting decision 5",
            "Filters",
            "Find AI, device, user…",
            "AI inventory",
            "Every AI item your connected sources report",
            "AI AND WHERE",
            "ASSOCIATED IDENTITY",
            "LAST EVIDENCE",
            "Claude",
            "AI apps · MBP-017",
            "Installed; execution unknown",
            "Bob",
            "Showing 1–3 of 42 AI items",
            "Next ›",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
    }

    #[test]
    fn the_start_page_shows_setup_progress_and_clickable_steps() {
        let mut app = App {
            who: admin(),
            ..App::default()
        };
        assert_eq!(press(&mut app, KeyCode::Char('1')), Fetch::List);
        assert_eq!(app.tab, Tab::Dashboard);
        app.loaded(
            json!({"inventory":{"total":3},"overview":{"sanctioned":0,"unsanctioned":0},
            "connectors":{"items":[{"connector_type":"okta_oauth_v1"}]},"errors":[]}),
        );
        let text = screen(&mut app);
        for expected in [
            "Start",
            "Welcome, Ada.",
            "See the AI your people use.",
            "2 of 4 setup steps complete",
            "Next: Scan this computer →",
            "Getting started",
            "Decide what is sanctioned",
            "Documentation",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        assert_eq!(
            click(&mut app, Click::Go(Tab::Providers)),
            Pointer::Fetch(Fetch::List)
        );
        assert_eq!(app.tab, Tab::Providers);
    }

    #[test]
    fn inventory_filters_are_server_queries_and_pages_use_the_server_cursor() {
        let mut app = overview();
        app.loaded(page());
        assert_eq!(press(&mut app, KeyCode::Char('f')), Fetch::List);
        assert_eq!(app.surface.as_deref(), Some("apps"));
        app.loaded(page());
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(
            app.surface.as_deref(),
            Some("browser"),
            "empty facets are skipped"
        );
        app.loaded(page());
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(app.surface, None, "cycling returns to all surfaces");
        press(&mut app, KeyCode::Char('v'));
        press(&mut app, KeyCode::Char('w'));
        app.filter = "alice".into();
        app.loaded(page());
        assert_eq!(press(&mut app, KeyCode::Char('n')), Fetch::List);
        let (path, query) = app.request();
        assert_eq!(path, "/api/v1/tally/ai-inventory");
        for pair in [
            ("q", "alice"),
            ("evidence", "installed"),
            ("window_days", "7"),
            ("cursor", "c1"),
        ] {
            assert!(
                query.contains(&(pair.0.into(), pair.1.into())),
                "{pair:?} in {query:?}"
            );
        }
        let text = screen(&mut app);
        assert!(text.contains("Search: alice ✕") && text.contains("Activity: last 7 days ✕"));
        assert!(text.contains("Showing 101–103 of 42"));
    }

    #[test]
    fn decision_chips_filters_and_active_filters_are_clickable() {
        let mut app = overview();
        app.loaded(page());
        screen(&mut app);
        assert_eq!(
            click(&mut app, Click::Review("unsanctioned")),
            Pointer::Fetch(Fetch::List)
        );
        assert_eq!(app.review.as_deref(), Some("unsanctioned"));
        assert!(
            app.request()
                .1
                .contains(&("review".into(), "unsanctioned".into()))
        );
        app.loaded(page());
        screen(&mut app);
        assert_eq!(
            click(&mut app, Click::Review("")),
            Pointer::Fetch(Fetch::List)
        );
        assert_eq!(app.review, None);

        app.loaded(page());
        screen(&mut app);
        assert_eq!(
            click(&mut app, Click::Key(KeyCode::Char('F'))),
            key(KeyCode::Char('F'))
        );
        press(&mut app, KeyCode::Char('F'));
        assert!(app.filters_open);
        let text = screen(&mut app);
        assert!(text.contains("AI apps 30") && text.contains("Last 90 days"));
        assert!(!text.contains("Models 0"), "empty surfaces are not offered");
        assert_eq!(
            click(&mut app, Click::Facet(Filter::Surface, 1)),
            Pointer::Fetch(Fetch::List)
        );
        assert_eq!(app.surface.as_deref(), Some("browser"));
        assert_eq!(press(&mut app, KeyCode::Esc), Fetch::None);
        assert!(!app.filters_open);
        app.loaded(page());
        assert!(screen(&mut app).contains("Browsers ✕"));
        assert_eq!(
            click(&mut app, Click::Clear(Filter::Surface)),
            Pointer::Fetch(Fetch::List)
        );
        assert_eq!(app.surface, None);
    }

    #[test]
    fn the_events_view_shows_the_web_findings_table() {
        let mut app = overview();
        app.loaded(page());
        screen(&mut app);
        assert_eq!(
            click(&mut app, Click::View(Tab::Events)),
            Pointer::Fetch(Fetch::List)
        );
        assert_eq!(app.tab, Tab::Events);
        assert!(app.request().1.contains(&("status".into(), "all".into())));
        app.loaded(json!({"total":1,"total_pages":1,"snapshot":5,
            "sources":[{"connector_id":"c-1","label":"Corporate proxy"}],
            "items":[{"observation_id":"o-1","observed_at":"2026-11-18T09:15:00Z","kind":"http_metadata",
                "actor":{"identity":{"email":"ada@example.com"},"hostname":"mbp-ada","source_ip":"10.0.0.7"},
                "destination":{"host":"api.openai.com","port":443},
                "connector":{"instance_id":"c-1","connector_type":"generic_proxy_v1"}}],
            "findings":[{"observation_id":"o-1","status":"unsanctioned","provider":{"name":"OpenAI"},"model":{"name":"gpt-5"}}]}));
        let text = screen(&mut app);
        for expected in [
            "Findings",
            "Investigate AI activity by person, endpoint, and service.",
            "AUTHORIZATION",
            "AI PROVIDER / MODEL",
            "Nov 18, 2026",
            "ada@example.com",
            "mbp-ada",
            "10.0.0.7",
            "OpenAI",
            "gpt-5",
            "api.openai.com",
            "Port 443",
            "Corporate proxy",
            "Page 1 of 1 · 1 events",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        assert_eq!(press(&mut app, KeyCode::Char('V')), Fetch::List);
        assert_eq!(app.tab, Tab::Inventory);
    }

    #[test]
    fn investigating_an_item_opens_a_drawer_with_the_evidence_and_routes_actions() {
        let mut app = overview();
        app.loaded(page());
        assert_eq!(
            press(&mut app, KeyCode::Enter),
            Fetch::Detail("claude".into())
        );
        let record = json!({"id":"record-1","detail":{"kind":"provider","name":"OpenAI"},"registry_id":"provider-openai","flagged":false});
        app.detail.as_mut().unwrap().data = Some(json!({
            "item": item("claude","Claude","apps","installed","Installed; execution unknown"),
            "evidence":[{"state":{"label":"Installed"},"in_scope":true,"sentence":"Jamf reports this application installed on MBP-017.","observation_id":"obs-1","first_seen":1,"last_seen":2}],
            "records":[record], "related_items":[], "creator":{"reported":false,"label":"Not reported"},
            "timeline":{"first_observed":1,"last_observed":2,"notes":["First observed is the earliest retained evidence."]}
        }));
        let text = screen(&mut app);
        for expected in [
            "✕ Close",
            "Evidence chain (1)",
            "Jamf reports this application installed on MBP-017",
            "Bob · assigned device owner",
            "Created by      Not reported",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        assert_eq!(press(&mut app, KeyCode::Char('a')), Fetch::None);
        let change = app
            .confirm
            .take()
            .expect("a confirmation, never a direct mutation");
        assert_eq!(change.path, "/api/v1/tally/registry/sanctions");
        assert_eq!(
            change.body.unwrap(),
            json!({"provider_ids":["provider-openai"],"model_ids":[],"sanctioned":true})
        );
        assert_eq!(press(&mut app, KeyCode::Char('o')), Fetch::List);
        assert_eq!(app.tab, Tab::Events);
        assert_eq!(app.filter, "obs-1");
        assert_eq!(
            press(&mut app, KeyCode::Esc),
            Fetch::Detail("claude".into()),
            "Esc returns to the item"
        );
        assert_eq!(app.tab, Tab::Inventory);
        screen(&mut app);
        assert_eq!(click(&mut app, Click::Key(KeyCode::Esc)), key(KeyCode::Esc));
    }

    #[test]
    fn review_actions_respect_each_authority_and_keep_inventory_neutral() {
        let software = json!({"id":"s","detail":{"kind":"software","software":{"name":"Cursor"}}});
        assert!(model::review_change(&software, "sanction").is_none());
        assert_eq!(
            model::review_change(&software, "flag").unwrap().0,
            "/api/v1/tally/registry/estate-reviews"
        );
        let mcp = json!({"id":"m","detail":{"kind":"mcp_server","mcp_server_key":"mcp.context7"}});
        assert_eq!(
            model::review_change(&mcp, "unsanction").unwrap(),
            (
                "/api/v1/tally/registry/mcp/sanctions".into(),
                json!({"server_keys":["mcp.context7"],"tool_name":null,"sanctioned":false})
            )
        );
        let agent = json!({"id":"g","detail":{"kind":"agent"}});
        assert_eq!(
            model::review_change(&agent, "sanction").unwrap().1,
            json!({"entity_id":"g","action":"sanction"})
        );
        let hosted = json!({"id":"h","detail":{"kind":"agent"},"decision_managed":true});
        assert!(model::review_change(&hosted, "sanction").is_none());
    }

    #[test]
    fn event_pages_keep_cutoff_and_mutations_need_explicit_confirmation() {
        let mut app = App {
            tab: Tab::Events,
            ..App::default()
        };
        app.loaded(json!({"items":[],"snapshot":123,"total_pages":3}));
        assert_eq!(press(&mut app, KeyCode::Char('n')), Fetch::List);
        assert_eq!(app.page, 2);
        assert!(app.request().1.contains(&("snapshot".into(), "123".into())));
        app.switch(Tab::Providers);
        app.loaded(json!([{"provider_id":"id","name":"OpenAI","category":"direct_provider","model_count":4,"finding_count":7,"sanctioned":null}]));
        assert_eq!(press(&mut app, KeyCode::Char('a')), Fetch::None);
        assert!(app.confirm.is_some());
        let text = screen(&mut app);
        assert!(text.contains("Confirm change") && text.contains("Press y"));
        app.confirm = None;
        let text = screen(&mut app);
        for expected in [
            "Direct providers 1",
            "AI Models",
            "MCP servers",
            "REGISTRY DECISION",
            "OpenAI",
            "Awaiting decision",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
    }

    #[test]
    fn registry_tabs_follow_provider_categories_then_models_and_mcp() {
        let mut app = overview();
        assert_eq!(press(&mut app, KeyCode::Char('4')), Fetch::List);
        assert_eq!(app.tab, Tab::Providers);
        app.loaded(json!([
            {"provider_id":"a","name":"OpenAI","category":"direct_provider","sanctioned":true},
            {"provider_id":"b","name":"Ollama","category":"local_runtime","sanctioned":false}
        ]));
        assert_eq!(app.rows.len(), 1, "one category at a time");
        assert_eq!(
            press(&mut app, KeyCode::Char(']')),
            Fetch::None,
            "categories share one fetch"
        );
        assert_eq!(app.rows[0].title, "Ollama");
        assert_eq!(press(&mut app, KeyCode::Char(']')), Fetch::List);
        assert_eq!(app.tab, Tab::Models);
        assert_eq!(press(&mut app, KeyCode::Char(']')), Fetch::List);
        assert_eq!(app.tab, Tab::Mcp);
        screen(&mut app);
        assert_eq!(
            click(&mut app, Click::View(Tab::Models)),
            Pointer::Fetch(Fetch::List)
        );
        assert_eq!(app.tab, Tab::Models);
    }

    #[test]
    fn gate_mcp_controls_use_host_tool_identity_and_route() {
        let mut app = App {
            tab: Tab::Mcp,
            ..App::default()
        };
        app.loaded(json!({"items":[{"tool_id":"tool-id","server_key":"example","tool_name":"read","operation":"read","sanctioned":null,"status":"authorization_queue"}],"next":"cursor-id","server_policy":null}));
        let change = app.change('a').unwrap();
        assert_eq!(change.path, "/api/v1/tally/registry/mcp");
        assert_eq!(
            change.body.unwrap(),
            json!({"scope":"tool","server":"example","tool":"read","operation":null,"sanctioned":true})
        );
        assert!(app.change('c').is_none());
        assert_eq!(press(&mut app, KeyCode::Char('n')), Fetch::List);
        assert!(
            app.request()
                .1
                .contains(&("after".into(), "cursor-id".into()))
        );
    }

    #[test]
    fn mutations_in_flight_block_navigation() {
        let mut app = overview();
        assert_eq!(
            handle_key(
                &mut app,
                KeyEvent::new(KeyCode::Char('3'), KeyModifiers::NONE),
                true
            ),
            Fetch::None
        );
        assert_eq!(app.tab, Tab::Inventory);
    }

    #[test]
    fn connectors_show_the_web_catalog_as_cards_that_open() {
        let mut app = overview();
        assert_eq!(press(&mut app, KeyCode::Char('3')), Fetch::List);
        assert_eq!(app.tab, Tab::Connectors);
        app.loaded(json!({"items":[{"connector_instance_id":"a","friendly_name":"Jamf prod","health":"healthy","connector_type":"jamf_inventory_v1"}],"jobs":[]}));
        let text = screen(&mut app);
        for expected in [
            "AI agents & workflows 8",
            "Device management (MDM) 4",
            "Infrastructure discovery 4",
            "Sync all",
            "Ready to connect",
            "Connect →",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        let mdm = pages::CATALOG
            .categories
            .iter()
            .position(|c| c.id == "mdm")
            .unwrap();
        assert_eq!(click(&mut app, Click::Category(mdm)), Pointer::Nothing);
        let text = screen(&mut app);
        assert!(text.contains("Jamf Platform inventory") && text.contains("✓ 1 configured"));
        let jamf = pages::category_items(mdm)
            .iter()
            .position(|i| pages::CATALOG.items[*i].title == "Jamf Platform inventory")
            .unwrap();
        assert_eq!(
            click(&mut app, Click::Card(jamf)),
            Pointer::Nothing,
            "first click selects"
        );
        assert_eq!(
            click(&mut app, Click::Card(jamf)),
            key(KeyCode::Enter),
            "second click opens"
        );
        press(&mut app, KeyCode::Enter);
        assert!(app.card_open.is_some());
        assert_eq!(app.rows.len(), 1);
        let text = screen(&mut app);
        assert!(
            text.contains("Jamf prod") && text.contains("HEALTH") && text.contains("Run history")
        );
        assert_eq!(press(&mut app, KeyCode::Esc), Fetch::None);
        assert!(app.card_open.is_none());
        press(&mut app, KeyCode::Char('S'));
        assert_eq!(
            app.confirm.as_ref().unwrap().path,
            "/api/v1/tally/connectors/sync"
        );
    }

    #[test]
    fn the_bundled_catalog_matches_the_web_console() {
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../web/lib/connector-catalog.ts");
        let Ok(source) = std::fs::read_to_string(source) else {
            return; // Packaged without the web console.
        };
        for item in &pages::CATALOG.items {
            assert!(
                source.contains(&format!("title: \"{}\"", item.title)),
                "{} is in the web catalog; regenerate with assets/extract_connector_catalog.py",
                item.title
            );
        }
        let entries = source.matches("schemaId: \"").count();
        assert_eq!(
            entries,
            pages::CATALOG.items.len(),
            "regenerate with assets/extract_connector_catalog.py"
        );
    }

    #[test]
    fn sections_and_actions_can_be_clicked() {
        let mut app = overview();
        screen(&mut app);
        assert_eq!(
            click(&mut app, Click::Key(KeyCode::Char('3'))),
            key(KeyCode::Char('3'))
        );
        assert_eq!(press(&mut app, KeyCode::Char('3')), Fetch::List);
        assert_eq!(app.tab, Tab::Connectors);
        let text = screen(&mut app);
        assert!(text.contains("Sign out") && text.contains("Refresh"));
        assert_eq!(
            click(&mut app, Click::Key(KeyCode::Char('L'))),
            key(KeyCode::Char('L'))
        );
        press(&mut app, KeyCode::Char('L'));
        assert_eq!(app.message, "__signout__");
    }

    #[test]
    fn a_row_is_selected_by_one_click_and_opened_by_a_second() {
        let mut app = overview();
        app.loaded(page());
        screen(&mut app);
        let table = app.table.expect("table is drawn");
        let second = table.first_row + table.stride;
        assert_eq!(
            pointer_at(&mut app, table.area.x + 4, second),
            Pointer::Nothing
        );
        assert_eq!(app.selection.selected(), Some(1));
        assert_eq!(
            pointer_at(&mut app, table.area.x + 4, second),
            key(KeyCode::Enter)
        );
        let wheel = MouseEvent {
            kind: MouseEventKind::ScrollDown,
            column: 5,
            row: 5,
            modifiers: KeyModifiers::NONE,
        };
        assert_eq!(pointer(&mut app, wheel), key(KeyCode::Down));
    }

    #[test]
    fn a_confirmation_dialog_is_clickable_and_blocks_what_is_beneath() {
        let mut app = App {
            confirm: Some(Change {
                after: Vec::new(),
                delete: false,
                label: "Allow OpenAI".into(),
                path: "/x".into(),
                body: None,
            }),
            ..App::default()
        };
        screen(&mut app);
        assert!(
            app.hits.at(3, 6).is_none(),
            "the sidebar is covered by the dialog"
        );
        assert_eq!(
            click(&mut app, Click::Key(KeyCode::Char('y'))),
            key(KeyCode::Char('y'))
        );
    }

    #[test]
    fn the_sidebar_numbers_sections_and_collapses() {
        let mut app = overview();
        let wide = screen(&mut app);
        assert!(
            wide.contains("gödel") && wide.contains("1   Start") && wide.contains("2   Overview")
        );
        assert_eq!(
            click(&mut app, Click::Key(KeyCode::Char('B'))),
            key(KeyCode::Char('B'))
        );
        press(&mut app, KeyCode::Char('B'));
        assert_eq!(app.message, "__sidebar__");
        assert_eq!(app.sidebar, Some(false));
        let narrow = screen(&mut app);
        assert!(!narrow.contains("gödel") && narrow.contains(" » "));
        assert_eq!(
            click(&mut app, Click::Key(KeyCode::Char('2'))),
            key(KeyCode::Char('2'))
        );
        press(&mut app, KeyCode::Char('B'));
        assert_eq!(app.sidebar, Some(true));
    }

    #[test]
    fn the_app_lands_on_start_with_the_sidebar_open_at_any_width() {
        let mut app = App::default();
        assert_eq!(app.tab, Tab::Dashboard);
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(90, 30)).unwrap();
        terminal
            .draw(|frame| render(frame, &mut app, false))
            .unwrap();
        assert!(app.sidebar_open());
        assert!(
            !screen(&mut app).contains("▄█▀▀█▄"),
            "no favicon in the sidebar"
        );
    }

    #[test]
    fn admin_sections_are_only_for_administrators() {
        let mut member = overview();
        assert!(!screen(&mut member).contains("Audit logs"));
        assert_eq!(press(&mut member, KeyCode::Char('5')), Fetch::None);
        assert_eq!(member.tab, Tab::Inventory);
        let mut admin = App {
            who: admin(),
            ..App::default()
        };
        let text = screen(&mut admin);
        assert!(
            text.contains("5   Users") && text.contains("6   Audit logs") && text.contains("ADMIN")
        );
        assert_eq!(press(&mut admin, KeyCode::Char('6')), Fetch::List);
        assert_eq!(admin.tab, Tab::Audit);
        assert!(screen(&mut admin).contains("Administrative and operational changes."));
    }

    #[test]
    fn users_and_audit_logs_look_like_the_web_and_offer_no_decisions() {
        let users = json!({"users":[{"id":"u1","email":"ada@example.com","display_name":"Ada Lovelace","role":"admin","created_at":"2026-11-01T10:00:00Z","has_password":true}],
            "invitations":[{"id":"i1","email":"new@example.com","role":"member","expires_at":"2026-11-25T10:00:00Z","invited_by":"ada@example.com"}]});
        let mut app = App {
            tab: Tab::Users,
            who: admin(),
            ..App::default()
        };
        app.loaded(users);
        let text = screen(&mut app);
        for expected in [
            "Console users",
            "Pending invitations",
            "new@example.com",
            "People with access",
            "Ada Lovelace",
            "Administrator",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        assert!(app.change('a').is_none() && app.change('d').is_none());
        app.switch(Tab::Audit);
        app.loaded(json!({"items":[{"audit_id":"a1b2c3d4e5f6a7b8","at":"2026-11-02T09:30:00Z","actor":"ada@example.com","action":"registry.sanction","entity_type":"provider","entity_id":"openai","detail":{"sanctioned":true}}],"next_cursor":"c"}));
        let text = screen(&mut app);
        for expected in [
            "ACTION & LIFECYCLE",
            "Registry sanction",
            "a1b2c3d4e5f6a7…",
            "openai",
            "sanctioned: true",
            "2026-11-02",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        assert!(app.change('c').is_none());
    }

    fn okta() -> usize {
        pages::CATALOG
            .items
            .iter()
            .position(|i| i.schema_id == "okta_oauth")
            .unwrap()
    }
    fn focus(app: &mut App, control: connect::Control) {
        let setup = app.setup.as_mut().unwrap();
        setup.focus = setup.controls().iter().position(|c| *c == control).unwrap();
    }
    fn enter(app: &mut App) -> Fetch {
        connect::key(app, KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE))
    }

    #[test]
    fn every_catalog_card_has_the_web_setup_schema() {
        for item in &pages::CATALOG.items {
            assert!(
                connect::SCHEMAS.contains_key(&item.schema_id),
                "{} has a schema",
                item.schema_id
            );
        }
        let source = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../web/components/connector-config-modal.tsx");
        if let Ok(source) = std::fs::read_to_string(source) {
            for (id, schema) in connect::SCHEMAS.iter() {
                assert!(
                    source.contains(&format!("{id}:")),
                    "{id} is in the web dialog"
                );
                for field in &schema.fields {
                    assert!(
                        source.contains(&format!("\"{}\"", field.name)),
                        "{id}.{} is in the web dialog; regenerate with assets/extract_connector_schemas.mjs",
                        field.name
                    );
                }
            }
        }
    }

    #[test]
    fn an_unconnected_card_opens_setup_and_saves_what_the_web_sends() {
        let mut app = App {
            tab: Tab::Connectors,
            ..App::default()
        };
        app.loaded(json!({"items":[],"jobs":[]}));
        let category = &pages::CATALOG.items[okta()].category;
        app.hub_category = pages::CATALOG
            .categories
            .iter()
            .position(|c| &c.id == category)
            .unwrap();
        app.card = pages::category_items(app.hub_category)
            .iter()
            .position(|i| *i == okta())
            .unwrap();
        assert_eq!(press(&mut app, KeyCode::Enter), Fetch::None);
        let text = screen(&mut app);
        for expected in [
            "Okta application discovery",
            "New connection",
            "Required access",
            "Name",
            "Okta org URL",
            "Connect",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        // The schedule fields sit below the first screen; Tab scrolls to them.
        focus(&mut app, connect::Control::Interval);
        assert!(screen(&mut app).contains("Sync every (seconds)"));
        // Saving with required fields empty explains what is missing and sends nothing.
        focus(&mut app, connect::Control::Primary);
        assert_eq!(enter(&mut app), Fetch::None);
        assert!(app.setup.as_ref().unwrap().error.contains("Okta org URL"));
        // Fill the form by typing, as a person would.
        let key = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(
            key.path(),
            "-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n",
        )
        .unwrap();
        let key_path = key.path().display().to_string();
        let names: Vec<(usize, String)> = app
            .setup
            .as_ref()
            .unwrap()
            .schema()
            .fields
            .iter()
            .enumerate()
            .map(|(i, f)| (i, f.name.clone()))
            .collect();
        for (index, name) in names {
            let setup = app.setup.as_mut().unwrap();
            if let Some(control) = setup
                .controls()
                .iter()
                .position(|c| *c == connect::Control::Field(index))
            {
                setup.focus = control;
                let kind = setup.schema().fields[index].kind.clone();
                setup.insert(if name == "base_url" {
                    "https://example.okta.com"
                } else if kind == "file" {
                    &key_path
                } else {
                    "value"
                });
            }
        }
        focus(&mut app, connect::Control::Primary);
        let Fetch::Save(path, body) = enter(&mut app) else {
            panic!("save: {}", app.setup.as_ref().unwrap().error);
        };
        assert_eq!(path, "/api/v1/tally/connectors/schedules");
        assert_eq!(body["source_kind"], "okta_oauth");
        assert_eq!(body["base_url"], "https://example.okta.com");
        assert_eq!(body["friendly_name"], "Okta application discovery");
        assert_eq!(body["interval_seconds"], 300);
        assert_eq!(body["acknowledge_source_access"], true);
        assert!(body.get("connector_instance_id").is_none());
        assert!(
            body["private_key_pem"]
                .as_str()
                .is_some_and(|k| k.contains("BEGIN PRIVATE KEY")),
            "file fields send the file's contents"
        );
    }

    #[test]
    fn editing_keeps_secrets_unless_retyped_and_names_the_connector() {
        let mut setup = connect::Setup::new(okta(), Some("c-1".into()), Some("Okta prod".into()));
        assert!(setup.loading);
        setup.apply_config(&json!({"fields":{"base_url":"https://acme.okta.com","client_id":"0oa1","key_id":"kid-1"},"credential_reentry_required":false}));
        assert!(!setup.loading);
        let mut app = App {
            setup: Some(setup),
            ..App::default()
        };
        let text = screen(&mut app);
        assert!(text.contains("Editing") && text.contains("https://acme.okta.com"));
        focus(&mut app, connect::Control::Primary);
        let Fetch::Save(_, body) = enter(&mut app) else {
            panic!("save: {}", app.setup.as_ref().unwrap().error);
        };
        assert_eq!(body["connector_instance_id"], "c-1");
        assert_eq!(body["friendly_name"], "Okta prod");
        assert!(
            body.get("private_key_pem").is_none(),
            "a blank secret keeps the stored one"
        );
    }

    #[test]
    fn file_sources_preview_then_import_the_approved_batch() {
        let dns = pages::CATALOG
            .items
            .iter()
            .position(|i| i.schema_id == "generic_dns")
            .unwrap();
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(file.path(), "{\"query\":\"api.openai.com\"}\n").unwrap();
        let mut app = App {
            setup: Some(connect::Setup::new(dns, None, None)),
            ..App::default()
        };
        focus(&mut app, connect::Control::File);
        app.setup
            .as_mut()
            .unwrap()
            .insert(&file.path().display().to_string());
        focus(&mut app, connect::Control::Primary);
        let Fetch::Preview(body) = enter(&mut app) else {
            panic!("preview: {}", app.setup.as_ref().unwrap().error);
        };
        assert_eq!(body["adapter"], "generic_dns");
        assert!(body["data"].as_str().unwrap().contains("api.openai.com"));
        let setup = app.setup.as_mut().unwrap();
        setup.busy = false;
        setup.preview = Some(
            json!({"connector_instance_id":"c-9","canonical_digest":"abc","accepted":1,"rejected":0}),
        );
        // Importing needs the explicit approval first.
        focus(&mut app, connect::Control::Primary);
        assert_eq!(enter(&mut app), Fetch::None);
        focus(&mut app, connect::Control::Authorize);
        connect::key(
            &mut app,
            KeyEvent::new(KeyCode::Char(' '), KeyModifiers::NONE),
        );
        focus(&mut app, connect::Control::Primary);
        let Fetch::Save(path, body) = enter(&mut app) else {
            panic!("import: {}", app.setup.as_ref().unwrap().error);
        };
        assert_eq!(path, "/api/v1/tally/imports");
        assert_eq!(body["confirm_canonical_digest"], "abc");
        assert_eq!(body["connector_instance_id"], "c-9");
    }

    #[test]
    fn connected_cards_list_connections_that_can_be_edited_or_deleted() {
        let mut app = overview();
        press(&mut app, KeyCode::Char('3'));
        app.loaded(json!({"items":[{"connector_instance_id":"c-1","friendly_name":"Okta prod","health":"healthy","connector_type":"okta_oauth_v1"}],"jobs":[]}));
        app.card_open = Some(okta());
        app.shape_rows();
        let text = screen(&mut app);
        assert!(text.contains("+ New connection") && text.contains("Okta prod"));
        assert_eq!(press(&mut app, KeyCode::Enter), Fetch::Config("c-1".into()));
        assert_eq!(app.setup.as_ref().unwrap().editing.as_deref(), Some("c-1"));
        app.setup = None;
        press(&mut app, KeyCode::Char('D'));
        let change = app.confirm.take().unwrap();
        assert!(change.delete && change.path == "/api/v1/tally/connectors/c-1");
        press(&mut app, KeyCode::Char('N'));
        assert!(app.setup.as_ref().unwrap().editing.is_none());
    }

    fn screen_sized(app: &mut App, width: u16, height: u16) -> String {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height)).unwrap();
        terminal.draw(|frame| render(frame, app, false)).unwrap();
        let buffer = terminal.backend().buffer();
        (0..buffer.area.height)
            .map(|y| {
                (0..buffer.area.width)
                    .map(|x| buffer[(x, y)].symbol())
                    .collect::<String>()
            })
            .collect::<Vec<_>>()
            .join("\n")
    }

    #[test]
    fn connectors_has_no_side_panel_and_shows_three_cards_per_row() {
        let mut app = App {
            tab: Tab::Connectors,
            ..App::default()
        };
        app.loaded(json!({"items":[],"jobs":[]}));
        let text = screen(&mut app);
        assert!(!text.contains("Your connections"));
        assert_eq!(app.grid_columns, 3);
    }

    #[test]
    fn hidden_content_says_so_and_the_hint_scrolls() {
        let mut app = App {
            tab: Tab::Connectors,
            ..App::default()
        };
        app.loaded(json!({"items":[],"jobs":[]}));
        // A short window cannot show every card row.
        let text = screen_sized(&mut app, 200, 34);
        if std::env::var_os("DUMP_SCREEN").is_some() {
            eprintln!("{text}");
        }
        assert!(text.contains("more below"), "{text}");
        assert_eq!(
            click(&mut app, Click::Key(KeyCode::PageDown)),
            key(KeyCode::PageDown)
        );
        press(&mut app, KeyCode::PageDown);
        assert!(app.card >= 6, "page down moves two card rows");
        let text = screen_sized(&mut app, 200, 34);
        assert!(text.contains("more above"));

        // Long tables hint the same way.
        let mut list = overview();
        let mut rows = page();
        let items: Vec<Value> = (0..30)
            .map(|i| {
                item(
                    &format!("k{i}"),
                    &format!("App {i}"),
                    "device_app",
                    "installed",
                    "Installed",
                )
            })
            .collect();
        rows["items"] = json!(items);
        list.loaded(rows);
        let text = screen_sized(&mut list, 200, 30);
        assert!(text.contains("more below"));
        press(&mut list, KeyCode::PageDown);
        assert_eq!(list.selection.selected(), Some(6));
    }

    /// Every size a person might run in, from the smallest we support to a huge window.
    const SIZES: [(u16, u16); 9] = [
        (80, 24),
        (81, 25),
        (100, 30),
        (118, 40),
        (119, 41),
        (140, 50),
        (200, 60),
        (300, 80),
        (60, 20), // below the minimum: must show the "too small" notice, never panic
    ];

    #[test]
    fn no_page_or_dialog_panics_at_any_window_size() {
        let events = json!({"total":1,"total_pages":1,"snapshot":5,"sources":[{"connector_id":"c","label":"Proxy"}],
            "items":[{"observation_id":"o","observed_at":"2026-11-18T09:15:00Z","kind":"http_metadata","connector":{"instance_id":"c","connector_type":"x_v1"}}],"findings":[]});
        let data: Vec<(Tab, Value)> = vec![
            (
                Tab::Dashboard,
                json!({"inventory":{"total":3},"overview":{},"connectors":{"items":[]},"errors":[]}),
            ),
            (Tab::Inventory, page()),
            (Tab::Events, events),
            (
                Tab::Connectors,
                json!({"items":[{"connector_instance_id":"a","friendly_name":"Okta","health":"error","connector_type":"okta_oauth_v1"}],"jobs":[]}),
            ),
            (
                Tab::Providers,
                json!([{"provider_id":"p","name":"OpenAI","category":"direct_provider","sanctioned":true}]),
            ),
            (
                Tab::Models,
                json!([{"model_id":"m","name":"gpt","provider_names":["a","b","c"],"capabilities":["coding"]}]),
            ),
            (
                Tab::Mcp,
                json!({"items":[{"server_key":"s","name":"srv","tools":[{"name":"t"}]}]}),
            ),
            (
                Tab::Users,
                json!({"users":[{"email":"a@b.c","role":"admin"}],"invitations":[{"email":"i@b.c","role":"member"}]}),
            ),
            (
                Tab::Audit,
                json!({"items":[{"audit_id":"abc","action":"x.y","actor":"a","entity_type":"t","entity_id":"e","at":"2026-11-02T09:30:00Z","detail":{}}]}),
            ),
        ];
        for (width, height) in SIZES {
            for open in [true, false] {
                for (tab, value) in &data {
                    // Loaded, and not loaded yet; with the sidebar open and collapsed.
                    for loaded in [true, false] {
                        let mut app = App {
                            tab: *tab,
                            sidebar: Some(open),
                            who: admin(),
                            ..App::default()
                        };
                        if loaded {
                            app.loaded(value.clone());
                        }
                        screen_sized(&mut app, width, height);
                        // Overlays on top of the page.
                        app.filters_open = true;
                        screen_sized(&mut app, width, height);
                        app.filters_open = false;
                        app.help = true;
                        screen_sized(&mut app, width, height);
                        app.help = false;
                        app.confirm = Some(Change {
                            after: Vec::new(),
                            delete: false,
                            label: "Allow it?".into(),
                            path: "/x".into(),
                            body: None,
                        });
                        screen_sized(&mut app, width, height);
                        app.confirm = None;
                        app.input = Some(Input::Filter("alice".into()));
                        screen_sized(&mut app, width, height);
                        app.input = None;
                        if loaded && !app.rows.is_empty() {
                            app.detail = Some(Detail {
                                key: "k".into(),
                                row: app.rows[0].clone(),
                                data: None,
                                raw: false,
                                scroll: 3,
                                last: u16::MAX,
                            });
                            screen_sized(&mut app, width, height);
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn every_connector_setup_form_renders_and_scrolls_at_any_size() {
        for index in 0..pages::CATALOG.items.len() {
            for (width, height) in SIZES {
                let mut app = App {
                    tab: Tab::Connectors,
                    setup: Some(connect::Setup::new(index, None, None)),
                    ..App::default()
                };
                // Walk the focus through every control so each scroll position is drawn.
                let controls = app.setup.as_ref().unwrap().controls().len();
                for focus in 0..controls {
                    app.setup.as_mut().unwrap().focus = focus;
                    app.setup.as_mut().unwrap().show_access = focus % 2 == 0;
                    screen_sized(&mut app, width, height);
                }
            }
        }
    }

    #[test]
    fn untrusted_text_cannot_break_the_layout_or_the_terminal() {
        let nasty = "evil\u{1b}[31m\u{202e}name\u{0}\u{7}日本語😀".repeat(40);
        let mut app = overview();
        let mut p = page();
        p["items"] = json!([item("k", &nasty, "device_app", "installed", &nasty)]);
        p["items"][0]["identity"]["summary"]["label"] = json!(nasty);
        app.loaded(p);
        for (w, h) in SIZES {
            let text = screen_sized(&mut app, w, h);
            assert!(
                !text.contains('\u{1b}') && !text.contains('\u{202e}') && !text.contains('\u{7}')
            );
        }
    }

    #[test]
    fn a_long_error_in_the_footer_wraps_instead_of_being_cut_off() {
        let message = "The dashboard could not load: Nothing is listening at https://localhost:2999 \
            (connection refused). Check the host and port in --url, and that Tally is running. \
            Showing the last successful response, if any.";
        assert_eq!(footer_note_rows("Loading…", 100), 1);
        assert_eq!(footer_note_rows(message, 130), 2);
        assert_eq!(footer_note_rows(message, 100), 3);
        assert_eq!(
            footer_note_rows(&"word ".repeat(500), 40),
            3,
            "capped at three rows"
        );
        let mut app = overview();
        app.message = message.into();
        let text = screen_sized(&mut app, 110, 40);
        for part in [
            "(connection refused).",
            "Check the host and port in --url",
            "running. Showing the last successful",
        ] {
            assert!(text.contains(part), "{part:?} must stay on screen: {text}");
        }
    }

    fn events_page(provider: &Value, model: &Value) -> Value {
        json!({"total":1,"total_pages":1,"snapshot":5,
            "sources":[{"connector_id":"c-1","label":"Corporate proxy"}],
            "items":[{"observation_id":"o-1","observed_at":"2026-11-18T09:15:00Z","received_at":"2026-11-18T09:15:02Z","kind":"http_metadata",
                "actor":{"identity":{"email":"ada@example.com"},"hostname":"mbp-ada","source_ip":"10.0.0.7"},
                "destination":{"host":"api.openai.com","port":443},
                "outcome":{"action":"allowed","result":"success"},
                "connector":{"instance_id":"c-1","connector_type":"generic_proxy_v1"}}],
            "findings":[{"observation_id":"o-1","finding_id":"f-1","evidence_kind":"ai_usage","status":"unsanctioned","provider":provider,"model":model}]})
    }

    #[test]
    fn registry_rows_have_a_switch_that_flips_the_decision() {
        let mut app = App {
            tab: Tab::Providers,
            ..App::default()
        };
        app.loaded(json!([
            {"provider_id":"a","name":"OpenAI","category":"direct_provider","sanctioned":true},
            {"provider_id":"b","name":"Anthropic","category":"direct_provider","sanctioned":null}
        ]));
        let text = screen(&mut app);
        for glyph in ["✕", "⚑", "✓"] {
            assert!(
                text.contains(glyph),
                "the three-way switch shows {glyph}\n{text}"
            );
        }
        assert!(
            text.contains("Sanctioned") && text.contains("Awaiting decision"),
            "{text}"
        );
        // A click on a row's switch asks, like Space and Enter, and never changes anything itself.
        assert_eq!(click(&mut app, Click::Toggle(0)), key(KeyCode::Char(' ')));
        assert_eq!(press(&mut app, KeyCode::Char(' ')), Fetch::None);
        let change = app.confirm.take().expect("a confirmation first");
        assert_eq!(change.path, "/api/v1/tally/registry/sanctions");
        assert_eq!(
            change.body.unwrap(),
            json!({"provider_ids":["a"],"model_ids":[],"sanctioned":false}),
            "a sanctioned provider is switched off"
        );
        assert_eq!(click(&mut app, Click::Toggle(1)), key(KeyCode::Char(' ')));
        assert_eq!(app.selected().unwrap().key, "b");
        assert_eq!(
            press(&mut app, KeyCode::Enter),
            Fetch::None,
            "Enter flips too"
        );
        assert!(app.detail.is_none(), "no raw JSON drawer");
        assert_eq!(
            app.confirm.take().unwrap().body.unwrap(),
            json!({"provider_ids":["b"],"model_ids":[],"sanctioned":true}),
            "an undecided provider is switched on"
        );
    }

    #[test]
    fn mcp_flags_follow_the_web_servers_with_a_decision_only_and_admins_only() {
        let mut app = App {
            tab: Tab::Mcp,
            who: admin(),
            ..App::default()
        };
        app.loaded(json!({"items":[
            {"server_key":"gh","name":"GitHub","decision":{"sanctioned":true,"server_sanctioned":true},
             "tools":[{"name":"read","decision":{"sanctioned":true,"tool_override":null}}]},
            {"server_key":"sl","name":"Slack","decision":{"sanctioned":null,"server_sanctioned":null},"tools":[]}
        ]}));
        screen(&mut app);
        // A server with its own decision: ⚑ clears it.
        app.selection.select(Some(0));
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(
            app.confirm.take().expect("a confirmation").body.unwrap(),
            json!({"server_keys":["gh"],"tool_name":null,"sanctioned":null})
        );
        // A tool has no flag, and an undecided server has nothing to clear.
        app.selection.select(Some(1));
        press(&mut app, KeyCode::Char('f'));
        assert!(
            app.confirm.is_none() && app.message.starts_with("A tool has no flag"),
            "{}",
            app.message
        );
        app.selection.select(Some(2));
        press(&mut app, KeyCode::Char('f'));
        assert!(
            app.confirm.is_none() && app.message.starts_with("Not decided yet"),
            "{}",
            app.message
        );
        // Members see MCP decisions but do not make them.
        app.who = Who::default();
        app.selection.select(Some(0));
        press(&mut app, KeyCode::Char('d'));
        assert!(
            app.confirm.is_none() && app.message.starts_with("Only administrators"),
            "{}",
            app.message
        );
    }

    #[test]
    fn a_switch_segment_lights_up_under_the_pointer() {
        let mut app = App {
            tab: Tab::Providers,
            ..App::default()
        };
        app.loaded(json!([
            {"provider_id":"a","name":"OpenAI","category":"direct_provider","sanctioned":true}
        ]));
        let bg = |app: &mut App, at: (u16, u16)| {
            let mut terminal =
                ratatui::Terminal::new(ratatui::backend::TestBackend::new(220, 48)).unwrap();
            terminal.draw(|frame| render(frame, app, false)).unwrap();
            terminal.backend().buffer()[at].bg
        };
        screen(&mut app);
        let flag = target(&app, Click::Decide(0, 'f'));
        let plain = bg(&mut app, flag);
        app.mouse = Some(flag);
        assert_ne!(bg(&mut app, flag), plain, "the ⚑ under the pointer is lit");
    }

    #[test]
    fn the_selected_rows_switch_keeps_its_colours_under_the_highlight() {
        let mut app = App {
            tab: Tab::Providers,
            ..App::default()
        };
        app.loaded(json!([
            {"provider_id":"a","name":"OpenAI","category":"direct_provider","sanctioned":true},
            {"provider_id":"c","name":"Cohere","category":"direct_provider","sanctioned":false}
        ]));
        // The background behind a row's filled segment.
        let colours = |app: &mut App, name: &str, glyph: &str| {
            let mut terminal =
                ratatui::Terminal::new(ratatui::backend::TestBackend::new(220, 48)).unwrap();
            terminal.draw(|frame| render(frame, app, false)).unwrap();
            let buffer = terminal.backend().buffer();
            let row = |y| (0..buffer.area.width).map(move |x| &buffer[(x, y)]);
            let y = (0..buffer.area.height)
                .find(|&y| {
                    row(y)
                        .map(ratatui::buffer::Cell::symbol)
                        .collect::<String>()
                        .contains(name)
                })
                .expect("the row is drawn");
            row(y).find(|c| c.symbol() == glyph).expect("the switch").bg
        };
        for (index, name, glyph) in [(0, "OpenAI", "✓"), (1, "Cohere", "✕")] {
            app.selection.select(Some(1 - index));
            let filled = colours(&mut app, name, glyph);
            app.selection.select(Some(index));
            let selected = colours(&mut app, name, glyph);
            assert_eq!(
                selected, filled,
                "{name}'s {glyph} stays filled when selected"
            );
        }
    }

    #[test]
    fn the_three_way_switch_decides_by_segment_and_space_steps_to_the_next() {
        let mut app = App {
            tab: Tab::Providers,
            ..App::default()
        };
        app.loaded(json!([
            {"provider_id":"a","name":"OpenAI","category":"direct_provider","sanctioned":true},
            {"provider_id":"b","name":"Anthropic","category":"direct_provider","sanctioned":null},
            {"provider_id":"c","name":"Cohere","category":"direct_provider","sanctioned":false}
        ]));
        screen(&mut app);
        let body = |app: &mut App| {
            app.confirm
                .take()
                .expect("a confirmation first")
                .body
                .unwrap()
        };
        // A segment decides that way, and choosing the one already on changes nothing.
        click(&mut app, Click::Decide(0, 'd'));
        assert_eq!(
            body(&mut app),
            json!({"provider_ids":["a"],"model_ids":[],"sanctioned":false})
        );
        click(&mut app, Click::Decide(0, 'a'));
        assert!(app.confirm.is_none(), "✓ is already on");
        click(&mut app, Click::Decide(1, 'f'));
        assert!(app.confirm.is_none(), "awaiting is already on");
        click(&mut app, Click::Decide(1, 'd'));
        assert_eq!(
            body(&mut app),
            json!({"provider_ids":["b"],"model_ids":[],"sanctioned":false})
        );
        // Space steps ✕ to the flag, the flag to ✓, ✓ back to ✕.
        click(&mut app, Click::Toggle(2));
        assert_eq!(press(&mut app, KeyCode::Char(' ')), Fetch::None);
        assert_eq!(
            body(&mut app),
            json!({"provider_ids":["c"],"model_ids":[],"sanctioned":null})
        );
        click(&mut app, Click::Toggle(1));
        press(&mut app, KeyCode::Char(' '));
        assert_eq!(
            body(&mut app),
            json!({"provider_ids":["b"],"model_ids":[],"sanctioned":true})
        );
    }

    #[test]
    fn a_provider_returns_to_awaiting_with_f_or_c_and_shows_when_tally_decided() {
        let mut app = App {
            tab: Tab::Providers,
            ..App::default()
        };
        app.loaded(json!([
            {"provider_id":"a","name":"OpenAI","category":"direct_provider","sanctioned":true,"sanction_default":true},
            {"provider_id":"b","name":"Anthropic","category":"direct_provider","sanctioned":false,"sanction_default":false}
        ]));
        let text = screen(&mut app);
        assert!(
            text.contains("Sanctioned ?"),
            "Tally's own decision has a ?\n{text}"
        );
        assert!(
            !text.contains("Unsanctioned ?"),
            "a person's decision has none\n{text}"
        );
        for key in ['f', 'c'] {
            let change = app
                .change(key)
                .expect("a registry row can go back to awaiting");
            assert_eq!(change.path, "/api/v1/tally/registry/sanctions");
            assert_eq!(
                change.body.unwrap(),
                json!({"provider_ids":["a"],"model_ids":[],"sanctioned":null})
            );
            assert!(
                change.label.starts_with("Return to Awaiting decision"),
                "{}",
                change.label
            );
        }
    }

    #[test]
    fn an_event_row_switches_its_provider_and_model_and_opens_a_readable_drawer() {
        let mut app = App {
            tab: Tab::Events,
            ..App::default()
        };
        app.loaded(events_page(
            &json!({"id":"p-1","name":"OpenAI","key":"openai","sanctioned":false}),
            &json!({"id":"m-1","name":"gpt-5","key":"gpt-5","sanctioned":null}),
        ));
        let text = screen(&mut app);
        assert!(text.contains("Space: next"), "{text}");
        click(&mut app, Click::Toggle(0));
        assert_eq!(press(&mut app, KeyCode::Char(' ')), Fetch::None);
        let change = app.confirm.take().expect("a confirmation first");
        assert_eq!(change.label, "Sanction provider OpenAI and model gpt-5?");
        assert_eq!(
            change.body.unwrap(),
            json!({"provider_ids":["p-1"],"model_ids":["m-1"],"sanctioned":true})
        );
        // The drawer reads like the web's: sections, not JSON.
        press(&mut app, KeyCode::Enter);
        let text = screen(&mut app);
        for expected in [
            "OpenAI · gpt-5",
            "Summary",
            "Authorization",
            "OpenAI is marked unsanctioned in AI Registry.",
            "Person & endpoint",
            "ada@example.com",
            "AI service & destination",
            "api.openai.com",
            "Decision",
            " ✕  ⚑  ✓ ",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        assert!(
            !text.contains("\"observation\""),
            "no JSON by default\n{text}"
        );
        app.detail.as_mut().unwrap().scroll = 24;
        let text = screen(&mut app);
        for expected in [
            "Activity & evidence",
            "Source action",
            "Allowed",
            "Source references",
            "Event ID",
            "o-1",
        ] {
            assert!(
                text.contains(expected),
                "missing {expected:?} when scrolled\n{text}"
            );
        }
        // Scrolling stops at the last line, and one step up moves at once: no empty space past the end.
        for _ in 0..300 {
            press(&mut app, KeyCode::Down);
            screen(&mut app);
        }
        let last = app.detail.as_ref().unwrap().last;
        assert!(last < 300, "the drawer has an end: {last}");
        assert_eq!(app.detail.as_ref().unwrap().scroll, last);
        assert!(screen(&mut app).contains("o-1"), "the end is in view");
        press(&mut app, KeyCode::Up);
        assert_eq!(app.detail.as_ref().unwrap().scroll, last - 1);
        app.detail.as_mut().unwrap().scroll = 0;
        screen(&mut app);
        // The drawer's buttons act like the keys.
        assert_eq!(
            click(&mut app, Click::Key(KeyCode::Char('a'))),
            key(KeyCode::Char('a'))
        );
        press(&mut app, KeyCode::Char('a'));
        assert!(app.confirm.take().is_some());
        // Only the choice that would change something is offered: already unsanctioned provider
        // and awaiting model → unsanction still changes the model, so both keys apply.
        assert!(app.change('d').is_some());
        press(&mut app, KeyCode::Char('x'));
        assert!(
            screen(&mut app).contains("\"observation\""),
            "x shows the raw record"
        );
    }

    #[test]
    fn events_without_a_registry_decision_have_no_switch() {
        let mut app = App {
            tab: Tab::Events,
            ..App::default()
        };
        app.loaded(json!({"total":1,"total_pages":1,"sources":[],
            "items":[{"observation_id":"o-2","observed_at":"2026-11-18T09:15:00Z","kind":"software_inventory",
                "software":{"name":"Cursor","version":"1.2","publisher":"Anysphere"},"connector":{"instance_id":"c-1","connector_type":"jamf_v1"}}],
            "findings":[]}));
        let text = screen(&mut app);
        assert!(!text.contains("Space: next"), "{text}");
        assert_eq!(press(&mut app, KeyCode::Char(' ')), Fetch::None);
        assert!(app.confirm.is_none());
        press(&mut app, KeyCode::Enter);
        let text = screen(&mut app);
        assert!(
            text.contains("Installed software") && text.contains("Anysphere"),
            "{text}"
        );
        assert!(
            !text.contains("Undecided"),
            "no decision bar for neutral evidence\n{text}"
        );
    }

    #[test]
    fn a_flagged_item_waits_for_a_decision_and_deciding_it_clears_the_flag() {
        let mut flagged = item("gemini", "Gemini", "apps", "installed", "Installed");
        flagged["review"] = json!({"sanctioned":true,"flagged":true,"status":"authorization_queue","decidable":true});
        let mut app = overview();
        app.loaded(json!({"total":1,"items":[flagged.clone()],"facets":{}}));
        let text = screen(&mut app);
        // Just the switch, its flag segment on, as on the web: no extra Flagged line.
        assert!(text.contains("Awaiting decision"), "{text}");
        assert!(!text.contains("Flagged"), "{text}");
        // The drawer: sanctioned today, so the choice offered is to unsanction; it also clears the flag.
        assert_eq!(
            press(&mut app, KeyCode::Enter),
            Fetch::Detail("gemini".into())
        );
        let record = json!({"id":"record-1","detail":{"kind":"provider","name":"Google"},"registry_id":"provider-google","flagged":true});
        app.detail.as_mut().unwrap().data = Some(json!({
            "item": flagged, "evidence":[], "records":[record], "related_items":[],
            "creator":{"reported":false,"label":"Not reported"}, "timeline":{"notes":[]}
        }));
        let text = screen(&mut app);
        assert!(
            text.contains("Awaiting decision: flagged for review, currently Sanctioned"),
            "{text}"
        );
        // The drawer has the same switch and the web's note, not a separate flag button.
        assert!(
            text.contains("⚑ Awaiting decision  ✓ Sanctioned   Flagged: choose ✕ or ✓ to decide."),
            "{text}"
        );
        assert!(!text.contains("Flagged · remove"), "{text}");
        press(&mut app, KeyCode::Char('f'));
        assert!(
            app.confirm.is_none(),
            "a flagged item already waits; ✕ or ✓ decides it"
        );
        press(&mut app, KeyCode::Char('d'));
        assert!(
            app.instant,
            "a switch decision is sent at once, as on the web"
        );
        let change = app.confirm.take().expect("a change");
        assert_eq!(change.body.unwrap()["sanctioned"], false);
        let (path, body) = change
            .after
            .first()
            .cloned()
            .expect("the flag is cleared once it is decided");
        assert_eq!(path, "/api/v1/tally/registry/estate-reviews");
        assert_eq!(body["action"], "clear_flag");
    }

    #[test]
    fn an_inventory_switch_decides_without_opening_the_item() {
        let mut app = overview();
        app.loaded(page());
        let text = screen(&mut app);
        assert!(
            text.contains("DECISION") && text.contains("Awaiting decision"),
            "{text}"
        );
        click(&mut app, Click::Toggle(0));
        // The item's records load quietly and the decision is saved: the item does not open.
        assert_eq!(
            press(&mut app, KeyCode::Char(' ')),
            Fetch::Records("claude".into())
        );
        assert_eq!(app.toggle_after, Some('a'));
        assert!(app.detail.is_none(), "the list stays in view");
    }

    #[test]
    fn the_last_sidebar_button_switches_between_light_and_dark() {
        let row = |text: &str, needle: &str| text.lines().position(|l| l.contains(needle));
        crate::logo::reset_theme();
        let mut app = overview();
        let dark = screen(&mut app);
        let (sign_out, theme) = (row(&dark, "Sign out"), row(&dark, "Light mode"));
        assert!(
            sign_out.is_some() && theme > sign_out,
            "Light mode comes last in the sidebar:\n{dark}"
        );
        assert_eq!(
            click(&mut app, Click::Key(KeyCode::Char('T'))),
            key(KeyCode::Char('T')),
            "the button is clickable"
        );
        press(&mut app, KeyCode::Char('T'));
        assert_eq!(app.message, "__sidebar__", "a redraw, not a request");
        let light = screen(&mut app);
        assert!(light.contains("Dark mode") && !light.contains("Light mode"));
        press(&mut app, KeyCode::Char('T'));
        assert!(screen(&mut app).contains("Light mode"));
        crate::logo::reset_theme();
    }
}
