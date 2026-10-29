use std::{io::IsTerminal, time::Duration};

use anyhow::{Result, ensure};
use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures_util::StreamExt;
use ratatui::{
    Frame,
    layout::{Constraint, Layout, Rect},
    style::{Color, Style, Stylize},
    text::{Line, Span, Text},
    widgets::{Block, Borders, Clear, Paragraph, Row as TableRow, Table, TableState, Tabs, Wrap},
};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use crate::{
    client::{Api, terminal_text},
    model::{self, Row, Tab, Tone},
};

const WINDOWS: [u16; 3] = [30, 7, 90];

#[derive(Debug)]
enum Input {
    Filter(String),
    Export(String),
}
#[derive(Debug)]
struct Change {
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
        }
    }
}

impl App {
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
        self.history = None;
        self.detail = None;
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
        self.rows = model::rows(self.tab, &self.data, self.history.is_some());
        // Inventory and events search on the server; the other lists filter the page shown.
        if !matches!(self.tab, Tab::Events | Tab::Inventory | Tab::Dashboard)
            || self.history.is_some()
        {
            let query = self.filter.to_lowercase();
            self.rows.retain(|r| {
                format!("{} {} {} {}", r.key, r.title, r.kind, r.state)
                    .to_lowercase()
                    .contains(&query)
            });
        }
        let index = selected
            .and_then(|key| self.rows.iter().position(|r| r.key == key))
            .unwrap_or(0);
        self.selection.select(Some(index));
        self.last_refresh = chrono::Utc::now().format("%H:%M:%S UTC").to_string();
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
                    ("surface", self.surface.as_ref()),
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
    fn facet_label(&self, facet: &str, value: Option<&String>) -> String {
        value.map_or_else(
            || "all".into(),
            |v| {
                self.data["facets"][facet]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .find(|f| f["value"] == v.as_str())
                    .and_then(|f| f["label"].as_str())
                    .unwrap_or(v)
                    .to_owned()
            },
        )
    }
    /// The primary inventory record of the opened item, with its governance enrichment.
    fn primary_record(&self) -> Option<&Value> {
        let data = self.detail.as_ref()?.data.as_ref()?;
        let id = data["item"]["ai_ids"][0].as_str()?;
        data["records"].as_array()?.iter().find(|r| r["id"] == id)
    }
    fn item_change(&self, key: char) -> Option<Change> {
        let record = self.primary_record()?;
        let detail = self.detail.as_ref()?;
        let action = match key {
            'a' => "sanction",
            'd' => "unsanction",
            'f' if record["flagged"] == true => "clear_flag",
            'f' => "flag",
            _ => return None,
        };
        let (path, body) = model::review_change(record, action)?;
        Some(Change {
            label: format!(
                "{} {}?",
                match action {
                    "sanction" => "Sanction",
                    "unsanction" => "Mark unsanctioned",
                    "flag" => "Flag for review:",
                    _ => "Remove the review flag from",
                },
                detail.row.title
            ),
            path,
            body: Some(body),
        })
    }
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
                    label: format!("Queue sync for {}?", row.title),
                    path: format!("/api/v1/tally/connectors/{}/sync", row.key),
                    body: None,
                }),
                'p' => {
                    let paused = row.detail["job"]["status"] != "paused";
                    Some(Change {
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
        if !['a', 'd', 'c'].contains(&key) {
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
                _ => "Clear decision for",
            },
            row.title
        );
        if self.tab == Tab::Mcp && row.detail["host_governance"] == "gate" {
            return sanctioned.map(|allowed| Change {
                label,
                path: "/api/v1/tally/registry/mcp".into(),
                body: Some(json!({"scope":"tool","server":row.detail["server_key"],"tool":row.detail["tool_name"],"operation":null,"sanctioned":allowed})),
            });
        }
        match self.tab {
            Tab::Providers | Tab::Models if sanctioned.is_some() => Some(Change {
                label,
                path: "/api/v1/tally/registry/sanctions".into(),
                body: Some(
                    json!({"provider_ids":if self.tab==Tab::Providers{vec![&row.key]}else{vec![]},"model_ids":if self.tab==Tab::Models{vec![&row.key]}else{vec![]},"sanctioned":sanctioned}),
                ),
            }),
            Tab::Mcp => Some(Change {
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
    Mutation,
}
#[derive(Debug)]
struct Pending {
    task: JoinHandle<Result<Value>>,
    kind: Kind,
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
    let mut part = |name: &str, value: Result<Value>| {
        value.unwrap_or_else(|error| {
            errors.push(format!("{name}: {error}"));
            Value::Null
        })
    };
    let overview = part("summary", overview);
    let inventory = part("AI inventory", inventory);
    let connectors = part("sources", connectors);
    ensure!(
        !(overview.is_null() && inventory.is_null() && connectors.is_null()),
        "The dashboard could not load: {}",
        errors.join("; ")
    );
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

pub(crate) async fn run(api: Api, refresh_seconds: u64) -> Result<()> {
    ensure!(
        std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
        "The TUI requires a terminal. Use CLI commands for JSON output."
    );
    let mut terminal = ratatui::init();
    let result = event_loop(&mut terminal, api, refresh_seconds).await;
    ratatui::restore();
    result
}

/// What a key press asks the event loop to fetch next.
#[derive(Debug, PartialEq, Eq)]
enum Fetch {
    None,
    List,
    Detail(String),
}

#[allow(clippy::too_many_lines)]
async fn event_loop(
    terminal: &mut ratatui::DefaultTerminal,
    api: Api,
    refresh_seconds: u64,
) -> Result<()> {
    let mut app = App::default();
    let mut pending = Some(load(&api, &app));
    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(100));
    let mut next_refresh = tokio::time::Instant::now() + Duration::from_secs(refresh_seconds);
    loop {
        terminal.draw(|frame| render(frame, &mut app, pending.is_some()))?;
        tokio::select! {
            event=events.next()=>{
                let Some(event)=event else{break;};
                let Event::Key(key)=event? else{continue;};
                if key.kind!=KeyEventKind::Press{continue;}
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
                        let api=api.clone();pending=Some(Pending{kind:Kind::Mutation,task:tokio::spawn(async move{api.post(&change.path,change.body.as_ref()).await})});app.message="Submitting change…".into();
                    }else{app.message="No change submitted".into();}
                    continue;
                }
                if app.help{app.help=false;continue;}
                let fetch=handle_key(&mut app,key,pending.as_ref().is_some_and(|p|p.kind==Kind::Mutation));
                if app.message=="__quit__"{break;}
                replace(&api,&app,&mut pending,&fetch);
            }
            _=tick.tick()=>{
                if pending.as_ref().is_some_and(|p|p.task.is_finished()){
                    let finished=pending.take().expect("pending task");
                    match (finished.kind, finished.task.await?){
                        (Kind::Mutation, Ok(_))=>{
                            app.message="Change accepted by the server".into();
                            pending=Some(match &app.detail{Some(d) if d.data.is_some()=>load_detail(&api,&d.key,app.window),_=>load(&api,&app)});
                        }
                        (Kind::Detail, Ok(data))=>{if let Some(detail)=app.detail.as_mut(){detail.data=Some(data);}app.message.clear();}
                        (_, Ok(data))=>{app.loaded(data);if app.message=="Loading…"{app.message.clear();}}
                        (_, Err(error))=>{app.message=format!("{error}. Showing the last successful response, if any.");}
                    }
                    next_refresh=tokio::time::Instant::now()+Duration::from_secs(refresh_seconds);
                }
                if pending.is_none() && app.input.is_none() && app.confirm.is_none() && app.detail.is_none() && tokio::time::Instant::now()>=next_refresh{
                    pending=Some(load(&api,&app));next_refresh=tokio::time::Instant::now()+Duration::from_secs(refresh_seconds);
                }
            }
        }
    }
    if let Some(pending) = pending {
        pending.task.abort();
    }
    Ok(())
}

fn replace(api: &Api, app: &App, pending: &mut Option<Pending>, fetch: &Fetch) {
    if *fetch == Fetch::None || pending.as_ref().is_some_and(|p| p.kind == Kind::Mutation) {
        return;
    }
    if let Some(old) = pending.take() {
        old.task.abort();
    }
    *pending = Some(match fetch {
        Fetch::Detail(key) => load_detail(api, key, app.window),
        _ => load(api, app),
    });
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
    // Number keys jump to a section from anywhere.
    if let KeyCode::Char(c @ '1'..='6') = key.code {
        let (_, tab) = Tab::SECTIONS[(c as usize) - ('1' as usize)];
        app.switch(tab);
        return Fetch::List;
    }
    if let Some(detail) = app.detail.as_mut() {
        match key.code {
            KeyCode::Esc | KeyCode::Backspace | KeyCode::Left | KeyCode::Char('h') => {
                app.detail = None;
                app.message.clear();
            }
            KeyCode::Down | KeyCode::Char('j') => detail.scroll = detail.scroll.saturating_add(1),
            KeyCode::Up | KeyCode::Char('k') => detail.scroll = detail.scroll.saturating_sub(1),
            KeyCode::PageDown | KeyCode::Char(' ') => {
                detail.scroll = detail.scroll.saturating_add(10);
            }
            KeyCode::PageUp => detail.scroll = detail.scroll.saturating_sub(10),
            KeyCode::Char('x') => {
                detail.raw = !detail.raw;
                detail.scroll = 0;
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
            KeyCode::Char(c) => {
                app.confirm = app.change(c);
                if app.confirm.is_none() && matches!(c, 'a' | 'd') {
                    app.message = "No sanction decision applies to this item here. Neutral inventory can be flagged with f.".into();
                }
            }
            _ => {}
        }
        return Fetch::None;
    }
    match key.code {
        KeyCode::Char('q') => app.message = "__quit__".into(),
        KeyCode::Tab | KeyCode::BackTab => {
            let section = app.tab.section();
            let next = if key.code == KeyCode::Tab {
                (section + 1) % Tab::SECTIONS.len()
            } else {
                (section + Tab::SECTIONS.len() - 1) % Tab::SECTIONS.len()
            };
            app.switch(Tab::SECTIONS[next].1);
            return Fetch::List;
        }
        KeyCode::Char('[' | ']') if app.tab.section() == 5 => {
            let index = Tab::REGISTRY
                .iter()
                .position(|t| *t == app.tab)
                .unwrap_or(0);
            let next = if key.code == KeyCode::Char(']') {
                (index + 1) % 3
            } else {
                (index + 2) % 3
            };
            app.switch(Tab::REGISTRY[next]);
            return Fetch::List;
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
            app.surface = app.cycle("surface", app.surface.as_ref());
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
            if app.history.is_some() || matches!(app.tab, Tab::Inventory | Tab::Mcp) {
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
        Tone::Text => Style::new(),
        Tone::Muted => Style::new().fg(Color::DarkGray),
        Tone::Warn => Style::new().yellow(),
    }
}

fn safe(value: &str) -> String {
    terminal_text(value, 1024)
}

fn bar(count: u64, max: u64, width: usize) -> String {
    let filled = (count * width as u64).checked_div(max).map_or(0, |n| {
        usize::try_from(n)
            .unwrap_or(width)
            .max(usize::from(count > 0))
    });
    format!(
        "{}{}",
        "█".repeat(filled),
        "·".repeat(width.saturating_sub(filled))
    )
}

/// Inventory decisions: only items that take a decision are sanctioned, unsanctioned or queued.
fn decision_line(inventory: &Value) -> Line<'static> {
    let count = |value: &str| {
        inventory["facets"]["review"]
            .as_array()
            .and_then(|facets| facets.iter().find(|f| f["value"] == value))
            .and_then(|f| f["count"].as_u64())
            .map_or_else(|| "—".into(), |v| v.to_string())
    };
    Line::from(vec![
        Span::styled(count("unsanctioned"), Style::new().red().bold()),
        Span::raw(" unsanctioned · "),
        Span::styled(count("authorization_queue"), Style::new().yellow().bold()),
        Span::raw(" awaiting decision · "),
        Span::styled(count("sanctioned"), Style::new().green()),
        Span::raw(" sanctioned"),
    ])
}

fn facet_lines(value: &Value, facet: &str) -> Vec<Line<'static>> {
    let facets: Vec<&Value> = value["facets"][facet]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|f| f["count"].as_u64().unwrap_or(0) > 0)
        .collect();
    let max = facets
        .iter()
        .filter_map(|f| f["count"].as_u64())
        .max()
        .unwrap_or(0);
    if facets.is_empty() {
        return vec![Line::from(Span::styled(
            "Nothing reported yet",
            tone(Tone::Muted),
        ))];
    }
    facets
        .iter()
        .map(|f| {
            let count = f["count"].as_u64().unwrap_or(0);
            Line::from(vec![
                Span::raw(format!(
                    "{:<23.23}",
                    safe(f["label"].as_str().unwrap_or_default())
                )),
                Span::styled(bar(count, max, 12), Style::new().cyan()),
                Span::raw(format!(" {count:>4}")),
            ])
        })
        .collect()
}

#[allow(clippy::too_many_lines)] // Panels of one summary screen.
fn render_dashboard(frame: &mut Frame, app: &mut App, area: Rect) {
    let data = &app.data;
    let inventory = &data["inventory"];
    let connectors = &data["connectors"];
    let overview = &data["overview"];
    let [top, middle, bottom] = Layout::vertical([
        Constraint::Length(11),
        Constraint::Length(5),
        Constraint::Min(5),
    ])
    .areas(area);
    let [ai, evidence, sources] = Layout::horizontal([
        Constraint::Percentage(36),
        Constraint::Percentage(36),
        Constraint::Percentage(28),
    ])
    .areas(top);

    let total = inventory["total"].as_u64();
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                total.map_or_else(|| "—".into(), |t| t.to_string()),
                Style::new().bold().cyan(),
            ),
            Span::raw(" AI items present or observed"),
        ]),
        decision_line(inventory),
    ];
    lines.extend(facet_lines(inventory, "surface"));
    frame.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(" AI inventory · 2 to explore ")),
        ai,
    );

    let mut lines = vec![
        Line::from(Span::styled(
            "Strongest evidence per item (last 30 days of activity)",
            tone(Tone::Muted),
        )),
        Line::raw(""),
    ];
    lines.extend(facet_lines(inventory, "evidence"));
    frame.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(" What the evidence shows ")),
        evidence,
    );

    let items: Vec<&Value> = connectors["items"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|c| c["sample"] != true)
        .collect();
    let paused: Vec<&str> = connectors["jobs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|j| j["status"] == "paused")
        .filter_map(|j| j["connector_instance_id"].as_str())
        .collect();
    let attention: Vec<String> = items
        .iter()
        .filter(|c| matches!(c["health"].as_str(), Some("error" | "delayed")))
        .map(|c| {
            format!(
                "! {} · {}",
                c["friendly_name"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .or(c["display_name"].as_str())
                    .unwrap_or("Source"),
                c["health"].as_str().unwrap_or_default()
            )
        })
        .collect();
    let healthy = items.iter().filter(|c| c["health"] == "healthy").count();
    let mut lines = vec![
        Line::from(vec![
            Span::styled(
                format!("{healthy}/{}", items.len()),
                Style::new().bold().cyan(),
            ),
            Span::raw(" sources healthy"),
        ]),
        Line::raw(format!(
            "{} paused · {} need attention",
            paused.len(),
            attention.len()
        )),
        Line::raw(""),
    ];
    if attention.is_empty() {
        lines.push(Line::from(Span::styled(
            "No source reports an error.",
            tone(Tone::Muted),
        )));
    }
    lines.extend(
        attention
            .iter()
            .take(5)
            .map(|a| Line::from(Span::styled(safe(a), tone(Tone::Warn)))),
    );
    frame.render_widget(
        Paragraph::new(lines).block(Block::bordered().title(" Sources · 3 to manage ")),
        sources,
    );

    let coverage: Vec<String> = items
        .iter()
        .filter_map(|c| {
            let id = &c["connector_instance_id"];
            let mut detail = json!({});
            for field in [
                "software_coverage",
                "oauth_coverage",
                "saas_inventory_coverage",
            ] {
                detail[field] = json!(
                    connectors[field]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter(|x| &x["connector_instance_id"] == id)
                        .collect::<Vec<_>>()
                );
            }
            model::coverage_summary(&detail, false).map(|s| {
                format!(
                    "{}: {s}",
                    c["friendly_name"]
                        .as_str()
                        .filter(|s| !s.is_empty())
                        .or(c["display_name"].as_str())
                        .unwrap_or("Source")
                )
            })
        })
        .collect();
    let review = |key: &str| {
        overview[key]
            .as_u64()
            .map_or_else(|| "—".into(), |v| v.to_string())
    };
    let mut lines = vec![Line::from(vec![
        Span::raw("Provider/model usage: "),
        Span::styled(review("unsanctioned"), Style::new().red().bold()),
        Span::raw(" unsanctioned · "),
        Span::styled(review("authorization_queue"), Style::new().yellow().bold()),
        Span::raw(" awaiting review · "),
        Span::raw(review("sanctioned")),
        Span::raw(" sanctioned   (5 Findings, 6 Registry)"),
    ])];
    lines.push(if coverage.is_empty() {
        Line::from(Span::styled(
            "Coverage: no incomplete, denied or stale collection reported.",
            tone(Tone::Muted),
        ))
    } else {
        Line::from(Span::styled(
            safe(&format!("Coverage gaps: {}", coverage.join(" | "))),
            tone(Tone::Warn),
        ))
    });
    for error in data["errors"].as_array().into_iter().flatten() {
        lines.push(Line::from(Span::styled(
            safe(&format!(
                "Unavailable — {}",
                error.as_str().unwrap_or_default()
            )),
            tone(Tone::Warn),
        )));
    }
    frame.render_widget(
        Paragraph::new(lines)
            .wrap(Wrap { trim: true })
            .block(Block::bordered().title(" Review and coverage ")),
        middle,
    );

    render_inventory_table(
        frame,
        app,
        bottom,
        " Most recent AI evidence · Enter to investigate · i for the full inventory ",
    );
}

fn render_inventory_table(frame: &mut Frame, app: &mut App, area: Rect, title: &str) {
    let rows = app.rows.iter().map(|row| {
        TableRow::new(
            [&row.title, &row.kind, &row.state, &row.identity, &row.seen]
                .map(|v| terminal_text(v, 256)),
        )
    });
    let empty = app.rows.is_empty();
    frame.render_stateful_widget(
        Table::new(rows, [Constraint::Percentage(18), Constraint::Percentage(28), Constraint::Percentage(16), Constraint::Percentage(28), Constraint::Percentage(10)])
            .header(TableRow::new(["AI", "Where", "Evidence", "Associated identity", "Last evidence"]).bold())
            .row_highlight_style(Style::new().bg(Color::DarkGray))
            .highlight_symbol("› ")
            .block(Block::bordered().title(safe(title)).title_bottom(if empty && !app.data.is_null() { " No AI matches this view. Connected sources report what they see; this is not proof that no AI is present. " } else { "" })),
        area,
        &mut app.selection,
    );
}

fn detail_text(detail: &Detail) -> Text<'static> {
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
    Text::from(
        model::item_lines(detail.data.as_ref().expect("loaded detail"))
            .into_iter()
            .map(|(style, line)| Line::from(Span::styled(safe(&line), tone(style))))
            .collect::<Vec<_>>(),
    )
}

#[allow(clippy::too_many_lines)]
fn render(frame: &mut Frame, app: &mut App, busy: bool) {
    let [header, body, footer] = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(1),
        Constraint::Length(3),
    ])
    .areas(frame.area());
    let sections = Tab::SECTIONS
        .iter()
        .enumerate()
        .map(|(i, (label, _))| format!("{} {label}", i + 1))
        .collect::<Vec<_>>();
    frame.render_widget(
        Tabs::new(sections)
            .select(app.tab.section())
            .highlight_style(Style::new().cyan().bold())
            .block(Block::bordered().title(format!(
                " Gödel Tally · refreshed {}{} ",
                app.last_refresh,
                if busy { " · loading" } else { "" }
            ))),
        header,
    );
    let mut crumbs = vec![app.tab.label().to_owned()];
    if app.tab.section() == 5 {
        crumbs = vec![
            "Registry".into(),
            Tab::REGISTRY
                .iter()
                .map(|t| {
                    if *t == app.tab {
                        format!("[{}]", t.label())
                    } else {
                        t.label().into()
                    }
                })
                .collect::<Vec<_>>()
                .join(" "),
        ];
    }
    if app.history.is_some() {
        crumbs.push("Run history".into());
    }
    if let Some(back) = &app.return_to {
        crumbs.insert(0, format!("{} (Esc returns)", back.title));
    }
    if let Some(detail) = &app.detail {
        crumbs.push(detail.row.title.clone());
        let title = format!(" {} ", crumbs.join(" › "));
        frame.render_widget(
            Paragraph::new(detail_text(detail))
                .wrap(Wrap { trim: false })
                .scroll((detail.scroll, 0))
                .block(Block::bordered().title(safe(&title))),
            body,
        );
    } else if app.tab == Tab::Dashboard {
        render_dashboard(frame, app, body);
    } else if app.tab == Tab::Inventory {
        let filters = format!(
            "{} of {} · search: {} · surface: {} · evidence: {} · decision: {} · activity: last {} days · page {}",
            app.rows.len(),
            app.data["total"]
                .as_u64()
                .map_or_else(|| "—".into(), |t| t.to_string()),
            if app.filter.is_empty() {
                "none"
            } else {
                &app.filter
            },
            app.facet_label("surface", app.surface.as_ref()),
            app.facet_label("evidence", app.evidence.as_ref()),
            app.facet_label("review", app.review.as_ref()),
            app.window,
            app.page
        );
        render_inventory_table(frame, app, body, &format!(" AI inventory · {filters} "));
    } else {
        let title = format!(
            " {} · page {} · {} ",
            crumbs.join(" › "),
            app.page,
            if app.tab == Tab::Events {
                format!(
                    "server search: {}",
                    if app.filter.is_empty() {
                        "none"
                    } else {
                        &app.filter
                    }
                )
            } else {
                format!(
                    "filter: {}",
                    if app.filter.is_empty() {
                        "none"
                    } else {
                        &app.filter
                    }
                )
            }
        );
        let rows = app.rows.iter().map(|row| {
            TableRow::new(
                [&row.title, &row.kind, &row.state, &row.seen].map(|v| terminal_text(v, 256)),
            )
        });
        let header = match app.tab {
            Tab::Connectors if app.history.is_none() => {
                ["Source", "Coverage / type", "Health", "Last success"]
            }
            Tab::Events => ["Evidence", "Kind", "Reported", "Observed"],
            _ => ["Name", "Type", "State", "Last seen"],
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
            .row_highlight_style(Style::new().bg(Color::DarkGray))
            .highlight_symbol("› ")
            .block(Block::bordered().title(safe(&title))),
            body,
            &mut app.selection,
        );
    }
    let hints = if app.detail.as_ref().is_some_and(|d| d.data.is_some()) {
        "Esc back · ↑↓/Space scroll · o show source event · a/d sanction · f flag · x raw JSON · r reload · e export"
    } else if app.detail.is_some() {
        "Esc back · ↑↓ scroll · x toggle · e export"
    } else {
        match app.tab {
            Tab::Dashboard => {
                "1–6 sections · ↑↓ select · Enter investigate · i inventory · r refresh · ? help · q quit"
            }
            Tab::Inventory => {
                "/ search · f surface · v evidence · w window · x clear · Enter investigate · n/b page · ? help"
            }
            Tab::Connectors if app.history.is_none() => {
                "Enter details · s sync · p pause/resume · h run history · / filter · ? help"
            }
            Tab::Events => "/ search server · Enter evidence · n/b page · Esc back · ? help",
            Tab::Providers | Tab::Models | Tab::Mcp => {
                "[ ] switch registry · a sanction · d unsanction · c clear (MCP) · / filter · ? help"
            }
            _ => "Enter details · / filter · n/b page · r refresh · ? help · q quit",
        }
    };
    let footer_text = if app.message.is_empty() {
        hints.to_owned()
    } else {
        app.message.clone()
    };
    frame.render_widget(
        Paragraph::new(terminal_text(&footer_text, 1024))
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::TOP)),
        footer,
    );
    let modal = app.confirm.as_ref().map(|c| (format!("{}\nPress y to submit; any other key cancels.", terminal_text(&c.label, 512)), "Confirm change"))
        .or_else(|| app.input.as_ref().map(|input| match input {
            Input::Filter(v) => (format!("{}\nEnter to apply · Esc cancel", terminal_text(v, 256)), if matches!(app.tab, Tab::Inventory | Tab::Events) { "Search on the server" } else { "Filter this page" }),
            Input::Export(v) => (format!("{}\nNew file only; exports what is on screen as JSON. Enter to save · Esc cancel", terminal_text(v, 256)), "Export JSON path"),
        }))
        .or_else(|| app.help.then(|| (HELP.into(), "Controls")));
    if let Some((text, title)) = modal {
        let area = frame.area();
        let width = area.width.saturating_sub(4).min(92);
        let height = area.height.saturating_sub(2).min(22);
        let modal = Rect::new(
            area.x + (area.width - width) / 2,
            area.y + (area.height - height) / 2,
            width,
            height,
        );
        frame.render_widget(Clear, modal);
        frame.render_widget(
            Paragraph::new(text)
                .wrap(Wrap { trim: false })
                .block(Block::bordered().title(title)),
            modal,
        );
    }
}

const HELP: &str =
    "Move: 1–6 or Tab/Shift-Tab between sections · ↑↓ or j/k select · Enter open · Esc back
Dashboard: totals by surface and evidence, source health, review backlog, recent AI
AI inventory: / search (server-wide) · f surface · v evidence · g decision · w activity window · x clear
  Enter investigates an item: evidence chain, identities and their basis, timeline
  In an item: o follows its newest evidence into Events (Esc returns) · x raw JSON
  a/d record a sanction decision where one applies · f flags for review
Sources: s sync · p pause/resume · h run history
Registry: [ ] Providers / Models / MCP · a sanction · d unsanction · c clear MCP override
r refresh · e export JSON · ? help · q or Ctrl-C quit
Every change asks for confirmation; the server applies the same permissions as the console.
Installed, configured or granted is not proof of use; owners are not request actors.";

#[cfg(test)]
mod tests {
    use super::*;

    fn press(app: &mut App, code: KeyCode) -> Fetch {
        handle_key(app, KeyEvent::new(code, KeyModifiers::NONE), false)
    }
    fn screen(app: &mut App) -> String {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(140, 44)).unwrap();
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
    fn item(key: &str, name: &str, surface: &str, state: &str, summary: &str) -> Value {
        json!({"key":key,"name":name,"surface":{"value":surface,"label":"Device apps"},"location":{"display":"MBP-017","kind":"device","hostname_keyed":false},
            "state":{"value":state,"label":"Installed","summary":summary,"activity":false},"lifecycle":{"value":"current","label":"Currently reported"},
            "identity":{"summary":{"kind":"single","label":"Bob","detail":"Assigned device owner, not a proven user · Intune"},"associations":[{"role":"assigned_owner","role_label":"assigned device owner","label":"Bob","status":"correlated","basis":"Bob is associated with MBP-017 as its assigned device owner according to Intune."}]},
            "review":{"sanctioned":null,"flagged":false},"ai_ids":["record-1"],"last_activity":1_793_260_000_000_i64})
    }
    fn page() -> Value {
        json!({"total":42,"items":[item("claude","Claude","device_app","installed","Installed; execution unknown")],"next_cursor":"c1",
            "facets":{"surface":[{"value":"device_app","label":"Device apps","count":30},{"value":"network","label":"Network / browser","count":12},{"value":"mcp","label":"MCP","count":0}],
                      "evidence":[{"value":"installed","label":"Installed","count":30},{"value":"dns_lookup","label":"DNS lookup","count":12}]}})
    }

    #[test]
    fn the_dashboard_is_the_default_and_summarises_inventory_sources_and_review() {
        let mut app = App::default();
        assert_eq!(app.tab, Tab::Dashboard);
        app.loaded(json!({
            "inventory": page(),
            "overview": {"unsanctioned":2,"authorization_queue":5,"sanctioned":9},
            "connectors": {"items":[{"connector_instance_id":"a","friendly_name":"Jamf","health":"healthy"},{"connector_instance_id":"b","friendly_name":"Zscaler","health":"error"}],"jobs":[{"connector_instance_id":"a","status":"paused"}],
                "software_coverage":[{"connector_instance_id":"a","access_denied":1,"incomplete":0}]},
            "errors": []
        }));
        let text = screen(&mut app);
        for expected in [
            "42 AI items present or observed",
            "Device apps",
            "Network / browser",
            "1/2 sources healthy",
            "1 paused · 1 need attention",
            "! Zscaler · error",
            "2 unsanctioned",
            "5 awaiting review",
            "Coverage gaps: Jamf: software: 1 denied",
            "Claude",
            "Assigned device owner",
            "1 Dashboard",
        ] {
            assert!(text.contains(expected), "missing {expected:?} in\n{text}");
        }
        assert!(
            !text.contains("MCP   "),
            "surfaces without items are not listed"
        );
    }

    #[test]
    fn a_failed_dashboard_panel_is_labelled_not_hidden() {
        let mut app = App::default();
        app.loaded(json!({"inventory": null, "overview": {"unsanctioned":0}, "connectors": {"items":[]}, "errors": ["AI inventory: unavailable"]}));
        let text = screen(&mut app);
        assert!(text.contains("Unavailable — AI inventory: unavailable"));
        assert!(text.contains("— AI items"));
    }

    #[test]
    fn inventory_filters_are_server_queries_and_pages_use_the_server_cursor() {
        let mut app = App::default();
        assert_eq!(press(&mut app, KeyCode::Char('2')), Fetch::List);
        assert_eq!(app.tab, Tab::Inventory);
        app.loaded(page());
        assert_eq!(press(&mut app, KeyCode::Char('f')), Fetch::List);
        assert_eq!(app.surface.as_deref(), Some("device_app"));
        app.loaded(page());
        press(&mut app, KeyCode::Char('f'));
        assert_eq!(
            app.surface.as_deref(),
            Some("network"),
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
        assert!(text.contains("of 42"));
        assert!(text.contains("activity: last 7 days"));
    }

    #[test]
    fn investigating_an_item_shows_the_evidence_chain_identity_basis_and_routes_actions() {
        let mut app = App {
            tab: Tab::Inventory,
            ..App::default()
        };
        app.loaded(page());
        assert_eq!(
            press(&mut app, KeyCode::Enter),
            Fetch::Detail("claude".into())
        );
        let record = json!({"id":"record-1","detail":{"kind":"provider","name":"OpenAI"},"registry_id":"provider-openai","flagged":false});
        app.detail.as_mut().unwrap().data = Some(json!({
            "item": item("claude","Claude","device_app","installed","Installed; execution unknown"),
            "evidence":[{"state":{"label":"Installed"},"in_scope":true,"sentence":"Jamf reports this application installed on MBP-017. Execution unknown.","observation_id":"obs-1","first_seen":1,"last_seen":2}],
            "records":[record], "related_items":[], "creator":{"reported":false,"label":"Not reported"},
            "timeline":{"first_observed":1,"last_observed":2,"notes":["First observed is the earliest retained evidence, not the creation time."]}
        }));
        let text = screen(&mut app);
        for expected in [
            "AI inventory › Claude",
            "Evidence chain (1)",
            "Jamf reports this application installed on MBP-017",
            "Bob · assigned device owner",
            "according to Intune",
            "Created by      Not reported",
            "not proof of use",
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
        app.loaded(json!([{"provider_id":"id","name":"provider","sanctioned":null}]));
        assert_eq!(press(&mut app, KeyCode::Char('a')), Fetch::None);
        assert!(app.confirm.is_some());
        let text = screen(&mut app);
        assert!(text.contains("Confirm change"));
        assert!(text.contains("Press y"));
        assert!(text.contains("[Providers]"));
    }

    #[test]
    fn registry_sections_switch_with_brackets() {
        let mut app = App::default();
        press(&mut app, KeyCode::Char('6'));
        assert_eq!(app.tab, Tab::Providers);
        press(&mut app, KeyCode::Char(']'));
        assert_eq!(app.tab, Tab::Models);
        press(&mut app, KeyCode::Char('['));
        press(&mut app, KeyCode::Char('['));
        assert_eq!(app.tab, Tab::Mcp);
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
        let mut app = App::default();
        assert_eq!(
            handle_key(
                &mut app,
                KeyEvent::new(KeyCode::Char('2'), KeyModifiers::NONE),
                true
            ),
            Fetch::None
        );
        assert_eq!(app.tab, Tab::Dashboard);
    }
}
