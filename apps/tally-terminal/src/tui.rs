use std::{io::IsTerminal, time::Duration};

use anyhow::{Result, ensure};
use crossterm::event::{Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use futures_util::StreamExt;
use ratatui::{
    Frame,
    layout::{Constraint, Layout},
    style::{Color, Style, Stylize},
    widgets::{Block, Borders, Clear, Paragraph, Row as TableRow, Table, TableState, Tabs, Wrap},
};
use serde_json::{Value, json};
use tokio::task::JoinHandle;

use crate::{
    client::{Api, terminal_text},
    model::{self, Row, Tab},
};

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
#[derive(Debug)]
struct App {
    tab: usize,
    data: Value,
    rows: Vec<Row>,
    selection: TableState,
    filter: String,
    input: Option<Input>,
    confirm: Option<Change>,
    message: String,
    details: bool,
    scroll: u16,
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
            tab: 0,
            data: Value::Null,
            rows: Vec::new(),
            selection: TableState::default().with_selected(0),
            filter: String::new(),
            input: None,
            confirm: None,
            message: String::new(),
            details: false,
            scroll: 0,
            page: 1,
            cursors: vec![None],
            snapshot: None,
            history: None,
            help: false,
            last_refresh: "Not loaded".into(),
        }
    }
}
impl App {
    fn tab(&self) -> Tab {
        Tab::ALL[self.tab]
    }
    fn selected(&self) -> Option<&Row> {
        self.selection.selected().and_then(|i| self.rows.get(i))
    }
    fn reset_page(&mut self) {
        self.page = 1;
        self.cursors = vec![None];
        self.snapshot = None;
        self.scroll = 0;
        self.selection.select(Some(0));
    }
    fn loaded(&mut self, data: Value) {
        let selected = self.selected().map(|r| r.key.clone());
        self.snapshot = data["snapshot"].as_i64();
        self.data = data;
        self.rows = model::rows(self.tab(), &self.data, self.history.is_some());
        if self.tab() != Tab::Events || self.history.is_some() {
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
    fn request(&self) -> (String, Vec<(String, String)>) {
        if let Some(connector) = &self.history {
            let mut query = vec![("limit".into(), "100".into())];
            if let Some(Some(cursor)) = self.cursors.last() {
                query.push(("before".into(), cursor.clone()));
            }
            return (format!("/api/v1/tally/connectors/{connector}/runs"), query);
        }
        let query = match self.tab() {
            Tab::Inventory | Tab::Mcp => {
                let mut q = vec![("limit".into(), "100".into())];
                if let Some(Some(cursor)) = self.cursors.last() {
                    q.push(("after".into(), cursor.clone()));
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
        (self.tab().path().into(), query)
    }
    fn change(&self, key: char) -> Option<Change> {
        let row = self.selected()?;
        if self.tab() == Tab::Connectors && self.history.is_none() {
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
        if self.tab() == Tab::Mcp && row.detail["host_governance"] == "gate" {
            return sanctioned.map(|allowed| Change {
                label,
                path: "/api/v1/tally/registry/mcp".into(),
                body: Some(json!({"scope":"tool","server":row.detail["server_key"],"tool":row.detail["tool_name"],"operation":null,"sanctioned":allowed})),
            });
        }
        match self.tab() {
            Tab::Providers | Tab::Models if sanctioned.is_some() => Some(Change {
                label,
                path: "/api/v1/tally/registry/sanctions".into(),
                body: Some(
                    json!({"provider_ids":if self.tab()==Tab::Providers{vec![&row.key]}else{vec![]},"model_ids":if self.tab()==Tab::Models{vec![&row.key]}else{vec![]},"sanctioned":sanctioned}),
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

#[derive(Debug)]
struct Pending {
    task: JoinHandle<Result<Value>>,
    mutation: bool,
}
fn load(api: &Api, app: &App) -> Pending {
    let api = api.clone();
    let (path, query) = app.request();
    Pending {
        task: tokio::spawn(async move { api.get(&path, &query).await }),
        mutation: false,
    }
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
                    if pending.as_ref().is_some_and(|p|p.mutation){app.message="Waiting for the submitted change before exiting; refresh if its outcome is unknown.".into();continue;}
                    break;
                }
                if let Some(input)=app.input.as_mut(){
                    match key.code {
                        KeyCode::Esc=>{app.input=None;}
                        KeyCode::Enter=>{
                            match app.input.take().expect("input exists"){
                                Input::Filter(query)=>{app.filter=query;app.reset_page();replace_read(&api,&app,&mut pending);}
                                Input::Export(path)=>{app.message=match export(&path,&app.data){Ok(())=>format!("Exported current API page to {path}"),Err(error)=>error.to_string()};}
                            }
                        }
                        KeyCode::Backspace=>{match input{Input::Filter(s)|Input::Export(s)=>{s.pop();}}}
                        KeyCode::Char(c) if !c.is_control()=>{match input{Input::Filter(s)|Input::Export(s)=>if s.len()<256{s.push(c);}}}
                        _=>{}
                    }continue;
                }
                if let Some(change)=app.confirm.take(){
                    if key.code==KeyCode::Char('y') && pending.is_none(){
                        let api=api.clone();pending=Some(Pending{mutation:true,task:tokio::spawn(async move{api.post(&change.path,change.body.as_ref()).await})});app.message="Submitting change…".into();
                    }else{app.message="No change submitted".into();}
                    continue;
                }
                if app.help{app.help=false;continue;}
                let refresh=handle_key(&mut app,key,pending.as_ref().is_some_and(|p|p.mutation));
                if app.message=="__quit__"{break;}
                if refresh{replace_read(&api,&app,&mut pending);}
            }
            _=tick.tick()=>{
                if pending.as_ref().is_some_and(|p|p.task.is_finished()){
                    let finished=pending.take().expect("pending task");
                    match finished.task.await?{
                        Ok(_) if finished.mutation=>{app.message="Change accepted by the server".into();pending=Some(load(&api,&app));}
                        Ok(data)=>{app.loaded(data);if app.message=="Loading…"{app.message.clear();}}
                        Err(error)=>{app.message=format!("{error}. Showing the last successful response, if any.");}
                    }
                    next_refresh=tokio::time::Instant::now()+Duration::from_secs(refresh_seconds);
                }
                if pending.is_none() && app.input.is_none() && app.confirm.is_none() && tokio::time::Instant::now()>=next_refresh{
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

fn replace_read(api: &Api, app: &App, pending: &mut Option<Pending>) {
    if pending.as_ref().is_some_and(|p| p.mutation) {
        return;
    }
    if let Some(old) = pending.take() {
        old.task.abort();
    }
    *pending = Some(load(api, app));
}

#[allow(clippy::too_many_lines)] // Keep keyboard actions and their mutation guards in one dispatch.
fn handle_key(app: &mut App, key: KeyEvent, mutating: bool) -> bool {
    match key.code {
        KeyCode::Char('q') if !mutating => {
            app.message = "__quit__".into();
        }
        KeyCode::Tab | KeyCode::BackTab if !mutating => {
            app.tab = if key.code == KeyCode::Tab {
                (app.tab + 1) % Tab::ALL.len()
            } else {
                (app.tab + Tab::ALL.len() - 1) % Tab::ALL.len()
            };
            app.history = None;
            app.filter.clear();
            app.reset_page();
            app.data = Value::Null;
            app.rows.clear();
            app.details = false;
            app.message = "Loading…".into();
            return true;
        }
        KeyCode::Down | KeyCode::Char('j') => {
            if app.details {
                app.scroll = app.scroll.saturating_add(1);
            } else {
                app.selection.select(Some(
                    app.selection
                        .selected()
                        .unwrap_or(0)
                        .saturating_add(1)
                        .min(app.rows.len().saturating_sub(1)),
                ));
            }
        }
        KeyCode::Up | KeyCode::Char('k') => {
            if app.details {
                app.scroll = app.scroll.saturating_sub(1);
            } else {
                app.selection.select(Some(
                    app.selection.selected().unwrap_or(0).saturating_sub(1),
                ));
            }
        }
        KeyCode::Enter => {
            app.details = !app.details;
            app.scroll = 0;
        }
        KeyCode::Esc => {
            app.details = false;
            app.scroll = 0;
            if app.history.take().is_some() {
                app.reset_page();
                return true;
            }
        }
        KeyCode::Char('?') => app.help = true,
        KeyCode::Char('/') if !mutating => app.input = Some(Input::Filter(app.filter.clone())),
        KeyCode::Char('e') => app.input = Some(Input::Export(String::new())),
        KeyCode::Char('r') if !mutating => {
            app.reset_page();
            app.message = "Loading…".into();
            return true;
        }
        KeyCode::Char('h')
            if !mutating && app.tab() == Tab::Connectors && app.history.is_none() =>
        {
            if let Some(row) = app.selected() {
                app.history = Some(row.key.clone());
                app.reset_page();
                app.details = false;
                app.filter.clear();
                app.rows.clear();
                return true;
            }
        }
        KeyCode::Char('n') if !mutating => {
            if app.history.is_some() || matches!(app.tab(), Tab::Inventory | Tab::Mcp) {
                if let Some(next) = app
                    .data
                    .get("next_cursor")
                    .or_else(|| app.data.get("next"))
                    .and_then(Value::as_str)
                {
                    app.cursors.push(Some(next.into()));
                    app.page += 1;
                    return true;
                }
            } else if app.tab() == Tab::Events
                && app.page < app.data["total_pages"].as_u64().unwrap_or(1)
            {
                app.page += 1;
                return true;
            }
        }
        KeyCode::Char('b') if !mutating && app.page > 1 => {
            app.page -= 1;
            if app.cursors.len() > 1 {
                app.cursors.pop();
            }
            return true;
        }
        KeyCode::Char(key) if !mutating => {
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
    false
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

#[allow(clippy::too_many_lines)]
fn render(frame: &mut Frame, app: &mut App, busy: bool) {
    let regions = Layout::vertical([
        Constraint::Length(3),
        Constraint::Min(1),
        Constraint::Length(3),
    ])
    .split(frame.area());
    let labels = Tab::ALL.map(Tab::label);
    frame.render_widget(
        Tabs::new(labels)
            .select(app.tab)
            .highlight_style(Style::new().cyan().bold())
            .block(Block::bordered().title(" Gödel Tally ")),
        regions[0],
    );
    let title = format!(
        " {} · page {} · {} · refreshed {}{} ",
        if app.history.is_some() {
            "Run history"
        } else {
            app.tab().label()
        },
        app.page,
        if app.tab() == Tab::Events {
            "server search"
        } else {
            "filter this page"
        },
        app.last_refresh,
        if busy { " · loading" } else { "" }
    );
    if app.details {
        let detail = app.selected().map_or_else(
            || "No selection".into(),
            |row| serde_json::to_string_pretty(&row.detail).unwrap_or_default(),
        );
        let detail = detail
            .lines()
            .map(|line| terminal_text(line, 16 * 1024))
            .collect::<Vec<_>>()
            .join("\n");
        frame.render_widget(
            Paragraph::new(detail)
                .block(
                    Block::bordered()
                        .title(" Evidence and source metadata · Enter/Esc back · ↑↓ scroll "),
                )
                .scroll((app.scroll, 0)),
            regions[1],
        );
    } else {
        let rows = app.rows.iter().map(|row| {
            TableRow::new(
                [&row.title, &row.kind, &row.state, &row.seen].map(|v| terminal_text(v, 256)),
            )
        });
        frame.render_stateful_widget(
            Table::new(
                rows,
                [
                    Constraint::Percentage(35),
                    Constraint::Percentage(25),
                    Constraint::Percentage(20),
                    Constraint::Percentage(20),
                ],
            )
            .header(
                TableRow::new(["Name", "Evidence / type", "State", "Last seen / success"]).bold(),
            )
            .row_highlight_style(Style::new().bg(Color::DarkGray))
            .highlight_symbol("› ")
            .block(Block::bordered().title(title)),
            regions[1],
            &mut app.selection,
        );
    }
    let footer = if app.message.is_empty() {
        format!(
            "Tab views · ↑↓ select · Enter evidence · / filter · n/b pages · r refresh · e export · ? help · q quit   Filter: {}",
            app.filter
        )
    } else {
        app.message.clone()
    };
    frame.render_widget(
        Paragraph::new(terminal_text(&footer, 1024))
            .wrap(Wrap { trim: false })
            .block(Block::default().borders(Borders::TOP)),
        regions[2],
    );
    let modal=app.confirm.as_ref().map(|c|(format!("{}\nPress y to submit; any other key cancels.",terminal_text(&c.label,512)),"Confirm change"))
        .or_else(||app.input.as_ref().map(|input|match input{Input::Filter(v)=>(format!("{}\nEnter to apply · Esc cancel",terminal_text(v,256)),"Search events / filter current page"),Input::Export(v)=>(format!("{}\nNew file only; exports the current API page. Enter to save · Esc cancel",terminal_text(v,256)),"Export JSON path")}))
        .or_else(||app.help.then(||("Tab/Shift-Tab: switch view\n↑↓ or j/k: select; Enter: full evidence; ↑↓: scroll detail\n/: search events or filter current page; n/b: next/previous page\nr: refresh from first page; e: export current API page as JSON\nConnectors: s sync, p pause/resume, h run history; Esc returns\nProviders/models/MCP: a sanction, d unsanction; MCP c clears override\nChanges require confirmation and server-side permissions.\nInventory and installation are not usage; read source evidence.\nActive network discovery is deferred.\nCLI `configure --file` uses the same connector setup API.\nq or Ctrl-C: quit; any key closes help".into(),"Terminal controls")));
    if let Some((text, title)) = modal {
        let area = frame.area();
        let width = area.width.saturating_sub(4).min(88);
        let height = area.height.saturating_sub(2).min(17);
        let modal = ratatui::layout::Rect::new(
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn event_pages_keep_cutoff_and_mutations_need_explicit_confirmation() {
        let mut app = App {
            tab: 3,
            ..App::default()
        };
        app.loaded(json!({"items":[],"snapshot":123,"total_pages":3}));
        assert!(handle_key(
            &mut app,
            KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
            false
        ));
        assert_eq!(app.page, 2);
        assert!(app.request().1.contains(&("snapshot".into(), "123".into())));
        app.tab = 5;
        app.loaded(json!([{"provider_id":"id","name":"provider","sanctioned":null}]));
        assert!(!handle_key(
            &mut app,
            KeyEvent::new(KeyCode::Char('a'), KeyModifiers::NONE),
            false
        ));
        assert!(app.confirm.is_some());
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(100, 30)).unwrap();
        terminal
            .draw(|frame| render(frame, &mut app, false))
            .unwrap();
        let visible = terminal
            .backend()
            .buffer()
            .content
            .iter()
            .map(ratatui::buffer::Cell::symbol)
            .collect::<String>();
        assert!(visible.contains("Confirm change"));
        assert!(visible.contains("Press y"));
    }

    #[test]
    fn gate_mcp_controls_use_host_tool_identity_and_route() {
        let mut app = App {
            tab: 7,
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
        assert!(handle_key(
            &mut app,
            KeyEvent::new(KeyCode::Char('n'), KeyModifiers::NONE),
            false
        ));
        assert!(
            app.request()
                .1
                .contains(&("after".into(), "cursor-id".into()))
        );
    }
}
