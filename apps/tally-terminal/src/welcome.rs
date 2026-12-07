//! The first thing a person sees: an introduction, then sign in or create an account.
//!
//! Everything here can be driven with the mouse (buttons and fields are click targets) or the
//! keyboard. Passwords are typed into zeroizing buffers and never echoed unless asked.

use std::{path::Path, time::Duration};

use anyhow::Result;
use crossterm::event::{
    Event, EventStream, KeyCode, KeyEvent, KeyEventKind, KeyModifiers, MouseButton, MouseEvent,
    MouseEventKind,
};
use futures_util::StreamExt;
use ratatui::{
    DefaultTerminal, Frame,
    layout::{Alignment, Constraint, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span},
    widgets::{Block, BorderType, Clear, Paragraph, Wrap},
};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::{
    client::{Api, status_of},
    session::Session,
};

/// Brand purple from the web console, plus a lighter shade for hover.
pub(crate) const PURPLE: Color = Color::Rgb(103, 74, 244);
pub(crate) const PURPLE_HI: Color = Color::Rgb(140, 116, 255);
const FIELD: Color = Color::Rgb(34, 34, 48);
const FIELD_ON: Color = Color::Rgb(52, 46, 96);

/// Smallest window the sign-in screens are laid out for.
const MIN_WIDTH: u16 = 60;
const MIN_HEIGHT: u16 = 16;

// ───────────────────────── shared click-target helpers ─────────────────────────

/// Click targets recorded while drawing, so the next mouse event can be resolved to an action.
#[derive(Debug)]
pub(crate) struct Hits<T>(Vec<(Rect, T)>);

impl<T> Default for Hits<T> {
    fn default() -> Self {
        Self(Vec::new())
    }
}

impl<T: Copy> Hits<T> {
    pub(crate) fn clear(&mut self) {
        self.0.clear();
    }
    pub(crate) fn add(&mut self, area: Rect, target: T) {
        self.0.push((area, target));
    }
    /// The topmost (last drawn) target under the pointer.
    pub(crate) fn at(&self, x: u16, y: u16) -> Option<T> {
        self.0
            .iter()
            .rev()
            .find(|(area, _)| contains(*area, x, y))
            .map(|(_, target)| *target)
    }
}

pub(crate) fn contains(area: Rect, x: u16, y: u16) -> bool {
    x >= area.x
        && x < area.x.saturating_add(area.width)
        && y >= area.y
        && y < area.y.saturating_add(area.height)
}

pub(crate) fn hovered(area: Rect, mouse: Option<(u16, u16)>) -> bool {
    mouse.is_some_and(|(x, y)| contains(area, x, y))
}

/// A solid three-row button. Every button is the same kind of block (only the colour says
/// which is the main action), so none looks bigger than another.
pub(crate) fn solid_button(frame: &mut Frame, area: Rect, label: &str, primary: bool, lit: bool) {
    let bg = match (primary, lit) {
        (true, false) => PURPLE,
        (true, true) => PURPLE_HI,
        (false, false) => Color::Rgb(46, 46, 66),
        (false, true) => Color::Rgb(66, 66, 92),
    };
    let style = Style::new()
        .fg(Color::White)
        .bg(bg)
        .add_modifier(Modifier::BOLD);
    frame.render_widget(Block::new().style(style), area);
    if area.height > 0 {
        frame.render_widget(
            Paragraph::new(label)
                .alignment(Alignment::Center)
                .style(style),
            Rect::new(area.x, area.y + area.height / 2, area.width, 1),
        );
    }
}

fn button(frame: &mut Frame, area: Rect, label: &str, primary: bool, hover: bool) {
    solid_button(frame, area, label, primary, hover);
}

/// Centres a row of equally sized buttons inside `area` and records each as a click target.
/// The size is the same for all, so a primary action is not bigger than its alternatives.
fn button_row<T: Copy>(
    frame: &mut Frame,
    area: Rect,
    items: &[(&str, bool, T)],
    hits: &mut Hits<T>,
    mouse: Option<(u16, u16)>,
) {
    let count = u16::try_from(items.len()).unwrap_or(1).max(1);
    let gap = 4;
    let longest = items
        .iter()
        .map(|(label, ..)| u16::try_from(label.chars().count()).unwrap_or(10))
        .max()
        .unwrap_or(8);
    let wanted = (longest + 10).max(22);
    let room = area.width.saturating_sub(gap * (count - 1)) / count;
    let width = wanted.min(room.max(8));
    let total = width * count + gap * (count - 1);
    let mut x = area.x + area.width.saturating_sub(total) / 2;
    for (label, primary, target) in items {
        let rect = Rect::new(x, area.y, width, area.height.min(3));
        button(frame, rect, label, *primary, hovered(rect, mouse));
        hits.add(rect, *target);
        x += width + gap;
    }
}

pub(crate) fn centered(area: Rect, width: u16, height: u16) -> Rect {
    let width = width.min(area.width);
    let height = height.min(area.height);
    Rect::new(
        area.x + (area.width - width) / 2,
        area.y + (area.height - height) / 2,
        width,
        height,
    )
}

/// Shown instead of a screen that cannot be laid out in a window this small.
pub(crate) fn too_small(frame: &mut Frame, need_width: u16, need_height: u16) -> bool {
    let area = frame.area();
    if area.width >= need_width && area.height >= need_height {
        return false;
    }
    frame.render_widget(Clear, area);
    frame.render_widget(
        Paragraph::new(vec![
            Line::styled("Gödel Tally", Style::new().fg(PURPLE_HI).bold()),
            Line::raw(""),
            Line::raw("This window is too small to show the console."),
            Line::raw(format!(
                "Now {}×{} — please enlarge it to at least {need_width}×{need_height}.",
                area.width, area.height
            )),
            Line::raw(""),
            Line::styled("Ctrl-C quits", Style::new().dark_gray()),
        ])
        .alignment(Alignment::Center)
        .wrap(Wrap { trim: true }),
        centered(area, area.width, 6),
    );
    true
}

// ───────────────────────────────── state ─────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Screen {
    Home,
    SignIn,
    Register,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Act {
    Go(Screen),
    Submit,
    Quit,
    Retry,
    Focus(usize),
    Reveal,
}

#[derive(Debug)]
enum Link {
    Checking,
    Up,
    Down(Box<Down>),
}

/// Why the server cannot be reached and what to try, both from [`crate::connect`].
#[derive(Debug)]
struct Down {
    reason: String,
    hint: String,
}

struct Field {
    label: &'static str,
    hint: &'static str,
    value: Zeroizing<String>,
    secret: bool,
    max: usize,
}

impl Field {
    fn new(label: &'static str, hint: &'static str, secret: bool, max: usize) -> Self {
        Self {
            label,
            hint,
            value: Zeroizing::new(String::new()),
            secret,
            max,
        }
    }
}

struct Gate {
    screen: Screen,
    link: Link,
    first_user: bool,
    fields: Vec<Field>,
    focus: usize,
    reveal: bool,
    busy: bool,
    error: String,
    notice: String,
    welcome_back: Option<String>,
    server: String,
    /// This computer's own certificate, when it was found and used without being asked.
    local_cert: Option<String>,
    mouse: Option<(u16, u16)>,
    hits: Hits<Act>,
}

impl Gate {
    fn new(server: String, notice: Option<String>) -> Self {
        Self {
            screen: Screen::Home,
            link: Link::Checking,
            first_user: false,
            fields: Vec::new(),
            focus: 0,
            reveal: false,
            busy: false,
            error: String::new(),
            notice: notice.unwrap_or_default(),
            welcome_back: None,
            server,
            local_cert: None,
            mouse: None,
            hits: Hits::default(),
        }
    }

    fn email(&self) -> String {
        self.fields
            .iter()
            .find(|f| f.label == "Email")
            .map(|f| f.value.to_string())
            .unwrap_or_default()
    }

    fn go(&mut self, screen: Screen) {
        let email = self.email();
        self.screen = screen;
        self.focus = 0;
        self.reveal = false;
        self.error.clear();
        self.fields = match screen {
            Screen::Home => Vec::new(),
            Screen::SignIn => vec![
                Field::new("Email", "you@company.com", false, 254),
                Field::new("Password", "Enter your password", true, 1024),
            ],
            Screen::Register => {
                let mut fields = vec![
                    Field::new("First name", "Ada", false, 100),
                    Field::new("Last name", "Lovelace", false, 100),
                ];
                if !self.first_user {
                    fields.push(Field::new(
                        "Invitation",
                        "Paste the token from your invitation",
                        false,
                        512,
                    ));
                }
                fields.push(Field::new("Email", "you@company.com", false, 254));
                fields.push(Field::new("Password", "At least 12 characters", true, 1024));
                fields.push(Field::new("Confirm", "Type the password again", true, 1024));
                fields
            }
        };
        if let Some(field) = self.fields.iter_mut().find(|f| f.label == "Email") {
            *field.value = email;
        }
        // Start where the person has something left to type.
        self.focus = self
            .fields
            .iter()
            .position(|f| f.value.is_empty())
            .unwrap_or(0);
    }

    fn insert(&mut self, text: &str) {
        if let Some(field) = self.fields.get_mut(self.focus) {
            for c in text.chars().filter(|c| !c.is_control()) {
                if field.value.chars().count() < field.max {
                    field.value.push(c);
                }
            }
            self.error.clear();
        }
    }

    fn validate(&self) -> Option<String> {
        let value = |label: &str| {
            self.fields
                .iter()
                .find(|f| f.label == label)
                .map_or("", |f| f.value.trim())
        };
        if !value("Email").contains('@') {
            return Some("Enter your work email address.".into());
        }
        if self.screen == Screen::SignIn {
            return value("Password")
                .is_empty()
                .then(|| "Enter your password.".into());
        }
        if value("First name").is_empty() || value("Last name").is_empty() {
            return Some("Enter your first and last name.".into());
        }
        if !self.first_user && value("Invitation").is_empty() {
            return Some("Paste the invitation token you were sent.".into());
        }
        let password = self
            .fields
            .iter()
            .find(|f| f.label == "Password")
            .map_or("", |f| f.value.as_str());
        if password.chars().count() < 12 {
            return Some("Use a password of at least 12 characters.".into());
        }
        let confirm = self
            .fields
            .iter()
            .find(|f| f.label == "Confirm")
            .map_or("", |f| f.value.as_str());
        (password != confirm).then(|| "The two passwords do not match.".into())
    }
}

// ───────────────────────────────── drawing ─────────────────────────────────

fn draw(frame: &mut Frame, gate: &mut Gate, busy_frame: u64) {
    draw_screen(frame, gate, busy_frame);
    scrub(frame);
}

/// Last line of defence for text that came from a server: replaces control characters and the
/// bidirectional overrides/isolates (which can visually reverse or hide text) in what is about to
/// be shown. Individual call sites also sanitise; this makes the guarantee hold for all of them.
pub(crate) fn scrub(frame: &mut Frame) {
    scrub_for(
        frame,
        truecolor(),
        crate::logo::light_terminal(),
        crate::logo::theme_chosen(),
    );
}

/// `paint` fills the screen's own background and default text colour for the chosen theme, so a
/// light theme picked on a dark terminal (or the reverse) is still readable.
fn scrub_for(frame: &mut Frame, truecolor: bool, light: bool, paint: bool) {
    let area = frame.area();
    let buffer = frame.buffer_mut();
    for y in area.top()..area.bottom() {
        for x in area.left()..area.right() {
            let cell = &mut buffer[(x, y)];
            if paint {
                paint_paper(cell, light);
            }
            if light {
                lighten(cell);
            }
            if !truecolor {
                cell.fg = to_256(cell.fg);
                cell.bg = to_256(cell.bg);
            }
            if cell.symbol().chars().any(|c| {
                c.is_control() || matches!(c, '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
            }) {
                cell.set_symbol("\u{fffd}");
            }
        }
    }
}

// ───────────────────────── light terminals ─────────────────────────
//
// The palette is drawn for a dark terminal: dark panels, and light grey or white text straight on
// the terminal's own background. On a light terminal that text is close to invisible. Rather than
// give every widget two palettes, each finished cell is adjusted here: the dark panel fills become
// light ones, decorative lines get softer, and any text that would be hard to read on its
// background is darkened (or, on the purple accents, kept light) until it is.

/// Minimum contrast for text (WCAG AA for normal text).
const READABLE: f64 = 4.5;

/// The terminal's own background when it is light; the default background is never drawn.
const LIGHT_PAPER: (u8, u8, u8) = (255, 255, 255);

fn rgb_of(color: Color) -> Option<(u8, u8, u8)> {
    Some(match color {
        Color::Rgb(r, g, b) => (r, g, b),
        Color::White => (255, 255, 255),
        Color::Gray => (170, 170, 170),
        Color::DarkGray => (100, 100, 100),
        Color::Black => (0, 0, 0),
        Color::Red | Color::LightRed => (205, 49, 49),
        Color::Green | Color::LightGreen => (13, 188, 121),
        Color::Yellow | Color::LightYellow => (229, 229, 16),
        Color::Blue | Color::LightBlue => (36, 114, 200),
        Color::Magenta | Color::LightMagenta => (188, 63, 188),
        Color::Cyan | Color::LightCyan => (17, 168, 205),
        _ => return None,
    })
}

fn luminance((r, g, b): (u8, u8, u8)) -> f64 {
    let lin = |v: u8| {
        let v = f64::from(v) / 255.0;
        if v <= 0.03928 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    };
    0.2126 * lin(r) + 0.7152 * lin(g) + 0.0722 * lin(b)
}

fn contrast(a: (u8, u8, u8), b: (u8, u8, u8)) -> f64 {
    let (hi, lo) = (
        luminance(a).max(luminance(b)),
        luminance(a).min(luminance(b)),
    );
    (hi + 0.05) / (lo + 0.05)
}

/// Moves a colour towards `target` by `permille` thousandths, keeping its hue.
fn toward((r, g, b): (u8, u8, u8), target: u8, permille: i32) -> (u8, u8, u8) {
    let mix = |v: u8| {
        let v = i32::from(v);
        let mixed = v + (i32::from(target) - v) * permille / 1000;
        u8::try_from(mixed.clamp(0, 255)).unwrap_or(target)
    };
    (mix(r), mix(g), mix(b))
}

/// The light counterpart of a dark panel fill. The known fills keep their ordering (panel, hover,
/// field, selected, active); any other dark fill is just washed out. Accents (the brand purple)
/// and the terminal's own background are left alone.
fn light_fill(color: Color) -> Color {
    let Color::Rgb(r, g, b) = color else {
        return color;
    };
    let (r, g, b) = match (r, g, b) {
        (20, 20, 31) => (246, 246, 250),
        (34, 34, 52) => (234, 234, 244),
        (34, 34, 48) | (32, 32, 46) => (238, 238, 246),
        (44, 40, 78) => (226, 222, 250),
        (52, 46, 96) | (50, 44, 96) => (224, 218, 252),
        (48, 40, 112) => (214, 206, 252),
        (r, g, b) if r.max(g).max(b) <= 120 => toward((r, g, b), 255, 880),
        other => other,
    };
    Color::Rgb(r, g, b)
}

/// The screen's own background and text colour for a theme chosen in the app.
const DARK_PAPER: Color = Color::Rgb(12, 12, 20);
const DARK_INK: Color = Color::Rgb(232, 232, 240);
const LIGHT_INK: (u8, u8, u8) = (24, 24, 38);

fn paint_paper(cell: &mut ratatui::buffer::Cell, light: bool) {
    if cell.bg == Color::Reset {
        cell.bg = if light {
            Color::Rgb(LIGHT_PAPER.0, LIGHT_PAPER.1, LIGHT_PAPER.2)
        } else {
            DARK_PAPER
        };
    }
    if cell.fg == Color::Reset {
        cell.fg = if light {
            Color::Rgb(LIGHT_INK.0, LIGHT_INK.1, LIGHT_INK.2)
        } else {
            DARK_INK
        };
    }
}

fn lighten(cell: &mut ratatui::buffer::Cell) {
    use ratatui::style::Modifier;
    let (block, lines) = {
        let symbol = cell.symbol();
        (
            symbol
                .chars()
                .any(|c| matches!(c, '▀' | '▄' | '█' | '▌' | '▐')),
            symbol
                .chars()
                .all(|c| ('\u{2500}'..='\u{257f}').contains(&c)),
        )
    };
    // The wordmark is half-block art with its own light variant, and reversed cells already swap
    // their colours: both are left exactly as drawn.
    if cell.modifier.contains(Modifier::REVERSED) || block {
        return;
    }
    cell.bg = light_fill(cell.bg);
    let paper = rgb_of(cell.bg).unwrap_or(LIGHT_PAPER);
    if lines {
        // Box-drawing: soft lines, not text.
        if let Some(line) = rgb_of(cell.fg).filter(|line| contrast(*line, paper) > 3.0) {
            let (r, g, b) = toward(line, 255, 750);
            cell.fg = Color::Rgb(r, g, b);
        }
        return;
    }
    let explicit_bg = rgb_of(cell.bg).is_some();
    let Some(ink) = rgb_of(cell.fg) else {
        // Default text colour: dark on a light terminal, so only a drawn dark accent needs white.
        if explicit_bg && luminance(paper) < 0.2 {
            cell.fg = Color::White;
        }
        return;
    };
    // Pure white is the dark palette's "primary text" (brand name, headings, names): on a light
    // background that is the darkest ink, not just the palest grey that passes.
    if luminance(ink) > 0.85 && luminance(paper) > 0.35 {
        cell.fg = Color::Rgb(LIGHT_INK.0, LIGHT_INK.1, LIGHT_INK.2);
        return;
    }
    if contrast(ink, paper) >= READABLE {
        return;
    }
    let target = if luminance(paper) > 0.35 { 0 } else { 255 };
    let mut fixed = ink;
    for _ in 0..40 {
        fixed = toward(fixed, target, 80);
        if contrast(fixed, paper) >= READABLE {
            break;
        }
    }
    cell.fg = Color::Rgb(fixed.0, fixed.1, fixed.2);
}

/// Whether the terminal advertises 24-bit colour (`COLORTERM=truecolor|24bit`). Without it
/// (macOS Terminal.app, for one) the palette is mapped to the 256-colour one instead of
/// being shown as wrong colours.
fn truecolor() -> bool {
    static TRUE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *TRUE.get_or_init(|| {
        std::env::var("COLORTERM")
            .is_ok_and(|v| matches!(v.to_ascii_lowercase().as_str(), "truecolor" | "24bit"))
            || std::env::var_os("TALLY_TRUECOLOR").is_some()
    })
}

/// The nearest xterm-256 colour (6×6×6 cube or the grey ramp) for an RGB colour.
fn to_256(color: Color) -> Color {
    let Color::Rgb(r, g, b) = color else {
        return color;
    };
    if r == g && g == b {
        return Color::Indexed(match r {
            0..=7 => 16,
            248..=255 => 231,
            _ => 232 + u8::try_from(((u16::from(r) - 8 + 5) / 10).min(23)).unwrap_or(23),
        });
    }
    let level = |v: u8| (u16::from(v) * 5 + 127) / 255;
    let index = 16 + 36 * level(r) + 6 * level(g) + level(b);
    Color::Indexed(u8::try_from(index).unwrap_or(231))
}

fn draw_screen(frame: &mut Frame, gate: &mut Gate, busy_frame: u64) {
    gate.hits.clear();
    if too_small(frame, MIN_WIDTH, MIN_HEIGHT) {
        return;
    }
    match gate.screen {
        Screen::Home => draw_home(frame, gate, busy_frame),
        Screen::SignIn | Screen::Register => draw_form(frame, gate),
    }
}

fn brand_line() -> Line<'static> {
    Line::from(vec![
        Span::styled("● ", Style::new().fg(PURPLE_HI)),
        Span::styled("Gödel Tally", Style::new().bold()),
    ])
}

#[allow(clippy::too_many_lines)] // One screen, laid out top to bottom.
fn draw_home(frame: &mut Frame, gate: &mut Gate, busy_frame: u64) {
    let area = frame.area();
    let features = area.height >= 25;
    let down = matches!(gate.link, Link::Down(_));
    // A connection failure names the address and the fix, which can run to several lines.
    let status_rows: u16 = if down { 7 } else { 4 };
    // Everything but the wordmark: tagline, gaps, features, buttons and status.
    let rest: u16 = 2 + 1 + 1 + 3 + 1 + status_rows + if features { 7 } else { 0 };
    let logo = crate::logo::pick(
        area.width,
        area.height,
        area.height.saturating_sub(rest + 2),
    );
    let width = area.width.min(logo.map_or(84, |l| l.width.max(84)));

    let mut heights: Vec<u16> = Vec::new();
    // The wordmark, or a one-line title when the window is too small for it.
    heights.extend([logo.map_or(1, |l| l.height), 1]);
    heights.push(2); // tagline
    heights.push(1);
    if features {
        heights.extend([6, 1]);
    }
    heights.extend([3, 1, status_rows]); // buttons, gap, status
    let total: u16 = heights.iter().sum();
    let column = centered(area, width, total);
    let rows = Layout::vertical(heights.iter().map(|h| Constraint::Length(*h))).split(column);
    let mut next = 0;
    let mut take = || {
        let slot = rows[next];
        next += 1;
        slot
    };

    let title = take();
    if let Some(logo) = logo {
        frame.render_widget(
            Paragraph::new(logo.lines.clone()),
            centered(title, logo.width, logo.height),
        );
    } else {
        frame.render_widget(
            Paragraph::new(brand_line().patch_style(Style::new().add_modifier(Modifier::BOLD)))
                .alignment(Alignment::Center),
            title,
        );
    }
    take();
    frame.render_widget(
        Paragraph::new("Open-source AI discovery, inventory and governance — without storing prompts or responses.")
            .style(Style::new().fg(Color::Gray))
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: true }),
        take(),
    );
    take();
    if features {
        let list = take();
        let item = |title: &'static str, text: &'static str| {
            vec![
                Line::from(vec![
                    Span::styled("  ▸ ", Style::new().fg(PURPLE_HI)),
                    Span::styled(title, Style::new().bold()),
                ]),
                Line::styled(format!("    {text}"), Style::new().fg(Color::DarkGray)),
            ]
        };
        let mut lines = item(
            "Connect the sources you already have",
            "Okta, Microsoft, Google, network and MDM metadata.",
        );
        lines.extend(item(
            "Follow the relationships",
            "People, devices, agents, MCP servers, providers and models.",
        ));
        lines.extend(item(
            "See what is sanctioned",
            "Approve providers and models. Flag the rest.",
        ));
        frame.render_widget(Paragraph::new(lines), list);
        take();
    }
    let buttons = take();
    take();
    let status = take();

    let mouse = gate.mouse;
    match (&gate.link, &gate.welcome_back) {
        (_, Some(name)) => {
            let dots = ".".repeat(usize::try_from(busy_frame % 3 + 1).unwrap_or(1));
            frame.render_widget(
                Paragraph::new(Line::styled(
                    format!("Welcome back, {name} — opening your dashboard{dots}"),
                    Style::new().fg(PURPLE_HI).bold(),
                ))
                .alignment(Alignment::Center),
                buttons,
            );
        }
        (Link::Checking, _) => {
            let dots = ".".repeat(usize::try_from(busy_frame % 3 + 1).unwrap_or(1));
            frame.render_widget(
                Paragraph::new(Line::styled(
                    format!("Connecting to Tally{dots}"),
                    Style::new().fg(Color::Gray),
                ))
                .alignment(Alignment::Center),
                buttons,
            );
        }
        (Link::Down(_), _) => button_row(
            frame,
            buttons,
            &[("Try again", true, Act::Retry), ("Quit", false, Act::Quit)],
            &mut gate.hits,
            mouse,
        ),
        (Link::Up, _) => {
            let (join, join_primary) = if gate.first_user {
                ("Create account", true)
            } else {
                ("Use invitation", false)
            };
            button_row(
                frame,
                buttons,
                &[
                    ("Sign in", !gate.first_user, Act::Go(Screen::SignIn)),
                    (join, join_primary, Act::Go(Screen::Register)),
                    ("Quit", false, Act::Quit),
                ],
                &mut gate.hits,
                mouse,
            );
        }
    }

    let mut lines = vec![];
    match &gate.link {
        Link::Down(down) => {
            lines.push(Line::styled(
                format!("✕ Cannot reach {}", gate.server),
                Style::new().red().bold(),
            ));
            lines.push(Line::styled(
                down.reason.clone(),
                Style::new().fg(Color::Gray),
            ));
            lines.push(Line::styled(
                down.hint.clone(),
                Style::new().fg(Color::DarkGray),
            ));
        }
        Link::Up => {
            lines.push(Line::from(vec![
                Span::styled("● ", Style::new().green()),
                Span::styled(
                    format!("Connected to {}", gate.server),
                    Style::new().fg(Color::Gray),
                ),
            ]));
            if let Some(path) = &gate.local_cert {
                lines.push(Line::styled(
                    format!("Using the local certificate at {path}"),
                    Style::new().fg(Color::DarkGray),
                ));
            }
            if !gate.first_user {
                lines.push(Line::styled(
                    "The terminal console signs in separately from the web.",
                    Style::new().fg(Color::DarkGray),
                ));
            }
            lines.push(Line::styled(
                if gate.first_user {
                    "No accounts yet — create the first administrator to get started."
                } else {
                    "Click a button, or press Enter to sign in · c to join · q to quit"
                },
                Style::new().fg(Color::DarkGray),
            ));
        }
        Link::Checking => {}
    }
    if !gate.notice.is_empty() {
        lines.insert(0, Line::styled(gate.notice.clone(), Style::new().yellow()));
        lines.truncate(status_rows as usize);
    }
    frame.render_widget(
        Paragraph::new(lines)
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: true }),
        status,
    );
}

/// Rows the roomy form needs for `fields` inputs: header, a label, a 3-row input and a gap per
/// field, then message, buttons and hints, plus the card's padding.
fn roomy_height(fields: u16) -> u16 {
    6 + 5 * fields + 9 + 4
}

#[allow(clippy::too_many_lines)] // One screen, laid out top to bottom.
fn draw_form(frame: &mut Frame, gate: &mut Gate) {
    let area = frame.area();
    let register = gate.screen == Screen::Register;
    let roomy = area.height >= roomy_height(u16::try_from(gate.fields.len()).unwrap_or(2));
    let compact = !roomy && area.height < 28;
    let (title, subtitle) = if !register {
        (
            "Sign in to Tally",
            "Enter your work email and password to continue.",
        )
    } else if gate.first_user {
        (
            "Create the first Tally administrator",
            "The first account is the administrator and invites everyone else.",
        )
    } else {
        (
            "Accept your Tally invitation",
            "Use the email address on your invitation.",
        )
    };

    let mut heights: Vec<u16> = Vec::new();
    if !compact {
        heights.extend([1, 1]); // brand + gap
    }
    heights.extend([1, if compact { 1 } else { 2 }, 1]); // title, subtitle, gap
    for _ in &gate.fields {
        if roomy {
            heights.extend([1, 3, 1]); // label, input, gap
        } else {
            heights.extend([1, 1]); // label and input share a row; gap
        }
    }
    heights.extend([
        if compact { 1 } else { 2 },
        u16::from(roomy),
        3,
        u16::from(roomy),
        if compact { 1 } else { 2 },
    ]); // message, gap, buttons, gap, hints
    let inner_height: u16 = heights.iter().sum();
    let pad = if roomy { 2 } else { 1 };
    let card = centered(
        area,
        area.width.min(if roomy { 72 } else { 64 }),
        inner_height + 2 * pad,
    );
    frame.render_widget(
        Block::bordered()
            .border_type(BorderType::Rounded)
            .border_style(Style::new().fg(PURPLE)),
        card,
    );
    let inner = Rect::new(
        card.x + if roomy { 5 } else { 3 },
        card.y + pad,
        card.width.saturating_sub(if roomy { 10 } else { 6 }),
        card.height.saturating_sub(2 * pad),
    );
    let rows = Layout::vertical(heights.iter().map(|h| Constraint::Length(*h))).split(inner);
    let mut next = 0;
    let mut take = || {
        let slot = rows[next];
        next += 1;
        slot
    };
    if !compact {
        frame.render_widget(Paragraph::new(brand_line()), take());
        take();
    }
    frame.render_widget(
        Paragraph::new(Line::styled(title, Style::new().bold())),
        take(),
    );
    frame.render_widget(
        Paragraph::new(subtitle)
            .style(Style::new().fg(Color::Gray))
            .wrap(Wrap { trim: true }),
        take(),
    );
    take();

    let mouse = gate.mouse;
    let mut cursor = None;
    let first_secret = gate.fields.iter().position(|f| f.secret);
    for (index, field) in gate.fields.iter().enumerate() {
        let focused = index == gate.focus;
        let label_style = if focused {
            Style::new().fg(PURPLE_HI).bold()
        } else {
            Style::new().fg(Color::Gray)
        };
        // Roomy: the label sits above a 3-row input. Otherwise they share one row.
        let (label_area, input_area, whole) = if roomy {
            let label = take();
            let input = take();
            take();
            (
                label,
                input,
                Rect::new(label.x, label.y, label.width, label.height + input.height),
            )
        } else {
            let row = take();
            take();
            let [label, input] =
                Layout::horizontal([Constraint::Length(12), Constraint::Min(8)]).areas(row);
            (label, input, row)
        };
        gate.hits.add(whole, Act::Focus(index));
        frame.render_widget(Paragraph::new(field.label).style(label_style), label_area);
        let reveal_width = if Some(index) == first_secret {
            if roomy { 8 } else { 7 }
        } else {
            0
        };
        let text_area = Rect::new(
            input_area.x,
            input_area.y,
            input_area.width.saturating_sub(reveal_width),
            input_area.height,
        );
        let background = if focused {
            FIELD_ON
        } else if hovered(input_area, mouse) {
            Color::Rgb(42, 42, 60)
        } else {
            FIELD
        };
        let shown: String = if field.secret && !gate.reveal {
            "•".repeat(field.value.chars().count())
        } else {
            field.value.to_string()
        };
        let lead = if roomy { 3 } else { 1 };
        let capacity = usize::from(text_area.width.saturating_sub(lead + 1));
        let count = shown.chars().count();
        let visible: String = shown.chars().skip(count.saturating_sub(capacity)).collect();
        let margin = " ".repeat(usize::from(lead));
        let line = if shown.is_empty() {
            Line::styled(
                format!("{margin}{}", field.hint),
                Style::new().fg(Color::DarkGray).bg(background),
            )
        } else {
            Line::styled(
                format!("{margin}{visible}"),
                Style::new().fg(Color::White).bg(background),
            )
        };
        // Fill the whole box (all rows), then put the text on its middle row.
        frame.render_widget(Block::new().style(Style::new().bg(background)), input_area);
        let text_row = Rect::new(
            text_area.x,
            text_area.y + text_area.height / 2,
            text_area.width,
            1,
        );
        frame.render_widget(
            Paragraph::new(line).style(Style::new().bg(background)),
            text_row,
        );
        if focused {
            let offset = u16::try_from(visible.chars().count()).unwrap_or(0) + lead;
            cursor = Some((
                text_row.x + offset.min(text_row.width.saturating_sub(1)),
                text_row.y,
            ));
        }
        if reveal_width > 0 {
            let toggle = Rect::new(text_area.right(), text_row.y, reveal_width, 1);
            gate.hits.add(toggle, Act::Reveal);
            frame.render_widget(
                Paragraph::new(if gate.reveal { " hide " } else { " show " }).style(
                    if hovered(toggle, mouse) {
                        Style::new().fg(PURPLE_HI).bg(background).bold()
                    } else {
                        Style::new().fg(Color::Gray).bg(background)
                    },
                ),
                toggle,
            );
        }
    }

    let message = take();
    take(); // gap (zero-height when compact)
    if gate.busy {
        frame.render_widget(
            Paragraph::new(if register {
                "Creating your account…"
            } else {
                "Signing in…"
            })
            .style(Style::new().fg(PURPLE_HI)),
            message,
        );
    } else if !gate.error.is_empty() {
        frame.render_widget(
            Paragraph::new(format!("✕ {}", gate.error))
                .style(Style::new().red())
                .wrap(Wrap { trim: true }),
            message,
        );
    } else if !gate.notice.is_empty() {
        frame.render_widget(
            Paragraph::new(gate.notice.clone())
                .style(Style::new().yellow())
                .wrap(Wrap { trim: true }),
            message,
        );
    }
    let primary = if register {
        if gate.first_user {
            "Create account"
        } else {
            "Join"
        }
    } else {
        "Sign in"
    };
    button_row(
        frame,
        take(),
        &[
            (primary, true, Act::Submit),
            ("Back", false, Act::Go(Screen::Home)),
        ],
        &mut gate.hits,
        mouse,
    );
    take(); // gap (zero-height when compact)
    frame.render_widget(
        Paragraph::new(match (register, compact) {
            (true, _) => "Tab next field · Enter continue · Esc back",
            (false, true) => "Tab next field · Enter sign in · Esc back",
            (false, false) => {
                "Tab next field · Enter sign in · Esc back\nForgot your password? Reset it in the web console."
            }
        })
        .style(Style::new().fg(Color::DarkGray))
        .wrap(Wrap { trim: true }),
        take(),
    );
    if let Some((x, y)) = cursor.filter(|_| !gate.busy) {
        frame.set_cursor_position((x, y));
    }
}

// ───────────────────────────────── behaviour ─────────────────────────────────

/// What a key press asks for beyond editing the form.
fn key_action(gate: &mut Gate, key: KeyEvent) -> Option<Act> {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    if ctrl && key.code == KeyCode::Char('c') {
        return Some(Act::Quit);
    }
    if gate.busy || gate.welcome_back.is_some() {
        return None;
    }
    if gate.screen == Screen::Home {
        return match key.code {
            KeyCode::Char('q') | KeyCode::Esc => Some(Act::Quit),
            _ if matches!(gate.link, Link::Down(_)) => {
                matches!(key.code, KeyCode::Enter | KeyCode::Char('r')).then_some(Act::Retry)
            }
            KeyCode::Enter | KeyCode::Char('s') if matches!(gate.link, Link::Up) => {
                Some(Act::Go(if gate.first_user {
                    Screen::Register
                } else {
                    Screen::SignIn
                }))
            }
            KeyCode::Char('c' | 'n') if matches!(gate.link, Link::Up) => {
                Some(Act::Go(Screen::Register))
            }
            _ => None,
        };
    }
    let count = gate.fields.len().max(1);
    match key.code {
        KeyCode::Esc => Some(Act::Go(Screen::Home)),
        KeyCode::Tab | KeyCode::Down => {
            gate.focus = (gate.focus + 1) % count;
            None
        }
        KeyCode::BackTab | KeyCode::Up => {
            gate.focus = (gate.focus + count - 1) % count;
            None
        }
        KeyCode::Enter => {
            if gate.focus + 1 < count {
                gate.focus += 1;
                None
            } else {
                Some(Act::Submit)
            }
        }
        KeyCode::Backspace => {
            if let Some(field) = gate.fields.get_mut(gate.focus) {
                field.value.pop();
            }
            None
        }
        KeyCode::Char('u') if ctrl => {
            if let Some(field) = gate.fields.get_mut(gate.focus) {
                field.value.clear();
            }
            None
        }
        KeyCode::Char('t') if ctrl => Some(Act::Reveal),
        KeyCode::Char(c) if !ctrl => {
            gate.insert(c.encode_utf8(&mut [0; 4]));
            None
        }
        _ => None,
    }
}

fn mouse_action(gate: &mut Gate, mouse: MouseEvent) -> Option<Act> {
    gate.mouse = Some((mouse.column, mouse.row));
    match mouse.kind {
        MouseEventKind::Down(MouseButton::Left) if !gate.busy && gate.welcome_back.is_none() => {
            gate.hits.at(mouse.column, mouse.row)
        }
        _ => None,
    }
}

async fn refresh(gate: &mut Gate, api: &Api) {
    match api.get("/api/v1/auth/status", &[]).await {
        Ok(status) => {
            gate.first_user = status["first_user_registration_open"].as_bool() == Some(true);
            gate.link = Link::Up;
        }
        Err(error) => {
            gate.link = Link::Down(Box::new(Down {
                reason: error.to_string(),
                hint: crate::connect::tui_hint(&error),
            }));
        }
    }
}

/// The signed-in person, from `/auth/status`.
#[derive(Debug, Clone, Default)]
pub(crate) struct Who {
    pub name: String,
    pub admin: bool,
}

fn who(status: &Value) -> Option<Who> {
    let user = status.get("user").filter(|u| u.is_object())?;
    let name = ["display_name", "email"]
        .iter()
        .find_map(|k| user[*k].as_str())?
        .to_owned();
    Some(Who {
        name,
        admin: user["role"].as_str() == Some("admin"),
    })
}

pub(crate) enum Exit {
    Quit,
    /// Signed in; carries the name to show in the console header.
    SignedIn(Who),
}

/// Shows the introduction and sign-in screens until the person is signed in or quits.
pub(crate) async fn run(
    terminal: &mut DefaultTerminal,
    api: &mut Api,
    session_file: &Path,
    origin_name: &str,
    notice: Option<String>,
    local_cert: Option<&Path>,
) -> Result<Exit> {
    let resumed_after_expiry = notice.is_some();
    let mut gate = Gate::new(origin_name.to_owned(), notice);
    gate.local_cert = local_cert.map(|path| path.display().to_string());
    let mut frames = 0_u64;
    terminal.draw(|f| draw(f, &mut gate, frames))?;

    // Pick up where the last session left off.
    if !resumed_after_expiry
        && let Ok(session) = Session::load(session_file, origin_name)
        && api.set_cookie(&session.cookie).is_ok()
    {
        match api.get("/api/v1/auth/status", &[]).await {
            Ok(status) => {
                if let Some(person) = who(&status) {
                    gate.welcome_back = Some(person.name.clone());
                    for _ in 0..2 {
                        frames += 1;
                        terminal.draw(|f| draw(f, &mut gate, frames))?;
                        tokio::time::sleep(Duration::from_millis(90)).await;
                    }
                    return Ok(Exit::SignedIn(person));
                }
                api.clear_cookie();
            }
            Err(_) => api.clear_cookie(),
        }
    }
    refresh(&mut gate, api).await;

    let mut events = EventStream::new();
    let mut tick = tokio::time::interval(Duration::from_millis(400));
    let mut last_check = tokio::time::Instant::now();
    loop {
        terminal.draw(|f| draw(f, &mut gate, frames))?;
        let act = tokio::select! {
            event = events.next() => {
                let Some(event) = event else { return Ok(Exit::Quit) };
                match event? {
                    Event::Key(key) if key.kind == KeyEventKind::Press => key_action(&mut gate, key),
                    Event::Mouse(mouse) => mouse_action(&mut gate, mouse),
                    Event::Paste(text) if !gate.busy => { gate.insert(&text); None }
                    _ => None,
                }
            }
            _ = tick.tick() => {
                frames += 1;
                if matches!(gate.link, Link::Down(_)) && last_check.elapsed() >= Duration::from_secs(6) {
                    refresh(&mut gate, api).await;
                    last_check = tokio::time::Instant::now();
                }
                None
            }
        };
        match act {
            None => {}
            Some(Act::Quit) => return Ok(Exit::Quit),
            Some(Act::Go(screen)) => {
                gate.notice.clear();
                gate.go(screen);
            }
            Some(Act::Focus(index)) => gate.focus = index,
            Some(Act::Reveal) => gate.reveal = !gate.reveal,
            Some(Act::Retry) => {
                gate.link = Link::Checking;
                terminal.draw(|f| draw(f, &mut gate, frames))?;
                refresh(&mut gate, api).await;
                last_check = tokio::time::Instant::now();
            }
            Some(Act::Submit) => {
                if let Some(problem) = gate.validate() {
                    gate.error = problem;
                    continue;
                }
                gate.busy = true;
                gate.error.clear();
                gate.notice.clear();
                terminal.draw(|f| draw(f, &mut gate, frames))?;
                let outcome = submit(&gate, api, session_file, origin_name).await;
                gate.busy = false;
                match outcome {
                    Ok(person) => return Ok(Exit::SignedIn(person)),
                    Err(error) => {
                        gate.error = if gate.screen == Screen::SignIn
                            && status_of(&error) == Some(reqwest::StatusCode::UNAUTHORIZED)
                        {
                            "Wrong email or password. Please try again.".into()
                        } else {
                            error.to_string()
                        };
                        // A rejected password is retyped; the rest stays.
                        for field in gate.fields.iter_mut().filter(|f| f.secret) {
                            field.value.clear();
                        }
                        gate.focus = gate.fields.iter().position(|f| f.secret).unwrap_or(0);
                    }
                }
            }
        }
    }
}

async fn submit(gate: &Gate, api: &mut Api, session_file: &Path, origin_name: &str) -> Result<Who> {
    let value = |label: &str| {
        gate.fields
            .iter()
            .find(|f| f.label == label)
            .map(|f| f.value.trim().to_owned())
            .unwrap_or_default()
    };
    let email = value("Email");
    let password = gate
        .fields
        .iter()
        .find(|f| f.label == "Password")
        .map(|f| f.value.clone())
        .unwrap_or_default();
    let login = json!({"email": email, "password": password.as_str()});
    // The server answers a stale cookie with the new session, so send none.
    api.clear_cookie();
    let headers = if gate.screen == Screen::Register {
        let mut body = json!({
            "email": email,
            "first_name": value("First name"),
            "last_name": value("Last name"),
            "password": password.as_str(),
        });
        let invitation = value("Invitation");
        if !invitation.is_empty() {
            body["invitation_token"] = Value::String(invitation);
        }
        let (_, headers) = api
            .exchange(
                reqwest::Method::POST,
                "/api/v1/auth/register",
                &[],
                Some(&body),
            )
            .await?;
        if Session::from_headers(origin_name, &headers).is_ok() {
            headers
        } else {
            api.exchange(
                reqwest::Method::POST,
                "/api/v1/auth/login",
                &[],
                Some(&login),
            )
            .await?
            .1
        }
    } else {
        api.exchange(
            reqwest::Method::POST,
            "/api/v1/auth/login",
            &[],
            Some(&login),
        )
        .await?
        .1
    };
    let session = Session::from_headers(origin_name, &headers)?;
    session.save(session_file)?;
    api.set_cookie(&session.cookie)?;
    let name = match api.get("/api/v1/auth/status", &[]).await {
        Ok(status) => who(&status),
        Err(_) => None,
    };
    Ok(name.unwrap_or(Who {
        name: email,
        admin: false,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn screen(gate: &mut Gate, width: u16, height: u16) -> String {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(width, height)).unwrap();
        terminal.draw(|f| draw(f, gate, 0)).unwrap();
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

    /// One recognisable row of the wordmark this window size would use, as plain text.
    fn logo_row(columns: u16, rows: u16) -> String {
        let logo = crate::logo::pick(columns, rows, rows).expect("a wordmark fits");
        logo.lines[3]
            .spans
            .iter()
            .map(|s| s.content.as_ref())
            .collect::<String>()
            .trim()
            .to_owned()
    }

    fn ready() -> Gate {
        let mut gate = Gate::new("https://tally.example".into(), None);
        gate.link = Link::Up;
        gate
    }

    #[test]
    fn the_intro_shows_the_logo_and_clickable_choices() {
        let mut gate = ready();
        let text = screen(&mut gate, 100, 40);
        assert!(text.contains(&logo_row(100, 40)), "wordmark is drawn");
        assert!(text.contains("Sign in") && text.contains("Use invitation"));
        assert!(gate.hits.at(0, 0).is_none());
        // The Sign in button is a click target.
        let target = (0..40)
            .flat_map(|y| (0..100).map(move |x| (x, y)))
            .find_map(|(x, y)| gate.hits.at(x, y));
        assert_eq!(target, Some(Act::Go(Screen::SignIn)));
    }

    #[test]
    fn the_intro_degrades_gracefully_in_short_windows() {
        let mut gate = ready();
        let short = screen(&mut gate, 80, 24);
        assert!(
            short.contains(&logo_row(80, 24)),
            "the small wordmark still fits"
        );
        assert!(
            !short.contains("Connect the sources"),
            "features are dropped first"
        );
        assert!(short.contains("Sign in"));
        let tiny = screen(&mut gate, 40, 10);
        assert!(tiny.contains("too small"));
    }

    #[test]
    fn the_intro_says_the_terminal_signs_in_separately_and_names_a_local_certificate() {
        let mut gate = ready();
        let plain = screen(&mut gate, 110, 40);
        assert!(
            plain.contains("signs in separately from the web"),
            "{plain}"
        );
        assert!(!plain.contains("local certificate"), "{plain}");
        gate.local_cert = Some("/home/me/tally/.local/tls/tally.crt".into());
        let text = screen(&mut gate, 110, 40);
        assert!(
            text.contains("Using the local certificate at /home/me/tally/.local/tls/tally.crt"),
            "{text}"
        );
        assert!(text.contains("Sign in"), "{text}");
    }

    #[test]
    fn the_first_visitor_is_invited_to_create_the_administrator() {
        let mut gate = ready();
        gate.first_user = true;
        let text = screen(&mut gate, 100, 40);
        assert!(text.contains("Create account"));
        assert!(text.contains("No accounts yet"));
        gate.go(Screen::Register);
        let form = screen(&mut gate, 100, 40);
        assert!(form.contains("Create the first Tally administrator"));
        assert!(!form.contains("Invitation"));
    }

    #[test]
    fn an_unreachable_server_explains_itself_and_offers_a_retry() {
        let mut gate = Gate::new("https://localhost:2357".into(), None);
        let error: anyhow::Error = crate::connect::ConnectFailure::for_test(
            crate::connect::ConnectKind::Refused,
            "Nothing is listening at https://localhost:2357 (connection refused).",
        )
        .into();
        gate.link = Link::Down(Box::new(Down {
            reason: error.to_string(),
            hint: crate::connect::tui_hint(&error),
        }));
        let text = screen(&mut gate, 100, 40);
        assert!(text.contains("Cannot reach https://localhost:2357"));
        assert!(text.contains("Nothing is listening"), "{text}");
        assert!(
            text.contains(crate::client::cli_name()) && text.contains("--url"),
            "{text}"
        );
        assert!(text.contains("Try again"));
    }

    #[test]
    fn an_untrusted_certificate_points_at_ca_cert_on_the_intro_screen() {
        let mut gate = Gate::new("https://localhost:2357".into(), None);
        let error: anyhow::Error = crate::connect::ConnectFailure::for_test(
            crate::connect::ConnectKind::UntrustedCertificate,
            "The TLS certificate presented by https://localhost:2357 is not trusted.",
        )
        .into();
        gate.link = Link::Down(Box::new(Down {
            reason: error.to_string(),
            hint: crate::connect::tui_hint(&error),
        }));
        let text = screen(&mut gate, 120, 40);
        assert!(
            text.contains("not trusted") && text.contains("--ca-cert /path/to/ca.pem"),
            "{text}"
        );
        assert!(text.contains(crate::client::cli_name()), "{text}");
    }

    #[test]
    fn the_sign_in_form_masks_the_password_and_validates() {
        let mut gate = ready();
        gate.go(Screen::SignIn);
        gate.insert("ada@example.com");
        key_action(&mut gate, KeyEvent::new(KeyCode::Tab, KeyModifiers::NONE));
        gate.insert("hunter2");
        let text = screen(&mut gate, 100, 40);
        assert!(text.contains("ada@example.com"));
        assert!(!text.contains("hunter2") && text.contains("•••••••"));
        gate.reveal = true;
        assert!(screen(&mut gate, 100, 40).contains("hunter2"));
        assert_eq!(gate.validate(), None);
        gate.fields[0].value.clear();
        assert!(gate.validate().is_some());
    }

    #[test]
    fn registration_checks_names_length_and_confirmation() {
        let mut gate = ready();
        gate.go(Screen::Register);
        assert!(gate.fields.iter().any(|f| f.label == "Invitation"));
        for (index, text) in [
            "Ada",
            "Lovelace",
            "token",
            "ada@example.com",
            "a-long-password",
            "a-long-passwore",
        ]
        .iter()
        .enumerate()
        {
            gate.focus = index;
            gate.insert(text);
        }
        assert_eq!(
            gate.validate().as_deref(),
            Some("The two passwords do not match.")
        );
        gate.fields[5].value.pop();
        gate.fields[5].value.push('d');
        assert_eq!(gate.validate(), None);
        // A form is reachable by mouse: each field row is a click target.
        let text = screen(&mut gate, 100, 40);
        assert!(text.contains("Join") && text.contains("Back"));
    }

    #[test]
    fn clicking_a_field_focuses_it() {
        let mut gate = ready();
        gate.go(Screen::SignIn);
        screen(&mut gate, 100, 40);
        let password_row = (0..40)
            .flat_map(|y| (0..100).map(move |x| (x, y)))
            .find(|&(x, y)| gate.hits.at(x, y) == Some(Act::Focus(1)))
            .expect("password field is a click target");
        let click = MouseEvent {
            kind: MouseEventKind::Down(MouseButton::Left),
            column: password_row.0,
            row: password_row.1,
            modifiers: KeyModifiers::NONE,
        };
        assert_eq!(mouse_action(&mut gate, click), Some(Act::Focus(1)));
    }

    #[test]
    fn text_that_could_reverse_or_hide_what_is_shown_is_neutralised() {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(40, 3)).unwrap();
        terminal
            .draw(|frame| {
                frame.render_widget(Paragraph::new("evil \u{202e}gnp.exe ok"), frame.area());
                scrub(frame);
            })
            .unwrap();
        let buffer = terminal.backend().buffer();
        let row: String = (0..40).map(|x| buffer[(x, 0)].symbol()).collect();
        assert!(!row.contains('\u{202e}'), "{row}");
    }

    #[test]
    fn truecolor_is_mapped_to_the_256_palette_for_terminals_without_it() {
        // Brand purple lands in the violet part of the cube; greys use the grey ramp.
        assert_eq!(to_256(PURPLE), Color::Indexed(99));
        assert_eq!(to_256(Color::Rgb(0xee, 0xee, 0xf6)), Color::Indexed(231));
        assert_eq!(to_256(Color::Rgb(128, 128, 128)), Color::Indexed(244));
        assert_eq!(
            to_256(Color::Red),
            Color::Red,
            "named colours are untouched"
        );
    }

    fn cell(symbol: &'static str, fg: Color, bg: Color) -> ratatui::buffer::Cell {
        let mut cell = ratatui::buffer::Cell::new(symbol);
        cell.fg = fg;
        cell.bg = bg;
        cell
    }

    fn ratio(cell: &ratatui::buffer::Cell) -> f64 {
        contrast(
            rgb_of(cell.fg).expect("a drawn colour"),
            rgb_of(cell.bg).unwrap_or(LIGHT_PAPER),
        )
    }

    #[test]
    fn light_terminals_get_readable_text_and_light_panels() {
        // Grey and white text straight on the terminal background, as the dark palette draws it.
        for ink in [
            Color::Rgb(150, 150, 170),
            Color::Gray,
            Color::White,
            Color::DarkGray,
            PURPLE_HI,
            Color::Yellow,
        ] {
            let mut text = cell("x", ink, Color::Reset);
            assert!(
                ratio(&text) < READABLE || ink == Color::DarkGray,
                "{ink:?} is already fine"
            );
            lighten(&mut text);
            assert!(
                ratio(&text) >= READABLE,
                "{ink:?} stays unreadable: {text:?}"
            );
        }
        // Dark panel fills become light, and the text on them is made readable on the new fill.
        let mut panel = cell("x", Color::Rgb(150, 150, 170), Color::Rgb(44, 40, 78));
        lighten(&mut panel);
        assert_eq!(panel.bg, Color::Rgb(226, 222, 250));
        assert!(ratio(&panel) >= READABLE);
        // Text with no colour of its own on a dark fill is dark on the light fill.
        let mut plain = cell("x", Color::Reset, Color::Rgb(44, 40, 78));
        lighten(&mut plain);
        assert_eq!(plain.fg, Color::Reset);
        // The brand purple buttons keep their white label.
        let mut button = cell("x", Color::White, PURPLE);
        lighten(&mut button);
        assert_eq!((button.fg, button.bg), (Color::White, PURPLE));
        // Lines turn soft; the wordmark and reversed cells are not touched.
        let mut line = cell("│", Color::Rgb(46, 46, 66), Color::Reset);
        lighten(&mut line);
        assert!(contrast(rgb_of(line.fg).unwrap(), LIGHT_PAPER) < 3.0);
        let mut logo = cell("▀", Color::Rgb(19, 22, 38), Color::Rgb(103, 74, 244));
        lighten(&mut logo);
        assert_eq!(
            (logo.fg, logo.bg),
            (Color::Rgb(19, 22, 38), Color::Rgb(103, 74, 244))
        );
    }

    #[test]
    fn a_dark_terminal_is_drawn_exactly_as_before() {
        let mut terminal =
            ratatui::Terminal::new(ratatui::backend::TestBackend::new(20, 3)).unwrap();
        let draw =
            |light: bool, terminal: &mut ratatui::Terminal<ratatui::backend::TestBackend>| {
                terminal
                    .draw(|frame| {
                        let area = frame.area();
                        frame.render_widget(
                            Paragraph::new("muted")
                                .style(Style::new().fg(Color::Rgb(150, 150, 170))),
                            area,
                        );
                        scrub_for(frame, true, light, false);
                    })
                    .unwrap();
                terminal.backend().buffer()[(0, 0)].fg
            };
        assert_eq!(draw(false, &mut terminal), Color::Rgb(150, 150, 170));
        assert_ne!(draw(true, &mut terminal), Color::Rgb(150, 150, 170));
    }

    #[test]
    fn a_theme_picked_in_the_app_paints_its_own_paper() {
        // A light theme on a dark terminal: default colours become white paper and dark ink.
        let mut light = cell("x", Color::Reset, Color::Reset);
        paint_paper(&mut light, true);
        lighten(&mut light);
        assert_eq!(light.bg, Color::Rgb(255, 255, 255));
        assert!(ratio(&light) >= 12.0, "dark ink on white: {light:?}");
        // The reverse: a dark theme on a light terminal.
        let mut dark = cell("x", Color::Reset, Color::Reset);
        paint_paper(&mut dark, false);
        assert_eq!((dark.bg, dark.fg), (DARK_PAPER, DARK_INK));
        // Primary (white) text on light paper is the darkest ink, not a mid grey.
        let mut name = cell("g", Color::White, Color::Rgb(20, 20, 31));
        lighten(&mut name);
        assert_eq!(name.fg, Color::Rgb(24, 24, 38));
    }
}
