//! `cfdisk` — Arch-ergonomic interactive TUI GPT partition manager built on `ratatui` (`0.30`,
//! `default-features = false`, ZERO `crossterm`!) over a pure-Rust ANSI/VT100 PTY backend.
//!
//! Works identically inside the browser WASI terminal AND on native Linux terminals, supporting
//! both `/dev/vdN` raw block devices (via `BLK_*` ioctls) and regular disk image files.

use crate::partition_editor::{
    EditablePartition, FreeRegion, OsPartitionTarget, PARTITION_TYPE_PRESETS, PartitionEditor,
    PartitionTarget, format_human_size, partition_type_display,
};
use ratatui::Terminal;
use ratatui::backend::{Backend, ClearType, WindowSize};
use ratatui::buffer::Cell;
use ratatui::layout::{Constraint, Direction, Layout, Position, Rect, Size};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Row, Table, TableState};
use serde_json::Value;
use std::io::{self, Read, Write};

const USAGE: &str = "\
Usage: cfdisk [DEVICE]

Interactive TUI GPT partition table editor (works on /dev/vdN and regular disk image files).

Keys:
  Up / Down          Select partition or free space row
  Left / Right / Tab Select action button ([ New ] [ Delete ] [ Type ] [ Rename ] [ Write ] [ Help ] [ Quit ])
  Enter              Execute selected action
  n / d / t / r / w  Quick shortcuts for New / Delete / Type / Rename / Write
  q / Esc / Ctrl-C   Quit (or cancel active dialog)
";

const IOCTL_TCGETS: u32 = 0x5401;
const IOCTL_TCSETS: u32 = 0x5402;
const IOCTL_TIOCGWINSZ: u32 = 0x5413;
const TERMIOS_ISIG: u64 = 1;
const TERMIOS_ICANON: u64 = 2;
const TERMIOS_ECHO: u64 = 8;

/// Normalized key events produced by [`parse_key_bytes`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyEvent {
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    PageUp,
    PageDown,
    Enter,
    Tab,
    BackTab,
    Backspace,
    Delete,
    Esc,
    CtrlC,
    Char(char),
}

/// Streaming result from [`parse_key_bytes_stream`] so split ANSI escape sequences across PTY
/// reads wait for their trailing bytes rather than being misread as standalone `Esc`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyParse {
    Complete(KeyEvent, usize),
    Incomplete,
}

/// Streaming VT100/ANSI key parser buffering incomplete multi-byte escape sequences across reads.
pub fn parse_key_bytes_stream(buf: &[u8]) -> Option<KeyParse> {
    let &first = buf.first()?;
    match first {
        0x03 => Some(KeyParse::Complete(KeyEvent::CtrlC, 1)),
        b'\r' | b'\n' => Some(KeyParse::Complete(KeyEvent::Enter, 1)),
        b'\t' => Some(KeyParse::Complete(KeyEvent::Tab, 1)),
        0x7f | 0x08 => Some(KeyParse::Complete(KeyEvent::Backspace, 1)),
        0x1b => {
            if buf.len() == 1 {
                return Some(KeyParse::Incomplete);
            }
            match buf[1] {
                b'[' => {
                    if buf.len() < 3 {
                        return Some(KeyParse::Incomplete);
                    }
                    match buf[2] {
                        b'A' => Some(KeyParse::Complete(KeyEvent::Up, 3)),
                        b'B' => Some(KeyParse::Complete(KeyEvent::Down, 3)),
                        b'C' => Some(KeyParse::Complete(KeyEvent::Right, 3)),
                        b'D' => Some(KeyParse::Complete(KeyEvent::Left, 3)),
                        b'H' => Some(KeyParse::Complete(KeyEvent::Home, 3)),
                        b'F' => Some(KeyParse::Complete(KeyEvent::End, 3)),
                        b'Z' => Some(KeyParse::Complete(KeyEvent::BackTab, 3)),
                        b'1' | b'3' | b'4' | b'5' | b'6' => {
                            if buf.len() < 4 {
                                return Some(KeyParse::Incomplete);
                            }
                            if buf[3] == b'~' {
                                let ev = match buf[2] {
                                    b'1' => KeyEvent::Home,
                                    b'3' => KeyEvent::Delete,
                                    b'4' => KeyEvent::End,
                                    b'5' => KeyEvent::PageUp,
                                    b'6' => KeyEvent::PageDown,
                                    _ => KeyEvent::Esc,
                                };
                                Some(KeyParse::Complete(ev, 4))
                            } else {
                                Some(KeyParse::Complete(KeyEvent::Esc, 2))
                            }
                        }
                        _ => Some(KeyParse::Complete(KeyEvent::Esc, 2)),
                    }
                }
                b'O' => {
                    if buf.len() < 3 {
                        return Some(KeyParse::Incomplete);
                    }
                    match buf[2] {
                        b'A' => Some(KeyParse::Complete(KeyEvent::Up, 3)),
                        b'B' => Some(KeyParse::Complete(KeyEvent::Down, 3)),
                        b'C' => Some(KeyParse::Complete(KeyEvent::Right, 3)),
                        b'D' => Some(KeyParse::Complete(KeyEvent::Left, 3)),
                        b'H' => Some(KeyParse::Complete(KeyEvent::Home, 3)),
                        b'F' => Some(KeyParse::Complete(KeyEvent::End, 3)),
                        _ => Some(KeyParse::Complete(KeyEvent::Esc, 2)),
                    }
                }
                b'\x1b' => Some(KeyParse::Complete(KeyEvent::Esc, 2)),
                _ => Some(KeyParse::Complete(KeyEvent::Esc, 1)),
            }
        }
        b if b.is_ascii_graphic() || b == b' ' => {
            Some(KeyParse::Complete(KeyEvent::Char(b as char), 1))
        }
        _ => {
            if let Ok(s) = std::str::from_utf8(buf)
                && let Some(ch) = s.chars().next()
            {
                return Some(KeyParse::Complete(KeyEvent::Char(ch), ch.len_utf8()));
            }
            if buf.len() < 4 {
                return Some(KeyParse::Incomplete);
            }
            Some(KeyParse::Complete(KeyEvent::Esc, 1))
        }
    }
}

/// Parse one complete key event from a self-contained VT100/ANSI byte buffer.
pub fn parse_key_bytes(buf: &[u8]) -> Option<(KeyEvent, usize)> {
    match parse_key_bytes_stream(buf)? {
        KeyParse::Complete(ev, used) => Some((ev, used)),
        KeyParse::Incomplete if buf.first() == Some(&0x1b) => Some((KeyEvent::Esc, 1)),
        KeyParse::Incomplete => None,
    }
}

/// Pure-Rust ANSI/VT100 `ratatui::backend::Backend` with ZERO `crossterm` dependency — compiles
/// cleanly for both `wasm32-wasip1` (browser terminal PTY) and native Linux terminals.
pub struct AnsiPtyBackend<W: Write> {
    writer: W,
    cols: u16,
    rows: u16,
    cursor: Position,
}

impl<W: Write> AnsiPtyBackend<W> {
    pub fn new(writer: W, cols: u16, rows: u16) -> Self {
        Self {
            writer,
            cols: cols.max(40),
            rows: rows.max(12),
            cursor: Position::new(0, 0),
        }
    }

    pub fn set_dimensions(&mut self, cols: u16, rows: u16) {
        self.cols = cols.max(40);
        self.rows = rows.max(12);
    }

    pub fn enter_alt_screen(&mut self) -> io::Result<()> {
        self.writer.write_all(b"\x1b[?1049h\x1b[?25l\x1b[2J\x1b[H")?;
        self.writer.flush()
    }

    pub fn leave_alt_screen(&mut self) -> io::Result<()> {
        self.writer.write_all(b"\x1b[0m\x1b[?25h\x1b[?1049l")?;
        self.writer.flush()
    }
}

fn write_sgr_color(out: &mut String, color: Color, is_bg: bool) {
    let base: u8 = if is_bg { 40 } else { 30 };
    let bright_base: u8 = if is_bg { 100 } else { 90 };
    match color {
        Color::Reset => out.push_str(if is_bg { ";49" } else { ";39" }),
        Color::Black => out.push_str(&format!(";{}", base)),
        Color::Red => out.push_str(&format!(";{}", base + 1)),
        Color::Green => out.push_str(&format!(";{}", base + 2)),
        Color::Yellow => out.push_str(&format!(";{}", base + 3)),
        Color::Blue => out.push_str(&format!(";{}", base + 4)),
        Color::Magenta => out.push_str(&format!(";{}", base + 5)),
        Color::Cyan => out.push_str(&format!(";{}", base + 6)),
        Color::Gray => out.push_str(&format!(";{}", base + 7)),
        Color::DarkGray => out.push_str(&format!(";{}", bright_base)),
        Color::LightRed => out.push_str(&format!(";{}", bright_base + 1)),
        Color::LightGreen => out.push_str(&format!(";{}", bright_base + 2)),
        Color::LightYellow => out.push_str(&format!(";{}", bright_base + 3)),
        Color::LightBlue => out.push_str(&format!(";{}", bright_base + 4)),
        Color::LightMagenta => out.push_str(&format!(";{}", bright_base + 5)),
        Color::LightCyan => out.push_str(&format!(";{}", bright_base + 6)),
        Color::White => out.push_str(&format!(";{}", bright_base + 7)),
        Color::Indexed(idx) => {
            out.push_str(&format!(";{};5;{idx}", if is_bg { 48 } else { 38 }));
        }
        Color::Rgb(r, g, b) => {
            out.push_str(&format!(";{};2;{r};{g};{b}", if is_bg { 48 } else { 38 }));
        }
    }
}

fn write_cell_style(out: &mut String, fg: Color, bg: Color, mods: Modifier) {
    out.push_str("\x1b[0");
    if mods.contains(Modifier::BOLD) {
        out.push_str(";1");
    }
    if mods.contains(Modifier::DIM) {
        out.push_str(";2");
    }
    if mods.contains(Modifier::ITALIC) {
        out.push_str(";3");
    }
    if mods.contains(Modifier::UNDERLINED) {
        out.push_str(";4");
    }
    if mods.contains(Modifier::REVERSED) {
        out.push_str(";7");
    }
    write_sgr_color(out, fg, false);
    write_sgr_color(out, bg, true);
    out.push('m');
}

impl<W: Write> Backend for AnsiPtyBackend<W> {
    type Error = io::Error;

    fn draw<'a, I>(&mut self, content: I) -> io::Result<()>
    where
        I: Iterator<Item = (u16, u16, &'a Cell)>,
    {
        let mut frame = String::with_capacity(4096);
        let mut last_pos: Option<(u16, u16)> = None;
        let mut last_style: Option<(Color, Color, Modifier)> = None;

        for (x, y, cell) in content {
            let need_move = match last_pos {
                Some((lx, ly)) => !(ly == y && lx.saturating_add(1) == x),
                None => true,
            };
            if need_move {
                frame.push_str(&format!("\x1b[{};{}H", y + 1, x + 1));
            }
            let style = (cell.fg, cell.bg, cell.modifier);
            if last_style != Some(style) {
                write_cell_style(&mut frame, cell.fg, cell.bg, cell.modifier);
                last_style = Some(style);
            }
            let sym = cell.symbol();
            if sym.is_empty() {
                frame.push(' ');
            } else {
                frame.push_str(sym);
            }
            last_pos = Some((x, y));
            self.cursor = Position::new(x, y);
        }
        frame.push_str("\x1b[0m");
        self.writer.write_all(frame.as_bytes())
    }

    fn hide_cursor(&mut self) -> io::Result<()> {
        self.writer.write_all(b"\x1b[?25l")
    }

    fn show_cursor(&mut self) -> io::Result<()> {
        self.writer.write_all(b"\x1b[?25h")
    }

    fn get_cursor_position(&mut self) -> io::Result<Position> {
        Ok(self.cursor)
    }

    fn set_cursor_position<P: Into<Position>>(&mut self, position: P) -> io::Result<()> {
        let pos = position.into();
        self.cursor = pos;
        write!(self.writer, "\x1b[{};{}H", pos.y + 1, pos.x + 1)
    }

    fn clear(&mut self) -> io::Result<()> {
        self.writer.write_all(b"\x1b[2J\x1b[H")
    }

    fn clear_region(&mut self, clear_type: ClearType) -> io::Result<()> {
        match clear_type {
            ClearType::All => self.writer.write_all(b"\x1b[2J\x1b[H"),
            ClearType::AfterCursor => self.writer.write_all(b"\x1b[J"),
            ClearType::BeforeCursor => self.writer.write_all(b"\x1b[1J"),
            ClearType::CurrentLine => self.writer.write_all(b"\x1b[2K"),
            ClearType::UntilNewLine => self.writer.write_all(b"\x1b[K"),
        }
    }

    fn size(&self) -> io::Result<Size> {
        Ok(Size::new(self.cols, self.rows))
    }

    fn window_size(&mut self) -> io::Result<WindowSize> {
        Ok(WindowSize {
            columns_rows: Size::new(self.cols, self.rows),
            pixels: Size::new(0, 0),
        })
    }

    fn flush(&mut self) -> io::Result<()> {
        self.writer.flush()
    }
}

/// RAII guard switching guest PTY stdin (fd 0) to raw mode via `TCGETS`/`TCSETS` and restoring
/// the original termios on drop.
struct RawTermiosGuard {
    original: Option<Value>,
}

impl RawTermiosGuard {
    fn enter() -> Self {
        let Ok(orig) = os_posix::process::ioctl(0, IOCTL_TCGETS, Value::Null) else {
            return Self { original: None };
        };
        let Some(lflag) = orig.get("lflag").and_then(Value::as_u64) else {
            return Self { original: None };
        };
        let mut raw = orig.clone();
        raw["lflag"] = Value::from(lflag & !(TERMIOS_ICANON | TERMIOS_ECHO | TERMIOS_ISIG));
        if os_posix::process::ioctl(0, IOCTL_TCSETS, raw).is_ok() {
            Self {
                original: Some(orig),
            }
        } else {
            Self { original: None }
        }
    }
}

impl Drop for RawTermiosGuard {
    fn drop(&mut self) {
        if let Some(orig) = self.original.take() {
            let _ = os_posix::process::ioctl(0, IOCTL_TCSETS, orig);
        }
    }
}

fn query_pty_winsize() -> (u16, u16) {
    if let Ok(val) = os_posix::process::ioctl(1, IOCTL_TIOCGWINSZ, Value::Null) {
        let cols = val
            .get("columns")
            .or_else(|| val.get("cols"))
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|&n| n >= 20)
            .unwrap_or(80);
        let rows = val
            .get("rows")
            .and_then(Value::as_u64)
            .and_then(|n| u16::try_from(n).ok())
            .filter(|&n| n >= 10)
            .unwrap_or(24);
        return (cols, rows);
    }
    (80, 24)
}

/// Row displayed in the main `cfdisk` partition table (interleaving active GPT partitions and
/// unallocated free-space regions sorted by start sector).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TableRow {
    Partition(EditablePartition),
    FreeSpace(FreeRegion),
}

/// Bottom action bar item.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Action {
    New,
    Delete,
    Type,
    Rename,
    Write,
    Help,
    Quit,
}

impl Action {
    fn label(self) -> &'static str {
        match self {
            Self::New => "New",
            Self::Delete => "Delete",
            Self::Type => "Type",
            Self::Rename => "Rename",
            Self::Write => "Write",
            Self::Help => "Help",
            Self::Quit => "Quit",
        }
    }
}

/// Active modal dialog overlay in `cfdisk`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModalState {
    None,
    SelectLabel,
    NewSize {
        free: FreeRegion,
        input: String,
    },
    SelectType {
        part_num: u32,
        selected: usize,
    },
    Rename {
        part_num: u32,
        input: String,
    },
    ConfirmWrite {
        input: String,
    },
    Help,
}

/// Full interactive `cfdisk` application state (renderable on either `AnsiPtyBackend` or
/// `ratatui::backend::TestBackend`).
pub struct CfdiskApp {
    pub editor: PartitionEditor,
    rows: Vec<TableRow>,
    selected_row: usize,
    selected_action: usize,
    pub modal: ModalState,
    pub status: String,
    pub should_quit: bool,
}

impl CfdiskApp {
    pub fn new(editor: PartitionEditor) -> Self {
        let modal = if editor.has_gpt() {
            ModalState::None
        } else {
            ModalState::SelectLabel
        };
        let status = if editor.read_only() {
            "Read-only mode: changes cannot be written.".into()
        } else if editor.has_gpt() {
            "Use arrows to navigate, Enter to select action, 'q' to quit.".into()
        } else {
            "No GPT disklabel detected. Press Enter to initialize 'gpt' label.".into()
        };
        let mut app = Self {
            editor,
            rows: Vec::new(),
            selected_row: 0,
            selected_action: 0,
            modal,
            status,
            should_quit: false,
        };
        app.rebuild_rows();
        app
    }

    pub fn rebuild_rows(&mut self) {
        let mut combined: Vec<(u64, TableRow)> = Vec::new();
        for p in self.editor.partitions() {
            combined.push((p.first_lba, TableRow::Partition(p.clone())));
        }
        for r in self.editor.free_regions() {
            combined.push((r.first_lba, TableRow::FreeSpace(r)));
        }
        combined.sort_by_key(|(start, _)| *start);
        self.rows = combined.into_iter().map(|(_, row)| row).collect();
        if self.selected_row >= self.rows.len() {
            self.selected_row = self.rows.len().saturating_sub(1);
        }
        let actions = self.available_actions();
        if self.selected_action >= actions.len() {
            self.selected_action = 0;
        }
    }

    pub fn current_row(&self) -> Option<&TableRow> {
        self.rows.get(self.selected_row)
    }

    pub fn available_actions(&self) -> Vec<Action> {
        let mut actions = Vec::new();
        match self.current_row() {
            Some(TableRow::FreeSpace(_)) => {
                actions.push(Action::New);
            }
            Some(TableRow::Partition(_)) => {
                actions.push(Action::Delete);
                actions.push(Action::Type);
                actions.push(Action::Rename);
            }
            None => {}
        }
        actions.push(Action::Write);
        actions.push(Action::Help);
        actions.push(Action::Quit);
        actions
    }

    pub fn handle_key(&mut self, key: KeyEvent) {
        if key == KeyEvent::CtrlC {
            self.should_quit = true;
            return;
        }

        match &mut self.modal {
            ModalState::SelectLabel => match key {
                KeyEvent::Enter => match self.editor.create_gpt(None) {
                    Ok(guid) => {
                        self.modal = ModalState::None;
                        self.status = format!(
                            "Created new GPT disklabel ({}).",
                            guid.to_uuid_string().to_ascii_uppercase()
                        );
                        self.rebuild_rows();
                    }
                    Err(e) => {
                        self.status = format!("Error: {e}");
                    }
                },
                KeyEvent::Esc | KeyEvent::Char('q') => {
                    self.should_quit = true;
                }
                _ => {}
            },
            ModalState::Help => match key {
                KeyEvent::Esc | KeyEvent::Enter | KeyEvent::Char('q') | KeyEvent::Char('h') => {
                    self.modal = ModalState::None;
                }
                _ => {}
            },
            ModalState::NewSize { free, input } => match key {
                KeyEvent::Esc => {
                    self.modal = ModalState::None;
                    self.status = "Cancelled new partition.".into();
                }
                KeyEvent::Backspace => {
                    input.pop();
                }
                KeyEvent::Char(c) if c.is_ascii_alphanumeric() || c == '+' || c == '.' => {
                    if input.len() < 24 {
                        input.push(c);
                    }
                }
                KeyEvent::Enter => {
                    let region = *free;
                    let raw = input.trim().to_string();
                    let aligned_start = region.aligned_start();
                    let max_size_str = format_human_size(
                        region
                            .last_lba
                            .saturating_sub(aligned_start)
                            .saturating_add(1)
                            * 512,
                    );
                    let end_spec = if raw.is_empty() || raw.eq_ignore_ascii_case(&max_size_str) {
                        None
                    } else if raw.starts_with('+') {
                        Some(raw.as_str())
                    } else {
                        Some(raw.as_str())
                    };
                    let res = self.editor.new_partition(
                        None,
                        Some(aligned_start),
                        end_spec,
                        None,
                        None,
                    );
                    self.modal = ModalState::None;
                    match res {
                        Ok(p) => {
                            self.status = format!(
                                "Created partition {} ({}, {}).",
                                p.number,
                                format_human_size(p.size_bytes()),
                                partition_type_display(&p.type_guid)
                            );
                            self.rebuild_rows();
                            if let Some(pos) = self.rows.iter().position(|r| {
                                matches!(r, TableRow::Partition(ep) if ep.number == p.number)
                            }) {
                                self.selected_row = pos;
                            }
                        }
                        Err(e) => {
                            self.status = format!("Error: {e}");
                        }
                    }
                }
                _ => {}
            },
            ModalState::SelectType { part_num, selected } => match key {
                KeyEvent::Esc | KeyEvent::Char('q') => {
                    self.modal = ModalState::None;
                    self.status = "Cancelled type change.".into();
                }
                KeyEvent::Up | KeyEvent::Char('k') => {
                    *selected = selected.saturating_sub(1);
                }
                KeyEvent::Down | KeyEvent::Char('j') => {
                    if *selected + 1 < PARTITION_TYPE_PRESETS.len() {
                        *selected += 1;
                    }
                }
                KeyEvent::Enter => {
                    let pnum = *part_num;
                    let preset = PARTITION_TYPE_PRESETS[*selected];
                    self.modal = ModalState::None;
                    match self.editor.set_type(pnum, preset.alias) {
                        Ok(_) => {
                            self.status = format!(
                                "Changed type of partition {pnum} to '{}'.",
                                preset.label
                            );
                            self.rebuild_rows();
                        }
                        Err(e) => {
                            self.status = format!("Error: {e}");
                        }
                    }
                }
                _ => {}
            },
            ModalState::Rename { part_num, input } => match key {
                KeyEvent::Esc => {
                    self.modal = ModalState::None;
                    self.status = "Cancelled rename.".into();
                }
                KeyEvent::Backspace => {
                    input.pop();
                }
                KeyEvent::Char(c) if !c.is_control() => {
                    if input.len() < 36 {
                        input.push(c);
                    }
                }
                KeyEvent::Enter => {
                    let pnum = *part_num;
                    let new_name = input.trim().to_string();
                    self.modal = ModalState::None;
                    match self.editor.set_name(pnum, &new_name) {
                        Ok(_) => {
                            self.status = format!("Renamed partition {pnum} to '{new_name}'.");
                            self.rebuild_rows();
                        }
                        Err(e) => {
                            self.status = format!("Error: {e}");
                        }
                    }
                }
                _ => {}
            },
            ModalState::ConfirmWrite { input } => match key {
                KeyEvent::Esc => {
                    self.modal = ModalState::None;
                    self.status = "Write cancelled.".into();
                }
                KeyEvent::Backspace => {
                    input.pop();
                }
                KeyEvent::Char(c) if c.is_ascii_alphabetic() => {
                    if input.len() < 8 {
                        input.push(c);
                    }
                }
                KeyEvent::Enter => {
                    let answer = input.trim().to_ascii_lowercase();
                    self.modal = ModalState::None;
                    if answer == "yes" {
                        match self.editor.write() {
                            Ok(msg) => {
                                self.status = msg.replace('\n', " ");
                                self.rebuild_rows();
                            }
                            Err(e) => {
                                self.status = format!("Write failed: {e}");
                            }
                        }
                    } else {
                        self.status = "Did not write partition table (type 'yes' to confirm).".into();
                    }
                }
                _ => {}
            },
            ModalState::None => self.handle_main_key(key),
        }
    }

    fn handle_main_key(&mut self, key: KeyEvent) {
        let actions = self.available_actions();
        match key {
            KeyEvent::Up | KeyEvent::Char('k') => {
                if self.selected_row > 0 {
                    self.selected_row -= 1;
                    self.selected_action = 0;
                }
            }
            KeyEvent::Down | KeyEvent::Char('j') => {
                if self.selected_row + 1 < self.rows.len() {
                    self.selected_row += 1;
                    self.selected_action = 0;
                }
            }
            KeyEvent::Left | KeyEvent::BackTab => {
                if !actions.is_empty() {
                    self.selected_action = if self.selected_action == 0 {
                        actions.len() - 1
                    } else {
                        self.selected_action - 1
                    };
                }
            }
            KeyEvent::Right | KeyEvent::Tab => {
                if !actions.is_empty() {
                    self.selected_action = (self.selected_action + 1) % actions.len();
                }
            }
            KeyEvent::Enter => {
                if let Some(&act) = actions.get(self.selected_action) {
                    self.trigger_action(act);
                }
            }
            KeyEvent::Char('n') | KeyEvent::Char('N') => self.trigger_action(Action::New),
            KeyEvent::Char('d') | KeyEvent::Char('D') => self.trigger_action(Action::Delete),
            KeyEvent::Char('t') | KeyEvent::Char('T') => self.trigger_action(Action::Type),
            KeyEvent::Char('r') | KeyEvent::Char('R') => self.trigger_action(Action::Rename),
            KeyEvent::Char('w') | KeyEvent::Char('W') => self.trigger_action(Action::Write),
            KeyEvent::Char('h') | KeyEvent::Char('?') => self.trigger_action(Action::Help),
            KeyEvent::Char('q') | KeyEvent::Char('Q') => self.trigger_action(Action::Quit),
            KeyEvent::Esc => {
                // Esc cancels dialogs; on main view never silently discard unsaved work!
                self.status = "Press 'q' to quit (or 'w' to write changes).".into();
            }
            _ => {}
        }
    }

    fn trigger_action(&mut self, action: Action) {
        match action {
            Action::New => match self.current_row().cloned() {
                Some(TableRow::FreeSpace(free)) => {
                    let aligned_start = free.aligned_start();
                    let max_bytes = free
                        .last_lba
                        .saturating_sub(aligned_start)
                        .saturating_add(1)
                        * 512;
                    self.modal = ModalState::NewSize {
                        free,
                        input: format_human_size(max_bytes),
                    };
                }
                _ => {
                    self.status = "Select a Free space row before pressing New.".into();
                }
            },
            Action::Delete => match self.current_row().cloned() {
                Some(TableRow::Partition(p)) => match self.editor.delete_partition(p.number) {
                    Ok(_) => {
                        self.status = format!("Partition {} deleted.", p.number);
                        self.rebuild_rows();
                    }
                    Err(e) => {
                        self.status = format!("Error: {e}");
                    }
                },
                _ => {
                    self.status = "Select an existing partition to delete.".into();
                }
            },
            Action::Type => match self.current_row().cloned() {
                Some(TableRow::Partition(p)) => {
                    let current_idx = PARTITION_TYPE_PRESETS
                        .iter()
                        .position(|pr| pr.guid == p.type_guid)
                        .unwrap_or(1);
                    self.modal = ModalState::SelectType {
                        part_num: p.number,
                        selected: current_idx,
                    };
                }
                _ => {
                    self.status = "Select an existing partition to change its type.".into();
                }
            },
            Action::Rename => match self.current_row().cloned() {
                Some(TableRow::Partition(p)) => {
                    self.modal = ModalState::Rename {
                        part_num: p.number,
                        input: p.name,
                    };
                }
                _ => {
                    self.status = "Select an existing partition to rename.".into();
                }
            },
            Action::Write => {
                if self.editor.read_only() {
                    self.status = "Cannot write: device is opened read-only.".into();
                    return;
                }
                self.modal = ModalState::ConfirmWrite {
                    input: String::new(),
                };
            }
            Action::Help => {
                self.modal = ModalState::Help;
            }
            Action::Quit => {
                self.should_quit = true;
            }
        }
    }

    /// Render the full `cfdisk` TUI screen into a `ratatui::Frame`.
    pub fn render(&self, frame: &mut ratatui::Frame<'_>) {
        let area = frame.area();
        let chunks = Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(4),
                Constraint::Min(6),
                Constraint::Length(3),
                Constraint::Length(2),
            ])
            .split(area);

        // 1. Header
        let disk_label = self.editor.device_label();
        let size_str = format_human_size(self.editor.disk_size_bytes());
        let label_type = if self.editor.has_gpt() { "gpt" } else { "none" };
        let guid_str = self
            .editor
            .disk_guid()
            .map(|g| g.to_uuid_string().to_ascii_uppercase())
            .unwrap_or_else(|| "-".into());
        let dirty_tag = if self.editor.is_dirty() { " [MODIFIED]" } else { "" };
        let header = Paragraph::new(vec![
            Line::from(vec![
                Span::styled(
                    format!(" Disk: {disk_label}{dirty_tag}"),
                    Style::default().fg(Color::Cyan).add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(format!(
                " Size: {size_str}, {} bytes, {} sectors",
                self.editor.disk_size_bytes(),
                self.editor.total_sectors()
            )),
            Line::from(format!(
                " Label: {label_type}, identifier: {guid_str}"
            )),
        ])
        .block(Block::default().borders(Borders::BOTTOM));
        frame.render_widget(header, chunks[0]);

        // 2. Main partition & free-space table
        let table_rows: Vec<Row<'_>> = self
            .rows
            .iter()
            .map(|row| match row {
                TableRow::Partition(p) => {
                    let dev = p.device_path(&disk_label);
                    let tname = if p.name.is_empty() {
                        partition_type_display(&p.type_guid).to_string()
                    } else {
                        format!("{} ({})", partition_type_display(&p.type_guid), p.name)
                    };
                    Row::new(vec![
                        dev,
                        p.first_lba.to_string(),
                        p.last_lba.to_string(),
                        p.sectors().to_string(),
                        format_human_size(p.size_bytes()),
                        tname,
                    ])
                }
                TableRow::FreeSpace(r) => Row::new(vec![
                    "Free space".to_string(),
                    r.first_lba.to_string(),
                    r.last_lba.to_string(),
                    r.sectors().to_string(),
                    format_human_size(r.size_bytes()),
                    String::new(),
                ])
                .style(Style::default().fg(Color::Green)),
            })
            .collect();

        let header_row = Row::new(vec!["Device", "Start", "End", "Sectors", "Size", "Type"])
            .style(Style::default().add_modifier(Modifier::BOLD | Modifier::UNDERLINED));
        let widths = [
            Constraint::Length(16),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(10),
            Constraint::Length(8),
            Constraint::Min(18),
        ];
        let table = Table::new(table_rows, widths)
            .header(header_row)
            .row_highlight_style(Style::default().add_modifier(Modifier::REVERSED));
        let mut table_state = TableState::default();
        if !self.rows.is_empty() {
            table_state.select(Some(self.selected_row));
        }
        frame.render_stateful_widget(table, chunks[1], &mut table_state);

        // 3. Action bar
        let actions = self.available_actions();
        let mut spans = Vec::new();
        spans.push(Span::raw(" "));
        for (idx, act) in actions.iter().enumerate() {
            let label = format!("[ {} ]", act.label());
            let style = if idx == self.selected_action && self.modal == ModalState::None {
                Style::default()
                    .fg(Color::Black)
                    .bg(Color::White)
                    .add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::Yellow)
            };
            spans.push(Span::styled(label, style));
            spans.push(Span::raw("  "));
        }
        let action_bar = Paragraph::new(Line::from(spans))
            .block(Block::default().borders(Borders::TOP));
        frame.render_widget(action_bar, chunks[2]);

        // 4. Status bar
        let status_bar = Paragraph::new(Line::from(vec![Span::styled(
            format!(" {}", self.status),
            Style::default().fg(Color::Cyan),
        )]));
        frame.render_widget(status_bar, chunks[3]);

        // 5. Modal overlay (if active)
        match &self.modal {
            ModalState::None => {}
            ModalState::SelectLabel => {
                let popup = centered_rect(54, 7, area);
                frame.render_widget(Clear, popup);
                let p = Paragraph::new(vec![
                    Line::from("Select label type:"),
                    Line::from(""),
                    Line::from(Span::styled(
                        " > gpt  (GUID Partition Table)",
                        Style::default().add_modifier(Modifier::REVERSED | Modifier::BOLD),
                    )),
                    Line::from(""),
                    Line::from("Press Enter to create GPT, or 'q' to quit."),
                ])
                .block(
                    Block::default()
                        .title(" Disklabel ")
                        .borders(Borders::ALL),
                );
                frame.render_widget(p, popup);
            }
            ModalState::NewSize { free, input } => {
                let popup = centered_rect(56, 7, area);
                frame.render_widget(Clear, popup);
                let max_sz = format_human_size(free.size_bytes());
                let p = Paragraph::new(vec![
                    Line::from(format!("Partition size (max {max_sz}, e.g. 40M, 1G):")),
                    Line::from(""),
                    Line::from(Span::styled(
                        format!(" > {input}_"),
                        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                    )),
                    Line::from(""),
                    Line::from("Enter to confirm, Esc to cancel."),
                ])
                .block(
                    Block::default()
                        .title(" New Partition ")
                        .borders(Borders::ALL),
                );
                frame.render_widget(p, popup);
            }
            ModalState::SelectType { part_num, selected } => {
                let popup = centered_rect(58, 13, area);
                frame.render_widget(Clear, popup);
                let items: Vec<ListItem<'_>> = PARTITION_TYPE_PRESETS
                    .iter()
                    .map(|pr| {
                        ListItem::new(format!(
                            " {:<7} {:<24} {}",
                            pr.alias,
                            pr.label,
                            &pr.guid.to_uuid_string()[..8]
                        ))
                    })
                    .collect();
                let list = List::new(items)
                    .block(
                        Block::default()
                            .title(format!(" Partition {part_num} Type (Enter/Esc) "))
                            .borders(Borders::ALL),
                    )
                    .highlight_style(Style::default().add_modifier(Modifier::REVERSED));
                let mut st = ListState::default();
                st.select(Some(*selected));
                frame.render_stateful_widget(list, popup, &mut st);
            }
            ModalState::Rename { part_num, input } => {
                let popup = centered_rect(54, 7, area);
                frame.render_widget(Clear, popup);
                let p = Paragraph::new(vec![
                    Line::from(format!("New GPT name for partition {part_num}:")),
                    Line::from(""),
                    Line::from(Span::styled(
                        format!(" > {input}_"),
                        Style::default().fg(Color::Yellow).add_modifier(Modifier::BOLD),
                    )),
                    Line::from(""),
                    Line::from("Enter to save, Esc to cancel."),
                ])
                .block(
                    Block::default()
                        .title(" Rename Partition ")
                        .borders(Borders::ALL),
                );
                frame.render_widget(p, popup);
            }
            ModalState::ConfirmWrite { input } => {
                let popup = centered_rect(64, 7, area);
                frame.render_widget(Clear, popup);
                let p = Paragraph::new(vec![
                    Line::from("Write the partition table to disk?"),
                    Line::from("Type 'yes' to confirm, or Esc to cancel:"),
                    Line::from(""),
                    Line::from(Span::styled(
                        format!(" > {input}_"),
                        Style::default().fg(Color::Red).add_modifier(Modifier::BOLD),
                    )),
                ])
                .block(
                    Block::default()
                        .title(" Confirm Write ")
                        .borders(Borders::ALL),
                );
                frame.render_widget(p, popup);
            }
            ModalState::Help => {
                let popup = centered_rect(62, 12, area);
                frame.render_widget(Clear, popup);
                let p = Paragraph::new(vec![
                    Line::from(" Up/Down (k/j) : Select partition or free space"),
                    Line::from(" Left/Right/Tab: Select bottom action button"),
                    Line::from(" Enter         : Execute selected action"),
                    Line::from(" n             : New partition in selected free space"),
                    Line::from(" d             : Delete selected partition"),
                    Line::from(" t             : Change selected partition type"),
                    Line::from(" r             : Rename selected partition"),
                    Line::from(" w             : Write GPT table to disk"),
                    Line::from(" q / Esc       : Quit"),
                ])
                .block(Block::default().title(" cfdisk Help ").borders(Borders::ALL));
                frame.render_widget(p, popup);
            }
        }
    }
}

fn centered_rect(width: u16, height: u16, area: Rect) -> Rect {
    let w = width.min(area.width.saturating_sub(2)).max(20.min(area.width));
    let h = height.min(area.height.saturating_sub(2)).max(5.min(area.height));
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}

/// Drive a complete `cfdisk` interactive session over any `ratatui::backend::Backend` and key
/// sequence (used directly in deterministic TUI tests and the live PTY loop).
pub fn drive_keys<B: Backend>(
    app: &mut CfdiskApp,
    terminal: &mut Terminal<B>,
    keys: &[KeyEvent],
) -> Result<(), B::Error> {
    terminal.draw(|f| app.render(f))?;
    for &key in keys {
        app.handle_key(key);
        terminal.draw(|f| app.render(f))?;
        if app.should_quit {
            break;
        }
    }
    Ok(())
}

pub fn run_with_target(target: Box<dyn PartitionTarget>) -> Result<i32, String> {
    let editor = PartitionEditor::open(target)?;
    let mut app = CfdiskApp::new(editor);
    let _termios_guard = RawTermiosGuard::enter();
    let (cols, rows) = query_pty_winsize();
    let mut backend = AnsiPtyBackend::new(io::stdout(), cols, rows);
    backend.enter_alt_screen().map_err(|e| e.to_string())?;
    let mut terminal = Terminal::new(backend).map_err(|e| e.to_string())?;

    let mut stdin = io::stdin();
    let mut buf = [0u8; 32];
    let mut pending: Vec<u8> = Vec::with_capacity(32);
    let loop_res = (|| -> io::Result<()> {
        loop {
            let (c, r) = query_pty_winsize();
            terminal.backend_mut().set_dimensions(c, r);
            terminal.draw(|f| app.render(f))?;
            if app.should_quit {
                break;
            }
            let n = stdin.read(&mut buf)?;
            if n == 0 {
                if !pending.is_empty()
                    && let Some((ev, _)) = parse_key_bytes(&pending)
                {
                    app.handle_key(ev);
                }
                break;
            }
            pending.extend_from_slice(&buf[..n]);
            while !pending.is_empty() {
                match parse_key_bytes_stream(&pending) {
                    Some(KeyParse::Complete(ev, used)) => {
                        pending.drain(..used.max(1));
                        app.handle_key(ev);
                        if app.should_quit {
                            break;
                        }
                    }
                    Some(KeyParse::Incomplete) => {
                        if pending.len() > 8 {
                            pending.drain(..1);
                        }
                        break;
                    }
                    None => break,
                }
            }
        }
        Ok(())
    })();

    let _ = terminal.backend_mut().leave_alt_screen();
    loop_res.map_err(|e| e.to_string())?;
    Ok(0)
}

pub fn run(args: &[String]) -> i32 {
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return 0;
    }
    let path = match args {
        [] => "/dev/vd0".to_string(),
        [p] if !p.starts_with('-') => p.clone(),
        [flag, ..] if flag.starts_with('-') => {
            eprintln!("cfdisk: unsupported option '{flag}'");
            return 2;
        }
        _ => {
            eprintln!("cfdisk: expected at most one DEVICE operand");
            return 2;
        }
    };
    let target = match OsPartitionTarget::open(&path, false) {
        Ok(t) => Box::new(t) as Box<dyn PartitionTarget>,
        Err(e) => {
            eprintln!("cfdisk: cannot open {path}: {e}");
            return 1;
        }
    };
    match run_with_target(target) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("cfdisk: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cowfs::gpt::{GPT_TYPE_ESP, GPT_TYPE_LUKS};
    use ratatui::backend::TestBackend;

    fn buffer_to_text(backend: &TestBackend) -> String {
        let buf = backend.buffer();
        let mut lines = Vec::new();
        for y in 0..buf.area.height {
            let mut line = String::new();
            for x in 0..buf.area.width {
                line.push_str(buf[(x, y)].symbol());
            }
            lines.push(line.trim_end().to_string());
        }
        lines.join("\n")
    }

    #[test]
    fn ansi_key_parser_handles_arrows_and_controls() {
        assert_eq!(parse_key_bytes(b"\x1b[A"), Some((KeyEvent::Up, 3)));
        assert_eq!(parse_key_bytes(b"\x1b[B"), Some((KeyEvent::Down, 3)));
        assert_eq!(parse_key_bytes(b"\x1b[C"), Some((KeyEvent::Right, 3)));
        assert_eq!(parse_key_bytes(b"\x1b[D"), Some((KeyEvent::Left, 3)));
        assert_eq!(parse_key_bytes(b"\x1b[Z"), Some((KeyEvent::BackTab, 3)));
        assert_eq!(parse_key_bytes(b"\r"), Some((KeyEvent::Enter, 1)));
        assert_eq!(parse_key_bytes(b"\x03"), Some((KeyEvent::CtrlC, 1)));
        assert_eq!(parse_key_bytes(b"q"), Some((KeyEvent::Char('q'), 1)));

        // Split escape sequence across two PTY reads must buffer and decode as Up (never Esc)!
        let mut pending = Vec::new();
        pending.extend_from_slice(b"\x1b");
        assert_eq!(parse_key_bytes_stream(&pending), Some(KeyParse::Incomplete));
        pending.extend_from_slice(b"[");
        assert_eq!(parse_key_bytes_stream(&pending), Some(KeyParse::Incomplete));
        pending.extend_from_slice(b"A");
        assert_eq!(
            parse_key_bytes_stream(&pending),
            Some(KeyParse::Complete(KeyEvent::Up, 3))
        );
    }

    #[test]
    fn ansi_pty_backend_emits_clean_vt100_without_crossterm() {
        let mut out = Vec::new();
        {
            let backend = AnsiPtyBackend::new(&mut out, 80, 24);
            let mut term = Terminal::new(backend).unwrap();
            term.draw(|f| {
                let p = Paragraph::new("Hello cfdisk");
                f.render_widget(p, f.area());
            })
            .unwrap();
        }
        let rendered = String::from_utf8(out).unwrap();
        // Differential rendering skips unchanged space cell at (5,0) and jumps to (6,0).
        assert!(rendered.contains("Hello"), "rendered={rendered:?}");
        assert!(rendered.contains("cfdisk"), "rendered={rendered:?}");
        assert!(rendered.contains("\x1b[1;7H"), "rendered={rendered:?}");
    }

    #[test]
    fn cfdisk_tui_creates_gpt_esp_and_luks_and_renders_deterministic_buffer() {
        let dir = std::env::temp_dir().join(format!("os-cfdisk-tui-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&dir);
        let img = dir.join("tui-disk.img");
        {
            let f = std::fs::File::create(&img).unwrap();
            f.set_len(128 * 1024 * 1024).unwrap();
        }
        let img_str = img.to_str().unwrap().to_string();

        let target = OsPartitionTarget::open_image_file(&img_str, false).unwrap();
        let editor = PartitionEditor::open(Box::new(target)).unwrap();
        let mut app = CfdiskApp::new(editor);

        let backend = TestBackend::new(80, 24);
        let mut terminal = Terminal::new(backend).unwrap();

        // 1. Initial frame shows Disklabel selection dialog for blank disk.
        terminal.draw(|f| app.render(f)).unwrap();
        let initial_screen = buffer_to_text(terminal.backend());
        assert!(initial_screen.contains("Select label type"));
        assert!(initial_screen.contains("gpt"));

        // 2. Initialize GPT, create 40M partition 1, set type -> EFI System (index 0),
        //    select remaining Free space, create partition 2 (default remaining), set type -> Linux LUKS (index 2),
        //    Write -> type "yes" + Enter.
        let mut keys = vec![
            KeyEvent::Enter, // Confirm GPT label
            KeyEvent::Char('n'), // Open New Size dialog (pre-filled with max size)
        ];
        // Clear pre-filled max size with backspaces, then type "40M" + Enter.
        for _ in 0..8 {
            keys.push(KeyEvent::Backspace);
        }
        keys.extend([
            KeyEvent::Char('4'),
            KeyEvent::Char('0'),
            KeyEvent::Char('M'),
            KeyEvent::Enter,
            // Change type of partition 1 from default Linux filesystem (index 1) -> EFI System (index 0).
            KeyEvent::Char('t'),
            KeyEvent::Up,
            KeyEvent::Enter,
            // Move down to remaining Free space and create partition 2 with remaining size.
            KeyEvent::Down,
            KeyEvent::Char('n'),
            KeyEvent::Enter,
            // Change type of partition 2 from default Linux filesystem (index 1) -> Linux LUKS (index 2).
            KeyEvent::Char('t'),
            KeyEvent::Down,
            KeyEvent::Enter,
            // Write and confirm with "yes".
            KeyEvent::Char('w'),
            KeyEvent::Char('y'),
            KeyEvent::Char('e'),
            KeyEvent::Char('s'),
            KeyEvent::Enter,
        ]);

        drive_keys(&mut app, &mut terminal, &keys).unwrap();
        let final_screen = buffer_to_text(terminal.backend());
        assert!(final_screen.contains("Label: gpt"), "screen:\n{final_screen}");
        assert!(final_screen.contains("EFI System"), "screen:\n{final_screen}");
        assert!(final_screen.contains("Linux LUKS"), "screen:\n{final_screen}");
        assert!(
            final_screen.contains("The partition table has been altered."),
            "screen:\n{final_screen}"
        );
        assert!(!app.editor.is_dirty());

        // Re-open the disk image cleanly and verify both GPT partitions persisted!
        let verify_target = OsPartitionTarget::open_image_file(&img_str, true).unwrap();
        let verify_ed = PartitionEditor::open(Box::new(verify_target)).unwrap();
        assert!(verify_ed.has_gpt());
        assert_eq!(verify_ed.partitions().len(), 2);
        assert_eq!(verify_ed.partitions()[0].type_guid, GPT_TYPE_ESP);
        assert_eq!(verify_ed.partitions()[0].size_bytes(), 40 * 1024 * 1024);
        assert_eq!(verify_ed.partitions()[1].type_guid, GPT_TYPE_LUKS);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
