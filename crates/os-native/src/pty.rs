//! Pure-Rust POSIX PTY subsystem (`Send + Sync`), porting `web/kernel/pty.js` + adding
//! 64 KiB output scrollback and multi-client remote seat/PTY fan-out (`HostAdapter v2`).

use crate::pipes::PipeBuf;
use abi::Errno;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;

pub mod ioctl {
    pub const TCGETS: u32 = 0x5401;
    pub const TCSETS: u32 = 0x5402;
    pub const TCSETSW: u32 = 0x5403;
    pub const TCSETSF: u32 = 0x5404;
    pub const TIOCSCTTY: u32 = 0x540e;
    pub const TIOCGPGRP: u32 = 0x540f;
    pub const TIOCSPGRP: u32 = 0x5410;
    pub const TIOCGWINSZ: u32 = 0x5413;
    pub const TIOCSWINSZ: u32 = 0x5414;
    pub const TIOCNOTTY: u32 = 0x5422;
    pub const TIOCGSID: u32 = 0x5429;
    pub const TIOCGPTN: u32 = 0x8004_5430;
    pub const TIOCSPTLCK: u32 = 0x4004_5431;
    pub const TIOCGPTLCK: u32 = 0x8004_5439;
}

pub mod iflag {
    pub const INLCR: u32 = 64;
    pub const IGNCR: u32 = 128;
    pub const ICRNL: u32 = 256;
    pub const SUPPORTED: u32 = INLCR | IGNCR | ICRNL;
}

pub mod oflag {
    pub const OPOST: u32 = 1;
    pub const ONLCR: u32 = 4;
    pub const SUPPORTED: u32 = OPOST | ONLCR;
}

pub mod lflag {
    pub const ISIG: u32 = 1;
    pub const ICANON: u32 = 2;
    pub const ECHO: u32 = 8;
    pub const ECHOE: u32 = 16;
    pub const ECHOK: u32 = 32;
    pub const ECHONL: u32 = 64;
    pub const NOFLSH: u32 = 128;
    pub const TOSTOP: u32 = 256;
    pub const ECHOCTL: u32 = 512;
    pub const SUPPORTED: u32 =
        ISIG | ICANON | ECHO | ECHOE | ECHOK | ECHONL | NOFLSH | TOSTOP | ECHOCTL;
}

pub mod cc {
    pub const VINTR: usize = 0;
    pub const VQUIT: usize = 1;
    pub const VERASE: usize = 2;
    pub const VKILL: usize = 3;
    pub const VEOF: usize = 4;
    pub const VTIME: usize = 5;
    pub const VMIN: usize = 6;
    pub const VSUSP: usize = 10;
}

const SUBSCRIBER_CHUNKS: usize = 256;
const OUTPUT_CHUNK: usize = 4096;
pub const SCROLLBACK_MAX: usize = 64 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Termios {
    pub iflag: u32,
    pub oflag: u32,
    pub cflag: u32,
    pub lflag: u32,
    pub cc: Vec<u8>,
}

impl Default for Termios {
    fn default() -> Self {
        let mut cc_arr = vec![0u8; 32];
        cc_arr[cc::VINTR] = 3;
        cc_arr[cc::VQUIT] = 28;
        cc_arr[cc::VERASE] = 127;
        cc_arr[cc::VKILL] = 21;
        cc_arr[cc::VEOF] = 4;
        cc_arr[cc::VMIN] = 1;
        cc_arr[cc::VSUSP] = 26;
        Self {
            iflag: iflag::ICRNL,
            oflag: oflag::OPOST | oflag::ONLCR,
            cflag: 0xb0,
            lflag: lflag::ISIG
                | lflag::ICANON
                | lflag::ECHO
                | lflag::ECHOE
                | lflag::ECHOK
                | lflag::ECHOCTL,
            cc: cc_arr,
        }
    }
}

impl Termios {
    pub fn validate(&self) -> Result<(), Errno> {
        if self.cc.len() != 32 {
            return Err(Errno::EINVAL);
        }
        if self.cflag != 0xb0
            || (self.iflag & !iflag::SUPPORTED) != 0
            || (self.oflag & !oflag::SUPPORTED) != 0
            || (self.lflag & !lflag::SUPPORTED) != 0
        {
            return Err(Errno::EOPNOTSUPP);
        }
        Ok(())
    }

    pub fn canonical(&self) -> bool {
        (self.lflag & lflag::ICANON) != 0
    }

    pub fn echo(&self) -> bool {
        (self.lflag & lflag::ECHO) != 0
    }

    pub fn matches(&self, index: usize, byte: u8) -> bool {
        let v = self.cc.get(index).copied().unwrap_or(0);
        v != 0 && v == byte
    }

    pub fn transform_output(&self, data: &[u8]) -> Vec<u8> {
        if (self.oflag & (oflag::OPOST | oflag::ONLCR)) != (oflag::OPOST | oflag::ONLCR) {
            return data.to_vec();
        }
        let extra = data.iter().filter(|&&b| b == b'\n').count();
        if extra == 0 {
            return data.to_vec();
        }
        let mut out = Vec::with_capacity(data.len() + extra);
        for &b in data {
            if b == b'\n' {
                out.push(b'\r');
            }
            out.push(b);
        }
        out
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WinSize {
    pub columns: u16,
    pub rows: u16,
    #[serde(default)]
    pub width: u16,
    #[serde(default)]
    pub height: u16,
}

impl Default for WinSize {
    fn default() -> Self {
        Self {
            columns: 80,
            rows: 24,
            width: 0,
            height: 0,
        }
    }
}

impl WinSize {
    pub fn validate(&self) -> Result<(), Errno> {
        if self.columns == 0 || self.rows == 0 {
            return Err(Errno::EINVAL);
        }
        Ok(())
    }
}

/// Callback invoked by a PTY when `ISIG` or resize requires signalling the foreground pgrp.
pub type PtySignalHook = Arc<dyn Fn(u32, u8) + Send + Sync>;
/// Callback invoked when the last master handle of a PTY drops: `(pty_number, pgrp, sid)`.
pub type PtyHangupHook = Arc<dyn Fn(u32, u32, u32) + Send + Sync>;

struct PtyInner {
    owner_uid: u32,
    owner_gid: u32,
    termios: Termios,
    winsize: WinSize,
    pgrp: u32,
    session: u32,
    locked: bool,
    hungup: bool,
    master_refs: usize,
    slave_refs: usize,
    line_buf: Vec<u8>,
    scrollback: VecDeque<u8>,
    subscribers: HashMap<u64, mpsc::Sender<Vec<u8>>>,
    seat_output: bool,
    slave_closed: bool,
}

/// One live PTY pair (`/dev/ptmx` master <-> `/dev/pts/<number>` slave).
pub struct PtyInstance {
    pub number: u32,
    /// Master -> Slave input queue (read by slave processes).
    pub slave_in: Arc<PipeBuf>,
    /// Slave -> Master output queue (read by master fd holders).
    pub master_in: Arc<PipeBuf>,
    inner: Mutex<PtyInner>,
    next_sub: AtomicU64,
    signal_hook: PtySignalHook,
    hangup_hook: PtyHangupHook,
}

impl PtyInstance {
    pub fn new(
        number: u32,
        owner_uid: u32,
        owner_gid: u32,
        locked: bool,
        signal_hook: PtySignalHook,
        hangup_hook: PtyHangupHook,
    ) -> Arc<Self> {
        // Master holds a reader+writer reference on `slave_in` so buffered input survives
        // between slave processes; master holds reader on `master_in` and slave writes to it.
        let slave_in = PipeBuf::new(1, 1);
        let master_in = PipeBuf::new(1, 1);
        Arc::new(Self {
            number,
            slave_in,
            master_in,
            inner: Mutex::new(PtyInner {
                owner_uid,
                owner_gid,
                termios: Termios::default(),
                winsize: WinSize::default(),
                pgrp: 0,
                session: 0,
                locked,
                hungup: false,
                master_refs: 0,
                slave_refs: 0,
                line_buf: Vec::new(),
                scrollback: VecDeque::with_capacity(4096),
                subscribers: HashMap::new(),
                seat_output: false,
                slave_closed: false,
            }),
            next_sub: AtomicU64::new(1),
            signal_hook,
            hangup_hook,
        })
    }

    pub fn owner(&self) -> (u32, u32) {
        let g = self.inner.lock().unwrap();
        (g.owner_uid, g.owner_gid)
    }

    pub fn set_owner(&self, uid: u32, gid: u32) {
        let mut g = self.inner.lock().unwrap();
        g.owner_uid = uid;
        g.owner_gid = gid;
    }

    pub fn add_master_ref(&self) {
        self.inner.lock().unwrap().master_refs += 1;
    }

    pub fn drop_master_ref(&self) -> Option<(u32, u32)> {
        let mut g = self.inner.lock().unwrap();
        g.master_refs = g.master_refs.saturating_sub(1);
        if g.master_refs == 0 && !g.hungup {
            g.hungup = true;
            g.line_buf.clear();
            let pgrp = g.pgrp;
            let sid = g.session;
            drop(g);
            self.slave_in.drop_writer();
            self.slave_in.notify_all();
            self.master_in.drop_reader();
            return Some((pgrp, sid));
        }
        None
    }

    pub fn add_slave_ref(&self) {
        let mut g = self.inner.lock().unwrap();
        if g.slave_closed {
            self.slave_in.add_reader();
            self.master_in.add_writer();
            g.slave_closed = false;
        }
        g.slave_refs += 1;
    }

    pub fn drop_slave_ref(&self) {
        let mut g = self.inner.lock().unwrap();
        g.slave_refs = g.slave_refs.saturating_sub(1);
        if g.slave_refs == 0 && !g.slave_closed {
            g.slave_closed = true;
            self.slave_in.drop_reader();
            self.master_in.drop_writer();
            self.master_in.notify_all();
        }
    }

    pub fn master_refs(&self) -> usize {
        self.inner.lock().unwrap().master_refs
    }

    pub fn slave_refs(&self) -> usize {
        self.inner.lock().unwrap().slave_refs
    }

    pub fn is_locked(&self) -> bool {
        self.inner.lock().unwrap().locked
    }

    pub fn set_locked(&self, locked: bool) {
        self.inner.lock().unwrap().locked = locked;
    }

    pub fn is_hungup(&self) -> bool {
        self.inner.lock().unwrap().hungup
    }

    pub fn termios(&self) -> Termios {
        self.inner.lock().unwrap().termios.clone()
    }

    pub fn set_termios(&self, termios: Termios, flush: bool) -> Result<(), Errno> {
        termios.validate()?;
        let mut g = self.inner.lock().unwrap();
        if flush {
            g.line_buf.clear();
            self.slave_in.discard();
        } else if g.termios.canonical() && !termios.canonical() && !g.line_buf.is_empty() {
            if self.slave_in.room() < g.line_buf.len() {
                return Err(Errno::EAGAIN);
            }
            if self.slave_in.reader_gone() {
                return Err(Errno::EIO);
            }
            self.slave_in.try_put(&g.line_buf);
            g.line_buf.clear();
        }
        g.termios = termios;
        Ok(())
    }

    pub fn winsize(&self) -> WinSize {
        self.inner.lock().unwrap().winsize
    }

    pub fn set_winsize(&self, ws: WinSize) -> Result<(), Errno> {
        ws.validate()?;
        let pgrp = {
            let mut g = self.inner.lock().unwrap();
            let changed = g.winsize.columns != ws.columns || g.winsize.rows != ws.rows;
            g.winsize = ws;
            if changed { g.pgrp } else { 0 }
        };
        if pgrp != 0 {
            (self.signal_hook)(pgrp, 28); // SIGWINCH
        }
        Ok(())
    }

    pub fn pgrp(&self) -> u32 {
        self.inner.lock().unwrap().pgrp
    }

    pub fn set_pgrp(&self, pgrp: u32) {
        self.inner.lock().unwrap().pgrp = pgrp;
    }

    pub fn session(&self) -> u32 {
        self.inner.lock().unwrap().session
    }

    pub fn set_session(&self, sid: u32, pgrp: u32) {
        let mut g = self.inner.lock().unwrap();
        g.session = sid;
        if pgrp != 0 {
            g.pgrp = pgrp;
        }
    }

    /// Subscribe a remote seat/client to live slave output. Returns `(sub_id, scrollback_snapshot, rx)`.
    pub fn subscribe(&self) -> (u64, Vec<u8>, mpsc::Receiver<Vec<u8>>) {
        let id = self.next_sub.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(SUBSCRIBER_CHUNKS);
        let mut g = self.inner.lock().unwrap();
        let snap: Vec<u8> = g.scrollback.iter().copied().collect();
        g.subscribers.insert(id, tx);
        (id, snap, rx)
    }

    pub fn unsubscribe(&self, sub_id: u64) {
        self.inner.lock().unwrap().subscribers.remove(&sub_id);
    }

    /// A host-owned seat consumes output directly into scrollback and its live subscribers.
    /// Guest master descriptors instead read their own flow-controlled byte queue.
    pub(crate) fn use_seat_output(&self) {
        self.inner.lock().unwrap().seat_output = true;
    }

    fn output_room(&self, g: &PtyInner) -> usize {
        if g.seat_output {
            usize::MAX
        } else {
            self.master_in.room()
        }
    }

    pub(crate) fn poll_write(&self, master: bool) -> (usize, bool) {
        let g = self.inner.lock().unwrap();
        if g.hungup || (master && g.slave_closed) {
            return (0, true);
        }
        let output_room = self.output_room(&g).min(OUTPUT_CHUNK);
        if !master {
            return (output_room, false);
        }
        let input_room = if g.termios.canonical() {
            if g.line_buf.len() < 4095 {
                4095 - g.line_buf.len()
            } else {
                usize::from(self.slave_in.room() > g.line_buf.len())
            }
        } else {
            self.slave_in.room()
        };
        (
            if g.termios.echo() {
                input_room.min(output_room)
            } else {
                input_room
            },
            false,
        )
    }

    fn emit_output(&self, g: &mut PtyInner, bytes: &[u8]) {
        // All PTY producers hold inner and have reserved enough room for this complete unit.
        if !g.seat_output {
            let count = self.master_in.try_put(bytes);
            debug_assert_eq!(count, bytes.len());
        }
        for chunk in bytes.chunks(OUTPUT_CHUNK) {
            let excess = (g.scrollback.len() + chunk.len()).saturating_sub(SCROLLBACK_MAX);
            g.scrollback.drain(..excess);
            g.scrollback.extend(chunk);
            // A lagging receiver drains its bounded backlog, then sees channel closure.
            g.subscribers
                .retain(|_, tx| tx.try_send(chunk.to_vec()).is_ok());
        }
    }

    pub fn write_from_slave(&self, data: &[u8]) -> Result<usize, Errno> {
        self.write_slave(data, false, || Ok(()))
    }

    pub fn write_slave(
        &self,
        data: &[u8],
        nonblock: bool,
        mut check: impl FnMut() -> Result<(), Errno>,
    ) -> Result<usize, Errno> {
        let mut written = 0;
        while written < data.len() {
            let mut g = self.inner.lock().unwrap();
            if g.hungup {
                return partial(written, Errno::EIO);
            }
            let translate =
                g.termios.oflag & (oflag::OPOST | oflag::ONLCR) == (oflag::OPOST | oflag::ONLCR);
            let mut room = self.output_room(&g).min(OUTPUT_CHUNK);
            let mut end = written;
            for &b in &data[written..] {
                let len = 1 + usize::from(translate && b == b'\n');
                if len > room {
                    break;
                }
                room -= len;
                end += 1;
            }
            if end > written {
                let bytes = g.termios.transform_output(&data[written..end]);
                self.emit_output(&mut g, &bytes);
                written = end;
            } else {
                let need = 1 + usize::from(translate && data[written] == b'\n');
                drop(g);
                if let Err(e) = self.master_in.wait_for_room(need, nonblock, &mut check) {
                    return partial(written, e);
                }
            }
        }
        Ok(written)
    }

    pub fn write_from_master(&self, data: &[u8]) -> Result<usize, Errno> {
        self.write_master(data, false, || Ok(()))
    }

    pub fn write_master(
        &self,
        data: &[u8],
        nonblock: bool,
        mut check: impl FnMut() -> Result<(), Errno>,
    ) -> Result<usize, Errno> {
        let mut written = 0;
        while written < data.len() {
            let mut g = self.inner.lock().unwrap();
            if g.hungup || g.slave_closed {
                return partial(written, Errno::EIO);
            }
            let action = match InputAction::new(&g, data[written]) {
                Ok(action) => action,
                Err(e) => return partial(written, e),
            };
            let need = match action.edit {
                Edit::FlushLine(_) => {
                    (g.line_buf.len() + usize::from(action.byte.is_some())).max(1)
                }
                Edit::Raw => 1,
                _ => 0,
            };
            let wait = if need > self.slave_in.room() {
                Some((&self.slave_in, need))
            } else if action.echo.len() > self.output_room(&g) {
                Some((&self.master_in, action.echo.len()))
            } else {
                None
            };
            if let Some((pipe, size)) = wait {
                drop(g);
                if let Err(e) = pipe.wait_for_room(size, nonblock, &mut || {
                    check()?;
                    let g = self.inner.lock().unwrap();
                    if g.hungup || g.slave_closed {
                        Err(Errno::EIO)
                    } else {
                        Ok(())
                    }
                }) {
                    return partial(written, e);
                }
                continue;
            }
            if let Some(byte) = action.byte {
                if matches!(action.edit, Edit::Raw) {
                    self.slave_in.try_put(&[byte]);
                } else {
                    g.line_buf.push(byte);
                }
            }
            match action.edit {
                Edit::Erase(n) => g.line_buf.truncate(n),
                Edit::FlushLine(eof) => {
                    if eof && g.line_buf.is_empty() {
                        self.slave_in.push_eof();
                    } else {
                        self.slave_in.try_put(&g.line_buf);
                        g.line_buf.clear();
                    }
                }
                Edit::Signal(_) if g.termios.lflag & lflag::NOFLSH == 0 => {
                    self.slave_in.discard();
                    g.line_buf.clear();
                }
                _ => {}
            }
            self.emit_output(&mut g, &action.echo);
            let pgid = g.pgrp;
            drop(g);
            if let Edit::Signal(sig) = action.edit
                && pgid != 0
            {
                (self.signal_hook)(pgid, sig);
            }
            written += 1;
        }
        Ok(written)
    }

    pub fn scrollback_snapshot(&self) -> Vec<u8> {
        self.inner
            .lock()
            .unwrap()
            .scrollback
            .iter()
            .copied()
            .collect()
    }
}

fn partial(n: usize, error: Errno) -> Result<usize, Errno> {
    if n == 0 { Err(error) } else { Ok(n) }
}

#[derive(Clone, Copy)]
enum Edit {
    None,
    Raw,
    Erase(usize),
    FlushLine(bool),
    Signal(u8),
}

struct InputAction {
    byte: Option<u8>,
    edit: Edit,
    echo: Vec<u8>,
}

impl InputAction {
    fn new(g: &PtyInner, raw: u8) -> Result<Self, Errno> {
        let t = &g.termios;
        let mut a = Self {
            byte: None,
            edit: Edit::None,
            echo: Vec::new(),
        };
        let b = match raw {
            13 if t.iflag & iflag::IGNCR != 0 => return Ok(a),
            13 if t.iflag & iflag::ICRNL != 0 => 10,
            10 if t.iflag & iflag::INLCR != 0 => 13,
            b => b,
        };
        if t.lflag & lflag::ISIG != 0 {
            for (index, sig) in [(cc::VINTR, 2), (cc::VQUIT, 3), (cc::VSUSP, 20)] {
                if t.matches(index, b) {
                    a.edit = Edit::Signal(sig);
                    if t.echo() {
                        a.echo
                            .extend_from_slice(&[b'^', b.wrapping_add(64), 13, 10]);
                    }
                    return Ok(a);
                }
            }
        }
        if t.canonical() {
            let kill = t.matches(cc::VKILL, b);
            if kill || t.matches(cc::VERASE, b) || b == 8 {
                let mut at = g.line_buf.len().saturating_sub(1);
                while at > 0 && g.line_buf[at] & 0xc0 == 0x80 {
                    at -= 1;
                }
                if kill {
                    at = 0;
                }
                a.edit = Edit::Erase(at);
                if t.echo() && t.lflag & lflag::ECHOE != 0 {
                    let erased = &g.line_buf[at..];
                    let chars = if kill {
                        erased
                    } else {
                        &erased[..erased.len().min(1)]
                    };
                    for &byte in chars.iter().rev() {
                        a.echo.extend_from_slice(b"\x08 \x08");
                        if byte < 32 {
                            a.echo.extend_from_slice(b"\x08 \x08");
                        }
                    }
                }
                return Ok(a);
            }
            if t.matches(cc::VEOF, b) {
                a.edit = Edit::FlushLine(true);
                return Ok(a);
            }
            if b == 10 {
                a.edit = Edit::FlushLine(false);
            } else if g.line_buf.len() >= 4095 {
                return Err(Errno::E2BIG);
            }
        } else {
            a.edit = Edit::Raw;
        }
        a.byte = Some(b);
        if t.echo() || (b == 10 && t.lflag & lflag::ECHONL != 0) {
            if b == 10 {
                a.echo.extend_from_slice(b"\r\n");
            } else if b < 32 && b != 9 && t.lflag & lflag::ECHOCTL != 0 {
                a.echo.extend_from_slice(&[b'^', b + 64]);
            } else {
                a.echo.push(b);
            }
        }
        Ok(a)
    }
}

/// RAII handle for a PTY master descriptor (symmetrically ref-counted across `Clone`/`Drop`).
pub struct PtyMasterHandle {
    pub pty: Arc<PtyInstance>,
}

impl PtyMasterHandle {
    pub fn new(pty: Arc<PtyInstance>) -> Self {
        pty.add_master_ref();
        Self { pty }
    }
}

impl Clone for PtyMasterHandle {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.pty))
    }
}

impl Drop for PtyMasterHandle {
    fn drop(&mut self) {
        if let Some((pgrp, sid)) = self.pty.drop_master_ref() {
            (self.pty.hangup_hook)(self.pty.number, pgrp, sid);
        }
    }
}

impl std::ops::Deref for PtyMasterHandle {
    type Target = PtyInstance;
    fn deref(&self) -> &Self::Target {
        &self.pty
    }
}

/// RAII handle for a PTY slave descriptor (symmetrically ref-counted across `Clone`/`Drop`).
pub struct PtySlaveHandle {
    pub pty: Arc<PtyInstance>,
}

impl PtySlaveHandle {
    pub fn new(pty: Arc<PtyInstance>) -> Self {
        pty.add_slave_ref();
        Self { pty }
    }
}

impl Clone for PtySlaveHandle {
    fn clone(&self) -> Self {
        Self::new(Arc::clone(&self.pty))
    }
}

impl Drop for PtySlaveHandle {
    fn drop(&mut self) {
        self.pty.drop_slave_ref();
    }
}

impl std::ops::Deref for PtySlaveHandle {
    type Target = PtyInstance;
    fn deref(&self) -> &Self::Target {
        &self.pty
    }
}

/// Registry of all live PTYs in the native OS instance.
pub struct PtyTable {
    ptys: Mutex<BTreeMap<u32, Arc<PtyInstance>>>,
    next_num: AtomicU32,
    signal_hook: PtySignalHook,
    hangup_hook: PtyHangupHook,
}

impl PtyTable {
    pub fn new(signal_hook: PtySignalHook, hangup_hook: PtyHangupHook) -> Arc<Self> {
        Arc::new(Self {
            ptys: Mutex::new(BTreeMap::new()),
            next_num: AtomicU32::new(0),
            signal_hook,
            hangup_hook,
        })
    }

    /// Allocate a new PTY pair owned by `(uid, gid)` and return its RAII master handle.
    pub fn allocate_owned(&self, uid: u32, gid: u32, locked: bool) -> PtyMasterHandle {
        let mut map = self.ptys.lock().unwrap();
        let mut num = self.next_num.fetch_add(1, Ordering::Relaxed);
        while map.contains_key(&num) {
            num = self.next_num.fetch_add(1, Ordering::Relaxed);
        }
        let pty = PtyInstance::new(
            num,
            uid,
            gid,
            locked,
            Arc::clone(&self.signal_hook),
            Arc::clone(&self.hangup_hook),
        );
        map.insert(num, Arc::clone(&pty));
        PtyMasterHandle::new(pty)
    }

    /// Allocate a PTY at an exact seat number (used by scoped `Attach { seat, spawn_if_missing }`).
    pub fn allocate_specific(
        &self,
        num: u32,
        uid: u32,
        gid: u32,
        locked: bool,
    ) -> Result<PtyMasterHandle, Errno> {
        let mut map = self.ptys.lock().unwrap();
        if map.contains_key(&num) {
            return Err(Errno::EEXIST);
        }
        let pty = PtyInstance::new(
            num,
            uid,
            gid,
            locked,
            Arc::clone(&self.signal_hook),
            Arc::clone(&self.hangup_hook),
        );
        map.insert(num, Arc::clone(&pty));
        let cur_next = self.next_num.load(Ordering::Relaxed);
        if cur_next <= num {
            let _ = self.next_num.compare_exchange(
                cur_next,
                num.saturating_add(1),
                Ordering::Relaxed,
                Ordering::Relaxed,
            );
        }
        Ok(PtyMasterHandle::new(pty))
    }

    pub fn get(&self, num: u32) -> Option<Arc<PtyInstance>> {
        self.ptys.lock().unwrap().get(&num).cloned()
    }

    pub fn list_numbers(&self) -> Vec<u32> {
        self.ptys.lock().unwrap().keys().copied().collect()
    }

    pub fn remove(&self, num: u32) {
        self.ptys.lock().unwrap().remove(&num);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::pipes::PIPE_CAPACITY;
    use std::time::Duration;

    fn pty() -> Arc<PtyInstance> {
        PtyInstance::new(
            1,
            1000,
            1000,
            false,
            Arc::new(|_, _| {}),
            Arc::new(|_, _, _| {}),
        )
    }

    #[test]
    fn nonblocking_writes_report_only_accepted_input_bytes() {
        let p = pty();
        let preset = vec![b'x'; PIPE_CAPACITY - 2];
        assert_eq!(p.write_slave(&preset, true, || Ok(())), Ok(preset.len()));
        assert_eq!(p.write_slave(b"\na", true, || Ok(())), Ok(1));
        assert_eq!(p.write_slave(b"a", true, || Ok(())), Err(Errno::EAGAIN));
        assert_eq!(p.poll_write(false), (0, false));
        let mut buf = vec![0; PIPE_CAPACITY];
        assert_eq!(
            p.master_in.read(&mut buf, true, || Ok(())),
            Ok(PIPE_CAPACITY)
        );
        assert_eq!(&buf[preset.len()..], b"\r\n");
        let mut raw = p.termios();
        raw.lflag = 0;
        p.set_termios(raw, true).unwrap();
        p.slave_in.try_put(&preset);
        assert_eq!(p.write_master(b"abc", true, || Ok(())), Ok(2));
        assert_eq!(p.write_master(b"c", true, || Ok(())), Err(Errno::EAGAIN));
        p.slave_in.read(&mut buf, true, || Ok(())).unwrap();
        assert_eq!(&buf[preset.len()..], b"ab");
        assert!(p.poll_write(true).0 > 0);
    }

    #[test]
    fn canonical_newline_retries_without_losing_the_line() {
        let p = pty();
        p.slave_in.try_put(&vec![0; PIPE_CAPACITY]);
        assert_eq!(p.write_master(b"ab\n", true, || Ok(())), Ok(2));
        assert_eq!(p.write_master(b"\n", true, || Ok(())), Err(Errno::EAGAIN));
        p.slave_in.discard();
        assert_eq!(p.write_master(b"\n", true, || Ok(())), Ok(1));
        let mut line = [0; 3];
        assert_eq!(p.slave_in.read(&mut line, true, || Ok(())), Ok(3));
        assert_eq!(&line, b"ab\n");
    }

    #[test]
    fn blocking_writer_waits_for_space_and_wakes_on_read() {
        let p = pty();
        p.master_in.try_put(&vec![0; PIPE_CAPACITY]);
        let (tx, rx) = std::sync::mpsc::channel();
        let (started, wait) = std::sync::mpsc::channel();
        std::thread::scope(|s| {
            s.spawn(|| {
                tx.send(p.write_slave(b"x", false, || {
                    started.send(()).unwrap();
                    Ok(())
                }))
                .unwrap()
            });
            wait.recv().unwrap();
            assert!(rx.recv_timeout(Duration::from_millis(20)).is_err());
            p.master_in.read(&mut [0], true, || Ok(())).unwrap();
            assert_eq!(rx.recv_timeout(Duration::from_secs(1)).unwrap(), Ok(1));
        });
    }

    #[test]
    fn subscriber_overflow_disconnects_only_lagging_reader() {
        let p = pty();
        p.use_seat_output();
        let (_, _, mut slow) = p.subscribe();
        let (_, _, mut fast) = p.subscribe();
        for _ in 0..=SUBSCRIBER_CHUNKS {
            p.write_from_slave(b"x").unwrap();
            assert_eq!(fast.try_recv().unwrap(), b"x");
        }
        for _ in 0..SUBSCRIBER_CHUNKS {
            assert_eq!(slow.try_recv().unwrap(), b"x");
        }
        assert_eq!(
            slow.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        );
    }
}
