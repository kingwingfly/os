//! Per-process OS thread Wasmtime 51 executor with asyncify (`proc_fork`, `stack_checkpoint`,
//! `stack_restore`), `execve` in-place replacement, POSIX signals, and cgroup `memory.max` limits.

use crate::errno::FD_MAX;
use crate::kernel_rpc::{
    GuestFdEntry, GuestFdKind, KernelClient, KernelCmd, LoadedImage, SpawnProcessReq,
};
use crate::signals::{
    ProcessSignals, SA_NODEFER, SA_RESETHAND, SA_RESTART, SIG_CATCH, SIG_DFL, SIG_IGN,
    SignalControl, SignalSnapshot, bit, is_ignored_by_default, is_stopped_by_default,
};
use abi::Errno;
use os_kernel::scheduler::{DEFAULT_SLICE_USEC, SliceDecision};
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};
use wasmtime::{
    AsContext, AsContextMut, Config, Engine, Extern, ExternType, Global, Instance, Linker, Memory,
    MemoryType, Module, Mutability, Ref, ResourceLimiter, SharedMemory, Store, Table, TypedFunc,
    UpdateDeadline, Val,
};

pub const WASM_PAGE_BYTES: usize = 65_536;
pub const ASYNCIFY_BUFFER_PAGES: u32 = 4;

/// Scheduling quantum for Wasmtime epoch preemption (`1 ms` fine tick so `cpu.max` sub-4ms
/// slices can be bounded precisely; demand-driven so 0% idle CPU when no guests run).
pub const EPOCH_QUANTUM_MS: u64 = 1;

/// Shared Wasmtime 51 engine + compiled module cache + single demand-driven epoch ticker
/// across all guest OS processes.
pub struct WasmRuntime {
    pub engine: Engine,
    modules: Mutex<HashMap<String, Module>>,
    active_guests: Arc<AtomicUsize>,
    ticker_state: Arc<(Mutex<bool>, Condvar)>,
}

/// RAII handle keeping the shared `WasmRuntime` epoch ticker active while a guest thread runs.
pub struct GuestEpochGuard {
    active_guests: Arc<AtomicUsize>,
    ticker_state: Arc<(Mutex<bool>, Condvar)>,
}

impl Drop for GuestEpochGuard {
    fn drop(&mut self) {
        self.active_guests.fetch_sub(1, Ordering::Release);
        let _g = self.ticker_state.0.lock().unwrap_or_else(|e| e.into_inner());
        self.ticker_state.1.notify_all();
    }
}

impl WasmRuntime {
    /// Return a process-wide shared `WasmRuntime` caching immutable compiled `Module`s by SHA-256.
    pub fn shared() -> Result<Arc<Self>, String> {
        static SHARED: OnceLock<Arc<WasmRuntime>> = OnceLock::new();
        if let Some(rt) = SHARED.get() {
            return Ok(Arc::clone(rt));
        }
        let created = Self::new()?;
        let _ = SHARED.set(Arc::clone(&created));
        Ok(SHARED.get().map(Arc::clone).unwrap_or(created))
    }

    pub fn new() -> Result<Arc<Self>, String> {
        let mut cfg = Config::new();
        cfg.wasm_threads(true);
        cfg.shared_memory(true);
        cfg.wasm_multi_memory(true);
        cfg.wasm_bulk_memory(true);
        cfg.epoch_interruption(true);
        #[cfg(debug_assertions)]
        cfg.cranelift_opt_level(wasmtime::OptLevel::None);
        #[cfg(not(debug_assertions))]
        cfg.cranelift_opt_level(wasmtime::OptLevel::Speed);
        let engine = Engine::new(&cfg).map_err(|e| format!("wasmtime Engine::new: {e}"))?;
        let active_guests = Arc::new(AtomicUsize::new(0));
        let ticker_state = Arc::new((Mutex::new(false), Condvar::new()));
        let active_clone = Arc::clone(&active_guests);
        let state_clone = Arc::clone(&ticker_state);
        let engine_clone = engine.clone();
        let _ = std::thread::Builder::new()
            .name("os-wasm-epoch-shared".to_string())
            .spawn(move || {
                let (lock, cv) = &*state_clone;
                let mut stopped = lock.lock().unwrap_or_else(|e| e.into_inner());
                while !*stopped {
                    if active_clone.load(Ordering::Acquire) == 0 {
                        stopped = cv.wait(stopped).unwrap_or_else(|e| e.into_inner());
                        continue;
                    }
                    let (g, _) = cv
                        .wait_timeout(stopped, Duration::from_millis(EPOCH_QUANTUM_MS))
                        .unwrap_or_else(|e| e.into_inner());
                    stopped = g;
                    if *stopped {
                        break;
                    }
                    if active_clone.load(Ordering::Acquire) > 0 {
                        engine_clone.increment_epoch();
                    }
                }
            });
        Ok(Arc::new(Self {
            engine,
            modules: Mutex::new(HashMap::new()),
            active_guests,
            ticker_state,
        }))
    }

    pub fn enter_guest(&self) -> GuestEpochGuard {
        let prev = self.active_guests.fetch_add(1, Ordering::AcqRel);
        if prev == 0 {
            let _g = self.ticker_state.0.lock().unwrap_or_else(|e| e.into_inner());
            self.ticker_state.1.notify_all();
        }
        GuestEpochGuard {
            active_guests: Arc::clone(&self.active_guests),
            ticker_state: Arc::clone(&self.ticker_state),
        }
    }

    pub fn compile_cached(&self, key: &str, bytes: &[u8]) -> Result<Module, String> {
        if let Some(m) = self.modules.lock().unwrap().get(key) {
            return Ok(m.clone());
        }
        let module =
            Module::new(&self.engine, bytes).map_err(|e| format!("wasm compile {key}: {e}"))?;
        let mut cache = self.modules.lock().unwrap();
        Ok(cache.entry(key.to_string()).or_insert(module).clone())
    }
}

/// RAII guard ticking `Engine::increment_epoch()` at `EPOCH_QUANTUM_MS` (4 ms) while active.
pub struct EpochTickerGuard {
    state: Arc<(Mutex<bool>, Condvar)>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl EpochTickerGuard {
    pub fn start(engine: Engine) -> Self {
        Self::start_with_interval(engine, Duration::from_millis(EPOCH_QUANTUM_MS))
    }

    pub fn start_with_interval(engine: Engine, interval: Duration) -> Self {
        let state = Arc::new((Mutex::new(false), Condvar::new()));
        let state_clone = Arc::clone(&state);
        let thread = std::thread::Builder::new()
            .name("os-wasm-epoch".to_string())
            .spawn(move || {
                let (lock, cv) = &*state_clone;
                let mut stopped = lock.lock().unwrap();
                while !*stopped {
                    let (g, _) = cv.wait_timeout(stopped, interval).unwrap();
                    stopped = g;
                    if *stopped {
                        break;
                    }
                    engine.increment_epoch();
                }
            })
            .ok();
        Self { state, thread }
    }
}

impl Drop for EpochTickerGuard {
    fn drop(&mut self) {
        let (lock, cv) = &*self.state;
        *lock.lock().unwrap() = true;
        cv.notify_all();
        if let Some(h) = self.thread.take() {
            let _ = h.join();
        }
    }
}

/// Unified linear memory handle supporting both standard `Memory` and WASIX `SharedMemory`.
#[derive(Clone)]
pub enum GuestMem {
    Regular(Memory),
    Shared(SharedMemory),
}

impl GuestMem {
    pub fn byte_len(&self, store: impl AsContext) -> usize {
        match self {
            Self::Regular(m) => m.data_size(store),
            Self::Shared(m) => m.data_size(),
        }
    }

    pub fn is_shared(&self) -> bool {
        matches!(self, Self::Shared(_))
    }

    pub fn read_bytes(&self, store: impl AsContext, ptr: u32, len: u32) -> Result<Vec<u8>, Errno> {
        match self {
            Self::Regular(m) => {
                let data = m.data(&store);
                let range = crate::shared_mem::checked_wasm32_range(ptr, len, data.len())?;
                Ok(data[range].to_vec())
            }
            Self::Shared(m) => crate::shared_mem::read_bytes_atomic(m, ptr, len),
        }
    }

    pub fn write_bytes(
        &self,
        mut store: impl AsContextMut,
        ptr: u32,
        src: &[u8],
    ) -> Result<(), Errno> {
        match self {
            Self::Regular(m) => {
                let len_u32 = u32::try_from(src.len()).map_err(|_| Errno::EINVAL)?;
                let data = m.data_mut(&mut store);
                let range = crate::shared_mem::checked_wasm32_range(ptr, len_u32, data.len())?;
                data[range].copy_from_slice(src);
                Ok(())
            }
            Self::Shared(m) => crate::shared_mem::write_bytes_atomic(m, ptr, src),
        }
    }

    pub fn read_atomic_u32(
        &self,
        store: impl AsContext,
        ptr: u32,
        order: Ordering,
    ) -> Result<u32, Errno> {
        if !ptr.is_multiple_of(4) {
            return Err(Errno::EINVAL);
        }
        match self {
            Self::Regular(_) => self.read_u32(store, ptr),
            Self::Shared(m) => crate::shared_mem::read_atomic_u32(m, ptr, order),
        }
    }

    pub fn write_atomic_u32(
        &self,
        store: impl AsContextMut,
        ptr: u32,
        val: u32,
        order: Ordering,
    ) -> Result<(), Errno> {
        if !ptr.is_multiple_of(4) {
            return Err(Errno::EINVAL);
        }
        match self {
            Self::Regular(_) => self.write_u32(store, ptr, val),
            Self::Shared(m) => crate::shared_mem::write_atomic_u32(m, ptr, val, order),
        }
    }

    pub fn read_atomic_u32_words(
        &self,
        store: impl AsContext,
        ptr: u32,
        count: usize,
        order: Ordering,
    ) -> Result<Vec<u32>, Errno> {
        if !ptr.is_multiple_of(4) {
            return Err(Errno::EINVAL);
        }
        match self {
            Self::Regular(_) => {
                let byte_len = u32::try_from(count.checked_mul(4).ok_or(Errno::EINVAL)?)
                    .map_err(|_| Errno::EINVAL)?;
                let raw = self.read_bytes(store, ptr, byte_len)?;
                Ok(raw
                    .chunks_exact(4)
                    .map(|c| u32::from_le_bytes([c[0], c[1], c[2], c[3]]))
                    .collect())
            }
            Self::Shared(m) => crate::shared_mem::read_atomic_u32_words(m, ptr, count, order),
        }
    }

    pub fn write_atomic_u32_words(
        &self,
        mut store: impl AsContextMut,
        ptr: u32,
        words: &[u32],
        order: Ordering,
    ) -> Result<(), Errno> {
        if !ptr.is_multiple_of(4) {
            return Err(Errno::EINVAL);
        }
        match self {
            Self::Regular(_) => {
                let mut raw = Vec::with_capacity(words.len() * 4);
                for &w in words {
                    raw.extend_from_slice(&w.to_le_bytes());
                }
                self.write_bytes(&mut store, ptr, &raw)
            }
            Self::Shared(m) => crate::shared_mem::write_atomic_u32_words(m, ptr, words, order),
        }
    }

    pub fn read_str(&self, store: impl AsContext, ptr: u32, len: u32) -> Result<String, Errno> {
        let bytes = self.read_bytes(store, ptr, len)?;
        String::from_utf8(bytes).map_err(|_| Errno::EINVAL)
    }

    pub fn read_u32(&self, store: impl AsContext, ptr: u32) -> Result<u32, Errno> {
        let b = self.read_bytes(store, ptr, 4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    pub fn write_u32(&self, store: impl AsContextMut, ptr: u32, val: u32) -> Result<(), Errno> {
        self.write_bytes(store, ptr, &val.to_le_bytes())
    }

    pub fn read_i32(&self, store: impl AsContext, ptr: u32) -> Result<i32, Errno> {
        Ok(self.read_u32(store, ptr)? as i32)
    }

    pub fn write_i32(&self, store: impl AsContextMut, ptr: u32, val: i32) -> Result<(), Errno> {
        self.write_bytes(store, ptr, &val.to_le_bytes())
    }

    pub fn read_u16(&self, store: impl AsContext, ptr: u32) -> Result<u16, Errno> {
        let b = self.read_bytes(store, ptr, 2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    pub fn write_u16(&self, store: impl AsContextMut, ptr: u32, val: u16) -> Result<(), Errno> {
        self.write_bytes(store, ptr, &val.to_le_bytes())
    }

    pub fn read_u8(&self, store: impl AsContext, ptr: u32) -> Result<u8, Errno> {
        let b = self.read_bytes(store, ptr, 1)?;
        Ok(b[0])
    }

    pub fn write_u8(&self, store: impl AsContextMut, ptr: u32, val: u8) -> Result<(), Errno> {
        self.write_bytes(store, ptr, &[val])
    }

    pub fn read_u64(&self, store: impl AsContext, ptr: u32) -> Result<u64, Errno> {
        let b = self.read_bytes(store, ptr, 8)?;
        Ok(u64::from_le_bytes(b.try_into().unwrap()))
    }

    pub fn write_u64(&self, store: impl AsContextMut, ptr: u32, val: u64) -> Result<(), Errno> {
        self.write_bytes(store, ptr, &val.to_le_bytes())
    }

    pub fn read_i64(&self, store: impl AsContext, ptr: u32) -> Result<i64, Errno> {
        Ok(self.read_u64(store, ptr)? as i64)
    }

    pub fn snapshot_all(&self, store: impl AsContext) -> Vec<u8> {
        let len = self.byte_len(&store);
        self.read_bytes(&store, 0, len as u32).unwrap_or_default()
    }

    pub fn restore_all(&self, mut store: impl AsContextMut, bytes: &[u8]) -> Result<(), String> {
        let cur = self.byte_len(&store);
        if bytes.len() > cur {
            let need_pages = (bytes.len() - cur).div_ceil(WASM_PAGE_BYTES) as u64;
            match self {
                Self::Regular(m) => {
                    m.grow(&mut store, need_pages)
                        .map_err(|e| format!("grow regular mem: {e}"))?;
                }
                Self::Shared(m) => {
                    m.grow(need_pages)
                        .map_err(|e| format!("grow shared mem: {e}"))?;
                }
            }
        }
        self.write_bytes(&mut store, 0, bytes)
            .map_err(|e| format!("restore mem bytes: {e:?}"))
    }
}

/// Cgroup `memory.max` + linear memory reservation limiter wired to Wasmtime `Store::limiter`.
pub struct StoreMemoryLimiter {
    pub limit_bytes: Option<usize>,
    pub linear_bytes: u64,
    pub grow_reserved: u64,
}

impl ResourceLimiter for StoreMemoryLimiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if let Some(max) = maximum
            && desired > max
        {
            return Ok(false);
        }
        if let Some(lim) = self.limit_bytes
            && desired > lim
        {
            return Ok(false);
        }
        Ok(true)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if let Some(max) = maximum
            && desired > max
        {
            return Ok(false);
        }
        Ok(desired <= 1_000_000)
    }
}

/// Host trap error used to unwind Wasm execution on `proc_exit`, `thread_exit`, fatal signal,
/// `execve`, or `SignalJump`.
#[derive(Debug)]
pub enum GuestControlFlow {
    Exit { code: i32, signal: Option<u8> },
    ThreadExit { code: i32 },
    ExecReplaced(Box<LoadedImage>),
    SignalJump { snapshot_ptr: u32, value: u64 },
}

impl std::fmt::Display for GuestControlFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Exit { code, signal } => write!(f, "exit(code={code}, signal={signal:?})"),
            Self::ThreadExit { code } => write!(f, "thread_exit(code={code})"),
            Self::ExecReplaced(img) => write!(f, "exec({})", img.resolved_path),
            Self::SignalJump { .. } => write!(f, "signal_jump"),
        }
    }
}

impl std::error::Error for GuestControlFlow {}

#[derive(Clone, Debug)]
pub enum AsyncifyPending {
    Fork,
    Checkpoint { snapshot_ptr: u32, sp: Option<i32> },
    Restore { snapshot_ptr: u32, value: u64 },
}

#[derive(Clone, Debug)]
pub enum AsyncifyAnswer {
    Fork { pid: u32, errno: u32 },
    Value(u64),
}

#[derive(Clone, Debug)]
pub struct SavedStack {
    pub id: u64,
    pub stack: Vec<u8>,
    pub sp: Option<i32>,
}

#[derive(Clone, Debug)]
pub enum SavedGlobal {
    I32(i32),
    I64(i64),
    F32(u32),
    F64(u64),
}

/// Complete Wasm instance snapshot captured on `proc_fork` (matches `web/wasi/fork.js`).
#[derive(Clone)]
pub struct ForkSnapshot {
    pub main_memory: Vec<u8>,
    pub extra_memories: HashMap<String, Vec<u8>>,
    pub globals: HashMap<String, SavedGlobal>,
    pub tables: HashMap<String, Vec<i32>>,
    pub region_end: u32,
    pub stack_top: Option<i32>,
    pub initializing: bool,
    pub snapshots: HashMap<u32, SavedStack>,
    pub next_snapshot_id: u64,
    pub signals: SignalSnapshot,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub umask: u16,
    pub image: LoadedImage,
}

#[derive(Default)]
pub struct AsyncifyState {
    pub able: bool,
    pub region_at: u32,
    pub region_end: u32,
    pub stack_top: Option<i32>,
    pub pending: Option<AsyncifyPending>,
    pub answer: Option<AsyncifyAnswer>,
    pub initializing: bool,
    pub start_unwind: Option<TypedFunc<i32, ()>>,
    pub stop_unwind: Option<TypedFunc<(), ()>>,
    pub start_rewind: Option<TypedFunc<i32, ()>>,
    pub stop_rewind: Option<TypedFunc<(), ()>>,
    pub get_state: Option<TypedFunc<(), i32>>,
    pub stack_ptr_global: Option<Global>,
    pub scratch_mem: Option<Memory>,
}

/// Thread-safe POSIX file descriptor table shared across all OS threads in one TGID.
#[derive(Clone, Default)]
pub struct SharedGuestFds(Arc<Mutex<BTreeMap<u32, GuestFdEntry>>>);

impl SharedGuestFds {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_map(map: BTreeMap<u32, GuestFdEntry>) -> Self {
        Self(Arc::new(Mutex::new(map)))
    }

    pub fn get(&self, fd: &u32) -> Option<GuestFdEntry> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).get(fd).cloned()
    }

    pub fn insert(&self, fd: u32, entry: GuestFdEntry) -> Option<GuestFdEntry> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).insert(fd, entry)
    }

    pub fn remove(&self, fd: &u32) -> Option<GuestFdEntry> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).remove(fd)
    }

    pub fn contains_key(&self, fd: &u32) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).contains_key(fd)
    }

    pub fn len(&self) -> usize {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).is_empty()
    }

    pub fn snapshot(&self) -> BTreeMap<u32, GuestFdEntry> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    pub fn keys_vec(&self) -> Vec<u32> {
        self.0
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys()
            .copied()
            .collect()
    }

    pub fn lowest_fd(&self, min: u32) -> Result<u32, Errno> {
        let map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for fd in min..FD_MAX {
            if !map.contains_key(&fd) {
                return Ok(fd);
            }
        }
        Err(Errno::EMFILE)
    }

    pub fn alloc_lowest(&self, min: u32, entry: GuestFdEntry) -> Result<u32, Errno> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        for fd in min..FD_MAX {
            if let std::collections::btree_map::Entry::Vacant(slot) = map.entry(fd) {
                slot.insert(entry);
                return Ok(fd);
            }
        }
        Err(Errno::EMFILE)
    }

    pub fn alloc_lowest_pair(
        &self,
        first: GuestFdEntry,
        second: GuestFdEntry,
    ) -> Result<(u32, u32), Errno> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut a = None;
        let mut b = None;
        for fd in 0..FD_MAX {
            if !map.contains_key(&fd) {
                if a.is_none() {
                    a = Some(fd);
                } else {
                    b = Some(fd);
                    break;
                }
            }
        }
        let (Some(fd_a), Some(fd_b)) = (a, b) else {
            return Err(Errno::EMFILE);
        };
        map.insert(fd_a, first);
        map.insert(fd_b, second);
        Ok((fd_a, fd_b))
    }

    pub fn with_mut<R>(&self, fd: u32, f: impl FnOnce(&mut GuestFdEntry) -> R) -> Option<R> {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        map.get_mut(&fd).map(f)
    }

    pub fn with_map<R>(&self, f: impl FnOnce(&BTreeMap<u32, GuestFdEntry>) -> R) -> R {
        let map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        f(&map)
    }

    pub fn with_map_mut<R>(&self, f: impl FnOnce(&mut BTreeMap<u32, GuestFdEntry>) -> R) -> R {
        let mut map = self.0.lock().unwrap_or_else(|e| e.into_inner());
        f(&mut map)
    }
}

impl From<BTreeMap<u32, GuestFdEntry>> for SharedGuestFds {
    fn from(map: BTreeMap<u32, GuestFdEntry>) -> Self {
        Self::from_map(map)
    }
}

/// Process-wide thread-group state shared by the main thread (`tid == tgid`) and every sibling
/// `wasi.thread-spawn` OS thread executing in the same POSIX process.
pub struct SharedThreadGroup {
    pub tgid: u32,
    pub addr_space_id: AtomicU64,
    pub addr_space_gen: AtomicU64,
    pub fds: SharedGuestFds,
    pub module: Mutex<Option<Module>>,
    pub shared_mem: Mutex<Option<(String, SharedMemory)>>,
    pub mem_grow_lock: Mutex<()>,
    pub linear_bytes: AtomicU64,
    pub limit_bytes: Mutex<Option<usize>>,
    pub leader_ctrl: Arc<SignalControl>,
    pub worker_ctrls: Mutex<HashMap<u32, Arc<SignalControl>>>,
    pub worker_handles: Mutex<HashMap<u32, std::thread::JoinHandle<()>>>,
    /// Per-`ring_id` mutex serializing `os.uring_enter` SQ snapshot/submit & CQE publication
    /// across sibling threads (never held across blocking waits).
    pub uring_locks: Mutex<HashMap<u64, Arc<Mutex<()>>>>,
    pub exiting: AtomicBool,
    pub group_exit_status: Mutex<Option<(i32, Option<u8>)>>,
    pub active_workers: AtomicUsize,
}

impl SharedThreadGroup {
    pub fn new(
        tgid: u32,
        addr_space_id: u64,
        addr_space_gen: u64,
        fds: SharedGuestFds,
        leader_ctrl: Arc<SignalControl>,
        limit_bytes: Option<usize>,
    ) -> Arc<Self> {
        Arc::new(Self {
            tgid,
            addr_space_id: AtomicU64::new(addr_space_id),
            addr_space_gen: AtomicU64::new(addr_space_gen),
            fds,
            module: Mutex::new(None),
            shared_mem: Mutex::new(None),
            mem_grow_lock: Mutex::new(()),
            linear_bytes: AtomicU64::new(0),
            limit_bytes: Mutex::new(limit_bytes),
            leader_ctrl,
            worker_ctrls: Mutex::new(HashMap::new()),
            worker_handles: Mutex::new(HashMap::new()),
            uring_locks: Mutex::new(HashMap::new()),
            exiting: AtomicBool::new(false),
            group_exit_status: Mutex::new(None),
            active_workers: AtomicUsize::new(0),
        })
    }

    pub fn addr_space(&self) -> (u64, u64) {
        (
            self.addr_space_id.load(Ordering::Acquire),
            self.addr_space_gen.load(Ordering::Acquire),
        )
    }

    pub fn set_addr_space(&self, id: u64, gen_num: u64) {
        self.addr_space_id.store(id, Ordering::Release);
        self.addr_space_gen.store(gen_num, Ordering::Release);
    }

    pub fn uring_lock(&self, ring_id: u64) -> Arc<Mutex<()>> {
        let mut map = self.uring_locks.lock().unwrap_or_else(|e| e.into_inner());
        Arc::clone(
            map.entry(ring_id)
                .or_insert_with(|| Arc::new(Mutex::new(()))),
        )
    }

    /// Reap any already-finished worker thread handles without blocking.
    pub fn reap_finished_workers(&self) {
        let done: Vec<std::thread::JoinHandle<()>> = {
            let mut handles = self.worker_handles.lock().unwrap_or_else(|e| e.into_inner());
            let finished_tids: Vec<u32> = handles
                .iter()
                .filter_map(|(&tid, h)| h.is_finished().then_some(tid))
                .collect();
            let mut out = Vec::with_capacity(finished_tids.len());
            for tid in finished_tids {
                if let Some(h) = handles.remove(&tid) {
                    out.push(h);
                }
            }
            out
        };
        for h in done {
            let _ = h.join();
        }
    }
}

/// Per-thread Wasmtime `Store` host state (shares `fds` and `shared_group` across sibling threads).
pub struct ProcessHost {
    pub pid: u32,
    pub tid: u32,
    pub addr_space_id: u64,
    pub addr_space_gen: u64,
    pub is_worker_thread: bool,
    pub argv: Vec<String>,
    pub env: Vec<String>,
    pub umask: u16,
    pub fds: SharedGuestFds,
    pub shared_group: Arc<SharedThreadGroup>,
    pub signals: ProcessSignals,
    pub sys_reply: Vec<u8>,
    pub main_mem: Option<GuestMem>,
    pub asyncify: AsyncifyState,
    pub snapshots: HashMap<u32, SavedStack>,
    pub next_snapshot_id: u64,
    pub kernel: KernelClient,
    pub runtime: Arc<WasmRuntime>,
    pub limiter: StoreMemoryLimiter,
    pub boot_instant: Instant,
    pub in_signal_dispatch: bool,
    pub sig_callback_fn: Option<TypedFunc<u32, ()>>,
    pub instance_exports: Option<Instance>,
    pub cancel_flag: Option<Arc<AtomicBool>>,
    pub last_cpu_sample_usec: u64,
    pub last_mono_sample: Instant,
    pub slice_reserved_usec: u64,
}

impl ProcessHost {
    pub fn lowest_fd(&self, min: u32) -> Result<u32, Errno> {
        self.fds.lowest_fd(min)
    }

    pub fn alloc_fd(&mut self, min: u32, entry: GuestFdEntry) -> Result<u32, Errno> {
        self.fds.alloc_lowest(min, entry)
    }

    pub fn lowest_fd_pair(&self) -> Result<(u32, u32), Errno> {
        self.fds.with_map(|map| {
            let mut a = None;
            for fd in 0..FD_MAX {
                if !map.contains_key(&fd) {
                    if let Some(first) = a {
                        return Ok((first, fd));
                    }
                    a = Some(fd);
                }
            }
            Err(Errno::EMFILE)
        })
    }

    pub fn mem(&self) -> Result<GuestMem, Errno> {
        self.main_mem.clone().ok_or(Errno::EIO)
    }

    pub fn close_guest_fd(&mut self, fd: u32) -> Result<(), Errno> {
        if let Some(entry) = self.fds.remove(&fd) {
            self.drop_fd_kind(entry.kind);
            return Ok(());
        }
        if fd >= crate::kernel_actor::SYS_KFD_OFFSET {
            let kfd = fd - crate::kernel_actor::SYS_KFD_OFFSET;
            return self.kernel.call_sync(|reply| KernelCmd::CloseKfd {
                pid: self.pid,
                kfd,
                reply,
            });
        }
        Err(Errno::EBADF)
    }

    pub fn drop_fd_kind(&self, kind: GuestFdKind) {
        match kind {
            GuestFdKind::Kfd { kfd, .. } => {
                let _ = self.kernel.try_call_sync(|reply| KernelCmd::CloseKfd {
                    pid: self.pid,
                    kfd,
                    reply,
                });
            }
            GuestFdKind::UnixSock { sock_id, .. } => {
                let _ = self.kernel.try_call_sync(|reply| KernelCmd::SockClose {
                    pid: self.pid,
                    sock_id,
                    reply,
                });
            }
            GuestFdKind::PtyMaster { .. }
            | GuestFdKind::PtySlave { .. }
            | GuestFdKind::Pipe { .. }
            | GuestFdKind::InetSock { .. }
            | GuestFdKind::Preopen
            | GuestFdKind::NullIn
            | GuestFdKind::HostLog { .. } => {}
        }
    }

    pub fn close_all_fds(&mut self) {
        let all = self.fds.keys_vec();
        for fd in all {
            let _ = self.close_guest_fd(fd);
        }
    }

    pub fn duplicate_fd_kind(
        &self,
        kind: &GuestFdKind,
        cloexec: bool,
    ) -> Result<GuestFdKind, Errno> {
        match kind {
            GuestFdKind::Kfd {
                kfd,
                is_dir,
                path_only,
                readable,
                writable,
                append,
                nonblock,
                device,
            } => {
                let new_kfd = self.kernel.call_sync(|reply| KernelCmd::DupKfd {
                    pid: self.pid,
                    kfd: *kfd,
                    cloexec,
                    reply,
                })?;
                Ok(GuestFdKind::Kfd {
                    kfd: new_kfd,
                    is_dir: *is_dir,
                    path_only: *path_only,
                    readable: *readable,
                    writable: *writable,
                    append: *append,
                    nonblock: *nonblock,
                    device: device.clone(),
                })
            }
            GuestFdKind::UnixSock {
                sock_id,
                sock_type,
                nonblock,
            } => {
                self.kernel.call_sync(|reply| KernelCmd::SockHold {
                    pid: self.pid,
                    sock_id: *sock_id,
                    reply,
                })?;
                Ok(GuestFdKind::UnixSock {
                    sock_id: *sock_id,
                    sock_type: *sock_type,
                    nonblock: *nonblock,
                })
            }
            GuestFdKind::InetSock {
                af,
                sock_type,
                nonblock,
            } => Ok(GuestFdKind::InetSock {
                af: *af,
                sock_type: *sock_type,
                nonblock: *nonblock,
            }),
            GuestFdKind::Pipe { handle, nonblock } => Ok(GuestFdKind::Pipe {
                handle: handle.clone(),
                nonblock: *nonblock,
            }),
            GuestFdKind::PtyMaster { pty, nonblock } => Ok(GuestFdKind::PtyMaster {
                pty: pty.clone(),
                nonblock: *nonblock,
            }),
            GuestFdKind::PtySlave {
                pty,
                readable,
                writable,
                nonblock,
            } => Ok(GuestFdKind::PtySlave {
                pty: pty.clone(),
                readable: *readable,
                writable: *writable,
                nonblock: *nonblock,
            }),
            GuestFdKind::Preopen => Ok(GuestFdKind::Preopen),
            GuestFdKind::NullIn => Ok(GuestFdKind::NullIn),
            GuestFdKind::HostLog { fd } => Ok(GuestFdKind::HostLog { fd: *fd }),
        }
    }

    pub fn guest_fd_map(&self) -> BTreeMap<u32, GuestFdKind> {
        self.fds.with_map(|map| {
            map.iter()
                .map(|(&fd, e)| (fd, e.kind.clone()))
                .collect()
        })
    }
}

/// Read per-thread CPU time in microseconds via `CLOCK_THREAD_CPUTIME_ID` on Linux, returning
/// `None` if unsupported so callers fall back cleanly to monotonic `Instant` deltas.
fn current_thread_cpu_usec() -> Option<u64> {
    #[cfg(target_os = "linux")]
    {
        let mut ts = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        // SAFETY: `ts` is a valid aligned stack `libc::timespec` pointer.
        let rc = unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
        if rc == 0 && ts.tv_sec >= 0 && ts.tv_nsec >= 0 {
            let secs = ts.tv_sec as u64;
            let nsecs = ts.tv_nsec as u64;
            return Some(secs.saturating_mul(1_000_000).saturating_add(nsecs / 1_000));
        }
    }
    None
}

/// Account elapsed thread CPU execution since the previous checkpoint and reconcile any unused
/// slice reservation against the exact `(cgroup_id, period_gen)` granted to this PID.
pub fn account_host_cpu_checkpoint(host: &mut ProcessHost, in_system_call: bool) {
    let now_instant = Instant::now();
    let delta_usec = if let Some(cpu_now) = current_thread_cpu_usec() {
        let d = cpu_now.saturating_sub(host.last_cpu_sample_usec);
        host.last_cpu_sample_usec = cpu_now;
        host.last_mono_sample = now_instant;
        d
    } else {
        let d = u64::try_from(
            now_instant
                .saturating_duration_since(host.last_mono_sample)
                .as_micros(),
        )
        .unwrap_or(0);
        host.last_mono_sample = now_instant;
        d
    };
    if let Some(rt) = host.signals.ctrl.cgroup_runtime().cloned() {
        let (user_us, sys_us) = if in_system_call {
            (0, delta_usec)
        } else {
            (delta_usec, 0)
        };
        let reserved = host.slice_reserved_usec;
        host.slice_reserved_usec = 0;
        if delta_usec > 0 || reserved > 0 {
            rt.account_execution(host.tid, user_us, sys_us, reserved);
        }
    }
}

/// Enforce cgroup v2 `cgroup.freeze`, `cpu.max`, `cpu.weight`, and `cpu.stat` accounting at
/// epoch callbacks and host-call boundaries.
///
/// Anti-deadlock invariant: NEVER parks while `host.signals.ctrl.in_host_critical()` is true!
/// `SIGKILL` and `cancel_flag` ALWAYS break through freeze and throttle immediately.
/// Returns the granted CPU slice duration in microseconds (or `DEFAULT_SLICE_USEC` when
/// `request_cpu_slice` is `false` or no cgroup runtime is attached).
pub fn enforce_cgroup_execution_gate(
    host: &mut ProcessHost,
    in_system_call: bool,
    request_cpu_slice: bool,
) -> Result<u64, wasmtime::Error> {
    let check_abort = |host: &ProcessHost| -> Result<(), wasmtime::Error> {
        if let Some(sig) = host.signals.ctrl.killed_signal() {
            return Err(wasmtime::Error::new(GuestControlFlow::Exit {
                code: 128 + i32::from(sig),
                signal: Some(sig),
            }));
        }
        if host
            .cancel_flag
            .as_ref()
            .is_some_and(|f| f.load(Ordering::SeqCst))
        {
            return Err(wasmtime::Error::new(GuestControlFlow::Exit {
                code: 128 + 9,
                signal: Some(9),
            }));
        }
        Ok(())
    };

    check_abort(host)?;

    // 1. Account elapsed CPU execution since the previous checkpoint.
    account_host_cpu_checkpoint(host, in_system_call);

    // 2. Deadlock-free critical-section guard: never park while holding kernel/VFS critical locks.
    if host.signals.ctrl.in_host_critical() {
        return Ok(DEFAULT_SLICE_USEC);
    }

    // 3. Deadlock-free `cgroup.freeze` parking (orthogonal to `SIGSTOP`/`SIGCONT`; broken by `SIGKILL`).
    if host.signals.ctrl.is_freeze_requested() {
        if let Some(rt) = host.signals.ctrl.cgroup_runtime().cloned() {
            rt.set_task_active(host.tid, false);
        }
        let mut acked_gen = 0u64;
        while host.signals.ctrl.is_freeze_requested() {
            check_abort(host)?;
            let fgen = host.signals.ctrl.freeze_gen();
            if !host.signals.ctrl.is_freeze_parked() || acked_gen != fgen {
                host.signals.ctrl.mark_freeze_parked(true, fgen);
                host.kernel.send_fire_and_forget(KernelCmd::AckFreeze {
                    pid: host.tid,
                    freeze_gen: fgen,
                    parked: true,
                });
                acked_gen = fgen;
            }
            host.signals.ctrl.wait_timeout(Duration::from_millis(20));
        }
        let fgen = host.signals.ctrl.freeze_gen();
        host.signals.ctrl.mark_freeze_parked(false, fgen);
        host.kernel.send_fire_and_forget(KernelCmd::AckFreeze {
            pid: host.tid,
            freeze_gen: fgen,
            parked: false,
        });
        check_abort(host)?;
        // Reset sample anchor so frozen park time is never charged as CPU usage.
        if let Some(cpu_now) = current_thread_cpu_usec() {
            host.last_cpu_sample_usec = cpu_now;
        }
        host.last_mono_sample = Instant::now();
    }

    // 4. Hierarchical `cpu.max` + `cpu.weight` scheduling gate.
    if request_cpu_slice
        && let Some(rt) = host.signals.ctrl.cgroup_runtime().cloned()
    {
        loop {
            check_abort(host)?;
            if host.signals.ctrl.is_freeze_requested() {
                return enforce_cgroup_execution_gate(host, in_system_call, request_cpu_slice);
            }
            let (decision, now_usec) = rt.request_slice(host.tid, DEFAULT_SLICE_USEC);
            match decision {
                SliceDecision::Granted { slice_usec, .. } => {
                    host.slice_reserved_usec = slice_usec;
                    if let Some(cpu_now) = current_thread_cpu_usec() {
                        host.last_cpu_sample_usec = cpu_now;
                    }
                    host.last_mono_sample = Instant::now();
                    return Ok(slice_usec);
                }
                SliceDecision::Throttled {
                    wake_at_usec,
                    quota_throttled,
                    ..
                } => {
                    if quota_throttled {
                        rt.set_task_active(host.tid, false);
                    }
                    let wait_us = wake_at_usec.saturating_sub(now_usec).clamp(500, 50_000);
                    host.signals
                        .ctrl
                        .wait_timeout(Duration::from_micros(wait_us));
                }
            }
        }
    }

    Ok(DEFAULT_SLICE_USEC)
}

/// Check termination, cgroup freeze/CPU quota, stop (`SIGSTOP`/`SIGTSTP`), and deliver pending
/// caught/default signals. Returns `Ok(true)` if a caught signal interrupted a syscall without
/// `SA_RESTART`.
pub fn pause_and_dispatch(
    store: &mut Store<ProcessHost>,
    interruptible: bool,
) -> Result<bool, wasmtime::Error> {
    // 1. Check SIGKILL + cgroup freeze immediately.
    let _ = enforce_cgroup_execution_gate(store.data_mut(), true, false)?;

    // 2. Check SIGSTOP/SIGTSTP stop latch.
    if store.data().signals.ctrl.is_stopped() {
        let pid = store.data().pid;
        let tid = store.data().tid;
        if let Some(rt) = store.data().signals.ctrl.cgroup_runtime().cloned() {
            rt.set_task_active(tid, false);
        }
        let cause = store
            .data()
            .signals
            .ctrl
            .stop_cause
            .load(std::sync::atomic::Ordering::SeqCst) as u8;
        store
            .data()
            .kernel
            .send_fire_and_forget(KernelCmd::ReportStopped { pid, signal: cause });
        while store.data().signals.ctrl.is_stopped() {
            if let Some(sig) = store.data().signals.ctrl.killed_signal() {
                return Err(wasmtime::Error::new(GuestControlFlow::Exit {
                    code: 128 + i32::from(sig),
                    signal: Some(sig),
                }));
            }
            store
                .data()
                .signals
                .ctrl
                .wait_timeout(Duration::from_millis(25));
        }
        if let Some(cpu_now) = current_thread_cpu_usec() {
            store.data_mut().last_cpu_sample_usec = cpu_now;
        }
        store.data_mut().last_mono_sample = Instant::now();
    }

    // 3. Do not dispatch signals while rewinding asyncify or already inside a signal handler.
    if store.data().in_signal_dispatch {
        return Ok(false);
    }
    if is_asyncify_rewinding(store) {
        return Ok(false);
    }

    let mut interrupted = false;
    while let Some((sig, action)) = store.data().signals.take() {
        if action.kind == SIG_IGN || (action.kind == SIG_DFL && is_ignored_by_default(sig)) {
            continue;
        }
        if action.kind == SIG_DFL {
            if sig == 18 {
                continue;
            }
            if is_stopped_by_default(sig) {
                store.data().signals.ctrl.try_stop(sig);
                return pause_and_dispatch(store, interruptible);
            }
            return Err(wasmtime::Error::new(GuestControlFlow::Exit {
                code: 128 + i32::from(sig),
                signal: Some(sig),
            }));
        }
        if action.kind == SIG_CATCH {
            let cb_name = store.data().signals.callback.clone();
            let cb_fn = cb_name.and_then(|name| {
                let inst = store.data().instance_exports?;
                inst.get_typed_func::<u32, ()>(&mut *store, &name).ok()
            });
            let Some(cb) = cb_fn else {
                continue;
            };
            let saved_mask = store.data().signals.mask();
            if (action.flags & SA_RESETHAND) != 0 {
                store.data_mut().signals.action(u32::from(sig), 0, 0, 0);
            }
            let next_mask = saved_mask
                | action.mask
                | if (action.flags & SA_NODEFER) != 0 {
                    0
                } else {
                    bit(sig)
                };
            store.data_mut().signals.set_mask(next_mask);
            store.data_mut().in_signal_dispatch = true;
            let call_res = cb.call(&mut *store, u32::from(sig));
            store.data_mut().in_signal_dispatch = false;
            store.data_mut().signals.set_mask(saved_mask);

            call_res?;
            if let Some(pending) = check_asyncify_unwound(store) {
                match pending {
                    AsyncifyPending::Restore {
                        snapshot_ptr,
                        value,
                    } => {
                        return Err(wasmtime::Error::new(GuestControlFlow::SignalJump {
                            snapshot_ptr,
                            value,
                        }));
                    }
                    _ => {
                        return Err(wasmtime::Error::msg(
                            "unsupported asyncify op inside signal handler",
                        ));
                    }
                }
            }
            store.data_mut().signals.delivered_count += 1;
            if (action.flags & SA_RESTART) == 0 {
                interrupted = true;
            }
        }
    }
    Ok(interruptible && interrupted)
}

pub fn is_asyncify_rewinding(store: &mut Store<ProcessHost>) -> bool {
    let Some(get_state) = store.data().asyncify.get_state.clone() else {
        return false;
    };
    get_state.call(&mut *store, ()).unwrap_or(0) == 2
}

pub fn asyncify_start_unwind(
    store: &mut Store<ProcessHost>,
    pending: AsyncifyPending,
) -> Result<(), Errno> {
    if !store.data().asyncify.able {
        return Err(Errno::ENOSYS);
    }
    let at = store.data().asyncify.region_at;
    let end = store.data().asyncify.region_end;
    let scratch = store.data().asyncify.scratch_mem.ok_or(Errno::ENOSYS)?;
    {
        let data = scratch.data_mut(&mut *store);
        let a = at as usize;
        if a + 8 > data.len() {
            return Err(Errno::ENOSPC);
        }
        data[a..a + 4].copy_from_slice(&(at + 8).to_le_bytes());
        data[a + 4..a + 8].copy_from_slice(&end.to_le_bytes());
    }
    store.data_mut().asyncify.pending = Some(pending);
    let start_fn = store
        .data()
        .asyncify
        .start_unwind
        .clone()
        .ok_or(Errno::ENOSYS)?;
    start_fn
        .call(&mut *store, at as i32)
        .map_err(|_| Errno::EIO)?;
    Ok(())
}

pub fn asyncify_resume(store: &mut Store<ProcessHost>) -> Option<AsyncifyAnswer> {
    if let Some(stop) = store.data().asyncify.stop_rewind.clone() {
        let _ = stop.call(&mut *store, ());
    }
    store.data_mut().asyncify.answer.take()
}

fn check_asyncify_unwound(store: &mut Store<ProcessHost>) -> Option<AsyncifyPending> {
    let get_state = store.data().asyncify.get_state.clone()?;
    let state = get_state.call(&mut *store, ()).unwrap_or(0);
    if state != 1 {
        return None;
    }
    if let Some(stop) = store.data().asyncify.stop_unwind.clone() {
        let _ = stop.call(&mut *store, ());
    }
    store.data_mut().asyncify.pending.take()
}

fn asyncify_read_saved_stack(store: &Store<ProcessHost>) -> Vec<u8> {
    let Some(scratch) = store.data().asyncify.scratch_mem else {
        return Vec::new();
    };
    let at = store.data().asyncify.region_at as usize;
    let data = scratch.data(store);
    if at + 8 > data.len() {
        return Vec::new();
    }
    let cur_end = u32::from_le_bytes(data[at..at + 4].try_into().unwrap()) as usize;
    let start = at + 8;
    if cur_end <= start || cur_end > data.len() {
        return Vec::new();
    }
    data[start..cur_end].to_vec()
}

fn asyncify_start_rewind(
    store: &mut Store<ProcessHost>,
    answer: AsyncifyAnswer,
    saved_stack: Option<&[u8]>,
) -> Result<(), String> {
    let at = store.data().asyncify.region_at;
    let end = store.data().asyncify.region_end;
    let scratch = store
        .data()
        .asyncify
        .scratch_mem
        .ok_or("missing asyncify scratch memory")?;
    {
        let data = scratch.data_mut(&mut *store);
        let a = at as usize;
        if let Some(stack) = saved_stack {
            let start = a + 8;
            let stop = start + stack.len();
            if stop > data.len() {
                return Err("asyncify saved stack exceeds scratch memory".into());
            }
            data[start..stop].copy_from_slice(stack);
            data[a..a + 4].copy_from_slice(&(stop as u32).to_le_bytes());
        }
        data[a + 4..a + 8].copy_from_slice(&end.to_le_bytes());
    }
    store.data_mut().asyncify.answer = Some(answer);
    let rewind = store
        .data()
        .asyncify
        .start_rewind
        .clone()
        .ok_or("missing asyncify_start_rewind")?;
    rewind
        .call(&mut *store, at as i32)
        .map_err(|e| format!("asyncify_start_rewind: {e}"))
}

fn capture_fork_snapshot(
    store: &mut Store<ProcessHost>,
    instance: &Instance,
    image: &LoadedImage,
) -> Result<ForkSnapshot, String> {
    let main_mem = store.data().mem().map_err(|e| format!("no mem: {e:?}"))?;
    let main_bytes = main_mem.snapshot_all(&*store);

    // Collect all exported names & externs first.
    let export_names: Vec<String> = instance
        .exports(&mut *store)
        .map(|e| e.name().to_string())
        .collect();

    let mut extra_memories = HashMap::new();
    let mut globals = HashMap::new();
    let mut tables = HashMap::new();

    // Build function -> index map from `__tw_functions` table if present.
    let mut func_to_idx: HashMap<usize, i32> = HashMap::new();
    if let Some(Extern::Table(ftbl)) = instance.get_export(&mut *store, "__tw_functions") {
        let len = ftbl.size(&*store);
        for i in 0..len {
            if let Some(Ref::Func(Some(f))) = ftbl.get(&mut *store, i) {
                let raw = f.to_raw(&mut *store) as usize;
                func_to_idx.insert(raw, i as i32);
            }
        }
    }

    for name in export_names {
        let Some(ext) = instance.get_export(&mut *store, &name) else {
            continue;
        };
        match ext {
            Extern::Memory(m) => {
                if name != "memory" {
                    let bytes = m.data(&*store).to_vec();
                    extra_memories.insert(name, bytes);
                }
            }
            Extern::Global(g) => {
                if g.ty(&*store).mutability() == Mutability::Var {
                    let val = g.get(&mut *store);
                    let saved = match val {
                        Val::I32(v) => Some(SavedGlobal::I32(v)),
                        Val::I64(v) => Some(SavedGlobal::I64(v)),
                        Val::F32(v) => Some(SavedGlobal::F32(v)),
                        Val::F64(v) => Some(SavedGlobal::F64(v)),
                        _ => None,
                    };
                    if let Some(s) = saved {
                        globals.insert(name, s);
                    }
                }
            }
            Extern::Table(t) if name != "__tw_functions" => {
                let len = t.size(&*store);
                let mut entries = Vec::with_capacity(len as usize);
                for i in 0..len {
                    let idx = match t.get(&mut *store, i) {
                        Some(Ref::Func(None)) | None => -1,
                        Some(Ref::Func(Some(f))) => {
                            let raw = f.to_raw(&mut *store) as usize;
                            *func_to_idx.get(&raw).unwrap_or(&-2)
                        }
                        _ => -2,
                    };
                    entries.push(idx);
                }
                tables.insert(name, entries);
            }
            _ => {}
        }
    }

    Ok(ForkSnapshot {
        main_memory: main_bytes,
        extra_memories,
        globals,
        tables,
        region_end: store.data().asyncify.region_end,
        stack_top: store.data().asyncify.stack_top,
        initializing: store.data().asyncify.initializing,
        snapshots: store.data().snapshots.clone(),
        next_snapshot_id: store.data().next_snapshot_id,
        signals: store.data().signals.snapshot(),
        argv: store.data().argv.clone(),
        env: store.data().env.clone(),
        umask: store.data().umask,
        image: image.clone(),
    })
}

fn restore_fork_snapshot(
    store: &mut Store<ProcessHost>,
    instance: &Instance,
    snap: &ForkSnapshot,
) -> Result<(), String> {
    let main_mem = store.data().mem().map_err(|e| format!("no mem: {e:?}"))?;
    main_mem.restore_all(&mut *store, &snap.main_memory)?;

    for (name, bytes) in &snap.extra_memories {
        if let Some(Extern::Memory(m)) = instance.get_export(&mut *store, name) {
            let cur = m.data_size(&*store);
            if bytes.len() > cur {
                let pages = (bytes.len() - cur).div_ceil(WASM_PAGE_BYTES) as u64;
                m.grow(&mut *store, pages)
                    .map_err(|e| format!("grow extra mem {name}: {e}"))?;
            }
            m.data_mut(&mut *store)[..bytes.len()].copy_from_slice(bytes);
        }
    }

    for (name, saved) in &snap.globals {
        if let Some(Extern::Global(g)) = instance.get_export(&mut *store, name)
            && g.ty(&*store).mutability() == Mutability::Var
        {
            let v = match *saved {
                SavedGlobal::I32(x) => Val::I32(x),
                SavedGlobal::I64(x) => Val::I64(x),
                SavedGlobal::F32(x) => Val::F32(x),
                SavedGlobal::F64(x) => Val::F64(x),
            };
            let _ = g.set(&mut *store, v);
        }
    }

    let funcs_table: Option<Table> = match instance.get_export(&mut *store, "__tw_functions") {
        Some(Extern::Table(t)) => Some(t),
        _ => None,
    };
    if let Some(ftbl) = funcs_table {
        for (name, entries) in &snap.tables {
            if let Some(Extern::Table(t)) = instance.get_export(&mut *store, name) {
                let cur = t.size(&*store) as usize;
                if entries.len() > cur {
                    let _ = t.grow(&mut *store, (entries.len() - cur) as u64, Ref::Func(None));
                }
                for (i, &fn_idx) in entries.iter().enumerate() {
                    if fn_idx == -2 {
                        continue;
                    }
                    let val = if fn_idx == -1 {
                        Ref::Func(None)
                    } else {
                        ftbl.get(&mut *store, fn_idx as u64)
                            .unwrap_or(Ref::Func(None))
                    };
                    let _ = t.set(&mut *store, i as u64, val);
                }
            }
        }
    }

    store.data_mut().asyncify.region_at = 0;
    store.data_mut().asyncify.region_end = snap.region_end;
    store.data_mut().asyncify.stack_top = snap.stack_top;
    store.data_mut().asyncify.initializing = snap.initializing;
    store.data_mut().snapshots = snap.snapshots.clone();
    store.data_mut().next_snapshot_id = snap.next_snapshot_id;
    Ok(())
}

/// Instantiate `image` into `store`, satisfying `env::memory` (shared or regular) when imported.
fn instantiate_image(
    store: &mut Store<ProcessHost>,
    runtime: &WasmRuntime,
    image: &LoadedImage,
    fork_snap: Option<&ForkSnapshot>,
) -> Result<Instance, String> {
    let cache_key = if image.is_rv1 {
        format!("{}:rv1", image.raw_sha384)
    } else {
        image.raw_sha384.clone()
    };
    let module = runtime.compile_cached(&cache_key, &image.wasm_bytes)?;

    let mut linker: Linker<ProcessHost> = Linker::new(&runtime.engine);
    linker.allow_shadowing(true);
    crate::wasi_host::register_all(&mut linker)
        .map_err(|e| format!("register host imports: {e}"))?;

    // Check if the module imports linear memory (e.g. `env::memory` for WASIX or `wasi-threads`).
    let mut imported_mem: Option<GuestMem> = None;
    let mut shared_mem_slot: Option<(String, SharedMemory)> = None;
    for imp in module.imports() {
        if imp.name() == "memory"
            && let ExternType::Memory(mut mem_ty) = imp.ty()
        {
            if let Some(snap) = fork_snap {
                let min_pages = (snap.main_memory.len() / WASM_PAGE_BYTES) as u64;
                if min_pages > mem_ty.minimum() {
                    mem_ty = if mem_ty.is_shared() {
                        MemoryType::shared(
                            min_pages as u32,
                            mem_ty.maximum().unwrap_or(65536) as u32,
                        )
                        .map_err(|e| format!("MemoryType::shared: {e}"))?
                    } else {
                        MemoryType::new(min_pages as u32, mem_ty.maximum().map(|m| m as u32))
                            .map_err(|e| format!("MemoryType::new: {e}"))?
                    };
                }
            }
            if mem_ty.is_shared() {
                // Enforce cgroup `memory.max` ceiling on `SharedMemory` directly because
                // Wasmtime's `ResourceLimiter::memory_growing` does not intercept `SharedMemory::grow`.
                let mut sm_ty = mem_ty;
                if let Some(lim_bytes) = image.memory_limit_bytes {
                    let lim_pages = (lim_bytes / WASM_PAGE_BYTES as u64) as u32;
                    let min_pages = sm_ty.minimum() as u32;
                    if lim_pages < min_pages {
                        return Err(format!(
                            "cgroup memory.max ({lim_bytes} bytes) below shared memory minimum ({min_pages} pages)"
                        ));
                    }
                    let decl_max = sm_ty.maximum().unwrap_or(65536) as u32;
                    let capped_max = decl_max.min(lim_pages).max(min_pages);
                    sm_ty = MemoryType::shared(min_pages, capped_max)
                        .map_err(|e| format!("MemoryType::shared capped: {e}"))?;
                }
                let sm = SharedMemory::new(&runtime.engine, sm_ty)
                    .map_err(|e| format!("SharedMemory::new: {e}"))?;
                linker
                    .define(&*store, imp.module(), "memory", sm.clone())
                    .map_err(|e| format!("define {}::memory: {e}", imp.module()))?;
                shared_mem_slot = Some((imp.module().to_string(), sm.clone()));
                imported_mem = Some(GuestMem::Shared(sm));
            } else {
                let m =
                    Memory::new(&mut *store, mem_ty).map_err(|e| format!("Memory::new: {e}"))?;
                linker
                    .define(&*store, imp.module(), "memory", m)
                    .map_err(|e| format!("define {}::memory: {e}", imp.module()))?;
                imported_mem = Some(GuestMem::Regular(m));
            }
        }
    }

    let instance = linker
        .instantiate(&mut *store, &module)
        .map_err(|e| format!("instantiate {}: {e}", image.resolved_path))?;

    let main_mem = if let Some(m) = imported_mem {
        m
    } else if let Some(m) = instance.get_memory(&mut *store, "memory") {
        GuestMem::Regular(m)
    } else {
        return Err(format!("{} exports no memory", image.resolved_path));
    };

    // Reserve initial linear memory against cgroup `memory.max` once per TGID.
    let initial_bytes = main_mem.byte_len(&*store) as u64;
    let pid = store.data().pid;
    if let Some(Err(e)) = store
        .data()
        .kernel
        .try_call_sync(|reply| KernelCmd::ReserveMemory {
            pid,
            bytes: initial_bytes,
            reply,
        })
    {
        return Err(format!(
            "cgroup memory.max exceeded on {} ({initial_bytes} bytes): {e:?}",
            image.resolved_path
        ));
    }
    store.data_mut().limiter.linear_bytes = initial_bytes;
    store
        .data()
        .shared_group
        .linear_bytes
        .store(initial_bytes, Ordering::Release);
    *store
        .data()
        .shared_group
        .module
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = Some(module);
    *store
        .data()
        .shared_group
        .shared_mem
        .lock()
        .unwrap_or_else(|e| e.into_inner()) = shared_mem_slot;
    store.data_mut().main_mem = Some(main_mem);
    store.data_mut().instance_exports = Some(instance);

    // Wire asyncify exports if present (`.rv1` transformed modules like `dash.wasm.rv1`).
    let start_unwind = instance
        .get_typed_func::<i32, ()>(&mut *store, "asyncify_start_unwind")
        .ok();
    let stop_unwind = instance
        .get_typed_func::<(), ()>(&mut *store, "asyncify_stop_unwind")
        .ok();
    let start_rewind = instance
        .get_typed_func::<i32, ()>(&mut *store, "asyncify_start_rewind")
        .ok();
    let stop_rewind = instance
        .get_typed_func::<(), ()>(&mut *store, "asyncify_stop_rewind")
        .ok();
    let get_state = instance
        .get_typed_func::<(), i32>(&mut *store, "asyncify_get_state")
        .ok();
    let scratch_mem = instance.get_memory(&mut *store, "__tw_asyncify_memory");
    let stack_ptr_global = instance
        .get_global(&mut *store, "__stack_pointer")
        .or_else(|| instance.get_global(&mut *store, "__tw_stack_pointer"));
    let stack_top = stack_ptr_global.and_then(|g| g.get(&mut *store).i32());
    let has_tw_init = instance
        .get_typed_func::<(), ()>(&mut *store, "__tw_initialize")
        .is_ok();

    let able = start_unwind.is_some()
        && stop_unwind.is_some()
        && start_rewind.is_some()
        && stop_rewind.is_some()
        && get_state.is_some()
        && scratch_mem.is_some();

    store.data_mut().asyncify = AsyncifyState {
        able,
        region_at: 0,
        region_end: ASYNCIFY_BUFFER_PAGES * (WASM_PAGE_BYTES as u32),
        stack_top,
        pending: None,
        answer: None,
        initializing: has_tw_init,
        start_unwind,
        stop_unwind,
        start_rewind,
        stop_rewind,
        get_state,
        stack_ptr_global,
        scratch_mem,
    };

    if let Some(snap) = fork_snap {
        restore_fork_snapshot(store, &instance, snap)?;
    }

    Ok(instance)
}

/// Spawn a new OS thread running a freshly spawned Wasm process (or PID 1).
#[allow(clippy::too_many_arguments)]
pub fn spawn_process_thread(
    pid: u32,
    sig_ctrl: Arc<SignalControl>,
    fds: BTreeMap<u32, GuestFdEntry>,
    image: LoadedImage,
    umask: u16,
    sig_snap: Option<SignalSnapshot>,
    kernel: KernelClient,
    runtime: Arc<WasmRuntime>,
) {
    let _ = spawn_process_thread_with_cancel(
        pid, sig_ctrl, fds, image, umask, sig_snap, kernel, runtime, None,
    );
}

/// Spawn a new OS thread running a Wasm process with an optional cooperative/epoch cancel flag.
#[allow(clippy::too_many_arguments)]
pub fn spawn_process_thread_with_cancel(
    pid: u32,
    sig_ctrl: Arc<SignalControl>,
    fds: BTreeMap<u32, GuestFdEntry>,
    image: LoadedImage,
    umask: u16,
    sig_snap: Option<SignalSnapshot>,
    kernel: KernelClient,
    runtime: Arc<WasmRuntime>,
    cancel_flag: Option<Arc<AtomicBool>>,
) -> Option<std::thread::JoinHandle<(i32, Option<u8>)>> {
    let name = format!("os-pid-{pid}");
    std::thread::Builder::new()
        .name(name)
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            run_process_thread(
                pid,
                sig_ctrl,
                fds,
                image,
                umask,
                sig_snap,
                None,
                kernel,
                runtime,
                cancel_flag,
            )
        })
        .ok()
}

/// Spawn a Wasm process thread returning its `(exit_code, exit_signal)` on completion.
#[allow(clippy::too_many_arguments)]
pub fn spawn_process_thread_with_exit(
    pid: u32,
    sig_ctrl: Arc<SignalControl>,
    fds: BTreeMap<u32, GuestFdEntry>,
    image: LoadedImage,
    umask: u16,
    sig_snap: Option<SignalSnapshot>,
    kernel: KernelClient,
    runtime: Arc<WasmRuntime>,
    cancel_flag: Option<Arc<AtomicBool>>,
) -> Option<std::thread::JoinHandle<(i32, Option<u8>)>> {
    let name = format!("os-pid-{pid}");
    std::thread::Builder::new()
        .name(name)
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            run_process_thread(
                pid,
                sig_ctrl,
                fds,
                image,
                umask,
                sig_snap,
                None,
                kernel,
                runtime,
                cancel_flag,
            )
        })
        .ok()
}

/// Spawn a new OS thread running a forked child Wasm process from `ForkSnapshot`.
pub fn spawn_forked_child_thread(
    pid: u32,
    sig_ctrl: Arc<SignalControl>,
    fds: BTreeMap<u32, GuestFdEntry>,
    snapshot: ForkSnapshot,
    kernel: KernelClient,
    runtime: Arc<WasmRuntime>,
) {
    spawn_forked_child_thread_with_cancel(pid, sig_ctrl, fds, snapshot, kernel, runtime, None);
}

fn spawn_forked_child_thread_with_cancel(
    pid: u32,
    sig_ctrl: Arc<SignalControl>,
    fds: BTreeMap<u32, GuestFdEntry>,
    snapshot: ForkSnapshot,
    kernel: KernelClient,
    runtime: Arc<WasmRuntime>,
    cancel_flag: Option<Arc<AtomicBool>>,
) {
    let image = snapshot.image.clone();
    let umask = snapshot.umask;
    let sig_snap = Some(snapshot.signals.clone());
    let name = format!("os-pid-{pid}");
    let _ = std::thread::Builder::new()
        .name(name)
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            run_process_thread(
                pid,
                sig_ctrl,
                fds,
                image,
                umask,
                sig_snap,
                Some(snapshot),
                kernel,
                runtime,
                cancel_flag,
            );
        });
}

/// Helper used by host/tests/seat server to spawn a process via `KernelCmd::PrepareSpawn` + thread.
pub fn spawn_and_launch(
    kernel: &KernelClient,
    runtime: &Arc<WasmRuntime>,
    req: SpawnProcessReq,
) -> Result<u32, Errno> {
    let umask = req.umask;
    let sig_snap = req.signals.clone();
    let (pid, ctrl, fds, image) = kernel.call_sync(|reply| KernelCmd::PrepareSpawn {
        req: Box::new(req),
        deadline: None,
        cancel: None,
        reply,
    })?;
    spawn_process_thread(
        pid,
        ctrl,
        fds,
        image,
        umask,
        sig_snap,
        kernel.clone(),
        Arc::clone(runtime),
    );
    Ok(pid)
}

/// Deadline- and cancellation-bounded spawn helper so callers like `exec_command_blocking` never
/// hang indefinitely behind a stalled Kernel Actor waiting for `PrepareSpawn`.
pub fn spawn_and_launch_with_deadline(
    kernel: &KernelClient,
    runtime: &Arc<WasmRuntime>,
    req: SpawnProcessReq,
    deadline: Instant,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<u32, Errno> {
    let umask = req.umask;
    let sig_snap = req.signals.clone();
    let host_owned = req.host_owned;
    let prepared = match kernel.try_call_sync_deadline(deadline, |reply| KernelCmd::PrepareSpawn {
        req: Box::new(req),
        deadline: Some(deadline),
        cancel: cancel.clone(),
        reply,
    }) {
        Ok(res) => res?,
        Err(Errno::ETIMEDOUT) => {
            if let Some(ref flag) = cancel {
                flag.store(true, Ordering::Release);
            }
            return Err(Errno::ETIMEDOUT);
        }
        Err(e) => return Err(e),
    };
    let (pid, ctrl, fds, image) = prepared;
    let expired = Instant::now() >= deadline
        || cancel
            .as_ref()
            .is_some_and(|c| c.load(Ordering::Acquire));
    if expired {
        drop((ctrl, fds, image));
        let (reply, _) = tokio::sync::oneshot::channel();
        kernel.send_fire_and_forget(KernelCmd::ProcessExited {
            pid,
            code: 137,
            signal: Some(abi::SIGKILL),
            reply,
        });
        if host_owned {
            let (reply, _) = tokio::sync::oneshot::channel();
            kernel.send_fire_and_forget(KernelCmd::Waitpid {
                pid: 0,
                target: pid as i32,
                options: 1,
                host_reap: true,
                reply,
            });
        }
        return Err(Errno::ETIMEDOUT);
    }
    spawn_process_thread(
        pid,
        ctrl,
        fds,
        image,
        umask,
        sig_snap,
        kernel.clone(),
        Arc::clone(runtime),
    );
    Ok(pid)
}

/// Broadcast process-wide `exit_group` from any thread (leader or worker), preserving the
/// first-writer exit status and immediately waking every sibling thread out of Wasm/futex/freeze.
pub fn trigger_group_exit(
    shared_group: &Arc<SharedThreadGroup>,
    kernel: &KernelClient,
    caller_tid: u32,
    code: i32,
    signal: Option<u8>,
) {
    {
        let mut slot = shared_group
            .group_exit_status
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if slot.is_none() {
            *slot = Some((code, signal));
        }
    }
    shared_group.exiting.store(true, Ordering::SeqCst);
    let (as_id, as_gen) = shared_group.addr_space();
    kernel.futexes.interrupt_addr_space(as_id, as_gen);
    let wake_sig = signal.unwrap_or(abi::SIGKILL);
    shared_group.leader_ctrl.mark_killed(wake_sig);
    let ctrls: Vec<Arc<SignalControl>> = shared_group
        .worker_ctrls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .values()
        .cloned()
        .collect();
    for c in ctrls {
        c.mark_killed(wake_sig);
    }
    kernel.wake.notify();
    let _ = kernel.try_call_sync(|reply| KernelCmd::ExitGroup {
        tgid: shared_group.tgid,
        caller_tid,
        code,
        signal,
        reply,
    });
}

/// Terminate and join all sibling worker OS threads (used during leader exit or `execve`).
///
/// Uses a bounded cooperative grace wait while continually waking `SignalControl`, `FutexTable`,
/// and `WakeBus` so a guest thread wedged inside Wasmtime's internal `memory.atomic.wait` cannot
/// deadlock process teardown indefinitely.
fn terminate_and_join_workers(shared_group: &Arc<SharedThreadGroup>, kernel: &KernelClient) {
    let wake_all = || {
        let (as_id, as_gen) = shared_group.addr_space();
        kernel.futexes.interrupt_addr_space(as_id, as_gen);
        let ctrls: Vec<Arc<SignalControl>> = shared_group
            .worker_ctrls
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .values()
            .cloned()
            .collect();
        for c in ctrls {
            c.mark_killed(abi::SIGKILL);
        }
        kernel.wake.notify();
    };
    wake_all();
    let mut handles: Vec<std::thread::JoinHandle<()>> = shared_group
        .worker_handles
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .drain()
        .map(|(_, h)| h)
        .collect();
    let deadline = Instant::now() + Duration::from_millis(500);
    while !handles.is_empty() && Instant::now() < deadline {
        let mut remaining = Vec::new();
        for h in handles.drain(..) {
            if h.is_finished() {
                let _ = h.join();
            } else {
                remaining.push(h);
            }
        }
        handles = remaining;
        if !handles.is_empty() {
            wake_all();
            std::thread::sleep(Duration::from_millis(5));
        }
    }
    // Detach any remaining rogue handle wedged inside Wasmtime's uninterruptible atomic wait
    // rather than hanging parent exit indefinitely; `SharedThreadGroup` keeps shared state valid.
    drop(handles);
}

/// Spawn a real OS worker thread executing `wasi_thread_start(tid, start_arg)` against the
/// process's shared Wasmtime `SharedMemory` and `SharedGuestFds`.
pub fn spawn_worker_thread(host: &ProcessHost, start_arg: i32) -> Result<u32, Errno> {
    if host.shared_group.exiting.load(Ordering::Acquire) {
        return Err(Errno::EAGAIN);
    }
    host.shared_group.reap_finished_workers();

    let module = host
        .shared_group
        .module
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or(Errno::EOPNOTSUPP)?;
    let (mem_mod, shared_mem) = host
        .shared_group
        .shared_mem
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .ok_or(Errno::EOPNOTSUPP)?;

    // Validate `wasi_thread_start(i32, i32)` export exists before allocating a kernel TID.
    let valid_entry = matches!(
        module.get_export("wasi_thread_start"),
        Some(ExternType::Func(ft))
            if ft.params().len() == 2
                && ft.results().len() == 0
                && ft.params().all(|p| p.is_i32())
    );
    if !valid_entry {
        return Err(Errno::ENOEXEC);
    }

    let prepared = host.kernel.call_sync(|reply| KernelCmd::SpawnThread {
        tgid: host.pid,
        clear_child_tid: None,
        tls_base: 0,
        stack_ptr: 0,
        initial_mask: host.signals.mask(),
        reply,
    })?;
    let tid = prepared.tid;
    let tgid = prepared.tgid;
    let as_id = prepared.addr_space_id;
    let as_gen = prepared.addr_space_gen;
    let worker_ctrl = prepared.sig_ctrl;

    {
        let mut ctrls = host
            .shared_group
            .worker_ctrls
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if host.shared_group.exiting.load(Ordering::Acquire) {
            drop(ctrls);
            let _ = host.kernel.try_call_sync(|reply| KernelCmd::ThreadExited {
                tgid,
                tid,
                code: 0,
                reply,
            });
            return Err(Errno::EAGAIN);
        }
        ctrls.insert(tid, Arc::clone(&worker_ctrl));
    }
    host.shared_group
        .active_workers
        .fetch_add(1, Ordering::AcqRel);

    let shared_group = Arc::clone(&host.shared_group);
    let kernel = host.kernel.clone();
    let runtime = Arc::clone(&host.runtime);
    let argv = host.argv.clone();
    let env = host.env.clone();
    let umask = host.umask;
    let boot_instant = host.boot_instant;
    let cancel_flag = host.cancel_flag.clone();
    let sig_snap = host.signals.snapshot();

    let spawn_res = std::thread::Builder::new()
        .name(format!("os-pid-{tgid}-tid-{tid}"))
        .stack_size(8 * 1024 * 1024)
        .spawn(move || {
            run_worker_thread(
                tgid,
                tid,
                as_id,
                as_gen,
                start_arg,
                worker_ctrl,
                sig_snap,
                argv,
                env,
                umask,
                boot_instant,
                module,
                mem_mod,
                shared_mem,
                shared_group,
                kernel,
                runtime,
                cancel_flag,
            );
        });

    match spawn_res {
        Ok(handle) => {
            host.shared_group
                .worker_handles
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(tid, handle);
            Ok(tid)
        }
        Err(_) => {
            host.shared_group
                .worker_ctrls
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&tid);
            host.shared_group
                .active_workers
                .fetch_sub(1, Ordering::AcqRel);
            let _ = host.kernel.try_call_sync(|reply| KernelCmd::ThreadExited {
                tgid,
                tid,
                code: 0,
                reply,
            });
            Err(Errno::EAGAIN)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_worker_thread(
    tgid: u32,
    tid: u32,
    addr_space_id: u64,
    addr_space_gen: u64,
    start_arg: i32,
    worker_ctrl: Arc<SignalControl>,
    sig_snap: SignalSnapshot,
    argv: Vec<String>,
    env: Vec<String>,
    umask: u16,
    boot_instant: Instant,
    module: Module,
    mem_mod: String,
    shared_mem: SharedMemory,
    shared_group: Arc<SharedThreadGroup>,
    kernel: KernelClient,
    runtime: Arc<WasmRuntime>,
    cancel_flag: Option<Arc<AtomicBool>>,
) {
    let _guest_epoch_guard = runtime.enter_guest();
    let limit_bytes = *shared_group
        .limit_bytes
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let signals = ProcessSignals::new(Arc::clone(&worker_ctrl), Some(sig_snap), false);

    let host = ProcessHost {
        pid: tgid,
        tid,
        addr_space_id,
        addr_space_gen,
        is_worker_thread: true,
        argv,
        env,
        umask,
        fds: shared_group.fds.clone(),
        shared_group: Arc::clone(&shared_group),
        signals,
        sys_reply: Vec::new(),
        main_mem: Some(GuestMem::Shared(shared_mem.clone())),
        asyncify: AsyncifyState::default(),
        snapshots: HashMap::new(),
        next_snapshot_id: 1,
        kernel: kernel.clone(),
        runtime: Arc::clone(&runtime),
        limiter: StoreMemoryLimiter {
            limit_bytes,
            linear_bytes: shared_group.linear_bytes.load(Ordering::Acquire),
            grow_reserved: 0,
        },
        boot_instant,
        in_signal_dispatch: false,
        sig_callback_fn: None,
        instance_exports: None,
        cancel_flag,
        last_cpu_sample_usec: current_thread_cpu_usec().unwrap_or(0),
        last_mono_sample: Instant::now(),
        slice_reserved_usec: 0,
    };

    let mut store = Store::new(&runtime.engine, host);
    store.limiter(|h| &mut h.limiter);
    store.set_epoch_deadline((DEFAULT_SLICE_USEC / (EPOCH_QUANTUM_MS * 1_000)).max(1));
    store.epoch_deadline_callback(|mut ctx| {
        let slice_usec = enforce_cgroup_execution_gate(ctx.data_mut(), false, true)?;
        let ticks = (slice_usec / (EPOCH_QUANTUM_MS * 1_000)).max(1);
        Ok(UpdateDeadline::Continue(ticks))
    });

    let mut linker: Linker<ProcessHost> = Linker::new(&runtime.engine);
    linker.allow_shadowing(true);
    let init_res = (|| -> wasmtime::Result<Instance> {
        crate::wasi_host::register_all(&mut linker)?;
        linker.define(&store, &mem_mod, "memory", shared_mem.clone())?;
        linker.instantiate(&mut store, &module)
    })();

    if let Ok(instance) = init_res {
        store.data_mut().instance_exports = Some(instance);
        if let Ok(entry) = instance.get_typed_func::<(i32, i32), ()>(&mut store, "wasi_thread_start")
        {
            match enforce_cgroup_execution_gate(store.data_mut(), false, true) {
                Ok(granted_slice_usec) => {
                    store.set_epoch_deadline(
                        (granted_slice_usec / (EPOCH_QUANTUM_MS * 1_000)).max(1),
                    );
                    let mut thread_exit_code = 0i32;
                    match entry.call(&mut store, (tid as i32, start_arg)) {
                        Ok(()) => {}
                        Err(err) => {
                            if let Some(cf) = err.downcast_ref::<GuestControlFlow>() {
                                match cf {
                                    GuestControlFlow::ThreadExit { code } => {
                                        thread_exit_code = *code;
                                    }
                                    GuestControlFlow::Exit { code, signal } => {
                                        thread_exit_code = *code;
                                        if !shared_group.exiting.load(Ordering::Acquire) {
                                            trigger_group_exit(
                                                &shared_group,
                                                &kernel,
                                                tid,
                                                *code,
                                                *signal,
                                            );
                                        }
                                    }
                                    GuestControlFlow::ExecReplaced(_)
                                    | GuestControlFlow::SignalJump { .. } => {
                                        thread_exit_code = 128 + 6;
                                        if !shared_group.exiting.load(Ordering::Acquire) {
                                            trigger_group_exit(
                                                &shared_group,
                                                &kernel,
                                                tid,
                                                128 + 6,
                                                Some(6),
                                            );
                                        }
                                    }
                                }
                            } else if !shared_group.exiting.load(Ordering::Acquire) {
                                thread_exit_code = 128 + 6;
                                write_stderr_diag(
                                    &store,
                                    &format!("worker tid={tid}: trap: {err}\n"),
                                );
                                trigger_group_exit(&shared_group, &kernel, tid, 128 + 6, Some(6));
                            }
                        }
                    }
                    let _ = thread_exit_code;
                }
                Err(err) => {
                    if let Some(GuestControlFlow::Exit { code, signal }) =
                        err.downcast_ref::<GuestControlFlow>()
                        && !shared_group.exiting.load(Ordering::Acquire)
                    {
                        trigger_group_exit(&shared_group, &kernel, tid, *code, *signal);
                    }
                }
            }
        }
    } else if let Err(err) = init_res {
        write_stderr_diag(&store, &format!("worker tid={tid} init failed: {err}\n"));
    }

    account_host_cpu_checkpoint(store.data_mut(), false);
    if let Some(rt) = store.data().signals.ctrl.cgroup_runtime().cloned() {
        rt.set_task_active(tid, false);
    }

    shared_group
        .worker_ctrls
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&tid);
    shared_group.active_workers.fetch_sub(1, Ordering::AcqRel);

    if let Some(reply) = kernel.try_call_sync(|reply| KernelCmd::ThreadExited {
        tgid,
        tid,
        code: 0,
        reply,
    }) && let Some(ptr) = reply.clear_child_tid
    {
        if crate::shared_mem::write_atomic_u32(&shared_mem, ptr, 0, Ordering::Release).is_ok() {
            if let Ok(key) = os_kernel::futex::FutexKey::new(
                addr_space_id,
                addr_space_gen,
                ptr,
                os_kernel::futex::FutexWidth::Bits32,
            ) {
                let _ = kernel.futexes.wake(
                    key,
                    1,
                    abi::io_uring::FUTEX_BITSET_MATCH_ANY,
                );
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_process_thread(
    pid: u32,
    sig_ctrl: Arc<SignalControl>,
    mut fds: BTreeMap<u32, GuestFdEntry>,
    mut image: LoadedImage,
    umask: u16,
    sig_snap: Option<SignalSnapshot>,
    mut fork_snap: Option<ForkSnapshot>,
    kernel: KernelClient,
    runtime: Arc<WasmRuntime>,
    cancel_flag: Option<Arc<AtomicBool>>,
) -> (i32, Option<u8>) {
    // Ensure a preopen root fd (fd 3) exists if not already populated (matches `web/wasi/process.js`).
    if fork_snap.is_none() && !fds.values().any(|e| matches!(e.kind, GuestFdKind::Preopen)) {
        for cand in 3..FD_MAX {
            if let std::collections::btree_map::Entry::Vacant(e) = fds.entry(cand) {
                e.insert(GuestFdEntry {
                    kind: GuestFdKind::Preopen,
                    cloexec: false,
                });
                break;
            }
        }
    }

    let _guest_epoch_guard = runtime.enter_guest();
    let is_fork = fork_snap.is_some();
    let (addr_space_id, addr_space_gen) = kernel
        .try_call_sync(|reply| KernelCmd::GetAddrSpace { pid, reply })
        .flatten()
        .unwrap_or((u64::from(pid), 1));
    let shared_fds = SharedGuestFds::from_map(fds);
    let limit_bytes = image.memory_limit_bytes.map(|b| b as usize);
    let shared_group = SharedThreadGroup::new(
        pid,
        addr_space_id,
        addr_space_gen,
        shared_fds.clone(),
        Arc::clone(&sig_ctrl),
        limit_bytes,
    );
    let signals = ProcessSignals::new(sig_ctrl, sig_snap, !is_fork);

    let host = ProcessHost {
        pid,
        tid: pid,
        addr_space_id,
        addr_space_gen,
        is_worker_thread: false,
        argv: image.argv.clone(),
        env: image.env.clone(),
        umask,
        fds: shared_fds,
        shared_group: Arc::clone(&shared_group),
        signals,
        sys_reply: Vec::new(),
        main_mem: None,
        asyncify: AsyncifyState::default(),
        snapshots: HashMap::new(),
        next_snapshot_id: 1,
        kernel: kernel.clone(),
        runtime: Arc::clone(&runtime),
        limiter: StoreMemoryLimiter {
            limit_bytes,
            linear_bytes: 0,
            grow_reserved: 0,
        },
        boot_instant: Instant::now(),
        in_signal_dispatch: false,
        sig_callback_fn: None,
        instance_exports: None,
        cancel_flag,
        last_cpu_sample_usec: current_thread_cpu_usec().unwrap_or(0),
        last_mono_sample: Instant::now(),
        slice_reserved_usec: 0,
    };

    let mut store = Store::new(&runtime.engine, host);
    store.limiter(|h| &mut h.limiter);
    store.set_epoch_deadline((DEFAULT_SLICE_USEC / (EPOCH_QUANTUM_MS * 1_000)).max(1));
    store.epoch_deadline_callback(|mut ctx| {
        let slice_usec = enforce_cgroup_execution_gate(ctx.data_mut(), false, true)?;
        let ticks = (slice_usec / (EPOCH_QUANTUM_MS * 1_000)).max(1);
        Ok(UpdateDeadline::Continue(ticks))
    });

    let (exit_code, exit_sig) = 'exec_loop: loop {
        let instance = match instantiate_image(&mut store, &runtime, &image, fork_snap.as_ref()) {
            Ok(inst) => inst,
            Err(err) => {
                write_stderr_diag(&store, &format!("{}: {err}\n", image.resolved_path));
                break 'exec_loop (126, None);
            }
        };

        if fork_snap.take().is_some()
            && let Err(err) =
                asyncify_start_rewind(&mut store, AsyncifyAnswer::Fork { pid: 0, errno: 0 }, None)
        {
            write_stderr_diag(&store, &format!("fork child rewind failed: {err}\n"));
            break 'exec_loop (128 + 6, Some(6));
        }

        // Main asyncify execution loop (mirrors `web/wasi/process.js:run()`).
        loop {
            let entry_name = if store.data().asyncify.initializing {
                "__tw_initialize"
            } else {
                "_start"
            };
            let entry_fn = match instance.get_typed_func::<(), ()>(&mut store, entry_name) {
                Ok(f) => f,
                Err(_) => break 'exec_loop (0, None),
            };

            // Enforce initial cgroup.freeze + cpu.max/cpu.weight slice admission BEFORE executing
            // guest instructions, sizing the Wasmtime epoch deadline to the granted slice quantum.
            let granted_slice_usec =
                match enforce_cgroup_execution_gate(store.data_mut(), false, true) {
                    Ok(us) => us,
                    Err(err) => {
                        if let Some(GuestControlFlow::Exit { code, signal }) =
                            err.downcast_ref::<GuestControlFlow>()
                        {
                            break 'exec_loop (*code, *signal);
                        }
                        break 'exec_loop (128 + 6, Some(6));
                    }
                };
            store.set_epoch_deadline((granted_slice_usec / (EPOCH_QUANTUM_MS * 1_000)).max(1));

            let call_res = entry_fn.call(&mut store, ());
            let pending = match call_res {
                Ok(()) => check_asyncify_unwound(&mut store),
                Err(err) => {
                    if let Some(cf) = err.downcast_ref::<GuestControlFlow>() {
                        match cf {
                            GuestControlFlow::Exit { code, signal } => {
                                break 'exec_loop (*code, *signal);
                            }
                            GuestControlFlow::ThreadExit { code } => {
                                break 'exec_loop (*code, None);
                            }
                            GuestControlFlow::ExecReplaced(next_img) => {
                                // Terminate and join any sibling worker threads before replacing address space.
                                terminate_and_join_workers(&shared_group, &kernel);
                                *shared_group
                                    .shared_mem
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner()) = None;
                                *shared_group
                                    .module
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner()) = None;
                                if let Some(Some((as_id, as_gen))) =
                                    kernel.try_call_sync(|reply| KernelCmd::GetAddrSpace {
                                        pid,
                                        reply,
                                    })
                                {
                                    shared_group.set_addr_space(as_id, as_gen);
                                    store.data_mut().addr_space_id = as_id;
                                    store.data_mut().addr_space_gen = as_gen;
                                }
                                // Apply CLOEXEC on guest fds, reset signal handlers, reload image!
                                let cloexec_fds: Vec<u32> = store.data().fds.with_map(|map| {
                                    map.iter()
                                        .filter_map(|(&fd, e)| e.cloexec.then_some(fd))
                                        .collect()
                                });
                                for fd in cloexec_fds {
                                    // Note: kernel kfds were already closed by `vfs.exec_preserve`.
                                    if let Some(entry) = store.data_mut().fds.remove(&fd)
                                        && !matches!(entry.kind, GuestFdKind::Kfd { .. })
                                    {
                                        store.data().drop_fd_kind(entry.kind);
                                    }
                                }
                                store.data_mut().argv = next_img.argv.clone();
                                store.data_mut().env = next_img.env.clone();
                                store.data_mut().snapshots.clear();
                                store.data_mut().sys_reply.clear();
                                store.data_mut().signals.on_exec();
                                let next_lim = next_img.memory_limit_bytes.map(|b| b as usize);
                                store.data_mut().limiter.limit_bytes = next_lim;
                                *shared_group
                                    .limit_bytes
                                    .lock()
                                    .unwrap_or_else(|e| e.into_inner()) = next_lim;
                                image = (**next_img).clone();
                                continue 'exec_loop;
                            }
                            GuestControlFlow::SignalJump {
                                snapshot_ptr,
                                value,
                            } => Some(AsyncifyPending::Restore {
                                snapshot_ptr: *snapshot_ptr,
                                value: *value,
                            }),
                        }
                    } else {
                        write_stderr_diag(
                            &store,
                            &format!("{}: trap: {err}\n", image.resolved_path),
                        );
                        break 'exec_loop (128 + 6, Some(6));
                    }
                }
            };

            let Some(pending) = pending else {
                if store.data().asyncify.initializing {
                    store.data_mut().asyncify.initializing = false;
                    let sp = store
                        .data()
                        .asyncify
                        .stack_ptr_global
                        .and_then(|g| g.get(&mut store).i32());
                    store.data_mut().asyncify.stack_top = sp;
                    continue;
                }
                break 'exec_loop (0, None);
            };

            match pending {
                AsyncifyPending::Fork => {
                    if shared_group.active_workers.load(Ordering::Acquire) > 0 {
                        if asyncify_start_rewind(
                            &mut store,
                            AsyncifyAnswer::Fork {
                                pid: 0,
                                errno: crate::errno::WASI_EAGAIN,
                            },
                            None,
                        )
                        .is_err()
                        {
                            break 'exec_loop (128 + 6, Some(6));
                        }
                        continue;
                    }
                    let snap = match capture_fork_snapshot(&mut store, &instance, &image) {
                        Ok(s) => s,
                        Err(_) => {
                            let _ = asyncify_start_rewind(
                                &mut store,
                                AsyncifyAnswer::Fork {
                                    pid: 0,
                                    errno: crate::errno::WASI_ENOMEM,
                                },
                                None,
                            );
                            continue;
                        }
                    };
                    let parent_fds = store.data().fds.snapshot();
                    match store
                        .data()
                        .kernel
                        .call_sync(|reply| KernelCmd::PrepareFork {
                            parent_pid: pid,
                            fds: parent_fds,
                            reply,
                        }) {
                        Ok((child_pid, child_ctrl, child_fds)) => {
                            let child_cancel = store.data().cancel_flag.clone();
                            spawn_forked_child_thread_with_cancel(
                                child_pid,
                                child_ctrl,
                                child_fds,
                                snap,
                                kernel.clone(),
                                Arc::clone(&runtime),
                                child_cancel,
                            );
                            if asyncify_start_rewind(
                                &mut store,
                                AsyncifyAnswer::Fork {
                                    pid: child_pid,
                                    errno: 0,
                                },
                                None,
                            )
                            .is_err()
                            {
                                break 'exec_loop (128 + 6, Some(6));
                            }
                        }
                        Err(e) => {
                            if asyncify_start_rewind(
                                &mut store,
                                AsyncifyAnswer::Fork {
                                    pid: 0,
                                    errno: crate::errno::abi_to_wasi(e),
                                },
                                None,
                            )
                            .is_err()
                            {
                                break 'exec_loop (128 + 6, Some(6));
                            }
                        }
                    }
                }
                AsyncifyPending::Checkpoint { snapshot_ptr, sp } => {
                    let stack = asyncify_read_saved_stack(&store);
                    let id = store.data().next_snapshot_id;
                    store.data_mut().next_snapshot_id += 1;
                    store
                        .data_mut()
                        .snapshots
                        .insert(snapshot_ptr, SavedStack { id, stack, sp });
                    if let Ok(mem) = store.data().mem() {
                        let _ = mem.write_u64(&mut store, snapshot_ptr, id);
                        let _ = mem.write_bytes(&mut store, snapshot_ptr + 8, &[0u8; 16]);
                    }
                    if asyncify_start_rewind(&mut store, AsyncifyAnswer::Value(0), None).is_err() {
                        break 'exec_loop (128 + 6, Some(6));
                    }
                }
                AsyncifyPending::Restore {
                    snapshot_ptr,
                    value,
                } => {
                    let saved = store.data().snapshots.get(&snapshot_ptr).cloned();
                    let Some(saved) = saved else {
                        break 'exec_loop (128 + 6, Some(6));
                    };
                    if let Some(sp) = saved.sp
                        && let Some(g) = store.data().asyncify.stack_ptr_global
                    {
                        let _ = g.set(&mut store, Val::I32(sp));
                    }
                    if asyncify_start_rewind(
                        &mut store,
                        AsyncifyAnswer::Value(value),
                        Some(&saved.stack),
                    )
                    .is_err()
                    {
                        break 'exec_loop (128 + 6, Some(6));
                    }
                }
            }
        }
    };

    // Prefer an explicit `exit_group` status recorded by a worker thread over our wakeup signal.
    let (exit_code, exit_sig) = shared_group
        .group_exit_status
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take()
        .unwrap_or((exit_code, exit_sig));

    // Mark process exiting, terminate and join all sibling worker OS threads BEFORE closing fds.
    shared_group.exiting.store(true, Ordering::SeqCst);
    terminate_and_join_workers(&shared_group, &kernel);

    // Reconcile final CPU execution & unused slice budget before exiting so short-lived tasks
    // accurately update `cpu.stat` and never leak reserved quota.
    account_host_cpu_checkpoint(store.data_mut(), false);
    if let Some(rt) = store.data().signals.ctrl.cgroup_runtime().cloned() {
        rt.set_task_active(pid, false);
    }

    // Cleanly release all shared guest descriptors once and notify Kernel Actor of process exit.
    store.data_mut().close_all_fds();
    let _ = kernel.try_call_sync(|reply| KernelCmd::ProcessExited {
        pid,
        code: exit_code,
        signal: exit_sig,
        reply,
    });
    (exit_code, exit_sig)
}

fn write_stderr_diag(store: &Store<ProcessHost>, msg: &str) {
    if let Some(entry) = store.data().fds.get(&2) {
        match &entry.kind {
            GuestFdKind::PtySlave { pty, .. } => {
                let _ = pty.write_slave(msg.as_bytes(), true, || Ok(()));
            }
            GuestFdKind::Pipe { handle, .. } if handle.is_writer => {
                let _ = handle.buf.write(msg.as_bytes(), true, || Ok(()));
            }
            GuestFdKind::HostLog { .. } => {
                eprint!("{msg}");
            }
            _ => {}
        }
    }
}
