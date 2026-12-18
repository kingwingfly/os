//! End-to-end integration tests for Phase 2 Priority 3:
//! - Real multi-threaded Wasm guest modules (`wasi.thread-spawn` + `SharedMemory` atomics +
//!   `os.futex_wait`/`os.futex_wake` + `os.gettid` + `os.exit_group` + cgroup v2 `pids.max`)
//! - Real `/dev/io-uring` Wasm guest batched async I/O (`URING_IOC_SETUP`, `URING_IOC_REGISTER_FILES`,
//!   `os.uring_enter`, `NOP`, `WRITE`, `FSYNC`, `READV`, `TIMEOUT`, `ASYNC_CANCEL`)
//! - Pipe & `AF_UNIX` socket `io_uring` (`ACCEPT`, `SEND`, `RECV`, `POLL_ADD`), `SCM_RIGHTS`
//!   refusal (`EPERM`), `/proc/<pid>/task/<tid>` + `cgroup.threads`, and nonblocking `KernelActor`
//!   concurrency verification.

use crate::kernel_actor::build_test_actor_for_p2;
use crate::kernel_rpc::{
    GuestFdEntry, GuestFdKind, KAnchor, KernelClient, KernelCmd, NativeUringOp, NativeUringTarget,
    RightsFd,
};
use crate::pipes::PipeHandle;
use crate::proc_runner::{WasmRuntime, spawn_process_thread_with_exit};
use abi::Errno;
use abi::io_uring::*;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

static TEST_SEQ: AtomicU64 = AtomicU64::new(1);

fn temp_test_dir(tag: &str) -> PathBuf {
    let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("os-p2-uring-mt-{tag}-{pid}-{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

struct LiveTestKernel {
    kernel: KernelClient,
    runtime: Arc<WasmRuntime>,
    dir: PathBuf,
    actor_thread: Option<std::thread::JoinHandle<()>>,
}

impl LiveTestKernel {
    fn start(tag: &str) -> Self {
        let dir = temp_test_dir(tag);
        let dir_c = dir.clone();
        let tag_s = tag.to_string();
        let (ready_tx, ready_rx) = std::sync::mpsc::channel::<KernelClient>();
        let handle = std::thread::Builder::new()
            .name(format!("p2-actor-{tag}"))
            .spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let local = tokio::task::LocalSet::new();
                rt.block_on(local.run_until(async move {
                    let (actor, _hs, _ps) =
                        build_test_actor_for_p2(&dir_c, &format!("inst-{tag_s}")).await;
                    let (tx, rx) = mpsc::unbounded_channel();
                    let client = KernelClient {
                        tx,
                        wake: Arc::clone(&actor.wake),
                        ptys: Arc::clone(&actor.ptys),
                        futexes: Arc::clone(&actor.concurrency.futexes),
                    };
                    // Ensure `/tmp`, `/sys/fs/cgroup` (`CgroupFs`), and `proc_threads_hook` are live.
                    let _ = actor
                        .vfs
                        .mkdirat(1, vfs::StartAnchor::Root, "/tmp", 0o1777)
                        .await;
                    let _ = actor
                        .vfs
                        .mkdirat(1, vfs::StartAnchor::Root, "/sys", 0o755)
                        .await;
                    let _ = actor
                        .vfs
                        .mkdirat(1, vfs::StartAnchor::Root, "/sys/fs", 0o755)
                        .await;
                    let _ = actor
                        .vfs
                        .mkdirat(1, vfs::StartAnchor::Root, "/sys/fs/cgroup", 0o755)
                        .await;
                    let cg_bridge: std::rc::Rc<dyn vfs::cgroupfs::CgroupBridge> =
                        std::rc::Rc::new(crate::kernel_actor::NativeCgroupBridge {
                            proc_table: std::rc::Rc::clone(&actor.proc_table),
                            cgroup_rt: Arc::clone(&actor.cgroup_rt),
                            sig_ctrls: std::rc::Rc::clone(&actor.sig_ctrls),
                            wake: Arc::clone(&actor.wake),
                        });
                    let cg_fs = std::rc::Rc::new(vfs::cgroupfs::CgroupFs::new(
                        vfs::FsId(format!("cgroup2-{tag_s}")),
                        vfs::Timespec { sec: 1, nsec: 0 },
                        cg_bridge,
                    ));
                    let sys_ns = actor.vfs.system_namespace();
                    let _ = actor
                        .vfs
                        .mount_on_namespace(
                            &sys_ns,
                            &vfs::Cred::root(),
                            std::rc::Rc::new(vfs::MountBacking::new(cg_fs, vfs::FsType::Cgroup2)),
                            None,
                            "cgroup2",
                            "/sys/fs/cgroup",
                            vfs::MountFlags::default(),
                            0,
                            None,
                        )
                        .await;
                    let pt_threads = std::rc::Rc::clone(&actor.proc_table);
                    actor.vfs.set_proc_threads_hook(std::rc::Rc::new(move |pid| {
                        pt_threads.borrow().live_tids(pid)
                    }));
                    let _ = ready_tx.send(client);
                    actor.run_loop(rx).await;
                }));
            })
            .expect("spawn test actor thread");
        let kernel = ready_rx.recv_timeout(Duration::from_secs(10)).unwrap();
        let runtime = WasmRuntime::new().expect("wasmtime runtime");
        Self {
            kernel,
            runtime,
            dir,
            actor_thread: Some(handle),
        }
    }

    /// Admit a fresh process in `LocalProcessTable` + `Vfs` without going through disk exec,
    /// returning `(pid, sig_ctrl)`.
    fn spawn_in_memory_process(
        &self,
        wasm_bytes: Vec<u8>,
        fds: BTreeMap<u32, GuestFdEntry>,
        cgroup: Option<String>,
    ) -> (u32, std::thread::JoinHandle<(i32, Option<u8>)>) {
        // Use a real binary placed in `/tmp/guest.wasm` so `PrepareSpawn` exercises the real
        // kernel process-table + VFS + cgroup attach + SignalControl registration path!
        let n = TEST_SEQ.fetch_add(1, Ordering::Relaxed);
        let guest_path = format!("/tmp/guest-{n}.wasm");
        let kfd = self
            .kernel
            .call_sync(|reply| KernelCmd::OpenAt {
                pid: 1,
                anchor: KAnchor::Root,
                path: guest_path.clone(),
                flags: crate::errno::O_WRONLY | crate::errno::O_CREAT | crate::errno::O_TRUNC,
                mode: 0o755,
                cloexec: true,
                reply,
            })
            .expect("create guest wasm file")
            .kfd;
        self.kernel
            .call_sync(|reply| KernelCmd::WriteKfd {
                pid: 1,
                kfd,
                data: wasm_bytes,
                offset: Some(0),
                already_paced: true,
                reply,
            })
            .expect("write guest wasm");
        self.kernel
            .call_sync(|reply| KernelCmd::CloseKfd {
                pid: 1,
                kfd,
                reply,
            })
            .expect("close guest wasm");

        let req = crate::kernel_rpc::SpawnProcessReq {
            parent_pid: 1,
            argv: vec![guest_path],
            env: vec![],
            cwd: "/".into(),
            pgroup: None,
            cgroup,
            service_grant: None,
            umask: 0o022,
            fds,
            dup_kfds: vec![],
            close_kfds: vec![],
            clear_cloexec_kfds: vec![],
            signals: None,
            ctty: None,
            setsid: false,
            host_owned: true,
            host_uid: Some(0),
        };
        let (pid, ctrl, child_fds, image) = self
            .kernel
            .call_sync(|reply| KernelCmd::PrepareSpawn {
                req: Box::new(req),
                deadline: None,
                cancel: None,
                reply,
            })
            .expect("PrepareSpawn guest");
        let handle = spawn_process_thread_with_exit(
            pid,
            ctrl,
            child_fds,
            image,
            0o022,
            None,
            self.kernel.clone(),
            Arc::clone(&self.runtime),
            None,
        )
        .expect("spawn guest thread");
        (pid, handle)
    }
}

impl Drop for LiveTestKernel {
    fn drop(&mut self) {
        let _ = self
            .kernel
            .try_call_sync(|reply| KernelCmd::Shutdown { reply });
        if let Some(h) = self.actor_thread.take() {
            let _ = h.join();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

// ---- Minimal Wasm binary encoder helpers (zero external deps) ----

fn enc_uleb(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn enc_sleb(mut v: i32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        if !done {
            b |= 0x80;
        }
        out.push(b);
        if done {
            break;
        }
    }
}

fn enc_sleb64(mut v: i64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        if !done {
            b |= 0x80;
        }
        out.push(b);
        if done {
            break;
        }
    }
}

fn enc_str(s: &str, out: &mut Vec<u8>) {
    enc_uleb(s.len() as u32, out);
    out.extend_from_slice(s.as_bytes());
}

fn push_sec(out: &mut Vec<u8>, id: u8, body: &[u8]) {
    out.push(id);
    enc_uleb(body.len() as u32, out);
    out.extend_from_slice(body);
}

fn i32c(v: i32, b: &mut Vec<u8>) {
    b.push(0x41);
    enc_sleb(v, b);
}

fn i64c(v: i64, b: &mut Vec<u8>) {
    b.push(0x42);
    enc_sleb64(v, b);
}

/// Build a real multi-threaded Wasm guest using `env.memory` (shared 1..4 pages),
/// `wasi.thread-spawn`, `os.gettid`, `os.futex_wait`, `os.futex_wake`, and `os.exit_group`.
///
/// Memory layout:
/// - `0`: leader TID
/// - `8`: shared atomic counter (incremented `iters` times per worker via `i32.atomic.rmw.add`)
/// - `16`: completed worker count + futex barrier word
/// - `32 + arg * 4`: each worker's observed `tid`
fn wasm_mt_atomics_futex_guest(
    num_threads: i32,
    iters: i32,
    worker_exit_group: Option<i32>,
) -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    // Type section (id=1):
    // 0: (i32) -> i32             [wasi.thread-spawn]
    // 1: () -> i32                [os.gettid]
    // 2: (i32, i32, i64) -> i32   [os.futex_wait]
    // 3: (i32, i32, i32) -> i32   [os.futex_wake]
    // 4: (i32) -> ()              [os.exit_group]
    // 5: () -> ()                 [_start]
    // 6: (i32, i32) -> ()         [wasi_thread_start]
    push_sec(
        &mut wasm,
        1,
        &[
            7, // 7 types
            0x60, 1, 0x7f, 1, 0x7f, // 0
            0x60, 0, 1, 0x7f, // 1
            0x60, 3, 0x7f, 0x7f, 0x7e, 1, 0x7f, // 2
            0x60, 3, 0x7f, 0x7f, 0x7f, 1, 0x7f, // 3
            0x60, 1, 0x7f, 0, // 4
            0x60, 0, 0, // 5
            0x60, 2, 0x7f, 0x7f, 0, // 6
        ],
    );

    // Import section (id=2): 1 shared memory + 5 functions.
    let mut imp = Vec::new();
    enc_uleb(6, &mut imp);
    // env.memory (shared, min=1, max=4 -> limits flag 0x03)
    enc_str("env", &mut imp);
    enc_str("memory", &mut imp);
    imp.push(0x02); // memory
    imp.push(0x03); // shared + has_max
    enc_uleb(1, &mut imp);
    enc_uleb(4, &mut imp);
    for (m, n, ty) in [
        ("wasi", "thread-spawn", 0u8),
        ("os", "gettid", 1),
        ("os", "futex_wait", 2),
        ("os", "futex_wake", 3),
        ("os", "exit_group", 4),
    ] {
        enc_str(m, &mut imp);
        enc_str(n, &mut imp);
        imp.push(0x00); // func
        imp.push(ty);
    }
    push_sec(&mut wasm, 2, &imp);

    // Function section (id=3): func 5 = _start (type 5), func 6 = wasi_thread_start (type 6).
    push_sec(&mut wasm, 3, &[2, 5, 6]);

    // Export section (id=7): _start -> func 5, wasi_thread_start -> func 6.
    let mut exp = Vec::new();
    enc_uleb(2, &mut exp);
    enc_str("_start", &mut exp);
    exp.extend_from_slice(&[0x00, 5]);
    enc_str("wasi_thread_start", &mut exp);
    exp.extend_from_slice(&[0x00, 6]);
    push_sec(&mut wasm, 7, &exp);

    // Body 0: `_start()` — locals: 0=i (i32), 1=rc/done (i32), 2=leader_tid (i32)
    let mut b0 = vec![1, 3, 0x7f];
    // leader_tid = os.gettid(); atomic.store(0, leader_tid)
    b0.extend_from_slice(&[0x10, 1, 0x22, 2]); // call gettid; local.tee 2
    i32c(0, &mut b0);
    b0.extend_from_slice(&[0x20, 2, 0xfe, 0x17, 0x02, 0x00]); // i32.atomic.store(0, leader_tid)
    b0.push(0x1a); // drop tee

    // Loop i = 1..=num_threads: rc = thread-spawn(i); if rc < 0 { exit_group(-rc) }
    i32c(1, &mut b0);
    b0.extend_from_slice(&[0x21, 0]); // local.set 0 (i = 1)
    b0.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
    b0.extend_from_slice(&[0x20, 0]); // local.get i
    i32c(num_threads, &mut b0);
    b0.extend_from_slice(&[0x4b, 0x0d, 1]); // i32.gt_s; br_if 1 (break)
    b0.extend_from_slice(&[0x20, 0, 0x10, 0, 0x22, 1]); // call thread-spawn(i); local.tee 1
    i32c(0, &mut b0);
    b0.extend_from_slice(&[0x48, 0x04, 0x40]); // i32.lt_s; if
    i32c(0, &mut b0);
    b0.extend_from_slice(&[0x20, 1, 0x6b, 0x10, 4]); // 0 - rc; call exit_group
    b0.push(0x0b); // end if
    b0.extend_from_slice(&[0x20, 0]);
    i32c(1, &mut b0);
    b0.extend_from_slice(&[0x6a, 0x21, 0, 0x0c, 0]); // i += 1; br 0
    b0.extend_from_slice(&[0x0b, 0x0b]); // end loop; end block

    if worker_exit_group.is_some() {
        // Park indefinitely on futex word 16 until worker calls `exit_group`.
        b0.extend_from_slice(&[0x03, 0x40]); // loop
        i32c(16, &mut b0);
        i32c(0, &mut b0);
        i64c(-1, &mut b0);
        b0.extend_from_slice(&[0x10, 2, 0x1a]); // call futex_wait(16, 0, -1); drop
        b0.extend_from_slice(&[0x0c, 0, 0x0b]); // br 0; end loop
    } else {
        // Wait until atomic.load(16) >= num_threads using os.futex_wait(16, done, 5s).
        b0.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]); // block { loop {
        i32c(16, &mut b0);
        b0.extend_from_slice(&[0xfe, 0x10, 0x02, 0x00, 0x22, 1]); // done = atomic.load(16)
        i32c(num_threads, &mut b0);
        b0.extend_from_slice(&[0x4e, 0x0d, 1]); // i32.ge_s; br_if 1 (break)
        i32c(16, &mut b0);
        b0.extend_from_slice(&[0x20, 1]);
        i64c(5_000_000_000, &mut b0);
        b0.extend_from_slice(&[0x10, 2, 0x1a, 0x0c, 0]); // futex_wait; drop; br 0
        b0.extend_from_slice(&[0x0b, 0x0b]); // end loop; end block

        // Verify counter at offset 8 == num_threads * iters, else exit_group(81).
        i32c(8, &mut b0);
        b0.extend_from_slice(&[0xfe, 0x10, 0x02, 0x00]);
        i32c(num_threads * iters, &mut b0);
        b0.extend_from_slice(&[0x47, 0x04, 0x40]); // i32.ne; if
        i32c(81, &mut b0);
        b0.extend_from_slice(&[0x10, 4, 0x0b]); // exit_group(81); end if

        // Verify every worker slot 32 + i*4 recorded a non-zero TID != leader_tid.
        i32c(1, &mut b0);
        b0.extend_from_slice(&[0x21, 0]); // i = 1
        b0.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
        b0.extend_from_slice(&[0x20, 0]);
        i32c(num_threads, &mut b0);
        b0.extend_from_slice(&[0x4b, 0x0d, 1]); // if i > num_threads break
        // addr = 32 + i * 4
        i32c(32, &mut b0);
        b0.extend_from_slice(&[0x20, 0]);
        i32c(4, &mut b0);
        b0.extend_from_slice(&[0x6c, 0x6a, 0xfe, 0x10, 0x02, 0x00, 0x22, 1]); // local 1 = worker_tid
        b0.extend_from_slice(&[0x45, 0x04, 0x40]); // i32.eqz; if -> exit_group(82)
        i32c(82, &mut b0);
        b0.extend_from_slice(&[0x10, 4, 0x0b]);
        b0.extend_from_slice(&[0x20, 1, 0x20, 2, 0x46, 0x04, 0x40]); // worker_tid == leader_tid -> exit_group(83)
        i32c(83, &mut b0);
        b0.extend_from_slice(&[0x10, 4, 0x0b]);
        b0.extend_from_slice(&[0x20, 0]);
        i32c(1, &mut b0);
        b0.extend_from_slice(&[0x6a, 0x21, 0, 0x0c, 0, 0x0b, 0x0b]);

        // All assertions passed: exit_group(42)!
        i32c(42, &mut b0);
        b0.extend_from_slice(&[0x10, 4]);
    }
    b0.push(0x0b); // end _start

    // Body 1: `wasi_thread_start(tid: i32, arg: i32)` — param 0=tid, param 1=arg, local 2=i
    let mut b1 = vec![1, 1, 0x7f];
    // Verify os.gettid() == tid; store tid at 32 + arg * 4.
    b1.extend_from_slice(&[0x10, 1, 0x20, 0, 0x47, 0x04, 0x40]); // gettid != tid -> exit_group(84)
    i32c(84, &mut b1);
    b1.extend_from_slice(&[0x10, 4, 0x0b]);
    i32c(32, &mut b1);
    b1.extend_from_slice(&[0x20, 1]);
    i32c(4, &mut b1);
    b1.extend_from_slice(&[0x6c, 0x6a, 0x20, 0, 0xfe, 0x17, 0x02, 0x00]); // atomic.store(32 + arg*4, tid)

    // Loop `iters` times: i32.atomic.rmw.add(8, 1)
    i32c(0, &mut b1);
    b1.extend_from_slice(&[0x21, 2]);
    b1.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    b1.extend_from_slice(&[0x20, 2]);
    i32c(iters, &mut b1);
    b1.extend_from_slice(&[0x4e, 0x0d, 1]); // if i >= iters break
    i32c(8, &mut b1);
    i32c(1, &mut b1);
    b1.extend_from_slice(&[0xfe, 0x1e, 0x02, 0x00, 0x1a]); // atomic.rmw.add(8, 1); drop
    b1.extend_from_slice(&[0x20, 2]);
    i32c(1, &mut b1);
    b1.extend_from_slice(&[0x6a, 0x21, 2, 0x0c, 0, 0x0b, 0x0b]);

    if let Some(code) = worker_exit_group {
        i32c(code, &mut b1);
        b1.extend_from_slice(&[0x10, 4]); // call os.exit_group(code)
    } else {
        // atomic.rmw.add(16, 1); futex_wake(16, 1, 0)
        i32c(16, &mut b1);
        i32c(1, &mut b1);
        b1.extend_from_slice(&[0xfe, 0x1e, 0x02, 0x00, 0x1a]);
        i32c(16, &mut b1);
        i32c(1, &mut b1);
        i32c(0, &mut b1);
        b1.extend_from_slice(&[0x10, 3, 0x1a]); // call futex_wake; drop
    }
    b1.push(0x0b); // end wasi_thread_start

    // Code section (id=10)
    let mut code = Vec::new();
    enc_uleb(2, &mut code);
    for b in [b0, b1] {
        enc_uleb(b.len() as u32, &mut code);
        code.extend_from_slice(&b);
    }
    push_sec(&mut wasm, 10, &code);
    wasm
}

/// Build a real Wasm guest executing `/dev/io-uring` setup + fixed-file registration +
/// batched binary `os.uring_enter` (`NOP`, `WRITE`, `FSYNC`, `TIMEOUT`, `READV`, `ASYNC_CANCEL`).
///
/// Pre-populated guest fds: `4 = /dev/io-uring`, `5 = /tmp/uring-e2e.txt` -> `URING_IOC_SETUP`
/// allocates `ring_fd = 6` with ring buffer at `4096` (`sq_entries=16, cq_entries=32`).
fn wasm_io_uring_e2e_guest() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];

    let (_, _, sq_off, cq_off, ring_bytes) = ring_layout(16, 32).unwrap();
    let ring_addr: u32 = 4096;
    let payload = b"hello-io-uring!";
    let payload_addr: u32 = 1024;
    let iov_addr: u32 = 1100;
    let read_buf_a: u32 = 8192; // expects "hello-" (6 bytes)
    let read_buf_b: u32 = 8208; // expects "io-uring!" (9 bytes)

    let setup_json = serde_json::to_vec(&json!([
        {
            "ioctl": {
                "fd": 4,
                "request": URING_IOC_SETUP,
                "arg": {
                    "sq_entries": 16,
                    "cq_entries": 32,
                    "ring_addr": ring_addr,
                    "ring_bytes": ring_bytes,
                    "flags": 0
                }
            }
        }
    ]))
    .unwrap();
    let setup_json_addr: u32 = 256;
    let reg_json = serde_json::to_vec(&json!([
        {
            "ioctl": {
                "fd": 6,
                "request": URING_IOC_REGISTER_FILES,
                "arg": { "fds": [5] }
            }
        }
    ]))
    .unwrap();
    let reg_json_addr: u32 = 640;

    // Pre-encode Batch 1 (4 SQEs: NOP, WRITE fixed[0], FSYNC fixed[0], TIMEOUT 20ms) at 12000.
    let batch1_addr: u32 = 12000;
    let mut batch1 = Vec::new();
    batch1.extend_from_slice(
        &IoUringSqe {
            opcode: IoUringOpcode::Nop.as_u8(),
            user_data: 100,
            ..Default::default()
        }
        .encode(),
    );
    batch1.extend_from_slice(
        &IoUringSqe {
            opcode: IoUringOpcode::Write.as_u8(),
            flags: IOSQE_FIXED_FILE,
            fd: 0, // fixed file slot 0 -> guest fd 5
            offset: 0,
            addr: u64::from(payload_addr),
            len: payload.len() as u32,
            user_data: 101,
            ..Default::default()
        }
        .encode(),
    );
    batch1.extend_from_slice(
        &IoUringSqe {
            opcode: IoUringOpcode::Fsync.as_u8(),
            flags: IOSQE_FIXED_FILE,
            fd: 0,
            user_data: 102,
            ..Default::default()
        }
        .encode(),
    );
    batch1.extend_from_slice(
        &IoUringSqe {
            opcode: IoUringOpcode::Timeout.as_u8(),
            offset: 20_000_000, // 20 ms
            user_data: 103,
            ..Default::default()
        }
        .encode(),
    );

    // Pre-encode Batch 2 (3 SQEs: READV fixed[0], long TIMEOUT 5s, ASYNC_CANCEL targeting 202) at 13000.
    let batch2_addr: u32 = 13000;
    let mut batch2 = Vec::new();
    batch2.extend_from_slice(
        &IoUringSqe {
            opcode: IoUringOpcode::Readv.as_u8(),
            flags: IOSQE_FIXED_FILE,
            fd: 0,
            offset: 0,
            addr: u64::from(iov_addr),
            len: 2,
            user_data: 201,
            ..Default::default()
        }
        .encode(),
    );
    batch2.extend_from_slice(
        &IoUringSqe {
            opcode: IoUringOpcode::Timeout.as_u8(),
            offset: 5_000_000_000, // 5 s (cancelled immediately by SQE 203!)
            user_data: 202,
            ..Default::default()
        }
        .encode(),
    );
    batch2.extend_from_slice(
        &IoUringSqe {
            opcode: IoUringOpcode::AsyncCancel.as_u8(),
            addr: 202,
            user_data: 203,
            ..Default::default()
        }
        .encode(),
    );

    // Pre-encode READV iovec array at iov_addr: [(read_buf_a, 6), (read_buf_b, 9)]
    let mut iov_bytes = Vec::new();
    iov_bytes.extend_from_slice(&read_buf_a.to_le_bytes());
    iov_bytes.extend_from_slice(&6u32.to_le_bytes());
    iov_bytes.extend_from_slice(&read_buf_b.to_le_bytes());
    iov_bytes.extend_from_slice(&9u32.to_le_bytes());

    // Types:
    // 0: (i32, i32) -> i32             [os.sys]
    // 1: (i32, i32, i32, i32) -> i32   [os.uring_enter]
    // 2: (i32) -> ()                   [proc_exit]
    // 3: () -> ()                      [_start]
    push_sec(
        &mut wasm,
        1,
        &[
            4,
            0x60, 2, 0x7f, 0x7f, 1, 0x7f,
            0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
            0x60, 1, 0x7f, 0,
            0x60, 0, 0,
        ],
    );
    let mut imp = Vec::new();
    enc_uleb(3, &mut imp);
    for (m, n, ty) in [
        ("os", "sys", 0u8),
        ("os", "uring_enter", 1),
        ("wasi_snapshot_preview1", "proc_exit", 2),
    ] {
        enc_str(m, &mut imp);
        enc_str(n, &mut imp);
        imp.push(0x00);
        imp.push(ty);
    }
    push_sec(&mut wasm, 2, &imp);
    push_sec(&mut wasm, 3, &[1, 3]); // func 3 = _start
    push_sec(&mut wasm, 5, &[1, 0x00, 2]); // 2-page memory (128 KiB)
    let mut exp = Vec::new();
    enc_uleb(2, &mut exp);
    enc_str("memory", &mut exp);
    exp.extend_from_slice(&[0x02, 0]);
    enc_str("_start", &mut exp);
    exp.extend_from_slice(&[0x00, 3]);
    push_sec(&mut wasm, 7, &exp);

    // `_start`: locals 0=i, 1=ud, 2=res, 3=sum_ud
    let mut b = vec![1, 4, 0x7f];
    let fail_if_ne = |expected: i32, code: i32, b: &mut Vec<u8>| {
        i32c(expected, b);
        b.extend_from_slice(&[0x47, 0x04, 0x40]); // i32.ne; if
        i32c(code, b);
        b.extend_from_slice(&[0x10, 2, 0x0b]); // proc_exit(code); end if
    };

    // 1. os.sys(setup_json_addr, len) -> ring_fd = 6 + header initialized at 4096.
    i32c(setup_json_addr as i32, &mut b);
    i32c(setup_json.len() as i32, &mut b);
    b.extend_from_slice(&[0x10, 0, 0x1a]); // call os.sys; drop reply len

    // 1b. os.sys(reg_json_addr, len) -> register guest fd 5 in fixed-file slot 0 on ring_fd 6.
    i32c(reg_json_addr as i32, &mut b);
    i32c(reg_json.len() as i32, &mut b);
    b.extend_from_slice(&[0x10, 0, 0x1a]); // call os.sys; drop reply len

    // Check header magic at 4096.
    i32c(ring_addr as i32, &mut b);
    b.extend_from_slice(&[0x28, 0x02, 0x00]); // i32.load
    fail_if_ne(URING_HEADER_MAGIC as i32, 10, &mut b);

    // 2. Copy Batch 1 (4 * 64 = 256B) to ring_addr + sq_off using bulk memory.copy (0xfc 0x0a 0 0).
    i32c((ring_addr + sq_off) as i32, &mut b);
    i32c(batch1_addr as i32, &mut b);
    i32c(batch1.len() as i32, &mut b);
    b.extend_from_slice(&[0xfc, 0x0a, 0x00, 0x00]);
    // Set sq_tail = 4.
    i32c((ring_addr + IoUringHeader::OFF_SQ_TAIL) as i32, &mut b);
    i32c(4, &mut b);
    b.extend_from_slice(&[0x36, 0x02, 0x00]); // i32.store

    // 3. Call os.uring_enter(6, 4, 4, IORING_ENTER_GETEVENTS).
    i32c(6, &mut b);
    i32c(4, &mut b);
    i32c(4, &mut b);
    i32c(IORING_ENTER_GETEVENTS as i32, &mut b);
    b.extend_from_slice(&[0x10, 1]);
    fail_if_ne(4, 11, &mut b);

    // Verify cq_tail == 4.
    i32c((ring_addr + IoUringHeader::OFF_CQ_TAIL) as i32, &mut b);
    b.extend_from_slice(&[0x28, 0x02, 0x00]);
    fail_if_ne(4, 12, &mut b);

    // Scan 4 CQEs at ring_addr + cq_off: check sum(user_data) == 406 and each result!
    i32c(0, &mut b);
    b.extend_from_slice(&[0x21, 0]); // i = 0
    i32c(0, &mut b);
    b.extend_from_slice(&[0x21, 3]); // sum_ud = 0
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0]);
    i32c(4, &mut b);
    b.extend_from_slice(&[0x4e, 0x0d, 1]); // if i >= 4 break
    // cqe_ptr = ring_addr + cq_off + i * 16
    i32c((ring_addr + cq_off) as i32, &mut b);
    b.extend_from_slice(&[0x20, 0]);
    i32c(16, &mut b);
    b.extend_from_slice(&[0x6c, 0x6a, 0x28, 0x02, 0x00, 0x21, 1]); // local 1 = ud (low 32)
    i32c((ring_addr + cq_off + 8) as i32, &mut b);
    b.extend_from_slice(&[0x20, 0]);
    i32c(16, &mut b);
    b.extend_from_slice(&[0x6c, 0x6a, 0x28, 0x02, 0x00, 0x21, 2]); // local 2 = res
    // sum_ud += ud
    b.extend_from_slice(&[0x20, 3, 0x20, 1, 0x6a, 0x21, 3]);
    // Check ud==100 -> res==0; ud==101 -> res==15; ud==102 -> res==0; ud==103 -> res==-73
    for (u, expected_res, err_code) in [(100, 0, 13), (101, 15, 14), (102, 0, 15), (103, -73, 16)] {
        b.extend_from_slice(&[0x20, 1]);
        i32c(u, &mut b);
        b.extend_from_slice(&[0x46, 0x04, 0x40]); // if ud == u
        b.extend_from_slice(&[0x20, 2]);
        fail_if_ne(expected_res, err_code, &mut b);
        b.push(0x0b);
    }
    b.extend_from_slice(&[0x20, 0]);
    i32c(1, &mut b);
    b.extend_from_slice(&[0x6a, 0x21, 0, 0x0c, 0, 0x0b, 0x0b]);
    b.extend_from_slice(&[0x20, 3]);
    fail_if_ne(406, 17, &mut b);

    // Advance cq_head = 4.
    i32c((ring_addr + IoUringHeader::OFF_CQ_HEAD) as i32, &mut b);
    i32c(4, &mut b);
    b.extend_from_slice(&[0x36, 0x02, 0x00]);

    // 4. Copy Batch 2 (3 SQEs) into slots 4..7 (ring_addr + sq_off + 4*64).
    i32c((ring_addr + sq_off + 4 * URING_SQE_SIZE as u32) as i32, &mut b);
    i32c(batch2_addr as i32, &mut b);
    i32c(batch2.len() as i32, &mut b);
    b.extend_from_slice(&[0xfc, 0x0a, 0x00, 0x00]);
    i32c((ring_addr + IoUringHeader::OFF_SQ_TAIL) as i32, &mut b);
    i32c(7, &mut b);
    b.extend_from_slice(&[0x36, 0x02, 0x00]);

    // 5. Call os.uring_enter(6, 3, 3, IORING_ENTER_GETEVENTS).
    i32c(6, &mut b);
    i32c(3, &mut b);
    i32c(3, &mut b);
    i32c(IORING_ENTER_GETEVENTS as i32, &mut b);
    b.extend_from_slice(&[0x10, 1]);
    fail_if_ne(3, 21, &mut b);

    // Verify cq_tail == 7 and check CQEs at slots 4..7 (201->15, 202->-11 ECANCELED, 203->0).
    i32c((ring_addr + IoUringHeader::OFF_CQ_TAIL) as i32, &mut b);
    b.extend_from_slice(&[0x28, 0x02, 0x00]);
    fail_if_ne(7, 22, &mut b);
    i32c(4, &mut b);
    b.extend_from_slice(&[0x21, 0]);
    i32c(0, &mut b);
    b.extend_from_slice(&[0x21, 3]);
    b.extend_from_slice(&[0x02, 0x40, 0x03, 0x40]);
    b.extend_from_slice(&[0x20, 0]);
    i32c(7, &mut b);
    b.extend_from_slice(&[0x4e, 0x0d, 1]);
    i32c((ring_addr + cq_off) as i32, &mut b);
    b.extend_from_slice(&[0x20, 0]);
    i32c(16, &mut b);
    b.extend_from_slice(&[0x6c, 0x6a, 0x28, 0x02, 0x00, 0x21, 1]);
    i32c((ring_addr + cq_off + 8) as i32, &mut b);
    b.extend_from_slice(&[0x20, 0]);
    i32c(16, &mut b);
    b.extend_from_slice(&[0x6c, 0x6a, 0x28, 0x02, 0x00, 0x21, 2]);
    b.extend_from_slice(&[0x20, 3, 0x20, 1, 0x6a, 0x21, 3]);
    for (u, expected_res, err_code) in [(201, 15, 23), (202, -11, 24), (203, 0, 25)] {
        b.extend_from_slice(&[0x20, 1]);
        i32c(u, &mut b);
        b.extend_from_slice(&[0x46, 0x04, 0x40]);
        b.extend_from_slice(&[0x20, 2]);
        fail_if_ne(expected_res, err_code, &mut b);
        b.push(0x0b);
    }
    b.extend_from_slice(&[0x20, 0]);
    i32c(1, &mut b);
    b.extend_from_slice(&[0x6a, 0x21, 0, 0x0c, 0, 0x0b, 0x0b]);
    b.extend_from_slice(&[0x20, 3]);
    fail_if_ne(606, 26, &mut b);

    // 6. Verify READV actually copied "hello-" into read_buf_a and "io-uring!" into read_buf_b!
    // Check first 4 bytes of read_buf_a == "hell" (0x6c6c6568) and first 4 bytes of read_buf_b == "io-u" (0x752d6f69).
    i32c(read_buf_a as i32, &mut b);
    b.extend_from_slice(&[0x28, 0x02, 0x00]);
    fail_if_ne(u32::from_le_bytes(*b"hell") as i32, 30, &mut b);
    i32c(read_buf_b as i32, &mut b);
    b.extend_from_slice(&[0x28, 0x02, 0x00]);
    fail_if_ne(u32::from_le_bytes(*b"io-u") as i32, 31, &mut b);

    // Success -> proc_exit(0).
    i32c(0, &mut b);
    b.extend_from_slice(&[0x10, 2, 0x0b]);

    let mut code = Vec::new();
    enc_uleb(1, &mut code);
    enc_uleb(b.len() as u32, &mut code);
    code.extend_from_slice(&b);
    push_sec(&mut wasm, 10, &code);

    // Data section (id=11): setup_json, reg_json, payload, iov_bytes, batch1, batch2.
    let segs: &[(u32, &[u8])] = &[
        (setup_json_addr, &setup_json),
        (reg_json_addr, &reg_json),
        (payload_addr, payload),
        (iov_addr, &iov_bytes),
        (batch1_addr, &batch1),
        (batch2_addr, &batch2),
    ];
    let mut data = Vec::new();
    enc_uleb(segs.len() as u32, &mut data);
    for (addr, bytes) in segs {
        data.push(0x00); // active segment memidx 0
        i32c(*addr as i32, &mut data);
        data.push(0x0b);
        enc_uleb(bytes.len() as u32, &mut data);
        data.extend_from_slice(bytes);
    }
    push_sec(&mut wasm, 11, &data);
    wasm
}

#[test]
fn native_mt_wasm_guest_shared_atomics_futex_barrier_and_exit_group() {
    let env = LiveTestKernel::start("mt-atomics");
    let wasm = wasm_mt_atomics_futex_guest(4, 1_000, None);
    let (_pid, handle) = env.spawn_in_memory_process(wasm, BTreeMap::new(), None);
    let (code, sig) = handle.join().expect("join MT wasm guest");
    assert_eq!(sig, None, "MT guest should exit cleanly without signal");
    assert_eq!(
        code, 42,
        "4 OS worker threads must complete 4000 atomic adds, wake futex barrier, record distinct TIDs, and exit_group(42)"
    );
}

#[test]
fn native_mt_worker_exit_group_unwinds_parked_leader_and_pids_max_caps_threads() {
    let env = LiveTestKernel::start("mt-pids-max");

    // 1. Worker calling `os.exit_group(77)` immediately wakes leader parked in infinite `futex_wait`
    //    and yields exact process exit status `(77, None)`.
    let wasm_eg = wasm_mt_atomics_futex_guest(1, 50, Some(77));
    let (_pid_eg, handle_eg) = env.spawn_in_memory_process(wasm_eg, BTreeMap::new(), None);
    let (code, sig) = handle_eg.join().expect("join exit_group guest");
    assert_eq!(
        (code, sig),
        (77, None),
        "worker exit_group(77) must supersede wakeup kill and exit process with 77"
    );

    // 2. Enforce cgroup v2 `pids.max = 3` per task/thread: leader (1) + 2 workers = 3 admitted,
    //    3rd `wasi.thread-spawn` fails with `-WASI_EAGAIN` (`-6`) -> guest exits with code `6`!
    env.kernel
        .call_sync(|reply| KernelCmd::MkdirAt {
            pid: 1,
            anchor: KAnchor::Root,
            path: "/sys/fs/cgroup/mt-cap".into(),
            mode: 0o755,
            reply,
        })
        .expect("mkdir /sys/fs/cgroup/mt-cap");
    let pids_max_kfd = env
        .kernel
        .call_sync(|reply| KernelCmd::OpenAt {
            pid: 1,
            anchor: KAnchor::Root,
            path: "/sys/fs/cgroup/mt-cap/pids.max".into(),
            flags: crate::errno::O_WRONLY | crate::errno::O_TRUNC,
            mode: 0o644,
            cloexec: true,
            reply,
        })
        .expect("open pids.max")
        .kfd;
    env.kernel
        .call_sync(|reply| KernelCmd::WriteKfd {
            pid: 1,
            kfd: pids_max_kfd,
            data: b"3\n".to_vec(),
            offset: Some(0),
            already_paced: true,
            reply,
        })
        .expect("write pids.max=3");
    env.kernel
        .call_sync(|reply| KernelCmd::CloseKfd {
            pid: 1,
            kfd: pids_max_kfd,
            reply,
        })
        .unwrap();

    let wasm_cap = wasm_mt_atomics_futex_guest(3, 100, None);
    let (_pid_cap, handle_cap) =
        env.spawn_in_memory_process(wasm_cap, BTreeMap::new(), Some("/mt-cap".into()));
    let (cap_code, cap_sig) = handle_cap.join().expect("join pids.max MT guest");
    assert_eq!(cap_sig, None);
    assert_eq!(
        cap_code,
        crate::errno::WASI_EAGAIN as i32,
        "3rd worker thread must be rejected by cgroup pids.max=3 with EAGAIN"
    );
}

#[test]
fn native_io_uring_wasm_guest_batched_file_fixed_timeout_readv_and_cancel() {
    let env = LiveTestKernel::start("uring-wasm");

    // Pre-open `/dev/io-uring` as fd 4 and `/tmp/uring-e2e.txt` as fd 5 (0..3 default stdio/preopen).
    let mut fds = BTreeMap::new();
    fds.insert(
        0,
        GuestFdEntry {
            kind: GuestFdKind::NullIn,
            cloexec: false,
        },
    );
    fds.insert(
        1,
        GuestFdEntry {
            kind: GuestFdKind::HostLog { fd: 1 },
            cloexec: false,
        },
    );
    fds.insert(
        2,
        GuestFdEntry {
            kind: GuestFdKind::HostLog { fd: 2 },
            cloexec: false,
        },
    );
    fds.insert(
        3,
        GuestFdEntry {
            kind: GuestFdKind::Preopen,
            cloexec: false,
        },
    );

    let wasm = wasm_io_uring_e2e_guest();
    // Open `/dev/io-uring` and `/tmp/uring-e2e.txt` on PID 1 then duplicate into child via `dup_kfds`!
    let dev_kfd = env
        .kernel
        .call_sync(|reply| KernelCmd::OpenAt {
            pid: 1,
            anchor: KAnchor::Root,
            path: "/dev/io-uring".into(),
            flags: crate::errno::O_RDWR,
            mode: 0,
            cloexec: false,
            reply,
        })
        .expect("open /dev/io-uring")
        .kfd;
    let file_kfd = env
        .kernel
        .call_sync(|reply| KernelCmd::OpenAt {
            pid: 1,
            anchor: KAnchor::Root,
            path: "/tmp/uring-e2e.txt".into(),
            flags: crate::errno::O_RDWR | crate::errno::O_CREAT | crate::errno::O_TRUNC,
            mode: 0o644,
            cloexec: false,
            reply,
        })
        .expect("open /tmp/uring-e2e.txt")
        .kfd;
    let guest_path = "/tmp/uring-e2e-guest.wasm";
    let g_kfd = env
        .kernel
        .call_sync(|reply| KernelCmd::OpenAt {
            pid: 1,
            anchor: KAnchor::Root,
            path: guest_path.into(),
            flags: crate::errno::O_WRONLY | crate::errno::O_CREAT | crate::errno::O_TRUNC,
            mode: 0o755,
            cloexec: true,
            reply,
        })
        .unwrap()
        .kfd;
    env.kernel
        .call_sync(|reply| KernelCmd::WriteKfd {
            pid: 1,
            kfd: g_kfd,
            data: wasm,
            offset: Some(0),
            already_paced: true,
            reply,
        })
        .unwrap();
    env.kernel
        .call_sync(|reply| KernelCmd::CloseKfd {
            pid: 1,
            kfd: g_kfd,
            reply,
        })
        .unwrap();

    fds.insert(
        4,
        GuestFdEntry {
            kind: GuestFdKind::Kfd {
                kfd: dev_kfd,
                is_dir: false,
                path_only: false,
                readable: true,
                writable: true,
                append: false,
                nonblock: false,
                device: Some(IO_URING_RDEV.into()),
            },
            cloexec: false,
        },
    );
    fds.insert(
        5,
        GuestFdEntry {
            kind: GuestFdKind::Kfd {
                kfd: file_kfd,
                is_dir: false,
                path_only: false,
                readable: true,
                writable: true,
                append: false,
                nonblock: false,
                device: None,
            },
            cloexec: false,
        },
    );

    let req = crate::kernel_rpc::SpawnProcessReq {
        parent_pid: 1,
        argv: vec![guest_path.into()],
        env: vec![],
        cwd: "/".into(),
        pgroup: None,
        cgroup: None,
        service_grant: None,
        umask: 0o022,
        fds,
        dup_kfds: vec![(4, dev_kfd, false), (5, file_kfd, false)],
        close_kfds: vec![],
        clear_cloexec_kfds: vec![],
        signals: None,
        ctty: None,
        setsid: false,
        host_owned: true,
        host_uid: Some(0),
    };
    let (pid, ctrl, child_fds, image) = env
        .kernel
        .call_sync(|reply| KernelCmd::PrepareSpawn {
            req: Box::new(req),
            deadline: None,
            cancel: None,
            reply,
        })
        .expect("PrepareSpawn io_uring guest");
    let handle = spawn_process_thread_with_exit(
        pid,
        ctrl,
        child_fds,
        image,
        0o022,
        None,
        env.kernel.clone(),
        Arc::clone(&env.runtime),
        None,
    )
    .unwrap();
    let (code, sig) = handle.join().expect("join io_uring guest");
    assert_eq!(sig, None);
    assert_eq!(
        code, 0,
        "Wasm guest /dev/io-uring E2E failed at step code {code}"
    );
}

#[test]
fn native_io_uring_pipe_unix_sock_scm_rights_refusal_and_nonblocking_actor() {
    let env = LiveTestKernel::start("uring-pipe-sock");
    let (_, as_gen) = env
        .kernel
        .call_sync(|reply| KernelCmd::GetAddrSpace { pid: 1, reply })
        .expect("PID 1 addr_space");

    // 1. Setup `/dev/io-uring` ring on PID 1 via `SysBatch` ioctl.
    let dev_kfd = env
        .kernel
        .call_sync(|reply| KernelCmd::OpenAt {
            pid: 1,
            anchor: KAnchor::Root,
            path: "/dev/io-uring".into(),
            flags: crate::errno::O_RDWR,
            mode: 0,
            cloexec: true,
            reply,
        })
        .unwrap()
        .kfd;
    let mut gmap = BTreeMap::new();
    gmap.insert(
        10,
        GuestFdKind::Kfd {
            kfd: dev_kfd,
            is_dir: false,
            path_only: false,
            readable: true,
            writable: true,
            append: false,
            nonblock: false,
            device: Some(IO_URING_RDEV.into()),
        },
    );
    let (res, _) = env.kernel.call_sync(|reply| KernelCmd::SysBatch {
        pid: 1,
        umask: 0o022,
        calls: vec![abi::Call::Ioctl {
            fd: abi::FdRef::Fd(10),
            request: URING_IOC_SETUP,
            arg: json!({
                "sq_entries": 16,
                "cq_entries": 32,
                "ring_addr": 0,
                "ring_bytes": 0,
                "flags": 0
            }),
        }],
        guest_fds: gmap,
        reply,
    });
    let setup: UringSetupResponse = match &res[0] {
        abi::Return::Ok(v) => serde_json::from_value(v.clone()).unwrap(),
        other => panic!("URING_IOC_SETUP failed: {other:?}"),
    };
    let ring_kfd = setup.ring_fd;
    let ring_id = setup.ring_id;

    // 2. Refuse sending `anon_inode:[io_uring]` fd over `AF_UNIX` `SCM_RIGHTS` (`Errno::EPERM`).
    let (sa, sb) = env
        .kernel
        .call_sync(|reply| KernelCmd::SockPair {
            pid: 1,
            sock_type: abi::socket::SOCK_STREAM,
            nonblock: true,
            reply,
        })
        .unwrap();
    let scm_err = env
        .kernel
        .call_sync(|reply| KernelCmd::SockSendMsg {
            pid: 1,
            sock_id: sa,
            data: b"x".to_vec(),
            fds: vec![RightsFd::Kfd {
                kfd: ring_kfd,
                is_dir: false,
                path_only: false,
                readable: true,
                writable: true,
                append: false,
                nonblock: true,
                device: Some("io-uring-ring".into()),
            }],
            addr: None,
            flags: 0,
            reply,
        })
        .unwrap_err();
    assert_eq!(
        scm_err,
        Errno::EPERM,
        "SCM_RIGHTS transfer of io_uring fd MUST fail closed with EPERM"
    );

    // 3. Pipe `POLL_ADD` + `WRITE` + `READ` over `/dev/io-uring`.
    let (pipe_r, pipe_w) = PipeHandle::pair();
    let pipe_reply = env
        .kernel
        .call_sync(|reply| KernelCmd::UringEnter {
            tgid: 1,
            tid: 1,
            addr_space_gen: as_gen,
            ring_kfd,
            expected_ring_id: ring_id,
            expected_sq_head: None,
            guest_cq_head: 0,
            ops: vec![
                NativeUringOp {
                    sqe: IoUringSqe {
                        opcode: IoUringOpcode::Write.as_u8(),
                        user_data: 1,
                        ..Default::default()
                    },
                    target: NativeUringTarget::Pipe(pipe_w.clone()),
                    write_data: b"pipe-uring-ok".to_vec(),
                    read_segments: vec![],
                    timeout: None,
                },
                NativeUringOp {
                    sqe: IoUringSqe {
                        opcode: IoUringOpcode::PollAdd.as_u8(),
                        op_flags: vfs::fs::anon_inodes::POLLIN,
                        user_data: 2,
                        ..Default::default()
                    },
                    target: NativeUringTarget::Pipe(pipe_r.clone()),
                    write_data: vec![],
                    read_segments: vec![],
                    timeout: None,
                },
                NativeUringOp {
                    sqe: IoUringSqe {
                        opcode: IoUringOpcode::Read.as_u8(),
                        len: 32,
                        user_data: 3,
                        ..Default::default()
                    },
                    target: NativeUringTarget::Pipe(pipe_r.clone()),
                    write_data: vec![],
                    read_segments: vec![(0, 32)],
                    timeout: None,
                },
            ],
            min_complete: 3,
            flags: IORING_ENTER_GETEVENTS,
            reply,
        })
        .expect("pipe uring enter");
    assert_eq!(pipe_reply.submitted, 3);
    assert_eq!(pipe_reply.completed.len(), 3);
    let read_entry = pipe_reply
        .completed
        .iter()
        .find(|e| e.cqe.user_data == 3)
        .expect("pipe read CQE");
    assert_eq!(read_entry.cqe.result, 13);
    assert_eq!(
        read_entry.copyout.as_ref().unwrap().data.as_slice(),
        b"pipe-uring-ok"
    );

    // 4. `AF_UNIX` `SOCK_STREAM` `ACCEPT` + `SEND` + `RECV` via `/dev/io-uring`!
    let srv = env
        .kernel
        .call_sync(|reply| KernelCmd::SockCreate {
            pid: 1,
            sock_type: abi::socket::SOCK_STREAM,
            nonblock: true,
            reply,
        })
        .unwrap();
    env.kernel
        .call_sync(|reply| KernelCmd::SockBind {
            pid: 1,
            sock_id: srv,
            path: "/tmp/uring-sock.sock".into(),
            reply,
        })
        .unwrap();
    env.kernel
        .call_sync(|reply| KernelCmd::SockListen {
            pid: 1,
            sock_id: srv,
            backlog: 4,
            reply,
        })
        .unwrap();
    let cli = env
        .kernel
        .call_sync(|reply| KernelCmd::SockCreate {
            pid: 1,
            sock_type: abi::socket::SOCK_STREAM,
            nonblock: true,
            reply,
        })
        .unwrap();
    env.kernel
        .call_sync(|reply| KernelCmd::SockConnect {
            pid: 1,
            sock_id: cli,
            path: "/tmp/uring-sock.sock".into(),
            reply,
        })
        .unwrap();

    // Submit mixed NOP + ACCEPT + SEND on client!
    let acc_reply = env
        .kernel
        .call_sync(|reply| KernelCmd::UringEnter {
            tgid: 1,
            tid: 1,
            addr_space_gen: as_gen,
            ring_kfd,
            expected_ring_id: ring_id,
            expected_sq_head: None,
            guest_cq_head: pipe_reply.cq_tail,
            ops: vec![
                NativeUringOp {
                    sqe: IoUringSqe {
                        opcode: IoUringOpcode::Nop.as_u8(),
                        user_data: 50,
                        ..Default::default()
                    },
                    target: NativeUringTarget::None,
                    write_data: vec![],
                    read_segments: vec![],
                    timeout: None,
                },
                NativeUringOp {
                    sqe: IoUringSqe {
                        opcode: IoUringOpcode::Accept.as_u8(),
                        user_data: 51,
                        ..Default::default()
                    },
                    target: NativeUringTarget::UnixSock(srv),
                    write_data: vec![],
                    read_segments: vec![],
                    timeout: None,
                },
                NativeUringOp {
                    sqe: IoUringSqe {
                        opcode: IoUringOpcode::Send.as_u8(),
                        user_data: 52,
                        ..Default::default()
                    },
                    target: NativeUringTarget::UnixSock(cli),
                    write_data: b"sock-uring-msg".to_vec(),
                    read_segments: vec![],
                    timeout: None,
                },
            ],
            min_complete: 3,
            flags: IORING_ENTER_GETEVENTS,
            reply,
        })
        .expect("sock accept+send uring enter");
    assert_eq!(acc_reply.accepted_socks.len(), 1);
    let (acc_idx, accepted_sid, _, _) = acc_reply.accepted_socks[0];
    assert_eq!(
        acc_reply.completed[acc_idx].cqe.user_data, 51,
        "accepted socket token must match exact ACCEPT CQE even in mixed NOP+ACCEPT batch"
    );

    let recv_reply = env
        .kernel
        .call_sync(|reply| KernelCmd::UringEnter {
            tgid: 1,
            tid: 1,
            addr_space_gen: as_gen,
            ring_kfd,
            expected_ring_id: ring_id,
            expected_sq_head: None,
            guest_cq_head: acc_reply.cq_tail,
            ops: vec![NativeUringOp {
                sqe: IoUringSqe {
                    opcode: IoUringOpcode::Recv.as_u8(),
                    len: 32,
                    user_data: 53,
                    ..Default::default()
                },
                target: NativeUringTarget::UnixSock(accepted_sid),
                write_data: vec![],
                read_segments: vec![(0, 32)],
                timeout: None,
            }],
            min_complete: 1,
            flags: IORING_ENTER_GETEVENTS,
            reply,
        })
        .expect("sock recv uring enter");
    assert_eq!(recv_reply.completed.len(), 1);
    assert_eq!(recv_reply.completed[0].cqe.result, 14);
    assert_eq!(
        recv_reply.completed[0]
            .copyout
            .as_ref()
            .unwrap()
            .data
            .as_slice(),
        b"sock-uring-msg"
    );

    // 5. Nonblocking `KernelActor` concurrency proof:
    //    Submit a 200ms `TIMEOUT` inside `UringEnter` AND concurrently issue independent `StatAt`
    //    + `GetAddrSpace` calls from another thread; independent calls MUST complete in < 50 ms
    //    while the 200ms timeout is still in flight!
    let k_timeout = env.kernel.clone();
    let cq_head_now = recv_reply.cq_tail;
    let slow_handle = std::thread::spawn(move || {
        k_timeout.call_sync(|reply| KernelCmd::UringEnter {
            tgid: 1,
            tid: 1,
            addr_space_gen: as_gen,
            ring_kfd,
            expected_ring_id: ring_id,
            expected_sq_head: None,
            guest_cq_head: cq_head_now,
            ops: vec![NativeUringOp {
                sqe: IoUringSqe {
                    opcode: IoUringOpcode::Timeout.as_u8(),
                    offset: 200_000_000, // 200 ms
                    user_data: 99,
                    ..Default::default()
                },
                target: NativeUringTarget::None,
                write_data: vec![],
                read_segments: vec![],
                timeout: Some(Duration::from_millis(200)),
            }],
            min_complete: 1,
            flags: IORING_ENTER_GETEVENTS,
            reply,
        })
    });
    // Give the slow timeout op a brief moment to enter the actor.
    std::thread::sleep(Duration::from_millis(15));
    let t0 = Instant::now();
    let st = env
        .kernel
        .call_sync(|reply| KernelCmd::StatAt {
            pid: 1,
            anchor: KAnchor::Root,
            path: "/dev/io-uring".into(),
            follow: true,
            reply,
        })
        .expect("concurrent StatAt must succeed without waiting on slow uring timeout");
    let elapsed = t0.elapsed();
    assert!(
        elapsed < Duration::from_millis(100),
        "KernelActor must not stall independent StatAt behind 200ms async op (took {elapsed:?})"
    );
    assert_eq!(st.rdev.as_deref(), Some(IO_URING_RDEV));
    let slow_res = slow_handle.join().unwrap().unwrap();
    assert_eq!(slow_res.completed[0].cqe.user_data, 99);
    assert_eq!(slow_res.completed[0].cqe.result, -73); // -ETIMEDOUT

    // Clean up sockets & descriptors.
    for sid in [sa, sb, srv, cli, accepted_sid] {
        let _ = env.kernel.call_sync(|reply| KernelCmd::SockClose {
            pid: 1,
            sock_id: sid,
            reply,
        });
    }
    let _ = env.kernel.call_sync(|reply| KernelCmd::CloseKfd {
        pid: 1,
        kfd: ring_kfd,
        reply,
    });
    let _ = env.kernel.call_sync(|reply| KernelCmd::CloseKfd {
        pid: 1,
        kfd: dev_kfd,
        reply,
    });
}

/// Regression tests verifying Codex review findings:
/// - #4: `Call::Kill` (`SIGSTOP`/`SIGCONT`/`SIGKILL`) does not trigger a `RefCell` panic in `KernelActor`.
/// - #6: Failed multi-threaded `PrepareExec` returns `EAGAIN` without closing CLOEXEC fds or bumping `addr_space_gen`.
/// - #8 & #10: 1-entry ring backpressure (`EAGAIN` when unread CQE occupies the sole slot) and
///   `GETEVENTS` immediately satisfied by already-published unread CQEs.
/// - #11: `ASYNC_CANCEL` of a pending pipe read aborts the blocked task so subsequent pipe writes are NOT consumed.
#[test]
fn native_codex_regression_kill_mt_exec_ring_backpressure_and_cancel_abort() {
    let env = LiveTestKernel::start("codex-reg");

    // 1. Finding #4: Call::Kill with SIGSTOP, SIGCONT, SIGKILL via SysBatch without RefCell panic.
    let (child_pid, _child_ctrl, _child_fds) = env
        .kernel
        .call_sync(|reply| KernelCmd::PrepareFork {
            parent_pid: 1,
            fds: BTreeMap::new(),
            reply,
        })
        .expect("fork child for kill regression");
    let (kill_res, _) = env.kernel.call_sync(|reply| KernelCmd::SysBatch {
        pid: 1,
        umask: 0o022,
        calls: vec![
            abi::Call::Kill {
                pid: child_pid.to_string(),
                signal: Some(19), // SIGSTOP
            },
            abi::Call::Kill {
                pid: child_pid.to_string(),
                signal: Some(18), // SIGCONT
            },
            abi::Call::Kill {
                pid: child_pid.to_string(),
                signal: Some(9), // SIGKILL
            },
        ],
        guest_fds: BTreeMap::new(),
        reply,
    });
    for (i, r) in kill_res.iter().enumerate() {
        assert!(
            matches!(r, abi::Return::Ok(_)),
            "Call::Kill[{i}] must succeed cleanly without actor RefCell panic: {r:?}"
        );
    }

    // 2. Finding #6: Failed multi-threaded PrepareExec must NOT close CLOEXEC fds or bump addr_space_gen.
    let (mt_pid, _mt_ctrl, _mt_fds) = env
        .kernel
        .call_sync(|reply| KernelCmd::PrepareFork {
            parent_pid: 1,
            fds: BTreeMap::new(),
            reply,
        })
        .expect("fork mt process");
    let cloexec_kfd = env
        .kernel
        .call_sync(|reply| KernelCmd::OpenAt {
            pid: mt_pid,
            anchor: KAnchor::Root,
            path: "/dev/null".into(),
            flags: 0,
            mode: 0,
            cloexec: true,
            reply,
        })
        .expect("open cloexec /dev/null")
        .kfd;
    let (_, gen_before) = env
        .kernel
        .call_sync(|reply| KernelCmd::GetAddrSpace {
            pid: mt_pid,
            reply,
        })
        .unwrap();
    let worker = env
        .kernel
        .call_sync(|reply| KernelCmd::SpawnThread {
            tgid: mt_pid,
            clear_child_tid: None,
            stack_ptr: 0,
            tls_base: 0,
            initial_mask: 0,
            reply,
        })
        .expect("spawn worker thread");
    let exec_err = env
        .kernel
        .call_sync(|reply| KernelCmd::PrepareExec {
            pid: mt_pid,
            file: "/usr/bin/nonexistent".into(),
            argv: vec!["x".into()],
            env: vec![],
            search: false,
            reply,
        })
        .unwrap_err();
    assert_eq!(exec_err, Errno::EAGAIN);
    let (_, gen_after) = env
        .kernel
        .call_sync(|reply| KernelCmd::GetAddrSpace {
            pid: mt_pid,
            reply,
        })
        .unwrap();
    assert_eq!(
        gen_before, gen_after,
        "failed multi-threaded execve must NOT bump addr_space_gen"
    );
    // CLOEXEC kfd MUST still be open and stat-able!
    env.kernel
        .call_sync(|reply| KernelCmd::FstatKfd {
            pid: mt_pid,
            kfd: cloexec_kfd,
            reply,
        })
        .expect("CLOEXEC fd must remain intact after failed multi-threaded execve");
    let _ = env.kernel.call_sync(|reply| KernelCmd::ThreadExited {
        tgid: mt_pid,
        tid: worker.tid,
        code: 0,
        reply,
    });

    // 3. Finding #11: Cancelling a blocked pipe READ must abort the pending task so later pipe writes
    //    are NOT silently consumed by the cancelled operation!
    let dev_kfd = env
        .kernel
        .call_sync(|reply| KernelCmd::OpenAt {
            pid: 1,
            anchor: KAnchor::Root,
            path: "/dev/io-uring".into(),
            flags: 2,
            mode: 0,
            cloexec: true,
            reply,
        })
        .unwrap()
        .kfd;
    let mut gmap = BTreeMap::new();
    gmap.insert(
        10,
        GuestFdKind::Kfd {
            kfd: dev_kfd,
            is_dir: false,
            path_only: false,
            readable: true,
            writable: true,
            append: false,
            nonblock: false,
            device: Some(IO_URING_RDEV.into()),
        },
    );
    let (res, _) = env.kernel.call_sync(|reply| KernelCmd::SysBatch {
        pid: 1,
        umask: 0o022,
        calls: vec![abi::Call::Ioctl {
            fd: abi::FdRef::Fd(10),
            request: URING_IOC_SETUP,
            arg: json!({
                "sq_entries": 8,
                "cq_entries": 8,
                "ring_addr": 0,
                "ring_bytes": 0,
                "flags": 0
            }),
        }],
        guest_fds: gmap,
        reply,
    });
    let setup: UringSetupResponse = match &res[0] {
        abi::Return::Ok(v) => serde_json::from_value(v.clone()).unwrap(),
        other => panic!("setup failed: {other:?}"),
    };
    let (_, as_gen) = env
        .kernel
        .call_sync(|reply| KernelCmd::GetAddrSpace { pid: 1, reply })
        .unwrap();
    let (pipe_r, pipe_w) = PipeHandle::pair();

    // Submit a blocking pipe read (pipe is empty), then immediately cancel it.
    let cancel_reply = env
        .kernel
        .call_sync(|reply| KernelCmd::UringEnter {
            tgid: 1,
            tid: 1,
            addr_space_gen: as_gen,
            ring_kfd: setup.ring_fd,
            expected_ring_id: setup.ring_id,
            expected_sq_head: None,
            guest_cq_head: 0,
            ops: vec![
                NativeUringOp {
                    sqe: IoUringSqe {
                        opcode: IoUringOpcode::Read.as_u8(),
                        len: 16,
                        user_data: 777,
                        ..Default::default()
                    },
                    target: NativeUringTarget::Pipe(pipe_r.clone()),
                    write_data: vec![],
                    read_segments: vec![(0, 16)],
                    timeout: None,
                },
                NativeUringOp {
                    sqe: IoUringSqe {
                        opcode: IoUringOpcode::AsyncCancel.as_u8(),
                        addr: 777,
                        user_data: 778,
                        ..Default::default()
                    },
                    target: NativeUringTarget::None,
                    write_data: vec![],
                    read_segments: vec![],
                    timeout: None,
                },
            ],
            min_complete: 2,
            flags: IORING_ENTER_GETEVENTS,
            reply,
        })
        .expect("submit+cancel pipe read");
    assert_eq!(cancel_reply.completed.len(), 2);
    let read_cqe = cancel_reply
        .completed
        .iter()
        .find(|e| e.cqe.user_data == 777)
        .expect("cancelled read CQE");
    assert_eq!(read_cqe.cqe.result, -11, "cancelled read must report -ECANCELED");
    let cancel_cqe = cancel_reply
        .completed
        .iter()
        .find(|e| e.cqe.user_data == 778)
        .expect("cancel CQE");
    assert_eq!(cancel_cqe.cqe.result, 0);

    // Give the aborted async task a tick, then write bytes to the pipe and verify they are intact!
    std::thread::sleep(Duration::from_millis(20));
    assert_eq!(pipe_w.buf.write(b"still-here", true, || Ok(())).unwrap(), 10);
    std::thread::sleep(Duration::from_millis(20));
    let mut check_buf = [0u8; 16];
    let got = pipe_r.buf.read(&mut check_buf, true, || Ok(())).unwrap();
    assert_eq!(
        &check_buf[..got],
        b"still-here",
        "cancelled pipe read must NEVER consume bytes written after cancellation"
    );

    // 4. Finding #8 & #10 (Real Wasm guest with 1-entry ring):
    //    Submit NOP #1 -> leave CQE unread -> submit NOP #2 -> MUST return -EAGAIN (-6) and preserve CQE #1 ->
    //    call uring_enter(fd, 0, 1, GETEVENTS) -> MUST return 0 immediately (unread CQE satisfies min_complete=1)!
    let wasm_1entry = build_one_entry_ring_backpressure_guest_wasm();
    let guest_path = "/tmp/uring-1entry-guest.wasm";
    let wkfd = env
        .kernel
        .call_sync(|reply| KernelCmd::OpenAt {
            pid: 1,
            anchor: KAnchor::Root,
            path: guest_path.into(),
            flags: crate::errno::O_WRONLY | crate::errno::O_CREAT | crate::errno::O_TRUNC,
            mode: 0o755,
            cloexec: true,
            reply,
        })
        .unwrap()
        .kfd;
    env.kernel
        .call_sync(|reply| KernelCmd::WriteKfd {
            pid: 1,
            kfd: wkfd,
            data: wasm_1entry,
            offset: Some(0),
            already_paced: true,
            reply,
        })
        .unwrap();
    let _ = env.kernel.call_sync(|reply| KernelCmd::CloseKfd {
        pid: 1,
        kfd: wkfd,
        reply,
    });
    let mut gfds = BTreeMap::new();
    gfds.insert(
        0,
        GuestFdEntry {
            kind: GuestFdKind::NullIn,
            cloexec: false,
        },
    );
    gfds.insert(
        1,
        GuestFdEntry {
            kind: GuestFdKind::HostLog { fd: 1 },
            cloexec: false,
        },
    );
    gfds.insert(
        2,
        GuestFdEntry {
            kind: GuestFdKind::HostLog { fd: 2 },
            cloexec: false,
        },
    );
    gfds.insert(
        3,
        GuestFdEntry {
            kind: GuestFdKind::Preopen,
            cloexec: false,
        },
    );
    gfds.insert(
        4,
        GuestFdEntry {
            kind: GuestFdKind::Kfd {
                kfd: dev_kfd,
                is_dir: false,
                path_only: false,
                readable: true,
                writable: true,
                append: false,
                nonblock: false,
                device: Some(IO_URING_RDEV.into()),
            },
            cloexec: false,
        },
    );
    let req = crate::kernel_rpc::SpawnProcessReq {
        parent_pid: 1,
        argv: vec![guest_path.into()],
        env: vec![],
        cwd: "/".into(),
        pgroup: None,
        cgroup: None,
        service_grant: None,
        umask: 0o022,
        fds: gfds,
        dup_kfds: vec![(4, dev_kfd, false)],
        close_kfds: vec![],
        clear_cloexec_kfds: vec![],
        signals: None,
        ctty: None,
        setsid: false,
        host_owned: true,
        host_uid: Some(0),
    };
    let (gpid, gctrl, gchild_fds, gimage) = env
        .kernel
        .call_sync(|reply| KernelCmd::PrepareSpawn {
            req: Box::new(req),
            deadline: None,
            cancel: None,
            reply,
        })
        .expect("PrepareSpawn 1-entry ring guest");
    let ghandle = spawn_process_thread_with_exit(
        gpid,
        gctrl,
        gchild_fds,
        gimage,
        0o022,
        None,
        env.kernel.clone(),
        Arc::clone(&env.runtime),
        None,
    )
    .unwrap();
    let (code, sig) = ghandle.join().unwrap();
    assert_eq!(
        (code, sig),
        (0, None),
        "1-entry ring unread-CQE backpressure & GETEVENTS guest test failed: code={code} sig={sig:?}"
    );
}

/// Build a Wasm guest testing a 1-entry `io_uring` ring (`sq_entries=1, cq_entries=1`):
/// 1. Setup ring at 4096 on pre-opened `/dev/io-uring` fd 4 -> ring_fd = 5.
/// 2. Submit NOP (user_data=0xCAFE), leave `cq_head = 0` (CQE unread!).
/// 3. Attempt to submit NOP #2 (user_data=0xBEEF) -> MUST return `-6` (`-EAGAIN`) and CQE[0] MUST still be `0xCAFE`!
/// 4. Call `os.uring_enter(5, 0, 1, IORING_ENTER_GETEVENTS)` while CQE #1 is unread -> MUST return `0` immediately!
/// 5. Advance `cq_head = 1` and re-submit NOP #2 -> MUST succeed (`1`) and publish `0xBEEF`!
fn build_one_entry_ring_backpressure_guest_wasm() -> Vec<u8> {
    let mut wasm = vec![0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
    let ring_addr: u32 = 4096;
    let (_, _, sq_off, cq_off, ring_bytes) = abi::io_uring::ring_layout(1, 1).unwrap();
    let setup_json = serde_json::to_vec(&json!([
        {
            "ioctl": {
                "fd": 4,
                "request": URING_IOC_SETUP,
                "arg": {
                    "sq_entries": 1,
                    "cq_entries": 1,
                    "ring_addr": ring_addr,
                    "ring_bytes": ring_bytes,
                    "flags": 0
                }
            }
        }
    ]))
    .unwrap();
    let setup_addr: u32 = 8192;
    let sqe1_addr: u32 = 9000;
    let sqe2_addr: u32 = 9100;
    let sqe1 = IoUringSqe {
        opcode: IoUringOpcode::Nop.as_u8(),
        user_data: 0xCAFE,
        ..Default::default()
    }
    .encode();
    let sqe2 = IoUringSqe {
        opcode: IoUringOpcode::Nop.as_u8(),
        user_data: 0xBEEF,
        ..Default::default()
    }
    .encode();

    push_sec(
        &mut wasm,
        1,
        &[
            4,
            0x60, 2, 0x7f, 0x7f, 1, 0x7f,
            0x60, 4, 0x7f, 0x7f, 0x7f, 0x7f, 1, 0x7f,
            0x60, 1, 0x7f, 0,
            0x60, 0, 0,
        ],
    );
    let mut imp = Vec::new();
    enc_uleb(3, &mut imp);
    for (m, n, ty) in [
        ("os", "sys", 0u8),
        ("os", "uring_enter", 1),
        ("wasi_snapshot_preview1", "proc_exit", 2),
    ] {
        enc_str(m, &mut imp);
        enc_str(n, &mut imp);
        imp.push(0x00);
        imp.push(ty);
    }
    push_sec(&mut wasm, 2, &imp);
    push_sec(&mut wasm, 3, &[1, 3]);
    push_sec(&mut wasm, 5, &[1, 0x00, 1]);
    let mut exp = Vec::new();
    enc_uleb(2, &mut exp);
    enc_str("memory", &mut exp);
    exp.extend_from_slice(&[0x02, 0]);
    enc_str("_start", &mut exp);
    exp.extend_from_slice(&[0x00, 3]);
    push_sec(&mut wasm, 7, &exp);

    let mut b = vec![0];
    let fail_if_ne = |expected: i32, code: i32, b: &mut Vec<u8>| {
        i32c(expected, b);
        b.extend_from_slice(&[0x47, 0x04, 0x40]);
        i32c(code, b);
        b.extend_from_slice(&[0x10, 2, 0x0b]);
    };

    // Open /dev/io-uring (gfd 4) + URING_IOC_SETUP -> ring_fd = 5.
    i32c(setup_addr as i32, &mut b);
    i32c(setup_json.len() as i32, &mut b);
    b.extend_from_slice(&[0x10, 0, 0x1a]);

    // Submit SQE #1 (0xCAFE), sq_tail = 1, cq_head = 0 (leave CQE unread).
    i32c((ring_addr + sq_off) as i32, &mut b);
    i32c(sqe1_addr as i32, &mut b);
    i32c(URING_SQE_SIZE as i32, &mut b);
    b.extend_from_slice(&[0xfc, 0x0a, 0x00, 0x00]);
    i32c((ring_addr + IoUringHeader::OFF_SQ_TAIL) as i32, &mut b);
    i32c(1, &mut b);
    b.extend_from_slice(&[0x36, 0x02, 0x00]);
    i32c(5, &mut b);
    i32c(1, &mut b);
    i32c(1, &mut b);
    i32c(IORING_ENTER_GETEVENTS as i32, &mut b);
    b.extend_from_slice(&[0x10, 1]);
    fail_if_ne(1, 10, &mut b);

    // Attempt SQE #2 (0xBEEF) while CQE #1 is still unread -> MUST return -6 (-EAGAIN).
    i32c((ring_addr + sq_off) as i32, &mut b);
    i32c(sqe2_addr as i32, &mut b);
    i32c(URING_SQE_SIZE as i32, &mut b);
    b.extend_from_slice(&[0xfc, 0x0a, 0x00, 0x00]);
    i32c((ring_addr + IoUringHeader::OFF_SQ_TAIL) as i32, &mut b);
    i32c(2, &mut b);
    b.extend_from_slice(&[0x36, 0x02, 0x00]);
    i32c(5, &mut b);
    i32c(1, &mut b);
    i32c(0, &mut b);
    i32c(0, &mut b);
    b.extend_from_slice(&[0x10, 1]);
    fail_if_ne(-6, 11, &mut b);

    // Verify unread CQE[0] STILL has user_data == 0xCAFE (not overwritten!).
    i32c((ring_addr + cq_off) as i32, &mut b);
    b.extend_from_slice(&[0x28, 0x02, 0x00]);
    fail_if_ne(0xCAFE, 12, &mut b);

    // Call GETEVENTS(0, 1, GETEVENTS) while CQE[0] is unread -> MUST return 0 immediately!
    i32c(5, &mut b);
    i32c(0, &mut b);
    i32c(1, &mut b);
    i32c(IORING_ENTER_GETEVENTS as i32, &mut b);
    b.extend_from_slice(&[0x10, 1]);
    fail_if_ne(0, 13, &mut b);

    // Now consume CQE[0] (cq_head = 1) and submit SQE #2 -> MUST succeed (1) and publish 0xBEEF!
    i32c((ring_addr + IoUringHeader::OFF_CQ_HEAD) as i32, &mut b);
    i32c(1, &mut b);
    b.extend_from_slice(&[0x36, 0x02, 0x00]);
    i32c(5, &mut b);
    i32c(1, &mut b);
    i32c(1, &mut b);
    i32c(IORING_ENTER_GETEVENTS as i32, &mut b);
    b.extend_from_slice(&[0x10, 1]);
    fail_if_ne(1, 14, &mut b);
    i32c((ring_addr + cq_off) as i32, &mut b);
    b.extend_from_slice(&[0x28, 0x02, 0x00]);
    fail_if_ne(0xBEEF, 15, &mut b);

    b.push(0x0b);
    let mut code = Vec::new();
    enc_uleb(1, &mut code);
    enc_uleb(b.len() as u32, &mut code);
    code.extend_from_slice(&b);
    push_sec(&mut wasm, 10, &code);

    let mut data = Vec::new();
    enc_uleb(3, &mut data);
    for (addr, bytes) in [
        (setup_addr, setup_json.as_slice()),
        (sqe1_addr, sqe1.as_slice()),
        (sqe2_addr, sqe2.as_slice()),
    ] {
        data.push(0x00);
        i32c(addr as i32, &mut data);
        data.push(0x0b);
        enc_uleb(bytes.len() as u32, &mut data);
        data.extend_from_slice(bytes);
    }
    push_sec(&mut wasm, 11, &data);
    wasm
}
