//! Services, Networking, Kubelet, Overlay TUN, Lifecycle/Policies, Archive/Sound,
//! and WASI Runtime browser E2E suites (`cargo xtask e2e`).
//!
//! Covers genuinely browser-only and live-Wrangler E2E invariants ported from:
//! - `tests/kubelet-service.spec.js`, `tests/netd-service.spec.js`, `tests/overlay-tun.spec.js`
//! - `tests/lifecycle.spec.js`, `tests/lifecycle-scope.spec.js`, `tests/policies.spec.js`,
//!   `tests/byte-devices.spec.js`
//! - `tests/accelerator.spec.js`, `tests/archive.spec.js`, `tests/sound.spec.js`
//! - `tests/af-unix.spec.js`, `tests/identity-signals.spec.js`, `tests/controlling-tty.spec.js`,
//!   `tests/exec.spec.js`, `tests/fork.spec.js`

use super::common::{
    self, ExecOpts, POLL, READY, SuiteContext, api_cloudfs_mkdirp, api_cloudfs_put,
    api_create_personal_cloudfs_claim, api_delete_cloudfs_claim, api_login, api_register_user,
    attach_cloudfs_claim, browser_cloud_login, cloud_sign_in, cloud_sign_out, exec_cmd,
    exec_cmd_ok, exec_sh, no_exceptions, page_call, page_put, page_rmrf, page_sys, run_terminal,
    terminal_frame, unique_suffix, wait_for_desktop_ready,
};
use super::suites::Suite;
use crate::cdp::{
    Browser, BrowserConfig, CdpError, HttpClient, OpaqueFrame, Page, Result, WsClient, WsFrame,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ACCEL_INFO: u32 = 0x5457_0100;
const ACCEL_SUBMIT: u32 = 0x5457_0101;
const ACCEL_POLL: u32 = 0x5457_0102;
const ACCEL_CANCEL: u32 = 0x5457_0104;
const ACCEL_ATTACH: u32 = 0x5457_0106;
const ACCEL_POLICY: u32 = 0x5457_0107;
const ACCEL_CONFIGURE: u32 = 0x5457_0108;

const AF_UNIX: i32 = 1;
const SOCK_STREAM: i32 = 1;
const WASI_EACCES: i32 = 2;

const TIOCSCTTY: u32 = 0x540e;
const TIOCNOTTY: u32 = 0x5422;
const TIOCGSID: u32 = 0x5429;

pub fn suites() -> Vec<Suite> {
    vec![
        Suite {
            name: "svc-kubelet-overlay",
            run: svc_kubelet_overlay,
        },
        Suite {
            name: "svc-lifecycle-policies",
            run: svc_lifecycle_policies,
        },
        Suite {
            name: "svc-archive-sound",
            run: svc_archive_sound,
        },
        Suite {
            name: "svc-wasi-runtime",
            run: svc_wasi_runtime,
        },
    ]
}

// ---------------------------------------------------------------------------
// Shared assertion, credential, URL, terminal, and Cloud HTTP helpers
// ---------------------------------------------------------------------------

fn ensure(cond: bool, msg: impl Into<String>) -> Result<()> {
    if cond {
        Ok(())
    } else {
        Err(CdpError::Message(msg.into()))
    }
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn hex_random(bytes: usize) -> String {
    let mut out = String::with_capacity(bytes * 2);
    while out.len() < bytes * 2 {
        out.push_str(&unique_suffix());
    }
    out.truncate(bytes * 2);
    out
}

fn url_encode(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn file_url(path: &str) -> String {
    format!("/api/file?path={}", url_encode(path))
}

fn url_pathname(raw: &str) -> &str {
    raw.split_once("://")
        .and_then(|(_, rest)| rest.find('/').map(|i| &rest[i..]))
        .unwrap_or(raw)
        .split(['?', '#'])
        .next()
        .unwrap_or("")
}

/// Resolve root admin password via `ctx.root_password()`, falling back to the main git repository
/// root when running inside a `git worktree` (whose `.git` file points to `<main>/.git/worktrees/<name>`).
fn admin_password(ctx: &SuiteContext<'_>) -> Result<String> {
    if let Ok(pw) = ctx.root_password() {
        return Ok(pw);
    }
    let dot_git = ctx.repo_root.join(".git");
    if let Ok(text) = fs::read_to_string(&dot_git)
        && let Some(gitdir) = text.trim().strip_prefix("gitdir:")
    {
        let gitdir = PathBuf::from(gitdir.trim());
        let resolved = if gitdir.is_absolute() {
            gitdir
        } else {
            ctx.repo_root.join(gitdir)
        };
        if let Some(common_git) = resolved.parent().and_then(|p| p.parent())
            && let Some(main_root) = common_git.parent()
            && let Ok(pw) = common::root_password_for_url(main_root, ctx.base_url)
        {
            return Ok(pw);
        }
    }
    ctx.root_password()
}

fn poll_until<T>(
    timeout: Duration,
    interval: Duration,
    label: &str,
    mut check: impl FnMut() -> Result<Option<T>>,
) -> Result<T> {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(val) = check()? {
            return Ok(val);
        }
        let now = Instant::now();
        if now >= deadline {
            return Err(CdpError::Timeout(format!("{label} after {timeout:?}")));
        }
        thread::sleep(interval.min(deadline.saturating_duration_since(now)));
    }
}

fn switch_local_user(page: &Page<'_>, username: &str, password: &str, sudo: bool) -> Result<Value> {
    let mut login_arg = json!({ "username": username, "password": password });
    if sudo && password.is_empty() {
        login_arg["force"] = json!(true);
    }
    let creds = page_call(page, json!({ "login": login_arg }), sudo)?;
    page.evaluate("window.dispatchEvent(new Event('os:login-changed'))")?;
    Ok(creds)
}

fn page_mkdirp(page: &Page<'_>, path: &str, mode: u32, sudo: bool) -> Result<()> {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Ok(());
    }
    let prefixes: Vec<String> = (0..parts.len())
        .map(|i| format!("/{}", parts[..=i].join("/")))
        .collect();
    let stat_calls: Vec<Value> = prefixes
        .iter()
        .map(|p| json!({ "stat": { "path": p } }))
        .collect();
    let stat_results = page_sys(page, Value::Array(stat_calls), sudo)?;
    let mkdir_calls: Vec<Value> = prefixes
        .iter()
        .zip(stat_results.iter())
        .filter(|(_, st)| {
            !st.get("ok")
                .and_then(|ok| ok["mode"].as_u64())
                .is_some_and(|m| (m & 0o170000) == 0o040000)
        })
        .map(|(p, _)| json!({ "mkdir": { "path": p, "mode": mode } }))
        .collect();
    if mkdir_calls.is_empty() {
        return Ok(());
    }
    let results = page_sys(page, Value::Array(mkdir_calls), sudo)?;
    for res in results {
        if let Some(err) = res.get("err")
            && err["errno"] != "EEXIST"
        {
            return Err(CdpError::Message(format!("page_mkdirp({path}): {err}")));
        }
    }
    Ok(())
}

fn run_service(page: &Page<'_>, args: &[&str], sudo: bool) -> Result<String> {
    let mut argv = Vec::with_capacity(args.len() + 1);
    argv.push("/usr/bin/service");
    argv.extend_from_slice(args);
    let res = exec_cmd(
        page,
        &argv,
        ExecOpts {
            sudo,
            ..ExecOpts::default()
        },
    )?;
    Ok(format!("{}\n{}", res.stdout, res.stderr))
}

fn service_field<'a>(status_text: &'a str, key: &str) -> Option<&'a str> {
    let prefix = format!("{key}:");
    status_text.lines().find_map(|line| {
        let trimmed = line.trim();
        trimmed
            .strip_prefix(&prefix)
            .map(str::trim)
            .filter(|v| !v.is_empty())
    })
}

fn api_sys(client: &mut HttpClient, calls: Value) -> Result<Vec<Value>> {
    let resp = client.post_json("/api/sys", &[], &json!({ "calls": calls }))?;
    if !resp.ok() {
        return Err(CdpError::Message(format!(
            "/api/sys HTTP {}: {}",
            resp.status(),
            resp.text()
        )));
    }
    let body = resp.json()?;
    body["results"]
        .as_array()
        .cloned()
        .ok_or_else(|| CdpError::Message(format!("unexpected /api/sys body: {body}")))
}

fn api_call(client: &mut HttpClient, call: Value) -> Result<Value> {
    let results = api_sys(client, json!([call]))?;
    let first = results
        .into_iter()
        .next()
        .ok_or_else(|| CdpError::Message("empty /api/sys result".into()))?;
    if let Some(ok) = first.get("ok") {
        return Ok(ok.clone());
    }
    Err(CdpError::Message(format!("api_call failed: {first}")))
}

fn api_errno(client: &mut HttpClient, call: Value) -> Result<Option<String>> {
    let results = api_sys(client, json!([call]))?;
    let first = results
        .into_iter()
        .next()
        .ok_or_else(|| CdpError::Message("empty /api/sys result".into()))?;
    Ok(first
        .get("err")
        .and_then(|e| e["errno"].as_str())
        .map(str::to_owned))
}

fn api_mkdirp(client: &mut HttpClient, path: &str, mode: u32) -> Result<()> {
    let parts: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.is_empty() {
        return Ok(());
    }
    let calls: Vec<Value> = (0..parts.len())
        .map(|i| {
            let p = format!("/{}", parts[..=i].join("/"));
            json!({ "mkdir": { "path": p, "mode": mode } })
        })
        .collect();
    let results = api_sys(client, Value::Array(calls))?;
    for res in results {
        if let Some(err) = res.get("err")
            && err["errno"] != "EEXIST"
        {
            return Err(CdpError::Message(format!("api_mkdirp({path}): {err}")));
        }
    }
    Ok(())
}

fn api_put(client: &mut HttpClient, path: &str, data: &[u8], overwrite: bool) -> Result<Value> {
    let flags = 0o1 | 0o100 | if overwrite { 0o1000 } else { 0o200 };
    let opened = api_call(
        client,
        json!({ "open": { "path": path, "flags": flags, "mode": 0o666, "size": data.len() } }),
    )?;
    let fd = opened["fd"]
        .as_u64()
        .ok_or_else(|| CdpError::Message(format!("api_put({path}) missing fd: {opened}")))?;
    let chunk = opened["chunk_size"].as_u64().unwrap_or(8 * 1024 * 1024) as usize;
    let created = opened["created"] == true;
    let mut idx = 0usize;
    while idx * chunk < data.len() {
        let end = ((idx + 1) * chunk).min(data.len());
        let pw = client.put_bytes(
            &format!("/api/pwrite?fd={fd}&index={idx}"),
            &[("Content-Type", "application/octet-stream")],
            &data[idx * chunk..end],
        )?;
        if !pw.ok() {
            let mut cleanup = vec![json!({ "close": { "fd": fd } })];
            if created {
                cleanup.push(json!({ "unlink": { "path": path } }));
            }
            let _ = api_sys(client, Value::Array(cleanup));
            return Err(CdpError::Message(format!(
                "api_put({path}) pwrite HTTP {}: {}",
                pw.status(),
                pw.text()
            )));
        }
        idx += 1;
    }
    api_call(client, json!({ "close": { "fd": fd } }))
}

fn api_rmrf(client: &mut HttpClient, path: &str) -> Result<()> {
    let found = api_sys(client, json!([{ "lstat": { "path": path } }]))?;
    let Some(first) = found.first() else {
        return Ok(());
    };
    if let Some(err) = first.get("err") {
        if err["errno"] == "ENOENT" {
            return Ok(());
        }
        return Err(CdpError::Message(format!("api_rmrf({path}) lstat: {err}")));
    }
    let mode = first["ok"]["mode"].as_u64().unwrap_or(0);
    if (mode & 0o170000) != 0o040000 {
        let _ = api_errno(client, json!({ "unlink": { "path": path } }))?;
        return Ok(());
    }
    let listed = api_sys(client, json!([{ "getdents": { "path": path } }]))?;
    let base = path.trim_end_matches('/');
    if let Some(entries) = listed.first().and_then(|v| v["ok"].as_array()) {
        for entry in entries {
            if let Some(name) = entry["name"].as_str() {
                api_rmrf(client, &format!("{base}/{name}"))?;
            }
        }
    }
    let _ = api_errno(client, json!({ "rmdir": { "path": path } }))?;
    Ok(())
}

fn send_terminal_line(terminal: &OpaqueFrame<'_>, text: &str) -> Result<()> {
    terminal.fill_input("#term-input", text)?;
    terminal.press_key("Enter", "Enter", 13)
}

fn terminal_ctrl_c(terminal: &OpaqueFrame<'_>) -> Result<()> {
    terminal.evaluate("document.querySelector('#term-input')?.focus()")?;
    terminal.press_key_chord(2, "c", "KeyC", 67)
}

fn terminal_screen_text(terminal: &OpaqueFrame<'_>) -> Result<String> {
    Ok(terminal
        .evaluate("document.querySelector('#screen')?.innerText || ''")?
        .as_str()
        .unwrap_or_default()
        .to_owned())
}

fn terminal_prompt_seq(terminal: &OpaqueFrame<'_>) -> Result<u64> {
    Ok(terminal
        .evaluate("Number(document.querySelector('#viewport')?.dataset.promptSeq || '0')")?
        .as_u64()
        .unwrap_or(0))
}

fn wait_terminal_idle_after(
    terminal: &OpaqueFrame<'_>,
    before: u64,
    timeout: Duration,
) -> Result<()> {
    terminal.wait_for(
        timeout,
        POLL,
        &format!(
            "document.querySelector('#viewport')?.dataset.state === 'idle' && Number(document.querySelector('#viewport')?.dataset.promptSeq || '0') > {before}"
        ),
    )
}

fn wait_terminal_contains(
    terminal: &OpaqueFrame<'_>,
    needle: &str,
    timeout: Duration,
) -> Result<()> {
    terminal.wait_for(
        timeout,
        POLL,
        &format!(
            "(document.querySelector('#screen')?.innerText || '').includes({})",
            json!(needle)
        ),
    )
}

fn run_terminal_output(page: &Page<'_>, command: &str, timeout: Duration) -> Result<String> {
    let terminal = terminal_frame(page)?;
    let before = terminal_prompt_seq(&terminal)?;
    let id = unique_suffix();
    let start = format!("__S_{id}__");
    let end = format!("__E_{id}__");
    send_terminal_line(&terminal, &format!("echo {start}; {command}; echo {end}"))?;
    wait_terminal_idle_after(&terminal, before, timeout)?;
    let raw = format!("\n{}", terminal_screen_text(&terminal)?);
    let marker = format!("\n{start}\n");
    let from = raw.rfind(&marker).ok_or_else(|| {
        CdpError::Message(format!("start marker {start} missing from terminal: {raw}"))
    })?;
    let body_start = from + marker.len();
    let end_rel = raw[body_start..].find(&end).ok_or_else(|| {
        CdpError::Message(format!("end marker {end} missing from terminal: {raw}"))
    })?;
    Ok(raw[body_start..body_start + end_rel]
        .trim_end_matches('\n')
        .to_owned())
}

// ---------------------------------------------------------------------------
// Pure-Rust archive, checksum, IPv4 packet, and WASI/WASIX binary builders
// ---------------------------------------------------------------------------

fn sha256_digest(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    let mut hex = String::with_capacity(7 + 64);
    hex.push_str("sha256:");
    for b in hash {
        hex.push_str(&format!("{b:02x}"));
    }
    hex
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320u32 & mask);
        }
    }
    !crc
}

fn zip_of(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut body = Vec::new();
    let mut central = Vec::new();
    for &(name, data) in files {
        let offset = body.len() as u32;
        let path = name.as_bytes();
        let crc = crc32_ieee(data);
        let len = data.len() as u32;
        let plen = path.len() as u16;

        let mut local = [0u8; 30];
        local[0..4].copy_from_slice(&0x0403_4B50u32.to_le_bytes());
        local[4..6].copy_from_slice(&20u16.to_le_bytes());
        local[14..18].copy_from_slice(&crc.to_le_bytes());
        local[18..22].copy_from_slice(&len.to_le_bytes());
        local[22..26].copy_from_slice(&len.to_le_bytes());
        local[26..28].copy_from_slice(&plen.to_le_bytes());
        body.extend_from_slice(&local);
        body.extend_from_slice(path);
        body.extend_from_slice(data);

        let mut entry = [0u8; 46];
        entry[0..4].copy_from_slice(&0x0201_4B50u32.to_le_bytes());
        entry[4..6].copy_from_slice(&20u16.to_le_bytes());
        entry[6..8].copy_from_slice(&20u16.to_le_bytes());
        entry[16..20].copy_from_slice(&crc.to_le_bytes());
        entry[20..24].copy_from_slice(&len.to_le_bytes());
        entry[24..28].copy_from_slice(&len.to_le_bytes());
        entry[28..30].copy_from_slice(&plen.to_le_bytes());
        entry[42..46].copy_from_slice(&offset.to_le_bytes());
        central.extend_from_slice(&entry);
        central.extend_from_slice(path);
    }
    let cd_offset = body.len() as u32;
    let cd_size = central.len() as u32;
    let count = files.len() as u16;
    let mut eocd = [0u8; 22];
    eocd[0..4].copy_from_slice(&0x0605_4B50u32.to_le_bytes());
    eocd[8..10].copy_from_slice(&count.to_le_bytes());
    eocd[10..12].copy_from_slice(&count.to_le_bytes());
    eocd[12..16].copy_from_slice(&cd_size.to_le_bytes());
    eocd[16..20].copy_from_slice(&cd_offset.to_le_bytes());
    body.extend_from_slice(&central);
    body.extend_from_slice(&eocd);
    body
}

fn build_single_file_tar(rel_path: &str, content: &[u8], mode: u32) -> Vec<u8> {
    let mut hdr = [0u8; 512];
    let name_bytes = rel_path.as_bytes();
    let n = name_bytes.len().min(100);
    hdr[..n].copy_from_slice(&name_bytes[..n]);
    hdr[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
    hdr[108..116].copy_from_slice(b"0000000\0");
    hdr[116..124].copy_from_slice(b"0000000\0");
    hdr[124..136].copy_from_slice(format!("{:011o}\0", content.len()).as_bytes());
    hdr[136..148].copy_from_slice(format!("{:011o}\0", unix_secs()).as_bytes());
    hdr[148..156].fill(b' ');
    hdr[156] = b'0';
    hdr[257..263].copy_from_slice(b"ustar\0");
    hdr[263..265].copy_from_slice(b"00");
    let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
    hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());

    let rem = content.len() % 512;
    let pad = if rem == 0 { 0 } else { 512 - rem };
    let mut out = Vec::with_capacity(512 + content.len() + pad + 1024);
    out.extend_from_slice(&hdr);
    out.extend_from_slice(content);
    out.resize(out.len() + pad + 1024, 0);
    out
}

fn internet_checksum(buf: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < buf.len() {
        sum += u32::from(u16::from_be_bytes([buf[i], buf[i + 1]]));
        i += 2;
    }
    if buf.len() & 1 != 0 {
        sum += u32::from(buf[buf.len() - 1]) << 8;
    }
    while sum > 0xFFFF {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    (!sum) as u16
}

fn flip_echo_reply(pkt: &[u8]) -> Option<Vec<u8>> {
    if pkt.len() < 28 || (pkt[0] >> 4) != 4 {
        return None;
    }
    let ihl = usize::from(pkt[0] & 0x0F) * 4;
    if ihl < 20 || pkt.len() < ihl + 8 {
        return None;
    }
    let mut out = pkt.to_vec();
    let proto = out[9];
    let mut src = [0u8; 4];
    let mut dst = [0u8; 4];
    src.copy_from_slice(&out[12..16]);
    dst.copy_from_slice(&out[16..20]);
    out[12..16].copy_from_slice(&dst);
    out[16..20].copy_from_slice(&src);
    if proto == 1 && out[ihl] == 8 {
        out[ihl] = 0;
        out[ihl + 2] = 0;
        out[ihl + 3] = 0;
        let csum = internet_checksum(&out[ihl..]);
        out[ihl + 2..ihl + 4].copy_from_slice(&csum.to_be_bytes());
        return Some(out);
    }
    if proto == 17 {
        let sp = [out[ihl], out[ihl + 1]];
        let dp = [out[ihl + 2], out[ihl + 3]];
        out[ihl..ihl + 2].copy_from_slice(&dp);
        out[ihl + 2..ihl + 4].copy_from_slice(&sp);
        out[ihl + 6] = 0;
        out[ihl + 7] = 0;
        return Some(out);
    }
    None
}

// Minimal pure-Rust WebAssembly binary encoder for deterministic WASI/WASIX E2E modules.
const I32: u8 = 0x7F;
const I64: u8 = 0x7E;

fn push_uleb(out: &mut Vec<u8>, mut val: u32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        if val != 0 {
            byte |= 0x80;
        }
        out.push(byte);
        if val == 0 {
            break;
        }
    }
}

fn push_sleb(out: &mut Vec<u8>, mut val: i32) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        if !done {
            byte |= 0x80;
        }
        out.push(byte);
        if done {
            break;
        }
    }
}

fn push_sleb64(out: &mut Vec<u8>, mut val: i64) {
    loop {
        let mut byte = (val & 0x7F) as u8;
        val >>= 7;
        let done = (val == 0 && (byte & 0x40) == 0) || (val == -1 && (byte & 0x40) != 0);
        if !done {
            byte |= 0x80;
        }
        out.push(byte);
        if done {
            break;
        }
    }
}

fn push_name(out: &mut Vec<u8>, s: &str) {
    push_uleb(out, s.len() as u32);
    out.extend_from_slice(s.as_bytes());
}

fn push_section(out: &mut Vec<u8>, id: u8, body: &[u8]) {
    out.push(id);
    push_uleb(out, body.len() as u32);
    out.extend_from_slice(body);
}

#[derive(Default)]
struct Expr(Vec<u8>);

impl Expr {
    fn i32_const(&mut self, v: i32) -> &mut Self {
        self.0.push(0x41);
        push_sleb(&mut self.0, v);
        self
    }
    fn i64_const(&mut self, v: i64) -> &mut Self {
        self.0.push(0x42);
        push_sleb64(&mut self.0, v);
        self
    }
    fn call(&mut self, idx: u32) -> &mut Self {
        self.0.push(0x10);
        push_uleb(&mut self.0, idx);
        self
    }
    fn drop(&mut self) -> &mut Self {
        self.0.push(0x1A);
        self
    }
    fn unreachable(&mut self) -> &mut Self {
        self.0.push(0x00);
        self
    }
    fn local_get(&mut self, idx: u32) -> &mut Self {
        self.0.push(0x20);
        push_uleb(&mut self.0, idx);
        self
    }
    fn local_set(&mut self, idx: u32) -> &mut Self {
        self.0.push(0x21);
        push_uleb(&mut self.0, idx);
        self
    }
    fn i32_load(&mut self) -> &mut Self {
        self.0.extend_from_slice(&[0x28, 0x02, 0x00]);
        self
    }
    fn i32_load8_u(&mut self) -> &mut Self {
        self.0.extend_from_slice(&[0x2D, 0x00, 0x00]);
        self
    }
    fn i32_load16_u(&mut self) -> &mut Self {
        self.0.extend_from_slice(&[0x2F, 0x01, 0x00]);
        self
    }
    fn i32_store(&mut self) -> &mut Self {
        self.0.extend_from_slice(&[0x36, 0x02, 0x00]);
        self
    }
    fn i32_store8(&mut self) -> &mut Self {
        self.0.extend_from_slice(&[0x3A, 0x00, 0x00]);
        self
    }
    fn i32_eqz(&mut self) -> &mut Self {
        self.0.push(0x45);
        self
    }
    fn i32_eq(&mut self) -> &mut Self {
        self.0.push(0x46);
        self
    }
    fn i32_ge_s(&mut self) -> &mut Self {
        self.0.push(0x4E);
        self
    }
    fn i32_and(&mut self) -> &mut Self {
        self.0.push(0x71);
        self
    }
    fn if_void(&mut self) -> &mut Self {
        self.0.extend_from_slice(&[0x04, 0x40]);
        self
    }
    fn else_(&mut self) -> &mut Self {
        self.0.push(0x05);
        self
    }
    fn end(&mut self) -> &mut Self {
        self.0.push(0x0B);
        self
    }
    /// Trap (`unreachable`) if the top-of-stack i32 is zero.
    fn assert_true(&mut self) -> &mut Self {
        self.i32_eqz().if_void().unreachable().end()
    }
    /// Trap if top-of-stack i32 != expected.
    fn assert_eq(&mut self, expected: i32) -> &mut Self {
        self.i32_const(expected).i32_eq().assert_true()
    }
    /// Store `val` at linear memory address `addr`.
    fn store_const(&mut self, addr: i32, val: i32) -> &mut Self {
        self.i32_const(addr).i32_const(val).i32_store()
    }
    /// Write `(ptr, len)` to `fd` using `fd_write` import `fn_fd_write`, scratch iovec at 16..28.
    fn write_fd(&mut self, fn_fd_write: u32, fd: i32, ptr: i32, len: i32) -> &mut Self {
        self.store_const(16, ptr)
            .store_const(20, len)
            .i32_const(fd)
            .i32_const(16)
            .i32_const(1)
            .i32_const(24)
            .call(fn_fd_write)
            .assert_eq(0)
    }
}

enum ImportKind {
    Func(u32),
    Memory { min: u32, max: Option<u32> },
}

struct WasmFunc {
    ty: u32,
    locals: Vec<(u32, u8)>,
    code: Vec<u8>,
}

struct WasmBuilder {
    types: Vec<(Vec<u8>, Vec<u8>)>,
    imports: Vec<(String, String, ImportKind)>,
    func_imports: u32,
    funcs: Vec<WasmFunc>,
    memory: Option<(u32, Option<u32>)>,
    globals: Vec<(u8, bool, i32)>,
    exports: Vec<(String, u8, u32)>,
    data: Vec<(i32, Vec<u8>)>,
    next_data_offset: i32,
}

impl WasmBuilder {
    fn new(data_base: i32) -> Self {
        Self {
            types: Vec::new(),
            imports: Vec::new(),
            func_imports: 0,
            funcs: Vec::new(),
            memory: None,
            globals: Vec::new(),
            exports: Vec::new(),
            data: Vec::new(),
            next_data_offset: data_base,
        }
    }

    fn add_type(&mut self, params: &[u8], results: &[u8]) -> u32 {
        if let Some(pos) = self
            .types
            .iter()
            .position(|(p, r)| p.as_slice() == params && r.as_slice() == results)
        {
            return pos as u32;
        }
        let idx = self.types.len() as u32;
        self.types.push((params.to_vec(), results.to_vec()));
        idx
    }

    fn import_func(&mut self, module: &str, name: &str, params: &[u8], results: &[u8]) -> u32 {
        let ty = self.add_type(params, results);
        let idx = self.func_imports;
        self.func_imports += 1;
        self.imports
            .push((module.to_owned(), name.to_owned(), ImportKind::Func(ty)));
        idx
    }

    fn import_memory(&mut self, module: &str, name: &str, min: u32, max: Option<u32>) {
        self.imports.push((
            module.to_owned(),
            name.to_owned(),
            ImportKind::Memory { min, max },
        ));
    }

    fn set_memory(&mut self, min: u32, max: Option<u32>, export_name: Option<&str>) {
        self.memory = Some((min, max));
        if let Some(name) = export_name {
            self.exports.push((name.to_owned(), 0x02, 0));
        }
    }

    fn add_i32_global(&mut self, mutable: bool, init: i32, export_name: Option<&str>) -> u32 {
        let idx = self.globals.len() as u32;
        self.globals.push((I32, mutable, init));
        if let Some(name) = export_name {
            self.exports.push((name.to_owned(), 0x03, idx));
        }
        idx
    }

    fn add_func(
        &mut self,
        params: &[u8],
        results: &[u8],
        locals: &[(u32, u8)],
        body: Expr,
        export_name: Option<&str>,
    ) -> u32 {
        let ty = self.add_type(params, results);
        let idx = self.func_imports + self.funcs.len() as u32;
        let mut code = body.0;
        code.push(0x0B); // function end
        self.funcs.push(WasmFunc {
            ty,
            locals: locals.to_vec(),
            code,
        });
        if let Some(name) = export_name {
            self.exports.push((name.to_owned(), 0x00, idx));
        }
        idx
    }

    fn add_data(&mut self, bytes: &[u8]) -> (i32, i32) {
        let ptr = self.next_data_offset;
        let len = bytes.len() as i32;
        self.data.push((ptr, bytes.to_vec()));
        self.next_data_offset += len + 1;
        (ptr, len)
    }

    fn emit(&self) -> Vec<u8> {
        let mut out = vec![0x00, 0x61, 0x73, 0x6D, 0x01, 0x00, 0x00, 0x00];

        if !self.types.is_empty() {
            let mut sec = Vec::new();
            push_uleb(&mut sec, self.types.len() as u32);
            for (params, results) in &self.types {
                sec.push(0x60);
                push_uleb(&mut sec, params.len() as u32);
                sec.extend_from_slice(params);
                push_uleb(&mut sec, results.len() as u32);
                sec.extend_from_slice(results);
            }
            push_section(&mut out, 1, &sec);
        }

        if !self.imports.is_empty() {
            let mut sec = Vec::new();
            push_uleb(&mut sec, self.imports.len() as u32);
            for (module, name, kind) in &self.imports {
                push_name(&mut sec, module);
                push_name(&mut sec, name);
                match *kind {
                    ImportKind::Func(ty) => {
                        sec.push(0x00);
                        push_uleb(&mut sec, ty);
                    }
                    ImportKind::Memory { min, max } => {
                        sec.push(0x02);
                        if let Some(m) = max {
                            sec.push(0x01);
                            push_uleb(&mut sec, min);
                            push_uleb(&mut sec, m);
                        } else {
                            sec.push(0x00);
                            push_uleb(&mut sec, min);
                        }
                    }
                }
            }
            push_section(&mut out, 2, &sec);
        }

        if !self.funcs.is_empty() {
            let mut sec = Vec::new();
            push_uleb(&mut sec, self.funcs.len() as u32);
            for func in &self.funcs {
                push_uleb(&mut sec, func.ty);
            }
            push_section(&mut out, 3, &sec);
        }

        if let Some((min, max)) = self.memory {
            let mut sec = Vec::new();
            push_uleb(&mut sec, 1);
            if let Some(m) = max {
                sec.push(0x01);
                push_uleb(&mut sec, min);
                push_uleb(&mut sec, m);
            } else {
                sec.push(0x00);
                push_uleb(&mut sec, min);
            }
            push_section(&mut out, 5, &sec);
        }

        if !self.globals.is_empty() {
            let mut sec = Vec::new();
            push_uleb(&mut sec, self.globals.len() as u32);
            for &(ty, mutable, init) in &self.globals {
                sec.push(ty);
                sec.push(u8::from(mutable));
                sec.push(0x41);
                push_sleb(&mut sec, init);
                sec.push(0x0B);
            }
            push_section(&mut out, 6, &sec);
        }

        if !self.exports.is_empty() {
            let mut sec = Vec::new();
            push_uleb(&mut sec, self.exports.len() as u32);
            for (name, kind, idx) in &self.exports {
                push_name(&mut sec, name);
                sec.push(*kind);
                push_uleb(&mut sec, *idx);
            }
            push_section(&mut out, 7, &sec);
        }

        if !self.funcs.is_empty() {
            let mut sec = Vec::new();
            push_uleb(&mut sec, self.funcs.len() as u32);
            for func in &self.funcs {
                let mut body = Vec::new();
                push_uleb(&mut body, func.locals.len() as u32);
                for &(count, ty) in &func.locals {
                    push_uleb(&mut body, count);
                    body.push(ty);
                }
                body.extend_from_slice(&func.code);
                push_uleb(&mut sec, body.len() as u32);
                sec.extend_from_slice(&body);
            }
            push_section(&mut out, 10, &sec);
        }

        if !self.data.is_empty() {
            let mut sec = Vec::new();
            push_uleb(&mut sec, self.data.len() as u32);
            for (offset, bytes) in &self.data {
                sec.push(0x00);
                sec.push(0x41);
                push_sleb(&mut sec, *offset);
                sec.push(0x0B);
                push_uleb(&mut sec, bytes.len() as u32);
                sec.extend_from_slice(bytes);
            }
            push_section(&mut out, 11, &sec);
        }

        out
    }
}

/// Minimal WASI module writing `"browser-kb08-ok"` to `output/.os-task-summary.txt` and exiting 0.
fn build_kb08_summary_wasm() -> Vec<u8> {
    let mut b = WasmBuilder::new(0x100);
    let proc_exit = b.import_func("wasi_snapshot_preview1", "proc_exit", &[I32], &[]);
    let path_open = b.import_func(
        "wasi_snapshot_preview1",
        "path_open",
        &[I32, I32, I32, I32, I32, I64, I64, I32, I32],
        &[I32],
    );
    let fd_write = b.import_func(
        "wasi_snapshot_preview1",
        "fd_write",
        &[I32, I32, I32, I32],
        &[I32],
    );
    let fd_close = b.import_func("wasi_snapshot_preview1", "fd_close", &[I32], &[I32]);
    b.set_memory(1, None, Some("memory"));

    let (path_ptr, path_len) = b.add_data(b"output/.os-task-summary.txt");
    let (msg_ptr, msg_len) = b.add_data(b"browser-kb08-ok");

    let mut e = Expr::default();
    e.i32_const(3)
        .i32_const(1)
        .i32_const(path_ptr)
        .i32_const(path_len)
        .i32_const(9) // CREAT | TRUNC
        .i64_const(64) // FD_WRITE
        .i64_const(0)
        .i32_const(0)
        .i32_const(0x400)
        .call(path_open)
        .drop()
        .i32_const(0x400)
        .i32_load()
        .local_set(0)
        .store_const(0x410, msg_ptr)
        .store_const(0x414, msg_len)
        .local_get(0)
        .i32_const(0x410)
        .i32_const(1)
        .i32_const(0x420)
        .call(fd_write)
        .drop()
        .local_get(0)
        .call(fd_close)
        .drop()
        .i32_const(0)
        .call(proc_exit);

    b.add_func(&[], &[], &[(1, I32)], e, Some("_start"));
    b.emit()
}

fn build_bad_import_wasm() -> Vec<u8> {
    let mut b = WasmBuilder::new(0x100);
    b.import_func("foo", "bar", &[], &[]);
    b.set_memory(1, None, None);
    b.add_func(&[], &[], &[], Expr::default(), Some("_start"));
    b.emit()
}

fn build_no_start_wasm() -> Vec<u8> {
    let mut b = WasmBuilder::new(0x100);
    b.set_memory(1, None, Some("memory"));
    b.emit()
}

fn build_no_memory_wasm() -> Vec<u8> {
    let mut b = WasmBuilder::new(0x100);
    b.add_func(&[], &[], &[], Expr::default(), Some("_start"));
    b.emit()
}

fn build_imported_memory_wasm() -> Vec<u8> {
    let mut b = WasmBuilder::new(0x100);
    b.import_memory("env", "memory", 3, Some(4));
    b.add_func(&[], &[], &[], Expr::default(), Some("_start"));
    b.emit()
}

/// WASIX `fork` + `join` + `path_filestat_get` smoke module (`tests/fork.spec.js` `FORK_WAIT`).
fn build_fork_wait_wasm() -> Vec<u8> {
    let mut b = WasmBuilder::new(1024);
    let fd_write = b.import_func("wasix_32v1", "fd_write", &[I32, I32, I32, I32], &[I32]);
    let proc_exit = b.import_func("wasix_32v1", "proc_exit", &[I32], &[]);
    let proc_fork = b.import_func("wasix_32v1", "proc_fork", &[I32, I32], &[I32]);
    let proc_join = b.import_func("wasix_32v1", "proc_join", &[I32, I32, I32], &[I32]);
    let path_stat = b.import_func(
        "wasix_32v1",
        "path_filestat_get",
        &[I32, I32, I32, I32, I32],
        &[I32],
    );
    b.set_memory(2, None, Some("memory"));
    b.add_i32_global(true, 65536, Some("__stack_pointer"));

    let (child_p, child_l) = b.add_data(b"child\n");
    let (parent_p, parent_l) = b.add_data(b"parent 7\n");
    let (wrong_p, wrong_l) = b.add_data(b"wrong\n");
    let (stat_p, stat_l) = b.add_data(b"stat\n");
    let (cu_p, cu_l) = b.add_data(b"usr/bin/coreutils");

    let mut e = Expr::default();
    // proc_fork(1, 2060)
    e.i32_const(1)
        .i32_const(2060)
        .call(proc_fork)
        .drop()
        .i32_const(2060)
        .i32_load()
        .i32_eqz()
        .if_void()
        .write_fd(fd_write, 1, child_p, child_l)
        .i32_const(7)
        .call(proc_exit)
        .end();
    // proc_join(2064, 0, 2080) with tag=1, pid=mem[2060]
    e.i32_const(2064)
        .i32_const(1)
        .i32_store8()
        .i32_const(2068)
        .i32_const(2060)
        .i32_load()
        .i32_store()
        .i32_const(2064)
        .i32_const(0)
        .i32_const(2080)
        .call(proc_join)
        .drop();
    // Check tag == 1 && exit_code == 7
    e.i32_const(2080)
        .i32_load8_u()
        .i32_const(1)
        .i32_eq()
        .i32_const(2082)
        .i32_load16_u()
        .i32_const(7)
        .i32_eq()
        .i32_and()
        .if_void()
        .write_fd(fd_write, 1, parent_p, parent_l)
        .else_()
        .write_fd(fd_write, 1, wrong_p, wrong_l)
        .end();
    // path_filestat_get(3, 1, "usr/bin/coreutils", ..., 3000) == 0 -> write "stat\n"
    e.i32_const(3)
        .i32_const(1)
        .i32_const(cu_p)
        .i32_const(cu_l)
        .i32_const(3000)
        .call(path_stat)
        .i32_eqz()
        .if_void()
        .write_fd(fd_write, 1, stat_p, stat_l)
        .end()
        .i32_const(0)
        .call(proc_exit);

    b.add_func(&[], &[], &[], e, Some("_start"));
    b.emit()
}

/// WASIX `fd_pipe` + `fork` + `join` smoke module (`tests/fork.spec.js` `FORK_PIPE`).
fn build_fork_pipe_wasm() -> Vec<u8> {
    let mut b = WasmBuilder::new(1024);
    let fd_write = b.import_func("wasix_32v1", "fd_write", &[I32, I32, I32, I32], &[I32]);
    let proc_exit = b.import_func("wasix_32v1", "proc_exit", &[I32], &[]);
    let proc_fork = b.import_func("wasix_32v1", "proc_fork", &[I32, I32], &[I32]);
    let proc_join = b.import_func("wasix_32v1", "proc_join", &[I32, I32, I32], &[I32]);
    let fd_pipe = b.import_func("wasix_32v1", "fd_pipe", &[I32, I32], &[I32]);
    let fd_close = b.import_func("wasix_32v1", "fd_close", &[I32], &[I32]);
    let fd_read = b.import_func("wasix_32v1", "fd_read", &[I32, I32, I32, I32], &[I32]);
    b.set_memory(2, None, Some("memory"));
    b.add_i32_global(true, 65536, Some("__stack_pointer"));

    let (msg_p, msg_l) = b.add_data(b"through pipe\n");
    let (eof_p, eof_l) = b.add_data(b"eof\n");

    let mut e = Expr::default();
    e.i32_const(2100)
        .i32_const(2104)
        .call(fd_pipe)
        .drop()
        .i32_const(1)
        .i32_const(2060)
        .call(proc_fork)
        .drop()
        .i32_const(2060)
        .i32_load()
        .i32_eqz()
        .if_void()
        // Child: close read end, write msg to write end, exit 0
        .i32_const(2100)
        .i32_load()
        .call(fd_close)
        .drop()
        .store_const(2048, msg_p)
        .store_const(2052, msg_l)
        .i32_const(2104)
        .i32_load()
        .i32_const(2048)
        .i32_const(1)
        .i32_const(2056)
        .call(fd_write)
        .drop()
        .i32_const(0)
        .call(proc_exit)
        .end();
    // Parent: close write end, read into 3000, write to stdout, read EOF, write "eof\n", join
    e.i32_const(2104)
        .i32_load()
        .call(fd_close)
        .drop()
        .store_const(2200, 3000)
        .store_const(2204, 100)
        .i32_const(2100)
        .i32_load()
        .i32_const(2200)
        .i32_const(1)
        .i32_const(2208)
        .call(fd_read)
        .drop()
        .store_const(16, 3000)
        .i32_const(20)
        .i32_const(2208)
        .i32_load()
        .i32_store()
        .i32_const(1)
        .i32_const(16)
        .i32_const(1)
        .i32_const(24)
        .call(fd_write)
        .drop()
        .i32_const(2100)
        .i32_load()
        .i32_const(2200)
        .i32_const(1)
        .i32_const(2208)
        .call(fd_read)
        .drop()
        .i32_const(2208)
        .i32_load()
        .i32_eqz()
        .if_void()
        .write_fd(fd_write, 1, eof_p, eof_l)
        .end()
        .i32_const(2064)
        .i32_const(1)
        .i32_store8()
        .i32_const(2068)
        .i32_const(2060)
        .i32_load()
        .i32_store()
        .i32_const(2064)
        .i32_const(0)
        .i32_const(2080)
        .call(proc_join)
        .drop()
        .i32_const(0)
        .call(proc_exit);

    b.add_func(&[], &[], &[], e, Some("_start"));
    b.emit()
}

/// Controlling-TTY smoke module (`TIOCGSID` / `TIOCSCTTY` / `TIOCNOTTY` / `/dev/tty` / `tcgetpgrp`).
fn build_ctty_leader_wasm() -> Vec<u8> {
    let mut b = WasmBuilder::new(8192);
    let os_sys = b.import_func("os", "sys", &[I32, I32], &[I32]);
    let os_reply = b.import_func("os", "reply", &[I32], &[]);
    let os_sigaction = b.import_func("os", "sigaction", &[I32, I32, I32, I32], &[I32]);
    let os_getpgid = b.import_func("os", "getpgid", &[I32], &[I32]);
    let os_tcgetpgrp = b.import_func("os", "tcgetpgrp", &[I32], &[I32]);
    let path_open = b.import_func(
        "wasi_snapshot_preview1",
        "path_open",
        &[I32, I32, I32, I32, I32, I64, I64, I32, I32],
        &[I32],
    );
    let fd_write = b.import_func(
        "wasi_snapshot_preview1",
        "fd_write",
        &[I32, I32, I32, I32],
        &[I32],
    );
    let fd_close = b.import_func("wasi_snapshot_preview1", "fd_close", &[I32], &[I32]);
    b.set_memory(2, None, Some("memory"));

    let (dev_tty_p, dev_tty_l) = b.add_data(b"/dev/tty");
    let (nl_p, nl_l) = b.add_data(b"\n");
    let (ok_p, ok_l) = b.add_data(b"leader-ok\n");
    let q_sid = b.add_data(
        json!([{ "ioctl": { "fd": 0, "request": TIOCGSID, "arg": 0 } }])
            .to_string()
            .as_bytes(),
    );
    let q_set = b.add_data(
        json!([{ "ioctl": { "fd": 0, "request": TIOCSCTTY, "arg": 0 } }])
            .to_string()
            .as_bytes(),
    );
    let q_drop = b.add_data(
        json!([{ "ioctl": { "fd": 0, "request": TIOCNOTTY, "arg": 0 } }])
            .to_string()
            .as_bytes(),
    );

    // Helper func: $json(ptr, len) -> calls os.sys, os.reply(4096), writes reply + "\n" to stdout.
    let mut jf = Expr::default();
    jf.local_get(0)
        .local_get(1)
        .call(os_sys)
        .local_set(2)
        .i32_const(4096)
        .call(os_reply)
        .store_const(16, 4096)
        .i32_const(20)
        .local_get(2)
        .i32_store()
        .i32_const(1)
        .i32_const(16)
        .i32_const(1)
        .i32_const(24)
        .call(fd_write)
        .assert_eq(0)
        .write_fd(fd_write, 1, nl_p, nl_l);
    let fn_json = b.add_func(&[I32, I32], &[], &[(1, I32)], jf, None);

    let call_q = |e: &mut Expr, (ptr, len): (i32, i32)| {
        e.i32_const(ptr).i32_const(len).call(fn_json);
    };

    let mut e = Expr::default();
    // Ignore SIGHUP (1, IGN=1)
    e.i32_const(1)
        .i32_const(1)
        .i32_const(0)
        .i32_const(0)
        .call(os_sigaction)
        .drop();
    // 0: TIOCGSID -> ok.sid > 1
    call_q(&mut e, q_sid);
    // 1: TIOCSCTTY -> ok {}
    call_q(&mut e, q_set);
    // 2: TIOCNOTTY -> ok {}
    call_q(&mut e, q_drop);
    // Assert detached: tcgetpgrp(0) == -59 (-ENOTTY) and open("/dev/tty") == 60 (ENXIO)
    e.i32_const(0).call(os_tcgetpgrp).assert_eq(-59);
    e.i32_const(3)
        .i32_const(1)
        .i32_const(dev_tty_p)
        .i32_const(dev_tty_l)
        .i32_const(0)
        .i64_const(2)
        .i64_const(0)
        .i32_const(0)
        .i32_const(32)
        .call(path_open)
        .assert_eq(60);
    // 3: TIOCGSID -> ENOTTY; 4: TIOCNOTTY -> ENOTTY
    call_q(&mut e, q_sid);
    call_q(&mut e, q_drop);
    // 5: TIOCSCTTY -> ok {} (reacquire!); 6: TIOCGSID -> same sid!
    call_q(&mut e, q_set);
    call_q(&mut e, q_sid);
    // Assert foreground pgid == getpgid(0)
    e.i32_const(0)
        .call(os_tcgetpgrp)
        .i32_const(0)
        .call(os_getpgid)
        .i32_eq()
        .assert_true();
    // Close fd 0 -> 7: TIOCGSID -> EBADF
    e.i32_const(0).call(fd_close).assert_eq(0);
    call_q(&mut e, q_sid);
    e.write_fd(fd_write, 1, ok_p, ok_l);

    b.add_func(&[], &[], &[], e, Some("_start"));
    b.emit()
}

/// Cross-Worker SCM_RIGHTS root sender (U-10): opens `secret1` (0600 CloudFs), passes fd over
/// `sock_path` via `SCM_RIGHTS`, then blocks reading the peer socket until SIGKILLed.
fn build_u10_sender_wasm(secret1: &str, sock_path: &str) -> Vec<u8> {
    let mut b = WasmBuilder::new(8192);
    let os_sys = b.import_func("os", "sys", &[I32, I32], &[I32]);
    let os_open = b.import_func("os", "open", &[I32, I32, I32, I32], &[I32]);
    let sock_socket = b.import_func("os", "sock_socket", &[I32, I32, I32, I32], &[I32]);
    let sock_bind = b.import_func("os", "sock_bind", &[I32, I32, I32], &[I32]);
    let sock_listen = b.import_func("os", "sock_listen", &[I32, I32], &[I32]);
    let sock_accept = b.import_func("os", "sock_accept", &[I32, I32, I32], &[I32]);
    let sock_sendmsg = b.import_func(
        "os",
        "sock_sendmsg",
        &[I32, I32, I32, I32, I32, I32, I32, I32, I32],
        &[I32],
    );
    let fd_write = b.import_func(
        "wasi_snapshot_preview1",
        "fd_write",
        &[I32, I32, I32, I32],
        &[I32],
    );
    let fd_read = b.import_func(
        "wasi_snapshot_preview1",
        "fd_read",
        &[I32, I32, I32, I32],
        &[I32],
    );
    b.set_memory(2, None, Some("memory"));

    let (sec1_p, sec1_l) = b.add_data(secret1.as_bytes());
    let (sock_p, sock_l) = b.add_data(sock_path.as_bytes());
    let chmod_json = json!([{ "chmod": { "path": sock_path, "mode": 0o666 } }]).to_string();
    let (chmod_p, chmod_l) = b.add_data(chmod_json.as_bytes());
    let (ready_p, ready_l) = b.add_data(b"U10_READY\n");
    let (fd_msg_p, fd_msg_l) = b.add_data(b"FD");

    // Locals: 0=$a(listener), 1=$b(accepted), 2=$c(secret_fd)
    let mut e = Expr::default();
    e.i32_const(sec1_p)
        .i32_const(sec1_l)
        .i32_const(0)
        .i32_const(0)
        .call(os_open)
        .local_set(2)
        .local_get(2)
        .i32_const(0)
        .i32_ge_s()
        .assert_true();
    e.i32_const(AF_UNIX)
        .i32_const(SOCK_STREAM)
        .i32_const(0)
        .i32_const(100)
        .call(sock_socket)
        .assert_eq(0)
        .i32_const(100)
        .i32_load()
        .local_set(0);
    e.local_get(0)
        .i32_const(sock_p)
        .i32_const(sock_l)
        .call(sock_bind)
        .assert_eq(0);
    e.i32_const(chmod_p).i32_const(chmod_l).call(os_sys).drop();
    e.local_get(0).i32_const(4).call(sock_listen).assert_eq(0);
    e.write_fd(fd_write, 1, ready_p, ready_l);
    e.local_get(0)
        .i32_const(0)
        .i32_const(104)
        .call(sock_accept)
        .assert_eq(0)
        .i32_const(104)
        .i32_load()
        .local_set(1);
    // Send [secret_fd] with payload "FD"
    e.i32_const(1024)
        .local_get(2)
        .i32_store()
        .local_get(1)
        .i32_const(fd_msg_p)
        .i32_const(fd_msg_l)
        .i32_const(1024)
        .i32_const(1)
        .i32_const(0)
        .i32_const(0)
        .i32_const(0)
        .i32_const(108)
        .call(sock_sendmsg)
        .assert_eq(0);
    // Block reading accepted socket until host SIGKILLs us
    e.store_const(16, 4096)
        .store_const(20, 16)
        .local_get(1)
        .i32_const(16)
        .i32_const(1)
        .i32_const(24)
        .call(fd_read)
        .drop();

    b.add_func(&[], &[], &[(3, I32)], e, Some("_start"));
    b.emit()
}

/// Cross-Worker SCM_RIGHTS guest receiver (U-10): receives attenuated CloudFs fd, reads `secret1`,
/// confirms `secret2` open fails `-EACCES`, waits for sender SIGKILL (EOF on socket), then
/// confirms seek/read/fstatfs on the attenuated fd (and its dup) fail `EACCES`!
fn build_u10_receiver_wasm(secret2: &str, sock_path: &str) -> Vec<u8> {
    let mut b = WasmBuilder::new(8192);
    let os_open = b.import_func("os", "open", &[I32, I32, I32, I32], &[I32]);
    let os_fstatfs = b.import_func("os", "fstatfs", &[I32, I32], &[I32]);
    let sock_socket = b.import_func("os", "sock_socket", &[I32, I32, I32, I32], &[I32]);
    let sock_connect = b.import_func("os", "sock_connect", &[I32, I32, I32], &[I32]);
    let sock_recvmsg = b.import_func(
        "os",
        "sock_recvmsg",
        &[I32, I32, I32, I32, I32, I32, I32, I32, I32, I32],
        &[I32],
    );
    let fd_write = b.import_func(
        "wasi_snapshot_preview1",
        "fd_write",
        &[I32, I32, I32, I32],
        &[I32],
    );
    let fd_read = b.import_func(
        "wasi_snapshot_preview1",
        "fd_read",
        &[I32, I32, I32, I32],
        &[I32],
    );
    let fd_seek = b.import_func(
        "wasi_snapshot_preview1",
        "fd_seek",
        &[I32, I64, I32, I32],
        &[I32],
    );
    let fd_close = b.import_func("wasi_snapshot_preview1", "fd_close", &[I32], &[I32]);
    let fd_dup = b.import_func("wasix_32v1", "fd_dup", &[I32, I32], &[I32]);
    b.set_memory(2, None, Some("memory"));

    let (sec2_p, sec2_l) = b.add_data(secret2.as_bytes());
    let (sock_p, sock_l) = b.add_data(sock_path.as_bytes());
    let (att_p, att_l) = b.add_data(b"ATTENUATED_OK\n");
    let (rev_p, rev_l) = b.add_data(b"REVOKED_OK\n");

    // Locals: 0=$a(sock), 1=$b(attenuated fd), 2=$d(dup fd)
    let mut e = Expr::default();
    e.i32_const(AF_UNIX)
        .i32_const(SOCK_STREAM)
        .i32_const(0)
        .i32_const(100)
        .call(sock_socket)
        .assert_eq(0)
        .i32_const(100)
        .i32_load()
        .local_set(0);
    e.local_get(0)
        .i32_const(sock_p)
        .i32_const(sock_l)
        .call(sock_connect)
        .assert_eq(0);
    e.local_get(0)
        .i32_const(4096)
        .i32_const(16)
        .i32_const(1024)
        .i32_const(4)
        .i32_const(104)
        .i32_const(120)
        .i32_const(0)
        .i32_const(108)
        .i32_const(112)
        .call(sock_recvmsg)
        .assert_eq(0);
    e.i32_const(104).i32_load().assert_eq(1);
    e.i32_const(1024).i32_load().local_set(1);

    // 1. Read "top-secret-cloud-data" (21 bytes) from attenuated fd $b
    e.store_const(16, 4200)
        .store_const(20, 21)
        .local_get(1)
        .i32_const(16)
        .i32_const(1)
        .i32_const(24)
        .call(fd_read)
        .assert_eq(0)
        .i32_const(24)
        .i32_load()
        .assert_eq(21)
        .i32_const(4200)
        .i32_load8_u()
        .assert_eq(b't' as i32)
        .i32_const(4220)
        .i32_load8_u()
        .assert_eq(b'a' as i32);

    // fstatfs on attenuated fd succeeds while sender is alive
    e.local_get(1)
        .i32_const(4600)
        .call(os_fstatfs)
        .assert_eq(0);

    // Dup attenuated fd, seek to 0, read again
    e.local_get(1)
        .i32_const(140)
        .call(fd_dup)
        .assert_eq(0)
        .i32_const(140)
        .i32_load()
        .local_set(2)
        .local_get(2)
        .i64_const(0)
        .i32_const(0)
        .i32_const(200)
        .call(fd_seek)
        .assert_eq(0)
        .store_const(16, 4300)
        .store_const(20, 21)
        .local_get(2)
        .i32_const(16)
        .i32_const(1)
        .i32_const(24)
        .call(fd_read)
        .assert_eq(0)
        .i32_const(24)
        .i32_load()
        .assert_eq(21)
        .i32_const(4300)
        .i32_load8_u()
        .assert_eq(b't' as i32);

    // 2. Direct open of sibling 0600 CloudFs secret2 MUST fail -EACCES (-2)
    e.i32_const(sec2_p)
        .i32_const(sec2_l)
        .i32_const(0)
        .i32_const(0)
        .call(os_open)
        .assert_eq(-WASI_EACCES);
    e.write_fd(fd_write, 1, att_p, att_l);

    // 3. Block until sender is SIGKILLed (EOF == 0 bytes on $a)
    e.store_const(16, 4096)
        .store_const(20, 16)
        .local_get(0)
        .i32_const(16)
        .i32_const(1)
        .i32_const(24)
        .call(fd_read)
        .assert_eq(0)
        .i32_const(24)
        .i32_load()
        .assert_eq(0);

    // 4. After sender SIGKILL, attenuated fd + dup MUST fail EACCES on seek/fstatfs/read!
    e.local_get(1)
        .i64_const(0)
        .i32_const(0)
        .i32_const(200)
        .call(fd_seek)
        .assert_eq(WASI_EACCES);
    e.local_get(1)
        .i32_const(4600)
        .call(os_fstatfs)
        .assert_eq(-WASI_EACCES);
    e.store_const(16, 4200)
        .store_const(20, 21)
        .local_get(1)
        .i32_const(16)
        .i32_const(1)
        .i32_const(24)
        .call(fd_read)
        .assert_eq(WASI_EACCES);
    e.local_get(2)
        .i32_const(16)
        .i32_const(1)
        .i32_const(24)
        .call(fd_read)
        .assert_eq(WASI_EACCES);

    e.local_get(2)
        .call(fd_close)
        .assert_eq(0)
        .local_get(1)
        .call(fd_close)
        .assert_eq(0)
        .local_get(0)
        .call(fd_close)
        .assert_eq(0)
        .write_fd(fd_write, 1, rev_p, rev_l);

    b.add_func(&[], &[], &[(3, I32)], e, Some("_start"));
    b.emit()
}

// ---------------------------------------------------------------------------
// External Rust OverlayRelay WebSocket Peer (used by Suite 1)
// ---------------------------------------------------------------------------

#[derive(Default)]
struct PeerState {
    l3_count: usize,
    signals: Vec<Value>,
    errors: Vec<Value>,
}

struct OverlayPeer {
    att: Value,
    client: HttpClient,
    instance_id: String,
    token: String,
    state: Arc<Mutex<PeerState>>,
    outbound: mpsc::Sender<String>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
    closed: bool,
}

impl OverlayPeer {
    fn start(
        ctx: &SuiteContext<'_>,
        username: &str,
        password: &str,
        register: bool,
        echo: bool,
    ) -> Result<Self> {
        let mut client = ctx.http_client()?;
        let origin = client.origin();
        if register {
            let reg = api_register_user(&mut client, username, password, false)?;
            ensure(
                reg.ok(),
                format!(
                    "register {username} failed HTTP {}: {}",
                    reg.status(),
                    reg.text()
                ),
            )?;
        }
        let login = api_login(&mut client, username, password)?;
        ensure(
            login.ok(),
            format!(
                "login {username} failed HTTP {}: {}",
                login.status(),
                login.text()
            ),
        )?;
        let cookie_hdr = client
            .cookie_header()
            .filter(|c| c.contains("os_session="))
            .ok_or_else(|| CdpError::Message(format!("{username} login missing os_session")))?;

        let inst = format!("inst-ov-{}", unique_suffix());
        let proof = hex_random(32);
        let attach_inst = client.post_json(
            "/api/service-auth",
            &[("Origin", &origin)],
            &json!({
                "attach_instance": {
                    "instance": { "instance": inst, "host": "ov-rust-peer" },
                    "host_proof": proof,
                }
            }),
        )?;
        ensure(
            attach_inst.status() == 200,
            format!("attach_instance failed: {}", attach_inst.text()),
        )?;

        let mint = client.post_json(
            "/api/service-auth",
            &[("Origin", &origin)],
            &json!({
                "mint_service_cred": {
                    "instance_id": inst,
                    "host_proof": proof,
                    "scope": overlay_scope(),
                }
            }),
        )?;
        ensure(
            mint.status() == 200,
            format!("mint_service_cred failed: {}", mint.text()),
        )?;
        let token = mint.json()?["cred"]["token"]
            .as_str()
            .ok_or_else(|| CdpError::Message("mint_service_cred missing token".into()))?
            .to_owned();

        let att_resp = client.post_json(
            "/api/overlay/attach",
            &[
                ("Origin", &origin),
                ("X-OS-Instance", &inst),
                ("X-Process-Token", &token),
            ],
            &json!({ "network": "default", "host_kind": "native" }),
        )?;
        ensure(
            att_resp.status() == 200,
            format!(
                "/api/overlay/attach HTTP {}: {}",
                att_resp.status(),
                att_resp.text()
            ),
        )?;
        let att = att_resp.json()?;
        let ws_raw = att["ws_url"]
            .as_str()
            .ok_or_else(|| CdpError::Message(format!("overlay attach missing ws_url: {att}")))?;
        let ws_url = if ws_raw.starts_with("ws://") || ws_raw.starts_with("wss://") {
            ws_raw.to_owned()
        } else if ws_raw.starts_with("http://") || ws_raw.starts_with("https://") {
            ws_raw
                .replacen("https://", "wss://", 1)
                .replacen("http://", "ws://", 1)
        } else {
            let ws_base = origin
                .replacen("https://", "wss://", 1)
                .replacen("http://", "ws://", 1);
            format!("{ws_base}/{}", ws_raw.trim_start_matches('/'))
        };

        let mut ws = WsClient::connect(
            &ws_url,
            &[
                ("Origin", &origin),
                ("Cookie", &cookie_hdr),
                ("X-OS-Instance", &inst),
                ("X-Process-Token", &token),
            ],
        )?;
        let identity = pqc_tunnel::IdentityKeypair::generate().map_err(|e| {
            CdpError::Message(format!("generate overlay ML-DSA-87 identity: {e}"))
        })?;
        let hello = abi::overlay::OverlayClientFrame::Hello {
            versions: vec![abi::overlay::OVERLAY_VERSION],
            ml_dsa_87_pk_b64: Some(pqc_tunnel::encode_base64url(identity.public_key())),
        };
        ws.send_text(&serde_json::to_string(&hello).unwrap())?;
        let welcome_deadline = Instant::now() + Duration::from_secs(10);
        let state = Arc::new(Mutex::new(PeerState::default()));
        let mut pre_welcome_frames: Vec<abi::overlay::OverlayServerFrame> = Vec::new();
        let (local_id, tenant, network, relay_session_nonce_b64, relay_session_nonce, initial_peers) = loop {
            let remaining = welcome_deadline.saturating_duration_since(Instant::now());
            ensure(!remaining.is_zero(), "timed out waiting for overlay welcome")?;
            match ws.recv_frame(remaining)? {
                WsFrame::Text(txt) => {
                    if let Ok(msg) = serde_json::from_str::<Value>(&txt) {
                        match msg["kind"].as_str() {
                            Some("signal") => state.lock().unwrap().signals.push(msg),
                            Some("error") => state.lock().unwrap().errors.push(msg),
                            _ => {}
                        }
                    }
                    if let Ok(frame) = serde_json::from_str::<abi::overlay::OverlayServerFrame>(&txt)
                    {
                        match frame {
                            abi::overlay::OverlayServerFrame::Welcome {
                                tenant,
                                network,
                                endpoint_id,
                                relay_session_nonce,
                                peers,
                                ..
                            } => {
                                let nonce_b64 = relay_session_nonce.ok_or_else(|| {
                                    CdpError::Message(
                                        "overlay welcome missing relay_session_nonce".into(),
                                    )
                                })?;
                                let nonce_bytes = pqc_tunnel::decode_base64url(&nonce_b64)
                                    .map_err(|e| {
                                        CdpError::Message(format!(
                                            "invalid overlay relay_session_nonce: {e}"
                                        ))
                                    })?;
                                break (
                                    endpoint_id,
                                    tenant,
                                    network,
                                    nonce_b64,
                                    nonce_bytes,
                                    peers,
                                );
                            }
                            other @ (abi::overlay::OverlayServerFrame::PeerJoined(_)
                            | abi::overlay::OverlayServerFrame::PeerLeft { .. }
                            | abi::overlay::OverlayServerFrame::Signal { .. }) => {
                                pre_welcome_frames.push(other);
                            }
                            _ => {}
                        }
                    }
                }
                WsFrame::Close { code, reason } => {
                    return Err(CdpError::Message(format!(
                        "overlay WS closed before welcome: {code:?} {reason}"
                    )));
                }
                _ => {}
            }
        };

        struct E2ePeerTunnel {
            peer_auth: pqc_tunnel::PeerAuth,
            include_local_pk: bool,
            prologue: Vec<u8>,
            initiator: Option<pqc_tunnel::TunnelInitiator>,
            responder: Option<pqc_tunnel::TunnelResponder>,
            session: Option<pqc_tunnel::TunnelSession>,
        }

        let (outbound, rx) = mpsc::channel::<String>();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let state_bg = Arc::clone(&state);
        let worker = thread::Builder::new()
            .name("e2e-overlay-peer".into())
            .spawn(move || {
                let send_signal = |ws: &mut WsClient, to: &str, kind: &str, data: &[u8]| -> bool {
                    let frame = abi::overlay::OverlayClientFrame::Signal {
                        to_endpoint_id: to.to_owned(),
                        payload: json!({
                            "type": kind,
                            "data": pqc_tunnel::encode_base64url(data),
                        }),
                    };
                    ws.send_text(&serde_json::to_string(&frame).unwrap()).is_ok()
                };

                let register_peer = |peers: &mut HashMap<String, E2ePeerTunnel>,
                                     ws: &mut WsClient,
                                     peer: abi::overlay::PeerInfo|
                 -> bool {
                    if peer.endpoint_id.is_empty() || peer.endpoint_id == local_id {
                        return true;
                    }
                    if let Some(ref peer_nonce) = peer.relay_session_nonce
                        && peer_nonce != &relay_session_nonce_b64
                    {
                        return true;
                    }
                    let Some(kid_hex) = peer.key_id_hex.as_deref() else {
                        return true;
                    };
                    let Ok(expected_kid) = pqc_tunnel::parse_key_id_hex(kid_hex) else {
                        return true;
                    };
                    let (peer_auth, include_local_pk) = if let Some(pk_b64) =
                        peer.ml_dsa_87_pk_b64.as_deref().filter(|s| !s.is_empty())
                    {
                        let Ok(pk) = pqc_tunnel::decode_base64url_bounded(
                            pk_b64,
                            abi::overlay::OVERLAY_ML_DSA_87_PUBLIC_KEY_LEN,
                        ) else {
                            return true;
                        };
                        if pk.len() != abi::overlay::OVERLAY_ML_DSA_87_PUBLIC_KEY_LEN
                            || pqc_tunnel::key_id(&pk) != expected_kid
                        {
                            return true;
                        }
                        (pqc_tunnel::PeerAuth::PinnedPublicKey(pk), false)
                    } else {
                        (pqc_tunnel::PeerAuth::PinnedKeyId(expected_kid), true)
                    };
                    let Ok(local_is_init) = pqc_tunnel::is_initiator(&local_id, &peer.endpoint_id)
                    else {
                        return true;
                    };
                    let (init_id, resp_id) = if local_is_init {
                        (local_id.as_str(), peer.endpoint_id.as_str())
                    } else {
                        (peer.endpoint_id.as_str(), local_id.as_str())
                    };
                    let channel_id = abi::overlay::overlay_channel_id(&tenant, &network);
                    let prologue = pqc_tunnel::build_prologue(
                        abi::overlay::OVERLAY_PROLOGUE_CHANNEL_KIND,
                        &channel_id,
                        &relay_session_nonce,
                        init_id,
                        resp_id,
                    );
                    let mut initiator = None;
                    if local_is_init {
                        let cfg = pqc_tunnel::TunnelConfig {
                            prologue: prologue.clone(),
                            mode: pqc_tunnel::FramingMode::Datagram,
                            peer_auth: peer_auth.clone(),
                            include_local_pk,
                            psk: None,
                        };
                        if let Ok((init, msg1)) = pqc_tunnel::TunnelInitiator::start(&identity, cfg)
                        {
                            if !send_signal(ws, &peer.endpoint_id, "pqc_hello", &msg1) {
                                return false;
                            }
                            initiator = Some(init);
                        }
                    }
                    if let Some(mut prev) = peers.remove(&peer.endpoint_id)
                        && let Some(ref mut sess) = prev.session
                    {
                        sess.close();
                    }
                    peers.insert(
                        peer.endpoint_id,
                        E2ePeerTunnel {
                            peer_auth,
                            include_local_pk,
                            prologue,
                            initiator,
                            responder: None,
                            session: None,
                        },
                    );
                    true
                };

                let mut peers: HashMap<String, E2ePeerTunnel> = HashMap::new();
                let mut nonce_cache =
                    pqc_tunnel::NonceReplayCache::new(pqc_tunnel::DEFAULT_NONCE_CACHE_CAPACITY);

                let handle_signal = |peers: &mut HashMap<String, E2ePeerTunnel>,
                                     nonce_cache: &mut pqc_tunnel::NonceReplayCache,
                                     ws: &mut WsClient,
                                     from_id: &str,
                                     payload: &Value|
                 -> bool {
                    let Some(kind) = payload.get("type").and_then(Value::as_str) else {
                        return true;
                    };
                    let Some(data_b64) = payload.get("data").and_then(Value::as_str) else {
                        return true;
                    };
                    match kind {
                        "pqc_hello" => {
                            if pqc_tunnel::is_initiator(from_id, &local_id) != Ok(true) {
                                return true;
                            }
                            let Ok(msg1) = pqc_tunnel::decode_base64url_bounded(
                                data_b64,
                                pqc_tunnel::CLIENT_HELLO_MAX_LEN,
                            ) else {
                                return true;
                            };
                            let Some(entry) = peers.get_mut(from_id) else {
                                return true;
                            };
                            let cfg = pqc_tunnel::TunnelConfig {
                                prologue: entry.prologue.clone(),
                                mode: pqc_tunnel::FramingMode::Datagram,
                                peer_auth: entry.peer_auth.clone(),
                                include_local_pk: entry.include_local_pk,
                                psk: None,
                            };
                            if let Ok((resp, msg2)) =
                                pqc_tunnel::TunnelResponder::accept(&identity, cfg, &msg1, nonce_cache)
                            {
                                if let Some(ref mut prev) = entry.session {
                                    prev.close();
                                }
                                entry.session = None;
                                entry.responder = Some(resp);
                                return send_signal(ws, from_id, "pqc_server_hello", &msg2);
                            }
                        }
                        "pqc_server_hello" => {
                            let Ok(msg2) = pqc_tunnel::decode_base64url_bounded(
                                data_b64,
                                pqc_tunnel::SERVER_HELLO_MAX_LEN,
                            ) else {
                                return true;
                            };
                            let Some(entry) = peers.get_mut(from_id) else {
                                return true;
                            };
                            let Some(init) = entry.initiator.take() else {
                                return true;
                            };
                            if let Ok((mut sess, cf)) = init.finish(&msg2) {
                                let _ = sess.take_client_finished();
                                if !send_signal(ws, from_id, "pqc_client_finished", &cf) {
                                    sess.close();
                                    return false;
                                }
                                entry.session = Some(sess);
                            }
                        }
                        "pqc_client_finished" => {
                            let Ok(cf) = pqc_tunnel::decode_base64url_bounded(
                                data_b64,
                                pqc_tunnel::CLIENT_FINISHED_LEN,
                            ) else {
                                return true;
                            };
                            let Some(entry) = peers.get_mut(from_id) else {
                                return true;
                            };
                            if let Some(ref mut resp) = entry.responder
                                && let Ok(sess) = resp.finish(&cf)
                            {
                                entry.responder = None;
                                entry.session = Some(sess);
                            }
                        }
                        _ => {}
                    }
                    true
                };

                let apply_server_frame = |peers: &mut HashMap<String, E2ePeerTunnel>,
                                          nonce_cache: &mut pqc_tunnel::NonceReplayCache,
                                          ws: &mut WsClient,
                                          frame: abi::overlay::OverlayServerFrame|
                 -> bool {
                    match frame {
                        abi::overlay::OverlayServerFrame::PeerJoined(peer) => {
                            register_peer(peers, ws, peer)
                        }
                        abi::overlay::OverlayServerFrame::PeerLeft { endpoint_id, .. } => {
                            if let Some(mut prev) = peers.remove(&endpoint_id)
                                && let Some(ref mut sess) = prev.session
                            {
                                sess.close();
                            }
                            true
                        }
                        abi::overlay::OverlayServerFrame::Signal {
                            from_endpoint_id,
                            payload,
                        } => handle_signal(peers, nonce_cache, ws, &from_endpoint_id, &payload),
                        _ => true,
                    }
                };

                for peer in initial_peers {
                    if !register_peer(&mut peers, &mut ws, peer) {
                        let _ = ws.close();
                        return;
                    }
                }
                for frame in pre_welcome_frames {
                    if !apply_server_frame(&mut peers, &mut nonce_cache, &mut ws, frame) {
                        let _ = ws.close();
                        return;
                    }
                }

                while !stop_bg.load(Ordering::Relaxed) {
                    while let Ok(text) = rx.try_recv() {
                        if ws.send_text(&text).is_err() {
                            return;
                        }
                    }
                    match ws.recv_frame(Duration::from_millis(50)) {
                        Ok(WsFrame::Text(txt)) => {
                            if let Ok(msg) = serde_json::from_str::<Value>(&txt) {
                                let mut st = state_bg.lock().unwrap();
                                match msg["kind"].as_str() {
                                    Some("signal") => st.signals.push(msg),
                                    Some("error") => st.errors.push(msg),
                                    _ => {}
                                }
                            }
                            if let Ok(frame) =
                                serde_json::from_str::<abi::overlay::OverlayServerFrame>(&txt)
                                && !apply_server_frame(&mut peers, &mut nonce_cache, &mut ws, frame)
                            {
                                break;
                            }
                        }
                        Ok(WsFrame::Binary(buf)) => {
                            let Ok(env) = abi::overlay::decode_overlay_pqc_envelope(&buf) else {
                                continue;
                            };
                            if env.dst_id != local_id {
                                continue;
                            }
                            let src_id = env.src_id.to_owned();
                            let Some(entry) = peers.get_mut(&src_id) else {
                                continue;
                            };
                            let pkt = if let Some(ref mut sess) = entry.session {
                                match sess.open(env.payload) {
                                    Ok(pqc_tunnel::ReceivedFrame::Data(pt)) => pt,
                                    Ok(pqc_tunnel::ReceivedFrame::RekeyResponse {
                                        response_frame,
                                        ..
                                    }) => {
                                        if let Ok(wire) = abi::overlay::encode_overlay_pqc_envelope(
                                            &local_id,
                                            &src_id,
                                            &response_frame,
                                        ) && ws.send_binary(&wire).is_err()
                                        {
                                            break;
                                        }
                                        continue;
                                    }
                                    Ok(
                                        pqc_tunnel::ReceivedFrame::RekeyCompleted { .. }
                                        | pqc_tunnel::ReceivedFrame::RekeyIgnored,
                                    ) => continue,
                                    Err(_) => {
                                        if !sess.is_established() {
                                            entry.session = None;
                                        }
                                        continue;
                                    }
                                }
                            } else if let Some(ref mut resp) = entry.responder
                                && env.payload.first() == Some(&pqc_tunnel::MSG_CLIENT_FINISHED)
                            {
                                match resp.open_after_client_finished(env.payload) {
                                    Ok((sess, pt)) => {
                                        entry.responder = None;
                                        entry.session = Some(sess);
                                        pt
                                    }
                                    Err(_) => continue,
                                }
                            } else {
                                continue;
                            };

                            state_bg.lock().unwrap().l3_count += 1;
                            if echo
                                && let Some(reply) = flip_echo_reply(&pkt)
                                && let Some(ref mut sess) = entry.session
                                && let Ok(ct) = sess.seal(&reply)
                                && let Ok(wire) = abi::overlay::encode_overlay_pqc_envelope(
                                    &local_id, &src_id, &ct,
                                )
                                && ws.send_binary(&wire).is_err()
                            {
                                break;
                            }
                        }
                        Ok(WsFrame::Close { .. }) => break,
                        Ok(_) => {}
                        Err(CdpError::Timeout(_)) => {}
                        Err(_) => break,
                    }
                }
                for (_, mut entry) in peers {
                    if let Some(ref mut sess) = entry.session {
                        sess.close();
                    }
                }
                let _ = ws.close();
            })?;

        Ok(Self {
            att,
            client,
            instance_id: inst,
            token,
            state,
            outbound,
            stop,
            worker: Some(worker),
            closed: false,
        })
    }

    fn send_json(&self, obj: &Value) -> Result<()> {
        self.outbound
            .send(obj.to_string())
            .map_err(|_| CdpError::Message("overlay peer WS worker disconnected".into()))
    }

    fn l3_count(&self) -> usize {
        self.state.lock().unwrap().l3_count
    }

    fn has_offer_from(&self, endpoint_id: &str) -> bool {
        self.state.lock().unwrap().signals.iter().any(|s| {
            s["from_endpoint_id"].as_str() == Some(endpoint_id)
                && s["payload"]["sdp"]["type"].as_str() == Some("offer")
        })
    }

    fn signal_count(&self) -> usize {
        self.state.lock().unwrap().signals.len()
    }

    fn error_count(&self) -> usize {
        self.state.lock().unwrap().errors.len()
    }

    fn has_error_since(&self, since: usize, errno: &str) -> bool {
        self.state
            .lock()
            .unwrap()
            .errors
            .iter()
            .skip(since)
            .any(|e| e["errno"].as_str() == Some(errno))
    }

    fn close_now(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.worker.take() {
            let _ = handle.join();
        }
        let origin = self.client.origin();
        let _ = self.client.post_json(
            "/api/overlay/detach",
            &[
                ("Origin", &origin),
                ("X-OS-Instance", &self.instance_id),
                ("X-Process-Token", &self.token),
            ],
            &json!({
                "endpoint_id": self.att["endpoint_id"],
                "lease_id": self.att["lease_id"],
                "network": "default",
            }),
        );
    }
}

impl Drop for OverlayPeer {
    fn drop(&mut self) {
        self.close_now();
    }
}

fn overlay_scope() -> Value {
    json!({
        "overlay": {
            "networks": ["default"],
            "max_interfaces": 4,
            "max_mtu": 1420,
            "max_bytes_per_sec": 10 * 1024 * 1024,
            "cni_ipam": false,
            "allowed_peer_cidrs": [],
        }
    })
}

// ===========================================================================
// Suite 1: svc-kubelet-overlay (KB-08 + NT-10 + OV-08a/08b/09)
// ===========================================================================

fn svc_kubelet_overlay(ctx: &SuiteContext<'_>) -> Result<()> {
    let page = ctx.page;
    let url = ctx.base_url;

    // 1. Fresh boot invariants: ZERO /api/cluster/*, /api/overlay/*, /api/net/*, /api/service-auth.
    page.clear_requests();
    page.navigate(&format!("{url}/"))?;
    wait_for_desktop_ready(page)?;
    page.wait_for(
        READY,
        POLL,
        "Boolean(window.os?.exec && window.os?.overlayDebugState && window.os?.cloudSignIn)",
    )?;

    // Wait for service supervisor: kubelet is disabled & inactive, netd is active.
    let kubelet_init = poll_until(READY, POLL, "service status kubelet", || {
        let out = run_service(page, &["status", "kubelet"], false)?;
        Ok((service_field(&out, "Unit") == Some("kubelet.service")).then_some(out))
    })?;
    ensure(
        service_field(&kubelet_init, "State")
            .is_some_and(|v| v.eq_ignore_ascii_case("inactive")),
        format!("expected kubelet inactive at boot, got: {kubelet_init}"),
    )?;
    ensure(
        service_field(&kubelet_init, "Enabled").is_some_and(|v| v.eq_ignore_ascii_case("no")),
        format!("expected kubelet disabled at boot, got: {kubelet_init}"),
    )?;

    poll_until(READY, POLL, "service status netd active", || {
        let out = run_service(page, &["status", "netd"], false)?;
        Ok(service_field(&out, "State")
            .is_some_and(|v| v.eq_ignore_ascii_case("active"))
            .then_some(()))
    })?;

    let forbidden_boot = |urls: &[String]| -> Vec<String> {
        urls.iter()
            .filter(|u| {
                let p = url_pathname(u);
                p.starts_with("/api/cluster/")
                    || p.starts_with("/api/overlay/")
                    || p.starts_with("/api/net/")
                    || p == "/api/service-auth"
            })
            .cloned()
            .collect()
    };
    let boot_leaks = forbidden_boot(&page.requested_urls());
    ensure(
        boot_leaks.is_empty(),
        format!("unexpected control-plane/network boot calls: {boot_leaks:?}"),
    )?;

    // 2. NT-10 netctl local status + SSRF & ungranted target default-deny with zero /api/net/* calls.
    let net_status = exec_cmd_ok(page, &["/usr/bin/netctl", "status", "--json"], ExecOpts::default())?;
    let parsed_net: Value = serde_json::from_str(net_status.stdout.trim())
        .map_err(|e| CdpError::Message(format!("invalid netctl status json: {e}")))?;
    ensure(
        parsed_net["version"] == 1 && parsed_net["ready"] == true,
        format!("unexpected netctl status: {parsed_net}"),
    )?;
    let imds = exec_cmd(page, &["/usr/bin/netctl", "connect", "169.254.169.254", "80"], ExecOpts::default())?;
    ensure(imds.status != 0, "netctl connect to IMDS must fail")?;
    let local_dev = exec_cmd(page, &["/usr/bin/netctl", "connect", "127.0.0.1", "8787"], ExecOpts::default())?;
    ensure(local_dev.status != 0, "netctl connect to loopback must fail")?;
    let denied_pub = exec_cmd(page, &["/usr/bin/netctl", "connect", "example.com", "80"], ExecOpts::default())?;
    ensure(denied_pub.status != 0, "netctl connect without scope must fail")?;

    // 3. OV-08a: unpriv homed user `tunctl info` EACCES on 0600 root:root `/dev/net/tun`,
    //    root `tunctl` without overlay scope fails closed, zero `/api/overlay/*` calls.
    let tun_user = format!("tunu{}", &unique_suffix()[..4]);
    let _ = crate::e2e::common::provision_homed_user(
        page,
        "/var/tmp/e2e-svc-homed.key",
        &tun_user,
        "tun-unpriv-pass-1",
        Some(60008),
        &[],
    )?;
    let unpriv_tun = exec_cmd(
        page,
        &[
            "/usr/bin/su",
            "-s",
            "/bin/sh",
            &tun_user,
            "-c",
            "/usr/bin/tunctl info",
        ],
        ExecOpts {
            sudo: true,
            ..ExecOpts::default()
        },
    )?;
    ensure(
        unpriv_tun.status != 0
            && (unpriv_tun.stderr.contains("EACCES")
                || unpriv_tun.stderr.to_ascii_lowercase().contains("permission denied")),
        format!("expected unpriv tunctl EACCES, got: {unpriv_tun:?}"),
    )?;
    let root_no_scope = exec_cmd(
        page,
        &["/usr/bin/tunctl", "info"],
        ExecOpts {
            sudo: true,
            ..ExecOpts::default()
        },
    )?;
    ensure(
        root_no_scope.status != 0,
        format!("expected root tunctl without overlay scope to fail, got: {root_no_scope:?}"),
    )?;
    let leaks_after_guards = forbidden_boot(&page.requested_urls());
    ensure(
        leaks_after_guards.is_empty(),
        format!("network calls leaked during netctl/tunctl refusal: {leaks_after_guards:?}"),
    )?;
    let no_mutating_hooks = page.evaluate(
        "typeof window.os.overlayWebRtcTest === 'undefined' && typeof window.os.overlaySendSignal === 'undefined'",
    )?;
    ensure(
        no_mutating_hooks == true,
        "mutating overlay test hooks must not be exposed on window.os",
    )?;

    if !ctx.is_wrangler {
        return no_exceptions(page);
    }

    let password = admin_password(ctx)?;

    // 4. KB-08: Live Wrangler kubelet bootstrap enrollment, OCI WASI task exec, reload persistence.
    {
        let mut admin = ctx.http_client()?;
        let origin = admin.origin();
        let login = ctx.login_root(&mut admin)?;
        ensure(
            login.ok(),
            format!("KB-08 admin login failed HTTP {}: {}", login.status(), login.text()),
        )?;

        let admin_inst = format!("inst-kb08-{}", unique_suffix());
        let admin_proof = hex_random(32);
        let svc_auth = |client: &mut HttpClient, body: Value| -> Result<Value> {
            let r = client.post_json("/api/service-auth", &[("Origin", &origin)], &body)?;
            ensure(
                r.status() == 200,
                format!("/api/service-auth HTTP {}: {}", r.status(), r.text()),
            )?;
            r.json()
        };

        svc_auth(
            &mut admin,
            json!({
                "attach_instance": {
                    "instance": { "instance": admin_inst, "host": "kb08-test" },
                    "host_proof": admin_proof,
                }
            }),
        )?;
        let full_scope = json!({
            "cluster_read": true, "cluster_write": true, "cluster_watch": true,
            "cluster_lease": true, "cluster_compact": true,
            "registry_pull": true, "registry_push": true,
            "volumes": true, "volumes_ro": false,
        });
        let admin_token = svc_auth(
            &mut admin,
            json!({
                "mint_service_cred": {
                    "instance_id": admin_inst,
                    "host_proof": admin_proof,
                    "scope": full_scope,
                }
            }),
        )?["cred"]["token"]
            .as_str()
            .ok_or_else(|| CdpError::Message("KB-08 missing admin token".into()))?
            .to_owned();

        let node_id = format!("node-kb08-{}", unique_suffix());
        let bt_token = svc_auth(
            &mut admin,
            json!({
                "mint_bootstrap_token": {
                    "instance_id": admin_inst,
                    "host_proof": admin_proof,
                    "node_id": node_id,
                    "cluster": "default",
                    "ttl_secs": 300,
                    "scope": full_scope,
                    "sudo": false,
                }
            }),
        )?["bootstrap_token"]["bootstrap_token"]
            .as_str()
            .ok_or_else(|| CdpError::Message("KB-08 missing bootstrap token".into()))?
            .to_owned();

        // Push minimal WASI pod OCI tar image to /v2/tasks/kb08:v1
        // Verify raw user password Basic auth is rejected (401), then mint a PAT for registry Basic auth.
        let mut oci = ctx.http_client()?;
        let raw_pw_basic = format!("Basic {}", STANDARD.encode(format!("root:{password}")));
        let raw_pw_resp = oci.get(
            &format!(
                "/v2/token?service=os-registry&scope={}",
                url_encode("repository:tasks/kb08:pull,push")
            ),
            &[("Origin", &origin), ("Authorization", &raw_pw_basic)],
        )?;
        ensure(
            raw_pw_resp.status() == 401,
            format!(
                "OCI /v2/token must reject raw password Basic auth with 401, got HTTP {}: {}",
                raw_pw_resp.status(),
                raw_pw_resp.text()
            ),
        )?;

        let pat_resp = admin.post_json(
            "/api/cloud/pats",
            &[("Origin", &origin)],
            &json!({
                "label": format!("kb08-oci-{}", unique_suffix()),
                "ttl_secs": 300,
                "scope": {
                    "registry_pull": true,
                    "registry_push": true,
                },
            }),
        )?;
        ensure(
            pat_resp.status() == 201,
            format!("PAT mint HTTP {}: {}", pat_resp.status(), pat_resp.text()),
        )?;
        let pat_token = pat_resp.json()?["token"]
            .as_str()
            .filter(|t| t.starts_with("os_pat_"))
            .ok_or_else(|| CdpError::Message("PAT mint missing os_pat_ token field".into()))?
            .to_owned();

        let basic = format!("Basic {}", STANDARD.encode(format!("root:{pat_token}")));
        let tok_resp = oci.get(
            &format!(
                "/v2/token?service=os-registry&scope={}",
                url_encode("repository:tasks/kb08:pull,push")
            ),
            &[("Origin", &origin), ("Authorization", &basic)],
        )?;
        ensure(
            tok_resp.status() == 200,
            format!("OCI token HTTP {}: {}", tok_resp.status(), tok_resp.text()),
        )?;
        let oci_bearer = tok_resp.json()?["token"]
            .as_str()
            .ok_or_else(|| CdpError::Message("OCI token missing token field".into()))?
            .to_owned();
        let auth_hdr = format!("Bearer {oci_bearer}");

        let put_blob = |client: &mut HttpClient, bytes: &[u8]| -> Result<String> {
            let dig = sha256_digest(bytes);
            let start = client.post_bytes(
                "/v2/tasks/kb08/blobs/uploads/",
                &[("Origin", &origin), ("Authorization", &auth_hdr)],
                &[],
            )?;
            ensure(
                start.status() == 202,
                format!("OCI blob upload start HTTP {}: {}", start.status(), start.text()),
            )?;
            let loc = start
                .header("location")
                .ok_or_else(|| CdpError::Message("OCI blob upload missing Location".into()))?;
            let sep = if loc.contains('?') { '&' } else { '?' };
            let put_url = format!("{loc}{sep}digest={}", url_encode(&dig));
            let finish = client.put_bytes(
                &put_url,
                &[
                    ("Origin", &origin),
                    ("Authorization", &auth_hdr),
                    ("Content-Type", "application/octet-stream"),
                ],
                bytes,
            )?;
            ensure(
                finish.status() == 201,
                format!("OCI blob upload finish HTTP {}: {}", finish.status(), finish.text()),
            )?;
            Ok(dig)
        };

        let wasm = build_kb08_summary_wasm();
        let tar = build_single_file_tar("usr/bin/hello.wasm", &wasm, 0o755);
        let layer_dig = put_blob(&mut oci, &tar)?;
        let cfg_bytes = serde_json::to_vec(&json!({
            "architecture": "wasm",
            "os": "wasip1",
            "rootfs": { "type": "layers", "diff_ids": [layer_dig] },
        }))
        .unwrap();
        let cfg_dig = put_blob(&mut oci, &cfg_bytes)?;
        let man_bytes = serde_json::to_vec(&json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": cfg_dig,
                "size": cfg_bytes.len(),
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": layer_dig,
                "size": tar.len(),
            }],
        }))
        .unwrap();
        let man_put = oci.put_bytes(
            "/v2/tasks/kb08/manifests/v1",
            &[
                ("Origin", &origin),
                ("Authorization", &auth_hdr),
                ("Content-Type", "application/vnd.oci.image.manifest.v1+json"),
            ],
            &man_bytes,
        )?;
        ensure(
            man_put.status() == 201,
            format!("OCI manifest put HTTP {}: {}", man_put.status(), man_put.text()),
        )?;
        let image_ref = format!("oci:tasks/kb08@{}", sha256_digest(&man_bytes));

        // Verify strict RO `/etc` refuses direct writes, then provision `/etc/kubelet/{config.json,bootstrap-token}`
        // via a dual-signed `confext` DDI merged live (`systemd-confext refresh`) so `@var` stays
        // persistent and `/var/lib/os/services/.enabled.json` survives reload cleanly.
        let ro_etc = exec_cmd(
            page,
            &["/usr/bin/mkdir", "/etc/kubelet"],
            ExecOpts {
                sudo: true,
                ..ExecOpts::default()
            },
        )?;
        ensure(
            ro_etc.status != 0,
            format!("expected EROFS creating /etc/kubelet on strict RO /etc, got {ro_etc:?}"),
        )?;

        let kubelet_pub_key = crate::e2e::common::enroll_local_publisher_pin_and_reboot(
            page,
            url,
            "/var/tmp/kubelet-cfg-pub.key",
            "e2e-kubelet-cfg-key",
            "org:personal-0",
        )?;
        page_mkdirp(page, "/var/tmp/kubelet-confext-src/etc/kubelet", 0o700, false)?;
        let cfg_json = json!({
            "control_plane_url": origin,
            "cluster": "default",
            "node_id": node_id,
            "lease_ttl_secs": 15,
        })
        .to_string();
        page_put(
            page,
            "/var/tmp/kubelet-confext-src/etc/kubelet/config.json",
            cfg_json.as_bytes(),
            0o600,
            true,
            false,
        )?;
        page_put(
            page,
            "/var/tmp/kubelet-confext-src/etc/kubelet/bootstrap-token",
            format!("{bt_token}\n").as_bytes(),
            0o600,
            true,
            false,
        )?;
        let _ = crate::e2e::common::build_signed_confext(
            page,
            "/var/tmp/kubelet-confext-src",
            "kubelet-cfg",
            "1.0.0",
            &kubelet_pub_key,
            None,
            false,
            None,
        )?;
        exec_cmd_ok(
            page,
            &["systemd-confext", "refresh", "--json"],
            ExecOpts {
                sudo: true,
                ..ExecOpts::default()
            },
        )?;

        let en_out = run_service(page, &["enable", "kubelet"], false)?;
        ensure(
            !en_out.to_ascii_lowercase().contains("error")
                && !en_out.to_ascii_lowercase().contains("failed"),
            format!("service enable kubelet failed: {en_out}"),
        )?;
        let start_out = run_service(page, &["start", "kubelet"], false)?;
        ensure(
            !start_out.to_ascii_lowercase().contains("error")
                && !start_out.to_ascii_lowercase().contains("failed"),
            format!("service start kubelet failed: {start_out}"),
        )?;

        let active_status = poll_until(Duration::from_secs(25), POLL, "kubelet active", || {
            let s = run_service(page, &["status", "kubelet"], false)?;
            Ok(service_field(&s, "State")
                .is_some_and(|v| v.eq_ignore_ascii_case("active"))
                .then_some(s))
        })?;
        ensure(
            service_field(&active_status, "Enabled")
                .is_some_and(|v| v.eq_ignore_ascii_case("yes")),
            format!("expected kubelet enabled: yes, got: {active_status}"),
        )?;

        let cluster_rpc = |client: &mut HttpClient, call: Value| -> Result<Value> {
            let r = client.post_json(
                "/api/cluster/rpc",
                &[
                    ("Origin", &origin),
                    ("X-OS-Instance", &admin_inst),
                    ("X-Process-Token", &admin_token),
                ],
                &json!({ "version": 1, "cluster": "default", "call": call }),
            )?;
            ensure(
                r.status() == 200,
                format!("/api/cluster/rpc HTTP {}: {}", r.status(), r.text()),
            )?;
            r.json()
        };

        // Verify browser node registered in ClusterState DO.
        poll_until(
            Duration::from_secs(25),
            Duration::from_millis(200),
            "browser node registered in ClusterState",
            || {
                let r = cluster_rpc(
                    &mut admin,
                    json!({
                        "op": "range",
                        "key": format!("/t/u0/nodes/{node_id}"),
                        "range_end": "exact",
                        "limit": 1,
                    }),
                )?;
                Ok((r["kvs"].as_array().is_some_and(|a| a.len() == 1)).then_some(()))
            },
        )?;

        // Submit OCI WASI workload pinned to this browser node & await fenced ResultRecord.
        let wid = format!("kb08-wl-{}", unique_suffix());
        let wl = json!({
            "workload_id": wid,
            "image_ref": image_ref,
            "labels": {
                "os.task/sdk_version": "1",
                "os.task/entrypoint": "/usr/bin/hello.wasm",
                "os.task/output_repo": "results/kb08",
                "os.task/timeout_secs": "60",
                "os.task/memory_max_bytes": (32 * 1024 * 1024).to_string(),
                "os.task/pids_max": "8",
                "os.task/required_node": node_id,
            },
            "desired_state": "pending",
            "current_attempt": 0,
            "created_at": unix_secs(),
        });
        let wl_b64 = STANDARD.encode(serde_json::to_vec(&wl).unwrap());
        let admit = cluster_rpc(
            &mut admin,
            json!({
                "op": "txn",
                "compare": [{ "key": format!("/t/u0/workloads/{wid}"), "op": "equal", "target": { "version": 0 } }],
                "success": [{
                    "op": "put",
                    "key": format!("/t/u0/workloads/{wid}"),
                    "value_b64": wl_b64,
                    "lease_id": 0,
                    "prev_kv": false,
                }],
                "failure": [],
            }),
        )?;
        ensure(
            admit["succeeded"] == true,
            format!("workload admit txn failed: {admit}"),
        )?;

        let result_rec = poll_until(
            Duration::from_secs(30),
            Duration::from_millis(200),
            "kubelet ResultRecord",
            || {
                let r = cluster_rpc(
                    &mut admin,
                    json!({
                        "op": "range",
                        "key": format!("/t/u0/results/{wid}"),
                        "range_end": "exact",
                        "limit": 1,
                    }),
                )?;
                if let Some(b64) = r["kvs"]
                    .as_array()
                    .and_then(|a| a.first())
                    .and_then(|kv| kv["value_b64"].as_str())
                {
                    let raw = STANDARD
                        .decode(b64)
                        .map_err(|e| CdpError::Message(format!("decode result_b64: {e}")))?;
                    let rec: Value = serde_json::from_slice(&raw)
                        .map_err(|e| CdpError::Message(format!("parse ResultRecord: {e}")))?;
                    return Ok(Some(rec));
                }
                Ok(None)
            },
        )?;
        ensure(
            result_rec["exit_code"] == 0
                && result_rec["node_id"] == node_id
                && result_rec["summary"] == "browser-kb08-ok",
            format!("unexpected kubelet ResultRecord: {result_rec}"),
        )?;

        // Non-volatile reload -> ephemeral `/etc/kubelet` vanishes while `kubelet.service` stays
        // enabled via `/var/lib/os/services/.enabled.json` (never `/etc/services/.enabled.json`).
        let var_enabled_pre = exec_cmd_ok(
            page,
            &["/usr/bin/cat", "/var/lib/os/services/.enabled.json"],
            ExecOpts::default(),
        )?;
        ensure(
            var_enabled_pre.stdout.contains("kubelet"),
            format!("expected kubelet in /var/lib/os/services/.enabled.json: {}", var_enabled_pre.stdout),
        )?;
        ensure(
            exec_cmd(page, &["/usr/bin/stat", "/etc/services/.enabled.json"], ExecOpts::default())?.status != 0,
            "/etc/services/.enabled.json must not exist under Amutable RO /etc",
        )?;

        page.evaluate_async("window.os.closeCleanRoot()")?;
        page.navigate(&format!("{url}/"))?;
        wait_for_desktop_ready(page)?;
        let reloaded = poll_until(READY, POLL, "kubelet status after reload", || {
            let s = run_service(page, &["status", "kubelet"], false)?;
            Ok((service_field(&s, "Unit") == Some("kubelet.service")).then_some(s))
        })?;
        ensure(
            service_field(&reloaded, "Enabled").is_some_and(|v| v.eq_ignore_ascii_case("yes")),
            format!("kubelet did not persist Enabled: yes across reload: {reloaded}"),
        )?;

        // Clean up kubelet opt-in state and signed confext image.
        let _ = run_service(page, &["stop", "kubelet"], false)?;
        let _ = run_service(page, &["disable", "kubelet"], false)?;
        let _ = exec_cmd(
            page,
            &["systemd-confext", "unmerge", "--json"],
            ExecOpts {
                sudo: true,
                ..ExecOpts::default()
            },
        );
        let _ = exec_cmd(
            page,
            &["importctl", "remove", "kubelet-cfg", "--class=confext", "--all", "--json"],
            ExecOpts {
                sudo: true,
                ..ExecOpts::default()
            },
        );
        let final_st = run_service(page, &["status", "kubelet"], false)?;
        ensure(
            service_field(&final_st, "Enabled").is_some_and(|v| v.eq_ignore_ascii_case("no")),
            format!("kubelet disable cleanup failed: {final_st}"),
        )?;
        no_exceptions(page)?;
    }

    // 5. OV-08b & OV-09: Live OverlayRelay DO + external Rust WsClient peers + WebRTC DataChannel.
    {
        let ov_ctx = ctx.browser.new_context()?;
        let ov_page = ov_ctx.new_page()?;
        ov_page.navigate(&format!("{url}/"))?;
        ov_page.wait_for(
            READY,
            POLL,
            "Boolean(window.os?.cloudSignIn && window.os?.overlayDebugState && window.os?.exec)",
        )?;

        ctx.ensure_root_bootstrapped()?;
        let sign_in = cloud_sign_in(&ov_page, "root", &password, Some(overlay_scope()))?;
        ensure(
            sign_in["signed_in"] == true,
            format!("overlay cloudSignIn failed: {sign_in}"),
        )?;

        let mut peer_a = OverlayPeer::start(ctx, "root", &password, false, true)?;
        let tenant_b_user = format!("ov08b_{}", unique_suffix());
        let tenant_b_pass = format!("Pass-{}", hex_random(8));
        let mut peer_b =
            OverlayPeer::start(ctx, &tenant_b_user, &tenant_b_pass, true, false)?;

        let ov_res = (|| -> Result<()> {
            let peer_a_ip = peer_a.att["ip"]
                .as_str()
                .ok_or_else(|| CdpError::Message(format!("peer A missing ip: {}", peer_a.att)))?
                .to_owned();
            let peer_a_gw = peer_a.att["gateway"]
                .as_str()
                .ok_or_else(|| CdpError::Message(format!("peer A missing gw: {}", peer_a.att)))?
                .to_owned();
            let peer_b_ip = peer_b.att["ip"]
                .as_str()
                .ok_or_else(|| CdpError::Message(format!("peer B missing ip: {}", peer_b.att)))?
                .to_owned();
            let peer_b_ep = peer_b.att["endpoint_id"]
                .as_str()
                .ok_or_else(|| CdpError::Message(format!("peer B missing ep: {}", peer_b.att)))?
                .to_owned();

            ensure(
                peer_a.att["tenant"] == "u0"
                    && peer_b.att["tenant"] != peer_a.att["tenant"]
                    && peer_b.att["cidr"] != peer_a.att["cidr"],
                format!(
                    "expected isolated tenants/CIDRs: A={} B={}",
                    peer_a.att, peer_b.att
                ),
            )?;

            // Browser -> Peer A L3 ICMP Echo roundtrip via /dev/net/tun + OverlayRelay.
            let icmp_probe = exec_cmd_ok(
                &ov_page,
                &[
                    "/usr/bin/tunctl",
                    "probe",
                    "--dst",
                    &peer_a_ip,
                    "--proto",
                    "icmp",
                    "--payload",
                    "ov08-icmp-ok",
                    "--json",
                ],
                ExecOpts {
                    sudo: true,
                    ..ExecOpts::default()
                },
            )?;
            let icmp_json: Value = serde_json::from_str(icmp_probe.stdout.trim())
                .map_err(|e| CdpError::Message(format!("parse ICMP probe json: {e}")))?;
            ensure(
                icmp_json["reply_src"] == peer_a_ip && icmp_json["reply_payload"] == "ov08-icmp-ok",
                format!("unexpected ICMP probe reply: {icmp_json}"),
            )?;

            // Browser -> Peer A L3 UDP roundtrip.
            let udp_probe = exec_cmd_ok(
                &ov_page,
                &[
                    "/usr/bin/tunctl",
                    "probe",
                    "--dst",
                    &peer_a_ip,
                    "--proto",
                    "udp",
                    "--port",
                    "5555",
                    "--payload",
                    "ov08-udp-ok",
                    "--json",
                ],
                ExecOpts {
                    sudo: true,
                    ..ExecOpts::default()
                },
            )?;
            let udp_json: Value = serde_json::from_str(udp_probe.stdout.trim())
                .map_err(|e| CdpError::Message(format!("parse UDP probe json: {e}")))?;
            ensure(
                udp_json["reply_src"] == peer_a_ip && udp_json["reply_payload"] == "ov08-udp-ok",
                format!("unexpected UDP probe reply: {udp_json}"),
            )?;

            // Anti-spoofing: forging gateway src IP drops locally & never reaches Peer A.
            let count_before_spoof = peer_a.l3_count();
            let spoof = exec_cmd_ok(
                &ov_page,
                &[
                    "/usr/bin/tunctl",
                    "spoof",
                    "--src",
                    &peer_a_gw,
                    "--dst",
                    &peer_a_ip,
                    "--json",
                ],
                ExecOpts {
                    sudo: true,
                    ..ExecOpts::default()
                },
            )?;
            let spoof_json: Value = serde_json::from_str(spoof.stdout.trim())
                .map_err(|e| CdpError::Message(format!("parse spoof json: {e}")))?;
            ensure(
                spoof_json["stats"]["tx_dropped_spoofed_src"]
                    .as_u64()
                    .unwrap_or(0)
                    >= 1,
                format!("expected spoof drop >= 1: {spoof_json}"),
            )?;
            thread::sleep(Duration::from_millis(200));
            ensure(
                peer_a.l3_count() == count_before_spoof,
                "spoofed L3 packet leaked to Peer A",
            )?;

            // Cross-tenant packet denial: browser (u0) -> Tenant B dropped; Peer B gets 0.
            let cross = exec_cmd_ok(
                &ov_page,
                &[
                    "/usr/bin/tunctl",
                    "send",
                    "--dst",
                    &peer_b_ip,
                    "--count",
                    "2",
                    "--json",
                ],
                ExecOpts {
                    sudo: true,
                    ..ExecOpts::default()
                },
            )?;
            let cross_json: Value = serde_json::from_str(cross.stdout.trim())
                .map_err(|e| CdpError::Message(format!("parse cross json: {e}")))?;
            ensure(
                cross_json["stats"]["tx_dropped_cross_tenant"]
                    .as_u64()
                    .unwrap_or(0)
                    >= 2,
                format!("expected cross-tenant drop >= 2: {cross_json}"),
            )?;
            thread::sleep(Duration::from_millis(250));
            ensure(peer_b.l3_count() == 0, "cross-tenant packet leaked to Peer B")?;

            // Clean IPAM lease release after tunctl closes /dev/net/tun.
            let dbg = ov_page.evaluate("window.os.overlayDebugState()")?;
            ensure(
                dbg["activeCount"] == 0,
                format!("expected activeCount 0 after close: {dbg}"),
            )?;

            // OV-09: Hold TUN open -> organic unordered unreliable WebRTC DataChannel SDP offer!
            ov_page.evaluate(
                r#"(() => {
                    window.__ovHoldResult = null;
                    window.__ovHold = window.os.exec([['/usr/bin/tunctl', 'hold', '--duration-ms', '4000']], {
                        stdin: '',
                        sudo: true,
                    }).then(
                        r => { window.__ovHoldResult = r; return r; },
                        e => { window.__ovHoldResult = { status: -1, error: String(e) }; }
                    );
                })()"#,
            )?;

            let active_ep = poll_until(
                Duration::from_secs(12),
                POLL,
                "WebRTC DataChannel os-overlay-l3 config",
                || {
                    let dbg = ov_page.evaluate("window.os.overlayDebugState()")?;
                    if let Some(ep) = dbg["endpoints"].as_array().and_then(|a| a.first())
                        && ep["dcConfig"]["label"] == "os-overlay-l3"
                    {
                        return Ok(Some(ep.clone()));
                    }
                    Ok(None)
                },
            )?;
            ensure(
                active_ep["dcConfig"]["ordered"] == false
                    && active_ep["dcConfig"]["maxRetransmits"] == 0
                    && active_ep["fallbackToWs"] == true
                    && active_ep["webrtcAttempts"].as_u64().unwrap_or(0) >= 1,
                format!("unexpected WebRTC DataChannel config: {active_ep}"),
            )?;

            let browser_ep_id = active_ep["endpoint_id"]
                .as_str()
                .ok_or_else(|| CdpError::Message(format!("missing browser endpoint_id: {active_ep}")))?;
            poll_until(
                Duration::from_secs(8),
                Duration::from_millis(50),
                "Peer A receiving WebRTC SDP offer signal",
                || Ok(peer_a.has_offer_from(browser_ep_id).then_some(())),
            )?;

            // Cross-tenant WebRTC signaling to Tenant B Peer B MUST be rejected (EACCES).
            let errs_before = peer_a.error_count();
            peer_a.send_json(&json!({
                "kind": "signal",
                "to_endpoint_id": peer_b_ep,
                "payload": { "type": "offer", "sdp": "cross-tenant-blocked" },
            }))?;
            poll_until(
                Duration::from_secs(6),
                Duration::from_millis(50),
                "cross-tenant signal EACCES",
                || Ok(peer_a.has_error_since(errs_before, "EACCES").then_some(())),
            )?;
            thread::sleep(Duration::from_millis(150));
            ensure(
                peer_b.signal_count() == 0,
                "cross-tenant signal leaked to Peer B",
            )?;

            // Wait for tunctl hold to exit cleanly and confirm teardown.
            ov_page.wait_for(
                Duration::from_secs(15),
                POLL,
                "window.__ovHoldResult !== null",
            )?;
            let hold_status = ov_page.evaluate("window.__ovHoldResult.status")?;
            ensure(
                hold_status == 0,
                format!("tunctl hold failed with status {hold_status}"),
            )?;
            ov_page.wait_for(
                Duration::from_secs(12),
                POLL,
                "window.os.overlayDebugState().then(s => s?.activeCount === 0)",
            )?;
            no_exceptions(&ov_page)
        })();

        peer_a.close_now();
        peer_b.close_now();
        let _ = cloud_sign_out(&ov_page);
        ov_res?;
    }

    Ok(())
}

// ===========================================================================
// Suite 2: svc-lifecycle-policies
// ===========================================================================

fn start_bg_tty_script(page: &Page<'_>, key: &str, script: &str) -> Result<()> {
    page.evaluate(&format!(
        r#"(() => {{
            const run = window[{key}] = {{ output: '' }};
            run.done = window.os.exec([['sh', '-c', {script}]], {{
                stdin: '',
                tty: true,
                onJob: job => {{ run.job = job; }},
                onOutput: (_fd, text) => {{ run.output += text; }},
            }}).then(
                result => {{ run.result = result; }},
                error => {{ run.error = String(error); }}
            );
        }})()"#,
        key = json!(key),
        script = json!(script),
    ))?;
    Ok(())
}

fn svc_lifecycle_policies(ctx: &SuiteContext<'_>) -> Result<()> {
    let url = ctx.base_url;

    // 1. Two-tab endLoginSession (instance isolation + account switch preserves workloads).
    {
        let page = ctx.page;
        page.navigate(&format!("{url}/"))?;
        wait_for_desktop_ready(page)?;
        page.wait_for(
            READY,
            POLL,
            "Boolean(window.os?.loginSession) && window.os.loginSession().then(s => s?.connected === true)",
        )?;
        switch_local_user(page, "root", "", true)?;
        // Phase 4 root-only bootstrap has no pre-baked `user:1000`; provision a real unprivileged
        // `homed` user (`svcuser`, uid 60001) to exercise cross-UID account switching.
        let svc_sudo = ExecOpts {
            sudo: true,
            ..ExecOpts::default()
        };
        exec_cmd_ok(
            page,
            &[
                "homectl",
                "keygen",
                "--out",
                "/var/tmp/svc-homed.key",
                "--label",
                "svc-lifecycle-e2e",
                "--force",
                "--json",
            ],
            svc_sudo.clone(),
        )?;
        exec_cmd_ok(
            page,
            &[
                "homectl",
                "enroll-signer",
                "/var/tmp/svc-homed.key.pub.json",
                "--json",
            ],
            svc_sudo.clone(),
        )?;
        let svc_pass = format!("svc-homed-{}", unique_suffix());
        let svc_pw_opts = ExecOpts {
            sudo: true,
            stdin: &svc_pass,
            ..ExecOpts::default()
        };
        exec_cmd_ok(
            page,
            &[
                "homectl",
                "create",
                "svcuser",
                "--storage=luks2",
                "--uid",
                "60001",
                "--image-size-mib",
                "8",
                "--signer-key",
                "/var/tmp/svc-homed.key",
                "--password-stdin",
                "--pbkdf-memory",
                "47104",
                "--pbkdf-force-iterations",
                "1",
                "--pbkdf-parallel",
                "1",
                "--json",
            ],
            svc_pw_opts.clone(),
        )?;
        exec_cmd_ok(
            page,
            &["homectl", "activate", "svcuser", "--password-stdin", "--json"],
            svc_pw_opts,
        )?;
        start_bg_tty_script(page, "older", "echo OLD-READY; sleep 120")?;
        page.wait_for(
            Duration::from_secs(20),
            POLL,
            "(window.older?.output || '').includes('OLD-READY')",
        )?;
        switch_local_user(page, "svcuser", &svc_pass, false)?;
        page.wait_for(
            Duration::from_secs(15),
            POLL,
            "window.os.loginSession().then(s => s?.session?.uid === 60001)",
        )?;

        let second = ctx.context.new_page()?;
        let two_tab_res = (|| -> Result<()> {
            second.navigate(&format!("{url}/"))?;
            second.wait_for(
                READY,
                POLL,
                "Boolean(window.os?.loginSession) && window.os.loginSession().then(s => s?.connected === true)",
            )?;
            let trap_script =
                "trap 'echo CLEAN; exit 0' HUP TERM; echo READY; while :; do sleep 1; done";
            start_bg_tty_script(page, "first", trap_script)?;
            start_bg_tty_script(&second, "second", trap_script)?;
            page.wait_for(
                Duration::from_secs(20),
                POLL,
                "(window.first?.output || '').includes('READY')",
            )?;
            second.wait_for(
                Duration::from_secs(20),
                POLL,
                "(window.second?.output || '').includes('READY')",
            )?;

            let current_session = second.evaluate_async("window.os.loginSession().then(s => s.session)")?;
            second.evaluate_async(&format!("window.os.endLoginSession({current_session})"))?;
            second.wait_for(
                Duration::from_secs(20),
                POLL,
                "(window.second?.output || '').includes('CLEAN')",
            )?;
            second.wait_for(
                Duration::from_secs(20),
                POLL,
                "window.os.loginSession().then(s => s?.session?.shutdown?.complete === true)",
            )?;

            // Tab 1's workloads MUST remain running untouched!
            let tab1_untouched = page.evaluate(
                "window.first.result === undefined && window.older.result === undefined",
            )?;
            ensure(
                tab1_untouched == true,
                "ending Tab 2 login session unexpectedly stopped Tab 1 workloads",
            )?;

            // Restart Tab 2 login scope and verify fresh command executes.
            second.evaluate_async(&format!("window.os.restartLoginSession({current_session})"))?;
            start_bg_tty_script(&second, "replacement", "echo NEW-SCOPE")?;
            second.wait_for(
                Duration::from_secs(20),
                POLL,
                "(window.replacement?.output || '').includes('NEW-SCOPE')",
            )?;
            no_exceptions(&second)
        })();
        let _ = page.evaluate("window.older?.job?.signal(9); window.first?.job?.signal(9);");
        drop(second);
        two_tab_res?;
        no_exceptions(page)?;
    }

    // 2. Orphaned setsid + reexec descendant live /api/fs credential revocation (live Wrangler).
    if ctx.is_wrangler {
        ctx.ensure_root_bootstrapped()?;
        let password = admin_password(ctx)?;
        let orphan_ctx = ctx.browser.new_context()?;
        let opage = orphan_ctx.new_page()?;
        opage.navigate(&format!("{url}/login"))?;
        opage.wait_for(READY, POLL, "document.readyState === 'complete'")?;
        // Sign in inside browser context via PQC challenge auth so os_session cookie is held by client-kernel.js.
        let login_res = browser_cloud_login(&opage, "root", &password)?;
        ensure(
            login_res["ok"] == true,
            "orphan test cloud-auth login failed",
        )?;

        let mut orphan_http = ctx.http_client()?;
        ensure(ctx.login_root(&mut orphan_http)?.ok(), "orphan root http login failed")?;
        let orphan_slug = format!("orp-{}", unique_suffix());
        let orphan_claim = api_create_personal_cloudfs_claim(
            &mut orphan_http,
            &orphan_slug[..orphan_slug.len().min(20)],
        )?;
        let orphan_sr = orphan_claim.sysroot_id.clone();
        let orphan_gen = orphan_claim.gen_string();

        // Attach a dedicated client-kernel worker and run setsid + reexec + scope-end revocation.
        let result = opage.evaluate_async(&format!(
            r#"(async () => {{
                const claimHdrs = {{ 'X-OS-Sysroot': {orphan_sr}, 'X-OS-Sysroot-Generation': {orphan_gen} }};
                const worker = new Worker('/client-kernel.js');
                const pending = new Map();
                let next = 0;
                worker.onmessage = ({{ data }}) => {{
                    if (data?.id != null && pending.has(data.id)) {{
                        pending.get(data.id)(data);
                        pending.delete(data.id);
                    }}
                }};
                const kc = (type, args = {{}}) => new Promise(resolve => {{
                    const id = ++next;
                    pending.set(id, resolve);
                    worker.postMessage({{ v: 2, id, type, args }});
                }});
                const kv = async (type, args = {{}}) => {{
                    const r = await kc(type, args);
                    if (r.err) throw new Error(type + ': ' + JSON.stringify(r.err));
                    return r.ok;
                }};
                const fsConnect = async (token, instanceId) => {{
                    const r = await fetch('/api/fs', {{
                        method: 'POST',
                        headers: {{ 'Content-Type': 'application/json', 'X-OS-Instance': instanceId, ...claimHdrs }},
                        body: JSON.stringify({{ version: 2, credential: token, session: null, call: 'connect' }}),
                    }});
                    return r.json();
                }};
                try {{
                    await kv('init');
                    await kv('cloud_sign_in', {{
                        cloudUser: 'root', cloudUid: 0, cloudGid: 0, cloudGroups: [0],
                        scope: {{ cloud_fs: true, devices: [], containers: false, relay: false }},
                    }});
                    const instanceId = await kv('instance_id');
                    const parent = await kv('exec', {{
                        path: '/usr/bin/sleep', argv: ['sleep', '60'], cwd: '/', env: [], remote: true,
                    }});
                    const child = await kv('fork', {{ pid: parent.pid }});
                    await kv('process_call', {{ pid: child.pid, call: 'setsid' }});
                    const replaced = await kv('reexec', {{
                        pid: child.pid, path: '/usr/bin/sleep', argv: ['sleep', '60'], cwd: '/', env: [],
                    }});
                    await kc('exit', {{ pid: parent.pid, status: 0 }});
                    await kc('wait', {{ pid: parent.pid }});

                    const before = await fsConnect(replaced.token, instanceId);
                    if (before.session) {{
                        await fetch('/api/fs', {{
                            method: 'POST',
                            headers: {{ 'Content-Type': 'application/json', 'X-OS-Instance': instanceId, ...claimHdrs }},
                            body: JSON.stringify({{
                                version: 2, credential: replaced.token, session: before.session, call: 'disconnect',
                            }}),
                        }});
                    }}
                    const session = await kv('login_session_action', {{ action: {{ op: 'inspect' }} }});
                    const ended = await kv('login_session_action', {{ action: {{ op: 'end', session: session.id }} }});
                    const after = await fsConnect(replaced.token, instanceId);
                    await kc('exit', {{ pid: replaced.pid, status: 0 }});
                    await kc('wait', {{ pid: replaced.pid }});
                    const finalInspect = await kv('login_session_action', {{ action: {{ op: 'inspect' }} }});
                    return {{
                        tokenHex: /^[0-9a-f]{{64}}$/.test(replaced.token || ''),
                        beforeSession: Boolean(before.session),
                        endedComplete: ended.shutdown?.complete,
                        afterErrno: after.errno || null,
                        finalComplete: finalInspect.shutdown?.complete,
                    }};
                }} finally {{
                    worker.terminate();
                }}
            }})()"#,
            orphan_sr = json!(orphan_sr),
            orphan_gen = json!(orphan_gen),
        ));
        let _ = api_delete_cloudfs_claim(&mut orphan_http, &orphan_claim);
        let result = result?;
        ensure(
            result["tokenHex"] == true
                && result["beforeSession"] == true
                && result["endedComplete"] == false
                && matches!(result["afterErrno"].as_str(), Some("EACCES" | "EPERM"))
                && result["finalComplete"] == true,
            format!("orphaned setsid revocation check failed: {result}"),
        )?;
        no_exceptions(&opage)?;
    }

    // 3. `/login` root-only `Restart Machine` control (non-root & Cloud-root-only hidden;
    //    local root exposes `Restart Machine` and performs real Machine boot rollover).
    if ctx.is_wrangler {
        ctx.ensure_root_bootstrapped()?;
        let password = admin_password(ctx)?;
        let login_ctx = ctx.browser.new_context()?;
        let lpage = login_ctx.new_page()?;
        lpage.navigate(&format!("{url}/login"))?;
        let has_btn = |label: &str| {
            format!(
                r#"[...document.querySelectorAll('button')].some(b => (b.innerText || b.textContent || '').trim() === {} && !b.disabled)"#,
                json!(label)
            )
        };
        let count_btn = |label: &str| {
            format!(
                r#"[...document.querySelectorAll('button')].filter(b => (b.innerText || b.textContent || '').trim() === {}).length"#,
                json!(label)
            )
        };
        lpage.wait_for(READY, POLL, &has_btn("Continue offline (local)"))?;
        ensure(
            lpage.evaluate(&count_btn("Restart Machine"))? == 0,
            "Restart Machine must not be shown to non-root local user",
        )?;

        // Sign in to Cloud as root via PQC challenge auth and reload /login -> Continue with Cloud (root) enabled,
        // yet Restart Machine stays absent because Cloud root alone is NOT local root!
        let cloud_res = browser_cloud_login(&lpage, "root", &password)?;
        ensure(cloud_res["ok"] == true, "/login cloud root sign-in failed")?;
        lpage.reload()?;
        lpage.wait_for(READY, POLL, &has_btn("Continue with Cloud (root)"))?;
        ensure(
            lpage.evaluate(&count_btn("Restart Machine"))? == 0,
            "Restart Machine must remain absent for Cloud root when local user is unprivileged",
        )?;

        // Configure local boot profile default_user = 'root' in IndexedDB `os-boot-profile-v1`,
        // reload /login, inspect Session controls via End session (boots local root kernel),
        // then verify Restart Machine appears & performs real Machine boot rollover!
        lpage.evaluate_async(
            r#"(async () => {
                const db = await new Promise((resolve, reject) => {
                    const req = indexedDB.open('os-boot-profile-v1');
                    req.onupgradeneeded = () => {
                        if (!req.result.objectStoreNames.contains('profile')) {
                            req.result.createObjectStore('profile');
                        }
                    };
                    req.onsuccess = () => resolve(req.result);
                    req.onerror = () => reject(req.error);
                });
                try {
                    await new Promise((resolve, reject) => {
                        const tx = db.transaction('profile', 'readwrite');
                        const store = tx.objectStore('profile');
                        const getReq = store.get('default');
                        getReq.onsuccess = () => {
                            const cur = getReq.result ?? {
                                version: 1,
                                root: { cow_fs: { volume_uuid: null, writer_mode: 'fork_on_busy' } },
                                default_user: 'root',
                                generation: null,
                                recovery: false,
                            };
                            cur.default_user = 'root';
                            store.put(cur, 'default');
                        };
                        tx.oncomplete = () => resolve();
                        tx.onerror = () => reject(tx.error);
                    });
                } finally {
                    db.close();
                }
            })()"#,
        )?;
        lpage.reload()?;
        lpage.wait_for(READY, POLL, &has_btn("Continue with Cloud (root)"))?;
        lpage.click_selector("details.greeter-controls summary")?;
        lpage.wait_for(READY, POLL, &has_btn("End session"))?;
        let click_btn = |p: &Page<'_>, label: &str| -> Result<()> {
            let pt = p.evaluate(&format!(
                r#"(() => {{
                    const btn = [...document.querySelectorAll('button')].find(b => (b.innerText || b.textContent || '').trim() === {});
                    if (!btn) throw new Error('missing button ' + {});
                    const r = btn.getBoundingClientRect();
                    return {{ x: r.left + r.width / 2, y: r.top + r.height / 2 }};
                }})()"#,
                json!(label),
                json!(label)
            ))?;
            p.click_point(pt["x"].as_f64().unwrap(), pt["y"].as_f64().unwrap())
        };
        // Clicking End session invokes inspectControls() + refresh() as local root, revealing Restart Machine.
        click_btn(&lpage, "End session")?;
        lpage.wait_for(READY, POLL, &has_btn("Restart Machine"))?;
        lpage.evaluate(
            "(() => { const d = document.querySelector('details.greeter-controls'); if (d && !d.open) d.open = true; })()",
        )?;
        let before_boot = lpage.evaluate("window.osGreeter.state().boot?.boot || null")?;
        ensure(
            before_boot.as_str().is_some_and(|s| !s.is_empty()),
            format!("missing greeter boot before Restart Machine: {before_boot}"),
        )?;
        click_btn(&lpage, "Restart Machine")?;
        lpage.wait_for(
            READY,
            POLL,
            r#"(document.querySelector('[role="status"]')?.textContent || '').includes('Machine restarted')"#,
        )?;
        let after_boot = lpage.evaluate_async(
            "window.osGreeter.identity().then(() => window.osGreeter.state().boot?.boot || null)",
        )?;
        ensure(
            after_boot.as_str().is_some_and(|s| !s.is_empty()) && after_boot != before_boot,
            format!("Restart Machine did not roll boot ID: before={before_boot} after={after_boot}"),
        )?;
        lpage.wait_for(READY, POLL, &has_btn("Continue with Cloud (root)"))?;
        no_exceptions(&lpage)?;
    }

    // 4. `rebootMachine` clean rollover on active desktop tab.
    {
        let rb_ctx = ctx.browser.new_context()?;
        let rpage = rb_ctx.new_page()?;
        rpage.navigate(&format!("{url}/"))?;
        rpage.wait_for(
            READY,
            POLL,
            "Boolean(window.os?.loginSession && window.os?.machineInit && window.os?.rebootMachine) && window.os.loginSession().then(s => s?.connected === true)",
        )?;
        switch_local_user(&rpage, "root", "", true)?;
        rpage.wait_for(
            Duration::from_secs(15),
            POLL,
            "window.os.loginSession().then(s => s?.session?.uid === 0)",
        )?;
        let before_init = rpage.evaluate_async("window.os.machineInit()")?;
        let before_session = rpage.evaluate_async("window.os.loginSession().then(s => s.session)")?;
        let before_boot = before_init["init"]["boot"]
            .as_str()
            .ok_or_else(|| CdpError::Message(format!("missing boot in {before_init}")))?
            .to_owned();
        let before_sid = before_session["id"]
            .as_str()
            .ok_or_else(|| CdpError::Message(format!("missing session id in {before_session}")))?
            .to_owned();

        start_bg_tty_script(
            &rpage,
            "running",
            "trap 'echo REBOOT-CLEAN; exit 0' HUP TERM; echo REBOOT-READY; while :; do sleep 1; done",
        )?;
        rpage.wait_for(
            Duration::from_secs(20),
            POLL,
            "(window.running?.output || '').includes('REBOOT-READY')",
        )?;
        rpage.evaluate_async(&format!("window.os.rebootMachine({})", before_init["init"]))?;
        rpage.wait_for(
            Duration::from_secs(20),
            POLL,
            "(window.running?.output || '').includes('REBOOT-CLEAN')",
        )?;
        rpage.wait_for(
            Duration::from_secs(25),
            POLL,
            &format!(
                "window.os.machineInit().then(m => Boolean(m?.init?.boot) && m.init.boot !== {})",
                json!(before_boot)
            ),
        )?;
        rpage.wait_for(
            Duration::from_secs(25),
            POLL,
            &format!(
                "window.os.loginSession().then(s => Boolean(s?.session?.id) && s.session.id !== {})",
                json!(before_sid)
            ),
        )?;
        rpage.wait_for(
            Duration::from_secs(25),
            POLL,
            "window.os.machineInit().then(m => m?.reaper?.state === 'running')",
        )?;
        start_bg_tty_script(&rpage, "after", "echo AFTER-REBOOT | cat; sleep 0.01")?;
        rpage.wait_for(
            Duration::from_secs(20),
            POLL,
            "(window.after?.output || '').includes('AFTER-REBOOT')",
        )?;
        no_exceptions(&rpage)?;
    }

    // 5. `configureSeatSharing('none')` revoking popup `MessageChannel` control across reload.
    {
        let pol_ctx = ctx.browser.new_context()?;
        let ppage = pol_ctx.new_page()?;
        ppage.navigate(&format!("{url}/?recovery=1"))?;
        ppage.wait_for(
            READY,
            POLL,
            "Boolean(window.os?.configureSeatSharing && window.os?.grantConsole && window.os?.exec)",
        )?;
        ppage.wait_for(
            READY,
            POLL,
            "window.os.loginSession().then(s => s?.connected === true)",
        )?;
        ppage.evaluate_async("window.os.configureSeatSharing('control')")?;

        ppage.evaluate(
            r#"(() => {
                const run = { output: '' };
                window.policyRun = run;
                run.done = window.os.exec([{ path: '/usr/bin/coreutils', argv: ['coreutils', 'cat'] }], {
                    terminalId: 'policy-share',
                    tty: true,
                    onOutput: (_, text) => { run.output = (run.output + text).slice(-65536); },
                    onTty: input => { run.input = input; },
                    onJob: group => { run.group = group; },
                }).then(result => { run.result = result; });
            })()"#,
        )?;
        ppage.wait_for(
            READY,
            POLL,
            "Boolean(window.policyRun?.input && window.policyRun?.group?.pids?.length > 0)",
        )?;

        ppage.evaluate("window.policyTarget = window.open('/?recovery=1'); true;")?;
        let peer = ppage.wait_for_popup(READY)?;
        let seat_res = (|| -> Result<()> {
            peer.wait_for(READY, POLL, "Boolean(window.os?.attachConsole)")?;
            peer.evaluate(
                r#"(() => {
                    window.policyPeer = { output: '', closed: null, input: null };
                    addEventListener('message', async event => {
                        if (event.source !== opener || event.origin !== location.origin || event.data !== 'policy-port') return;
                        window.policyPeer.peer = await window.os.attachConsole(event.ports[0], {
                            onTty: input => { window.policyPeer.input = input; },
                            onOutput: (_, text) => { window.policyPeer.output += text; },
                            onClose: error => { window.policyPeer.closed = error || { errno: 'CLOSED' }; },
                        });
                    });
                })()"#,
            )?;
            ppage.evaluate_async(
                r#"(async () => {
                    const channel = new MessageChannel();
                    window.policyGrant = await window.os.grantConsole('policy-share', channel.port1, { access: 'control' });
                    window.policyTarget.postMessage('policy-port', location.origin, [channel.port2]);
                })()"#,
            )?;
            peer.wait_for(Duration::from_secs(20), POLL, "Boolean(window.policyPeer?.input)")?;
            peer.evaluate_async("window.policyPeer.input.write('before-revoke\\n')")?;
            ppage.wait_for(
                Duration::from_secs(20),
                POLL,
                "(window.policyRun?.output || '').replace(/\\r\\n/g, '\\n').includes('before-revoke\\nbefore-revoke')",
            )?;

            // Revoke via seat sharing policy 'none' -> closes peer control grant & rejects new grants.
            ppage.evaluate_async("window.os.configureSeatSharing('none')")?;
            peer.wait_for(
                Duration::from_secs(15),
                POLL,
                "Boolean(window.policyPeer?.closed) && window.policyPeer.input === null",
            )?;
            ppage.wait_for(Duration::from_secs(15), POLL, "Boolean(window.policyRun?.input)")?;
            let denied = ppage.evaluate_async(
                r#"(async () => {
                    const channel = new MessageChannel();
                    try {
                        await window.os.grantConsole('policy-share', channel.port1, { access: 'control' });
                        return null;
                    } catch (err) {
                        return err.errno || err.message || 'rejected';
                    } finally {
                        channel.port1.close();
                        channel.port2.close();
                    }
                })()"#,
            )?;
            ensure(
                denied.as_str().is_some_and(|s| !s.is_empty()),
                "grantConsole should reject when seat sharing is 'none'",
            )?;

            ppage.evaluate_async(
                "(async () => { window.policyRun?.group?.signal(9); await window.policyRun?.done; })()",
            )?;
            ppage.reload()?;
            ppage.wait_for(READY, POLL, "Boolean(window.os?.configureSeatSharing)")?;
            ppage.wait_for(
                Duration::from_secs(20),
                POLL,
                "window.os.loginSession().then(s => s?.session?.seat_policy?.sharing === 'none')",
            )?;
            no_exceptions(&ppage)?;
            no_exceptions(&peer)
        })();
        let _ = ppage.evaluate_async(
            "(async () => { window.policyRun?.group?.signal(9); await window.policyRun?.done; await window.os?.configureSeatSharing?.('control'); })().catch(() => {})",
        );
        drop(peer);
        seat_res?;
    }

    // 6. Wrangler `/api/file?path=/dev/{zero,full,random,urandom}` bounded Range +
    //    `/api/pwrite` `/dev/full` ENOSPC.
    if ctx.is_wrangler {
        let mut client = ctx.http_client()?;
        // Unauthenticated requests to non-`/srv` `/api/file` paths must be denied (403).
        let unauth_zero = client.get(&file_url("/dev/zero"), &[])?;
        ensure(
            unauth_zero.status() == 403,
            format!(
                "unauthenticated GET /dev/zero expected 403, got {}",
                unauth_zero.status()
            ),
        )?;
        let login = ctx.login_root(&mut client)?;
        ensure(
            login.ok(),
            format!("byte-device root login failed HTTP {}: {}", login.status(), login.text()),
        )?;
        let check_dev_bytes = |name: &str, data: &[u8], expected_len: usize| -> Result<()> {
            ensure(
                data.len() == expected_len,
                format!("/dev/{name} expected {expected_len} bytes, got {}", data.len()),
            )?;
            if name == "zero" || name == "full" {
                ensure(
                    data.iter().all(|&b| b == 0),
                    format!("/dev/{name} returned non-zero byte"),
                )?;
            } else if expected_len > 32 {
                let mut seen = [false; 256];
                for &b in data {
                    seen[usize::from(b)] = true;
                }
                let unique = seen.iter().filter(|&&v| v).count();
                ensure(
                    unique > 32,
                    format!("/dev/{name} had only {unique} distinct byte values"),
                )?;
            }
            Ok(())
        };

        let dev_slug = format!("bdev-{}", unique_suffix());
        let dev_claim =
            api_create_personal_cloudfs_claim(&mut client, &dev_slug[..dev_slug.len().min(20)])?;
        let dev_gen = dev_claim.gen_string();
        let dev_hdrs = [
            ("X-OS-Sysroot", dev_claim.sysroot_id.as_str()),
            ("X-OS-Sysroot-Generation", dev_gen.as_str()),
        ];

        let dev_loop_res = (|| -> Result<()> {
        for name in ["zero", "full", "random", "urandom"] {
            let dev_path = format!("/dev/{name}");
            let url_path = file_url(&dev_path);
            let unbounded = client.get(&url_path, &dev_hdrs)?;
            ensure(
                unbounded.status() == 400,
                format!("unbounded GET {dev_path} expected 400, got {}", unbounded.status()),
            )?;
            let head_unbounded = client.head(&url_path, &dev_hdrs)?;
            ensure(
                head_unbounded.status() == 200,
                format!("HEAD {dev_path} expected 200, got {}", head_unbounded.status()),
            )?;
            for bad_range in [
                "bytes=+1-+2",
                "bytes=0-",
                "bytes=-20",
                "bytes=3-2",
                "bytes=0-262144",
                "bytes=0-1,2-3",
            ] {
                let r = client.get(&url_path, &[dev_hdrs[0], dev_hdrs[1], ("Range", bad_range)])?;
                ensure(
                    r.status() == 416,
                    format!(
                        "GET {dev_path} Range {bad_range} expected 416, got {}",
                        r.status()
                    ),
                )?;
            }

            let first = client.get(
                &url_path,
                &[dev_hdrs[0], dev_hdrs[1], ("Range", "bytes=99-70099"), ("If-None-Match", "*")],
            )?;
            ensure(
                first.status() == 206,
                format!("bounded GET {dev_path} expected 206, got {}", first.status()),
            )?;
            ensure(
                first.header("content-range") == Some("bytes 99-70099/*"),
                format!(
                    "unexpected Content-Range for {dev_path}: {:?}",
                    first.header("content-range")
                ),
            )?;
            ensure(
                first
                    .header("cache-control")
                    .is_some_and(|c| c.contains("no-store"))
                    && first.header("etag").is_none(),
                format!("unexpected cache headers on {dev_path}: {:?}", first.headers),
            )?;
            check_dev_bytes(name, first.body_bytes(), 70_001)?;

            let head_range =
                client.head(&url_path, &[dev_hdrs[0], dev_hdrs[1], ("Range", "bytes=99-70099")])?;
            ensure(
                head_range.status() == 206
                    && head_range.header("content-length") == Some("70001")
                    && head_range.body_bytes().is_empty(),
                format!(
                    "HEAD range {dev_path} mismatch: status={} cl={:?} len={}",
                    head_range.status(),
                    head_range.header("content-length"),
                    head_range.body_bytes().len()
                ),
            )?;

            if name.ends_with("random") {
                let second =
                    client.get(&url_path, &[dev_hdrs[0], dev_hdrs[1], ("Range", "bytes=99-70099")])?;
                ensure(
                    second.body_bytes() != first.body_bytes(),
                    format!("/dev/{name} returned identical consecutive cryptographic reads"),
                )?;
            }
        }
        Ok(())
        })();
        let _ = api_delete_cloudfs_claim(&mut client, &dev_claim);
        dev_loop_res?;

        // `/api/pwrite` & `/api/sys` write semantics on `/dev/full` (ENOSPC) and `/dev/zero` (OK).
        for (name, expect_enospc) in [("full", true), ("zero", false)] {
            let dev_path = format!("/dev/{name}");
            // O_RDONLY -> EBADF on pwrite
            let ro = api_call(&mut client, json!({ "open": { "path": dev_path, "flags": 0 } }))?;
            let ro_fd = ro["fd"].as_u64().unwrap();
            let ro_pw = client.put_bytes(
                &format!("/api/pwrite?fd={ro_fd}&index=123"),
                &[("Content-Type", "application/octet-stream")],
                &[1, 2, 3],
            )?;
            let _ = api_call(&mut client, json!({ "close": { "fd": ro_fd } }));
            ensure(
                ro_pw.json()?["errno"] == "EBADF",
                format!("O_RDONLY pwrite on {dev_path} expected EBADF, got: {}", ro_pw.text()),
            )?;

            // O_RDWR -> /dev/full ENOSPC, /dev/zero written: len (both empty and non-empty).
            let rw = api_call(&mut client, json!({ "open": { "path": dev_path, "flags": 2 } }))?;
            let rw_fd = rw["fd"].as_u64().unwrap();
            let rw_check = (|| -> Result<()> {
                for payload in [&[][..], &[0u8, 255, 13][..]] {
                    let sys_call = json!({
                        "pwrite": { "fd": rw_fd, "index": 123, "data": STANDARD.encode(payload) }
                    });
                    let http_pw = client.put_bytes(
                        &format!("/api/pwrite?fd={rw_fd}&index=123"),
                        &[("Content-Type", "application/octet-stream")],
                        payload,
                    )?;
                    if expect_enospc {
                        ensure(
                            api_errno(&mut client, sys_call)?.as_deref() == Some("ENOSPC"),
                            format!("/api/sys pwrite {dev_path} expected ENOSPC"),
                        )?;
                        ensure(
                            http_pw.json()?["errno"] == "ENOSPC",
                            format!("/api/pwrite {dev_path} expected ENOSPC, got: {}", http_pw.text()),
                        )?;
                    } else {
                        ensure(
                            api_call(&mut client, sys_call)?["written"] == payload.len(),
                            format!("/api/sys pwrite {dev_path} expected written={}", payload.len()),
                        )?;
                        ensure(
                            http_pw.ok() && http_pw.json()?["written"] == payload.len(),
                            format!("/api/pwrite {dev_path} failed: {}", http_pw.text()),
                        )?;
                    }
                }
                Ok(())
            })();
            let _ = api_call(&mut client, json!({ "close": { "fd": rw_fd } }));
            rw_check?;
        }
    }

    Ok(())
}

// ===========================================================================
// Suite 3: svc-archive-sound
// ===========================================================================

fn svc_archive_sound(ctx: &SuiteContext<'_>) -> Result<()> {
    if !ctx.is_wrangler {
        return Ok(());
    }
    let url = ctx.base_url;
    let password = admin_password(ctx)?;

    // Part A: Live Wrangler `/dev/archive` submit / idempotent retry / confinement / policy /
    // queue-cap (EAGAIN) + Terminal `zip`/`unzip`/`tar` roundtrip on `/mnt/cloud` + `Ctrl+C` cancel
    // (skipping container-execution steps cleanly when Wrangler ran with `--enable-containers=false`).
    {
        let mut root = ctx.http_client()?;
        let login = ctx.login_root(&mut root)?;
        ensure(
            login.ok(),
            format!("archive root login failed HTTP {}: {}", login.status(), login.text()),
        )?;
        let base = format!("/archive-e2e-{}", unique_suffix());
        api_mkdirp(&mut root, &format!("{base}/docs/deep"), 0o755)?;
        api_mkdirp(&mut root, &format!("{base}/dest"), 0o755)?;
        let alpha_md = "alpha\n".repeat(400);
        api_put(&mut root, &format!("{base}/input.txt"), b"original\n", false)?;
        api_put(
            &mut root,
            &format!("{base}/source.zip"),
            &zip_of(&[("file.txt", b"replacement\n")]),
            false,
        )?;
        api_put(&mut root, &format!("{base}/dest/file.txt"), b"keep\n", false)?;
        api_put(&mut root, &format!("{base}/docs/a.md"), alpha_md.as_bytes(), false)?;
        api_put(
            &mut root,
            &format!("{base}/docs/deep/spectrum notes.txt"),
            "γάμμα\n".as_bytes(),
            false,
        )?;

        let part_a_res = (|| -> Result<()> {
            // Open `/dev/archive` + O_PATH directory handle for `base`.
            let dev_fd = api_call(
                &mut root,
                json!({ "open": { "path": "/dev/archive", "flags": 2 } }),
            )?["fd"]
                .as_u64()
                .ok_or_else(|| CdpError::Message("open /dev/archive missing fd".into()))?;
            let dir_fd = api_call(
                &mut root,
                json!({ "open": { "path": base, "flags": 0o1000_0000 | 0o20_0000 } }),
            )?["fd"]
                .as_u64()
                .ok_or_else(|| CdpError::Message("open O_PATH dir missing fd".into()))?;

            let archive_inner = (|| -> Result<()> {
                let info = api_call(
                    &mut root,
                    json!({ "ioctl": { "fd": dev_fd, "request": ACCEL_INFO, "arg": {} } }),
                )?;
                ensure(info.is_object(), format!("unexpected ACCEL_INFO: {info}"))?;

                // Policy revision & confinement checks work regardless of container enablement.
                let before_policy = api_call(
                    &mut root,
                    json!({ "ioctl": { "fd": dev_fd, "request": ACCEL_POLICY, "arg": {} } }),
                )?;
                let mut desired = before_policy.clone();
                desired["max_seconds"] = json!(45);
                let changed = api_call(
                    &mut root,
                    json!({ "ioctl": { "fd": dev_fd, "request": ACCEL_CONFIGURE, "arg": desired } }),
                )?;
                let policy_check = (|| -> Result<()> {
                    ensure(
                        changed["revision"].as_u64()
                            == before_policy["revision"].as_u64().map(|r| r + 1),
                        format!("policy revision did not advance: before={before_policy} after={changed}"),
                    )?;
                    ensure(
                        api_errno(
                            &mut root,
                            json!({ "ioctl": { "fd": dev_fd, "request": ACCEL_CONFIGURE, "arg": desired } }),
                        )?
                        .as_deref()
                            == Some("ESTALE"),
                        "stale policy configure must return ESTALE",
                    )?;
                    Ok(())
                })();
                let cur = api_call(
                    &mut root,
                    json!({ "ioctl": { "fd": dev_fd, "request": ACCEL_POLICY, "arg": {} } }),
                )?;
                let mut restore = before_policy.clone();
                restore["revision"] = cur["revision"].clone();
                let _ = api_call(
                    &mut root,
                    json!({ "ioctl": { "fd": dev_fd, "request": ACCEL_CONFIGURE, "arg": restore } }),
                );
                policy_check?;

                // Submit idempotent create job and detect whether containers are active in Wrangler.
                let create_op = json!({
                    "operation": "create",
                    "format": "zip",
                    "output": { "directory": dir_fd, "name": "result.zip" },
                    "inputs": [{ "source": { "directory": dir_fd, "name": "input.txt" }, "name": "input.txt" }],
                    "recursive": false,
                    "links": false,
                    "verbose": false,
                });
                let retry_key = format!("stable-retry-{}", unique_suffix());
                let submitted = api_call(
                    &mut root,
                    json!({
                        "ioctl": {
                            "fd": dev_fd,
                            "request": ACCEL_SUBMIT,
                            "arg": { "version": 1, "request": retry_key, "operation": create_op },
                        }
                    }),
                )?;
                ensure(
                    submitted.get("token").is_none() && submitted.get("_launch").is_none(),
                    format!("executor credential leaked in submit response: {submitted}"),
                )?;
                let task_id = submitted["id"]
                    .as_str()
                    .ok_or_else(|| CdpError::Message(format!("submit missing id: {submitted}")))?
                    .to_owned();

                // Confinement, forged handle, conflict retry, O_PATH pread, poll limit checks:
                let mut forged = create_op.clone();
                forged["output"] = json!({ "directory": 0xFFFF_FFFFu32, "name": "bad.zip" });
                ensure(
                    api_errno(
                        &mut root,
                        json!({
                            "ioctl": {
                                "fd": dev_fd,
                                "request": ACCEL_SUBMIT,
                                "arg": { "version": 1, "request": format!("bad-fd-{}", unique_suffix()), "operation": forged },
                            }
                        }),
                    )?
                    .as_deref()
                        == Some("EBADF"),
                    "forged directory fd must fail EBADF",
                )?;
                let mut escaped = create_op.clone();
                escaped["output"] = json!({ "directory": dir_fd, "name": "../bad.zip" });
                ensure(
                    api_errno(
                        &mut root,
                        json!({
                            "ioctl": {
                                "fd": dev_fd,
                                "request": ACCEL_SUBMIT,
                                "arg": { "version": 1, "request": format!("bad-path-{}", unique_suffix()), "operation": escaped },
                            }
                        }),
                    )?
                    .as_deref()
                        == Some("EINVAL"),
                    "path traversal output must fail EINVAL",
                )?;
                let mut conflict_op = create_op.clone();
                conflict_op["verbose"] = json!(true);
                ensure(
                    api_errno(
                        &mut root,
                        json!({
                            "ioctl": {
                                "fd": dev_fd,
                                "request": ACCEL_SUBMIT,
                                "arg": { "version": 1, "request": retry_key, "operation": conflict_op },
                            }
                        }),
                    )?
                    .as_deref()
                        == Some("EEXIST"),
                    "conflicting idempotent retry key must fail EEXIST",
                )?;
                ensure(
                    api_errno(&mut root, json!({ "pread": { "fd": dir_fd, "count": 1 } }))?
                        .as_deref()
                        == Some("EBADF"),
                    "pread on O_PATH directory must fail EBADF",
                )?;
                ensure(
                    api_errno(
                        &mut root,
                        json!({
                            "ioctl": {
                                "fd": dev_fd,
                                "request": ACCEL_POLL,
                                "arg": { "version": 1, "id": task_id, "after": 0, "limit": 129 },
                            }
                        }),
                    )?
                    .as_deref()
                        == Some("EINVAL"),
                    "poll limit > 128 must fail EINVAL",
                )?;
                ensure(
                    api_errno(
                        &mut root,
                        json!({
                            "ioctl": {
                                "fd": dev_fd,
                                "request": ACCEL_SUBMIT,
                                "arg": { "version": 2, "request": "bad-ver", "operation": create_op },
                            }
                        }),
                    )?
                    .as_deref()
                        == Some("EOPNOTSUPP"),
                    "unsupported protocol version 2 must fail EOPNOTSUPP",
                )?;

                // Same idempotent retry key returns exact same task_id.
                let retried_id = api_call(
                    &mut root,
                    json!({
                        "ioctl": {
                            "fd": dev_fd,
                            "request": ACCEL_SUBMIT,
                            "arg": { "version": 1, "request": retry_key, "operation": create_op },
                        }
                    }),
                )?["id"]
                    .as_str()
                    .unwrap_or_default()
                    .to_owned();
                ensure(
                    retried_id == task_id,
                    format!("idempotent retry returned {retried_id}, expected {task_id}"),
                )?;

                // Check whether containers are enabled in this Wrangler instance.
                let initial_poll = api_call(
                    &mut root,
                    json!({
                        "ioctl": {
                            "fd": dev_fd,
                            "request": ACCEL_POLL,
                            "arg": { "version": 1, "id": task_id, "after": 0, "limit": 128 },
                        }
                    }),
                )?;
                let is_containers_unavailable = |val: &Value| -> bool {
                    let s = val.to_string();
                    s.contains("Containers are not available")
                        || s.contains("The executor could not be started")
                };
                if is_containers_unavailable(&initial_poll) {
                    // Wrangler ran with `--enable-containers=false`: skip container-run steps cleanly.
                    return Ok(());
                }

                // Containers enabled! Wait for completion, verify idempotent retry doesn't re-write,
                // test queue-cap EAGAIN + close cancellation, and Terminal zip/unzip/tar + Ctrl+C!
                let job_completed = poll_until(
                    Duration::from_secs(120),
                    Duration::from_millis(300),
                    "archive create job done",
                    || {
                        let st = api_call(
                            &mut root,
                            json!({
                                "ioctl": {
                                    "fd": dev_fd,
                                    "request": ACCEL_POLL,
                                    "arg": { "version": 1, "id": task_id, "after": 0, "limit": 128 },
                                }
                            }),
                        )?;
                        if is_containers_unavailable(&st) {
                            return Ok(Some(false));
                        }
                        if st["state"] == "done" {
                            return Ok(Some(true));
                        }
                        if st["state"] == "failed" || st["state"] == "cancelled" {
                            return Err(CdpError::Message(format!("create job ended {st}")));
                        }
                        Ok(None)
                    },
                )?;
                if !job_completed {
                    // Wrangler ran with `--enable-containers=false`: skip container-run steps cleanly.
                    return Ok(());
                }
                let _ = api_call(&mut root, json!({ "unlink": { "path": format!("{base}/result.zip") } }))?;
                let retried_after = api_call(
                    &mut root,
                    json!({
                        "ioctl": {
                            "fd": dev_fd,
                            "request": ACCEL_SUBMIT,
                            "arg": { "version": 1, "request": retry_key, "operation": create_op },
                        }
                    }),
                )?;
                ensure(
                    retried_after["id"] == task_id,
                    "completed retry must return original task id",
                )?;
                ensure(
                    api_errno(&mut root, json!({ "stat": { "path": format!("{base}/result.zip") } }))?
                        .as_deref()
                        == Some("ENOENT"),
                    "completed idempotent retry must not repeat file write",
                )?;

                // Queue cap (EAGAIN at 17th) and owner close cancelling every attached task.
                let q_fd = api_call(
                    &mut root,
                    json!({ "open": { "path": "/dev/archive", "flags": 2 } }),
                )?["fd"]
                    .as_u64()
                    .unwrap();
                let extract_op = json!({
                    "operation": "extract",
                    "format": "zip",
                    "source": { "directory": dir_fd, "name": "source.zip" },
                    "destination": { "directory": dir_fd, "name": "dest" },
                    "existing": "ask",
                    "members": [],
                    "verbose": false,
                });
                let mut q_ids = Vec::with_capacity(16);
                let q_res = (|| -> Result<()> {
                    for i in 0..16 {
                        let sub = api_call(
                            &mut root,
                            json!({
                                "ioctl": {
                                    "fd": q_fd,
                                    "request": ACCEL_SUBMIT,
                                    "arg": { "version": 1, "request": format!("q-{i}-{}", unique_suffix()), "operation": extract_op },
                                }
                            }),
                        )?;
                        q_ids.push(sub["id"].as_str().unwrap().to_owned());
                    }
                    ensure(
                        api_errno(
                            &mut root,
                            json!({
                                "ioctl": {
                                    "fd": q_fd,
                                    "request": ACCEL_SUBMIT,
                                    "arg": { "version": 1, "request": format!("q-full-{}", unique_suffix()), "operation": extract_op },
                                }
                            }),
                        )?
                        .as_deref()
                            == Some("EAGAIN"),
                        "17th concurrent /dev/archive submission must fail EAGAIN",
                    )?;
                    Ok(())
                })();
                let _ = api_call(&mut root, json!({ "close": { "fd": q_fd } }));
                q_res?;

                let obs_fd = api_call(
                    &mut root,
                    json!({ "open": { "path": "/dev/archive", "flags": 2 } }),
                )?["fd"]
                    .as_u64()
                    .unwrap();
                let obs_res = (|| -> Result<()> {
                    for id in &q_ids {
                        api_call(
                            &mut root,
                            json!({ "ioctl": { "fd": obs_fd, "request": ACCEL_ATTACH, "arg": { "version": 1, "id": id } } }),
                        )?;
                        let st = api_call(
                            &mut root,
                            json!({ "ioctl": { "fd": obs_fd, "request": ACCEL_POLL, "arg": { "version": 1, "id": id, "after": 0, "limit": 16 } } }),
                        )?;
                        ensure(
                            st["state"] == "cancelled",
                            format!("expected cancelled after owner close for {id}, got {st}"),
                        )?;
                        let _ = api_errno(
                            &mut root,
                            json!({ "ioctl": { "fd": obs_fd, "request": ACCEL_CANCEL, "arg": { "version": 1, "id": id } } }),
                        );
                    }
                    Ok(())
                })();
                let _ = api_call(&mut root, json!({ "close": { "fd": obs_fd } }));
                obs_res?;

                // Terminal zip / unzip / tar roundtrip on explicit named `cloudfs` claim + Ctrl+C cancel.
                let arch_slug = format!("arch-{}", unique_suffix());
                let arch_claim = api_create_personal_cloudfs_claim(
                    &mut root,
                    &arch_slug[..arch_slug.len().min(20)],
                )?;
                let arch_gen = arch_claim.gen_string();
                let arch_hdrs = [
                    ("X-OS-Sysroot", arch_claim.sysroot_id.as_str()),
                    ("X-OS-Sysroot-Generation", arch_gen.as_str()),
                ];
                api_cloudfs_put(&mut root, &arch_claim, &format!("{base}/docs/a.md"), alpha_md.as_bytes(), 0o644)?;
                api_cloudfs_put(
                    &mut root,
                    &arch_claim,
                    &format!("{base}/docs/deep/spectrum notes.txt"),
                    "γάμμα\n".as_bytes(),
                    0o644,
                )?;
                for i in 0..30 {
                    let body = "x".repeat(1000 + i);
                    api_cloudfs_put(
                        &mut root,
                        &arch_claim,
                        &format!("{base}/docs/many/f{i:02}.txt"),
                        body.as_bytes(),
                        0o644,
                    )?;
                }
                let page = ctx.page;
                page.navigate(&format!("{url}/"))?;
                page.wait_for(READY, POLL, "Boolean(window.os?.cloudSignIn && window.os?.exec)")?;
                let term = terminal_frame(page)?;
                let signed = cloud_sign_in(page, "root", &password, None)?;
                ensure(
                    signed["signed_in"] == true,
                    format!("cloudSignIn for archive terminal failed: {signed}"),
                )?;
                attach_cloudfs_claim(page, &arch_claim, Some("/mnt/cloud"))?;
                run_terminal(page, &format!("cd /mnt/cloud{base}"), true)?;
                run_terminal(page, "zip -r notes.zip docs/a.md docs/deep", true)?;
                run_terminal(page, "unzip -d restored notes.zip", true)?;
                let restored_a = root.get(&file_url(&format!("{base}/restored/docs/a.md")), &arch_hdrs)?;
                ensure(
                    restored_a.text() == alpha_md,
                    "unzipped docs/a.md content mismatch",
                )?;
                run_terminal(page, "tar -czf notes.tgz docs/a.md docs/deep", true)?;
                let tar_list = run_terminal_output(page, "tar -tf notes.tgz | sort", Duration::from_secs(120))?;
                ensure(
                    tar_list.contains("docs/a.md") && tar_list.contains("spectrum notes.txt"),
                    format!("unexpected tar -tf output: {tar_list}"),
                )?;
                run_terminal(page, "mkdir untarred && tar -xf notes.tgz -C untarred", true)?;
                let untarred = root.get(
                    &file_url(&format!("{base}/untarred/docs/deep/spectrum notes.txt")),
                    &arch_hdrs,
                )?;
                ensure(
                    untarred.text() == "γάμμα\n",
                    format!("untarred UTF-8 content mismatch: {:?}", untarred.text()),
                )?;

                // Ctrl+C cancels running unzip job cleanly.
                run_terminal(page, "zip -rq many.zip docs/many", true)?;
                let seq = terminal_prompt_seq(&term)?;
                run_terminal(page, "unzip many.zip -d stopped", false)?;
                wait_terminal_contains(&term, "stopped/docs/many/", Duration::from_secs(120))?;
                terminal_ctrl_c(&term)?;
                wait_terminal_idle_after(&term, seq, Duration::from_secs(120))?;
                let extracted_out = exec_cmd_ok(
                    page,
                    &["/usr/bin/ls", "-1", &format!("/mnt/cloud{base}/stopped/docs/many")],
                    ExecOpts::default(),
                )?;
                let extracted: Vec<&str> = extracted_out
                    .stdout
                    .lines()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .collect();
                ensure(
                    !extracted.is_empty() && extracted.len() < 30,
                    format!("Ctrl+C cancel expected partial extraction, got {} files", extracted.len()),
                )?;
                let _ = cloud_sign_out(page);
                let _ = api_delete_cloudfs_claim(&mut root, &arch_claim);
                no_exceptions(page)
            })();

            let _ = api_call(&mut root, json!({ "close": { "fd": dev_fd } }));
            let _ = api_call(&mut root, json!({ "close": { "fd": dir_fd } }));
            archive_inner
        })();

        let _ = api_rmrf(&mut root, &base);
        part_a_res?;
    }

    // Part B: Fake-mic Chromium MediaRecorder `stream` EBML upload to `/api/pwrite` +
    // mid-stream read + `Ctrl+C` finalize!
    {
        let mut root = ctx.http_client()?;
        let login = ctx.login_root(&mut root)?;
        ensure(
            login.ok(),
            format!("sound root login failed HTTP {}: {}", login.status(), login.text()),
        )?;

        let voice_user = format!("voice{}", unique_suffix());
        let voice_pass = format!("sound-password-{}", unique_suffix());
        let mut reg_client = ctx.http_client()?;
        let reg = api_register_user(&mut reg_client, &voice_user, &voice_pass, true)?;
        ensure(
            reg.ok(),
            format!("register {voice_user} failed HTTP {}: {}", reg.status(), reg.text()),
        )?;
        let reg_body = reg.json()?;
        let home = reg_body["home"]
            .as_str()
            .map(str::to_owned)
            .unwrap_or_else(|| format!("/guest/{voice_user}"));
        let recording = format!("{home}/talk.weba");

        let sound_res = (|| -> Result<()> {
            let mic_browser = Browser::launch(BrowserConfig {
                extra_args: vec![
                    "--use-fake-device-for-media-stream".into(),
                    "--use-fake-ui-for-media-stream".into(),
                ],
                ..BrowserConfig::default()
            })?;
            let origin = root.origin();
            mic_browser.grant_permissions(Some(&origin), &["microphone"])?;
            let mic_ctx = mic_browser.new_context()?;
            mic_ctx.grant_permissions(Some(&origin), &["microphone"])?;
            let mic_page = mic_ctx.new_page()?;

            mic_page.navigate(&format!("{url}/"))?;
            mic_page.wait_for(
                READY,
                POLL,
                "Boolean(window.os?.cloudSignIn && window.os?.exec)",
            )?;
            let term = terminal_frame(&mic_page)?;
            let signed = cloud_sign_in(&mic_page, &voice_user, &voice_pass, None)?;
            ensure(
                signed["signed_in"] == true,
                format!("fake-mic cloudSignIn failed: {signed}"),
            )?;
            let voice_slug = format!("voice-{}", unique_suffix());
            let voice_claim = api_create_personal_cloudfs_claim(
                &mut reg_client,
                &voice_slug[..voice_slug.len().min(20)],
            )?;
            let voice_gen = voice_claim.gen_string();
            let voice_hdrs = [
                ("X-OS-Sysroot", voice_claim.sysroot_id.as_str()),
                ("X-OS-Sysroot-Generation", voice_gen.as_str()),
            ];
            // Phase 2 (#133): Cloud `root` (uid == 0) must get 403 on `voice_user`'s personal claim!
            let root_peek = root.get(&file_url("/"), &voice_hdrs)?;
            ensure(
                root_peek.status() == 403,
                format!("root must be denied voice_user personal claim, got {}", root_peek.status()),
            )?;
            api_cloudfs_mkdirp(&mut reg_client, &voice_claim, &home, 0o700)?;
            attach_cloudfs_claim(&mic_page, &voice_claim, Some("/mnt/cloud"))?;

            run_terminal(&mic_page, &format!("cd /mnt/cloud{home}"), true)?;
            // Extension check: browsers record Opus in WebM (.weba).
            run_terminal(&mic_page, "stream talk.aac", true)?;
            wait_terminal_contains(
                &term,
                "browsers record Opus in WebM; name the recording NAME.weba",
                Duration::from_secs(15),
            )?;

            // Start recording -> verify live indicator, recording growth & EBML magic via voice_user's own mount!
            let seq = terminal_prompt_seq(&term)?;
            run_terminal(&mic_page, "stream talk.weba", false)?;
            term.wait_for(
                Duration::from_secs(20),
                POLL,
                r#"/● \d\d:\d\d/.test(document.querySelector('#screen')?.innerText || '')"#,
            )?;
            let voice_origin = reg_client.origin();
            let stat_hdrs = [
                ("Origin", voice_origin.as_str()),
                voice_hdrs[0],
                voice_hdrs[1],
            ];
            let stat_voice_rec = |client: &mut HttpClient| -> Result<Option<Value>> {
                let r = client.post_json(
                    "/api/sys",
                    &stat_hdrs,
                    &json!({ "calls": [{ "stat": { "path": &recording } }] }),
                )?;
                if !r.ok() {
                    return Ok(None);
                }
                let body: Value = r.json()?;
                Ok(body
                    .get("results")
                    .and_then(Value::as_array)
                    .and_then(|arr| arr.first())
                    .and_then(|item| item.get("ok"))
                    .cloned())
            };
            let check_stream_alive = || -> Result<()> {
                if terminal_prompt_seq(&term)? > seq {
                    let scr = term
                        .evaluate("document.querySelector('#screen')?.innerText || ''")
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default();
                    return Err(CdpError::Message(format!(
                        "stream talk.weba exited before recording grew:\n{scr}"
                    )));
                }
                Ok(())
            };
            poll_until(
                Duration::from_secs(15),
                Duration::from_millis(250),
                "recording=true on talk.weba",
                || {
                    check_stream_alive()?;
                    let st = stat_voice_rec(&mut reg_client)?;
                    Ok(st
                        .as_ref()
                        .is_some_and(|s| s["writing"]["recording"] == true)
                        .then_some(()))
                },
            )?;
            let grown = poll_until(
                Duration::from_secs(75),
                Duration::from_millis(500),
                "talk.weba size > 0",
                || {
                    check_stream_alive()?;
                    let st = stat_voice_rec(&mut reg_client)?;
                    let size = st.as_ref().and_then(|s| s["size"].as_u64()).unwrap_or(0);
                    Ok((size > 0).then_some(size))
                },
            )
            .map_err(|e| {
                let scr = term
                    .evaluate("document.querySelector('#screen')?.innerText || ''")
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_default();
                let st = stat_voice_rec(&mut reg_client).ok().flatten();
                CdpError::Message(format!("{e}\nlast stat: {st:?}\nterminal:\n{scr}"))
            })?;

            // Let more audio accrue, then Ctrl+C to finalize!
            thread::sleep(Duration::from_secs(2));
            terminal_ctrl_c(&term)?;
            term.wait_for(
                Duration::from_secs(30),
                POLL,
                r#"/✓ .*talk\.weba · \d\d:\d\d/.test(document.querySelector('#screen')?.innerText || '')"#,
            )?;
            wait_terminal_idle_after(&term, seq, Duration::from_secs(30))?;

            let final_resp = reg_client.get(
                &file_url(&recording),
                &[voice_hdrs[0], voice_hdrs[1], ("Accept-Encoding", "identity")],
            )?;
            ensure(
                final_resp.ok()
                    && (final_resp.body_bytes().len() as u64) >= grown
                    && final_resp.body_bytes().starts_with(&[0x1A, 0x45, 0xDF, 0xA3]),
                format!(
                    "final talk.weba mismatch: status={} len={} expected>={grown}",
                    final_resp.status(),
                    final_resp.body_bytes().len()
                ),
            )?;

            // Re-running stream on existing file fails with File already exists.
            run_terminal(&mic_page, "stream talk.weba", true)?;
            wait_terminal_contains(&term, "File already exists", Duration::from_secs(15))?;
            let _ = api_delete_cloudfs_claim(&mut reg_client, &voice_claim);

            no_exceptions(&mic_page)
        })();

        let _ = api_rmrf(&mut root, &home);
        sound_res?;
    }

    Ok(())
}

// ===========================================================================
// Suite 4: svc-wasi-runtime
// ===========================================================================

fn svc_wasi_runtime(ctx: &SuiteContext<'_>) -> Result<()> {
    let page = ctx.page;
    let url = ctx.base_url;
    page.navigate(&format!("{url}/"))?;
    page.wait_for(READY, POLL, "Boolean(window.os?.exec)")?;
    let term = terminal_frame(page)?;

    // 1. Shell traps, ignored dispositions across exec, and interactive `sh -i` Ctrl+C
    //    preserving `$$` with ZERO `/api/sys` kill RPCs!
    {
        let caught = exec_sh(
            page,
            r#"trap "echo caught" USR1; kill -USR1 $$; echo after"#,
            ExecOpts::default(),
        )?;
        ensure(
            caught.status == 0 && caught.stdout.trim() == "caught\nafter",
            format!("USR1 trap failed: {caught:?}"),
        )?;
        let ignored = exec_sh(
            page,
            r#"trap "" TERM; exec sh -c "kill -TERM \$\$; echo ignored""#,
            ExecOpts::default(),
        )?;
        ensure(
            ignored.status == 0 && ignored.stdout.trim() == "ignored",
            format!("ignored TERM across exec failed: {ignored:?}"),
        )?;
        let chld = exec_sh(
            page,
            r#"trap "echo child" CHLD; (exit 7) & wait $!; echo status:$?"#,
            ExecOpts::default(),
        )?;
        ensure(
            chld.status == 0 && chld.stdout.trim() == "child\nstatus:7",
            format!("CHLD trap failed: {chld:?}"),
        )?;
        let killed = exec_sh(
            page,
            r#"sleep 10 & p=$!; kill -KILL $p; wait $p; echo status:$?"#,
            ExecOpts::default(),
        )?;
        ensure(
            killed.stdout.contains("status:137"),
            format!("SIGKILL wait status failed: {killed:?}"),
        )?;

        // Interactive `sh -i` + Ctrl+C preserving `$$` (idle prompt AND while `yes` floods stdout).
        page.clear_requests();
        run_terminal(page, "sh -i", false)?;
        term.wait_for(
            Duration::from_secs(15),
            POLL,
            "document.querySelector('#viewport')?.dataset.state === 'busy'",
        )?;
        term.wait_for(
            Duration::from_secs(15),
            POLL,
            r#"/\n[$#]\s*$/.test(document.querySelector('#screen')?.innerText || '')"#,
        )?;
        send_terminal_line(&term, "echo shell:$$")?;
        let sh_pid = poll_until(
            Duration::from_secs(15),
            POLL,
            "interactive sh -i PID line",
            || {
                let text = terminal_screen_text(&term)?;
                for line in text.lines() {
                    if let Some(pid) = line.trim().strip_prefix("shell:")
                        && !pid.is_empty()
                        && pid.bytes().all(|b| b.is_ascii_digit())
                    {
                        return Ok(Some(pid.to_owned()));
                    }
                }
                Ok(None)
            },
        )?;

        terminal_ctrl_c(&term)?;
        term.wait_for(
            Duration::from_secs(15),
            POLL,
            r#"/\^C[\s\S]*\n[$#]\s*$/.test(document.querySelector('#screen')?.innerText || '')"#,
        )?;
        let still_busy = term.evaluate("document.querySelector('#viewport')?.dataset.state")?;
        ensure(
            still_busy == "busy",
            format!("sh -i exited on Ctrl+C: state={still_busy}"),
        )?;

        send_terminal_line(&term, "echo recovered:$$")?;
        wait_terminal_contains(&term, &format!("recovered:{sh_pid}"), Duration::from_secs(15))?;

        send_terminal_line(&term, "yes")?;
        term.wait_for(
            Duration::from_secs(15),
            POLL,
            r#"/^y\s*\ny\s*$/m.test(document.querySelector('#screen')?.innerText || '')"#,
        )?;
        terminal_ctrl_c(&term)?;
        term.wait_for(
            Duration::from_secs(15),
            POLL,
            r#"/\n[$#]\s*$/.test(document.querySelector('#screen')?.innerText || '')"#,
        )?;
        send_terminal_line(&term, "echo survived:$$")?;
        wait_terminal_contains(&term, &format!("survived:{sh_pid}"), Duration::from_secs(15))?;

        send_terminal_line(&term, "exit")?;
        term.wait_for(
            Duration::from_secs(15),
            POLL,
            "document.querySelector('#viewport')?.dataset.state === 'idle'",
        )?;

        let kill_rpcs: Vec<_> = page
            .requested_posts()
            .into_iter()
            .filter(|r| {
                url_pathname(&r.url) == "/api/sys"
                    && r.post_data.as_deref().is_some_and(|b| b.contains("\"kill\""))
            })
            .collect();
        ensure(
            kill_rpcs.is_empty(),
            format!("expected ZERO /api/sys kill RPCs, got: {kill_rpcs:?}"),
        )?;
    }

    // 2. WASI `exec`, `fork`, and controlling-TTY (`TIOCGSID`/`TIOCSCTTY`/`TIOCNOTTY`) smoke.
    {
        let base = format!("/tmp/wasi-rt-{}", unique_suffix());
        page_mkdirp(page, &base, 0o755, false)?;
        let res = (|| -> Result<()> {
            // Upload negative & positive loader fixtures + WASIX fork & ctty modules.
            page_put(page, &format!("{base}/script.sh"), b"echo no\n", 0o755, true, false)?;
            page_put(page, &format!("{base}/bad-import"), &build_bad_import_wasm(), 0o755, true, false)?;
            page_put(page, &format!("{base}/no-start"), &build_no_start_wasm(), 0o755, true, false)?;
            page_put(page, &format!("{base}/no-memory"), &build_no_memory_wasm(), 0o755, true, false)?;
            page_put(page, &format!("{base}/import-memory"), &build_imported_memory_wasm(), 0o755, true, false)?;
            page_put(page, &format!("{base}/plain"), &build_imported_memory_wasm(), 0o644, true, false)?;
            page_put(page, &format!("{base}/fork-wait"), &build_fork_wait_wasm(), 0o755, true, false)?;
            page_put(page, &format!("{base}/fork-pipe"), &build_fork_pipe_wasm(), 0o755, true, false)?;
            page_put(page, &format!("{base}/ctty-leader"), &build_ctty_leader_wasm(), 0o755, true, false)?;

            // Execute-only (`0111`) copy of `/usr/bin/coreutils` runs via exec token.
            exec_sh(
                page,
                &format!("mkdir -p {base}/x && cp /usr/bin/coreutils {base}/x/coreutils && chmod 111 {base}/x/coreutils"),
                ExecOpts::default(),
            )?;

            let try_exec = |path: &str, argv: &[&str]| -> Result<Value> {
                page.evaluate_async(&format!(
                    r#"(async () => {{
                        try {{
                            let stderr = '';
                            const res = await window.os.exec([{{ path: {path}, argv: {argv} }}], {{
                                cwd: {cwd},
                                stdin: '',
                                onOutput(fd, text) {{ if (fd === 2) stderr += text; }},
                            }});
                            return {{ status: res.status, stdout: res.stdout || '', stderr }};
                        }} catch (err) {{
                            return {{ error: err.message || String(err) }};
                        }}
                    }})()"#,
                    path = json!(path),
                    argv = json!(argv),
                    cwd = json!(base),
                ))
            };

            ensure(
                try_exec(&format!("{base}/script.sh"), &["./script.sh"])?["error"]
                    .as_str()
                    .is_some_and(|s| s.contains("Exec format error")),
                "script.sh must fail Exec format error",
            )?;
            ensure(
                try_exec(&format!("{base}/bad-import"), &["./bad-import"])?["error"]
                    .as_str()
                    .is_some_and(|s| s.contains("unknown import foo.bar")),
                "bad-import must report unknown import foo.bar",
            )?;
            ensure(
                try_exec(&format!("{base}/no-start"), &["./no-start"])?["error"]
                    .as_str()
                    .is_some_and(|s| s.contains("no _start")),
                "no-start must report no _start",
            )?;
            ensure(
                try_exec(&format!("{base}/no-memory"), &["./no-memory"])?["error"]
                    .as_str()
                    .is_some_and(|s| s.contains("no memory")),
                "no-memory must report no memory",
            )?;
            ensure(
                try_exec(&format!("{base}/plain"), &["./plain"])?["error"]
                    .as_str()
                    .is_some_and(|s| s.contains("Permission denied")),
                "0644 binary must fail Permission denied",
            )?;
            ensure(
                try_exec(&format!("{base}/import-memory"), &["./import-memory"])?["status"] == 0,
                "imported memory (3..4 pages) module must exit 0",
            )?;
            let x_only = try_exec(
                &format!("{base}/x/coreutils"),
                &["./x/coreutils", "seq", "2"],
            )?;
            ensure(
                x_only["status"] == 0 && x_only["stdout"].as_str().unwrap_or("").trim() == "1\n2",
                format!("0111 x-only coreutils failed: {x_only}"),
            )?;

            // Pipeline exit status follows the LAST stage regardless of completion order.
            let pipe_ok = page.evaluate_async(
                r#"(async () => {
                    const a = (await window.os.exec([{ argv: ['false'] }, { argv: ['sleep', '0.3'] }], { cwd: '/', tty: false })).status;
                    const b = (await window.os.exec([{ argv: ['sleep', '0.3'] }, { argv: ['false'] }], { cwd: '/', tty: false })).status;
                    return { a, b };
                })()"#,
            )?;
            ensure(
                pipe_ok == json!({ "a": 0, "b": 1 }),
                format!("unexpected pipeline exit statuses: {pipe_ok}"),
            )?;

            // WASIX fork-wait & fork-pipe with ZERO /api/sys process RPCs.
            page.clear_requests();
            let fw = exec_cmd_ok(
                page,
                &[&format!("{base}/fork-wait")],
                ExecOpts {
                    cwd: Some(&base),
                    ..ExecOpts::default()
                },
            )?;
            ensure(
                fw.stdout.trim() == "child\nparent 7\nstat",
                format!("fork-wait unexpected stdout: {:?}", fw.stdout),
            )?;
            let fp = exec_cmd_ok(
                page,
                &[&format!("{base}/fork-pipe")],
                ExecOpts {
                    cwd: Some(&base),
                    ..ExecOpts::default()
                },
            )?;
            ensure(
                fp.stdout.trim() == "through pipe\neof",
                format!("fork-pipe unexpected stdout: {:?}", fp.stdout),
            )?;
            let proc_sys_posts: Vec<_> = page
                .requested_posts()
                .into_iter()
                .filter(|r| url_pathname(&r.url) == "/api/sys")
                .collect();
            ensure(
                proc_sys_posts.is_empty(),
                format!("local WASIX fork unexpectedly posted /api/sys: {proc_sys_posts:?}"),
            )?;

            // Controlling-TTY (`TIOCGSID` / `TIOCSCTTY` / `TIOCNOTTY`) smoke.
            let ctty = exec_cmd_ok(
                page,
                &[&format!("{base}/ctty-leader")],
                ExecOpts {
                    cwd: Some(&base),
                    tty: true,
                    ..ExecOpts::default()
                },
            )?;
            let normalized = ctty.stdout.replace("\r\n", "\n");
            let results: Vec<Value> = normalized
                .lines()
                .filter(|l| l.starts_with('{'))
                .map(|l| {
                    serde_json::from_str::<Value>(l)
                        .map(|v| v["results"][0].clone())
                        .map_err(|e| CdpError::Message(format!("parse ctty json line {l:?}: {e}")))
                })
                .collect::<Result<Vec<_>>>()?;
            ensure(
                results.len() == 8
                    && results[0]["ok"]["sid"].as_u64().unwrap_or(0) > 1
                    && results[1] == json!({ "ok": {} })
                    && results[2] == json!({ "ok": {} })
                    && results[3]["err"]["errno"] == "ENOTTY"
                    && results[4]["err"]["errno"] == "ENOTTY"
                    && results[5] == json!({ "ok": {} })
                    && results[6] == results[0]
                    && results[7]["err"]["errno"] == "EBADF"
                    && normalized.contains("leader-ok"),
                format!("unexpected ctty-leader output:\n{normalized}\nresults={results:?}"),
            )?;
            Ok(())
        })();
        let _ = page_rmrf(page, &base, false);
        res?;
    }

    // 3. Cross-Worker `SCM_RIGHTS` attenuated CloudFs fd + sender `SIGKILL` revocation (U-10).
    if ctx.is_wrangler {
        ctx.ensure_root_bootstrapped()?;
        let password = admin_password(ctx)?;
        let mut root = ctx.http_client()?;
        let login = ctx.login_root(&mut root)?;
        ensure(
            login.ok(),
            format!("U-10 root login failed HTTP {}: {}", login.status(), login.text()),
        )?;

        let u10_slug = format!("u10-{}", unique_suffix());
        let u10_claim =
            api_create_personal_cloudfs_claim(&mut root, &u10_slug[..u10_slug.len().min(20)])?;
        let cloud_dir = format!("/tmp/afunix-u10-{}", unique_suffix());
        let secret1_srv = format!("{cloud_dir}/secret-1.txt");
        let secret2_srv = format!("{cloud_dir}/secret-2.txt");
        let secret1_mnt = format!("/mnt/cloud{secret1_srv}");
        let secret2_mnt = format!("/mnt/cloud{secret2_srv}");
        api_cloudfs_mkdirp(&mut root, &u10_claim, &cloud_dir, 0o755)?;
        api_cloudfs_put(&mut root, &u10_claim, &secret1_srv, b"top-secret-cloud-data", 0o600)?;
        api_cloudfs_put(&mut root, &u10_claim, &secret2_srv, b"forbidden-second-file", 0o600)?;

        let u10_res = (|| -> Result<()> {
            let u_ctx = ctx.browser.new_context()?;
            let upage = u_ctx.new_page()?;
            upage.navigate(&format!("{url}/login"))?;
            upage.wait_for(READY, POLL, "document.readyState === 'complete'")?;

            // Authenticate browser context as Cloud root via PQC challenge auth so client-kernel mounts CloudFs for sender.
            let ok_login = browser_cloud_login(&upage, "root", &password)?;
            ensure(ok_login["ok"] == true, "U-10 page cloud login failed")?;

            let sock_path = format!("/run/u10-{}.sock", unique_suffix());
            let srv_b64 = STANDARD.encode(build_u10_sender_wasm(&secret1_mnt, &sock_path));
            let cli_b64 = STANDARD.encode(build_u10_receiver_wasm(&secret2_mnt, &sock_path));

            // Run both unrelated process Workers on a dedicated `/client-kernel.js` instance:
            // sender runs as root with CloudFs, then ambient account drops to guest (uid 65534),
            // receiver reads attenuated fd & fails secret2, host SIGKILLs sender, receiver sees EACCES!
            let outcome = upage.evaluate_async(&format!(
                r#"(async () => {{
                    const ROOT = {{ uid: 0, gid: 0, groups: [0], user: 'root', group: 'root', home: '/root', shell: '/usr/bin/dash', signed_in: true }};
                    const GUEST = {{ uid: 65534, gid: 65534, groups: [65534], user: 'guest', group: 'guest', home: '/tmp', shell: '/usr/bin/dash', signed_in: false }};
                    const CLOUD_ROOT = {{ cloudUser: 'root', cloudUid: 0, cloudGid: 0, cloudGroups: [0], scope: {{ cloud_fs: true, devices: ['archive', 'media', 'snd'], containers: false, relay: false }} }};
                    const port = new Worker('/client-kernel.js');
                    const pending = new Map();
                    const runs = new Map();
                    let next = 0;
                    const req = (type, args = {{}}) => new Promise(resolve => {{
                        const id = ++next;
                        pending.set(id, resolve);
                        port.postMessage({{ v: 2, id, type, args }});
                    }});
                    port.onmessage = ({{ data }}) => {{
                        if (data?.id != null) {{
                            pending.get(data.id)?.(data);
                            pending.delete(data.id);
                            return;
                        }}
                        const ev = data?.value;
                        const run = runs.get(ev?.run);
                        if (!run) return;
                        if (ev.type === 'output') {{
                            run.output += ev.text;
                            void req('run_output_ack', {{ run: ev.run, sequence: ev.sequence }});
                        }}
                    }};
                    const writeWasm = async (path, b64) => {{
                        const bin = atob(b64);
                        const bytes = new Uint8Array(bin.length);
                        for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
                        const opened = await req('vfs_sys', {{ batch: {{ calls: [{{ open: {{ path, flags: 1 | 64 | 512, mode: 0o755 }} }}] }} }});
                        const fd = opened.ok.results[0].ok.fd;
                        await req('vfs_pwrite_chunk', {{ fd, offset: 0, data: bytes }});
                        await req('vfs_sys', {{ batch: {{ calls: [{{ close: {{ fd }} }}, {{ chmod: {{ path, mode: 0o755 }} }}] }} }});
                    }};
                    const start = (id, path) => {{
                        const run = {{ output: '', result: null }};
                        runs.set(id, run);
                        run.done = req('run', {{
                            run: id,
                            stages: [{{ path, argv: [path] }}],
                            options: {{ tty: false, streamOutput: true }},
                        }}).then(r => {{ run.result = r; }});
                    }};
                    const waitOut = async (id, needle) => {{
                        const deadline = Date.now() + 25000;
                        while (Date.now() < deadline) {{
                            const r = runs.get(id);
                            if (r.output.includes(needle)) return;
                            if (r.result) throw new Error(id + ' exited early before ' + needle + ': ' + JSON.stringify(r));
                            await new Promise(res => setTimeout(res, 50));
                        }}
                        throw new Error('timeout waiting for ' + needle + ' on ' + id + ': ' + runs.get(id).output);
                    }};
                    const waitDone = async id => {{
                        const deadline = Date.now() + 25000;
                        while (Date.now() < deadline) {{
                            const r = runs.get(id);
                            if (r.result) return r;
                            await new Promise(res => setTimeout(res, 50));
                        }}
                        throw new Error('timeout waiting for exit of ' + id + ': ' + runs.get(id).output);
                    }};
                    try {{
                        await req('machine_init_leave');
                        await req('sync_account', ROOT);
                        await req('cloud_sign_in', CLOUD_ROOT);
                        const attClaim = await req('attach_cloud_sysroot', {{
                            sysroot_id: {u10_sr_id},
                            org_slug: {u10_org},
                            namespace_slug: {u10_ns},
                            slug: {u10_sr_slug},
                            backing: 'cloudfs',
                            read_only: false,
                            mountpoint: '/mnt/cloud',
                            claim_generation: {u10_gen},
                        }});
                        if (attClaim?.err) throw new Error('attach_cloud_sysroot: ' + JSON.stringify(attClaim.err));
                        await req('vfs_sys', {{ batch: {{ calls: [{{ mkdir: {{ path: '/tmp/u10', mode: 0o755 }} }}] }} }});
                        await writeWasm('/tmp/u10/srv.wasm', {srv_b64});
                        await writeWasm('/tmp/u10/cli.wasm', {cli_b64});

                        start('srv', '/tmp/u10/srv.wasm');
                        await waitOut('srv', 'U10_READY');

                        // Drop ambient local account to guest (uid 65534, cloud_access=false)
                        // while keeping the Cloud session alive for the already-running root sender.
                        await req('sync_account', GUEST);

                        start('cli', '/tmp/u10/cli.wasm');
                        await waitOut('cli', 'ATTENUATED_OK');

                        // SIGKILL root sender -> revokes remote credential immediately & sends EOF.
                        await req('run_signal', {{ run: 'srv', signal: 9 }});
                        const cliDone = await waitDone('cli');
                        await waitDone('srv');
                        const sockStats = (await req('run_sock_stats')).ok;
                        return {{
                            cliStatus: cliDone.result?.ok?.status ?? -1,
                            cliOut: cliDone.output,
                            sockStats,
                        }};
                    }} finally {{
                        port.terminate();
                    }}
                }})()"#,
                srv_b64 = json!(srv_b64),
                cli_b64 = json!(cli_b64),
                u10_sr_id = json!(u10_claim.sysroot_id),
                u10_org = json!(u10_claim.org_slug),
                u10_ns = json!(u10_claim.ns_slug),
                u10_sr_slug = json!(u10_claim.slug),
                u10_gen = u10_claim.generation,
            ))?;
            ensure(
                outcome["cliStatus"] == 0
                    && outcome["cliOut"]
                        .as_str()
                        .is_some_and(|s| s.contains("ATTENUATED_OK") && s.contains("REVOKED_OK")),
                format!("U-10 SCM_RIGHTS attenuation/revocation failed: {outcome}"),
            )?;
            no_exceptions(&upage)
        })();

        let _ = api_delete_cloudfs_claim(&mut root, &u10_claim);
        u10_res?;
    }

    no_exceptions(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wasm_builders_emit_valid_headers_and_exports() {
        for (name, bytes) in [
            ("kb08", build_kb08_summary_wasm()),
            ("bad-import", build_bad_import_wasm()),
            ("no-start", build_no_start_wasm()),
            ("no-memory", build_no_memory_wasm()),
            ("import-memory", build_imported_memory_wasm()),
            ("fork-wait", build_fork_wait_wasm()),
            ("fork-pipe", build_fork_pipe_wasm()),
            ("ctty-leader", build_ctty_leader_wasm()),
            ("u10-srv", build_u10_sender_wasm("/mnt/cloud/a", "/run/a.sock")),
            ("u10-cli", build_u10_receiver_wasm("/mnt/cloud/b", "/run/a.sock")),
        ] {
            assert_eq!(
                &bytes[..8],
                b"\x00asm\x01\x00\x00\x00",
                "invalid wasm header for {name}"
            );
            // Walk every section header to verify exact framing and ascending section IDs.
            let mut pos = 8usize;
            let mut prev_id = 0u8;
            while pos < bytes.len() {
                let sec_id = bytes[pos];
                pos += 1;
                assert!(sec_id > prev_id, "non-ascending section id {sec_id} in {name}");
                prev_id = sec_id;
                let mut len = 0usize;
                let mut shift = 0u32;
                loop {
                    let b = bytes[pos];
                    pos += 1;
                    len |= usize::from(b & 0x7F) << shift;
                    if b & 0x80 == 0 {
                        break;
                    }
                    shift += 7;
                }
                assert!(pos + len <= bytes.len(), "truncated section {sec_id} in {name}");
                pos += len;
            }
            assert_eq!(pos, bytes.len(), "trailing bytes in {name}");
        }
        assert!(
            build_kb08_summary_wasm()
                .windows(b"browser-kb08-ok".len())
                .any(|w| w == b"browser-kb08-ok")
        );
        assert!(
            build_fork_wait_wasm()
                .windows(b"__stack_pointer".len())
                .any(|w| w == b"__stack_pointer")
        );
    }

    #[test]
    fn service_field_extracts_exact_keys_without_substring_false_positives() {
        let out = "Unit: kubelet.service\nState: inactive\nEnabled: yes\nNote: none\n";
        assert_eq!(service_field(out, "Unit"), Some("kubelet.service"));
        assert_eq!(service_field(out, "State"), Some("inactive"));
        assert_eq!(service_field(out, "Enabled"), Some("yes"));
        assert_eq!(service_field(out, "Missing"), None);
    }

    #[test]
    fn ipv4_icmp_and_udp_echo_flipper_swaps_endpoints_and_recomputes_checksum() {
        // Minimal 28-byte IPv4 + ICMP Echo Request (10.0.0.2 -> 10.0.0.3, id=1, seq=2)
        let mut icmp = vec![0u8; 28];
        icmp[0] = 0x45;
        icmp[2..4].copy_from_slice(&28u16.to_be_bytes());
        icmp[8] = 64;
        icmp[9] = 1; // ICMP
        icmp[12..16].copy_from_slice(&[10, 0, 0, 2]);
        icmp[16..20].copy_from_slice(&[10, 0, 0, 3]);
        icmp[20] = 8; // Echo Request
        icmp[24..26].copy_from_slice(&1u16.to_be_bytes());
        icmp[26..28].copy_from_slice(&2u16.to_be_bytes());
        let reply = flip_echo_reply(&icmp).expect("ICMP reply");
        assert_eq!(&reply[12..16], &[10, 0, 0, 3]);
        assert_eq!(&reply[16..20], &[10, 0, 0, 2]);
        assert_eq!(reply[20], 0); // Echo Reply
        assert_eq!(internet_checksum(&reply[20..]), 0);

        // Minimal 32-byte IPv4 + UDP (sport=1234, dport=5555, payload="ping")
        let mut udp = vec![0u8; 32];
        udp[0] = 0x45;
        udp[2..4].copy_from_slice(&32u16.to_be_bytes());
        udp[8] = 64;
        udp[9] = 17; // UDP
        udp[12..16].copy_from_slice(&[10, 0, 0, 2]);
        udp[16..20].copy_from_slice(&[10, 0, 0, 3]);
        udp[20..22].copy_from_slice(&1234u16.to_be_bytes());
        udp[22..24].copy_from_slice(&5555u16.to_be_bytes());
        udp[24..26].copy_from_slice(&12u16.to_be_bytes());
        udp[28..32].copy_from_slice(b"ping");
        let udp_reply = flip_echo_reply(&udp).expect("UDP reply");
        assert_eq!(&udp_reply[12..16], &[10, 0, 0, 3]);
        assert_eq!(&udp_reply[16..20], &[10, 0, 0, 2]);
        assert_eq!(u16::from_be_bytes([udp_reply[20], udp_reply[21]]), 5555);
        assert_eq!(u16::from_be_bytes([udp_reply[22], udp_reply[23]]), 1234);
        assert_eq!(&udp_reply[28..32], b"ping");
    }

    #[test]
    fn zip_and_tar_builders_produce_valid_headers() {
        let z = zip_of(&[("hello.txt", b"world")]);
        assert_eq!(&z[0..4], &0x0403_4B50u32.to_le_bytes());
        assert_eq!(&z[z.len() - 22..z.len() - 18], &0x0605_4B50u32.to_le_bytes());

        let t = build_single_file_tar("usr/bin/a.wasm", b"\x00asm", 0o755);
        assert_eq!(t.len(), 512 + 512 + 1024);
        assert_eq!(&t[257..263], b"ustar\0");
        assert_eq!(&t[512..516], b"\x00asm");
    }
}
