//! Browser & live-Worker E2E suites for Cloud IAM, Multi-Tenant Sysroots,
//! ServiceAuth v2, CloudFS v2, and Instance/Process Security.

use super::SuiteContext;
use super::common::{
    ExecOpts, NamedCloudfsClaim, POLL, READY, api_bootstrap_root, api_cloudfs_mkdirp,
    api_cloudfs_put, api_create_personal_cloudfs_claim, api_delete_cloudfs_claim, api_login,
    api_login_with_opts, api_pqc_sudo, api_register_user, api_register_user_with_enrollment,
    attach_cloudfs_claim, browser_cloud_login, cloud_sign_in, cloud_sign_out, cloud_status,
    default_cloud_scope, exec_cmd, exec_cmd_ok, exec_sh, no_exceptions, open_app, page_call,
    page_errno, settings_frame, unique_suffix, wait_for_desktop_ready, wait_visible,
};
use super::suites::Suite;
use crate::cdp::{
    CdpError, HttpClient, HttpResponse, OpaqueFrame, Page, Result, generate_ml_dsa_87_sa_keypair,
    ml_dsa_87_public_jwk, rsa_test_public_jwk, sign_ml_dsa_87_jwt, sign_ml_dsa_87_jwt_from_jwk,
    sign_rs256_test_jwt,
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use std::fmt;
use std::fs::File;
use std::io::Read;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub fn suites() -> Vec<Suite> {
    vec![
        Suite {
            name: "cloud-signin-auth",
            run: cloud_signin_auth,
        },
        Suite {
            name: "cloudfs-instance-isolation",
            run: cloudfs_instance_isolation,
        },
        Suite {
            name: "cloud-track-b1-sysroots",
            run: cloud_track_b1_sysroots,
        },
        Suite {
            name: "cloud-track-b2-iam",
            run: cloud_track_b2_iam,
        },
        Suite {
            name: "cloud-track-b3-sa-oidc",
            run: cloud_track_b3_sa_oidc,
        },
        Suite {
            name: "volume-e2ee-wave-e",
            run: volume_e2ee_wave_e,
        },
        Suite {
            name: "phase2-tenancy-and-claims",
            run: phase2_tenancy_and_claims,
        },
        Suite {
            name: "phase3-catalog-and-boot",
            run: phase3_catalog_and_boot,
        },
    ]
}

// ---------------------------------------------------------------------------
// Shared assertion, random, HTTP, ServiceAuth v2, CloudFS v2, and DOM helpers
// ---------------------------------------------------------------------------

fn fail(msg: impl Into<String>) -> CdpError {
    CdpError::Message(msg.into())
}

fn ensure(cond: bool, msg: impl Into<String>) -> Result<()> {
    if cond { Ok(()) } else { Err(fail(msg)) }
}

fn ensure_eq<T, U>(actual: T, expected: U, label: &str) -> Result<()>
where
    T: PartialEq<U> + fmt::Debug,
    U: fmt::Debug,
{
    if actual == expected {
        Ok(())
    } else {
        Err(fail(format!(
            "{label}: expected {expected:?}, got {actual:?}"
        )))
    }
}

fn ensure_val(actual: &Value, expected: Value, label: &str) -> Result<()> {
    if actual == &expected {
        Ok(())
    } else {
        Err(fail(format!(
            "{label}: expected {expected:?}, got {actual:?}"
        )))
    }
}

fn rand_bytes(len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    let mut f = File::open("/dev/urandom")?;
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn rand_bytes_32() -> Result<[u8; 32]> {
    let mut buf = [0u8; 32];
    let mut f = File::open("/dev/urandom")?;
    f.read_exact(&mut buf)?;
    Ok(buf)
}

fn rand_hex(num_bytes: usize) -> Result<String> {
    let bytes = rand_bytes(num_bytes)?;
    let mut out = String::with_capacity(num_bytes * 2);
    for b in bytes {
        use std::fmt::Write;
        let _ = write!(&mut out, "{b:02x}");
    }
    Ok(out)
}

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn url_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            use std::fmt::Write;
            let _ = write!(&mut out, "%{b:02X}");
        }
    }
    out
}

fn full_scope() -> Value {
    json!({
        "cloud_fs": true,
        "devices": ["archive", "media", "snd"],
        "containers": true,
        "relay": true,
    })
}

fn no_cloud_scope() -> Value {
    json!({
        "cloud_fs": false,
        "devices": [],
        "containers": false,
        "relay": false,
    })
}

fn api_json(
    client: &mut HttpClient,
    method: &str,
    path: &str,
    body: Option<&Value>,
    extra_headers: &[(&str, &str)],
) -> Result<(u16, Value, String)> {
    let body_bytes = match body {
        Some(v) => Some(
            serde_json::to_vec(v)
                .map_err(|e| fail(format!("serialize JSON for {method} {path}: {e}")))?,
        ),
        None => None,
    };
    let mut headers: Vec<(&str, &str)> = extra_headers.to_vec();
    if body_bytes.is_some()
        && !headers
            .iter()
            .any(|(k, _)| k.eq_ignore_ascii_case("Content-Type"))
    {
        headers.push(("Content-Type", "application/json"));
    }
    let resp = client.request(method, path, &headers, body_bytes.as_deref())?;
    let status = resp.status();
    let text = resp.text();
    let parsed = serde_json::from_str::<Value>(&text).unwrap_or(Value::Null);
    Ok((status, parsed, text))
}

fn sys_calls(client: &mut HttpClient, calls: Value) -> Result<Vec<Value>> {
    let resp = client.post_json("/api/sys", &[], &json!({ "calls": calls }))?;
    ensure(
        resp.ok(),
        format!("/api/sys failed ({}): {}", resp.status(), resp.text()),
    )?;
    let body = resp.json()?;
    body["results"]
        .as_array()
        .cloned()
        .ok_or_else(|| fail(format!("missing results array in /api/sys: {body}")))
}

fn sys_call(client: &mut HttpClient, call: Value) -> Result<Value> {
    let results = sys_calls(client, json!([call]))?;
    let first = results
        .into_iter()
        .next()
        .ok_or_else(|| fail("empty /api/sys batch"))?;
    if let Some(ok) = first.get("ok") {
        Ok(ok.clone())
    } else {
        Err(fail(format!("/api/sys call failed: {first}")))
    }
}

fn sys_rmrf(client: &mut HttpClient, path: &str) -> Result<()> {
    let found = sys_calls(client, json!([{ "lstat": { "path": path } }]))?;
    let Some(first) = found.first() else {
        return Ok(());
    };
    if let Some(err) = first.get("err") {
        if err["errno"] == "ENOENT" {
            return Ok(());
        }
        return Err(fail(format!("lstat({path}): {err}")));
    }
    let mode = first["ok"]["mode"].as_u64().unwrap_or(0);
    if (mode & 0o170000) != 0o040000 {
        let _ = sys_calls(client, json!([{ "unlink": { "path": path } }]))?;
        return Ok(());
    }
    let listed = sys_calls(client, json!([{ "getdents": { "path": path } }]))?;
    if let Some(entries) = listed.first().and_then(|v| v["ok"].as_array()) {
        let base = path.trim_end_matches('/');
        for entry in entries {
            if let Some(name) = entry["name"].as_str() {
                sys_rmrf(client, &format!("{base}/{name}"))?;
            }
        }
    }
    let _ = sys_calls(client, json!([{ "rmdir": { "path": path } }]))?;
    Ok(())
}

fn service_auth_raw(client: &mut HttpClient, payload: &Value) -> Result<(u16, Value)> {
    let resp = client.post_json("/api/service-auth", &[], payload)?;
    let status = resp.status();
    let body = resp.json().unwrap_or_else(|_| json!({ "raw": resp.text() }));
    Ok((status, body))
}

struct AttachedInstance {
    instance_id: String,
    host_proof: String,
}

#[derive(Clone, Debug)]
struct MintedCred {
    token: String,
    pid: u64,
}

impl AttachedInstance {
    fn attach(client: &mut HttpClient) -> Result<Self> {
        let instance_id = format!("inst-{}", rand_hex(12)?);
        let host_proof = rand_hex(32)?;
        let (status, body) = service_auth_raw(
            client,
            &json!({
                "attach_instance": {
                    "instance": { "instance": instance_id, "host": "xtask-e2e" },
                    "host_proof": host_proof,
                }
            }),
        )?;
        ensure(
            (200..300).contains(&status),
            format!("attach_instance failed ({status}): {body}"),
        )?;
        Ok(Self {
            instance_id,
            host_proof,
        })
    }

    fn next_pid() -> u64 {
        static PID: AtomicU64 = AtomicU64::new(200);
        PID.fetch_add(1, Ordering::Relaxed)
    }

    fn mint(
        &self,
        client: &mut HttpClient,
        scope: Value,
        cloud_access: bool,
        cgroup: &str,
        sudo: bool,
    ) -> Result<MintedCred> {
        let (status, body) = service_auth_raw(
            client,
            &json!({
                "mint_service_cred": {
                    "instance_id": self.instance_id,
                    "host_proof": self.host_proof,
                    "scope": scope,
                    "cloud_access": cloud_access,
                    "umask": 0o022,
                    "cgroup": cgroup,
                    "sudo": sudo,
                }
            }),
        )?;
        ensure(
            (200..300).contains(&status),
            format!("mint_service_cred failed ({status}): {body}"),
        )?;
        let token = body["cred"]["token"]
            .as_str()
            .ok_or_else(|| fail(format!("mint_service_cred missing token: {body}")))?
            .to_owned();
        Ok(MintedCred {
            token,
            pid: Self::next_pid(),
        })
    }

    fn derive(
        &self,
        client: &mut HttpClient,
        parent_token: &str,
        scope: Value,
        cloud_access: bool,
        revoke_parent: bool,
    ) -> Result<MintedCred> {
        let (status, body) = service_auth_raw(
            client,
            &json!({
                "derive_service_cred": {
                    "instance_id": self.instance_id,
                    "host_proof": self.host_proof,
                    "parent_token": parent_token,
                    "scope": scope,
                    "cloud_access": cloud_access,
                    "revoke_parent": revoke_parent,
                }
            }),
        )?;
        ensure(
            (200..300).contains(&status),
            format!("derive_service_cred failed ({status}): {body}"),
        )?;
        let token = body["cred"]["token"]
            .as_str()
            .ok_or_else(|| fail(format!("derive_service_cred missing token: {body}")))?
            .to_owned();
        Ok(MintedCred {
            token,
            pid: Self::next_pid(),
        })
    }

    fn revoke(&self, client: &mut HttpClient, tokens: &[&str]) -> Result<()> {
        let (status, body) = service_auth_raw(
            client,
            &json!({
                "revoke_tokens": {
                    "instance_id": self.instance_id,
                    "host_proof": self.host_proof,
                    "tokens": tokens,
                }
            }),
        )?;
        ensure(
            (200..300).contains(&status),
            format!("revoke_tokens failed ({status}): {body}"),
        )
    }

    fn detach(&self, client: &mut HttpClient) -> Result<()> {
        let (status, body) = service_auth_raw(
            client,
            &json!({
                "detach_instance": {
                    "instance_id": self.instance_id,
                    "host_proof": self.host_proof,
                }
            }),
        )?;
        ensure(
            (200..300).contains(&status),
            format!("detach_instance failed ({status}): {body}"),
        )
    }
}

std::thread_local! {
    static ACTIVE_CLOUDFS_CLAIM: std::cell::RefCell<Option<(String, String)>> =
        const { std::cell::RefCell::new(None) };
}

struct ActiveClaimGuard(Option<(String, String)>);

impl ActiveClaimGuard {
    fn enter(claim: &NamedCloudfsClaim) -> Self {
        let prev = ACTIVE_CLOUDFS_CLAIM.with(|slot| {
            slot.replace(Some((claim.sysroot_id.clone(), claim.gen_string())))
        });
        Self(prev)
    }
}

impl Drop for ActiveClaimGuard {
    fn drop(&mut self) {
        let prev = self.0.take();
        ACTIVE_CLOUDFS_CLAIM.with(|slot| {
            *slot.borrow_mut() = prev;
        });
    }
}

fn fs_rpc(
    client: &mut HttpClient,
    credential: &str,
    session: Option<&Value>,
    call: Value,
    version: u64,
    instance_id: Option<&str>,
) -> Result<(u16, Value, String)> {
    let claim_pair = ACTIVE_CLOUDFS_CLAIM.with(|slot| slot.borrow().clone());
    let mut headers: Vec<(&str, &str)> = Vec::new();
    if let Some(inst) = instance_id {
        headers.push(("X-OS-Instance", inst));
    }
    if let Some((ref sr_id, ref gen_str)) = claim_pair {
        headers.push(("X-OS-Sysroot", sr_id.as_str()));
        headers.push(("X-OS-Sysroot-Generation", gen_str.as_str()));
    }
    let body = json!({
        "version": version,
        "credential": credential,
        "session": session.cloned().unwrap_or(Value::Null),
        "call": call,
    });
    api_json(client, "POST", "/api/fs", Some(&body), &headers)
}

fn fs_rpc_ok(
    client: &mut HttpClient,
    credential: &str,
    session: Option<&Value>,
    call: Value,
    instance_id: &str,
) -> Result<Value> {
    let (status, body, text) = fs_rpc(client, credential, session, call, 2, Some(instance_id))?;
    ensure(
        (200..300).contains(&status),
        format!("/api/fs expected 2xx, got {status}: {text}"),
    )?;
    Ok(body)
}

fn fs_rpc_err(
    client: &mut HttpClient,
    credential: &str,
    session: Option<&Value>,
    call: Value,
    version: u64,
    instance_id: Option<&str>,
    expected_errno: &str,
) -> Result<()> {
    let (status, body, text) = fs_rpc(client, credential, session, call, version, instance_id)?;
    ensure(
        !(200..300).contains(&status) || body.get("errno").is_some(),
        format!("/api/fs expected error {expected_errno}, got {status}: {text}"),
    )?;
    ensure_eq(
        body["errno"].as_str().unwrap_or(""),
        expected_errno,
        "/api/fs errno",
    )
}

fn fs_data_raw(
    client: &mut HttpClient,
    instance_id: Option<&str>,
    header_json_str: &str,
    data: &[u8],
) -> Result<HttpResponse> {
    let claim_pair = ACTIVE_CLOUDFS_CLAIM.with(|slot| slot.borrow().clone());
    let mut headers: Vec<(&str, &str)> = vec![("X-OS-Filesystem", header_json_str)];
    if let Some(inst) = instance_id {
        headers.push(("X-OS-Instance", inst));
    }
    if let Some((ref sr_id, ref gen_str)) = claim_pair {
        headers.push(("X-OS-Sysroot", sr_id.as_str()));
        headers.push(("X-OS-Sysroot-Generation", gen_str.as_str()));
    }
    client.post_bytes("/api/fs/data", &headers, data)
}

fn open_opts_rw(create_new: bool) -> Value {
    json!({
        "read": true,
        "write": true,
        "append": false,
        "append_implies_write": false,
        "truncate": false,
        "create": create_new,
        "create_new": create_new,
        "exec": false,
        "path": false,
    })
}

fn frame_wait_visible(frame: &OpaqueFrame<'_>, selector: &str) -> Result<()> {
    frame.wait_for(
        READY,
        POLL,
        &format!(
            r#"(() => {{
                const e = document.querySelector({sel});
                if (!e?.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}})) return false;
                const r = e.getBoundingClientRect();
                return r.width > 0 && r.height > 0;
            }})()"#,
            sel = json!(selector)
        ),
    )
}

fn frame_wait_hidden(frame: &OpaqueFrame<'_>, selector: &str) -> Result<()> {
    frame.wait_for(
        READY,
        POLL,
        &format!(
            r#"!document.querySelector({sel})?.checkVisibility({{checkVisibilityCSS:true, checkOpacity:true}})"#,
            sel = json!(selector)
        ),
    )
}

fn frame_wait_text(frame: &OpaqueFrame<'_>, selector: &str, needle: &str) -> Result<()> {
    frame
        .wait_for(
            READY,
            POLL,
            &format!(
                r#"(document.querySelector({sel})?.textContent || '').includes({needle})"#,
                sel = json!(selector),
                needle = json!(needle),
            ),
        )
        .map_err(|err| {
            let diag = frame
                .evaluate(&format!(
                    r#"({{
                        target: document.querySelector({sel})?.textContent ?? null,
                        error: document.querySelector('[data-error]')?.textContent ?? null,
                        notice: document.querySelector('[data-notice]')?.textContent ?? null,
                        attachDisabled: document.querySelector('[data-sr-attach]')?.disabled ?? null,
                        srSelect: document.querySelector('[data-sr-select]')?.value ?? null,
                    }})"#,
                    sel = json!(selector),
                ))
                .unwrap_or(Value::Null);
            fail(format!("{err}; frame_diag={diag}"))
        })
}

fn frame_wait_not_text(frame: &OpaqueFrame<'_>, selector: &str, needle: &str) -> Result<()> {
    frame.wait_for(
        READY,
        POLL,
        &format!(
            r#"!(document.querySelector({sel})?.textContent || '').includes({needle})"#,
            sel = json!(selector),
            needle = json!(needle),
        ),
    )
}

fn frame_wait_value(frame: &OpaqueFrame<'_>, selector: &str, expected: &str) -> Result<()> {
    frame.wait_for(
        READY,
        POLL,
        &format!(
            r#"document.querySelector({sel})?.value === {expected}"#,
            sel = json!(selector),
            expected = json!(expected),
        ),
    )
}

fn frame_wait_enabled(frame: &OpaqueFrame<'_>, selector: &str) -> Result<()> {
    frame.wait_for(
        READY,
        POLL,
        &format!(
            r#"(() => {{ const e = document.querySelector({sel}); return Boolean(e) && !e.disabled; }})()"#,
            sel = json!(selector),
        ),
    )
}

fn frame_set_value(frame: &OpaqueFrame<'_>, selector: &str, value: &str) -> Result<()> {
    let ok = frame.evaluate(&format!(
        r#"(() => {{
            const e = document.querySelector({sel});
            if (!e) throw new Error('missing input ' + {sel});
            e.scrollIntoView({{block:'nearest', inline:'nearest', behavior:'instant'}});
            e.value = {val};
            e.dispatchEvent(new Event('input', {{ bubbles: true }}));
            e.dispatchEvent(new Event('change', {{ bubbles: true }}));
            return e.value === {val};
        }})()"#,
        sel = json!(selector),
        val = json!(value),
    ))?;
    ensure(
        ok == true,
        format!("frame_set_value({selector}, {value:?}) did not stick"),
    )
}

fn frame_select(frame: &OpaqueFrame<'_>, selector: &str, value: &str) -> Result<()> {
    frame.wait_for(
        READY,
        POLL,
        &format!(
            r#"(() => {{
                const s = document.querySelector({sel});
                return Boolean(s) && !s.disabled && [...s.options].some(o => o.value === {val});
            }})()"#,
            sel = json!(selector),
            val = json!(value),
        ),
    )?;
    frame_set_value(frame, selector, value)
}

fn frame_click_row_button(
    page: &Page<'_>,
    frame: &OpaqueFrame<'_>,
    list_sel: &str,
    row_contains: &str,
    extra_contains: Option<&str>,
    btn_sel: &str,
) -> Result<()> {
    let pt = frame.evaluate(&format!(
        r#"(() => {{
            const rows = [...document.querySelectorAll({rows_sel})];
            const extra = {extra};
            const row = rows.find(r => {{
                const t = r.textContent || '';
                return t.includes({needle}) && (!extra || t.includes(extra));
            }});
            if (!row) throw new Error('missing row containing ' + {needle});
            const btn = row.querySelector({btn_sel});
            if (!btn) throw new Error('missing button ' + {btn_sel});
            btn.scrollIntoView({{block:'center', inline:'nearest', behavior:'instant'}});
            const r = btn.getBoundingClientRect();
            if (!r.width || !r.height) throw new Error('empty bounds for ' + {btn_sel});
            return {{ x: r.left + r.width / 2, y: r.top + r.height / 2 }};
        }})()"#,
        rows_sel = json!(format!("{list_sel} .iam-row")),
        needle = json!(row_contains),
        extra = json!(extra_contains),
        btn_sel = json!(btn_sel),
    ))?;
    let (Some(fx), Some(fy)) = (pt["x"].as_f64(), pt["y"].as_f64()) else {
        return Err(fail(format!("invalid row button point: {pt}")));
    };
    let (vx, vy) = frame.viewport_point(fx, fy)?;
    page.click_point(vx, vy)
}

fn settings_ready<'p>(page: &'p Page<'_>) -> Result<OpaqueFrame<'p>> {
    let frame = settings_frame(page)?;
    page.wait_for(
        READY,
        POLL,
        r#"(() => {
            const s = document.querySelector('.surface[data-app-id="settings"]');
            const shield = s?.querySelector('.focus-shield');
            const loader = s?.querySelector('.surface-loading');
            return s?.dataset.focused === 'true'
                && s?.dataset.obscured !== 'true'
                && (!shield || shield.hidden === true)
                && !loader;
        })()"#,
    )?;
    frame.wait_for(
        READY,
        POLL,
        r#"Boolean(document.querySelector('#settings-app')) && /Local:|Cloud:/.test(document.querySelector('[data-sidebar-status]')?.textContent || '')"#,
    )?;
    // Flush two animation frames in both host and OOPIF so Chromium's hit-test surface tree
    // reflects removal of `.surface-loading` and final Settings layout before clicking controls.
    let _ = page.evaluate_async(
        "new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(true))))",
    );
    let _ = frame.evaluate(
        "new Promise(r => requestAnimationFrame(() => requestAnimationFrame(() => r(true))))",
    );
    Ok(frame)
}

fn page_wait_text(page: &Page<'_>, selector: &str, needle: &str) -> Result<()> {
    page.wait_for(
        READY,
        POLL,
        &format!(
            r#"(document.querySelector({sel})?.textContent || '').includes({needle})"#,
            sel = json!(selector),
            needle = json!(needle),
        ),
    )
}

fn reload_page(page: &Page<'_>) -> Result<()> {
    page.evaluate("window.__e2eReloadMarker = 1")?;
    page.reload()?;
    page.wait_for(READY, POLL, "window.__e2eReloadMarker === undefined")
}

fn connect_dedicated_kernel(page: &Page<'_>, tag: &str) -> Result<()> {
    let init = page.evaluate_async(&format!(
        r#"(async () => {{
            const worker = new Worker('/client-kernel.js?' + {tag});
            const pending = new Map();
            let next = 0;
            worker.onmessage = ({{ data }}) => {{
                if (data?.id != null && pending.has(data.id)) {{
                    pending.get(data.id)(data);
                    pending.delete(data.id);
                }}
            }};
            window.__e2eKernels = window.__e2eKernels || {{}};
            window.__e2eKernels[{tag}] = (type, args = {{}}) => new Promise(resolve => {{
                const id = ++next;
                pending.set(id, resolve);
                worker.postMessage({{ v: 2, id, type, args }});
            }});
            return await window.__e2eKernels[{tag}]('init', {{}});
        }})()"#,
        tag = json!(tag),
    ))?;
    ensure(
        init.get("err").is_none(),
        format!("dedicated kernel init({tag}) failed: {init}"),
    )?;
    // Wait until CDP attaches to the dedicated worker so `evaluate_worker` works immediately.
    page.wait_for(
        Duration::from_secs(10),
        Duration::from_millis(50),
        "true",
    )?;
    let _ = page.evaluate_worker(tag, "typeof self.kernelRequest === 'function'")?;
    Ok(())
}

fn is_internal_kernel_call(call_type: &str) -> bool {
    call_type.starts_with("proc_")
        || call_type.starts_with("kfd_")
        || matches!(
            call_type,
            "sys_mount" | "sys_umount2" | "session_begin" | "session_end" | "set_active_session"
        )
}

fn dedicated_kernel_call(page: &Page<'_>, tag: &str, call_type: &str, args: Value) -> Result<Value> {
    if is_internal_kernel_call(call_type) {
        page.evaluate_worker(
            tag,
            &format!(
                r#"(async () => {{
                    try {{
                        const raw = await self.kernelRequest({t}, {a});
                        const ok = raw instanceof Uint8Array ? Array.from(raw) : raw;
                        return {{ v: 2, ok }};
                    }}
                    catch (error) {{
                        return {{ v: 2, err: {{ errno: error?.errno ?? 'EIO', detail: error?.detail ?? error?.message ?? String(error) }} }};
                    }}
                }})()"#,
                t = json!(call_type),
                a = args,
            ),
        )
    } else {
        page.evaluate_async(&format!(
            "window.__e2eKernels[{tag}]({t}, {a})",
            tag = json!(tag),
            t = json!(call_type),
            a = args,
        ))
    }
}

fn dedicated_kernel_ok(page: &Page<'_>, tag: &str, call_type: &str, args: Value) -> Result<Value> {
    let reply = dedicated_kernel_call(page, tag, call_type, args)?;
    if let Some(err) = reply.get("err") {
        return Err(fail(format!("kernel {call_type} failed: {err}")));
    }
    Ok(reply["ok"].clone())
}

fn dedicated_kernel_err(page: &Page<'_>, tag: &str, call_type: &str, args: Value) -> Result<String> {
    let reply = dedicated_kernel_call(page, tag, call_type, args)?;
    reply["err"]["errno"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| fail(format!("expected errno from {call_type}, got {reply}")))
}

fn browser_cloud_login_root(page: &Page<'_>, password: &str) -> Result<()> {
    let res = browser_cloud_login(page, "root", password)?;
    ensure(
        res["ok"] == true,
        format!("browser root cloud login failed: {res}"),
    )
}

fn root_account_json() -> Value {
    json!({
        "uid": 0,
        "gid": 0,
        "groups": [0],
        "user": "root",
        "group": "root",
        "home": "/root",
        "shell": "/usr/bin/dash",
        "signed_in": true,
    })
}

fn cloud_root_json() -> Value {
    json!({
        "cloudUser": "root",
        "cloudUid": 0,
        "cloudGid": 0,
        "cloudGroups": [0],
        "scope": full_scope(),
    })
}

// ---------------------------------------------------------------------------
// Suite 1: cloud-signin-auth
// ---------------------------------------------------------------------------

fn cloud_signin_auth(ctx: &SuiteContext<'_>) -> Result<()> {
    if !ctx.is_worker {
        return Ok(());
    }
    let bootstrap_secret = ctx.bootstrap_secret()?;
    let root_pw = ctx.root_password()?;
    ensure(
        bootstrap_secret != root_pw,
        "Codex B2: E2E root_password must be distinct from deployment bootstrap_secret",
    )?;

    // Codex B2: Bootstrap root with an independent root_password != bootstrap_secret, verify
    // re-bootstrap returns 409, and verify bootstrap_secret CANNOT be used for ordinary root login.
    {
        let mut root_b2 = ctx.http_client()?;
        let boot_or_login = ctx.login_root(&mut root_b2)?;
        ensure(
            boot_or_login.ok(),
            format!("root bootstrap/login failed ({}): {}", boot_or_login.status(), boot_or_login.text()),
        )?;

        let mut second_bs = ctx.http_client()?;
        let second_resp = api_bootstrap_root(&mut second_bs, &bootstrap_secret, &root_pw)?;
        ensure_eq(
            second_resp.status(),
            409,
            &format!("second bootstrap-root must return 409: {}", second_resp.text()),
        )?;

        let mut bs_as_pw = ctx.http_client()?;
        let bs_login = api_login(&mut bs_as_pw, "root", &bootstrap_secret)?;
        ensure_eq(
            bs_login.status(),
            401,
            &format!("bootstrap_secret must fail 401 on ordinary root login: {}", bs_login.text()),
        )?;

        let mut rp_login_cli = ctx.http_client()?;
        let rp_login = api_login(&mut rp_login_cli, "root", &root_pw)?;
        ensure_eq(
            rp_login.status(),
            200,
            &format!("independent root_password login failed: {}", rp_login.text()),
        )?;
    }

    // Phase A: Live `/api/service-auth` v2 negotiation, host-proof fencing, and retired `/api/sys` refusal.
    {
        let mut client = ctx.http_client()?;
        sys_call(&mut client, json!("getcreds"))?;

        let (st, ok_hello) = service_auth_raw(
            &mut client,
            &json!({ "hello": { "boundary": "service-auth", "versions": [2] } }),
        )?;
        ensure((200..300).contains(&st), format!("hello v2 failed: {ok_hello}"))?;
        ensure_eq(ok_hello["welcome"]["version"].as_u64(), Some(2), "welcome version")?;

        let (st, bad_hello) = service_auth_raw(
            &mut client,
            &json!({ "hello": { "boundary": "service-auth", "versions": [1] } }),
        )?;
        ensure(!(200..300).contains(&st), "v1 hello must fail")?;
        ensure_eq(bad_hello["errno"].as_str(), Some("EPROTONOSUPPORT"), "v1 hello errno")?;

        let instance_id = format!("inst-{}", rand_hex(8)?);
        let proof1 = rand_hex(32)?;
        let proof2 = rand_hex(32)?;

        let (st, attached) = service_auth_raw(
            &mut client,
            &json!({
                "attach_instance": {
                    "instance": { "instance": instance_id, "host": "browser" },
                    "host_proof": proof1,
                }
            }),
        )?;
        ensure((200..300).contains(&st), format!("attach failed: {attached}"))?;
        ensure_eq(attached["attached"]["instance_id"].as_str(), Some(instance_id.as_str()), "attached instance_id")?;
        ensure_eq(attached["attached"]["host_epoch"].as_u64(), Some(1), "attached host_epoch")?;

        // Competing host proof is fenced with ESTALE.
        let (st, stolen) = service_auth_raw(
            &mut client,
            &json!({
                "attach_instance": {
                    "instance": { "instance": instance_id, "host": "browser" },
                    "host_proof": proof2,
                }
            }),
        )?;
        ensure(!(200..300).contains(&st), "competing attach must fail")?;
        ensure_eq(stolen["errno"].as_str(), Some("ESTALE"), "competing attach errno")?;

        // Wrong host_proof fails closed with EACCES on renew/mint/detach.
        for payload in [
            json!({ "renew_instance": { "instance_id": instance_id, "host_proof": proof2, "active_tokens": [] } }),
            json!({ "mint_service_cred": { "instance_id": instance_id, "host_proof": proof2 } }),
            json!({ "detach_instance": { "instance_id": instance_id, "host_proof": proof2 } }),
        ] {
            let (st, body) = service_auth_raw(&mut client, &payload)?;
            ensure(!(200..300).contains(&st), format!("wrong proof must fail: {payload}"))?;
            ensure_eq(body["errno"].as_str(), Some("EACCES"), "wrong proof errno")?;
        }

        // Cross-session client cannot renew/mint/detach this session's instance_id even with proof1.
        let mut other = ctx.http_client()?;
        sys_call(&mut other, json!("getcreds"))?;
        for payload in [
            json!({ "renew_instance": { "instance_id": instance_id, "host_proof": proof1, "active_tokens": [] } }),
            json!({ "mint_service_cred": { "instance_id": instance_id, "host_proof": proof1 } }),
            json!({ "detach_instance": { "instance_id": instance_id, "host_proof": proof1 } }),
        ] {
            let (st, body) = service_auth_raw(&mut other, &payload)?;
            ensure(!(200..300).contains(&st), format!("cross-session must fail: {payload}"))?;
            ensure_eq(body["errno"].as_str(), Some("EACCES"), "cross-session errno")?;
        }

        // Real host_proof detaches cleanly; subsequent renew fails closed with EACCES.
        let (st, detached) = service_auth_raw(
            &mut client,
            &json!({ "detach_instance": { "instance_id": instance_id, "host_proof": proof1 } }),
        )?;
        ensure((200..300).contains(&st), format!("detach failed: {detached}"))?;
        let (st, after_detach) = service_auth_raw(
            &mut client,
            &json!({ "renew_instance": { "instance_id": instance_id, "host_proof": proof1, "active_tokens": [] } }),
        )?;
        ensure(!(200..300).contains(&st), "renew after detach must fail")?;
        ensure_eq(after_detach["errno"].as_str(), Some("EACCES"), "renew after detach errno")?;

        // Retired `/api/sys` OS-account calls return ENOSYS; `X-Registry: 1` returns 403 EPERM.
        for call in [
            json!({ "login": { "username": "root", "password": root_pw } }),
            json!("logout"),
            json!({ "sudo": { "password": root_pw, "revoke": false } }),
            json!({ "useradd": { "name": "retired_fail", "create_home": false } }),
            json!({ "groupadd": { "name": "retired_grp" } }),
        ] {
            let rows = sys_calls(&mut client, json!([call]))?;
            ensure_eq(rows[0]["err"]["errno"].as_str(), Some("ENOSYS"), "retired /api/sys errno")?;
        }
        let reg_hdr = client.post_json(
            "/api/sys",
            &[("X-Registry", "1")],
            &json!({ "calls": ["getcreds"] }),
        )?;
        ensure_eq(reg_hdr.status(), 403, "X-Registry HTTP status")?;
        ensure_eq(reg_hdr.json()?["errno"].as_str(), Some("EPERM"), "X-Registry errno")?;
    }

    // Phase B: Settings UI Cloud Sign-In, S-07, S-08, plus SIGKILL immediate `/api/fs` revocation & `reexec` token rotation.
    let page = ctx.page;
    page.add_init_script(
        r#"(() => {
            const NativeWorker = window.Worker;
            window.Worker = class extends NativeWorker {
                constructor(url, options) {
                    super(url, options);
                    if (new URL(String(url), location.href).pathname.endsWith('/client-kernel.js')) {
                        const worker = this;
                        const pending = new Map();
                        let next = 900000;
                        worker.addEventListener('message', ({ data }) => {
                            if (data?.id != null && pending.has(data.id)) {
                                pending.get(data.id)(data);
                                pending.delete(data.id);
                            }
                        });
                        window.__pageKernel = (type, args = {}) => new Promise(resolve => {
                            const id = ++next;
                            pending.set(id, resolve);
                            worker.postMessage({ v: 2, id, type, args });
                        });
                    }
                }
            };
        })();"#,
    )?;

    page.navigate(&format!("{}/", ctx.base_url))?;
    page.wait_for(
        READY,
        POLL,
        "Boolean(window.os?.bootStatus && window.os?.cloudSignIn && window.os?.exec && window.__pageKernel)",
    )?;
    page_wait_text(page, ".cloud-panel-trigger", "Local: root · Cloud: Signed out")?;
    wait_for_desktop_ready(page)?;

    let passwd_before = exec_sh(page, "cat /etc/passwd", ExecOpts::default())?.stdout;
    ensure(
        passwd_before.contains("root:x:0:0:") && !passwd_before.contains("user:x:1000:"),
        format!("expected clean root-only /etc/passwd without user:1000: {passwd_before}"),
    )?;

    // Start local survivor process BEFORE Cloud Sign-In (must survive Sign-In, token revocation, AND Sign-Out!).
    page.evaluate(
        r#"(() => {
            window.__localSurvivor = { exited: false };
            window.__localSurvivor.done = window.os.exec([{ argv: ['sleep', '120'] }], {
                stdin: '',
                tty: false,
                onJob: job => { window.__localSurvivor.job = job; },
            }).then(r => { window.__localSurvivor.exited = true; window.__localSurvivor.result = r; });
        })()"#,
    )?;
    page.wait_for(
        READY,
        POLL,
        "(window.__localSurvivor?.job?.pids?.length ?? 0) > 0",
    )?;
    let survivor_pid = page
        .evaluate("window.__localSurvivor.job.pids[0]")?
        .as_u64()
        .ok_or_else(|| fail("missing survivor_pid"))?;

    // Register a fresh non-admin cloud account via pure-Rust HttpClient.
    let cloud_user = format!("cldu{}", unique_suffix());
    let cloud_pass = format!("cloud-secret-{}", rand_hex(8)?);
    {
        let mut reg_client = ctx.http_client()?;
        let reg = api_register_user(&mut reg_client, &cloud_user, &cloud_pass, true)?;
        ensure(
            reg.ok(),
            format!("register {cloud_user} failed ({}): {}", reg.status(), reg.text()),
        )?;
    }

    let phase_b_res = (|| -> Result<()> {
        // Open Settings via topbar `.cloud-panel-trigger` (zero embedded popover) and sign in via Settings UI!
        page.click_selector(".cloud-panel-trigger")?;
        let popover_count = page.evaluate("document.querySelectorAll('.cloud-panel-popover').length")?;
        ensure_eq(popover_count.as_u64(), Some(0), "retired popover count")?;
        let sframe = settings_ready(page)?;
        frame_wait_visible(&sframe, "#cloud-auth-user")?;
        frame_wait_enabled(&sframe, "#cloud-auth-user")?;
        frame_wait_enabled(&sframe, ".cloud-btn-signin")?;
        frame_set_value(&sframe, "#cloud-auth-user", &cloud_user)?;
        frame_set_value(&sframe, "#cloud-auth-pass", &cloud_pass)?;
        // Phase 1 (#132): `cloud_fs` is opt-in (unchecked by default); explicitly tick before
        // signing in so `/mnt/cloud` is mounted for the S-07/S-08 checks below.
        let cloud_fs_default = sframe.evaluate(
            r#"document.querySelector('[data-scope-fieldset] input[name="cloud_fs"]')?.checked"#,
        )?;
        ensure_val(&cloud_fs_default, json!(false), "Settings cloud_fs unchecked by default")?;
        sframe.click_selector(r#"[data-scope-fieldset] input[name="cloud_fs"]"#)?;
        sframe.wait_for(
            READY,
            POLL,
            r#"document.querySelector('[data-scope-fieldset] input[name="cloud_fs"]')?.checked === true"#,
        )?;
        sframe.click_selector(".cloud-btn-signin")?;

        if let Err(err) = page_wait_text(
            page,
            ".cloud-panel-trigger",
            &format!("Local: root · Cloud: {cloud_user}"),
        ) {
            let diag = sframe
                .evaluate(
                    r#"({
                        error: document.querySelector('[data-error]')?.textContent || '',
                        notice: document.querySelector('[data-notice]')?.textContent || '',
                        badge: document.querySelector('[data-cloud-badge]')?.textContent || '',
                        btnDisabled: document.querySelector('.cloud-btn-signin')?.disabled ?? null,
                        btnText: document.querySelector('.cloud-btn-signin')?.textContent || '',
                        userVal: document.querySelector('#cloud-auth-user')?.value || '',
                    })"#,
                )
                .unwrap_or(Value::Null);
            return Err(fail(format!("{err}; settings diag: {diag}")));
        }
        frame_wait_visible(&sframe, ".cloud-btn-signout")?;

        // Local account and `/etc/passwd` remain 100% unchanged!
        let whoami = exec_cmd_ok(page, &["whoami"], ExecOpts::default())?.stdout;
        ensure_eq(whoami.trim(), "root", "local whoami after cloud sign-in")?;
        let passwd_after = exec_sh(page, "cat /etc/passwd", ExecOpts::default())?.stdout;
        ensure_eq(passwd_after, passwd_before, "local /etc/passwd unchanged")?;

        // `/run/user/0/cloud-creds.json` has mode 0600.
        let cred_stat = exec_sh(
            page,
            r#"stat -c "%a" /run/user/0/cloud-creds.json"#,
            ExecOpts::default(),
        )?;
        ensure_eq(cred_stat.status, 0, "stat cloud-creds.json status")?;
        ensure_eq(cred_stat.stdout.trim(), "600", "cloud-creds.json mode")?;

        // Phase 2 (#133): `/mnt/cloud` is NEVER auto-mounted on login (implicit `'filesystem'` DO
        // retired). Attach an explicit personal named `cloudfs` claim via `sudo sysrootctl attach`
        // (and verify non-root `/dev/cloud-ctl` is denied with `0600 root:root`).
        let mounts_pre = exec_sh(page, "cat /proc/mounts", ExecOpts::default())?.stdout;
        ensure(
            !mounts_pre.contains(" /mnt/cloud cloud "),
            format!("unexpected implicit /mnt/cloud auto-mount in Phase 2: {mounts_pre}"),
        )?;
        let non_sudo_ctl = exec_cmd(
            page,
            &[
                "su",
                "-s",
                "/bin/sh",
                "nobody",
                "-c",
                "sysrootctl context --json",
            ],
            ExecOpts::default(),
        )?;
        ensure(
            non_sudo_ctl.status != 0
                && non_sudo_ctl.stderr.to_lowercase().contains("0600"),
            format!(
                "expected unprivileged sysrootctl denied on 0600 /dev/cloud-ctl: status={} stderr={:?}",
                non_sudo_ctl.status, non_sudo_ctl.stderr
            ),
        )?;
        let mut user_http = ctx.http_client()?;
        ensure(api_login(&mut user_http, &cloud_user, &cloud_pass)?.ok(), "cloud_user http login")?;
        let user_claim_slug = format!("s07-{}", unique_suffix());
        let user_claim = api_create_personal_cloudfs_claim(
            &mut user_http,
            &user_claim_slug[..user_claim_slug.len().min(20)],
        )?;
        attach_cloudfs_claim(page, &user_claim, Some("/mnt/cloud"))?;
        let mounts = exec_sh(page, "cat /proc/mounts", ExecOpts::default())?.stdout;
        ensure(
            mounts.contains(" /mnt/cloud cloud "),
            format!("expected /mnt/cloud in /proc/mounts after explicit attach: {mounts}"),
        )?;
        let devs = exec_sh(page, "ls /dev", ExecOpts::default())?.stdout;
        let dev_list: Vec<&str> = devs.split_whitespace().collect();
        ensure(dev_list.contains(&"archive"), format!("missing /dev/archive: {dev_list:?}"))?;
        ensure(dev_list.contains(&"snd"), format!("missing /dev/snd: {dev_list:?}"))?;
        ensure(!dev_list.contains(&"present"), format!("unexpected /dev/present: {dev_list:?}"))?;

        // S-07: Local `uid=0` (`sudo`) NEVER elevates CloudFS identity to Cloud root (creating a
        // file inside `0755 root:root /mnt/cloud/etc` as non-admin `cloud_user` fails `EACCES`),
        // AND an unprivileged non-owner `homed` user cannot access the signed-in session's
        // `/mnt/cloud` mount (`EACCES`).
        let sudo_uid = exec_sh(
            page,
            "id -u",
            ExecOpts {
                sudo: true,
                ..ExecOpts::default()
            },
        )?;
        ensure_eq(sudo_uid.stdout.trim(), "0", "local sudo id -u")?;
        let remote_root_etc = exec_sh(
            page,
            "touch /mnt/cloud/etc/s07-denied",
            ExecOpts {
                sudo: true,
                ..ExecOpts::default()
            },
        )?;
        ensure(
            remote_root_etc.status != 0,
            "S-07: local sudo must not gain Cloud root write access to /mnt/cloud/etc",
        )?;
        let err_lc = remote_root_etc.stderr.to_lowercase();
        ensure(
            err_lc.contains("permission denied")
                || err_lc.contains("operation not permitted")
                || err_lc.contains("eacces")
                || err_lc.contains("eperm"),
            format!("unexpected S-07 Cloud root-dir stderr: {:?}", remote_root_etc.stderr),
        )?;

        let s07_user = format!("cs07{}", &unique_suffix()[..4]);
        let _ = crate::e2e::common::provision_homed_user(
            page,
            "/var/tmp/e2e-s07-homed.key",
            &s07_user,
            "s07-unpriv-pass-1",
            Some(60006),
            &[],
        )?;
        let non_owner_cloud = exec_cmd(
            page,
            &["su", "-s", "/bin/sh", &s07_user, "-c", "ls /mnt/cloud"],
            ExecOpts {
                sudo: true,
                ..ExecOpts::default()
            },
        )?;
        ensure(
            non_owner_cloud.status != 0,
            "S-07: unprivileged non-owner homed user must be denied /mnt/cloud",
        )?;
        let non_owner_err = non_owner_cloud.stderr.to_lowercase();
        ensure(
            non_owner_err.contains("permission denied")
                || non_owner_err.contains("operation not permitted")
                || non_owner_err.contains("eacces")
                || non_owner_err.contains("eperm"),
            format!(
                "unexpected S-07 non-owner stderr: {:?}",
                non_owner_cloud.stderr
            ),
        )?;

        // S-08 part 1: Token-only revocation denies `/mnt/cloud` while keeping local survivor alive!
        page.evaluate_async("window.os.revokeCloudTokensOnly()")?;
        let after_revoke = exec_sh(page, "ls /mnt/cloud", ExecOpts::default())?;
        ensure(after_revoke.status != 0, "ls /mnt/cloud must fail after token revocation")?;
        ensure_eq(
            page.evaluate("window.__localSurvivor.exited")?,
            json!(false),
            "survivor exited after revoke",
        )?;
        let polled = page.evaluate_async(&format!(
            "window.__pageKernel('poll', {{ pids: [{survivor_pid}] }})"
        ))?;
        ensure_eq(polled["ok"][0]["state"].as_str(), Some("running"), "survivor running after revoke")?;

        // S-08 part 2: Sign out via Settings UI -> unmounts `/mnt/cloud`, detaches devices, keeps local survivor alive!
        frame_wait_enabled(&sframe, ".cloud-btn-signout")?;
        sframe.click_selector(".cloud-btn-signout")?;
        page_wait_text(page, ".cloud-panel-trigger", "Local: root · Cloud: Signed out")?;
        let c_out = cloud_status(page)?;
        ensure_val(&c_out["signed_in"], json!(false), "signed_in after signout")?;
        ensure_val(&c_out["cloud_mounted"], json!(false), "cloud_mounted after signout")?;
        ensure_val(&c_out["attached_devices"], json!([]), "attached_devices after signout")?;
        ensure_eq(
            page.evaluate("window.__localSurvivor.exited")?,
            json!(false),
            "survivor exited after signout",
        )?;
        let polled2 = page.evaluate_async(&format!(
            "window.__pageKernel('poll', {{ pids: [{survivor_pid}] }})"
        ))?;
        ensure_eq(polled2["ok"][0]["state"].as_str(), Some("running"), "survivor running after signout")?;

        // S-07 signed out: local `sudo` cannot mount cloud without credentials.
        let signed_out_mount = exec_sh(
            page,
            "mount -t cloud cloud /mnt/cloud",
            ExecOpts {
                sudo: true,
                ..ExecOpts::default()
            },
        )?;
        ensure(signed_out_mount.status != 0, "mount -t cloud while signed out must fail")?;
        let _ = api_delete_cloudfs_claim(&mut user_http, &user_claim);
        Ok(())
    })();

    let _ = page.evaluate_async(
        "window.__localSurvivor?.job?.signal(9); await window.__localSurvivor?.done;",
    );
    phase_b_res?;

    // Phase B2: SIGKILL immediate `/api/fs` & `/api/file` revocation + `reexec` token rotation (dedicated kernel in helper context).
    {
        let sec_ctx = ctx.browser.new_context()?;
        let sec_page = sec_ctx.new_page()?;
        sec_page.navigate(&format!("{}/login", ctx.base_url))?;
        sec_page.wait_for(
            READY,
            POLL,
            "document.readyState === 'complete' && location.pathname === '/login'",
        )?;
        let tag = format!("sec-{}", unique_suffix());
        connect_dedicated_kernel(&sec_page, &tag)?;
        browser_cloud_login_root(&sec_page, &root_pw)?;
        dedicated_kernel_ok(&sec_page, &tag, "sync_account", root_account_json())?;
        dedicated_kernel_ok(&sec_page, &tag, "cloud_sign_in", cloud_root_json())?;
        let instance_id = dedicated_kernel_ok(&sec_page, &tag, "instance_id", json!({}))?
            .as_str()
            .ok_or_else(|| fail("missing instance_id"))?
            .to_owned();

        let sleep_args = json!({
            "path": "/usr/bin/coreutils",
            "argv": ["coreutils", "sleep", "60"],
            "env": [],
            "cwd": "/",
            "remote": true,
        });
        let proc1 = dedicated_kernel_ok(&sec_page, &tag, "exec", sleep_args.clone())?;
        let p1_pid = proc1["pid"].as_u64().ok_or_else(|| fail("missing p1 pid"))?;
        let p1_tok = proc1["token"].as_str().ok_or_else(|| fail("missing p1 token"))?.to_owned();
        ensure(
            p1_tok.len() == 64 && p1_tok.bytes().all(|b| b.is_ascii_hexdigit()),
            format!("expected 64-hex token, got {p1_tok:?}"),
        )?;

        // Prepare a test cloud file inside an explicit named `cloudfs` claim for immediate `/api/file` revocation check.
        let mut root_http = ctx.http_client()?;
        ensure(ctx.login_root(&mut root_http)?.ok(), "root http login")?;
        let rev_slug = format!("rev-{}", unique_suffix());
        let rev_claim = api_create_personal_cloudfs_claim(
            &mut root_http,
            &rev_slug[..rev_slug.len().min(20)],
        )?;
        let _rev_guard = ActiveClaimGuard::enter(&rev_claim);
        let rev_gen = rev_claim.gen_string();
        let rev_file = format!("/tmp/sigkill-rev-{}.txt", unique_suffix());
        let reexec_file = format!("/tmp/reexec-rot-{}.txt", unique_suffix());
        api_cloudfs_put(&mut root_http, &rev_claim, &rev_file, b"SECRET_SIGKILL", 0o600)?;

        let proc2 = dedicated_kernel_ok(&sec_page, &tag, "exec", sleep_args.clone())?;
        let p2_pid = proc2["pid"].as_u64().ok_or_else(|| fail("missing p2 pid"))?;
        let p2_tok = proc2["token"].as_str().ok_or_else(|| fail("missing p2 token"))?.to_owned();

        let sec_res = (|| -> Result<()> {
            let fetch_file_status = |p: &Page<'_>, path: &str, tok: &str, pid: u64, inst: &str| -> Result<(u16, String)> {
                let res = p.evaluate_async(&format!(
                    r#"(async () => {{
                        const r = await fetch('/api/file?path=' + encodeURIComponent({path}), {{
                            headers: {{
                                'X-Process-Token': {tok},
                                'X-Process-Pid': {pid},
                                'X-OS-Instance': {inst},
                                'X-OS-Sysroot': {sr_id},
                                'X-OS-Sysroot-Generation': {sr_gen},
                            }},
                        }});
                        return {{ status: r.status, text: await r.text() }};
                    }})()"#,
                    path = json!(path),
                    tok = json!(tok),
                    pid = json!(pid.to_string()),
                    inst = json!(inst),
                    sr_id = json!(rev_claim.sysroot_id),
                    sr_gen = json!(rev_gen),
                ))?;
                Ok((
                    res["status"].as_u64().unwrap_or(0) as u16,
                    res["text"].as_str().unwrap_or_default().to_owned(),
                ))
            };

            // Live token reads `/api/file` cleanly.
            let (live_st, live_body) = fetch_file_status(&sec_page, &rev_file, &p1_tok, p1_pid, &instance_id)?;
            ensure_eq(live_st, 200, "live /api/file status")?;
            ensure_eq(live_body, "SECRET_SIGKILL", "live /api/file body")?;

            // SIGKILL immediately zombifies p1 AND revokes its `/api/fs` + `/api/file` token (no cache lag).
            dedicated_kernel_ok(&sec_page, &tag, "kill", json!({ "pid": p1_pid, "signal": 9 }))?;
            let polled = dedicated_kernel_ok(&sec_page, &tag, "poll", json!({ "pids": [p1_pid] }))?;
            ensure_eq(polled[0]["state"].as_str(), Some("zombie"), "p1 zombie after SIGKILL")?;

            let mut proc_http = ctx.http_client()?;
            let (st, fs_rev, _) = fs_rpc(
                &mut proc_http,
                &p1_tok,
                None,
                json!("connect"),
                2,
                Some(&instance_id),
            )?;
            ensure(!(200..300).contains(&st), "revoked token /api/fs connect must fail")?;
            ensure(
                matches!(fs_rev["errno"].as_str(), Some("EACCES" | "EPERM")),
                format!("unexpected revoked /api/fs errno: {fs_rev}"),
            )?;

            let (rev_st, _) = fetch_file_status(&sec_page, &rev_file, &p1_tok, p1_pid, &instance_id)?;
            ensure(
                matches!(rev_st, 401 | 403),
                format!("expected 401/403 after SIGKILL on /api/file, got {rev_st}"),
            )?;

            // `reexec` token rotation: open a CloudFS file on p2, rotate via `reexec`, verify old token revoked & new token retains open-ref!
            let conn = fs_rpc_ok(&mut proc_http, &p2_tok, None, json!("connect"), &instance_id)?;
            let sess = conn["session"].clone();
            let guest_dir = fs_rpc_ok(
                &mut proc_http,
                &p2_tok,
                Some(&sess),
                json!({ "lookup": { "dir": conn["root"], "name": "tmp" } }),
                &instance_id,
            )?;
            let created = fs_rpc_ok(
                &mut proc_http,
                &p2_tok,
                Some(&sess),
                json!({
                    "create": {
                        "ticket": format!("rot-{}", rand_hex(8)?),
                        "dir": guest_dir["handle"],
                        "name": reexec_file.rsplit('/').next().unwrap(),
                        "mode": 0o600,
                        "umask": 0o022,
                        "options": open_opts_rw(true),
                    }
                }),
                &instance_id,
            )?;
            let open_ref = created[1].clone();

            let replaced = dedicated_kernel_ok(
                &sec_page,
                &tag,
                "reexec",
                json!({
                    "pid": p2_pid,
                    "path": "/usr/bin/coreutils",
                    "argv": ["coreutils", "sleep", "60"],
                    "env": [],
                    "cwd": "/",
                }),
            )?;
            let new_tok = replaced["token"]
                .as_str()
                .ok_or_else(|| fail(format!("reexec missing token: {replaced}")))?
                .to_owned();
            ensure(new_tok.len() == 64 && new_tok != p2_tok, "reexec must rotate to distinct 64-hex token")?;

            // Old token immediately fails closed on `/api/fs`.
            let (st, old_fs, _) = fs_rpc(
                &mut proc_http,
                &p2_tok,
                Some(&sess),
                json!({ "sync": { "open": open_ref, "data_only": false } }),
                2,
                Some(&instance_id),
            )?;
            ensure(!(200..300).contains(&st), "old token must fail after reexec")?;
            ensure(
                matches!(old_fs["errno"].as_str(), Some("EACCES" | "EPERM")),
                format!("unexpected old token errno: {old_fs}"),
            )?;

            // New rotated token writes through the inherited open-ref!
            let payload = b"survived-reexec\n";
            let hdr = json!({
                "version": 2,
                "credential": new_tok,
                "pid": p2_pid,
                "session": sess,
                "open": open_ref,
                "operation": { "write": { "at": { "offset": 0 }, "length": payload.len() } },
            })
            .to_string();
            let wr = fs_data_raw(&mut proc_http, Some(&instance_id), &hdr, payload)?;
            ensure(wr.ok(), format!("rotated token write failed ({}): {}", wr.status(), wr.text()))?;

            fs_rpc_ok(&mut proc_http, &new_tok, Some(&sess), json!({ "release": { "open": open_ref } }), &instance_id)?;
            fs_rpc_ok(&mut proc_http, &new_tok, Some(&sess), json!("disconnect"), &instance_id)?;

            let read_back = root_http.get(
                &format!("/api/file?path={}", url_encode(&reexec_file)),
                &[
                    ("X-OS-Sysroot", &rev_claim.sysroot_id),
                    ("X-OS-Sysroot-Generation", &rev_gen),
                ],
            )?;
            ensure(read_back.ok(), "read back reexec output")?;
            ensure_eq(read_back.text(), "survived-reexec\n", "reexec written content")?;
            Ok(())
        })();

        for pid in [p1_pid, p2_pid] {
            let _ = dedicated_kernel_call(&sec_page, &tag, "exit", json!({ "pid": pid, "status": 0 }));
            let _ = dedicated_kernel_call(&sec_page, &tag, "wait", json!({ "pid": pid }));
        }
        drop(_rev_guard);
        let _ = api_delete_cloudfs_claim(&mut root_http, &rev_claim);
        let _ = sys_rmrf(&mut root_http, &reexec_file);
        sec_res?;
    }

    // Phase C: `service poweroff` EPERM vs root (`S-01`, `S-02`, `S-06`).
    page.wait_for(
        READY,
        POLL,
        r#"(async () => {
            const r = await window.os.exec([['/bin/sh', '-c', 'test -S /run/init/control.sock && test -f /run/os/boot-healthy && echo READY']], { stdin: '' });
            return (r.stdout || '').trim() === 'READY';
        })()"#,
    )?;

    let list = exec_cmd_ok(page, &["service", "list"], ExecOpts::default())?;
    ensure(
        list.stdout.contains("multi-user.target") && list.stdout.contains("local-fs.target"),
        format!("unexpected service list: {}", list.stdout),
    )?;

    // Unprivileged `service poweroff` fails with EPERM (run dropped to `nobody`).
    let unpriv = exec_cmd(
        page,
        &["su", "-s", "/bin/sh", "nobody", "-c", "service poweroff"],
        ExecOpts::default(),
    )?;
    ensure(unpriv.status != 0, "unprivileged service poweroff must fail")?;
    let unpriv_err = unpriv.stderr.to_lowercase();
    ensure(
        unpriv_err.contains("eperm")
            || unpriv_err.contains("permission denied")
            || unpriv_err.contains("not permitted")
            || unpriv_err.contains("root"),
        format!("unexpected unprivileged poweroff stderr: {:?}", unpriv.stderr),
    )?;

    // Non-root `rebootMachine()` rejects with EPERM without killing PID 1 (verify under a homed user).
    let unpriv_user = format!("unpriv{}", &unique_suffix()[..4]);
    let unpriv_pass = "e2e-unpriv-reboot-pass-1";
    let _ = crate::e2e::common::provision_homed_user(
        page,
        "/var/tmp/e2e-cloud-auth-homed.key",
        &unpriv_user,
        unpriv_pass,
        None,
        &[],
    )?;
    page.evaluate_async(&format!(
        "window.osDesktop.switchLocalUser({}, {})",
        json!(unpriv_user),
        json!(unpriv_pass)
    ))?;
    let non_root_reboot = page.evaluate_async(
        r#"(async () => {
            try { await window.os.rebootMachine(); return { ok: true }; }
            catch (e) { return { ok: false, errno: String(e?.errno ?? e?.message ?? e) }; }
        })()"#,
    )?;
    ensure_val(&non_root_reboot["ok"], json!(false), "non-root rebootMachine")?;
    let rr_err = non_root_reboot["errno"].as_str().unwrap_or("").to_lowercase();
    ensure(
        rr_err.contains("eperm") || rr_err.contains("permission denied"),
        format!("unexpected non-root rebootMachine err: {non_root_reboot}"),
    )?;
    page.evaluate_async(r#"window.osDesktop.switchLocalUser("root", "")"#)?;
    exec_cmd_ok(page, &["service", "list"], ExecOpts::default())?;

    // Privileged `sudo service poweroff` runs clean ordered shutdown.
    exec_cmd_ok(
        page,
        &["service", "poweroff"],
        ExecOpts {
            sudo: true,
            ..ExecOpts::default()
        },
    )?;
    page.wait_for(
        READY,
        POLL,
        r#"(async () => {
            const st = await window.os.bootStatus();
            return st?.last_shutdown?.mode === 'poweroff' && st?.last_shutdown?.clean === true;
        })()"#,
    )?;

    no_exceptions(page)
}

// ---------------------------------------------------------------------------
// Suite 2: cloudfs-instance-isolation
// ---------------------------------------------------------------------------

fn cloudfs_instance_isolation(ctx: &SuiteContext<'_>) -> Result<()> {
    if !ctx.is_worker {
        return Ok(());
    }
    let root_pw = ctx.root_password()?;

    // Phase A: Live Worker `/api/fs` + `/api/fs/data` v2 proof/instance fencing, 64-bit offsets, token rotation & revocation.
    {
        let mut client = ctx.http_client()?;
        sys_call(&mut client, json!("getcreds"))?;
        ensure(ctx.login_root(&mut client)?.ok(), "root login failed")?;
        let pa_slug = format!("vfsa-{}", unique_suffix());
        let pa_claim = api_create_personal_cloudfs_claim(
            &mut client,
            &pa_slug[..pa_slug.len().min(20)],
        )?;
        let _pa_guard = ActiveClaimGuard::enter(&pa_claim);

        let inst = AttachedInstance::attach(&mut client)?;
        let p = inst.mint(&mut client, full_scope(), true, "/user", false)?;
        let observer = inst.mint(&mut client, full_scope(), true, "/user", false)?;
        let dir_name = format!("vfs-e2e-{}", unique_suffix());
        let _dir_path = format!("/{dir_name}");

        let conn1 = fs_rpc_ok(&mut client, &p.token, None, json!("connect"), &inst.instance_id)?;
        let sess1 = conn1["session"].clone();
        let root1 = conn1["root"].clone();
        let dir = fs_rpc_ok(
            &mut client,
            &p.token,
            Some(&sess1),
            json!({ "mkdir": { "dir": root1, "name": dir_name, "mode": 0o777, "umask": 0o022 } }),
            &inst.instance_id,
        )?;
        let dir_handle = dir["handle"].clone();

        let phase_a_res = (|| -> Result<()> {
            // 1. Cross-session proof isolation, forged handle, forged credential/session, v1 refusal, invalid names.
            let conn2 = fs_rpc_ok(&mut client, &p.token, None, json!("connect"), &inst.instance_id)?;
            let sess2 = conn2["session"].clone();
            let root2 = conn2["root"].clone();

            fs_rpc_err(&mut client, &p.token, Some(&sess1), json!({ "metadata": { "handle": root2 } }), 2, Some(&inst.instance_id), "EACCES")?;
            fs_rpc_err(&mut client, &p.token, Some(&sess2), json!({ "metadata": { "handle": dir_handle } }), 2, Some(&inst.instance_id), "EACCES")?;

            let mut forged_handle = dir_handle.clone();
            let orig_ino = forged_handle["node"]["ino"].as_u64().unwrap_or(0);
            forged_handle["node"]["ino"] = json!(orig_ino + 1);
            fs_rpc_err(&mut client, &p.token, Some(&sess1), json!({ "metadata": { "handle": forged_handle } }), 2, Some(&inst.instance_id), "EACCES")?;

            fs_rpc_err(&mut client, "forged-cred", Some(&sess1), json!({ "metadata": { "handle": dir_handle } }), 2, Some(&inst.instance_id), "EACCES")?;
            let mut bad_sess = sess1.clone();
            bad_sess["secret"] = json!("forged-secret");
            fs_rpc_err(&mut client, &p.token, Some(&bad_sess), json!({ "metadata": { "handle": dir_handle } }), 2, Some(&inst.instance_id), "EACCES")?;

            fs_rpc_err(&mut client, &p.token, Some(&sess1), json!("statfs"), 1, Some(&inst.instance_id), "EPROTONOSUPPORT")?;

            for bad_name in ["", "..", ".", "a/b", "x\0y"] {
                fs_rpc_err(
                    &mut client,
                    &p.token,
                    Some(&sess1),
                    json!({ "lookup": { "dir": dir_handle, "name": bad_name } }),
                    2,
                    Some(&inst.instance_id),
                    "EINVAL",
                )?;
            }

            // Forged and missing `X-OS-Instance` fail closed on `/api/fs` and `/api/sys` device opens.
            for bad_inst in [Some("inst-wrong-9999"), None] {
                let (st, body, _) = fs_rpc(&mut client, &p.token, None, json!("connect"), 2, bad_inst)?;
                ensure(!(200..300).contains(&st), "bad X-OS-Instance must fail")?;
                ensure(
                    matches!(body["errno"].as_str(), Some("EACCES" | "EPERM")),
                    format!("unexpected bad X-OS-Instance errno: {body}"),
                )?;
            }
            let forged_dev = client.post_json(
                "/api/sys",
                &[("X-OS-Instance", "inst-wrong-9999")],
                &json!({
                    "calls": [{ "open": { "path": "/dev/archive", "flags": 2 } }],
                    "pid": p.pid,
                    "proc": p.token,
                }),
            )?;
            let forged_dev_body = forged_dev.json()?;
            let dev_errno = forged_dev_body["results"][0]["err"]["errno"]
                .as_str()
                .or_else(|| forged_dev_body["errno"].as_str())
                .unwrap_or("");
            ensure(
                matches!(dev_errno, "EACCES" | "EPERM"),
                format!("expected EACCES/EPERM on forged X-OS-Instance device open, got {forged_dev_body}"),
            )?;

            fs_rpc_ok(&mut client, &p.token, Some(&sess2), json!("disconnect"), &inst.instance_id)?;

            // 2. Signed 64-bit offsets retain exact precision across SQLite + Worker gateway.
            let large_created = fs_rpc_ok(
                &mut client,
                &p.token,
                Some(&sess1),
                json!({
                    "create": {
                        "ticket": format!("large-{}", rand_hex(8)?),
                        "dir": dir_handle,
                        "name": "large",
                        "mode": 0o600,
                        "umask": 0o022,
                        "options": open_opts_rw(true),
                    }
                }),
                &inst.instance_id,
            )?;
            let large_entry = large_created[0].clone();
            let large_open = large_created[1].clone();

            let raw_write_hdr = format!(
                r#"{{"version":2,"credential":{},"pid":{},"session":{},"open":{},"operation":{{"write":{{"at":{{"offset":9223372036854775806}},"length":1}}}}}}"#,
                json!(p.token),
                p.pid,
                sess1,
                large_open
            );
            let wr64 = fs_data_raw(&mut client, Some(&inst.instance_id), &raw_write_hdr, b"x")?;
            ensure(wr64.ok(), format!("64-bit write failed ({}): {}", wr64.status(), wr64.text()))?;
            ensure(
                wr64.text().contains("9223372036854775806"),
                format!("64-bit write response lost precision: {}", wr64.text()),
            )?;

            let (st, _, meta_text) = fs_rpc(
                &mut client,
                &p.token,
                Some(&sess1),
                json!({ "metadata": { "handle": large_entry["handle"] } }),
                2,
                Some(&inst.instance_id),
            )?;
            ensure((200..300).contains(&st), format!("metadata failed: {meta_text}"))?;
            ensure(
                meta_text.contains(r#""size":9223372036854775807"#),
                format!("expected i64::MAX size in metadata: {meta_text}"),
            )?;

            let raw_read_hdr = format!(
                r#"{{"version":2,"credential":{},"pid":{},"session":{},"open":{},"operation":{{"read":{{"offset":9223372036854775806,"length":1}}}}}}"#,
                json!(p.token),
                p.pid,
                sess1,
                large_open
            );
            let rd64 = fs_data_raw(&mut client, Some(&inst.instance_id), &raw_read_hdr, b"")?;
            ensure(rd64.ok(), format!("64-bit read failed: {}", rd64.text()))?;
            ensure_eq(rd64.text(), "x", "64-bit read content")?;

            // Write at i64::MAX fails with EFBIG.
            let raw_efbig_hdr = format!(
                r#"{{"version":2,"credential":{},"pid":{},"session":{},"open":{},"operation":{{"write":{{"at":{{"offset":9223372036854775807}},"length":1}}}}}}"#,
                json!(p.token),
                p.pid,
                sess1,
                large_open
            );
            let efbig = fs_data_raw(&mut client, Some(&inst.instance_id), &raw_efbig_hdr, b"x")?;
            ensure_eq(efbig.json()?["errno"].as_str(), Some("EFBIG"), "write at i64::MAX errno")?;

            // Mismatched X-OS-Instance on `/api/fs/data` fails closed.
            let bad_data = fs_data_raw(&mut client, Some("inst-wrong-9999"), &raw_read_hdr, b"")?;
            ensure(!bad_data.ok(), "forged X-OS-Instance on /api/fs/data must fail")?;
            ensure(
                matches!(bad_data.json()?["errno"].as_str(), Some("EACCES" | "EPERM")),
                "forged X-OS-Instance /api/fs/data errno",
            )?;

            fs_rpc_ok(&mut client, &p.token, Some(&sess1), json!({ "unlink": { "dir": dir_handle, "name": "large" } }), &inst.instance_id)?;
            fs_rpc_ok(&mut client, &p.token, Some(&sess1), json!({ "release": { "open": large_open } }), &inst.instance_id)?;

            // 3. Token rotation preserves unlinked opens & locks; cloud-attenuated rotation & revocation release immediately.
            let rot_created = fs_rpc_ok(
                &mut client,
                &p.token,
                Some(&sess1),
                json!({
                    "create": {
                        "ticket": format!("rot-{}", rand_hex(8)?),
                        "dir": dir_handle,
                        "name": "rotfile",
                        "mode": 0o600,
                        "umask": 0o022,
                        "options": open_opts_rw(true),
                    }
                }),
                &inst.instance_id,
            )?;
            let rot_entry = rot_created[0].clone();
            let rot_open = rot_created[1].clone();
            let wr_hdr = json!({
                "version": 2,
                "credential": p.token,
                "pid": p.pid,
                "session": sess1,
                "open": rot_open,
                "operation": { "write": { "at": "end", "length": 4 } },
            })
            .to_string();
            ensure(fs_data_raw(&mut client, Some(&inst.instance_id), &wr_hdr, b"kept")?.ok(), "write kept")?;

            let peer_open = fs_rpc_ok(
                &mut client,
                &observer.token,
                Some(&sess1),
                json!({ "open": { "ticket": format!("obs-{}", rand_hex(8)?), "handle": rot_entry["handle"], "options": open_opts_rw(false) } }),
                &inst.instance_id,
            )?;
            let range = json!({ "start": 0, "end": null });
            fs_rpc_ok(&mut client, &p.token, Some(&sess1), json!({ "try_lock": { "open": rot_open, "family": "flock", "kind": "exclusive", "range": range } }), &inst.instance_id)?;
            fs_rpc_ok(&mut client, &p.token, Some(&sess1), json!({ "unlink": { "dir": dir_handle, "name": "rotfile" } }), &inst.instance_id)?;

            // Rotate token (revoke_parent: true) -> old token immediately EACCES, new token keeps open & flock!
            let rotated = inst.derive(&mut client, &p.token, full_scope(), true, true)?;
            fs_rpc_err(&mut client, &p.token, Some(&sess1), json!({ "sync": { "open": rot_open, "data_only": false } }), 2, Some(&inst.instance_id), "EACCES")?;
            fs_rpc_ok(&mut client, &rotated.token, Some(&sess1), json!({ "sync": { "open": rot_open, "data_only": false } }), &inst.instance_id)?;
            let meta_rot = fs_rpc_ok(&mut client, &rotated.token, Some(&sess1), json!({ "open_metadata": { "open": rot_open } }), &inst.instance_id)?;
            ensure_eq(meta_rot["nlink"].as_u64(), Some(0), "rotated open nlink")?;
            ensure_eq(meta_rot["size"].as_u64(), Some(4), "rotated open size")?;
            fs_rpc_err(
                &mut client,
                &observer.token,
                Some(&sess1),
                json!({ "try_lock": { "open": peer_open, "family": "flock", "kind": "exclusive", "range": range } }),
                2,
                Some(&inst.instance_id),
                "EAGAIN",
            )?;

            // Revoke rotated token -> open & flock immediately released; observer acquires flock, then releasing leaves ESTALE!
            inst.revoke(&mut client, &[&rotated.token])?;
            fs_rpc_err(&mut client, &observer.token, Some(&sess1), json!({ "sync": { "open": rot_open, "data_only": false } }), 2, Some(&inst.instance_id), "EACCES")?;
            fs_rpc_ok(&mut client, &observer.token, Some(&sess1), json!({ "try_lock": { "open": peer_open, "family": "flock", "kind": "exclusive", "range": range } }), &inst.instance_id)?;
            fs_rpc_ok(&mut client, &observer.token, Some(&sess1), json!({ "release": { "open": peer_open } }), &inst.instance_id)?;
            fs_rpc_err(&mut client, &observer.token, Some(&sess1), json!({ "metadata": { "handle": rot_entry["handle"] } }), 2, Some(&inst.instance_id), "ESTALE")?;

            // Attenuating rotation (cloud_access: false) cannot retain unlinked grants either.
            let p_att = inst.mint(&mut client, full_scope(), true, "/user", false)?;
            let att_created = fs_rpc_ok(
                &mut client,
                &p_att.token,
                Some(&sess1),
                json!({
                    "create": {
                        "ticket": format!("att-{}", rand_hex(8)?),
                        "dir": dir_handle,
                        "name": "attenuated",
                        "mode": 0o600,
                        "umask": 0o022,
                        "options": open_opts_rw(true),
                    }
                }),
                &inst.instance_id,
            )?;
            let att_entry = att_created[0].clone();
            let att_open = att_created[1].clone();
            fs_rpc_ok(&mut client, &p_att.token, Some(&sess1), json!({ "unlink": { "dir": dir_handle, "name": "attenuated" } }), &inst.instance_id)?;
            let denied = inst.derive(&mut client, &p_att.token, no_cloud_scope(), false, true)?;
            fs_rpc_err(&mut client, &denied.token, Some(&sess1), json!({ "sync": { "open": att_open, "data_only": false } }), 2, Some(&inst.instance_id), "EACCES")?;
            fs_rpc_err(&mut client, &observer.token, Some(&sess1), json!({ "metadata": { "handle": att_entry["handle"] } }), 2, Some(&inst.instance_id), "ESTALE")?;
            let _ = inst.revoke(&mut client, &[&denied.token]);

            Ok(())
        })();

        let _ = fs_rpc(&mut client, &observer.token, Some(&sess1), json!("disconnect"), 2, Some(&inst.instance_id));
        let _ = inst.detach(&mut client);
        drop(_pa_guard);
        let _ = api_delete_cloudfs_claim(&mut client, &pa_claim);
        phase_a_res?;
    }

    // Phase B: Browser `/mnt/cloud` + `ENOTCONN` reconnect via CDP Fetch interception on dedicated client-kernel Worker.
    {
        let mut root_http = ctx.http_client()?;
        ensure(ctx.login_root(&mut root_http)?.ok(), "root login for phase B")?;
        let pb_slug = format!("vfsb-{}", unique_suffix());
        let pb_claim = api_create_personal_cloudfs_claim(
            &mut root_http,
            &pb_slug[..pb_slug.len().min(20)],
        )?;
        let base = format!("/tmp/cloudfs-ck-{}", unique_suffix());
        api_cloudfs_mkdirp(&mut root_http, &pb_claim, &base, 0o755)?;
        api_cloudfs_put(&mut root_http, &pb_claim, &format!("{base}/ok.txt"), b"ok-reconnect", 0o644)?;

        let ck_ctx = ctx.browser.new_context()?;
        let ck_page = ck_ctx.new_page()?;
        ck_page.navigate(&format!("{}/login", ctx.base_url))?;
        ck_page.wait_for(
            READY,
            POLL,
            "document.readyState === 'complete' && location.pathname === '/login'",
        )?;
        let tag = format!("cloudfs-ck-{}", unique_suffix());
        connect_dedicated_kernel(&ck_page, &tag)?;
        browser_cloud_login_root(&ck_page, &root_pw)?;
        let signed = dedicated_kernel_ok(&ck_page, &tag, "cloud_sign_in", cloud_root_json())?;
        ensure_val(&signed["signed_in"], json!(true), "worker cloud signed_in")?;
        ensure_val(&signed["cloud_mounted"], json!(false), "worker cloud_mounted false before explicit attach")?;
        dedicated_kernel_ok(
            &ck_page,
            &tag,
            "attach_cloud_sysroot",
            json!({
                "sysroot_id": pb_claim.sysroot_id,
                "org_slug": pb_claim.org_slug,
                "namespace_slug": pb_claim.ns_slug,
                "slug": pb_claim.slug,
                "backing": "cloudfs",
                "read_only": false,
                "mountpoint": "/mnt/cloud",
                "claim_generation": pb_claim.generation,
            }),
        )?;

        let proc = dedicated_kernel_ok(
            &ck_page,
            &tag,
            "exec",
            json!({
                "path": "/usr/bin/coreutils",
                "argv": ["coreutils", "sleep", "60"],
                "env": ["PWD=/", "PATH=/usr/bin"],
                "cwd": "/",
                "remote": true,
            }),
        )?;
        let pid = proc["pid"].as_u64().ok_or_else(|| fail("missing ck pid"))?;
        let root_fd: u64 = 0x7fff_fffd;
        let cloud_ok = format!("/mnt/cloud{base}/ok.txt");

        let phase_b_res = (|| -> Result<()> {
            let before = dedicated_kernel_ok(
                &ck_page,
                &tag,
                "proc_openat",
                json!({ "pid": pid, "dirfd": root_fd, "path": cloud_ok, "oflags": 0, "mode": 0 }),
            )?;
            let before_kfd = before["kfd"].as_u64().ok_or_else(|| fail("missing before kfd"))?;
            let pread1 = dedicated_kernel_ok(
                &ck_page,
                &tag,
                "kfd_pread",
                json!({ "pid": pid, "kfd": before_kfd, "len": 32, "offset": "0" }),
            )?;
            let pread1_bytes: Vec<u8> = pread1
                .as_array()
                .ok_or_else(|| fail("pread1 not array"))?
                .iter()
                .filter_map(|v| v.as_u64().map(|n| n as u8))
                .collect();
            ensure_eq(String::from_utf8_lossy(&pread1_bytes).as_ref(), "ok-reconnect", "initial /mnt/cloud read")?;

            // Intercept `/api/fs` via `self.cloudFsPost` inside the dedicated worker: return HTTP 410 ENOTCONN
            // on the first `"renew"`, then count subsequent `"connect"` calls during transparent reconnect.
            ck_page.evaluate_worker(
                &tag,
                r#"(() => {
                    const origPost = self.cloudFsPost;
                    let dropRenew = true;
                    self.__e2eReconnectConnects = 0;
                    self.__e2eRestoreFetch = () => { self.cloudFsPost = origPost; };
                    self.cloudFsPost = async (path, headers, body) => {
                        if (path === '/api/fs') {
                            const text = typeof body === 'string'
                                ? body
                                : (body instanceof ArrayBuffer || ArrayBuffer.isView(body))
                                    ? new TextDecoder().decode(body)
                                    : '';
                            if (dropRenew && text.includes('"renew"')) {
                                dropRenew = false;
                                return {
                                    status: 410,
                                    body: new TextEncoder().encode(JSON.stringify({ errno: 'ENOTCONN' })),
                                };
                            }
                            if (!dropRenew && text.includes('"connect"')) {
                                self.__e2eReconnectConnects++;
                            }
                        }
                        return origPost(path, headers, body);
                    };
                })()"#,
            )?;

            let renew_res = dedicated_kernel_err(&ck_page, &tag, "cloud_renew", json!({}));
            let after_res = dedicated_kernel_ok(
                &ck_page,
                &tag,
                "proc_openat",
                json!({ "pid": pid, "dirfd": root_fd, "path": cloud_ok, "oflags": 0, "mode": 0 }),
            );
            let reconnect_connects = ck_page
                .evaluate_worker(&tag, "self.__e2eReconnectConnects")?
                .as_u64()
                .unwrap_or(0);
            let _ = ck_page.evaluate_worker(&tag, "self.__e2eRestoreFetch?.()");

            let renew_errno = renew_res?;
            let after = after_res?;
            ensure_eq(renew_errno.as_str(), "ENOTCONN", "cloud_renew intercepted errno")?;
            ensure(
                reconnect_connects >= 1,
                format!("expected transparent /api/fs reconnect after ENOTCONN, got {reconnect_connects}"),
            )?;
            let after_kfd = after["kfd"].as_u64().ok_or_else(|| fail("missing after kfd"))?;
            ensure(
                after_kfd > before_kfd,
                format!("expected non-aliasing kfd after reconnect ({after_kfd} > {before_kfd})"),
            )?;
            let pread2 = dedicated_kernel_ok(
                &ck_page,
                &tag,
                "kfd_pread",
                json!({ "pid": pid, "kfd": after_kfd, "len": 32, "offset": "0" }),
            )?;
            let pread2_bytes: Vec<u8> = pread2
                .as_array()
                .ok_or_else(|| fail("pread2 not array"))?
                .iter()
                .filter_map(|v| v.as_u64().map(|n| n as u8))
                .collect();
            ensure_eq(
                String::from_utf8_lossy(&pread2_bytes).as_ref(),
                "ok-reconnect",
                "read after ENOTCONN reconnect",
            )?;

            let _ = dedicated_kernel_call(&ck_page, &tag, "kfd_close", json!({ "pid": pid, "kfd": before_kfd }));
            let _ = dedicated_kernel_call(&ck_page, &tag, "kfd_close", json!({ "pid": pid, "kfd": after_kfd }));
            let _ = dedicated_kernel_call(&ck_page, &tag, "cloud_sign_out", json!({}));
            Ok(())
        })();

        let _ = dedicated_kernel_call(&ck_page, &tag, "exit", json!({ "pid": pid, "status": 0 }));
        let _ = dedicated_kernel_call(&ck_page, &tag, "wait", json!({ "pid": pid }));
        let _ = api_delete_cloudfs_claim(&mut root_http, &pb_claim);
        phase_b_res?;
    }

    // Phase C: 2-tab named `cloudfs` `/mnt/cloud` sharing with isolated PIDs, `/proc`, `/run`, and `/tmp`.
    {
        let mut cleanup_http = ctx.http_client()?;
        ensure(ctx.login_root(&mut cleanup_http)?.ok(), "cleanup root login")?;
        let pc_slug = format!("vfsc-{}", unique_suffix());
        let pc_claim = api_create_personal_cloudfs_claim(
            &mut cleanup_http,
            &pc_slug[..pc_slug.len().min(20)],
        )?;
        let shared_file = format!("/tmp/shared-inst-{}.txt", unique_suffix());

        let tab_a = ctx.page;
        let tab_b = ctx.context.new_page()?;
        tab_a.navigate(&format!("{}/", ctx.base_url))?;
        tab_b.navigate(&format!("{}/", ctx.base_url))?;
        tab_a.wait_for(READY, POLL, "Boolean(window.os?.cloudSignIn && window.os?.exec)")?;
        tab_b.wait_for(READY, POLL, "Boolean(window.os?.cloudSignIn && window.os?.exec)")?;

        let phase_c_res = (|| -> Result<()> {
            cloud_sign_in(tab_a, "root", &root_pw, Some(full_scope()))?;
            cloud_sign_in(&tab_b, "root", &root_pw, Some(full_scope()))?;
            attach_cloudfs_claim(tab_a, &pc_claim, Some("/mnt/cloud"))?;
            attach_cloudfs_claim(&tab_b, &pc_claim, Some("/mnt/cloud"))?;

            let write_a = exec_sh(
                tab_a,
                &format!(
                    "mkdir -p /run/user/0 && printf tabA-tmp > /tmp/only-a && printf tabA-run > /run/user/0/only-a && printf cloud-ok > /mnt/cloud{shared_file}"
                ),
                ExecOpts::default(),
            )?;
            ensure_eq(write_a.status, 0, "tabA write")?;
            let read_a = exec_cmd_ok(tab_a, &["/usr/bin/cat", "/tmp/only-a", "/run/user/0/only-a"], ExecOpts::default())?;
            ensure_eq(read_a.stdout, "tabA-tmptabA-run", "tabA local read")?;

            // Tab B shares `/mnt/cloud` but sees neither Tab A's `/tmp` nor `/run`.
            let read_b_cloud = exec_cmd_ok(&tab_b, &["/usr/bin/cat", &format!("/mnt/cloud{shared_file}")], ExecOpts::default())?;
            ensure_eq(read_b_cloud.stdout, "cloud-ok", "tabB cloud read")?;
            let check_b = exec_sh(
                &tab_b,
                "test -e /tmp/only-a && echo LEAK || echo ISOLATED_TMP; test -e /run/user/0/only-a && echo LEAK || echo ISOLATED_RUN",
                ExecOpts::default(),
            )?;
            ensure_eq(check_b.status, 0, "tabB isolation check")?;
            ensure_eq(check_b.stdout.trim(), "ISOLATED_TMP\nISOLATED_RUN", "tabB /tmp & /run isolation")?;

            // Distinct kernel instances with distinct boot IDs.
            let boot_a = tab_a.evaluate_async("window.os.machineInit()")?["init"]["boot"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            let boot_b = tab_b.evaluate_async("window.os.machineInit()")?["init"]["boot"]
                .as_str()
                .unwrap_or("")
                .to_owned();
            ensure(!boot_a.is_empty() && !boot_b.is_empty() && boot_a != boot_b, "distinct boot IDs per tab")?;

            // Bump Tab A PIDs, spawn `sleep 60` in Tab A, verify Tab B's ps/proc/kill see nothing of it.
            ensure_eq(exec_sh(tab_a, "true; true; true; true; true", ExecOpts::default())?.status, 0, "bump PIDs")?;
            tab_a.evaluate(
                r#"(() => {
                    window.tabASleep = window.os.exec([{ path: '/usr/bin/coreutils', argv: ['coreutils', 'sleep', '60'] }], {
                        stdin: '',
                        onJob: job => { window.tabAJob = job; },
                    });
                })()"#,
            )?;
            tab_a.wait_for(READY, POLL, "window.tabAJob?.pids?.length === 1")?;
            let pid_a = tab_a
                .evaluate("window.tabAJob.pids[0]")?
                .as_u64()
                .ok_or_else(|| fail("missing pid_a"))?;

            let cmdline_a = exec_cmd_ok(tab_a, &["/usr/bin/cat", &format!("/proc/{pid_a}/cmdline")], ExecOpts::default())?;
            ensure(cmdline_a.stdout.contains("sleep"), format!("tabA /proc/{pid_a}/cmdline: {:?}", cmdline_a.stdout))?;

            let isolated_b = exec_sh(
                &tab_b,
                &format!(
                    "ps | grep '[s]leep 60' >/dev/null 2>&1 && echo LEAK_PS || echo NO_PS; test -d /proc/{pid_a} && echo LEAK_PROC || echo NO_PROC; kill -0 {pid_a} 2>/dev/null && echo LEAK_KILL || echo NO_KILL"
                ),
                ExecOpts::default(),
            )?;
            ensure_eq(isolated_b.status, 0, "tabB PID isolation check")?;
            ensure_eq(isolated_b.stdout.trim(), "NO_PS\nNO_PROC\nNO_KILL", "tabB PID/proc/kill isolation")?;

            tab_a.evaluate("window.tabAJob.signal(9)")?;
            let killed = tab_a.evaluate_async("window.tabASleep")?;
            ensure_eq(killed["status"].as_i64(), Some(137), "tabA sleep SIGKILL status")?;

            let _ = cloud_sign_out(tab_a);
            let _ = cloud_sign_out(&tab_b);
            no_exceptions(tab_a)?;
            no_exceptions(&tab_b)
        })();

        let _ = api_delete_cloudfs_claim(&mut cleanup_http, &pc_claim);
        phase_c_res?;
    }

    // Phase D: 2-context OPFS local cowfs root isolation.
    {
        let ctx1 = ctx.browser.new_context()?;
        let page1 = ctx1.new_page()?;
        let ctx2 = ctx.browser.new_context()?;
        let page2 = ctx2.new_page()?;
        page1.navigate(&format!("{}/", ctx.base_url))?;
        page2.navigate(&format!("{}/", ctx.base_url))?;
        page1.wait_for(READY, POLL, "Boolean(window.os?.exec)")?;
        page2.wait_for(READY, POLL, "Boolean(window.os?.exec)")?;

        let path = format!("/home/private-note-{}", unique_suffix());
        let made = page_call(&page1, json!({ "mknod": { "path": path, "mode": 0o600 } }), false)?;
        ensure_eq(made, Value::Null, "mknod result")?;
        let mine = page_call(&page1, json!({ "stat": { "path": path } }), false)?;
        ensure_eq(mine["user"].as_str(), Some("root"), "context1 owner")?;
        ensure_eq(mine["uid"].as_u64(), Some(0), "context1 uid")?;
        ensure_eq(mine["mode"].as_u64(), Some(0o100600), "context1 mode")?;

        let theirs_err = page_errno(&page2, json!({ "stat": { "path": path } }), false)?;
        ensure_eq(theirs_err.as_deref(), Some("ENOENT"), "context2 OPFS isolation")?;

        let _ = page_call(&page1, json!({ "unlink": { "path": path } }), false)?;
        no_exceptions(&page1)?;
        no_exceptions(&page2)?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Suite 3: cloud-track-b1-sysroots
// ---------------------------------------------------------------------------

fn cloud_track_b1_sysroots(ctx: &SuiteContext<'_>) -> Result<()> {
    if !ctx.is_worker {
        return Ok(());
    }
    let root_pw = ctx.root_password()?;

    // B1-01: Org / Namespace / Sysroot REST isolation, `sr_` volume IDs, org groups, and break-glass root lockout safety.
    {
        let suffix = unique_suffix();
        let alice_name = format!("al{suffix}");
        let bob_name = format!("bo{suffix}");
        let user_pass = format!("Pass-{suffix}-Secure123!");
        let org_slug = format!("acme-{suffix}");

        let mut root_cli = ctx.http_client()?;
        let mut alice_cli = ctx.http_client()?;
        let mut bob_cli = ctx.http_client()?;

        let reg_a = api_register_user(&mut alice_cli, &alice_name, &user_pass, false)?;
        ensure_eq(reg_a.status(), 201, &format!("register alice: {}", reg_a.text()))?;
        let reg_b = api_register_user(&mut bob_cli, &bob_name, &user_pass, false)?;
        ensure_eq(reg_b.status(), 201, &format!("register bob: {}", reg_b.text()))?;

        let (st, alice_ctx, _) = api_json(&mut alice_cli, "GET", "/api/cloud/context", None, &[])?;
        ensure_eq(st, 200, "alice /api/cloud/context")?;
        ensure_val(&alice_ctx["signed_in"], json!(true), "alice signed_in")?;
        let alice_uid = alice_ctx["uid"].as_u64().ok_or_else(|| fail("missing alice uid"))?;
        let alice_personal = format!("org:personal-{alice_uid}");
        ensure_eq(alice_ctx["default_sysroot_id"].as_str(), Some(""), "Phase 2 default_sysroot_id is empty")?;
        ensure_eq(alice_ctx["default_org_id"].as_str(), Some(alice_personal.as_str()), "alice default_org_id is personal workspace")?;
        ensure(
            alice_ctx["orgs"].as_array().is_some_and(|a| a.len() == 1 && a[0]["id"] == alice_personal),
            format!("alice orgs must contain solely {alice_personal}: {alice_ctx}"),
        )?;
        ensure(
            !alice_ctx["orgs"].as_array().is_some_and(|a| a.iter().any(|o| o["id"] == "org:default")),
            "org:default must be retired",
        )?;
        ensure(
            !alice_ctx["sysroots"].as_array().is_some_and(|a| a.iter().any(|s| s["id"] == "sr:default:default:default")),
            "sr:default:default:default must be retired",
        )?;

        // Alice creates org + prod ns + cloudfs, cowfs, and oci sysroots.
        let (st, org_res, txt) = api_json(
            &mut alice_cli,
            "POST",
            "/api/cloud/orgs",
            Some(&json!({ "slug": org_slug, "display_name": "Acme Engineering" })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("create org: {txt}"))?;
        ensure_eq(org_res["org"]["id"].as_str(), Some(format!("org:{org_slug}").as_str()), "org id")?;
        ensure_eq(org_res["namespace"]["slug"].as_str(), Some("default"), "default ns slug")?;

        let (st, _, txt) = api_json(
            &mut alice_cli,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/namespaces"),
            Some(&json!({ "slug": "prod", "display_name": "Production" })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("create prod ns: {txt}"))?;

        let (st, sr_cloud, txt) = api_json(
            &mut alice_cli,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"),
            Some(&json!({ "slug": "team-rw", "backing": "cloudfs", "labels": { "env": "prod", "tier": "shared" } })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("create cloudfs sr: {txt}"))?;
        ensure_eq(
            sr_cloud["sysroot"]["do_name"].as_str(),
            Some(format!("sysroot:sr:{org_slug}:prod:team-rw").as_str()),
            "cloudfs do_name",
        )?;

        let (st, sr_cow, txt) = api_json(
            &mut alice_cli,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"),
            Some(&json!({ "slug": "app-vol", "backing": "cowfs" })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("create cowfs sr: {txt}"))?;
        ensure_eq(sr_cow["sysroot"]["tenant"].as_str(), Some(format!("org-{org_slug}").as_str()), "cowfs tenant")?;
        ensure_eq(
            sr_cow["sysroot"]["volume_id"].as_str(),
            Some(format!("sr_{org_slug}_prod_app-vol").as_str()),
            "cowfs volume_id",
        )?;

        // Phase 3 (#134): `backing = "oci"` is unlocked for verified dual-signed v4 catalog DDIs;
        // missing refs return 400 and unverified/unknown `image_ref` returns 400/403 (never 501).
        let (st_empty, _, txt_empty) = api_json(
            &mut alice_cli,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"),
            Some(&json!({ "slug": "base-img-empty", "backing": "oci" })),
            &[],
        )?;
        ensure_eq(st_empty, 400, &format!("oci backing missing ref expected 400: {txt_empty}"))?;
        let (st, _, txt) = api_json(
            &mut alice_cli,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"),
            Some(&json!({ "slug": "base-img", "backing": "oci", "image_ref": "oci:acme/base:v1" })),
            &[],
        )?;
        ensure(
            matches!(st, 400 | 403),
            format!("unverified oci backing expected 400 or 403, got {st}: {txt}"),
        )?;

        // Cross-org isolation: Bob (non-member) gets 403.
        ensure_eq(api_json(&mut bob_cli, "GET", &format!("/api/cloud/orgs/{org_slug}/namespaces"), None, &[])?.0, 403, "bob non-member ns")?;
        ensure_eq(api_json(&mut bob_cli, "GET", &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"), None, &[])?.0, 403, "bob non-member sr")?;

        // Add Bob as viewer + create org group `eng` and add Bob.
        let (st, add_v, txt) = api_json(
            &mut alice_cli,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/members"),
            Some(&json!({ "username": bob_name, "role": "viewer" })),
            &[],
        )?;
        ensure_eq(st, 200, &format!("add bob viewer: {txt}"))?;
        ensure_eq(add_v["member"]["role"].as_str(), Some("viewer"), "bob viewer role")?;

        let (st, _, txt) = api_json(
            &mut alice_cli,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/groups"),
            Some(&json!({ "slug": "eng", "display_name": "Engineering" })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("create group eng: {txt}"))?;
        let (st, _, txt) = api_json(
            &mut alice_cli,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/groups/eng/members"),
            Some(&json!({ "username": bob_name })),
            &[],
        )?;
        ensure_eq(st, 200, &format!("add bob to eng: {txt}"))?;

        let (st, bob_list, _) = api_json(&mut bob_cli, "GET", &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"), None, &[])?;
        ensure_eq(st, 200, "bob list sysroots")?;
        ensure_eq(bob_list["sysroots"].as_array().map(Vec::len), Some(2), "bob sees 2 sysroots (cloudfs + cowfs; oci deferred)")?;

        let (st, _, _) = api_json(
            &mut bob_cli,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"),
            Some(&json!({ "slug": "nope", "backing": "cloudfs" })),
            &[],
        )?;
        ensure_eq(st, 403, "viewer denied create")?;

        // Promote Bob to member -> can fork cowfs sysroot!
        ensure_eq(
            api_json(
                &mut alice_cli,
                "POST",
                &format!("/api/cloud/orgs/{org_slug}/members"),
                Some(&json!({ "username": bob_name, "role": "member" })),
                &[],
            )?
            .0,
            200,
            "promote bob",
        )?;
        let (st, bob_fork, txt) = api_json(
            &mut bob_cli,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots/app-vol/fork"),
            Some(&json!({ "target_slug": "app-fork" })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("bob fork cowfs: {txt}"))?;
        ensure_eq(
            bob_fork["sysroot"]["id"].as_str(),
            Some(format!("sr:{org_slug}:prod:app-fork").as_str()),
            "forked sysroot id",
        )?;

        // Wave E sysroot boot target policy: `cowfs:sr` defaults to Encrypted; immutable signed
        // public sysroots explicitly opt in via `ro rootflags=subvol=@,public_unencrypted` (RW rejected!).
        let enc_rt = abi::boot::parse_root_target_from_cmdline(&format!(
            "root=cowfs:sr:{org_slug}:prod:app-vol ro rootflags=subvol=@"
        ))
        .map_err(|e| fail(format!("parse encrypted cowfs:sr root target: {e}")))?;
        ensure_eq(
            enc_rt.encryption_mode(),
            abi::remote_volume::VolumeEncryptionMode::Encrypted,
            "default cowfs:sr root target encryption mode",
        )?;
        let pub_rt = abi::boot::parse_root_target_from_cmdline(&format!(
            "root=cowfs:sr:{org_slug}:prod:app-vol ro rootflags=subvol=@,public_unencrypted"
        ))
        .map_err(|e| fail(format!("parse public_unencrypted cowfs:sr root target: {e}")))?;
        ensure_eq(
            pub_rt.encryption_mode(),
            abi::remote_volume::VolumeEncryptionMode::PublicUnencrypted,
            "explicit public_unencrypted,ro cowfs:sr root target encryption mode",
        )?;
        ensure(
            abi::boot::parse_root_target_from_cmdline(&format!(
                "root=cowfs:sr:{org_slug}:prod:app-vol rw rootflags=public_unencrypted"
            ))
            .is_err(),
            "rw rootflags=public_unencrypted on cowfs:sr must be rejected",
        )?;

        // Phase 2 (#133): Break-glass root setting is scoped strictly to `root` (`uid == 0`) with
        // active `pqcSudo` step-up reauthentication (zero `org:default` dependency).
        let root_resp = ctx.login_root(&mut root_cli)?;
        ensure_eq(root_resp.status(), 200, &format!("root login: {}", root_resp.text()))?;

        // Non-root user (`alice_cli`) gets 403; `root` without active `pqcSudo` gets 403.
        let (st_al, _, _) = api_json(&mut alice_cli, "POST", "/api/cloud/admin/break-glass", Some(&json!({ "disabled": true })), &[])?;
        ensure_eq(st_al, 403, "non-root cannot toggle root break-glass")?;
        let (st_nosudo, _, _) = api_json(&mut root_cli, "POST", "/api/cloud/admin/break-glass", Some(&json!({ "disabled": true })), &[])?;
        ensure_eq(st_nosudo, 403, "root break-glass requires active pqcSudo")?;

        let sudo_resp = api_pqc_sudo(&mut root_cli, "root", &root_pw)?;
        ensure_eq(sudo_resp.status(), 200, &format!("root pqcSudo: {}", sudo_resp.text()))?;

        let bg_res = (|| -> Result<()> {
            let (st, dis, txt) = api_json(&mut root_cli, "POST", "/api/cloud/admin/break-glass", Some(&json!({ "disabled": true })), &[])?;
            ensure_eq(st, 200, &format!("disable break-glass: {txt}"))?;
            ensure_val(&dis["break_glass_disabled"], json!(true), "break_glass_disabled true")?;

            let mut locked_root = ctx.http_client()?;
            let locked_resp = api_login(&mut locked_root, "root", &root_pw)?;
            let txt = locked_resp.text().to_owned();
            let blocked: Value = serde_json::from_str(&txt).unwrap_or(Value::Null);
            ensure_eq(locked_resp.status(), 403, &format!("locked root login: {txt}"))?;
            ensure(
                blocked["error"].as_str().is_some_and(|s| s.contains("Break-glass")),
                format!("expected Break-glass error: {blocked}"),
            )?;
            Ok(())
        })();

        // Always restore break-glass enabled using root's active elevated session.
        let (st_en, en_body, txt_en) =
            api_json(&mut root_cli, "POST", "/api/cloud/admin/break-glass", Some(&json!({ "disabled": false })), &[])?;
        bg_res?;
        ensure_eq(st_en, 200, &format!("re-enable break-glass: {txt_en}"))?;
        ensure_val(&en_body["break_glass_disabled"], json!(false), "break_glass_disabled false")?;

        let retry_resp = ctx.login_root(&mut root_cli)?;
        ensure_eq(retry_resp.status(), 200, &format!("root retry login: {}", retry_resp.text()))?;
    }

    // B1-02: `sysrootctl` CLI creates & attaches isolated multi-DO CloudFS + org-scoped CowFS sysroots with O(1) fork.
    {
        let suffix = unique_suffix();
        let org_slug = format!("cli-{suffix}");
        let page = ctx.page;
        page.navigate(&format!("{}/", ctx.base_url))?;
        wait_for_desktop_ready(page)?;

        cloud_sign_in(
            page,
            "root",
            &root_pw,
            Some(json!({
                "cloud_fs": true,
                "devices": ["archive", "media", "snd"],
                "containers": true,
                "relay": false,
                "volumes": true,
                "volume_ids": [
                    format!("sr_{org_slug}_stage_data"),
                    format!("sr_{org_slug}_stage_data-fork"),
                ],
                "volumes_ro": false,
            })),
        )?;

        let sudo_opts = ExecOpts { sudo: true, ..ExecOpts::default() };
        let ctx_cmd = exec_cmd_ok(page, &["sysrootctl", "context", "--json"], sudo_opts.clone())?;
        let ctx_json: Value = serde_json::from_str(&ctx_cmd.stdout)
            .map_err(|e| fail(format!("parse sysrootctl context: {e}")))?;
        ensure_val(&ctx_json["signed_in"], json!(true), "sysrootctl signed_in")?;
        ensure_eq(ctx_json["default_sysroot_id"].as_str(), Some(""), "sysrootctl default_sysroot_id")?;

        exec_cmd_ok(page, &["sysrootctl", "org", "create", &org_slug, "--name", "CLI Team", "--json"], sudo_opts.clone())?;
        exec_cmd_ok(page, &["sysrootctl", "ns", "create", &org_slug, "stage", "--json"], sudo_opts.clone())?;
        exec_cmd_ok(page, &["sysrootctl", "create", &org_slug, "stage", "alpha", "--backing", "cloudfs", "--label", "env=stage", "--json"], sudo_opts.clone())?;
        exec_cmd_ok(page, &["sysrootctl", "create", &org_slug, "stage", "beta", "--backing", "cloudfs", "--json"], sudo_opts.clone())?;
        exec_cmd_ok(page, &["sysrootctl", "create", &org_slug, "stage", "data", "--backing", "cowfs", "--json"], sudo_opts.clone())?;

        let att_alpha = exec_cmd_ok(page, &["sysrootctl", "attach", &org_slug, "stage", "alpha", "--json"], sudo_opts.clone())?;
        let alpha_mp = serde_json::from_str::<Value>(&att_alpha.stdout)
            .map_err(|e| fail(format!("parse attach alpha: {e}")))?["mountpoint"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        ensure_eq(alpha_mp.as_str(), format!("/mnt/sysroots/{org_slug}/stage/alpha").as_str(), "alpha mountpoint")?;

        let att_beta = exec_cmd_ok(page, &["sysrootctl", "attach", &org_slug, "stage", "beta", "--json"], sudo_opts.clone())?;
        let beta_mp = serde_json::from_str::<Value>(&att_beta.stdout)
            .map_err(|e| fail(format!("parse attach beta: {e}")))?["mountpoint"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        ensure_eq(beta_mp.as_str(), format!("/mnt/sysroots/{org_slug}/stage/beta").as_str(), "beta mountpoint")?;

        let write_alpha = exec_cmd_ok(
            page,
            &["sh", "-c", &format!(r#"echo "secret-alpha-{suffix}" > {alpha_mp}/only-alpha.txt && cat {alpha_mp}/only-alpha.txt"#)],
            ExecOpts::default(),
        )?;
        ensure_eq(write_alpha.stdout.trim(), format!("secret-alpha-{suffix}").as_str(), "alpha write")?;

        // Multi-DO isolation: file written in alpha must NOT appear in beta or `/mnt/cloud`.
        exec_cmd_ok(
            page,
            &["sh", "-c", &format!("test ! -e {beta_mp}/only-alpha.txt && test ! -e /mnt/cloud/only-alpha.txt")],
            ExecOpts::default(),
        )?;

        // Org-scoped cowfs sysroot + O(1) server-side fork!
        let att_cow = exec_cmd_ok(page, &["sysrootctl", "attach", &org_slug, "stage", "data", "--json"], sudo_opts.clone())?;
        let data_mp = serde_json::from_str::<Value>(&att_cow.stdout)
            .map_err(|e| fail(format!("parse attach data: {e}")))?["mountpoint"]
            .as_str()
            .unwrap_or("")
            .to_owned();

        let write_cow = exec_cmd_ok(
            page,
            &["sh", "-c", &format!(r#"echo "cow-base-{suffix}" > {data_mp}/base.txt && cat {data_mp}/base.txt && sudo cowfs snapshot create {data_mp} base"#)],
            ExecOpts::default(),
        )?;
        ensure(write_cow.stdout.contains(&format!("cow-base-{suffix}")), "cowfs base write")?;

        let fork_cow = exec_cmd_ok(
            page,
            &["sysrootctl", "fork", &org_slug, "stage", "data", "data-fork", "--snapshot", "base", "--json"],
            sudo_opts.clone(),
        )?;
        let fork_json: Value = serde_json::from_str(&fork_cow.stdout)
            .map_err(|e| fail(format!("parse fork json: {e}")))?;
        ensure_val(&fork_json["cow_volume_forked"], json!(true), "cow_volume_forked")?;

        let att_fork = exec_cmd_ok(page, &["sysrootctl", "attach", &org_slug, "stage", "data-fork", "--json"], sudo_opts)?;
        let fork_mp = serde_json::from_str::<Value>(&att_fork.stdout)
            .map_err(|e| fail(format!("parse attach fork: {e}")))?["mountpoint"]
            .as_str()
            .unwrap_or("")
            .to_owned();

        let verify_fork = exec_cmd_ok(
            page,
            &["sh", "-c", &format!(r#"cat {fork_mp}/base.txt && echo "fork-only" > {fork_mp}/fork.txt && test ! -e {data_mp}/fork.txt"#)],
            ExecOpts::default(),
        )?;
        ensure_eq(verify_fork.stdout.trim(), format!("cow-base-{suffix}").as_str(), "cowfs fork read & isolation")?;

        cloud_sign_out(page)?;
        let mut clean_root = ctx.http_client()?;
        if ctx.login_root(&mut clean_root).is_ok_and(|r| r.ok()) {
            let _ = api_json(&mut clean_root, "DELETE", &format!("/api/cloud/orgs/{org_slug}"), None, &[]);
        }
        no_exceptions(page)?;
    }

    // B1-03: Settings Cloud Sysroot create/bootstrap + Stage 0 inline Cloud sign-in booting CloudFS sysroot as `/`.
    {
        let suffix = unique_suffix();
        let sr_slug = format!("ui-sr-{suffix}");
        let b3_ctx = ctx.browser.new_context()?;
        let page = b3_ctx.new_page()?;
        page.navigate(&format!("{}/", ctx.base_url))?;
        wait_for_desktop_ready(&page)?;

        // Phase 4 (#135): Fresh boot is root-only (`uid=0`), so provision and switch to an
        // unprivileged `wheel` `homed` user before opening Settings so `/usr/bin/settings` runs
        // unprivileged and genuinely triggers the `0600 root:root /dev/cloud-ctl` `"sudo sysrootctl attach"` error.
        let sr_user = format!("srui{}", &suffix[..suffix.len().min(4)]);
        let sr_pass = "sysroot-ui-pass-1";
        let _ = crate::e2e::common::provision_homed_user(
            &page,
            "/var/tmp/e2e-b1-homed.key",
            &sr_user,
            sr_pass,
            Some(60009),
            &["wheel"],
        )?;
        page.evaluate_async(&format!(
            "window.osDesktop.switchLocalUser({}, {})",
            json!(sr_user),
            json!(sr_pass)
        ))?;
        wait_for_desktop_ready(&page)?;

        open_app(&page, "settings")?;
        let frame = settings_ready(&page)?;
        frame_wait_visible(&frame, "#cloud-auth-user")?;
        frame_wait_enabled(&frame, "#cloud-auth-user")?;
        frame_wait_enabled(&frame, "[data-signin-btn]")?;
        frame_set_value(&frame, "#cloud-auth-user", "root")?;
        frame_set_value(&frame, "#cloud-auth-pass", &root_pw)?;
        // Phase 1 (#132): explicitly opt into `cloud_fs` before attaching a `cloudfs` sysroot.
        frame.click_selector(r#"[data-scope-fieldset] input[name="cloud_fs"]"#)?;
        frame.wait_for(
            READY,
            POLL,
            r#"document.querySelector('[data-scope-fieldset] input[name="cloud_fs"]')?.checked === true"#,
        )?;
        frame.click_selector("[data-signin-btn]")?;

        frame_wait_visible(&frame, "[data-connected-box]")?;
        frame_wait_visible(&frame, "[data-sysroots-card]")?;
        frame_wait_value(&frame, "[data-sr-org]", "personal-0")?;
        frame_wait_value(&frame, "[data-sr-ns]", "default")?;

        frame.click_selector("[data-sr-toggle-create]")?;
        frame_wait_visible(&frame, "[data-sr-create-form]")?;
        frame_set_value(&frame, "#cloud-sr-new-slug", &sr_slug)?;
        frame_select(&frame, "#cloud-sr-new-backing", "cloudfs")?;
        frame.click_selector("[data-sr-create-btn]")?;

        frame_wait_text(&frame, "[data-notice]", &sr_slug)?;
        frame_wait_value(&frame, "[data-sr-select]", &sr_slug)?;
        frame_wait_text(&frame, "[data-sr-meta-chips]", "Data Volume")?;
        frame_wait_visible(&frame, "[data-sr-bootstrap]")?;
        frame_wait_hidden(&frame, "[data-sr-add-boot]")?;

        // Phase 2 (#133): `/usr/bin/settings` stays unprivileged while `/dev/cloud-ctl` is
        // `0600 root:root`, so clicking Attach shows a clear `sudo sysrootctl attach` hint.
        frame_wait_enabled(&frame, "[data-sr-attach]")?;
        frame.click_selector("[data-sr-attach]")?;
        frame_wait_text(&frame, "[data-error]", "sudo sysrootctl attach")?;
        // Dismiss the persistent top-right error toast so it does not occlude `[data-signout-btn]`.
        frame.click_selector(r#"[data-toast-close="error"]"#)?;
        frame_wait_hidden(&frame, "[data-error-toast]")?;

        let sudo_opts = ExecOpts { sudo: true, ..ExecOpts::default() };
        exec_cmd_ok(
            &page,
            &["sysrootctl", "attach", "personal-0", "default", &sr_slug, "--json"],
            sudo_opts.clone(),
        )?;

        let rw = exec_cmd_ok(
            &page,
            &["sh", "-c", &format!(r#"echo "settings-ok-{suffix}" > /mnt/sysroots/personal-0/default/{sr_slug}/hi.txt && cat /mnt/sysroots/personal-0/default/{sr_slug}/hi.txt"#)],
            ExecOpts::default(),
        )?;
        ensure_eq(rw.stdout.trim(), format!("settings-ok-{suffix}").as_str(), "settings sysroot rw")?;

        // Bootstrap into a Bootable OS via `sudo sysrootctl bootstrap`, add to `/boot` & set default.
        exec_cmd_ok(
            &page,
            &["sysrootctl", "bootstrap", "personal-0", "default", &sr_slug, "--add-boot-entry", "--set-default", "--json"],
            sudo_opts,
        )?;
        let expected_entry = format!("os-cloud-personal-0-default-{sr_slug}.conf");
        let _ = expected_entry;
        frame_wait_enabled(&frame, "[data-signout-btn]")?;

        // Sign out so session is unauthenticated on reload -> Stage 0 must pause with `cloud_auth_required`!
        frame.click_selector("[data-signout-btn]")?;
        frame_wait_visible(&frame, "[data-signin-form]")?;

        page.evaluate_async("window.os.closeCleanRoot()")?;
        reload_page(&page)?;

        wait_visible(&page, "[data-stage0-menu]")?;
        wait_visible(&page, r#"[data-stage0-menu] [data-stage0-failure="cloud_auth_required"]"#)?;

        // Sign in inline right inside Stage 0 Boot Menu and boot genuinely into the Cloud sysroot as `/`!
        page.fill_input("[data-stage0-menu] [data-stage0-user]", "root")?;
        page.fill_input("[data-stage0-menu] [data-stage0-pass]", &root_pw)?;
        page.click_selector("[data-stage0-menu] [data-stage0-signin-submit]")?;
        page.wait_for(READY, POLL, "document.querySelector('[data-stage0-menu]') === null")?;
        wait_for_desktop_ready(&page)?;

        let cloud_boot = page.evaluate_async("window.os.bootStatus()")?;
        ensure_eq(cloud_boot["root_fstype"].as_str(), Some("cloudfs"), "cloud boot root_fstype")?;
        ensure_eq(cloud_boot["account"]["user"].as_str(), Some("root"), "cloud boot user")?;

        let root_marker = exec_cmd_ok(&page, &["cat", "/hi.txt"], ExecOpts::default())?;
        ensure_eq(root_marker.stdout.trim(), format!("settings-ok-{suffix}").as_str(), "cloud root /hi.txt")?;

        let cloud_bootctl: Value = serde_json::from_str(
            &exec_cmd_ok(&page, &["bootctl", "status", "--json"], ExecOpts::default())?.stdout,
        )
        .map_err(|e| fail(format!("parse cloud bootctl status: {e}")))?;
        ensure_eq(cloud_bootctl["active"]["entry_id"].as_str(), Some(expected_entry.as_str()), "cloud boot entry_id")?;
        ensure_val(&cloud_bootctl["active"]["fallback_used"], json!(false), "cloud boot fallback_used")?;

        // Restore `os-local.conf` as default in `/boot` and reload cleanly back into local OS.
        exec_cmd_ok(
            &page,
            &["bootctl", "set-default", "os-local.conf"],
            ExecOpts {
                sudo: true,
                ..ExecOpts::default()
            },
        )?;
        page.evaluate_async("window.os.closeCleanRoot()")?;
        reload_page(&page)?;
        wait_for_desktop_ready(&page)?;

        let local_id = exec_cmd_ok(&page, &["id"], ExecOpts::default())?;
        ensure(
            local_id.stdout.contains("uid=0(root)"),
            format!("expected local root after restore, got {:?}", local_id.stdout),
        )?;
        no_exceptions(&page)?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Suite 4: cloud-track-b2-iam
// ---------------------------------------------------------------------------

fn cloud_track_b2_iam(ctx: &SuiteContext<'_>) -> Result<()> {
    if !ctx.is_worker {
        return Ok(());
    }
    ctx.ensure_root_bootstrapped()?;
    let root_pw = ctx.root_password()?;

    // B2-01: Governed Tags inheritance, Custom Roles, CEL Conditional Allow, Explicit Deny override & IAM-filtered listings.
    {
        let suffix = unique_suffix();
        let alice_name = format!("ia{suffix}");
        let bob_name = format!("ib{suffix}");
        let carol_name = format!("ic{suffix}");
        let pass = format!("IamPass-{suffix}-99!");
        let org_slug = format!("iam-{suffix}");

        let mut alice = ctx.http_client()?;
        let mut bob = ctx.http_client()?;
        let mut carol = ctx.http_client()?;

        for (cli, name) in [(&mut alice, &alice_name), (&mut bob, &bob_name), (&mut carol, &carol_name)] {
            let reg = api_register_user(cli, name, &pass, false)?;
            ensure_eq(reg.status(), 201, &format!("register {name}: {}", reg.text()))?;
        }

        ensure_eq(api_json(&mut alice, "POST", "/api/cloud/orgs", Some(&json!({ "slug": org_slug })), &[])?.0, 201, "create org")?;
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/namespaces"), Some(&json!({ "slug": "prod" })), &[])?.0, 201, "create prod")?;
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/namespaces"), Some(&json!({ "slug": "dev" })), &[])?.0, 201, "create dev")?;

        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"), Some(&json!({ "slug": "web", "backing": "cloudfs" })), &[])?.0, 201, "create web")?;
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"), Some(&json!({ "slug": "db", "backing": "cowfs" })), &[])?.0, 201, "create db")?;
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/namespaces/dev/sysroots"), Some(&json!({ "slug": "sandbox", "backing": "cloudfs" })), &[])?.0, 201, "create sandbox")?;

        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/members"), Some(&json!({ "username": bob_name, "role": "viewer" })), &[])?.0, 200, "add bob")?;
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/members"), Some(&json!({ "username": carol_name, "role": "member" })), &[])?.0, 200, "add carol")?;

        // Governed tag keys/values + Tag Admin separation.
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/tags/keys"), Some(&json!({ "short_name": "env", "description": "Environment tier" })), &[])?.0, 201, "create tag key")?;
        for val in ["prod", "dev", "restricted"] {
            ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/tags/keys/env/values"), Some(&json!({ "short_name": val })), &[])?.0, 201, "create tag value")?;
        }

        // Carol (member) cannot bind governed tags until granted `roles/iam.tagAdmin`.
        ensure_eq(
            api_json(&mut carol, "POST", &format!("/api/cloud/orgs/{org_slug}/tags/bindings"), Some(&json!({ "resource_id": format!("ns:{org_slug}:dev"), "key": "env", "value": "dev" })), &[])?.0,
            403,
            "carol tag bind denied",
        )?;
        ensure_eq(
            api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/iam/bindings"), Some(&json!({ "resource_id": format!("org:{org_slug}"), "principal": format!("user:{carol_name}"), "role": "roles/iam.tagAdmin" })), &[])?.0,
            201,
            "grant tagAdmin",
        )?;

        ensure_eq(api_json(&mut carol, "POST", &format!("/api/cloud/orgs/{org_slug}/tags/bindings"), Some(&json!({ "resource_id": format!("ns:{org_slug}:prod"), "key": "env", "value": "prod" })), &[])?.0, 200, "bind prod")?;
        ensure_eq(api_json(&mut carol, "POST", &format!("/api/cloud/orgs/{org_slug}/tags/bindings"), Some(&json!({ "resource_id": format!("ns:{org_slug}:dev"), "key": "env", "value": "dev" })), &[])?.0, 200, "bind dev")?;
        ensure_eq(api_json(&mut carol, "POST", &format!("/api/cloud/orgs/{org_slug}/tags/bindings"), Some(&json!({ "resource_id": format!("sr:{org_slug}:prod:db"), "key": "env", "value": "restricted" })), &[])?.0, 200, "bind db restricted")?;

        let (st, web_tags, _) = api_json(&mut alice, "GET", &format!("/api/cloud/orgs/{org_slug}/tags/bindings?resource={}", url_encode(&format!("sr:{org_slug}:prod:web"))), None, &[])?;
        ensure_eq(st, 200, "get web tags")?;
        ensure_eq(web_tags["effective"]["env"]["value"].as_str(), Some("prod"), "web inherited tag value")?;
        ensure_val(&web_tags["effective"]["env"]["inherited"], json!(true), "web tag inherited")?;

        let (st, db_tags, _) = api_json(&mut alice, "GET", &format!("/api/cloud/orgs/{org_slug}/tags/bindings?resource={}", url_encode(&format!("sr:{org_slug}:prod:db"))), None, &[])?;
        ensure_eq(st, 200, "get db tags")?;
        ensure_eq(db_tags["effective"]["env"]["value"].as_str(), Some("restricted"), "db override tag value")?;
        ensure_val(&db_tags["effective"]["env"]["inherited"], json!(false), "db tag direct")?;

        // Custom Role + CEL Conditional Allow on Bob (`env == 'dev'`).
        let (st, mk_role, txt) = api_json(
            &mut alice,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/iam/roles"),
            Some(&json!({
                "slug": "dev-deployer",
                "title": "Dev Deployer",
                "permissions": ["sysroot.roots.list", "sysroot.roots.create", "sysroot.roots.mount_rw", "sysroot.roots.fork"],
            })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("create custom role: {txt}"))?;
        let custom_role_id = mk_role["role"]["id"].as_str().unwrap_or("").to_owned();
        ensure_eq(custom_role_id.as_str(), format!("orgs/{org_slug}/roles/dev-deployer").as_str(), "custom role id")?;

        let (st, _, txt) = api_json(
            &mut alice,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/iam/bindings"),
            Some(&json!({
                "resource_id": format!("org:{org_slug}"),
                "principal": format!("user:{bob_name}"),
                "role": custom_role_id,
                "condition": { "title": "Dev environment only", "expression": "resource.matchTag('env', 'dev')" },
            })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("bind custom role to bob: {txt}"))?;

        let (st, bob_dev, _) = api_json(&mut bob, "POST", &format!("/api/cloud/orgs/{org_slug}/iam/test"), Some(&json!({ "resource_id": format!("sr:{org_slug}:dev:sandbox"), "permission": "sysroot.roots.mount_rw" })), &[])?;
        ensure_eq(st, 200, "bob dev test")?;
        ensure_val(&bob_dev["allowed"], json!(true), "bob dev allowed")?;
        ensure_eq(bob_dev["effect"].as_str(), Some("allow"), "bob dev effect")?;

        let (st, bob_prod, _) = api_json(&mut bob, "POST", &format!("/api/cloud/orgs/{org_slug}/iam/test"), Some(&json!({ "resource_id": format!("sr:{org_slug}:prod:web"), "permission": "sysroot.roots.mount_rw" })), &[])?;
        ensure_eq(st, 200, "bob prod test")?;
        ensure_val(&bob_prod["allowed"], json!(false), "bob prod denied")?;
        ensure_eq(bob_prod["effect"].as_str(), Some("default_deny"), "bob prod effect")?;

        ensure_eq(api_json(&mut bob, "POST", &format!("/api/cloud/orgs/{org_slug}/namespaces/dev/sysroots"), Some(&json!({ "slug": "bob-dev", "backing": "cloudfs" })), &[])?.0, 201, "bob create in dev")?;
        ensure_eq(api_json(&mut bob, "POST", &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"), Some(&json!({ "slug": "bob-prod", "backing": "cloudfs" })), &[])?.0, 403, "bob denied create in prod")?;

        // Explicit Deny overrides Allow + filters listings (with Alice as exception principal).
        let (st, deny_res, txt) = api_json(
            &mut alice,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/iam/deny"),
            Some(&json!({
                "resource_id": format!("org:{org_slug}"),
                "display_name": "Block restricted sysroots",
                "rules": [{
                    "denied_principals": ["allOrgMembers"],
                    "exception_principals": [format!("user:{alice_name}")],
                    "denied_permissions": ["sysroot.roots.list", "sysroot.roots.mount_ro", "sysroot.roots.mount_rw"],
                    "condition": { "title": "Restricted tag", "expression": "resource.matchTag('env', 'restricted')" },
                }],
            })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("create deny: {txt}"))?;
        ensure(deny_res["policy_epoch"].as_u64().unwrap_or(0) > 1, "policy_epoch bumped")?;

        let (st, carol_db, _) = api_json(&mut carol, "POST", &format!("/api/cloud/orgs/{org_slug}/iam/test"), Some(&json!({ "resource_id": format!("sr:{org_slug}:prod:db"), "permission": "sysroot.roots.mount_rw" })), &[])?;
        ensure_eq(st, 200, "carol db test")?;
        ensure_val(&carol_db["allowed"], json!(false), "carol db denied")?;
        ensure_eq(carol_db["effect"].as_str(), Some("deny"), "carol db effect")?;
        ensure_eq(carol_db["matched_deny"].as_array().map(Vec::len), Some(1), "carol matched_deny")?;
        ensure(carol_db["matched_allow"].as_array().is_some_and(|a| !a.is_empty()), "carol matched_allow")?;

        let (_, carol_list, _) = api_json(&mut carol, "GET", &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"), None, &[])?;
        let carol_slugs: Vec<&str> = carol_list["sysroots"].as_array().into_iter().flatten().filter_map(|s| s["slug"].as_str()).collect();
        ensure_eq(carol_slugs, vec!["web"], "carol IAM-filtered prod list")?;

        let (_, alice_list, _) = api_json(&mut alice, "GET", &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"), None, &[])?;
        let mut alice_slugs: Vec<&str> = alice_list["sysroots"].as_array().into_iter().flatten().filter_map(|s| s["slug"].as_str()).collect();
        alice_slugs.sort_unstable();
        ensure_eq(alice_slugs, vec!["db", "web"], "alice exempt prod list")?;

        // Privilege escalation guard: Org Admin (non-Owner) cannot bind `roles/owner`.
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/members"), Some(&json!({ "username": carol_name, "role": "admin" })), &[])?.0, 200, "promote carol admin")?;
        ensure_eq(
            api_json(&mut carol, "POST", &format!("/api/cloud/orgs/{org_slug}/iam/bindings"), Some(&json!({ "resource_id": format!("org:{org_slug}"), "principal": format!("user:{carol_name}"), "role": "roles/owner" })), &[])?.0,
            403,
            "admin denied binding roles/owner",
        )?;
    }

    // B2-02: `iamctl` CLI + live CloudFS OS Login 100_000+ UID / NSS / `root_squash` (65534) / `roles/oslogin.admin` exemption / live Deny -> EROFS.
    {
        let suffix = unique_suffix();
        let alice_name = format!("ol{suffix}");
        let alice_pass = format!("OsLogin-{suffix}-42!");
        let org_slug = format!("posix-{suffix}");

        let mut alice_api = ctx.http_client()?;
        let reg = api_register_user(&mut alice_api, &alice_name, &alice_pass, false)?;
        ensure_eq(reg.status(), 201, &format!("register oslogin alice: {}", reg.text()))?;

        let page = ctx.page;
        page.navigate(&format!("{}/", ctx.base_url))?;
        wait_for_desktop_ready(page)?;
        cloud_sign_in(page, &alice_name, &alice_pass, Some(default_cloud_scope()))?;

        let sudo_opts = ExecOpts { sudo: true, ..ExecOpts::default() };
        exec_cmd_ok(page, &["sysrootctl", "org", "create", &org_slug, "--json"], sudo_opts.clone())?;
        exec_cmd_ok(page, &["sysrootctl", "ns", "create", &org_slug, "team", "--json"], sudo_opts.clone())?;
        exec_cmd_ok(page, &["sysrootctl", "create", &org_slug, "team", "shared", "--backing", "cloudfs", "--json"], sudo_opts.clone())?;

        // Exercise `sudo iamctl` roles, tags, explain, OS Login profile & NSS.
        let roles_out = exec_cmd_ok(page, &["iamctl", "role", "list", &org_slug, "--json"], sudo_opts.clone())?;
        let roles_json: Value = serde_json::from_str(&roles_out.stdout)
            .map_err(|e| fail(format!("parse iamctl role list: {e}")))?;
        ensure(
            roles_json["roles"].as_array().is_some_and(|a| a.iter().any(|r| r["id"] == "roles/oslogin.admin")),
            "roles/oslogin.admin in role list",
        )?;

        exec_cmd_ok(page, &["iamctl", "tag", "key", "create", &org_slug, "env", "--json"], sudo_opts.clone())?;
        exec_cmd_ok(page, &["iamctl", "tag", "value", "create", &org_slug, "env", "prod", "--json"], sudo_opts.clone())?;
        exec_cmd_ok(page, &["iamctl", "tag", "bind", &org_slug, &format!("ns:{org_slug}:team"), "env=prod", "--json"], sudo_opts.clone())?;

        let exp_out = exec_cmd_ok(
            page,
            &["iamctl", "explain", &org_slug, &format!("sr:{org_slug}:team:shared"), "sysroot.roots.mount_rw", "--json"],
            sudo_opts.clone(),
        )?;
        let exp_json: Value = serde_json::from_str(&exp_out.stdout)
            .map_err(|e| fail(format!("parse iamctl explain: {e}")))?;
        ensure_val(&exp_json["allowed"], json!(true), "iamctl explain allowed")?;
        ensure_eq(exp_json["effective_tags"]["env"].as_str(), Some("prod"), "iamctl effective_tags.env")?;

        let prof_out = exec_cmd_ok(page, &["iamctl", "oslogin", "profile", &org_slug, "--json"], sudo_opts.clone())?;
        let prof_json: Value = serde_json::from_str(&prof_out.stdout)
            .map_err(|e| fail(format!("parse oslogin profile: {e}")))?;
        let alice_uid = prof_json["profile"]["uid"].as_u64().ok_or_else(|| fail("missing profile.uid"))?;
        let alice_posix_uid = prof_json["profile"]["posix_uid"].as_u64().ok_or_else(|| fail("missing profile.posix_uid"))?;
        ensure(alice_posix_uid >= 100_000, format!("expected 100k+ posix_uid, got {alice_posix_uid}"))?;
        ensure_eq(alice_posix_uid, 100_000 + alice_uid, "posix_uid offset")?;

        let nss_passwd = exec_cmd_ok(page, &["iamctl", "oslogin", "passwd", &org_slug], sudo_opts.clone())?;
        ensure(
            nss_passwd.stdout.contains(&format!("{alice_name}:x:{alice_posix_uid}:{alice_posix_uid}:")),
            format!("oslogin passwd missing alice: {}", nss_passwd.stdout),
        )?;

        // Attach shared cloudfs sysroot as Alice, create 0600 file, verify 100k+ UID ownership.
        let att_alice = exec_cmd_ok(page, &["sysrootctl", "attach", &org_slug, "team", "shared", "--json"], sudo_opts.clone())?;
        let mp = serde_json::from_str::<Value>(&att_alice.stdout)
            .map_err(|e| fail(format!("parse attach shared: {e}")))?["mountpoint"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        ensure_eq(mp.as_str(), format!("/mnt/sysroots/{org_slug}/team/shared").as_str(), "shared mountpoint")?;

        let mk_secret = exec_cmd_ok(
            page,
            &["sh", "-c", &format!(r#"echo "alice-top-secret-{suffix}" > {mp}/alice-secret.txt && chmod 600 {mp}/alice-secret.txt && stat -c '%u:%g %a' {mp}/alice-secret.txt"#)],
            ExecOpts::default(),
        )?;
        ensure_eq(mk_secret.stdout.trim(), format!("{alice_posix_uid}:{alice_posix_uid} 600").as_str(), "alice 0600 file stat")?;

        // Add cloud `root` as `member` (NO posix_root) and switch browser cloud session to `root`.
        exec_cmd_ok(page, &["sysrootctl", "member", "set", &org_slug, "root", "member", "--json"], sudo_opts.clone())?;
        cloud_sign_out(page)?;
        cloud_sign_in(page, "root", &root_pw, Some(default_cloud_scope()))?;

        exec_cmd_ok(page, &["sysrootctl", "attach", &org_slug, "team", "shared", "--json"], sudo_opts)?;

        // Squashed root MUST fail reading Alice's 0600 file, and its writes MUST be owned by 65534:65534!
        let root_read_denied = exec_cmd(page, &["cat", &format!("{mp}/alice-secret.txt")], ExecOpts::default())?;
        ensure(root_read_denied.status != 0, "root_squash must block reading Alice 0600 file")?;

        let root_write = exec_cmd_ok(
            page,
            &["sh", "-c", &format!(r#"echo "from-squashed-root" > {mp}/root-file.txt && stat -c '%u:%g' {mp}/root-file.txt"#)],
            ExecOpts::default(),
        )?;
        ensure_eq(root_write.stdout.trim(), "65534:65534", "squashed root ownership")?;

        // Grant `user:root` `roles/oslogin.admin` on this sysroot -> POSIX root exemption allows reading Alice's 0600 file!
        let (st, _, txt) = api_json(
            &mut alice_api,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/iam/bindings"),
            Some(&json!({
                "resource_id": format!("sr:{org_slug}:team:shared"),
                "principal": "user:root",
                "role": "roles/oslogin.admin",
            })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("grant oslogin.admin: {txt}"))?;

        let root_read_ok = exec_cmd_ok(page, &["cat", &format!("{mp}/alice-secret.txt")], ExecOpts::default())?;
        ensure_eq(root_read_ok.stdout.trim(), format!("alice-top-secret-{suffix}").as_str(), "posix_root read ok")?;

        // Attach Explicit Deny blocking `sysroot.roots.mount_rw` for `user:root` -> immediate write fails (EROFS)!
        let (st, _, txt) = api_json(
            &mut alice_api,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/iam/deny"),
            Some(&json!({
                "resource_id": format!("sr:{org_slug}:team:shared"),
                "display_name": "Freeze root writes",
                "rules": [{
                    "denied_principals": ["user:root"],
                    "denied_permissions": ["sysroot.roots.mount_rw"],
                }],
            })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("deny root mount_rw: {txt}"))?;

        let write_blocked = exec_cmd(page, &["sh", "-c", &format!(r#"echo "blocked" > {mp}/denied.txt"#)], ExecOpts::default())?;
        ensure(write_blocked.status != 0, "live IAM Deny must block write (EROFS)")?;

        cloud_sign_out(page)?;
        let _ = api_json(&mut alice_api, "DELETE", &format!("/api/cloud/orgs/{org_slug}"), None, &[]);
        no_exceptions(page)?;
    }

    // B2-03: Live CowFS StorageVolume IAM Deny -> RO enforcement.
    {
        let suffix = unique_suffix();
        let alice_name = format!("ca{suffix}");
        let bob_name = format!("cb{suffix}");
        let pass = format!("CowIam-{suffix}-77!");
        let org_slug = format!("cowiam-{suffix}");

        let mut alice_api = ctx.http_client()?;
        let mut bob_api = ctx.http_client()?;
        ensure_eq(api_register_user(&mut alice_api, &alice_name, &pass, false)?.status(), 201, "reg alice b2-03")?;
        ensure_eq(api_register_user(&mut bob_api, &bob_name, &pass, false)?.status(), 201, "reg bob b2-03")?;

        ensure_eq(api_json(&mut alice_api, "POST", "/api/cloud/orgs", Some(&json!({ "slug": org_slug })), &[])?.0, 201, "org b2-03")?;
        ensure_eq(api_json(&mut alice_api, "POST", &format!("/api/cloud/orgs/{org_slug}/namespaces"), Some(&json!({ "slug": "prod" })), &[])?.0, 201, "ns b2-03")?;
        ensure_eq(api_json(&mut alice_api, "POST", &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"), Some(&json!({ "slug": "vol1", "backing": "cowfs" })), &[])?.0, 201, "vol1 b2-03")?;
        ensure_eq(api_json(&mut alice_api, "POST", &format!("/api/cloud/orgs/{org_slug}/members"), Some(&json!({ "username": bob_name, "role": "member" })), &[])?.0, 200, "bob member b2-03")?;

        let b3_ctx = ctx.browser.new_context()?;
        let page = b3_ctx.new_page()?;
        page.navigate(&format!("{}/", ctx.base_url))?;
        wait_for_desktop_ready(&page)?;
        cloud_sign_in(
            &page,
            &bob_name,
            &pass,
            Some(json!({
                "cloud_fs": true,
                "devices": ["archive", "media", "snd"],
                "containers": true,
                "relay": false,
                "volumes": true,
                "volume_ids": [format!("sr_{org_slug}_prod_vol1")],
                "volumes_ro": false,
            })),
        )?;

        let sudo_opts = ExecOpts { sudo: true, ..ExecOpts::default() };
        let att1 = exec_cmd_ok(&page, &["sysrootctl", "attach", &org_slug, "prod", "vol1", "--json"], sudo_opts.clone())?;
        let mp = serde_json::from_str::<Value>(&att1.stdout)
            .map_err(|e| fail(format!("parse vol1 attach: {e}")))?["mountpoint"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        let init_write = exec_cmd_ok(
            &page,
            &["sh", "-c", &format!(r#"echo "initial-data" > {mp}/init.txt && cat {mp}/init.txt && sudo cowfs snapshot create {mp} s1"#)],
            ExecOpts::default(),
        )?;
        ensure(init_write.stdout.contains("initial-data"), "cowfs initial write")?;
        exec_cmd_ok(&page, &["sudo", "umount", &mp], ExecOpts::default())?;

        // Alice binds governed tag `lock=ro` on vol1 and denies `mount_rw` for Bob on `lock=ro`.
        ensure_eq(api_json(&mut alice_api, "POST", &format!("/api/cloud/orgs/{org_slug}/tags/keys"), Some(&json!({ "short_name": "lock" })), &[])?.0, 201, "tag lock")?;
        ensure_eq(api_json(&mut alice_api, "POST", &format!("/api/cloud/orgs/{org_slug}/tags/keys/lock/values"), Some(&json!({ "short_name": "ro" })), &[])?.0, 201, "tag lock=ro")?;
        ensure_eq(api_json(&mut alice_api, "POST", &format!("/api/cloud/orgs/{org_slug}/tags/bindings"), Some(&json!({ "resource_id": format!("sr:{org_slug}:prod:vol1"), "key": "lock", "value": "ro" })), &[])?.0, 200, "bind lock=ro")?;
        ensure_eq(
            api_json(
                &mut alice_api,
                "POST",
                &format!("/api/cloud/orgs/{org_slug}/iam/deny"),
                Some(&json!({
                    "resource_id": format!("org:{org_slug}"),
                    "display_name": "Lock cowfs volume RO",
                    "rules": [{
                        "denied_principals": [format!("user:{bob_name}")],
                        "denied_permissions": ["sysroot.roots.mount_rw"],
                        "condition": { "expression": "resource.matchTag('lock', 'ro')" },
                    }],
                })),
                &[],
            )?
            .0,
            201,
            "deny cowfs rw",
        )?;

        // Bob RW attach MUST fail, RO attach MUST succeed and read `init.txt`!
        let att_rw_denied = exec_cmd(&page, &["sysrootctl", "attach", &org_slug, "prod", "vol1", "--json"], sudo_opts.clone())?;
        ensure(att_rw_denied.status != 0, "cowfs RW attach must fail after IAM Deny")?;

        exec_cmd_ok(&page, &["sysrootctl", "attach", &org_slug, "prod", "vol1", "--ro", "--json"], sudo_opts)?;
        let read_ro = exec_cmd_ok(&page, &["cat", &format!("{mp}/init.txt")], ExecOpts::default())?;
        ensure_eq(read_ro.stdout.trim(), "initial-data", "cowfs RO read")?;

        cloud_sign_out(&page)?;
        no_exceptions(&page)?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Suite 5: cloud-track-b3-sa-oidc
// ---------------------------------------------------------------------------

fn cloud_track_b3_sa_oidc(ctx: &SuiteContext<'_>) -> Result<()> {
    if !ctx.is_worker {
        return Ok(());
    }
    let root_pw = ctx.root_password()?;

    // B3-01: Service Accounts, client-generated ML-DSA-87 + ML-KEM-1024 keys, RFC 9964 JWT exchange,
    // JTI replay defense, `actAs`, key policy & revocation.
    {
        let suffix = unique_suffix();
        let alice_name = format!("sa{suffix}");
        let bob_name = format!("sb{suffix}");
        let pass = format!("SaPass-{suffix}-99!");
        let org_slug = format!("saorg-{suffix}");

        let mut alice = ctx.http_client()?;
        let mut bob = ctx.http_client()?;
        let mut anon = ctx.http_client()?;

        ensure_eq(api_register_user(&mut alice, &alice_name, &pass, false)?.status(), 201, "reg alice b3-01")?;
        ensure_eq(api_register_user(&mut bob, &bob_name, &pass, false)?.status(), 201, "reg bob b3-01")?;
        ensure_eq(api_json(&mut alice, "POST", "/api/cloud/orgs", Some(&json!({ "slug": org_slug })), &[])?.0, 201, "org b3-01")?;
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/namespaces"), Some(&json!({ "slug": "prod" })), &[])?.0, 201, "ns prod b3-01")?;
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"), Some(&json!({ "slug": "box", "backing": "cloudfs" })), &[])?.0, 201, "sr box b3-01")?;
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/members"), Some(&json!({ "username": bob_name, "role": "member" })), &[])?.0, 200, "bob member b3-01")?;

        let (st, mk_sa, txt) = api_json(
            &mut alice,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/service-accounts"),
            Some(&json!({ "slug": "ci-bot", "display_name": "CI Deployer" })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("create sa ci-bot: {txt}"))?;
        let sa = &mk_sa["service_account"];
        ensure_eq(sa["id"].as_str(), Some(format!("sa:{org_slug}:ci-bot").as_str()), "sa.id")?;
        ensure_eq(sa["principal"].as_str(), Some(format!("serviceAccount:{org_slug}:ci-bot").as_str()), "sa.principal")?;
        ensure_eq(sa["email"].as_str(), Some(format!("ci-bot@{org_slug}.sa.os").as_str()), "sa.email")?;
        ensure(sa["posix_uid"].as_u64().unwrap_or(0) >= 200_000, "sa.posix_uid >= 200_000")?;

        ensure_eq(api_json(&mut bob, "POST", &format!("/api/cloud/orgs/{org_slug}/service-accounts"), Some(&json!({ "slug": "rogue" })), &[])?.0, 403, "bob denied sa create")?;
        ensure_eq(api_json(&mut bob, "POST", &format!("/api/cloud/orgs/{org_slug}/service-accounts/ci-bot/token"), Some(&json!({})), &[])?.0, 403, "bob denied sa impersonate")?;

        ensure_eq(
            api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/iam/bindings"), Some(&json!({ "resource_id": format!("ns:{org_slug}:prod"), "principal": format!("serviceAccount:{org_slug}:ci-bot"), "role": "roles/sysroot.reader" })), &[])?.0,
            201,
            "bind sa reader",
        )?;

        // Client-generated ML-DSA-87 + ML-KEM-1024 SA keypair (private material NEVER uploaded!).
        let sa_kp = generate_ml_dsa_87_sa_keypair()?;
        let now = now_secs();

        // Server MUST reject any key upload that includes a `priv` field (HTTP 400)!
        let (bad_priv_st, _, bad_priv_txt) = api_json(
            &mut alice,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/service-accounts/ci-bot/keys"),
            Some(&json!({
                "public_jwk": sa_kp.private_jwk,
                "kem_public_key_b64": sa_kp.kem_public_key_b64,
                "label": "must-reject-priv",
                "expires_at": now + 3600,
            })),
            &[],
        )?;
        ensure_eq(
            bad_priv_st,
            400,
            &format!("SA key upload containing priv must fail 400: {bad_priv_txt}"),
        )?;

        // Valid public-only upload succeeds (201) and NEVER echoes private_jwk.
        let (st, mk_key, txt) = api_json(
            &mut alice,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/service-accounts/ci-bot/keys"),
            Some(&json!({
                "public_jwk": sa_kp.public_jwk,
                "kem_public_key_b64": sa_kp.kem_public_key_b64,
                "label": "ci-pqc-key",
                "expires_at": now + 3600,
            })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("create sa key: {txt}"))?;
        ensure_eq(mk_key["key"]["algorithm"].as_str(), Some("ML-DSA-87"), "key algorithm")?;
        ensure_eq(mk_key["key"]["kid"].as_str(), Some(sa_kp.kid.as_str()), "key kid matches client")?;
        ensure(
            mk_key.get("private_jwk").is_none() || mk_key["private_jwk"].is_null(),
            format!("server must never return private_jwk: {mk_key}"),
        )?;
        let sa_email = sa["email"].as_str().unwrap();

        let assertion = sign_ml_dsa_87_jwt_from_jwk(
            &sa_kp.private_jwk,
            &json!({
                "iss": sa_email,
                "sub": sa_email,
                "aud": ctx.base_url,
                "iat": now,
                "exp": now + 300,
                "jti": format!("jti-{suffix}"),
            }),
        )?;

        let (st, ex, txt) = api_json(
            &mut anon,
            "POST",
            "/api/cloud/auth/sa-token",
            Some(&json!({ "assertion": assertion, "instance_id": format!("ci-inst-{suffix}") })),
            &[],
        )?;
        ensure_eq(st, 200, &format!("sa-token exchange: {txt}"))?;
        let sa_token = ex["access_token"].as_str().unwrap_or("").to_owned();
        let sa_inst = ex["instance_id"].as_str().unwrap_or("").to_owned();
        ensure(sa_token.starts_with("ossa_"), format!("expected ossa_ prefix: {sa_token}"))?;
        ensure_eq(ex["principal"].as_str(), sa["principal"].as_str(), "sa-token principal")?;
        ensure_eq(ex["posix_uid"].as_u64(), sa["posix_uid"].as_u64(), "sa-token posix_uid")?;

        // JTI replay MUST fail 401!
        let (st, replay, _) = api_json(&mut anon, "POST", "/api/cloud/auth/sa-token", Some(&json!({ "assertion": assertion })), &[])?;
        ensure_eq(st, 401, "jti replay status")?;
        ensure(replay["error"].as_str().is_some_and(|s| s.contains("Replayed")), format!("jti replay err: {replay}"))?;

        // Cookie-less SA token can list prod sysroots, cannot create sysroots.
        let (st, sa_list, txt) = api_json(
            &mut anon,
            "GET",
            &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"),
            None,
            &[("X-Process-Token", &sa_token), ("X-OS-Instance", &sa_inst)],
        )?;
        ensure_eq(st, 200, &format!("sa list sysroots: {txt}"))?;
        let slugs: Vec<&str> = sa_list["sysroots"].as_array().into_iter().flatten().filter_map(|s| s["slug"].as_str()).collect();
        ensure_eq(slugs, vec!["box"], "sa list slugs")?;

        let (st, _, _) = api_json(
            &mut anon,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"),
            Some(&json!({ "slug": "nope", "backing": "cloudfs" })),
            &[("X-Process-Token", &sa_token), ("X-OS-Instance", &sa_inst)],
        )?;
        ensure_eq(st, 403, "sa denied create")?;

        // `actAs` impersonation token.
        let (st, imp, txt) = api_json(
            &mut alice,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/service-accounts/ci-bot/token"),
            Some(&json!({ "ttl_secs": 300 })),
            &[],
        )?;
        ensure_eq(st, 200, &format!("actAs token: {txt}"))?;
        let imp_tok = imp["access_token"].as_str().unwrap_or("");
        let imp_inst = imp["instance_id"].as_str().unwrap_or("");
        let (st, _, txt) = api_json(
            &mut anon,
            "GET",
            &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"),
            None,
            &[("X-Process-Token", imp_tok), ("X-OS-Instance", imp_inst)],
        )?;
        ensure_eq(st, 200, &format!("actAs list: {txt}"))?;

        // Org security policy: `disable_sa_key_creation: true` blocks new static keys.
        let (st, no_keys, txt) = api_json(
            &mut alice,
            "PUT",
            &format!("/api/cloud/orgs/{org_slug}/security-policy"),
            Some(&json!({ "disable_sa_key_creation": true })),
            &[],
        )?;
        ensure_eq(st, 200, &format!("set disable_sa_key_creation: {txt}"))?;
        ensure_val(&no_keys["security_policy"]["disable_sa_key_creation"], json!(true), "disable_sa_key_creation true")?;
        let sa_kp2 = generate_ml_dsa_87_sa_keypair()?;
        ensure_eq(
            api_json(
                &mut alice,
                "POST",
                &format!("/api/cloud/orgs/{org_slug}/service-accounts/ci-bot/keys"),
                Some(&json!({
                    "public_jwk": sa_kp2.public_jwk,
                    "kem_public_key_b64": sa_kp2.kem_public_key_b64,
                })),
                &[],
            )?.0,
            403,
            "blocked static key creation",
        )?;

        // Disabling SA immediately revokes live SA credentials!
        let (st, dis, txt) = api_json(
            &mut alice,
            "PATCH",
            &format!("/api/cloud/orgs/{org_slug}/service-accounts/ci-bot"),
            Some(&json!({ "disabled": true })),
            &[],
        )?;
        ensure_eq(st, 200, &format!("disable sa: {txt}"))?;
        ensure(dis["revoked_credentials"].as_u64().unwrap_or(0) >= 2, format!("expected >=2 revoked_credentials: {dis}"))?;
        let (st, _, _) = api_json(
            &mut anon,
            "GET",
            &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"),
            None,
            &[("X-Process-Token", &sa_token), ("X-OS-Instance", &sa_inst)],
        )?;
        ensure_eq(st, 401, "revoked SA token rejected")?;
    }

    // B3-02: Workload Identity Federation (ML-DSA-87 `k8s` JWT), Layer-2 Org OIDC (default pure ML-DSA-87,
    // unconditional classical ECC rejection, explicit `allow_classical_rsa` opt-in), group sync + `sso_only`, Audit Log.
    {
        let suffix = unique_suffix();
        let alice_name = format!("oa{suffix}");
        let bob_name = format!("ob{suffix}");
        let pass = format!("OidcPass-{suffix}-88!");
        let org_slug = format!("oidc-{suffix}");

        let mut alice = ctx.http_client()?;
        let mut bob = ctx.http_client()?;
        let mut sso = ctx.http_client()?;
        let mut sso_rsa = ctx.http_client()?;
        let mut anon = ctx.http_client()?;

        ensure_eq(api_register_user(&mut alice, &alice_name, &pass, false)?.status(), 201, "reg alice b3-02")?;
        ensure_eq(api_register_user(&mut bob, &bob_name, &pass, false)?.status(), 201, "reg bob b3-02")?;
        ensure_eq(api_json(&mut alice, "POST", "/api/cloud/orgs", Some(&json!({ "slug": org_slug })), &[])?.0, 201, "org b3-02")?;
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/members"), Some(&json!({ "username": bob_name, "role": "member" })), &[])?.0, 200, "bob b3-02")?;
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/groups"), Some(&json!({ "slug": "sre", "display_name": "SRE" })), &[])?.0, 201, "grp sre")?;
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/service-accounts"), Some(&json!({ "slug": "pod-runner" })), &[])?.0, 201, "sa pod-runner")?;
        ensure_eq(api_json(&mut alice, "POST", &format!("/api/cloud/orgs/{org_slug}/iam/bindings"), Some(&json!({ "resource_id": format!("org:{org_slug}"), "principal": format!("serviceAccount:{org_slug}:pod-runner"), "role": "roles/sysroot.reader" })), &[])?.0, 201, "bind pod-runner")?;

        // 1. Workload Identity binding (`k8s` Pod SA ML-DSA-87 JWT -> org SA).
        let k8s_seed = rand_bytes_32()?;
        let k8s_kid = format!("k8s-{suffix}");
        let k8s_pub = ml_dsa_87_public_jwk(&k8s_seed, Some(&k8s_kid));
        let (st, _, txt) = api_json(
            &mut alice,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/service-accounts/pod-runner/workload-identities"),
            Some(&json!({
                "provider_kind": "k8s",
                "issuer": "https://k8s.acme.internal",
                "subject_pattern": "system:serviceaccount:prod:*",
                "audience": "os-cloud",
                "static_jwks": { "keys": [k8s_pub] },
            })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("bind workload identity: {txt}"))?;

        let now = now_secs();
        let good_pod_jwt = sign_ml_dsa_87_jwt(
            &k8s_seed,
            &json!({ "alg": "ML-DSA-87", "typ": "JWT", "kid": k8s_kid }),
            &json!({
                "iss": "https://k8s.acme.internal",
                "sub": "system:serviceaccount:prod:worker-1",
                "jti": format!("good-pod-{suffix}"),
                "aud": "os-cloud",
                "iat": now,
                "exp": now + 300,
            }),
        )?;
        let (st, wi_ex, txt) = api_json(
            &mut anon,
            "POST",
            "/api/cloud/auth/workload-token",
            Some(&json!({ "org_slug": org_slug, "sa_slug": "pod-runner", "subject_token": good_pod_jwt })),
            &[],
        )?;
        ensure_eq(st, 200, &format!("workload-token exchange: {txt}"))?;
        ensure_eq(wi_ex["principal"].as_str(), Some(format!("serviceAccount:{org_slug}:pod-runner").as_str()), "wi principal")?;
        ensure_eq(wi_ex["workload_subject"].as_str(), Some("system:serviceaccount:prod:worker-1"), "wi subject")?;

        // Wrong namespace subject MUST fail 403!
        let bad_pod_jwt = sign_ml_dsa_87_jwt(
            &k8s_seed,
            &json!({ "alg": "ML-DSA-87", "typ": "JWT", "kid": k8s_kid }),
            &json!({
                "iss": "https://k8s.acme.internal",
                "sub": "system:serviceaccount:evil:worker-1",
                "jti": format!("bad-pod-{suffix}"),
                "aud": "os-cloud",
                "iat": now,
                "exp": now + 300,
            }),
        )?;
        ensure_eq(
            api_json(&mut anon, "POST", "/api/cloud/auth/workload-token", Some(&json!({ "org_slug": org_slug, "sa_slug": "pod-runner", "subject_token": bad_pod_jwt })), &[])?.0,
            403,
            "wrong namespace workload subject",
        )?;

        // 2. Layer-2 Org Custom OIDC IdP (default `allow_classical_rsa: false` -> pure ML-DSA-87).
        let idp_seed = rand_bytes_32()?;
        let idp_kid = format!("idp-{suffix}");
        let idp_pub = ml_dsa_87_public_jwk(&idp_seed, Some(&idp_kid));
        let rsa_kid = format!("rsa-{suffix}");
        let rsa_pub = rsa_test_public_jwk(&rsa_kid);
        let idp_issuer = format!("https://idp.{org_slug}.example");
        let (st, _, txt) = api_json(
            &mut alice,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/oidc/providers"),
            Some(&json!({
                "slug": "corp-sso",
                "display_name": "Corp Okta",
                "issuer": idp_issuer,
                "client_id": "os-web-client",
                "verified_domain": "acme.example",
                "group_claim": "groups",
                "sync_groups": true,
                "auto_provision": true,
                "static_jwks": { "keys": [idp_pub, rsa_pub.clone()] },
            })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("create oidc provider: {txt}"))?;

        let (st, pub_list, _) = api_json(&mut anon, "GET", &format!("/api/cloud/oidc/providers?org={org_slug}"), None, &[])?;
        ensure_eq(st, 200, "public oidc providers")?;
        ensure(
            pub_list["providers"].as_array().is_some_and(|a| a.iter().any(|p| p["slug"] == "corp-sso" && p["layer"] == "org")),
            "corp-sso in public discovery",
        )?;

        let wrong_dom_jwt = sign_ml_dsa_87_jwt(
            &idp_seed,
            &json!({ "alg": "ML-DSA-87", "typ": "JWT", "kid": idp_kid }),
            &json!({
                "iss": idp_issuer,
                "sub": format!("outsider-{suffix}"),
                "aud": "os-web-client",
                "email": "outsider@evil.example",
                "email_verified": true,
                "iat": now,
                "exp": now + 300,
            }),
        )?;
        ensure_eq(
            api_json(&mut anon, "POST", "/api/cloud/oidc/exchange", Some(&json!({ "provider_slug": "corp-sso", "org_slug": org_slug, "id_token": wrong_dom_jwt })), &[])?.0,
            403,
            "wrong email domain rejected",
        )?;

        let dana_jwt = sign_ml_dsa_87_jwt(
            &idp_seed,
            &json!({ "alg": "ML-DSA-87", "typ": "JWT", "kid": idp_kid }),
            &json!({
                "iss": idp_issuer,
                "sub": format!("dana-{suffix}"),
                "aud": "os-web-client",
                "email": format!("dana-{suffix}@acme.example"),
                "email_verified": true,
                "preferred_username": format!("dana{suffix}"),
                "groups": ["sre"],
                "iat": now,
                "exp": now + 300,
            }),
        )?;
        let (st, sso_login, txt) = api_json(
            &mut sso,
            "POST",
            "/api/cloud/oidc/exchange",
            Some(&json!({ "provider_slug": "corp-sso", "org_slug": org_slug, "id_token": dana_jwt })),
            &[],
        )?;
        ensure_eq(st, 200, &format!("oidc login: {txt}"))?;
        ensure_eq(sso_login["auth_method"].as_str(), Some("oidc"), "auth_method")?;
        ensure_val(&sso_login["provisioned"], json!(true), "provisioned")?;
        ensure_val(&sso_login["synced_groups"], json!(["sre"]), "synced_groups")?;

        // OIDC-provisioned user starts in `keyless: true` state until enrolling a PQC vault!
        let (st_dana, dana_status, _) = api_json(&mut sso, "GET", "/api/cloud-auth/status", None, &[])?;
        ensure_eq(st_dana, 200, "dana cloud-auth status")?;
        ensure_val(&dana_status["keyless"], json!(true), "oidc user starts keyless")?;

        // Classical ECC (`EdDSA` & `ES256`) MUST be rejected unconditionally (401)!
        let dummy_claims_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({
                "iss": idp_issuer,
                "sub": format!("ecc-{suffix}"),
                "aud": "os-web-client",
                "email": format!("ecc-{suffix}@acme.example"),
                "email_verified": true,
                "iat": now,
                "exp": now + 300,
            }))
            .unwrap(),
        );
        let dummy_sig_b64 = URL_SAFE_NO_PAD.encode([0u8; 64]);
        for banned_alg in ["EdDSA", "ES256"] {
            let hdr_b64 = URL_SAFE_NO_PAD.encode(
                serde_json::to_vec(&json!({ "alg": banned_alg, "typ": "JWT", "kid": idp_kid }))
                    .unwrap(),
            );
            let bad_ecc_jwt = format!("{hdr_b64}.{dummy_claims_b64}.{dummy_sig_b64}");
            let (ecc_st, _, ecc_txt) = api_json(
                &mut anon,
                "POST",
                "/api/cloud/oidc/exchange",
                Some(&json!({ "provider_slug": "corp-sso", "org_slug": org_slug, "id_token": bad_ecc_jwt })),
                &[],
            )?;
            ensure_eq(
                ecc_st,
                401,
                &format!("classical ECC {banned_alg} OIDC token must be rejected 401: {ecc_txt}"),
            )?;
        }

        // Classical `RS256` MUST be rejected (401) when `allow_classical_rsa` is false (default)!
        let rsa_claims = json!({
            "iss": idp_issuer,
            "sub": format!("erin-{suffix}"),
            "aud": "os-web-client",
            "email": format!("erin-{suffix}@acme.example"),
            "email_verified": true,
            "preferred_username": format!("erin{suffix}"),
            "iat": now,
            "exp": now + 300,
        });
        let rs256_jwt_default = sign_rs256_test_jwt(&rsa_kid, &rsa_claims)?;
        let (rsa_def_st, _, rsa_def_txt) = api_json(
            &mut anon,
            "POST",
            "/api/cloud/oidc/exchange",
            Some(&json!({ "provider_slug": "corp-sso", "org_slug": org_slug, "id_token": rs256_jwt_default })),
            &[],
        )?;
        ensure_eq(
            rsa_def_st,
            401,
            &format!("RS256 must fail 401 while allow_classical_rsa is false: {rsa_def_txt}"),
        )?;

        // Explicit `allow_classical_rsa: true` opt-in accepts RS256 (200), while still rejecting classical ECC (401)!
        let rsa_issuer = format!("https://rsa-idp.{org_slug}.example");
        let (st, _, txt) = api_json(
            &mut alice,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/oidc/providers"),
            Some(&json!({
                "slug": "corp-rsa-optin",
                "display_name": "Legacy RSA IdP",
                "issuer": rsa_issuer,
                "client_id": "os-web-client",
                "verified_domain": "acme.example",
                "auto_provision": true,
                "allow_classical_rsa": true,
                "static_jwks": { "keys": [rsa_pub] },
            })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("create allow_classical_rsa oidc provider: {txt}"))?;
        let rs256_optin_jwt = sign_rs256_test_jwt(
            &rsa_kid,
            &json!({
                "iss": rsa_issuer,
                "sub": format!("erin-{suffix}"),
                "aud": "os-web-client",
                "email": format!("erin-{suffix}@acme.example"),
                "email_verified": true,
                "preferred_username": format!("erin{suffix}"),
                "iat": now,
                "exp": now + 300,
            }),
        )?;
        let (st, rsa_login, txt) = api_json(
            &mut sso_rsa,
            "POST",
            "/api/cloud/oidc/exchange",
            Some(&json!({ "provider_slug": "corp-rsa-optin", "org_slug": org_slug, "id_token": rs256_optin_jwt })),
            &[],
        )?;
        ensure_eq(st, 200, &format!("RS256 opt-in oidc login: {txt}"))?;
        ensure_eq(rsa_login["auth_method"].as_str(), Some("oidc"), "rsa optin auth_method")?;

        let ecc_hdr_b64 = URL_SAFE_NO_PAD.encode(
            serde_json::to_vec(&json!({ "alg": "EdDSA", "typ": "JWT", "kid": rsa_kid })).unwrap(),
        );
        let ecc_on_rsa_jwt = format!("{ecc_hdr_b64}.{dummy_claims_b64}.{dummy_sig_b64}");
        ensure_eq(
            api_json(
                &mut anon,
                "POST",
                "/api/cloud/oidc/exchange",
                Some(&json!({ "provider_slug": "corp-rsa-optin", "org_slug": org_slug, "id_token": ecc_on_rsa_jwt })),
                &[],
            )?.0,
            401,
            "classical ECC remains rejected even with allow_classical_rsa: true",
        )?;

        // 3. Enforce `sso_only: true` -> blocks password Bob (403), allows SSO Dana (200).
        let (st, _, txt) = api_json(
            &mut alice,
            "PUT",
            &format!("/api/cloud/orgs/{org_slug}/security-policy"),
            Some(&json!({ "sso_only": true })),
            &[],
        )?;
        ensure_eq(st, 200, &format!("set sso_only: {txt}"))?;
        ensure_eq(api_json(&mut bob, "GET", &format!("/api/cloud/orgs/{org_slug}/namespaces"), None, &[])?.0, 403, "bob blocked by sso_only")?;
        ensure_eq(api_json(&mut sso, "GET", &format!("/api/cloud/orgs/{org_slug}/namespaces"), None, &[])?.0, 200, "dana allowed by sso_only")?;

        // 4. Immutable Audit Log captured every security event.
        let (st, audit, txt) = api_json(&mut alice, "GET", &format!("/api/cloud/orgs/{org_slug}/audit?limit=50"), None, &[])?;
        ensure_eq(st, 200, &format!("get audit log: {txt}"))?;
        let actions: Vec<&str> = audit["events"].as_array().into_iter().flatten().filter_map(|e| e["action"].as_str()).collect();
        for expected in [
            "sa.create",
            "sa.workload_identity.bind",
            "sa.token.exchange_workload",
            "oidc.provider.upsert",
            "oidc.session.login",
            "org.security_policy.update",
        ] {
            ensure(actions.contains(&expected), format!("missing audit action {expected:?} in {actions:?}"))?;
        }
    }

    // B3-03: `iamctl` Phase B3 CLI + Settings Cloud IAM Admin UI.
    {
        let suffix = unique_suffix();
        let b3_org = format!("b3-{}", &suffix[..suffix.len().min(16)]);
        let b3_org_id = format!("org:{b3_org}");
        let cli_sa_slug = format!("cli-sa-{suffix}");
        let gui_sa_slug = format!("gui-sa-{suffix}");

        // Phase 2 (#133): create a dedicated org + named `cloudfs` claim (zero retired `org:default`).
        let mut root_api = ctx.http_client()?;
        let root_resp = ctx.login_root(&mut root_api)?;
        ensure_eq(root_resp.status(), 200, &format!("root login for b3-03: {}", root_resp.text()))?;
        let (st, _, txt) = api_json(
            &mut root_api,
            "POST",
            "/api/cloud/orgs",
            Some(&json!({ "slug": b3_org, "display_name": "B3 IAM Org" })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("create b3 org: {txt}"))?;
        let (st, _, txt) = api_json(
            &mut root_api,
            "POST",
            &format!("/api/cloud/orgs/{b3_org}/namespaces/default/sysroots"),
            Some(&json!({ "slug": "main", "backing": "cloudfs" })),
            &[],
        )?;
        ensure_eq(st, 201, &format!("create b3 sysroot: {txt}"))?;

        let page = ctx.page;
        page.navigate(&format!("{}/", ctx.base_url))?;
        wait_for_desktop_ready(page)?;

        open_app(page, "settings")?;
        let frame = settings_ready(page)?;
        frame_wait_visible(&frame, "#cloud-auth-user")?;
        frame_wait_enabled(&frame, "#cloud-auth-user")?;
        frame_wait_enabled(&frame, "[data-signin-btn]")?;
        frame_set_value(&frame, "#cloud-auth-user", "root")?;
        frame_set_value(&frame, "#cloud-auth-pass", &root_pw)?;
        frame.click_selector("[data-signin-btn]")?;
        frame_wait_visible(&frame, "[data-connected-box]")?;

        // `sudo iamctl` Phase B3 CLI (`sa create`, `sa token`, `oslogin passwd`, `audit`).
        let sudo_opts = ExecOpts { sudo: true, ..ExecOpts::default() };
        let mk_sa = exec_cmd_ok(page, &["iamctl", "sa", "create", &b3_org, &cli_sa_slug, "--json"], sudo_opts.clone())?;
        let sa_posix_uid = serde_json::from_str::<Value>(&mk_sa.stdout)
            .map_err(|e| fail(format!("parse iamctl sa create: {e}")))?["service_account"]["posix_uid"]
            .as_u64()
            .unwrap_or(0);
        ensure(sa_posix_uid >= 200_000, format!("expected 200k+ SA posix_uid, got {sa_posix_uid}"))?;

        let mint_tok = exec_cmd_ok(page, &["iamctl", "sa", "token", &b3_org, &cli_sa_slug, "--json"], sudo_opts.clone())?;
        let minted = serde_json::from_str::<Value>(&mint_tok.stdout)
            .map_err(|e| fail(format!("parse iamctl sa token: {e}")))?["access_token"]
            .as_str()
            .unwrap_or("")
            .to_owned();
        ensure(minted.starts_with("ossa_"), format!("expected ossa_ token: {minted}"))?;

        let nss_passwd = exec_cmd_ok(page, &["iamctl", "oslogin", "passwd", &b3_org], sudo_opts.clone())?;
        ensure(
            nss_passwd.stdout.contains(&format!("sa-{cli_sa_slug}:x:{sa_posix_uid}:{sa_posix_uid}:")),
            format!("oslogin passwd missing SA: {}", nss_passwd.stdout),
        )?;

        let audit_cli = exec_cmd_ok(page, &["iamctl", "audit", &b3_org, "--limit", "10", "--json"], sudo_opts)?;
        let audit_json: Value = serde_json::from_str(&audit_cli.stdout)
            .map_err(|e| fail(format!("parse iamctl audit: {e}")))?;
        ensure(
            audit_json["events"].as_array().is_some_and(|a| a.iter().any(|e| e["action"] == "sa.token.impersonate_actAs")),
            "audit missing sa.token.impersonate_actAs",
        )?;

        // Open graphical `Cloud IAM` section in Settings and select `b3_org`!
        frame.click_selector("#settings-tab-iam")?;
        frame_wait_visible(&frame, "[data-iam-admin-wrap]")?;
        frame_select(&frame, "[data-iam-org]", &b3_org)?;
        frame_wait_text(&frame, "[data-iam-members-list]", "root")?;

        // Explain Simulator in `Policies & Tags` tab.
        frame.click_selector(r#"[data-iam-tab="policies"]"#)?;
        frame_set_value(&frame, "[data-iam-exp-res]", &b3_org_id)?;
        frame_set_value(&frame, "[data-iam-exp-perm]", "sysroot.roots.mount_rw")?;
        frame.click_selector("[data-iam-exp-run]")?;
        frame_wait_text(&frame, "[data-iam-explain-result]", "ALLOW")?;

        // Service Accounts & SSO tab: create SA, mint actAs token, disable SA.
        frame.click_selector(r#"[data-iam-tab="sa"]"#)?;
        frame_set_value(&frame, "[data-iam-sa-slug]", &gui_sa_slug)?;
        frame.click_selector("[data-iam-sa-create]")?;
        frame_wait_text(&frame, "[data-iam-sa-list]", &gui_sa_slug)?;

        frame.click_selector(&format!(r#"[data-iam-sa-token="{gui_sa_slug}"]"#))?;
        frame_wait_text(&frame, "[data-iam-sa-token-box]", "ossa_")?;

        frame.click_selector(&format!(r#"[data-iam-sa-toggle="{gui_sa_slug}"]"#))?;
        frame_wait_text(&frame, "[data-iam-sa-list]", &format!("{gui_sa_slug} (disabled)"))?;

        // Audit Log tab & live filtering.
        frame.click_selector(r#"[data-iam-tab="audit"]"#)?;
        frame_wait_text(&frame, "[data-iam-audit-list]", "sa.token.impersonate_actAs")?;
        frame_wait_text(&frame, "[data-iam-audit-list]", "sa.disable")?;
        frame_set_value(&frame, "[data-iam-audit-filter]", "sa.disable")?;
        frame_wait_text(&frame, "[data-iam-audit-list]", "sa.disable")?;
        frame_wait_not_text(&frame, "[data-iam-audit-list]", "sa.token.impersonate_actAs")?;
        frame_set_value(&frame, "[data-iam-audit-filter]", "")?;

        // Members KPI grid & Role Catalog.
        frame.click_selector(r#"[data-iam-tab="members"]"#)?;
        frame_wait_text(&frame, "[data-iam-kpi-grid]", "Org Members")?;
        frame.click_selector(".iam-catalog-summary")?;
        frame_wait_text(&frame, "[data-iam-roles-catalog]", "roles/sysroot.writer")?;

        // Resource Scope Picker cascade: Org -> Namespace -> Sysroot.
        let ns_opts = frame.evaluate(
            r#"[...document.querySelectorAll('[data-iam-ns] option')].map(o => o.value).filter(Boolean)"#,
        )?;
        let ns_list: Vec<String> = ns_opts
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        ensure(!ns_list.is_empty(), "expected non-empty namespace options")?;
        let picked_ns = if ns_list.iter().any(|s| s == "default") {
            "default".to_owned()
        } else {
            ns_list[0].clone()
        };
        let picked_ns_id = format!("ns:{b3_org}:{picked_ns}");
        frame_select(&frame, "[data-iam-ns]", &picked_ns)?;
        frame_wait_text(&frame, "[data-iam-scope-id]", &picked_ns_id)?;
        frame_wait_text(&frame, "[data-iam-breadcrumb]", &format!("Org: {b3_org}"))?;
        frame_wait_text(&frame, "[data-iam-breadcrumb]", &format!("Namespace: {picked_ns}"))?;
        frame_wait_value(&frame, "[data-iam-exp-res]", &picked_ns_id)?;
        frame_wait_value(&frame, "[data-iam-bind-res]", &picked_ns_id)?;
        frame_wait_value(&frame, "[data-iam-deny-res]", &picked_ns_id)?;

        frame_wait_enabled(&frame, "[data-iam-sr]")?;
        let sr_opts = frame.evaluate(
            r#"[...document.querySelectorAll('[data-iam-sr] option')].map(o => o.value).filter(Boolean)"#,
        )?;
        let sr_list: Vec<String> = sr_opts
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|v| v.as_str().map(str::to_owned))
            .collect();
        ensure(!sr_list.is_empty(), "expected non-empty sysroot options")?;
        let picked_sr = if sr_list.iter().any(|s| s == "main") {
            "main".to_owned()
        } else {
            sr_list[0].clone()
        };
        let picked_sr_id = format!("sr:{b3_org}:{picked_ns}:{picked_sr}");
        frame_select(&frame, "[data-iam-sr]", &picked_sr)?;
        frame_wait_text(&frame, "[data-iam-scope-id]", &picked_sr_id)?;
        frame_wait_text(&frame, "[data-iam-breadcrumb]", &format!("Sysroot: {picked_sr}"))?;
        frame_wait_value(&frame, "[data-iam-exp-res]", &picked_sr_id)?;
        frame_wait_value(&frame, "[data-iam-bind-res]", &picked_sr_id)?;
        frame_wait_value(&frame, "[data-iam-deny-res]", &picked_sr_id)?;

        frame.click_selector("[data-iam-copy-scope]")?;
        frame_wait_text(&frame, "[data-notice]", &format!("Copied {picked_sr_id}"))?;

        frame.click_selector(r#"[data-iam-tab="policies"]"#)?;

        // Guided Grant Access: `user` + CEL condition preset + `scope` vs `all` binding filter.
        frame_select(&frame, "[data-iam-bind-ptype]", "user")?;
        frame_set_value(&frame, "[data-iam-bind-principal]", "root")?;
        frame_select(&frame, "[data-iam-bind-role]", "roles/sysroot.reader")?;
        frame.click_selector(r#"[data-iam-cond-preset='resource.backing == "cowfs"']"#)?;
        frame_wait_value(&frame, "[data-iam-bind-cond]", r#"resource.backing == "cowfs""#)?;
        frame.click_selector("[data-iam-bind-add]")?;
        frame_wait_text(&frame, "[data-iam-bindings-list]", r#"resource.backing == "cowfs""#)?;
        frame_wait_text(&frame, "[data-iam-bindings-list]", &format!("scope: {picked_sr_id}"))?;

        frame.click_selector(r#"[data-iam-cond-preset=""]"#)?;
        frame_wait_value(&frame, "[data-iam-bind-cond]", "")?;

        // At Organization scope, `"scope"` hides Sysroot-scoped bindings while `"all"` reveals them.
        frame_select(&frame, "[data-iam-ns]", "")?;
        frame_wait_text(&frame, "[data-iam-scope-id]", &b3_org_id)?;
        frame_wait_not_text(&frame, "[data-iam-bindings-list]", r#"resource.backing == "cowfs""#)?;

        frame.click_selector(r#"[data-iam-bind-filter="all"]"#)?;
        frame_wait_text(&frame, "[data-iam-bindings-list]", r#"resource.backing == "cowfs""#)?;
        frame_click_row_button(
            page,
            &frame,
            "[data-iam-bindings-list]",
            r#"resource.backing == "cowfs""#,
            Some(&format!("scope: {picked_sr_id}")),
            "[data-iam-unbind-id]",
        )?;
        frame_wait_not_text(&frame, "[data-iam-bindings-list]", r#"resource.backing == "cowfs""#)?;
        frame.click_selector(r#"[data-iam-bind-filter="scope"]"#)?;

        // `allUsers` principal normalization locks input & grants/revokes cleanly (idempotent if prior rows exist).
        frame_select(&frame, "[data-iam-ns]", &picked_ns)?;
        frame_wait_text(&frame, "[data-iam-scope-id]", &picked_ns_id)?;
        let ns_scope_str = format!("scope: {picked_ns_id}");
        let all_users_before = frame
            .evaluate(&format!(
                r#"[...document.querySelectorAll('[data-iam-bindings-list] .iam-row')].filter(r => r.textContent.includes('allUsers') && r.textContent.includes({scope})).length"#,
                scope = json!(ns_scope_str),
            ))?
            .as_u64()
            .unwrap_or(0);
        frame_select(&frame, "[data-iam-bind-ptype]", "allUsers")?;
        frame_wait_value(&frame, "[data-iam-bind-principal]", "allUsers")?;
        let p_disabled = frame.evaluate("document.querySelector('[data-iam-bind-principal]')?.disabled === true")?;
        ensure_eq(p_disabled, json!(true), "allUsers locks principal input")?;
        frame_select(&frame, "[data-iam-bind-role]", "roles/sysroot.reader")?;
        frame.click_selector("[data-iam-bind-add]")?;
        frame.wait_for(
            READY,
            POLL,
            &format!(
                r#"(() => {{
                    const rows = [...document.querySelectorAll('[data-iam-bindings-list] .iam-row')].filter(r => r.textContent.includes('allUsers') && r.textContent.includes({scope}));
                    return rows.length > {before} && rows.some(r => r.textContent.includes('Public') && r.textContent.includes('roles/sysroot.reader'));
                }})()"#,
                scope = json!(ns_scope_str),
                before = all_users_before,
            ),
        )?;
        frame_click_row_button(
            page,
            &frame,
            "[data-iam-bindings-list]",
            "allUsers",
            Some(&ns_scope_str),
            "[data-iam-unbind-id]",
        )?;
        frame.wait_for(
            READY,
            POLL,
            &format!(
                r#"[...document.querySelectorAll('[data-iam-bindings-list] .iam-row')].filter(r => r.textContent.includes('allUsers') && r.textContent.includes({scope})).length <= {before}"#,
                scope = json!(ns_scope_str),
                before = all_users_before,
            ),
        )?;

        // Service Account principal bind & revoke.
        frame_select(&frame, "[data-iam-bind-ptype]", "serviceAccount")?;
        frame_wait_enabled(&frame, "[data-iam-bind-principal]")?;
        frame_set_value(&frame, "[data-iam-bind-principal]", &cli_sa_slug)?;
        frame_select(&frame, "[data-iam-bind-role]", "roles/sysroot.reader")?;
        frame.click_selector("[data-iam-bind-add]")?;
        let sa_needle = format!("{b3_org}:{cli_sa_slug}");
        frame_wait_text(&frame, "[data-iam-bindings-list]", &sa_needle)?;
        frame_click_row_button(page, &frame, "[data-iam-bindings-list]", &sa_needle, None, "[data-iam-unbind-id]")?;
        frame_wait_not_text(&frame, "[data-iam-bindings-list]", &sa_needle)?;

        // Governed Tags UI: create, attach to Namespace (`Direct`), verify `Inherited` on Sysroot, detach!
        let tag_key = format!("env{}", &suffix[..4]);
        let tag_val = "staging";
        let tag_pair = format!("{tag_key}={tag_val}");
        frame_set_value(&frame, "[data-iam-tag-key]", &tag_key)?;
        frame_set_value(&frame, "[data-iam-tag-val]", tag_val)?;
        frame.click_selector("[data-iam-tag-create]")?;
        frame_wait_text(&frame, "[data-iam-tags-list]", &tag_pair)?;
        frame_select(&frame, "[data-iam-tag-bind-key]", &tag_key)?;
        frame_select(&frame, "[data-iam-tag-bind-val]", tag_val)?;
        frame.click_selector("[data-iam-tag-bind-add]")?;
        frame_wait_text(&frame, "[data-iam-tag-attached-list]", &tag_pair)?;
        frame_wait_text(&frame, "[data-iam-tag-attached-list]", "Direct")?;

        frame_select(&frame, "[data-iam-sr]", &picked_sr)?;
        frame_wait_text(&frame, "[data-iam-tag-scope-label]", &picked_sr_id)?;
        frame_wait_text(
            &frame,
            "[data-iam-tag-attached-list]",
            &format!("Inherited from {picked_ns_id}"),
        )?;
        let inherited_detach_cnt = frame.evaluate(&format!(
            r#"(() => {{
                const row = [...document.querySelectorAll('[data-iam-tag-attached-list] .iam-row')].find(r => r.textContent.includes({pair}));
                return row ? row.querySelectorAll('[data-iam-tag-unbind-key]').length : -1;
            }})()"#,
            pair = json!(tag_pair),
        ))?;
        ensure_eq(inherited_detach_cnt.as_i64(), Some(0), "inherited tag has no detach button")?;

        frame_select(&frame, "[data-iam-sr]", "")?;
        frame_wait_text(&frame, "[data-iam-scope-id]", &picked_ns_id)?;
        frame_set_value(&frame, "[data-iam-exp-perm]", "sysroot.roots.mount_rw")?;
        frame.click_selector("[data-iam-exp-run]")?;
        frame_wait_text(&frame, "[data-iam-explain-result]", "ALLOW")?;
        frame_wait_text(&frame, "[data-iam-explain-result]", &tag_pair)?;

        frame_click_row_button(page, &frame, "[data-iam-tag-attached-list]", &tag_pair, None, "[data-iam-tag-unbind-key]")?;
        frame_wait_not_text(&frame, "[data-iam-tag-attached-list]", &tag_pair)?;

        // Explicit Deny Guardrail UI: add -> Troubleshooter DENY -> delete -> ALLOW restored.
        let deny_name = format!("guard-{suffix}");
        frame_set_value(&frame, "[data-iam-deny-name]", &deny_name)?;
        frame_set_value(&frame, "[data-iam-deny-principal]", "allUsers")?;
        frame_set_value(&frame, "[data-iam-deny-perm]", "sysroot.roots.delete")?;
        frame.click_selector("[data-iam-deny-add]")?;
        frame_wait_text(&frame, "[data-iam-deny-list]", &deny_name)?;

        frame.click_selector(r#"[data-iam-exp-preset="sysroot.roots.delete"]"#)?;
        frame_wait_value(&frame, "[data-iam-exp-perm]", "sysroot.roots.delete")?;
        frame.click_selector("[data-iam-exp-run]")?;
        frame_wait_text(&frame, "[data-iam-explain-result]", "DENY")?;
        if let Err(err) = frame_wait_text(&frame, "[data-iam-explain-result]", &deny_name) {
            let actual = frame
                .evaluate("document.querySelector('[data-iam-explain-result]')?.textContent || ''")
                .unwrap_or(Value::Null);
            return Err(fail(format!("{err}; explain actual={actual}")));
        }

        frame_click_row_button(page, &frame, "[data-iam-deny-list]", &deny_name, None, "[data-iam-deny-del]")?;
        frame_wait_not_text(&frame, "[data-iam-deny-list]", &deny_name)?;

        frame.click_selector("[data-iam-exp-run]")?;
        frame_wait_text(&frame, "[data-iam-explain-result]", "ALLOW")?;

        // Explicit Deny with exempt principal `user:root`.
        let exempt_name = format!("exempt-{suffix}");
        frame_set_value(&frame, "[data-iam-deny-name]", &exempt_name)?;
        frame_set_value(&frame, "[data-iam-deny-principal]", "allUsers")?;
        frame_set_value(&frame, "[data-iam-deny-perm]", "sysroot.roots.delete")?;
        frame_set_value(&frame, "[data-iam-deny-except]", "user:root")?;
        frame.click_selector("[data-iam-deny-add]")?;
        frame_wait_text(&frame, "[data-iam-deny-list]", &exempt_name)?;
        frame_wait_text(&frame, "[data-iam-deny-list]", "except user:root")?;

        frame_set_value(&frame, "[data-iam-exp-principal]", "")?;
        frame.click_selector(r#"[data-iam-exp-preset="sysroot.roots.delete"]"#)?;
        frame.click_selector("[data-iam-exp-run]")?;
        frame_wait_text(&frame, "[data-iam-explain-result]", "ALLOW")?;

        frame_set_value(&frame, "[data-iam-exp-principal]", &format!("serviceAccount:{b3_org}:{cli_sa_slug}"))?;
        frame.click_selector("[data-iam-exp-run]")?;
        frame_wait_text(&frame, "[data-iam-explain-result]", "DENY")?;
        frame_wait_text(&frame, "[data-iam-explain-result]", &exempt_name)?;

        frame_set_value(&frame, "[data-iam-exp-principal]", "")?;
        frame_set_value(&frame, "[data-iam-deny-except]", "")?;
        frame_click_row_button(page, &frame, "[data-iam-deny-list]", &exempt_name, None, "[data-iam-deny-del]")?;
        frame_wait_not_text(&frame, "[data-iam-deny-list]", &exempt_name)?;

        // Org Security Policy switch (`[data-iam-sec-nokeys]`): toggle & always restore cleanly!
        frame.click_selector(r#"[data-iam-tab="sa"]"#)?;
        frame_wait_visible(&frame, "[data-iam-sec-nokeys]")?;
        let initial_checked = frame
            .evaluate("document.querySelector('[data-iam-sec-nokeys]')?.getAttribute('aria-checked') || 'false'")?
            .as_str()
            .unwrap_or("false")
            .to_owned();
        let next_checked = if initial_checked == "true" { "false" } else { "true" };

        let toggle_res = (|| -> Result<()> {
            frame.click_selector("[data-iam-sec-nokeys]")?;
            frame.wait_for(
                READY,
                POLL,
                &format!(
                    "document.querySelector('[data-iam-sec-nokeys]')?.getAttribute('aria-checked') === {}",
                    json!(next_checked),
                ),
            )?;
            let expected_notice = if next_checked == "true" {
                "Static SA keys disabled"
            } else {
                "Static SA keys enabled"
            };
            frame_wait_text(&frame, "[data-notice]", expected_notice)
        })();

        let current_checked = frame
            .evaluate("document.querySelector('[data-iam-sec-nokeys]')?.getAttribute('aria-checked') || 'false'")?
            .as_str()
            .unwrap_or("false")
            .to_owned();
        if current_checked != initial_checked {
            frame.click_selector("[data-iam-sec-nokeys]")?;
            frame.wait_for(
                READY,
                POLL,
                &format!(
                    "document.querySelector('[data-iam-sec-nokeys]')?.getAttribute('aria-checked') === {}",
                    json!(initial_checked),
                ),
            )?;
        }
        toggle_res?;
        cloud_sign_out(page)?;
        let _ = api_json(&mut root_api, "DELETE", &format!("/api/cloud/orgs/{b3_org}"), None, &[]);
        no_exceptions(page)?;
    }

    // B3-04: Reload unlock-share lifecycle + 2-step signed PQC password recovery + session invalidation.
    {
        let suffix = unique_suffix();
        let rec_user = format!("rc{suffix}");
        let old_pass = format!("OldPass-{suffix}-11!");
        let new_pass = format!("NewPass-{suffix}-22!");

        let mut rec_cli = ctx.http_client()?;
        let origin = rec_cli.origin();
        let (reg_resp, enrolled) =
            api_register_user_with_enrollment(&mut rec_cli, &rec_user, &old_pass, false)?;
        ensure_eq(
            reg_resp.status(),
            201,
            &format!("register recovery user: {}", reg_resp.text()),
        )?;

        // 1. Codex H6 unlock-share lifecycle: NOT pre-minted on register (GET -> 404),
        //    explicit POST { create: true } mints -> read-only GET returns same share ->
        //    DELETE -> GET returns 404 -> POST { create: true } re-mints fresh share.
        let (st_pre, _, txt_pre) = api_json(
            &mut rec_cli,
            "GET",
            "/api/cloud-auth/unlock-share",
            None,
            &[],
        )?;
        ensure_eq(
            st_pre,
            404,
            &format!("unlock-share must not be pre-minted on register (GET -> 404): {txt_pre}"),
        )?;

        let (st, sh1, txt) = api_json(
            &mut rec_cli,
            "POST",
            "/api/cloud-auth/unlock-share",
            Some(&json!({ "create": true })),
            &[],
        )?;
        ensure_eq(st, 200, &format!("mint unlock-share: {txt}"))?;
        let share1_b64 = sh1["unlock_share_b64"]
            .as_str()
            .ok_or_else(|| fail(format!("missing unlock_share_b64: {sh1}")))?;
        let share1_bytes = URL_SAFE_NO_PAD
            .decode(share1_b64)
            .map_err(|e| fail(format!("decode share1: {e}")))?;
        ensure_eq(share1_bytes.len(), 32, "unlock_share must be 32 bytes")?;
        ensure_eq(
            sh1["user_id"].as_str(),
            Some(enrolled.user_id.as_str()),
            "unlock-share user_id",
        )?;
        ensure(
            sh1["session_id"].as_str().is_some_and(|s| !s.is_empty()),
            format!("unlock-share missing session_id: {sh1}"),
        )?;

        let (st_get1, sh1_get, txt_get1) = api_json(
            &mut rec_cli,
            "GET",
            "/api/cloud-auth/unlock-share",
            None,
            &[],
        )?;
        ensure_eq(st_get1, 200, &format!("read-only GET unlock-share: {txt_get1}"))?;
        ensure_eq(
            sh1_get["unlock_share_b64"].as_str(),
            Some(share1_b64),
            "read-only GET unlock-share returns minted share",
        )?;

        let (st_del, _, txt_del) = api_json(
            &mut rec_cli,
            "DELETE",
            "/api/cloud-auth/unlock-share",
            None,
            &[],
        )?;
        ensure_eq(st_del, 200, &format!("delete unlock-share: {txt_del}"))?;

        let (st_gone, _, _) = api_json(
            &mut rec_cli,
            "GET",
            "/api/cloud-auth/unlock-share",
            None,
            &[],
        )?;
        ensure_eq(st_gone, 404, "deleted unlock-share returns 404 on read-only GET")?;

        let (st_remint, sh2, txt_remint) = api_json(
            &mut rec_cli,
            "POST",
            "/api/cloud-auth/unlock-share",
            Some(&json!({ "create": true })),
            &[],
        )?;
        ensure_eq(st_remint, 200, &format!("re-mint unlock-share: {txt_remint}"))?;
        let share2_b64 = sh2["unlock_share_b64"]
            .as_str()
            .ok_or_else(|| fail(format!("missing re-minted unlock_share_b64: {sh2}")))?;
        ensure(
            share2_b64 != share1_b64,
            "re-minted unlock_share must be fresh random bytes",
        )?;

        // 2. Full 2-step signed PQC password recovery from an unauthenticated client.
        let mut anon_rec = ctx.http_client()?;
        let (st_ch, ch1, txt_ch) = api_json(
            &mut anon_rec,
            "POST",
            "/api/cloud-auth/challenge",
            Some(&json!({ "username": rec_user, "purpose": "recovery" })),
            &[],
        )?;
        ensure_eq(st_ch, 200, &format!("recovery challenge: {txt_ch}"))?;
        let ch1_uid = ch1["user_id"]
            .as_str()
            .ok_or_else(|| fail(format!("recovery challenge missing user_id: {ch1}")))?;
        ensure_eq(ch1_uid, enrolled.user_id.as_str(), "recovery challenge user_id")?;
        let ch1_id = ch1["challenge_id"]
            .as_str()
            .ok_or_else(|| fail(format!("recovery challenge missing challenge_id: {ch1}")))?;
        let ch1_nonce = URL_SAFE_NO_PAD
            .decode(
                ch1["nonce_b64"]
                    .as_str()
                    .ok_or_else(|| fail(format!("recovery challenge missing nonce_b64: {ch1}")))?,
            )
            .map_err(|e| fail(format!("decode recovery ch1 nonce: {e}")))?;
        let rk_salt_vec = URL_SAFE_NO_PAD
            .decode(
                ch1["kdf"]["salt_b64"]
                    .as_str()
                    .ok_or_else(|| fail(format!("recovery challenge missing kdf.salt_b64: {ch1}")))?,
            )
            .map_err(|e| fail(format!("decode recovery salt: {e}")))?;
        let rk_salt: [u8; 32] = rk_salt_vec
            .try_into()
            .map_err(|_| fail("recovery kdf salt must be 32 bytes"))?;

        let rk = pqc_auth::parse_recovery_key(&enrolled.recovery_key_display)
            .map_err(|e| fail(format!("parse recovery key: {e}")))?;
        let rk_keys = pqc_auth::derive_recovery_keys(&rk, ch1_uid, &rk_salt);
        let unlock_sig = pqc_auth::sign_recovery_unlock_challenge(
            &rk_keys.recovery_sign_seed,
            &origin,
            ch1_uid,
            ch1_id,
            &ch1_nonce,
        )
        .map_err(|e| fail(format!("sign recovery unlock: {e}")))?;

        let (st_un, unlocked, txt_un) = api_json(
            &mut anon_rec,
            "POST",
            "/api/cloud-auth/recover/unlock",
            Some(&json!({
                "username": rec_user,
                "challenge_id": ch1_id,
                "signature_b64": URL_SAFE_NO_PAD.encode(&unlock_sig),
            })),
            &[],
        )?;
        ensure_eq(st_un, 200, &format!("recover/unlock: {txt_un}"))?;

        let recovery_wrapped: pqc_auth::WrappedKeySlot =
            serde_json::from_value(unlocked["recovery_wrapped_keys"].clone())
                .map_err(|e| fail(format!("parse recovery_wrapped_keys: {e} ({unlocked})")))?;
        let key_version = unlocked["key_version"]
            .as_u64()
            .ok_or_else(|| fail(format!("recover/unlock missing key_version: {unlocked}")))?
            as u32;
        let expected_kem_pk = unlocked["ml_kem_1024_pk_b64"]
            .as_str()
            .ok_or_else(|| fail(format!("recover/unlock missing ml_kem_1024_pk_b64: {unlocked}")))?;
        let expected_dsa_pk = unlocked["ml_dsa_87_pk_b64"]
            .as_str()
            .ok_or_else(|| fail(format!("recover/unlock missing ml_dsa_87_pk_b64: {unlocked}")))?;
        let next_ch_id = unlocked["next_challenge_id"]
            .as_str()
            .ok_or_else(|| fail(format!("recover/unlock missing next_challenge_id: {unlocked}")))?;
        let next_nonce = URL_SAFE_NO_PAD
            .decode(
                unlocked["next_nonce_b64"]
                    .as_str()
                    .ok_or_else(|| fail(format!("recover/unlock missing next_nonce_b64: {unlocked}")))?,
            )
            .map_err(|e| fail(format!("decode next_nonce_b64: {e}")))?;

        let bundle = pqc_auth::unwrap_and_verify_user_bundle(
            &rk_keys.rk_wrap_key,
            ch1_uid,
            pqc_auth::SLOT_RECOVERY,
            key_version,
            &recovery_wrapped,
            expected_kem_pk,
            expected_dsa_pk,
        )
        .map_err(|e| fail(format!("unwrap recovery bundle: {e}")))?;

        let new_salt = rand_bytes_32()?;
        let new_kdf = pqc_auth::default_kdf_params(new_salt);
        let rewrapped = pqc_auth::rewrap_bundle_for_new_password(
            ch1_uid,
            key_version,
            &bundle,
            &new_pass,
            new_kdf,
        )
        .map_err(|e| fail(format!("rewrap for new password: {e}")))?;

        let new_auth_pk_sha384: [u8; 48] = URL_SAFE_NO_PAD
            .decode(&rewrapped.new_auth_pk_sha384_b64)
            .map_err(|e| fail(format!("decode new_auth_pk_sha384: {e}")))?
            .try_into()
            .map_err(|_| fail("new_auth_pk_sha384 must be 48 bytes"))?;
        let new_pw_wrapped_sha384: [u8; 48] = URL_SAFE_NO_PAD
            .decode(&rewrapped.new_pw_wrapped_sha384_b64)
            .map_err(|e| fail(format!("decode new_pw_wrapped_sha384: {e}")))?
            .try_into()
            .map_err(|_| fail("new_pw_wrapped_sha384 must be 48 bytes"))?;

        let new_kdf_sha384: [u8; 48] = URL_SAFE_NO_PAD
            .decode(&rewrapped.new_kdf_sha384_b64)
            .map_err(|e| fail(format!("decode new_kdf_sha384: {e}")))?
            .try_into()
            .map_err(|_| fail("new_kdf_sha384 must be 48 bytes"))?;

        let commit_sig = pqc_auth::sign_recovery_challenge(
            &rk_keys.recovery_sign_seed,
            &origin,
            ch1_uid,
            next_ch_id,
            &next_nonce,
            &new_auth_pk_sha384,
            &new_pw_wrapped_sha384,
            &new_kdf_sha384,
        )
        .map_err(|e| fail(format!("sign recovery commit: {e}")))?;

        let (st_cm, _, txt_cm) = api_json(
            &mut anon_rec,
            "POST",
            "/api/cloud-auth/recover/commit",
            Some(&json!({
                "username": rec_user,
                "challenge_id": next_ch_id,
                "signature_b64": URL_SAFE_NO_PAD.encode(&commit_sig),
                "new_kdf": rewrapped.new_kdf_params,
                "new_auth_pk_b64": rewrapped.new_auth_pk_b64,
                "new_pw_wrapped_keys": rewrapped.new_pw_wrapped_keys,
            })),
            &[],
        )?;
        ensure_eq(st_cm, 200, &format!("recover/commit: {txt_cm}"))?;

        // 3. Post-recovery invariants: old session & unlock share invalidated, old password fails,
        //    new password logs in and unwraps the identical PQC identity bundle!
        let (st_old_st, old_status, _) =
            api_json(&mut rec_cli, "GET", "/api/cloud-auth/status", None, &[])?;
        ensure_eq(st_old_st, 200, "post-recovery status on old session")?;
        ensure_val(
            &old_status["signed_in"],
            json!(false),
            "old session invalidated by recovery",
        )?;
        let (st_old_sh, _, _) = api_json(
            &mut rec_cli,
            "GET",
            "/api/cloud-auth/unlock-share",
            None,
            &[],
        )?;
        ensure_eq(st_old_sh, 401, "old unlock-share rejected after recovery")?;

        let mut old_pw_cli = ctx.http_client()?;
        let old_login = api_login(&mut old_pw_cli, &rec_user, &old_pass)?;
        ensure_eq(
            old_login.status(),
            401,
            &format!("old password must fail 401 after recovery: {}", old_login.text()),
        )?;

        let mut new_pw_cli = ctx.http_client()?;
        let new_login = api_login(&mut new_pw_cli, &rec_user, &new_pass)?;
        ensure_eq(
            new_login.status(),
            200,
            &format!("new password login after recovery: {}", new_login.text()),
        )?;
        let new_login_json: Value = new_login.json()?;
        ensure_eq(
            new_login_json["ml_kem_1024_pk_b64"].as_str(),
            Some(enrolled.ml_kem_1024_pk_b64.as_str()),
            "recovered identity preserves ML-KEM-1024 public key",
        )?;
        ensure_eq(
            new_login_json["ml_dsa_87_pk_b64"].as_str(),
            Some(enrolled.ml_dsa_87_pk_b64.as_str()),
            "recovered identity preserves ML-DSA-87 public key",
        )?;
        let new_pw_wrapped: pqc_auth::WrappedKeySlot =
            serde_json::from_value(new_login_json["pw_wrapped_keys"].clone())
                .map_err(|e| fail(format!("parse post-recovery pw_wrapped_keys: {e}")))?;
        let new_pw_keys =
            pqc_auth::derive_password_keys(&new_pass, ch1_uid, &rewrapped.new_kdf_params)
                .map_err(|e| fail(format!("derive new pw keys: {e}")))?;
        let unwrapped_after = pqc_auth::unwrap_and_verify_user_bundle(
            &new_pw_keys.key_wrap_key,
            ch1_uid,
            pqc_auth::SLOT_PASSWORD,
            key_version,
            &new_pw_wrapped,
            &enrolled.ml_kem_1024_pk_b64,
            &enrolled.ml_dsa_87_pk_b64,
        )
        .map_err(|e| fail(format!("unwrap post-recovery bundle: {e}")))?;
        ensure(
            unwrapped_after == bundle,
            "post-recovery password slot must decrypt to the exact original UserSecretBundle",
        )?;
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Suite 6: volume-e2ee-wave-e (Live Worker StorageVolume DO + PackGateway)
// ---------------------------------------------------------------------------

struct LiveVolumeTransport {
    base_url: String,
    origin: String,
    instance_id: String,
    token: String,
    tenant: String,
    started: std::time::Instant,
}

impl cowfs::RemoteVolumeTransport for LiveVolumeTransport {
    fn monotonic_seconds(&self) -> u64 {
        self.started.elapsed().as_secs()
    }

    fn fetch<'a>(
        &'a self,
        method: &'a str,
        path: &'a str,
        headers: &'a [(String, String)],
        body: &'a [u8],
    ) -> vfs::BoxFuture<'a, cowfs::RemoteHttpReply> {
        let base_url = self.base_url.clone();
        let origin = self.origin.clone();
        let instance_id = self.instance_id.clone();
        let token = self.token.clone();
        let tenant = self.tenant.clone();
        let method = method.to_string();
        let path = path.to_string();
        let headers = headers.to_vec();
        let body = body.to_vec();
        Box::pin(async move {
            let mut client = HttpClient::new(&base_url).map_err(|_| abi::Errno::EIO)?;
            let mut hdrs: Vec<(String, String)> = vec![
                ("Origin".into(), origin),
                ("X-OS-Instance".into(), instance_id),
                ("X-Process-Token".into(), token),
                ("X-OS-Tenant".into(), tenant),
            ];
            for (k, v) in headers {
                hdrs.push((k, v));
            }
            if method == "POST"
                && !hdrs
                    .iter()
                    .any(|(k, _)| k.eq_ignore_ascii_case("content-type"))
            {
                hdrs.push(("Content-Type".into(), "application/json".into()));
            }
            let hrefs: Vec<(&str, &str)> =
                hdrs.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
            let resp = client
                .request(&method, &path, &hrefs, (!body.is_empty()).then_some(body.as_slice()))
                .map_err(|_| abi::Errno::EIO)?;
            let content_length = resp
                .header("content-length")
                .and_then(|s| s.parse::<u64>().ok());
            Ok(cowfs::RemoteHttpReply {
                status: resp.status,
                body: resp.body,
                content_length,
            })
        })
    }
}

fn unwrap_enrolled_bundle(
    enrolled: &pqc_auth::EnrollmentOutput,
    password: &str,
) -> Result<pqc_auth::UserSecretBundle> {
    let derived =
        pqc_auth::derive_password_keys(password, &enrolled.user_id, &enrolled.kdf_params)
            .map_err(|e| fail(format!("derive_password_keys: {e}")))?;
    pqc_auth::unwrap_and_verify_user_bundle(
        &derived.key_wrap_key,
        &enrolled.user_id,
        pqc_auth::SLOT_PASSWORD,
        enrolled.key_version,
        &enrolled.pw_wrapped_keys,
        &enrolled.ml_kem_1024_pk_b64,
        &enrolled.ml_dsa_87_pk_b64,
    )
    .map_err(|e| fail(format!("unwrap_and_verify_user_bundle: {e}")))
}

fn build_signed_dek_wrap(
    lineage: cowtree::LineageId,
    key_epoch: cowtree::KeyEpoch,
    dek: &cowtree::VolumeDek,
    recipient_ek: &[u8],
    granter_dsa_seed: &[u8; pqc_auth::ML_DSA_87_SEED_LEN],
) -> Result<cowtree::StoredDekWrap> {
    let wrap = pqc_auth::wrap_volume_dek_v2(
        lineage.as_bytes(),
        key_epoch,
        dek.as_bytes(),
        recipient_ek,
        granter_dsa_seed,
    )
    .map_err(|e| fail(format!("wrap_volume_dek_v2: {e}")))?;
    let wrap_json =
        serde_json::to_string(&wrap).map_err(|e| fail(format!("serialize DekWrapV2: {e}")))?;
    Ok(cowtree::StoredDekWrap {
        recipient_kid_hex: wrap.recipient_kid_hex,
        granter_kid_hex: wrap.granter_kid_hex,
        origin_lineage_id: lineage,
        key_epoch,
        wrap_json,
    })
}

fn volume_e2ee_wave_e(ctx: &SuiteContext<'_>) -> Result<()> {
    if !ctx.is_worker {
        eprintln!(
            "SKIP volume-e2ee-wave-e (requires live Worker --url, skipping under --dist)"
        );
        return Ok(());
    }
    use abi::fs::{OpenOptions, Timespec, WriteAt};
    use abi::remote_volume::{
        Fence, Operation as Op, Request as VolReq, Response as VolReply, VolumeEncryptionMode,
        VolumeError,
    };
    use cowfs::{CowFs, CowFsConfig, CowFsOpenMode, RemoteVolumeStore};
    use cowtree::pack::decode_pack_trailer;
    use cowtree::{
        HeadStore, KeyEpochUpdate, LineageKeyring, PACK_FLAG_ENC_AES256GCM, PackBuilder, PackStore,
        VolumeCryptoContext, VolumeDek, VolumeId, WriterMode, generate_lineage_id,
        inspect_outer_envelope_verified, is_encrypted_envelope,
    };
    use std::rc::Rc;
    use std::sync::Arc;
    use vfs::{Cred, Filesystem};

    let suffix = unique_suffix();
    let org_slug = format!("e2ee-{suffix}");
    let tenant = format!("org-{org_slug}");
    let alice_name = format!("alice-{suffix}");
    let bob_name = format!("bob-{suffix}");
    let pass = format!("WaveE-Strong!Pass-{suffix}");

    let mut alice_cli = ctx.http_client()?;
    let mut bob_cli = ctx.http_client()?;
    let mut carol_cli = ctx.http_client()?;
    let mut dave_cli = ctx.http_client()?;
    let carol_name = format!("e2c{suffix}");
    let dave_name = format!("e2d{suffix}");
    let origin = alice_cli.origin();

    let (ra, alice_enrolled) =
        api_register_user_with_enrollment(&mut alice_cli, &alice_name, &pass, false)?;
    ensure_eq(ra.status(), 201, &format!("register alice: {}", ra.text()))?;
    let (rb, bob_enrolled) =
        api_register_user_with_enrollment(&mut bob_cli, &bob_name, &pass, false)?;
    ensure_eq(rb.status(), 201, &format!("register bob: {}", rb.text()))?;
    let (rc, carol_enrolled) =
        api_register_user_with_enrollment(&mut carol_cli, &carol_name, &pass, false)?;
    ensure_eq(rc.status(), 201, &format!("register carol: {}", rc.text()))?;
    let (rd, dave_enrolled) =
        api_register_user_with_enrollment(&mut dave_cli, &dave_name, &pass, false)?;
    ensure_eq(rd.status(), 201, &format!("register dave: {}", rd.text()))?;

    let alice_bundle = unwrap_enrolled_bundle(&alice_enrolled, &pass)?;
    let alice_ek = pqc_auth::ml_kem_1024_public_from_seed(&alice_bundle.ml_kem_1024_seed);
    let alice_vk = pqc_auth::ml_dsa_87_public_from_seed(&alice_bundle.ml_dsa_87_seed);
    let alice_kem_kid = pqc_auth::volume_key_id_hex(&alice_ek);
    let alice_dsa_kid = pqc_auth::volume_key_id_hex(&alice_vk);

    let bob_bundle = unwrap_enrolled_bundle(&bob_enrolled, &pass)?;
    let bob_ek = pqc_auth::ml_kem_1024_public_from_seed(&bob_bundle.ml_kem_1024_seed);
    let bob_kem_kid = pqc_auth::volume_key_id_hex(&bob_ek);

    let carol_bundle = unwrap_enrolled_bundle(&carol_enrolled, &pass)?;
    let carol_ek = pqc_auth::ml_kem_1024_public_from_seed(&carol_bundle.ml_kem_1024_seed);
    let carol_kem_kid = pqc_auth::volume_key_id_hex(&carol_ek);

    let dave_bundle = unwrap_enrolled_bundle(&dave_enrolled, &pass)?;
    let dave_ek = pqc_auth::ml_kem_1024_public_from_seed(&dave_bundle.ml_kem_1024_seed);
    let dave_kem_kid = pqc_auth::volume_key_id_hex(&dave_ek);

    // Create org, namespace, private cowfs volume, and add Bob as member.
    let (st, _, txt) = api_json(
        &mut alice_cli,
        "POST",
        "/api/cloud/orgs",
        Some(&json!({ "slug": org_slug, "display_name": "Wave E E2EE Org" })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("create org: {txt}"))?;
    let (st, _, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/namespaces"),
        Some(&json!({ "slug": "prod" })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("create ns: {txt}"))?;
    let (st, sr_cow, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/namespaces/prod/sysroots"),
        Some(&json!({ "slug": "priv", "backing": "cowfs" })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("create cowfs sr: {txt}"))?;
    let vol_str = sr_cow["sysroot"]["volume_id"]
        .as_str()
        .ok_or_else(|| fail(format!("missing volume_id: {sr_cow}")))?
        .to_owned();
    let fork_str = format!("vol-e2ee-fork-{suffix}");
    for (uname, label) in [(&bob_name, "bob"), (&carol_name, "carol"), (&dave_name, "dave")] {
        let (st, _, txt) = api_json(
            &mut alice_cli,
            "POST",
            &format!("/api/cloud/orgs/{org_slug}/members"),
            Some(&json!({ "username": uname, "role": "member" })),
            &[],
        )?;
        ensure_eq(st, 200, &format!("add {label} member: {txt}"))?;
    }

    let inst = AttachedInstance::attach(&mut alice_cli)?;
    let vol_scope = json!({
        "cloud_fs": true,
        "devices": [],
        "containers": false,
        "relay": false,
        "volumes": true,
        "volume_ids": [vol_str, fork_str],
        "volumes_ro": false,
    });
    let cred_tok = inst.mint(&mut alice_cli, vol_scope, true, "/user", false)?;

    let make_store = |vol_name: &str| {
        Rc::new(RemoteVolumeStore::new(
            VolumeId(vol_name.to_string()),
            LiveVolumeTransport {
                base_url: ctx.base_url.to_owned(),
                origin: origin.clone(),
                instance_id: inst.instance_id.clone(),
                token: cred_tok.token.clone(),
                tenant: tenant.clone(),
                started: std::time::Instant::now(),
            },
        ))
    };
    let raw_rpc = |vol_name: &str, call: Op| -> Result<(u16, Vec<u8>)> {
        let mut c = HttpClient::new(ctx.base_url)?;
        let body = serde_json::to_vec(&VolReq {
            version: abi::remote_volume::REMOTE_VOLUME_PROTOCOL,
            volume: VolumeId(vol_name.to_string()),
            call,
        })
        .map_err(|e| fail(format!("encode rpc: {e}")))?;
        let r = c.request(
            "POST",
            "/api/volumes/rpc",
            &[
                ("Origin", &origin),
                ("Content-Type", "application/json"),
                ("X-OS-Instance", &inst.instance_id),
                ("X-Process-Token", &cred_tok.token),
                ("X-OS-Tenant", &tenant),
            ],
            Some(&body),
        )?;
        Ok((r.status, r.body))
    };

    // 1. Phase 2 (#133): Genesis GET /api/volumes/members-keys (`wrap_count == 0`) returns
    //    caller-only (Alice) — never auto-wraps unapproved org members Bob, Carol, or Dave!
    let mut mk_cli = HttpClient::new(ctx.base_url)?;
    let mk_resp = mk_cli.get(
        &format!("/api/volumes/members-keys?volume={}", url_encode(&vol_str)),
        &[
            ("Origin", &origin),
            ("X-OS-Instance", &inst.instance_id),
            ("X-Process-Token", &cred_tok.token),
            ("X-OS-Tenant", &tenant),
        ],
    )?;
    ensure_eq(
        mk_resp.status,
        200,
        &format!("members-keys status: {}", mk_resp.text()),
    )?;
    let mk_json: Value =
        serde_json::from_slice(&mk_resp.body).map_err(|e| fail(format!("parse members-keys: {e}")))?;
    let members = mk_json["members"]
        .as_array()
        .ok_or_else(|| fail(format!("missing members array: {mk_json}")))?;
    ensure(
        members.len() == 1 && members[0]["kem_kid_hex"] == alice_kem_kid,
        format!("genesis members-keys must contain caller Alice only: {mk_json}"),
    )?;

    // 2. Initialize private volume with Option 2 Encrypted mode + caller-only epoch-1 DekWrapV2.
    let now_ts = Timespec {
        sec: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(1_700_000_000),
        nsec: 0,
    };
    let clock: cowfs::CowFsClock = Rc::new(move || now_ts);
    let vol_id = VolumeId(vol_str.clone());
    let store = make_store(&vol_str);
    let lineage = generate_lineage_id().map_err(|e| fail(format!("lineage: {e:?}")))?;
    let dek1 = VolumeDek::generate().map_err(|e| fail(format!("dek1: {e:?}")))?;
    let mut kr1 = LineageKeyring::new();
    kr1.insert(lineage, 1, dek1.clone())
        .map_err(|e| fail(format!("kr1 insert: {e:?}")))?;
    let sealed1 = kr1
        .seal_keyring(lineage, 1, &dek1)
        .map_err(|e| fail(format!("seal1: {e:?}")))?;
    let wrap_a1 = build_signed_dek_wrap(lineage, 1, &dek1, &alice_ek, &alice_bundle.ml_dsa_87_seed)?;
    let init_upd = KeyEpochUpdate {
        origin_lineage_id: lineage,
        new_key_epoch: 1,
        wraps: vec![wrap_a1],
        sealed_keyring: sealed1,
    };
    let crypto1 = VolumeCryptoContext::encrypted_rw(lineage, 1, Arc::new(kr1))
        .map_err(|e| fail(format!("crypto1: {e:?}")))?;
    let (init_head, init_nodes) = CowFs::<
        RemoteVolumeStore<LiveVolumeTransport>,
        RemoteVolumeStore<LiveVolumeTransport>,
    >::build_initial_volume_nodes_with_crypto(
        vol_id.clone(),
        0,
        0,
        0o755,
        now_ts,
        Some("WAVE_E_VOL_LABEL_SECRET"),
        Some(&crypto1),
    )
    .map_err(|e| fail(format!("build_initial_volume_nodes_with_crypto: {e:?}")))?;

    let created_head = vfs::now_or_never(store.create_volume_with_encryption(
        &init_head,
        &init_nodes,
        Some(VolumeEncryptionMode::Encrypted),
        Some(init_upd),
    ))
    .ok_or_else(|| fail("create_volume_with_encryption pending"))?
    .map_err(|e| fail(format!("create_volume_with_encryption: {e:?}")))?;
    ensure_eq(
        created_head.encryption.as_ref().map(|m| m.mode),
        Some(VolumeEncryptionMode::Encrypted),
        "created volume must be Encrypted",
    )?;
    // Confirm downgrading an already-initialized Encrypted volume to PublicUnencrypted is rejected!
    let (downgrade_st, _) = raw_rpc(
        &vol_str,
        Op::InitVolumeMode {
            mode: VolumeEncryptionMode::PublicUnencrypted,
            initial_epoch: None,
        },
    )?;
    ensure(
        downgrade_st >= 400,
        format!("downgrading Encrypted volume to PublicUnencrypted must fail, got {downgrade_st}"),
    )?;

    // 2b. Phase 2 (#133): Explicit DEK request -> approve -> decrypt workflow for Bob
    //     (while active IAM-allowed org members Carol & Dave remain unapproved!).
    let (dr_st, dr_body, dr_txt) = api_json(
        &mut bob_cli,
        "POST",
        &format!("/api/volumes/{}/dek-requests", url_encode(&vol_str)),
        Some(&json!({ "tenant": tenant, "requested_role": "writer" })),
        &[],
    )?;
    ensure_eq(dr_st, 201, &format!("bob POST dek-requests: {dr_txt}"))?;
    let bob_req_id = dr_body["request"]["id"]
        .as_str()
        .ok_or_else(|| fail(format!("missing dek request id: {dr_body}")))?
        .to_owned();
    let (dl_st, dl_body, dl_txt) = api_json(
        &mut alice_cli,
        "GET",
        &format!(
            "/api/volumes/{}/dek-requests?tenant={}",
            url_encode(&vol_str),
            url_encode(&tenant)
        ),
        None,
        &[],
    )?;
    ensure_eq(dl_st, 200, &format!("alice GET dek-requests: {dl_txt}"))?;
    ensure(
        dl_body["caller_active_wrap"].is_object()
            && dl_body["requests"]
                .as_array()
                .is_some_and(|arr| arr.iter().any(|r| r["id"] == bob_req_id && r["key_stale"] == false)),
        format!("alice pending dek-requests missing bob or caller_active_wrap: {dl_body}"),
    )?;
    let bob_wrap_v2 = pqc_auth::wrap_volume_dek_v2(
        lineage.as_bytes(),
        1,
        dek1.as_bytes(),
        &bob_ek,
        &alice_bundle.ml_dsa_87_seed,
    )
    .map_err(|e| fail(format!("wrap_volume_dek_v2 for bob: {e}")))?;
    let (ap_st, ap_body, ap_txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!(
            "/api/volumes/{}/dek-requests/{}/approve",
            url_encode(&vol_str),
            url_encode(&bob_req_id)
        ),
        Some(&json!({ "tenant": tenant, "wrap": bob_wrap_v2 })),
        &[],
    )?;
    ensure_eq(ap_st, 200, &format!("alice approve bob dek-request: {ap_txt}"))?;
    ensure_eq(ap_body["request"]["status"].as_str(), Some("approved"), "bob dek-request approved")?;

    // Verify `members-keys` now includes Alice + approved Bob, and STILL excludes unapproved Carol & Dave!
    let mk_bob = mk_cli.get(
        &format!("/api/volumes/members-keys?volume={}", url_encode(&vol_str)),
        &[
            ("Origin", &origin),
            ("X-OS-Instance", &inst.instance_id),
            ("X-Process-Token", &cred_tok.token),
            ("X-OS-Tenant", &tenant),
        ],
    )?;
    ensure_eq(mk_bob.status, 200, "members-keys after bob approval")?;
    let mk_bob_json: Value = serde_json::from_slice(&mk_bob.body).unwrap_or(Value::Null);
    let approved_kids: Vec<&str> = mk_bob_json["members"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|m| m["kem_kid_hex"].as_str())
        .collect();
    ensure(
        approved_kids.len() == 2
            && approved_kids.contains(&alice_kem_kid.as_str())
            && approved_kids.contains(&bob_kem_kid.as_str())
            && !approved_kids.contains(&carol_kem_kid.as_str())
            && !approved_kids.contains(&dave_kem_kid.as_str()),
        format!("members-keys must contain solely approved Alice+Bob (no Carol/Dave): {mk_bob_json}"),
    )?;

    // Verify Bob fetches his approved wrap from StorageVolume DO and unwraps exact epoch-1 DEK!
    let (bw_st, bw_raw) = raw_rpc(
        &vol_str,
        Op::GetDekWraps {
            recipient_kid_hex: bob_kem_kid.clone(),
            key_epoch: Some(1),
        },
    )?;
    ensure_eq(bw_st, 200, "GetDekWraps for approved Bob")?;
    let bw_reply: VolReply = serde_json::from_slice(&bw_raw)
        .map_err(|e| fail(format!("decode bob GetDekWraps: {e}")))?;
    let VolReply::DekWraps { wraps: bob_wraps, .. } = bw_reply else {
        return Err(fail("expected DekWraps for Bob"));
    };
    ensure_eq(bob_wraps.len(), 1, "Bob must hold exactly 1 epoch-1 wrap")?;
    let stored_bob_wrap: pqc_auth::DekWrapV2 = serde_json::from_str(&bob_wraps[0].wrap_json)
        .map_err(|e| fail(format!("parse stored bob DekWrapV2: {e}")))?;
    let bob_unwrapped = pqc_auth::unwrap_volume_dek_v2(
        &stored_bob_wrap,
        lineage.as_bytes(),
        1,
        &bob_bundle.ml_kem_1024_seed,
        &bob_ek,
        &alice_vk,
    )
    .map_err(|e| fail(format!("bob unwrap_volume_dek_v2 failed: {e}")))?;
    ensure_eq(bob_unwrapped.as_slice(), dek1.as_bytes().as_slice(), "Bob unwrapped exact epoch-1 DEK")?;

    // Unapproved Carol can also submit a request and have it cleanly denied.
    let (cd_st, cd_body, cd_txt) = api_json(
        &mut carol_cli,
        "POST",
        &format!("/api/volumes/{}/dek-requests", url_encode(&vol_str)),
        Some(&json!({ "tenant": tenant, "requested_role": "reader" })),
        &[],
    )?;
    ensure_eq(cd_st, 201, &format!("carol POST dek-requests: {cd_txt}"))?;
    let carol_req_id = cd_body["request"]["id"].as_str().unwrap_or("").to_owned();
    let (deny_st, deny_body, deny_txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!(
            "/api/volumes/{}/dek-requests/{}/deny",
            url_encode(&vol_str),
            url_encode(&carol_req_id)
        ),
        Some(&json!({ "tenant": tenant })),
        &[],
    )?;
    ensure_eq(deny_st, 200, &format!("alice deny carol dek-request: {deny_txt}"))?;
    ensure_eq(deny_body["request"]["status"].as_str(), Some("denied"), "carol dek-request denied")?;

    // 3. Commit inline <= 2 KiB secret, xattr secret, and outline 96 KiB secret.
    let inline_name = format!("WAVE_E_INLINE_NAME_{suffix}.txt");
    let inline_secret = format!("WAVE_E_INLINE_PAYLOAD_UNDER_2KIB_{suffix}");
    let xattr_name = "user.wave_e_secret_attr";
    let xattr_val = format!("WAVE_E_XATTR_CONFIDENTIAL_{suffix}");
    let outline_name = format!("WAVE_E_OUTLINE_FILE_{suffix}.bin");
    let outline_needle = format!("WAVE_E_OUTLINE_SECRET_MARKER_{suffix}");
    let mut outline_data = vec![0x5Au8; 96 * 1024];
    outline_data[64..64 + outline_needle.len()].copy_from_slice(outline_needle.as_bytes());

    let fs = vfs::now_or_never(CowFs::open(
        store.clone(),
        store.clone(),
        vol_id.clone(),
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        CowFsConfig::remote(clock.clone()).with_crypto(crypto1.clone()),
    ))
    .ok_or_else(|| fail("CowFs::open pending"))?
    .map_err(|e| fail(format!("CowFs::open rw: {e:?}")))?;

    let root_cred = Cred::root();
    let rh = fs.root();
    let mut wopts = OpenOptions::new();
    wopts.write(true).create(true);
    let (inline_entry, fi) = vfs::now_or_never(fs.create(&root_cred, &rh, &inline_name, 0o600, &wopts))
        .unwrap()
        .map_err(|e| fail(format!("create inline: {e:?}")))?;
    vfs::now_or_never(fs.write_at(&fi, inline_secret.as_bytes(), WriteAt::Offset(0)))
        .unwrap()
        .map_err(|e| fail(format!("write inline: {e:?}")))?;
    vfs::now_or_never(fs.release(&fi))
        .unwrap()
        .map_err(|e| fail(format!("release inline: {e:?}")))?;
    vfs::now_or_never(fs.setxattr(
        &root_cred,
        &inline_entry.handle,
        xattr_name,
        xattr_val.as_bytes(),
        abi::fs::XattrFlags::empty(),
    ))
    .unwrap()
    .map_err(|e| fail(format!("setxattr: {e:?}")))?;

    let (_, fo) = vfs::now_or_never(fs.create(&root_cred, &rh, &outline_name, 0o600, &wopts))
        .unwrap()
        .map_err(|e| fail(format!("create outline: {e:?}")))?;
    vfs::now_or_never(fs.write_at(&fo, &outline_data, WriteAt::Offset(0)))
        .unwrap()
        .map_err(|e| fail(format!("write outline: {e:?}")))?;
    vfs::now_or_never(fs.release(&fo))
        .unwrap()
        .map_err(|e| fail(format!("release outline: {e:?}")))?;

    let head1 = vfs::now_or_never(fs.commit_tx_group())
        .unwrap()
        .map_err(|e| fail(format!("commit epoch 1: {e:?}")))?;

    // Inspect raw stored COWE v2 nodes and COWP v2 packs from StorageVolume DO + PackGateway.
    let secrets: Vec<&[u8]> = vec![
        inline_name.as_bytes(),
        inline_secret.as_bytes(),
        xattr_name.as_bytes(),
        xattr_val.as_bytes(),
        outline_name.as_bytes(),
        outline_needle.as_bytes(),
        b"WAVE_E_VOL_LABEL_SECRET",
    ];
    let mut stack = vec![head1.root];
    let mut seen_nodes = std::collections::HashSet::new();
    let mut seen_packs = std::collections::HashSet::new();
    while let Some(d) = stack.pop() {
        if !seen_nodes.insert(d) {
            continue;
        }
        let raw = vfs::now_or_never(store.get_node(&d))
            .unwrap()
            .map_err(|e| fail(format!("get_node: {e:?}")))?;
        ensure(
            is_encrypted_envelope(&raw),
            format!("node {d} must be a COWE v2 envelope"),
        )?;
        for s in &secrets {
            ensure(
                !raw.windows(s.len()).any(|w| w == *s),
                format!("plaintext secret leaked into stored node {d}"),
            )?;
        }
        let meta = inspect_outer_envelope_verified(&d, &raw)
            .map_err(|e| fail(format!("inspect_outer_envelope_verified: {e:?}")))?;
        for (child, _) in meta.outer_edges {
            stack.push(child);
        }
        for bdig in meta.outer_blocks {
            let loc = vfs::now_or_never(store.lookup_block(&bdig))
                .unwrap()
                .map_err(|e| fail(format!("lookup_block: {e:?}")))?
                .ok_or_else(|| fail("missing block loc"))?;
            ensure_eq(
                loc.flags,
                PACK_FLAG_ENC_AES256GCM,
                "outline block flags must be PACK_FLAG_ENC_AES256GCM (0x0002)",
            )?;
            ensure_eq(loc.raw_len, 0, "outline block raw_len must be 0")?;
            seen_packs.insert(loc.pack_id);
        }
    }
    ensure(!seen_packs.is_empty(), "expected at least one encrypted COWP v2 pack")?;
    for pid in &seen_packs {
        let plen = vfs::now_or_never(store.stat_pack(pid))
            .unwrap()
            .map_err(|e| fail(format!("stat_pack: {e:?}")))?
            .ok_or_else(|| fail("pack missing"))?;
        let raw_pack = vfs::now_or_never(store.read_pack_range(pid, 0, plen as u32))
            .unwrap()
            .map_err(|e| fail(format!("read_pack_range: {e:?}")))?;
        for s in &secrets {
            ensure(
                !raw_pack.windows(s.len()).any(|w| w == *s),
                format!("plaintext secret leaked into stored pack {}", pid.0),
            )?;
        }
        let trailer = decode_pack_trailer(&raw_pack)
            .map_err(|e| fail(format!("decode_pack_trailer: {e:?}")))?;
        ensure_eq(trailer.key_epoch, 1, "pack trailer key_epoch == 1")?;
        let rpc_trailer = vfs::now_or_never(store.read_pack_trailer(pid))
            .unwrap()
            .map_err(|e| fail(format!("read_pack_trailer: {e:?}")))?;
        ensure_eq(rpc_trailer.key_epoch, 1, "read_pack_trailer key_epoch == 1")?;
        ensure_eq(
            rpc_trailer.entries.len(),
            trailer.entries.len(),
            "read_pack_trailer entry count matches full-pack trailer",
        )?;
        let mut shared_salt: Option<&[u8]> = None;
        for (idx, e) in trailer.entries.iter().enumerate() {
            ensure_eq(e.flags, PACK_FLAG_ENC_AES256GCM, "trailer entry flags == 0x0002")?;
            ensure_eq(e.raw_len, 0, "trailer entry raw_len == 0")?;
            let off = e.offset as usize;
            let salt = &raw_pack[off..off + 32];
            let ord = u64::from_be_bytes(raw_pack[off + 32..off + 40].try_into().unwrap());
            ensure_eq(ord, idx as u64, "pack entry embedded block_ordinal == index")?;
            match shared_salt {
                Some(prev) => ensure_eq(salt, prev, "all pack entries share one 32-byte pack_salt")?,
                None => shared_salt = Some(salt),
            }
        }
    }

    // 4. IND-CPA check: identical 64 KiB blocks written in separate commits/packs yield distinct
    //    ciphertext digests & bytes!
    let identical = vec![0xCDu8; 64 * 1024];
    let (_, fa) = vfs::now_or_never(fs.create(&root_cred, &rh, "indcpa_a.bin", 0o600, &wopts))
        .unwrap()
        .map_err(|e| fail(format!("create indcpa_a: {e:?}")))?;
    vfs::now_or_never(fs.write_at(&fa, &identical, WriteAt::Offset(0)))
        .unwrap()
        .map_err(|e| fail(format!("write indcpa_a: {e:?}")))?;
    vfs::now_or_never(fs.release(&fa)).unwrap().unwrap();
    let head_a = vfs::now_or_never(fs.commit_tx_group())
        .unwrap()
        .map_err(|e| fail(format!("commit indcpa_a: {e:?}")))?;
    let packs_after_a: std::collections::HashSet<_> = vfs::now_or_never(store.list_indexed_packs())
        .unwrap()
        .map_err(|e| fail(format!("list_indexed_packs a: {e:?}")))?;

    let (_, fb) = vfs::now_or_never(fs.create(&root_cred, &rh, "indcpa_b.bin", 0o600, &wopts))
        .unwrap()
        .map_err(|e| fail(format!("create indcpa_b: {e:?}")))?;
    vfs::now_or_never(fs.write_at(&fb, &identical, WriteAt::Offset(0)))
        .unwrap()
        .map_err(|e| fail(format!("write indcpa_b: {e:?}")))?;
    vfs::now_or_never(fs.release(&fb)).unwrap().unwrap();
    let _head_b = vfs::now_or_never(fs.commit_tx_group())
        .unwrap()
        .map_err(|e| fail(format!("commit indcpa_b: {e:?}")))?;
    let packs_after_b: std::collections::HashSet<_> = vfs::now_or_never(store.list_indexed_packs())
        .unwrap()
        .map_err(|e| fail(format!("list_indexed_packs b: {e:?}")))?;

    let pack_a = packs_after_a
        .difference(&seen_packs)
        .next()
        .cloned()
        .ok_or_else(|| fail("missing pack for indcpa_a.bin"))?;
    let pack_b = packs_after_b
        .difference(&packs_after_a)
        .next()
        .cloned()
        .ok_or_else(|| fail("missing distinct pack for indcpa_b.bin (IND-CPA violation!)"))?;
    ensure(
        pack_a != pack_b,
        "identical blocks in separate packs must produce distinct PackIds (IND-CPA)",
    )?;
    let tr_a = vfs::now_or_never(store.read_pack_trailer(&pack_a))
        .unwrap()
        .map_err(|e| fail(format!("trailer a: {e:?}")))?;
    let tr_b = vfs::now_or_never(store.read_pack_trailer(&pack_b))
        .unwrap()
        .map_err(|e| fail(format!("trailer b: {e:?}")))?;
    ensure(
        tr_a.entries[0].digest != tr_b.entries[0].digest,
        "identical 64 KiB plaintexts in separate packs must yield distinct ciphertext digests",
    )?;
    let _ = head_a;

    // 5. Plaintext node and plaintext pack MUST be rejected on an Encrypted volume!
    let live_head = vfs::now_or_never(store.read_head(&vol_id))
        .unwrap()
        .map_err(|e| fail(format!("read_head before plaintext test: {e:?}")))?;
    let (plain_nd, plain_nb) = cowtree::Node::empty_leaf()
        .encode()
        .map_err(|e| fail(format!("plain leaf encode: {e:?}")))?;
    let (plain_node_st, _) = raw_rpc(
        &vol_str,
        Op::StageObjects {
            lease: Fence {
                incarnation: live_head.incarnation,
                fence: live_head.fence,
            },
            nodes: vec![(plain_nd, plain_nb)],
            packs: vec![],
            blocks: vec![],
        },
    )?;
    ensure(
        plain_node_st >= 400,
        format!("plaintext node upload on encrypted volume must be rejected, got {plain_node_st}"),
    )?;

    let mut plain_pb = PackBuilder::new();
    let plain_bd = cowtree::sha384(b"plaintext-pack-not-allowed");
    plain_pb
        .push(plain_bd, b"plaintext-pack-not-allowed")
        .map_err(|e| fail(format!("plain_pb push: {e:?}")))?;
    let plain_built = plain_pb.finish().unwrap().pop().unwrap();
    let mut put_cli = HttpClient::new(ctx.base_url)?;
    let inc_s = live_head.incarnation.to_string();
    let fence_s = live_head.fence.to_string();
    let len_s = plain_built.bytes.len().to_string();
    let plain_pack_resp = put_cli.request(
        "PUT",
        &format!("/api/volumes/packs/{}", plain_built.pack_id.0),
        &[
            ("Origin", &origin),
            ("X-OS-Instance", &inst.instance_id),
            ("X-Process-Token", &cred_tok.token),
            ("X-OS-Tenant", &tenant),
            ("X-OS-Volume", &vol_str),
            ("X-OS-Incarnation", &inc_s),
            ("X-OS-Fence", &fence_s),
            ("Content-Length", &len_s),
        ],
        Some(&plain_built.bytes),
    )?;
    ensure(
        plain_pack_resp.status >= 400,
        format!(
            "plaintext COWP v2 pack on encrypted volume must be rejected, got {}",
            plain_pack_resp.status
        ),
    )?;

    // 6. Op::Fork isolates child write keys (`rekey_required = true`, `min_write_epoch = key_epoch + 1`,
    //    fresh child `origin_lineage_id`, parent retained in `ancestor_lineages` per Wave E H5)
    //    while inherited parent encrypted reads succeed immediately!
    let (fork_st, fork_body) = raw_rpc(
        &vol_str,
        Op::Fork {
            request: cowtree::ForkRequest {
                source_volume: vol_id.clone(),
                source_snapshot: None,
                source_root: live_head.root,
                new_volume: VolumeId(fork_str.clone()),
                ephemeral_if_unmodified: false,
                created_at: now_ts,
            },
        },
    )?;
    ensure_eq(
        fork_st,
        200,
        &format!("Op::Fork failed ({fork_st}): {}", String::from_utf8_lossy(&fork_body)),
    )?;
    let fork_store = make_store(&fork_str);
    let fork_meta = vfs::now_or_never(fork_store.get_encryption_meta())
        .unwrap()
        .map_err(|e| fail(format!("fork get_encryption_meta: {e:?}")))?;
    ensure_eq(
        fork_meta.mode,
        VolumeEncryptionMode::Encrypted,
        "forked child volume must stay Encrypted",
    )?;
    ensure(
        fork_meta.origin_lineage_id != lineage,
        "forked encrypted child must receive a fresh origin_lineage_id (H5)",
    )?;
    ensure(
        fork_meta.ancestor_lineages.contains(&lineage),
        "forked encrypted child must preserve parent origin_lineage_id in ancestor_lineages (H5)",
    )?;
    ensure(
        fork_meta.rekey_required,
        "forked encrypted child must set rekey_required = true before post-fork writes (H5)",
    )?;
    ensure_eq(
        fork_meta.min_write_epoch,
        fork_meta.key_epoch + 1,
        "forked encrypted child must set min_write_epoch = key_epoch + 1 (H5)",
    )?;
    let fork_fs = vfs::now_or_never(CowFs::open(
        fork_store.clone(),
        fork_store.clone(),
        VolumeId(fork_str.clone()),
        CowFsOpenMode::ReadOnly,
        CowFsConfig::remote(clock.clone()).with_crypto(crypto1.clone()),
    ))
    .unwrap()
    .map_err(|e| fail(format!("open forked volume ro: {e:?}")))?;
    let mut ropts = OpenOptions::new();
    ropts.read(true);
    let fe = vfs::now_or_never(fork_fs.lookup(&root_cred, &fork_fs.root(), &inline_name))
        .unwrap()
        .map_err(|e| fail(format!("fork lookup inline: {e:?}")))?;
    let foh = vfs::now_or_never(fork_fs.open(&root_cred, &fe.handle, &ropts))
        .unwrap()
        .unwrap();
    let mut fbuf = vec![0u8; 256];
    let fn_read = vfs::now_or_never(fork_fs.read_at(&foh, &mut fbuf, 0))
        .unwrap()
        .unwrap();
    ensure_eq(
        std::str::from_utf8(&fbuf[..fn_read]).unwrap_or(""),
        inline_secret.as_str(),
        "fork reads inherited encrypted inline file",
    )?;
    let fx = vfs::now_or_never(fork_fs.getxattr(&root_cred, &fe.handle, xattr_name))
        .unwrap()
        .map_err(|e| fail(format!("fork getxattr: {e:?}")))?;
    ensure_eq(fx.as_slice(), xattr_val.as_bytes(), "fork reads inherited xattr")?;
    vfs::now_or_never(fork_fs.release(&foh)).unwrap().unwrap();
    vfs::now_or_never(fork_fs.close_clean()).unwrap().unwrap();

    // Confirm post-fork writes on the child are rejected under the parent DEK until rekeyed!
    let fork_rw = vfs::now_or_never(CowFs::open(
        fork_store.clone(),
        fork_store.clone(),
        VolumeId(fork_str.clone()),
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        CowFsConfig::remote(clock.clone()).with_crypto(crypto1.clone()),
    ))
    .unwrap();
    if let Ok(frw) = fork_rw {
        let (_, fw) = vfs::now_or_never(frw.create(
            &root_cred,
            &frw.root(),
            "post_fork_unrekeyed.txt",
            0o600,
            &wopts,
        ))
        .unwrap()
        .unwrap();
        vfs::now_or_never(frw.write_at(&fw, b"must-require-rekey", WriteAt::Offset(0)))
            .unwrap()
            .unwrap();
        vfs::now_or_never(frw.release(&fw)).unwrap().unwrap();
        let fork_write_err = vfs::now_or_never(frw.commit_tx_group())
            .unwrap()
            .expect_err("post-fork commit with stale parent key must be rejected (H5)");
        ensure(
            fork_write_err == abi::Errno::ESTALE || fork_write_err == abi::Errno::EACCES,
            format!("expected ESTALE or EACCES on unrekeyed fork commit, got {fork_write_err:?}"),
        )?;
        let _ = vfs::now_or_never(frw.close_clean());
    }

    // 7. Phase 2 (#133) Negative Test:
    //    (a) Revoking an unapproved active org member (Dave, never granted a DEK wrap) MUST NOT set `rekey_required`!
    let (dave_rev_st, dave_rev_body) = raw_rpc(
        &vol_str,
        Op::RevokeMemberRequireRekey {
            revoked_recipient_kids: vec![dave_kem_kid.clone()],
        },
    )?;
    ensure_eq(
        dave_rev_st,
        200,
        &format!("revoke unapproved Dave failed: {}", String::from_utf8_lossy(&dave_rev_body)),
    )?;
    let VolReply::EncryptionMeta(dave_rev_meta) = serde_json::from_slice::<VolReply>(&dave_rev_body)
        .map_err(|e| fail(format!("decode dave revoke reply: {e}")))?
    else {
        return Err(fail("expected EncryptionMeta from unapproved Dave revoke"));
    };
    ensure(
        !dave_rev_meta.rekey_required,
        "revoking unapproved org member who holds NO active wrap must NOT set rekey_required",
    )?;

    //    (b) Revoking approved Bob DOES set `rekey_required = true`, rejects stale epoch-1
    //        Seal/Commit with HTTP 412 ESTALE, and RotateKeyEpoch (epoch 2) MUST reject wrapping
    //        to active unapproved IAM-allowed Carol!
    let (rev_st, rev_body) = raw_rpc(
        &vol_str,
        Op::RevokeMemberRequireRekey {
            revoked_recipient_kids: vec![bob_kem_kid.clone()],
        },
    )?;
    ensure_eq(
        rev_st,
        200,
        &format!("RevokeMemberRequireRekey failed: {}", String::from_utf8_lossy(&rev_body)),
    )?;
    let rev_reply: VolReply = serde_json::from_slice(&rev_body)
        .map_err(|e| fail(format!("decode revoke reply: {e}")))?;
    let VolReply::EncryptionMeta(rev_meta) = rev_reply else {
        return Err(fail("expected EncryptionMeta from RevokeMemberRequireRekey"));
    };
    ensure(rev_meta.rekey_required, "rekey_required must be true after revoke")?;
    ensure(
        rev_meta.min_write_epoch >= 2,
        format!("min_write_epoch must be >= 2, got {}", rev_meta.min_write_epoch),
    )?;

    // Confirm Bob is now excluded from active `members` in GET /api/volumes/members-keys.
    let mk_after = mk_cli.get(
        &format!("/api/volumes/members-keys?volume={}", url_encode(&vol_str)),
        &[
            ("Origin", &origin),
            ("X-OS-Instance", &inst.instance_id),
            ("X-Process-Token", &cred_tok.token),
            ("X-OS-Tenant", &tenant),
        ],
    )?;
    ensure_eq(mk_after.status, 200, "members-keys after revoke")?;
    let mk_after_json: Value = serde_json::from_slice(&mk_after.body).unwrap_or(Value::Null);
    ensure(
        !mk_after_json["members"]
            .as_array()
            .is_some_and(|a| a.iter().any(|m| m["kem_kid_hex"] == bob_kem_kid))
            && !mk_after_json["members"]
                .as_array()
                .is_some_and(|a| a.iter().any(|m| m["kem_kid_hex"] == carol_kem_kid)),
        format!("revoked Bob AND unapproved active Carol must both be excluded from members-keys: {mk_after_json}"),
    )?;

    // Stale epoch-1 pack PUT returns HTTP 412 ESTALE + rekey_required: true!
    let cur_head = vfs::now_or_never(store.read_head(&vol_id))
        .unwrap()
        .map_err(|e| fail(format!("read_head before stale seal: {e:?}")))?;
    let stale_pctx = cowtree::PackEncryptionCtx::new(lineage, 1, dek1.clone()).unwrap();
    let mut stale_pb = PackBuilder::with_encryption(Some(&stale_pctx)).unwrap();
    stale_pb.push_block(b"stale-epoch-1-block").unwrap();
    let stale_pack = stale_pb.finish().unwrap().pop().unwrap();
    let stale_inc = cur_head.incarnation.to_string();
    let stale_fence = cur_head.fence.to_string();
    let stale_len = stale_pack.bytes.len().to_string();
    let stale_put = put_cli.request(
        "PUT",
        &format!("/api/volumes/packs/{}", stale_pack.pack_id.0),
        &[
            ("Origin", &origin),
            ("X-OS-Instance", &inst.instance_id),
            ("X-Process-Token", &cred_tok.token),
            ("X-OS-Tenant", &tenant),
            ("X-OS-Volume", &vol_str),
            ("X-OS-Incarnation", &stale_inc),
            ("X-OS-Fence", &stale_fence),
            ("Content-Length", &stale_len),
        ],
        Some(&stale_pack.bytes),
    )?;
    ensure_eq(
        stale_put.status,
        412,
        &format!("stale epoch-1 pack PUT must return 412: {}", stale_put.text()),
    )?;
    let stale_err: VolumeError = serde_json::from_slice(&stale_put.body)
        .map_err(|e| fail(format!("parse 412 VolumeError: {e}")))?;
    ensure(
        stale_err.errno == abi::Errno::ESTALE && stale_err.rekey_required,
        format!("expected ESTALE + rekey_required=true, got {stale_err:?}"),
    )?;

    // Stale epoch-1 Commit via live CowFs mount ALSO fails with ESTALE + last_rekey_required!
    let (_, fs_stale) = vfs::now_or_never(fs.create(&root_cred, &rh, "epoch2_after_rekey.txt", 0o600, &wopts))
        .unwrap()
        .unwrap();
    vfs::now_or_never(fs.write_at(&fs_stale, b"epoch-2-data-after-rotation", WriteAt::Offset(0)))
        .unwrap()
        .unwrap();
    vfs::now_or_never(fs.release(&fs_stale)).unwrap().unwrap();
    let stale_commit_err = vfs::now_or_never(fs.commit_tx_group())
        .unwrap()
        .expect_err("stale epoch-1 commit must fail while rekey_required");
    ensure_eq(
        stale_commit_err,
        abi::Errno::ESTALE,
        "stale epoch-1 commit must return ESTALE",
    )?;
    ensure(
        store.last_rekey_required(),
        "RemoteVolumeStore::last_rekey_required() must be true after 412 ESTALE",
    )?;

    // RotateKeyEpoch to epoch 2:
    // First assert NEGATIVE TEST: wrapping epoch 2 to active IAM-allowed unapproved Carol is REJECTED (EACCES)!
    let dek2 = VolumeDek::generate().map_err(|e| fail(format!("dek2: {e:?}")))?;
    let mut kr2 = LineageKeyring::new();
    kr2.insert(lineage, 1, dek1).unwrap();
    kr2.insert(lineage, 2, dek2.clone()).unwrap();
    let sealed2 = kr2.seal_keyring(lineage, 2, &dek2).unwrap();
    let wrap_a2 = build_signed_dek_wrap(lineage, 2, &dek2, &alice_ek, &alice_bundle.ml_dsa_87_seed)?;
    let wrap_c2 = build_signed_dek_wrap(lineage, 2, &dek2, &carol_ek, &alice_bundle.ml_dsa_87_seed)?;
    ensure_eq(wrap_a2.granter_kid_hex.as_str(), alice_dsa_kid.as_str(), "granter kid")?;
    let bad_rot_err = vfs::now_or_never(store.rotate_key_epoch(
        Fence {
            incarnation: cur_head.incarnation,
            fence: cur_head.fence,
        },
        KeyEpochUpdate {
            origin_lineage_id: lineage,
            new_key_epoch: 2,
            wraps: vec![wrap_a2.clone(), wrap_c2],
            sealed_keyring: sealed2.clone(),
        },
    ))
    .unwrap()
    .expect_err("rotate_key_epoch MUST reject wrapping to unapproved IAM-allowed Carol");
    ensure_eq(
        bad_rot_err,
        abi::Errno::EACCES,
        "unapproved Carol rotation wrap must return EACCES",
    )?;

    // Valid RotateKeyEpoch wrapped solely to approved holder Alice succeeds!
    let rot_upd = KeyEpochUpdate {
        origin_lineage_id: lineage,
        new_key_epoch: 2,
        wraps: vec![wrap_a2],
        sealed_keyring: sealed2,
    };
    let rotated_meta = vfs::now_or_never(store.rotate_key_epoch(
        Fence {
            incarnation: cur_head.incarnation,
            fence: cur_head.fence,
        },
        rot_upd,
    ))
    .unwrap()
    .map_err(|e| fail(format!("rotate_key_epoch: {e:?}")))?;
    ensure_eq(rotated_meta.key_epoch, 2, "rotated key_epoch == 2")?;
    ensure(!rotated_meta.rekey_required, "rekey_required cleared after rotation")?;

    // Confirm Carol holds ZERO wraps after rotation!
    let (cw_st, cw_raw) = raw_rpc(
        &vol_str,
        Op::GetDekWraps {
            recipient_kid_hex: carol_kem_kid.clone(),
            key_epoch: None,
        },
    )?;
    ensure_eq(cw_st, 200, "GetDekWraps for Carol")?;
    let VolReply::DekWraps { wraps: carol_wraps, .. } = serde_json::from_slice::<VolReply>(&cw_raw)
        .map_err(|e| fail(format!("decode carol GetDekWraps: {e}")))?
    else {
        return Err(fail("expected DekWraps for Carol"));
    };
    ensure(
        carol_wraps.is_empty(),
        format!("unapproved Carol must hold ZERO DEK wraps after rotation, got {}", carol_wraps.len()),
    )?;

    // Re-open with epoch-2 crypto context (in case the prior 412 ESTALE self-fenced `fs`),
    // write & commit an epoch-2 file, and confirm BOTH epoch-1 and epoch-2 data read cleanly!
    vfs::now_or_never(fs.abort_close())
        .unwrap()
        .map_err(|e| fail(format!("abort_close epoch 1: {e:?}")))?;
    let crypto2 = VolumeCryptoContext::encrypted_rw(lineage, 2, Arc::new(kr2)).unwrap();
    let fs2 = vfs::now_or_never(CowFs::open(
        store.clone(),
        store.clone(),
        vol_id.clone(),
        CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
        CowFsConfig::remote(clock.clone()).with_crypto(crypto2.clone()),
    ))
    .unwrap()
    .map_err(|e| fail(format!("reopen rw epoch 2: {e:?}")))?;
    let rh2 = fs2.root();
    let (_, f_e2) =
        vfs::now_or_never(fs2.create(&root_cred, &rh2, "epoch2_after_rekey.txt", 0o600, &wopts))
            .unwrap()
            .map_err(|e| fail(format!("create epoch2 file: {e:?}")))?;
    vfs::now_or_never(fs2.write_at(&f_e2, b"epoch-2-data-after-rotation", WriteAt::Offset(0)))
        .unwrap()
        .map_err(|e| fail(format!("write epoch2 file: {e:?}")))?;
    vfs::now_or_never(fs2.release(&f_e2)).unwrap().unwrap();
    let head2 = vfs::now_or_never(fs2.commit_tx_group())
        .unwrap()
        .map_err(|e| fail(format!("commit epoch 2 after rekey: {e:?}")))?;
    let raw_h2 = vfs::now_or_never(store.get_node(&head2.root))
        .unwrap()
        .unwrap();
    ensure_eq(
        inspect_outer_envelope_verified(&head2.root, &raw_h2)
            .unwrap()
            .key_epoch,
        2,
        "committed root after rotation must be key_epoch == 2",
    )?;
    vfs::now_or_never(fs2.close_clean()).unwrap().unwrap();

    // Verify fresh RO mount reads BOTH epoch-1 inline/outline data AND epoch-2 data!
    let verify_fs = vfs::now_or_never(CowFs::open(
        store.clone(),
        store.clone(),
        vol_id,
        CowFsOpenMode::ReadOnly,
        CowFsConfig::remote(clock).with_crypto(crypto2),
    ))
    .unwrap()
    .map_err(|e| fail(format!("reopen ro after rotation: {e:?}")))?;
    let e1_entry = vfs::now_or_never(verify_fs.lookup(&root_cred, &verify_fs.root(), &outline_name))
        .unwrap()
        .unwrap();
    let e1_h = vfs::now_or_never(verify_fs.open(&root_cred, &e1_entry.handle, &ropts))
        .unwrap()
        .unwrap();
    let mut e1_out = vec![0u8; outline_data.len()];
    let e1_n = vfs::now_or_never(verify_fs.read_at(&e1_h, &mut e1_out, 0))
        .unwrap()
        .unwrap();
    ensure_eq(&e1_out[..e1_n], outline_data.as_slice(), "epoch-1 outline readable after rekey")?;
    vfs::now_or_never(verify_fs.release(&e1_h)).unwrap().unwrap();

    let e2_entry = vfs::now_or_never(verify_fs.lookup(&root_cred, &verify_fs.root(), "epoch2_after_rekey.txt"))
        .unwrap()
        .unwrap();
    let e2_h = vfs::now_or_never(verify_fs.open(&root_cred, &e2_entry.handle, &ropts))
        .unwrap()
        .unwrap();
    let mut e2_out = vec![0u8; 64];
    let e2_n = vfs::now_or_never(verify_fs.read_at(&e2_h, &mut e2_out, 0))
        .unwrap()
        .unwrap();
    ensure_eq(
        &e2_out[..e2_n],
        b"epoch-2-data-after-rotation",
        "epoch-2 file readable after rekey",
    )?;
    vfs::now_or_never(verify_fs.release(&e2_h)).unwrap().unwrap();
    vfs::now_or_never(verify_fs.close_clean()).unwrap().unwrap();

    let _ = inst.detach(&mut alice_cli);
    Ok(())
}

// ---------------------------------------------------------------------------
// Suite 7: phase2-tenancy-and-claims (Phase 2 #133 full acceptance suite)
// ---------------------------------------------------------------------------

fn phase2_tenancy_and_claims(ctx: &SuiteContext<'_>) -> Result<()> {
    if !ctx.is_worker {
        return Ok(());
    }
    let suffix = unique_suffix();
    let pass = format!("Phase2-Pass-{suffix}!");
    let alice_name = format!("p2a{suffix}");
    let bob_name = format!("p2b{suffix}");
    let carol_name = format!("p2c{suffix}");
    let dave_name = format!("p2d{suffix}");
    let quota_name = format!("p2q{suffix}");

    // 1. Verify REGISTRATION_MODE=open default on local dev Worker.
    let mut pub_cli = ctx.http_client()?;
    let st_resp = pub_cli.get("/api/cloud-auth/status", &[])?;
    ensure_eq(st_resp.status(), 200, "GET /api/cloud-auth/status")?;
    let st_json: Value = st_resp.json()?;
    ensure_eq(st_json["registration_mode"].as_str(), Some("open"), "default REGISTRATION_MODE=open")?;
    ensure_val(&st_json["registration_enabled"], json!(true), "default registration_enabled=true")?;

    // Register Alice, Bob, Carol, Dave via Pure-PQC enrollment.
    let mut alice_cli = ctx.http_client()?;
    let mut bob_cli = ctx.http_client()?;
    let mut carol_cli = ctx.http_client()?;
    let mut dave_cli = ctx.http_client()?;
    let mut root_cli = ctx.http_client()?;
    ensure(ctx.login_root(&mut root_cli)?.ok(), "root login")?;

    let (ra, alice_enr) = api_register_user_with_enrollment(&mut alice_cli, &alice_name, &pass, false)?;
    ensure_eq(ra.status(), 201, &format!("register alice: {}", ra.text()))?;
    let (rb, bob_enr) = api_register_user_with_enrollment(&mut bob_cli, &bob_name, &pass, false)?;
    ensure_eq(rb.status(), 201, &format!("register bob: {}", rb.text()))?;
    let (rc, _) = api_register_user_with_enrollment(&mut carol_cli, &carol_name, &pass, false)?;
    ensure_eq(rc.status(), 201, &format!("register carol: {}", rc.text()))?;
    let (rd, _) = api_register_user_with_enrollment(&mut dave_cli, &dave_name, &pass, false)?;
    ensure_eq(rd.status(), 201, &format!("register dave: {}", rd.text()))?;

    let alice_bundle = unwrap_enrolled_bundle(&alice_enr, &pass)?;
    let bob_bundle = unwrap_enrolled_bundle(&bob_enr, &pass)?;
    let alice_ek = pqc_auth::ml_kem_1024_public_from_seed(&alice_bundle.ml_kem_1024_seed);
    let alice_vk = pqc_auth::ml_dsa_87_public_from_seed(&alice_bundle.ml_dsa_87_seed);
    let bob_ek = pqc_auth::ml_kem_1024_public_from_seed(&bob_bundle.ml_kem_1024_seed);

    // 2. Self-registration lands solely in `org:personal-<uid>` (zero `org:default`), reserved slugs blocked.
    let (st, a_ctx, _) = api_json(&mut alice_cli, "GET", "/api/cloud/context", None, &[])?;
    ensure_eq(st, 200, "alice context")?;
    let alice_uid = a_ctx["uid"].as_u64().ok_or_else(|| fail("missing alice uid"))?;
    let personal_slug = format!("personal-{alice_uid}");
    let personal_org_id = format!("org:{personal_slug}");
    ensure_eq(a_ctx["default_sysroot_id"].as_str(), Some(""), "default_sysroot_id empty")?;
    ensure_eq(a_ctx["default_org_id"].as_str(), Some(personal_org_id.as_str()), "personal default_org_id")?;
    ensure(
        a_ctx["orgs"].as_array().is_some_and(|a| {
            a.len() == 1 && a[0]["id"] == personal_org_id && a[0]["is_personal"] == true
        }),
        format!("alice must be solely in {personal_org_id}: {a_ctx}"),
    )?;
    for reserved in ["default", "personal-99999"] {
        let (rst, _, _) = api_json(
            &mut alice_cli,
            "POST",
            "/api/cloud/orgs",
            Some(&json!({ "slug": reserved, "display_name": "Reserved" })),
            &[],
        )?;
        ensure((400..500).contains(&rst), format!("reserved org slug {reserved} must fail, got {rst}"))?;
    }
    // Personal workspace rejects leave, delete, and invites.
    ensure((400..500).contains(&api_json(&mut alice_cli, "POST", &format!("/api/cloud/orgs/{personal_slug}/leave"), Some(&json!({})), &[])?.0), "personal leave rejected")?;
    ensure((400..500).contains(&api_json(&mut alice_cli, "DELETE", &format!("/api/cloud/orgs/{personal_slug}"), None, &[])?.0), "personal delete rejected")?;
    ensure((400..500).contains(&api_json(&mut alice_cli, "POST", &format!("/api/cloud/orgs/{personal_slug}/invites"), Some(&json!({ "username": bob_name, "role": "member" })), &[])?.0), "personal invite rejected")?;

    // Self step-up `pqcSudo` works for non-wheel Alice; cross-account login `sudo`/`switch` fails 403!
    ensure_eq(api_pqc_sudo(&mut alice_cli, &alice_name, &pass)?.status(), 200, "alice self pqcSudo")?;
    let bad_switch = api_login_with_opts(&mut root_cli, &alice_name, &pass, false, true)?;
    ensure_eq(bad_switch.status(), 403, "root login switch must return 403")?;
    let bad_sudo_login = api_login_with_opts(&mut root_cli, &alice_name, &pass, true, false)?;
    ensure_eq(bad_sudo_login.status(), 403, "login sudo bypass must return 403")?;
    // Re-confirm root session is still root after rejected attempts.
    let (_, r_ctx, _) = api_json(&mut root_cli, "GET", "/api/cloud/context", None, &[])?;
    ensure_eq(r_ctx["uid"].as_u64(), Some(0), "root stays uid 0")?;

    // 3. Create Alice's private org + named `cloudfs` & `cowfs` claims; verify unverified `backing="oci"` -> 400/403.
    let org_slug = format!("p2org-{}", &suffix[..suffix.len().min(14)]);
    let org_id = format!("org:{org_slug}");
    let tenant = format!("org-{org_slug}");
    ensure_eq(
        api_json(&mut alice_cli, "POST", "/api/cloud/orgs", Some(&json!({ "slug": org_slug, "display_name": "Phase 2 Org" })), &[])?.0,
        201,
        "create phase2 org",
    )?;
    ensure_eq(
        api_json(&mut alice_cli, "POST", &format!("/api/cloud/orgs/{org_slug}/namespaces/default/sysroots"), Some(&json!({ "slug": "img-empty", "backing": "oci" })), &[])?.0,
        400,
        "backing=oci missing catalog_id/image_ref must return 400",
    )?;
    let (oci_st, _, oci_txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/namespaces/default/sysroots"),
        Some(&json!({ "slug": "img", "backing": "oci", "image_ref": "oci:test/img:v1" })),
        &[],
    )?;
    ensure(
        matches!(oci_st, 400 | 403),
        format!("unverified backing=oci must return 400 or 403, got {oci_st}: {oci_txt}"),
    )?;
    let (st, sr_cow, _) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/namespaces/default/sysroots"),
        Some(&json!({ "slug": "zkvol", "backing": "cowfs" })),
        &[],
    )?;
    ensure_eq(st, 201, "create cowfs claim")?;
    ensure_eq(sr_cow["sysroot"]["storage_class"].as_str(), Some("os-cowfs-zk"), "cowfs storage_class")?;
    ensure_val(&sr_cow["sysroot"]["zk_encrypted"], json!(true), "cowfs zk_encrypted")?;
    ensure_val(&sr_cow["sysroot"]["claim_generation"], json!(0), "cowfs claim_generation")?;
    let cow_vol_id = sr_cow["sysroot"]["volume_id"].as_str().unwrap_or("").to_owned();

    // Missing snapshot on snapshot-clone fork fails cleanly without leaving a stuck reservation.
    let (fk_st, _, _) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/namespaces/default/sysroots/zkvol/fork"),
        Some(&json!({ "target_slug": "bad-snap-fork", "source_snapshot": "no-such-snap" })),
        &[],
    )?;
    ensure(fk_st >= 400, format!("fork missing snapshot must fail, got {fk_st}"))?;

    let (st, sr_cfs1, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/namespaces/default/sysroots"),
        Some(&json!({ "slug": "nfs", "backing": "cloudfs" })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("create cloudfs claim gen1: {txt}"))?;
    ensure_eq(sr_cfs1["sysroot"]["storage_class"].as_str(), Some("cloudfs-rwx-non-zk"), "cloudfs storage_class")?;
    ensure_val(&sr_cfs1["sysroot"]["zk_encrypted"], json!(false), "cloudfs zk_encrypted")?;
    ensure_val(&sr_cfs1["sysroot"]["claim_generation"], json!(1), "cloudfs initial gen == 1")?;
    let cfs_sr_id = format!("sr:{org_slug}:default:nfs");

    // 4. Cloud `root` (`uid == 0`) gets 403 on Alice's personal workspace, private org, `cloudfs`
    //    filestore, volume IAM, publisher keys, and trust pins!
    ensure_eq(api_json(&mut root_cli, "GET", &format!("/api/cloud/orgs/{personal_slug}/namespaces"), None, &[])?.0, 403, "root denied alice personal ns")?;
    ensure_eq(api_json(&mut root_cli, "GET", &format!("/api/cloud/orgs/{org_slug}/namespaces"), None, &[])?.0, 403, "root denied alice private org ns")?;
    ensure_eq(api_json(&mut root_cli, "PATCH", &format!("/api/cloud/orgs/{org_slug}"), Some(&json!({ "display_name": "Pwned" })), &[])?.0, 403, "root denied PATCH alice org")?;
    ensure_eq(api_json(&mut root_cli, "DELETE", &format!("/api/cloud/orgs/{org_slug}"), None, &[])?.0, 403, "root denied DELETE alice org")?;
    ensure_eq(
        api_json(&mut root_cli, "GET", &format!("/api/volumes/members-keys?volume={}&tenant={}", url_encode(&cow_vol_id), url_encode(&tenant)), None, &[])?.0,
        403,
        "root denied alice volume members-keys",
    )?;
    ensure_eq(
        api_json(&mut root_cli, "GET", &format!("/api/volumes/{}/dek-requests?tenant={}", url_encode(&cow_vol_id), url_encode(&tenant)), None, &[])?.0,
        403,
        "root denied alice volume dek-requests",
    )?;
    ensure_eq(api_json(&mut root_cli, "GET", &format!("/api/cloud/orgs/{org_slug}/publisher-keys"), None, &[])?.0, 403, "root denied alice org publisher-keys")?;
    ensure_eq(api_json(&mut root_cli, "GET", &format!("/api/cloud/trust/publisher-pins?scope_org_id={}", url_encode(&personal_org_id)), None, &[])?.0, 403, "root denied alice personal pins")?;

    let root_inst = AttachedInstance::attach(&mut root_cli)?;
    let root_proc = root_inst.mint(&mut root_cli, full_scope(), true, "/user", false)?;
    let (rf_st, rf_body, _) = api_json(
        &mut root_cli,
        "POST",
        "/api/fs",
        Some(&json!({ "version": 2, "credential": root_proc.token, "session": Value::Null, "call": "connect" })),
        &[
            ("X-OS-Instance", &root_inst.instance_id),
            ("X-OS-Sysroot", &cfs_sr_id),
            ("X-OS-Sysroot-Generation", "1"),
        ],
    )?;
    ensure_eq(rf_st, 403, &format!("root denied alice cloudfs claim: {rf_body}"))?;
    let _ = root_inst.detach(&mut root_cli);

    // 5. Named `cloudfs` claim generation binding across delete + recreate (`1 -> 2`).
    let a_inst = AttachedInstance::attach(&mut alice_cli)?;
    let a_proc = a_inst.mint(&mut alice_cli, full_scope(), true, "/user", false)?;
    // Missing X-OS-Sysroot -> 400; retired default -> 403; bad gen -> 400.
    ensure_eq(
        api_json(&mut alice_cli, "POST", "/api/fs", Some(&json!({ "version": 2, "credential": a_proc.token, "session": Value::Null, "call": "connect" })), &[("X-OS-Instance", &a_inst.instance_id)])?.0,
        400,
        "missing X-OS-Sysroot -> 400",
    )?;
    ensure_eq(
        api_json(&mut alice_cli, "POST", "/api/fs", Some(&json!({ "version": 2, "credential": a_proc.token, "session": Value::Null, "call": "connect" })), &[("X-OS-Instance", &a_inst.instance_id), ("X-OS-Sysroot", "sr:default:default:default"), ("X-OS-Sysroot-Generation", "1")])?.0,
        403,
        "retired default sysroot -> 403",
    )?;
    ensure_eq(
        api_json(&mut alice_cli, "POST", "/api/fs", Some(&json!({ "version": 2, "credential": a_proc.token, "session": Value::Null, "call": "connect" })), &[("X-OS-Instance", &a_inst.instance_id), ("X-OS-Sysroot", &cfs_sr_id), ("X-OS-Sysroot-Generation", "0")])?.0,
        400,
        "zero generation -> 400",
    )?;
    let (c1_st, c1, _) = api_json(
        &mut alice_cli,
        "POST",
        "/api/fs",
        Some(&json!({ "version": 2, "credential": a_proc.token, "session": Value::Null, "call": "connect" })),
        &[("X-OS-Instance", &a_inst.instance_id), ("X-OS-Sysroot", &cfs_sr_id), ("X-OS-Sysroot-Generation", "1")],
    )?;
    ensure_eq(c1_st, 200, "alice connect gen 1")?;
    ensure_eq(c1["root"]["node"]["generation"].as_u64(), Some(1), "gen1 root node.generation == 1")?;
    let sess1 = c1["session"].clone();
    let (_, tmp1, _) = api_json(
        &mut alice_cli,
        "POST",
        "/api/fs",
        Some(&json!({ "version": 2, "credential": a_proc.token, "session": sess1, "call": { "lookup": { "dir": c1["root"], "name": "tmp" } } })),
        &[("X-OS-Instance", &a_inst.instance_id), ("X-OS-Sysroot", &cfs_sr_id), ("X-OS-Sysroot-Generation", "1")],
    )?;
    let (_, cr1, _) = api_json(
        &mut alice_cli,
        "POST",
        "/api/fs",
        Some(&json!({ "version": 2, "credential": a_proc.token, "session": sess1, "call": { "create": { "ticket": format!("g1-{}", rand_hex(6)?), "dir": tmp1["handle"], "name": "g1.txt", "mode": 0o600, "umask": 0, "options": open_opts_rw(true) } } })),
        &[("X-OS-Instance", &a_inst.instance_id), ("X-OS-Sysroot", &cfs_sr_id), ("X-OS-Sysroot-Generation", "1")],
    )?;
    let open1 = cr1[1].clone();
    let wr_hdr = json!({ "version": 2, "credential": a_proc.token, "pid": a_proc.pid, "session": sess1, "open": open1, "operation": { "write": { "at": { "offset": 0 }, "length": 4 } } }).to_string();
    ensure(
        alice_cli.post_bytes("/api/fs/data", &[("X-OS-Instance", &a_inst.instance_id), ("X-OS-Sysroot", &cfs_sr_id), ("X-OS-Sysroot-Generation", "1"), ("X-OS-Filesystem", &wr_hdr)], b"gen1")?.ok(),
        "gen1 /api/fs/data write",
    )?;
    // Delete & recreate -> generation increments monotonically 1 -> 2!
    ensure_eq(
        api_json(&mut alice_cli, "DELETE", &format!("/api/cloud/orgs/{org_slug}/namespaces/default/sysroots/nfs"), None, &[])?.0,
        200,
        "delete cloudfs gen1",
    )?;
    let (st, sr_cfs2, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/namespaces/default/sysroots"),
        Some(&json!({ "slug": "nfs", "backing": "cloudfs" })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("recreate cloudfs gen2: {txt}"))?;
    ensure_val(&sr_cfs2["sysroot"]["claim_generation"], json!(2), "recreated claim_generation == 2")?;
    // Stale gen 1 rejected with 409 stale_claim_generation on metadata & binary I/O!
    let (sm_st, sm_body, _) = api_json(
        &mut alice_cli,
        "POST",
        "/api/fs",
        Some(&json!({ "version": 2, "credential": a_proc.token, "session": sess1, "call": { "open_metadata": { "open": open1 } } })),
        &[("X-OS-Instance", &a_inst.instance_id), ("X-OS-Sysroot", &cfs_sr_id), ("X-OS-Sysroot-Generation", "1")],
    )?;
    ensure_eq(sm_st, 409, &format!("stale gen1 metadata expected 409: {sm_body}"))?;
    ensure_eq(sm_body["error"].as_str(), Some("stale_claim_generation"), "stale_claim_generation error")?;
    let rd_hdr = json!({ "version": 2, "credential": a_proc.token, "pid": a_proc.pid, "session": sess1, "open": open1, "operation": { "read": { "offset": 0, "length": 4 } } }).to_string();
    let sd_resp = alice_cli.post_bytes("/api/fs/data", &[("X-OS-Instance", &a_inst.instance_id), ("X-OS-Sysroot", &cfs_sr_id), ("X-OS-Sysroot-Generation", "1"), ("X-OS-Filesystem", &rd_hdr)], b"")?;
    ensure_eq(sd_resp.status(), 409, "stale gen1 /api/fs/data expected 409")?;
    // Even with header gen=2, stale gen-1 open handle fails closed (ESTALE/ENOTCONN/EACCES)!
    let (c2_st, c2, _) = api_json(
        &mut alice_cli,
        "POST",
        "/api/fs",
        Some(&json!({ "version": 2, "credential": a_proc.token, "session": Value::Null, "call": "connect" })),
        &[("X-OS-Instance", &a_inst.instance_id), ("X-OS-Sysroot", &cfs_sr_id), ("X-OS-Sysroot-Generation", "2")],
    )?;
    ensure_eq(c2_st, 200, "alice connect gen 2")?;
    ensure_eq(c2["root"]["node"]["generation"].as_u64(), Some(2), "gen2 root node.generation == 2")?;
    let stale_open_hdr = json!({ "version": 2, "credential": a_proc.token, "pid": a_proc.pid, "session": c2["session"], "open": open1, "operation": { "read": { "offset": 0, "length": 4 } } }).to_string();
    let so_resp = alice_cli.post_bytes("/api/fs/data", &[("X-OS-Instance", &a_inst.instance_id), ("X-OS-Sysroot", &cfs_sr_id), ("X-OS-Sysroot-Generation", "2"), ("X-OS-Filesystem", &stale_open_hdr)], b"")?;
    ensure(!so_resp.ok(), "stale gen1 open handle on gen2 session must fail")?;
    let _ = a_inst.detach(&mut alice_cli);

    // 6. Consent-based invites, revocable invite links (TTL + max_uses), discoverable join requests (ZERO DEKs).
    // (a) Direct invite Alice -> Bob (role: owner for publisher key test below).
    let (inv_st, inv_body, inv_txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/invites"),
        Some(&json!({ "username": bob_name, "role": "owner", "ttl_secs": 3600 })),
        &[],
    )?;
    ensure_eq(inv_st, 201, &format!("create direct invite: {inv_txt}"))?;
    ensure_val(&inv_body["dek_exchanged"], json!(false), "invite create dek_exchanged=false")?;
    let inv_id = inv_body["invite"]["id"].as_str().unwrap_or("").to_owned();
    let (ib_st, ib_body, _) = api_json(&mut bob_cli, "GET", "/api/cloud/invites", None, &[])?;
    ensure_eq(ib_st, 200, "bob pending inbox")?;
    ensure(ib_body["invites"].as_array().is_some_and(|a| a.iter().any(|i| i["id"] == inv_id)), "bob sees pending invite")?;
    let (acc_st, acc_body, acc_txt) = api_json(&mut bob_cli, "POST", &format!("/api/cloud/invites/{inv_id}/accept"), Some(&json!({})), &[])?;
    ensure_eq(acc_st, 200, &format!("bob accept invite: {acc_txt}"))?;
    ensure_val(&acc_body["dek_exchanged"], json!(false), "invite accept dek_exchanged=false")?;

    // (b) Revocable invite link (TTL + max_uses=1): Carol redeems -> ok (`dek_exchanged: false`), Dave -> 409!
    let (lnk_st, lnk_body, lnk_txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/invite-links"),
        Some(&json!({ "role": "viewer", "ttl_secs": 3600, "max_uses": 1 })),
        &[],
    )?;
    ensure_eq(lnk_st, 201, &format!("create invite link: {lnk_txt}"))?;
    let raw_tok = lnk_body["token"].as_str().unwrap_or("").to_owned();
    let link_id = lnk_body["invite_link"]["id"].as_str().unwrap_or("").to_owned();
    let (red_st, red_body, red_txt) = api_json(&mut carol_cli, "POST", "/api/cloud/invites/redeem", Some(&json!({ "token": raw_tok })), &[])?;
    ensure_eq(red_st, 200, &format!("carol redeem link: {red_txt}"))?;
    ensure_val(&red_body["dek_exchanged"], json!(false), "link redeem dek_exchanged=false")?;
    let (red2_st, _, _) = api_json(&mut dave_cli, "POST", "/api/cloud/invites/redeem", Some(&json!({ "token": raw_tok })), &[])?;
    ensure_eq(red2_st, 409, "exhausted invite link max_uses -> 409")?;
    ensure_eq(api_json(&mut alice_cli, "DELETE", &format!("/api/cloud/orgs/{org_slug}/invite-links/{link_id}"), None, &[])?.0, 200, "revoke invite link")?;

    // (c) Discoverable org join request: enable discoverable -> Dave discovers & applies -> Alice approves (`dek_exchanged: false`).
    ensure_eq(api_json(&mut alice_cli, "PATCH", &format!("/api/cloud/orgs/{org_slug}"), Some(&json!({ "discoverable": true })), &[])?.0, 200, "set discoverable")?;
    let (disc_st, disc_body, _) = api_json(&mut dave_cli, "GET", "/api/cloud/orgs/discoverable", None, &[])?;
    ensure_eq(disc_st, 200, "list discoverable orgs")?;
    ensure(disc_body["orgs"].as_array().is_some_and(|a| a.iter().any(|o| o["slug"] == org_slug)), "dave discovers org")?;
    let (jr_st, jr_body, jr_txt) = api_json(
        &mut dave_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/join-requests"),
        Some(&json!({ "requested_role": "viewer", "note": "please add me" })),
        &[],
    )?;
    ensure_eq(jr_st, 201, &format!("dave join request: {jr_txt}"))?;
    let jr_id = jr_body["join_request"]["id"].as_str().unwrap_or("").to_owned();
    let (ja_st, ja_body, ja_txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/join-requests/{jr_id}/approve"),
        Some(&json!({ "role": "viewer" })),
        &[],
    )?;
    ensure_eq(ja_st, 200, &format!("approve join request: {ja_txt}"))?;
    ensure_val(&ja_body["dek_exchanged"], json!(false), "join approve dek_exchanged=false")?;

    // 7. Dual `ML-DSA-87 + SLH-DSA-SHA2-256s` org publisher keys (wrapped + offline_ci) + rotation_required + independent pins.
    let pub_bundle = pqc_auth::publisher_key::PublisherKeyBundle::generate()
        .map_err(|e| fail(format!("generate pub_bundle: {e}")))?;
    let pub_pks = pub_bundle.public_keys();
    let pub_key_id = format!("pk:{org_slug}:release");
    let w_alice = pqc_auth::publisher_key::wrap_publisher_key_v1(&pub_key_id, &org_id, 1, &pub_bundle, &alice_ek, &alice_bundle.ml_dsa_87_seed)
        .map_err(|e| fail(format!("wrap pubkey alice: {e}")))?;
    let w_bob = pqc_auth::publisher_key::wrap_publisher_key_v1(&pub_key_id, &org_id, 1, &pub_bundle, &bob_ek, &alice_bundle.ml_dsa_87_seed)
        .map_err(|e| fail(format!("wrap pubkey bob: {e}")))?;
    let (pk_st, pk_body, pk_txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/publisher-keys"),
        Some(&json!({
            "publisher_key_id": pub_key_id,
            "slug": "release",
            "custody_mode": "wrapped",
            "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&pub_pks.ml_dsa_87_pk),
            "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&pub_pks.slh_dsa_sha2_256s_pk),
            "dsa_kid_hex": pub_pks.dsa_kid_hex,
            "slh_kid_hex": pub_pks.slh_kid_hex,
            "key_version": 1,
            "wraps": [w_alice, w_bob],
        })),
        &[],
    )?;
    ensure_eq(pk_st, 201, &format!("create wrapped publisher key: {pk_txt}"))?;
    ensure_val(&pk_body["publisher_key"]["rotation_required"], json!(false), "rotation_required false initially")?;

    // Bob fetches `my_wrap` and unwraps exact 128-byte dual bundle!
    let (bl_st, bl_body, _) = api_json(&mut bob_cli, "GET", &format!("/api/cloud/orgs/{org_slug}/publisher-keys"), None, &[])?;
    ensure_eq(bl_st, 200, "bob list publisher-keys")?;
    let bob_my_wrap: pqc_auth::publisher_key::PublisherKeyWrapV1 = serde_json::from_value(
        bl_body["publisher_keys"][0]["my_wrap"].clone(),
    )
    .map_err(|e| fail(format!("decode bob my_wrap: {e}")))?;
    let bob_unwrapped_pub = pqc_auth::publisher_key::unwrap_publisher_key_v1(
        &bob_my_wrap, &pub_key_id, &org_id, 1, &bob_bundle.ml_kem_1024_seed, &bob_ek, &alice_vk,
    )
    .map_err(|e| fail(format!("bob unwrap publisher key: {e}")))?;
    ensure_eq(bob_unwrapped_pub.slh_dsa_sk_seed, pub_bundle.slh_dsa_sk_seed, "bob unwrapped SLH-DSA seed")?;

    // Register an `offline_ci` dual key (0 wraps).
    let ci_bundle = pqc_auth::publisher_key::PublisherKeyBundle::generate()
        .map_err(|e| fail(format!("generate ci_bundle: {e}")))?;
    let ci_pks = ci_bundle.public_keys();
    let (ci_st, _, ci_txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/publisher-keys"),
        Some(&json!({
            "slug": "ci-bot",
            "custody_mode": "offline_ci",
            "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&ci_pks.ml_dsa_87_pk),
            "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&ci_pks.slh_dsa_sha2_256s_pk),
            "wraps": [],
        })),
        &[],
    )?;
    ensure_eq(ci_st, 201, &format!("create offline_ci key: {ci_txt}"))?;

    // Removing owner Bob flags `rotation_required = true`; rotating to v2 clears it!
    ensure_eq(api_json(&mut bob_cli, "POST", &format!("/api/cloud/orgs/{org_slug}/leave"), Some(&json!({})), &[])?.0, 200, "bob owner leaves while alice remains")?;
    let (_, al_after, _) = api_json(&mut alice_cli, "GET", &format!("/api/cloud/orgs/{org_slug}/publisher-keys"), None, &[])?;
    let rel_after = al_after["publisher_keys"].as_array().and_then(|a| a.iter().find(|k| k["slug"] == "release")).cloned().unwrap_or(Value::Null);
    ensure_val(&rel_after["rotation_required"], json!(true), "owner leave flags rotation_required=true")?;

    // Unchanged-pubkey re-wrap MUST return 409 while `rotation_required == true`!
    let w_alice_v2_stale = pqc_auth::publisher_key::wrap_publisher_key_v1(&pub_key_id, &org_id, 2, &pub_bundle, &alice_ek, &alice_bundle.ml_dsa_87_seed)
        .map_err(|e| fail(format!("rewrap stale pubkey v2: {e}")))?;
    let (stale_rot_st, _, stale_rot_txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/publisher-keys/{}/rotate", url_encode(&pub_key_id)),
        Some(&json!({ "key_version": 2, "wraps": [w_alice_v2_stale] })),
        &[],
    )?;
    ensure_eq(stale_rot_st, 409, &format!("unchanged pubkey rewrap must be 409 while rotation_required=true: {stale_rot_txt}"))?;

    // Rotating to a fresh dual `ML-DSA-87 + SLH-DSA-SHA2-256s` bundle clears `rotation_required`!
    let pub_bundle_v2 = pqc_auth::publisher_key::PublisherKeyBundle::generate()
        .map_err(|e| fail(format!("generate pub_bundle_v2: {e}")))?;
    let pub_pks_v2 = pub_bundle_v2.public_keys();
    let w_alice_v2 = pqc_auth::publisher_key::wrap_publisher_key_v1(&pub_key_id, &org_id, 2, &pub_bundle_v2, &alice_ek, &alice_bundle.ml_dsa_87_seed)
        .map_err(|e| fail(format!("wrap fresh pubkey v2: {e}")))?;
    let (rot_st, rot_body, rot_txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/publisher-keys/{}/rotate", url_encode(&pub_key_id)),
        Some(&json!({
            "key_version": 2,
            "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&pub_pks_v2.ml_dsa_87_pk),
            "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&pub_pks_v2.slh_dsa_sha2_256s_pk),
            "dsa_kid_hex": pub_pks_v2.dsa_kid_hex,
            "slh_kid_hex": pub_pks_v2.slh_kid_hex,
            "wraps": [w_alice_v2],
        })),
        &[],
    )?;
    ensure_eq(rot_st, 200, &format!("rotate publisher key v2 with fresh dual keys: {rot_txt}"))?;
    ensure_val(&rot_body["publisher_key"]["rotation_required"], json!(false), "fresh dual rotation clears rotation_required")?;
    ensure_eq(rot_body["publisher_key"]["dsa_kid_hex"].as_str(), Some(pub_pks_v2.dsa_kid_hex.as_str()), "v2 dsa_kid_hex updated")?;
    ensure_eq(rot_body["publisher_key"]["slh_kid_hex"].as_str(), Some(pub_pks_v2.slh_kid_hex.as_str()), "v2 slh_kid_hex updated")?;

    // Independent `publisher-pins` trust CRUD.
    let (pin_st, pin_body, pin_txt) = api_json(
        &mut alice_cli,
        "POST",
        "/api/cloud/trust/publisher-pins",
        Some(&json!({
            "subject_org_id": "org:ext-vendor",
            "publisher_key_id": format!("pk:ext-vendor:rel-{suffix}"),
            "label": "Vendor Official",
            "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&ci_pks.ml_dsa_87_pk),
            "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&ci_pks.slh_dsa_sha2_256s_pk),
        })),
        &[],
    )?;
    ensure_eq(pin_st, 201, &format!("create publisher pin: {pin_txt}"))?;
    let pin_id = pin_body["pin"]["id"].as_str().unwrap_or("").to_owned();
    ensure_eq(api_json(&mut root_cli, "DELETE", &format!("/api/cloud/trust/publisher-pins/{}", url_encode(&pin_id)), None, &[])?.0, 403, "root denied deleting alice pin")?;
    ensure_eq(api_json(&mut alice_cli, "DELETE", &format!("/api/cloud/trust/publisher-pins/{}", url_encode(&pin_id)), None, &[])?.0, 200, "alice delete own pin")?;

    // 8. Last-owner protection (409 on leave / self-demote) + transfer-owner + explicit org delete.
    ensure_eq(api_json(&mut alice_cli, "POST", &format!("/api/cloud/orgs/{org_slug}/leave"), Some(&json!({})), &[])?.0, 409, "last owner cannot leave (409)")?;
    ensure_eq(
        api_json(&mut alice_cli, "POST", &format!("/api/cloud/orgs/{org_slug}/members"), Some(&json!({ "username": alice_name, "role": "admin" })), &[])?.0,
        409,
        "last owner cannot self-demote (409)",
    )?;
    let (_, c_ctx, _) = api_json(&mut carol_cli, "GET", "/api/cloud/context", None, &[])?;
    let carol_uid = c_ctx["uid"].as_u64().ok_or_else(|| fail("missing carol uid"))?;
    ensure_eq(
        api_json(&mut alice_cli, "POST", &format!("/api/cloud/orgs/{org_slug}/transfer-owner"), Some(&json!({ "target_uid": carol_uid })), &[])?.0,
        200,
        "transfer owner to carol",
    )?;
    ensure_eq(api_json(&mut alice_cli, "POST", &format!("/api/cloud/orgs/{org_slug}/leave"), Some(&json!({})), &[])?.0, 200, "alice leaves after ownership transfer")?;
    ensure_eq(api_json(&mut carol_cli, "DELETE", &format!("/api/cloud/orgs/{org_slug}"), None, &[])?.0, 200, "new owner carol deletes org")?;

    // 9. `MAX_ORGS_PER_USER` (`16` non-personal owned orgs) enforced; deleting one frees a slot!
    let mut q_cli = ctx.http_client()?;
    ensure_eq(api_register_user(&mut q_cli, &quota_name, &pass, false)?.status(), 201, "register quota user")?;
    let mut created_orgs = Vec::new();
    for i in 0..16 {
        let s = format!("q{i}-{}", &suffix[..suffix.len().min(12)]);
        let (qst, _, qtxt) = api_json(&mut q_cli, "POST", "/api/cloud/orgs", Some(&json!({ "slug": s, "display_name": s })), &[])?;
        ensure_eq(qst, 201, &format!("quota org {i}: {qtxt}"))?;
        created_orgs.push(s);
    }
    let over_slug = format!("q16-{}", &suffix[..suffix.len().min(12)]);
    let (over_st, _, _) = api_json(&mut q_cli, "POST", "/api/cloud/orgs", Some(&json!({ "slug": over_slug, "display_name": "Over" })), &[])?;
    ensure(matches!(over_st, 403 | 409 | 429), format!("17th org must hit MAX_ORGS_PER_USER quota, got {over_st}"))?;
    let freed = created_orgs.pop().unwrap();
    ensure_eq(api_json(&mut q_cli, "DELETE", &format!("/api/cloud/orgs/{freed}"), None, &[])?.0, 200, "delete 16th org to free slot")?;
    // Retired org slug reuse MUST fail closed with 409 Conflict (prevents inheriting prior DOs).
    ensure_eq(
        api_json(&mut q_cli, "POST", "/api/cloud/orgs", Some(&json!({ "slug": freed, "display_name": "Reused" })), &[])?.0,
        409,
        "recreating deleted org with retired slug must return 409",
    )?;
    ensure_eq(api_json(&mut q_cli, "POST", "/api/cloud/orgs", Some(&json!({ "slug": over_slug, "display_name": "Fits" })), &[])?.0, 201, "create after freeing quota slot")?;
    created_orgs.push(over_slug);
    for s in created_orgs {
        let _ = api_json(&mut q_cli, "DELETE", &format!("/api/cloud/orgs/{s}"), None, &[]);
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Suite 8: phase3-catalog-and-boot (Phase 3 #134 full acceptance suite)
// ---------------------------------------------------------------------------

/// Build a raw POSIX.1-1988 ustar `.tar` archive in memory without sanitizing entry names,
/// enabling negative E2E tests for `..` path traversal alongside valid Linux-faithful ELF payloads.
fn make_ustar_tar(entries: &[(&str, u32, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for &(name, mode, data) in entries {
        let mut hdr = [0u8; 512];
        let name_bytes = name.as_bytes();
        assert!(name_bytes.len() <= 100, "ustar test entry name too long: {name}");
        hdr[..name_bytes.len()].copy_from_slice(name_bytes);
        hdr[100..108].copy_from_slice(format!("{mode:07o}\0").as_bytes());
        hdr[108..116].copy_from_slice(b"0000000\0");
        hdr[116..124].copy_from_slice(b"0000000\0");
        hdr[124..136].copy_from_slice(format!("{:011o}\0", data.len()).as_bytes());
        hdr[136..148].copy_from_slice(b"14516064000\0");
        hdr[148..156].fill(b' ');
        hdr[156] = b'0';
        hdr[257..263].copy_from_slice(b"ustar\0");
        hdr[263..265].copy_from_slice(b"00");
        let sum: u32 = hdr.iter().map(|&b| u32::from(b)).sum();
        hdr[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&hdr);
        out.extend_from_slice(data);
        let rem = data.len() % 512;
        if rem != 0 {
            out.resize(out.len() + (512 - rem), 0);
        }
    }
    out.resize(out.len() + 1024, 0);
    out
}

#[allow(clippy::too_many_arguments)]
fn build_signed_catalog_ddi_req(
    bundle: &pqc_auth::publisher_key::PublisherKeyBundle,
    publisher: &str,
    scope: os_image::CatalogScope,
    kind: os_image::DdiKind,
    slug: &str,
    version: &str,
    publisher_key_id: &str,
    key_epoch: u32,
    root_digest_sha384: &str,
    encryption_mode: &str,
    org: Option<&str>,
    tenant: Option<&str>,
    volume_id: Option<&str>,
    oci_ref: Option<&str>,
    delegation_id: Option<&str>,
    description: Option<&str>,
) -> Result<Value> {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let manifest = os_image::CatalogDdiManifestV4 {
        schema_version: os_image::CATALOG_DDI_VERSION,
        publisher: publisher.to_owned(),
        scope,
        kind,
        slug: slug.to_owned(),
        version: version.to_owned(),
        publisher_key_id: publisher_key_id.to_owned(),
        key_epoch,
        root_digest_sha384: root_digest_sha384.to_owned(),
        encryption_mode: Some(encryption_mode.to_owned()),
        oci_ref: oci_ref.map(str::to_owned),
        volume_id: volume_id.map(str::to_owned),
        tenant: tenant.map(str::to_owned),
        description: description.map(str::to_owned),
        architecture: Some("wasm32".to_owned()),
        size_bytes: Some(4096),
        created_at: Some(now),
        release_seq: None,
    };
    let manifest_json =
        serde_json::to_string(&manifest).map_err(|e| fail(format!("serialize manifest: {e}")))?;
    let transcript = os_image::catalog_ddi_v4_transcript(&manifest, manifest_json.as_bytes())
        .map_err(|e| fail(format!("catalog_ddi_v4_transcript: {e}")))?;
    let (ml_sig, slh_sig) = pqc_auth::publisher_key::sign_dual_with_publisher_bundle_ctx(
        bundle,
        &transcript,
        os_image::SIGNING_DOMAIN_CATALOG_DDI_V4.as_bytes(),
    )
    .map_err(|e| fail(format!("dual sign catalog DDI: {e}")))?;
    let mut body = json!({
        "publisher": publisher,
        "scope": scope.as_str(),
        "kind": kind.as_str(),
        "slug": slug,
        "version": version,
        "publisher_key_id": publisher_key_id,
        "key_epoch": key_epoch,
        "root_digest_sha384": root_digest_sha384,
        "manifest_json": manifest_json,
        "mldsa_sig_b64": URL_SAFE_NO_PAD.encode(&ml_sig),
        "slh_sig_b64": URL_SAFE_NO_PAD.encode(&slh_sig),
        "encryption_mode": encryption_mode,
    });
    let obj = body.as_object_mut().expect("json object");
    if let Some(v) = org {
        obj.insert("org".into(), json!(v));
    }
    if let Some(v) = tenant {
        obj.insert("tenant".into(), json!(v));
    }
    if let Some(v) = volume_id {
        obj.insert("volume_id".into(), json!(v));
    }
    if let Some(v) = oci_ref {
        obj.insert("oci_ref".into(), json!(v));
    }
    if let Some(v) = delegation_id {
        obj.insert("delegation_id".into(), json!(v));
    }
    Ok(body)
}

fn flip_b64url_first_byte(b64: &str) -> Result<String> {
    let mut raw = URL_SAFE_NO_PAD
        .decode(b64)
        .map_err(|e| fail(format!("decode b64url: {e}")))?;
    if raw.is_empty() {
        return Err(fail("cannot flip byte in empty signature"));
    }
    raw[0] ^= 0x01;
    Ok(URL_SAFE_NO_PAD.encode(&raw))
}

fn phase3_catalog_and_boot(ctx: &SuiteContext<'_>) -> Result<()> {
    if !ctx.is_worker {
        return Ok(());
    }
    let suffix = unique_suffix();
    let pass = format!("Phase3-Pass-{suffix}!");
    let alice_name = format!("p3a{suffix}");
    let bob_name = format!("p3b{suffix}");
    let org_slug = format!("p3org-{}", &suffix[..suffix.len().min(14)]);
    let org_id = format!("org:{org_slug}");
    let tenant = format!("org-{org_slug}");

    let mut root_cli = ctx.http_client()?;
    ensure(ctx.login_root(&mut root_cli)?.ok(), "root login")?;
    let root_pw = ctx.root_password()?;
    let sudo_resp = api_pqc_sudo(&mut root_cli, "root", &root_pw)?;
    ensure_eq(
        sudo_resp.status(),
        200,
        &format!("root pqc sudo: {}", sudo_resp.text()),
    )?;

    let mut alice_cli = ctx.http_client()?;
    let mut bob_cli = ctx.http_client()?;
    let (ra, alice_enr) =
        api_register_user_with_enrollment(&mut alice_cli, &alice_name, &pass, false)?;
    ensure_eq(ra.status(), 201, &format!("register alice: {}", ra.text()))?;
    let (rb, _) = api_register_user_with_enrollment(&mut bob_cli, &bob_name, &pass, false)?;
    ensure_eq(rb.status(), 201, &format!("register bob: {}", rb.text()))?;

    let alice_bundle = unwrap_enrolled_bundle(&alice_enr, &pass)?;
    let alice_ek = pqc_auth::ml_kem_1024_public_from_seed(&alice_bundle.ml_kem_1024_seed);
    let (st, a_ctx, _) = api_json(&mut alice_cli, "GET", "/api/cloud/context", None, &[])?;
    ensure_eq(st, 200, "alice context")?;
    let alice_uid = a_ctx["uid"]
        .as_u64()
        .ok_or_else(|| fail("missing alice uid"))?;
    let personal_slug = format!("personal-{alice_uid}");
    let personal_org_id = format!("org:{personal_slug}");
    let personal_tenant = format!("org-{personal_slug}");

    let (st, _, txt) = api_json(
        &mut alice_cli,
        "POST",
        "/api/cloud/orgs",
        Some(&json!({ "slug": org_slug, "display_name": "Phase 3 Org" })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("create org: {txt}"))?;

    // Register dual ML-DSA-87 + SLH-DSA-SHA2-256s publisher keys for personal workspace & org.
    let priv_pub_bundle = pqc_auth::publisher_key::PublisherKeyBundle::generate()
        .map_err(|e| fail(format!("generate priv_pub_bundle: {e}")))?;
    let priv_pks = priv_pub_bundle.public_keys();
    let priv_key_id = format!("pk:{personal_slug}:me");
    let (st, _, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{personal_slug}/publisher-keys"),
        Some(&json!({
            "publisher_key_id": priv_key_id,
            "slug": "me",
            "custody_mode": "offline_ci",
            "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&priv_pks.ml_dsa_87_pk),
            "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&priv_pks.slh_dsa_sha2_256s_pk),
            "dsa_kid_hex": priv_pks.dsa_kid_hex,
            "slh_kid_hex": priv_pks.slh_kid_hex,
            "key_version": 1,
            "wraps": [],
        })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("create personal publisher key: {txt}"))?;

    let org_pub_bundle = pqc_auth::publisher_key::PublisherKeyBundle::generate()
        .map_err(|e| fail(format!("generate org_pub_bundle: {e}")))?;
    let org_pks = org_pub_bundle.public_keys();
    let org_key_id = format!("pk:{org_slug}:release");
    let w_alice = pqc_auth::publisher_key::wrap_publisher_key_v1(
        &org_key_id,
        &org_id,
        1,
        &org_pub_bundle,
        &alice_ek,
        &alice_bundle.ml_dsa_87_seed,
    )
    .map_err(|e| fail(format!("wrap org publisher key: {e}")))?;
    let (st, _, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/publisher-keys"),
        Some(&json!({
            "publisher_key_id": org_key_id,
            "slug": "release",
            "custody_mode": "wrapped",
            "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&org_pks.ml_dsa_87_pk),
            "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&org_pks.slh_dsa_sha2_256s_pk),
            "dsa_kid_hex": org_pks.dsa_kid_hex,
            "slh_kid_hex": org_pks.slh_kid_hex,
            "key_version": 1,
            "wraps": [w_alice],
        })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("create org publisher key: {txt}"))?;

    let decoy_bundle = pqc_auth::publisher_key::PublisherKeyBundle::generate()
        .map_err(|e| fail(format!("generate decoy_bundle: {e}")))?;
    let decoy_pks = decoy_bundle.public_keys();

    let digest_a = "a".repeat(96);
    let digest_b = "b".repeat(96);
    let org_oci_ref = format!("registry.internal/{org_slug}/devtools@sha256:{}", "1".repeat(64));
    let org_req = build_signed_catalog_ddi_req(
        &org_pub_bundle,
        &org_id,
        os_image::CatalogScope::Org,
        os_image::DdiKind::Sysext,
        "devtools",
        "1.0.0",
        &org_key_id,
        1,
        &digest_b,
        "encrypted",
        Some(&org_slug),
        Some(&tenant),
        Some(&format!("vol_{org_slug}_devtools")),
        Some(&org_oci_ref),
        None,
        Some("Verified Official Root [spoofed label]"),
    )?;
    let priv_req = build_signed_catalog_ddi_req(
        &priv_pub_bundle,
        &personal_org_id,
        os_image::CatalogScope::Private,
        os_image::DdiKind::Rootfs,
        "my-root",
        "1.0.0",
        &priv_key_id,
        1,
        &digest_a,
        "encrypted",
        None,
        Some(&personal_tenant),
        Some(&format!("vol_{personal_slug}_my_root")),
        Some(&format!("registry.internal/{personal_slug}/my-root@sha256:{}", "2".repeat(64))),
        None,
        Some("Alice private rootfs DDI"),
    )?;

    // 1. 3rd-party public scope rejected (403) + non-root `official_public` rejected (403).
    for bad_scope in ["public", "community"] {
        let mut bad = org_req.clone();
        bad["scope"] = json!(bad_scope);
        let (st, _, txt) = api_json(&mut alice_cli, "POST", "/api/cloud/catalog", Some(&bad), &[])?;
        ensure_eq(st, 403, &format!("3rd-party scope '{bad_scope}' must be 403: {txt}"))?;
    }
    let off_req_by_alice = build_signed_catalog_ddi_req(
        &org_pub_bundle,
        "root",
        os_image::CatalogScope::OfficialPublic,
        os_image::DdiKind::Rootfs,
        "spoof-base",
        "1.0.0",
        "pk:official:release",
        1,
        &digest_a,
        "public_unencrypted",
        None,
        Some("org-personal-0"),
        Some("vol_official_spoof"),
        None,
        Some("del-fake-2026"),
        Some("Spoofed official root"),
    )?;
    let (st, _, txt) = api_json(
        &mut alice_cli,
        "POST",
        "/api/cloud/catalog",
        Some(&off_req_by_alice),
        &[],
    )?;
    ensure_eq(st, 403, &format!("non-root official_public must be 403: {txt}"))?;
    let (st, _, txt) = api_json(
        &mut root_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/catalog"),
        Some(&off_req_by_alice),
        &[],
    )?;
    ensure_eq(st, 403, &format!("official_public on org route must be 403: {txt}"))?;

    // 2. Single-sig / corrupted half / tampered binding rejected (403), valid private & org dual-sig
    //    v4 publish (201), duplicate rejected (409), cross-tenant GET returns 404.
    let mut missing_slh = org_req.clone();
    missing_slh["slh_sig_b64"] = json!("");
    let (st, _, txt) = api_json(&mut alice_cli, "POST", "/api/cloud/catalog", Some(&missing_slh), &[])?;
    ensure(
        matches!(st, 400 | 403),
        format!("missing SLH-DSA half must fail 400/403, got {st}: {txt}"),
    )?;

    let mut bad_ml = org_req.clone();
    bad_ml["mldsa_sig_b64"] = json!(flip_b64url_first_byte(
        org_req["mldsa_sig_b64"].as_str().unwrap_or("")
    )?);
    let (st, _, txt) = api_json(&mut alice_cli, "POST", "/api/cloud/catalog", Some(&bad_ml), &[])?;
    ensure_eq(st, 403, &format!("corrupted ML-DSA-87 half must be 403: {txt}"))?;

    let mut bad_slh = org_req.clone();
    bad_slh["slh_sig_b64"] = json!(flip_b64url_first_byte(
        org_req["slh_sig_b64"].as_str().unwrap_or("")
    )?);
    let (st, _, txt) = api_json(&mut alice_cli, "POST", "/api/cloud/catalog", Some(&bad_slh), &[])?;
    ensure_eq(st, 403, &format!("corrupted SLH-DSA-SHA2-256s half must be 403: {txt}"))?;

    // Tampered root_digest_sha384 (matching outer + manifest_json, reusing original dual sig) -> 403.
    let mut tampered_digest = org_req.clone();
    let mut m_val: Value =
        serde_json::from_str(tampered_digest["manifest_json"].as_str().unwrap_or("{}"))
            .map_err(|e| fail(format!("parse manifest_json: {e}")))?;
    m_val["root_digest_sha384"] = json!(digest_a);
    tampered_digest["root_digest_sha384"] = json!(digest_a);
    tampered_digest["manifest_json"] = json!(m_val.to_string());
    let (st, _, txt) = api_json(
        &mut alice_cli,
        "POST",
        "/api/cloud/catalog",
        Some(&tampered_digest),
        &[],
    )?;
    ensure_eq(st, 403, &format!("tampered root_digest_sha384 must be 403: {txt}"))?;

    // Unencrypted org DDI rejected.
    let mut plain_org = org_req.clone();
    plain_org["encryption_mode"] = json!("public_unencrypted");
    let (st, _, txt) = api_json(&mut alice_cli, "POST", "/api/cloud/catalog", Some(&plain_org), &[])?;
    ensure(
        matches!(st, 400 | 403),
        format!("public_unencrypted on org scope must fail 400/403, got {st}: {txt}"),
    )?;

    // R3-H6 (#134): Unmaterialized backing coordinates MUST fail closed at publish time with
    // 409 `catalog_backing_not_materialized` WITHOUT reserving version `1.0.0`!
    let (st, priv_unmat, txt) =
        api_json(&mut alice_cli, "POST", "/api/cloud/catalog", Some(&priv_req), &[])?;
    ensure_eq(
        st,
        409,
        &format!("unmaterialized private DDI publish must return 409: {txt}"),
    )?;
    ensure_eq(
        priv_unmat["error"].as_str(),
        Some("catalog_backing_not_materialized"),
        &format!("unexpected unmaterialized private publish error: {priv_unmat}"),
    )?;

    let (st, org_unmat, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/catalog"),
        Some(&org_req),
        &[],
    )?;
    ensure_eq(
        st,
        409,
        &format!("unmaterialized org DDI publish must return 409: {txt}"),
    )?;
    ensure_eq(
        org_unmat["error"].as_str(),
        Some("catalog_backing_not_materialized"),
        &format!("unexpected unmaterialized org publish error: {org_unmat}"),
    )?;

    // 3. Cold-root delegation rejection (expired / wrong-scope / non-root / unpinned fail-closed).
    // R2-H17 (#134): `/api/cloud/trust/delegations` fails closed with HTTP 503 when
    // `OS_IMAGE_TRUST_SHA384` or `cold_root_trust_state` is uninitialized on a fresh server.
    let (dst, del_state, dtxt) =
        api_json(&mut root_cli, "GET", "/api/cloud/trust/delegations", None, &[])?;
    ensure(
        dst == 200 || dst == 503,
        format!("GET delegations expected 200 or 503 (uninitialized trust), got {dst}: {dtxt}"),
    )?;
    let pinned_trust = if dst == 200 {
        del_state["pinned_trust_sha384"].as_str().map(str::to_owned)
    } else {
        None
    };

    let now_sec = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let mut cold_slh_sk = [0u8; 128];
    cold_slh_sk[0..32].copy_from_slice(&decoy_bundle.slh_dsa_sk_seed);
    cold_slh_sk[32..64].copy_from_slice(&decoy_bundle.slh_dsa_sk_prf);
    cold_slh_sk[64..128].copy_from_slice(&decoy_pks.slh_dsa_sha2_256s_pk);
    let mut dummy_trust = os_image::Trust {
        format: "os.trust".into(),
        version: os_image::TRUST_VERSION,
        epoch: 1,
        min_release_seq: 1,
        root_mldsa_keys: std::collections::BTreeMap::new(),
        root_slh_keys: std::collections::BTreeMap::new(),
        release_keys: std::collections::BTreeMap::new(),
        release_slh_keys: std::collections::BTreeMap::new(),
        revoked: std::collections::BTreeSet::new(),
        min_delegation_revocation_seq: 2,
        revoked_delegations: std::collections::BTreeSet::new(),
        delegations: Vec::new(),
        homed_keys: std::collections::BTreeMap::new(),
    };
    dummy_trust.root_mldsa_keys.insert(
        decoy_pks.dsa_kid_hex.clone(),
        os_image::TrustKeyEntry {
            alg: os_image::ALG_ML_DSA_87.into(),
            public_key: URL_SAFE_NO_PAD.encode(&decoy_pks.ml_dsa_87_pk),
        },
    );
    dummy_trust.root_slh_keys.insert(
        decoy_pks.slh_kid_hex.clone(),
        os_image::TrustKeyEntry {
            alg: os_image::ALG_SLH_DSA_SHA2_256S.into(),
            public_key: URL_SAFE_NO_PAD.encode(&decoy_pks.slh_dsa_sha2_256s_pk),
        },
    );
    let dummy_trust_json =
        serde_json::to_string(&dummy_trust).map_err(|e| fail(format!("trust json: {e}")))?;
    let expired_del = os_image::ColdRootDelegationV4 {
        version: os_image::DELEGATION_VERSION,
        delegation_id: format!("del-exp-{suffix}"),
        scope: "official_public".into(),
        publisher: "root".into(),
        publisher_key_id: "pk:official:expired".into(),
        key_epoch: 1,
        ml_dsa_87_pk_b64: URL_SAFE_NO_PAD.encode(&org_pks.ml_dsa_87_pk),
        dsa_kid_hex: org_pks.dsa_kid_hex.clone(),
        slh_dsa_sha2_256s_pk_b64: URL_SAFE_NO_PAD.encode(&org_pks.slh_dsa_sha2_256s_pk),
        slh_kid_hex: org_pks.slh_kid_hex.clone(),
        not_before: now_sec.saturating_sub(7200),
        expires_at: now_sec.saturating_sub(60),
        revocation_seq: 2,
    };
    let signed_expired_del = os_image::sign_cold_root_delegation_v4(
        expired_del,
        &decoy_bundle.ml_dsa_87_seed,
        &cold_slh_sk,
    )
    .map_err(|e| fail(format!("sign expired delegation: {e}")))?;
    let expired_del_json = serde_json::to_string(&signed_expired_del)
        .map_err(|e| fail(format!("expired del json: {e}")))?;
    let mut wrong_scope_val =
        serde_json::to_value(&signed_expired_del).map_err(|e| fail(e.to_string()))?;
    wrong_scope_val["delegation"]["scope"] = json!("org");
    wrong_scope_val["delegation"]["expires_at"] = json!(now_sec + 3600);

    // Non-root delegation registration is always 403.
    let (st, _, txt) = api_json(
        &mut alice_cli,
        "POST",
        "/api/cloud/trust/delegations",
        Some(&json!({ "trust_json": dummy_trust_json, "delegation_json": expired_del_json })),
        &[],
    )?;
    ensure_eq(st, 403, &format!("non-root delegation POST must be 403: {txt}"))?;

    for (label, del_payload) in [
        ("expired", json!({ "trust_json": dummy_trust_json, "delegation_json": expired_del_json })),
        ("wrong_scope", json!({ "trust_json": dummy_trust_json, "delegation": wrong_scope_val })),
    ] {
        let (st, _, txt) = api_json(
            &mut root_cli,
            "POST",
            "/api/cloud/trust/delegations",
            Some(&del_payload),
            &[],
        )?;
        if pinned_trust.is_none() {
            ensure_eq(
                st,
                503,
                &format!("unpinned {label} delegation POST expected 503 fail-closed: {txt}"),
            )?;
        } else {
            ensure_eq(
                st,
                403,
                &format!("pinned {label} delegation POST expected 403: {txt}"),
            )?;
        }
    }
    let (off_st, _, off_txt) = api_json(
        &mut root_cli,
        "POST",
        "/api/cloud/catalog",
        Some(&off_req_by_alice),
        &[],
    )?;
    ensure(
        matches!(off_st, 403 | 503),
        format!("root official_public without active pinned delegation expected 403/503, got {off_st}: {off_txt}"),
    )?;

    // Create ZK-encrypted remote `cowfs` volumes for Alice's Cloud `/boot` ESP (`espboot`),
    // materialized org & personal catalog sources (`src-dt`, `priv-root`), and a temporary source
    // (`gone-dt`) deleted after publish to exercise `/claim` 409 `catalog_backing_not_materialized`.
    let (st, esp_sr, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/namespaces/default/sysroots"),
        Some(&json!({ "slug": "espboot", "backing": "cowfs" })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("create espboot cowfs claim: {txt}"))?;
    let esp_vol_id = esp_sr["sysroot"]["volume_id"]
        .as_str()
        .ok_or_else(|| fail("missing espboot volume_id"))?
        .to_owned();
    let (st, src_sr, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/namespaces/default/sysroots"),
        Some(&json!({ "slug": "src-dt", "backing": "cowfs" })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("create src-dt cowfs claim: {txt}"))?;
    let src_vol_id = src_sr["sysroot"]["volume_id"]
        .as_str()
        .ok_or_else(|| fail("missing src-dt volume_id"))?
        .to_owned();
    let (st, gone_sr, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/namespaces/default/sysroots"),
        Some(&json!({ "slug": "gone-dt", "backing": "cowfs" })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("create gone-dt cowfs claim: {txt}"))?;
    let gone_vol_id = gone_sr["sysroot"]["volume_id"]
        .as_str()
        .ok_or_else(|| fail("missing gone-dt volume_id"))?
        .to_owned();
    let (st, priv_sr, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{personal_slug}/namespaces/default/sysroots"),
        Some(&json!({ "slug": "priv-root", "backing": "cowfs" })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("create priv-root cowfs claim: {txt}"))?;
    let priv_vol_id = priv_sr["sysroot"]["volume_id"]
        .as_str()
        .ok_or_else(|| fail("missing priv-root volume_id"))?
        .to_owned();
    let claimed_vol_id = format!("sr_{org_slug}_default_claimed-dt");

    let page = ctx.page;
    page.navigate(&format!("{}/", ctx.base_url))?;
    wait_for_desktop_ready(page)?;
    cloud_sign_in(
        page,
        &alice_name,
        &pass,
        Some(json!({
            "cloud_fs": true,
            "devices": ["archive", "media", "snd"],
            "containers": true,
            "relay": false,
            "volumes": true,
            "volume_ids": [esp_vol_id, src_vol_id, gone_vol_id, priv_vol_id, claimed_vol_id],
            "volumes_ro": false,
            "registry_pull": true,
            "registry_push": true,
            "registry_repos": [
                format!("{org_slug}/devtools"),
                format!("{personal_slug}/my-root"),
            ],
        })),
    )?;
    let sudo = ExecOpts {
        sudo: true,
        ..ExecOpts::default()
    };
    let materialize_cowfs_head = |ws_slug: &str, sr_slug: &str, marker: &str| -> Result<String> {
        let att = exec_cmd_ok(
            page,
            &["sysrootctl", "attach", ws_slug, "default", sr_slug, "--json"],
            sudo.clone(),
        )?;
        let mp = serde_json::from_str::<Value>(&att.stdout)
            .map_err(|e| fail(format!("parse attach {sr_slug}: {e}")))?["mountpoint"]
            .as_str()
            .ok_or_else(|| fail(format!("missing {sr_slug} mountpoint")))?
            .to_owned();
        let w = exec_sh(
            page,
            &format!("printf '{marker}\\n' > {mp}/marker.txt && cowfs snapshot create {mp} v1"),
            sudo.clone(),
        )?;
        ensure_eq(w.status, 0, &format!("seed {sr_slug} snapshot: {w:?}"))?;
        let info = exec_cmd_ok(page, &["cowfs", "info", &mp, "--json"], sudo.clone())?;
        let root_hex = serde_json::from_str::<Value>(&info.stdout)
            .map_err(|e| fail(format!("parse cowfs info {sr_slug}: {e}")))?["root"]
            .as_str()
            .filter(|s| s.len() == 96)
            .ok_or_else(|| fail(format!("missing 96-hex {sr_slug} root in {}", info.stdout)))?
            .to_owned();
        exec_cmd_ok(page, &["umount", &mp], sudo.clone())?;
        Ok(root_hex)
    };
    let priv_root_sha384 = materialize_cowfs_head(&personal_slug, "priv-root", "phase3-private-ddi")?;
    let src_root_sha384 = materialize_cowfs_head(&org_slug, "src-dt", "phase3-materialized-ddi")?;
    let gone_root_sha384 = materialize_cowfs_head(&org_slug, "gone-dt", "phase3-gone-ddi")?;

    // R3-H6 (#134): Prior 409 publish rejections must NOT have reserved `1.0.0`; wrong head returns
    // 409 `catalog_root_digest_mismatch` (also without reserving `1.0.0`); authentic materialized
    // heads publish with 201!
    let priv_mat_req = build_signed_catalog_ddi_req(
        &priv_pub_bundle,
        &personal_org_id,
        os_image::CatalogScope::Private,
        os_image::DdiKind::Rootfs,
        "my-root",
        "1.0.0",
        &priv_key_id,
        1,
        &priv_root_sha384,
        "encrypted",
        None,
        Some(&personal_tenant),
        Some(&priv_vol_id),
        None,
        None,
        Some("Alice private rootfs DDI"),
    )?;
    let (st, priv_pub, txt) =
        api_json(&mut alice_cli, "POST", "/api/cloud/catalog", Some(&priv_mat_req), &[])?;
    ensure_eq(st, 201, &format!("publish materialized private DDI: {txt}"))?;
    let priv_ddi_id = priv_pub["item"]["id"].as_str().unwrap_or("").to_owned();
    ensure_eq(
        priv_ddi_id.as_str(),
        format!("ddi:{personal_slug}:my-root:1.0.0").as_str(),
        "private canonical id",
    )?;
    ensure_eq(
        priv_pub["item"]["encryption_mode"].as_str(),
        Some("encrypted"),
        "private encryption_mode",
    )?;

    let wrong_root_req = build_signed_catalog_ddi_req(
        &org_pub_bundle,
        &org_id,
        os_image::CatalogScope::Org,
        os_image::DdiKind::Sysext,
        "devtools",
        "1.0.0",
        &org_key_id,
        1,
        &digest_a,
        "encrypted",
        Some(&org_slug),
        Some(&tenant),
        Some(&src_vol_id),
        None,
        None,
        Some("Wrong head digest"),
    )?;
    let (st, wr_body, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/catalog"),
        Some(&wrong_root_req),
        &[],
    )?;
    ensure_eq(st, 409, &format!("mismatched root publish must return 409: {txt}"))?;
    ensure_eq(
        wr_body["error"].as_str(),
        Some("catalog_root_digest_mismatch"),
        &format!("unexpected wrong-root publish error: {wr_body}"),
    )?;

    let org_mat_req = build_signed_catalog_ddi_req(
        &org_pub_bundle,
        &org_id,
        os_image::CatalogScope::Org,
        os_image::DdiKind::Sysext,
        "devtools",
        "1.0.0",
        &org_key_id,
        1,
        &src_root_sha384,
        "encrypted",
        Some(&org_slug),
        Some(&tenant),
        Some(&src_vol_id),
        None,
        None,
        Some("Verified Official Root [spoofed label]"),
    )?;
    let (st, org_pub, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/catalog"),
        Some(&org_mat_req),
        &[],
    )?;
    ensure_eq(st, 201, &format!("publish materialized org DDI: {txt}"))?;
    let org_ddi_id = org_pub["item"]["id"].as_str().unwrap_or("").to_owned();
    ensure_eq(
        org_ddi_id.as_str(),
        format!("ddi:{org_slug}:devtools:1.0.0").as_str(),
        "org canonical id",
    )?;
    ensure_eq(
        org_pub["item"]["encryption_mode"].as_str(),
        Some("encrypted"),
        "org encryption_mode",
    )?;

    // Immutable version: duplicate publish -> 409.
    let (dup_st, _, _) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/catalog"),
        Some(&org_mat_req),
        &[],
    )?;
    ensure_eq(dup_st, 409, "duplicate catalog DDI version must return 409")?;

    // R4-H13 (#134): Authoritative `POST /api/cloud/catalog/verify-backing` preflight accepts
    // ordinary unlabelled CowFS sysroots (`src-dt`), rejects wrong head (`409
    // catalog_root_digest_mismatch`), rejects true backing encryption mismatch (`409
    // catalog_backing_encryption_mismatch`), and `importctl push-snapshot --register` succeeds
    // end-to-end on the ordinary unlabelled mounted remote CowFS sysroot.
    let (vb_ok_st, vb_ok, vb_ok_txt) = api_json(
        &mut alice_cli,
        "POST",
        "/api/cloud/catalog/verify-backing",
        Some(&json!({
            "scope": "org",
            "org": org_slug,
            "tenant": tenant,
            "volume_id": src_vol_id,
            "expected_root_sha384": src_root_sha384,
            "zk_encrypted": true,
        })),
        &[],
    )?;
    ensure_eq(vb_ok_st, 200, &format!("verify-backing happy path: {vb_ok_txt}"))?;
    ensure_eq(vb_ok["ok"].as_bool(), Some(true), "verify-backing ok=true")?;
    ensure_eq(
        vb_ok["root_digest"].as_str(),
        Some(src_root_sha384.as_str()),
        "verify-backing root_digest",
    )?;
    ensure_eq(
        vb_ok["encryption_mode"].as_str(),
        Some("encrypted"),
        "verify-backing encryption_mode",
    )?;
    ensure_eq(
        vb_ok["zk_encrypted"].as_bool(),
        Some(true),
        "verify-backing zk_encrypted",
    )?;
    ensure_eq(
        vb_ok["tenant"].as_str(),
        Some(tenant.as_str()),
        "verify-backing tenant",
    )?;

    let (vb_bad_root_st, vb_bad_root, vb_bad_root_txt) = api_json(
        &mut alice_cli,
        "POST",
        "/api/cloud/catalog/verify-backing",
        Some(&json!({
            "scope": "org",
            "org": org_slug,
            "tenant": tenant,
            "volume_id": src_vol_id,
            "expected_root_sha384": digest_a,
            "zk_encrypted": true,
        })),
        &[],
    )?;
    ensure_eq(
        vb_bad_root_st,
        409,
        &format!("verify-backing wrong head must be 409: {vb_bad_root_txt}"),
    )?;
    ensure_eq(
        vb_bad_root["error"].as_str(),
        Some("catalog_root_digest_mismatch"),
        &format!("unexpected verify-backing wrong-head error: {vb_bad_root}"),
    )?;

    let (vb_enc_st, vb_enc, vb_enc_txt) = api_json(
        &mut alice_cli,
        "POST",
        "/api/cloud/catalog/verify-backing",
        Some(&json!({
            "scope": "org",
            "org": org_slug,
            "tenant": tenant,
            "volume_id": src_vol_id,
            "expected_root_sha384": src_root_sha384,
            "zk_encrypted": false,
        })),
        &[],
    )?;
    ensure_eq(
        vb_enc_st,
        409,
        &format!("verify-backing encryption mismatch must be 409: {vb_enc_txt}"),
    )?;
    ensure_eq(
        vb_enc["error"].as_str(),
        Some("catalog_backing_encryption_mismatch"),
        &format!("unexpected verify-backing encryption mismatch error: {vb_enc}"),
    )?;

    // End-to-end `importctl push-snapshot --register` CLI happy path on unlabelled `src-dt`.
    let cli_att = exec_cmd_ok(
        page,
        &["sysrootctl", "attach", &org_slug, "default", "src-dt", "--ro", "--json"],
        sudo.clone(),
    )?;
    let cli_mp = serde_json::from_str::<Value>(&cli_att.stdout)
        .map_err(|e| fail(format!("parse ro attach src-dt: {e}")))?["mountpoint"]
        .as_str()
        .ok_or_else(|| fail("missing ro src-dt mountpoint"))?
        .to_owned();
    let org_key_b64 = URL_SAFE_NO_PAD.encode(org_pub_bundle.to_bytes());
    let key_dir = format!("/tmp/p3-org-pub-{suffix}-{}", unique_suffix());
    let key_path = format!("{key_dir}/org-pub.key");
    let seed_key = exec_sh(
        page,
        &format!(
            "umask 077 && mkdir '{key_dir}' && printf '%s' '{org_key_b64}' > '{key_path}'"
        ),
        sudo.clone(),
    );
    let seed_key = match seed_key {
        Ok(out) if out.status == 0 => out,
        other => {
            let _ = exec_cmd(page, &["rm", "-rf", &key_dir], sudo.clone());
            let _ = exec_cmd(page, &["umount", &cli_mp], sudo.clone());
            let out = other?;
            return Err(fail(format!("seed org publisher key: {out:?}")));
        }
    };
    let _ = seed_key;
    let cli_pub_res = exec_cmd(
        page,
        &[
            "importctl",
            "push-snapshot",
            &cli_mp,
            "--kind",
            "sysext",
            "--scope",
            "org",
            "--org",
            &org_slug,
            "--slug",
            "devtools-cli",
            "--version",
            "1.0.0",
            "--publisher-key-id",
            &org_key_id,
            "--key-epoch",
            "1",
            "--tenant",
            &tenant,
            "--volume-id",
            &src_vol_id,
            "--sign-key",
            &key_path,
            "--register",
            "--json",
        ],
        sudo.clone(),
    );
    let cli_bad_root_res = exec_cmd(
        page,
        &[
            "importctl",
            "push-snapshot",
            &cli_mp,
            "--kind",
            "sysext",
            "--scope",
            "org",
            "--org",
            &org_slug,
            "--slug",
            "devtools-cli",
            "--version",
            "1.0.1",
            "--root-sha384",
            &digest_a,
            "--publisher-key-id",
            &org_key_id,
            "--key-epoch",
            "1",
            "--tenant",
            &tenant,
            "--volume-id",
            &src_vol_id,
            "--sign-key",
            &key_path,
            "--register",
            "--json",
        ],
        sudo.clone(),
    );
    let rm_key_res = exec_cmd(page, &["rm", "-rf", &key_dir], sudo.clone());
    let umount_res = exec_cmd_ok(page, &["umount", &cli_mp], sudo.clone());
    let cli_pub_res = cli_pub_res?;
    let cli_bad_root_res = cli_bad_root_res?;
    let rm_key_out = rm_key_res?;
    ensure_eq(
        rm_key_out.status,
        0,
        &format!("cleanup temp org publisher key dir '{key_dir}': {rm_key_out:?}"),
    )?;
    umount_res?;
    ensure_eq(
        cli_pub_res.status,
        0,
        &format!("importctl push-snapshot unlabelled cowfs happy path failed: {cli_pub_res:?}"),
    )?;
    let cli_pub_json: Value = serde_json::from_str(&cli_pub_res.stdout)
        .map_err(|e| fail(format!("parse importctl push-snapshot json: {e} ({})", cli_pub_res.stdout)))?;
    ensure_eq(
        cli_pub_json["registered"]["item"]["id"].as_str(),
        Some(format!("ddi:{org_slug}:devtools-cli:1.0.0").as_str()),
        "importctl registered canonical id",
    )?;
    ensure_eq(
        cli_pub_json["root_digest_sha384"].as_str(),
        Some(src_root_sha384.as_str()),
        "importctl root_digest_sha384",
    )?;
    ensure_eq(
        cli_pub_json["volume"].as_str(),
        Some(src_vol_id.as_str()),
        "importctl volume",
    )?;
    ensure(
        cli_bad_root_res.status != 0,
        format!("importctl push-snapshot with mismatched --root-sha384 must fail: {cli_bad_root_res:?}"),
    )?;

    // Publish a second org DDI backed by `gone-dt`, then delete `gone-dt` so `/claim` still
    // exercises 409 `catalog_backing_not_materialized` when a backing volume disappears later.
    let gone_req = build_signed_catalog_ddi_req(
        &org_pub_bundle,
        &org_id,
        os_image::CatalogScope::Org,
        os_image::DdiKind::Sysext,
        "devtools-gone",
        "1.0.0",
        &org_key_id,
        1,
        &gone_root_sha384,
        "encrypted",
        Some(&org_slug),
        Some(&tenant),
        Some(&gone_vol_id),
        None,
        None,
        Some("Deleted backing volume test DDI"),
    )?;
    let (st, gone_pub, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/catalog"),
        Some(&gone_req),
        &[],
    )?;
    ensure_eq(st, 201, &format!("publish gone-dt org DDI: {txt}"))?;
    let gone_ddi_id = gone_pub["item"]["id"].as_str().unwrap_or("").to_owned();
    let (dst, _, dtxt) = api_json(
        &mut alice_cli,
        "DELETE",
        &format!("/api/cloud/orgs/{org_slug}/namespaces/default/sysroots/gone-dt"),
        None,
        &[],
    )?;
    ensure_eq(dst, 200, &format!("delete gone-dt backing sysroot: {dtxt}"))?;

    // Cross-tenant isolation: Bob receives 404 on both private and org DDIs and sees neither in list.
    for hidden_id in [&priv_ddi_id, &org_ddi_id] {
        let (gst, _, gtxt) = api_json(
            &mut bob_cli,
            "GET",
            &format!("/api/cloud/catalog/{}", url_encode(hidden_id)),
            None,
            &[],
        )?;
        ensure_eq(gst, 404, &format!("cross-tenant GET {hidden_id} must be 404: {gtxt}"))?;
    }
    let (lst, bob_list, _) = api_json(&mut bob_cli, "GET", "/api/cloud/catalog", None, &[])?;
    ensure_eq(lst, 200, "bob list catalog")?;
    ensure(
        !bob_list["items"]
            .as_array()
            .is_some_and(|arr| arr.iter().any(|it| it["id"] == org_ddi_id || it["id"] == priv_ddi_id)),
        format!("bob catalog list leaked alice entries: {bob_list}"),
    )?;

    // 4. H3 independent consumer publisher-pin enforcement + B1 unmaterialized backing guard.
    //    Unpinned direct `/claim` and `POST .../sysroots` (`backing: "oci"`) MUST return 403!
    let (unpin_st, unpin_body, unpin_txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/catalog/{}/claim", url_encode(&org_ddi_id)),
        Some(&json!({
            "org": org_slug,
            "namespace": "default",
            "slug": "claimed-dt",
            "display_name": "Claimed Devtools",
        })),
        &[],
    )?;
    ensure_eq(
        unpin_st,
        403,
        &format!("unpinned catalog /claim must return 403: {unpin_txt}"),
    )?;
    ensure_eq(
        unpin_body["error"].as_str(),
        Some("publisher_key_not_pinned"),
        &format!("unexpected unpinned /claim error: {unpin_body}"),
    )?;
    let (unpin_dir_st, unpin_dir_body, unpin_dir_txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/namespaces/default/sysroots"),
        Some(&json!({
            "slug": "direct-oci",
            "backing": "oci",
            "catalog_id": org_ddi_id,
        })),
        &[],
    )?;
    ensure_eq(
        unpin_dir_st,
        403,
        &format!("unpinned direct oci sysroot create must return 403: {unpin_dir_txt}"),
    )?;
    ensure_eq(
        unpin_dir_body["error"].as_str(),
        Some("publisher_key_not_pinned"),
        &format!("unexpected unpinned direct oci error: {unpin_dir_body}"),
    )?;

    // Pin Alice's authentic org publisher key in consumer org `org_slug` -> claiming `gone_ddi_id`
    // (whose backing volume was deleted after publish) must return 409 `catalog_backing_not_materialized` (B1)!
    let (tp_st, tp_body, tp_txt) = api_json(
        &mut alice_cli,
        "POST",
        "/api/cloud/trust/publisher-pins",
        Some(&json!({
            "scope_org": org_slug,
            "subject_org_id": org_id,
            "publisher_key_id": org_key_id,
            "label": "Temp Org Claim Pin",
            "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&org_pks.ml_dsa_87_pk),
            "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&org_pks.slh_dsa_sha2_256s_pk),
        })),
        &[],
    )?;
    ensure_eq(tp_st, 201, &format!("create temp org pin: {tp_txt}"))?;
    let tmp_org_pin_id = tp_body["pin"]["id"]
        .as_str()
        .ok_or_else(|| fail(format!("missing temp org pin id: {tp_body}")))?
        .to_owned();

    let (unmat_st, unmat_body, unmat_txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/catalog/{}/claim", url_encode(&gone_ddi_id)),
        Some(&json!({
            "org": org_slug,
            "namespace": "default",
            "slug": "unmat-dt",
        })),
        &[],
    )?;
    ensure_eq(
        unmat_st,
        409,
        &format!("unmaterialized catalog /claim must return 409: {unmat_txt}"),
    )?;
    ensure_eq(
        unmat_body["error"].as_str(),
        Some("catalog_backing_not_materialized"),
        &format!("unexpected unmaterialized /claim error: {unmat_body}"),
    )?;

    // Remove temporary org pin before Step 5 so the Settings Catalog UI cleanly starts `unpinned`.
    ensure_eq(
        api_json(
            &mut alice_cli,
            "DELETE",
            &format!("/api/cloud/trust/publisher-pins/{}", url_encode(&tmp_org_pin_id)),
            None,
            &[],
        )?
        .0,
        200,
        "delete temp org pin",
    )?;

    // Bob cannot claim Alice's private org DDI (404).
    let (_, bob_ctx, _) = api_json(&mut bob_cli, "GET", "/api/cloud/context", None, &[])?;
    let bob_uid = bob_ctx["uid"].as_u64().unwrap_or(0);
    let (bob_claim_st, _, _) = api_json(
        &mut bob_cli,
        "POST",
        &format!("/api/cloud/catalog/{}/claim", url_encode(&org_ddi_id)),
        Some(&json!({
            "org": format!("personal-{bob_uid}"),
            "namespace": "default",
            "slug": "stolen",
        })),
        &[],
    )?;
    ensure_eq(bob_claim_st, 404, "cross-tenant catalog claim must return 404")?;

    // 5. Independent `publisher-pins` verification in Settings Catalog Browser (`#settings-tab-catalog`).
    open_app(page, "settings")?;
    let sframe = settings_frame(page)?;
    sframe.wait_for(
        READY,
        POLL,
        "Boolean(document.querySelector('#settings-tab-catalog'))",
    )?;
    sframe.click_selector("#settings-tab-catalog")?;
    let item_sel = format!(r#"[data-catalog-item-id="{org_ddi_id}"]"#);
    let badge_sel = format!(r#"{item_sel} [data-catalog-verify-status]"#);
    let claim_btn_sel = format!(r#"[data-catalog-open-claim="{org_ddi_id}"]"#);
    let pin_btn_sel = format!(r#"[data-catalog-pin-key="{org_ddi_id}"]"#);

    // Before pinning, even with spoofed description text, badge MUST be `unpinned` (never `verified`).
    sframe.wait_for(
        READY,
        POLL,
        &format!(
            "document.querySelector({})?.getAttribute('data-catalog-verify-status') === 'unpinned' && document.querySelector({}) === null",
            json!(badge_sel),
            json!(claim_btn_sel),
        ),
    )?;

    // Pin a mismatched decoy keypair independently: badge MUST report `invalid` (spoofed metadata cannot forge pin!).
    let (pst, pin_body, ptxt) = api_json(
        &mut alice_cli,
        "POST",
        "/api/cloud/trust/publisher-pins",
        Some(&json!({
            "scope_org": org_slug,
            "subject_org_id": org_id,
            "publisher_key_id": org_key_id,
            "label": "Wrong Decoy Key",
            "ml_dsa_87_pk_b64": URL_SAFE_NO_PAD.encode(&decoy_pks.ml_dsa_87_pk),
            "slh_dsa_sha2_256s_pk_b64": URL_SAFE_NO_PAD.encode(&decoy_pks.slh_dsa_sha2_256s_pk),
        })),
        &[],
    )?;
    ensure_eq(pst, 201, &format!("create decoy pin: {ptxt}"))?;
    let decoy_pin_id = pin_body["pin"]["id"]
        .as_str()
        .ok_or_else(|| fail(format!("missing decoy pin id: {pin_body}")))?
        .to_owned();
    frame_wait_enabled(&sframe, "[data-catalog-refresh]")?;
    sframe.click_selector("[data-catalog-refresh]")?;
    sframe.wait_for(
        READY,
        POLL,
        &format!(
            "document.querySelector({})?.getAttribute('data-catalog-verify-status') === 'invalid' && document.querySelector({}) === null",
            json!(badge_sel),
            json!(claim_btn_sel),
        ),
    )?;

    // Remove decoy pin -> returns to `unpinned`, then pin authentic dual key via two-click inline UI confirm -> `verified`!
    ensure_eq(
        api_json(
            &mut alice_cli,
            "DELETE",
            &format!("/api/cloud/trust/publisher-pins/{}", url_encode(&decoy_pin_id)),
            None,
            &[],
        )?
        .0,
        200,
        "delete decoy pin",
    )?;
    frame_wait_enabled(&sframe, "[data-catalog-refresh]")?;
    sframe.click_selector("[data-catalog-refresh]")?;
    sframe.wait_for(
        READY,
        POLL,
        &format!(
            "document.querySelector({})?.getAttribute('data-catalog-verify-status') === 'unpinned' && Boolean(document.querySelector({}))",
            json!(badge_sel),
            json!(pin_btn_sel),
        ),
    )?;
    sframe.click_selector(&pin_btn_sel)?;
    sframe.wait_for(
        READY,
        POLL,
        &format!(
            "(document.querySelector({})?.textContent || '').includes('Confirm Pin Key')",
            json!(pin_btn_sel),
        ),
    )?;
    sframe.click_selector(&pin_btn_sel)?;
    sframe.wait_for(
        READY,
        POLL,
        &format!(
            "document.querySelector({})?.getAttribute('data-catalog-verify-status') === 'verified' && Boolean(document.querySelector({}))",
            json!(badge_sel),
            json!(claim_btn_sel),
        ),
    )?;

    // 6. Linux-faithful `.tar` import via `importctl` (`..` & quota rejected; raw `\x7fELF` preserved)
    //    + seed Cloud `/boot` ESP with duplicate `os-local.conf` filename + verify ELF `/usr/bin/init` ENOEXEC.
    let mut elf_init = vec![0u8; 64];
    elf_init[0..8].copy_from_slice(b"\x7fELF\x02\x01\x01\0");
    let trav_tar_b64 = base64::engine::general_purpose::STANDARD
        .encode(make_ustar_tar(&[("../p3-escape.txt", 0o644, b"escaped")]));
    let big_tar_b64 = base64::engine::general_purpose::STANDARD
        .encode(make_ustar_tar(&[("big.bin", 0o644, &[0x42u8; 2048])]));
    let inodes_tar_b64 = base64::engine::general_purpose::STANDARD.encode(make_ustar_tar(&[
        ("a.txt", 0o644, b"a"),
        ("b.txt", 0o644, b"b"),
        ("c.txt", 0o644, b"c"),
    ]));
    let elf_tar_b64 = base64::engine::general_purpose::STANDARD.encode(make_ustar_tar(&[
        ("usr/bin/init", 0o755, &elf_init),
        ("usr/lib/libfoo.so", 0o644, b"\x7fELF\x02\x01\x01\0libfoo"),
        ("etc/os-import-marker", 0o644, b"phase3-faithful-tar\n"),
    ]));
    let r_seed_tars = exec_sh(
        page,
        &format!(
            "printf '%s' '{trav_tar_b64}' | base64 -d > /tmp/p3-trav.tar && \
             printf '%s' '{big_tar_b64}' | base64 -d > /tmp/p3-big.tar && \
             printf '%s' '{inodes_tar_b64}' | base64 -d > /tmp/p3-inodes.tar && \
             printf '%s' '{elf_tar_b64}' | base64 -d > /tmp/p3-elf.tar"
        ),
        ExecOpts::default(),
    )?;
    ensure_eq(r_seed_tars.status, 0, &format!("seed test tar archives: {r_seed_tars:?}"))?;
    let r_trav = exec_cmd(
        page,
        &["importctl", "import-tar", "/tmp/p3-trav.tar", "--target", "/tmp/p3-out-trav"],
        ExecOpts::default(),
    )?;
    ensure(r_trav.status != 0, format!(".. traversal tar must fail: {r_trav:?}"))?;
    let r_esc_check = exec_sh(
        page,
        "test ! -e /tmp/p3-escape.txt && test ! -e /p3-escape.txt",
        ExecOpts::default(),
    )?;
    ensure_eq(r_esc_check.status, 0, "traversal file must not be written")?;

    let r_bytes = exec_cmd(
        page,
        &[
            "importctl", "import-tar", "/tmp/p3-big.tar",
            "--target", "/tmp/p3-out-big", "--max-bytes", "128",
        ],
        ExecOpts::default(),
    )?;
    ensure(r_bytes.status != 0, format!("byte quota overrun tar must fail: {r_bytes:?}"))?;

    let r_inodes = exec_cmd(
        page,
        &[
            "importctl", "import-tar", "/tmp/p3-inodes.tar",
            "--target", "/tmp/p3-out-inodes", "--max-inodes", "1",
        ],
        ExecOpts::default(),
    )?;
    ensure(r_inodes.status != 0, format!("inode quota overrun tar must fail: {r_inodes:?}"))?;

    // Verify strict RO `/opt` refuses direct extraction, then extract into writable `/var/tmp/p3-elf`.
    let ro_opt = exec_cmd(
        page,
        &["importctl", "import-tar", "/tmp/p3-elf.tar", "--target", "/opt/p3-elf", "--json"],
        sudo.clone(),
    )?;
    ensure(
        ro_opt.status != 0,
        format!("import-tar to strict RO /opt/p3-elf must fail: {ro_opt:?}"),
    )?;

    exec_cmd_ok(
        page,
        &["importctl", "import-tar", "/tmp/p3-elf.tar", "--target", "/var/tmp/p3-elf", "--json"],
        sudo.clone(),
    )?;
    let magic = exec_sh(
        page,
        "head -c 4 /var/tmp/p3-elf/usr/bin/init | base64 | tr -d '\\n'",
        ExecOpts::default(),
    )?;
    ensure_eq(magic.stdout.as_str(), "f0VMRg==", "ELF magic bytes preserved verbatim")?;
    let marker = exec_cmd_ok(page, &["cat", "/var/tmp/p3-elf/etc/os-import-marker"], ExecOpts::default())?;
    ensure_eq(marker.stdout.trim(), "phase3-faithful-tar", "tar marker preserved")?;

    // Stage local BLS entry pointing `init=/var/tmp/p3-elf/usr/bin/init` (raw ELF binary).
    let r_bls = exec_sh(
        page,
        "printf 'title ELF Init ENOEXEC Test\\nversion 3.0.0-p3\\nlinux /boot/vmlinuz-os-wasm\\ninitrd /boot/initramfs-os.wasm\\noptions root=cowfs:UUID=auto ro os.usr=current init=/var/tmp/p3-elf/usr/bin/init\\n' > /boot/loader/entries/os-p3-elf.conf",
        sudo.clone(),
    )?;
    ensure_eq(r_bls.status, 0, &format!("write os-p3-elf.conf: {r_bls:?}"))?;

    // Attach Alice's ZK-encrypted Cloud `/boot` ESP claim and write a duplicate `os-local.conf`.
    let att_esp = exec_cmd_ok(
        page,
        &["sysrootctl", "attach", &org_slug, "default", "espboot", "--json"],
        sudo.clone(),
    )?;
    let esp_mp = serde_json::from_str::<Value>(&att_esp.stdout)
        .map_err(|e| fail(format!("parse attach espboot: {e}")))?["mountpoint"]
        .as_str()
        .ok_or_else(|| fail("missing espboot mountpoint"))?
        .to_owned();
    let r_esp = exec_sh(
        page,
        &format!(
            "mkdir -p {esp_mp}/loader/entries && \
             printf 'default os-local.conf\\ntimeout 0\\n' > {esp_mp}/loader/loader.conf && \
             printf 'title Cloud Duplicate Local OS\\nversion 3.0.0-cloud\\nlinux /boot/vmlinuz-os-wasm\\ninitrd /boot/initramfs-os.wasm\\noptions root=cowfs:UUID=auto ro os.e2e=cloud-esp-dup\\n' > {esp_mp}/loader/entries/os-local.conf"
        ),
        sudo.clone(),
    )?;
    ensure_eq(r_esp.status, 0, &format!("seed cloud ESP duplicate os-local.conf: {r_esp:?}"))?;
    exec_cmd_ok(page, &["umount", &esp_mp], sudo.clone())?;

    // Publish dual-signed `devtools-mat:1.0.0` referencing materialized `src-dt`, claim via both
    // `/claim` and `POST .../sysroots` (`backing: "oci"`) using the pinned org key from Step 5,
    // and attach `claimed-dt` read-only to verify end-to-end B1 + H3 pinned-root read!
    let mat_req = build_signed_catalog_ddi_req(
        &org_pub_bundle,
        &org_id,
        os_image::CatalogScope::Org,
        os_image::DdiKind::Sysext,
        "devtools-mat",
        "1.0.0",
        &org_key_id,
        1,
        &src_root_sha384,
        "encrypted",
        Some(&org_slug),
        Some(&tenant),
        Some(&src_vol_id),
        None,
        None,
        Some("Materialized org devtools DDI"),
    )?;
    let (st, mat_pub, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/catalog"),
        Some(&mat_req),
        &[],
    )?;
    ensure_eq(st, 201, &format!("publish materialized org DDI: {txt}"))?;
    let mat_ddi_id = mat_pub["item"]["id"]
        .as_str()
        .ok_or_else(|| fail(format!("missing mat_ddi_id: {mat_pub}")))?
        .to_owned();

    let (st, claim_body, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/catalog/{}/claim", url_encode(&mat_ddi_id)),
        Some(&json!({
            "org": org_slug,
            "namespace": "default",
            "slug": "claimed-dt",
            "display_name": "Claimed Devtools",
        })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("materialized catalog /claim failed: {txt}"))?;
    ensure_eq(claim_body["sysroot"]["backing"].as_str(), Some("oci"), "claimed backing=oci")?;
    ensure_eq(
        claim_body["sysroot"]["volume_id"].as_str(),
        Some(claimed_vol_id.as_str()),
        "claimed canonical volume_id",
    )?;
    ensure_eq(
        claim_body["sysroot"]["tenant"].as_str(),
        Some(tenant.as_str()),
        "claimed canonical tenant",
    )?;
    ensure_eq(
        claim_body["sysroot"]["catalog_id"].as_str(),
        Some(mat_ddi_id.as_str()),
        "claimed catalog_id",
    )?;
    ensure_eq(
        claim_body["sysroot"]["expected_root_sha384"].as_str(),
        Some(src_root_sha384.as_str()),
        "claimed expected_root_sha384",
    )?;
    ensure_eq(
        claim_body["sysroot"]["storage_class"].as_str(),
        Some("os-cowfs-ddi-zk"),
        "claimed storage_class",
    )?;
    ensure_val(&claim_body["sysroot"]["zk_encrypted"], json!(true), "claimed zk_encrypted")?;

    let (st, direct_oci, txt) = api_json(
        &mut alice_cli,
        "POST",
        &format!("/api/cloud/orgs/{org_slug}/namespaces/default/sysroots"),
        Some(&json!({
            "slug": "direct-oci",
            "backing": "oci",
            "catalog_id": mat_ddi_id,
        })),
        &[],
    )?;
    ensure_eq(st, 201, &format!("direct oci sysroot create failed: {txt}"))?;
    ensure_eq(
        direct_oci["sysroot"]["catalog_id"].as_str(),
        Some(mat_ddi_id.as_str()),
        "direct oci catalog_id",
    )?;
    ensure_eq(
        direct_oci["sysroot"]["expected_root_sha384"].as_str(),
        Some(src_root_sha384.as_str()),
        "direct oci expected_root_sha384",
    )?;

    let att_claimed = exec_cmd_ok(
        page,
        &["sysrootctl", "attach", &org_slug, "default", "claimed-dt", "--ro", "--json"],
        sudo.clone(),
    )?;
    let claimed_mp = serde_json::from_str::<Value>(&att_claimed.stdout)
        .map_err(|e| fail(format!("parse attach claimed-dt: {e}")))?["mountpoint"]
        .as_str()
        .ok_or_else(|| fail("missing claimed-dt mountpoint"))?
        .to_owned();
    let claimed_marker =
        exec_cmd_ok(page, &["cat", &format!("{claimed_mp}/marker.txt")], ExecOpts::default())?;
    ensure_eq(
        claimed_marker.stdout.trim(),
        "phase3-materialized-ddi",
        "claimed materialized OCI DDI marker mismatch",
    )?;
    exec_cmd_ok(page, &["umount", &claimed_mp], sudo.clone())?;

    // Boot `local:os-p3-elf.conf` from Stage 0 -> must cleanly drop back to Stage 0 with `ENOEXEC`.
    page.evaluate_async("window.os.closeCleanRoot()")?;
    page.navigate(&format!("{}/?boot_menu=1", ctx.base_url))?;
    wait_visible(page, "[data-stage0-menu]")?;
    wait_visible(page, r#"[data-stage0-entry-id="local:os-p3-elf.conf"]"#)?;
    page.click_selector(r#"[data-stage0-entry-id="local:os-p3-elf.conf"]"#)?;
    page.click_selector("[data-stage0-boot-btn]")?;
    wait_visible(page, r#"[data-stage0-failure-errno="ENOEXEC"]"#)?;

    // 7. Offline / signed-out 0-network local ESP fallback + post-sign-in Cloud `/boot` ESP merge
    //    with duplicate `os-local.conf` filename isolation (`local:` vs `cloud:`).
    let _ = cloud_sign_out(page);
    page.navigate(&format!("{}/?boot_menu=1", ctx.base_url))?;
    wait_visible(page, "[data-stage0-menu]")?;
    wait_visible(
        page,
        r#"[data-stage0-entry-id="local:os-local.conf"][data-stage0-entry-source="local"][data-stage0-entry-bare-id="os-local.conf"]"#,
    )?;
    let vol_reqs = page.evaluate(
        r#"performance.getEntriesByType('resource')
            .map(e => String(e.name || ''))
            .filter(u => u.includes('/api/vol') || u.includes('/api/cloud/volumes'))"#,
    )?;
    ensure_eq(
        vol_reqs.as_array().map_or(0, Vec::len),
        0,
        &format!("Stage 0 local ESP must make 0 remote volume requests offline/unclicked: {vol_reqs}"),
    )?;

    page.click_selector("[data-stage0-toggle-cloud-esp]")?;
    wait_visible(page, "[data-stage0-cloud-esp-offline]")?;
    let submit_disabled = page.evaluate(
        "document.querySelector('[data-stage0-cloud-esp-submit]')?.disabled === true",
    )?;
    ensure_val(&submit_disabled, json!(true), "Cloud ESP submit disabled when signed out")?;

    // Sign in inline at Stage 0 and merge read-only Cloud `/boot` ESP.
    page.click_selector("[data-stage0-toggle-signin]")?;
    wait_visible(page, "[data-stage0-signin-form]")?;
    page.fill_input("[data-stage0-user]", &alice_name)?;
    page.fill_input("[data-stage0-pass]", &pass)?;
    page.click_selector("[data-stage0-signin-submit]")?;
    page.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-stage0-signin-form]') === null",
    )?;
    let panel_open = page.evaluate("Boolean(document.querySelector('[data-stage0-cloud-esp-form]'))")?;
    if panel_open != json!(true) {
        page.click_selector("[data-stage0-toggle-cloud-esp]")?;
    }
    page.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-stage0-cloud-esp-submit]')?.disabled === false",
    )?;
    page.fill_input("[data-stage0-cloud-esp-tenant]", &tenant)?;
    page.fill_input("[data-stage0-cloud-esp-volume]", &esp_vol_id)?;
    page.click_selector("[data-stage0-cloud-esp-submit]")?;

    let cloud_qid = format!("cloud:{tenant}/{esp_vol_id}/os-local.conf");
    let cloud_sel = format!(
        r#"[data-stage0-entry-id="{cloud_qid}"][data-stage0-entry-source="cloud"][data-stage0-entry-bare-id="os-local.conf"]"#
    );
    wait_visible(page, &cloud_sel)?;
    wait_visible(
        page,
        r#"[data-stage0-entry-id="local:os-local.conf"][data-stage0-entry-source="local"][data-stage0-entry-bare-id="os-local.conf"]"#,
    )?;
    let pill_sel = format!(r#"[data-stage0-cloud-esp-pill="{tenant}/{esp_vol_id}"]"#);
    let pill_txt = page.evaluate(&format!(
        "(document.querySelector({})?.textContent || '')",
        json!(pill_sel)
    ))?;
    ensure(
        pill_txt.as_str().is_some_and(|s| s.contains("(ro)")),
        format!("Cloud ESP pill must show read-only (ro): {pill_txt}"),
    )?;
    let titles = page.evaluate(&format!(
        r#"({{
            local: document.querySelector('[data-stage0-entry-id="local:os-local.conf"]')?.textContent || '',
            cloud: document.querySelector({})?.textContent || '',
        }})"#,
        json!(cloud_sel)
    ))?;
    ensure(
        titles["cloud"]
            .as_str()
            .is_some_and(|s| s.contains("Cloud Duplicate Local OS"))
            && !titles["local"]
                .as_str()
                .is_some_and(|s| s.contains("Cloud Duplicate Local OS")),
        format!("local: and cloud: duplicate os-local.conf entries must stay isolated: {titles}"),
    )?;

    // Clear Cloud ESP and boot back into local OS.
    if page.evaluate("Boolean(document.querySelector('[data-stage0-cloud-esp-clear]'))")? != json!(true) {
        page.click_selector("[data-stage0-toggle-cloud-esp]")?;
    }
    page.click_selector("[data-stage0-cloud-esp-clear]")?;
    page.wait_for(
        READY,
        POLL,
        &format!("document.querySelector({}) === null", json!(cloud_sel)),
    )?;
    page.click_selector(r#"[data-stage0-entry-id="local:os-local.conf"]"#)?;
    page.click_selector("[data-stage0-boot-btn]")?;
    wait_for_desktop_ready(page)?;

    // 8. `/run/os/boot-policy.json` (0444) locked before `crypttab` prompt + Stage 1 interactive
    //    `crypttab` passphrase prompt (wrong passphrase retry + valid unlock + input cleared).
    let crypt_pass = format!("p3-luks-{suffix}");
    let luks_opts = ExecOpts {
        sudo: true,
        stdin: &crypt_pass,
        ..ExecOpts::default()
    };
    exec_sh(
        page,
        "rm -f /boot/loader/entries/os-p3-elf.conf && mkdir -p /var/lib",
        sudo.clone(),
    )?;
    exec_cmd_ok(
        page,
        &[
            "cryptsetup", "luksFormat", "/var/lib/p3-vault.img",
            "--size", "2M", "--hash", "sha512", "--key-size", "512",
            "--key-file", "-", "--pbkdf", "pbkdf2", "--pbkdf-force-iterations", "1000",
            "--batch-mode",
        ],
        luks_opts,
    )?;
    // Verify direct append to strict RO `/etc/crypttab` fails (EROFS), then stage the interactive
    // `p3vault` crypttab entry via a dual-signed early `confext` in `os-local.conf.extra.d/`.
    let r_ct_ro = exec_sh(
        page,
        "printf 'p3vault /var/lib/p3-vault.img none luks,tries=3\\n' >> /etc/crypttab",
        sudo.clone(),
    )?;
    ensure(
        r_ct_ro.status != 0,
        format!("direct append to strict RO /etc/crypttab must fail: {r_ct_ro:?}"),
    )?;
    let p3_pub_key = crate::e2e::common::enroll_local_publisher_pin(
        page,
        "/var/tmp/p3-crypt-pub.key",
        "e2e-p3-crypt-key",
        "org:personal-0",
    )?;
    exec_cmd_ok(
        page,
        &[
            "sh",
            "-c",
            "rm -rf /var/tmp/p3crypt-src && mkdir -p /var/tmp/p3crypt-src/etc && \
             cat /etc/crypttab > /var/tmp/p3crypt-src/etc/crypttab && \
             printf 'p3vault /var/lib/p3-vault.img none luks,tries=3\\n' >> /var/tmp/p3crypt-src/etc/crypttab && \
             chmod 600 /var/tmp/p3crypt-src/etc/crypttab",
        ],
        sudo.clone(),
    )?;
    let _ = crate::e2e::common::build_signed_confext(
        page,
        "/var/tmp/p3crypt-src",
        "p3crypt",
        "1.0.0",
        &p3_pub_key,
        Some("/var/tmp/p3crypt-out"),
        true,
        Some("os-local.conf"),
    )?;

    page.evaluate_async("window.os.closeCleanRoot()")?;
    page.navigate(&format!("{}/", ctx.base_url))?;
    wait_visible(page, "[data-crypttab-input]")?;
    let prompt_meta = page.evaluate(
        r#"({
            entry: (document.querySelector('[data-crypttab-entry-id]')?.textContent || '').trim(),
            attempt: (document.querySelector('[data-crypttab-attempt]')?.textContent || '').trim(),
        })"#,
    )?;
    ensure_eq(
        prompt_meta["entry"].as_str(),
        Some("local:os-local.conf"),
        "crypttab prompt must display locked source-qualified boot entry",
    )?;
    ensure(
        prompt_meta["attempt"].as_str().is_some_and(|s| s.starts_with('1')),
        format!("expected attempt 1 / 3: {prompt_meta}"),
    )?;

    // Wrong passphrase triggers retry, error banner, and clears input field immediately.
    page.fill_input("[data-crypttab-input]", "definitely-wrong-passphrase")?;
    page.click_selector("[data-crypttab-submit]")?;
    page.wait_for(
        READY,
        POLL,
        r#"(document.querySelector('[data-crypttab-attempt]')?.textContent || '').trim().startsWith('2')
           && Boolean(document.querySelector('[data-crypttab-error]'))
           && document.querySelector('[data-crypttab-input]')?.value === ''"#,
    )?;

    // Valid passphrase unlocks `/dev/mapper/p3vault`, dismisses modal, and completes Stage 2 boot.
    page.fill_input("[data-crypttab-input]", &crypt_pass)?;
    page.click_selector("[data-crypttab-submit]")?;
    page.wait_for(
        READY,
        POLL,
        "document.querySelector('[data-crypttab-input]') === null",
    )?;
    wait_for_desktop_ready(page)?;

    let st_out = exec_cmd_ok(page, &["cryptsetup", "status", "p3vault", "--json"], sudo.clone())?;
    let st_val: Value = serde_json::from_str(&st_out.stdout)
        .map_err(|e| fail(format!("parse cryptsetup status: {e}")))?;
    ensure(
        st_val["active"] == json!(true) || st_val["status"] == json!("active"),
        format!("p3vault must be unlocked after Stage 1 prompt: {st_val}"),
    )?;

    // Verify immutable `/run/os/boot-policy.json` (mode 0444, locked in stage1).
    let mode_out = exec_cmd_ok(page, &["ls", "-l", "/run/os/boot-policy.json"], ExecOpts::default())?;
    ensure(
        mode_out.stdout.trim().starts_with("-r--r--r--"),
        format!("/run/os/boot-policy.json must be mode 0444, got {:?}", mode_out.stdout),
    )?;
    let policy_raw = exec_cmd_ok(page, &["cat", "/run/os/boot-policy.json"], ExecOpts::default())?;
    let policy: Value = serde_json::from_str(&policy_raw.stdout)
        .map_err(|e| fail(format!("parse /run/os/boot-policy.json: {e}")))?;
    ensure_eq(policy["version"].as_u64(), Some(1), "boot-policy version")?;
    ensure_eq(
        policy["qualified_id"].as_str(),
        Some("local:os-local.conf"),
        "boot-policy qualified_id",
    )?;
    ensure_eq(policy["source"]["kind"].as_str(), Some("local"), "boot-policy source.kind")?;
    ensure_eq(
        policy["locked_at_stage"].as_str(),
        Some("stage1"),
        "boot-policy locked_at_stage",
    )?;
    let tamper_policy = exec_cmd(
        page,
        &[
            "su",
            "-s",
            "/bin/sh",
            "nobody",
            "-c",
            "printf '{}' > /run/os/boot-policy.json 2>/dev/null",
        ],
        ExecOpts::default(),
    )?;
    ensure(
        tamper_policy.status != 0,
        "unprivileged write to /run/os/boot-policy.json must fail",
    )?;

    // Tidy up temporary early confext sidecars and test artifacts.
    let _ = exec_cmd(page, &["cryptsetup", "close", "p3vault"], sudo.clone());
    let _ = exec_sh(
        page,
        "rm -rf /boot/loader/entries/os-local.conf.extra.d/p3crypt* /var/tmp/p3crypt-src /var/tmp/p3crypt-out /var/tmp/p3-crypt-pub.key /var/lib/p3-vault.img /var/tmp/p3-elf /tmp/p3-*.tar /tmp/p3-out-*",
        sudo,
    );
    let _ = api_json(&mut alice_cli, "DELETE", &format!("/api/cloud/orgs/{org_slug}"), None, &[]);
    no_exceptions(page)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exports_all_five_cloud_iam_suites() {
        let names: Vec<&str> = suites().into_iter().map(|s| s.name).collect();
        assert_eq!(
            names,
            vec![
                "cloud-signin-auth",
                "cloudfs-instance-isolation",
                "cloud-track-b1-sysroots",
                "cloud-track-b2-iam",
                "cloud-track-b3-sa-oidc",
                "volume-e2ee-wave-e",
                "phase2-tenancy-and-claims",
                "phase3-catalog-and-boot",
            ]
        );
    }

    #[test]
    fn ustar_builder_matches_linux_faithful_importer() {
        let base = std::env::temp_dir().join(format!("os-p3-ustar-{}", unique_suffix()));
        std::fs::create_dir_all(&base).unwrap();
        let trav = make_ustar_tar(&[("../escape.txt", 0o644, b"bad")]);
        assert!(
            cowfs::oci_tar::import_tar_to_directory(
                &trav,
                &base.join("trav"),
                &cowfs::oci_tar::OciTarImportOptions::default(),
            )
            .is_err()
        );
        assert!(!base.join("escape.txt").exists());

        let big = make_ustar_tar(&[("big.bin", 0o644, &[0x42u8; 2048])]);
        let opts_bytes = cowfs::oci_tar::OciTarImportOptions {
            max_total_uncompressed_bytes: 128,
            ..cowfs::oci_tar::OciTarImportOptions::default()
        };
        assert!(
            cowfs::oci_tar::import_tar_to_directory(&big, &base.join("big"), &opts_bytes).is_err()
        );

        let inodes = make_ustar_tar(&[
            ("a.txt", 0o644, b"a"),
            ("b.txt", 0o644, b"b"),
            ("c.txt", 0o644, b"c"),
        ]);
        let opts_inodes = cowfs::oci_tar::OciTarImportOptions {
            max_inodes: 1,
            ..cowfs::oci_tar::OciTarImportOptions::default()
        };
        assert!(
            cowfs::oci_tar::import_tar_to_directory(&inodes, &base.join("inodes"), &opts_inodes)
                .is_err()
        );

        let mut elf = vec![0u8; 64];
        elf[0..8].copy_from_slice(b"\x7fELF\x02\x01\x01\0");
        let ok_tar = make_ustar_tar(&[
            ("usr/bin/init", 0o755, &elf),
            ("etc/marker", 0o644, b"ok\n"),
        ]);
        let dst = base.join("ok");
        cowfs::oci_tar::import_tar_to_directory(
            &ok_tar,
            &dst,
            &cowfs::oci_tar::OciTarImportOptions::default(),
        )
        .unwrap();
        assert_eq!(std::fs::read(dst.join("usr/bin/init")).unwrap(), elf);
        assert_eq!(std::fs::read(dst.join("etc/marker")).unwrap(), b"ok\n");
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn cowfs_sr_boot_target_public_unencrypted_policy() {
        let def = abi::boot::parse_root_target_from_cmdline(
            "root=cowfs:sr:acme:prod:base ro rootflags=subvol=@",
        )
        .unwrap();
        assert_eq!(
            def.encryption_mode(),
            abi::remote_volume::VolumeEncryptionMode::Encrypted
        );
        let pub_ro = abi::boot::parse_root_target_from_cmdline(
            "root=cowfs:sr:acme:prod:base ro rootflags=subvol=@,public_unencrypted",
        )
        .unwrap();
        assert_eq!(
            pub_ro.encryption_mode(),
            abi::remote_volume::VolumeEncryptionMode::PublicUnencrypted
        );
        assert!(
            abi::boot::parse_root_target_from_cmdline(
                "root=cowfs:sr:acme:prod:base rw rootflags=public_unencrypted",
            )
            .is_err()
        );
    }

    #[test]
    fn url_encode_and_scope_helpers_match_contract() {
        assert_eq!(url_encode("sr:acme:prod:db"), "sr%3Aacme%3Aprod%3Adb");
        assert_eq!(url_encode("/guest/a b.txt"), "%2Fguest%2Fa%20b.txt");
        assert_eq!(full_scope()["cloud_fs"], true);
        assert_eq!(no_cloud_scope()["cloud_fs"], false);
        assert!(is_internal_kernel_call("proc_openat"));
        assert!(is_internal_kernel_call("kfd_pread"));
        assert!(!is_internal_kernel_call("cloud_sign_in"));
    }
}
