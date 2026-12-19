use super::standalone_ops::parse_pinned_root_sha384;
use super::*;
use crate::boot_stage::BootStage;
use crate::{
    CloudSession, INIT, Kernel, LocalAccount, ensure_remote_attached_state, fail, now_secs,
    revoke_remote_tokens_state, service_auth_request,
};
use abi::auth_v2::{self, DetachInstance, MintServiceCred, RemoteScope};
use abi::contract::mount_flags;
use abi::{Errno, Error, S_IFDIR};
use serde_json::{Value, json};
use std::cell::RefCell;
use std::collections::BTreeSet;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;
use vfs::{Cred, Filesystem, FsType, MountBacking, MountFlags, SetAttr, StartAnchor, Vfs};

pub(super) fn safe_cloud_home(home: &str, uid: u32) -> bool {
    (uid == 0 && home == "/root")
        || home.strip_prefix("/home/").is_some_and(|tail| {
            tail.split('/').all(|s| {
                !matches!(s, "" | "." | "..")
                    && !s.contains('\\')
                    && !s.chars().any(char::is_control)
            })
        })
}

pub(super) async fn validate_cloud_home(vfs: &Vfs, home: &str, uid: u32) -> Result<(), Error> {
    if !safe_cloud_home(home, uid) {
        return Err(Errno::EACCES.into());
    }
    let mut path = String::from("/sysroot");
    for component in home.split('/').skip(1) {
        path.push('/');
        path.push_str(component);
        match vfs.statat(INIT, StartAnchor::Root, &path, false).await {
            Ok(st) if st.kind() == S_IFDIR => {}
            Ok(_) => return Err(Errno::ENOTDIR.into()),
            Err(Errno::ENOENT) => break,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

pub(super) async fn cloud_api(
    inst_id: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Option<Value>,
) -> Result<abi::sysroot::CloudApiIoctlResp, Error> {
    let (global, fetch_fn) = crate::cloudfs::installed("cloudApiFetch")
        .map_err(|_| Error::because(Errno::ENOSYS, "cloudApiFetch host bridge unavailable"))?;
    let headers = js_sys::Object::new();
    js_sys::Reflect::set(&headers, &"X-Process-Token".into(), &token.into())
        .map_err(|_| Error::from(Errno::EIO))?;
    if !inst_id.is_empty() {
        js_sys::Reflect::set(&headers, &"X-OS-Instance".into(), &inst_id.into())
            .map_err(|_| Error::from(Errno::EIO))?;
    }
    let body_js = match body {
        Some(v) => {
            js_sys::Reflect::set(&headers, &"Content-Type".into(), &"application/json".into())
                .map_err(|_| Error::from(Errno::EIO))?;
            JsValue::from_str(&v.to_string())
        }
        None => JsValue::NULL,
    };
    let args_arr = js_sys::Array::of4(
        &JsValue::from_str(method),
        &JsValue::from_str(path),
        &headers.into(),
        &body_js,
    );
    let promise = fetch_fn
        .apply(&global, &args_arr)
        .map_err(|_| Error::from(Errno::EIO))?;
    let reply = crate::cloudfs::promised(promise)
        .await
        .map_err(|_| Error::from(Errno::EIO))?;
    let status = js_sys::Reflect::get(&reply, &"status".into())
        .ok()
        .and_then(|v| v.as_f64())
        .ok_or_else(|| Error::from(Errno::EIO))? as u16;
    let text = js_sys::Reflect::get(&reply, &"text".into())
        .ok()
        .and_then(|v| v.as_string())
        .unwrap_or_default();
    let body = serde_json::from_str::<Value>(&text).unwrap_or_else(|_| json!({ "raw": text }));
    Ok(abi::sysroot::CloudApiIoctlResp { status, body })
}

#[derive(Clone, Debug, Default)]
pub(crate) struct SysrootCatalogMeta {
    pub(super) catalog_id: Option<String>,
    pub(super) expected_root_sha384: Option<String>,
    pub(super) storage_class: Option<String>,
    pub(super) zk_encrypted: Option<bool>,
}

pub(super) async fn verified_cloud_context_with_meta(
    instance: &str,
    token: &str,
    uid: u32,
) -> Result<
    (
        abi::sysroot::CloudContextResponse,
        HashMap<String, SysrootCatalogMeta>,
    ),
    Error,
> {
    let reply = cloud_api(instance, token, "GET", "/api/cloud/context", None).await?;
    if reply.status != 200 {
        return Err(Error::because(
            Errno::EACCES,
            format!("cloud context HTTP {}", reply.status),
        ));
    }
    let mut meta_map = HashMap::new();
    if let Some(arr) = reply.body.get("sysroots").and_then(|v| v.as_array()) {
        for item in arr {
            let Some(id) = item.get("id").and_then(|v| v.as_str()) else {
                continue;
            };
            meta_map.insert(
                id.to_string(),
                SysrootCatalogMeta {
                    catalog_id: item
                        .get("catalog_id")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    expected_root_sha384: item
                        .get("expected_root_sha384")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    storage_class: item
                        .get("storage_class")
                        .and_then(|v| v.as_str())
                        .map(str::to_owned),
                    zk_encrypted: item.get("zk_encrypted").and_then(|v| v.as_bool()),
                },
            );
        }
    }
    let ctx: abi::sysroot::CloudContextResponse =
        serde_json::from_value(reply.body).map_err(|_| Errno::EIO)?;
    if !ctx.signed_in || ctx.uid != uid {
        return Err(Errno::EACCES.into());
    }
    Ok((ctx, meta_map))
}

pub(super) async fn verified_cloud_context(
    instance: &str,
    token: &str,
    uid: u32,
) -> Result<abi::sysroot::CloudContextResponse, Error> {
    verified_cloud_context_with_meta(instance, token, uid)
        .await
        .map(|(ctx, _)| ctx)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(super) struct CloudCtlExpectedAccount {
    pub(super) uid: Option<String>,
    pub(super) user: Option<String>,
}

impl CloudCtlExpectedAccount {
    pub(super) fn is_constrained(&self) -> bool {
        self.uid.is_some() || self.user.is_some()
    }
}

pub(super) fn cloud_account_changed_resp() -> abi::sysroot::CloudApiIoctlResp {
    abi::sysroot::CloudApiIoctlResp {
        status: 409,
        body: json!({
            "error": "cloud account changed during request",
            "code": "cloud_account_changed",
        }),
    }
}

/// Parse `/dev/cloud-ctl` (`CLOUD_CTL_IOCTL`) JSON argument, extracting and stripping optional
/// `X-Cloud-Expected-Uid` / `X-Cloud-Expected-User` headers (case-insensitively) before upstream
/// dispatch while keeping `abi::sysroot::CloudApiIoctlReq` strict (`deny_unknown_fields`).
pub(super) fn parse_cloud_ctl_ioctl_arg(
    mut arg: Value,
) -> std::result::Result<
    (
        abi::sysroot::CloudApiIoctlReq,
        BTreeMap<String, String>,
        CloudCtlExpectedAccount,
    ),
    Error,
> {
    let mut forwarded_headers = BTreeMap::new();
    let mut expected = CloudCtlExpectedAccount::default();
    if let Some(obj) = arg.as_object_mut()
        && let Some(raw_headers) = obj.remove("headers")
    {
        match raw_headers {
            Value::Null => {}
            Value::Object(map) => {
                for (k, v) in map {
                    let Some(val) = v.as_str() else {
                        return Err(Error::because(
                            Errno::EINVAL,
                            "cloud-ctl headers must be string values",
                        ));
                    };
                    if k.eq_ignore_ascii_case("X-Cloud-Expected-Uid") {
                        if let Some(prev) = &expected.uid
                            && prev != val
                        {
                            return Err(Error::because(
                                Errno::EINVAL,
                                "conflicting X-Cloud-Expected-Uid headers",
                            ));
                        }
                        expected.uid = Some(val.to_owned());
                    } else if k.eq_ignore_ascii_case("X-Cloud-Expected-User") {
                        if let Some(prev) = &expected.user
                            && prev != val
                        {
                            return Err(Error::because(
                                Errno::EINVAL,
                                "conflicting X-Cloud-Expected-User headers",
                            ));
                        }
                        expected.user = Some(val.to_owned());
                    } else {
                        forwarded_headers.insert(k, val.to_owned());
                    }
                }
            }
            _ => {
                return Err(Error::because(
                    Errno::EINVAL,
                    "cloud-ctl headers must be a JSON object",
                ));
            }
        }
    }
    let req: abi::sysroot::CloudApiIoctlReq =
        serde_json::from_value(arg).map_err(|_| Error::from(Errno::EINVAL))?;
    Ok((req, forwarded_headers, expected))
}

/// Atomically verify active `CloudSession` binding against optional `X-Cloud-Expected-Uid` and
/// `X-Cloud-Expected-User` constraints inside the caller's `State` borrow critical section (H1).
pub(super) fn verify_cloud_ctl_account_binding(
    st: &crate::State,
    expected: &CloudCtlExpectedAccount,
    expected_gen: Option<u64>,
    resolved_uid: Option<u32>,
) -> std::result::Result<u64, abi::sysroot::CloudApiIoctlResp> {
    if !expected.is_constrained() {
        return Ok(st.cloud_session_gen);
    }
    if expected_gen.is_some_and(|g| st.cloud_session_gen != g) {
        return Err(cloud_account_changed_resp());
    }
    let Some(cs) = st.cloud_session.as_ref() else {
        return Err(cloud_account_changed_resp());
    };
    if cs.revoked || cs.local_uid != st.account.uid || cs.login_generation != st.account_epoch {
        return Err(cloud_account_changed_resp());
    }
    if let Some(ref exp_uid) = expected.uid {
        let parsed = exp_uid.parse::<u32>().ok();
        if parsed != Some(cs.cloud_uid) || cs.cloud_uid.to_string() != *exp_uid {
            return Err(cloud_account_changed_resp());
        }
    }
    if let Some(ref exp_user) = expected.user
        && cs.cloud_user != *exp_user
    {
        return Err(cloud_account_changed_resp());
    }
    if let Some(rem_uid) = resolved_uid
        && rem_uid != cs.cloud_uid
    {
        return Err(cloud_account_changed_resp());
    }
    Ok(st.cloud_session_gen)
}

pub(super) fn is_safe_path_segment(seg: &str) -> bool {
    if seg.is_empty() || matches!(seg, "." | "..") {
        return false;
    }
    let lower = seg.to_ascii_lowercase();
    !(lower == "%2e"
        || lower == "%2e%2e"
        || lower == ".%2e"
        || lower == "%2e."
        || lower.contains("%2f")
        || lower.contains("%5c")
        || lower.contains("%00"))
}

pub(crate) fn is_allowed_cloud_ctl_path(path: &str) -> bool {
    if path.is_empty()
        || path.len() > 512
        || path.contains('\0')
        || path.contains("..")
        || path.contains('\\')
        || path.contains('#')
        || path.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    if lower.contains("%00") || lower.contains("%5c") {
        return false;
    }
    let (route, _query) = match path.split_once('?') {
        Some((r, q)) => (r, Some(q)),
        None => (path, None),
    };
    if !route.starts_with('/') || route.contains("//") {
        return false;
    }
    if route == "/api/cloud" {
        return true;
    }
    if let Some(rest) = route.strip_prefix("/api/cloud/") {
        let rest_trimmed = rest.trim_end_matches('/');
        if rest_trimmed.is_empty() {
            return true;
        }
        return rest_trimmed.split('/').all(is_safe_path_segment);
    }
    if route == "/api/volumes/members-keys" {
        return true;
    }
    if let Some(rest) = route.strip_prefix("/api/volumes/") {
        let parts: Vec<&str> = rest.split('/').collect();
        if !parts.iter().all(|s| is_safe_path_segment(s)) {
            return false;
        }
        return matches!(
            parts.as_slice(),
            [_, "dek-requests"]
                | [_, "dek-requests", _]
                | [_, "dek-requests", _, "approve" | "deny"]
        );
    }
    false
}

pub(super) fn parse_claim_generation_from_cmdline(
    cmdline: &str,
) -> std::result::Result<Option<u64>, String> {
    let mut found: Option<u64> = None;
    let mut record = |raw: &str| -> std::result::Result<(), String> {
        let g = raw.parse::<u64>().ok().filter(|&v| v >= 1).ok_or_else(|| {
            format!("invalid claim_generation pin '{raw}' (must be integer >= 1)")
        })?;
        if let Some(prev) = found
            && prev != g
        {
            return Err(format!(
                "conflicting claim_generation pins in cmdline ({prev} vs {g})"
            ));
        }
        found = Some(g);
        Ok(())
    };
    for token in cmdline.split_whitespace() {
        if let Some(v) = token
            .strip_prefix("os.claim_generation=")
            .or_else(|| token.strip_prefix("claim_generation="))
        {
            record(v)?;
        }
        if let Some(flags) = token.strip_prefix("rootflags=") {
            for item in flags.split(',') {
                if let Some(v) = item
                    .strip_prefix("claim_generation=")
                    .or_else(|| item.strip_prefix("generation="))
                {
                    record(v)?;
                }
            }
        }
    }
    Ok(found)
}

pub(crate) fn cloud_ctl_mint_kind_for_request(
    path: &str,
    body: Option<&Value>,
) -> crate::ServiceMintKind {
    let route = path.split_once('?').map_or(path, |(r, _)| r);
    let has_volume_id = body
        .and_then(|b| b.get("volume_id"))
        .and_then(Value::as_str)
        .is_some_and(|s| !s.trim().is_empty());
    if route.starts_with("/api/volumes/")
        || (route.trim_end_matches('/') == "/api/cloud/catalog/verify-backing" && has_volume_id)
    {
        crate::ServiceMintKind::Volumes
    } else {
        crate::ServiceMintKind::CloudControl
    }
}

#[cfg(test)]
pub(crate) fn cloud_ctl_mint_kind(path: &str) -> crate::ServiceMintKind {
    cloud_ctl_mint_kind_for_request(path, None)
}

pub(crate) fn resolve_oci_registry_mount_crypto(
    id: &str,
    public_unencrypted: bool,
) -> Result<cowtree::VolumeCryptoContext, Error> {
    if public_unencrypted {
        Ok(cowtree::VolumeCryptoContext::public_unencrypted())
    } else {
        Err(Error::because(
            Errno::EOPNOTSUPP,
            format!(
                "encrypted registry-only OCI sysroot '{id}' is unsupported without a materialized backing volume Wave E DEK"
            ),
        ))
    }
}

pub(crate) fn build_direct_vault_volume_scope(
    session_scope: &RemoteScope,
    volume_id: Option<String>,
) -> RemoteScope {
    let req_vol_ro = session_scope.volumes_ro
        || volume_id
            .as_deref()
            .is_some_and(|v| session_scope.is_volume_read_only(v));
    // R4-M17 (#134): When `volume_id` is omitted, preserve a pinned session's `volume_ids`
    // allowlist instead of emitting empty `volume_ids` (which denotes all tenant volumes).
    let volume_ids: Vec<String> = match volume_id {
        Some(id) => vec![id],
        None => session_scope.volume_ids.clone(),
    };
    let mut ro_volume_ids = if req_vol_ro {
        Vec::new()
    } else {
        session_scope.ro_volume_ids.clone()
    };
    if !volume_ids.is_empty() {
        ro_volume_ids.retain(|v| volume_ids.contains(v));
    }
    auth_v2::RemoteScope {
        volumes: true,
        volume_ids,
        volumes_ro: req_vol_ro,
        ro_volume_ids,
        org_id: session_scope.org_id.clone(),
        namespace_id: session_scope.namespace_id.clone(),
        sysroot_id: session_scope.sysroot_id.clone(),
        sysroot_ro: session_scope.sysroot_ro,
        ..Default::default()
    }
}

pub(super) async fn execute_cloud_ctl_request<F, Fut>(
    state: &Rc<RefCell<crate::State>>,
    pid: u32,
    arg: Value,
    forward: F,
) -> std::result::Result<abi::sysroot::CloudApiIoctlResp, Error>
where
    F: FnOnce(String, String, String, String, Option<Value>) -> Fut,
    Fut: std::future::Future<Output = std::result::Result<abi::sysroot::CloudApiIoctlResp, Error>>,
{
    let (req, _stripped_headers, expected) = parse_cloud_ctl_ioctl_arg(arg)?;
    let method = req.method.to_ascii_uppercase();
    if !matches!(method.as_str(), "GET" | "POST" | "DELETE" | "PUT" | "PATCH") {
        return Err(Error::because(Errno::EINVAL, "invalid HTTP method"));
    }
    if !is_allowed_cloud_ctl_path(&req.path) {
        return Err(Error::because(
            Errno::EINVAL,
            "cloud-ctl path must stay under /api/cloud/, /api/volumes/members-keys, or /api/volumes/<vol>/dek-requests",
        ));
    }
    // Pre-mint atomic check: abort with 409 immediately if the cloud account is already signed out
    // or mismatched before minting any service credential.
    let gen_before = {
        let st = state.borrow();
        match verify_cloud_ctl_account_binding(&st, &expected, None, None) {
            Ok(g) => g,
            Err(conflict) => return Ok(conflict),
        }
    };
    let mint_kind = cloud_ctl_mint_kind_for_request(&req.path, req.body.as_ref());
    let rem = match crate::mint_for_service(state, pid, mint_kind).await {
        Ok(rem) => rem,
        Err(err) => {
            if expected.is_constrained() {
                let st = state.borrow();
                if let Err(conflict) =
                    verify_cloud_ctl_account_binding(&st, &expected, Some(gen_before), None)
                {
                    return Ok(conflict);
                }
            }
            return Err(err);
        }
    };
    // Post-mint / pre-dispatch atomic check inside the SAME `State` borrow that resolves
    // `inst_id` right before forwarding upstream (H1-atomic): zero `.await` gap between checking
    // the active `CloudSession` / `cloud_session_gen` / `rem.uid` and starting upstream fetch!
    let inst_id = {
        let st = state.borrow();
        if let Err(conflict) =
            verify_cloud_ctl_account_binding(&st, &expected, Some(gen_before), Some(rem.uid))
        {
            return Ok(conflict);
        }
        st.instance_id.clone()
    };
    forward(inst_id, rem.token, method, req.path, req.body).await
}

impl Kernel {
    /// Open a remote Cloud `/boot` ESP `os-cowfs` volume strictly read-only (`#134` Phase 3).
    /// Supports both Wave E ZK-encrypted private/org ESPs (`expected_public_root = None`) and
    /// `official_public` pinned-root ESPs (`expected_public_root = Some(96-hex SHA-384)`).
    pub(super) async fn open_cloud_esp_ro(
        &self,
        tenant: &str,
        volume_id: &str,
        expected_public_root: Option<&str>,
    ) -> Result<(vfs::MountedFs, u64), Error> {
        if !abi::boot::valid_bls_source_segment(tenant) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("invalid Cloud ESP tenant segment '{tenant}'"),
            ));
        }
        if !abi::auth_v2::valid_id(volume_id) || !abi::boot::valid_bls_source_segment(volume_id) {
            return Err(Error::because(
                Errno::EINVAL,
                format!("invalid Cloud ESP volume_id '{volume_id}'"),
            ));
        }
        let expected_root = match expected_public_root
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            Some(hex_str) => {
                let digest = parse_pinned_root_sha384(hex_str, "expectedPublicRoot")
                    .map_err(|msg| Error::because(Errno::EINVAL, msg))?;
                if digest == cowtree::CasDigest::ZERO {
                    return Err(Error::because(
                        Errno::EINVAL,
                        "expectedPublicRoot cannot be all-zero",
                    ));
                }
                Some(digest)
            }
            None => None,
        };
        let (cs, generation) = {
            let st = self.state.borrow();
            let cs = st
                .cloud_session
                .clone()
                .filter(|cs| !cs.revoked)
                .ok_or_else(|| {
                    Error::because(
                        Errno::ENOTCONN,
                        "Sign in to Cloud before loading a Cloud /boot ESP.",
                    )
                })?;
            (cs, st.cloud_session_gen)
        };
        check_cloud_esp_ro_scope(&cs.scope, volume_id)?;
        if cs.page_token.is_empty() {
            return Err(Error::because(
                Errno::EACCES,
                "Cloud session scope does not permit reading remote volumes.",
            ));
        }
        let mut cred = Cred::root();
        cred.token = Some(cs.page_token.clone());
        let mount_opts = vfs::vblk::CowfsMountOptions {
            subvol: "@".into(),
            ro: true,
            excl: false,
            refresh: false,
            remote: true,
            takeover: false,
            tenant: Some(tenant.to_string()),
            public_unencrypted: expected_root.is_some(),
            ..Default::default()
        };
        let (vblk, devfs, cowfs_ctx) = {
            let rt = self.vfs_rt.borrow();
            (
                Rc::clone(&rt.vblk),
                Rc::clone(&rt.dev_fs),
                Rc::clone(&rt.cowfs_ctx),
            )
        };
        let remote_src = format!("remote:volume:{volume_id}");
        let mounted = crate::remote_volume_bridge::mount_remote_cowfs_pinned_root(
            (&remote_src, None),
            &mount_opts,
            true,
            expected_root,
            (self.state.clone(), None, cred),
            vblk,
            devfs,
            cowfs_ctx.clone(),
        )
        .await
        .map_err(|errno| {
            Error::because(
                errno,
                format!("cannot open Cloud /boot ESP volume '{volume_id}' read-only ({errno:?})"),
            )
        })?;
        if self.state.borrow().cloud_session_gen != generation {
            drop(mounted);
            let _ = crate::remote_volume_bridge::close_mounts(&cowfs_ctx, false).await;
            return Err(Error::because(
                Errno::ESTALE,
                "Cloud session changed while opening Cloud /boot ESP.",
            ));
        }
        Ok((mounted, generation))
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn mount_verified_oci_sysroot(
        &self,
        id: &str,
        subvol: &str,
        read_only: bool,
        cs: &CloudSession,
        pid: Option<u32>,
        expected_uki_cowtree_root_sha384: Option<&str>,
        expected_image_ref: Option<&str>,
        expected_catalog_id: Option<&str>,
        expected_volume_id: Option<&str>,
        expected_tenant: Option<&str>,
    ) -> Result<(vfs::MountedFs, String), Error> {
        if !read_only {
            return Err(Error::because(
                Errno::EROFS,
                "OCI roots require ro until a writable overlay is available",
            ));
        }
        let (instance, generation) = {
            let st = self.state.borrow();
            (st.instance_id.clone(), st.cloud_session_gen)
        };
        let (ctx, meta_map) =
            verified_cloud_context_with_meta(&instance, &cs.page_token, cs.cloud_uid).await?;
        let record = ctx
            .sysroots
            .iter()
            .find(|r| r.id == id && r.backing == abi::sysroot::SysrootBacking::Oci)
            .ok_or_else(|| Error::because(Errno::ENOENT, format!("missing OCI sysroot {id}")))?;
        let cat_meta = meta_map.get(id).cloned().unwrap_or_default();
        if let Some(want_cat) = expected_catalog_id.map(str::trim).filter(|s| !s.is_empty())
            && cat_meta.catalog_id.as_deref() != Some(want_cat)
        {
            return Err(Error::because(
                Errno::EINVAL,
                format!(
                    "caller cloudCatalogId '{want_cat}' conflicts with authoritative sysroot catalog metadata"
                ),
            ));
        }
        if let Some(want_ref) = expected_image_ref.map(str::trim).filter(|s| !s.is_empty())
            && record.image_ref.as_deref() != Some(want_ref)
        {
            return Err(Error::because(
                Errno::EINVAL,
                format!(
                    "caller cloudImageRef '{want_ref}' conflicts with authoritative sysroot image_ref"
                ),
            ));
        }

        // Collect & cross-check authoritative cowtree Merkle head pins (`#134` B2: packaged
        // release `root_template` JSON SHA-384 is validated separately via `ReleaseKernelBinding`
        // and stripped by `resolve_uki_cowtree_root_pin` before reaching here).
        let pinned_root = merge_oci_cowtree_root_pins(
            cat_meta.expected_root_sha384.as_deref(),
            &record.labels,
            expected_uki_cowtree_root_sha384,
        )?;

        if self.state.borrow().cloud_session_gen != generation {
            return Err(Errno::ESTALE.into());
        }

        match select_oci_sysroot_transport(
            record,
            &cat_meta,
            &cs.scope,
            pid.is_none(),
            pinned_root,
            expected_volume_id,
            expected_tenant,
        )? {
            OciSysrootTransport::RemoteCowfs {
                volume_id: vol_id,
                tenant,
                expected_digest,
                public_unencrypted: is_official_public,
            } => {
                let token = if let Some(caller_pid) = pid {
                    let rem = crate::mint_for_service(
                        &self.state,
                        caller_pid,
                        crate::ServiceMintKind::Volumes,
                    )
                    .await?;
                    if !rem.scope.volumes {
                        return Err(Error::because(
                            Errno::EACCES,
                            "service scope does not permit remote volumes",
                        ));
                    }
                    rem.token
                } else {
                    cs.page_token.clone()
                };
                if token.is_empty() {
                    return Err(Error::because(Errno::EACCES, "missing remote volume token"));
                }
                let mut cred = Cred::root();
                cred.token = Some(token);
                let opts = vfs::vblk::CowfsMountOptions {
                    subvol: subvol.into(),
                    ro: true,
                    excl: false,
                    refresh: false,
                    remote: true,
                    takeover: false,
                    tenant: Some(tenant),
                    public_unencrypted: is_official_public,
                    ..Default::default()
                };
                let (vblk, devfs, cowfs_ctx) = {
                    let rt = self.vfs_rt.borrow();
                    (
                        Rc::clone(&rt.vblk),
                        Rc::clone(&rt.dev_fs),
                        Rc::clone(&rt.cowfs_ctx),
                    )
                };
                let remote_src = format!("remote:volume:{vol_id}");
                let mounted = crate::remote_volume_bridge::mount_remote_cowfs_pinned_root(
                    (&remote_src, None),
                    &opts,
                    true,
                    Some(expected_digest),
                    (self.state.clone(), pid, cred),
                    vblk,
                    devfs,
                    cowfs_ctx.clone(),
                )
                .await
                .map_err(Error::from)?;
                if self.state.borrow().cloud_session_gen != generation {
                    drop(mounted);
                    let _ = crate::remote_volume_bridge::close_mounts(&cowfs_ctx, false).await;
                    return Err(Errno::ESTALE.into());
                }
                Ok((mounted, format!("oci-cowfs:{vol_id}")))
            }
            OciSysrootTransport::OciRegistry {
                repo,
                reference,
                tenant,
                expected_digest,
                public_unencrypted,
            } => {
                let source = format!("oci:{repo}@{reference}");
                let opts = vfs::vblk::CowfsMountOptions {
                    subvol: subvol.into(),
                    ro: true,
                    tenant: Some(tenant),
                    public_unencrypted,
                    ..vfs::vblk::CowfsMountOptions::parse(None)?
                };
                let crypto = Some(resolve_oci_registry_mount_crypto(id, public_unencrypted)?);
                let mut cred = Cred::root();
                if pid.is_none() {
                    cred.token = Some(cs.page_token.clone());
                }
                let (vblk, devfs) = {
                    let rt = self.vfs_rt.borrow();
                    (rt.vblk.clone(), rt.dev_fs.clone())
                };
                let mounted = crate::oci_bridge::mount_oci_cowfs_with_options(
                    &source,
                    &opts,
                    expected_digest,
                    crypto,
                    (self.state.clone(), pid, cred),
                    vblk,
                    devfs,
                )
                .await
                .map_err(Error::from)?;
                if self.state.borrow().cloud_session_gen != generation {
                    return Err(Errno::ESTALE.into());
                }
                Ok((mounted, source))
            }
        }
    }

    pub(super) fn boot_cloud_session_is_current(&self, generation: u64) -> bool {
        let st = self.state.borrow();
        st.cloud_session_gen == generation
            && st.cloud_session.as_ref().is_some_and(|cs| {
                !cs.revoked
                    && cs.local_uid == st.account.uid
                    && cs.login_generation == st.account_epoch
            })
    }

    pub(super) async fn cloud_boot_account(
        &self,
        vfs: &Vfs,
        generation: u64,
        ro: bool,
    ) -> Result<LocalAccount, Error> {
        let (cs, instance) = {
            let st = self.state.borrow();
            if st.cloud_session_gen != generation {
                return Err(Errno::ESTALE.into());
            }
            (
                st.cloud_session
                    .clone()
                    .filter(|cs| !cs.revoked)
                    .ok_or(Errno::ENOTCONN)?,
                st.instance_id.clone(),
            )
        };
        let ctx = verified_cloud_context(&instance, &cs.page_token, cs.cloud_uid).await?;
        if !kernel::accounts::valid_account_name(&ctx.username) {
            return Err(Errno::EINVAL.into());
        }
        if !self.boot_cloud_session_is_current(generation) {
            return Err(Errno::ESTALE.into());
        }
        match crate::local_accounts::resolve_user_at(vfs, "/sysroot", &cs.cloud_uid.to_string())
            .await
        {
            Ok(acct) => {
                if acct.uid != cs.cloud_uid || acct.user != ctx.username {
                    return Err(Errno::EACCES.into());
                }
                validate_cloud_home(vfs, &acct.home, acct.uid).await?;
                Ok(acct)
            }
            Err(Errno::ENOENT) => {
                // The name may already belong to a different UID on this sysroot.
                match crate::local_accounts::resolve_user_at(vfs, "/sysroot", &ctx.username).await {
                    Err(Errno::ENOENT) => {}
                    Err(e) => return Err(e.into()),
                    Ok(_) => return Err(Errno::EACCES.into()),
                }
                let home = if cs.cloud_uid == 0 {
                    "/root".into()
                } else {
                    format!("/home/{}", ctx.username)
                };
                validate_cloud_home(vfs, &home, cs.cloud_uid).await?;
                if !self.boot_cloud_session_is_current(generation) {
                    return Err(Errno::ESTALE.into());
                }
                if !ro {
                    let parent = if cs.cloud_uid == 0 {
                        "/sysroot"
                    } else {
                        "/sysroot/home"
                    };
                    ensure_dir_vfs(vfs, parent, 0o755).await?;
                    let flags = abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW;
                    let dir = vfs
                        .openat(INIT, StartAnchor::Root, parent, flags, 0)
                        .await?;
                    let name = home.rsplit('/').next().ok_or(Errno::EINVAL)?;
                    let result: vfs::Result<()> = async {
                        let created = match vfs
                            .mkdirat(INIT, StartAnchor::DirFd(dir), name, 0o750)
                            .await
                        {
                            Ok(entry) => Some(entry.handle),
                            Err(Errno::EEXIST) => None,
                            Err(e) => return Err(e),
                        };
                        let fd = vfs
                            .openat(INIT, StartAnchor::DirFd(dir), name, flags, 0)
                            .await?;
                        let checked = async {
                            if !self.boot_cloud_session_is_current(generation) {
                                return Err(Errno::ESTALE);
                            }
                            if let Some(handle) = created {
                                if vfs.get_file(INIT, fd)?.handle() != &handle {
                                    return Err(Errno::ESTALE);
                                }
                                vfs.fsetattr(
                                    INIT,
                                    fd,
                                    &SetAttr {
                                        uid: Some(cs.cloud_uid),
                                        gid: Some(cs.cloud_gid),
                                        ..Default::default()
                                    },
                                )
                                .await?;
                            } else if vfs.fstat(INIT, fd).await?.uid != cs.cloud_uid {
                                return Err(Errno::EACCES);
                            }
                            Ok(())
                        }
                        .await;
                        checked.and(vfs.close(INIT, fd).await)
                    }
                    .await;
                    result.and(vfs.close(INIT, dir).await)?;
                }
                let mut groups = cs.cloud_groups.clone();
                if !groups.contains(&cs.cloud_gid) {
                    groups.push(cs.cloud_gid);
                }
                Ok(LocalAccount {
                    uid: cs.cloud_uid,
                    gid: cs.cloud_gid,
                    groups,
                    user: ctx.username.clone(),
                    group: ctx.username,
                    home,
                    shell: "/bin/sh".into(),
                    signed_in: true,
                })
            }
            Err(e) => Err(e.into()),
        }
    }

    pub(super) async fn check_committed_sign_in(
        &self,
        generation: u64,
        epoch: u64,
    ) -> Result<(), JsValue> {
        {
            let mut st = self.state.borrow_mut();
            if st.cloud_session_gen != generation {
                // Its replacement already drained this sign-in's token.
                return Err(fail(Errno::ESTALE.into()));
            }
            if st.account_epoch == epoch {
                return Ok(());
            }
            st.cloud_session_gen += 1;
        }
        self.invalidate_cloud_session();
        self.flush_pending_cloud_revocations_internal().await;
        Err(fail(Errno::ESTALE.into()))
    }

    pub(super) fn boot_status_json(&self) -> Value {
        let rt = self.vfs_rt.borrow();
        let st = self.state.borrow();
        let stage1_failure_val = match &rt.stage1_failure {
            Some(f) => {
                let mut v = serde_json::to_value(f).unwrap_or(Value::Null);
                if let (Some(obj), Some(errno)) =
                    (v.as_object_mut(), rt.stage1_failure_errno.as_deref())
                {
                    obj.insert("errno".to_string(), json!(errno));
                }
                v
            }
            None => Value::Null,
        };
        json!({
            "stage": rt.boot_stage,
            "boot_profile": rt.boot_profile,
            "mounted_root": rt.mounted_root,
            "active_boot_entry": rt.active_boot_entry,
            "locked_boot_policy": rt.boot_policy.get(),
            "stage1_failure": stage1_failure_val,
            "esp_mounted": rt.esp_cowfs.is_some() || rt.boot_policy.get().is_some_and(|p| p.source.is_cloud()),
            "recovery": rt.recovery,
            "banners": rt.banners,
            "last_shutdown": rt.last_shutdown,
            "root_fstype": if let Some(ref info) = rt.mounted_root {
                info.fstype.as_str()
            } else if rt.root_cowfs.is_some() {
                "cowfs"
            } else {
                "tmpfs"
            },
            "stage1_reclaimed_entries": rt.stage1_reclaimed_entries,
            "stage1_tmpfs_dropped": rt.stage1_fs_weak.strong_count() == 0,
            "boot_attempt": rt.boot_ctl.boot_state.active_attempt,
            "security_floor": rt.boot_ctl.security_floor_summary(),
            "soft_reboot_count": rt.boot_ctl.soft_reboot_count,
            "factory_reset_pending": rt.boot_ctl.factory_reset_pending,
            "auto_fallback": rt.boot_ctl.last_auto_fallback,
            "account": st.account.to_creds_json(),
        })
    }

    pub(super) fn is_optional_cloud_mount(&self, entry: &vfs::MountEntry) -> bool {
        entry.parent.as_ref().is_some_and(|att| {
            self.optional_cloud_mounts
                .borrow()
                .iter()
                .any(|(backing, target)| {
                    att.mountpoint == *target && backing.ptr_eq(&Rc::downgrade(&entry.slot.backing))
                })
        })
    }

    pub(super) fn track_optional_cloud_mount(&self, ns: &vfs::MountNamespace, id: vfs::MountId) {
        if let Some(entry) = ns.entry(id)
            && let Some(att) = &entry.parent
        {
            let mut mounts = self.optional_cloud_mounts.borrow_mut();
            mounts.retain(|(backing, _)| backing.strong_count() != 0);
            mounts.push((Rc::downgrade(&entry.slot.backing), att.mountpoint.clone()));
        }
    }

    /// Drain every source of local cloud authority before yielding to the host.
    /// Voluntary sign-out / session replacement preserves `cloud_access = true` on unattenuated
    /// processes (e.g. `/usr/bin/settings`) so the user can sign back in without rebooting (`#155`),
    /// while still dropping every remote token and revoking narrowed/mid-refresh holders (`R6-H15`).
    pub(super) fn invalidate_cloud_session(&self) {
        self.unmount_cloud_fs_internal();
        self.detach_all_remote_devices();
        self.invalidate_cloud_credentials_internal(false);
    }

    pub(super) fn invalidate_cloud_credentials_only(&self) {
        self.invalidate_cloud_credentials_internal(true);
    }

    pub(super) fn invalidate_cloud_credentials_internal(&self, revoke_all_holders: bool) {
        {
            let mut st = self.state.borrow_mut();
            let preserve_cloud_access_pids: BTreeSet<u32> = if revoke_all_holders {
                BTreeSet::new()
            } else {
                let old_scope = st.cloud_session.as_ref().map(|cs| cs.scope.clone());
                st.table
                    .all_pids()
                    .into_iter()
                    .filter(|&pid| {
                        !st.explicit_proc_scope_ceilings.contains_key(&pid)
                            && !st.table.is_refresh_pending(pid)
                            && st.table.proc(pid).is_some_and(|p| {
                                p.cred.cloud_access
                                    && p.cred.allowed_remote_scope.is_none()
                                    && p.cred.remote.as_ref().is_none_or(|r| {
                                        st.stripped_control_tokens.contains(&r.token)
                                            || old_scope.as_ref().is_some_and(|s| {
                                                crate::scope_matches_effective(&r.scope, s)
                                            })
                                    })
                            })
                    })
                    .collect()
            };
            let mut tokens = st.table.active_remote_tokens();
            tokens.extend(std::mem::take(&mut st.volume_tokens));
            if let Some(old) = st.cloud_session.take()
                && !old.page_token.is_empty()
            {
                tokens.push(old.page_token);
            }
            st.clear_all_remote_cred_tracking();
            for token in tokens {
                if revoke_all_holders {
                    st.retire_revoked_remote_token(&token);
                } else {
                    st.retire_session_remote_token(&token, &preserve_cloud_access_pids);
                }
                if !st.pending_revocations.contains(&token) {
                    st.pending_revocations.push(token);
                }
            }
        }
        let pids = self.state.borrow().table.all_pids();
        for pid in pids {
            self.sync_vfs_proc_creds(pid);
        }
        self.exports.close_relay();
        self.hangup_all_tuns(Errno::EACCES);
        self.cloud.clear();
        let rt = self.vfs_rt.borrow();
        rt.cloud_mount.clear_cached_state();
        // Mounted namespaces may still reference these drivers. Keep tracking them
        // so subsequent replacements invalidate their caches too.
        for driver in rt.extra_cloud_mounts.values() {
            driver.connector().clear();
            driver.clear_cached_state();
        }
    }

    pub(super) fn cloud_status_json(&self) -> Value {
        let st = self.state.borrow();
        let rt = self.vfs_rt.borrow();
        let cloud_mounted = rt
            .vfs
            .system_namespace()
            .borrow()
            .mounts()
            .values()
            .any(|m| self.is_optional_cloud_mount(m));
        match &st.cloud_session {
            Some(cs) => json!({
                "signed_in": true,
                "cloud_user": cs.cloud_user,
                "cloud_uid": cs.cloud_uid,
                "local_user": st.account.user,
                "local_uid": st.account.uid,
                "scope": cs.scope,
                "cloud_mounted": cloud_mounted,
                "attached_devices": st.attached_devices.keys().cloned().collect::<Vec<_>>(),
                "pending_revocations": st.pending_revocations.len(),
                "pending_detach": st.pending_detach,
                "remote_revoked": st.pending_revocations.is_empty() && !st.pending_detach,
            }),
            None => json!({
                "signed_in": false,
                "cloud_user": Value::Null,
                "cloud_uid": Value::Null,
                "local_user": st.account.user,
                "local_uid": st.account.uid,
                "scope": Value::Null,
                "cloud_mounted": cloud_mounted,
                "attached_devices": st.attached_devices.keys().cloned().collect::<Vec<_>>(),
                "pending_revocations": st.pending_revocations.len(),
                "pending_detach": st.pending_detach,
                "remote_revoked": st.pending_revocations.is_empty() && !st.pending_detach,
            }),
        }
    }

    /// Ensure `/mnt/cloud` (`FsType::Cloud`) is mounted onto `ns` when an active `CloudSession`
    /// with `scope.cloud_fs == true` is present. Safe against concurrent `session_begin` and
    /// `cloud_sign_out` interleavings.
    pub(crate) async fn ensure_cloud_fs_mounted_on(
        &self,
        ns: &Rc<RefCell<vfs::MountNamespace>>,
    ) -> vfs::Result<()> {
        let _guard = self.cloud_mount_lock.lock().await;
        let generation = self.state.borrow().cloud_session_gen;
        let allowed = || {
            self.state.borrow().cloud_session_gen == generation
                && self
                    .state
                    .borrow()
                    .cloud_session
                    .as_ref()
                    .is_some_and(|cs| cs.scope.cloud_fs && !cs.revoked)
        };
        if !allowed() {
            return Err(Errno::ENOTCONN);
        }
        let has_cloud = |target: &Rc<RefCell<vfs::MountNamespace>>| {
            target
                .borrow()
                .mounts()
                .values()
                .any(|m| self.is_optional_cloud_mount(m))
        };
        if has_cloud(ns) {
            return Ok(());
        }
        let (vfs, cloud_mount) = {
            let rt = self.vfs_rt.borrow();
            (rt.vfs.clone(), Rc::clone(&rt.cloud_mount))
        };
        // Phase 2 (#133): implicit default `cloudfs` (`sr:default:default:default` / un-bound
        // `/mnt/cloud`) is retired — require an explicit sysroot claim + generation >= 1.
        if cloud_mount
            .connector()
            .sysroot_id()
            .is_none_or(|s| s == abi::sysroot::DEFAULT_SYSROOT_ID)
            || cloud_mount
                .connector()
                .claim_generation()
                .is_none_or(|g| g == 0)
        {
            return Err(Errno::EINVAL);
        }
        self.with_page_scope(false, ensure_dir_vfs(&vfs, "/mnt/cloud", 0o755))
            .await?;
        if !allowed() {
            return Err(Errno::ENOTCONN);
        }
        if has_cloud(ns) {
            return Ok(());
        }
        let backing = Rc::new(MountBacking::new(
            cloud_mount as Rc<dyn Filesystem>,
            FsType::Cloud,
        ));
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let id = self
            .with_page_scope(
                false,
                vfs.mount_on_namespace(
                    ns,
                    &root_cred,
                    backing,
                    None,
                    "cloud",
                    "/mnt/cloud",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                    None,
                ),
            )
            .await?;
        self.track_optional_cloud_mount(&ns.borrow(), id);
        if !allowed() {
            ns.borrow_mut().detach_subtree(id)?;
            return Err(Errno::ESTALE);
        }
        Ok(())
    }

    /// Mount optional `FsType::Cloud` at `/mnt/cloud` in `system_mnt_ns` and every active session
    /// namespace. Requires an active `CloudSession` with `scope.cloud_fs == true`.
    pub(crate) async fn mount_cloud_fs_internal(&self) -> vfs::Result<()> {
        let allowed = || {
            self.state
                .borrow()
                .cloud_session
                .as_ref()
                .is_some_and(|cs| cs.scope.cloud_fs)
        };
        if !allowed() {
            return Err(Errno::ENOTCONN);
        }
        let sys_ns = self.vfs_rt.borrow().vfs.system_namespace();
        let mut mounted_any = self.ensure_cloud_fs_mounted_on(&sys_ns).await.is_ok();
        // Re-scan session namespaces after awaiting so any `session_begin` that completed
        // concurrently while `sys_ns` was being mounted also receives `/mnt/cloud`.
        for _ in 0..4 {
            if !allowed() {
                break;
            }
            let pending: Vec<Rc<RefCell<vfs::MountNamespace>>> = {
                let rt = self.vfs_rt.borrow();
                let mut list = Vec::new();
                for sess in rt.sessions.values() {
                    let already = sess
                        .mnt_ns
                        .borrow()
                        .mounts()
                        .values()
                        .any(|m| self.is_optional_cloud_mount(m));
                    if !already {
                        list.push(Rc::clone(&sess.mnt_ns));
                    }
                }
                if let Some(guest) = &rt.guest_page {
                    let already = guest
                        .mnt_ns
                        .borrow()
                        .mounts()
                        .values()
                        .any(|m| self.is_optional_cloud_mount(m));
                    if !already {
                        list.push(Rc::clone(&guest.mnt_ns));
                    }
                }
                list
            };
            if pending.is_empty() {
                break;
            }
            let mut progressed = false;
            for ns in pending {
                if !allowed() {
                    break;
                }
                if self.ensure_cloud_fs_mounted_on(&ns).await.is_ok() {
                    mounted_any = true;
                    progressed = true;
                }
            }
            if !progressed {
                break;
            }
        }
        if mounted_any {
            Ok(())
        } else {
            Err(Errno::ENOTCONN)
        }
    }

    /// Lazily unmount `/mnt/cloud` (`MNT_DETACH`) from `system_mnt_ns` and every session namespace.
    pub(crate) fn unmount_cloud_fs_internal(&self) {
        let rt = self.vfs_rt.borrow();
        let mut nss = vec![rt.vfs.system_namespace()];
        for sess in rt.sessions.values() {
            nss.push(Rc::clone(&sess.mnt_ns));
        }
        if let Some(guest) = &rt.guest_page {
            nss.push(Rc::clone(&guest.mnt_ns));
        }
        for ns in nss {
            let ids: Vec<vfs::MountId> = ns
                .borrow()
                .mounts()
                .iter()
                .filter_map(|(&id, m)| (self.is_optional_cloud_mount(m)).then_some(id))
                .collect();
            for id in ids {
                let _ = ns.borrow_mut().detach_subtree(id);
            }
        }
    }
}

#[wasm_bindgen]
impl Kernel {
    /// Return current Cloud / Cluster Sign-In status (ZERO network RPCs).
    pub fn cloud_status(&self) -> String {
        self.cloud_status_json().to_string()
    }

    /// Worker-private credential for the authenticated local login's relay calls.
    pub fn relay_credential(&self, uid: u32) -> Result<String, JsValue> {
        let st = self.state.borrow();
        let cs = st
            .cloud_session
            .as_ref()
            .filter(|cs| {
                st.account.signed_in
                    && st.account.uid == uid
                    && cs.local_uid == uid
                    && cs.login_generation == st.account_epoch
                    && cs.scope.relay
                    && !cs.revoked
            })
            .ok_or_else(|| crate::vfs_engine::map_errno(abi::Errno::EACCES))?;
        Ok(json!({"X-Process-Token": cs.page_token, "X-OS-Instance": st.instance_id}).to_string())
    }

    /// Explicitly attach a Cloud / Cluster service session AFTER `/api/cloud-auth/login` has set
    /// the browser's cloud session cookie.
    /// - NEVER alters local `/etc/passwd`, local `state.account`, or local process UIDs!
    /// - Writes `/run/user/<local_uid>/cloud-creds.json` (`0600`) owned by local UID.
    /// - Mounts optional `FsType::Cloud` at `/mnt/cloud` (if `scope.cloud_fs`).
    /// - Attaches explicitly scoped remote devices (`scope.devices`).
    pub async fn cloud_sign_in(
        &self,
        cloud_user: &str,
        cloud_uid: u32,
        cloud_gid: u32,
        cloud_groups_json: Option<String>,
        scope_json: Option<String>,
    ) -> Result<String, JsValue> {
        let (start_local_uid, local_gid, expected_epoch, expected_gen) = {
            let mut st = self.state.borrow_mut();
            st.cloud_session_gen += 1;
            st.pending_detach = false;
            (
                st.account.uid,
                st.account.gid,
                st.account_epoch,
                st.cloud_session_gen,
            )
        };
        self.invalidate_cloud_session();
        let _transition = self.cloud_transition.lock().await;
        let check_generation = |generation| {
            let st = self.state.borrow();
            st.cloud_session_gen == generation && st.account_epoch == expected_epoch
        };
        self.flush_pending_cloud_revocations_internal().await;
        if !check_generation(expected_gen) {
            return Err(fail(Errno::ESTALE.into()));
        }
        if cloud_user.is_empty() {
            return Err(fail(Error::because(
                Errno::EINVAL,
                "cloud_user is required",
            )));
        }
        let mut cloud_groups: Vec<u32> = match cloud_groups_json.as_deref() {
            Some(s) if !s.is_empty() && s != "null" => serde_json::from_str(s)
                .map_err(|e| fail(Error::because(Errno::EINVAL, e.to_string())))?,
            _ => vec![cloud_gid],
        };
        if !cloud_groups.contains(&cloud_gid) {
            cloud_groups.push(cloud_gid);
        }
        let boot_stage = self.vfs_rt.borrow().boot_stage;
        let scope: RemoteScope = match scope_json.as_deref() {
            Some(s) if !s.is_empty() && s != "null" => serde_json::from_str(s)
                .map_err(|e| fail(Error::because(Errno::EINVAL, e.to_string())))?,
            _ if boot_stage != BootStage::Stage2 => {
                return Err(fail(Error::because(
                    Errno::EINVAL,
                    "Stage 0/1 cloud sign-in requires an explicit non-wildcard boot scope",
                )));
            }
            _ => RemoteScope::full(),
        };
        validate_boot_cloud_scope(boot_stage, &scope).map_err(fail)?;

        self.state.borrow_mut().remote_attached = false;
        let (instance_id, host_proof) = ensure_remote_attached_state(&self.state)
            .await
            .map_err(fail)?;
        if !check_generation(expected_gen) {
            return Err(fail(Errno::ESTALE.into()));
        }
        let resp = service_auth_request(&auth_v2::Request::MintServiceCred(MintServiceCred {
            instance_id,
            host_proof,
            scope: scope.clone(),
            cloud_access: scope.cloud_fs,
            umask: 0o022,
            cgroup: None,
            generation: None,
            sudo: false,
            rbps: None,
            wbps: None,
        }))
        .await
        .map_err(fail)?;
        let issued = match resp {
            auth_v2::Response::Cred(c) => c,
            _ => {
                return Err(fail(Error::because(
                    Errno::EIO,
                    "unexpected service cred reply",
                )));
            }
        };

        let validation = if !check_generation(expected_gen) {
            Err(Errno::ESTALE.into())
        } else if issued.uid != cloud_uid {
            Err(Error::because(Errno::EACCES, "cloud subject mismatch"))
        } else if kernel::proc_table::intersect_remote_scope(&scope, &issued.scope) != issued.scope
            || validate_boot_cloud_scope(boot_stage, &issued.scope).is_err()
        {
            Err(Error::because(
                Errno::EACCES,
                "issued cloud session scope exceeds requested or boot-allowed bounds",
            ))
        } else {
            Ok(())
        };
        if let Err(e) = validation {
            revoke_remote_tokens_state(&self.state, vec![issued.token]).await;
            return Err(fail(e));
        }
        let local_uid = start_local_uid;
        let committed_gen = {
            let mut st = self.state.borrow_mut();
            st.cloud_session_gen += 1;
            st.cloud_session = Some(CloudSession {
                // Display hint only. Root login resolves a POSIX account by the issued UID.
                cloud_user: cloud_user.to_owned(),
                cloud_uid: issued.uid,
                cloud_gid: issued.gid,
                cloud_groups: issued.groups.clone(),
                local_uid,
                login_generation: expected_epoch,
                scope: issued.scope.clone(),
                page_token: issued.token.clone(),
                signed_in_at: now_secs(),
                revoked: false,
            });
            st.cloud_session_gen
        };

        // Write `/run/user/<local_uid>/cloud-creds.json` with mode `0600` (owned by local UID).
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let user_run_dir = format!("/run/user/{local_uid}");
        let _ = ensure_dir_vfs(&vfs, "/run/user", 0o755).await;
        let _ = ensure_dir_vfs(&vfs, &user_run_dir, 0o700).await;
        let _ = vfs
            .setattrat(
                INIT,
                StartAnchor::Root,
                &user_run_dir,
                &SetAttr {
                    uid: Some(local_uid),
                    gid: Some(local_gid),
                    ..SetAttr::default()
                },
                false,
            )
            .await;
        let creds_path = format!("{user_run_dir}/cloud-creds.json");
        let creds_bytes = serde_json::to_vec_pretty(&json!({
            "signed_in": true,
            "cloud_user": cloud_user,
            "cloud_uid": issued.uid,
            "scope": issued.scope,
            "signed_in_at": now_secs(),
        }))
        .unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_file_vfs(&vfs, &creds_path, &creds_bytes, 0o600).await;
        let _ = vfs
            .setattrat(
                INIT,
                StartAnchor::Root,
                &creds_path,
                &SetAttr {
                    uid: Some(local_uid),
                    gid: Some(local_gid),
                    ..SetAttr::default()
                },
                false,
            )
            .await;

        // Mount optional `/mnt/cloud` only once Stage 2 `/` is booted (during Stage 0/1 sign-in,
        // Stage 1 may be about to mount a Cloud sysroot directly as `/`!).
        let in_stage2 = self.vfs_rt.borrow().boot_stage == BootStage::Stage2;
        self.check_committed_sign_in(committed_gen, expected_epoch)
            .await?;
        if in_stage2 && issued.scope.cloud_fs {
            let _ = self.mount_cloud_fs_internal().await;
        }
        // Attach requested remote devices (`archive`, `media`, `snd`).
        for dev in &issued.scope.devices {
            self.check_committed_sign_in(committed_gen, expected_epoch)
                .await?;
            if vfs::devfs::REMOTE_DEVICE_DRIVERS.contains(&dev.as_str()) {
                let _ = self.attach_remote_device(dev, None, "browser").await;
            }
        }

        self.check_committed_sign_in(committed_gen, expected_epoch)
            .await?;
        Ok(self.cloud_status_json().to_string())
    }

    /// Explicitly sign out of Cloud / Cluster:
    /// - Clears local authority IMMEDIATELY (unmounts `/mnt/cloud`, detaches all remote devices,
    ///   drops active tokens from `LocalProcessTable`, removes `/run/user/<uid>/cloud-creds.json`).
    /// - Retains pending remote token revocations and instance detach until acknowledged by the
    ///   server (Codex Finding #27 — never drops pending revocations before network ack!).
    /// - NEVER kills, signals, or logs out any local process or local account!
    pub async fn cloud_sign_out(&self) -> Result<String, JsValue> {
        let is_cloud_root = self
            .vfs_rt
            .borrow()
            .vfs
            .system_namespace()
            .borrow()
            .root_entry()
            .slot
            .backing
            .fstype
            == FsType::Cloud;
        let (local_uid, generation) = {
            let mut st = self.state.borrow_mut();
            st.cloud_session_gen += 1;
            st.pending_detach |= st.remote_attached || st.attachment_lock.try_lock().is_none();
            (st.account.uid, st.cloud_session_gen)
        };
        // Codex M4: Even when root is `FsType::Cloud`, ALWAYS invalidate local cloud session
        // authority, drop active remote tokens, unlink `/run/user/<uid>/cloud-creds.json`, and
        // flush pending revocations BEFORE returning `EBUSY` so a CloudFS root tab can never
        // retain stale/revoked credentials after rotation or logout!
        self.invalidate_cloud_session();
        let _transition = self.cloud_transition.lock().await;
        if self.state.borrow().cloud_session_gen != generation {
            return Err(fail(Errno::ESTALE.into()));
        }
        let vfs = self.vfs_rt.borrow().vfs.clone();
        let _ = vfs
            .unlinkat(
                INIT,
                StartAnchor::Root,
                &format!("/run/user/{local_uid}/cloud-creds.json"),
                false,
            )
            .await;

        let _ = self.flush_pending_cloud_revocations_internal().await;
        if is_cloud_root {
            return Err(fail(Error::because(
                Errno::EBUSY,
                "Switch root or reboot before signing out of a CloudFS root.",
            )));
        }
        Ok(self.cloud_status_json().to_string())
    }

    pub(super) async fn flush_pending_cloud_revocations_internal(&self) -> bool {
        if crate::cloudfs::installed("serviceAuthPost").is_err() {
            let st = self.state.borrow();
            return st.pending_revocations.is_empty() && !st.pending_detach;
        }
        let (instance_id, host_proof, pending_tokens, want_detach, generation, lock) = {
            let st = self.state.borrow();
            (
                st.instance_id.clone(),
                st.host_proof.clone(),
                st.pending_revocations.clone(),
                st.pending_detach,
                st.cloud_session_gen,
                st.attachment_lock.clone(),
            )
        };
        // Let any in-flight `/api/overlay/detach` complete before revoking tokens or detaching instance.
        self.flush_overlay_detaches().await;
        for chunk in pending_tokens.chunks(auth_v2::TOKENS_MAX.max(1)) {
            let ok = service_auth_request(&auth_v2::Request::RevokeTokens(auth_v2::RevokeTokens {
                instance_id: instance_id.clone(),
                host_proof: host_proof.clone(),
                tokens: chunk.to_vec(),
            }))
            .await
            .is_ok();
            if ok {
                let mut st = self.state.borrow_mut();
                for tok in chunk {
                    st.stripped_control_tokens.remove(tok);
                }
                st.pending_revocations.retain(|t| !chunk.contains(t));
            }
        }
        let _guard = lock.lock().await;
        if want_detach
            && self.state.borrow().cloud_session_gen == generation
            && self.state.borrow().pending_detach
        {
            let detach_ok =
                service_auth_request(&auth_v2::Request::DetachInstance(DetachInstance {
                    instance_id,
                    host_proof,
                }))
                .await
                .is_ok();
            if detach_ok && self.state.borrow().cloud_session_gen == generation {
                let mut st = self.state.borrow_mut();
                st.pending_detach = false;
                st.remote_attached = false;
            }
        }
        let st = self.state.borrow();
        st.pending_revocations.is_empty() && !st.pending_detach
    }

    /// Retry any queued remote token revocations and instance detach left over from an offline
    /// or transiently failed `cloud_sign_out` (Codex Finding #27).
    pub async fn flush_pending_cloud_revocations(&self) -> Result<String, JsValue> {
        let _ = self.flush_pending_cloud_revocations_internal().await;
        Ok(self.cloud_status_json().to_string())
    }
}
