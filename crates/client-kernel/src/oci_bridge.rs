//! Browser OCI Distribution v1.1 transport, attenuated `ServiceAuth v2` derivation, and lazy
//! read-only `oci:` `cowfs` snapshot mounter (`docs/architecture/contract.md` §2.15, §6; #81).

use abi::Errno;
use os_oci::OciReference;
use cowfs::oci_snapshot::{OciPullOptions, open_oci_snapshot_cowfs_pinned};
use cowfs::{CowFsConfig, OciClient, OciHttpReply, OciTransport};
use std::{cell::RefCell, rc::Rc};
use vfs::{
    BoxFuture, Cred, Filesystem, MountBacking, MountedFs,
    vblk::{CowfsMountOptions, VblkRegistry},
};
use wasm_bindgen::{JsCast, prelude::*};

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(catch, js_namespace = self, js_name = ociRegistryFetch)]
    async fn fetch_oci(
        method: &str,
        url: &str,
        headers: &JsValue,
        body: &js_sys::Uint8Array,
    ) -> std::result::Result<JsValue, JsValue>;
}

pub(crate) fn oci_registry_request_scope(
    repo: &str,
    write: bool,
) -> vfs::Result<abi::auth_v2::RemoteScope> {
    if !os_oci::valid_repo_name(repo) || repo.contains('*') {
        return Err(Errno::EINVAL);
    }
    Ok(abi::auth_v2::RemoteScope {
        registry_pull: true,
        registry_push: write,
        registry_repos: vec![repo.to_string()],
        ..Default::default()
    })
}

pub(crate) fn oci_registry_grant_matches(
    issued: &abi::auth_v2::RemoteScope,
    repo: &str,
    write: bool,
) -> bool {
    let Ok(requested) = oci_registry_request_scope(repo, write) else {
        return false;
    };
    issued.allows_registry(repo, write)
        && issued.registry_repos.len() == 1
        && issued.registry_repos[0] == repo
        && (write || !issued.registry_push)
        && issued.volume_ids.is_empty()
        && issued.cluster_prefixes.is_empty()
        && issued.cluster_node_id.is_none()
        && requested.attenuate_without_net(issued) == *issued
}

pub(crate) fn normalize_oci_tenant(tenant: Option<&str>) -> vfs::Result<Option<String>> {
    let Some(raw) = tenant.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(None);
    };
    if !abi::boot::valid_bls_source_segment(raw) {
        return Err(Errno::EINVAL);
    }
    Ok(Some(raw.to_string()))
}

pub(crate) fn build_oci_token_auth_headers(
    instance: &str,
    token: &str,
    tenant: Option<&str>,
) -> Vec<(String, String)> {
    let mut headers = vec![
        ("X-OS-Instance".into(), instance.to_string()),
        ("X-Process-Token".into(), token.to_string()),
    ];
    if let Some(tenant) = tenant.map(str::trim).filter(|s| !s.is_empty()) {
        headers.push(("X-OS-Tenant".into(), tenant.to_string()));
    }
    headers
}

pub(crate) fn extract_oci_ioctl_requested_tenant(
    arg: &serde_json::Value,
    is_push: bool,
) -> vfs::Result<Option<&str>> {
    if !is_push {
        return Ok(None);
    }
    match arg.get("tenant") {
        None | Some(serde_json::Value::Null) => Ok(None),
        Some(serde_json::Value::String(s)) => Ok(Some(s.as_str())),
        Some(_) => Err(Errno::EINVAL),
    }
}

pub(crate) fn validate_oci_ioctl_tenant(raw: &str) -> vfs::Result<String> {
    if raw.is_empty() || raw != raw.trim() {
        return Err(Errno::EINVAL);
    }
    let Some(slug) = raw.strip_prefix("org-") else {
        return Err(Errno::EINVAL);
    };
    if let Some(uid_str) = slug.strip_prefix("personal-") {
        if !uid_str
            .parse::<u32>()
            .is_ok_and(|uid| uid.to_string() == uid_str)
        {
            return Err(Errno::EINVAL);
        }
    } else if !abi::sysroot::valid_slug(slug) {
        return Err(Errno::EINVAL);
    }
    if !abi::boot::valid_bls_source_segment(raw) {
        return Err(Errno::EINVAL);
    }
    Ok(raw.to_string())
}

pub(crate) fn resolve_oci_ioctl_tenant(
    requested_tenant: Option<&str>,
    proc_remote_scope: Option<&abi::auth_v2::RemoteScope>,
    proc_scope_cap: Option<&abi::auth_v2::RemoteScope>,
    session_scope: Option<&abi::auth_v2::RemoteScope>,
    cloud_uid: Option<u32>,
) -> vfs::Result<Option<String>> {
    let explicit_tenant = requested_tenant
        .map(validate_oci_ioctl_tenant)
        .transpose()?;
    let mut pinned_org: Option<&str> = None;
    for org in [proc_remote_scope, proc_scope_cap, session_scope]
        .into_iter()
        .flatten()
        .filter_map(|s| s.org_id.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        if let Some(prev) = pinned_org
            && prev != org
        {
            return Err(Errno::EACCES);
        }
        pinned_org = Some(org);
    }
    if let Some(org_id) = pinned_org {
        let slug = org_id
            .strip_prefix("org:")
            .filter(|s| !s.is_empty())
            .ok_or(Errno::EINVAL)?;
        let pinned = validate_oci_ioctl_tenant(&format!("org-{slug}"))?;
        if let Some(asked) = explicit_tenant.as_deref()
            && asked != pinned
        {
            return Err(Errno::EACCES);
        }
        return Ok(Some(pinned));
    }
    if let Some(asked) = explicit_tenant {
        return Ok(Some(asked));
    }
    Ok(cloud_uid.map(|uid| format!("org-personal-{uid}")))
}

/// Browser transport implementing [`OciTransport`] backed by `self.ociRegistryFetch` and an
/// attenuated `ServiceAuth v2` registry credential revoked on drop.
pub(crate) struct BrowserOciTransport {
    token: String,
    instance: String,
    tenant: Option<String>,
    state: Rc<RefCell<crate::State>>,
}

impl BrowserOciTransport {
    pub(crate) async fn derive(
        state: Rc<RefCell<crate::State>>,
        pid: Option<u32>,
        cred: &Cred,
        repo: &str,
        write: bool,
        tenant: Option<String>,
    ) -> vfs::Result<Self> {
        use abi::auth_v2::{DeriveServiceCred, Request, Response};
        let requested_scope = oci_registry_request_scope(repo, write)?;
        let requested_tenant = normalize_oci_tenant(tenant.as_deref())?;
        let (generation, session_gen) = {
            let s = state.borrow();
            (s.account_epoch, s.cloud_session_gen)
        };
        let parent_token = match &cred.token {
            Some(token) => token.clone(),
            None => {
                crate::mint_for_registry(&state, pid.ok_or(Errno::EACCES)?, write)
                    .await
                    .map_err(|e| e.errno)?
                    .token
            }
        };

        let (instance_id, host_proof) = crate::ensure_remote_attached_state(&state)
            .await
            .map_err(|e| e.errno)?;
        let cgroup = pid.and_then(|pid| state.borrow().table.proc(pid).map(|p| p.cgroup.clone()));
        let request = Request::DeriveServiceCred(DeriveServiceCred {
            instance_id: instance_id.clone(),
            host_proof,
            parent_token,
            scope: requested_scope,
            cloud_access: false,
            cgroup,
            umask: None,
            revoke_parent: false,
            rbps: None,
            wbps: None,
            requested_expires: None,
        });
        let Response::Cred(issued) = crate::service_auth_request(&request)
            .await
            .map_err(|e| e.errno)?
        else {
            return Err(Errno::EIO);
        };
        let valid = {
            let s = state.borrow();
            s.remote_attached
                && s.cloud_session_gen == session_gen
                && s.account_epoch == generation
                && !s.pending_detach
                && s.cloud_session
                    .as_ref()
                    .is_some_and(|cs| !cs.revoked && cs.cloud_uid == issued.uid)
                && oci_registry_grant_matches(&issued.scope, repo, write)
        };
        if !valid {
            crate::revoke_remote_tokens_state(&state, vec![issued.token]).await;
            return Err(Errno::EACCES);
        }
        let effective_tenant = match issued.scope.org_id.as_deref() {
            Some(org_id) => {
                let Some(slug) = org_id.strip_prefix("org:").filter(|s| !s.is_empty()) else {
                    crate::revoke_remote_tokens_state(&state, vec![issued.token]).await;
                    return Err(Errno::EACCES);
                };
                let Ok(pinned) = validate_oci_ioctl_tenant(&format!("org-{slug}")) else {
                    crate::revoke_remote_tokens_state(&state, vec![issued.token]).await;
                    return Err(Errno::EACCES);
                };
                if requested_tenant
                    .as_deref()
                    .is_some_and(|asked| asked != pinned)
                {
                    crate::revoke_remote_tokens_state(&state, vec![issued.token]).await;
                    return Err(Errno::EACCES);
                }
                Some(pinned)
            }
            None => requested_tenant,
        };
        state
            .borrow_mut()
            .volume_tokens
            .insert(issued.token.clone());
        Ok(Self {
            token: issued.token,
            instance: instance_id,
            tenant: effective_tenant,
            state,
        })
    }
}

impl Drop for BrowserOciTransport {
    fn drop(&mut self) {
        if self.state.borrow_mut().volume_tokens.remove(&self.token) {
            let state = self.state.clone();
            let token = self.token.clone();
            wasm_bindgen_futures::spawn_local(async move {
                crate::revoke_remote_tokens_state(&state, vec![token]).await;
            });
        }
    }
}

impl OciTransport for BrowserOciTransport {
    fn request<'a>(
        &'a self,
        method: &'a str,
        url: &'a str,
        headers: &'a [(String, String)],
        body: &'a [u8],
    ) -> BoxFuture<'a, OciHttpReply> {
        Box::pin(async move {
            if !self.state.borrow().volume_tokens.contains(&self.token) {
                return Err(Errno::EACCES);
            }
            let fields = js_sys::Object::new();
            let mut has_tenant = false;
            for (k, v) in headers {
                if k.eq_ignore_ascii_case("X-OS-Tenant") {
                    has_tenant = true;
                }
                js_sys::Reflect::set(&fields, &k.as_str().into(), &v.as_str().into())
                    .map_err(|_| Errno::EINVAL)?;
            }
            if !has_tenant
                && let Some(ref tenant) = self.tenant
                && !tenant.is_empty()
            {
                js_sys::Reflect::set(&fields, &"X-OS-Tenant".into(), &tenant.as_str().into())
                    .map_err(|_| Errno::EINVAL)?;
            }
            let reply = fetch_oci(method, url, &fields, &js_sys::Uint8Array::from(body))
                .await
                .map_err(|_| Errno::ENOTCONN)?;
            if !self.state.borrow().volume_tokens.contains(&self.token) {
                return Err(Errno::EACCES);
            }
            let get = |key: &str| js_sys::Reflect::get(&reply, &key.into()).map_err(|_| Errno::EIO);
            let status = get("status")?.as_f64().ok_or(Errno::EIO)? as u16;
            let raw_headers = get("headers")?;
            let mut out_headers = Vec::new();
            if js_sys::Array::is_array(&raw_headers) {
                let arr = js_sys::Array::from(&raw_headers);
                for i in 0..arr.length() {
                    let pair = arr.get(i);
                    if js_sys::Array::is_array(&pair) {
                        let pair_arr = js_sys::Array::from(&pair);
                        if let (Some(k), Some(v)) =
                            (pair_arr.get(0).as_string(), pair_arr.get(1).as_string())
                        {
                            out_headers.push((k, v));
                        }
                    }
                }
            }
            let body = get("body")?
                .dyn_into::<js_sys::Uint8Array>()
                .map_err(|_| Errno::EIO)?
                .to_vec();
            Ok(OciHttpReply {
                status,
                headers: out_headers,
                body,
            })
        })
    }

    fn token_auth_headers(&self) -> Vec<(String, String)> {
        build_oci_token_auth_headers(&self.instance, &self.token, self.tenant.as_deref())
    }
}

/// Mount an `oci:<repo>@sha256:<digest>` or `oci:<repo>:<tag>` `cowfs` snapshot artifact lazily
/// read-only (`WriterModel::Immutable`, zero data packs downloaded at mount).
pub(crate) async fn mount_oci_cowfs(
    source: &str,
    opts: &CowfsMountOptions,
    caller: (Rc<RefCell<crate::State>>, Option<u32>, Cred),
    vblk: Rc<VblkRegistry>,
    devfs: Rc<crate::remote_volume_bridge::BrowserDevFs>,
) -> vfs::Result<MountedFs> {
    mount_oci_cowfs_with_options(source, opts, None, None, caller, vblk, devfs).await
}

/// Mount an `oci:` `cowfs` snapshot artifact lazily read-only with an optional pinned cowtree
/// Merkle root head (`expected_root_digest`) and explicit Wave E `VolumeCryptoContext`
/// (`#134` R2-B3 / R2-H5).
pub(crate) async fn mount_oci_cowfs_with_options(
    source: &str,
    opts: &CowfsMountOptions,
    expected_root_digest: Option<cowtree::CasDigest>,
    crypto: Option<cowtree::VolumeCryptoContext>,
    caller: (Rc<RefCell<crate::State>>, Option<u32>, Cred),
    vblk: Rc<VblkRegistry>,
    devfs: Rc<crate::remote_volume_bridge::BrowserDevFs>,
) -> vfs::Result<MountedFs> {
    if opts.takeover {
        return Err(Errno::EINVAL);
    }
    if expected_root_digest == Some(cowtree::CasDigest::ZERO) {
        return Err(Errno::EACCES);
    }
    let oci_ref = OciReference::parse(source).ok_or(Errno::EINVAL)?;
    let (state, pid, cred) = caller;
    let oci_trust = {
        let instance_id = state.borrow().instance_id.clone();
        crate::oci_trust_for_instance(&instance_id)
    };
    let transport = BrowserOciTransport::derive(
        state,
        pid,
        &cred,
        &oci_ref.repo,
        false,
        opts.tenant.clone(),
    )
    .await?;
    let client = OciClient::new("", Rc::new(transport));
    let allow_public_unencrypted = opts.public_unencrypted && opts.ro;
    let effective_crypto = match crypto {
        Some(ctx) => {
            if allow_public_unencrypted && ctx.is_encrypted() {
                return Err(Errno::EACCES);
            }
            if !allow_public_unencrypted && !ctx.is_encrypted() {
                return Err(Errno::EACCES);
            }
            Some(ctx)
        }
        None if allow_public_unencrypted => Some(cowtree::VolumeCryptoContext::public_unencrypted()),
        None => None,
    };
    let mut cfg = CowFsConfig::remote(Rc::new(crate::cowfs_bridge::now_timespec))
        .with_arena(cowtree::ArenaConfig::fixed_32mib())
        .with_subvol(&opts.subvol);
    if let Some(ref ctx) = effective_crypto {
        cfg = cfg.with_crypto(ctx.clone());
    }
    let fs = Rc::new(
        open_oci_snapshot_cowfs_pinned(
            client,
            &oci_ref.repo,
            &oci_ref.reference,
            cfg,
            oci_trust.trust.as_ref(),
            oci_trust.allow_unsigned_dev,
            OciPullOptions {
                allow_public_unencrypted,
                crypto: effective_crypto,
                ..OciPullOptions::default()
            },
            expected_root_digest,
        )
        .await?,
    );
    if let Some(expected_root) = expected_root_digest
        && fs.current_head().root != expected_root
    {
        let _ = fs.close_clean().await;
        return Err(Errno::EACCES);
    }
    let device: Rc<dyn vfs::vblk::VolumeDevice> =
        Rc::new(cowfs::CowFsVolumeDevice::from_mounted(fs.clone()).with_source(source.to_string()));
    let name = vblk.attach(device.clone());
    if let Err(e) = vblk.register_node(&devfs, &name, 0o440) {
        let _ = vblk.detach(&name);
        let _ = fs.close_clean().await;
        return Err(e);
    }
    let tag = vblk.registered_rdev(&name)?;
    let root = fs.root();
    let fs_for_close = fs.clone();
    let backing = MountBacking::new(fs as Rc<dyn Filesystem>, vfs::FsType::Cowfs)
        .with_ceilings(true, false)
        .with_volume_device(device)
        .with_on_release(move || {
            if vblk.device_for_rdev(&tag).is_ok() {
                let _ = vfs::now_or_never(devfs.unlink(&Cred::root(), &devfs.root(), &name));
                let _ = vblk.detach(&name);
            }
            wasm_bindgen_futures::spawn_local(async move {
                let _ = fs_for_close.close_clean().await;
            });
        });
    Ok(MountedFs {
        backing: Rc::new(backing),
        root,
        root_in_fs: "/".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use abi::auth_v2::RemoteScope;

    #[test]
    fn oci_registry_scope_derivation_rejects_wildcards_and_excess_grants() {
        let req = oci_registry_request_scope("acme/prod/app", false).unwrap();
        assert!(req.registry_pull);
        assert!(!req.registry_push);
        assert_eq!(req.registry_repos, vec!["acme/prod/app".to_string()]);
        assert_eq!(oci_registry_request_scope("", false), Err(Errno::EINVAL));
        assert_eq!(
            oci_registry_request_scope("acme/*", false),
            Err(Errno::EINVAL)
        );

        let mut exact = req.clone();
        exact.org_id = Some("org_1".into());
        assert!(oci_registry_grant_matches(&exact, "acme/prod/app", false));

        // Empty wildcard registry_repos MUST be rejected even though allows_registry() returns true.
        let wildcard = RemoteScope {
            registry_pull: true,
            registry_repos: Vec::new(),
            ..Default::default()
        };
        assert!(wildcard.allows_registry("acme/prod/app", false));
        assert!(!oci_registry_grant_matches(&wildcard, "acme/prod/app", false));

        // Wildcard pattern grant MUST be rejected.
        let glob = RemoteScope {
            registry_pull: true,
            registry_repos: vec!["acme/*".into()],
            ..Default::default()
        };
        assert!(!oci_registry_grant_matches(&glob, "acme/prod/app", false));

        // Push grant when pull-only was requested MUST be rejected.
        let push = RemoteScope {
            registry_pull: true,
            registry_push: true,
            registry_repos: vec!["acme/prod/app".into()],
            ..Default::default()
        };
        assert!(!oci_registry_grant_matches(&push, "acme/prod/app", false));
        assert!(oci_registry_grant_matches(&push, "acme/prod/app", true));

        // Extra capability MUST be rejected.
        let mut extra = req.clone();
        extra.volumes = true;
        assert!(!oci_registry_grant_matches(&extra, "acme/prod/app", false));

        // R4-B1: Stage 0 claim-scoped grant (`org_id` + `sysroot_id`) stays valid.
        let mut claim_pinned = req;
        claim_pinned.org_id = Some("org:acme".into());
        claim_pinned.sysroot_id = Some("sr:acme:default:app".into());
        assert!(oci_registry_grant_matches(
            &claim_pinned,
            "acme/prod/app",
            false
        ));
    }

    #[test]
    fn r4_b1_browser_oci_transport_tenant_headers_and_ioctl_resolution() {
        assert_eq!(
            build_oci_token_auth_headers("inst-1", "tok-1", None),
            vec![
                ("X-OS-Instance".into(), "inst-1".into()),
                ("X-Process-Token".into(), "tok-1".into()),
            ]
        );
        assert_eq!(
            build_oci_token_auth_headers("inst-1", "tok-1", Some("   ")),
            vec![
                ("X-OS-Instance".into(), "inst-1".into()),
                ("X-Process-Token".into(), "tok-1".into()),
            ]
        );
        assert_eq!(
            build_oci_token_auth_headers("inst-1", "tok-1", Some("org-acme")),
            vec![
                ("X-OS-Instance".into(), "inst-1".into()),
                ("X-Process-Token".into(), "tok-1".into()),
                ("X-OS-Tenant".into(), "org-acme".into()),
            ]
        );
        assert_eq!(normalize_oci_tenant(Some("org-personal-0")), Ok(Some("org-personal-0".into())));
        assert_eq!(normalize_oci_tenant(Some("  ")), Ok(None));
        assert_eq!(normalize_oci_tenant(Some("org-bad/tenant")), Err(Errno::EINVAL));
        assert_eq!(normalize_oci_tenant(Some("org-bad\r\nX-Evil: 1")), Err(Errno::EINVAL));

        // Unpinned session defaults browser OCI ioctl uploads to `org-personal-<uid>` when
        // `requested_tenant` is `None`.
        let unpinned = RemoteScope::default();
        assert_eq!(
            resolve_oci_ioctl_tenant(None, None, None, Some(&unpinned), Some(0)),
            Ok(Some("org-personal-0".into()))
        );
        assert_eq!(
            resolve_oci_ioctl_tenant(None, None, None, Some(&unpinned), Some(1001)),
            Ok(Some("org-personal-1001".into()))
        );
        // R5-H19: Explicit target tenant (`org-<slug>` / `org-personal-<uid>`) overrides default
        // when session/process is unpinned, enabling `--scope org` and delegated `official_public`
        // pushes on the verified destination shard.
        assert_eq!(
            resolve_oci_ioctl_tenant(Some("org-acme"), None, None, Some(&unpinned), Some(1001)),
            Ok(Some("org-acme".into()))
        );
        assert_eq!(
            resolve_oci_ioctl_tenant(
                Some("org-personal-0"),
                None,
                None,
                Some(&unpinned),
                Some(1001)
            ),
            Ok(Some("org-personal-0".into()))
        );
        // Org-pinned credential resolves to `org-<slug>` when `requested_tenant` is `None` or matches.
        let org_pinned = RemoteScope {
            org_id: Some("org:acme".into()),
            ..Default::default()
        };
        assert_eq!(
            resolve_oci_ioctl_tenant(None, Some(&org_pinned), None, Some(&unpinned), Some(1001)),
            Ok(Some("org-acme".into()))
        );
        assert_eq!(
            resolve_oci_ioctl_tenant(
                Some("org-acme"),
                Some(&org_pinned),
                None,
                Some(&unpinned),
                Some(1001)
            ),
            Ok(Some("org-acme".into()))
        );
        // R5-H19: Mismatched explicit tenant against a pinned org fails closed with EACCES.
        assert_eq!(
            resolve_oci_ioctl_tenant(
                Some("org-other"),
                Some(&org_pinned),
                None,
                Some(&unpinned),
                Some(1001)
            ),
            Err(Errno::EACCES)
        );
        assert_eq!(
            resolve_oci_ioctl_tenant(
                Some("org-personal-0"),
                None,
                Some(&org_pinned),
                Some(&unpinned),
                Some(1001)
            ),
            Err(Errno::EACCES)
        );
        assert_eq!(
            resolve_oci_ioctl_tenant(
                Some("org-personal-1001"),
                None,
                None,
                Some(&org_pinned),
                Some(1001)
            ),
            Err(Errno::EACCES)
        );
        // R5-H19: Malformed or blank explicit tenant syntax fails closed with EINVAL.
        for bad in [
            "",
            "   ",
            " org-acme",
            "org-acme ",
            "u1001",
            "acme",
            "org-",
            "org-Acme",
            "org--bad",
            "org-bad-",
            "org-bad/tenant",
            "org-bad_tenant",
            "org-personal-",
            "org-personal-abc",
            "org-personal-01",
            "org-personal-+1",
            "org-personal-999999999999",
        ] {
            assert_eq!(
                resolve_oci_ioctl_tenant(Some(bad), None, None, Some(&unpinned), Some(1001)),
                Err(Errno::EINVAL),
                "expected EINVAL for malformed tenant {bad:?}"
            );
        }
        // Conflicting org pins fail closed with EACCES.
        let other_org = RemoteScope {
            org_id: Some("org:other".into()),
            ..Default::default()
        };
        assert_eq!(
            resolve_oci_ioctl_tenant(
                None,
                Some(&org_pinned),
                Some(&other_org),
                Some(&unpinned),
                Some(1001)
            ),
            Err(Errno::EACCES)
        );
        // R5-H19: Explicit JSON `tenant` field extraction on `COWFS_IOC_OCI_PUSH` ioctl payload.
        assert_eq!(
            extract_oci_ioctl_requested_tenant(&serde_json::json!({"reference": "a/b:v1"}), true),
            Ok(None)
        );
        assert_eq!(
            extract_oci_ioctl_requested_tenant(
                &serde_json::json!({"reference": "a/b:v1", "tenant": null}),
                true
            ),
            Ok(None)
        );
        assert_eq!(
            extract_oci_ioctl_requested_tenant(
                &serde_json::json!({"reference": "a/b:v1", "tenant": "org-acme"}),
                true
            ),
            Ok(Some("org-acme"))
        );
        assert_eq!(
            extract_oci_ioctl_requested_tenant(
                &serde_json::json!({"reference": "a/b:v1", "tenant": ""}),
                true
            ),
            Ok(Some(""))
        );
        assert_eq!(
            extract_oci_ioctl_requested_tenant(
                &serde_json::json!({"reference": "a/b:v1", "tenant": 42}),
                true
            ),
            Err(Errno::EINVAL)
        );
        assert_eq!(
            extract_oci_ioctl_requested_tenant(
                &serde_json::json!({"reference": "a/b:v1", "tenant": "org-acme"}),
                false
            ),
            Ok(None)
        );

        // Malformed org_id fails closed with EINVAL.
        let bad_org = RemoteScope {
            org_id: Some("not-an-org".into()),
            ..Default::default()
        };
        assert_eq!(
            resolve_oci_ioctl_tenant(None, None, None, Some(&bad_org), Some(1001)),
            Err(Errno::EINVAL)
        );
    }
}
