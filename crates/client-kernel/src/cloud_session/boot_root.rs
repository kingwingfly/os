use super::cloud_auth::{cloud_api, parse_claim_generation_from_cmdline, verified_cloud_context};
use super::*;
use crate::boot_stage::{
    BOOT_PROFILE_PATH, BootProfile, BootStage, BootWriterMode, COWFSCK_REPORT_PATH,
    MOUNTED_ROOT_INFO_PATH, MountedRootInfo, RecoveryReason, RecoveryState, RootSpec,
};
use crate::cowfs_bridge::{
    BootOpenError, JsCowfsStore, bind_dirty_flush_timer, cowfsck_volume_stores, now_timespec,
    open_for_boot_stores_detailed_pinned,
};
use crate::local_accounts::seed_fresh_cowfs_root;
use crate::release_v2::VerifiedAssetBlobStore;
use crate::vfs_engine::BootVfsOptions;
use crate::{INIT, Kernel, fail, now_secs};
use abi::contract::{fs_magic, mount_flags};
use abi::{Errno, Error, S_IFDIR};
use cowfs::{CowFs, CowFsConfig, CowFsVolumeDevice};
use cowtree::{ArenaConfig, COWFS_FORMAT_VERSION, HeadStore, VolumeId};
use image::{Image, Kind};
use serde_json::json;
use std::collections::HashMap;
use std::rc::Rc;
use vfs::imagefs::ImageFs;
use vfs::memfs::MemFs;
use vfs::{Cred, Filesystem, FsId, FsType, MountBacking, MountFlags, SetAttr, StartAnchor};

impl Kernel {
    pub(super) async fn boot_selected_root(
        &self,
        store: JsValue,
        boot_profile_json: Option<String>,
        opts_json: Option<String>,
        attempt: &mut Stage1BootAttempt,
    ) -> Result<String, JsValue> {
        let mut profile: BootProfile = match boot_profile_json.as_deref() {
            Some(s) if !s.is_empty() && s != "null" => serde_json::from_str(s)
                .map_err(|e| fail(Error::because(Errno::EINVAL, e.to_string())))?,
            _ => BootProfile::default(),
        };
        profile.validate().map_err(|e| fail(Error::from(e)))?;

        let opts: Option<BootVfsOptions> = opts_json
            .as_deref()
            .filter(|s| !s.is_empty() && *s != "null")
            .map(|s| {
                serde_json::from_str(s)
                    .map_err(|e| fail(Error::because(Errno::EINVAL, e.to_string())))
            })
            .transpose()?;
        let security =
            ParsedKernelBootSecurity::from_opts_json(opts_json.as_deref()).map_err(fail)?;

        let js_store = Rc::new(JsCowfsStore { obj: store });
        self.vfs_rt.borrow().cowfs_ctx.borrow_mut().store = Some(Rc::clone(&js_store));
        let vfs = self.vfs_rt.borrow().vfs.clone();

        // Record profile in `/run/os/boot-profile.json` (`0444`).
        let profile_bytes = serde_json::to_vec_pretty(&profile).unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_file_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await;

        let initial_profile = profile.clone();
        let enter_recovery =
            |reason: RecoveryReason, vol: Option<String>, snaps: Vec<String>, msg: String| {
                let mut rt = self.vfs_rt.borrow_mut();
                rt.boot_profile = initial_profile.clone();
                rt.boot_stage = BootStage::Stage1Recovery;
                rt.recovery = Some(RecoveryState {
                    reason,
                    volume_uuid: vol,
                    available_snapshots: snaps,
                    message: msg,
                });
                drop(rt);
                self.boot_status_json().to_string()
            };

        let parsed_root_template: Option<Image> = match opts
            .as_ref()
            .and_then(|o| o.root_template.as_deref())
            .filter(|s| !s.is_empty() && *s != "null")
        {
            Some(raw) => {
                let img = Image::parse(raw.as_bytes()).map_err(|e| {
                    fail(Error::because(
                        Errno::EINVAL,
                        format!("invalid root_template: {e}"),
                    ))
                })?;
                if img.kind != Kind::RootTemplate {
                    return Err(fail(Error::because(
                        Errno::EINVAL,
                        "root_template image kind mismatch",
                    )));
                }
                Some(img)
            }
            None => None,
        };
        let stage1_initramfs: Option<Image> = if opts
            .as_ref()
            .is_some_and(|o| o.execute_stage1_init)
        {
            match opts
                .as_ref()
                .and_then(|o| o.initramfs.as_deref())
                .filter(|s| !s.is_empty() && *s != "null")
            {
                Some(raw) => {
                    security
                        .verify_mounted_initramfs_bytes(raw.as_bytes())
                        .map_err(|_| {
                            fail(Error::because(
                                Errno::EACCES,
                                "initramfs image SHA-384 does not match authenticated release.initramfs",
                            ))
                        })?;
                    let img = Image::parse(raw.as_bytes()).map_err(|e| {
                        fail(Error::because(
                            Errno::EINVAL,
                            format!("invalid initramfs: {e}"),
                        ))
                    })?;
                    if img.kind != Kind::Initramfs {
                        return Err(fail(Error::because(
                            Errno::EINVAL,
                            "initramfs image kind mismatch",
                        )));
                    }
                    Some(img)
                }
                None => None,
            }
        } else {
            None
        };

        let mut mounted_remote = None;
        let mut mounted_root_fs: Option<Rc<dyn Filesystem>> = None;
        let mut mounted_root_fstype = FsType::Cowfs;
        let mut mounted_root_rdonly = false;
        let mut mounted_root_is_cloud = false;
        let mut mounted_root_source = String::new();
        let mut info_opt: Option<MountedRootInfo> = None;
        let mut banners: Vec<String> = Vec::new();

        // Clear any prior Stage 1 failure before starting a fresh boot attempt.
        {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.stage1_failure = None;
            rt.recovery = None;
        }

        let version = abi::boot::boot_version_for_generation(profile.generation.as_deref())
            .map_err(|e| fail(Error::because(Errno::EINVAL, e)))?;

        let default_local_uuid_hint = match &profile.root {
            RootSpec::CowFs { volume_uuid, .. } => volume_uuid.as_deref(),
            _ => None,
        };

        // 0. Open the independent local `/boot` ESP volume (`os-esp-boot-v1`) FIRST before
        //    touching any root `/` volume (#128).
        let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
        // Helper to fail Stage 1 cleanly back into Stage 0 Boot Menu without silently falling back.
        let fail_to_stage0_with_errno = |kind: abi::boot::Stage1FailureKind,
                                         errno: Option<&str>,
                                         message: String,
                                         detail: Option<String>,
                                         root_spec: Option<String>,
                                         entry_id: String| {
            let mut rt = self.vfs_rt.borrow_mut();
            rt.boot_profile = initial_profile.clone();
            rt.boot_stage = BootStage::Stage0Menu;
            rt.stage1_failure = Some(abi::boot::Stage1Failure {
                kind,
                entry_id,
                message,
                root_spec,
                detail,
            });
            rt.stage1_failure_errno = errno.map(str::to_owned);
            drop(rt);
            self.boot_status_json().to_string()
        };
        let fail_to_stage0 = |kind: abi::boot::Stage1FailureKind,
                              message: String,
                              detail: Option<String>,
                              root_spec: Option<String>,
                              entry_id: String| {
            fail_to_stage0_with_errno(kind, None, message, detail, root_spec, entry_id)
        };

        let boot_opts = opts.as_ref();
        let preset = boot_opts.and_then(|o| o.boot_entry_override.as_ref());
        let explicit_entry_id = boot_opts
            .and_then(|o| o.boot_entry.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let requested_label = preset.map(|p| p.id.as_str()).or(explicit_entry_id);
        let custom_cmdline = boot_opts.and_then(|o| o.cmdline_override.as_deref());
        if let Some(p) = preset
            && !abi::boot::valid_bls_entry_id(&p.id)
        {
            return Ok(fail_to_stage0(
                abi::boot::Stage1FailureKind::NotBootable,
                "Invalid Stage 0 boot entry preset identifier.".into(),
                Some(p.id.clone()),
                None,
                p.id.clone(),
            ));
        }
        if let Err(e) = security.verify_before_esp() {
            return Ok(fail_to_stage0(
                abi::boot::Stage1FailureKind::NotBootable,
                format!("Kernel signature verification failed ({e:?})."),
                Some(format!("{e:?}")),
                None,
                requested_label.unwrap_or_default().into(),
            ));
        }
        // Determine authoritative ESP origin (`Local` vs explicit `Cloud { tenant, volume_id }`).
        // Local ESP (`os-esp-boot-v1`) remains primary with ZERO network RPCs offline!
        // Legacy bare `<name>.conf` resolves strictly to `Local`.
        let opt_cloud_esp_tenant = boot_opts
            .and_then(|o| o.cloud_esp_tenant.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let opt_cloud_esp_vol = boot_opts
            .and_then(|o| o.cloud_esp_volume_id.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let opt_cloud_esp_pin = boot_opts
            .and_then(|o| o.cloud_esp_expected_public_root.as_deref())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let requested_esp_source = if let Some(p) = preset {
            if let Err(e) = p.effective_qualified_id() {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    "Invalid Stage 0 boot entry preset source/qualified_id.".into(),
                    Some(e),
                    None,
                    p.id.clone(),
                ));
            }
            p.source.clone()
        } else if let Some(raw_id) = explicit_entry_id {
            match abi::boot::parse_local_or_qualified_bls_id(raw_id) {
                Ok((src, _)) => src,
                Err(e) => {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        "Invalid Stage 0 boot entry identifier.".into(),
                        Some(e),
                        None,
                        raw_id.to_string(),
                    ));
                }
            }
        } else {
            abi::boot::BlsEntrySource::Local
        };
        match (opt_cloud_esp_tenant, opt_cloud_esp_vol) {
            (Some(t), Some(v)) => match &requested_esp_source {
                abi::boot::BlsEntrySource::Cloud { tenant, volume_id }
                    if tenant == t && volume_id == v => {}
                _ => {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        "Conflicting Cloud /boot ESP coordinates in boot options.".into(),
                        Some(format!("opts={t}/{v}, entry={requested_esp_source:?}")),
                        None,
                        requested_label.unwrap_or_default().into(),
                    ));
                }
            },
            (Some(_), None) | (None, Some(_)) => {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    "Incomplete Cloud /boot ESP coordinates in boot options.".into(),
                    Some("both cloudEspTenant and cloudEspVolumeId are required together".into()),
                    None,
                    requested_label.unwrap_or_default().into(),
                ));
            }
            (None, None) => {}
        }

        let (
            state,
            selected_entry,
            kernel_desc,
            attempt_selection,
            discovered_sidecars,
            esp_homed_keys_full,
            esp_publisher_pins,
            esp_publisher_pins_state,
            esp_read_only_flag,
        ) = match &requested_esp_source {
            abi::boot::BlsEntrySource::Local => {
                let (esp_cfg, binder) = bind_dirty_flush_timer(
                    CowFsConfig::local_browser(clock.clone())
                        .with_arena(ArenaConfig::fixed_32mib()),
                );
                let esp = match crate::linux_boot::open_or_create_esp_with_seed(
                    js_store.clone(),
                    js_store.clone(),
                    default_local_uuid_hint,
                    &version,
                    esp_cfg,
                    security.esp_seed_artifacts(),
                )
                .await
                {
                    Ok(esp) => esp,
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::MountFailed,
                            format!("Cannot open /boot ESP ({e:?})."),
                            Some(format!("{}: {e:?}", abi::boot::ESP_VOLUME_ID)),
                            None,
                            requested_label.unwrap_or_default().into(),
                        ));
                    }
                };
                if !esp.read_only {
                    attempt.esp_dirty = Some(binder.attach(&esp.fs));
                }
                let esp_ro = esp.read_only;
                let esp = attempt.esp.insert(esp);
                let state = match crate::linux_boot::read_esp_boot_state(
                    &esp.fs,
                    if preset.is_some() {
                        None
                    } else {
                        explicit_entry_id
                    },
                    preset.is_some() || custom_cmdline.is_some(),
                )
                .await
                {
                    Ok(state) => state,
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            "Cannot select a boot entry from the ESP.".into(),
                            Some(e.to_string()),
                            None,
                            requested_label.unwrap_or_default().into(),
                        ));
                    }
                };
                let primary_entry = match preset {
                    Some(p) => match p.clone().with_source(requested_esp_source.clone()) {
                        Ok(e) => e,
                        Err(msg) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                "Invalid Stage 0 boot entry source qualification.".into(),
                                Some(msg),
                                None,
                                p.id.clone(),
                            ));
                        }
                    },
                    None => state.selected.clone(),
                };
                if !primary_entry.source.is_local() {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        "Refusing non-local BLS entry against local ESP.".into(),
                        Some(format!("source={:?}", primary_entry.source)),
                        None,
                        primary_entry.id.clone(),
                    ));
                }
                let explicit_selection =
                    preset.is_some() || explicit_entry_id.is_some() || state.oneshot_used;
                let (boot_ctl_after, sel_res) = {
                    let mut boot_ctl = std::mem::take(&mut self.vfs_rt.borrow_mut().boot_ctl);
                    crate::boot_ctl::hydrate_boot_ctl_from_esp(
                        &*esp.fs,
                        &mut boot_ctl,
                        security
                            .trust
                            .as_ref()
                            .map(|t| (t, security.trust_raw.as_deref())),
                        now_secs(),
                    )
                    .await;
                    let res = crate::boot_ctl::select_boot_attempt_with_fallback(
                        &*esp.fs,
                        &mut boot_ctl,
                        &primary_entry,
                        &state.entries,
                        &security.policy(),
                        explicit_selection,
                        now_secs(),
                    )
                    .await;
                    (boot_ctl, res)
                };
                let (boot_state_mirror, sec_state_mirror) = (
                    boot_ctl_after.boot_state.clone(),
                    boot_ctl_after.security_state.clone(),
                );
                self.vfs_rt.borrow_mut().boot_ctl = boot_ctl_after;
                crate::boot_ctl::write_esp_boot_state_mirror_best_effort(
                    &esp.fs,
                    esp_ro,
                    &boot_state_mirror,
                )
                .await;
                crate::boot_ctl::write_esp_security_state_mirror_best_effort(
                    &esp.fs,
                    esp_ro,
                    &sec_state_mirror,
                )
                .await;
                let (chosen, kernel_desc, attempt_selection) = match sel_res {
                    Ok(triple) => triple,
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            e.to_string(),
                            Some(format!("{:?}", e.errno)),
                            None,
                            primary_entry.id.clone(),
                        ));
                    }
                };
                let discovered_sidecars =
                    match crate::linux_boot::discover_esp_entry_sidecars_with_bytes_fs(
                        &*esp.fs, &chosen.id,
                    )
                    .await
                    {
                        Ok(s) => s,
                        Err(e) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                format!("Invalid ESP sidecar directory for {} ({e:?}).", chosen.id),
                                Some(format!("{e:?}")),
                                None,
                                chosen.id.clone(),
                            ));
                        }
                    };
                let esp_homed_keys_full =
                    match crate::linux_boot::discover_esp_homed_signer_pins_with_bytes_fs(&*esp.fs)
                        .await
                    {
                        Ok(k) => k,
                        Err(e) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                format!("Invalid ESP /boot/homed-keys ({e:?})."),
                                Some(format!("{e:?}")),
                                None,
                                chosen.id.clone(),
                            ));
                        }
                    };
                let (esp_publisher_pins, esp_publisher_pins_state) =
                    match crate::linux_boot::read_esp_publisher_pins_with_digest_fs(&*esp.fs).await
                    {
                        Ok(p) => p,
                        Err(e) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                format!("Invalid ESP /boot/publisher-pins.json ({e:?})."),
                                Some(format!("{e:?}")),
                                None,
                                chosen.id.clone(),
                            ));
                        }
                    };
                (
                    state,
                    chosen,
                    kernel_desc,
                    attempt_selection,
                    discovered_sidecars,
                    esp_homed_keys_full,
                    esp_publisher_pins,
                    esp_publisher_pins_state,
                    esp_ro,
                )
            }
            abi::boot::BlsEntrySource::Cloud { tenant, volume_id } => {
                // Strictly verify UKI + `<entry>.extra.d/` from THIS exact Cloud ESP volume
                // (never falling back to the local ESP!).
                let (mounted_cloud_esp, _esp_gen) = match self
                    .open_cloud_esp_ro(tenant, volume_id, opt_cloud_esp_pin)
                    .await
                {
                    Ok(pair) => pair,
                    Err(e) => {
                        let kind = match e.errno {
                            Errno::ENOTCONN => abi::boot::Stage1FailureKind::CloudAuthRequired,
                            Errno::EACCES | Errno::EPERM => {
                                abi::boot::Stage1FailureKind::CloudAccessDenied
                            }
                            Errno::ENOENT => abi::boot::Stage1FailureKind::VolumeMissing,
                            _ => abi::boot::Stage1FailureKind::CloudOffline,
                        };
                        return Ok(fail_to_stage0(
                            kind,
                            e.to_string(),
                            Some(format!("cloud:{tenant}/{volume_id}: {:?}", e.errno)),
                            None,
                            requested_label.unwrap_or_default().into(),
                        ));
                    }
                };
                let cloud_esp = attempt.cloud_esp.insert(mounted_cloud_esp);
                let state = match crate::linux_boot::read_esp_boot_state_for_source(
                    &*cloud_esp.backing.fs,
                    requested_esp_source.clone(),
                    volume_id,
                    true,
                    if preset.is_some() {
                        None
                    } else {
                        explicit_entry_id
                    },
                    preset.is_some() || custom_cmdline.is_some(),
                )
                .await
                {
                    Ok(state) => state,
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            format!(
                                "Cannot select a boot entry from Cloud /boot ESP {tenant}/{volume_id}."
                            ),
                            Some(e.to_string()),
                            None,
                            requested_label.unwrap_or_default().into(),
                        ));
                    }
                };
                let primary_entry = match preset {
                    Some(p) => match p.clone().with_source(requested_esp_source.clone()) {
                        Ok(e) => e,
                        Err(msg) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                "Invalid Stage 0 boot entry source qualification.".into(),
                                Some(msg),
                                None,
                                p.id.clone(),
                            ));
                        }
                    },
                    None => state.selected.clone(),
                };
                if primary_entry.source != requested_esp_source {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        "Selected BLS entry source does not match opened Cloud /boot ESP.".into(),
                        Some(format!(
                            "entry={:?}, esp={requested_esp_source:?}",
                            primary_entry.source
                        )),
                        None,
                        primary_entry.qualified_id.clone(),
                    ));
                }
                let explicit_selection =
                    preset.is_some() || explicit_entry_id.is_some() || state.oneshot_used;
                let (boot_ctl_after, sel_res) = {
                    let mut boot_ctl = std::mem::take(&mut self.vfs_rt.borrow_mut().boot_ctl);
                    crate::boot_ctl::hydrate_boot_ctl_from_esp(
                        &*cloud_esp.backing.fs,
                        &mut boot_ctl,
                        security
                            .trust
                            .as_ref()
                            .map(|t| (t, security.trust_raw.as_deref())),
                        now_secs(),
                    )
                    .await;
                    let res = crate::boot_ctl::select_boot_attempt_with_fallback(
                        &*cloud_esp.backing.fs,
                        &mut boot_ctl,
                        &primary_entry,
                        &state.entries,
                        &security.policy(),
                        explicit_selection,
                        now_secs(),
                    )
                    .await;
                    (boot_ctl, res)
                };
                self.vfs_rt.borrow_mut().boot_ctl = boot_ctl_after;
                let (chosen, kernel_desc, attempt_selection) = match sel_res {
                    Ok(triple) => triple,
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            e.to_string(),
                            Some(format!("{:?}", e.errno)),
                            None,
                            primary_entry.qualified_id.clone(),
                        ));
                    }
                };
                let discovered_sidecars =
                    match crate::linux_boot::discover_esp_entry_sidecars_with_bytes_fs(
                        &*cloud_esp.backing.fs,
                        &chosen.id,
                    )
                    .await
                    {
                        Ok(s) => s,
                        Err(e) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                format!(
                                    "Invalid Cloud ESP sidecar directory for {} ({e:?}).",
                                    chosen.qualified_id
                                ),
                                Some(format!("{e:?}")),
                                None,
                                chosen.qualified_id.clone(),
                            ));
                        }
                    };
                let esp_homed_keys_full =
                    match crate::linux_boot::discover_esp_homed_signer_pins_with_bytes_fs(
                        &*cloud_esp.backing.fs,
                    )
                    .await
                    {
                        Ok(k) => k,
                        Err(e) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                format!("Invalid Cloud ESP /boot/homed-keys ({e:?})."),
                                Some(format!("{e:?}")),
                                None,
                                chosen.qualified_id.clone(),
                            ));
                        }
                    };
                let (esp_publisher_pins, esp_publisher_pins_state) =
                    match crate::linux_boot::read_esp_publisher_pins_with_digest_fs(
                        &*cloud_esp.backing.fs,
                    )
                    .await
                    {
                        Ok(p) => p,
                        Err(e) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                format!("Invalid Cloud ESP /boot/publisher-pins.json ({e:?})."),
                                Some(format!("{e:?}")),
                                None,
                                chosen.qualified_id.clone(),
                            ));
                        }
                    };
                (
                    state,
                    chosen,
                    kernel_desc,
                    attempt_selection,
                    discovered_sidecars,
                    esp_homed_keys_full,
                    esp_publisher_pins,
                    esp_publisher_pins_state,
                    true,
                )
            }
        };
        let chosen_bls_entry = &selected_entry;
        let chosen_oneshot_used = requested_esp_source.is_local()
            && preset.is_none()
            && !attempt_selection.fallback_used
            && state.oneshot_used;
        let has_cloud_root_hints = boot_opts.is_some_and(|o| {
            o.cloud_image_ref
                .as_deref()
                .map(str::trim)
                .is_some_and(|s| !s.is_empty())
                || o.cloud_catalog_id
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty())
                || o.cloud_volume_id
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty())
                || o.cloud_tenant
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty())
        });
        let uki_locked = crate::linux_boot::kernel_locks_uki_cmdline(&kernel_desc);
        let mut effective_cmdline = match crate::linux_boot::resolve_boot_cmdline_strict(
            chosen_bls_entry,
            Some(&kernel_desc),
            custom_cmdline,
            has_cloud_root_hints,
        ) {
            Ok(cmd) => cmd,
            Err(e) => {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    format!("Boot entry conflicts with signed UKI command line policy: {e}"),
                    Some(format!("{:?}", e.errno)),
                    None,
                    chosen_bls_entry.id.clone(),
                ));
            }
        };
        let mut parsed_bls_target =
            match abi::boot::parse_root_target_from_cmdline(&effective_cmdline) {
                Ok(target) => target,
                Err(e) => {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        "Invalid boot entry command line.".into(),
                        Some(e),
                        Some(effective_cmdline),
                        chosen_bls_entry.id.clone(),
                    ));
                }
            };
        // R2-H7 (#134): Reflect `profile.root` (`Ephemeral`/`Snapshot`) into `effective_cmdline`
        // strictly BEFORE locking `LockedBootPolicy`, and ONLY when booting a generic non-UKI
        // default local entry (never bypassing a locked `os.wasm.uki` `CowfsLocal` root!).
        let mut explicit_snapshot: Option<(String, String)> = None;
        if !uki_locked
            && preset.is_none()
            && explicit_entry_id.is_none()
            && custom_cmdline.is_none()
            && !chosen_oneshot_used
            && chosen_bls_entry.id == abi::boot::BOOT_DEFAULT_ENTRY_ID
            && matches!(
                parsed_bls_target,
                abi::boot::RootTarget::CowfsLocal {
                    volume_uuid: None,
                    ..
                }
            )
        {
            match &profile.root {
                RootSpec::Ephemeral => {
                    effective_cmdline = format!(
                        "BOOT_IMAGE={} root=tmpfs:ephemeral rw os.usr={} init={}",
                        chosen_bls_entry.kernel_path(),
                        abi::boot::OS_USR_IMAGE_CURRENT,
                        crate::boot_stage::DEFAULT_STAGE2_INIT
                    );
                    parsed_bls_target = abi::boot::RootTarget::Ephemeral;
                }
                RootSpec::Snapshot {
                    volume_uuid,
                    snapshot,
                } => {
                    effective_cmdline = format!(
                        "BOOT_IMAGE={} root=cowfs:UUID={volume_uuid} ro os.usr={} init={}",
                        chosen_bls_entry.kernel_path(),
                        abi::boot::OS_USR_IMAGE_CURRENT,
                        crate::boot_stage::DEFAULT_STAGE2_INIT
                    );
                    parsed_bls_target =
                        match abi::boot::parse_root_target_from_cmdline(&effective_cmdline) {
                            Ok(t) => t,
                            Err(e) => {
                                return Ok(fail_to_stage0(
                                    abi::boot::Stage1FailureKind::NotBootable,
                                    "Invalid snapshot boot profile volume identifier.".into(),
                                    Some(e),
                                    Some(effective_cmdline),
                                    chosen_bls_entry.id.clone(),
                                ));
                            }
                        };
                    explicit_snapshot = Some((volume_uuid.clone(), snapshot.clone()));
                }
                _ => {}
            }
        }
        let init_path = abi::boot::parse_init_from_cmdline(&effective_cmdline);
        // Phase 3 (#134) + Phase 4 (#135): Lock immutable `LockedBootPolicy` (incl. `sysext` /
        // `confext` selectors and `/boot/homed-keys` SHA-384 pins) + `/run/os/boot-policy.json`
        // (`0444`), and stage verified `.extra.d/` bytes into an in-memory RO `tmpfs` (zero TOCTOU!)
        // strictly BEFORE consuming oneshot, mounting `/sysroot`, any `crypttab` prompt, or `/var` unlock!
        let extra_sidecar_entries: Vec<abi::boot::ExtraSidecarEntry> = discovered_sidecars
            .iter()
            .map(|s| s.entry.clone())
            .collect();
        let homed_signer_pins: Vec<abi::boot::ExtraSidecarEntry> = esp_homed_keys_full
            .iter()
            .map(|(pin, _)| pin.clone())
            .collect();
        let locked_policy = match crate::linux_boot::build_locked_boot_policy_with_pins(
            chosen_bls_entry,
            &kernel_desc,
            extra_sidecar_entries,
            homed_signer_pins,
            &effective_cmdline,
        )
        .and_then(|p| {
            p.with_attempt_id(attempt_selection.attempt.attempt_id)
                .map_err(|msg| Error::because(Errno::EINVAL, msg))
        }) {
            Ok(p) => p,
            Err(e) => {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    format!("Invalid Stage 1 boot policy: {e}"),
                    Some(format!("{:?}", e.errno)),
                    Some(effective_cmdline),
                    chosen_bls_entry.id.clone(),
                ));
            }
        };
        let extra_fs = match crate::linux_boot::verify_and_stage_extra_sidecars(
            &locked_policy,
            &discovered_sidecars,
            Box::new(|| {
                let ts = now_timespec();
                (ts.sec, ts.nsec)
            }),
        )
        .await
        {
            Ok(fs) => fs,
            Err(e) => {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    format!("Failed to stage verified ESP .extra.d sidecars: {e}"),
                    Some(format!("{:?}", e.errno)),
                    None,
                    chosen_bls_entry.id.clone(),
                ));
            }
        };
        let lock_res = self
            .vfs_rt
            .borrow_mut()
            .boot_policy
            .lock(locked_policy.clone())
            .map(|_| ());
        if let Err(e) = lock_res {
            return Ok(fail_to_stage0(
                abi::boot::Stage1FailureKind::NotBootable,
                format!("Cannot lock Stage 1 boot policy: {e}"),
                Some(format!("{:?}", e.errno)),
                None,
                chosen_bls_entry.id.clone(),
            ));
        }
        attempt.policy_locked = true;
        if let Err(e) = self
            .with_page_scope(
                false,
                crate::linux_boot::publish_locked_boot_policy_file(&vfs, &locked_policy),
            )
            .await
        {
            return Ok(fail_to_stage0(
                abi::boot::Stage1FailureKind::MountFailed,
                format!("Cannot publish {}: {e}", abi::boot::BOOT_POLICY_PATH),
                Some(format!("{:?}", e.errno)),
                None,
                chosen_bls_entry.id.clone(),
            ));
        }
        {
            let boot_ctl_snap = {
                let rt = self.vfs_rt.borrow();
                crate::boot_ctl::BootCtlState {
                    boot_state: rt.boot_ctl.boot_state.clone(),
                    security_state: rt.boot_ctl.security_state.clone(),
                    boot_state_dirty: false,
                    security_state_dirty: false,
                    soft_reboot_count: rt.boot_ctl.soft_reboot_count,
                    factory_reset_pending: rt.boot_ctl.factory_reset_pending,
                    soft_reboot_plan: None,
                    pending_soft_reboot_event: None,
                    last_auto_fallback: None,
                    committed_trust_raw: None,
                    #[cfg(test)]
                    test_remote_reset_transport: None,
                }
            };
            let _ = self
                .with_page_scope(
                    false,
                    crate::boot_ctl::publish_boot_ctl_runtime_files(&vfs, &boot_ctl_snap),
                )
                .await;
        }
        // Stage 1 `rd.luks.name=<UUID|PARTUUID>=<mapper>` unlock strictly AFTER `LockedBootPolicy`
        // is published to `/run/os/boot-policy.json` (browser parity with native Stage 1).
        if !abi::boot::parse_rd_luks_from_cmdline(&locked_policy.effective_cmdline).is_empty() {
            let (vblk, dm_reg) = {
                let rt = self.vfs_rt.borrow();
                (Rc::clone(&rt.vblk), std::sync::Arc::clone(&rt.dm_reg))
            };
            let esp_dyn: Option<&dyn Filesystem> = attempt
                .esp
                .as_ref()
                .map(|e| &*e.fs as &dyn Filesystem);
            match self
                .with_page_scope(
                    false,
                    crate::linux_boot::unlock_stage1_rd_luks_with_prompter(
                        &vfs,
                        &vblk,
                        &dm_reg,
                        esp_dyn,
                        &locked_policy,
                        crate::linux_boot::browser_crypttab_prompter,
                    ),
                )
                .await
            {
                Ok(names) => attempt.crypt_mappers.extend(names),
                Err(e) => {
                    return Ok(fail_to_stage0_with_errno(
                        abi::boot::Stage1FailureKind::MountFailed,
                        Some(&format!("{:?}", e.errno)),
                        format!("Stage 1 rd.luks unlock failed: {e}"),
                        Some(e.to_string()),
                        Some(effective_cmdline),
                        chosen_bls_entry.id.clone(),
                    ));
                }
            }
        }
        if profile.recovery {
            let vol = match &profile.root {
                RootSpec::CowFs { volume_uuid, .. } => volume_uuid.clone(),
                RootSpec::Snapshot { volume_uuid, .. } => Some(volume_uuid.clone()),
                RootSpec::Ephemeral | RootSpec::CloudOptIn { .. } => None,
            };
            let snaps = match &vol {
                Some(v) => js_store
                    .list_snapshots(&VolumeId(v.clone()))
                    .await
                    .unwrap_or_default()
                    .into_iter()
                    .map(|s| s.name)
                    .collect(),
                None => Vec::new(),
            };
            return Ok(enter_recovery(
                RecoveryReason::Requested,
                vol,
                snaps,
                "Boot profile requested Stage 1 recovery chooser.".into(),
            ));
        }

        if let Some(ref local_esp) = attempt.esp
            && let Err(e) = crate::linux_boot::consume_esp_oneshot(&local_esp.fs, &state).await
        {
            return Ok(fail_to_stage0(
                abi::boot::Stage1FailureKind::MountFailed,
                format!("Cannot commit {} ({e:?}).", abi::boot::BOOT_ONESHOT_PATH),
                Some(format!("{e:?}")),
                None,
                chosen_bls_entry.id.clone(),
            ));
        }
        let boot_uki_cowtree_pin = match parse_uki_cowtree_root_pin_digest(
            kernel_desc.expected_root_sha384.as_deref(),
            kernel_desc.expected_root_kind.as_deref(),
            security
                .binding
                .as_ref()
                .and_then(|b| b.root_template_sha384.as_deref()),
        ) {
            Ok(pin) => pin,
            Err(msg) => {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    msg,
                    Some("EACCES".into()),
                    None,
                    chosen_bls_entry.qualified_id.clone(),
                ));
            }
        };
        let mut target_local_subvol = "@".to_string();
        let mut target_local_ro = false;
        let mut local_spec = RootSpec::CowFs {
            volume_uuid: None,
            writer_mode: BootWriterMode::Exclusive,
        };
        let mut may_provision = false;
        let mut explicit_alt_uuid = false;
        let boot_cloud_gen = self.state.borrow().cloud_session_gen;
        match &parsed_bls_target {
            abi::boot::RootTarget::CowfsLocal {
                volume_uuid,
                subvol,
                read_only,
            } => {
                target_local_subvol = subvol.clone();
                let resolved = match resolve_desktop_cowfs_local_spec(
                    volume_uuid.as_deref(),
                    *read_only,
                    &profile,
                    explicit_snapshot.as_ref(),
                    uki_locked,
                ) {
                    Ok(r) => r,
                    Err(bad_id) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            "Invalid local volume identifier.".into(),
                            Some(bad_id),
                            None,
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                };
                local_spec = resolved.spec;
                target_local_ro = resolved.read_only;
                may_provision = resolved.may_provision;
                explicit_alt_uuid = resolved.explicit_alt_uuid;
            }
            abi::boot::RootTarget::CloudFs {
                org_slug,
                namespace_slug,
                slug,
                read_only,
            } => {
                let sr_id = format!("sr:{org_slug}:{namespace_slug}:{slug}");
                let root_spec_str = format!("cloudfs:{sr_id}");
                if boot_uki_cowtree_pin.is_some() {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        "Signed UKI os.cowfs.root.sha384 head pin cannot be satisfied by a cloudfs root.".into(),
                        Some("EACCES".into()),
                        Some(root_spec_str),
                        chosen_bls_entry.qualified_id.clone(),
                    ));
                }
                let cs = match self
                    .state
                    .borrow()
                    .cloud_session
                    .clone()
                    .filter(|cs| !cs.revoked)
                {
                    Some(cs) => cs,
                    None => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::CloudAuthRequired,
                            format!(
                                "Sign in to Cloud to boot sysroot {org_slug}/{namespace_slug}/{slug}."
                            ),
                            Some("no active Cloud session".into()),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                };
                if !cs.scope.cloud_fs {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudAccessDenied,
                        format!(
                            "Cloud session scope does not permit CloudFS access for {org_slug}/{namespace_slug}/{slug}."
                        ),
                        Some("scope.cloud_fs=false".into()),
                        Some(root_spec_str),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                if sr_id == abi::sysroot::DEFAULT_SYSROOT_ID {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudAccessDenied,
                        "Implicit default CloudFS sysroot sr:default:default:default has been retired; select an explicit storage claim.".into(),
                        Some("default_sysroot_retired".into()),
                        Some(root_spec_str),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                let claim_gen = match parse_claim_generation_from_cmdline(&effective_cmdline) {
                    Ok(Some(g)) => g,
                    Err(reason) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::MountFailed,
                            format!(
                                "Invalid claim_generation pin for CloudFS sysroot {org_slug}/{namespace_slug}/{slug}: {reason}."
                            ),
                            Some(reason),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                    Ok(None) => {
                        let inst_id = self.state.borrow().instance_id.clone();
                        match cloud_api(&inst_id, &cs.page_token, "GET", "/api/cloud/context", None)
                            .await
                        {
                            Ok(reply) if (200..300).contains(&reply.status) => {
                                reply.body["sysroots"]
                                    .as_array()
                                    .and_then(|arr| {
                                        arr.iter().find(|item| {
                                            item["id"].as_str() == Some(sr_id.as_str())
                                        })
                                    })
                                    .and_then(|item| item["claim_generation"].as_u64())
                                    .filter(|&g| g >= 1)
                                    .unwrap_or(0)
                            }
                            _ => 0,
                        }
                    }
                };
                if claim_gen == 0 {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudOffline,
                        format!(
                            "Cannot resolve active claim_generation for CloudFS sysroot {org_slug}/{namespace_slug}/{slug}."
                        ),
                        Some("missing claim_generation >= 1".into()),
                        Some(root_spec_str),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                let mount_key = format!("{sr_id}@{claim_gen}");
                let (driver, was_cached) = {
                    let rt = self.vfs_rt.borrow();
                    if let Some(existing) = rt.extra_cloud_mounts.get(&mount_key) {
                        (Rc::clone(existing), true)
                    } else {
                        (
                            rt.cloud_mount
                                .spawn_sysroot_driver(sr_id.clone(), claim_gen),
                            false,
                        )
                    }
                };
                match self
                    .with_page_scope(false, driver.statfs(&Cred::root()))
                    .await
                {
                    Ok(_) => {}
                    Err(errno) => {
                        let kind = match errno {
                            Errno::EACCES | Errno::EPERM => {
                                abi::boot::Stage1FailureKind::CloudAccessDenied
                            }
                            _ => abi::boot::Stage1FailureKind::CloudOffline,
                        };
                        return Ok(fail_to_stage0(
                            kind,
                            format!(
                                "Cannot reach CloudFS sysroot {org_slug}/{namespace_slug}/{slug} ({errno:?})."
                            ),
                            Some(format!("statfs failed: {errno:?}")),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                }
                let driver = if was_cached {
                    driver
                } else {
                    self.vfs_rt
                        .borrow_mut()
                        .extra_cloud_mounts
                        .entry(mount_key.clone())
                        .or_insert(driver)
                        .clone()
                };
                mounted_root_fs = Some(driver as Rc<dyn Filesystem>);
                mounted_root_fstype = FsType::Cloud;
                mounted_root_rdonly = *read_only || cs.scope.sysroot_ro;
                mounted_root_is_cloud = true;
                mounted_root_source = format!("cloudfs:{sr_id}");
                info_opt = Some(MountedRootInfo {
                    fstype: "cloudfs".into(),
                    volume_uuid: sr_id,
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: false,
                    first_boot_seeded: false,
                    writer_mode: BootWriterMode::Exclusive,
                    mounted_at: now_secs(),
                });
            }
            abi::boot::RootTarget::Oci {
                org_slug,
                namespace_slug,
                slug,
                subvol,
                read_only,
            } => {
                let id = format!("sr:{org_slug}:{namespace_slug}:{slug}");
                let root = format!("oci:{id}");
                let cs = self
                    .state
                    .borrow()
                    .cloud_session
                    .clone()
                    .filter(|cs| !cs.revoked);
                let Some(cs) = cs else {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudAuthRequired,
                        "Sign in to boot an OCI sysroot.".into(),
                        None,
                        Some(root),
                        chosen_bls_entry.id.clone(),
                    ));
                };
                let uki_cowtree_pin = match resolve_uki_cowtree_root_pin(
                    kernel_desc.expected_root_sha384.as_deref(),
                    kernel_desc.expected_root_kind.as_deref(),
                    security
                        .binding
                        .as_ref()
                        .and_then(|b| b.root_template_sha384.as_deref()),
                ) {
                    Ok(pin) => pin,
                    Err(msg) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            msg.into(),
                            Some("EACCES".into()),
                            Some(root),
                            chosen_bls_entry.qualified_id.clone(),
                        ));
                    }
                };
                match self
                    .mount_verified_oci_sysroot(
                        &id,
                        subvol,
                        *read_only,
                        &cs,
                        None,
                        uki_cowtree_pin,
                        boot_opts.and_then(|o| o.cloud_image_ref.as_deref()),
                        boot_opts.and_then(|o| o.cloud_catalog_id.as_deref()),
                        boot_opts.and_then(|o| o.cloud_volume_id.as_deref()),
                        boot_opts.and_then(|o| o.cloud_tenant.as_deref()),
                    )
                    .await
                {
                    Ok((mounted, source)) => {
                        mounted_remote = Some(mounted);
                        mounted_root_source = source;
                    }
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            match e.errno {
                                Errno::EACCES | Errno::EPERM => {
                                    abi::boot::Stage1FailureKind::CloudAccessDenied
                                }
                                Errno::ENOENT => abi::boot::Stage1FailureKind::VolumeMissing,
                                _ => abi::boot::Stage1FailureKind::MountFailed,
                            },
                            e.to_string(),
                            Some(format!("{:?}", e.errno)),
                            Some(root),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                }
                mounted_root_rdonly = true;
                mounted_root_is_cloud = true;
                info_opt = Some(MountedRootInfo {
                    fstype: "oci-cowfs".into(),
                    volume_uuid: id,
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: false,
                    first_boot_seeded: false,
                    writer_mode: BootWriterMode::Exclusive,
                    mounted_at: now_secs(),
                });
            }
            abi::boot::RootTarget::RemoteCowfs {
                org_slug,
                namespace_slug,
                slug,
                subvol,
                read_only,
                public_unencrypted,
            } => {
                let sr_id = format!("sr:{org_slug}:{namespace_slug}:{slug}");
                let root_spec_str = format!("cowfs:{sr_id}");
                let cs = match self
                    .state
                    .borrow()
                    .cloud_session
                    .clone()
                    .filter(|cs| !cs.revoked)
                {
                    Some(cs) => cs,
                    None => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::CloudAuthRequired,
                            format!(
                                "Sign in to Cloud to boot remote volume sysroot {org_slug}/{namespace_slug}/{slug}."
                            ),
                            Some("no active Cloud session".into()),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                };
                if !cs.scope.volumes || cs.page_token.is_empty() {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudAccessDenied,
                        format!(
                            "Cloud session scope does not permit remote volume boot for {org_slug}/{namespace_slug}/{slug}."
                        ),
                        Some("scope.volumes=false".into()),
                        Some(root_spec_str),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                let (vol_id, tenant) = match resolve_canonical_remote_cowfs_coords(
                    org_slug,
                    namespace_slug,
                    slug,
                    opts.as_ref().and_then(|o| o.cloud_volume_id.as_deref()),
                    opts.as_ref().and_then(|o| o.cloud_tenant.as_deref()),
                ) {
                    Ok(pair) => pair,
                    Err(detail) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::MountFailed,
                            format!(
                                "Conflicting caller metadata for remote volume sysroot {org_slug}/{namespace_slug}/{slug}."
                            ),
                            Some(detail),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                };
                let mount_ro =
                    *read_only || cs.scope.sysroot_ro || cs.scope.is_volume_read_only(&vol_id);
                if *public_unencrypted && !mount_ro {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudAccessDenied,
                        format!(
                            "Remote sysroot {org_slug}/{namespace_slug}/{slug} cannot mount public_unencrypted read-write."
                        ),
                        Some("rootflags=public_unencrypted requires read-only (ro)".into()),
                        Some(root_spec_str),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                if cs.scope.volume_ids.is_empty() || !cs.scope.allows_volume(&vol_id, !mount_ro) {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::CloudAccessDenied,
                        format!(
                            "Cloud session scope must explicitly authorize remote volume '{vol_id}' without wildcards."
                        ),
                        Some(format!(
                            "volume_ids={:?}, mount_ro={mount_ro}",
                            cs.scope.volume_ids
                        )),
                        Some(root_spec_str),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                let mut cred = Cred::root();
                cred.token = Some(cs.page_token.clone());
                let mount_opts = vfs::vblk::CowfsMountOptions {
                    subvol: subvol.clone(),
                    ro: mount_ro,
                    excl: false,
                    refresh: false,
                    remote: true,
                    takeover: false,
                    tenant: Some(tenant.clone()),
                    public_unencrypted: *public_unencrypted,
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
                let expected_public_root = if *public_unencrypted {
                    let (instance, generation) = {
                        let st = self.state.borrow();
                        (st.instance_id.clone(), st.cloud_session_gen)
                    };
                    let ctx = match verified_cloud_context(&instance, &cs.page_token, cs.cloud_uid)
                        .await
                    {
                        Ok(ctx) => ctx,
                        Err(e) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::CloudAccessDenied,
                                format!(
                                    "Cannot verify catalog metadata for public_unencrypted sysroot {org_slug}/{namespace_slug}/{slug}."
                                ),
                                Some(e.to_string()),
                                Some(root_spec_str),
                                chosen_bls_entry.id.clone(),
                            ));
                        }
                    };
                    if self.state.borrow().cloud_session_gen != generation {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::CloudAccessDenied,
                            format!(
                                "Cloud session changed while verifying public_unencrypted sysroot {org_slug}/{namespace_slug}/{slug}."
                            ),
                            Some("cloud_session_gen mismatch".into()),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                    let Some(record) = ctx.sysroots.iter().find(|r| {
                        r.id == sr_id && r.backing == abi::sysroot::SysrootBacking::Cowfs
                    }) else {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::CloudAccessDenied,
                            format!(
                                "Unregistered public_unencrypted remote sysroot {org_slug}/{namespace_slug}/{slug} rejected."
                            ),
                            Some(format!("missing registered cowfs sysroot '{sr_id}'")),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    };
                    match resolve_public_unencrypted_sysroot_pinned_root(
                        &effective_cmdline,
                        record,
                        &vol_id,
                        &tenant,
                    ) {
                        Ok(digest) => Some(digest),
                        Err(detail) => {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::CloudAccessDenied,
                                format!(
                                    "Public unencrypted remote sysroot {org_slug}/{namespace_slug}/{slug} requires a verified pinned root digest."
                                ),
                                Some(detail),
                                Some(root_spec_str),
                                chosen_bls_entry.id.clone(),
                            ));
                        }
                    }
                } else {
                    None
                };
                let expected_remote_root = match merge_remote_cowfs_root_pin(
                    expected_public_root,
                    boot_uki_cowtree_pin,
                ) {
                    Ok(pin) => pin,
                    Err(detail) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::CloudAccessDenied,
                            format!(
                                "Remote sysroot {org_slug}/{namespace_slug}/{slug} pinned root conflicts with signed UKI os.cowfs.root.sha384."
                            ),
                            Some(detail),
                            Some(root_spec_str),
                            chosen_bls_entry.qualified_id.clone(),
                        ));
                    }
                };
                let remote_src = format!("remote:volume:{vol_id}");
                match crate::remote_volume_bridge::mount_remote_cowfs_pinned_root(
                    (&remote_src, None),
                    &mount_opts,
                    mount_ro,
                    expected_remote_root,
                    (self.state.clone(), None, cred),
                    vblk,
                    devfs,
                    cowfs_ctx,
                )
                .await
                {
                    Ok(mounted) => {
                        mounted_remote = Some(mounted);
                        mounted_root_fstype = FsType::Cowfs;
                        mounted_root_rdonly = mount_ro;
                        mounted_root_is_cloud = true;
                        mounted_root_source = format!("remote-cowfs:{sr_id}");
                        info_opt = Some(MountedRootInfo {
                            fstype: "remote-cowfs".into(),
                            volume_uuid: sr_id,
                            forked_from: None,
                            base_epoch: 0,
                            ephemeral_if_unmodified: false,
                            first_boot_seeded: false,
                            writer_mode: BootWriterMode::Exclusive,
                            mounted_at: now_secs(),
                        });
                    }
                    Err(errno) => {
                        let (kind, msg) = match errno {
                            Errno::ENOENT => (
                                abi::boot::Stage1FailureKind::VolumeMissing,
                                format!(
                                    "Remote sysroot volume {org_slug}/{namespace_slug}/{slug} has not been formatted yet (ENOENT). Boot locally, sign in with Volumes enabled, and run Make Bootable (sysrootctl bootstrap) first."
                                ),
                            ),
                            Errno::EBUSY => (
                                abi::boot::Stage1FailureKind::MountFailed,
                                format!(
                                    "Remote sysroot volume {org_slug}/{namespace_slug}/{slug} is locked by an active writer lease (EBUSY). If you refreshed without unmounting, wait up to 60s for the previous lease to expire and retry, or boot Read-only (ro)."
                                ),
                            ),
                            Errno::EACCES | Errno::EPERM => (
                                abi::boot::Stage1FailureKind::CloudAccessDenied,
                                format!(
                                    "Access denied mounting remote sysroot volume {org_slug}/{namespace_slug}/{slug} ({errno:?})."
                                ),
                            ),
                            _ => (
                                abi::boot::Stage1FailureKind::CloudOffline,
                                format!(
                                    "Cannot mount remote sysroot volume {org_slug}/{namespace_slug}/{slug} ({errno:?})."
                                ),
                            ),
                        };
                        return Ok(fail_to_stage0(
                            kind,
                            msg,
                            Some(format!("mount_remote_cowfs failed: {errno:?}")),
                            Some(root_spec_str),
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                }
            }
            abi::boot::RootTarget::Ephemeral => {
                if let Err(err) = check_ephemeral_root_against_uki_pin(boot_uki_cowtree_pin) {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        err.to_string(),
                        Some("EACCES".into()),
                        Some("tmpfs:ephemeral".into()),
                        chosen_bls_entry.qualified_id.clone(),
                    ));
                }
                let eph_fs = Rc::new(MemFs::new(
                    FsId("tmpfs:ephemeral-root".to_string()),
                    4,
                    0,
                    0,
                    0o755,
                    Box::new(|| {
                        let ts = now_timespec();
                        (ts.sec, ts.nsec)
                    }),
                ));
                if let Err(e) =
                    populate_ephemeral_memfs(&eph_fs, parsed_root_template.as_ref()).await
                {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::MountFailed,
                        format!("Failed to populate ephemeral root ({e:?})."),
                        None,
                        Some("tmpfs:ephemeral".into()),
                        chosen_bls_entry.id.clone(),
                    ));
                }
                mounted_root_fs = Some(eph_fs as Rc<dyn Filesystem>);
                mounted_root_fstype = FsType::TmpFs;
                mounted_root_rdonly = true;
                mounted_root_source = "tmpfs:ephemeral".into();
                info_opt = Some(MountedRootInfo {
                    fstype: "tmpfs".into(),
                    volume_uuid: "ephemeral".into(),
                    forked_from: None,
                    base_epoch: 0,
                    ephemeral_if_unmodified: true,
                    first_boot_seeded: true,
                    writer_mode: BootWriterMode::ForkOnBusy,
                    mounted_at: now_secs(),
                });
            }
        }

        if mounted_root_fs.is_none() && mounted_remote.is_none() {
            match local_spec {
                RootSpec::CloudOptIn { .. } => {
                    return Ok(enter_recovery(
                    RecoveryReason::IoError {
                        errno: "EOPNOTSUPP".into(),
                        detail: "Standalone boot requires a local CowFs, Snapshot, or Ephemeral root".into(),
                    },
                    None,
                    Vec::new(),
                    "Standalone offline boot requires a local os-cowfs, snapshot, or ephemeral root.".into(),
                ));
                }
                RootSpec::Ephemeral => {
                    if let Err(err) = check_ephemeral_root_against_uki_pin(boot_uki_cowtree_pin) {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            err.to_string(),
                            Some("EACCES".into()),
                            Some("tmpfs:ephemeral".into()),
                            chosen_bls_entry.qualified_id.clone(),
                        ));
                    }
                    let eph_fs = Rc::new(MemFs::new(
                        FsId("tmpfs:ephemeral-root".to_string()),
                        4,
                        0,
                        0,
                        0o755,
                        Box::new(|| {
                            let ts = now_timespec();
                            (ts.sec, ts.nsec)
                        }),
                    ));
                    if let Err(e) =
                        populate_ephemeral_memfs(&eph_fs, parsed_root_template.as_ref()).await
                    {
                        return Ok(enter_recovery(
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("failed to populate ephemeral root: {e:?}"),
                            },
                            None,
                            Vec::new(),
                            format!("Failed to populate ephemeral root ({e:?})."),
                        ));
                    }
                    mounted_root_fs = Some(eph_fs as Rc<dyn Filesystem>);
                    mounted_root_fstype = FsType::TmpFs;
                    mounted_root_rdonly = true;
                    mounted_root_source = "tmpfs:ephemeral".into();
                    info_opt = Some(MountedRootInfo {
                        fstype: "tmpfs".into(),
                        volume_uuid: "ephemeral".into(),
                        forked_from: None,
                        base_epoch: 0,
                        ephemeral_if_unmodified: true,
                        first_boot_seeded: true,
                        writer_mode: BootWriterMode::ForkOnBusy,
                        mounted_at: now_secs(),
                    });
                }
                RootSpec::Snapshot {
                    volume_uuid,
                    snapshot,
                } => {
                    match js_store.format_version().await {
                        Ok(Some(ver)) if ver != COWFS_FORMAT_VERSION => {
                            return Ok(enter_recovery(
                                RecoveryReason::IncompatibleFormat {
                                    found_version: Some(ver),
                                    expected_version: COWFS_FORMAT_VERSION,
                                },
                                Some(volume_uuid),
                                Vec::new(),
                                format!(
                                    "Refusing to mount incompatible os-cowfs format version {ver} (expected {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                                ),
                            ));
                        }
                        Ok(_) => {}
                        Err(Errno::EPROTONOSUPPORT) => {
                            return Ok(enter_recovery(
                                RecoveryReason::IncompatibleFormat {
                                    found_version: None,
                                    expected_version: COWFS_FORMAT_VERSION,
                                },
                                Some(volume_uuid),
                                Vec::new(),
                                format!(
                                    "Refusing to mount incompatible os-cowfs store (expected version {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                                ),
                            ));
                        }
                        Err(e) => {
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("format version probe failed: {e:?}"),
                                },
                                Some(volume_uuid),
                                Vec::new(),
                                format!("Failed to probe os-cowfs format version ({e:?})."),
                            ));
                        }
                    }
                    let vol_id = VolumeId(volume_uuid.clone());
                    let snap_rec = match js_store.get_snapshot(&vol_id, &snapshot).await {
                        Ok(s) => s,
                        Err(e) => {
                            let snaps = js_store
                                .list_snapshots(&vol_id)
                                .await
                                .unwrap_or_default()
                                .into_iter()
                                .map(|s| s.name)
                                .collect();
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("snapshot {snapshot:?} unavailable: {e:?}"),
                                },
                                Some(volume_uuid),
                                snaps,
                                format!("Snapshot {snapshot:?} could not be opened ({e:?})."),
                            ));
                        }
                    };
                    let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
                    let cfg = CowFsConfig::local_browser(Rc::clone(&clock))
                        .with_arena(ArenaConfig::fixed_32mib());
                    let snap_fs = match CowFs::open(
                        Rc::clone(&js_store),
                        Rc::clone(&js_store),
                        vol_id.clone(),
                        cowfs::CowFsOpenMode::Snapshot(snapshot.clone()),
                        cfg,
                    )
                    .await
                    {
                        Ok(fs) => Rc::new(fs),
                        Err(e) => {
                            return Ok(enter_recovery(
                                RecoveryReason::CorruptVolume {
                                    detail: format!("snapshot {snapshot:?} failed open: {e:?}"),
                                    snapshots: vec![snapshot.clone()],
                                },
                                Some(volume_uuid),
                                vec![snapshot],
                                format!("Snapshot failed open/verification ({e:?})."),
                            ));
                        }
                    };
                    if let Err(e) = verify_opened_cowfs_head_pin(
                        &snap_fs.current_head().root,
                        boot_uki_cowtree_pin,
                    ) {
                        let _ = snap_fs.close_clean().await;
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            e.to_string(),
                            Some("EACCES".into()),
                            Some(format!("snapshot:{volume_uuid}@{snapshot}")),
                            chosen_bls_entry.qualified_id.clone(),
                        ));
                    }
                    // R2-B4: NEVER authorize `AmutableLegacyEtcResetRequired` when booting a
                    // snapshot — resetting `volume_uuid` would delete the healthy live parent root!
                    if let Err(layout_err) =
                        crate::cowfs_bridge::verify_amutable_root_layout(&snap_fs).await
                    {
                        let _ = snap_fs.close_clean().await;
                        return match layout_err {
                            crate::cowfs_bridge::AmutableRootLayoutError::LegacyLayout(
                                found_layout,
                            ) => Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                format!(
                                    "Snapshot '{snapshot}' of volume '{volume_uuid}' is incompatible with strict read-only layout ('{}'; found {:?}); select another snapshot or live root.",
                                    abi::volume::AMUTABLE_LAYOUT_V1,
                                    found_layout
                                ),
                                Some("EINVAL".into()),
                                Some(format!("snapshot:{volume_uuid}@{snapshot}")),
                                chosen_bls_entry.qualified_id.clone(),
                            )),
                            crate::cowfs_bridge::AmutableRootLayoutError::IoError {
                                errno,
                                detail,
                            } => Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{errno:?}"),
                                    detail: detail.clone(),
                                },
                                Some(volume_uuid),
                                vec![snapshot],
                                format!("Failed to verify snapshot layout: {detail}"),
                            )),
                        };
                    }
                    {
                        let (vblk, dev_fs, cowfs_ctx) = {
                            let rt = self.vfs_rt.borrow();
                            (
                                Rc::clone(&rt.vblk),
                                Rc::clone(&rt.dev_fs),
                                Rc::clone(&rt.cowfs_ctx),
                            )
                        };
                        cowfs_ctx.borrow_mut().store = Some(Rc::clone(&js_store));
                        let _ = vblk.detach("vd0");
                        let _ = vblk.attach_named(
                            "vd0",
                            Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&snap_fs))),
                        );
                        let _ = vblk.register_node(&dev_fs, "vd0", 0o660);
                        if vblk.get("vd1").is_none() {
                            let _ = vblk.attach_named(
                                "vd1",
                                Rc::new(CowFsVolumeDevice::unmounted(
                                    VolumeId("scratch-vd1".to_string()),
                                    Rc::clone(&js_store),
                                    Rc::clone(&js_store),
                                    abi::contract::WriterModel::Local,
                                    abi::contract::Durability::TreeCommit,
                                    Rc::new(now_timespec),
                                )),
                            );
                            let _ = vblk.register_node(&dev_fs, "vd1", 0o660);
                        }
                    }
                    mounted_root_fs = Some(Rc::clone(&snap_fs) as Rc<dyn Filesystem>);
                    attempt.root = Some(snap_fs);
                    mounted_root_fstype = FsType::Cowfs;
                    mounted_root_rdonly = true;
                    mounted_root_source = format!("snapshot:{volume_uuid}@{snapshot}");
                    info_opt = Some(MountedRootInfo {
                        fstype: "cowfs-snapshot".into(),
                        volume_uuid: format!("{volume_uuid}@{snapshot}"),
                        forked_from: None,
                        base_epoch: snap_rec.epoch,
                        ephemeral_if_unmodified: false,
                        first_boot_seeded: false,
                        writer_mode: BootWriterMode::Exclusive,
                        mounted_at: now_secs(),
                    });
                }
                RootSpec::CowFs { volume_uuid, .. }
                    if !abi::boot::parse_rd_luks_from_cmdline(&locked_policy.effective_cmdline)
                        .is_empty() =>
                {
                    let prepared = attempt
                        .prepare_dm_root(
                            self,
                            &locked_policy,
                            volume_uuid.as_deref(),
                            boot_uki_cowtree_pin,
                        )
                        .await;
                    match prepared {
                        Ok((fs, source, mounted, _)) => {
                            mounted_root_fs = Some(fs);
                            mounted_root_source = source;
                            mounted_root_rdonly = true;
                            info_opt = Some(mounted);
                            profile.pending_provision = false;
                        }
                        Err(e) => {
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{:?}", e.errno),
                                    detail: e.to_string(),
                                },
                                volume_uuid,
                                Vec::new(),
                                format!("Encrypted root acquisition failed: {e}"),
                            ));
                        }
                    }
                }
                RootSpec::CowFs {
                    volume_uuid,
                    writer_mode,
                } => {
                    // 1. Format version check FIRST — NEVER silently wipe or reformat user data!
                    match js_store.format_version().await {
                        Ok(Some(ver)) if ver != COWFS_FORMAT_VERSION => {
                            return Ok(enter_recovery(
                                RecoveryReason::IncompatibleFormat {
                                    found_version: Some(ver),
                                    expected_version: COWFS_FORMAT_VERSION,
                                },
                                volume_uuid,
                                Vec::new(),
                                format!(
                                    "Refusing to mount or reformat incompatible os-cowfs format version {ver} (expected {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                                ),
                            ));
                        }
                        Ok(_) => {}
                        Err(Errno::EPROTONOSUPPORT) => {
                            return Ok(enter_recovery(
                                RecoveryReason::IncompatibleFormat {
                                    found_version: None,
                                    expected_version: COWFS_FORMAT_VERSION,
                                },
                                volume_uuid,
                                Vec::new(),
                                format!(
                                    "Refusing to mount or reformat incompatible os-cowfs store (expected version {COWFS_FORMAT_VERSION}): EPROTONOSUPPORT."
                                ),
                            ));
                        }
                        Err(e) => {
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("format version probe failed: {e:?}"),
                                },
                                volume_uuid,
                                Vec::new(),
                                format!("Failed to probe os-cowfs format version ({e:?})."),
                            ));
                        }
                    }

                    // 2. Provision or open `os-cowfs` root volume (`ForkOnBusy` default):
                    //    - Codex #13: acquires writer/fork FIRST and verifies THAT EXACT live head!
                    //    - Codex #14: binds the 5-second dirty commit deadline timer via `on_dirty`.
                    //    - Codex #7: when a verified Release v2 `RootTemplate` is supplied, seeds
                    //      strictly from it; otherwise on fresh dev boot only, seeds built-in defaults.
                    let _ = target_local_ro;
                    let open_backing_ro = locked_policy.volatile_mode;
                    let clock: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(now_timespec);
                    let config = CowFsConfig::local_browser(clock.clone())
                        .with_arena(ArenaConfig::fixed_32mib())
                        .with_subvol(&target_local_subvol);
                    let (config, dirty_binder) = if open_backing_ro {
                        (config, None)
                    } else {
                        let (cfg, binder) = bind_dirty_flush_timer(config);
                        (cfg, Some(binder))
                    };
                    let mut opened = if let Some(ref existing_uuid) = volume_uuid {
                        match open_for_boot_stores_detailed_pinned(
                            Rc::clone(&js_store),
                            Rc::clone(&js_store),
                            Some(existing_uuid.clone()),
                            writer_mode.to_cowtree_mode(),
                            open_backing_ro,
                            may_provision,
                            parsed_root_template.as_ref(),
                            parsed_root_template
                                .as_ref()
                                .map(|_| &VerifiedAssetBlobStore),
                            config.clone(),
                            boot_uki_cowtree_pin,
                            || Ok(existing_uuid.clone()),
                        )
                        .await
                        {
                            Ok(res) => res,
                            Err(BootOpenError::HeadPinMismatch {
                                volume,
                                expected,
                                actual,
                            }) => {
                                return Ok(fail_to_stage0(
                                    abi::boot::Stage1FailureKind::NotBootable,
                                    format!(
                                        "Signed UKI os.cowfs.root.sha384 head pin mismatch (expected {}, got {})",
                                        expected.to_hex(),
                                        actual.to_hex(),
                                    ),
                                    Some("EACCES".into()),
                                    Some(format!("cowfs:{volume}")),
                                    chosen_bls_entry.qualified_id.clone(),
                                ));
                            }
                            Err(BootOpenError::Errno(Errno::ENOENT))
                                if target_local_subvol != "@"
                                    && js_store
                                        .read_head(&VolumeId(existing_uuid.clone()))
                                        .await
                                        .is_ok() =>
                            {
                                return Ok(fail_to_stage0(
                                    abi::boot::Stage1FailureKind::SubvolMissing,
                                    format!(
                                        "Subvolume '{target_local_subvol}' does not exist on volume {existing_uuid}."
                                    ),
                                    Some("rootflags=subvol target missing".into()),
                                    Some(format!("cowfs:UUID={existing_uuid}")),
                                    chosen_bls_entry.id.clone(),
                                ));
                            }
                            Err(BootOpenError::Errno(Errno::ENOENT)) if explicit_alt_uuid => {
                                return Ok(fail_to_stage0(
                                    abi::boot::Stage1FailureKind::VolumeMissing,
                                    format!(
                                        "Local os-cowfs volume '{existing_uuid}' was not found."
                                    ),
                                    Some("explicit root=UUID not present in OPFS/IDB".into()),
                                    Some(format!("cowfs:UUID={existing_uuid}")),
                                    chosen_bls_entry.id.clone(),
                                ));
                            }
                            Err(BootOpenError::Errno(Errno::ENOENT)) => {
                                return Ok(enter_recovery(
                                    RecoveryReason::IoError {
                                        errno: "ENOENT".into(),
                                        detail: format!(
                                            "established local os-cowfs volume '{existing_uuid}' head is missing (ENOENT)"
                                        ),
                                    },
                                    Some(existing_uuid.clone()),
                                    Vec::new(),
                                    format!(
                                        "Established local root volume '{existing_uuid}' was not found; refusing to reprovision under the same UUID."
                                    ),
                                ));
                            }
                            Err(BootOpenError::Corrupt { volume, report }) => {
                                let report_bytes = serde_json::to_vec_pretty(&report)
                                    .unwrap_or_else(|_| b"{}".to_vec());
                                let _ =
                                    write_file_vfs(&vfs, COWFSCK_REPORT_PATH, &report_bytes, 0o444)
                                        .await;
                                let detail = if report.errors.is_empty() {
                                    "cowfsck reported volume corruption".into()
                                } else {
                                    report.errors.join("; ")
                                };
                                let snaps: Vec<String> = js_store
                                    .list_snapshots(&VolumeId(existing_uuid.clone()))
                                    .await
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|s| s.name)
                                    .collect();
                                return Ok(enter_recovery(
                                    RecoveryReason::CorruptVolume {
                                        detail: detail.clone(),
                                        snapshots: snaps.clone(),
                                    },
                                    Some(existing_uuid.clone()),
                                    snaps,
                                    format!(
                                        "Stage 1 cowfsck detected corruption on volume {volume}: {detail}"
                                    ),
                                ));
                            }
                            Err(BootOpenError::Errno(Errno::EPROTONOSUPPORT)) => {
                                return Ok(enter_recovery(
                                    RecoveryReason::IncompatibleFormat {
                                        found_version: None,
                                        expected_version: COWFS_FORMAT_VERSION,
                                    },
                                    volume_uuid,
                                    Vec::new(),
                                    "Incompatible os-cowfs format version (EPROTONOSUPPORT)."
                                        .into(),
                                ));
                            }
                            Err(BootOpenError::Errno(Errno::EBUSY)) => {
                                let busy = existing_uuid.clone();
                                let snaps: Vec<String> = js_store
                                    .list_snapshots(&VolumeId(busy.clone()))
                                    .await
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|s| s.name)
                                    .collect();
                                return Ok(enter_recovery(
                                    RecoveryReason::VolumeBusy {
                                        volume_uuid: busy.clone(),
                                    },
                                    volume_uuid,
                                    snaps,
                                    format!(
                                        "Volume {busy} is locked exclusively by another tab (EBUSY). Choose Fork & Boot or close the other tab."
                                    ),
                                ));
                            }
                            Err(BootOpenError::Errno(e)) => {
                                let vol_id = VolumeId(existing_uuid.clone());
                                let snaps: Vec<String> = js_store
                                    .list_snapshots(&vol_id)
                                    .await
                                    .unwrap_or_default()
                                    .into_iter()
                                    .map(|s| s.name)
                                    .collect();
                                match cowfsck_volume_stores(&*js_store, &*js_store, &vol_id).await {
                                    Ok(report) => {
                                        let report_bytes = serde_json::to_vec_pretty(&report)
                                            .unwrap_or_else(|_| b"{}".to_vec());
                                        let _ = write_file_vfs(
                                            &vfs,
                                            COWFSCK_REPORT_PATH,
                                            &report_bytes,
                                            0o444,
                                        )
                                        .await;
                                        let detail = if report.errors.is_empty() {
                                            format!("os-cowfs open failed: {e:?}")
                                        } else {
                                            report.errors.join("; ")
                                        };
                                        return Ok(enter_recovery(
                                            RecoveryReason::CorruptVolume {
                                                detail: detail.clone(),
                                                snapshots: snaps.clone(),
                                            },
                                            Some(existing_uuid.clone()),
                                            snaps,
                                            format!(
                                                "Stage 1 cowfsck detected corruption on volume {existing_uuid}: {detail}"
                                            ),
                                        ));
                                    }
                                    Err(Errno::EPROTONOSUPPORT) => {
                                        return Ok(enter_recovery(
                                        RecoveryReason::IncompatibleFormat {
                                            found_version: None,
                                            expected_version: COWFS_FORMAT_VERSION,
                                        },
                                        Some(existing_uuid.clone()),
                                        Vec::new(),
                                        "Incompatible os-cowfs format version (EPROTONOSUPPORT)."
                                            .into(),
                                    ));
                                    }
                                    Err(_) => {
                                        return Ok(enter_recovery(
                                            RecoveryReason::CorruptVolume {
                                                detail: format!("os-cowfs open failed: {e:?}"),
                                                snapshots: snaps.clone(),
                                            },
                                            Some(existing_uuid.clone()),
                                            snaps,
                                            format!(
                                                "Stage 1 cowfsck failed on volume {existing_uuid} ({e:?})."
                                            ),
                                        ));
                                    }
                                }
                            }
                        }
                    } else {
                        match open_for_boot_stores_detailed_pinned(
                            Rc::clone(&js_store),
                            Rc::clone(&js_store),
                            None,
                            writer_mode.to_cowtree_mode(),
                            open_backing_ro,
                            may_provision,
                            parsed_root_template.as_ref(),
                            parsed_root_template
                                .as_ref()
                                .map(|_| &VerifiedAssetBlobStore),
                            config,
                            boot_uki_cowtree_pin,
                            || Ok(format!("vol-{}", crate::random_hex(8)?)),
                        )
                        .await
                        {
                            Ok(res) => res,
                            Err(BootOpenError::HeadPinMismatch {
                                volume,
                                expected,
                                actual,
                            }) => {
                                return Ok(fail_to_stage0(
                                    abi::boot::Stage1FailureKind::NotBootable,
                                    format!(
                                        "Signed UKI os.cowfs.root.sha384 head pin mismatch (expected {}, got {})",
                                        expected.to_hex(),
                                        actual.to_hex(),
                                    ),
                                    Some("EACCES".into()),
                                    Some(format!("cowfs:{volume}")),
                                    chosen_bls_entry.qualified_id.clone(),
                                ));
                            }
                            Err(BootOpenError::Errno(Errno::EPROTONOSUPPORT)) => {
                                return Ok(enter_recovery(
                                    RecoveryReason::IncompatibleFormat {
                                        found_version: None,
                                        expected_version: COWFS_FORMAT_VERSION,
                                    },
                                    None,
                                    Vec::new(),
                                    "Incompatible os-cowfs format version (EPROTONOSUPPORT)."
                                        .into(),
                                ));
                            }
                            Err(e) => {
                                let errno = e.errno();
                                return Ok(enter_recovery(
                                    RecoveryReason::IoError {
                                        errno: format!("{errno:?}"),
                                        detail: format!("os-cowfs open failed: {errno:?}"),
                                    },
                                    None,
                                    Vec::new(),
                                    format!("Failed to open os-cowfs root volume ({errno:?})."),
                                ));
                            }
                        }
                    };
                    if let Some(ref rep) = opened.fsck_report {
                        let report_bytes =
                            serde_json::to_vec_pretty(rep).unwrap_or_else(|_| b"{}".to_vec());
                        let _ =
                            write_file_vfs(&vfs, COWFSCK_REPORT_PATH, &report_bytes, 0o444).await;
                    }
                    attempt.root = Some(opened.fs.clone());
                    attempt.root_dirty = dirty_binder.map(|binder| binder.attach(&opened.fs));

                    // Only seed built-in dev defaults on a freshly formatted volume with NO verified
                    // `RootTemplate` (Codex #7 & #24: never overwrite existing volumes or templates!).
                    if opened.newly_created && parsed_root_template.is_none() {
                        if let Err(e) = seed_fresh_cowfs_root(&*opened.fs).await {
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("failed to seed fresh os-cowfs root: {e:?}"),
                                },
                                Some(opened.volume_uuid),
                                Vec::new(),
                                format!("Failed to seed fresh os-cowfs root ({e:?})."),
                            ));
                        }
                        if let Err(e) =
                            crate::cowfs_bridge::stamp_amutable_root_layout(&opened.fs).await
                        {
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!(
                                        "failed to stamp amutable-v1 root layout: {e:?}"
                                    ),
                                },
                                Some(opened.volume_uuid),
                                Vec::new(),
                                format!("Failed to stamp amutable-v1 root layout ({e:?})."),
                            ));
                        }
                        if let Err(e) =
                            crate::cowfs_bridge::ensure_amutable_subvols(&opened.fs).await
                        {
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!(
                                        "failed to create @var/@home/@root subvols: {e:?}"
                                    ),
                                },
                                Some(opened.volume_uuid),
                                Vec::new(),
                                format!("Failed to create persistent root subvolumes ({e:?})."),
                            ));
                        }
                        if let Err(e) = opened.fs.commit_tx_group().await {
                            return Ok(enter_recovery(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("failed to commit fresh os-cowfs seed: {e:?}"),
                                },
                                Some(opened.volume_uuid),
                                Vec::new(),
                                format!("Failed to commit initial os-cowfs root ({e:?})."),
                            ));
                        }
                        opened.first_boot_seeded = true;
                        opened.base_epoch = opened.fs.current_head().epoch;
                    }

                    // Phase 4 (#135) Greenfield cutover: reject any existing local root lacking
                    // `"amutable-v1"` + matching canonical `/etc` SHA-384 without mutating it,
                    // while distinguishing transient I/O failures (`RecoveryReason::IoError`, `R2-B4`).
                    if !opened.newly_created
                        && let Err(layout_err) =
                            crate::cowfs_bridge::verify_amutable_root_layout(&opened.fs).await
                    {
                        let found_layout = match layout_err {
                            crate::cowfs_bridge::AmutableRootLayoutError::LegacyLayout(l) => l,
                            crate::cowfs_bridge::AmutableRootLayoutError::IoError {
                                errno,
                                detail,
                            } => {
                                let vol_id = opened.volume_uuid.clone();
                                attempt.root_dirty = None;
                                attempt.root = None;
                                let _ = opened.fs.close_clean().await;
                                return Ok(enter_recovery(
                                    RecoveryReason::IoError {
                                        errno: format!("{errno:?}"),
                                        detail: detail.clone(),
                                    },
                                    Some(vol_id),
                                    Vec::new(),
                                    format!("Failed to verify os-cowfs root layout: {detail}"),
                                ));
                            }
                        };
                        let has_etc = opened
                            .fs
                            .lookup(&Cred::root(), &opened.fs.root(), "etc")
                            .await
                            .is_ok();
                        let has_role_root =
                            opened.fs.volume_role().await.unwrap_or(None).as_deref()
                                == Some(abi::volume::VolumeRole::Root.as_str());
                        let vol_id = opened.volume_uuid.clone();
                        attempt.root_dirty = None;
                        attempt.root = None;
                        let _ = opened.fs.close_clean().await;
                        if !has_etc && !has_role_root && found_layout.is_none() {
                            return Ok(fail_to_stage0(
                                abi::boot::Stage1FailureKind::NotBootable,
                                format!(
                                    "Root filesystem '{vol_id}' is not bootable (missing OS layout and /etc)."
                                ),
                                Some("plain data volume lacking amutable-v1 OS root".into()),
                                Some(format!("cowfs:{vol_id}")),
                                chosen_bls_entry.id.clone(),
                            ));
                        }
                        let snaps: Vec<String> = js_store
                            .list_snapshots(&VolumeId(vol_id.clone()))
                            .await
                            .unwrap_or_default()
                            .into_iter()
                            .map(|s| s.name)
                            .collect();
                        let msg = crate::cowfs_bridge::format_legacy_etc_message(
                            &vol_id,
                            found_layout.as_deref(),
                        );
                        return Ok(enter_recovery(
                            RecoveryReason::AmutableLegacyEtcResetRequired {
                                found_layout,
                                expected_layout: abi::volume::AMUTABLE_LAYOUT_V1.to_string(),
                            },
                            Some(vol_id),
                            snaps,
                            msg,
                        ));
                    }

                    // R3-H11 / R4-H18 (#134): Existing volumes are verified inside
                    // `open_for_boot_stores_detailed_pinned` BEFORE `reap_orphans()` (so a valid
                    // crash-recovery head whose orphan reap advances the root stays accepted, and
                    // a mismatching volume is never mutated); freshly provisioned volumes (incl.
                    // un-templated dev seed above) are verified against their post-seed head here.
                    let head_to_verify = if opened.newly_created {
                        opened.fs.current_head().root
                    } else {
                        opened.initial_head_root
                    };
                    if let Err(e) =
                        verify_opened_cowfs_head_pin(&head_to_verify, boot_uki_cowtree_pin)
                    {
                        attempt.root_dirty = None;
                        attempt.root = None;
                        let _ = opened.fs.close_clean().await;
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::NotBootable,
                            e.to_string(),
                            Some("EACCES".into()),
                            Some(format!("cowfs:{}", opened.volume_uuid)),
                            chosen_bls_entry.qualified_id.clone(),
                        ));
                    }

                    // Persist first-boot minted volume UUID into profile & `/run/os/boot-profile.json`
                    // (including when a locked writable `UUID=auto` UKI overrides a non-`CowFs` profile,
                    // R3-H12 `#134`).
                    persist_provisioned_cowfs_profile_root(
                        &mut profile,
                        &opened.volume_uuid,
                        writer_mode,
                        may_provision,
                        explicit_alt_uuid,
                    );

                    if may_provision {
                        profile.pending_provision = false;
                    }

                    if let Some(ref parent) = opened.forked_from {
                        banners.push(format!(
                        "ForkOnBusy: booted on O(1) copy-on-write fork {} (parent {}); unmodified forks are pruned automatically on clean exit.",
                        opened.volume_uuid, parent
                    ));
                    }

                    // Attach `/dev/vd0` (`CowFsVolumeDevice`) and scratch `/dev/vd1` to local `/dev`.
                    {
                        let (vblk, dev_fs, cowfs_ctx) = {
                            let rt = self.vfs_rt.borrow();
                            (
                                Rc::clone(&rt.vblk),
                                Rc::clone(&rt.dev_fs),
                                Rc::clone(&rt.cowfs_ctx),
                            )
                        };
                        {
                            let mut ctx = cowfs_ctx.borrow_mut();
                            ctx.store = Some(Rc::clone(&js_store));
                            ctx.active_volumes
                                .insert(opened.volume_uuid.clone(), Rc::clone(&opened.fs));
                        }
                        let _ = vblk.detach("vd0");
                        let _ = vblk.attach_named(
                            "vd0",
                            Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&opened.fs))),
                        );
                        let _ = vblk.register_node(&dev_fs, "vd0", 0o660);
                        if vblk.get("vd1").is_none() {
                            let _ = vblk.attach_named(
                                "vd1",
                                Rc::new(CowFsVolumeDevice::unmounted(
                                    VolumeId("scratch-vd1".to_string()),
                                    Rc::clone(&js_store),
                                    Rc::clone(&js_store),
                                    abi::contract::WriterModel::Local,
                                    abi::contract::Durability::TreeCommit,
                                    Rc::new(now_timespec),
                                )),
                            );
                            let _ = vblk.register_node(&dev_fs, "vd1", 0o660);
                        }
                    }

                    // Phase 4 (#135): Local CowFS root (`/`) is ALWAYS mounted strictly RO!
                    mounted_root_rdonly = true;
                    mounted_root_source = if target_local_subvol == "@" {
                        format!("cowfs:{}", opened.volume_uuid)
                    } else {
                        format!("cowfs:{}:{}", opened.volume_uuid, target_local_subvol)
                    };
                    mounted_root_fs = Some(Rc::clone(&opened.fs) as Rc<dyn Filesystem>);
                    info_opt = Some(MountedRootInfo {
                        fstype: "cowfs".into(),
                        volume_uuid: opened.volume_uuid.clone(),
                        forked_from: opened.forked_from.clone(),
                        base_epoch: opened.base_epoch,
                        ephemeral_if_unmodified: opened.ephemeral_if_unmodified,
                        first_boot_seeded: opened.first_boot_seeded,
                        writer_mode,
                        mounted_at: now_secs(),
                    });
                }
            }
        }

        let info = info_opt.expect("mounted root info prepared");
        let profile_bytes = serde_json::to_vec_pretty(&profile).unwrap_or_else(|_| b"{}".to_vec());
        let _ = write_file_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await;
        let info_bytes =
            serde_json::to_vec_pretty(&info).map_err(|_| fail(Error::from(Errno::EIO)))?;
        let _ = write_file_vfs(&vfs, MOUNTED_ROOT_INFO_PATH, &info_bytes, 0o444).await;

        // 4. Mount prepared root at `/sysroot`, optional `@home`, Stage 2 `/usr`, fresh `/tmp`,
        //    preflight EVERY move destination + `/sysroot/usr/bin/init` + local `default_user`
        //    BEFORE detaching or moving any mounts, and roll back cleanly into Stage 1 Recovery
        //    on any pre-pivot failure (Codex Findings #7, #8, #24, #32)!
        let sys_ns = vfs.system_namespace();
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let root_statfs = vfs
            .statfs(INIT, StartAnchor::Root, "/")
            .await
            .map_err(|e| fail(Error::from(e)))?;

        let account;
        let oldroot: Option<(u32, u64)>;
        let esp_mount_ro_final: bool;
        let mut stage1_entries_seeded = 0usize;
        if root_statfs.f_type != fs_magic::TMPFS_MAGIC {
            return Ok(fail_to_stage0(
                abi::boot::Stage1FailureKind::MountFailed,
                "Stage 1 requires an initramfs root.".into(),
                Some("EINVAL".into()),
                None,
                chosen_bls_entry.id.clone(),
            ));
        }
        {
            let abort_before_pivot = |reason: RecoveryReason, msg: String| {
                let mut rt = self.vfs_rt.borrow_mut();
                rt.boot_profile = profile.clone();
                rt.boot_stage = BootStage::Stage1Recovery;
                rt.recovery = Some(RecoveryState {
                    reason,
                    volume_uuid: Some(info.volume_uuid.clone()),
                    available_snapshots: Vec::new(),
                    message: msg,
                });
                drop(rt);
                self.boot_status_json().to_string()
            };

            if let Err(e) = ensure_dir_vfs(&vfs, "/sysroot", 0o755).await {
                return Ok(abort_before_pivot(
                    RecoveryReason::IoError {
                        errno: format!("{e:?}"),
                        detail: format!("failed to prepare /sysroot: {e:?}"),
                    },
                    format!("Failed to prepare /sysroot mountpoint ({e:?})."),
                ));
            }
            // R2-H7 (#134): Defense-in-depth — verify the mounted root backend matches the
            // immutable `LockedBootPolicy::root_target` before exposing `/sysroot`.
            let actual_root_fstype = mounted_remote
                .as_ref()
                .map_or(mounted_root_fstype, |m| m.backing.fstype);
            let backend_matches_policy = match &locked_policy.root_target {
                abi::boot::RootTarget::CowfsLocal { .. }
                | abi::boot::RootTarget::RemoteCowfs { .. }
                | abi::boot::RootTarget::Oci { .. } => actual_root_fstype == FsType::Cowfs,
                abi::boot::RootTarget::CloudFs { .. } => actual_root_fstype == FsType::Cloud,
                abi::boot::RootTarget::Ephemeral => actual_root_fstype == FsType::TmpFs,
            };
            if !backend_matches_policy {
                return Ok(abort_before_pivot(
                    RecoveryReason::IoError {
                        errno: "EPERM".into(),
                        detail: format!(
                            "mounted root backend {:?} disagrees with locked boot policy {:?}",
                            actual_root_fstype, locked_policy.root_target
                        ),
                    },
                    "Mounted root backend disagrees with LockedBootPolicy (EPERM).".into(),
                ));
            }
            let (root_backing, subroot, root_fs_for_ext, root_handle_for_ext) =
                if let Some(mounted) = mounted_remote {
                    let fs_rc = Rc::clone(&mounted.backing.fs);
                    let root_h = mounted.root.clone();
                    (
                        mounted.backing,
                        Some((mounted.root, mounted.root_in_fs)),
                        fs_rc,
                        root_h,
                    )
                } else {
                    let prepared_fs = mounted_root_fs.expect("prepared filesystem");
                    let root_h = prepared_fs.root();
                    let mut backing =
                        MountBacking::new(Rc::clone(&prepared_fs), mounted_root_fstype);
                    if let Some(ref fs) = attempt.root {
                        backing = backing.with_volume_device(Rc::new(
                            CowFsVolumeDevice::from_mounted(fs.clone()),
                        ));
                    }
                    if let Some(ref root) = attempt.dm_root {
                        backing = backing.with_volume_device(Rc::new(
                            CowFsVolumeDevice::from_mounted(Rc::clone(&root.fs)),
                        ));
                    }
                    (
                        Rc::new(backing.with_ceilings(mounted_root_rdonly, false)),
                        None,
                        prepared_fs,
                        root_h,
                    )
                };
            let sysroot_id = match self
                .with_page_scope(
                    false,
                    vfs.mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        root_backing,
                        subroot,
                        &mounted_root_source,
                        "/sysroot",
                        MountFlags {
                            rdonly: mounted_root_rdonly,
                            nodev: mounted_root_rdonly,
                            ..MountFlags::default()
                        },
                        if mounted_root_rdonly {
                            mount_flags::MS_RDONLY | mount_flags::MS_NODEV
                        } else {
                            0
                        },
                        None,
                    ),
                )
                .await
            {
                Ok(id) => id,
                Err(e) => {
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("mount /sysroot failed: {e:?}"),
                        },
                        format!("Failed to mount root filesystem at /sysroot ({e:?})."),
                    ));
                }
            };
            attempt.record_sysroot(sysroot_id);

            // Never mutate read-only roots OR unmodified `ForkOnBusy` forks during Stage 1 scaffolding:
            // creating a missing mountpoint directory on a `ForkOnBusy` fork marks it modified and
            // defeats clean-shutdown pruning (`BOOT-R2-P1-08`).
            let preserve_unmodified = mounted_root_rdonly || info.ephemeral_if_unmodified;

            // Phase 4 (#135): Mount RO `/sysroot/.extra` and dual-verified early `confext`
            // `/sysroot/etc` `OverlayFs` (`[early_confexts..., base_etc]`, ephemeral `tmpfs` upper
            // strictly when `volatile_mode == true`) BEFORE `/etc/fstab` reading, DPS discovery,
            // and `crypttab` unlock!
            if let Err(e) = self
                .with_page_scope(
                    false,
                    self.mount_amutable_sysroot_etc_and_extra_for_attempt(
                        &vfs,
                        Rc::clone(&root_fs_for_ext),
                        root_handle_for_ext.clone(),
                        &extra_fs,
                        &locked_policy,
                        security.trust.clone(),
                        &esp_publisher_pins,
                        esp_publisher_pins_state,
                        &esp_homed_keys_full,
                        attempt,
                    ),
                )
                .await
            {
                return Ok(abort_before_pivot(
                    RecoveryReason::IoError {
                        errno: format!("{:?}", e.errno),
                        detail: e.to_string(),
                    },
                    format!("Failed to stage Phase 4 /sysroot/etc & /.extra: {e}"),
                ));
            }

            // Strict Linux/DDI bootability verification BEFORE touching `/sysroot` (#128):
            // 1. Check whether `/sysroot<init_path>` ALREADY exists directly on `/sysroot` (self-contained OS).
            // 2. Otherwise read `/sysroot/etc/fstab` and inspect `/etc/os-release` / `/etc/passwd`.
            //    An immutable `/usr` DDI is mounted ONLY when `/sysroot/etc/fstab` explicitly declares
            //    `/usr` (`image`), OR an existing OS root (`/etc/os-release` or `/etc/passwd`) pairs
            //    with `os.usr=<spec>` on the kernel cmdline, OR explicit Snapshot/Ephemeral recovery.
            // 3. Plain data volumes fail cleanly (`Stage1FailureKind::NotBootable`) back to Stage 0
            //    Boot Menu WITHOUT creating any directories or mutating the volume!
            let (native_init_check, sysroot_fstab_text, has_os_root_files) = self
                .with_page_scope(false, async {
                    let native = validate_stage2_init_in_sysroot_detailed(&vfs, &init_path).await;
                    let fstab_text =
                        crate::linux_boot::read_optional_text(&vfs, "/sysroot/etc/fstab").await;
                    let os_files = vfs
                        .statat(INIT, StartAnchor::Root, "/sysroot/etc/os-release", false)
                        .await
                        .is_ok()
                        || vfs
                            .statat(INIT, StartAnchor::Root, "/sysroot/etc/passwd", false)
                            .await
                            .is_ok();
                    (native, fstab_text, os_files)
                })
                .await;
            // Never swallow an explicit ELF / non-Wasm `/sysroot<init>` `ENOEXEC` behind `os.usr`!
            if let Err(ref init_err) = native_init_check
                && init_err.errno == Errno::ENOEXEC
            {
                return Ok(fail_to_stage0_with_errno(
                    abi::boot::Stage1FailureKind::NotBootable,
                    Some("ENOEXEC"),
                    format!(
                        "Root filesystem '{}' is not bootable (ENOEXEC): {}.",
                        info.volume_uuid, init_err.message
                    ),
                    Some(format!(
                        "errno=ENOEXEC, init={init_path}, reason={}",
                        init_err.message
                    )),
                    Some(mounted_root_source.clone()),
                    chosen_bls_entry.qualified_id.clone(),
                ));
            }
            let has_native_init = native_init_check.is_ok();
            let sysroot_fstab_text = match sysroot_fstab_text {
                Ok(text) => text,
                Err(e) => {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::MountFailed,
                        e.to_string(),
                        Some(format!("{:?}", e.errno)),
                        None,
                        chosen_bls_entry.id.clone(),
                    ));
                }
            };
            let active_release_id = opts
                .as_ref()
                .and_then(|o| o.base_image.as_deref())
                .and_then(|raw| Image::parse(raw.as_bytes()).ok())
                .map(|img| img.revision);
            let resolved_usr_ddi = match resolve_stage1_usr_ddi(
                &effective_cmdline,
                sysroot_fstab_text.as_deref(),
                has_native_init,
                has_os_root_files,
                info.fstype.as_str(),
                active_release_id.as_deref(),
            ) {
                Ok(spec) => spec,
                Err(reason) => {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        format!(
                            "Root filesystem '{}' cannot satisfy requested /usr image: {reason}",
                            info.volume_uuid
                        ),
                        Some(reason),
                        Some(mounted_root_source.clone()),
                        chosen_bls_entry.id.clone(),
                    ));
                }
            };
            let allow_ddi_usr = resolved_usr_ddi.is_some();

            // Phase 4 (#135): DPS volume-role auto-discovery + persistent RW `/var`, `/home`,
            // `/root` (or volatile `tmpfs` under `systemd.volatile=yes`) for local roots.
            let is_snapshot_root = info.fstype == "cowfs-snapshot";
            let dps_usr_fs = if !mounted_root_is_cloud {
                let root_cowfs_opt = attempt.root.clone();
                match self
                    .mount_amutable_local_state_and_dps(
                        &vfs,
                        &js_store,
                        root_cowfs_opt.as_ref(),
                        is_snapshot_root,
                        &mounted_root_source,
                        &info.volume_uuid,
                        info.writer_mode,
                        locked_policy.volatile_mode,
                        allow_ddi_usr,
                        attempt,
                    )
                    .await
                {
                    Ok(u) => u,
                    Err(e) => {
                        let detail = e.to_string();
                        return Ok(abort_before_pivot(
                            RecoveryReason::IoError {
                                errno: format!("{:?}", e.errno),
                                detail: detail.clone(),
                            },
                            format!("Refusing to boot: {detail}"),
                        ));
                    }
                }
            } else {
                None
            };

            if !has_native_init && !allow_ddi_usr && dps_usr_fs.is_none() {
                return Ok(fail_to_stage0(
                    abi::boot::Stage1FailureKind::NotBootable,
                    format!(
                        "Root filesystem '{}' is not bootable: {init_path} not found or invalid and no bootstrapped OS /usr DDI permitted (initialize it with sysrootctl bootstrap first).",
                        info.volume_uuid
                    ),
                    Some(format!(
                        "init={init_path}, cmdline_usr={:?}, os_files={has_os_root_files}",
                        abi::boot::cmdline_param(&effective_cmdline, "os.usr")
                    )),
                    Some(mounted_root_source.clone()),
                    chosen_bls_entry.id.clone(),
                ));
            }

            // Ensure required `/sysroot` mountpoint directories exist (FAIL on non-dir like file/symlink!).
            // When `mounted_root_is_cloud`, wrap `/sysroot` VFS probes in `with_page_scope` so
            // `CloudMountDriver` authenticates with the active Cloud session token.
            let move_candidates = [
                "/proc",
                "/sys",
                "/dev",
                "/run",
                "/mnt/local",
                "/mnt/shared",
                "/opt/private",
            ];
            let mut active_moves = Vec::new();
            for sub in move_candidates {
                match crate::boot_stage::original_mount_attachment(&vfs, sub).await {
                    Ok(Some((id, attachment))) => active_moves.push((sub, id, attachment)),
                    Ok(None) => {}
                    Err(e) => {
                        return Ok(abort_before_pivot(
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("cannot resolve {sub}: {e:?}"),
                            },
                            format!("Cannot prepare Stage 1 mount {sub} ({e:?})."),
                        ));
                    }
                }
            }
            // Mount writable `tmpfs` (`0755 root:root`, `nosuid,nodev`) at `/sysroot/mnt`
            // pre-seeding `local`, `shared`, `public`, `sysroots` BEFORE preflighting/moving
            // `/mnt/{local,shared,public}` submounts so `sysrootctl attach` succeeds cleanly on
            // strictly RO `/` (`#1338` #2).
            let mnt_carrier_res: Result<vfs::MountId, Errno> = self
                .with_page_scope(false, async {
                    if !preserve_unmodified {
                        ensure_dir_vfs(&vfs, "/sysroot/mnt", 0o755).await?;
                    } else if vfs
                        .statat(INIT, StartAnchor::Root, "/sysroot/mnt", false)
                        .await?
                        .kind()
                        != S_IFDIR
                    {
                        return Err(Errno::ENOTDIR);
                    }
                    crate::linux_boot::mount_writable_mnt_tmpfs(
                        &vfs,
                        "/sysroot/mnt",
                        "stage2-mnt",
                        Box::new(|| {
                            let ts = now_timespec();
                            (ts.sec, ts.nsec)
                        }),
                    )
                    .await
                })
                .await;
            match mnt_carrier_res {
                Ok(id) => attempt.record_mount(id),
                Err(e) => {
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("mount /sysroot/mnt tmpfs failed: {e:?}"),
                        },
                        format!("Failed to mount writable /sysroot/mnt tmpfs ({e:?})."),
                    ));
                }
            }
            let preflight_dirs: Result<(), Errno> = self
                .with_page_scope(false, async {
                    if !preserve_unmodified {
                        for (path, mode) in [
                            ("/sysroot/usr", 0o755u16),
                            ("/sysroot/tmp", 0o1777u16),
                            ("/sysroot/proc", 0o555u16),
                            ("/sysroot/sys", 0o555u16),
                            ("/sysroot/dev", 0o755u16),
                            ("/sysroot/run", 0o755u16),
                        ] {
                            ensure_dir_vfs(&vfs, path, mode).await?;
                        }
                        for (sub, _, _) in &active_moves {
                            let dst = format!("/sysroot{sub}");
                            ensure_dir_vfs(&vfs, &dst, 0o755).await?;
                            let st = vfs.statat(INIT, StartAnchor::Root, &dst, false).await?;
                            if st.kind() != S_IFDIR {
                                return Err(Errno::ENOTDIR);
                            }
                        }
                    } else {
                        for path in [
                            "/sysroot/usr",
                            "/sysroot/tmp",
                            "/sysroot/proc",
                            "/sysroot/dev",
                            "/sysroot/run",
                        ] {
                            let st = vfs.statat(INIT, StartAnchor::Root, path, false).await?;
                            if st.kind() != S_IFDIR {
                                return Err(Errno::ENOTDIR);
                            }
                        }
                        for (sub, _, _) in &active_moves {
                            let dst = format!("/sysroot{sub}");
                            let st = vfs.statat(INIT, StartAnchor::Root, &dst, false).await?;
                            if st.kind() != S_IFDIR {
                                return Err(Errno::ENOTDIR);
                            }
                        }
                    }
                    Ok(())
                })
                .await;
            if let Err(e) = preflight_dirs {
                return Ok(abort_before_pivot(
                    RecoveryReason::IoError {
                        errno: format!("{e:?}"),
                        detail: format!("switch_root preflight destination check failed: {e:?}"),
                    },
                    format!("Refusing to switch_root: destination mountpoint invalid ({e:?})."),
                ));
            }

            {
                let (esp_backing_rc, esp_ro, esp_mount_src) = if let Some(ref cloud_esp) =
                    attempt.cloud_esp
                {
                    let vol_label = match &requested_esp_source {
                        abi::boot::BlsEntrySource::Cloud { volume_id, .. } => {
                            format!("remote-cowfs:{volume_id}")
                        }
                        abi::boot::BlsEntrySource::Local => {
                            format!("cowfs:{}", abi::boot::ESP_VOLUME_ID)
                        }
                    };
                    (Rc::clone(&cloud_esp.backing), true, vol_label)
                } else if let Some(ref local_esp) = attempt.esp {
                    // Phase 4 (#135, H4): keep `/boot` ESP writable on normal non-snapshot,
                    // non-volatile boots (so `homectl enroll-signer` and `bootctl` work on RO `/`)
                    // while strictly enforcing RO under `systemd.volatile=yes`!
                    let ro = esp_read_only_flag || is_snapshot_root || locked_policy.volatile_mode;
                    let mut b = MountBacking::new(
                        Rc::clone(&local_esp.fs) as Rc<dyn Filesystem>,
                        FsType::Cowfs,
                    )
                    .with_volume_device(Rc::new(
                        CowFsVolumeDevice::from_mounted(Rc::clone(&local_esp.fs)),
                    ));
                    if ro {
                        b = b.with_ceilings(true, false);
                    }
                    (
                        Rc::new(b),
                        ro,
                        format!("cowfs:{}", abi::boot::ESP_VOLUME_ID),
                    )
                } else {
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::MountFailed,
                        "No /boot ESP handle available for Stage 1 mount.".into(),
                        None,
                        None,
                        chosen_bls_entry.id.clone(),
                    ));
                };
                esp_mount_ro_final = esp_ro;
                match self
                    .with_page_scope(false, async {
                        if !preserve_unmodified {
                            ensure_dir_vfs(&vfs, "/sysroot/boot", 0o755).await?;
                        } else if vfs
                            .statat(INIT, StartAnchor::Root, "/sysroot/boot", false)
                            .await?
                            .kind()
                            != S_IFDIR
                        {
                            return Err(Errno::ENOTDIR);
                        }
                        vfs.mount_on_namespace(
                            &sys_ns,
                            &root_cred,
                            esp_backing_rc,
                            None,
                            &esp_mount_src,
                            "/sysroot/boot",
                            MountFlags {
                                rdonly: esp_ro,
                                ..MountFlags::default()
                            },
                            if esp_ro { mount_flags::MS_RDONLY } else { 0 },
                            None,
                        )
                        .await
                    })
                    .await
                {
                    Ok(id) => attempt.record_mount(id),
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::MountFailed,
                            format!("Cannot mount /sysroot/boot ({e:?})."),
                            Some(format!("{e:?}")),
                            None,
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                }
            }

            let mut usr_fs_id = match resolved_usr_ddi.as_deref() {
                Some(spec) => FsId(format!("image:usr:{spec}")),
                None => FsId("image:usr".to_string()),
            };
            let mut usr_blob_paths = HashMap::new();
            let mut trusted_service_digests = HashMap::new();

            if allow_ddi_usr {
                // Mount Stage 2 `/usr` (`ImageFs`, `ro,nodev`) at `/sysroot/usr`.
                let mounted_at = now_timespec();
                let sizes = opts
                    .as_ref()
                    .and_then(|o| o.build_asset_sizes)
                    .unwrap_or_else(default_asset_sizes);
                let blob_store = VerifiedAssetBlobStore;
                let has_composition = opts
                    .as_ref()
                    .is_some_and(|o| o.system_composition.is_some() || o.base_image.is_some());
                let usr_image = if let Some(base_json) =
                    opts.as_ref().and_then(|o| o.base_image.as_ref())
                {
                    let build_res: vfs::Result<(
                        ImageFs<VerifiedAssetBlobStore>,
                        HashMap<String, String>,
                    )> = (|| {
                        let base_img =
                            Image::parse(base_json.as_bytes()).map_err(|_| Errno::EINVAL)?;
                        let sup_digests = extract_service_digests_from_image(&base_img);
                        let mut ext_imgs = Vec::new();
                        if let Some(o) = opts.as_ref() {
                            for ext_json in &o.extension_images {
                                ext_imgs.push(
                                    Image::parse(ext_json.as_bytes()).map_err(|_| Errno::EINVAL)?,
                                );
                            }
                        }
                        let entries =
                            crate::release_v2::compose_system_image_entries(&base_img, &ext_imgs)
                                .map_err(|_| Errno::EINVAL)?;
                        Ok((
                            ImageFs::new(usr_fs_id.clone(), true, mounted_at, entries, blob_store)?,
                            sup_digests,
                        ))
                    })();
                    match build_res {
                        Ok((img, sup)) => {
                            trusted_service_digests = sup;
                            img
                        }
                        Err(e) => {
                            return Ok(abort_before_pivot(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!(
                                        "invalid Release v2 base/extension composition: {e:?}"
                                    ),
                                },
                                format!("Failed to compose Release v2 /usr ({e:?})."),
                            ));
                        }
                    }
                } else if let Some(comp_json) =
                    opts.as_ref().and_then(|o| o.system_composition.as_ref())
                {
                    match ImageFs::from_composition_json(
                        usr_fs_id.clone(),
                        true,
                        mounted_at,
                        comp_json,
                        blob_store,
                    ) {
                        Ok(img) => {
                            trusted_service_digests =
                                extract_service_digests_from_composition(comp_json);
                            img
                        }
                        Err(e) => {
                            return Ok(abort_before_pivot(
                                RecoveryReason::IoError {
                                    errno: format!("{e:?}"),
                                    detail: format!("invalid system composition: {e:?}"),
                                },
                                format!("Failed to compose Release v2 /usr ({e:?})."),
                            ));
                        }
                    }
                } else {
                    ImageFs::from_build_assets_with_gui(
                        usr_fs_id.clone(),
                        sizes,
                        mounted_at,
                        blob_store,
                        opts.as_ref().map(|o| &o.gui_asset_sizes),
                    )
                };
                if !has_composition {
                    for (bin_path, asset_url) in [
                        ("/usr/bin/init", "/usr/bin/init.wasm"),
                        ("/usr/bin/mountd", "/usr/bin/mountd.wasm"),
                        ("/usr/bin/exportd", "/usr/bin/exportd.wasm"),
                        ("/usr/bin/kubelet", "/usr/bin/kubelet.wasm"),
                        ("/usr/bin/netd", "/usr/bin/netd.wasm"),
                        ("/usr/bin/compositor", "/usr/bin/compositor.wasm"),
                        ("/usr/bin/desktop-shell", "/usr/bin/desktop-shell.wasm"),
                        ("/usr/bin/greeter", "/usr/bin/greeter.wasm"),
                        ("/usr/bin/gui-sample-doc", "/usr/bin/gui-sample-doc.wasm"),
                        (
                            "/usr/bin/gui-sample-pixel",
                            "/usr/bin/gui-sample-pixel.wasm",
                        ),
                        ("/usr/bin/osh", "/usr/bin/osh.wasm"),
                        ("/usr/bin/terminal", "/usr/bin/terminal.wasm"),
                        ("/usr/bin/files", "/usr/bin/files.wasm"),
                        ("/usr/bin/mounts", "/usr/bin/mounts.wasm"),
                        ("/usr/bin/settings", "/usr/bin/settings.wasm"),
                        ("/usr/bin/editor", "/usr/bin/editor.wasm"),
                        ("/usr/bin/preview", "/usr/bin/preview.wasm"),
                        ("/usr/bin/present-app", "/usr/bin/present-app.wasm"),
                        ("/usr/bin/sysmon", "/usr/bin/sysmon.wasm"),
                        ("/usr/bin/supervise", "/usr/bin/supervise.wasm"),
                        ("/usr/bin/dash", "/usr/bin/dash.wasm"),
                        ("/usr/bin/coreutils", "/usr/bin/coreutils.wasm"),
                        ("/usr/bin/utilities", "/usr/bin/utilities.wasm"),
                    ] {
                        if let Some(h) = usr_image.handle_at(bin_path) {
                            usr_blob_paths.insert(h.node.ino, asset_url.to_string());
                        }
                    }
                }
                let usr_subroot = usr_image.handle_at("/usr").map(|h| (h, "/usr".to_string()));
                if let Err(e) = self
                    .mount_stage2_usr_with_ext_base(
                        &vfs,
                        Rc::new(usr_image) as Rc<dyn Filesystem>,
                        usr_subroot,
                        "usr",
                        FsType::Image,
                        locked_policy.volatile_mode,
                        attempt,
                    )
                    .await
                {
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("mount /sysroot/usr failed: {e:?}"),
                        },
                        format!("Failed to mount Stage 2 /usr ({e:?})."),
                    ));
                }
            } else if let Some(dps_usr) = dps_usr_fs {
                usr_fs_id = FsId(format!("dps-usr:{}", dps_usr.current_head().volume.0));
                if let Err(e) = self
                    .mount_stage2_usr_with_ext_base(
                        &vfs,
                        dps_usr as Rc<dyn Filesystem>,
                        None,
                        "dps-usr",
                        FsType::Cowfs,
                        locked_policy.volatile_mode,
                        attempt,
                    )
                    .await
                {
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("mount DPS /sysroot/usr failed: {e:?}"),
                        },
                        format!("Failed to mount DPS /usr ({e:?})."),
                    ));
                }
            } else if has_native_init {
                usr_fs_id = FsId(format!("native-usr:{}", info.volume_uuid));
                let base_usr_opt = match crate::ext_bridge::lookup_base_dir_layer_at(
                    Rc::clone(&root_fs_for_ext),
                    &root_handle_for_ext,
                    "usr",
                )
                .await
                {
                    Ok(opt) => opt,
                    Err(e) => {
                        return Ok(abort_before_pivot(
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("lookup base /usr layer failed: {e:?}"),
                            },
                            format!("Failed to inspect base /usr layer ({e:?})."),
                        ));
                    }
                };
                if let Some(base_usr) = base_usr_opt {
                    let ext_state = Rc::clone(&self.vfs_rt.borrow().ext_state);
                    ext_state
                        .borrow_mut()
                        .set_base_layer("/usr", base_usr.clone());
                    if locked_policy.volatile_mode
                        && let Ok(u) = crate::ext_bridge::make_ephemeral_volatile_upper(
                            "usr",
                            Box::new(|| {
                                let ts = now_timespec();
                                (ts.sec, ts.nsec)
                            }),
                        )
                        .await
                    {
                        ext_state
                            .borrow_mut()
                            .volatile_uppers
                            .insert("/usr".to_string(), u.clone());
                        if let Ok((ov_backing, ov_flags, ov_locked)) =
                            crate::ext_bridge::build_hierarchy_overlay(
                                "/usr",
                                vec![base_usr],
                                Some(u),
                            )
                            && let Ok(id) = vfs
                                .mount_on_namespace(
                                    &sys_ns,
                                    &root_cred,
                                    Rc::clone(&ov_backing),
                                    None,
                                    "overlay",
                                    "/sysroot/usr",
                                    ov_flags,
                                    ov_locked,
                                    None,
                                )
                                .await
                        {
                            attempt.record_mount(id);
                            ext_state
                                .borrow_mut()
                                .record_overlay_mount("/usr", id, ov_backing);
                        }
                    }
                }
            }

            // Preflight `/sysroot<init_path>` executable header (`\0asm` or valid `#!` interpreter)
            // BEFORE moving mounts or committing Stage 2!
            // If missing or unexecutable, fail cleanly back to Stage 0 Boot Menu with `NotBootable` (#128).
            let init_validation = self
                .with_page_scope(
                    false,
                    validate_stage2_init_in_sysroot_detailed(&vfs, &init_path),
                )
                .await;
            if let Err(init_err) = init_validation {
                let errno_str = (init_err.errno == Errno::ENOEXEC).then_some("ENOEXEC");
                return Ok(fail_to_stage0_with_errno(
                    abi::boot::Stage1FailureKind::NotBootable,
                    errno_str,
                    format!(
                        "Root filesystem '{}' is not bootable: invalid init {init_path} ({}).",
                        info.volume_uuid, init_err.message
                    ),
                    Some(format!(
                        "errno={:?}, init={init_path}, usr_ddi={resolved_usr_ddi:?}, reason={}",
                        init_err.errno, init_err.message
                    )),
                    Some(mounted_root_source.clone()),
                    chosen_bls_entry.qualified_id.clone(),
                ));
            }

            // Fresh `tmpfs` (`01777`, `nosuid,nodev`) at `/sysroot/tmp`.
            let tmp_fs = Rc::new(MemFs::new(
                FsId("tmpfs:stage2-tmp".to_string()),
                3,
                0,
                0,
                0o1777,
                Box::new(|| {
                    let ts = now_timespec();
                    (ts.sec, ts.nsec)
                }),
            ));
            let tmp_root = tmp_fs.root();
            let _ = tmp_fs
                .setattr(
                    &root_cred,
                    &tmp_root,
                    &SetAttr {
                        mode: Some(0o1777),
                        ..SetAttr::default()
                    },
                )
                .await;
            let tmp_backing = Rc::new(MountBacking::new(tmp_fs, FsType::TmpFs));
            match vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    tmp_backing,
                    None,
                    "tmpfs",
                    "/sysroot/tmp",
                    MountFlags {
                        nosuid: true,
                        nodev: true,
                        ..MountFlags::default()
                    },
                    mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                    None,
                )
                .await
            {
                Ok(id) => attempt.record_mount(id),
                Err(e) => {
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{e:?}"),
                            detail: format!("mount /sysroot/tmp failed: {e:?}"),
                        },
                        format!("Failed to mount /sysroot/tmp ({e:?})."),
                    ));
                }
            }

            // Lazy, strictly read-only `/sysroot/mnt/public` view of server `/srv` (0 RPCs at boot).
            // Never create `/sysroot/mnt/public` on RO roots or unmodified `ForkOnBusy` forks.
            let has_mnt_public = if preserve_unmodified {
                vfs.statat(INIT, StartAnchor::Root, "/sysroot/mnt/public", false)
                    .await
                    .is_ok_and(|st| st.kind() == S_IFDIR)
            } else {
                ensure_dir_vfs(&vfs, "/sysroot/mnt/public", 0o755)
                    .await
                    .is_ok()
            };
            if has_mnt_public {
                let pub_fs = Rc::new(crate::public_srv::PublicSrvFs::new());
                let pub_backing = Rc::new(MountBacking::new(pub_fs, FsType::ShareFs));
                if let Ok(id) = vfs
                    .mount_on_namespace(
                        &sys_ns,
                        &root_cred,
                        pub_backing,
                        None,
                        "cloud-public",
                        "/sysroot/mnt/public",
                        MountFlags {
                            rdonly: true,
                            nosuid: true,
                            nodev: true,
                            ..MountFlags::default()
                        },
                        mount_flags::MS_RDONLY | mount_flags::MS_NOSUID | mount_flags::MS_NODEV,
                        None,
                    )
                    .await
                {
                    attempt.record_mount(id);
                }
            }

            // Phase 4 (#135): NEVER run legacy runtime `/etc` mutations (`seed_local_tables`)
            // against a sealed read-only `/sysroot/etc`! `/sysroot/etc` (including any verified
            // early `confext` supplying `/etc/crypttab` + `/etc/fstab`) is already mounted above.
            // Publish the active BLS entry (`fallback_used: false`) and `/proc/cmdline`, and
            // auto-unlock keyfile-backed `/etc/crypttab` containers into `/dev/mapper/<name>` (#128).
            let active_boot_entry_opt: Option<abi::boot::ActiveBootEntry>;
            {
                let dm_reg = self.vfs_rt.borrow().dm_reg.clone();
                let published = self
                    .with_page_scope(
                        false,
                        crate::linux_boot::publish_active_boot_entry_tracked_with_policy(
                            &vfs,
                            &dm_reg,
                            "/sysroot",
                            chosen_bls_entry,
                            &effective_cmdline,
                            chosen_oneshot_used,
                            &version,
                            kernel_desc,
                            &locked_policy,
                        ),
                    )
                    .await;
                active_boot_entry_opt = Some(match published {
                    Ok((mut active, unlocked_mappers)) => {
                        let stage0_fallback = security.stage0_fallback_from.is_some();
                        let fallback_used = attempt_selection.fallback_used || stage0_fallback;
                        let release_seq = attempt_selection
                            .attempt
                            .release_seq
                            .or(active.release_seq);
                        if stage0_fallback && !attempt_selection.fallback_used {
                            let from_qid = security
                                .stage0_fallback_from
                                .clone()
                                .unwrap_or_default();
                            let reason = security
                                .stage0_fallback_reason
                                .clone()
                                .unwrap_or_else(|| {
                                    "Stage 0 kernel verification fallback".to_string()
                                });
                            self.vfs_rt.borrow_mut().boot_ctl.last_auto_fallback =
                                Some(crate::boot_ctl::AutoFallbackNotice {
                                    from_qualified_id: from_qid,
                                    to_qualified_id: active.qualified_id.clone(),
                                    reason,
                                });
                        }
                        if fallback_used != active.fallback_used || release_seq != active.release_seq
                        {
                            active.fallback_used = fallback_used;
                            active.release_seq = release_seq;
                            if let Ok(bytes) = serde_json::to_vec_pretty(&active) {
                                let _ = crate::boot_ctl::write_vfs_file_ro(
                                    &vfs,
                                    abi::boot::ACTIVE_BOOT_ENTRY_PATH,
                                    &bytes,
                                    0o444,
                                )
                                .await;
                            }
                        }
                        attempt.crypt_mappers.extend(unlocked_mappers);
                        active
                    }
                    Err(e) => {
                        return Ok(fail_to_stage0(
                            abi::boot::Stage1FailureKind::MountFailed,
                            e.to_string(),
                            Some(format!("{:?}", e.errno)),
                            None,
                            chosen_bls_entry.id.clone(),
                        ));
                    }
                });
            }

            account = match self
                .with_page_scope(false, async {
                    if mounted_root_is_cloud {
                        self.cloud_boot_account(&vfs, boot_cloud_gen, mounted_root_rdonly)
                            .await
                    } else {
                        crate::local_accounts::resolve_user_at(
                            &vfs,
                            "/sysroot",
                            &profile.default_user,
                        )
                        .await
                        .map_err(Error::from)
                    }
                })
                .await
            {
                Ok(account) => account,
                Err(e) => {
                    return Ok(abort_before_pivot(
                        RecoveryReason::AccountResolutionFailed {
                            default_user: profile.default_user.clone(),
                            detail: e.to_string(),
                        },
                        format!("Cannot resolve boot account: {e}"),
                    ));
                }
            };

            let active_crypt_set: std::collections::BTreeSet<String> =
                attempt.crypt_mappers.iter().cloned().collect();
            if let Some(initramfs_img) = stage1_initramfs {
                // H8 (#134): Preflight-validate `/sysroot/etc/fstab` against the kernel-held
                // immutable `LockedBootPolicy` and active `crypttab` mappers before pivoting to
                // the packaged initramfs / Stage 2 PID 1 (which also enforces `/run/os/boot-policy.json`).
                if let Err(e) = self
                    .with_page_scope(
                        false,
                        crate::linux_boot::validate_sysroot_fstab_against_policy(
                            &vfs,
                            "/sysroot",
                            &locked_policy,
                            &active_crypt_set,
                        ),
                    )
                    .await
                {
                    let detail = e.to_string();
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{:?}", e.errno),
                            detail: detail.clone(),
                        },
                        format!("Refusing /etc/fstab mount outside locked boot policy: {detail}"),
                    ));
                }
                if mounted_root_is_cloud && !self.boot_cloud_session_is_current(boot_cloud_gen) {
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: "ESTALE".into(),
                            detail: "cloud session changed during Stage 1 preparation".into(),
                        },
                        "Cloud session changed during Stage 1 preparation (ESTALE).".into(),
                    ));
                }
                let count = match populate_stage1_initramfs_on_vfs(
                    &vfs,
                    &initramfs_img,
                    now_timespec(),
                    false,
                )
                .await
                {
                    Ok(n) => n,
                    Err(e) => {
                        return Ok(abort_before_pivot(
                            RecoveryReason::IoError {
                                errno: format!("{:?}", e.errno),
                                detail: e.to_string(),
                            },
                            format!("Failed to populate Stage 1 initramfs: {e}"),
                        ));
                    }
                };
                // R3-H14 (#134): Validate ALL desktop `bind_mounts` upfront BEFORE moving carrier
                // mounts (`/mnt/local`, `/mnt/shared`, `/opt/private`) under `/sysroot`, and
                // restore any moved carriers in reverse order if applying a bind mount later fails.
                let mut validated_bind_targets: Vec<String> = Vec::new();
                if let Some(o) = opts.as_ref() {
                    for bm in &o.bind_mounts {
                        match self
                            .with_page_scope(
                                false,
                                crate::linux_boot::validate_boot_bind_mount(
                                    &vfs,
                                    "/sysroot",
                                    &bm.target,
                                    bm.read_only,
                                    &locked_policy,
                                ),
                            )
                            .await
                        {
                            Ok(norm) => validated_bind_targets.push(norm),
                            Err(e) => {
                                let detail = e.to_string();
                                return Ok(abort_before_pivot(
                                    RecoveryReason::IoError {
                                        errno: format!("{:?}", e.errno),
                                        detail: detail.clone(),
                                    },
                                    format!(
                                        "Refusing desktop bind mount outside locked boot policy: {detail}"
                                    ),
                                ));
                            }
                        }
                    }
                }
                // Move desktop tmpfs carriers (`/mnt/local`, `/mnt/shared`, `/opt/private`) onto
                // `/sysroot` while leaving `/proc`, `/sys`, `/dev`, and `/run` on Stage 1 `/` for
                // the real packaged `/init` -> `/bin/switch_root` -> `/usr/bin/init` pivot
                // (`WEB-R3-P1-02`).
                let mut moved_carriers = Vec::new();
                let mut carrier_err: Option<Error> = None;
                for (sub, id, attachment) in active_moves {
                    if !matches!(sub, "/mnt/local" | "/mnt/shared" | "/opt/private") {
                        continue;
                    }
                    let dst = format!("/sysroot{sub}");
                    match self
                        .with_page_scope(
                            false,
                            crate::boot_stage::move_mount_expected_source_seam(
                                &vfs,
                                INIT,
                                sub,
                                &dst,
                                mount_flags::MS_MOVE,
                                id,
                            ),
                        )
                        .await
                    {
                        Ok(moved_id) => moved_carriers.push((sub, moved_id, attachment)),
                        Err(e) => {
                            carrier_err =
                                Some(Error::because(e, format!("moving {sub} to {dst}: {e:?}")));
                            break;
                        }
                    }
                }
                if let Some(mut err) = carrier_err {
                    if crate::boot_stage::restore_moved_carriers_checked(
                        &sys_ns,
                        moved_carriers,
                        &[],
                        &mut err,
                    )
                    .await
                    {
                        attempt.preserve_sysroot_on_cleanup = true;
                    }
                    let detail = err.to_string();
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{:?}", err.errno),
                            detail: detail.clone(),
                        },
                        detail,
                    ));
                }
                if let Some(o) = opts.as_ref() {
                    let mut applied_binds = crate::boot_stage::TrackedBootMounts::default();
                    for (bm, _norm) in o.bind_mounts.iter().zip(validated_bind_targets.iter()) {
                        // R2-H8 / R2-H9 / R3-H14 / R4-H21 / R5-H13 / R6-H10 (#134): Validate
                        // desktop `bind_mounts` against the locked boot policy, apply
                        // `MS_BIND | MS_RDONLY` atomically, and fail closed on ANY error —
                        // unwinding ONLY exact boot-created owned subtrees (`UMOUNT_NOFOLLOW`) in
                        // reverse, surfacing every cleanup error, refusing to restore contaminated
                        // carriers, and preserving `/sysroot` on outer cleanup (`R6-H11`).
                        match self
                            .with_page_scope(
                                false,
                                crate::linux_boot::validate_and_apply_boot_bind_mount_tracked(
                                    &vfs,
                                    "/sysroot",
                                    &bm.source,
                                    &bm.target,
                                    bm.read_only,
                                    &locked_policy,
                                ),
                            )
                            .await
                        {
                            Ok((dst, ids)) => applied_binds.record(dst, ids),
                            Err(mut e) => {
                                let (cleanup_errors, remaining_ids) = self
                                    .with_page_scope(
                                        false,
                                        crate::boot_stage::rollback_boot_mounts(
                                            &vfs,
                                            &sys_ns,
                                            applied_binds,
                                        ),
                                    )
                                    .await;
                                if !cleanup_errors.is_empty() {
                                    let primary_errno = e.errno;
                                    e = Error::because(
                                        primary_errno,
                                        format!(
                                            "{e}; rollback cleanup failed: {}",
                                            cleanup_errors.join("; ")
                                        ),
                                    );
                                }
                                let carrier_preserved =
                                    crate::boot_stage::restore_moved_carriers_checked(
                                        &sys_ns,
                                        moved_carriers,
                                        &remaining_ids,
                                        &mut e,
                                    )
                                    .await;
                                if !cleanup_errors.is_empty()
                                    || !remaining_ids.is_empty()
                                    || carrier_preserved
                                {
                                    attempt.preserve_sysroot_on_cleanup = true;
                                }
                                let detail = e.to_string();
                                return Ok(abort_before_pivot(
                                    RecoveryReason::IoError {
                                        errno: format!("{:?}", e.errno),
                                        detail: detail.clone(),
                                    },
                                    format!("Desktop bind mount failed: {detail}"),
                                ));
                            }
                        }
                    }
                }
                attempt.clear_sysroot_handoff();
                oldroot = None;
                stage1_entries_seeded = count;
                let mut rt = self.vfs_rt.borrow_mut();
                rt.usr_fs_id = usr_fs_id;
                rt.usr_blob_paths = Rc::new(usr_blob_paths);
                rt.trusted_service_digests = trusted_service_digests;
                if let Some(active) = active_boot_entry_opt
                    && let Err(e) = rt.try_set_active_boot_entry(active)
                {
                    drop(rt);
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        e.to_string(),
                        Some(format!("{:?}", e.errno)),
                        None,
                        chosen_bls_entry.id.clone(),
                    ));
                }
            } else {
                let oldroot_fd = match vfs
                    .openat(
                        INIT,
                        StartAnchor::Root,
                        "/",
                        abi::O_RDONLY | abi::O_DIRECTORY,
                        0,
                    )
                    .await
                {
                    Ok(fd) => fd,
                    Err(e) => {
                        return Ok(abort_before_pivot(
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("open Stage 1 root fd failed: {e:?}"),
                            },
                            format!("Failed to open Stage 1 root ({e:?})."),
                        ));
                    }
                };
                let oldroot_dev = match vfs.fstat(INIT, oldroot_fd).await {
                    Ok(st) => st.dev,
                    Err(e) => {
                        let _ = vfs.close(INIT, oldroot_fd).await;

                        return Ok(abort_before_pivot(
                            RecoveryReason::IoError {
                                errno: format!("{e:?}"),
                                detail: format!("fstat Stage 1 root failed: {e:?}"),
                            },
                            format!("Failed to fstat Stage 1 root ({e:?})."),
                        ));
                    }
                };

                // R4-H21 (#134): Pre-validate ALL desktop `bind_mounts` upfront BEFORE moving
                // carriers in the alternate `pivot_stage1_mounts` path too, and unwind every
                // applied bind by exact `MountId` (`UMOUNT_NOFOLLOW`) on ANY failure before
                // restoring moved carriers in reverse order.
                if let Some(o) = opts.as_ref() {
                    for bm in &o.bind_mounts {
                        if let Err(e) = self
                            .with_page_scope(
                                false,
                                crate::linux_boot::validate_boot_bind_mount(
                                    &vfs,
                                    "/sysroot",
                                    &bm.target,
                                    bm.read_only,
                                    &locked_policy,
                                ),
                            )
                            .await
                        {
                            let detail = e.to_string();
                            let _ = vfs.close(INIT, oldroot_fd).await;
                            return Ok(abort_before_pivot(
                                RecoveryReason::IoError {
                                    errno: format!("{:?}", e.errno),
                                    detail: detail.clone(),
                                },
                                format!(
                                    "Refusing desktop bind mount outside locked boot policy: {detail}"
                                ),
                            ));
                        }
                    }
                }

                let tracked_mounts =
                    std::cell::RefCell::new(crate::boot_stage::TrackedBootMounts::default());
                let pivot = self
                    .with_page_scope(
                        false,
                        crate::boot_stage::pivot_stage1_mounts(
                            &vfs,
                            "/sysroot",
                            attempt.sysroot,
                            active_moves,
                            Some(&tracked_mounts),
                            async {
                                if let Some(o) = opts.as_ref() {
                                    for bm in &o.bind_mounts {
                                        let (dst, ids) =
                                            crate::linux_boot::validate_and_apply_boot_bind_mount_tracked(
                                                &vfs,
                                                "",
                                                &bm.source,
                                                &bm.target,
                                                bm.read_only,
                                                &locked_policy,
                                            )
                                            .await?;
                                        tracked_mounts.borrow_mut().record(dst, ids);
                                    }
                                }
                                banners.extend(
                                    crate::linux_boot::mount_local_fstab_entries_with_policy_tracked(
                                        &vfs,
                                        !mounted_root_rdonly && !info.ephemeral_if_unmodified,
                                        Some(&locked_policy),
                                        &active_crypt_set,
                                        Some(&tracked_mounts),
                                    )
                                    .await?,
                                );
                                if mounted_root_is_cloud
                                    && !self.boot_cloud_session_is_current(boot_cloud_gen)
                                {
                                    return Err(Errno::ESTALE.into());
                                }
                                // Phase 4 (#135): Auto-merge Stage 2 `confext` & `sysext` once
                                // `/var` and `/etc/fstab` mounts are live! Track any newly created
                                // overlay `MountId`s in `tracked_mounts` so pre-promotion rollback
                                // unwinds them cleanly on failure.
                                let ext_state = Rc::clone(&self.vfs_rt.borrow().ext_state);
                                let pre_overlay_ids = ext_state.borrow().overlay_mount_ids.clone();
                                let ext_res = crate::ext_bridge::auto_merge_stage2_extensions(
                                    &vfs,
                                    &ext_state,
                                    security.trust.clone(),
                                    now_secs(),
                                )
                                .await;
                                {
                                    let st = ext_state.borrow();
                                    let mut tm = tracked_mounts.borrow_mut();
                                    for (hier, &id) in &st.overlay_mount_ids {
                                        if pre_overlay_ids.get(hier) != Some(&id) {
                                            tm.record(hier.clone(), vec![id]);
                                        }
                                    }
                                }
                                let ext_warnings = ext_res?;
                                banners.extend(ext_warnings);
                                if mounted_root_is_cloud
                                    && !self.boot_cloud_session_is_current(boot_cloud_gen)
                                {
                                    return Err(Errno::ESTALE.into());
                                }
                                Ok(())
                            },
                        ),
                    )
                    .await;
                if let Err(e) = pivot {
                    if tracked_mounts.borrow().blocked_rollback {
                        attempt.preserve_sysroot_on_cleanup = true;
                    }
                    let detail = e.to_string();
                    let _ = vfs.close(INIT, oldroot_fd).await;
                    return Ok(abort_before_pivot(
                        RecoveryReason::IoError {
                            errno: format!("{:?}", e.errno),
                            detail: detail.clone(),
                        },
                        detail,
                    ));
                }
                attempt.clear_sysroot_handoff();
                oldroot = Some((oldroot_fd, oldroot_dev));
                let set_active_res = {
                    let mut rt = self.vfs_rt.borrow_mut();
                    rt.usr_fs_id = usr_fs_id;
                    rt.usr_blob_paths = Rc::new(usr_blob_paths);
                    rt.trusted_service_digests = trusted_service_digests;
                    if let Some(active) = active_boot_entry_opt {
                        rt.try_set_active_boot_entry(active)
                    } else {
                        Ok(())
                    }
                };
                if let Err(e) = set_active_res {
                    let _ = vfs.close(INIT, oldroot_fd).await;
                    return Ok(fail_to_stage0(
                        abi::boot::Stage1FailureKind::NotBootable,
                        e.to_string(),
                        Some(format!("{:?}", e.errno)),
                        None,
                        chosen_bls_entry.id.clone(),
                    ));
                }
            }
        }

        let acct_uid = account.uid;
        let acct_gid = account.gid;
        if mounted_root_is_cloud {
            profile.default_user = account.user.clone();
        }
        let handoff_stage1 = oldroot.is_none();
        {
            let mut rt = self.vfs_rt.borrow_mut();
            attempt.crypt_mappers.clear();
            attempt.policy_locked = false;
            attempt.cloud_esp.take();
            rt.root_cowfs = attempt.root.take();
            rt.root_dirty_guard = attempt.root_dirty.take();
            rt.dps_cowfs = std::mem::take(&mut attempt.dps);
            rt.dps_dirty_guards = std::mem::take(&mut attempt.dps_dirty);
            rt.esp_mount_read_only = esp_mount_ro_final;
            rt.esp_cowfs = attempt.esp.take().map(|e| e.fs);
            rt.esp_dirty_guard = attempt.esp_dirty.take();
            rt.mounted_root = Some(info);
            rt.boot_profile = profile.clone();
            rt.boot_stage = if handoff_stage1 {
                BootStage::Stage1
            } else {
                BootStage::Stage2
            };
            rt.stage1_failure = None;
            rt.stage1_failure_errno = None;
            rt.recovery = None;
            rt.banners = banners;
        }
        self.apply_account_update(account);
        let is_cloudfs_root = mounted_root_fstype == FsType::Cloud;
        {
            let mut st = self.state.borrow_mut();
            st.cloud_root_active = is_cloudfs_root;
            st.table.set_init_cloud_access(is_cloudfs_root);
            let ep = st.account_epoch;
            st.proc_account_epoch.insert(INIT, ep);
        }
        let _ = self.proc_set_creds(INIT, 0, 0, vec![0], None, is_cloudfs_root);
        let cloud_meta = {
            let mut st = self.state.borrow_mut();
            let acct_gen = st.account_epoch;
            if mounted_root_is_cloud
                && st.cloud_session_gen == boot_cloud_gen
                && let Some(ref mut cs) = st.cloud_session
            {
                cs.cloud_user = profile.default_user.clone();
                cs.local_uid = acct_uid;
                cs.login_generation = acct_gen;
                Some((
                    cs.cloud_user.clone(),
                    cs.cloud_uid,
                    cs.scope.clone(),
                    cs.signed_in_at,
                ))
            } else {
                None
            }
        };
        if let Some((oldroot_fd, oldroot_dev)) = oldroot {
            let mut reclaimed = 0;
            unlink_oldroot_bounded(&vfs, oldroot_fd, oldroot_dev, &mut reclaimed).await;
            let _ = vfs.close(INIT, oldroot_fd).await;
            self.vfs_rt.borrow_mut().stage1_reclaimed_entries = reclaimed;
        } else {
            self.vfs_rt.borrow_mut().stage1_reclaimed_entries = stage1_entries_seeded;
        }
        if mounted_root_is_cloud {
            let profile_bytes =
                serde_json::to_vec_pretty(&profile).unwrap_or_else(|_| b"{}".to_vec());
            let _ = write_file_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await;
            if let Some((cloud_user, cloud_uid, scope, signed_in_at)) = cloud_meta {
                let user_run_dir = format!("/run/user/{acct_uid}");
                let _ = ensure_dir_vfs(&vfs, "/run/user", 0o755).await;
                let _ = ensure_dir_vfs(&vfs, &user_run_dir, 0o700).await;
                let _ = vfs
                    .setattrat(
                        INIT,
                        StartAnchor::Root,
                        &user_run_dir,
                        &SetAttr {
                            uid: Some(acct_uid),
                            gid: Some(acct_gid),
                            ..SetAttr::default()
                        },
                        false,
                    )
                    .await;
                let creds_path = format!("{user_run_dir}/cloud-creds.json");
                let creds_bytes = serde_json::to_vec_pretty(&json!({
                    "signed_in": true,
                    "cloud_user": cloud_user,
                    "cloud_uid": cloud_uid,
                    "scope": scope,
                    "signed_in_at": signed_in_at,
                }))
                .unwrap_or_else(|_| b"{}".to_vec());
                let _ = write_file_vfs(&vfs, &creds_path, &creds_bytes, 0o600).await;
                let _ = vfs
                    .setattrat(
                        INIT,
                        StartAnchor::Root,
                        &creds_path,
                        &SetAttr {
                            uid: Some(acct_uid),
                            gid: Some(acct_gid),
                            ..SetAttr::default()
                        },
                        false,
                    )
                    .await;
            }
            if !handoff_stage1 {
                self.vfs_rt.borrow_mut().clear_negative_account_caches();
                self.with_page_scope(false, self.refresh_local_account_caches(&vfs))
                    .await;
            }
        } else if !handoff_stage1 {
            self.vfs_rt.borrow_mut().clear_negative_account_caches();
            self.refresh_local_account_caches(&vfs).await;
        }
        if handoff_stage1 {
            let profile_bytes =
                serde_json::to_vec_pretty(&profile).unwrap_or_else(|_| b"{}".to_vec());
            let _ = write_file_vfs(&vfs, BOOT_PROFILE_PATH, &profile_bytes, 0o444).await;
        }
        Ok(self.boot_status_json().to_string())
    }
}
