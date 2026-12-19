//! Native `/dev/homed-ctl` (`0x5457_0501..=0x5457_050b`) controller managing portable
//! `ML-DSA-87`-signed `systemd-homed` accounts (`60001..=60513`), local LUKS2 `<user>.home`
//! encrypted RW `os-cowfs` volumes over `DmCryptBlockBacking`, and atomic `/run/systemd/userdb`
//! projections (Phase 4 #135).

use crate::homed_seam::{
    HomedError, HomedRegistry, TrustedHomedSignerStore, parse_signed_homed_record_strict,
    verify_argon2id_phc, verify_identity_matches_token, verify_signed_homed_record,
};
use abi::Errno;
use abi::contract::mount_flags;
use abi::fs::{Access, FileType, OpenOptions, SetAttr, WriteAt};
use abi::homed::{
    HOMED_IOC_ACTIVATE, HOMED_IOC_CREATE, HOMED_IOC_DEACTIVATE, HOMED_IOC_ENROLL_SIGNER,
    HOMED_IOC_EXPORT, HOMED_IOC_IMPORT, HOMED_IOC_INSPECT, HOMED_IOC_LIST, HOMED_IOC_PASSWD,
    HOMED_IOC_REMOVE, HOMED_IOC_UPDATE, HOMED_LUKS_CIPHER, HOMED_RECORD_FORMAT,
    HOMED_USERDB_DIR, HOMED_USERDB_GROUP, HOMED_USERDB_PASSWD, HomedActivateReq,
    HomedActivateResp, HomedCreateReq, HomedCreateResp, HomedDeactivateReq, HomedDeactivateResp,
    HomedEnrollSignerReq, HomedEnrollSignerResp, HomedExportReq, HomedExportResp, HomedImportReq,
    HomedImportResp, HomedInspectReq, HomedInspectResp, HomedListReq, HomedListResp,
    HomedPasswdReq, HomedPasswdResp, HomedRemoveReq, HomedRemoveResp, HomedStorage,
    HomedUpdateReq, HomedUpdateResp, HomedUserState, HomedUserSummary, SignedHomedRecord,
    valid_homed_username,
};
use os_cowfs::{
    BlockStore, CowFs, CowFsConfig, CowFsOpenMode, DmCryptBlockBacking, VolumeId, WriterMode,
    format_block_store, open_block_store,
};
use os_kernel::accounts::{GroupEntry, PasswdEntry, parse_group, parse_passwd};
use os_luks2::header::{BinaryHeader, LUKS2_BIN_HDR_LEN, LoadedHeaders, load_headers};
use os_luks2::kdf::{KdfLimits, KdfParams};
use os_luks2::{
    FormatOptions, add_passphrase_keyslot_with_limits, format_to_writer,
    kill_keyslot_and_put_token, open_from_reader, write_token,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::rc::Rc;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use vfs::drivers::dmcrypt::DmCryptRegistry;
use vfs::{
    Cred, Filesystem, FsType, MountBacking, MountFlags, MountId, OverlayLayer, RenameFlags,
    StartAnchor, Vfs,
};
use zeroize::{Zeroize, Zeroizing};

/// Character device `rdev` string registered by `DevTmpFs` for `/dev/homed-ctl`.
pub const HOMED_CTL_RDEV: &str = "homed-ctl";
/// Maximum serialized JSON payload accepted on `/dev/homed-ctl` ioctls (256 KiB).
pub const MAX_HOMED_IOCTL_BYTES: usize = 256 * 1024;
/// LUKS2 metadata area size (64 KiB) accommodating the ~7 KiB `ML-DSA-87` signed header token.
pub const HOMED_LUKS_HDR_SIZE: u64 = 65_536;
/// Compact LUKS2 data offset (`1 MiB`) used for local `<user>.home` images `< 32 MiB`.
const HOMED_COMPACT_DATA_OFFSET: u64 = 1024 * 1024;
/// Hard ceiling on LUKS2 dual-header bytes (`2 * 4 MiB` spec max).
const MAX_LUKS_DUAL_HEADER_BYTES: u64 = 8 * 1024 * 1024;
/// Hard ceiling on LUKS2 `data_offset` (`16 MiB` standard LUKS2 data offset) so header+keyslot
/// windows stay strictly bounded and NEVER read/overwrite encrypted payload bytes `>= data_offset`.
const MAX_LUKS_DATA_OFFSET: u64 = 16 * 1024 * 1024;
/// Default local `<user>.home` LUKS2 image size (16 MiB).
pub const HOMED_DEFAULT_IMAGE_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum local `<user>.home` LUKS2 image size (4 MiB).
pub const HOMED_MIN_IMAGE_BYTES: u64 = 4 * 1024 * 1024;
/// Maximum local `<user>.home` LUKS2 image size (4 GiB).
pub const HOMED_MAX_IMAGE_BYTES: u64 = 4 * 1024 * 1024 * 1024;
/// Encrypted identity filename stored inside the unlocked user home (`0600 root:root`).
pub const HOMED_IDENTITY_FILENAME: &str = ".identity";
/// Root-owned `0700` persistent state directory for pending LUKS2 keyslot rotation metadata
/// (`/var/lib/os/homed/<user>.pending-keyslots.json`, `R5-H10`).
pub const HOMED_STATE_DIR: &str = "/var/lib/os/homed";
/// Maximum serialized byte size for `/var/lib/os/homed/<user>.pending-keyslots.json` (64 KiB).
const MAX_PENDING_KEYSLOTS_BYTES: usize = 64 * 1024;

/// Durably persisted pending LUKS2 keyslot rotation/pruning state for one `homed` user
/// (`/var/lib/os/homed/<user>.pending-keyslots.json`, root-owned `0o600`, `R5-H10`).
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PendingKeyslotState {
    pub luks_uuid: String,
    #[serde(default)]
    pub candidate_pair: Option<(String, String)>,
    #[serde(default)]
    pub stale_slots: Vec<String>,
}

static USERDB_SEQ: AtomicU64 = AtomicU64::new(1);

/// Returns `true` when `request` is one of the eleven `/dev/homed-ctl` ioctl numbers.
pub fn is_homed_ctl_ioctl(request: u32) -> bool {
    matches!(
        request,
        HOMED_IOC_LIST
            | HOMED_IOC_INSPECT
            | HOMED_IOC_CREATE
            | HOMED_IOC_ACTIVATE
            | HOMED_IOC_DEACTIVATE
            | HOMED_IOC_PASSWD
            | HOMED_IOC_UPDATE
            | HOMED_IOC_REMOVE
            | HOMED_IOC_EXPORT
            | HOMED_IOC_IMPORT
            | HOMED_IOC_ENROLL_SIGNER
    )
}

pub type DmCowFs = Rc<CowFs<BlockStore<DmCryptBlockBacking>, BlockStore<DmCryptBlockBacking>>>;

/// Runtime mount bookkeeping for one active `homed` user.
pub struct ActiveHomedMount {
    pub mapper_name: String,
    pub mount_id: MountId,
    pub mount_path: String,
    pub image_path: String,
    pub cowfs: DmCowFs,
}

/// Complete native `systemd-homed` controller state owned by `KernelActor`.
#[derive(Default)]
pub struct NativeHomedController {
    pub signers: TrustedHomedSignerStore,
    pub registry: HomedRegistry,
    pub active_mounts: BTreeMap<String, ActiveHomedMount>,
    pub esp_fs: Option<crate::kernel_actor::NativeEspVolume>,
    /// Explicitly recorded stale LUKS2 keyslot IDs bound to `(user_name, luks_uuid)` from an
    /// actual failed `HOMED_IOC_PASSWD` Phase 3 `kill_keyslot_and_put_token` (or failed Phase 2
    /// unaccepted-slot cleanup after durable old-identity rollback). Pruned exclusively on
    /// matching `(user_name, luks_uuid)` while strictly excluding `keep_slot_id`, preserving all
    /// legitimate secondary/recovery keyslots (`R4-H5`).
    pub stale_keyslots: BTreeMap<(String, String), Vec<String>>,
    #[cfg(test)]
    pub(crate) fail_passwd_phase1_persist: Option<Errno>,
    #[cfg(test)]
    pub(crate) fail_passwd_phase2: Option<Errno>,
    #[cfg(test)]
    pub(crate) fail_passwd_phase2_commit: Option<Errno>,
    #[cfg(test)]
    pub(crate) fail_passwd_phase2_post_commit: Option<Errno>,
    #[cfg(test)]
    pub(crate) fail_passwd_phase2_rollback: Option<Errno>,
    #[cfg(test)]
    pub(crate) fail_passwd_phase3: Option<Errno>,
    #[cfg(test)]
    pub(crate) fail_userdb_group_rename: Option<Errno>,
    #[cfg(test)]
    pub(crate) fail_userdb_rollback_rename: Option<Errno>,
}

impl NativeHomedController {
    fn record_stale_keyslot(&mut self, user_name: &str, luks_uuid: &str, slot_id: &str) {
        let entry = self
            .stale_keyslots
            .entry((user_name.to_string(), luks_uuid.to_string()))
            .or_default();
        if !entry.iter().any(|s| s == slot_id) {
            entry.push(slot_id.to_string());
        }
    }

    fn clear_stale_keyslots_for_user(&mut self, user_name: &str) {
        self.stale_keyslots.retain(|(u, _), _| u != user_name);
    }

    fn stale_keyslots_for(&self, user_name: &str, luks_uuid: &str) -> Vec<String> {
        self.stale_keyslots
            .get(&(user_name.to_string(), luks_uuid.to_string()))
            .cloned()
            .unwrap_or_default()
    }

    fn update_stale_keyslots_after_prune(
        &mut self,
        user_name: &str,
        luks_uuid: &str,
        remaining: Vec<String>,
    ) {
        let key = (user_name.to_string(), luks_uuid.to_string());
        if remaining.is_empty() {
            self.stale_keyslots.remove(&key);
        } else {
            self.stale_keyslots.insert(key, remaining);
        }
    }
}

/// Guard zeroizing sensitive string fields inside a `serde_json::Value` on `Drop`.
struct HomedArgGuard(Value);

impl Drop for HomedArgGuard {
    fn drop(&mut self) {
        match &mut self.0 {
            Value::String(s) => s.zeroize(),
            Value::Object(obj) => {
                for key in ["passphrase", "old_passphrase", "new_passphrase"] {
                    if let Some(Value::String(s)) = obj.get_mut(key) {
                        s.zeroize();
                    }
                }
                if let Some(sr) = obj.get_mut("signed_record").and_then(Value::as_object_mut)
                    && let Some(priv_obj) = sr.get_mut("privileged").and_then(Value::as_object_mut)
                    && let Some(arr) = priv_obj
                        .get_mut("hashed_password")
                        .and_then(Value::as_array_mut)
                {
                    for item in arr {
                        if let Value::String(s) = item {
                            s.zeroize();
                        }
                    }
                }
            }
            _ => {}
        }
    }
}

fn zeroize_signed_record_secrets(signed: &mut SignedHomedRecord) {
    if let Some(ref mut priv_sec) = signed.privileged {
        for h in &mut priv_sec.hashed_password {
            h.zeroize();
        }
    }
}

/// Encode a secret-free LUKS2 header token bound to `keyslots` (use active keyslot IDs so token
/// `"keyslots"` never dangles on deleted slots after `change_passphrase`, `H15`).
pub fn encode_luks2_homed_token_for_keyslots(
    signed: &SignedHomedRecord,
    keyslots: &[String],
) -> Result<Value, HomedError> {
    if signed.privileged.is_some() {
        return Err(HomedError::TokenContainsPrivileged);
    }
    signed.validate().map_err(HomedError::InvalidRecord)?;
    Ok(json!({
        "type": HOMED_RECORD_FORMAT,
        "keyslots": keyslots,
        "record": signed.record,
        "signature": signed.signature,
    }))
}

/// Encode a secret-free LUKS2 header token matching browser↔native portability (`#1315`).
pub fn encode_luks2_homed_token(signed: &SignedHomedRecord) -> Result<Value, HomedError> {
    encode_luks2_homed_token_for_keyslots(signed, &[])
}

fn verify_password_matches_privileged(
    signed: &SignedHomedRecord,
    password: &[u8],
) -> Result<(), abi::Error> {
    let priv_sec = signed.privileged.as_ref().ok_or_else(|| {
        abi::Error::because(
            Errno::EINVAL,
            "signed homed record missing privileged.hashed_password",
        )
    })?;
    if priv_sec.hashed_password.is_empty() {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "signed homed record has empty privileged.hashed_password",
        ));
    }
    let mut matched = false;
    for phc in &priv_sec.hashed_password {
        if verify_argon2id_phc(password, phc) {
            matched = true;
        }
    }
    if !matched {
        return Err(abi::Error::because(
            Errno::EACCES,
            "passphrase does not match signed record privileged.hashed_password",
        ));
    }
    Ok(())
}

fn decode_ioctl_arg_bytes(val: &Value) -> Result<Zeroizing<Vec<u8>>, abi::Error> {
    let bytes = match val {
        Value::Null => b"{}".to_vec(),
        Value::String(s) => s.as_bytes().to_vec(),
        other => serde_json::to_vec(other).map_err(|_| abi::Error::new(Errno::EINVAL))?,
    };
    if bytes.len() > MAX_HOMED_IOCTL_BYTES {
        return Err(abi::Error::new(Errno::EFBIG));
    }
    Ok(Zeroizing::new(bytes))
}

/// Decode and strictly validate a secret-free LUKS2 header token (rejecting any `"privileged"`
/// field and accepting either direct `{record, signature}` or `"signed_record"` / `"user_record"`
/// wrapper for cross-host portability).
pub fn decode_luks2_homed_token(
    tokens: &BTreeMap<String, Value>,
) -> Result<SignedHomedRecord, HomedError> {
    let tok = tokens
        .get("0")
        .or_else(|| {
            tokens.values().find(|v| {
                v.get("type")
                    .and_then(Value::as_str)
                    .is_some_and(|t| {
                        matches!(t, HOMED_RECORD_FORMAT | "systemd-homed" | "os-homed-record-v1")
                    })
            })
        })
        .ok_or_else(|| HomedError::InvalidRecord("missing LUKS2 homed identity token".into()))?;
    let obj = tok
        .as_object()
        .ok_or_else(|| HomedError::InvalidRecord("LUKS2 homed token must be a JSON object".into()))?;
    if obj.contains_key("privileged") {
        return Err(HomedError::TokenContainsPrivileged);
    }
    let candidate = if let Some(inner) = obj.get("signed_record").or_else(|| obj.get("user_record"))
    {
        if inner.as_object().is_some_and(|m| m.contains_key("privileged")) {
            return Err(HomedError::TokenContainsPrivileged);
        }
        inner.clone()
    } else {
        json!({
            "record": obj.get("record").cloned().unwrap_or(Value::Null),
            "signature": obj.get("signature").cloned().unwrap_or(Value::Null),
        })
    };
    let raw = serde_json::to_vec(&candidate)
        .map_err(|e| HomedError::InvalidRecord(format!("encode token record: {e}")))?;
    let parsed = parse_signed_homed_record_strict(&raw)?;
    if parsed.privileged.is_some() {
        return Err(HomedError::TokenContainsPrivileged);
    }
    Ok(parsed)
}

fn map_luks_err(err: os_luks2::Luks2Error) -> abi::Error {
    match err {
        os_luks2::Luks2Error::WrongPassphrase => {
            abi::Error::because(Errno::EACCES, "wrong LUKS2 passphrase")
        }
        os_luks2::Luks2Error::InvalidArgument(m) | os_luks2::Luks2Error::InvalidHeader(m) => {
            abi::Error::because(Errno::EINVAL, m)
        }
        os_luks2::Luks2Error::Unsupported(m) => abi::Error::because(Errno::EOPNOTSUPP, m),
        other => abi::Error::because(Errno::EIO, other.to_string()),
    }
}

fn is_clean_abs_path(path: &str) -> bool {
    path.starts_with('/')
        && path.len() <= abi::PATH_MAX
        && !path.contains('\0')
        && !path.chars().any(char::is_control)
        && path != "/"
        && !path.ends_with('/')
        && path[1..]
            .split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != ".." && seg.len() <= abi::NAME_MAX)
}

async fn read_static_passwd_group(
    vfs: &Vfs,
) -> Result<(Vec<PasswdEntry>, Vec<GroupEntry>), abi::Error> {
    let pw_bytes = match crate::accounts::read_vfs_file_as_root(vfs, "/etc/passwd").await {
        Ok(bytes) => bytes,
        Err(Errno::ENOENT) => Vec::new(),
        Err(e) => return Err(abi::Error::from(e)),
    };
    let gr_bytes = match crate::accounts::read_vfs_file_as_root(vfs, "/etc/group").await {
        Ok(bytes) => bytes,
        Err(Errno::ENOENT) => Vec::new(),
        Err(e) => return Err(abi::Error::from(e)),
    };
    let pw_text = std::str::from_utf8(&pw_bytes).map_err(|_| abi::Error::from(Errno::EINVAL))?;
    let gr_text = std::str::from_utf8(&gr_bytes).map_err(|_| abi::Error::from(Errno::EINVAL))?;
    Ok((parse_passwd(pw_text)?, parse_group(gr_text)?))
}

async fn ensure_dir_0755_root_no_symlink(vfs: &Vfs, path: &str) -> Result<(), abi::Error> {
    let mut cur = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        match vfs.statat(1, StartAnchor::Root, &cur, false).await {
            Ok(st) => {
                if !st.is_dir() {
                    return Err(abi::Error::because(
                        Errno::ENOTDIR,
                        format!("{cur} is not a real directory"),
                    ));
                }
            }
            Err(Errno::ENOENT) => {
                vfs.mkdirat(1, StartAnchor::Root, &cur, 0o755)
                    .await
                    .map_err(abi::Error::from)?;
                let _ = vfs
                    .setattrat(
                        1,
                        StartAnchor::Root,
                        &cur,
                        &SetAttr {
                            mode: Some(0o755),
                            uid: Some(0),
                            gid: Some(0),
                            ..SetAttr::default()
                        },
                        false,
                    )
                    .await;
            }
            Err(e) => return Err(abi::Error::from(e)),
        }
    }
    Ok(())
}

/// Pre-staged rollback state for `/run/systemd/userdb/{passwd,group}` (`R3-M5`), enabling
/// zero-allocation single-`renameat` rollback of both files if a later step (such as non-lazy
/// home unmount) fails after userdb publication.
struct UserdbRollback {
    passwd_rb_tmp: Option<String>,
    group_rb_tmp: Option<String>,
}

impl UserdbRollback {
    async fn discard(self, vfs: &Vfs) {
        if let Some(p) = self.passwd_rb_tmp {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &p, false).await;
        }
        if let Some(g) = self.group_rb_tmp {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &g, false).await;
        }
    }

    async fn rollback(
        self,
        vfs: &Vfs,
        #[cfg(test)] inject_fail: Option<Errno>,
    ) -> Result<(), String> {
        let mut errs = Vec::new();
        let rb_passwd_res: Result<(), Errno> = {
            #[cfg(test)]
            if let Some(errno) = inject_fail {
                Err(errno)
            } else {
                match self.passwd_rb_tmp {
                    Some(ref p) => {
                        vfs.renameat(
                            1,
                            StartAnchor::Root,
                            p,
                            StartAnchor::Root,
                            HOMED_USERDB_PASSWD,
                            RenameFlags::empty(),
                        )
                        .await
                    }
                    None => match vfs
                        .unlinkat(1, StartAnchor::Root, HOMED_USERDB_PASSWD, false)
                        .await
                    {
                        Ok(()) | Err(Errno::ENOENT) => Ok(()),
                        Err(e) => Err(e),
                    },
                }
            }
            #[cfg(not(test))]
            match self.passwd_rb_tmp {
                Some(ref p) => {
                    vfs.renameat(
                        1,
                        StartAnchor::Root,
                        p,
                        StartAnchor::Root,
                        HOMED_USERDB_PASSWD,
                        RenameFlags::empty(),
                    )
                    .await
                }
                None => match vfs
                    .unlinkat(1, StartAnchor::Root, HOMED_USERDB_PASSWD, false)
                    .await
                {
                    Ok(()) | Err(Errno::ENOENT) => Ok(()),
                    Err(e) => Err(e),
                },
            }
        };
        if let Err(e) = rb_passwd_res {
            // `R4-M4`: Retain the staged rollback copy until restoration succeeds so double-fault
            // recovery never destroys the last backup copy of `/run/systemd/userdb/passwd`.
            let detail = match self.passwd_rb_tmp {
                Some(ref p) => format!("restore {HOMED_USERDB_PASSWD}: {e:?} (retained recovery copy at {p})"),
                None => format!("restore {HOMED_USERDB_PASSWD}: {e:?}"),
            };
            errs.push(detail);
        }
        let rb_group_res: Result<(), Errno> = match self.group_rb_tmp {
            Some(ref g) => {
                vfs.renameat(
                    1,
                    StartAnchor::Root,
                    g,
                    StartAnchor::Root,
                    HOMED_USERDB_GROUP,
                    RenameFlags::empty(),
                )
                .await
            }
            None => match vfs
                .unlinkat(1, StartAnchor::Root, HOMED_USERDB_GROUP, false)
                .await
            {
                Ok(()) | Err(Errno::ENOENT) => Ok(()),
                Err(e) => Err(e),
            },
        };
        if let Err(e) = rb_group_res {
            // `R4-M4`: Retain the staged rollback copy until restoration succeeds.
            let detail = match self.group_rb_tmp {
                Some(ref g) => format!("restore {HOMED_USERDB_GROUP}: {e:?} (retained recovery copy at {g})"),
                None => format!("restore {HOMED_USERDB_GROUP}: {e:?}"),
            };
            errs.push(detail);
        }
        if errs.is_empty() {
            Ok(())
        } else {
            Err(errs.join("; "))
        }
    }
}

/// Staged two-file projection for `/run/systemd/userdb/{passwd,group}` (`R2-M19` / `R3-M5`):
/// writes and fsyncs BOTH replacement temp files AND pre-staged rollback copies before touching
/// either live file, so second-rename rollback (and post-publish unmount-failure rollback) uses
/// single in-directory `renameat` with zero new file writes and explicitly surfaces any failure.
struct StagedUserdbProjection {
    passwd_tmp: String,
    group_tmp: String,
    passwd_rb_tmp: Option<String>,
    group_rb_tmp: Option<String>,
}

impl StagedUserdbProjection {
    async fn stage(vfs: &Vfs, registry: &HomedRegistry) -> Result<Self, abi::Error> {
        ensure_dir_0755_root_no_symlink(vfs, HOMED_USERDB_DIR).await?;
        let prev_passwd = match crate::accounts::read_vfs_file_as_root(vfs, HOMED_USERDB_PASSWD).await
        {
            Ok(bytes) => Some(bytes),
            Err(Errno::ENOENT) => None,
            Err(e) => return Err(abi::Error::from(e)),
        };
        let prev_group = match crate::accounts::read_vfs_file_as_root(vfs, HOMED_USERDB_GROUP).await
        {
            Ok(bytes) => Some(bytes),
            Err(Errno::ENOENT) => None,
            Err(e) => return Err(abi::Error::from(e)),
        };
        let passwd_text = registry.render_userdb_passwd();
        let group_text = registry.render_userdb_group();
        let passwd_tmp =
            stage_temp_root_file(vfs, HOMED_USERDB_DIR, "passwd", passwd_text.as_bytes(), 0o644)
                .await?;
        let group_tmp = match stage_temp_root_file(
            vfs,
            HOMED_USERDB_DIR,
            "group",
            group_text.as_bytes(),
            0o644,
        )
        .await
        {
            Ok(p) => p,
            Err(e) => {
                let _ = vfs.unlinkat(1, StartAnchor::Root, &passwd_tmp, false).await;
                return Err(e);
            }
        };
        let passwd_rb_tmp = match prev_passwd {
            Some(ref prev) => {
                match stage_temp_root_file(vfs, HOMED_USERDB_DIR, "passwd-rb", prev, 0o644).await {
                    Ok(p) => Some(p),
                    Err(e) => {
                        let _ = vfs.unlinkat(1, StartAnchor::Root, &passwd_tmp, false).await;
                        let _ = vfs.unlinkat(1, StartAnchor::Root, &group_tmp, false).await;
                        return Err(e);
                    }
                }
            }
            None => None,
        };
        let group_rb_tmp = match prev_group {
            Some(ref prev) => {
                match stage_temp_root_file(vfs, HOMED_USERDB_DIR, "group-rb", prev, 0o644).await {
                    Ok(p) => Some(p),
                    Err(e) => {
                        let _ = vfs.unlinkat(1, StartAnchor::Root, &passwd_tmp, false).await;
                        let _ = vfs.unlinkat(1, StartAnchor::Root, &group_tmp, false).await;
                        if let Some(ref rb) = passwd_rb_tmp {
                            let _ = vfs.unlinkat(1, StartAnchor::Root, rb, false).await;
                        }
                        return Err(e);
                    }
                }
            }
            None => None,
        };
        Ok(Self {
            passwd_tmp,
            group_tmp,
            passwd_rb_tmp,
            group_rb_tmp,
        })
    }

    async fn cleanup(self, vfs: &Vfs) {
        let _ = vfs.unlinkat(1, StartAnchor::Root, &self.passwd_tmp, false).await;
        let _ = vfs.unlinkat(1, StartAnchor::Root, &self.group_tmp, false).await;
        if let Some(p) = self.passwd_rb_tmp {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &p, false).await;
        }
        if let Some(g) = self.group_rb_tmp {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &g, false).await;
        }
    }

    async fn commit_reversible_inner(
        self,
        vfs: &Vfs,
        #[cfg(test)] inject_group_fail: Option<Errno>,
        #[cfg(test)] inject_rb_fail: Option<Errno>,
    ) -> Result<UserdbRollback, abi::Error> {
        if let Err(e) = vfs
            .renameat(
                1,
                StartAnchor::Root,
                &self.passwd_tmp,
                StartAnchor::Root,
                HOMED_USERDB_PASSWD,
                RenameFlags::empty(),
            )
            .await
        {
            self.cleanup(vfs).await;
            return Err(abi::Error::from(e));
        }
        let group_rename_res = {
            #[cfg(test)]
            if let Some(errno) = inject_group_fail {
                Err(errno)
            } else {
                vfs.renameat(
                    1,
                    StartAnchor::Root,
                    &self.group_tmp,
                    StartAnchor::Root,
                    HOMED_USERDB_GROUP,
                    RenameFlags::empty(),
                )
                .await
            }
            #[cfg(not(test))]
            vfs.renameat(
                1,
                StartAnchor::Root,
                &self.group_tmp,
                StartAnchor::Root,
                HOMED_USERDB_GROUP,
                RenameFlags::empty(),
            )
            .await
        };
        if let Err(e) = group_rename_res {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &self.group_tmp, false).await;
            if let Some(ref g) = self.group_rb_tmp {
                let _ = vfs.unlinkat(1, StartAnchor::Root, g, false).await;
            }
            let rb_res: Result<(), Errno> = {
                #[cfg(test)]
                if let Some(errno) = inject_rb_fail {
                    Err(errno)
                } else {
                    match self.passwd_rb_tmp {
                        Some(ref rb) => {
                            vfs.renameat(
                                1,
                                StartAnchor::Root,
                                rb,
                                StartAnchor::Root,
                                HOMED_USERDB_PASSWD,
                                RenameFlags::empty(),
                            )
                            .await
                        }
                        None => match vfs
                            .unlinkat(1, StartAnchor::Root, HOMED_USERDB_PASSWD, false)
                            .await
                        {
                            Ok(()) | Err(Errno::ENOENT) => Ok(()),
                            Err(err) => Err(err),
                        },
                    }
                }
                #[cfg(not(test))]
                match self.passwd_rb_tmp {
                    Some(ref rb) => {
                        vfs.renameat(
                            1,
                            StartAnchor::Root,
                            rb,
                            StartAnchor::Root,
                            HOMED_USERDB_PASSWD,
                            RenameFlags::empty(),
                        )
                        .await
                    }
                    None => match vfs
                        .unlinkat(1, StartAnchor::Root, HOMED_USERDB_PASSWD, false)
                        .await
                    {
                        Ok(()) | Err(Errno::ENOENT) => Ok(()),
                        Err(err) => Err(err),
                    },
                }
            };
            if let Err(rb_err) = rb_res {
                // `R4-M4`: Keep the staged rollback copy on disk when restoration fails so the
                // previous `/run/systemd/userdb/passwd` contents are never destroyed during a
                // double fault.
                let retained_note = match self.passwd_rb_tmp {
                    Some(ref rb) => format!(" (retained recovery copy at {rb})"),
                    None => String::new(),
                };
                return Err(abi::Error::because(
                    e,
                    format!(
                        "publish {HOMED_USERDB_GROUP} failed ({e:?}); rollback of {HOMED_USERDB_PASSWD} also failed ({rb_err:?}){retained_note}"
                    ),
                ));
            }
            return Err(abi::Error::from(e));
        }
        Ok(UserdbRollback {
            passwd_rb_tmp: self.passwd_rb_tmp,
            group_rb_tmp: self.group_rb_tmp,
        })
    }

    async fn commit(self, vfs: &Vfs) -> Result<(), abi::Error> {
        #[cfg(test)]
        let rb = self.commit_reversible_inner(vfs, None, None).await?;
        #[cfg(not(test))]
        let rb = self.commit_reversible_inner(vfs).await?;
        rb.discard(vfs).await;
        Ok(())
    }
}

/// Atomically project public-only `passwd` & `group` tables (`0644 root:root`, ZERO password
/// hashes!) to `/run/systemd/userdb/{passwd,group}` with rollback on partial failure (`R2-M19`).
pub async fn project_userdb_atomic(vfs: &Vfs, registry: &HomedRegistry) -> Result<(), abi::Error> {
    let staged = StagedUserdbProjection::stage(vfs, registry).await?;
    staged.commit(vfs).await
}

async fn stage_temp_root_file(
    vfs: &Vfs,
    parent_dir: &str,
    stem: &str,
    data: &[u8],
    mode: u16,
) -> Result<String, abi::Error> {
    let seq = USERDB_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = format!("{parent_dir}/.{stem}.tmp.{seq}");
    let fd = vfs
        .openat(
            1,
            StartAnchor::Root,
            &tmp_path,
            abi::O_CREAT | abi::O_EXCL | abi::O_WRONLY | abi::O_NOFOLLOW,
            mode,
        )
        .await
        .map_err(abi::Error::from)?;
    let mut off = 0u64;
    while (off as usize) < data.len() {
        match vfs.pwrite(1, fd, &data[off as usize..], off).await {
            Ok(0) => {
                let _ = vfs.close(1, fd).await;
                let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
                return Err(abi::Error::new(Errno::EIO));
            }
            Ok(n) => off += n as u64,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
                return Err(abi::Error::from(e));
            }
        }
    }
    let _ = vfs.fsync(1, fd).await;
    let _ = vfs.close(1, fd).await;
    let _ = vfs
        .setattrat(
            1,
            StartAnchor::Root,
            &tmp_path,
            &SetAttr {
                mode: Some(mode),
                uid: Some(0),
                gid: Some(0),
                ..SetAttr::default()
            },
            false,
        )
        .await;
    Ok(tmp_path)
}

async fn write_atomic_root_file(
    vfs: &Vfs,
    parent_dir: &str,
    stem: &str,
    final_path: &str,
    data: &[u8],
    mode: u16,
) -> Result<(), abi::Error> {
    let tmp_path = stage_temp_root_file(vfs, parent_dir, stem, data, mode).await?;
    if let Err(e) = vfs
        .renameat(
            1,
            StartAnchor::Root,
            &tmp_path,
            StartAnchor::Root,
            final_path,
            RenameFlags::empty(),
        )
        .await
    {
        let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
        return Err(abi::Error::from(e));
    }
    Ok(())
}

fn pending_keyslots_path(user_name: &str) -> String {
    format!("{HOMED_STATE_DIR}/{user_name}.pending-keyslots.json")
}

async fn fsync_dir_root(vfs: &Vfs, dir_path: &str) -> Result<(), abi::Error> {
    let dir_fd = vfs
        .openat(
            1,
            StartAnchor::Root,
            dir_path,
            abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW,
            0,
        )
        .await
        .map_err(abi::Error::from)?;
    let sync_res = vfs.fsync(1, dir_fd).await;
    let close_res = vfs.close(1, dir_fd).await;
    sync_res.and(close_res).map_err(abi::Error::from)
}

/// Ensure `/var/lib/os/homed` exists as a root-owned `0o700` real directory (with root-owned,
/// non-group/world-writable, non-symlink ancestors), fsyncing every parent directory where a new
/// subdirectory is created (`R5-H10`).
async fn ensure_homed_state_dir_0700(vfs: &Vfs) -> Result<(), abi::Error> {
    for (parent, cur, target_mode, is_final) in [
        ("/", "/var", 0o755u16, false),
        ("/var", "/var/lib", 0o755u16, false),
        ("/var/lib", "/var/lib/os", 0o755u16, false),
        ("/var/lib/os", HOMED_STATE_DIR, 0o700u16, true),
    ] {
        match vfs.statat(1, StartAnchor::Root, cur, false).await {
            Ok(st) => {
                if !st.is_dir() {
                    return Err(abi::Error::because(
                        Errno::ENOTDIR,
                        format!("{cur} must be a real directory (not symlink)"),
                    ));
                }
                if st.uid != 0 || (st.mode & 0o022) != 0 {
                    return Err(abi::Error::because(
                        Errno::EPERM,
                        format!("{cur} must be root-owned and not group/world-writable"),
                    ));
                }
                if is_final && (st.gid != 0 || (st.mode & 0o7777) != 0o700) {
                    vfs.setattrat(
                        1,
                        StartAnchor::Root,
                        cur,
                        &SetAttr {
                            mode: Some(0o700),
                            uid: Some(0),
                            gid: Some(0),
                            ..SetAttr::default()
                        },
                        false,
                    )
                    .await
                    .map_err(abi::Error::from)?;
                }
            }
            Err(Errno::ENOENT) => {
                vfs.mkdirat(1, StartAnchor::Root, cur, target_mode)
                    .await
                    .map_err(abi::Error::from)?;
                vfs.setattrat(
                    1,
                    StartAnchor::Root,
                    cur,
                    &SetAttr {
                        mode: Some(target_mode),
                        uid: Some(0),
                        gid: Some(0),
                        ..SetAttr::default()
                    },
                    false,
                )
                .await
                .map_err(abi::Error::from)?;
                fsync_dir_root(vfs, parent).await?;
            }
            Err(e) => return Err(abi::Error::from(e)),
        }
    }
    Ok(())
}

/// Read-only verification of `/var/lib/os/homed` and its ancestors: returns `Ok(false)` on
/// `ENOENT` with ZERO writes on `@var`, `Err(EPERM/ENOTDIR)` if any existing component is a
/// symlink, non-root, or group/world-writable, and `Ok(true)` when present and safe (`R5-H10`).
async fn verify_homed_state_dir_present_readonly(vfs: &Vfs) -> Result<bool, abi::Error> {
    for cur in ["/var", "/var/lib", "/var/lib/os", HOMED_STATE_DIR] {
        match vfs.statat(1, StartAnchor::Root, cur, false).await {
            Ok(st) => {
                if !st.is_dir() {
                    return Err(abi::Error::because(
                        Errno::ENOTDIR,
                        format!("{cur} must be a real directory (not symlink)"),
                    ));
                }
                if st.uid != 0 || (st.mode & 0o022) != 0 {
                    return Err(abi::Error::because(
                        Errno::EPERM,
                        format!("{cur} must be root-owned and not group/world-writable"),
                    ));
                }
            }
            Err(Errno::ENOENT) => return Ok(false),
            Err(e) => return Err(abi::Error::from(e)),
        }
    }
    Ok(true)
}

/// Atomically and durably persist `/var/lib/os/homed/<user>.pending-keyslots.json` (`0o600`,
/// `root:root`, atomic temp file + `fsync` file + `renameat` + `fsync` dir, `R5-H10`).
async fn persist_pending_keyslots_file(
    vfs: &Vfs,
    user_name: &str,
    state: &PendingKeyslotState,
) -> Result<(), abi::Error> {
    ensure_homed_state_dir_0700(vfs).await?;
    let bytes = serde_json::to_vec_pretty(state)
        .map_err(|e| abi::Error::because(Errno::EIO, format!("serialize pending keyslots: {e}")))?;
    let seq = USERDB_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = format!("{HOMED_STATE_DIR}/.{user_name}.pending-keyslots.tmp.{seq}");
    let final_path = pending_keyslots_path(user_name);
    let fd = vfs
        .openat(
            1,
            StartAnchor::Root,
            &tmp_path,
            abi::O_CREAT | abi::O_EXCL | abi::O_WRONLY | abi::O_NOFOLLOW,
            0o600,
        )
        .await
        .map_err(abi::Error::from)?;
    let write_res: Result<(), abi::Error> = async {
        let mut off = 0u64;
        while (off as usize) < bytes.len() {
            let n = vfs
                .pwrite(1, fd, &bytes[off as usize..], off)
                .await
                .map_err(abi::Error::from)?;
            if n == 0 {
                return Err(abi::Error::new(Errno::EIO));
            }
            off += n as u64;
        }
        vfs.setattrat(
            1,
            StartAnchor::Root,
            &tmp_path,
            &SetAttr {
                mode: Some(0o600),
                uid: Some(0),
                gid: Some(0),
                ..SetAttr::default()
            },
            false,
        )
        .await
        .map_err(abi::Error::from)?;
        vfs.fsync(1, fd).await.map_err(abi::Error::from)?;
        Ok(())
    }
    .await;
    let close_res = vfs.close(1, fd).await.map_err(abi::Error::from);
    if let Err(e) = write_res.and(close_res) {
        let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
        return Err(e);
    }
    if let Err(e) = vfs
        .renameat(
            1,
            StartAnchor::Root,
            &tmp_path,
            StartAnchor::Root,
            &final_path,
            RenameFlags::empty(),
        )
        .await
    {
        let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
        return Err(abi::Error::from(e));
    }
    fsync_dir_root(vfs, HOMED_STATE_DIR).await?;
    Ok(())
}

/// Read-only load of `/var/lib/os/homed/<user>.pending-keyslots.json` (`R5-H10`), refusing
/// symlinks, non-root ownership, or group/world-writable directories/files, and returning
/// `Ok(None)` with ZERO writes on `ENOENT`.
async fn load_pending_keyslots_file(
    vfs: &Vfs,
    user_name: &str,
) -> Result<Option<PendingKeyslotState>, abi::Error> {
    if !verify_homed_state_dir_present_readonly(vfs).await? {
        return Ok(None);
    }
    let path = pending_keyslots_path(user_name);
    let fd = match vfs
        .openat(
            1,
            StartAnchor::Root,
            &path,
            abi::O_RDONLY | abi::O_NOFOLLOW,
            0,
        )
        .await
    {
        Ok(fd) => fd,
        Err(Errno::ENOENT) => return Ok(None),
        Err(e) => return Err(abi::Error::from(e)),
    };
    let read_res: Result<PendingKeyslotState, abi::Error> = async {
        let st = vfs.fstat(1, fd).await.map_err(abi::Error::from)?;
        if !st.is_file() || st.uid != 0 || (st.mode & 0o022) != 0 {
            return Err(abi::Error::because(
                Errno::EPERM,
                format!(
                    "{path} must be a root-owned non-group/world-writable regular file (not symlink)"
                ),
            ));
        }
        if st.size > MAX_PENDING_KEYSLOTS_BYTES as u64 {
            return Err(abi::Error::because(
                Errno::EFBIG,
                format!("{path} exceeds {MAX_PENDING_KEYSLOTS_BYTES} byte limit"),
            ));
        }
        let mut buf = Vec::with_capacity(st.size as usize);
        let mut chunk = [0u8; 4096];
        let mut off = 0u64;
        loop {
            let n = vfs
                .pread(1, fd, &mut chunk, off)
                .await
                .map_err(abi::Error::from)?;
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > MAX_PENDING_KEYSLOTS_BYTES {
                return Err(abi::Error::because(
                    Errno::EFBIG,
                    format!("{path} exceeds {MAX_PENDING_KEYSLOTS_BYTES} byte limit"),
                ));
            }
            buf.extend_from_slice(&chunk[..n]);
            off += n as u64;
        }
        serde_json::from_slice(&buf).map_err(|e| {
            abi::Error::because(
                Errno::EINVAL,
                format!("parse {path}: {e}"),
            )
        })
    }
    .await;
    let _ = vfs.close(1, fd).await;
    read_res.map(Some)
}

/// Durably unlink `/var/lib/os/homed/<user>.pending-keyslots.json` (+ `fsync` dir), performing
/// ZERO writes when the directory or file does not exist (`R5-H10`).
async fn remove_pending_keyslots_file(vfs: &Vfs, user_name: &str) -> Result<(), abi::Error> {
    if !verify_homed_state_dir_present_readonly(vfs).await? {
        return Ok(());
    }
    let path = pending_keyslots_path(user_name);
    match vfs.unlinkat(1, StartAnchor::Root, &path, false).await {
        Ok(()) => fsync_dir_root(vfs, HOMED_STATE_DIR).await,
        Err(Errno::ENOENT) => Ok(()),
        Err(e) => Err(abi::Error::from(e)),
    }
}

/// Resolve pending rotation/stale LUKS2 keyslots strictly after unlocking via `unlocked_slot_id`
/// and verifying `~/.identity` (`R5-H10`).
///
/// Returns `(slots_to_prune, unresolved_candidate_pair, disk_matched_uuid)`:
/// - `slots_to_prune` strictly excludes `unlocked_slot_id` and NEVER touches any untracked
///   secondary/recovery keyslot.
/// - When `candidate_pair == Some((old_slot, new_slot))`:
///   - `unlocked_slot_id == new_slot` => prunes `old_slot`, clears `candidate_pair`.
///   - `unlocked_slot_id == old_slot` => prunes `new_slot`, clears `candidate_pair`.
///   - Otherwise (e.g. unlocked via a recovery slot) => preserves `candidate_pair` untouched.
fn resolve_pending_keyslots_for_unlock(
    disk_state: Option<&PendingKeyslotState>,
    mem_stale: &[String],
    luks_uuid: &str,
    unlocked_slot_id: &str,
) -> (Vec<String>, Option<(String, String)>, bool) {
    let mut to_prune: Vec<String> = Vec::new();
    let mut push_unique = |slot: &str| {
        if slot != unlocked_slot_id && !to_prune.iter().any(|s| s == slot) {
            to_prune.push(slot.to_string());
        }
    };
    for s in mem_stale {
        push_unique(s);
    }
    let mut unresolved_pair: Option<(String, String)> = None;
    let mut disk_matched_uuid = false;
    if let Some(ps) = disk_state
        && ps.luks_uuid == luks_uuid
    {
        disk_matched_uuid = true;
        if let Some((old_slot, new_slot)) = &ps.candidate_pair {
            if unlocked_slot_id == new_slot {
                push_unique(old_slot);
            } else if unlocked_slot_id == old_slot {
                push_unique(new_slot);
            } else {
                unresolved_pair = Some((old_slot.clone(), new_slot.clone()));
            }
        }
        for s in &ps.stale_slots {
            push_unique(s);
        }
    }
    (to_prune, unresolved_pair, disk_matched_uuid)
}

/// Validate `/home` (real root-owned dir, not symlink) and `/home/<user>` (absent or unmounted
/// empty real directory on the same `st_dev` as `/home`) to prevent symlink mount escapes.
async fn prepare_home_mountpoint_no_symlink(vfs: &Vfs, user_name: &str) -> Result<String, abi::Error> {
    let home_st = vfs
        .statat(1, StartAnchor::Root, "/home", false)
        .await
        .map_err(abi::Error::from)?;
    if !home_st.is_dir() || home_st.uid != 0 {
        return Err(abi::Error::because(
            Errno::EPERM,
            "/home must be a root-owned directory (not symlink)",
        ));
    }
    let mount_path = format!("/home/{user_name}");
    match vfs.statat(1, StartAnchor::Root, &mount_path, false).await {
        Ok(st) => {
            if !st.is_dir() {
                return Err(abi::Error::because(
                    Errno::ENOTDIR,
                    format!("{mount_path} is not a real directory"),
                ));
            }
            if st.dev != home_st.dev {
                return Err(abi::Error::because(
                    Errno::EBUSY,
                    format!("{mount_path} is already mounted"),
                ));
            }
            let entries = vfs
                .readdir(1, StartAnchor::Root, &mount_path)
                .await
                .map_err(abi::Error::from)?;
            if entries.iter().any(|e| e.name != "." && e.name != "..") {
                return Err(abi::Error::because(
                    Errno::ENOTEMPTY,
                    format!("{mount_path} must be empty before mounting homed volume"),
                ));
            }
        }
        Err(Errno::ENOENT) => {
            vfs.mkdirat(1, StartAnchor::Root, &mount_path, 0o700)
                .await
                .map_err(abi::Error::from)?;
            let _ = vfs
                .setattrat(
                    1,
                    StartAnchor::Root,
                    &mount_path,
                    &SetAttr {
                        mode: Some(0o700),
                        uid: Some(0),
                        gid: Some(0),
                        ..SetAttr::default()
                    },
                    false,
                )
                .await;
        }
        Err(e) => return Err(abi::Error::from(e)),
    }
    Ok(mount_path)
}

/// Validated LUKS2 header/keyslots geometry parsed strictly from the dual-header window
/// (`0 .. 2 * hdr_size`), strictly below `data_offset` (`B3`).
#[derive(Clone, Debug)]
struct LuksGeometry {
    #[allow(dead_code)]
    hdr_size: u64,
    dual_hdr_len: u64,
    data_offset: u64,
    uuid: String,
}

async fn verify_home_dir_root_owned_no_symlinks(vfs: &Vfs) -> Result<abi::Stat, abi::Error> {
    let home_st = vfs
        .statat(1, StartAnchor::Root, "/home", false)
        .await
        .map_err(abi::Error::from)?;
    if !home_st.is_dir() || home_st.uid != 0 || (home_st.mode & 0o022) != 0 {
        return Err(abi::Error::because(
            Errno::EPERM,
            "/home must be a root-owned non-group/world-writable directory (not symlink)",
        ));
    }
    Ok(home_st)
}

async fn verify_ancestors_no_symlinks(vfs: &Vfs, abs_path: &str) -> Result<(), abi::Error> {
    let parts: Vec<&str> = abs_path.split('/').filter(|s| !s.is_empty()).collect();
    if parts.len() < 2 {
        return Ok(());
    }
    let mut cur = String::new();
    for seg in &parts[..parts.len() - 1] {
        cur.push('/');
        cur.push_str(seg);
        let st = vfs
            .statat(1, StartAnchor::Root, &cur, false)
            .await
            .map_err(abi::Error::from)?;
        if !st.is_dir() {
            return Err(abi::Error::because(
                Errno::ENOTDIR,
                format!("ancestor {cur} must be a real directory (not symlink)"),
            ));
        }
    }
    Ok(())
}

async fn read_range_from_fd(
    vfs: &Vfs,
    fd: u32,
    offset: u64,
    len: usize,
) -> Result<Vec<u8>, abi::Error> {
    let mut out = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let n = vfs
            .pread(1, fd, &mut out[done..], offset + done as u64)
            .await
            .map_err(abi::Error::from)?;
        if n == 0 {
            return Err(abi::Error::because(
                Errno::EINVAL,
                "unexpected EOF reading LUKS2 header window",
            ));
        }
        done += n;
    }
    Ok(out)
}

/// Probe and verify LUKS2 dual headers (`0 .. 2 * hdr_size`, strictly `< data_offset`, e.g.
/// `131_072` bytes for homed images) from an already-open verified FD WITHOUT writing any
/// encrypted payload sectors `>= data_offset` (`B3`).
///
/// When the primary header is corrupt or parses with a bogus smaller `hdr_size` (`R2-M21`), falls
/// back to probing the full bounded dual-header window (`min(file_size, 2 * MAX_HDR)`) so a
/// corrupted primary `hdr_size` can NEVER hide a valid larger secondary header.
async fn probe_luks_dual_headers_from_fd(
    vfs: &Vfs,
    fd: u32,
    file_size: u64,
) -> Result<(LuksGeometry, Vec<u8>, LoadedHeaders), abi::Error> {
    if file_size < (LUKS2_BIN_HDR_LEN as u64) * 2 {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "file too small to contain LUKS2 headers",
        ));
    }
    let first_4k = read_range_from_fd(vfs, fd, 0, LUKS2_BIN_HDR_LEN).await?;
    let first_4k_arr: [u8; LUKS2_BIN_HDR_LEN] = first_4k
        .try_into()
        .map_err(|_| abi::Error::new(Errno::EINVAL))?;

    // Fast path: probe the primary header's advertised dual-header window first.
    let mut loaded_pair: Option<(Vec<u8>, LoadedHeaders)> = None;
    if let Ok(primary_bin) = BinaryHeader::parse_raw(&first_4k_arr, false, 0)
        && let Some(cand_dual_len) = primary_bin.hdr_size.checked_mul(2)
        && cand_dual_len <= MAX_LUKS_DUAL_HEADER_BYTES
        && cand_dual_len <= file_size
    {
        let cand_bytes = read_range_from_fd(vfs, fd, 0, cand_dual_len as usize).await?;
        let mut cur = Cursor::new(cand_bytes.as_slice());
        if let Ok(loaded) = load_headers(&mut cur)
            && let Some(actual_dual) = loaded.active.binary.hdr_size.checked_mul(2)
            && actual_dual <= cand_bytes.len() as u64
        {
            loaded_pair = Some((cand_bytes, loaded));
        }
    }

    // Fallback path (`R2-M21`): primary header is corrupt or advertised a bogus smaller `hdr_size`
    // that truncated a valid larger secondary header. Probe the full bounded dual-header window
    // up to `min(file_size, MAX_LUKS_DUAL_HEADER_BYTES)` (`2 * 4 MiB` spec max).
    let (mut dual_hdr_bytes, loaded) = match loaded_pair {
        Some(pair) => pair,
        None => {
            let fallback_len = file_size.min(MAX_LUKS_DUAL_HEADER_BYTES);
            let fallback_bytes = read_range_from_fd(vfs, fd, 0, fallback_len as usize).await?;
            let mut cur = Cursor::new(fallback_bytes.as_slice());
            let loaded = load_headers(&mut cur).map_err(map_luks_err)?;
            (fallback_bytes, loaded)
        }
    };

    let actual_hdr_size = loaded.active.binary.hdr_size;
    let actual_dual_len = actual_hdr_size
        .checked_mul(2)
        .ok_or_else(|| abi::Error::new(Errno::EINVAL))?;
    let data_offset = loaded
        .active
        .metadata
        .segments
        .values()
        .next()
        .map(|s| s.offset)
        .ok_or_else(|| abi::Error::because(Errno::EINVAL, "LUKS2 header missing crypt segment"))?;
    if actual_dual_len > MAX_LUKS_DUAL_HEADER_BYTES
        || actual_dual_len > dual_hdr_bytes.len() as u64
        || actual_dual_len > data_offset
        || data_offset > file_size
        || data_offset > MAX_LUKS_DATA_OFFSET
    {
        return Err(abi::Error::because(
            Errno::EINVAL,
            "LUKS2 data_offset geometry invalid or exceeds bounds",
        ));
    }
    dual_hdr_bytes.truncate(actual_dual_len as usize);
    let geom = LuksGeometry {
        hdr_size: actual_hdr_size,
        dual_hdr_len: actual_dual_len,
        data_offset,
        uuid: loaded.active.binary.uuid.clone(),
    };
    Ok((geom, dual_hdr_bytes, loaded))
}

/// Offset-bounded `Read + Write + Seek` buffer for `os-luks2` operations that strictly enforces
/// `offset + len <= limit` (never touching payload sectors `>= data_offset`) and records exact
/// flush-delimited write batches so `os-luks2`'s alternating-header crash protocol is replayed
/// cleanly onto a single verified `O_RDWR | O_NOFOLLOW` descriptor (`B3`).
struct BoundedLuksIo {
    buf: Vec<u8>,
    pos: u64,
    pending: Vec<(u64, Vec<u8>)>,
    flushed_batches: Vec<Vec<(u64, Vec<u8>)>>,
}

impl BoundedLuksIo {
    fn new(buf: Vec<u8>) -> Self {
        Self {
            buf,
            pos: 0,
            pending: Vec::new(),
            flushed_batches: Vec::new(),
        }
    }

    fn limit(&self) -> u64 {
        self.buf.len() as u64
    }

    fn flush_pending(&mut self) {
        if !self.pending.is_empty() {
            let batch = std::mem::take(&mut self.pending);
            self.flushed_batches.push(batch);
        }
    }

    async fn commit_to_fd(&mut self, vfs: &Vfs, fd: u32, max_offset: u64) -> Result<(), abi::Error> {
        self.flush_pending();
        let batches = std::mem::take(&mut self.flushed_batches);
        for batch in &batches {
            for (off, chunk) in batch {
                let end = off
                    .checked_add(chunk.len() as u64)
                    .ok_or_else(|| abi::Error::new(Errno::EINVAL))?;
                if end > max_offset {
                    return Err(abi::Error::because(
                        Errno::EINVAL,
                        "LUKS2 write batch exceeds bounded header window",
                    ));
                }
            }
        }
        for batch in batches {
            for (off, chunk) in batch {
                let mut written = 0usize;
                while written < chunk.len() {
                    let n = vfs
                        .pwrite(1, fd, &chunk[written..], off + written as u64)
                        .await
                        .map_err(abi::Error::from)?;
                    if n == 0 {
                        return Err(abi::Error::new(Errno::EIO));
                    }
                    written += n;
                }
            }
            vfs.fsync(1, fd).await.map_err(abi::Error::from)?;
        }
        Ok(())
    }
}

impl Read for BoundedLuksIo {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let limit = self.limit();
        if self.pos >= limit {
            return Ok(0);
        }
        let avail = (limit - self.pos) as usize;
        let n = avail.min(out.len());
        let start = self.pos as usize;
        out[..n].copy_from_slice(&self.buf[start..start + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for BoundedLuksIo {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let limit = self.limit();
        let end = self.pos.checked_add(data.len() as u64).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "LUKS2 write offset overflow")
        })?;
        if end > limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "LUKS2 write exceeds bounded header/keyslots window",
            ));
        }
        let start = self.pos as usize;
        self.buf[start..start + data.len()].copy_from_slice(data);
        self.pending.push((self.pos, data.to_vec()));
        self.pos = end;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.flush_pending();
        Ok(())
    }
}

impl Seek for BoundedLuksIo {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let limit = self.limit() as i128;
        let next = match pos {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(delta) => (self.pos as i128) + (delta as i128),
            SeekFrom::End(delta) => limit + (delta as i128),
        };
        if next < 0 || next > limit {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "LUKS2 seek outside bounded header/keyslots window",
            ));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

/// Prune ONLY explicitly recorded `stale_slot_ids` strictly within `0..geom.data_offset`,
/// ALWAYS excluding `keep_slot_id` and never touching untracked secondary/recovery keyslots
/// (`R4-H5`). Optionally updates `os.homed` token `"0"` atomically on the final kill commit (or
/// via `write_token` when no tracked stale slot remains in the header).
///
/// On error, returns `(err, remaining_unpruned_slot_ids)` so already-wiped slots are not
/// retained in `stale_keyslots`.
async fn prune_explicit_stale_keyslots_on_fd(
    vfs: &Vfs,
    fd: u32,
    geom: &LuksGeometry,
    io: &mut BoundedLuksIo,
    stale_slot_ids: &[String],
    keep_slot_id: &str,
    mut updated_token: Option<Value>,
) -> Result<Vec<String>, (abi::Error, Vec<String>)> {
    let loaded = load_headers(io).map_err(|e| {
        let rem: Vec<String> = stale_slot_ids
            .iter()
            .filter(|s| s.as_str() != keep_slot_id)
            .cloned()
            .collect();
        (map_luks_err(e), rem)
    })?;
    let mut to_kill: Vec<String> = Vec::new();
    for stale_id in stale_slot_ids {
        if stale_id == keep_slot_id {
            // Strictly exclude the active slot that unlocked this container (`R4-H5`).
            continue;
        }
        if loaded.active.metadata.keyslots.contains_key(stale_id)
            && !to_kill.iter().any(|s| s == stale_id)
        {
            to_kill.push(stale_id.clone());
        }
    }
    let mut pruned: Vec<String> = Vec::new();
    let last_idx = to_kill.len().saturating_sub(1);
    for (idx, stale_id) in to_kill.iter().enumerate() {
        let (tid, tval) = if idx == last_idx {
            match updated_token.take() {
                Some(v) => (Some("0"), Some(v)),
                None => (None, None),
            }
        } else {
            (None, None)
        };
        if let Err(err) =
            kill_keyslot_and_put_token(io, stale_id, tid, tval).map_err(map_luks_err)
        {
            return Err((err, to_kill[idx..].to_vec()));
        }
        if let Err(err) = io.commit_to_fd(vfs, fd, geom.data_offset).await {
            return Err((err, to_kill[idx..].to_vec()));
        }
        pruned.push(stale_id.clone());
    }
    if let Some(tval) = updated_token.take() {
        if let Err(err) = write_token(io, "0", tval).map_err(map_luks_err) {
            return Err((err, Vec::new()));
        }
        if let Err(err) = io.commit_to_fd(vfs, fd, geom.data_offset).await {
            return Err((err, Vec::new()));
        }
    }
    Ok(pruned)
}

async fn stage_identity_raw_in_cowfs(cowfs: &DmCowFs, bytes: &[u8]) -> Result<(), abi::Error> {
    let mut rcred = Cred::root();
    rcred.umask = 0;
    let root_h = cowfs.root();
    let seq = USERDB_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".identity.tmp.{seq}");
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    let (ent, open) = cowfs
        .create(&rcred, &root_h, &tmp_name, 0o600, &opts)
        .await
        .map_err(abi::Error::from)?;
    let mut off = 0u64;
    while (off as usize) < bytes.len() {
        match cowfs
            .write_at(&open, &bytes[off as usize..], WriteAt::Offset(off))
            .await
        {
            Ok(w) if w.len > 0 => off += w.len as u64,
            Ok(_) => {
                let _ = cowfs.release(&open).await;
                let _ = cowfs.unlink(&rcred, &root_h, &tmp_name).await;
                return Err(abi::Error::new(Errno::EIO));
            }
            Err(e) => {
                let _ = cowfs.release(&open).await;
                let _ = cowfs.unlink(&rcred, &root_h, &tmp_name).await;
                return Err(abi::Error::from(e));
            }
        }
    }
    let _ = cowfs.sync_all(&open).await;
    let _ = cowfs.release(&open).await;
    let _ = cowfs
        .setattr(
            &rcred,
            &ent.handle,
            &SetAttr {
                mode: Some(0o600),
                uid: Some(0),
                gid: Some(0),
                ..SetAttr::default()
            },
        )
        .await;
    if let Err(e) = cowfs
        .rename(
            &rcred,
            &root_h,
            &tmp_name,
            &root_h,
            HOMED_IDENTITY_FILENAME,
            RenameFlags::empty(),
        )
        .await
    {
        let _ = cowfs.unlink(&rcred, &root_h, &tmp_name).await;
        return Err(abi::Error::from(e));
    }
    Ok(())
}

async fn write_identity_raw_in_cowfs(cowfs: &DmCowFs, bytes: &[u8]) -> Result<(), abi::Error> {
    stage_identity_raw_in_cowfs(cowfs, bytes).await?;
    cowfs.commit_tx_group().await.map_err(abi::Error::from)?;
    Ok(())
}

async fn write_identity_in_cowfs(
    cowfs: &DmCowFs,
    signed: &SignedHomedRecord,
) -> Result<(), abi::Error> {
    let bytes = Zeroizing::new(
        serde_json::to_vec_pretty(signed)
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?,
    );
    write_identity_raw_in_cowfs(cowfs, &bytes).await
}

async fn read_identity_raw_from_cowfs(cowfs: &DmCowFs) -> Result<Zeroizing<Vec<u8>>, abi::Error> {
    let rcred = Cred::root();
    let ent = cowfs
        .lookup(&rcred, &cowfs.root(), HOMED_IDENTITY_FILENAME)
        .await
        .map_err(abi::Error::from)?;
    if ent.metadata.file_type != FileType::File {
        return Err(abi::Error::because(
            Errno::EACCES,
            "~/.identity must be a regular file",
        ));
    }
    if ent.metadata.uid != 0 || (ent.metadata.mode & 0o077) != 0 {
        return Err(abi::Error::because(
            Errno::EACCES,
            "~/.identity must be 0600 root:root",
        ));
    }
    if ent.metadata.size > crate::homed_seam::MAX_HOMED_RECORD_JSON_BYTES as u64 {
        return Err(abi::Error::new(Errno::EFBIG));
    }
    let mut ro = OpenOptions::new();
    ro.read(true);
    let open = cowfs
        .open(&rcred, &ent.handle, &ro)
        .await
        .map_err(abi::Error::from)?;
    let mut raw = Zeroizing::new(Vec::new());
    let mut off = 0u64;
    let mut buf = Zeroizing::new(vec![0u8; 65_536]);
    loop {
        match cowfs.read_at(&open, &mut buf, off).await {
            Ok(0) => break,
            Ok(n) => {
                if raw.len().saturating_add(n) > crate::homed_seam::MAX_HOMED_RECORD_JSON_BYTES {
                    let _ = cowfs.release(&open).await;
                    return Err(abi::Error::new(Errno::EFBIG));
                }
                raw.extend_from_slice(&buf[..n]);
                off += n as u64;
            }
            Err(e) => {
                let _ = cowfs.release(&open).await;
                return Err(abi::Error::from(e));
            }
        }
    }
    let _ = cowfs.release(&open).await;
    Ok(raw)
}

async fn read_identity_from_cowfs(cowfs: &DmCowFs) -> Result<SignedHomedRecord, abi::Error> {
    let raw = read_identity_raw_from_cowfs(cowfs).await?;
    parse_signed_homed_record_strict(&raw).map_err(abi::Error::from)
}

impl NativeHomedController {
    /// Load trusted `ML-DSA-87` signers strictly from immutable `base_etc` `/etc/os/homed-keys/*.json`
    /// (NEVER from merged VFS `/etc`), failing closed on non-`ENOENT` I/O, symlink, size-cap,
    /// count-cap, or JSON errors while skipping revoked signers cleanly (`H5`).
    pub async fn load_base_etc_homed_keys(
        &mut self,
        base_etc: &OverlayLayer,
    ) -> Result<usize, String> {
        let cred = Cred::root();
        let os_dir = match base_etc.fs.lookup(&cred, &base_etc.root, "os").await {
            Ok(e) if e.metadata.file_type == FileType::Dir => e.handle,
            Ok(e) if e.metadata.file_type == FileType::Symlink => {
                return Err("immutable /etc/os must not be a symlink".into());
            }
            Ok(_) => return Err("immutable /etc/os is not a directory".into()),
            Err(Errno::ENOENT) => return Ok(0),
            Err(e) => return Err(format!("lookup immutable /etc/os: {e:?}")),
        };
        let keys_dir = match base_etc.fs.lookup(&cred, &os_dir, "homed-keys").await {
            Ok(e) if e.metadata.file_type == FileType::Dir => e.handle,
            Ok(e) if e.metadata.file_type == FileType::Symlink => {
                return Err("immutable /etc/os/homed-keys must not be a symlink".into());
            }
            Ok(_) => return Err("immutable /etc/os/homed-keys is not a directory".into()),
            Err(Errno::ENOENT) => return Ok(0),
            Err(e) => return Err(format!("lookup immutable /etc/os/homed-keys: {e:?}")),
        };
        let entries = base_etc
            .fs
            .read_dir(&cred, &keys_dir)
            .await
            .map_err(|e| format!("readdir immutable /etc/os/homed-keys: {e:?}"))?;
        let mut names: Vec<String> = entries
            .into_iter()
            .map(|d| d.name)
            .filter(|n| n.ends_with(".json") && !n.starts_with('.'))
            .collect();
        names.sort();
        if names.len() > abi::boot::MAX_HOMED_SIGNER_PINS {
            return Err(format!(
                "immutable /etc/os/homed-keys exceeds {} signer key cap",
                abi::boot::MAX_HOMED_SIGNER_PINS
            ));
        }
        let max_bytes = crate::homed_seam::MAX_SIGNER_JSON_BYTES;
        let mut loaded = 0usize;
        for name in names {
            let child = base_etc
                .fs
                .lookup(&cred, &keys_dir, &name)
                .await
                .map_err(|e| format!("lookup /etc/os/homed-keys/{name}: {e:?}"))?;
            if child.metadata.file_type != FileType::File {
                return Err(format!(
                    "immutable /etc/os/homed-keys/{name} must be a regular file (symlinks rejected)"
                ));
            }
            if child.metadata.size > max_bytes as u64 {
                return Err(format!(
                    "immutable /etc/os/homed-keys/{name} exceeds {max_bytes} byte limit"
                ));
            }
            let mut ro = OpenOptions::new();
            ro.read(true);
            let open = base_etc
                .fs
                .open(&cred, &child.handle, &ro)
                .await
                .map_err(|e| format!("open /etc/os/homed-keys/{name}: {e:?}"))?;
            let mut raw = Vec::new();
            let mut off = 0u64;
            let mut buf = vec![0u8; 8192];
            let read_res: Result<(), Errno> = async {
                loop {
                    let n = base_etc.fs.read_at(&open, &mut buf, off).await?;
                    if n == 0 {
                        break;
                    }
                    if raw.len().saturating_add(n) > max_bytes {
                        return Err(Errno::EFBIG);
                    }
                    raw.extend_from_slice(&buf[..n]);
                    off += n as u64;
                }
                Ok(())
            }
            .await;
            let _ = base_etc.fs.release(&open).await;
            read_res.map_err(|e| format!("read /etc/os/homed-keys/{name}: {e:?}"))?;
            match self.signers.add_signer_json(&raw) {
                Ok(_) => loaded += 1,
                Err(HomedError::RevokedSigner(_)) => {}
                Err(e) => return Err(format!("invalid /etc/os/homed-keys/{name}: {e}")),
            }
        }
        Ok(loaded)
    }

    /// Flush all active mounted `homed` RW `CowFs` instances cleanly on host shutdown.
    pub async fn commit_and_close_all(&mut self, dm_reg: &Arc<DmCryptRegistry>) {
        let root_cred = Cred::root();
        let mounts = std::mem::take(&mut self.active_mounts);
        for (_name, m) in mounts.into_iter().rev() {
            let _ = m.cowfs.close_clean().await;
            let _ = dm_reg.remove_mapping(&root_cred, &m.mapper_name).await;
        }
    }

    /// Revoke all active `systemd-homed` session bindings at Stage 2 `soft-reboot` cutover:
    /// flush dirty home volumes, unmount `/home/<user>`, tear down `dm-crypt` mappings (zeroizing
    /// keys), clear `HomedRegistry`, and atomically clear `/run/homed/userdb/{passwd,group}`.
    pub async fn deactivate_all_for_soft_reboot(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
    ) {
        let root_cred = Cred::root();
        let mounts = std::mem::take(&mut self.active_mounts);
        for (_name, m) in mounts.into_iter().rev() {
            let _ = m.cowfs.commit_tx_group().await;
            let _ = vfs
                .umount2_expected(1, &m.mount_path, 2 /* MNT_DETACH */, Some(m.mount_id))
                .await;
            let _ = m.cowfs.close_clean().await;
            let _ = dm_reg.remove_mapping(&root_cred, &m.mapper_name).await;
        }
        self.registry = HomedRegistry::default();
        self.stale_keyslots.clear();
        let _ = project_userdb_atomic(vfs, &self.registry).await;
    }

    /// Dispatch one `/dev/homed-ctl` ioctl request enforcing live caller credentials, `O_PATH`
    /// check, `S_IFCHR` `rdev == "homed-ctl"`, and zeroizing every sensitive secret.
    #[allow(clippy::too_many_arguments)]
    pub async fn handle_ioctl<F, R>(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
        pid: u32,
        kfd: u32,
        request: u32,
        arg: Value,
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
        volatile_mode: bool,
        has_live_procs_for_uid: F,
        revoke_sudo_for_uid: R,
    ) -> Result<Value, abi::Error>
    where
        F: Fn(u32) -> bool,
        R: FnOnce(u32),
    {
        let arg_guard = HomedArgGuard(arg);
        let file = vfs.get_file(pid, kfd).map_err(abi::Error::from)?;
        if file.access() == Access::Path {
            return Err(abi::Error::new(Errno::EBADF));
        }
        let stat = vfs.fstat(pid, kfd).await.map_err(abi::Error::from)?;
        if (stat.mode & abi::S_IFMT) != abi::S_IFCHR || stat.rdev.as_deref() != Some(HOMED_CTL_RDEV)
        {
            return Err(abi::Error::new(Errno::ENOTTY));
        }
        let cred = vfs.process_cred(pid).map_err(abi::Error::from)?;
        let caller_uid = cred.identity.id;

        let is_mutating = !matches!(request, HOMED_IOC_LIST | HOMED_IOC_INSPECT);
        if is_mutating && !file.access().writes() {
            return Err(abi::Error::new(Errno::EBADF));
        }
        // `R2-H2`: Scope ALL mutating `/dev/homed-ctl` ioctls (including `HOMED_IOC_PASSWD`)
        // strictly to `uid == 0`, matching `/dev/homed-ctl` mode `0o644`.
        let root_only = !matches!(request, HOMED_IOC_LIST | HOMED_IOC_INSPECT);
        if root_only && caller_uid != 0 {
            return Err(abi::Error::new(Errno::EPERM));
        }

        let arg_bytes = decode_ioctl_arg_bytes(&arg_guard.0)?;
        drop(arg_guard);

        match request {
            HOMED_IOC_LIST => {
                let _req: HomedListReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let users = self.list_all_users(vfs).await;
                serde_json::to_value(HomedListResp { users })
                    .map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_INSPECT => {
                let req: HomedInspectReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                if !valid_homed_username(&req.user_name) {
                    return Err(abi::Error::new(Errno::EINVAL));
                }
                if let Some(active) = self.registry.get_by_name(&req.user_name) {
                    if caller_uid != 0 && caller_uid != active.record().uid {
                        return Err(abi::Error::new(Errno::EPERM));
                    }
                    let m = self.active_mounts.get(&req.user_name);
                    let resp = HomedInspectResp {
                        record: active.record().clone(),
                        signature: active.signature().clone(),
                        state: HomedUserState::Active,
                        active_mount: m.map(|x| x.mount_path.clone()),
                        mapper_name: m.map(|x| x.mapper_name.clone()),
                    };
                    return serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO));
                }
                if caller_uid != 0 {
                    return Err(abi::Error::new(Errno::EPERM));
                }
                verify_home_dir_root_owned_no_symlinks(vfs).await?;
                let img_path = format!("/home/{}.home", req.user_name);
                let token = self.read_verified_token_from_image(vfs, &img_path).await?;
                if token.record.user_name != req.user_name {
                    return Err(abi::Error::because(
                        Errno::EACCES,
                        "LUKS2 token username does not match requested user",
                    ));
                }
                let resp = HomedInspectResp {
                    record: token.record,
                    signature: token.signature,
                    state: HomedUserState::Inactive,
                    active_mount: None,
                    mapper_name: None,
                };
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_CREATE => {
                let req: HomedCreateReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let summary = self.op_create(vfs, dm_reg, req, clock).await?;
                serde_json::to_value(HomedCreateResp { user: summary })
                    .map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_ACTIVATE => {
                let req: HomedActivateReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let resp = self.op_activate(vfs, dm_reg, req, clock).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_DEACTIVATE => {
                let req: HomedDeactivateReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let resp = self
                    .op_deactivate(
                        vfs,
                        dm_reg,
                        &req.user_name,
                        has_live_procs_for_uid,
                        revoke_sudo_for_uid,
                    )
                    .await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_PASSWD => {
                let req: HomedPasswdReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let resp = self
                    .op_passwd(vfs, caller_uid, req, revoke_sudo_for_uid)
                    .await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_UPDATE => {
                let req: HomedUpdateReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let user = self.op_update(vfs, req).await?;
                serde_json::to_value(HomedUpdateResp { user })
                    .map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_REMOVE => {
                let req: HomedRemoveReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let resp = self.op_remove(vfs, req).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_EXPORT => {
                let req: HomedExportReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let resp = self.op_export(vfs, req).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_IMPORT => {
                let req: HomedImportReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let user = self.op_import(vfs, dm_reg, req, clock).await?;
                serde_json::to_value(HomedImportResp { user })
                    .map_err(|_| abi::Error::new(Errno::EIO))
            }
            HOMED_IOC_ENROLL_SIGNER => {
                let req: HomedEnrollSignerReq = os_image::parse(&arg_bytes)
                    .map_err(|e| abi::Error::because(Errno::EINVAL, e.to_string()))?;
                let resp = self.op_enroll_signer(vfs, volatile_mode, req).await?;
                serde_json::to_value(resp).map_err(|_| abi::Error::new(Errno::EIO))
            }
            _ => Err(abi::Error::new(Errno::ENOTTY)),
        }
    }

    pub(crate) async fn list_all_users(&self, vfs: &Vfs) -> Vec<HomedUserSummary> {
        let mut by_name: BTreeMap<String, HomedUserSummary> = BTreeMap::new();
        for summary in self.registry.list_summaries() {
            by_name.insert(summary.user_name.clone(), summary);
        }
        if let Ok(entries) = vfs.readdir(1, StartAnchor::Root, "/home").await {
            for de in entries {
                if let Some(user_name) = de.name.strip_suffix(".home")
                    && valid_homed_username(user_name)
                    && !by_name.contains_key(user_name)
                {
                    let path = format!("/home/{}", de.name);
                    if let Ok(token) = self.read_verified_token_from_image(vfs, &path).await
                        && token.record.user_name == user_name
                    {
                        by_name.insert(
                            user_name.to_string(),
                            HomedUserSummary {
                                user_name: token.record.user_name,
                                uid: token.record.uid,
                                gid: token.record.gid,
                                real_name: token.record.real_name,
                                home_directory: token.record.home_directory,
                                shell: token.record.shell,
                                member_of: token.record.member_of,
                                storage_kind: token.record.storage.kind_str().to_string(),
                                state: HomedUserState::Inactive,
                                revision: token.record.revision,
                                signer_key_id: token.signature.signer_key_id,
                            },
                        );
                    }
                }
            }
        }
        let mut list: Vec<HomedUserSummary> = by_name.into_values().collect();
        list.sort_by_key(|u| (u.uid, u.user_name.clone()));
        list
    }

    async fn read_verified_token_from_image(
        &self,
        vfs: &Vfs,
        image_path: &str,
    ) -> Result<SignedHomedRecord, abi::Error> {
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                image_path,
                abi::O_RDONLY | abi::O_NOFOLLOW,
                0,
            )
            .await
            .map_err(abi::Error::from)?;
        let res = async {
            let st = vfs.fstat(1, fd).await.map_err(abi::Error::from)?;
            if !st.is_file() {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    format!("{image_path} must be a regular file"),
                ));
            }
            let (_geom, _dual_bytes, loaded) =
                probe_luks_dual_headers_from_fd(vfs, fd, st.size).await?;
            let signed_token =
                decode_luks2_homed_token(&loaded.active.metadata.tokens).map_err(abi::Error::from)?;
            verify_signed_homed_record(&signed_token, &self.signers, false)
                .map_err(abi::Error::from)?;
            Ok(signed_token)
        }
        .await;
        let _ = vfs.close(1, fd).await;
        res
    }

    async fn op_create(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
        mut req: HomedCreateReq,
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
    ) -> Result<HomedUserSummary, abi::Error> {
        let passphrase = Zeroizing::new(
            req.passphrase
                .take()
                .ok_or_else(|| {
                    abi::Error::because(Errno::EINVAL, "passphrase required for homed create")
                })?
                .into_bytes(),
        );
        if passphrase.is_empty() {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::because(
                Errno::EINVAL,
                "passphrase must not be empty",
            ));
        }

        if let Err(e) = verify_signed_homed_record(&req.signed_record, &self.signers, true)
            .map_err(abi::Error::from)
            .and_then(|()| verify_password_matches_privileged(&req.signed_record, &passphrase))
        {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(e);
        }
        let (static_pw, static_gr) = read_static_passwd_group(vfs).await?;
        self.registry
            .check_no_collisions(&req.signed_record.record, &static_pw, &static_gr)
            .map_err(abi::Error::from)?;

        let (image_path, luks_uuid) = match &req.signed_record.record.storage {
            HomedStorage::Luks2 {
                image_path,
                luks_uuid,
                ..
            } => (image_path.clone(), luks_uuid.clone()),
            HomedStorage::CowfsCloud { .. } => {
                zeroize_signed_record_secrets(&mut req.signed_record);
                return Err(abi::Error::because(
                    Errno::EOPNOTSUPP,
                    "cowfs_cloud storage is not supported in offline native homed",
                ));
            }
        };

        let img_size = req.image_size_bytes.unwrap_or(HOMED_DEFAULT_IMAGE_BYTES);
        if !(HOMED_MIN_IMAGE_BYTES..=HOMED_MAX_IMAGE_BYTES).contains(&img_size)
            || !img_size.is_multiple_of(4096)
        {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::because(
                Errno::EINVAL,
                "image_size_bytes must be 4096-aligned within 4 MiB..=4 GiB",
            ));
        }
        let user_name = req.signed_record.record.user_name.clone();
        let uid = req.signed_record.record.uid;
        let gid = req.signed_record.record.gid;

        verify_home_dir_root_owned_no_symlinks(vfs).await?;

        let public_token = req.signed_record.without_privileged();
        let token_val =
            encode_luks2_homed_token_for_keyslots(&public_token, &["0".to_string()])
                .map_err(abi::Error::from)?;
        let mut initial_tokens = BTreeMap::new();
        initial_tokens.insert("0".to_string(), token_val);

        let data_offset = if img_size < 32 * 1024 * 1024 {
            HOMED_COMPACT_DATA_OFFSET
        } else {
            os_luks2::header::STANDARD_DATA_OFFSET
        };
        let keyslots_size = data_offset - 2 * HOMED_LUKS_HDR_SIZE;
        let fmt_opts = FormatOptions {
            label: format!("home-{user_name}"),
            subsystem: "systemd-homed".to_string(),
            uuid: Some(luks_uuid.clone()),
            cipher: HOMED_LUKS_CIPHER.to_string(),
            key_bits: 512,
            sector_size: 4096,
            kdf: KdfParams::Argon2id {
                time: 1,
                memory_kib: 47_104,
                cpus: 1,
            },
            digest_iterations: 1000,
            keyslots_size: Some(keyslots_size),
            data_offset: Some(data_offset),
            device_size: Some(img_size),
            data_size: Some(img_size - data_offset),
            hdr_size: Some(HOMED_LUKS_HDR_SIZE),
            initial_tokens,
            volume_key: None,
        };

        let mut hdr_buf = vec![0u8; data_offset as usize];
        let mut cur = Cursor::new(hdr_buf.as_mut_slice());
        let unlocked =
            format_to_writer(&mut cur, &passphrase, &fmt_opts).map_err(map_luks_err)?;

        // Create `/home/<user>.home` atomically (`O_CREAT | O_EXCL | O_NOFOLLOW`, `0600 root:root`).
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                &image_path,
                abi::O_CREAT | abi::O_EXCL | abi::O_RDWR | abi::O_NOFOLLOW,
                0o600,
            )
            .await
            .map_err(abi::Error::from)?;
        let write_res: Result<(), abi::Error> = async {
            vfs.ftruncate(1, fd, img_size)
                .await
                .map_err(abi::Error::from)?;
            let mut off = 0usize;
            while off < hdr_buf.len() {
                let n = vfs
                    .pwrite(1, fd, &hdr_buf[off..], off as u64)
                    .await
                    .map_err(abi::Error::from)?;
                if n == 0 {
                    return Err(abi::Error::new(Errno::EIO));
                }
                off += n;
            }
            let _ = vfs.fsync(1, fd).await;
            let _ = vfs
                .setattrat(
                    1,
                    StartAnchor::Root,
                    &image_path,
                    &SetAttr {
                        mode: Some(0o600),
                        uid: Some(0),
                        gid: Some(0),
                        ..SetAttr::default()
                    },
                    false,
                )
                .await;
            Ok(())
        }
        .await;
        if let Err(e) = write_res {
            let _ = vfs.close(1, fd).await;
            let _ = vfs.unlinkat(1, StartAnchor::Root, &image_path, false).await;
            return Err(e);
        }

        // Open temporary dm-crypt mapper to format RW `OSCOWB1\0` `CowFs` and write `~/.identity`.
        let backing_file = vfs.get_file(1, fd).map_err(abi::Error::from)?;
        let _ = vfs.close(1, fd).await;
        let mapper_name = format!("home-{user_name}");
        let rcred = Cred::root();
        if let Err(e) = dm_reg
            .create_mapping_from_unlocked(
                &rcred,
                backing_file,
                mapper_name.clone(),
                image_path.clone(),
                unlocked,
                false,
            )
            .await
        {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &image_path, false).await;
            return Err(abi::Error::from(e));
        }

        let init_res: Result<DmCowFs, abi::Error> = async {
            let dm_dev = dm_reg
                .get_device(&mapper_name)
                .ok_or_else(|| abi::Error::new(Errno::ENODEV))?;
            let backing = Rc::new(DmCryptBlockBacking(dm_dev));
            let vid = VolumeId(format!("home:{user_name}"));
            let store = format_block_store(backing, vid.clone())
                .await
                .map_err(abi::Error::from)?;
            let now = (clock)();
            CowFs::format_volume_with_role(
                &store,
                &store,
                vid.clone(),
                uid,
                gid,
                0o700,
                now,
                Some(&format!("home-{user_name}")),
                Some("home"),
            )
            .await
            .map_err(abi::Error::from)?;
            let cfg = CowFsConfig::local_native(Rc::clone(&clock));
            let cowfs = Rc::new(
                CowFs::open(
                    Rc::new(store.clone()),
                    Rc::new(store),
                    vid,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await
                .map_err(abi::Error::from)?,
            );
            if let Err(e) = write_identity_in_cowfs(&cowfs, &req.signed_record).await {
                let _ = cowfs.close_clean().await;
                return Err(e);
            }
            Ok(cowfs)
        }
        .await;

        let cowfs = match init_res {
            Ok(fs) => fs,
            Err(e) => {
                let _ = dm_reg.remove_mapping(&rcred, &mapper_name).await;
                let _ = vfs.unlinkat(1, StartAnchor::Root, &image_path, false).await;
                return Err(e);
            }
        };
        // `R4-H5` / `R5-H10`: Freshly created `<user>.home` must never inherit stale or pending
        // keyslot tracking from any prior image for this username.
        self.clear_stale_keyslots_for_user(&user_name);
        if let Err(e) = remove_pending_keyslots_file(vfs, &user_name).await {
            eprintln!(
                "os-native: homed create failed to unlink prior pending keyslots state for '{user_name}': {e}"
            );
        }

        if req.activate {
            match self
                .mount_and_register_active(
                    vfs,
                    dm_reg,
                    &user_name,
                    &mapper_name,
                    &image_path,
                    cowfs,
                    req.signed_record.clone(),
                    &static_pw,
                    &static_gr,
                )
                .await
            {
                Ok((summary, _mp)) => Ok(summary),
                Err(e) => {
                    let _ = vfs.unlinkat(1, StartAnchor::Root, &image_path, false).await;
                    Err(e)
                }
            }
        } else {
            let _ = cowfs.close_clean().await;
            let _ = dm_reg.remove_mapping(&rcred, &mapper_name).await;
            let r = &req.signed_record.record;
            Ok(HomedUserSummary {
                user_name: r.user_name.clone(),
                uid: r.uid,
                gid: r.gid,
                real_name: r.real_name.clone(),
                home_directory: r.home_directory.clone(),
                shell: r.shell.clone(),
                member_of: r.member_of.clone(),
                storage_kind: r.storage.kind_str().to_string(),
                state: HomedUserState::Inactive,
                revision: r.revision,
                signer_key_id: req.signed_record.signature.signer_key_id.clone(),
            })
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn mount_and_register_active(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
        user_name: &str,
        mapper_name: &str,
        image_path: &str,
        cowfs: DmCowFs,
        signed: SignedHomedRecord,
        static_pw: &[PasswdEntry],
        static_gr: &[GroupEntry],
    ) -> Result<(HomedUserSummary, String), abi::Error> {
        let rcred = Cred::root();
        let mount_path = match prepare_home_mountpoint_no_symlink(vfs, user_name).await {
            Ok(mp) => mp,
            Err(e) => {
                let _ = cowfs.close_clean().await;
                let _ = dm_reg.remove_mapping(&rcred, mapper_name).await;
                return Err(e);
            }
        };
        let (_dm_dev, dm_guard) = match dm_reg.acquire_mount(mapper_name, true) {
            Ok(v) => v,
            Err(e) => {
                let _ = cowfs.close_clean().await;
                let _ = dm_reg.remove_mapping(&rcred, mapper_name).await;
                return Err(abi::Error::from(e));
            }
        };
        let mut next_registry = self.registry.clone();
        if let Err(e) =
            next_registry.register_active(signed, static_pw, static_gr, mount_path.clone())
        {
            let _ = cowfs.close_clean().await;
            let _ = dm_reg.remove_mapping(&rcred, mapper_name).await;
            return Err(abi::Error::from(e));
        }
        let staged = match StagedUserdbProjection::stage(vfs, &next_registry).await {
            Ok(s) => s,
            Err(e) => {
                let _ = cowfs.close_clean().await;
                let _ = dm_reg.remove_mapping(&rcred, mapper_name).await;
                return Err(e);
            }
        };

        let backing = Rc::new(
            MountBacking::new(Rc::clone(&cowfs) as Rc<dyn Filesystem>, FsType::Cowfs)
                .with_ceilings(false, false)
                .with_on_release(move || drop(dm_guard)),
        );
        let sys_ns = vfs.system_namespace();
        let mount_id = match vfs
            .mount_on_namespace(
                &sys_ns,
                &rcred,
                backing,
                None,
                &format!("/dev/mapper/{mapper_name}"),
                &mount_path,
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
            Ok(mid) => mid,
            Err(e) => {
                staged.cleanup(vfs).await;
                let _ = cowfs.close_clean().await;
                let _ = dm_reg.remove_mapping(&rcred, mapper_name).await;
                return Err(abi::Error::from(e));
            }
        };

        if let Err(e) = staged.commit(vfs).await {
            let _ = vfs.umount2_expected(1, &mount_path, 0, Some(mount_id)).await;
            let _ = cowfs.close_clean().await;
            let _ = dm_reg.remove_mapping(&rcred, mapper_name).await;
            return Err(e);
        }

        self.registry = next_registry;

        self.active_mounts.insert(
            user_name.to_string(),
            ActiveHomedMount {
                mapper_name: mapper_name.to_string(),
                mount_id,
                mount_path: mount_path.clone(),
                image_path: image_path.to_string(),
                cowfs,
            },
        );
        let summary = self
            .registry
            .get_by_name(user_name)
            .expect("registered active user")
            .summary();
        Ok((summary, mount_path))
    }

    pub(crate) async fn op_activate(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
        mut req: HomedActivateReq,
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
    ) -> Result<HomedActivateResp, abi::Error> {
        if !valid_homed_username(&req.user_name) {
            return Err(abi::Error::new(Errno::EINVAL));
        }
        if self.registry.get_by_name(&req.user_name).is_some() {
            return Err(abi::Error::because(
                Errno::EEXIST,
                format!("homed user '{}' is already active", req.user_name),
            ));
        }
        let passphrase = Zeroizing::new(
            req.passphrase
                .take()
                .ok_or_else(|| {
                    abi::Error::because(Errno::EINVAL, "passphrase required to activate homed user")
                })?
                .into_bytes(),
        );
        verify_home_dir_root_owned_no_symlinks(vfs).await?;
        let image_path = format!("/home/{}.home", req.user_name);

        // Open `/home/<user>.home` ONCE (`O_RDWR | O_NOFOLLOW`) and perform ALL header, token,
        // LUKS2 unlock, and `DmCryptRegistry` binding against that single verified descriptor
        // (zero pathname reopen TOCTOU, `H6`).
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                &image_path,
                abi::O_RDWR | abi::O_NOFOLLOW,
                0,
            )
            .await
            .map_err(abi::Error::from)?;

        type ActivatePrep = (
            LuksGeometry,
            LoadedHeaders,
            Vec<u8>,
            SignedHomedRecord,
            os_luks2::UnlockedVolume,
            vfs::file::FileRef,
            Vec<PasswdEntry>,
            Vec<GroupEntry>,
        );
        let prep_res: Result<ActivatePrep, abi::Error> = async {
            let st = vfs.fstat(1, fd).await.map_err(abi::Error::from)?;
            if !st.is_file() || st.uid != 0 {
                return Err(abi::Error::because(
                    Errno::EPERM,
                    format!("{image_path} must be a root-owned regular file"),
                ));
            }
            if !(HOMED_MIN_IMAGE_BYTES..=HOMED_MAX_IMAGE_BYTES).contains(&st.size)
                || !st.size.is_multiple_of(4096)
            {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    "homed image size must be 4096-aligned within 4 MiB..=4 GiB",
                ));
            }
            let (geom, _dual_bytes, loaded) =
                probe_luks_dual_headers_from_fd(vfs, fd, st.size).await?;
            let token = decode_luks2_homed_token(&loaded.active.metadata.tokens)
                .map_err(abi::Error::from)?;
            verify_signed_homed_record(&token, &self.signers, false).map_err(abi::Error::from)?;
            if token.record.user_name != req.user_name {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    "LUKS2 token username does not match requested user",
                ));
            }
            let expected_uuid = match &token.record.storage {
                HomedStorage::Luks2 { luks_uuid, .. } => luks_uuid.clone(),
                HomedStorage::CowfsCloud { .. } => {
                    return Err(abi::Error::new(Errno::EOPNOTSUPP));
                }
            };
            if geom.uuid != expected_uuid {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    "LUKS2 container UUID does not match signed token luks_uuid",
                ));
            }
            let (static_pw, static_gr) = read_static_passwd_group(vfs).await?;
            self.registry
                .check_no_collisions(&token.record, &static_pw, &static_gr)
                .map_err(abi::Error::from)?;

            let keyslot_win =
                read_range_from_fd(vfs, fd, 0, geom.data_offset as usize).await?;
            let mut cur = Cursor::new(keyslot_win.as_slice());
            let unlocked = open_from_reader(&mut cur, &passphrase, &KdfLimits::default())
                .map_err(map_luks_err)?;
            if unlocked.info.uuid != expected_uuid {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    "LUKS2 container UUID does not match signed token luks_uuid",
                ));
            }
            let backing_file = vfs.get_file(1, fd).map_err(abi::Error::from)?;
            Ok((
                geom,
                loaded,
                keyslot_win,
                token,
                unlocked,
                backing_file,
                static_pw,
                static_gr,
            ))
        }
        .await;
        let (geom, _loaded, keyslot_win, token, unlocked, backing_file, static_pw, static_gr) =
            match prep_res {
                Ok(v) => v,
                Err(e) => {
                    let _ = vfs.close(1, fd).await;
                    return Err(e);
                }
            };
        let active_slot_id = unlocked.keyslot_id.clone();

        let mapper_name = format!("home-{}", req.user_name);
        let rcred = Cred::root();
        if let Err(e) = dm_reg
            .create_mapping_from_unlocked(
                &rcred,
                backing_file,
                mapper_name.clone(),
                image_path.clone(),
                unlocked,
                false,
            )
            .await
            .map_err(abi::Error::from)
        {
            let _ = vfs.close(1, fd).await;
            return Err(e);
        }

        // Open `CowFs` and fully verify `~/.identity` directly via the `CowFs` handle BEFORE
        // attaching `/home/<user>` into the VFS mount namespace (`H6` / `B2`).
        let opened_res: Result<(DmCowFs, SignedHomedRecord), abi::Error> = async {
            let dm_dev = dm_reg
                .get_device(&mapper_name)
                .ok_or_else(|| abi::Error::new(Errno::ENODEV))?;
            let backing = Rc::new(DmCryptBlockBacking(dm_dev));
            let store = open_block_store(backing).await.map_err(abi::Error::from)?;
            let vid = store.volume_id();
            let cfg = CowFsConfig::local_native(Rc::clone(&clock));
            let cowfs = Rc::new(
                CowFs::open(
                    Rc::new(store.clone()),
                    Rc::new(store),
                    vid,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await
                .map_err(abi::Error::from)?,
            );
            let identity = match read_identity_from_cowfs(&cowfs).await {
                Ok(id) => id,
                Err(e) => {
                    let _ = cowfs.close_clean().await;
                    return Err(e);
                }
            };
            if let Err(e) = verify_signed_homed_record(&identity, &self.signers, true)
                .and_then(|()| verify_identity_matches_token(&token, &identity))
                .map_err(abi::Error::from)
                .and_then(|()| verify_password_matches_privileged(&identity, &passphrase))
            {
                let _ = cowfs.close_clean().await;
                return Err(e);
            }
            Ok((cowfs, identity))
        }
        .await;

        let (cowfs, identity) = match opened_res {
            Ok(pair) => pair,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                let _ = dm_reg.remove_mapping(&rcred, &mapper_name).await;
                return Err(e);
            }
        };

        // `R4-H5` / `R5-H10`: ONLY AFTER `~/.identity` AND `verify_password_matches_privileged`
        // confirm `passphrase` is an authentic current credential, load durable
        // `/var/lib/os/homed/<user>.pending-keyslots.json` (plus in-memory fallback), resolve
        // UUID-bound `candidate_pair` + `stale_slots` (strictly excluding `active_slot_id` and
        // NEVER touching untracked secondary/recovery keyslots!), heal any stale LUKS2 token
        // revision strictly within `0..geom.data_offset`, and unlink the state file on success.
        let (disk_pending, disk_load_failed) =
            match load_pending_keyslots_file(vfs, &req.user_name).await {
                Ok(st) => (st, false),
                Err(e) => {
                    eprintln!(
                        "os-native: homed activate ignoring untrusted/unreadable pending keyslots state for '{}': {e}",
                        req.user_name
                    );
                    (None, true)
                }
            };
        let mem_stale = self.stale_keyslots_for(&req.user_name, &geom.uuid);
        let (recorded_stale, unresolved_pair, disk_matched_uuid) =
            resolve_pending_keyslots_for_unlock(
                disk_pending.as_ref(),
                &mem_stale,
                &geom.uuid,
                &active_slot_id,
            );
        let updated_token = if identity.record.revision > token.record.revision {
            encode_luks2_homed_token(&identity.without_privileged()).ok()
        } else {
            None
        };
        if !recorded_stale.is_empty() || updated_token.is_some() {
            let mut prune_io = BoundedLuksIo::new(keyslot_win);
            match prune_explicit_stale_keyslots_on_fd(
                vfs,
                fd,
                &geom,
                &mut prune_io,
                &recorded_stale,
                &active_slot_id,
                updated_token,
            )
            .await
            {
                Ok(_) => {
                    self.stale_keyslots
                        .remove(&(req.user_name.clone(), geom.uuid.clone()));
                    if disk_matched_uuid {
                        if let Some(pair) = unresolved_pair {
                            let updated = PendingKeyslotState {
                                luks_uuid: geom.uuid.clone(),
                                candidate_pair: Some(pair),
                                stale_slots: Vec::new(),
                            };
                            if let Err(pe) =
                                persist_pending_keyslots_file(vfs, &req.user_name, &updated).await
                            {
                                eprintln!(
                                    "os-native: homed activate failed to update pending keyslots state for '{}': {pe}",
                                    req.user_name
                                );
                            }
                        } else if let Err(rm_err) =
                            remove_pending_keyslots_file(vfs, &req.user_name).await
                        {
                            eprintln!(
                                "os-native: homed activate failed to unlink pending keyslots state for '{}': {rm_err}",
                                req.user_name
                            );
                        }
                    }
                }
                Err((prune_err, remaining)) => {
                    eprintln!(
                        "os-native: homed activate failed to prune recorded stale LUKS2 keyslots {:?} for '{}': {prune_err}",
                        remaining, req.user_name
                    );
                    self.update_stale_keyslots_after_prune(
                        &req.user_name,
                        &geom.uuid,
                        remaining.clone(),
                    );
                    if !disk_load_failed && (disk_matched_uuid || !remaining.is_empty()) {
                        if remaining.is_empty() && unresolved_pair.is_none() {
                            if let Err(rm_err) =
                                remove_pending_keyslots_file(vfs, &req.user_name).await
                            {
                                eprintln!(
                                    "os-native: homed activate failed to unlink pending keyslots state for '{}': {rm_err}",
                                    req.user_name
                                );
                            }
                        } else {
                            let updated = PendingKeyslotState {
                                luks_uuid: geom.uuid.clone(),
                                candidate_pair: unresolved_pair,
                                stale_slots: remaining,
                            };
                            if let Err(pe) =
                                persist_pending_keyslots_file(vfs, &req.user_name, &updated).await
                            {
                                eprintln!(
                                    "os-native: homed activate failed to persist remaining pending keyslots state for '{}': {pe}",
                                    req.user_name
                                );
                            }
                        }
                    }
                }
            }
        } else if disk_matched_uuid && unresolved_pair.is_none() {
            self.stale_keyslots
                .remove(&(req.user_name.clone(), geom.uuid.clone()));
            if let Err(rm_err) = remove_pending_keyslots_file(vfs, &req.user_name).await {
                eprintln!(
                    "os-native: homed activate failed to unlink resolved pending keyslots state for '{}': {rm_err}",
                    req.user_name
                );
            }
        }
        let _ = vfs.close(1, fd).await;

        let (user, mount_point) = self
            .mount_and_register_active(
                vfs,
                dm_reg,
                &req.user_name,
                &mapper_name,
                &image_path,
                cowfs,
                identity,
                &static_pw,
                &static_gr,
            )
            .await?;
        Ok(HomedActivateResp {
            user,
            mount_point,
            mapper_name: Some(mapper_name),
        })
    }

    async fn op_deactivate<F, R>(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
        user_name: &str,
        has_live_procs_for_uid: F,
        revoke_sudo_for_uid: R,
    ) -> Result<HomedDeactivateResp, abi::Error>
    where
        F: Fn(u32) -> bool,
        R: FnOnce(u32),
    {
        if !valid_homed_username(user_name) {
            return Err(abi::Error::new(Errno::EINVAL));
        }
        let uid = self
            .registry
            .get_by_name(user_name)
            .ok_or_else(|| abi::Error::new(Errno::ENOENT))?
            .record()
            .uid;
        if has_live_procs_for_uid(uid) {
            return Err(abi::Error::because(
                Errno::EBUSY,
                format!("user '{user_name}' (uid {uid}) still has active processes"),
            ));
        }
        let Some(mount_info) = self.active_mounts.get(user_name) else {
            return Err(abi::Error::new(Errno::ENOENT));
        };
        // Flush dirty CowFs data first while the mount and userdb remain intact.
        mount_info
            .cowfs
            .commit_tx_group()
            .await
            .map_err(abi::Error::from)?;
        // `R3-M5`: Stage AND publish replacement `/run/systemd/userdb/{passwd,group}` (with
        // pre-staged rollback copies) BEFORE unmounting/closing/unregistering, so userdb publish
        // failure never leaves a deactivated user stranded in stale userdb, and an `EBUSY` unmount
        // cleanly rolls back userdb via pre-staged zero-allocation `renameat` (surfacing any
        // rollback failure explicitly).
        let mut next_registry = self.registry.clone();
        next_registry.unregister(user_name);
        let staged = StagedUserdbProjection::stage(vfs, &next_registry).await?;
        #[cfg(test)]
        let userdb_rb = staged
            .commit_reversible_inner(
                vfs,
                self.fail_userdb_group_rename.take(),
                self.fail_userdb_rollback_rename.take(),
            )
            .await?;
        #[cfg(not(test))]
        let userdb_rb = staged.commit_reversible_inner(vfs).await?;
        // Non-lazy unmount fails closed with EBUSY if any open file descriptor remains!
        if let Err(e) = vfs
            .umount2_expected(1, &mount_info.mount_path, 0, Some(mount_info.mount_id))
            .await
        {
            #[cfg(test)]
            let rb_res = userdb_rb
                .rollback(vfs, self.fail_userdb_rollback_rename.take())
                .await;
            #[cfg(not(test))]
            let rb_res = userdb_rb.rollback(vfs).await;
            if let Err(rb_err) = rb_res {
                return Err(abi::Error::because(
                    e,
                    format!(
                        "unmount {} failed ({e:?}); userdb rollback also failed ({rb_err})",
                        mount_info.mount_path
                    ),
                ));
            }
            return Err(abi::Error::from(e));
        }
        userdb_rb.discard(vfs).await;
        let mount_info = self.active_mounts.remove(user_name).unwrap();
        self.registry = next_registry;
        revoke_sudo_for_uid(uid);
        let close_res = mount_info.cowfs.close_clean().await;
        let rcred = Cred::root();
        let remove_res = dm_reg.remove_mapping(&rcred, &mount_info.mapper_name).await;
        match (close_res, remove_res) {
            (Ok(()), Ok(())) => Ok(HomedDeactivateResp {
                user_name: user_name.to_string(),
                deactivated: true,
            }),
            (Err(ce), Ok(())) => Err(abi::Error::because(
                ce,
                format!("homed close_clean failed after unmount: {ce:?}"),
            )),
            (Ok(()), Err(re)) => Err(abi::Error::because(
                re,
                format!(
                    "homed dm-crypt remove_mapping '{}' failed after unmount: {re:?}",
                    mount_info.mapper_name
                ),
            )),
            (Err(ce), Err(re)) => Err(abi::Error::because(
                ce,
                format!(
                    "homed close_clean ({ce:?}) and dm-crypt remove_mapping '{}' ({re:?}) failed after unmount",
                    mount_info.mapper_name
                ),
            )),
        }
    }

    async fn op_passwd<R>(
        &mut self,
        vfs: &Vfs,
        caller_uid: u32,
        mut req: HomedPasswdReq,
        revoke_sudo_for_uid: R,
    ) -> Result<HomedPasswdResp, abi::Error>
    where
        R: FnOnce(u32),
    {
        if caller_uid != 0 {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::new(Errno::EPERM));
        }
        if !valid_homed_username(&req.user_name) {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::new(Errno::EINVAL));
        }
        let old_pw = Zeroizing::new(std::mem::take(&mut req.old_passphrase).into_bytes());
        let new_pw = Zeroizing::new(std::mem::take(&mut req.new_passphrase).into_bytes());
        if old_pw.is_empty() || new_pw.is_empty() {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::because(
                Errno::EINVAL,
                "old and new passphrases must not be empty",
            ));
        }
        if req.signed_record.record.user_name != req.user_name {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::new(Errno::EINVAL));
        }

        // Check active user BEFORE running Argon2id or mutating any disk state (`R2-B2` / `R2-H2`).
        let (active_uid, active_rev) = {
            let active_user = self
                .registry
                .get_by_name(&req.user_name)
                .ok_or_else(|| abi::Error::new(Errno::ENOENT))?;
            (active_user.record().uid, active_user.record().revision)
        };
        let Some(cowfs) = self
            .active_mounts
            .get(&req.user_name)
            .map(|m| Rc::clone(&m.cowfs))
        else {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::because(
                Errno::EBUSY,
                "homed user must be active to change password atomically",
            ));
        };

        if req.signed_record.record.revision <= active_rev {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::from(HomedError::RollbackRejected {
                expected_min: active_rev.saturating_add(1),
                actual: req.signed_record.record.revision,
            }));
        }

        // Pre-validate signature, `privileged_hash_sha384`, Argon2id PHC bounds, immutability,
        // old password authentication, AND new password <-> new PHC hash match (`R2-B2`).
        if let Err(e) = verify_signed_homed_record(&req.signed_record, &self.signers, true)
            .map_err(abi::Error::from)
            .and_then(|()| {
                let mut dry_reg = self.registry.clone();
                dry_reg
                    .update_active(req.signed_record.clone())
                    .map_err(abi::Error::from)
            })
            .and_then(|()| {
                let ok = self
                    .registry
                    .authenticate_password(&req.user_name, &old_pw)
                    .map_err(abi::Error::from)?;
                if !ok {
                    return Err(abi::Error::because(
                        Errno::EACCES,
                        "current password verification failed",
                    ));
                }
                verify_password_matches_privileged(&req.signed_record, &new_pw)
            })
        {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(e);
        }

        let expected_uuid = match &req.signed_record.record.storage {
            HomedStorage::Luks2 { luks_uuid, .. } => luks_uuid.clone(),
            HomedStorage::CowfsCloud { .. } => {
                zeroize_signed_record_secrets(&mut req.signed_record);
                return Err(abi::Error::new(Errno::EOPNOTSUPP));
            }
        };

        // Pre-encode secret-free `os.homed` token (`keyslots: []`) BEFORE Phase 1 so Phase 3
        // cannot fail on token encoding.
        let public_token = req.signed_record.without_privileged();
        let token_val = match encode_luks2_homed_token(&public_token).map_err(abi::Error::from) {
            Ok(v) => v,
            Err(e) => {
                zeroize_signed_record_secrets(&mut req.signed_record);
                return Err(e);
            }
        };

        // Snapshot existing `~/.identity` bytes, verify `old_pw` against the live on-disk
        // `~/.identity`, AND serialize replacement `~/.identity` BEFORE Phase 1 touches LUKS2
        // (`R4-B1` / `R5-H10`), so Phase 2 failure can explicitly rewrite + durably commit
        // `old_id_bytes` and pre-pruning never acts on an unverified live identity.
        let old_id_bytes = match read_identity_raw_from_cowfs(&cowfs).await {
            Ok(bytes) => bytes,
            Err(e) => {
                zeroize_signed_record_secrets(&mut req.signed_record);
                return Err(e);
            }
        };
        if let Err(e) = parse_signed_homed_record_strict(&old_id_bytes)
            .map_err(abi::Error::from)
            .and_then(|disk_id| {
                verify_signed_homed_record(&disk_id, &self.signers, true)
                    .map_err(abi::Error::from)?;
                verify_password_matches_privileged(&disk_id, &old_pw)
            })
        {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(e);
        }
        let new_id_bytes = Zeroizing::new(match serde_json::to_vec_pretty(&req.signed_record) {
            Ok(bytes) => bytes,
            Err(e) => {
                zeroize_signed_record_secrets(&mut req.signed_record);
                return Err(abi::Error::because(Errno::EIO, e.to_string()));
            }
        });

        verify_home_dir_root_owned_no_symlinks(vfs).await?;
        let image_path = format!("/home/{}.home", req.user_name);
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                &image_path,
                abi::O_RDWR | abi::O_NOFOLLOW,
                0,
            )
            .await
            .map_err(abi::Error::from)?;

        // Crash-safe 3-phase password rotation (`R2-B2` / `R4-B1` / `R4-H5` / `R5-H10` / `B3`) over
        // `BoundedLuksIo` strictly within `0..data_offset`:
        //   Pre-prune: Load durable `/var/lib/os/homed/<user>.pending-keyslots.json` (+ in-memory
        //              fallback). If matching `luks_uuid` pending rotation / stale keyslots linger,
        //              unlock with `old_pw` (already verified against `~/.identity`), resolve
        //              `candidate_pair` + `stale_slots`, and prune ONLY those explicitly tracked
        //              slots while strictly excluding `unlocked.keyslot_id` (preserving all
        //              legitimate secondary/recovery keyslots!).
        //   Phase 1: `add_passphrase_keyslot_with_limits` runs in memory on `BoundedLuksIo` (adds
        //            `new_slot_id` while KEEPING `old_slot_id` active!), IMMEDIATELY durably
        //            persists `{ luks_uuid, candidate_pair: Some((old, new)), stale_slots }` to
        //            `/var/lib/os/homed/<user>.pending-keyslots.json` (`0o600`, fsync file +
        //            fsync dir) STRICTLY BEFORE `io.commit_to_fd()` writes a single byte to
        //            `/home/<user>.home` (`R6-H6`), and ONLY THEN commits LUKS2 batches with fsync!
        //            If persisting fails, Phase 1 aborts immediately with 0 bytes written to `.home`.
        //   Phase 2: Stage + durably commit encrypted `~/.identity` (`new_pw`, `rev = R + 1`).
        //            On failure, attempt to rewrite `old_id_bytes` AND commit `cowfs.commit_tx_group()`.
        //            Kill `new_slot_id` ONLY if BOTH restoring `old_id_bytes` AND committing it
        //            return `Ok(())`; otherwise keep BOTH `old_slot_id` and `new_slot_id` alive
        //            with the persisted `candidate_pair` file on disk so the next verified
        //            `ACTIVATE`/`PASSWD` (even after restart) prunes the non-winning slot!
        //   Phase 3: `kill_keyslot_and_put_token` (wipe `old_slot_id` + write updated `os.homed`
        //            token with `keyslots: []`) and commit LUKS2 batches with fsync. On failure,
        //            persist `stale_slots: [old_slot_id]` (and record in memory); on success,
        //            unlink `/var/lib/os/homed/<user>.pending-keyslots.json` (+ fsync dir)!
        let disk_pending = match load_pending_keyslots_file(vfs, &req.user_name).await {
            Ok(st) => st,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                zeroize_signed_record_secrets(&mut req.signed_record);
                return Err(e);
            }
        };
        let mem_stale = self.stale_keyslots_for(&req.user_name, &expected_uuid);
        let mut stale_update: Option<Vec<String>> = None;
        #[cfg(test)]
        let fail_phase1_persist = self.fail_passwd_phase1_persist.take();
        let phase1_res: Result<(LuksGeometry, BoundedLuksIo, String, String), abi::Error> = async {
            let st = vfs.fstat(1, fd).await.map_err(abi::Error::from)?;
            if !st.is_file() || st.uid != 0 {
                return Err(abi::Error::because(
                    Errno::EPERM,
                    format!("{image_path} must be a root-owned regular file"),
                ));
            }
            let (geom, _dual_bytes, loaded) =
                probe_luks_dual_headers_from_fd(vfs, fd, st.size).await?;
            if geom.uuid != expected_uuid {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    "LUKS2 container UUID does not match signed record luks_uuid",
                ));
            }
            let existing_token = decode_luks2_homed_token(&loaded.active.metadata.tokens)
                .map_err(abi::Error::from)?;
            verify_signed_homed_record(&existing_token, &self.signers, false)
                .map_err(abi::Error::from)?;
            if req.signed_record.record.revision <= existing_token.record.revision {
                return Err(abi::Error::from(HomedError::RollbackRejected {
                    expected_min: existing_token.record.revision.saturating_add(1),
                    actual: req.signed_record.record.revision,
                }));
            }
            verify_identity_matches_token(&existing_token, &req.signed_record)
                .map_err(abi::Error::from)?;

            let header_and_keyslots =
                read_range_from_fd(vfs, fd, 0, geom.data_offset as usize).await?;
            let mut io = BoundedLuksIo::new(header_and_keyslots);
            let disk_matches_uuid = disk_pending
                .as_ref()
                .is_some_and(|ps| ps.luks_uuid == geom.uuid);
            if disk_matches_uuid || !mem_stale.is_empty() {
                let unlocked = open_from_reader(&mut io, &old_pw, &KdfLimits::default())
                    .map_err(map_luks_err)?;
                let (to_prune, unresolved_pair, file_matches_uuid) =
                    resolve_pending_keyslots_for_unlock(
                        disk_pending.as_ref(),
                        &mem_stale,
                        &geom.uuid,
                        &unlocked.keyslot_id,
                    );
                if !to_prune.is_empty() {
                    match prune_explicit_stale_keyslots_on_fd(
                        vfs,
                        fd,
                        &geom,
                        &mut io,
                        &to_prune,
                        &unlocked.keyslot_id,
                        None,
                    )
                    .await
                    {
                        Ok(_) => {
                            stale_update = Some(Vec::new());
                            if file_matches_uuid {
                                if let Some(pair) = unresolved_pair {
                                    let updated = PendingKeyslotState {
                                        luks_uuid: geom.uuid.clone(),
                                        candidate_pair: Some(pair),
                                        stale_slots: Vec::new(),
                                    };
                                    persist_pending_keyslots_file(vfs, &req.user_name, &updated)
                                        .await?;
                                    return Err(abi::Error::because(
                                        Errno::EBUSY,
                                        "unresolved pending LUKS2 keyslot rotation; activate with primary passphrase to reconcile",
                                    ));
                                } else {
                                    remove_pending_keyslots_file(vfs, &req.user_name).await?;
                                }
                            }
                        }
                        Err((err, remaining)) => {
                            stale_update = Some(remaining.clone());
                            let updated = PendingKeyslotState {
                                luks_uuid: geom.uuid.clone(),
                                candidate_pair: unresolved_pair,
                                stale_slots: remaining,
                            };
                            let _ = persist_pending_keyslots_file(vfs, &req.user_name, &updated)
                                .await;
                            return Err(err);
                        }
                    }
                } else if file_matches_uuid {
                    if unresolved_pair.is_some() {
                        return Err(abi::Error::because(
                            Errno::EBUSY,
                            "unresolved pending LUKS2 keyslot rotation; activate with primary passphrase to reconcile",
                        ));
                    }
                    stale_update = Some(Vec::new());
                    remove_pending_keyslots_file(vfs, &req.user_name).await?;
                }
            }
            let (old_slot_id, new_slot_id) = add_passphrase_keyslot_with_limits(
                &mut io,
                &old_pw,
                &new_pw,
                &KdfParams::Argon2id {
                    time: 1,
                    memory_kib: 47_104,
                    cpus: 1,
                },
                &KdfLimits::default(),
            )
            .map_err(map_luks_err)?;
            // `R5-H10` / `R6-H6`: Durably persist `candidate_pair: Some((old_slot_id, new_slot_id))`
            // (plus any remaining `stale_slots`) to root-owned `0o600`
            // `/var/lib/os/homed/<user>.pending-keyslots.json` (atomic write + fsync file +
            // fsync dir) STRICTLY BEFORE `io.commit_to_fd()` writes a single byte to
            // `/home/<user>.home`! If persisting fails, abort immediately with 0 bytes written to
            // `.home` — no compensating kill or RAM-only fallback is ever needed.
            let phase1_pending = PendingKeyslotState {
                luks_uuid: geom.uuid.clone(),
                candidate_pair: Some((old_slot_id.clone(), new_slot_id.clone())),
                stale_slots: stale_update.clone().unwrap_or_else(|| mem_stale.clone()),
            };
            #[cfg(test)]
            if let Some(errno) = fail_phase1_persist {
                return Err(abi::Error::because(
                    errno,
                    "injected Phase 1 pending-keyslots persist failure",
                ));
            }
            persist_pending_keyslots_file(vfs, &req.user_name, &phase1_pending).await?;
            io.commit_to_fd(vfs, fd, geom.data_offset).await?;
            Ok((geom, io, old_slot_id, new_slot_id))
        }
        .await;
        if let Some(remaining) = stale_update {
            self.update_stale_keyslots_after_prune(&req.user_name, &expected_uuid, remaining);
        }

        let (geom, mut bounded_io, old_slot_id, new_slot_id) = match phase1_res {
            Ok(tuple) => tuple,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                zeroize_signed_record_secrets(&mut req.signed_record);
                return Err(e);
            }
        };

        // Phase 2: Stage + durably commit `~/.identity` (`new_pw`, `rev = R + 1`).
        // `R4-B1`: On Phase 2 failure, rewrite `old_id_bytes` AND commit `cowfs.commit_tx_group()`.
        // Kill `new_slot_id` ONLY if BOTH restoring `old_id_bytes` AND committing it return `Ok(())`!
        let phase2_res: Result<(), abi::Error> = async {
            #[cfg(test)]
            if let Some(errno) = self.fail_passwd_phase2.take() {
                return Err(abi::Error::because(
                    errno,
                    "injected Phase 2 identity commit failure",
                ));
            }
            stage_identity_raw_in_cowfs(&cowfs, &new_id_bytes).await?;
            #[cfg(test)]
            if let Some(errno) = self.fail_passwd_phase2_commit.take() {
                return Err(abi::Error::because(
                    errno,
                    "injected Phase 2 commit_tx_group failure after rename",
                ));
            }
            cowfs.commit_tx_group().await.map_err(abi::Error::from)?;
            #[cfg(test)]
            if let Some(errno) = self.fail_passwd_phase2_post_commit.take() {
                return Err(abi::Error::because(
                    errno,
                    "injected Phase 2 post-superblock commit failure",
                ));
            }
            Ok(())
        }
        .await;
        if let Err(e) = phase2_res {
            let rollback_res: Result<(), abi::Error> = async {
                #[cfg(test)]
                if let Some(errno) = self.fail_passwd_phase2_rollback.take() {
                    return Err(abi::Error::because(
                        errno,
                        "injected Phase 2 rollback commit failure",
                    ));
                }
                stage_identity_raw_in_cowfs(&cowfs, &old_id_bytes).await?;
                cowfs.commit_tx_group().await.map_err(abi::Error::from)?;
                Ok(())
            }
            .await;
            if let Err(rb_err) = rollback_res {
                // `R4-B1`: Old `~/.identity` rollback did NOT durably commit (e.g. PostSuperblock /
                // `commit_uncertain` / I/O error). Keep BOTH `old_slot_id` and `new_slot_id` alive
                // in LUKS2 so whichever `~/.identity` landed on disk remains 100% unlockable!
                let _ = vfs.close(1, fd).await;
                zeroize_signed_record_secrets(&mut req.signed_record);
                eprintln!(
                    "os-native: homed passwd Phase 2 failed ({e}); rollback of old ~/.identity failed ({rb_err}) — keeping BOTH LUKS2 keyslots '{old_slot_id}' and '{new_slot_id}' alive"
                );
                return Err(abi::Error::because(
                    e.errno,
                    format!(
                        "{e}; rollback of old ~/.identity also failed ({rb_err}); keeping both LUKS2 keyslots '{old_slot_id}' and '{new_slot_id}' alive"
                    ),
                ));
            }
            let cleanup_res: Result<(), abi::Error> = async {
                kill_keyslot_and_put_token(&mut bounded_io, &new_slot_id, None, None)
                    .map_err(map_luks_err)?;
                bounded_io.commit_to_fd(vfs, fd, geom.data_offset).await
            }
            .await;
            let _ = vfs.close(1, fd).await;
            zeroize_signed_record_secrets(&mut req.signed_record);
            if let Err(cleanup_err) = cleanup_res {
                self.record_stale_keyslot(&req.user_name, &geom.uuid, &new_slot_id);
                let pending_stale = PendingKeyslotState {
                    luks_uuid: geom.uuid.clone(),
                    candidate_pair: None,
                    stale_slots: self.stale_keyslots_for(&req.user_name, &geom.uuid),
                };
                if let Err(pe) =
                    persist_pending_keyslots_file(vfs, &req.user_name, &pending_stale).await
                {
                    eprintln!(
                        "os-native: homed passwd failed to update pending keyslots state for '{}': {pe}",
                        req.user_name
                    );
                }
                eprintln!(
                    "os-native: homed passwd Phase 2 failed ({e}); cleanup of keyslot '{new_slot_id}' failed ({cleanup_err})"
                );
                return Err(abi::Error::because(
                    e.errno,
                    format!(
                        "{e}; cleanup of unaccepted LUKS2 keyslot '{new_slot_id}' also failed: {cleanup_err}"
                    ),
                ));
            }
            self.stale_keyslots
                .remove(&(req.user_name.clone(), geom.uuid.clone()));
            if let Err(rm_err) = remove_pending_keyslots_file(vfs, &req.user_name).await {
                eprintln!(
                    "os-native: homed passwd Phase 2 cleanup failed to unlink pending keyslots state for '{}': {rm_err}",
                    req.user_name
                );
            }
            return Err(e);
        }

        // Phase 3: Wipe `old_slot_id` and write updated `os.homed` token (`keyslots: []`).
        // NEVER roll back `~/.identity` if Phase 3 fails (`R2-B2`): `new_pw` is ALREADY live in
        // both LUKS2 (Phase 1) and `~/.identity` (Phase 2)! Durably update
        // `/var/lib/os/homed/<user>.pending-keyslots.json` (`R5-H10`) and surface `old_slot_id`
        // bound to `(user_name, luks_uuid)` so ONLY that slot is pruned on next passwd/activate
        // (`R4-H5`).
        let phase3_res: Result<(), abi::Error> = async {
            #[cfg(test)]
            if let Some(errno) = self.fail_passwd_phase3.take() {
                return Err(abi::Error::because(
                    errno,
                    "injected Phase 3 LUKS2 kill/token failure",
                ));
            }
            kill_keyslot_and_put_token(&mut bounded_io, &old_slot_id, Some("0"), Some(token_val))
                .map_err(map_luks_err)?;
            bounded_io.commit_to_fd(vfs, fd, geom.data_offset).await
        }
        .await;
        let _ = vfs.close(1, fd).await;

        if let Err(luks_err) = phase3_res {
            self.record_stale_keyslot(&req.user_name, &geom.uuid, &old_slot_id);
            let phase3_pending = PendingKeyslotState {
                luks_uuid: geom.uuid.clone(),
                candidate_pair: None,
                stale_slots: self.stale_keyslots_for(&req.user_name, &geom.uuid),
            };
            if let Err(pe) =
                persist_pending_keyslots_file(vfs, &req.user_name, &phase3_pending).await
            {
                eprintln!(
                    "os-native: homed passwd Phase 3 failed to update pending keyslots state for '{}': {pe}",
                    req.user_name
                );
            }
            let _ = self.registry.update_active(req.signed_record.clone());
            revoke_sudo_for_uid(active_uid);
            let _ = project_userdb_atomic(vfs, &self.registry).await;
            zeroize_signed_record_secrets(&mut req.signed_record);
            eprintln!(
                "os-native: homed passwd Phase 3 failed after ~/.identity committed; stale LUKS2 keyslot '{old_slot_id}' remains pending cleanup: {luks_err}"
            );
            return Err(abi::Error::because(
                luks_err.errno,
                format!(
                    "LUKS2 Phase 3 failed after ~/.identity committed (stale keyslot '{old_slot_id}' pending cleanup on next passwd/activate): {luks_err}"
                ),
            ));
        }

        self.stale_keyslots
            .remove(&(req.user_name.clone(), geom.uuid.clone()));
        if let Err(rm_err) = remove_pending_keyslots_file(vfs, &req.user_name).await {
            eprintln!(
                "os-native: homed passwd Phase 3 failed to unlink pending keyslots state for '{}': {rm_err}",
                req.user_name
            );
        }
        let rev = req.signed_record.record.revision;
        self.registry
            .update_active(req.signed_record.clone())
            .map_err(abi::Error::from)?;
        revoke_sudo_for_uid(active_uid);
        project_userdb_atomic(vfs, &self.registry).await?;
        Ok(HomedPasswdResp {
            user_name: std::mem::take(&mut req.user_name),
            revision: rev,
        })
    }

    async fn op_update(
        &mut self,
        vfs: &Vfs,
        mut req: HomedUpdateReq,
    ) -> Result<HomedUserSummary, abi::Error> {
        let user_name = req.signed_record.record.user_name.clone();
        if !valid_homed_username(&user_name) {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::new(Errno::EINVAL));
        }

        // Reject `HOMED_IOC_UPDATE` on inactive users (`EBUSY`) so LUKS2 token revision NEVER
        // diverges ahead of encrypted `~/.identity` (`B2` anti-rollback lockout prevention!).
        let Some(active_rev) = self
            .registry
            .get_by_name(&user_name)
            .map(|u| u.record().revision)
        else {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::because(
                Errno::EBUSY,
                "homed user must be active to update record atomically",
            ));
        };
        let Some(cowfs) = self
            .active_mounts
            .get(&user_name)
            .map(|m| Rc::clone(&m.cowfs))
        else {
            zeroize_signed_record_secrets(&mut req.signed_record);
            return Err(abi::Error::because(
                Errno::EBUSY,
                "homed user must be active to update record atomically",
            ));
        };

        let prev_identity_raw = read_identity_raw_from_cowfs(&cowfs).await?;
        let prev_id =
            parse_signed_homed_record_strict(&prev_identity_raw).map_err(abi::Error::from)?;
        let mut updated_id = req.signed_record;

        // `R2-B2`: `HOMED_IOC_UPDATE` updates metadata ONLY and never rotates LUKS2 keyslots;
        // reject ANY update whose `privileged_hash_sha384` or `privileged.hashed_password` differs
        // from the active `~/.identity` so password verifiers can never diverge from LUKS2!
        if updated_id.record.privileged_hash_sha384 != prev_id.record.privileged_hash_sha384 {
            zeroize_signed_record_secrets(&mut updated_id);
            return Err(abi::Error::because(
                Errno::EPERM,
                "HOMED_IOC_UPDATE cannot modify privileged_hash_sha384; use HOMED_IOC_PASSWD",
            ));
        }
        match (&updated_id.privileged, &prev_id.privileged) {
            (Some(new_priv), Some(old_priv)) => {
                if new_priv.hashed_password != old_priv.hashed_password {
                    zeroize_signed_record_secrets(&mut updated_id);
                    return Err(abi::Error::because(
                        Errno::EPERM,
                        "HOMED_IOC_UPDATE cannot modify privileged.hashed_password; use HOMED_IOC_PASSWD",
                    ));
                }
            }
            (Some(_), None) => {
                zeroize_signed_record_secrets(&mut updated_id);
                return Err(abi::Error::because(
                    Errno::EPERM,
                    "HOMED_IOC_UPDATE cannot attach new privileged verifier; use HOMED_IOC_PASSWD",
                ));
            }
            (None, Some(old_priv)) => {
                updated_id.privileged = Some(old_priv.clone());
            }
            (None, None) => {
                zeroize_signed_record_secrets(&mut updated_id);
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    "active ~/.identity is missing privileged verifier",
                ));
            }
        }

        // Pre-validate signature, `privileged_hash_sha384` (against assembled `updated_id.privileged`),
        // strictly increasing revision, and immutability on cloned registry BEFORE touching disk (`B2`).
        if let Err(e) = verify_signed_homed_record(&updated_id, &self.signers, true)
            .map_err(abi::Error::from)
            .and_then(|()| {
                if updated_id.record.revision <= active_rev {
                    return Err(abi::Error::from(HomedError::RollbackRejected {
                        expected_min: active_rev.saturating_add(1),
                        actual: updated_id.record.revision,
                    }));
                }
                let mut dry_reg = self.registry.clone();
                dry_reg
                    .update_active(updated_id.clone())
                    .map_err(abi::Error::from)
            })
        {
            zeroize_signed_record_secrets(&mut updated_id);
            return Err(e);
        }

        let expected_uuid = match &updated_id.record.storage {
            HomedStorage::Luks2 { luks_uuid, .. } => luks_uuid.clone(),
            HomedStorage::CowfsCloud { .. } => {
                zeroize_signed_record_secrets(&mut updated_id);
                return Err(abi::Error::new(Errno::EOPNOTSUPP));
            }
        };

        verify_home_dir_root_owned_no_symlinks(vfs).await?;
        let image_path = format!("/home/{user_name}.home");
        let fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                &image_path,
                abi::O_RDWR | abi::O_NOFOLLOW,
                0,
            )
            .await
            .map_err(abi::Error::from)?;

        // Read & update ONLY the exact LUKS2 dual-header window (`2 * hdr_size`, strictly
        // `< data_offset`, e.g. `131_072` B — NEVER touching keyslots or CowFS payload, `B3`).
        let prepared_luks: Result<(LuksGeometry, BoundedLuksIo), abi::Error> = async {
            let st = vfs.fstat(1, fd).await.map_err(abi::Error::from)?;
            if !st.is_file() || st.uid != 0 {
                return Err(abi::Error::because(
                    Errno::EPERM,
                    format!("{image_path} must be a root-owned regular file"),
                ));
            }
            let (geom, dual_hdr_bytes, loaded) =
                probe_luks_dual_headers_from_fd(vfs, fd, st.size).await?;
            if geom.uuid != expected_uuid {
                return Err(abi::Error::because(
                    Errno::EACCES,
                    "LUKS2 container UUID does not match signed record luks_uuid",
                ));
            }
            let existing_token = decode_luks2_homed_token(&loaded.active.metadata.tokens)
                .map_err(abi::Error::from)?;
            verify_signed_homed_record(&existing_token, &self.signers, false)
                .map_err(abi::Error::from)?;
            if updated_id.record.revision <= existing_token.record.revision {
                return Err(abi::Error::from(HomedError::RollbackRejected {
                    expected_min: existing_token.record.revision.saturating_add(1),
                    actual: updated_id.record.revision,
                }));
            }
            verify_identity_matches_token(&existing_token, &updated_id)
                .map_err(abi::Error::from)?;

            let public_token = updated_id.without_privileged();
            let token_val =
                encode_luks2_homed_token(&public_token).map_err(abi::Error::from)?;
            let mut io = BoundedLuksIo::new(dual_hdr_bytes);
            write_token(&mut io, "0", token_val).map_err(map_luks_err)?;
            Ok((geom, io))
        }
        .await;

        let (geom, mut bounded_io) = match prepared_luks {
            Ok(pair) => pair,
            Err(e) => {
                let _ = vfs.close(1, fd).await;
                zeroize_signed_record_secrets(&mut updated_id);
                return Err(e);
            }
        };

        // Step 1: Write + durably commit `~/.identity` FIRST (`identity.revision >= token.revision`
        // is always valid and password verifier is unchanged, `R2-B2`).
        if let Err(e) = write_identity_in_cowfs(&cowfs, &updated_id).await {
            let _ = vfs.close(1, fd).await;
            zeroize_signed_record_secrets(&mut updated_id);
            return Err(e);
        }
        // Step 2: Commit ONLY the exact dual-header bytes (`<= 2 * hdr_size < data_offset`) SECOND.
        // Do NOT roll back `~/.identity` on a partial LUKS2 header commit failure (`R2-B2`):
        // rolling back `~/.identity` after backup header wrote `rev = R + 1` would cause lockout,
        // whereas keeping `~/.identity` at `R + 1` (same password) succeeds with token `R` or `R + 1`.
        if let Err(luks_err) = bounded_io.commit_to_fd(vfs, fd, geom.dual_hdr_len).await {
            let _ = vfs.close(1, fd).await;
            let _ = self.registry.update_active(updated_id);
            let _ = project_userdb_atomic(vfs, &self.registry).await;
            return Err(luks_err);
        }
        let _ = vfs.close(1, fd).await;

        self.registry
            .update_active(updated_id)
            .map_err(abi::Error::from)?;
        project_userdb_atomic(vfs, &self.registry).await?;
        Ok(self
            .registry
            .get_by_name(&user_name)
            .unwrap()
            .summary())
    }

    async fn op_remove(
        &mut self,
        vfs: &Vfs,
        req: HomedRemoveReq,
    ) -> Result<HomedRemoveResp, abi::Error> {
        if !valid_homed_username(&req.user_name) {
            return Err(abi::Error::new(Errno::EINVAL));
        }
        if self.registry.get_by_name(&req.user_name).is_some()
            || self.active_mounts.contains_key(&req.user_name)
        {
            return Err(abi::Error::because(
                Errno::EBUSY,
                "cannot remove active homed user; deactivate first",
            ));
        }
        verify_home_dir_root_owned_no_symlinks(vfs).await?;
        let image_path = format!("/home/{}.home", req.user_name);
        // `R3-M12`: Verify `/home/<name>.home` actually exists as a regular file BEFORE removing
        // anything so an absent `.home` image ALWAYS fails `ENOENT` and never deletes an unrelated
        // empty `/home/<name>` directory!
        let st = vfs
            .statat(1, StartAnchor::Root, &image_path, false)
            .await
            .map_err(abi::Error::from)?;
        if !st.is_file() {
            return Err(abi::Error::because(
                Errno::EINVAL,
                format!("{image_path} must be a regular file"),
            ));
        }
        let mut removed_storage = false;
        if req.purge_storage {
            vfs.unlinkat(1, StartAnchor::Root, &image_path, false)
                .await
                .map_err(abi::Error::from)?;
            removed_storage = true;
            let mount_dir = format!("/home/{}", req.user_name);
            let _ = vfs.unlinkat(1, StartAnchor::Root, &mount_dir, true).await;
            // `R6-H7`: ONLY discard pending keyslot revocation state when local `.home` storage
            // was actually purged. Non-purging remove preserves `.home` and must retain its
            // `.pending-keyslots.json` and in-memory stale tracking for future activation!
            self.clear_stale_keyslots_for_user(&req.user_name);
            if let Err(e) = remove_pending_keyslots_file(vfs, &req.user_name).await {
                eprintln!(
                    "os-native: homed remove failed to unlink pending keyslots state for '{}': {e}",
                    req.user_name
                );
            }
        }
        Ok(HomedRemoveResp {
            user_name: req.user_name,
            removed_storage,
        })
    }

    async fn op_export(&self, vfs: &Vfs, req: HomedExportReq) -> Result<HomedExportResp, abi::Error> {
        if !valid_homed_username(&req.user_name) || !is_clean_abs_path(&req.dest_path) {
            return Err(abi::Error::new(Errno::EINVAL));
        }
        if self.active_mounts.contains_key(&req.user_name) {
            return Err(abi::Error::because(
                Errno::EBUSY,
                "deactivate homed user before exporting image",
            ));
        }
        verify_home_dir_root_owned_no_symlinks(vfs).await?;
        verify_ancestors_no_symlinks(vfs, &req.dest_path).await?;
        if let Ok(dst_st) = vfs.statat(1, StartAnchor::Root, &req.dest_path, false).await
            && !dst_st.is_file()
        {
            return Err(abi::Error::because(
                Errno::EINVAL,
                "export destination must not be a symlink or directory",
            ));
        }
        let (parent_dir, file_name) = req
            .dest_path
            .rsplit_once('/')
            .ok_or_else(|| abi::Error::new(Errno::EINVAL))?;
        let parent_dir = if parent_dir.is_empty() { "/" } else { parent_dir };
        if file_name.is_empty() || file_name.starts_with('.') {
            return Err(abi::Error::new(Errno::EINVAL));
        }

        let src_path = format!("/home/{}.home", req.user_name);
        let src_fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                &src_path,
                abi::O_RDONLY | abi::O_NOFOLLOW,
                0,
            )
            .await
            .map_err(abi::Error::from)?;
        let src_st = match vfs.fstat(1, src_fd).await {
            Ok(s) => s,
            Err(e) => {
                let _ = vfs.close(1, src_fd).await;
                return Err(abi::Error::from(e));
            }
        };
        if !src_st.is_file() || src_st.uid != 0 {
            let _ = vfs.close(1, src_fd).await;
            return Err(abi::Error::because(
                Errno::EPERM,
                format!("{src_path} must be a root-owned regular file"),
            ));
        }

        // `R6-H7`: Fail closed on any non-`ENOENT` error reading `.pending-keyslots.json` and
        // refuse export with `EBUSY` if matching-UUID pending LUKS2 keyslot cleanup exists on
        // disk or in memory, so unpruned revoked keyslots cannot escape via raw `.home` export!
        let disk_pending = match load_pending_keyslots_file(vfs, &req.user_name).await {
            Ok(st) => st,
            Err(e) => {
                let _ = vfs.close(1, src_fd).await;
                return Err(e);
            }
        };
        let has_disk_pending = disk_pending
            .as_ref()
            .is_some_and(|ps| ps.candidate_pair.is_some() || !ps.stale_slots.is_empty());
        let has_mem_pending = self
            .stale_keyslots
            .iter()
            .any(|((u, _), slots)| u == &req.user_name && !slots.is_empty());
        if has_disk_pending || has_mem_pending {
            let (geom, _, _) = match probe_luks_dual_headers_from_fd(vfs, src_fd, src_st.size).await
            {
                Ok(probed) => probed,
                Err(e) => {
                    let _ = vfs.close(1, src_fd).await;
                    return Err(e);
                }
            };
            let disk_matches = disk_pending.as_ref().is_some_and(|ps| {
                ps.luks_uuid == geom.uuid
                    && (ps.candidate_pair.is_some() || !ps.stale_slots.is_empty())
            });
            let mem_matches = !self.stale_keyslots_for(&req.user_name, &geom.uuid).is_empty();
            if disk_matches || mem_matches {
                let _ = vfs.close(1, src_fd).await;
                return Err(abi::Error::because(
                    Errno::EBUSY,
                    "pending LUKS2 keyslot cleanup; activate user to reconcile before exporting",
                ));
            }
        }

        // Atomic sibling temp + fsync + rename (`H6`: never non-atomic O_TRUNC on destination).
        let seq = USERDB_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = if parent_dir == "/" {
            format!("/.{file_name}.export.{seq}.tmp")
        } else {
            format!("{parent_dir}/.{file_name}.export.{seq}.tmp")
        };
        let dst_fd = match vfs
            .openat(
                1,
                StartAnchor::Root,
                &tmp_path,
                abi::O_CREAT | abi::O_EXCL | abi::O_WRONLY | abi::O_NOFOLLOW,
                0o600,
            )
            .await
        {
            Ok(fd) => fd,
            Err(e) => {
                let _ = vfs.close(1, src_fd).await;
                return Err(abi::Error::from(e));
            }
        };

        use sha2::{Digest as _, Sha384};
        let mut hasher = Sha384::new();
        let mut total = 0u64;
        let mut buf = vec![0u8; 65_536];
        let copy_res: Result<(), abi::Error> = async {
            loop {
                let n = vfs
                    .pread(1, src_fd, &mut buf, total)
                    .await
                    .map_err(abi::Error::from)?;
                if n == 0 {
                    break;
                }
                let mut written = 0usize;
                while written < n {
                    let w = vfs
                        .pwrite(1, dst_fd, &buf[written..n], total + written as u64)
                        .await
                        .map_err(abi::Error::from)?;
                    if w == 0 {
                        return Err(abi::Error::new(Errno::EIO));
                    }
                    written += w;
                }
                hasher.update(&buf[..n]);
                total += n as u64;
            }
            vfs.fsync(1, dst_fd).await.map_err(abi::Error::from)?;
            Ok(())
        }
        .await;
        let _ = vfs.close(1, src_fd).await;
        let _ = vfs.close(1, dst_fd).await;
        if let Err(e) = copy_res {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
            return Err(e);
        }
        let _ = vfs
            .setattrat(
                1,
                StartAnchor::Root,
                &tmp_path,
                &SetAttr {
                    mode: Some(0o600),
                    uid: Some(0),
                    gid: Some(0),
                    ..SetAttr::default()
                },
                false,
            )
            .await;
        if let Err(e) = vfs
            .renameat(
                1,
                StartAnchor::Root,
                &tmp_path,
                StartAnchor::Root,
                &req.dest_path,
                RenameFlags::empty(),
            )
            .await
        {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
            return Err(abi::Error::from(e));
        }
        let sha384 = os_image::hex(&hasher.finalize());
        Ok(HomedExportResp {
            user_name: req.user_name,
            dest_path: req.dest_path,
            bytes_written: total,
            sha384,
        })
    }

    async fn op_import(
        &mut self,
        vfs: &Vfs,
        dm_reg: &Arc<DmCryptRegistry>,
        mut req: HomedImportReq,
        clock: Rc<dyn Fn() -> abi::fs::Timespec>,
    ) -> Result<HomedUserSummary, abi::Error> {
        // `R2-M15`: Wrap passphrase in `Zeroizing<String>` immediately so EVERY `?` / early exit
        // wipes secret memory automatically on `Drop`.
        let mut passphrase: Option<Zeroizing<String>> = req.passphrase.take().map(Zeroizing::new);
        if !is_clean_abs_path(&req.src_path) {
            return Err(abi::Error::new(Errno::EINVAL));
        }
        verify_home_dir_root_owned_no_symlinks(vfs).await?;
        verify_ancestors_no_symlinks(vfs, &req.src_path).await?;

        // Copy into an exclusive `0o600 root:root` temp file FIRST, then run ALL structural,
        // 4096-alignment, LUKS2 UUID, ML-DSA-87 signature, and collision checks strictly on the
        // copied private FD before atomic `NOREPLACE` rename (`H6`: zero TOCTOU!).
        let seq = USERDB_SEQ.fetch_add(1, Ordering::Relaxed);
        let tmp_path = format!("/home/.import.{seq}.tmp");
        let src_fd = vfs
            .openat(
                1,
                StartAnchor::Root,
                &req.src_path,
                abi::O_RDONLY | abi::O_NOFOLLOW,
                0,
            )
            .await
            .map_err(abi::Error::from)?;
        let src_st = match vfs.fstat(1, src_fd).await {
            Ok(s) => s,
            Err(e) => {
                let _ = vfs.close(1, src_fd).await;
                return Err(abi::Error::from(e));
            }
        };
        if !src_st.is_file()
            || !(HOMED_MIN_IMAGE_BYTES..=HOMED_MAX_IMAGE_BYTES).contains(&src_st.size)
            || !src_st.size.is_multiple_of(4096)
        {
            let _ = vfs.close(1, src_fd).await;
            return Err(abi::Error::because(
                Errno::EINVAL,
                "import source must be a 4096-aligned regular file within 4 MiB..=4 GiB",
            ));
        }

        let dst_fd = match vfs
            .openat(
                1,
                StartAnchor::Root,
                &tmp_path,
                abi::O_CREAT | abi::O_EXCL | abi::O_RDWR | abi::O_NOFOLLOW,
                0o600,
            )
            .await
        {
            Ok(fd) => fd,
            Err(e) => {
                let _ = vfs.close(1, src_fd).await;
                return Err(abi::Error::from(e));
            }
        };

        let mut total = 0u64;
        let mut buf = vec![0u8; 65_536];
        let copy_and_verify: Result<(SignedHomedRecord, String), abi::Error> = async {
            loop {
                let n = vfs
                    .pread(1, src_fd, &mut buf, total)
                    .await
                    .map_err(abi::Error::from)?;
                if n == 0 {
                    break;
                }
                if total.saturating_add(n as u64) > HOMED_MAX_IMAGE_BYTES {
                    return Err(abi::Error::new(Errno::EFBIG));
                }
                let mut written = 0usize;
                while written < n {
                    let w = vfs
                        .pwrite(1, dst_fd, &buf[written..n], total + written as u64)
                        .await
                        .map_err(abi::Error::from)?;
                    if w == 0 {
                        return Err(abi::Error::new(Errno::EIO));
                    }
                    written += w;
                }
                total += n as u64;
            }
            if total != src_st.size
                || !(HOMED_MIN_IMAGE_BYTES..=HOMED_MAX_IMAGE_BYTES).contains(&total)
                || !total.is_multiple_of(4096)
            {
                return Err(abi::Error::because(
                    Errno::EINVAL,
                    "copied homed image size changed or is not 4096-aligned",
                ));
            }
            vfs.fsync(1, dst_fd).await.map_err(abi::Error::from)?;

            // Validate LUKS2 dual headers, UUID, ML-DSA-87 signature, storage type, and collisions
            // strictly on the copied private temp FD!
            let (geom, _dual_bytes, loaded) =
                probe_luks_dual_headers_from_fd(vfs, dst_fd, total).await?;
            let token = decode_luks2_homed_token(&loaded.active.metadata.tokens)
                .map_err(abi::Error::from)?;
            verify_signed_homed_record(&token, &self.signers, false).map_err(abi::Error::from)?;
            let expected_user = &token.record.user_name;
            if !valid_homed_username(expected_user) {
                return Err(abi::Error::new(Errno::EINVAL));
            }
            match &token.record.storage {
                HomedStorage::Luks2 {
                    image_path,
                    luks_uuid,
                    ..
                } => {
                    if *luks_uuid != geom.uuid {
                        return Err(abi::Error::because(
                            Errno::EACCES,
                            "imported LUKS2 header UUID does not match signed token luks_uuid",
                        ));
                    }
                    if *image_path != format!("/home/{expected_user}.home") {
                        return Err(abi::Error::because(
                            Errno::EINVAL,
                            "imported record image_path does not match /home/<user>.home",
                        ));
                    }
                }
                HomedStorage::CowfsCloud { .. } => {
                    return Err(abi::Error::new(Errno::EOPNOTSUPP));
                }
            }
            if self.active_mounts.contains_key(expected_user)
                || self.registry.get_by_name(expected_user).is_some()
            {
                return Err(abi::Error::because(
                    Errno::EBUSY,
                    "cannot overwrite an active homed user",
                ));
            }
            let (static_pw, static_gr) = read_static_passwd_group(vfs).await?;
            self.registry
                .check_no_collisions(&token.record, &static_pw, &static_gr)
                .map_err(abi::Error::from)?;
            Ok((token, geom.uuid))
        }
        .await;
        let _ = vfs.close(1, src_fd).await;
        let _ = vfs.close(1, dst_fd).await;

        let (token, imported_uuid) = match copy_and_verify {
            Ok(pair) => pair,
            Err(e) => {
                let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
                return Err(e);
            }
        };

        let _ = vfs
            .setattrat(
                1,
                StartAnchor::Root,
                &tmp_path,
                &SetAttr {
                    mode: Some(0o600),
                    uid: Some(0),
                    gid: Some(0),
                    ..SetAttr::default()
                },
                false,
            )
            .await;

        let user_name = token.record.user_name.clone();
        let dest_path = format!("/home/{user_name}.home");
        let rename_flags = if req.overwrite {
            RenameFlags::empty()
        } else {
            RenameFlags::NOREPLACE
        };
        if let Err(e) = vfs
            .renameat(
                1,
                StartAnchor::Root,
                &tmp_path,
                StartAnchor::Root,
                &dest_path,
                rename_flags,
            )
            .await
        {
            let _ = vfs.unlinkat(1, StartAnchor::Root, &tmp_path, false).await;
            return Err(abi::Error::from(e));
        }

        // `R4-H5` / `R5-H10` / `R6-H7`: Clear prior stale/pending keyslot records for this
        // username ONLY when the imported image's `luks_uuid` DIFFERS from the prior pending
        // state's `luks_uuid`. Re-importing an image with the same UUID preserves pending cleanup
        // so subsequent activation reconciles any superseded keyslot!
        self.stale_keyslots
            .retain(|(u, uuid), _| u != &user_name || uuid == &imported_uuid);
        match load_pending_keyslots_file(vfs, &user_name).await {
            Ok(Some(prior)) if prior.luks_uuid != imported_uuid => {
                if let Err(e) = remove_pending_keyslots_file(vfs, &user_name).await {
                    eprintln!(
                        "os-native: homed import failed to unlink prior pending keyslots state for '{user_name}': {e}"
                    );
                }
            }
            Ok(Some(_)) | Ok(None) => {}
            Err(e) => {
                eprintln!(
                    "os-native: homed import preserving unreadable prior pending keyslots state for '{user_name}': {e}"
                );
            }
        }

        if req.activate {
            let act = self
                .op_activate(
                    vfs,
                    dm_reg,
                    HomedActivateReq {
                        user_name,
                        passphrase: passphrase.take().map(|mut pw| std::mem::take(&mut *pw)),
                    },
                    clock,
                )
                .await?;
            Ok(act.user)
        } else {
            let r = &token.record;
            Ok(HomedUserSummary {
                user_name: r.user_name.clone(),
                uid: r.uid,
                gid: r.gid,
                real_name: r.real_name.clone(),
                home_directory: r.home_directory.clone(),
                shell: r.shell.clone(),
                member_of: r.member_of.clone(),
                storage_kind: r.storage.kind_str().to_string(),
                state: HomedUserState::Inactive,
                revision: r.revision,
                signer_key_id: token.signature.signer_key_id,
            })
        }
    }

    async fn op_enroll_signer(
        &mut self,
        vfs: &Vfs,
        volatile_mode: bool,
        req: HomedEnrollSignerReq,
    ) -> Result<HomedEnrollSignerResp, abi::Error> {
        if volatile_mode {
            return Err(abi::Error::because(
                Errno::EROFS,
                "cannot enroll persistent homed signer in systemd.volatile=yes mode",
            ));
        }

        // Validate against a cloned store BEFORE persisting or mutating `self.signers` (`H4`).
        let mut trial_signers = self.signers.clone();
        let key_id = trial_signers
            .add_signer_key(&req.signer)
            .map_err(abi::Error::from)?;
        if trial_signers.len() > abi::boot::MAX_HOMED_SIGNER_PINS {
            return Err(abi::Error::because(
                Errno::ENOSPC,
                format!(
                    "trusted homed signer count exceeds MAX_HOMED_SIGNER_PINS ({})",
                    abi::boot::MAX_HOMED_SIGNER_PINS
                ),
            ));
        }

        let json_bytes = serde_json::to_vec_pretty(&req.signer)
            .map_err(|e| abi::Error::because(Errno::EIO, e.to_string()))?;
        if json_bytes.len() > crate::homed_seam::MAX_SIGNER_JSON_BYTES {
            return Err(abi::Error::new(Errno::EFBIG));
        }
        let sha384 = os_image::digest(&json_bytes);
        let rel_path = format!("/boot/homed-keys/{key_id}.json");
        let fname = format!("{key_id}.json");

        if let Some(ref esp_vol) = self.esp_fs {
            if esp_vol.is_read_only() {
                return Err(abi::Error::because(
                    Errno::EROFS,
                    "ESP is read-only; cannot enroll homed signer",
                ));
            }
            let esp = esp_vol.as_fs();
            let mut rcred = Cred::root();
            rcred.umask = 0;
            let keys_dir = match esp.lookup(&rcred, &esp.root(), "homed-keys").await {
                Ok(e) => e.handle,
                Err(Errno::ENOENT) => esp
                    .mkdir(&rcred, &esp.root(), "homed-keys", 0o755)
                    .await
                    .map_err(abi::Error::from)?
                    .handle,
                Err(e) => return Err(abi::Error::from(e)),
            };
            let existing = esp
                .read_dir(&rcred, &keys_dir)
                .await
                .map_err(abi::Error::from)?;
            let existing_json: Vec<String> = existing
                .into_iter()
                .map(|d| d.name)
                .filter(|n| n.ends_with(".json") && !n.starts_with('.'))
                .collect();
            let already_present = existing_json.iter().any(|n| n == &fname);
            if !already_present && existing_json.len() >= abi::boot::MAX_HOMED_SIGNER_PINS {
                return Err(abi::Error::because(
                    Errno::ENOSPC,
                    format!(
                        "ESP /boot/homed-keys already contains MAX_HOMED_SIGNER_PINS ({}) keys",
                        abi::boot::MAX_HOMED_SIGNER_PINS
                    ),
                ));
            }

            let seq = USERDB_SEQ.fetch_add(1, Ordering::Relaxed);
            let tmp_name = format!(".{key_id}.json.tmp.{seq}");
            let mut opts = OpenOptions::new();
            opts.write(true).create_new(true);
            let (ent, open) = esp
                .create(&rcred, &keys_dir, &tmp_name, 0o644, &opts)
                .await
                .map_err(abi::Error::from)?;
            let mut off = 0u64;
            while (off as usize) < json_bytes.len() {
                let w = match esp
                    .write_at(&open, &json_bytes[off as usize..], WriteAt::Offset(off))
                    .await
                {
                    Ok(w) if w.len > 0 => w,
                    Ok(_) => {
                        let _ = esp.release(&open).await;
                        let _ = esp.unlink(&rcred, &keys_dir, &tmp_name).await;
                        return Err(abi::Error::new(Errno::EIO));
                    }
                    Err(e) => {
                        let _ = esp.release(&open).await;
                        let _ = esp.unlink(&rcred, &keys_dir, &tmp_name).await;
                        return Err(abi::Error::from(e));
                    }
                };
                off += w.len as u64;
            }
            let _ = esp.release(&open).await;
            let _ = esp
                .setattr(
                    &rcred,
                    &ent.handle,
                    &SetAttr {
                        mode: Some(0o644),
                        uid: Some(0),
                        gid: Some(0),
                        ..SetAttr::default()
                    },
                )
                .await;
            if let Err(e) = esp
                .rename(
                    &rcred,
                    &keys_dir,
                    &tmp_name,
                    &keys_dir,
                    &fname,
                    RenameFlags::empty(),
                )
                .await
            {
                let _ = esp.unlink(&rcred, &keys_dir, &tmp_name).await;
                return Err(abi::Error::from(e));
            }
            esp_vol.commit().await.map_err(abi::Error::from)?;
        } else {
            ensure_dir_0755_root_no_symlink(vfs, "/boot/homed-keys").await?;
            let existing = vfs
                .readdir(1, StartAnchor::Root, "/boot/homed-keys")
                .await
                .map_err(abi::Error::from)?;
            let existing_json: Vec<String> = existing
                .into_iter()
                .map(|d| d.name)
                .filter(|n| n.ends_with(".json") && !n.starts_with('.'))
                .collect();
            let already_present = existing_json.iter().any(|n| n == &fname);
            if !already_present && existing_json.len() >= abi::boot::MAX_HOMED_SIGNER_PINS {
                return Err(abi::Error::because(
                    Errno::ENOSPC,
                    format!(
                        "/boot/homed-keys already contains MAX_HOMED_SIGNER_PINS ({}) keys",
                        abi::boot::MAX_HOMED_SIGNER_PINS
                    ),
                ));
            }
            write_atomic_root_file(
                vfs,
                "/boot/homed-keys",
                &fname,
                &rel_path,
                &json_bytes,
                0o644,
            )
            .await?;
        }

        // Mutate in-memory trusted signers ONLY AFTER durable ESP commit succeeded (`H4`).
        self.signers = trial_signers;
        Ok(HomedEnrollSignerResp {
            key_id,
            path: rel_path,
            sha384,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vfs::{FsId, memfs::MemFs};

    fn make_test_signer(seed_byte: u8, revoked: bool) -> abi::homed::HomedSignerKey {
        let seed = ml_dsa::B32::from([seed_byte; 32]);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&seed);
        let pk = ml_dsa::Keypair::verifying_key(&sk).encode().to_vec();
        let key_id = crate::homed_seam::ml_dsa_87_key_id_hex(&pk);
        abi::homed::HomedSignerKey {
            key_id,
            alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
            public_key_b64: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                &pk,
            ),
            label: Some(format!("signer-{seed_byte}")),
            revoked,
        }
    }

    #[test]
    fn b3_bounded_luks_io_rejects_reads_seeks_and_writes_past_limit() {
        let mut io = BoundedLuksIo::new(vec![0xAAu8; 131_072]);
        assert_eq!(io.limit(), 131_072);

        // Seek past limit MUST fail (cannot reach payload at `data_offset` = 1 MiB!).
        assert!(io.seek(SeekFrom::Start(131_073)).is_err());
        assert!(io.seek(SeekFrom::Start(1_048_576)).is_err());

        // Write crossing limit MUST fail without mutating buffer or pending batches.
        io.seek(SeekFrom::Start(131_068)).unwrap();
        assert!(io.write(&[0x55; 8]).is_err());
        assert!(io.pending.is_empty());

        // Valid write inside dual-header window succeeds and batches cleanly on flush().
        io.seek(SeekFrom::Start(4096)).unwrap();
        assert_eq!(io.write(&[0x11, 0x22, 0x33, 0x44]).unwrap(), 4);
        io.flush().unwrap();
        assert_eq!(io.flushed_batches.len(), 1);
        assert_eq!(io.flushed_batches[0][0].0, 4096);
        assert_eq!(io.flushed_batches[0][0].1, vec![0x11, 0x22, 0x33, 0x44]);

        // Reading at limit returns 0 (EOF), never past limit.
        io.seek(SeekFrom::Start(131_072)).unwrap();
        let mut tmp = [0u8; 16];
        assert_eq!(io.read(&mut tmp).unwrap(), 0);
    }

    #[test]
    fn h5_load_base_etc_homed_keys_reads_immutable_base_skips_revoked_and_fails_closed() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let mem = Rc::new(MemFs::new(
                FsId("mem:base-etc-h5".into()),
                912,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let mut cred = Cred::root();
            cred.umask = 0;
            let etc = mem.mkdir(&cred, &mem.root(), "etc", 0o755).await.unwrap().handle;
            let base_etc = OverlayLayer {
                fs: Rc::clone(&mem) as Rc<dyn Filesystem>,
                root: etc.clone(),
                label: "base:/etc".into(),
            };

            // Missing `/etc/os/homed-keys` returns Ok(0).
            let mut ctl = NativeHomedController::default();
            assert_eq!(ctl.load_base_etc_homed_keys(&base_etc).await.unwrap(), 0);

            // Active + revoked keys in base `/etc/os/homed-keys`: active loaded, revoked skipped!
            let os_dir = mem.mkdir(&cred, &etc, "os", 0o755).await.unwrap().handle;
            let keys_dir = mem
                .mkdir(&cred, &os_dir, "homed-keys", 0o755)
                .await
                .unwrap()
                .handle;
            let active_s = make_test_signer(0x11, false);
            let revoked_s = make_test_signer(0x22, true);
            let mut wo = OpenOptions::new();
            wo.write(true).create_new(true);
            for (fname, val) in [
                ("01-active.json", serde_json::to_vec(&active_s).unwrap()),
                ("02-revoked.json", serde_json::to_vec(&revoked_s).unwrap()),
            ] {
                let (_, oh) = mem.create(&cred, &keys_dir, fname, 0o644, &wo).await.unwrap();
                mem.write_at(&oh, &val, WriteAt::Offset(0)).await.unwrap();
                mem.release(&oh).await.unwrap();
            }
            let loaded = ctl
                .load_base_etc_homed_keys(&base_etc)
                .await
                .expect("revoked key must be skipped cleanly");
            assert_eq!(loaded, 1);
            assert!(ctl.signers.is_trusted(&active_s.key_id));
            assert!(!ctl.signers.is_trusted(&revoked_s.key_id));

            // Corrupt JSON entry MUST fail closed!
            let (_, oh) = mem
                .create(&cred, &keys_dir, "03-corrupt.json", 0o644, &wo)
                .await
                .unwrap();
            mem.write_at(&oh, b"{not-json", WriteAt::Offset(0))
                .await
                .unwrap();
            mem.release(&oh).await.unwrap();
            let err = ctl
                .load_base_etc_homed_keys(&base_etc)
                .await
                .expect_err("corrupt JSON must fail closed");
            assert!(err.contains("03-corrupt.json"), "err={err}");
            mem.unlink(&cred, &keys_dir, "03-corrupt.json")
                .await
                .unwrap();

            // Symlink entry inside `/etc/os/homed-keys` MUST fail closed!
            mem.symlink(&cred, &keys_dir, "04-link.json", "/tmp/evil.json")
                .await
                .unwrap();
            let err = ctl
                .load_base_etc_homed_keys(&base_etc)
                .await
                .expect_err("symlink key file must fail closed");
            assert!(err.contains("symlink") || err.contains("regular file"), "err={err}");
        }));
    }

    #[test]
    fn m19_homed_ioctl_arg_accepts_null_and_string() {
        assert_eq!(decode_ioctl_arg_bytes(&Value::Null).unwrap().as_slice(), b"{}");
        assert_eq!(
            decode_ioctl_arg_bytes(&Value::String("{\"user_name\":\"alice\"}".into()))
                .unwrap()
                .as_slice(),
            b"{\"user_name\":\"alice\"}"
        );
    }

    fn make_test_signing_key(
        seed_byte: u8,
    ) -> (
        ml_dsa::SigningKey<ml_dsa::MlDsa87>,
        abi::homed::HomedSignerKey,
    ) {
        let seed = ml_dsa::B32::from([seed_byte; 32]);
        let sk = ml_dsa::SigningKey::<ml_dsa::MlDsa87>::from_seed(&seed);
        let pk = ml_dsa::Keypair::verifying_key(&sk).encode().to_vec();
        let key_id = crate::homed_seam::ml_dsa_87_key_id_hex(&pk);
        let signer = abi::homed::HomedSignerKey {
            key_id,
            alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
            public_key_b64: base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                &pk,
            ),
            label: Some(format!("signer-{seed_byte}")),
            revoked: false,
        };
        (sk, signer)
    }

    fn make_test_phc(password: &str, salt: [u8; 16]) -> String {
        os_kernel::accounts::hash_password_with_params(
            password,
            &salt,
            os_kernel::accounts::ARGON2_MIN_M_COST,
            1,
            1,
        )
        .expect("argon2id phc")
    }

    fn sign_test_record(
        sk: &ml_dsa::SigningKey<ml_dsa::MlDsa87>,
        key_id: &str,
        record: abi::homed::HomedRecord,
        privileged: Option<abi::homed::HomedPrivileged>,
    ) -> SignedHomedRecord {
        let transcript = abi::homed::encode_homed_record_transcript(&record).expect("transcript");
        let sig = sk
            .expanded_key()
            .sign_deterministic(
                &transcript,
                abi::homed::SIGNING_DOMAIN_HOMED_RECORD_V1.as_bytes(),
            )
            .expect("sign homed record")
            .encode()
            .to_vec();
        SignedHomedRecord {
            record,
            privileged,
            signature: abi::homed::HomedSignature {
                alg: abi::homed::HOMED_SIG_ALG_ML_DSA_87.into(),
                signer_key_id: key_id.to_string(),
                sig_b64: base64::Engine::encode(
                    &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                    &sig,
                ),
            },
        }
    }

    fn make_test_user_record(
        user_name: &str,
        uid: u32,
        revision: u64,
        real_name: &str,
        luks_uuid: &str,
        phc: String,
    ) -> (abi::homed::HomedRecord, abi::homed::HomedPrivileged) {
        let priv_sec = abi::homed::HomedPrivileged {
            hashed_password: vec![phc],
        };
        let priv_hash = crate::homed_seam::compute_privileged_hash_sha384(&priv_sec).unwrap();
        let rec = abi::homed::HomedRecord {
            format: abi::homed::HOMED_RECORD_FORMAT.into(),
            version: abi::homed::HOMED_RECORD_VERSION,
            user_name: user_name.into(),
            uid,
            gid: uid,
            real_name: real_name.into(),
            home_directory: format!("/home/{user_name}"),
            shell: "/bin/sh".into(),
            member_of: vec!["wheel".into()],
            environment: Vec::new(),
            storage: HomedStorage::Luks2 {
                image_path: format!("/home/{user_name}.home"),
                luks_uuid: luks_uuid.into(),
                luks_cipher: HOMED_LUKS_CIPHER.into(),
                luks_volume_key_size: abi::homed::HOMED_LUKS_VOLUME_KEY_SIZE,
            },
            quota_bytes: None,
            pqc_pubkey_b64: None,
            revision,
            last_change_usec: 1_700_000_000_000_000,
            privileged_hash_sha384: priv_hash,
        };
        (rec, priv_sec)
    }

    async fn boot_test_vfs() -> Vfs {
        let root_mem = Rc::new(MemFs::new(
            FsId("mem:homed-unit-root".into()),
            950,
            0,
            0,
            0o755,
            Box::new(|| (1_700_000_000, 0)),
        ));
        let mut rcred = Cred::root();
        rcred.umask = 0;
        for d in ["etc", "home", "run", "tmp"] {
            root_mem.mkdir(&rcred, &root_mem.root(), d, 0o755).await.unwrap();
        }
        let backing = Rc::new(MountBacking::new(
            root_mem as Rc<dyn Filesystem>,
            FsType::TmpFs,
        ));
        let factory = Rc::new(vfs::DefaultFilesystemFactory::new(Rc::new(|| (1_700_000_000, 0))));
        Vfs::boot("homed-unit", backing, "tmpfs", factory)
            .await
            .unwrap()
    }

    #[test]
    fn r2_m21_probe_luks_dual_headers_recovers_larger_secondary_when_primary_hdr_size_corrupt() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = boot_test_vfs().await;
            let uuid = "11111111-2222-4333-8444-555555555555";
            let img_size = HOMED_MIN_IMAGE_BYTES;
            let data_offset = HOMED_COMPACT_DATA_OFFSET;
            let fmt_opts = FormatOptions {
                label: "home-alice".into(),
                subsystem: "systemd-homed".into(),
                uuid: Some(uuid.into()),
                cipher: HOMED_LUKS_CIPHER.into(),
                key_bits: 512,
                sector_size: 4096,
                kdf: KdfParams::Argon2id {
                    time: 1,
                    memory_kib: 47_104,
                    cpus: 1,
                },
                digest_iterations: 1000,
                keyslots_size: Some(data_offset - 2 * HOMED_LUKS_HDR_SIZE),
                data_offset: Some(data_offset),
                device_size: Some(img_size),
                data_size: Some(img_size - data_offset),
                hdr_size: Some(HOMED_LUKS_HDR_SIZE), // 64 KiB -> secondary at 64 KiB
                initial_tokens: BTreeMap::new(),
                volume_key: None,
            };
            let mut img = vec![0u8; img_size as usize];
            {
                let mut cur = Cursor::new(img.as_mut_slice());
                format_to_writer(&mut cur, b"test-pw-m21", &fmt_opts).unwrap();
            }
            // Corrupt primary header's `hdr_size` field (bytes 8..16, big-endian u64) from
            // 65_536 down to 16_384 (a valid smaller LUKS2 hdr_size that passes unverified
            // `BinaryHeader::parse_raw`!) without updating its checksum.
            img[8..16].copy_from_slice(&16_384u64.to_be_bytes());
            assert_eq!(
                BinaryHeader::parse_raw(&img[..LUKS2_BIN_HDR_LEN].try_into().unwrap(), false, 0)
                    .unwrap()
                    .hdr_size,
                16_384
            );

            let path = "/home/corrupt-primary.home";
            let fd = vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    path,
                    abi::O_CREAT | abi::O_EXCL | abi::O_RDWR,
                    0o600,
                )
                .await
                .unwrap();
            let mut off = 0usize;
            while off < img.len() {
                let n = vfs.pwrite(1, fd, &img[off..], off as u64).await.unwrap();
                off += n;
            }

            let (geom, dual_bytes, loaded) =
                probe_luks_dual_headers_from_fd(&vfs, fd, img_size)
                    .await
                    .expect("fallback probe must recover valid 64 KiB secondary header");
            assert!(loaded.recovered_from_secondary);
            assert!(!loaded.primary_valid);
            assert!(loaded.secondary_valid);
            assert_eq!(geom.hdr_size, HOMED_LUKS_HDR_SIZE);
            assert_eq!(geom.dual_hdr_len, HOMED_LUKS_HDR_SIZE * 2);
            assert_eq!(dual_bytes.len() as u64, HOMED_LUKS_HDR_SIZE * 2);
            assert_eq!(geom.uuid, uuid);
            let _ = vfs.close(1, fd).await;
        }));
    }

    #[test]
    fn r2_h8_read_static_passwd_group_fails_closed_on_non_enoent() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = boot_test_vfs().await;

            // Genuine ENOENT on both `/etc/passwd` and `/etc/group` returns empty tables.
            let (pw, gr) = read_static_passwd_group(&vfs).await.unwrap();
            assert!(pw.is_empty());
            assert!(gr.is_empty());

            // Non-`ENOENT` error (`EISDIR` when `/etc/passwd` is a directory!) MUST fail closed!
            vfs.mkdirat(1, StartAnchor::Root, "/etc/passwd", 0o755)
                .await
                .unwrap();
            let err = read_static_passwd_group(&vfs)
                .await
                .expect_err("EISDIR reading /etc/passwd must fail closed");
            assert_eq!(err.errno, Errno::EISDIR);

            vfs.unlinkat(1, StartAnchor::Root, "/etc/passwd", true)
                .await
                .unwrap();
            vfs.mkdirat(1, StartAnchor::Root, "/etc/group", 0o755)
                .await
                .unwrap();
            let err = read_static_passwd_group(&vfs)
                .await
                .expect_err("EISDIR reading /etc/group must fail closed");
            assert_eq!(err.errno, Errno::EISDIR);
        }));
    }

    #[test]
    fn r2_m19_project_userdb_atomic_rolls_back_passwd_on_group_rename_failure() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = boot_test_vfs().await;
            let (sk, signer) = make_test_signing_key(0x51);
            let phc = make_test_phc("pw-m19", [0x51u8; 16]);
            let (rec_a, priv_a) = make_test_user_record(
                "alice",
                60001,
                1,
                "Alice",
                "11111111-2222-4333-8444-555555555551",
                phc.clone(),
            );
            let signed_a = sign_test_record(&sk, &signer.key_id, rec_a, Some(priv_a));
            let (rec_b, priv_b) = make_test_user_record(
                "bob",
                60002,
                1,
                "Bob",
                "11111111-2222-4333-8444-555555555552",
                phc,
            );
            let signed_b = sign_test_record(&sk, &signer.key_id, rec_b, Some(priv_b));

            // 1. Generation 0 -> 1 fails on `group` rename (non-empty dir at `/run/systemd/userdb/group`):
            //    `passwd` MUST be unlinked cleanly so no orphaned passwd file remains!
            ensure_dir_0755_root_no_symlink(&vfs, HOMED_USERDB_DIR)
                .await
                .unwrap();
            vfs.mkdirat(1, StartAnchor::Root, HOMED_USERDB_GROUP, 0o755)
                .await
                .unwrap();
            vfs.mkdirat(
                1,
                StartAnchor::Root,
                &format!("{HOMED_USERDB_GROUP}/keep"),
                0o755,
            )
            .await
            .unwrap();

            let mut reg1 = HomedRegistry::default();
            reg1.register_active(signed_a, &[], &[], "/home/alice")
                .unwrap();
            assert!(project_userdb_atomic(&vfs, &reg1).await.is_err());
            assert_eq!(
                vfs.statat(1, StartAnchor::Root, HOMED_USERDB_PASSWD, false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT,
                "orphaned passwd must be removed when initial group publish fails"
            );

            // 2. Remove blocker, publish Generation 1 (`alice`) cleanly.
            vfs.unlinkat(
                1,
                StartAnchor::Root,
                &format!("{HOMED_USERDB_GROUP}/keep"),
                true,
            )
            .await
            .unwrap();
            vfs.unlinkat(1, StartAnchor::Root, HOMED_USERDB_GROUP, true)
                .await
                .unwrap();
            project_userdb_atomic(&vfs, &reg1).await.unwrap();
            let gen1_pw = crate::accounts::read_vfs_file_as_root(&vfs, HOMED_USERDB_PASSWD)
                .await
                .unwrap();
            assert!(String::from_utf8_lossy(&gen1_pw).contains("alice:"));

            // 3. Replace `group` with a non-empty directory and attempt Generation 2 (`alice` + `bob`):
            //    `project_userdb_atomic` MUST fail AND roll back `passwd` to Generation 1!
            vfs.unlinkat(1, StartAnchor::Root, HOMED_USERDB_GROUP, false)
                .await
                .unwrap();
            vfs.mkdirat(1, StartAnchor::Root, HOMED_USERDB_GROUP, 0o755)
                .await
                .unwrap();
            vfs.mkdirat(
                1,
                StartAnchor::Root,
                &format!("{HOMED_USERDB_GROUP}/keep"),
                0o755,
            )
            .await
            .unwrap();

            let mut reg2 = reg1.clone();
            reg2.register_active(signed_b, &[], &[], "/home/bob")
                .unwrap();
            assert!(project_userdb_atomic(&vfs, &reg2).await.is_err());
            let after_rb_pw = crate::accounts::read_vfs_file_as_root(&vfs, HOMED_USERDB_PASSWD)
                .await
                .unwrap();
            assert_eq!(
                after_rb_pw, gen1_pw,
                "passwd must be rolled back to generation 1 on group publish failure"
            );
            assert!(!String::from_utf8_lossy(&after_rb_pw).contains("bob:"));
        }));
    }

    #[test]
    fn r2_b2_update_rejects_privileged_substitution_and_passwd_three_phase_crash_safe() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = boot_test_vfs().await;
            #[allow(clippy::arc_with_non_send_sync)]
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let (sk, signer) = make_test_signing_key(0x61);
            let mut ctl = NativeHomedController::default();
            ctl.signers.add_signer_key(&signer).unwrap();

            let uuid = "22222222-3333-4444-8555-666666666666";
            let pw1 = "initial-password-1";
            let phc1 = make_test_phc(pw1, [0x12u8; 16]);
            let (rec1, priv1) =
                make_test_user_record("alice", 60001, 1, "Alice One", uuid, phc1.clone());
            let signed1 = sign_test_record(&sk, &signer.key_id, rec1, Some(priv1));

            ctl.op_create(
                &vfs,
                &dm_reg,
                HomedCreateReq {
                    signed_record: signed1,
                    passphrase: Some(pw1.into()),
                    image_size_bytes: Some(HOMED_MIN_IMAGE_BYTES),
                    activate: true,
                },
                Rc::clone(&clk),
            )
            .await
            .expect("create + activate alice");

            // 1. R2-B2 UPDATE: Reject ANY update carrying a different `privileged_hash_sha384`
            //    or `privileged.hashed_password` (both `Some(different)` and `None` + changed hash!).
            let pw_rogue = "rogue-update-password";
            let phc_rogue = make_test_phc(pw_rogue, [0x23u8; 16]);
            let (rec_bad_hash, priv_rogue) = make_test_user_record(
                "alice",
                60001,
                2,
                "Alice Bad",
                uuid,
                phc_rogue.clone(),
            );
            let signed_bad_with_priv = sign_test_record(
                &sk,
                &signer.key_id,
                rec_bad_hash.clone(),
                Some(priv_rogue.clone()),
            );
            assert_eq!(
                ctl.op_update(
                    &vfs,
                    HomedUpdateReq {
                        signed_record: signed_bad_with_priv,
                    },
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EPERM,
                "UPDATE with changed privileged_hash_sha384 + Some(priv) must be rejected"
            );
            let signed_bad_none_priv = sign_test_record(&sk, &signer.key_id, rec_bad_hash, None);
            assert_eq!(
                ctl.op_update(
                    &vfs,
                    HomedUpdateReq {
                        signed_record: signed_bad_none_priv,
                    },
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EPERM,
                "UPDATE with changed privileged_hash_sha384 + None priv must be rejected"
            );
            // Same `privileged_hash_sha384` but tampered `privileged.hashed_password` -> EPERM.
            let (rec_same_hash, _) =
                make_test_user_record("alice", 60001, 2, "Alice Tampered", uuid, phc1.clone());
            let signed_tampered_priv =
                sign_test_record(&sk, &signer.key_id, rec_same_hash, Some(priv_rogue));
            assert_eq!(
                ctl.op_update(
                    &vfs,
                    HomedUpdateReq {
                        signed_record: signed_tampered_priv,
                    },
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EPERM,
                "UPDATE with mismatched privileged.hashed_password must be rejected"
            );

            // 2. R2-B2 3-phase crash-recovery simulation:
            //    Simulate crash right after Phase 1 (new keyslot added, old still active, ~/.identity still pw1)
            //    AND crash right after Phase 2 (~/.identity committed with pw2, BEFORE Phase 3 kills old slot)!
            let pw2 = "rotated-password-2";
            let phc2 = make_test_phc(pw2, [0x34u8; 16]);
            let (rec2, priv2) =
                make_test_user_record("alice", 60001, 2, "Alice Two", uuid, phc2.clone());
            let signed2 = sign_test_record(&sk, &signer.key_id, rec2, Some(priv2));

            // Run Phase 1 only on `/home/alice.home`.
            let fd = vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/home/alice.home",
                    abi::O_RDWR | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let st = vfs.fstat(1, fd).await.unwrap();
            let (geom, _, _) = probe_luks_dual_headers_from_fd(&vfs, fd, st.size)
                .await
                .unwrap();
            let hdr_win = read_range_from_fd(&vfs, fd, 0, geom.data_offset as usize)
                .await
                .unwrap();
            let mut io = BoundedLuksIo::new(hdr_win);
            let (old_slot, _new_slot) = add_passphrase_keyslot_with_limits(
                &mut io,
                pw1.as_bytes(),
                pw2.as_bytes(),
                &KdfParams::Argon2id {
                    time: 1,
                    memory_kib: 47_104,
                    cpus: 1,
                },
                &KdfLimits::default(),
            )
            .unwrap();
            io.commit_to_fd(&vfs, fd, geom.data_offset).await.unwrap();
            let _ = vfs.close(1, fd).await;

            // Crash after Phase 1: deactivate & re-activate with `pw1` MUST succeed (no lockout!),
            // and `R4-H5` leaves untracked keyslots intact instead of blindly wiping them.
            ctl.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            ctl.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw1.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .expect("crash after Phase 1 must remain unlockable with old passphrase");

            // Now run Phase 2 (write+commit `~/.identity` with `pw2`, `rev = 2`) and
            // simulate crash BEFORE Phase 3!
            let cowfs = Rc::clone(&ctl.active_mounts["alice"].cowfs);
            write_identity_in_cowfs(&cowfs, &signed2).await.unwrap();
            ctl.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            // Crash after Phase 2 (BEFORE Phase 3!): `pw2` MUST unlock LUKS2 (from Phase 1),
            // pass `~/.identity` verification (`identity.rev 2 >= token.rev 1`), AND heal
            // token `"0"` (`R4-H5`), zero lockout!
            ctl.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw2.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .expect("crash after Phase 2 must remain unlockable with new passphrase");

            // Complete Phase 3 for the simulated raw Phase 1 slot (kill `old_slot` + write
            // `os.homed` token with `keyslots: []`).
            let fd = vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/home/alice.home",
                    abi::O_RDWR | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let hdr_win2 = read_range_from_fd(&vfs, fd, 0, geom.data_offset as usize)
                .await
                .unwrap();
            let mut io2 = BoundedLuksIo::new(hdr_win2);
            let tok_val = encode_luks2_homed_token(&signed2.without_privileged()).unwrap();
            kill_keyslot_and_put_token(&mut io2, &old_slot, Some("0"), Some(tok_val)).unwrap();
            io2.commit_to_fd(&vfs, fd, geom.data_offset).await.unwrap();
            let _ = vfs.close(1, fd).await;

            // 3. Full end-to-end `HOMED_IOC_PASSWD` (`pw2` -> `pw3`, `rev = 3`) via `op_passwd`:
            let pw3 = "final-password-3";
            let phc3 = make_test_phc(pw3, [0x45u8; 16]);
            let (rec3, priv3) =
                make_test_user_record("alice", 60001, 3, "Alice Three", uuid, phc3);
            let signed3 = sign_test_record(&sk, &signer.key_id, rec3, Some(priv3));
            let resp = ctl
                .op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw2.into(),
                        new_passphrase: pw3.into(),
                        signed_record: signed3,
                    },
                    |_| {},
                )
                .await
                .expect("3-phase op_passwd must succeed");
            assert_eq!(resp.revision, 3);

            // Inspect LUKS2 header: token `"0"` has `"keyslots": []`, only 1 active keyslot remains,
            // `pw2` is rejected, and `pw3` activates cleanly!
            let fd = vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    "/home/alice.home",
                    abi::O_RDONLY | abi::O_NOFOLLOW,
                    0,
                )
                .await
                .unwrap();
            let (_, _, loaded) = probe_luks_dual_headers_from_fd(&vfs, fd, st.size)
                .await
                .unwrap();
            let _ = vfs.close(1, fd).await;
            assert_eq!(loaded.active.metadata.keyslots.len(), 1);
            assert_eq!(
                loaded.active.metadata.tokens["0"]["keyslots"],
                json!([])
            );

            ctl.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            assert_eq!(
                ctl.op_activate(
                    &vfs,
                    &dm_reg,
                    HomedActivateReq {
                        user_name: "alice".into(),
                        passphrase: Some(pw2.into()),
                    },
                    Rc::clone(&clk),
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EACCES,
                "wiped old passphrase must fail LUKS2 unlock"
            );
            ctl.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw3.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .expect("new passphrase must activate cleanly");

            // 4. R2-M15: `op_import` early error exit returns clean error while zeroizing passphrase.
            assert_eq!(
                ctl.op_import(
                    &vfs,
                    &dm_reg,
                    HomedImportReq {
                        src_path: "relative/not-abs.home".into(),
                        overwrite: false,
                        activate: true,
                        passphrase: Some("secret-import-pw".into()),
                    },
                    Rc::clone(&clk),
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EINVAL
            );
        }));
    }

    #[test]
    fn r3_h2_passwd_phase2_cleanup_and_phase3_stale_slot_pruning() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = boot_test_vfs().await;
            #[allow(clippy::arc_with_non_send_sync)]
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let (sk, signer) = make_test_signing_key(0x63);
            let mut ctl = NativeHomedController::default();
            ctl.signers.add_signer_key(&signer).unwrap();

            let uuid = "33333333-4444-4555-8666-777777777777";
            let pw1 = "r3-h2-pass-1";
            let phc1 = make_test_phc(pw1, [0x11u8; 16]);
            let (rec1, priv1) =
                make_test_user_record("alice", 60001, 1, "Alice One", uuid, phc1);
            let signed1 = sign_test_record(&sk, &signer.key_id, rec1, Some(priv1));
            ctl.op_create(
                &vfs,
                &dm_reg,
                HomedCreateReq {
                    signed_record: signed1,
                    passphrase: Some(pw1.into()),
                    image_size_bytes: Some(HOMED_MIN_IMAGE_BYTES),
                    activate: true,
                },
                Rc::clone(&clk),
            )
            .await
            .expect("create + activate alice");

            // Helper to inspect on-disk LUKS2 header + attempt raw passphrase unlock.
            async fn inspect_luks(vfs: &Vfs) -> (LoadedHeaders, Vec<u8>) {
                let fd = vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/home/alice.home",
                        abi::O_RDONLY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                    .unwrap();
                let st = vfs.fstat(1, fd).await.unwrap();
                let (geom, _, loaded) = probe_luks_dual_headers_from_fd(vfs, fd, st.size)
                    .await
                    .unwrap();
                let win = read_range_from_fd(vfs, fd, 0, geom.data_offset as usize)
                    .await
                    .unwrap();
                let _ = vfs.close(1, fd).await;
                (loaded, win)
            }

            // 1. Fault-injected Phase 2 failure: `new_slot_id` MUST be cleaned up immediately so
            //    NO unaccepted keyslot remains live on disk!
            let pw2 = "r3-h2-pass-2";
            let phc2 = make_test_phc(pw2, [0x22u8; 16]);
            let (rec2, priv2) =
                make_test_user_record("alice", 60001, 2, "Alice Two", uuid, phc2.clone());
            let signed2 = sign_test_record(&sk, &signer.key_id, rec2.clone(), Some(priv2.clone()));
            ctl.fail_passwd_phase2 = Some(Errno::ENOSPC);
            let err_p2 = ctl
                .op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw1.into(),
                        new_passphrase: pw2.into(),
                        signed_record: signed2.clone(),
                    },
                    |_| {},
                )
                .await
                .expect_err("injected Phase 2 failure must return Err");
            assert_eq!(err_p2.errno, Errno::ENOSPC);
            let (loaded_p2, win_p2) = inspect_luks(&vfs).await;
            assert_eq!(
                loaded_p2.active.metadata.keyslots.len(),
                1,
                "Phase 2 cleanup must leave only the original keyslot"
            );
            assert!(
                open_from_reader(&mut Cursor::new(win_p2.as_slice()), pw2.as_bytes(), &KdfLimits::default())
                    .is_err(),
                "unaccepted pw2 keyslot must be killed on Phase 2 failure"
            );
            assert!(
                open_from_reader(&mut Cursor::new(win_p2.as_slice()), pw1.as_bytes(), &KdfLimits::default())
                    .is_ok(),
                "original pw1 keyslot must remain intact on Phase 2 failure"
            );

            // 2. Fault-injected Phase 3 failure: `~/.identity` + live registry commit `pw2`, while
            //    `old_slot_id` is recorded/surfaced as stale AND pruned on subsequent `ACTIVATE`!
            ctl.fail_passwd_phase3 = Some(Errno::EIO);
            let err_p3 = ctl
                .op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw1.into(),
                        new_passphrase: pw2.into(),
                        signed_record: signed2,
                    },
                    |_| {},
                )
                .await
                .expect_err("injected Phase 3 failure must return Err");
            assert_eq!(err_p3.errno, Errno::EIO);
            assert!(
                err_p3.to_string().contains("stale keyslot"),
                "Phase 3 error must surface stale keyslot: {err_p3}"
            );
            assert!(
                !ctl.stale_keyslots
                    .get(&("alice".to_string(), uuid.to_string()))
                    .is_none_or(Vec::is_empty),
                "stale keyslot must be recorded on Phase 3 failure"
            );
            let (loaded_p3, win_p3) = inspect_luks(&vfs).await;
            assert_eq!(loaded_p3.active.metadata.keyslots.len(), 2);
            assert!(
                open_from_reader(&mut Cursor::new(win_p3.as_slice()), pw1.as_bytes(), &KdfLimits::default())
                    .is_ok()
            );

            // Deactivate; attempting ACTIVATE with superseded `pw1` MUST fail `EACCES` and MUST
            // NOT touch `pw2`'s valid slot; then ACTIVATE with valid `pw2` MUST prune `pw1` AND
            // heal LUKS2 token revision to 2!
            ctl.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            assert_eq!(
                ctl.op_activate(
                    &vfs,
                    &dm_reg,
                    HomedActivateReq {
                        user_name: "alice".into(),
                        passphrase: Some(pw1.into()),
                    },
                    Rc::clone(&clk),
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EACCES,
                "superseded pw1 must fail ~/.identity verification"
            );
            ctl.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw2.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .expect("valid current pw2 must activate and prune stale slot");
            assert!(
                !ctl.stale_keyslots
                    .contains_key(&("alice".to_string(), uuid.to_string())),
                "stale_keyslots must be cleared after ACTIVATE pruning"
            );
            let (loaded_healed, win_healed) = inspect_luks(&vfs).await;
            assert_eq!(
                loaded_healed.active.metadata.keyslots.len(),
                1,
                "ACTIVATE must prune superseded slot so only 1 keyslot remains"
            );
            assert!(
                open_from_reader(&mut Cursor::new(win_healed.as_slice()), pw1.as_bytes(), &KdfLimits::default())
                    .is_err(),
                "pruned pw1 must no longer unlock raw LUKS2 container"
            );
            let tok_healed = decode_luks2_homed_token(&loaded_healed.active.metadata.tokens).unwrap();
            assert_eq!(tok_healed.record.revision, 2);

            // 3. Second Phase 3 failure followed immediately by subsequent `HOMED_IOC_PASSWD`
            //    (without deactivating) MUST pre-prune stale slot and finish with 1 live keyslot!
            let pw3 = "r3-h2-pass-3";
            let phc3 = make_test_phc(pw3, [0x33u8; 16]);
            let (rec3, priv3) =
                make_test_user_record("alice", 60001, 3, "Alice Three", uuid, phc3);
            let signed3 = sign_test_record(&sk, &signer.key_id, rec3, Some(priv3));
            ctl.fail_passwd_phase3 = Some(Errno::EIO);
            assert_eq!(
                ctl.op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw2.into(),
                        new_passphrase: pw3.into(),
                        signed_record: signed3,
                    },
                    |_| {},
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EIO
            );
            assert_eq!(inspect_luks(&vfs).await.0.active.metadata.keyslots.len(), 2);

            let pw4 = "r3-h2-pass-4";
            let phc4 = make_test_phc(pw4, [0x44u8; 16]);
            let (rec4, priv4) =
                make_test_user_record("alice", 60001, 4, "Alice Four", uuid, phc4);
            let signed4 = sign_test_record(&sk, &signer.key_id, rec4, Some(priv4));
            let resp4 = ctl
                .op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw3.into(),
                        new_passphrase: pw4.into(),
                        signed_record: signed4,
                    },
                    |_| {},
                )
                .await
                .expect("subsequent op_passwd must pre-prune stale slot and rotate cleanly");
            assert_eq!(resp4.revision, 4);
            assert!(
                !ctl.stale_keyslots
                    .contains_key(&("alice".to_string(), uuid.to_string()))
            );
            let (loaded_final, win_final) = inspect_luks(&vfs).await;
            assert_eq!(loaded_final.active.metadata.keyslots.len(), 1);
            for old in [pw1, pw2, pw3] {
                assert!(
                    open_from_reader(&mut Cursor::new(win_final.as_slice()), old.as_bytes(), &KdfLimits::default())
                        .is_err(),
                    "superseded password '{old}' must no longer unlock LUKS2"
                );
            }
            assert!(
                open_from_reader(&mut Cursor::new(win_final.as_slice()), pw4.as_bytes(), &KdfLimits::default())
                    .is_ok()
            );
        }));
    }

    #[test]
    fn r3_m5_and_r3_m12_deactivate_userdb_rollback_and_remove_absent_image() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = boot_test_vfs().await;
            #[allow(clippy::arc_with_non_send_sync)]
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let (sk, signer) = make_test_signing_key(0x64);
            let mut ctl = NativeHomedController::default();
            ctl.signers.add_signer_key(&signer).unwrap();

            // 1. R3-M12: Empty `/home/bob` without `/home/bob.home` MUST fail `ENOENT` and leave
            //    `/home/bob` untouched!
            vfs.mkdirat(1, StartAnchor::Root, "/home/bob", 0o700)
                .await
                .unwrap();
            let rm_err = ctl
                .op_remove(
                    &vfs,
                    HomedRemoveReq {
                        user_name: "bob".into(),
                        purge_storage: true,
                    },
                )
                .await
                .expect_err("absent .home image must return ENOENT");
            assert_eq!(rm_err.errno, Errno::ENOENT);
            assert!(
                vfs.statat(1, StartAnchor::Root, "/home/bob", false)
                    .await
                    .is_ok(),
                "R3-M12: empty /home/bob dir must NOT be removed when bob.home is absent"
            );

            // 2. R3-M5: Create + activate `alice`, then inject userdb publish & rollback faults
            //    during deactivation!
            let uuid = "44444444-5555-4666-8777-888888888888";
            let pw1 = "r3-m5-pass-1";
            let phc1 = make_test_phc(pw1, [0x55u8; 16]);
            let (rec1, priv1) =
                make_test_user_record("alice", 60001, 1, "Alice M5", uuid, phc1);
            let signed1 = sign_test_record(&sk, &signer.key_id, rec1, Some(priv1));
            ctl.op_create(
                &vfs,
                &dm_reg,
                HomedCreateReq {
                    signed_record: signed1,
                    passphrase: Some(pw1.into()),
                    image_size_bytes: Some(HOMED_MIN_IMAGE_BYTES),
                    activate: true,
                },
                Rc::clone(&clk),
            )
            .await
            .unwrap();

            // 2a. Second rename (`group`) fails -> `passwd` rolled back via pre-staged temp file,
            //     home stays mounted, user stays registered!
            ctl.fail_userdb_group_rename = Some(Errno::EIO);
            let err1 = ctl
                .op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .expect_err("userdb group rename failure must abort deactivate");
            assert_eq!(err1.errno, Errno::EIO);
            assert!(ctl.registry.get_by_name("alice").is_some());
            assert!(ctl.active_mounts.contains_key("alice"));
            let pw_after_rb = crate::accounts::read_vfs_file_as_root(&vfs, HOMED_USERDB_PASSWD)
                .await
                .unwrap();
            assert!(
                String::from_utf8_lossy(&pw_after_rb).contains("alice:x:60001:"),
                "passwd must be restored on group rename failure"
            );

            // 2b. Double fault (group rename AND rollback rename both fail) surfaces explicit
            //     combined rollback error while keeping user active AND retaining the staged
            //     `passwd-rb` recovery copy on disk (`R4-M4`)!
            ctl.fail_userdb_group_rename = Some(Errno::EIO);
            ctl.fail_userdb_rollback_rename = Some(Errno::ENOSPC);
            let err2 = ctl
                .op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .expect_err("double fault must surface rollback error");
            assert!(
                err2.to_string().contains("rollback of") && err2.to_string().contains("ENOSPC"),
                "combined rollback error must be surfaced: {err2}"
            );
            assert!(
                err2.to_string().contains("retained recovery copy"),
                "R4-M4: double-fault error must surface retained rollback copy: {err2}"
            );
            let userdb_entries = vfs
                .readdir(1, StartAnchor::Root, HOMED_USERDB_DIR)
                .await
                .unwrap();
            let rb_file = userdb_entries
                .iter()
                .find(|e| e.name.contains(".passwd-rb."))
                .expect("R4-M4: staged passwd rollback copy must NOT be deleted on double fault");
            let rb_bytes = crate::accounts::read_vfs_file_as_root(
                &vfs,
                &format!("{HOMED_USERDB_DIR}/{}", rb_file.name),
            )
            .await
            .unwrap();
            assert!(
                String::from_utf8_lossy(&rb_bytes).contains("alice:x:60001:"),
                "R4-M4: retained rollback copy must preserve original passwd contents"
            );
            let _ = vfs
                .unlinkat(
                    1,
                    StartAnchor::Root,
                    &format!("{HOMED_USERDB_DIR}/{}", rb_file.name),
                    false,
                )
                .await;
            assert!(ctl.registry.get_by_name("alice").is_some());

            // Restore userdb to active state before testing EBUSY unmount rollback.
            project_userdb_atomic(&vfs, &ctl.registry).await.unwrap();

            // 2c. Open FD inside `/home/alice` forces `EBUSY` on non-lazy unmount AFTER userdb
            //     publication -> userdb MUST roll back to still contain `alice`!
            let held_fd = vfs
                .openat(1, StartAnchor::Root, "/home/alice/.identity", abi::O_RDONLY, 0)
                .await
                .unwrap();
            let err3 = ctl
                .op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .expect_err("open FD in /home/alice must fail unmount EBUSY");
            assert_eq!(err3.errno, Errno::EBUSY);
            assert!(ctl.registry.get_by_name("alice").is_some());
            let pw_busy = crate::accounts::read_vfs_file_as_root(&vfs, HOMED_USERDB_PASSWD)
                .await
                .unwrap();
            let gr_busy = crate::accounts::read_vfs_file_as_root(&vfs, HOMED_USERDB_GROUP)
                .await
                .unwrap();
            assert!(String::from_utf8_lossy(&pw_busy).contains("alice:x:60001:"));
            assert!(String::from_utf8_lossy(&gr_busy).contains("alice:x:60001:"));

            // Close held FD -> retry deactivate succeeds cleanly and removes `alice` from userdb!
            vfs.close(1, held_fd).await.unwrap();
            ctl.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .expect("deactivate must succeed after closing open FD");
            let pw_done = crate::accounts::read_vfs_file_as_root(&vfs, HOMED_USERDB_PASSWD)
                .await
                .unwrap();
            let gr_done = crate::accounts::read_vfs_file_as_root(&vfs, HOMED_USERDB_GROUP)
                .await
                .unwrap();
            assert!(!String::from_utf8_lossy(&pw_done).contains("alice:"));
            assert!(!String::from_utf8_lossy(&gr_done).contains("alice:"));
        }));
    }

    #[test]
    fn r4_b1_passwd_phase2_commit_failure_rolls_back_or_keeps_both_slots() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = boot_test_vfs().await;
            #[allow(clippy::arc_with_non_send_sync)]
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let (sk, signer) = make_test_signing_key(0x71);
            let mut ctl = NativeHomedController::default();
            ctl.signers.add_signer_key(&signer).unwrap();

            let uuid = "55555555-6666-4777-8888-999999999999";
            let pw1 = "r4-b1-pass-1";
            let phc1 = make_test_phc(pw1, [0x71u8; 16]);
            let (rec1, priv1) =
                make_test_user_record("alice", 60001, 1, "Alice B1", uuid, phc1);
            let signed1 = sign_test_record(&sk, &signer.key_id, rec1, Some(priv1));
            ctl.op_create(
                &vfs,
                &dm_reg,
                HomedCreateReq {
                    signed_record: signed1,
                    passphrase: Some(pw1.into()),
                    image_size_bytes: Some(HOMED_MIN_IMAGE_BYTES),
                    activate: true,
                },
                Rc::clone(&clk),
            )
            .await
            .expect("create + activate alice");

            async fn inspect_luks(vfs: &Vfs) -> (LoadedHeaders, Vec<u8>) {
                let fd = vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/home/alice.home",
                        abi::O_RDONLY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                    .unwrap();
                let st = vfs.fstat(1, fd).await.unwrap();
                let (geom, _, loaded) = probe_luks_dual_headers_from_fd(vfs, fd, st.size)
                    .await
                    .unwrap();
                let win = read_range_from_fd(vfs, fd, 0, geom.data_offset as usize)
                    .await
                    .unwrap();
                let _ = vfs.close(1, fd).await;
                (loaded, win)
            }

            // 1. Pre-superblock commit error AFTER `stage_identity_raw_in_cowfs` renamed new
            //    `~/.identity` into CowFS dirty overlay, with rollback succeeding:
            //    `op_passwd` MUST rewrite `old_id_bytes` AND `commit_tx_group()` BEFORE killing
            //    `new_slot_id` so a subsequent deactivate/flush NEVER commits `new_id_bytes`!
            let pw2 = "r4-b1-pass-2";
            let phc2 = make_test_phc(pw2, [0x72u8; 16]);
            let (rec2, priv2) =
                make_test_user_record("alice", 60001, 2, "Alice B1 Two", uuid, phc2);
            let signed2 = sign_test_record(&sk, &signer.key_id, rec2, Some(priv2));
            ctl.fail_passwd_phase2_commit = Some(Errno::EIO);
            let err_pre = ctl
                .op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw1.into(),
                        new_passphrase: pw2.into(),
                        signed_record: signed2.clone(),
                    },
                    |_| {},
                )
                .await
                .expect_err("injected Phase 2 commit error must fail");
            assert_eq!(err_pre.errno, Errno::EIO);
            let (loaded1, win1) = inspect_luks(&vfs).await;
            assert_eq!(
                loaded1.active.metadata.keyslots.len(),
                1,
                "after durable old ~/.identity rollback, unaccepted new_slot_id is safely killed"
            );
            assert!(
                open_from_reader(&mut Cursor::new(win1.as_slice()), pw1.as_bytes(), &KdfLimits::default())
                    .is_ok()
            );
            // Deactivate (which flushes CowFS!) and re-activate with `pw1`: MUST succeed (proves
            // dirty new `~/.identity` did NOT survive in CowFS overlay!).
            ctl.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            ctl.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw1.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .expect("R4-B1: old pw1 must still unlock and match rolled-back ~/.identity");

            // 2. Post-superblock / `commit_uncertain` error where `new_id_bytes` ALREADY committed
            //    to disk AND rollback of `old_id_bytes` fails:
            //    `op_passwd` MUST NOT kill `new_slot_id` — BOTH `old_slot_id` and `new_slot_id`
            //    stay alive in LUKS2 so `new_pw` unlocks the committed `~/.identity` (ZERO lockout)!
            ctl.fail_passwd_phase2_post_commit = Some(Errno::EIO);
            ctl.fail_passwd_phase2_rollback = Some(Errno::EIO);
            let err_post = ctl
                .op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw1.into(),
                        new_passphrase: pw2.into(),
                        signed_record: signed2,
                    },
                    |_| {},
                )
                .await
                .expect_err("injected PostSuperblock + rollback failure must return Err");
            assert_eq!(err_post.errno, Errno::EIO);
            assert!(
                err_post.to_string().contains("keeping both LUKS2 keyslots"),
                "error must explicitly state both keyslots are retained: {err_post}"
            );
            let (loaded2, win2) = inspect_luks(&vfs).await;
            assert_eq!(
                loaded2.active.metadata.keyslots.len(),
                2,
                "R4-B1: MUST keep BOTH old_slot_id and new_slot_id alive when rollback fails"
            );
            assert!(
                open_from_reader(&mut Cursor::new(win2.as_slice()), pw1.as_bytes(), &KdfLimits::default())
                    .is_ok(),
                "old_slot_id must stay alive"
            );
            assert!(
                open_from_reader(&mut Cursor::new(win2.as_slice()), pw2.as_bytes(), &KdfLimits::default())
                    .is_ok(),
                "R4-B1: new_slot_id must stay alive so committed new ~/.identity is NOT locked out"
            );
            // Deactivate and re-activate with `pw2`: MUST succeed cleanly (zero lockout!).
            ctl.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            ctl.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw2.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .expect("R4-B1: new pw2 must activate cleanly after PostSuperblock Phase 2 error");
        }));
    }

    #[test]
    fn r4_h5_recovery_keyslot_preserved_and_uuid_bound_stale_pruning() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = boot_test_vfs().await;
            #[allow(clippy::arc_with_non_send_sync)]
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let (sk, signer) = make_test_signing_key(0x75);
            let mut ctl = NativeHomedController::default();
            ctl.signers.add_signer_key(&signer).unwrap();

            let uuid = "66666666-7777-4888-8999-aaaaaaaaaaaa";
            let pw1 = "r4-h5-pass-1";
            let recovery_pw = "r4-h5-recovery-key";
            let phc1 = make_test_phc(pw1, [0x75u8; 16]);
            let (rec1, priv1) =
                make_test_user_record("alice", 60001, 1, "Alice H5", uuid, phc1);
            let signed1 = sign_test_record(&sk, &signer.key_id, rec1, Some(priv1));
            ctl.op_create(
                &vfs,
                &dm_reg,
                HomedCreateReq {
                    signed_record: signed1,
                    passphrase: Some(pw1.into()),
                    image_size_bytes: Some(HOMED_MIN_IMAGE_BYTES),
                    activate: false,
                },
                Rc::clone(&clk),
            )
            .await
            .expect("create alice");

            // Add a legitimate secondary/recovery LUKS2 keyslot on the SAME primary digest!
            {
                let fd = vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/home/alice.home",
                        abi::O_RDWR | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                    .unwrap();
                let st = vfs.fstat(1, fd).await.unwrap();
                let (geom, _, _) = probe_luks_dual_headers_from_fd(&vfs, fd, st.size)
                    .await
                    .unwrap();
                let win = read_range_from_fd(&vfs, fd, 0, geom.data_offset as usize)
                    .await
                    .unwrap();
                let mut io = BoundedLuksIo::new(win);
                add_passphrase_keyslot_with_limits(
                    &mut io,
                    pw1.as_bytes(),
                    recovery_pw.as_bytes(),
                    &KdfParams::Argon2id {
                        time: 1,
                        memory_kib: 47_104,
                        cpus: 1,
                    },
                    &KdfLimits::default(),
                )
                .unwrap();
                io.commit_to_fd(&vfs, fd, geom.data_offset).await.unwrap();
                let _ = vfs.close(1, fd).await;
            }

            async fn inspect_luks(vfs: &Vfs) -> (LoadedHeaders, Vec<u8>) {
                let fd = vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/home/alice.home",
                        abi::O_RDONLY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                    .unwrap();
                let st = vfs.fstat(1, fd).await.unwrap();
                let (geom, _, loaded) = probe_luks_dual_headers_from_fd(vfs, fd, st.size)
                    .await
                    .unwrap();
                let win = read_range_from_fd(vfs, fd, 0, geom.data_offset as usize)
                    .await
                    .unwrap();
                let _ = vfs.close(1, fd).await;
                (loaded, win)
            }

            // Also seed a stale entry for a DIFFERENT LUKS UUID (and for `alice`'s own live slot
            // `"0"`!) to verify UUID-binding AND `keep_slot_id` exclusion!
            ctl.record_stale_keyslot("alice", "00000000-0000-4000-8000-000000000000", "1");
            ctl.record_stale_keyslot("alice", uuid, "0");

            // 1. ACTIVATE with `pw1`: MUST preserve recovery keyslot AND MUST NOT kill `keep_slot_id`
            //    (`"0"`) even though `"0"` was in `stale_keyslots`, AND MUST NOT touch `"1"` from
            //    the unrelated UUID entry!
            ctl.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw1.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .expect("activate alice");
            let (loaded_act, win_act) = inspect_luks(&vfs).await;
            assert_eq!(
                loaded_act.active.metadata.keyslots.len(),
                2,
                "R4-H5: ACTIVATE must preserve legitimate recovery keyslot on primary digest"
            );
            assert!(
                open_from_reader(
                    &mut Cursor::new(win_act.as_slice()),
                    recovery_pw.as_bytes(),
                    &KdfLimits::default(),
                )
                .is_ok(),
                "R4-H5: recovery keyslot must still unlock LUKS2 after ACTIVATE"
            );

            // 2. PASSWD rotating `pw1 -> pw2`: MUST kill `pw1`, keep `pw2`, AND PRESERVE `recovery_pw`!
            let pw2 = "r4-h5-pass-2";
            let phc2 = make_test_phc(pw2, [0x76u8; 16]);
            let (rec2, priv2) =
                make_test_user_record("alice", 60001, 2, "Alice H5 Two", uuid, phc2);
            let signed2 = sign_test_record(&sk, &signer.key_id, rec2, Some(priv2));
            ctl.op_passwd(
                &vfs,
                0,
                HomedPasswdReq {
                    user_name: "alice".into(),
                    old_passphrase: pw1.into(),
                    new_passphrase: pw2.into(),
                    signed_record: signed2,
                },
                |_| {},
            )
            .await
            .expect("passwd pw1 -> pw2");
            let (loaded_pw2, win_pw2) = inspect_luks(&vfs).await;
            assert_eq!(
                loaded_pw2.active.metadata.keyslots.len(),
                2,
                "R4-H5: PASSWD must preserve legitimate recovery keyslot"
            );
            assert!(
                open_from_reader(
                    &mut Cursor::new(win_pw2.as_slice()),
                    recovery_pw.as_bytes(),
                    &KdfLimits::default(),
                )
                .is_ok(),
                "R4-H5: recovery keyslot must survive PASSWD"
            );
            assert!(
                open_from_reader(
                    &mut Cursor::new(win_pw2.as_slice()),
                    pw1.as_bytes(),
                    &KdfLimits::default(),
                )
                .is_err(),
                "old pw1 must be wiped by PASSWD Phase 3"
            );

            // 3. Failed Phase 3 rotating `pw2 -> pw3` leaves `pw2` explicitly recorded in
            //    `stale_keyslots[(alice, uuid)]`; subsequent ACTIVATE with `pw3` prunes ONLY `pw2`
            //    while STILL preserving `recovery_pw`!
            let pw3 = "r4-h5-pass-3";
            let phc3 = make_test_phc(pw3, [0x77u8; 16]);
            let (rec3, priv3) =
                make_test_user_record("alice", 60001, 3, "Alice H5 Three", uuid, phc3);
            let signed3 = sign_test_record(&sk, &signer.key_id, rec3, Some(priv3));
            ctl.fail_passwd_phase3 = Some(Errno::EIO);
            assert_eq!(
                ctl.op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw2.into(),
                        new_passphrase: pw3.into(),
                        signed_record: signed3,
                    },
                    |_| {},
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EIO
            );
            assert_eq!(inspect_luks(&vfs).await.0.active.metadata.keyslots.len(), 3);
            ctl.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            ctl.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw3.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .expect("activate with pw3 must prune ONLY explicitly recorded stale pw2 slot");
            let (loaded_pw3, win_pw3) = inspect_luks(&vfs).await;
            assert_eq!(
                loaded_pw3.active.metadata.keyslots.len(),
                2,
                "R4-H5: ACTIVATE must prune ONLY stale pw2 slot and keep BOTH pw3 + recovery_pw"
            );
            assert!(
                open_from_reader(
                    &mut Cursor::new(win_pw3.as_slice()),
                    pw2.as_bytes(),
                    &KdfLimits::default(),
                )
                .is_err(),
                "recorded stale pw2 slot must be pruned"
            );
            assert!(
                open_from_reader(
                    &mut Cursor::new(win_pw3.as_slice()),
                    recovery_pw.as_bytes(),
                    &KdfLimits::default(),
                )
                .is_ok(),
                "R4-H5: legitimate recovery keyslot must remain intact after stale pruning"
            );

            // 4. `REMOVE` clears all stale entries for `alice` (even stale entries for old UUIDs).
            ctl.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            ctl.op_remove(
                &vfs,
                HomedRemoveReq {
                    user_name: "alice".into(),
                    purge_storage: true,
                },
            )
            .await
            .unwrap();
            assert!(
                ctl.stale_keyslots.is_empty(),
                "R4-H5: REMOVE must clear all stale_keyslots entries for user_name"
            );
        }));
    }

    #[test]
    fn r5_h10_durable_pending_keyslots_survive_restart_and_preserve_recovery_slot() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = boot_test_vfs().await;
            #[allow(clippy::arc_with_non_send_sync)]
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let (sk, signer) = make_test_signing_key(0x88);
            let mut ctl1 = NativeHomedController::default();
            ctl1.signers.add_signer_key(&signer).unwrap();

            let uuid = "88888888-7777-4666-8555-444444444444";
            let pw1 = "r5-h10-pass-1";
            let recovery_pw = "r5-h10-recovery-key";
            let phc1 = make_test_phc(pw1, [0x81u8; 16]);
            let (rec1, priv1) =
                make_test_user_record("alice", 60001, 1, "Alice H10", uuid, phc1);
            let signed1 = sign_test_record(&sk, &signer.key_id, rec1, Some(priv1));
            ctl1.op_create(
                &vfs,
                &dm_reg,
                HomedCreateReq {
                    signed_record: signed1,
                    passphrase: Some(pw1.into()),
                    image_size_bytes: Some(HOMED_MIN_IMAGE_BYTES),
                    activate: false,
                },
                Rc::clone(&clk),
            )
            .await
            .expect("create alice");

            // Add a legitimate secondary/recovery LUKS2 keyslot (`slot 1`).
            {
                let fd = vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/home/alice.home",
                        abi::O_RDWR | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                    .unwrap();
                let st = vfs.fstat(1, fd).await.unwrap();
                let (geom, _, _) = probe_luks_dual_headers_from_fd(&vfs, fd, st.size)
                    .await
                    .unwrap();
                let win = read_range_from_fd(&vfs, fd, 0, geom.data_offset as usize)
                    .await
                    .unwrap();
                let mut io = BoundedLuksIo::new(win);
                add_passphrase_keyslot_with_limits(
                    &mut io,
                    pw1.as_bytes(),
                    recovery_pw.as_bytes(),
                    &KdfParams::Argon2id {
                        time: 1,
                        memory_kib: 47_104,
                        cpus: 1,
                    },
                    &KdfLimits::default(),
                )
                .unwrap();
                io.commit_to_fd(&vfs, fd, geom.data_offset).await.unwrap();
                let _ = vfs.close(1, fd).await;
            }

            async fn inspect_luks(vfs: &Vfs) -> (LoadedHeaders, Vec<u8>) {
                let fd = vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/home/alice.home",
                        abi::O_RDONLY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                    .unwrap();
                let st = vfs.fstat(1, fd).await.unwrap();
                let (geom, _, loaded) = probe_luks_dual_headers_from_fd(vfs, fd, st.size)
                    .await
                    .unwrap();
                let win = read_range_from_fd(vfs, fd, 0, geom.data_offset as usize)
                    .await
                    .unwrap();
                let _ = vfs.close(1, fd).await;
                (loaded, win)
            }

            ctl1.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw1.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .expect("activate alice");

            // 1. Phase 2 indeterminate failure (PostSuperblock + rollback failure -> `~/.identity`
            //    committed `pw2`, BOTH `pw1` and `pw2` keyslots remain live in LUKS2).
            let pw2 = "r5-h10-pass-2";
            let phc2 = make_test_phc(pw2, [0x82u8; 16]);
            let (rec2, priv2) =
                make_test_user_record("alice", 60001, 2, "Alice H10 Two", uuid, phc2);
            let signed2 = sign_test_record(&sk, &signer.key_id, rec2, Some(priv2));
            ctl1.fail_passwd_phase2_post_commit = Some(Errno::EIO);
            ctl1.fail_passwd_phase2_rollback = Some(Errno::EIO);
            let err_p2_indet = ctl1
                .op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw1.into(),
                        new_passphrase: pw2.into(),
                        signed_record: signed2,
                    },
                    |_| {},
                )
                .await
                .expect_err("Phase 2 PostSuperblock + rollback failure must return Err");
            assert_eq!(err_p2_indet.errno, Errno::EIO);

            // Verify durable root-owned 0o700 dir and 0o600 pending state file on disk!
            let dir_st = vfs
                .statat(1, StartAnchor::Root, HOMED_STATE_DIR, false)
                .await
                .expect("/var/lib/os/homed must exist");
            assert!(dir_st.is_dir());
            assert_eq!(dir_st.uid, 0);
            assert_eq!(dir_st.mode & 0o7777, 0o700);
            let pending_path = pending_keyslots_path("alice");
            let file_st = vfs
                .statat(1, StartAnchor::Root, &pending_path, false)
                .await
                .expect("pending-keyslots.json must be persisted before Phase 2");
            assert!(file_st.is_file());
            assert_eq!(file_st.uid, 0);
            assert_eq!(file_st.mode & 0o7777, 0o600);
            let persisted1 = load_pending_keyslots_file(&vfs, "alice")
                .await
                .unwrap()
                .expect("pending state must parse");
            assert_eq!(persisted1.luks_uuid, uuid);
            assert!(persisted1.candidate_pair.is_some());
            assert_eq!(inspect_luks(&vfs).await.0.active.metadata.keyslots.len(), 3);

            // Simulate full controller restart (brand-new NativeHomedController with EMPTY RAM!).
            ctl1.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            drop(ctl1);
            let mut ctl2 = NativeHomedController::default();
            ctl2.signers.add_signer_key(&signer).unwrap();
            assert!(ctl2.stale_keyslots.is_empty());

            // Superseded `pw1` MUST fail `~/.identity` verification WITHOUT pruning anything!
            assert_eq!(
                ctl2.op_activate(
                    &vfs,
                    &dm_reg,
                    HomedActivateReq {
                        user_name: "alice".into(),
                        passphrase: Some(pw1.into()),
                    },
                    Rc::clone(&clk),
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EACCES
            );
            assert_eq!(inspect_luks(&vfs).await.0.active.metadata.keyslots.len(), 3);
            assert!(
                load_pending_keyslots_file(&vfs, "alice")
                    .await
                    .unwrap()
                    .is_some()
            );

            // Verified `ACTIVATE` with `pw2` on fresh controller MUST resolve `candidate_pair`,
            // prune old `pw1` slot, preserve `recovery_pw`, heal LUKS2 token to rev 2, and unlink
            // `/var/lib/os/homed/alice.pending-keyslots.json`!
            ctl2.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw2.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .expect("R5-H10: fresh controller ACTIVATE with pw2 must reconcile Phase 2 indeterminate failure");
            let (loaded2, win2) = inspect_luks(&vfs).await;
            assert_eq!(
                loaded2.active.metadata.keyslots.len(),
                2,
                "R5-H10: old pw1 slot must be pruned while keeping pw2 + recovery_pw"
            );
            assert!(
                open_from_reader(
                    &mut Cursor::new(win2.as_slice()),
                    pw1.as_bytes(),
                    &KdfLimits::default()
                )
                .is_err(),
                "revoked pw1 must no longer decrypt LUKS2 after restart reconciliation"
            );
            assert!(
                open_from_reader(
                    &mut Cursor::new(win2.as_slice()),
                    recovery_pw.as_bytes(),
                    &KdfLimits::default()
                )
                .is_ok(),
                "R5-H10: legitimate recovery keyslot must be preserved"
            );
            assert_eq!(
                decode_luks2_homed_token(&loaded2.active.metadata.tokens)
                    .unwrap()
                    .record
                    .revision,
                2
            );
            assert_eq!(
                vfs.statat(1, StartAnchor::Root, &pending_path, false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT,
                "pending-keyslots.json must be unlinked after reconciliation"
            );

            // 2. Phase 2 indeterminate failure where `~/.identity` was NOT updated (still `pw2`) AND
            //    rollback failed transiently -> after restart, `ACTIVATE` with `pw2` prunes the
            //    unaccepted `pw3_abort` slot while preserving `recovery_pw`!
            let pw3_abort = "r5-h10-pass-3-abort";
            let phc3_abort = make_test_phc(pw3_abort, [0x83u8; 16]);
            let (rec3a, priv3a) =
                make_test_user_record("alice", 60001, 3, "Alice H10 ThreeA", uuid, phc3_abort);
            let signed3a = sign_test_record(&sk, &signer.key_id, rec3a, Some(priv3a));
            ctl2.fail_passwd_phase2 = Some(Errno::ENOSPC);
            ctl2.fail_passwd_phase2_rollback = Some(Errno::EIO);
            assert_eq!(
                ctl2.op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw2.into(),
                        new_passphrase: pw3_abort.into(),
                        signed_record: signed3a,
                    },
                    |_| {},
                )
                .await
                .unwrap_err()
                .errno,
                Errno::ENOSPC
            );
            assert_eq!(inspect_luks(&vfs).await.0.active.metadata.keyslots.len(), 3);
            ctl2.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            drop(ctl2);

            let mut ctl3 = NativeHomedController::default();
            ctl3.signers.add_signer_key(&signer).unwrap();
            ctl3.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw2.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .expect("R5-H10: fresh controller ACTIVATE with old pw2 must prune unaccepted pw3_abort slot");
            let (loaded3a, win3a) = inspect_luks(&vfs).await;
            assert_eq!(loaded3a.active.metadata.keyslots.len(), 2);
            assert!(
                open_from_reader(
                    &mut Cursor::new(win3a.as_slice()),
                    pw3_abort.as_bytes(),
                    &KdfLimits::default()
                )
                .is_err(),
                "unaccepted pw3_abort slot must be pruned when old pw2 wins"
            );
            assert!(
                open_from_reader(
                    &mut Cursor::new(win3a.as_slice()),
                    recovery_pw.as_bytes(),
                    &KdfLimits::default()
                )
                .is_ok(),
                "recovery keyslot must remain intact"
            );
            assert_eq!(
                vfs.statat(1, StartAnchor::Root, &pending_path, false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );

            // 3. Phase 3 failure (`pw2 -> pw3`) followed by controller restart: fresh controller
            //    loads `stale_slots`, prunes `pw2`, preserves `recovery_pw`, and unlinks state file!
            let pw3 = "r5-h10-pass-3";
            let phc3 = make_test_phc(pw3, [0x84u8; 16]);
            let (rec3, priv3) =
                make_test_user_record("alice", 60001, 3, "Alice H10 Three", uuid, phc3);
            let signed3 = sign_test_record(&sk, &signer.key_id, rec3, Some(priv3));
            ctl3.fail_passwd_phase3 = Some(Errno::EIO);
            assert_eq!(
                ctl3.op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw2.into(),
                        new_passphrase: pw3.into(),
                        signed_record: signed3,
                    },
                    |_| {},
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EIO
            );
            let persisted_p3 = load_pending_keyslots_file(&vfs, "alice")
                .await
                .unwrap()
                .expect("Phase 3 failure must persist stale_slots");
            assert_eq!(persisted_p3.luks_uuid, uuid);
            assert_eq!(persisted_p3.candidate_pair, None);
            assert_eq!(persisted_p3.stale_slots.len(), 1);

            ctl3.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            drop(ctl3);

            let mut ctl4 = NativeHomedController::default();
            ctl4.signers.add_signer_key(&signer).unwrap();
            ctl4.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw3.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .expect("R5-H10: fresh controller ACTIVATE with pw3 must prune Phase 3 stale pw2 slot");
            let (loaded3, win3) = inspect_luks(&vfs).await;
            assert_eq!(loaded3.active.metadata.keyslots.len(), 2);
            assert!(
                open_from_reader(
                    &mut Cursor::new(win3.as_slice()),
                    pw2.as_bytes(),
                    &KdfLimits::default()
                )
                .is_err(),
                "Phase 3 stale pw2 slot must be pruned after restart"
            );
            assert!(
                open_from_reader(
                    &mut Cursor::new(win3.as_slice()),
                    recovery_pw.as_bytes(),
                    &KdfLimits::default()
                )
                .is_ok(),
                "recovery keyslot must remain intact after Phase 3 restart reconciliation"
            );
            assert_eq!(
                vfs.statat(1, StartAnchor::Root, &pending_path, false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );

            // 4. Wrong-UUID persisted file MUST NOT prune recovery slot, and `REMOVE` unlinks it!
            persist_pending_keyslots_file(
                &vfs,
                "alice",
                &PendingKeyslotState {
                    luks_uuid: "00000000-0000-4000-8000-000000000000".into(),
                    candidate_pair: Some(("0".into(), "1".into())),
                    stale_slots: vec!["1".into()],
                },
            )
            .await
            .unwrap();
            ctl4.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            ctl4.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw3.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .unwrap();
            assert_eq!(
                inspect_luks(&vfs).await.0.active.metadata.keyslots.len(),
                2,
                "wrong-UUID pending file must NEVER prune any keyslot"
            );
            ctl4.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            ctl4.op_remove(
                &vfs,
                HomedRemoveReq {
                    user_name: "alice".into(),
                    purge_storage: true,
                },
            )
            .await
            .unwrap();
            assert_eq!(
                vfs.statat(1, StartAnchor::Root, &pending_path, false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT,
                "REMOVE must unlink /var/lib/os/homed/alice.pending-keyslots.json"
            );
        }));
    }

    #[test]
    fn r6_h6_phase1_journal_failure_aborts_before_luks_write_and_load_propagates_errors() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = boot_test_vfs().await;
            #[allow(clippy::arc_with_non_send_sync)]
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let (sk, signer) = make_test_signing_key(0x96);
            let mut ctl = NativeHomedController::default();
            ctl.signers.add_signer_key(&signer).unwrap();

            let uuid = "96969696-1111-4222-8333-444444444444";
            let pw1 = "r6-h6-pass-1";
            let phc1 = make_test_phc(pw1, [0x91u8; 16]);
            let (rec1, priv1) =
                make_test_user_record("alice", 60001, 1, "Alice H6", uuid, phc1);
            let signed1 = sign_test_record(&sk, &signer.key_id, rec1, Some(priv1));
            ctl.op_create(
                &vfs,
                &dm_reg,
                HomedCreateReq {
                    signed_record: signed1,
                    passphrase: Some(pw1.into()),
                    image_size_bytes: Some(HOMED_MIN_IMAGE_BYTES),
                    activate: true,
                },
                Rc::clone(&clk),
            )
            .await
            .expect("create + activate alice");

            async fn read_luks_window(vfs: &Vfs) -> (LoadedHeaders, Vec<u8>) {
                let fd = vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/home/alice.home",
                        abi::O_RDONLY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                    .unwrap();
                let st = vfs.fstat(1, fd).await.unwrap();
                let (geom, _, loaded) = probe_luks_dual_headers_from_fd(vfs, fd, st.size)
                    .await
                    .unwrap();
                let win = read_range_from_fd(vfs, fd, 0, geom.data_offset as usize)
                    .await
                    .unwrap();
                let _ = vfs.close(1, fd).await;
                (loaded, win)
            }

            let (loaded_before, win_before) = read_luks_window(&vfs).await;
            assert_eq!(loaded_before.active.metadata.keyslots.len(), 1);

            // 1. Fault-inject Phase 1 journal persistence failure: MUST abort BEFORE writing
            //    a single byte to `/home/alice.home`!
            let pw2 = "r6-h6-pass-2";
            let phc2 = make_test_phc(pw2, [0x92u8; 16]);
            let (rec2, priv2) =
                make_test_user_record("alice", 60001, 2, "Alice H6 Two", uuid, phc2);
            let signed2 = sign_test_record(&sk, &signer.key_id, rec2, Some(priv2));
            ctl.fail_passwd_phase1_persist = Some(Errno::ENOSPC);
            let err = ctl
                .op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw1.into(),
                        new_passphrase: pw2.into(),
                        signed_record: signed2.clone(),
                    },
                    |_| {},
                )
                .await
                .expect_err("R6-H6: journal persist failure must abort Phase 1");
            assert_eq!(err.errno, Errno::ENOSPC);

            let (loaded_after, win_after) = read_luks_window(&vfs).await;
            assert_eq!(
                win_after, win_before,
                "R6-H6: Phase 1 journal failure must leave /home/alice.home byte-for-byte untouched"
            );
            assert_eq!(loaded_after.active.metadata.keyslots.len(), 1);
            assert!(
                open_from_reader(
                    &mut Cursor::new(win_after.as_slice()),
                    pw2.as_bytes(),
                    &KdfLimits::default()
                )
                .is_err(),
                "new passphrase must NOT be present in LUKS2 header when journal persist failed"
            );
            assert!(
                open_from_reader(
                    &mut Cursor::new(win_after.as_slice()),
                    pw1.as_bytes(),
                    &KdfLimits::default()
                )
                .is_ok(),
                "original passphrase must still unlock LUKS2"
            );
            assert!(
                load_pending_keyslots_file(&vfs, "alice")
                    .await
                    .unwrap()
                    .is_none(),
                "no pending-keyslots.json should exist after failed persist"
            );
            assert!(
                ctl.stale_keyslots.is_empty(),
                "R6-H6: no RAM-only stale slot fallback should be recorded when Phase 1 aborts pre-write"
            );

            // 2. Non-`ENOENT` errors from `load_pending_keyslots_file` MUST propagate (never
            //    swallowed into `None`) and fail `op_passwd` closed before touching `.home`!
            ensure_homed_state_dir_0700(&vfs).await.unwrap();
            let pending_path = pending_keyslots_path("alice");
            let pfd = vfs
                .openat(
                    1,
                    StartAnchor::Root,
                    &pending_path,
                    abi::O_CREAT | abi::O_TRUNC | abi::O_WRONLY | abi::O_NOFOLLOW,
                    0o600,
                )
                .await
                .unwrap();
            vfs.pwrite(1, pfd, b"{not-valid-json", 0).await.unwrap();
            vfs.close(1, pfd).await.unwrap();
            assert_eq!(
                load_pending_keyslots_file(&vfs, "alice")
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EINVAL,
                "corrupt JSON in pending-keyslots.json must return Err(EINVAL), not Ok(None)"
            );
            assert_eq!(
                ctl.op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw1.into(),
                        new_passphrase: pw2.into(),
                        signed_record: signed2.clone(),
                    },
                    |_| {},
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EINVAL,
                "op_passwd must propagate non-ENOENT journal load error"
            );
            assert_eq!(
                read_luks_window(&vfs).await.1,
                win_before,
                "op_passwd must not write .home when pending journal fails to load"
            );

            // Group-writable pending file must return Err(EPERM), never Ok(None).
            vfs.setattrat(
                1,
                StartAnchor::Root,
                &pending_path,
                &SetAttr {
                    mode: Some(0o620),
                    ..SetAttr::default()
                },
                false,
            )
            .await
            .unwrap();
            assert_eq!(
                load_pending_keyslots_file(&vfs, "alice")
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EPERM,
                "group-writable pending-keyslots.json must return Err(EPERM), not Ok(None)"
            );

            // Remove corrupt journal and verify normal rotation succeeds cleanly.
            remove_pending_keyslots_file(&vfs, "alice").await.unwrap();
            ctl.op_passwd(
                &vfs,
                0,
                HomedPasswdReq {
                    user_name: "alice".into(),
                    old_passphrase: pw1.into(),
                    new_passphrase: pw2.into(),
                    signed_record: signed2,
                },
                |_| {},
            )
            .await
            .expect("normal op_passwd after removing corrupt journal must succeed");
        }));
    }

    #[test]
    fn r6_h7_remove_export_import_preserve_or_enforce_pending_keyslots() {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let local = tokio::task::LocalSet::new();
        rt.block_on(local.run_until(async {
            let vfs = boot_test_vfs().await;
            #[allow(clippy::arc_with_non_send_sync)]
            let dm_reg = Arc::new(DmCryptRegistry::new());
            let clk: Rc<dyn Fn() -> abi::fs::Timespec> = Rc::new(|| abi::fs::Timespec {
                sec: 1_700_000_000,
                nsec: 0,
            });
            let (sk, signer) = make_test_signing_key(0x97);
            let mut ctl = NativeHomedController::default();
            ctl.signers.add_signer_key(&signer).unwrap();

            // Create a separate-UUID image `/alice-uuid-b.home` first so we can test different-UUID import later.
            let uuid_b = "bbbbbbbb-2222-4333-8444-555555555555";
            let pw_b = "r6-h7-pass-b";
            let phc_b = make_test_phc(pw_b, [0x7bu8; 16]);
            let (rec_b, priv_b) =
                make_test_user_record("alice", 60001, 1, "Alice B", uuid_b, phc_b);
            let signed_b = sign_test_record(&sk, &signer.key_id, rec_b, Some(priv_b));
            ctl.op_create(
                &vfs,
                &dm_reg,
                HomedCreateReq {
                    signed_record: signed_b,
                    passphrase: Some(pw_b.into()),
                    image_size_bytes: Some(HOMED_MIN_IMAGE_BYTES),
                    activate: false,
                },
                Rc::clone(&clk),
            )
            .await
            .expect("create uuid_b image");
            ctl.op_export(
                &vfs,
                HomedExportReq {
                    user_name: "alice".into(),
                    dest_path: "/alice-uuid-b.home".into(),
                },
            )
            .await
            .expect("export clean uuid_b image");
            ctl.op_remove(
                &vfs,
                HomedRemoveReq {
                    user_name: "alice".into(),
                    purge_storage: true,
                },
            )
            .await
            .expect("purge uuid_b image");

            // Now create primary image `uuid_a` and trigger Phase 3 failure (`pw1 -> pw2`) so `pw1`
            // stays tracked in `/var/lib/os/homed/alice.pending-keyslots.json` + in-memory `stale_keyslots`.
            let uuid_a = "aaaaaaaa-1111-4222-8333-444444444444";
            let pw1 = "r6-h7-pass-1";
            let pw2 = "r6-h7-pass-2";
            let phc1 = make_test_phc(pw1, [0x71u8; 16]);
            let (rec1, priv1) =
                make_test_user_record("alice", 60001, 1, "Alice A", uuid_a, phc1);
            let signed1 = sign_test_record(&sk, &signer.key_id, rec1, Some(priv1));
            ctl.op_create(
                &vfs,
                &dm_reg,
                HomedCreateReq {
                    signed_record: signed1,
                    passphrase: Some(pw1.into()),
                    image_size_bytes: Some(HOMED_MIN_IMAGE_BYTES),
                    activate: true,
                },
                Rc::clone(&clk),
            )
            .await
            .expect("create + activate uuid_a");

            let phc2 = make_test_phc(pw2, [0x72u8; 16]);
            let (rec2, priv2) =
                make_test_user_record("alice", 60001, 2, "Alice A Two", uuid_a, phc2);
            let signed2 = sign_test_record(&sk, &signer.key_id, rec2, Some(priv2));
            ctl.fail_passwd_phase3 = Some(Errno::EIO);
            assert_eq!(
                ctl.op_passwd(
                    &vfs,
                    0,
                    HomedPasswdReq {
                        user_name: "alice".into(),
                        old_passphrase: pw1.into(),
                        new_passphrase: pw2.into(),
                        signed_record: signed2,
                    },
                    |_| {},
                )
                .await
                .unwrap_err()
                .errno,
                Errno::EIO
            );
            ctl.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();

            // 1. Non-purging `op_remove` (`purge_storage = false`) MUST retain `.home`,
            //    `.pending-keyslots.json`, AND in-memory `stale_keyslots`!
            let rm_resp = ctl
                .op_remove(
                    &vfs,
                    HomedRemoveReq {
                        user_name: "alice".into(),
                        purge_storage: false,
                    },
                )
                .await
                .expect("non-purging remove");
            assert!(!rm_resp.removed_storage);
            assert!(
                vfs.statat(1, StartAnchor::Root, "/home/alice.home", false)
                    .await
                    .is_ok(),
                "non-purging remove must keep /home/alice.home"
            );
            let pending_after_rm = load_pending_keyslots_file(&vfs, "alice")
                .await
                .unwrap()
                .expect("R6-H7: non-purging remove must preserve .pending-keyslots.json");
            assert_eq!(pending_after_rm.luks_uuid, uuid_a);
            assert_eq!(pending_after_rm.stale_slots.len(), 1);
            assert!(
                !ctl.stale_keyslots_for("alice", uuid_a).is_empty(),
                "R6-H7: non-purging remove must preserve in-memory stale_keyslots"
            );

            // 2. `op_export` MUST refuse with `Errno::EBUSY` while matching-UUID pending cleanup
            //    exists (both on live controller and after controller restart with empty RAM)!
            let exp_err = ctl
                .op_export(
                    &vfs,
                    HomedExportReq {
                        user_name: "alice".into(),
                        dest_path: "/blocked-export.home".into(),
                    },
                )
                .await
                .expect_err("R6-H7: export must fail EBUSY when pending keyslot cleanup exists");
            assert_eq!(exp_err.errno, Errno::EBUSY);
            assert!(
                exp_err
                    .to_string()
                    .contains("pending LUKS2 keyslot cleanup; activate user to reconcile before exporting"),
                "unexpected export error: {exp_err}"
            );
            assert_eq!(
                vfs.statat(1, StartAnchor::Root, "/blocked-export.home", false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );

            let mut fresh_ctl = NativeHomedController::default();
            fresh_ctl.signers.add_signer_key(&signer).unwrap();
            assert!(fresh_ctl.stale_keyslots.is_empty());
            let exp_err_fresh = fresh_ctl
                .op_export(
                    &vfs,
                    HomedExportReq {
                        user_name: "alice".into(),
                        dest_path: "/blocked-export-fresh.home".into(),
                    },
                )
                .await
                .expect_err("R6-H7: fresh controller export must fail EBUSY from on-disk journal");
            assert_eq!(exp_err_fresh.errno, Errno::EBUSY);

            // 3. `op_export` MUST fail closed on non-`ENOENT` journal error!
            let saved_pending = pending_after_rm.clone();
            let pending_path = pending_keyslots_path("alice");
            {
                let pfd = vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        &pending_path,
                        abi::O_WRONLY | abi::O_TRUNC | abi::O_NOFOLLOW,
                        0o600,
                    )
                    .await
                    .unwrap();
                vfs.pwrite(1, pfd, b"{corrupt-export", 0).await.unwrap();
                vfs.close(1, pfd).await.unwrap();
            }
            assert_eq!(
                fresh_ctl
                    .op_export(
                        &vfs,
                        HomedExportReq {
                            user_name: "alice".into(),
                            dest_path: "/blocked-corrupt-export.home".into(),
                        },
                    )
                    .await
                    .unwrap_err()
                    .errno,
                Errno::EINVAL,
                "R6-H7: op_export must fail closed on non-ENOENT pending-keyslots error"
            );
            persist_pending_keyslots_file(&vfs, "alice", &saved_pending)
                .await
                .unwrap();

            // 4. Same-UUID `op_import` MUST preserve `.pending-keyslots.json` and in-memory stale
            //    slots so subsequent activation still prunes the superseded `pw1` slot!
            {
                let sfd = vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/home/alice.home",
                        abi::O_RDONLY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                    .unwrap();
                let dfd = vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/alice-uuid-a-copy.home",
                        abi::O_CREAT | abi::O_EXCL | abi::O_WRONLY | abi::O_NOFOLLOW,
                        0o600,
                    )
                    .await
                    .unwrap();
                let mut off = 0u64;
                let mut buf = vec![0u8; 65_536];
                loop {
                    let n = vfs.pread(1, sfd, &mut buf, off).await.unwrap();
                    if n == 0 {
                        break;
                    }
                    vfs.pwrite(1, dfd, &buf[..n], off).await.unwrap();
                    off += n as u64;
                }
                vfs.close(1, sfd).await.unwrap();
                vfs.close(1, dfd).await.unwrap();
            }
            ctl.op_import(
                &vfs,
                &dm_reg,
                HomedImportReq {
                    src_path: "/alice-uuid-a-copy.home".into(),
                    overwrite: true,
                    activate: false,
                    passphrase: None,
                },
                Rc::clone(&clk),
            )
            .await
            .expect("same-UUID re-import");
            let pending_after_same = load_pending_keyslots_file(&vfs, "alice")
                .await
                .unwrap()
                .expect("R6-H7: same-UUID import must preserve .pending-keyslots.json");
            assert_eq!(pending_after_same.luks_uuid, uuid_a);
            assert_eq!(pending_after_same.stale_slots.len(), 1);
            assert!(
                !ctl.stale_keyslots_for("alice", uuid_a).is_empty(),
                "R6-H7: same-UUID import must preserve in-memory stale_keyslots"
            );

            // Activating after same-UUID import reconciles and prunes stale `pw1`, after which
            // deactivating + exporting succeeds!
            ctl.op_activate(
                &vfs,
                &dm_reg,
                HomedActivateReq {
                    user_name: "alice".into(),
                    passphrase: Some(pw2.into()),
                },
                Rc::clone(&clk),
            )
            .await
            .expect("activate reconciles retained pending state after non-purging remove + same-UUID import");
            assert!(
                load_pending_keyslots_file(&vfs, "alice")
                    .await
                    .unwrap()
                    .is_none(),
                "activation reconciliation must unlink .pending-keyslots.json"
            );
            {
                let fd = vfs
                    .openat(
                        1,
                        StartAnchor::Root,
                        "/home/alice.home",
                        abi::O_RDONLY | abi::O_NOFOLLOW,
                        0,
                    )
                    .await
                    .unwrap();
                let st = vfs.fstat(1, fd).await.unwrap();
                let (geom, _, loaded) = probe_luks_dual_headers_from_fd(&vfs, fd, st.size)
                    .await
                    .unwrap();
                let win = read_range_from_fd(&vfs, fd, 0, geom.data_offset as usize)
                    .await
                    .unwrap();
                vfs.close(1, fd).await.unwrap();
                assert_eq!(loaded.active.metadata.keyslots.len(), 1);
                assert!(
                    open_from_reader(
                        &mut Cursor::new(win.as_slice()),
                        pw1.as_bytes(),
                        &KdfLimits::default()
                    )
                    .is_err(),
                    "revoked pw1 slot must be pruned upon activation"
                );
            }
            ctl.op_deactivate(&vfs, &dm_reg, "alice", |_| false, |_| {})
                .await
                .unwrap();
            ctl.op_export(
                &vfs,
                HomedExportReq {
                    user_name: "alice".into(),
                    dest_path: "/clean-export.home".into(),
                },
            )
            .await
            .expect("export must succeed once pending keyslot cleanup has reconciled");

            // 5. Different-UUID `op_import` MUST clear prior `.pending-keyslots.json` and prior-UUID
            //    in-memory stale slots!
            persist_pending_keyslots_file(&vfs, "alice", &saved_pending)
                .await
                .unwrap();
            ctl.record_stale_keyslot("alice", uuid_a, "0");
            ctl.op_import(
                &vfs,
                &dm_reg,
                HomedImportReq {
                    src_path: "/alice-uuid-b.home".into(),
                    overwrite: true,
                    activate: false,
                    passphrase: None,
                },
                Rc::clone(&clk),
            )
            .await
            .expect("different-UUID import");
            assert!(
                load_pending_keyslots_file(&vfs, "alice")
                    .await
                    .unwrap()
                    .is_none(),
                "R6-H7: different-UUID import must clear prior .pending-keyslots.json"
            );
            assert!(
                ctl.stale_keyslots_for("alice", uuid_a).is_empty(),
                "R6-H7: different-UUID import must clear prior-UUID in-memory stale_keyslots"
            );

            // 6. Mismatched-UUID pending file MUST NOT block exporting `/home/alice.home` (`uuid_b`).
            persist_pending_keyslots_file(&vfs, "alice", &saved_pending)
                .await
                .unwrap();
            ctl.op_export(
                &vfs,
                HomedExportReq {
                    user_name: "alice".into(),
                    dest_path: "/export-uuid-b-with-other-pending.home".into(),
                },
            )
            .await
            .expect("export must ignore pending state bound to a different LUKS2 UUID");
        }));
    }
}
