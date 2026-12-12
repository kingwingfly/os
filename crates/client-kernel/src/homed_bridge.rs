//! Instance-local `systemd-homed` runtime bridge and `/dev/homed-ctl` ioctl handler (Phase 4 #135).
//!
//! Manages portable encrypted user homes backed by:
//! - Local 512-bit AES-256-XTS LUKS2 images (`/home/<user>.home`, `65_536` B metadata header,
//!   secret-free `os.homed.record` token, RW `OSCOWB1\0` `os-cowfs` `BlockStore` over
//!   `/dev/mapper/home-<user>` mounted `nosuid,nodev` at `/home/<user>` with `~/.identity`
//!   `0600 root:root`), AND
//! - Zero-knowledge encrypted cloud `os-cowfs` volumes (`home:<user>`).
//!
//! Strictly verify-only (`ML-DSA-87` via `image::verify_mldsa87_raw`, zero signing code in
//! `os-client-kernel`). All trusted `ML-DSA-87` signer public keys come exclusively from:
//! 1. Kernel-pinned `Trust.homed_keys` (excluding `Trust.revoked`),
//! 2. Baked read-only `/etc/os/homed-keys/*.json`, and
//! 3. Root-only Stage 0 ESP `/boot/homed-keys/*.json` pinned by SHA-384 in `LockedBootPolicy`
//!    (enrolled on trusted local bootstrap by `uid == 0` via `HOMED_IOC_ENROLL_SIGNER`).
//!
//! **NEVER** reads or trusts signer public keys from writable `/var` or `/home`.

use crate::{INIT, Kernel};
use abi::homed::{
    HOMED_CTL_DEVICE, HOMED_IOC_ACTIVATE, HOMED_IOC_CREATE, HOMED_IOC_DEACTIVATE,
    HOMED_IOC_ENROLL_SIGNER, HOMED_IOC_EXPORT, HOMED_IOC_IMPORT, HOMED_IOC_INSPECT,
    HOMED_IOC_LIST, HOMED_IOC_PASSWD, HOMED_IOC_REMOVE, HOMED_IOC_UPDATE, HOMED_LUKS_CIPHER,
    HOMED_LUKS_VOLUME_KEY_SIZE, HOMED_ML_DSA_87_PK_LEN, HOMED_RECORD_FORMAT,
    HOMED_SIG_ALG_ML_DSA_87, HOMED_USERDB_DIR, HOMED_USERDB_GROUP, HOMED_USERDB_PASSWD,
    HomedActivateReq, HomedActivateResp, HomedCreateReq, HomedCreateResp, HomedDeactivateReq,
    HomedDeactivateResp, HomedEnrollSignerReq, HomedEnrollSignerResp, HomedExportReq,
    HomedExportResp, HomedImportReq, HomedImportResp, HomedInspectReq, HomedInspectResp,
    HomedListReq, HomedListResp, HomedPasswdReq, HomedPasswdResp, HomedRecord, HomedRemoveReq,
    HomedRemoveResp, HomedSignature, HomedSignerKey, HomedStorage, HomedUpdateReq,
    HomedUpdateResp, HomedUserState, HomedUserSummary, valid_homed_username,
};
use abi::{Errno, Error, S_IFCHR, S_IFDIR, S_IFMT, S_IFREG};
use cowfs::block_store::{BlockStore, DmCryptBlockBacking, format_block_store, open_block_store};
use cowfs::{CowFs, CowFsConfig, CowFsOpenMode, CowFsVolumeDevice};
use cowtree::{ArenaConfig, HeadStore, VolumeId, WriterMode};
use futures_util::lock::Mutex;
use kernel::accounts::{GroupEntry, PasswdEntry, parse_group, parse_passwd};
use os_luks2::FormatOptions;
use os_luks2::header::LUKS2_BIN_HDR_LEN;
use os_luks2::kdf::{KdfLimits, KdfParams};
use serde_json::{Value, json};
use sha2::{Digest, Sha384};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read, Seek, SeekFrom, Write};
use std::rc::Rc;
use std::sync::Arc;
use vfs::dmcrypt::{DmCryptRegistry, DmMountGuard};
use vfs::{
    Cred, FileRef, Filesystem, FsType, MountBacking, MountFlags, MountId, MountNamespace,
    OpenOptions, RenameFlags, SetAttr, StartAnchor, Vfs, WriteAt,
};
use zeroize::{Zeroize, Zeroizing};

/// Durable directory storing secret-free ML-DSA-87 signed public metadata for `CowfsCloud` homes
/// so cloud-backed homes survive runtime restarts (`R2-H11`).
pub const HOMED_CLOUD_RECORDS_DIR: &str = "/var/lib/os/homed-cloud";
/// Durable root-owned `0700` directory storing `0600` pending LUKS2 keyslot rotation metadata
/// (`<user>.pending-keyslots.json`) so indeterminate Phase 2 rollbacks and failed Phase 3 wipes
/// reconcile cleanly across reboots (`R5-H10`).
pub const HOMED_STATE_DIR: &str = "/var/lib/os/homed";
const MAX_PENDING_KEYSLOTS_STATE_BYTES: usize = 64 * 1024;

/// Canonical LUKS2 metadata area size (64 KiB) for portable `<user>.home` containers so the
/// signed `os.homed.record` token fits comfortably alongside keyslot metadata.
pub const HOMED_LUKS2_HDR_SIZE: u64 = 65_536;
/// Default portable `<user>.home` image size (16 MiB).
pub const DEFAULT_HOMED_IMAGE_BYTES: u64 = 16 * 1024 * 1024;
/// Minimum portable `<user>.home` image size (2 MiB: 1 MiB LUKS2 metadata + 1 MiB CowFS arena).
pub const MIN_HOMED_IMAGE_BYTES: u64 = 2 * 1024 * 1024;
/// Maximum portable `<user>.home` image size accepted in-browser (1 GiB).
pub const MAX_HOMED_IMAGE_BYTES: u64 = 1024 * 1024 * 1024;
/// Maximum bounded JSON payload size for `/dev/homed-ctl` ioctls (256 KiB).
pub const MAX_HOMED_IOCTL_BYTES: usize = 256 * 1024;
/// Maximum LUKS2 metadata prefix size loaded into memory when reading/updating tokens or keyslots.
const MAX_LUKS2_META_PREFIX_BYTES: usize = 16 * 1024 * 1024;
/// Streaming chunk size for portable `<user>.home` export/import (64 KiB).
const STREAM_CHUNK_BYTES: usize = 64 * 1024;
/// Canonical ESP directory holding root-enrolled `homed` signer public keys.
pub const ESP_HOMED_KEYS_DIR: &str = "/boot/homed-keys";
/// Canonical baked read-only directory holding base `homed` signer public keys.
pub const ETC_HOMED_KEYS_DIR: &str = "/etc/os/homed-keys";
/// LUKS2 token ID used for storing the secret-free `os.homed.record` token.
const HOMED_LUKS_TOKEN_ID: &str = "0";

pub(crate) use kernel::accounts::verify_argon2id_phc;
pub(crate) use kernel::homed::*;

use abi::homed::SignedHomedRecord;

pub(crate) fn summary_from_signed(
    record: &HomedRecord,
    signature: &HomedSignature,
    state: HomedUserState,
) -> HomedUserSummary {
    HomedUserSummary {
        user_name: record.user_name.clone(),
        uid: record.uid,
        gid: record.gid,
        real_name: record.real_name.clone(),
        home_directory: record.home_directory.clone(),
        shell: record.shell.clone(),
        member_of: record.member_of.clone(),
        storage_kind: record.storage.kind_str().to_string(),
        state,
        revision: record.revision,
        signer_key_id: signature.signer_key_id.clone(),
    }
}

type DmCowFs = CowFs<BlockStore<DmCryptBlockBacking>, BlockStore<DmCryptBlockBacking>>;

#[derive(Clone)]
pub(crate) enum ActiveHomedFs {
    Luks2 {
        fs: Rc<DmCowFs>,
        backing: Rc<DmCryptBlockBacking>,
    },
    Cloud {
        fs: Rc<cowfs::CowFs<crate::cowfs_bridge::JsCowfsStore, crate::cowfs_bridge::JsCowfsStore>>,
    },
    #[allow(dead_code)]
    Mem {
        fs: Rc<dyn Filesystem>,
    },
}

impl ActiveHomedFs {
    pub(crate) async fn commit(&self) -> vfs::Result<()> {
        match self {
            Self::Luks2 { fs, backing } => {
                let _ = fs.commit_tx_group().await?;
                backing.0.sync_all().await
            }
            Self::Cloud { fs } => {
                let _ = fs.commit_tx_group().await?;
                Ok(())
            }
            Self::Mem { .. } => Ok(()),
        }
    }

    pub(crate) async fn close_clean(&self) -> vfs::Result<()> {
        match self {
            Self::Luks2 { fs, backing } => {
                fs.close_clean().await?;
                backing.0.sync_all().await
            }
            Self::Cloud { fs } => fs.close_clean().await,
            Self::Mem { .. } => Ok(()),
        }
    }

    pub(crate) async fn read_identity_raw(&self) -> Result<Zeroizing<Vec<u8>>, Error> {
        match self {
            Self::Luks2 { fs, .. } => read_identity_raw_in_fs(&**fs).await,
            Self::Cloud { fs } => read_identity_raw_in_fs(&**fs).await,
            Self::Mem { fs } => read_identity_raw_in_fs(&**fs).await,
        }
    }

    pub(crate) async fn write_identity_raw(&self, bytes: &[u8]) -> Result<(), Error> {
        match self {
            Self::Luks2 { fs, .. } => write_identity_raw_in_fs(&**fs, bytes).await,
            Self::Cloud { fs } => write_identity_raw_in_fs(&**fs, bytes).await,
            Self::Mem { fs } => write_identity_raw_in_fs(&**fs, bytes).await,
        }
    }

    pub(crate) async fn write_identity(&self, signed: &SignedHomedRecord) -> Result<(), Error> {
        match self {
            Self::Luks2 { fs, .. } => write_identity_in_fs(&**fs, signed).await,
            Self::Cloud { fs } => write_identity_in_fs(&**fs, signed).await,
            Self::Mem { fs } => write_identity_in_fs(&**fs, signed).await,
        }
    }
}

/// Commit every currently active `homed` mount without borrowing `HomedManagerState` across `.await`.
pub(crate) async fn commit_all_active_homed(
    state: &Rc<RefCell<HomedManagerState>>,
) -> vfs::Result<()> {
    enum CommitTarget {
        Luks2(Rc<DmCowFs>, Rc<DmCryptBlockBacking>),
        Cloud(Rc<cowfs::CowFs<crate::cowfs_bridge::JsCowfsStore, crate::cowfs_bridge::JsCowfsStore>>),
    }
    let targets: Vec<CommitTarget> = state
        .borrow()
        .active_mounts
        .values()
        .filter_map(|m| match &m.fs {
            ActiveHomedFs::Luks2 { fs, backing, .. } => {
                Some(CommitTarget::Luks2(Rc::clone(fs), Rc::clone(backing)))
            }
            ActiveHomedFs::Cloud { fs } => Some(CommitTarget::Cloud(Rc::clone(fs))),
            ActiveHomedFs::Mem { .. } => None,
        })
        .collect();
    for t in targets {
        match t {
            CommitTarget::Luks2(fs, backing) => {
                let _ = fs.commit_tx_group().await?;
                backing.0.sync_all().await?;
            }
            CommitTarget::Cloud(fs) => {
                let _ = fs.commit_tx_group().await?;
            }
        }
    }
    Ok(())
}

pub(crate) struct ActiveHomedMount {
    pub(crate) mount_point: String,
    pub(crate) mount_id: MountId,
    pub(crate) source_label: String,
    pub(crate) mflags: MountFlags,
    pub(crate) locked_flags: u64,
    pub(crate) backing: Rc<MountBacking>,
    pub(crate) mapper_name: Option<String>,
    pub(crate) fs: ActiveHomedFs,
}

/// Kernel runtime state for `systemd-homed` active users, mounted homes, and trusted signers.
pub struct HomedManagerState {
    pub(crate) signers: TrustedHomedSignerStore,
    pub(crate) registry: HomedRegistry,
    pub(crate) active_mounts: BTreeMap<String, ActiveHomedMount>,
    /// Secret-free public signed records for known `cowfs_cloud` `home:<user>` accounts.
    pub(crate) cloud_public_records: BTreeMap<String, SignedHomedRecord>,
    /// Users whose home mount was cleanly unmounted, but `close_clean` failed (`R4-M14`);
    /// retained with its `ActiveHomedMount` (keeping `DmMountGuard` alive) so `HOMED_IOC_DEACTIVATE`
    /// can retry `close_clean` -> `remove_mapping` -> userdb -> unregister cleanly.
    pub(crate) pending_close_cleanup: BTreeMap<String, ActiveHomedMount>,
    /// Users whose home mount was cleanly unmounted & closed, but `dm_reg.remove_mapping` failed
    /// (e.g. `EBUSY`); retained in `registry` so `HOMED_IOC_DEACTIVATE` can be retried cleanly and
    /// `HOMED_IOC_REMOVE` stays blocked until the dm-crypt mapping is removed (`R3-H8`).
    pub(crate) pending_mapper_cleanup: BTreeMap<String, String>,
    /// Users whose mount & mapper were removed, but `sync_userdb_projection` failed before
    /// unregistering (`R4-M14`); retained in `registry` so retrying `HOMED_IOC_DEACTIVATE`
    /// publishes updated userdb and unregisters instead of failing `ENOENT`.
    pub(crate) pending_userdb_unregister: BTreeSet<String>,
    /// Superseded LUKS2 keyslot IDs whose Phase 3 wipe failed (`R3-H2` + `R4-H4`), keyed by
    /// `(user_name, luks_uuid)` so replacing a `<user>.home` image can NEVER delete a slot on a
    /// different container. Retried on subsequent `HOMED_IOC_PASSWD` or `HOMED_IOC_ACTIVATE`.
    pub(crate) pending_stale_keyslots: BTreeMap<(String, String), Vec<String>>,
    /// Monotonic counter bumped whenever `active_mounts` changes so concurrent `session_begin_core`
    /// reconciles newly activated/deactivated homes (`R3-H7`).
    pub(crate) mount_gen: u64,
    /// Serializes mutating `/dev/homed-ctl` operations.
    pub(crate) op_lock: Rc<Mutex<()>>,
}

impl Default for HomedManagerState {
    fn default() -> Self {
        Self::new()
    }
}

impl HomedManagerState {
    pub fn new() -> Self {
        Self {
            signers: TrustedHomedSignerStore::new(),
            registry: HomedRegistry::new(),
            active_mounts: BTreeMap::new(),
            cloud_public_records: BTreeMap::new(),
            pending_close_cleanup: BTreeMap::new(),
            pending_mapper_cleanup: BTreeMap::new(),
            pending_userdb_unregister: BTreeSet::new(),
            pending_stale_keyslots: BTreeMap::new(),
            mount_gen: 0,
            op_lock: Rc::new(Mutex::new(())),
        }
    }

    pub fn registry(&self) -> &HomedRegistry {
        &self.registry
    }

    pub fn signers(&self) -> &TrustedHomedSignerStore {
        &self.signers
    }

    pub fn signers_mut(&mut self) -> &mut TrustedHomedSignerStore {
        &mut self.signers
    }

    pub(crate) fn has_pending_deactivate(&self, user_name: &str) -> bool {
        self.pending_close_cleanup.contains_key(user_name)
            || self.pending_mapper_cleanup.contains_key(user_name)
            || self.pending_userdb_unregister.contains(user_name)
    }

    pub(crate) fn clear_pending_stale_keyslots_for_user(&mut self, user_name: &str) {
        self.pending_stale_keyslots
            .retain(|(u, _), _| u != user_name);
    }

    pub(crate) fn clear_pending_stale_keyslots_for_user_except_uuid(
        &mut self,
        user_name: &str,
        keep_uuid: &str,
    ) {
        self.pending_stale_keyslots
            .retain(|(u, uuid), _| u != user_name || uuid == keep_uuid);
    }

    #[cfg(test)]
    pub(crate) fn record_pending_stale_keyslot(
        &mut self,
        user_name: &str,
        luks_uuid: &str,
        slot_id: &str,
    ) {
        let slots = self
            .pending_stale_keyslots
            .entry((user_name.to_string(), luks_uuid.to_string()))
            .or_default();
        if !slots.iter().any(|s| s == slot_id) {
            slots.push(slot_id.to_string());
        }
    }

    /// Reload trusted signers strictly from kernel-pinned `Trust`, baked RO `/etc/os/homed-keys`,
    /// and Stage 1 ESP-pinned `/boot/homed-keys/*.json` (verified against `LockedBootPolicy`
    /// SHA-384 digests). **NEVER** reads from writable `/var` or `/home`.
    pub fn load_pinned_signers(
        &mut self,
        trust: Option<&image::Trust>,
        etc_signer_jsons: &[Vec<u8>],
        esp_pinned_jsons: &[(abi::boot::ExtraSidecarEntry, Vec<u8>)],
    ) -> Result<usize, HomedError> {
        let mut fresh = TrustedHomedSignerStore::new();
        let mut count = 0usize;
        if let Some(t) = trust {
            count += fresh.load_from_trust(t)?;
        }
        for raw in etc_signer_jsons {
            match fresh.add_signer_json(raw) {
                Ok(_) => count += 1,
                Err(HomedError::RevokedSigner(_)) => {}
                Err(e) => return Err(e),
            }
        }
        for (pin, raw) in esp_pinned_jsons {
            let actual = image::digest(raw);
            if actual != pin.sha384 {
                return Err(HomedError::InvalidSigner(format!(
                    "ESP homed signer '{}' SHA-384 mismatch (expected {}, got {actual})",
                    pin.path, pin.sha384
                )));
            }
            match fresh.add_signer_json(raw) {
                Ok(_) => count += 1,
                Err(HomedError::RevokedSigner(_)) => {}
                Err(e) => return Err(e),
            }
        }
        self.signers = fresh;
        Ok(count)
    }
}

/// Read baked read-only `/etc/os/homed-keys/*.json` directly from an underlying immutable `Filesystem`
/// handle (e.g. before mounting any overlay, never following symlinks, bounded `<= 64 KiB` each).
pub async fn read_base_etc_homed_signers<F: Filesystem + ?Sized>(
    etc_fs: &F,
    etc_handle: &vfs::Handle,
) -> vfs::Result<Vec<Vec<u8>>> {
    let cred = Cred::root();
    let os_dir = match etc_fs.lookup(&cred, etc_handle, "os").await {
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Dir => e.handle,
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Symlink => return Err(Errno::ELOOP),
        Ok(_) => return Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let keys_dir = match etc_fs.lookup(&cred, &os_dir, "homed-keys").await {
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Dir => e.handle,
        Ok(e) if e.metadata.file_type == abi::fs::FileType::Symlink => return Err(Errno::ELOOP),
        Ok(_) => return Err(Errno::ENOTDIR),
        Err(Errno::ENOENT) => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut names = Vec::new();
    for de in etc_fs.read_dir(&cred, &keys_dir).await? {
        if de.name == "." || de.name == ".." {
            continue;
        }
        if de.name.starts_with('.') || !de.name.ends_with(".json") {
            continue;
        }
        names.push(de.name);
    }
    names.sort();
    if names.len() > abi::boot::MAX_HOMED_SIGNER_PINS {
        return Err(Errno::EFBIG);
    }
    let mut out = Vec::with_capacity(names.len());
    for name in names {
        let entry = etc_fs.lookup(&cred, &keys_dir, &name).await?;
        if entry.metadata.file_type == abi::fs::FileType::Symlink {
            return Err(Errno::ELOOP);
        }
        if entry.metadata.file_type != abi::fs::FileType::File {
            return Err(Errno::EINVAL);
        }
        if entry.metadata.size > MAX_SIGNER_JSON_BYTES as u64 {
            return Err(Errno::EFBIG);
        }
        let mut opts = OpenOptions::new();
        opts.read(true);
        let open = etc_fs.open(&cred, &entry.handle, &opts).await?;
        let mut buf = Vec::new();
        let mut chunk = vec![0u8; 8192];
        let mut off = 0u64;
        loop {
            let n = match etc_fs.read_at(&open, &mut chunk, off).await {
                Ok(n) => n,
                Err(e) => {
                    let _ = etc_fs.release(&open).await;
                    return Err(e);
                }
            };
            if n == 0 {
                break;
            }
            if buf.len().saturating_add(n) > MAX_SIGNER_JSON_BYTES {
                let _ = etc_fs.release(&open).await;
                return Err(Errno::EFBIG);
            }
            buf.extend_from_slice(&chunk[..n]);
            off += n as u64;
        }
        let _ = etc_fs.release(&open).await;
        out.push(buf);
    }
    Ok(out)
}

/// Canonical secret-free LUKS2 JSON token carrying an `os.homed.record`.
pub(crate) fn encode_homed_luks_token(signed: &SignedHomedRecord) -> Result<Value, Error> {
    let public = signed.without_privileged();
    public
        .validate()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    Ok(json!({
        "type": HOMED_RECORD_FORMAT,
        "keyslots": [],
        "record": public.record,
        "signature": public.signature,
    }))
}

/// Non-short-circuiting passphrase verification against all Argon2id PHC verifiers.
fn verify_passphrase_any(passphrase: &[u8], hashes: &[String]) -> bool {
    let mut matched = 0u8;
    for h in hashes {
        if verify_argon2id_phc(passphrase, h) {
            matched |= 1;
        }
    }
    matched == 1
}

/// Recursively zeroize every JSON string inside `val` (`R2-M15`).
fn zeroize_json_value(val: &mut Value) {
    match val {
        Value::String(s) => s.zeroize(),
        Value::Array(arr) => {
            for item in arr.iter_mut() {
                zeroize_json_value(item);
            }
            arr.clear();
        }
        Value::Object(map) => {
            for (_, v) in map.iter_mut() {
                zeroize_json_value(v);
            }
            map.clear();
        }
        _ => {}
    }
    *val = Value::Null;
}

/// Owned `serde_json::Value` wrapper whose `Drop` recursively zeroizes all secret string fields.
struct ZeroizingValue(Value);

impl Drop for ZeroizingValue {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.0);
    }
}

fn canonical_cloud_record_path(user_name: &str) -> String {
    format!("{HOMED_CLOUD_RECORDS_DIR}/{user_name}.record.json")
}

fn canonical_pending_keyslots_path(user_name: &str) -> String {
    format!("{HOMED_STATE_DIR}/{user_name}.pending-keyslots.json")
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PendingKeyslotRotationState {
    pub(crate) luks_uuid: String,
    pub(crate) candidate_pair: Option<(String, String)>,
    pub(crate) stale_slots: Vec<String>,
}

async fn ensure_homed_state_dir(vfs: &Vfs) -> vfs::Result<()> {
    ensure_dir_no_symlink(vfs, "/var/lib/os", 0o755).await?;
    ensure_dir_no_symlink(vfs, HOMED_STATE_DIR, 0o700).await?;
    let fd = vfs
        .openat(
            INIT,
            StartAnchor::Root,
            HOMED_STATE_DIR,
            abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW,
            0,
        )
        .await?;
    let res = async {
        let st = vfs.fstat(INIT, fd).await?;
        if st.kind() != S_IFDIR {
            return Err(Errno::ENOTDIR);
        }
        if st.uid != 0 || st.gid != 0 || (st.mode & 0o7777) != 0o700 {
            vfs.fsetattr(
                INIT,
                fd,
                &SetAttr {
                    mode: Some(0o700),
                    uid: Some(0),
                    gid: Some(0),
                    ..SetAttr::default()
                },
            )
            .await?;
        }
        Ok(())
    }
    .await;
    let close_res = vfs.close(INIT, fd).await;
    res.and(close_res)
}

/// Load durable pending keyslot rotation state from root-owned `0600`
/// `/var/lib/os/homed/<user>.pending-keyslots.json` (`R6-H6`).
/// Returns `Ok(None)` strictly on `ENOENT` (missing state dir or missing per-user file) and
/// propagates EVERY non-`ENOENT` symlink/stat/read/ownership/mode/UTF-8/JSON error so callers
/// NEVER silently discard or overwrite previously tracked `stale_slots`!
async fn load_pending_keyslots_state(
    vfs: &Vfs,
    user_name: &str,
) -> Result<Option<PendingKeyslotRotationState>, Error> {
    reject_symlink_chain(vfs, HOMED_STATE_DIR, true)
        .await
        .map_err(Error::from)?;
    let dir_st = match vfs
        .statat(INIT, StartAnchor::Root, HOMED_STATE_DIR, false)
        .await
    {
        Ok(st) => st,
        Err(Errno::ENOENT) => return Ok(None),
        Err(e) => return Err(Error::from(e)),
    };
    if dir_st.kind() != S_IFDIR {
        return Err(Error::because(
            Errno::ENOTDIR,
            format!("{HOMED_STATE_DIR} is not a directory"),
        ));
    }
    if dir_st.uid != 0 || (dir_st.mode & 0o077) != 0 {
        return Err(Error::because(
            Errno::EACCES,
            format!("{HOMED_STATE_DIR} has unsafe ownership or permissions"),
        ));
    }
    let path = canonical_pending_keyslots_path(user_name);
    let (bytes, st) = match read_file_capped_nofollow(vfs, &path, MAX_PENDING_KEYSLOTS_STATE_BYTES)
        .await
    {
        Ok(pair) => pair,
        Err(Errno::ENOENT) => return Ok(None),
        Err(e) => return Err(Error::from(e)),
    };
    if st.uid != 0 || (st.mode & 0o077) != 0 {
        return Err(Error::because(
            Errno::EACCES,
            format!("{path} has unsafe ownership or permissions"),
        ));
    }
    let text = std::str::from_utf8(&bytes).map_err(|e| {
        Error::because(
            Errno::EINVAL,
            format!("invalid UTF-8 in {path}: {e}"),
        )
    })?;
    let parsed: PendingKeyslotRotationState = serde_json::from_str(text).map_err(|e| {
        Error::because(
            Errno::EINVAL,
            format!("corrupt JSON in {path}: {e}"),
        )
    })?;
    Ok(Some(parsed))
}

async fn persist_pending_keyslots_state(
    vfs: &Vfs,
    user_name: &str,
    rec: &PendingKeyslotRotationState,
) -> vfs::Result<()> {
    if rec.candidate_pair.is_none() && rec.stale_slots.is_empty() {
        return remove_pending_keyslots_state(vfs, user_name).await;
    }
    ensure_homed_state_dir(vfs).await?;
    let bytes = serde_json::to_vec(rec).map_err(|_| Errno::EIO)?;
    let path = canonical_pending_keyslots_path(user_name);
    write_file_atomic_root(vfs, &path, &bytes, 0o600, false).await
}

async fn remove_pending_keyslots_state(vfs: &Vfs, user_name: &str) -> vfs::Result<()> {
    let path = canonical_pending_keyslots_path(user_name);
    reject_symlink_chain(vfs, &path, true).await?;
    match vfs.unlinkat(INIT, StartAnchor::Root, &path, false).await {
        Ok(()) => fsync_dir_root(vfs, HOMED_STATE_DIR).await,
        Err(Errno::ENOENT) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Durably persist a secret-free ML-DSA-87 signed public `CowfsCloud` record (`0o644` `root:root`)
/// under `/var/lib/os/homed-cloud/<user>.record.json` so cloud homes remain discoverable and
/// activatable across runtime restarts (`R2-H11`).
pub async fn persist_cloud_public_record(
    vfs: &Vfs,
    signed: &SignedHomedRecord,
) -> Result<(), Error> {
    let public = signed.without_privileged();
    public
        .validate()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    if !matches!(public.record.storage, HomedStorage::CowfsCloud { .. }) {
        return Err(Error::because(
            Errno::EINVAL,
            "persist_cloud_public_record requires CowfsCloud storage",
        ));
    }
    ensure_dir_no_symlink(vfs, HOMED_CLOUD_RECORDS_DIR, 0o755)
        .await
        .map_err(Error::from)?;
    let bytes = serde_json::to_vec_pretty(&public).map_err(|_| Error::from(Errno::EIO))?;
    let path = canonical_cloud_record_path(&public.record.user_name);
    write_file_atomic_root(vfs, &path, &bytes, 0o644, false)
        .await
        .map_err(Error::from)?;
    Ok(())
}

/// Load and cryptographically verify a persisted `CowfsCloud` public record for `user_name`
/// from `/var/lib/os/homed-cloud/<user>.record.json` (`R2-H11`).
pub async fn load_cloud_public_record(
    vfs: &Vfs,
    signers: &TrustedHomedSignerStore,
    user_name: &str,
) -> Result<Option<SignedHomedRecord>, Error> {
    if !valid_homed_username(user_name) {
        return Err(Error::because(Errno::EINVAL, "invalid username"));
    }
    let path = canonical_cloud_record_path(user_name);
    match read_file_capped_nofollow(vfs, &path, MAX_HOMED_RECORD_JSON_BYTES).await {
        Ok((bytes, _st)) => {
            let tok = parse_signed_homed_record_strict(&bytes)?;
            if tok.privileged.is_some() {
                return Err(HomedError::TokenContainsPrivileged.into());
            }
            if tok.record.user_name != user_name {
                return Err(HomedError::IdentityMismatch(format!(
                    "cloud record user_name '{}' does not match '{user_name}'",
                    tok.record.user_name
                ))
                .into());
            }
            if !matches!(tok.record.storage, HomedStorage::CowfsCloud { .. }) {
                return Err(HomedError::IdentityMismatch(
                    "persisted cloud record does not declare cowfs_cloud storage".into(),
                )
                .into());
            }
            verify_signed_homed_record(&tok, signers, false)?;
            Ok(Some(tok))
        }
        Err(Errno::ENOENT) => Ok(None),
        Err(e) => Err(Error::from(e)),
    }
}

pub async fn scan_inactive_cloud_homes(
    vfs: &Vfs,
    signers: &TrustedHomedSignerStore,
    active_registry: &HomedRegistry,
) -> Vec<(String, SignedHomedRecord)> {
    let mut out = Vec::new();
    if reject_symlink_chain(vfs, HOMED_CLOUD_RECORDS_DIR, true)
        .await
        .is_err()
    {
        return out;
    }
    let Ok(fd) = vfs
        .openat(
            INIT,
            StartAnchor::Root,
            HOMED_CLOUD_RECORDS_DIR,
            abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW,
            0,
        )
        .await
    else {
        return out;
    };
    let entries = vfs
        .readdir(INIT, StartAnchor::DirFd(fd), ".")
        .await
        .unwrap_or_default();
    let _ = vfs.close(INIT, fd).await;
    let mut names: Vec<String> = entries
        .into_iter()
        .filter_map(|e| {
            let user = e.name.strip_suffix(".record.json")?;
            if valid_homed_username(user) && active_registry.get_by_name(user).is_none() {
                Some(user.to_string())
            } else {
                None
            }
        })
        .collect();
    names.sort();
    for user in names {
        if let Ok(Some(tok)) = load_cloud_public_record(vfs, signers, &user).await {
            out.push((user, tok));
        }
    }
    out
}

/// Strictly decode the single secret-free `os.homed.record` token from a LUKS2 token map.
pub(crate) fn decode_homed_luks_token(
    tokens: &BTreeMap<String, Value>,
) -> Result<SignedHomedRecord, HomedError> {
    let mut found: Option<&Value> = None;
    for val in tokens.values() {
        let Some(obj) = val.as_object() else {
            continue;
        };
        if obj.get("type").and_then(Value::as_str) == Some(HOMED_RECORD_FORMAT) {
            if found.is_some() {
                return Err(HomedError::InvalidRecord(
                    "ambiguous duplicate os.homed.record LUKS2 tokens".into(),
                ));
            }
            found = Some(val);
        }
    }
    let Some(tok_val) = found else {
        return Err(HomedError::NotFound(
            "LUKS2 container missing os.homed.record token".into(),
        ));
    };
    let obj = tok_val
        .as_object()
        .ok_or_else(|| HomedError::InvalidRecord("LUKS2 token is not an object".into()))?;
    if obj.contains_key("privileged") {
        return Err(HomedError::TokenContainsPrivileged);
    }
    let signed: SignedHomedRecord = if let Some(inner) = obj.get("signed_record") {
        if inner
            .as_object()
            .is_some_and(|m| m.contains_key("privileged"))
        {
            return Err(HomedError::TokenContainsPrivileged);
        }
        serde_json::from_value(inner.clone())
            .map_err(|e| HomedError::InvalidRecord(e.to_string()))?
    } else {
        let record: HomedRecord = serde_json::from_value(
            obj.get("record")
                .cloned()
                .ok_or_else(|| HomedError::InvalidRecord("LUKS2 token missing 'record'".into()))?,
        )
        .map_err(|e| HomedError::InvalidRecord(e.to_string()))?;
        let signature: HomedSignature = serde_json::from_value(
            obj.get("signature").cloned().ok_or_else(|| {
                HomedError::InvalidRecord("LUKS2 token missing 'signature'".into())
            })?,
        )
        .map_err(|e| HomedError::InvalidRecord(e.to_string()))?;
        SignedHomedRecord {
            record,
            signature,
            privileged: None,
        }
    };
    if signed.privileged.is_some() {
        return Err(HomedError::TokenContainsPrivileged);
    }
    signed.validate().map_err(HomedError::InvalidRecord)?;
    Ok(signed)
}

fn map_luks_err(err: os_luks2::Luks2Error) -> Error {
    let errno = match &err {
        os_luks2::Luks2Error::WrongPassphrase => Errno::EACCES,
        os_luks2::Luks2Error::NoSpace(_) => Errno::ENOSPC,
        os_luks2::Luks2Error::TokenNotFound(_) => Errno::ENOENT,
        os_luks2::Luks2Error::Unsupported(_) => Errno::EOPNOTSUPP,
        os_luks2::Luks2Error::KdfLimitExceeded(_) => Errno::EFBIG,
        os_luks2::Luks2Error::Io(_) => Errno::EIO,
        _ => Errno::EINVAL,
    };
    Error::because(errno, err.to_string())
}

fn mapper_name_for_user(user_name: &str) -> String {
    format!("home-{user_name}")
}

fn canonical_home_image_path(user_name: &str) -> String {
    format!("/home/{user_name}.home")
}

fn validate_clean_abs_path(raw: &str) -> Result<String, Error> {
    if raw.is_empty()
        || raw.len() > abi::PATH_MAX
        || !raw.starts_with('/')
        || raw.contains('\0')
        || raw.chars().any(char::is_control)
    {
        return Err(Error::because(Errno::EINVAL, "invalid absolute path"));
    }
    let mut parts = Vec::new();
    for seg in raw.split('/') {
        if seg.is_empty() {
            continue;
        }
        if seg == "." || seg == ".." || seg.len() > abi::NAME_MAX {
            return Err(Error::because(Errno::EINVAL, "path traversal forbidden"));
        }
        parts.push(seg);
    }
    if parts.is_empty() {
        return Err(Error::because(Errno::EINVAL, "path must not be '/'"));
    }
    Ok(format!("/{}", parts.join("/")))
}

async fn reject_symlink_chain(vfs: &Vfs, abs_path: &str, check_leaf: bool) -> vfs::Result<()> {
    let parts: Vec<&str> = abs_path.split('/').filter(|s| !s.is_empty()).collect();
    let mut cur = String::new();
    for (idx, seg) in parts.iter().enumerate() {
        let is_leaf = idx + 1 == parts.len();
        if is_leaf && !check_leaf {
            break;
        }
        cur.push('/');
        cur.push_str(seg);
        match vfs.statat(INIT, StartAnchor::Root, &cur, false).await {
            Ok(st) if st.kind() == abi::S_IFLNK => return Err(Errno::ELOOP),
            Ok(_) => {}
            Err(Errno::ENOENT) => break,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn ensure_dir_no_symlink(vfs: &Vfs, path: &str, mode: u16) -> vfs::Result<()> {
    reject_symlink_chain(vfs, path, true).await?;
    let mut cur = String::new();
    for seg in path.split('/').filter(|s| !s.is_empty()) {
        cur.push('/');
        cur.push_str(seg);
        match vfs.statat(INIT, StartAnchor::Root, &cur, false).await {
            Ok(st) if st.kind() == S_IFDIR => {}
            Ok(st) if st.kind() == abi::S_IFLNK => return Err(Errno::ELOOP),
            Ok(_) => return Err(Errno::ENOTDIR),
            Err(Errno::ENOENT) => {
                match vfs.mkdirat(INIT, StartAnchor::Root, &cur, mode).await {
                    Ok(_) => {}
                    Err(Errno::EEXIST) => {
                        let st = vfs.statat(INIT, StartAnchor::Root, &cur, false).await?;
                        if st.kind() != S_IFDIR {
                            return Err(Errno::ENOTDIR);
                        }
                    }
                    Err(e) => return Err(e),
                }
            }
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

async fn write_file_atomic_root(
    vfs: &Vfs,
    path: &str,
    data: &[u8],
    mode: u16,
    noreplace: bool,
) -> vfs::Result<()> {
    let clean = validate_clean_abs_path(path).map_err(|e| e.errno)?;
    reject_symlink_chain(vfs, &clean, true).await?;
    let (parent, name) = match clean.rsplit_once('/') {
        Some(("", n)) => ("/", n),
        Some((p, n)) => (p, n),
        None => return Err(Errno::EINVAL),
    };
    let tmp_name = format!(".{name}.{}.tmp", crate::random_hex(8)?);
    let tmp_path = if parent == "/" {
        format!("/{tmp_name}")
    } else {
        format!("{parent}/{tmp_name}")
    };
    let fd = vfs
        .openat(
            INIT,
            StartAnchor::Root,
            &tmp_path,
            abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL | abi::O_NOFOLLOW,
            mode,
        )
        .await?;
    let write_res = async {
        let mut off = 0u64;
        while (off as usize) < data.len() {
            let end = ((off as usize) + STREAM_CHUNK_BYTES).min(data.len());
            let n = vfs.pwrite(INIT, fd, &data[off as usize..end], off).await?;
            if n == 0 {
                return Err(Errno::EIO);
            }
            off += n as u64;
        }
        let _ = vfs
            .fsetattr(
                INIT,
                fd,
                &SetAttr {
                    mode: Some(mode),
                    uid: Some(0),
                    gid: Some(0),
                    ..SetAttr::default()
                },
            )
            .await;
        // `R3-H9`: durably fsync temp file contents BEFORE closing and renaming!
        vfs.fsync(INIT, fd).await?;
        Ok(())
    }
    .await;
    let close_res = vfs.close(INIT, fd).await;
    if let Err(e) = write_res.and(close_res) {
        let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp_path, false).await;
        return Err(e);
    }
    let flags = if noreplace {
        RenameFlags::NOREPLACE
    } else {
        RenameFlags::empty()
    };
    if let Err(e) = vfs
        .renameat(
            INIT,
            StartAnchor::Root,
            &tmp_path,
            StartAnchor::Root,
            &clean,
            flags,
        )
        .await
    {
        let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp_path, false).await;
        return Err(e);
    }
    // `R3-H9`: fsync parent directory so the atomic rename entry is durable!
    fsync_dir_root(vfs, parent).await?;
    Ok(())
}

async fn fsync_dir_root(vfs: &Vfs, dir_path: &str) -> vfs::Result<()> {
    let dir_fd = vfs
        .openat(
            INIT,
            StartAnchor::Root,
            dir_path,
            abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW,
            0,
        )
        .await?;
    let sync_res = vfs.fsync(INIT, dir_fd).await;
    let close_res = vfs.close(INIT, dir_fd).await;
    sync_res.and(close_res)
}

async fn read_file_capped_nofollow(
    vfs: &Vfs,
    path: &str,
    max_bytes: usize,
) -> vfs::Result<(Vec<u8>, abi::Stat)> {
    reject_symlink_chain(vfs, path, true).await?;
    let fd = vfs
        .openat(INIT, StartAnchor::Root, path, abi::O_RDONLY | abi::O_NOFOLLOW, 0)
        .await?;
    let res = async {
        let st = vfs.fstat(INIT, fd).await?;
        if st.kind() != S_IFREG {
            return Err(Errno::EINVAL);
        }
        if st.size > max_bytes as u64 {
            return Err(Errno::EFBIG);
        }
        let mut out = Vec::with_capacity((st.size as usize).min(65_536));
        let mut buf = vec![0u8; 16_384];
        let mut off = 0u64;
        loop {
            let n = vfs.pread(INIT, fd, &mut buf, off).await?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > max_bytes {
                return Err(Errno::EFBIG);
            }
            out.extend_from_slice(&buf[..n]);
            off += n as u64;
        }
        Ok((out, st))
    }
    .await;
    let _ = vfs.close(INIT, fd).await;
    res
}

async fn read_file_ref_exact(file: &FileRef, offset: u64, len: usize) -> vfs::Result<Vec<u8>> {
    let mut out = vec![0u8; len];
    let mut done = 0usize;
    while done < len {
        let n = file
            .read_at(&mut out[done..], offset + done as u64)
            .await?;
        if n == 0 {
            return Err(Errno::EIO);
        }
        done += n;
    }
    Ok(out)
}

async fn write_file_ref_exact(file: &FileRef, offset: u64, data: &[u8]) -> vfs::Result<()> {
    let mut done = 0usize;
    while done < data.len() {
        let end = (done + STREAM_CHUNK_BYTES).min(data.len());
        let w = file
            .write_at(&data[done..end], offset + done as u64)
            .await?;
        if w == 0 {
            return Err(Errno::EIO);
        }
        done += w;
    }
    Ok(())
}

async fn read_luks2_metadata_prefix(file: &FileRef) -> Result<(Vec<u8>, u64), Error> {
    let meta = file.metadata().await.map_err(Error::from)?;
    if meta.file_type != abi::fs::FileType::File {
        return Err(Error::because(Errno::EINVAL, "not a regular file"));
    }
    if meta.size < LUKS2_BIN_HDR_LEN as u64 {
        return Err(Error::because(Errno::EINVAL, "file too small for LUKS2 header"));
    }
    let hdr0 = read_file_ref_exact(file, 0, LUKS2_BIN_HDR_LEN)
        .await
        .map_err(Error::from)?;
    let hdr_size = if hdr0[..6] == os_luks2::header::LUKS2_MAGIC_PRIMARY {
        let sz = u64::from_be_bytes(hdr0[8..16].try_into().map_err(|_| Errno::EINVAL)?);
        if !os_luks2::header::VALID_HDR_SIZES.contains(&sz) {
            return Err(Error::because(Errno::EINVAL, "invalid LUKS2 hdr_size"));
        }
        sz
    } else {
        HOMED_LUKS2_HDR_SIZE
    };
    let dual_len = hdr_size
        .checked_mul(2)
        .ok_or_else(|| Error::from(Errno::EINVAL))?;
    if dual_len > meta.size || dual_len as usize > MAX_LUKS2_META_PREFIX_BYTES {
        return Err(Error::because(Errno::EFBIG, "LUKS2 header area exceeds bounds"));
    }
    let dual_bytes = read_file_ref_exact(file, 0, dual_len as usize)
        .await
        .map_err(Error::from)?;
    Ok((dual_bytes, meta.size))
}

async fn read_luks2_info_and_tokens_from_file(
    file: &FileRef,
) -> Result<(os_luks2::Luks2Info, BTreeMap<String, Value>, u64), Error> {
    let (dual_bytes, file_size) = read_luks2_metadata_prefix(file).await?;
    let mut info_cur = Cursor::new(&dual_bytes);
    let info = os_luks2::inspect_from_reader(&mut info_cur).map_err(map_luks_err)?;
    let mut tok_cur = Cursor::new(&dual_bytes);
    let tokens = os_luks2::read_tokens(&mut tok_cur).map_err(map_luks_err)?;
    Ok((info, tokens, file_size))
}

async fn read_luks2_tokens_from_file(
    file: &FileRef,
) -> Result<BTreeMap<String, Value>, Error> {
    let (dual_bytes, _) = read_luks2_metadata_prefix(file).await?;
    let mut cursor = Cursor::new(dual_bytes);
    os_luks2::read_tokens(&mut cursor).map_err(map_luks_err)
}

/// Bounded, flush-ordered LUKS2 metadata/header I/O adapter (`R2-B2`).
///
/// Captures writes from synchronous `os_luks2` operations grouped by `Write::flush()` barriers
/// and strictly enforces `offset + len <= max_write_offset` (`<= 2 * hdr_size < data_offset` for
/// header/token-only commits, and `<= data_offset` for keyslot ops — NEVER touching `>= data_offset`).
/// Replaying via [`Self::commit_fsynced`] writes ONLY touched regions in exact dual-header crash
/// order and calls `FileRef::sync_all()` after every flush barrier!
pub(crate) struct FlushOrderedLuks2Io {
    buf: Zeroizing<Vec<u8>>,
    pos: u64,
    max_write_offset: u64,
    pending: Vec<(u64, Zeroizing<Vec<u8>>)>,
    batches: Vec<Vec<(u64, Zeroizing<Vec<u8>>)>>,
}

impl FlushOrderedLuks2Io {
    pub(crate) fn new(initial: Vec<u8>, max_write_offset: u64) -> Result<Self, Error> {
        if max_write_offset as usize > initial.len() {
            return Err(Error::because(
                Errno::EINVAL,
                "LUKS2 bounded I/O max_write_offset exceeds loaded prefix",
            ));
        }
        Ok(Self {
            buf: Zeroizing::new(initial),
            pos: 0,
            max_write_offset,
            pending: Vec::new(),
            batches: Vec::new(),
        })
    }

    #[cfg(test)]
    pub(crate) fn batch_count(&self) -> usize {
        self.batches.len() + usize::from(!self.pending.is_empty())
    }

    pub(crate) async fn commit_fsynced(mut self, file: &FileRef) -> Result<(), Error> {
        if !self.pending.is_empty() {
            self.batches.push(std::mem::take(&mut self.pending));
        }
        for batch in self.batches {
            for (offset, data) in batch {
                let end = offset
                    .checked_add(data.len() as u64)
                    .ok_or_else(|| Error::from(Errno::EINVAL))?;
                if end > self.max_write_offset {
                    return Err(Error::because(
                        Errno::EINVAL,
                        "LUKS2 write exceeded bounded header/metadata ceiling",
                    ));
                }
                write_file_ref_exact(file, offset, &data)
                    .await
                    .map_err(Error::from)?;
            }
            file.sync_all().await.map_err(Error::from)?;
        }
        Ok(())
    }
}

impl Read for FlushOrderedLuks2Io {
    fn read(&mut self, out: &mut [u8]) -> std::io::Result<usize> {
        let start = usize::try_from(self.pos)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "seek overflow"))?;
        if start >= self.buf.len() {
            return Ok(0);
        }
        let avail = self.buf.len() - start;
        let n = out.len().min(avail);
        out[..n].copy_from_slice(&self.buf[start..start + n]);
        self.pos += n as u64;
        Ok(n)
    }
}

impl Write for FlushOrderedLuks2Io {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let end = self
            .pos
            .checked_add(data.len() as u64)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "write overflow"))?;
        if end > self.max_write_offset {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "LUKS2 write exceeds bounded metadata offset",
            ));
        }
        let start_u = self.pos as usize;
        let end_u = end as usize;
        self.buf[start_u..end_u].copy_from_slice(data);
        if !data.is_empty() {
            if let Some((last_off, last_bytes)) = self.pending.last_mut()
                && last_off.saturating_add(last_bytes.len() as u64) == self.pos
            {
                last_bytes.extend_from_slice(data);
            } else {
                self.pending.push((self.pos, Zeroizing::new(data.to_vec())));
            }
        }
        self.pos = end;
        Ok(data.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if !self.pending.is_empty() {
            self.batches.push(std::mem::take(&mut self.pending));
        }
        Ok(())
    }
}

impl Seek for FlushOrderedLuks2Io {
    fn seek(&mut self, pos: SeekFrom) -> std::io::Result<u64> {
        let len = self.buf.len() as i128;
        let next = match pos {
            SeekFrom::Start(n) => n as i128,
            SeekFrom::Current(d) => (self.pos as i128).saturating_add(d as i128),
            SeekFrom::End(d) => len.saturating_add(d as i128),
        };
        if next < 0 || next > len {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "LUKS2 seek out of bounded prefix",
            ));
        }
        self.pos = next as u64;
        Ok(self.pos)
    }
}

async fn prepare_luks2_token_io(
    file: &FileRef,
    token_id: &str,
    token_value: Value,
) -> Result<FlushOrderedLuks2Io, Error> {
    let (info, _, _) = read_luks2_info_and_tokens_from_file(file).await?;
    let dual_len = info
        .hdr_size
        .checked_mul(2)
        .ok_or_else(|| Error::from(Errno::EINVAL))?;
    if dual_len > info.data_offset || dual_len as usize > MAX_LUKS2_META_PREFIX_BYTES {
        return Err(Error::because(
            Errno::EFBIG,
            "LUKS2 dual header area exceeds data_offset or metadata prefix cap",
        ));
    }
    let dual_bytes = read_file_ref_exact(file, 0, dual_len as usize)
        .await
        .map_err(Error::from)?;
    let mut io = FlushOrderedLuks2Io::new(dual_bytes, dual_len)?;
    os_luks2::write_token(&mut io, token_id, token_value).map_err(map_luks_err)?;
    Ok(io)
}

#[allow(dead_code)]
async fn write_luks2_token_to_file(
    file: &FileRef,
    token_id: &str,
    token_value: Value,
) -> Result<(), Error> {
    let io = prepare_luks2_token_io(file, token_id, token_value).await?;
    io.commit_fsynced(file).await
}

/// Best-effort reconcile & prune any pending rotation candidate pair or stale LUKS2 keyslots for
/// `(user_name, luks_uuid)` (`R3-H2` + `R4-H4` + `R5-H10`), combining in-memory state with durable
/// root-owned `/var/lib/os/homed/<user>.pending-keyslots.json`. Strictly verifies the on-disk
/// LUKS2 UUID matches, NEVER kills `keep_slot_id` or any untracked recovery keyslot, and unlinks
/// (+ fsyncs) the durable state file once reconciled.
async fn prune_pending_stale_keyslots(
    vfs: &Vfs,
    state: &Rc<RefCell<HomedManagerState>>,
    file: &FileRef,
    user_name: &str,
    luks_uuid: &str,
    keep_slot_id: &str,
) {
    let key = (user_name.to_string(), luks_uuid.to_string());
    let mem_pending = state
        .borrow_mut()
        .pending_stale_keyslots
        .remove(&key)
        .unwrap_or_default();
    let disk_res = load_pending_keyslots_state(vfs, user_name).await;
    let disk_load_err = disk_res.is_err();
    let disk_state = disk_res.ok().flatten();
    let disk_matches_uuid = disk_state
        .as_ref()
        .is_some_and(|d| d.luks_uuid == luks_uuid);
    if mem_pending.is_empty() && !disk_matches_uuid {
        return;
    }
    // Defense-in-depth (`R4-H4`): verify on-disk LUKS2 UUID matches before touching any slot,
    // and capture the live keyslot list so already-absent slots are recognized as pruned instead
    // of failing `InvalidArgument` (`EINVAL`) on redundant kill!
    let live_keyslot_ids: BTreeSet<String> = match read_luks2_info_and_tokens_from_file(file).await
    {
        Ok((info, _, _)) if info.uuid == luks_uuid => {
            info.keyslots.into_iter().map(|k| k.id).collect()
        }
        _ => {
            if !mem_pending.is_empty() {
                let mut st = state.borrow_mut();
                let entry = st.pending_stale_keyslots.entry(key).or_default();
                for s in mem_pending {
                    if !entry.contains(&s) {
                        entry.push(s);
                    }
                }
            }
            return;
        }
    };

    let mut slots_to_prune: Vec<String> = Vec::new();
    let mut push_unique = |slot: String| {
        if slot != keep_slot_id && !slots_to_prune.contains(&slot) {
            slots_to_prune.push(slot);
        }
    };
    for s in mem_pending {
        push_unique(s);
    }

    let mut remaining_candidate_pair: Option<(String, String)> = None;
    if disk_matches_uuid && let Some(d) = disk_state {
        if let Some((slot_a, slot_b)) = d.candidate_pair {
            if keep_slot_id == slot_a {
                push_unique(slot_b);
            } else if keep_slot_id == slot_b {
                push_unique(slot_a);
            } else {
                // Unlocked via a separate untracked recovery slot: preserve the candidate pair
                // without touching the recovery slot or guessing which rotation slot is active.
                remaining_candidate_pair = Some((slot_a, slot_b));
            }
        }
        for s in d.stale_slots {
            push_unique(s);
        }
    }

    let mut remaining_stale = Vec::new();
    for slot_id in slots_to_prune {
        if slot_id == keep_slot_id || !live_keyslot_ids.contains(&slot_id) {
            continue;
        }
        match kill_luks2_keyslot_and_put_token_on_file(file, &slot_id, None, None).await {
            Ok(()) => {}
            Err(e) if e.errno == Errno::ENOENT => {}
            Err(_) => remaining_stale.push(slot_id),
        }
    }
    if !remaining_stale.is_empty() {
        let mut st = state.borrow_mut();
        let entry = st.pending_stale_keyslots.entry(key).or_default();
        for s in &remaining_stale {
            if !entry.contains(s) {
                entry.push(s.clone());
            }
        }
    }
    // `R6-H6`: NEVER unlink or overwrite `.pending-keyslots.json` when loading it failed with a
    // non-`ENOENT` error (preserve unreadable/corrupt journal on disk instead of clobbering it).
    if !disk_load_err {
        if remaining_candidate_pair.is_none() && remaining_stale.is_empty() {
            if disk_matches_uuid {
                let _ = remove_pending_keyslots_state(vfs, user_name).await;
            }
        } else {
            let updated = PendingKeyslotRotationState {
                luks_uuid: luks_uuid.to_string(),
                candidate_pair: remaining_candidate_pair,
                stale_slots: remaining_stale,
            };
            let _ = persist_pending_keyslots_state(vfs, user_name, &updated).await;
        }
    }
}

/// Prepare Phase 1 of crash-safe 3-phase `HOMED_IOC_PASSWD` (`R2-B2` + `R6-H6`) strictly IN MEMORY:
/// builds the flush-ordered keyslot + dual-header update on `FlushOrderedLuks2Io` and returns
/// `(old_slot_id, new_slot_id, io)` WITHOUT writing a single byte to `file` so callers can durably
/// persist `/var/lib/os/homed/<user>.pending-keyslots.json` STRICTLY BEFORE `io.commit_fsynced(file)`!
async fn prepare_luks2_passphrase_keyslot_on_file(
    file: &FileRef,
    old_passphrase: &[u8],
    new_passphrase: &[u8],
    kdf: &KdfParams,
) -> Result<(String, String, FlushOrderedLuks2Io), Error> {
    let (info, _, _) = read_luks2_info_and_tokens_from_file(file).await?;
    let dual_len = info
        .hdr_size
        .checked_mul(2)
        .ok_or_else(|| Error::from(Errno::EINVAL))?;
    if dual_len > info.data_offset || info.data_offset as usize > MAX_LUKS2_META_PREFIX_BYTES {
        return Err(Error::because(
            Errno::EFBIG,
            "LUKS2 keyslot area exceeds metadata prefix cap",
        ));
    }
    let prefix = read_file_ref_exact(file, 0, info.data_offset as usize)
        .await
        .map_err(Error::from)?;
    let mut io = FlushOrderedLuks2Io::new(prefix, info.data_offset)?;
    let (old_slot_id, new_slot_id) = os_luks2::add_passphrase_keyslot_with_limits(
        &mut io,
        old_passphrase,
        new_passphrase,
        kdf,
        &KdfLimits::default(),
    )
    .map_err(map_luks_err)?;
    Ok((old_slot_id, new_slot_id, io))
}

#[cfg(test)]
async fn add_luks2_passphrase_keyslot_on_file(
    file: &FileRef,
    old_passphrase: &[u8],
    new_passphrase: &[u8],
    kdf: &KdfParams,
) -> Result<(String, String), Error> {
    let (old_slot_id, new_slot_id, io) =
        prepare_luks2_passphrase_keyslot_on_file(file, old_passphrase, new_passphrase, kdf).await?;
    io.commit_fsynced(file).await?;
    Ok((old_slot_id, new_slot_id))
}

/// Phase 3 of crash-safe 3-phase `HOMED_IOC_PASSWD` (`R2-B2`): atomically remove `kill_slot_id`
/// and install the updated `os.homed.record` token (`keyslots: []`) across dual headers, then
/// zero-wipe `kill_slot_id`'s old keyslot area with `sync_all()` after every flush barrier.
async fn kill_luks2_keyslot_and_put_token_on_file(
    file: &FileRef,
    kill_slot_id: &str,
    token_id: Option<&str>,
    token_value: Option<Value>,
) -> Result<(), Error> {
    let (info, _, _) = read_luks2_info_and_tokens_from_file(file).await?;
    if token_id.is_none() && !info.keyslots.iter().any(|k| k.id == kill_slot_id) {
        return Err(Error::because(
            Errno::ENOENT,
            format!("LUKS2 keyslot '{kill_slot_id}' already absent"),
        ));
    }
    let dual_len = info
        .hdr_size
        .checked_mul(2)
        .ok_or_else(|| Error::from(Errno::EINVAL))?;
    if dual_len > info.data_offset || info.data_offset as usize > MAX_LUKS2_META_PREFIX_BYTES {
        return Err(Error::because(
            Errno::EFBIG,
            "LUKS2 keyslot area exceeds metadata prefix cap",
        ));
    }
    let prefix = read_file_ref_exact(file, 0, info.data_offset as usize)
        .await
        .map_err(Error::from)?;
    let mut io = FlushOrderedLuks2Io::new(prefix, info.data_offset)?;
    os_luks2::kill_keyslot_and_put_token(&mut io, kill_slot_id, token_id, token_value)
        .map_err(map_luks_err)?;
    io.commit_fsynced(file).await
}

async fn read_static_etc_tables(vfs: &Vfs) -> Result<(Vec<PasswdEntry>, Vec<GroupEntry>), Error> {
    let (pw_bytes, _) =
        read_file_capped_nofollow(vfs, "/etc/passwd", crate::local_accounts::MAX_ACCOUNT_FILE_BYTES)
            .await
            .map_err(Error::from)?;
    let (gr_bytes, _) =
        read_file_capped_nofollow(vfs, "/etc/group", crate::local_accounts::MAX_ACCOUNT_FILE_BYTES)
            .await
            .map_err(Error::from)?;
    let pw_text = std::str::from_utf8(&pw_bytes).map_err(|_| Error::from(Errno::EINVAL))?;
    let gr_text = std::str::from_utf8(&gr_bytes).map_err(|_| Error::from(Errno::EINVAL))?;
    let passwd = parse_passwd(pw_text)?;
    let group = parse_group(gr_text)?;
    Ok((passwd, group))
}

/// Atomically project active verified `HomedRegistry` public entries (zero password hashes!) onto
/// `/run/systemd/userdb/{passwd,group}` (`0755` dir, `0644` files, `root:root`).
pub async fn sync_userdb_projection(vfs: &Vfs, registry: &HomedRegistry) -> Result<(), Error> {
    ensure_dir_no_symlink(vfs, HOMED_USERDB_DIR, 0o755)
        .await
        .map_err(Error::from)?;
    let pw_text = registry.render_userdb_passwd();
    let gr_text = registry.render_userdb_group();
    write_file_atomic_root(vfs, HOMED_USERDB_PASSWD, pw_text.as_bytes(), 0o644, false)
        .await
        .map_err(Error::from)?;
    write_file_atomic_root(vfs, HOMED_USERDB_GROUP, gr_text.as_bytes(), 0o644, false)
        .await
        .map_err(Error::from)?;
    Ok(())
}

/// Verify `/home` is a real directory (not symlink) and prepare `/home/<user>` as an unmounted
/// real directory (`lstat` / `O_NOFOLLOW`, same `st_dev` as `/home`).
async fn prepare_home_mountpoint(vfs: &Vfs, user_name: &str) -> Result<String, Error> {
    reject_symlink_chain(vfs, "/home", true)
        .await
        .map_err(Error::from)?;
    let home_st = vfs
        .statat(INIT, StartAnchor::Root, "/home", false)
        .await
        .map_err(Error::from)?;
    if home_st.kind() != S_IFDIR {
        return Err(Error::because(Errno::ENOTDIR, "/home is not a directory"));
    }
    let mount_point = format!("/home/{user_name}");
    match vfs.statat(INIT, StartAnchor::Root, &mount_point, false).await {
        Ok(st) => {
            if st.kind() == abi::S_IFLNK {
                return Err(Error::because(
                    Errno::ELOOP,
                    format!("{mount_point} must not be a symlink"),
                ));
            }
            if st.kind() != S_IFDIR {
                return Err(Error::because(
                    Errno::ENOTDIR,
                    format!("{mount_point} is not a directory"),
                ));
            }
            if st.dev != home_st.dev {
                return Err(Error::because(
                    Errno::EBUSY,
                    format!("{mount_point} is already mounted"),
                ));
            }
        }
        Err(Errno::ENOENT) => {
            vfs.mkdirat(INIT, StartAnchor::Root, &mount_point, 0o700)
                .await
                .map_err(Error::from)?;
            let st = vfs
                .statat(INIT, StartAnchor::Root, &mount_point, false)
                .await
                .map_err(Error::from)?;
            if st.kind() != S_IFDIR || st.dev != home_st.dev {
                return Err(Error::because(Errno::ELOOP, "mountpoint race detected"));
            }
        }
        Err(e) => return Err(Error::from(e)),
    }
    Ok(mount_point)
}

async fn read_identity_raw_in_fs<F: Filesystem + ?Sized>(
    fs: &F,
) -> Result<Zeroizing<Vec<u8>>, Error> {
    let cred = Cred::root();
    let root = fs.root();
    let entry = fs
        .lookup(&cred, &root, ".identity")
        .await
        .map_err(|e| Error::because(e, "failed to lookup ~/.identity"))?;
    if entry.metadata.file_type == abi::fs::FileType::Symlink {
        return Err(Error::because(Errno::ELOOP, "~/.identity must not be a symlink"));
    }
    if entry.metadata.file_type != abi::fs::FileType::File {
        return Err(Error::because(
            Errno::EACCES,
            "~/.identity must be a regular file",
        ));
    }
    if entry.metadata.uid != 0
        || entry.metadata.gid != 0
        || (entry.metadata.mode & 0o7777) != 0o600
    {
        return Err(Error::because(
            Errno::EACCES,
            "~/.identity must be owned by root:root with mode 0600",
        ));
    }
    if entry.metadata.size > MAX_HOMED_RECORD_JSON_BYTES as u64 {
        return Err(Error::because(Errno::EFBIG, "~/.identity exceeds maximum size"));
    }
    let mut opts = OpenOptions::new();
    opts.read(true);
    let open = fs
        .open(&cred, &entry.handle, &opts)
        .await
        .map_err(|e| Error::because(e, "failed to open ~/.identity"))?;
    let mut out = Zeroizing::new(Vec::with_capacity((entry.metadata.size as usize).min(65_536)));
    let mut chunk = Zeroizing::new(vec![0u8; 16_384]);
    let mut off = 0u64;
    let read_res: Result<(), Error> = async {
        loop {
            let n = fs
                .read_at(&open, &mut chunk, off)
                .await
                .map_err(|e| Error::because(e, "failed to read ~/.identity"))?;
            if n == 0 {
                break;
            }
            if out.len().saturating_add(n) > MAX_HOMED_RECORD_JSON_BYTES {
                return Err(Error::because(Errno::EFBIG, "~/.identity exceeds maximum size"));
            }
            out.extend_from_slice(&chunk[..n]);
            off += n as u64;
        }
        Ok(())
    }
    .await;
    let _ = fs.release(&open).await;
    read_res?;
    Ok(out)
}

async fn verify_identity_in_fs<F: Filesystem + ?Sized>(
    fs: &F,
    signers: &TrustedHomedSignerStore,
    token: &SignedHomedRecord,
    passphrase_opt: Option<&[u8]>,
) -> Result<SignedHomedRecord, Error> {
    let id_bytes = read_identity_raw_in_fs(fs).await?;
    let identity = parse_signed_homed_record_strict(&id_bytes)?;
    verify_signed_homed_record(&identity, signers, true)?;
    verify_identity_matches_token(token, &identity)?;
    if let Some(pw) = passphrase_opt {
        let priv_hashes = identity
            .privileged
            .as_ref()
            .map(|p| p.hashed_password.as_slice())
            .unwrap_or(&[]);
        if !verify_passphrase_any(pw, priv_hashes) {
            return Err(Error::because(
                Errno::EACCES,
                "passphrase failed ~/.identity verifier check",
            ));
        }
    }
    Ok(identity)
}

async fn write_identity_raw_in_fs<F: Filesystem + ?Sized>(
    fs: &F,
    bytes: &[u8],
) -> Result<(), Error> {
    let mut cred = Cred::root();
    cred.umask = 0;
    let root = fs.root();
    let tmp = format!(".identity.{}.tmp", crate::random_hex(8).map_err(Error::from)?);
    let mut opts = OpenOptions::new();
    opts.write(true).create(true).create_new(true);
    let (entry, open) = fs
        .create(&cred, &root, &tmp, 0o600, &opts)
        .await
        .map_err(Error::from)?;
    let write_res = async {
        let mut off = 0u64;
        while (off as usize) < bytes.len() {
            let w = fs
                .write_at(&open, &bytes[off as usize..], WriteAt::Offset(off))
                .await?;
            if w.len == 0 {
                return Err(Errno::EIO);
            }
            off += w.len as u64;
        }
        let _ = fs
            .setattr(
                &cred,
                &entry.handle,
                &SetAttr {
                    mode: Some(0o600),
                    uid: Some(0),
                    gid: Some(0),
                    ..SetAttr::default()
                },
            )
            .await;
        Ok(())
    }
    .await;
    let rel = fs.release(&open).await;
    if let Err(e) = write_res.and(rel) {
        let _ = fs.unlink(&cred, &root, &tmp).await;
        return Err(Error::from(e));
    }
    if let Err(e) = fs
        .rename(&cred, &root, &tmp, &root, ".identity", RenameFlags::empty())
        .await
    {
        let _ = fs.unlink(&cred, &root, &tmp).await;
        return Err(Error::from(e));
    }
    Ok(())
}

async fn write_identity_in_fs<F: Filesystem + ?Sized>(
    fs: &F,
    signed: &SignedHomedRecord,
) -> Result<(), Error> {
    let bytes = Zeroizing::new(
        serde_json::to_vec_pretty(signed)
            .map_err(|e| Error::because(Errno::EIO, e.to_string()))?,
    );
    write_identity_raw_in_fs(fs, &bytes).await
}

async fn open_file_ref_root(vfs: &Vfs, path: &str, flags: u32) -> vfs::Result<FileRef> {
    let fd = vfs
        .openat(INIT, StartAnchor::Root, path, flags | abi::O_NOFOLLOW, 0)
        .await?;
    let file = vfs.process_fds(INIT)?.borrow().get(fd);
    let _ = vfs.close(INIT, fd).await;
    file
}

fn format_options_for_homed(
    luks_uuid: &str,
    image_size_bytes: u64,
    token_value: Value,
) -> FormatOptions {
    let mut tokens = BTreeMap::new();
    tokens.insert(HOMED_LUKS_TOKEN_ID.to_string(), token_value);
    FormatOptions {
        label: "os-homed".to_string(),
        subsystem: "systemd-homed".to_string(),
        uuid: Some(luks_uuid.to_string()),
        cipher: HOMED_LUKS_CIPHER.to_string(),
        key_bits: HOMED_LUKS_VOLUME_KEY_SIZE * 8,
        sector_size: 4096,
        hdr_size: Some(HOMED_LUKS2_HDR_SIZE),
        device_size: Some(image_size_bytes),
        initial_tokens: tokens,
        ..FormatOptions::default()
    }
}

async fn create_luks2_home_image(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    signed: &SignedHomedRecord,
    passphrase: &[u8],
    luks_uuid: &str,
    image_size_bytes: u64,
) -> Result<(), Error> {
    if !(MIN_HOMED_IMAGE_BYTES..=MAX_HOMED_IMAGE_BYTES).contains(&image_size_bytes)
        || !image_size_bytes.is_multiple_of(4096)
    {
        return Err(Error::because(
            Errno::EINVAL,
            format!(
                "image_size_bytes must be a 4096-aligned value in {MIN_HOMED_IMAGE_BYTES}..={MAX_HOMED_IMAGE_BYTES}"
            ),
        ));
    }
    reject_symlink_chain(vfs, "/home", true)
        .await
        .map_err(Error::from)?;
    let dest_path = canonical_home_image_path(&signed.record.user_name);
    if vfs.statat(INIT, StartAnchor::Root, &dest_path, false).await.is_ok() {
        return Err(Error::because(
            Errno::EEXIST,
            format!("{dest_path} already exists"),
        ));
    }

    let token_val = encode_homed_luks_token(signed)?;
    let fmt_opts = format_options_for_homed(luks_uuid, image_size_bytes, token_val);
    let (_, data_offset) = fmt_opts.validate().map_err(map_luks_err)?;
    if data_offset >= image_size_bytes
        || image_size_bytes - data_offset < cowfs::block_store::BLOCK_STORE_MIN_BYTES
    {
        return Err(Error::because(
            Errno::EINVAL,
            "image_size_bytes too small for LUKS2 metadata + cowfs block store",
        ));
    }

    let mut hdr_buf = Zeroizing::new(vec![0u8; data_offset as usize]);
    let unlocked = {
        let mut cursor = Cursor::new(hdr_buf.as_mut_slice());
        os_luks2::format_to_writer(&mut cursor, passphrase, &fmt_opts).map_err(map_luks_err)?
    };

    let tmp_path = format!(
        "/home/.{}.{}.home.tmp",
        signed.record.user_name,
        crate::random_hex(8).map_err(Error::from)?
    );
    let fd = vfs
        .openat(
            INIT,
            StartAnchor::Root,
            &tmp_path,
            abi::O_RDWR | abi::O_CREAT | abi::O_EXCL | abi::O_NOFOLLOW,
            0o600,
        )
        .await
        .map_err(Error::from)?;
    let backing_file = match vfs.process_fds(INIT).and_then(|t| t.borrow().get(fd)) {
        Ok(f) => f,
        Err(e) => {
            let _ = vfs.close(INIT, fd).await;
            let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp_path, false).await;
            return Err(Error::from(e));
        }
    };
    let _ = vfs.close(INIT, fd).await;

    let tmp_mapper = format!(
        "homed-fmt-{}",
        crate::random_hex(6).map_err(Error::from)?
    );
    let init_res: Result<(), Error> = async {
        let _ = backing_file
            .setattr(&SetAttr {
                mode: Some(0o600),
                uid: Some(0),
                gid: Some(0),
                size: Some(image_size_bytes),
                ..SetAttr::default()
            })
            .await
            .map_err(Error::from)?;
        write_file_ref_exact(&backing_file, 0, &hdr_buf)
            .await
            .map_err(Error::from)?;
        drop(hdr_buf);

        dm_reg
            .create_mapping_from_unlocked(
                &Cred::root(),
                backing_file.clone(),
                tmp_mapper.clone(),
                tmp_path.clone(),
                unlocked,
                false,
            )
            .await
            .map_err(Error::from)?;

        let format_inner: Result<(), Error> = async {
            let (dm_dev, _dm_guard) = dm_reg
                .acquire_mount(&tmp_mapper, true)
                .map_err(Error::from)?;
            let block_backing = Rc::new(DmCryptBlockBacking(dm_dev));
            let vol_id = VolumeId(format!("home:{}", signed.record.user_name));
            let store = Rc::new(
                format_block_store(Rc::clone(&block_backing), vol_id.clone())
                    .await
                    .map_err(Error::from)?,
            );
            let now = crate::cowfs_bridge::now_timespec();
            CowFs::format_volume_with_role(
                &*store,
                &*store,
                vol_id.clone(),
                signed.record.uid,
                signed.record.gid,
                0o700,
                now,
                None,
                Some(abi::volume::VolumeRole::Home.as_str()),
            )
            .await
            .map_err(Error::from)?;
            let cfg = CowFsConfig::local_browser(Rc::new(crate::cowfs_bridge::now_timespec))
                .with_arena(ArenaConfig::fixed_32mib());
            let fs = CowFs::open(
                Rc::clone(&store),
                store,
                vol_id,
                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                cfg,
            )
            .await
            .map_err(Error::from)?;
            write_identity_in_fs(&fs, signed).await?;
            fs.close_clean().await.map_err(Error::from)?;
            block_backing.0.sync_all().await.map_err(Error::from)?;
            Ok(())
        }
        .await;

        let _ = dm_reg.remove_mapping(&Cred::root(), &tmp_mapper).await;
        format_inner
    }
    .await;

    let _ = backing_file.close().await;
    if let Err(e) = init_res {
        let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp_path, false).await;
        return Err(e);
    }

    if let Err(e) = vfs
        .renameat(
            INIT,
            StartAnchor::Root,
            &tmp_path,
            StartAnchor::Root,
            &dest_path,
            RenameFlags::NOREPLACE,
        )
        .await
    {
        let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp_path, false).await;
        return Err(Error::from(e));
    }
    Ok(())
}

/// Public wrapper for local LUKS2 `homed` user creation (used by integration tests and
/// mirroring `HOMED_IOC_CREATE` verbatim).
pub async fn create_homed_user_local(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    signed_record: &SignedHomedRecord,
    passphrase: &[u8],
    image_size_bytes: Option<u64>,
    activate: bool,
) -> Result<HomedUserSummary, Error> {
    let signers = state.borrow().signers.clone();
    verify_signed_homed_record(signed_record, &signers, true)?;
    let (static_passwd, static_group) = read_static_etc_tables(vfs).await?;
    state.borrow().registry.check_no_collisions(
        &signed_record.record,
        &static_passwd,
        &static_group,
    )?;
    let HomedStorage::Luks2 { luks_uuid, .. } = &signed_record.record.storage else {
        return Err(Error::because(
            Errno::EINVAL,
            "create_homed_user_local requires Luks2 storage",
        ));
    };
    if passphrase.is_empty() {
        return Err(Error::because(Errno::EINVAL, "passphrase must not be empty"));
    }
    let hashes = signed_record
        .privileged
        .as_ref()
        .map(|p| p.hashed_password.as_slice())
        .unwrap_or(&[]);
    if !verify_passphrase_any(passphrase, hashes) {
        return Err(Error::because(
            Errno::EINVAL,
            "passphrase does not match signed record privileged Argon2id verifier",
        ));
    }
    let size = image_size_bytes.unwrap_or(DEFAULT_HOMED_IMAGE_BYTES);
    create_luks2_home_image(vfs, dm_reg, signed_record, passphrase, luks_uuid, size).await?;
    if activate {
        let resp = activate_homed_user_core(
            vfs,
            dm_reg,
            state,
            None,
            &[],
            &signed_record.record.user_name,
            Some(passphrase),
        )
        .await?;
        Ok(resp.user)
    } else {
        Ok(summary_from_signed(
            &signed_record.record,
            &signed_record.signature,
            HomedUserState::Inactive,
        ))
    }
}

/// Public wrapper for local LUKS2 `homed` user activation (used by integration tests).
pub async fn activate_homed_user_local(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    user_name: &str,
    passphrase_opt: Option<&[u8]>,
) -> Result<HomedActivateResp, Error> {
    activate_homed_user_core(vfs, dm_reg, state, None, &[], user_name, passphrase_opt).await
}

/// Public wrapper for local LUKS2 `homed` activation propagated into extra cloned namespaces.
pub async fn activate_homed_user_in_namespaces(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    extra_nss: &[Rc<RefCell<MountNamespace>>],
    user_name: &str,
    passphrase_opt: Option<&[u8]>,
) -> Result<HomedActivateResp, Error> {
    activate_homed_user_core(vfs, dm_reg, state, None, extra_nss, user_name, passphrase_opt).await
}

/// Core atomic activation helper shared by `HOMED_IOC_ACTIVATE`, `CREATE { activate: true }`, and
/// `IMPORT { activate: true }`.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn activate_homed_user_core(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    cloud_store: Option<Rc<crate::cowfs_bridge::JsCowfsStore>>,
    extra_nss: &[Rc<RefCell<MountNamespace>>],
    user_name: &str,
    passphrase_opt: Option<&[u8]>,
) -> Result<HomedActivateResp, Error> {
    let snapshot: Vec<Rc<RefCell<MountNamespace>>> = extra_nss.to_vec();
    let (resp, _affected) = activate_homed_user_dynamic(
        vfs,
        dm_reg,
        state,
        cloud_store,
        || snapshot.clone(),
        user_name,
        passphrase_opt,
    )
    .await?;
    Ok(resp)
}

type SharedNsList = Vec<Rc<RefCell<MountNamespace>>>;

/// Core activation helper (`R3-H7`) that collects live session namespaces STRICTLY AFTER async
/// KDF unlock, `CowFs::open`, and `~/.identity` verification (never snapshotting before awaits!),
/// mounts on `sys_ns` and every live session namespace that does not already carry the backing,
/// and returns `(resp, affected_extra_nss)`.
#[allow(clippy::too_many_arguments)]
async fn activate_homed_user_dynamic(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    cloud_store: Option<Rc<crate::cowfs_bridge::JsCowfsStore>>,
    collect_extra_nss: impl Fn() -> SharedNsList,
    user_name: &str,
    passphrase_opt: Option<&[u8]>,
) -> Result<(HomedActivateResp, SharedNsList), Error> {
    if !valid_homed_username(user_name) {
        return Err(Error::because(Errno::EINVAL, "invalid or reserved username"));
    }
    if state.borrow().pending_mapper_cleanup.contains_key(user_name) {
        return Err(Error::because(
            Errno::EBUSY,
            format!("homed user '{user_name}' has a pending dm-crypt mapper cleanup; retry deactivate first"),
        ));
    }
    if state.borrow().registry.get_by_name(user_name).is_some() {
        return Err(Error::because(
            Errno::EEXIST,
            format!("homed user '{user_name}' is already active"),
        ));
    }

    let (static_passwd, static_group) = read_static_etc_tables(vfs).await?;
    let signers = state.borrow().signers.clone();

    // Check if this is a local LUKS2 `<user>.home` image or a known `cowfs_cloud` `home:<user>`.
    let image_path = canonical_home_image_path(user_name);
    reject_symlink_chain(vfs, &image_path, true)
        .await
        .map_err(Error::from)?;
    let has_local_image = vfs
        .statat(INIT, StartAnchor::Root, &image_path, false)
        .await
        .is_ok_and(|st| st.kind() == S_IFREG);

    let cloud_token = if !has_local_image {
        let mem = state
            .borrow()
            .cloud_public_records
            .get(user_name)
            .cloned();
        match mem {
            Some(tok) => Some(tok),
            None => {
                let loaded = load_cloud_public_record(vfs, &signers, user_name).await?;
                if let Some(ref tok) = loaded {
                    state
                        .borrow_mut()
                        .cloud_public_records
                        .insert(user_name.to_string(), tok.clone());
                }
                loaded
            }
        }
    } else {
        None
    };

    if has_local_image {
        let Some(raw_pw) = passphrase_opt else {
            return Err(Error::because(
                Errno::EACCES,
                "passphrase required to activate LUKS2 homed user",
            ));
        };
        let passphrase = Zeroizing::new(raw_pw.to_vec());
        let backing_file = open_file_ref_root(vfs, &image_path, abi::O_RDWR)
            .await
            .map_err(Error::from)?;
        let file_meta = match backing_file.metadata().await {
            Ok(m) => m,
            Err(e) => {
                let _ = backing_file.close().await;
                return Err(Error::from(e));
            }
        };
        if file_meta.file_type != abi::fs::FileType::File {
            let _ = backing_file.close().await;
            return Err(Error::because(Errno::EINVAL, "home image must be regular file"));
        }

        // Step 1 & 2: Read LUKS2 token and verify ML-DSA-87 signature BEFORE unlocking!
        let tokens = match read_luks2_tokens_from_file(&backing_file).await {
            Ok(t) => t,
            Err(e) => {
                let _ = backing_file.close().await;
                return Err(e);
            }
        };
        let token = match decode_homed_luks_token(&tokens) {
            Ok(t) => t,
            Err(e) => {
                let _ = backing_file.close().await;
                return Err(e.into());
            }
        };
        if token.record.user_name != user_name {
            let _ = backing_file.close().await;
            return Err(HomedError::IdentityMismatch(format!(
                "token user_name '{}' does not match '{user_name}'",
                token.record.user_name
            ))
            .into());
        }
        if let Err(e) = verify_signed_homed_record(&token, &signers, false) {
            let _ = backing_file.close().await;
            return Err(e.into());
        }

        // Step 3: Check range, reserved names, and collisions against static + active registry.
        let collision_res = state
            .borrow()
            .registry
            .check_no_collisions(&token.record, &static_passwd, &static_group);
        if let Err(e) = collision_res {
            let _ = backing_file.close().await;
            return Err(e.into());
        }

        let expected_uuid = match &token.record.storage {
            HomedStorage::Luks2 { luks_uuid, .. } => luks_uuid.clone(),
            HomedStorage::CowfsCloud { .. } => {
                let _ = backing_file.close().await;
                return Err(HomedError::IdentityMismatch(
                    "LUKS2 home image token declares cowfs_cloud storage".into(),
                )
                .into());
            }
        };

        // Step 4: Authenticate and unlock LUKS2 container into `/dev/mapper/home-<user>`.
        let unlocked =
            match crate::linux_boot::stream_open_luks2(&backing_file, file_meta.size, &passphrase)
                .await
            {
                Ok(u) => u,
                Err(e) => {
                    let _ = backing_file.close().await;
                    return Err(Error::because(e, "LUKS2 unlock failed"));
                }
            };
        if unlocked.info.uuid != expected_uuid {
            let _ = backing_file.close().await;
            return Err(HomedError::IdentityMismatch(format!(
                "LUKS2 UUID '{}' does not match signed token '{}'",
                unlocked.info.uuid, expected_uuid
            ))
            .into());
        }
        let unlocked_slot_id = unlocked.keyslot_id.clone();
        let unlocked_uuid = unlocked.info.uuid.clone();

        let mapper_name = mapper_name_for_user(user_name);
        if let Err(e) = dm_reg
            .create_mapping_from_unlocked(
                &Cred::root(),
                backing_file.clone(),
                mapper_name.clone(),
                image_path.clone(),
                unlocked,
                false,
            )
            .await
        {
            let _ = backing_file.close().await;
            return Err(Error::from(e));
        }

        let mut mounted_in: Vec<(Rc<RefCell<MountNamespace>>, MountId)> = Vec::new();
        let mut backing_opt: Option<Rc<MountBacking>> = None;
        let mut rollback_backing: Option<Rc<MountBacking>> = None;
        let mut opened_fs: Option<Rc<DmCowFs>> = None;
        let mut dm_guard_opt: Option<DmMountGuard> = None;
        let mut registered = false;

        let activate_inner: Result<(HomedActivateResp, SharedNsList), Error> = async {
            let (dm_dev, dm_guard) = dm_reg
                .acquire_mount(&mapper_name, true)
                .map_err(Error::from)?;
            dm_guard_opt = Some(dm_guard);
            let block_backing = Rc::new(DmCryptBlockBacking(dm_dev));
            let store = Rc::new(
                open_block_store(Rc::clone(&block_backing))
                    .await
                    .map_err(Error::from)?,
            );
            let cfg = CowFsConfig::local_browser(Rc::new(crate::cowfs_bridge::now_timespec))
                .with_arena(ArenaConfig::fixed_32mib());
            let vol_id = store.volume_id();
            let cowfs = Rc::new(
                CowFs::open(
                    Rc::clone(&store),
                    store,
                    vol_id,
                    CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                    cfg,
                )
                .await
                .map_err(Error::from)?,
            );
            opened_fs = Some(Rc::clone(&cowfs));

            // Step 5 (H2): Read & fully verify `~/.identity` (`0600 root:root`, no symlink,
            // ML-DSA-87 signature, anti-rollback/transplant, Argon2id passphrase) directly via the
            // open `CowFs` handle STRICTLY BEFORE mounting `/home/<user>` into ANY VFS namespace!
            let identity =
                verify_identity_in_fs(&*cowfs, &signers, &token, Some(&passphrase)).await?;
            // `R3-H2` + `R4-H4`: best-effort prune any stale superseded keyslots recorded for
            // `(user_name, unlocked_uuid)` after an earlier interrupted Phase 3 password rotation,
            // strictly passing the live `unlocked_slot_id` so the active slot is NEVER killed.
            prune_pending_stale_keyslots(
                vfs,
                state,
                &backing_file,
                user_name,
                &unlocked_uuid,
                &unlocked_slot_id,
            )
            .await;

            // Step 6: Verify `/home` and `/home/<user>` via lstat / O_NOFOLLOW (no symlinks!).
            let mp = prepare_home_mountpoint(vfs, user_name).await?;

            // Step 7: Mount verified RW `cowfs` (`nosuid,nodev`) onto `sys_ns` and propagate to
            // all live cloned session namespaces (`H1` + `R3-H7`), collecting live namespaces
            // AFTER async KDF/verify/mount so concurrent `session_begin_core` calls are never missed!
            let sys_ns = vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let dm_guard_moved = dm_guard_opt.take().expect("guard");
            let backing = Rc::new(
                MountBacking::new(Rc::clone(&cowfs) as Rc<dyn Filesystem>, FsType::Cowfs)
                    .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(
                        &cowfs,
                    ))))
                    .with_on_release(move || drop(dm_guard_moved)),
            );
            backing_opt = Some(Rc::clone(&backing));
            rollback_backing = Some(Rc::clone(&backing));
            let src_label = format!("/dev/mapper/{mapper_name}");
            let mflags = MountFlags {
                nosuid: true,
                nodev: true,
                ..MountFlags::default()
            };
            let locked_flags = abi::mount_flags::MS_NOSUID | abi::mount_flags::MS_NODEV;
            let mnt_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&backing),
                    None,
                    &src_label,
                    &mp,
                    mflags,
                    locked_flags,
                    None,
                )
                .await
                .map_err(Error::from)?;
            mounted_in.push((Rc::clone(&sys_ns), mnt_id));
            let live_extra_nss = collect_extra_nss();
            for sns in &live_extra_nss {
                if Rc::ptr_eq(sns, &sys_ns) {
                    continue;
                }
                let already_present = sns
                    .borrow()
                    .mounts()
                    .values()
                    .any(|m| Rc::ptr_eq(&m.slot.backing, &backing));
                if already_present {
                    continue;
                }
                let sid = vfs
                    .mount_on_namespace(
                        sns,
                        &root_cred,
                        Rc::clone(&backing),
                        None,
                        &src_label,
                        &mp,
                        mflags,
                        locked_flags,
                        None,
                    )
                    .await
                    .map_err(Error::from)?;
                mounted_in.push((Rc::clone(sns), sid));
            }

            let summary =
                summary_from_signed(&identity.record, &identity.signature, HomedUserState::Active);

            // Step 8: Register in `HomedRegistry`.
            {
                let mut st = state.borrow_mut();
                st.registry
                    .register_active(identity, &static_passwd, &static_group, &mp)?;
                registered = true;
            }

            // Step 9: Atomically project `/run/systemd/userdb/{passwd,group}` (`0755`/`0644`).
            let reg_clone = state.borrow().registry.clone();
            sync_userdb_projection(vfs, &reg_clone).await?;

            let active_mnt = ActiveHomedMount {
                mount_point: mp.clone(),
                mount_id: mnt_id,
                source_label: src_label.clone(),
                mflags,
                locked_flags,
                backing: backing_opt.take().expect("backing"),
                mapper_name: Some(mapper_name.clone()),
                fs: ActiveHomedFs::Luks2 {
                    fs: opened_fs.take().expect("opened"),
                    backing: block_backing,
                },
            };
            let backing_for_catchup = Rc::clone(&active_mnt.backing);
            {
                let mut st = state.borrow_mut();
                st.active_mounts.insert(user_name.to_string(), active_mnt);
                st.mount_gen = st.mount_gen.wrapping_add(1);
            }
            // `R3-H7` + `R4-M13`: Catch up any session namespace that registered across
            // `sync_userdb_projection`, propagating mount errors cleanly (triggering full atomic
            // rollback instead of silently discarding via `.is_ok()`!).
            let mut affected_nss = live_extra_nss;
            for sns in collect_extra_nss() {
                if Rc::ptr_eq(&sns, &sys_ns) {
                    continue;
                }
                let already = sns
                    .borrow()
                    .mounts()
                    .values()
                    .any(|m| Rc::ptr_eq(&m.slot.backing, &backing_for_catchup));
                if !already {
                    let sid = vfs
                        .mount_on_namespace(
                            &sns,
                            &root_cred,
                            Rc::clone(&backing_for_catchup),
                            None,
                            &src_label,
                            &mp,
                            mflags,
                            locked_flags,
                            None,
                        )
                        .await
                        .map_err(Error::from)?;
                    mounted_in.push((Rc::clone(&sns), sid));
                    if !affected_nss.iter().any(|existing| Rc::ptr_eq(existing, &sns)) {
                        affected_nss.push(sns);
                    }
                }
            }
            Ok((
                HomedActivateResp {
                    user: summary,
                    mount_point: mp,
                    mapper_name: Some(mapper_name.clone()),
                },
                affected_nss,
            ))
        }
        .await;

        let _ = backing_file.close().await;
        match activate_inner {
            Ok((resp, affected_nss)) => Ok((resp, affected_nss)),
            Err(err) => {
                // Full atomic rollback on ANY failure (`R5-H5`): detach mounts sharing `backing`
                // across EVERY live namespace (`sys_ns`, `collect_extra_nss()`, and `mounted_in`)
                // BEFORE `close_clean()` and `remove_mapping()`, and record any cleanup errors!
                let mut rollback_errs: Vec<String> = Vec::new();
                let removed_active = {
                    let mut st = state.borrow_mut();
                    let removed = st.active_mounts.remove(user_name);
                    if removed.is_some() {
                        st.mount_gen = st.mount_gen.wrapping_add(1);
                    }
                    removed
                };
                if registered {
                    state.borrow_mut().registry.unregister(user_name);
                    let reg_clone = state.borrow().registry.clone();
                    if let Err(ue) = sync_userdb_projection(vfs, &reg_clone).await {
                        rollback_errs.push(format!("sync_userdb_projection: {ue}"));
                    }
                }
                let mut all_nss: Vec<Rc<RefCell<MountNamespace>>> = Vec::new();
                let sys_ns = vfs.system_namespace();
                all_nss.push(Rc::clone(&sys_ns));
                for sns in collect_extra_nss() {
                    if !all_nss.iter().any(|existing| Rc::ptr_eq(existing, &sns)) {
                        all_nss.push(sns);
                    }
                }
                for (ns, _) in &mounted_in {
                    if !all_nss.iter().any(|existing| Rc::ptr_eq(existing, ns)) {
                        all_nss.push(Rc::clone(ns));
                    }
                }
                if let Some(ref rb_backing) = rollback_backing {
                    for ns in &all_nss {
                        let matching_ids: Vec<MountId> = ns
                            .borrow()
                            .mounts()
                            .iter()
                            .filter_map(|(&id, m)| {
                                Rc::ptr_eq(&m.slot.backing, rb_backing).then_some(id)
                            })
                            .collect();
                        for mid in matching_ids.into_iter().rev() {
                            if let Err(de) = ns.borrow_mut().detach_subtree(mid)
                                && de != Errno::EINVAL
                                && de != Errno::ENOENT
                            {
                                rollback_errs.push(format!("detach mount {}: {de:?}", mid.0));
                            }
                        }
                    }
                }
                for (ns, mid) in mounted_in.into_iter().rev() {
                    if let Err(de) = ns.borrow_mut().detach_subtree(mid)
                        && de != Errno::EINVAL
                        && de != Errno::ENOENT
                    {
                        rollback_errs.push(format!("detach mount {}: {de:?}", mid.0));
                    }
                }
                drop(rollback_backing);
                drop(backing_opt);
                if let Some(active_mnt) = removed_active {
                    if let Err(ce) = active_mnt.fs.close_clean().await {
                        rollback_errs.push(format!("close_clean: {ce:?}"));
                    }
                    drop(active_mnt);
                } else if let Some(fs) = opened_fs
                    && let Err(ce) = fs.close_clean().await
                {
                    rollback_errs.push(format!("close_clean: {ce:?}"));
                }
                drop(dm_guard_opt);
                if let Err(rm_e) = dm_reg.remove_mapping(&Cred::root(), &mapper_name).await
                    && rm_e != Errno::ENOENT
                {
                    rollback_errs.push(format!("remove_mapping({mapper_name}): {rm_e:?}"));
                }
                if rollback_errs.is_empty() {
                    Err(err)
                } else {
                    let errno = err.errno;
                    Err(Error::because(
                        errno,
                        format!("{err}; rollback cleanup errors: {}", rollback_errs.join("; ")),
                    ))
                }
            }
        }
    } else if let Some(token) = cloud_token {
        // Cloud ZK `os-cowfs` (`home:<user>`) backend activation.
        let Some(store) = cloud_store else {
            return Err(Error::because(
                Errno::ENODEV,
                "cloud os-cowfs store unavailable for home:<user>",
            ));
        };
        verify_signed_homed_record(&token, &signers, false)?;
        state
            .borrow()
            .registry
            .check_no_collisions(&token.record, &static_passwd, &static_group)?;
        let vol_name = match &token.record.storage {
            HomedStorage::CowfsCloud { volume_id, .. } => volume_id.clone(),
            HomedStorage::Luks2 { .. } => {
                return Err(Error::because(
                    Errno::ENOENT,
                    format!("{image_path} not found"),
                ));
            }
        };
        let cfg = CowFsConfig::local_browser(Rc::new(crate::cowfs_bridge::now_timespec))
            .with_arena(ArenaConfig::fixed_32mib());
        let fs = Rc::new(
            CowFs::open(
                Rc::clone(&store),
                store,
                VolumeId(vol_name.clone()),
                CowFsOpenMode::ReadWrite(WriterMode::ForkOnBusy),
                cfg,
            )
            .await
            .map_err(Error::from)?,
        );
        let mut mounted_in: Vec<(Rc<RefCell<MountNamespace>>, MountId)> = Vec::new();
        let mut rollback_backing: Option<Rc<MountBacking>> = None;
        let mut registered = false;
        let mut inserted_active = false;

        let res: Result<(HomedActivateResp, SharedNsList), Error> = async {
            // H2: Verify `~/.identity` directly on `CowFs` BEFORE mounting into any namespace!
            let pw_zero = passphrase_opt.map(|p| Zeroizing::new(p.to_vec()));
            let identity = verify_identity_in_fs(
                &*fs,
                &signers,
                &token,
                pw_zero.as_deref().map(Vec::as_slice),
            )
            .await?;

            let mp = prepare_home_mountpoint(vfs, user_name).await?;
            let sys_ns = vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let backing = Rc::new(
                MountBacking::new(Rc::clone(&fs) as Rc<dyn Filesystem>, FsType::Cowfs)
                    .with_volume_device(Rc::new(CowFsVolumeDevice::from_mounted(Rc::clone(&fs)))),
            );
            rollback_backing = Some(Rc::clone(&backing));
            let src_label = format!("cowfs:{vol_name}");
            let mflags = MountFlags {
                nosuid: true,
                nodev: true,
                ..MountFlags::default()
            };
            let locked_flags = abi::mount_flags::MS_NOSUID | abi::mount_flags::MS_NODEV;
            let mnt_id = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&backing),
                    None,
                    &src_label,
                    &mp,
                    mflags,
                    locked_flags,
                    None,
                )
                .await
                .map_err(Error::from)?;
            mounted_in.push((Rc::clone(&sys_ns), mnt_id));
            let mut live_extra_nss = collect_extra_nss();
            for sns in &live_extra_nss {
                if Rc::ptr_eq(sns, &sys_ns) {
                    continue;
                }
                let already = sns
                    .borrow()
                    .mounts()
                    .values()
                    .any(|m| Rc::ptr_eq(&m.slot.backing, &backing));
                if already {
                    continue;
                }
                let sid = vfs
                    .mount_on_namespace(
                        sns,
                        &root_cred,
                        Rc::clone(&backing),
                        None,
                        &src_label,
                        &mp,
                        mflags,
                        locked_flags,
                        None,
                    )
                    .await
                    .map_err(Error::from)?;
                mounted_in.push((Rc::clone(sns), sid));
            }

            let summary =
                summary_from_signed(&identity.record, &identity.signature, HomedUserState::Active);
            state.borrow_mut().registry.register_active(
                identity,
                &static_passwd,
                &static_group,
                &mp,
            )?;
            registered = true;
            let reg_clone = state.borrow().registry.clone();
            sync_userdb_projection(vfs, &reg_clone).await?;
            {
                let mut st = state.borrow_mut();
                st.active_mounts.insert(
                    user_name.to_string(),
                    ActiveHomedMount {
                        mount_point: mp.clone(),
                        mount_id: mnt_id,
                        source_label: src_label.clone(),
                        mflags,
                        locked_flags,
                        backing: Rc::clone(&backing),
                        mapper_name: None,
                        fs: ActiveHomedFs::Cloud { fs: Rc::clone(&fs) },
                    },
                );
                st.mount_gen = st.mount_gen.wrapping_add(1);
                inserted_active = true;
            }
            for sns in collect_extra_nss() {
                if Rc::ptr_eq(&sns, &sys_ns) {
                    continue;
                }
                let already = sns
                    .borrow()
                    .mounts()
                    .values()
                    .any(|m| Rc::ptr_eq(&m.slot.backing, &backing));
                if !already {
                    let sid = vfs
                        .mount_on_namespace(
                            &sns,
                            &root_cred,
                            Rc::clone(&backing),
                            None,
                            &src_label,
                            &mp,
                            mflags,
                            locked_flags,
                            None,
                        )
                        .await
                        .map_err(Error::from)?;
                    mounted_in.push((Rc::clone(&sns), sid));
                    if !live_extra_nss.iter().any(|e| Rc::ptr_eq(e, &sns)) {
                        live_extra_nss.push(sns);
                    }
                }
            }
            Ok((
                HomedActivateResp {
                    user: summary,
                    mount_point: mp,
                    mapper_name: None,
                },
                live_extra_nss,
            ))
        }
        .await;
        if let Err(err) = res {
            let mut rollback_errs: Vec<String> = Vec::new();
            let removed_active = if inserted_active {
                let mut st = state.borrow_mut();
                let removed = st.active_mounts.remove(user_name);
                st.mount_gen = st.mount_gen.wrapping_add(1);
                removed
            } else {
                None
            };
            if registered {
                state.borrow_mut().registry.unregister(user_name);
                let reg_clone = state.borrow().registry.clone();
                if let Err(ue) = sync_userdb_projection(vfs, &reg_clone).await {
                    rollback_errs.push(format!("sync_userdb_projection: {ue}"));
                }
            }
            // `R5-H5`: Detach mounts sharing `backing` across EVERY live namespace (`sys_ns`,
            // `collect_extra_nss()`, and `mounted_in`) BEFORE `fs.close_clean()`!
            let mut all_nss: Vec<Rc<RefCell<MountNamespace>>> = Vec::new();
            let sys_ns = vfs.system_namespace();
            all_nss.push(Rc::clone(&sys_ns));
            for sns in collect_extra_nss() {
                if !all_nss.iter().any(|existing| Rc::ptr_eq(existing, &sns)) {
                    all_nss.push(sns);
                }
            }
            for (ns, _) in &mounted_in {
                if !all_nss.iter().any(|existing| Rc::ptr_eq(existing, ns)) {
                    all_nss.push(Rc::clone(ns));
                }
            }
            if let Some(ref rb_backing) = rollback_backing {
                for ns in &all_nss {
                    let matching_ids: Vec<MountId> = ns
                        .borrow()
                        .mounts()
                        .iter()
                        .filter_map(|(&id, m)| {
                            Rc::ptr_eq(&m.slot.backing, rb_backing).then_some(id)
                        })
                        .collect();
                    for mid in matching_ids.into_iter().rev() {
                        if let Err(de) = ns.borrow_mut().detach_subtree(mid)
                            && de != Errno::EINVAL
                            && de != Errno::ENOENT
                        {
                            rollback_errs.push(format!("detach mount {}: {de:?}", mid.0));
                        }
                    }
                }
            }
            for (ns, mid) in mounted_in.into_iter().rev() {
                if let Err(de) = ns.borrow_mut().detach_subtree(mid)
                    && de != Errno::EINVAL
                    && de != Errno::ENOENT
                {
                    rollback_errs.push(format!("detach mount {}: {de:?}", mid.0));
                }
            }
            drop(removed_active);
            drop(rollback_backing);
            if let Err(ce) = fs.close_clean().await {
                rollback_errs.push(format!("close_clean: {ce:?}"));
            }
            if rollback_errs.is_empty() {
                return Err(err);
            }
            let errno = err.errno;
            return Err(Error::because(
                errno,
                format!("{err}; rollback cleanup errors: {}", rollback_errs.join("; ")),
            ));
        }
        res
    } else {
        Err(Error::because(
            Errno::ENOENT,
            format!("no homed home found for '{user_name}'"),
        ))
    }
}

/// Core deactivation helper verifying no live processes or open file descriptors remain (`EBUSY`)
/// across `system_namespace` and ALL active cloned session namespaces (`H1`), committing the
/// `CowFs` transaction group before unmount, and removing the dm-crypt mapper.
pub async fn deactivate_homed_user_core(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    user_name: &str,
    has_live_procs_for_uid: bool,
) -> Result<(u32, HomedDeactivateResp), Error> {
    deactivate_homed_user_with_namespaces(
        vfs,
        dm_reg,
        state,
        &[],
        user_name,
        has_live_procs_for_uid,
    )
    .await
}

/// Core deactivation helper with explicit propagation & `EBUSY` checks across extra cloned namespaces.
pub async fn deactivate_homed_user_with_namespaces(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    extra_nss: &[Rc<RefCell<MountNamespace>>],
    user_name: &str,
    has_live_procs_for_uid: bool,
) -> Result<(u32, HomedDeactivateResp), Error> {
    let snapshot: Vec<Rc<RefCell<MountNamespace>>> = extra_nss.to_vec();
    let mut effects = DeactivateSideEffects::default();
    let (uid, resp) = deactivate_homed_user_dynamic(
        vfs,
        dm_reg,
        state,
        || snapshot.clone(),
        |_| has_live_procs_for_uid,
        user_name,
        &mut effects,
    )
    .await?;
    Ok((uid, resp))
}

#[derive(Default)]
struct DeactivateSideEffects {
    unmounted_uid: Option<u32>,
    unmounted_nss: Vec<Rc<RefCell<MountNamespace>>>,
    unregistered_uid: Option<u32>,
}

/// Core deactivation helper (`R2-H6` + `R3-H8`) that re-collects live session namespaces and
/// re-checks live UID processes STRICTLY AFTER `active_mnt.fs.commit().await`, runs `close_clean`
/// and `dm_reg.remove_mapping` BEFORE unregistering from `registry` (retaining trackable state in
/// `pending_mapper_cleanup` on `EBUSY` mapper failure so deactivation can be retried), and records
/// every live side-effect into `effects` so callers ALWAYS notify namespaces, revoke sudo
/// timestamps, and refresh local account caches whenever unmount or unregister occurred.
async fn deactivate_homed_user_dynamic(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    collect_extra_nss: impl Fn() -> Vec<Rc<RefCell<MountNamespace>>>,
    has_live_procs_for_uid: impl Fn(u32) -> bool,
    user_name: &str,
    effects: &mut DeactivateSideEffects,
) -> Result<(u32, HomedDeactivateResp), Error> {
    if !valid_homed_username(user_name) {
        return Err(Error::because(Errno::EINVAL, "invalid username"));
    }
    let uid = state
        .borrow()
        .registry
        .get_by_name(user_name)
        .map(|u| u.record().uid)
        .ok_or_else(|| {
            Error::because(Errno::ENOENT, format!("homed user '{user_name}' is not active"))
        })?;
    if has_live_procs_for_uid(uid) {
        return Err(Error::because(
            Errno::EBUSY,
            format!("processes owned by uid {uid} are still running"),
        ));
    }

    // `R3-H8` + `R4-M14`: Retry branches when a prior deactivation already unmounted `/home/<user>`
    // cleanly, but failed at `close_clean`, `dm_reg.remove_mapping`, or `sync_userdb_projection`.
    let pending_close = state
        .borrow_mut()
        .pending_close_cleanup
        .remove(user_name);
    if let Some(active_mnt) = pending_close {
        if let Err(e) = active_mnt.fs.close_clean().await {
            state
                .borrow_mut()
                .pending_close_cleanup
                .insert(user_name.to_string(), active_mnt);
            return Err(Error::from(e));
        }
        let mapper_name = active_mnt.mapper_name.clone();
        drop(active_mnt);
        if let Some(mname) = mapper_name {
            match dm_reg.remove_mapping(&Cred::root(), &mname).await {
                Ok(()) | Err(Errno::ENOENT) => {}
                Err(e) => {
                    state
                        .borrow_mut()
                        .pending_mapper_cleanup
                        .insert(user_name.to_string(), mname);
                    return Err(Error::from(e));
                }
            }
        }
        let mut next_reg = state.borrow().registry.clone();
        next_reg.unregister(user_name);
        if let Err(e) = sync_userdb_projection(vfs, &next_reg).await {
            state
                .borrow_mut()
                .pending_userdb_unregister
                .insert(user_name.to_string());
            effects.unmounted_uid = Some(uid);
            return Err(e);
        }
        {
            let mut st = state.borrow_mut();
            st.pending_mapper_cleanup.remove(user_name);
            st.pending_userdb_unregister.remove(user_name);
            st.registry.unregister(user_name);
        }
        effects.unregistered_uid = Some(uid);
        return Ok((
            uid,
            HomedDeactivateResp {
                user_name: user_name.to_string(),
                deactivated: true,
            },
        ));
    }

    let pending_mapper = state
        .borrow()
        .pending_mapper_cleanup
        .get(user_name)
        .cloned();
    if let Some(mname) = pending_mapper {
        match dm_reg.remove_mapping(&Cred::root(), &mname).await {
            Ok(()) | Err(Errno::ENOENT) => {
                state.borrow_mut().pending_mapper_cleanup.remove(user_name);
                // `R4-M14`: Publish updated userdb projection BEFORE unregistering from `registry`
                // so a userdb error never leaves stale userdb with retry failing `ENOENT`.
                let mut next_reg = state.borrow().registry.clone();
                next_reg.unregister(user_name);
                if let Err(e) = sync_userdb_projection(vfs, &next_reg).await {
                    state
                        .borrow_mut()
                        .pending_userdb_unregister
                        .insert(user_name.to_string());
                    effects.unmounted_uid = Some(uid);
                    return Err(e);
                }
                {
                    let mut st = state.borrow_mut();
                    st.pending_userdb_unregister.remove(user_name);
                    st.registry.unregister(user_name);
                }
                effects.unregistered_uid = Some(uid);
                return Ok((
                    uid,
                    HomedDeactivateResp {
                        user_name: user_name.to_string(),
                        deactivated: true,
                    },
                ));
            }
            Err(e) => return Err(Error::from(e)),
        }
    }

    if state.borrow().pending_userdb_unregister.contains(user_name) {
        let mut next_reg = state.borrow().registry.clone();
        next_reg.unregister(user_name);
        if let Err(e) = sync_userdb_projection(vfs, &next_reg).await {
            effects.unmounted_uid = Some(uid);
            return Err(e);
        }
        {
            let mut st = state.borrow_mut();
            st.pending_userdb_unregister.remove(user_name);
            st.registry.unregister(user_name);
        }
        effects.unregistered_uid = Some(uid);
        return Ok((
            uid,
            HomedDeactivateResp {
                user_name: user_name.to_string(),
                deactivated: true,
            },
        ));
    }

    let active_mnt = state
        .borrow_mut()
        .active_mounts
        .remove(user_name)
        .ok_or_else(|| Error::because(Errno::ENOENT, "missing active homed mount"))?;

    // Commit transaction group before attempting unmount so storage is crash-consistent.
    if let Err(e) = active_mnt.fs.commit().await {
        state
            .borrow_mut()
            .active_mounts
            .insert(user_name.to_string(), active_mnt);
        return Err(Error::from(e));
    }

    // Re-verify live processes AND re-collect every active session namespace AFTER awaiting
    // `commit()` — zero `.await` points exist between here and completing `unmount_ordinary`
    // across every namespace, eliminating concurrent `session_begin` clone races (`R2-H6`).
    if has_live_procs_for_uid(uid) {
        state
            .borrow_mut()
            .active_mounts
            .insert(user_name.to_string(), active_mnt);
        return Err(Error::because(
            Errno::EBUSY,
            format!("processes owned by uid {uid} are still running"),
        ));
    }

    let extra_nss = collect_extra_nss();
    let sys_ns = vfs.system_namespace();
    let mut all_nss: Vec<Rc<RefCell<MountNamespace>>> = Vec::with_capacity(1 + extra_nss.len());
    all_nss.push(Rc::clone(&sys_ns));
    for ns in &extra_nss {
        if !Rc::ptr_eq(ns, &sys_ns) {
            all_nss.push(Rc::clone(ns));
        }
    }

    type UnmountTarget = (Rc<RefCell<MountNamespace>>, MountId, String, MountFlags, u64);
    let mut targets: Vec<UnmountTarget> = Vec::new();
    for ns in &all_nss {
        let ns_b = ns.borrow();
        let mut ids: Vec<(MountId, String, MountFlags, u64, bool)> = ns_b
            .mounts()
            .iter()
            .filter_map(|(&id, entry)| {
                if Rc::ptr_eq(&entry.slot.backing, &active_mnt.backing)
                    || (Rc::ptr_eq(ns, &sys_ns) && id == active_mnt.mount_id)
                {
                    let busy = id == ns_b.root_mount_id() || entry.slot.is_busy();
                    Some((
                        id,
                        entry.source.clone(),
                        entry.slot.effective_flags(),
                        entry.slot.locked_flags(),
                        busy,
                    ))
                } else {
                    None
                }
            })
            .collect();
        // Unmount newest stacked mount first within each namespace.
        ids.reverse();
        for (id, src, fl, lfl, busy) in ids {
            if busy {
                drop(ns_b);
                state
                    .borrow_mut()
                    .active_mounts
                    .insert(user_name.to_string(), active_mnt);
                return Err(Error::because(
                    Errno::EBUSY,
                    format!("cannot deactivate '{user_name}': home mount is busy"),
                ));
            }
            targets.push((Rc::clone(ns), id, src, fl, lfl));
        }
    }

    // Non-detached unmount across EVERY namespace, rolling back if any later namespace is busy
    // or if an untracked namespace still holds a reference to `active_mnt.backing`.
    let mut unmounted: Vec<(Rc<RefCell<MountNamespace>>, String, MountFlags, u64)> = Vec::new();
    let mut unmount_err: Option<Errno> = None;
    for (ns, mid, src, fl, lfl) in targets {
        let res = ns.borrow_mut().unmount_ordinary(mid);
        match res {
            Ok(_entry) => unmounted.push((ns, src, fl, lfl)),
            Err(e) => {
                unmount_err = Some(e);
                break;
            }
        }
    }
    if unmount_err.is_none() && Rc::strong_count(&active_mnt.backing) > 1 {
        unmount_err = Some(Errno::EBUSY);
    }
    if let Some(e) = unmount_err {
        let mut root_cred = Cred::root();
        root_cred.umask = 0;
        let mut restored_sys_id = active_mnt.mount_id;
        for (ns, src, fl, lfl) in unmounted.into_iter().rev() {
            if let Ok(new_id) = vfs
                .mount_on_namespace(
                    &ns,
                    &root_cred,
                    Rc::clone(&active_mnt.backing),
                    None,
                    &src,
                    &active_mnt.mount_point,
                    fl,
                    lfl,
                    None,
                )
                .await
                && Rc::ptr_eq(&ns, &sys_ns)
            {
                restored_sys_id = new_id;
            }
        }
        let mut restored = active_mnt;
        restored.mount_id = restored_sys_id;
        state
            .borrow_mut()
            .active_mounts
            .insert(user_name.to_string(), restored);
        return Err(Error::because(
            e,
            format!("cannot deactivate '{user_name}': home mount is busy"),
        ));
    }

    // All namespaces unmounted cleanly! Record live side-effects immediately and bump `mount_gen`
    // so callers ALWAYS notify namespaces, revoke sudo timestamps, and refresh account caches
    // even if a subsequent step (`close_clean`, `remove_mapping`, or `sync_userdb_projection`) fails!
    {
        let mut st = state.borrow_mut();
        st.mount_gen = st.mount_gen.wrapping_add(1);
    }
    effects.unmounted_uid = Some(uid);
    effects.unmounted_nss = extra_nss;

    // `R4-M14`: Check `close_clean()` STRICTLY BEFORE dropping `active_mnt`, removing the dm-crypt
    // mapper, or unregistering from `registry`! On failure, retain `active_mnt` (keeping
    // `DmMountGuard` alive) in `pending_close_cleanup` so deactivation can be retried cleanly.
    if let Err(e) = active_mnt.fs.close_clean().await {
        state
            .borrow_mut()
            .pending_close_cleanup
            .insert(user_name.to_string(), active_mnt);
        return Err(Error::from(e));
    }
    let mapper_name = active_mnt.mapper_name.clone();
    // Dropping `active_mnt` drops the final `Rc<MountBacking>`, releasing `DmMountGuard` cleanly.
    drop(active_mnt);
    let mapper_res = if let Some(ref mname) = mapper_name {
        match dm_reg.remove_mapping(&Cred::root(), mname).await {
            Ok(()) | Err(Errno::ENOENT) => Ok(()),
            Err(e) => Err(e),
        }
    } else {
        Ok(())
    };

    // `R3-H8`: Check `mapper_res` BEFORE unregistering from `registry`! On `EBUSY` (or any mapper
    // removal error), retain the user in `registry` AND `pending_mapper_cleanup` so the dm-crypt
    // mapping is NEVER stranded and `HOMED_IOC_DEACTIVATE` can be retried cleanly.
    if let Err(e) = mapper_res {
        if let Some(mname) = mapper_name {
            state
                .borrow_mut()
                .pending_mapper_cleanup
                .insert(user_name.to_string(), mname);
        }
        return Err(Error::from(e));
    }

    // `R4-M14`: Publish the updated userdb projection BEFORE unregistering from live `registry` so
    // a userdb projection failure never leaves stale `/run/systemd/userdb` with retry failing
    // `ENOENT`.
    let mut next_reg = state.borrow().registry.clone();
    next_reg.unregister(user_name);
    if let Err(e) = sync_userdb_projection(vfs, &next_reg).await {
        let mut st = state.borrow_mut();
        st.pending_mapper_cleanup.remove(user_name);
        st.pending_userdb_unregister.insert(user_name.to_string());
        return Err(e);
    }

    {
        let mut st = state.borrow_mut();
        st.pending_mapper_cleanup.remove(user_name);
        st.pending_userdb_unregister.remove(user_name);
        st.registry.unregister(user_name);
    }
    effects.unregistered_uid = Some(uid);

    Ok((
        uid,
        HomedDeactivateResp {
            user_name: user_name.to_string(),
            deactivated: true,
        },
    ))
}

/// Core signer enrollment helper: validates `HomedSignerKey`, enforces `volatile_mode` (`EROFS`)
/// and `MAX_HOMED_SIGNER_PINS` (`EFBIG`), writes `0600 root:root` to ESP
/// `/boot/homed-keys/<key_id>.json`, durably commits ESP when provided, and adds to the live
/// in-memory `TrustedHomedSignerStore` ONLY AFTER durable commit succeeds (`H4` + `M6`).
pub async fn enroll_homed_signer_core(
    vfs: &Vfs,
    state: &Rc<RefCell<HomedManagerState>>,
    signer: &HomedSignerKey,
) -> Result<HomedEnrollSignerResp, Error> {
    enroll_homed_signer_checked(vfs, state, signer, false, None).await
}

pub async fn enroll_homed_signer_volatile_checked(
    vfs: &Vfs,
    state: &Rc<RefCell<HomedManagerState>>,
    signer: &HomedSignerKey,
    volatile_mode: bool,
) -> Result<HomedEnrollSignerResp, Error> {
    enroll_homed_signer_checked(vfs, state, signer, volatile_mode, None).await
}

pub(crate) async fn enroll_homed_signer_checked(
    vfs: &Vfs,
    state: &Rc<RefCell<HomedManagerState>>,
    signer: &HomedSignerKey,
    volatile_mode: bool,
    esp_cowfs: Option<&Rc<cowfs::CowFs<crate::cowfs_bridge::JsCowfsStore, crate::cowfs_bridge::JsCowfsStore>>>,
) -> Result<HomedEnrollSignerResp, Error> {
    if volatile_mode {
        return Err(Error::because(
            Errno::EROFS,
            "refusing persistent homed signer enrollment under systemd.volatile=yes",
        ));
    }
    if esp_cowfs.is_some_and(|esp| esp.is_read_only()) {
        return Err(Error::because(
            Errno::EROFS,
            "/boot ESP is mounted read-only",
        ));
    }
    signer
        .validate()
        .map_err(|e| Error::because(Errno::EINVAL, e))?;
    if signer.revoked {
        return Err(Error::because(
            Errno::EINVAL,
            "cannot enroll a revoked homed signer key",
        ));
    }
    let pk = image::b64url_decode_exact(&signer.public_key_b64, HOMED_ML_DSA_87_PK_LEN)
        .map_err(|e| Error::because(Errno::EINVAL, e.to_string()))?;
    let key_id = image::key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &pk);
    if key_id != signer.key_id {
        return Err(Error::because(
            Errno::EINVAL,
            format!(
                "signer key_id '{}' does not match public key digest '{key_id}'",
                signer.key_id
            ),
        ));
    }
    // Pre-validate on a cloned store BEFORE touching ESP disk.
    let mut preview_signers = state.borrow().signers.clone();
    preview_signers.add_signer_key(signer)?;

    let bytes = serde_json::to_vec_pretty(signer)
        .map_err(|e| Error::because(Errno::EIO, e.to_string()))?;
    if bytes.len() > MAX_SIGNER_JSON_BYTES {
        return Err(Error::because(
            Errno::EFBIG,
            "encoded homed signer JSON exceeds maximum size",
        ));
    }
    let sha384 = image::digest(&bytes);

    ensure_dir_no_symlink(vfs, ESP_HOMED_KEYS_DIR, 0o755)
        .await
        .map_err(Error::from)?;
    let target_name = format!("{key_id}.json");
    let path = format!("{ESP_HOMED_KEYS_DIR}/{target_name}");

    // Enforce `MAX_HOMED_SIGNER_PINS` before writing a new signer file so next boot never hits `EFBIG`.
    let dir_fd = vfs
        .openat(
            INIT,
            StartAnchor::Root,
            ESP_HOMED_KEYS_DIR,
            abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW,
            0,
        )
        .await
        .map_err(Error::from)?;
    let dir_entries = vfs
        .readdir(INIT, StartAnchor::DirFd(dir_fd), ".")
        .await
        .map_err(Error::from);
    let _ = vfs.close(INIT, dir_fd).await;
    let dir_entries = dir_entries?;
    let mut existing_json_count = 0usize;
    let mut already_exists = false;
    for de in dir_entries {
        if de.name.starts_with('.') || !de.name.ends_with(".json") {
            continue;
        }
        existing_json_count += 1;
        if de.name == target_name {
            already_exists = true;
        }
    }
    if !already_exists && existing_json_count >= abi::boot::MAX_HOMED_SIGNER_PINS {
        return Err(Error::because(
            Errno::EFBIG,
            format!(
                "enrolled homed signers exceed limit ({})",
                abi::boot::MAX_HOMED_SIGNER_PINS
            ),
        ));
    }

    let prev_bytes = if already_exists {
        read_file_capped_nofollow(vfs, &path, MAX_SIGNER_JSON_BYTES)
            .await
            .ok()
            .map(|(b, _)| b)
    } else {
        None
    };

    write_file_atomic_root(vfs, &path, &bytes, 0o600, false)
        .await
        .map_err(Error::from)?;

    if let Some(esp) = esp_cowfs
        && let Err(e) = esp.commit_tx_group().await
    {
        if let Some(old) = prev_bytes {
            let _ = write_file_atomic_root(vfs, &path, &old, 0o600, false).await;
        } else {
            let _ = vfs.unlinkat(INIT, StartAnchor::Root, &path, false).await;
        }
        return Err(Error::from(e));
    }

    // Mutate in-memory trusted signers ONLY AFTER durable ESP commit succeeded!
    state.borrow_mut().signers = preview_signers;

    Ok(HomedEnrollSignerResp {
        key_id,
        path,
        sha384,
    })
}

/// Core crash-safe 3-phase passphrase rotation (`R2-B2`, `R2-H2`, `R2-H7`):
/// - Strictly admin-only (`caller_uid == 0`).
/// - Pre-validates old passphrase, ML-DSA-87 signature, monotonic revision, new Argon2id verifier,
///   and registry immutability BEFORE touching disk.
/// - Phase 1 (LUKS2): adds a fresh keyslot for `new_passphrase` while keeping the old keyslot
///   active (`os_luks2::add_passphrase_keyslot_with_limits` over bounded fsyncing header I/O).
/// - Phase 2: writes + durably commits `~/.identity` on `ActiveHomedMount.fs`.
///   On failure before commit completes, rolls back `~/.identity` and best-effort kills the added
///   keyslot. **Once Phase 2 succeeds with a live new keyslot, NEVER rolls back `~/.identity`!**
/// - Phase 3 (LUKS2): wipes the old keyslot and installs the updated `os.homed.record` token
///   (`keyslots: []`) atomically (`os_luks2::kill_keyslot_and_put_token` over bounded fsyncing I/O).
pub async fn passwd_homed_user_core(
    vfs: &Vfs,
    state: &Rc<RefCell<HomedManagerState>>,
    caller_uid: u32,
    req: HomedPasswdReq,
) -> Result<(u32, HomedPasswdResp), Error> {
    let mut committed_uid = None;
    passwd_homed_user_tracked(vfs, state, caller_uid, req, &mut committed_uid).await
}

async fn passwd_homed_user_tracked(
    vfs: &Vfs,
    state: &Rc<RefCell<HomedManagerState>>,
    caller_uid: u32,
    mut req: HomedPasswdReq,
    committed_uid: &mut Option<u32>,
) -> Result<(u32, HomedPasswdResp), Error> {
    let old_pw = Zeroizing::new(std::mem::take(&mut req.old_passphrase).into_bytes());
    let new_pw = Zeroizing::new(std::mem::take(&mut req.new_passphrase).into_bytes());
    // R2-H2: Scope `HOMED_IOC_PASSWD` strictly to `uid == 0` (matching all mutating homed ioctls).
    if caller_uid != 0 {
        return Err(Error::from(Errno::EPERM));
    }
    if !valid_homed_username(&req.user_name) || new_pw.is_empty() {
        return Err(Error::because(
            Errno::EINVAL,
            "invalid username or empty passphrase",
        ));
    }
    if req.signed_record.record.user_name != req.user_name {
        return Err(Error::because(
            Errno::EINVAL,
            "signed_record user_name disagrees with request user_name",
        ));
    }

    // 1. Check active user STRICTLY BEFORE running Argon2id!
    let (active_uid, existing_rev, storage, signers, active_fs) = {
        let st = state.borrow();
        let Some(u) = st.registry.get_by_name(&req.user_name) else {
            return Err(Error::because(
                Errno::ENOENT,
                format!(
                    "homed user '{}' must be active to rotate passphrase",
                    req.user_name
                ),
            ));
        };
        let active_uid = u.record().uid;
        let Some(mnt) = st.active_mounts.get(&req.user_name) else {
            return Err(Error::because(
                Errno::ENOENT,
                format!("missing active mount for homed user '{}'", req.user_name),
            ));
        };
        (
            active_uid,
            u.record().revision,
            u.record().storage.clone(),
            st.signers.clone(),
            mnt.fs.clone(),
        )
    };

    // 2. Verify old passphrase against active record via Argon2id PHC.
    let old_ok = state
        .borrow()
        .registry
        .authenticate_password(&req.user_name, &old_pw)
        .unwrap_or(false);
    if !old_ok {
        return Err(Error::because(Errno::EACCES, "incorrect old passphrase"));
    }

    // 3. Pre-validate signature, privileged hash, Argon2id bounds, monotonic revision, new password,
    //    and registry immutability on a clone BEFORE mutating ANY disk state!
    verify_signed_homed_record(&req.signed_record, &signers, true)?;
    if req.signed_record.record.revision <= existing_rev {
        return Err(HomedError::RollbackRejected {
            expected_min: existing_rev.saturating_add(1),
            actual: req.signed_record.record.revision,
        }
        .into());
    }
    let new_hashes = req
        .signed_record
        .privileged
        .as_ref()
        .map(|p| p.hashed_password.as_slice())
        .unwrap_or(&[]);
    if !verify_passphrase_any(&new_pw, new_hashes) {
        return Err(Error::because(
            Errno::EINVAL,
            "new passphrase does not match signed_record privileged verifier",
        ));
    }
    let mut preview = state.borrow().registry.clone();
    preview.update_active(req.signed_record.clone())?;
    let tok_val = encode_homed_luks_token(&req.signed_record)?;

    // Snapshot existing `~/.identity` bytes directly on `ActiveHomedMount.fs` before Phase 1.
    let old_id_bytes = active_fs.read_identity_raw().await?;

    // Phase 1 (LUKS2): Prepare the new keyslot strictly IN MEMORY, load any existing durable
    // pending rotation state (FAILING CLOSED on any non-`ENOENT` read/parse error), persist
    // `/var/lib/os/homed/<user>.pending-keyslots.json` (`candidate_pair: Some((old, new))` +
    // existing `stale_slots`) STRICTLY BEFORE `commit_fsynced()` writes a single byte to
    // `/home/<user>.home` (`R5-H10` + `R6-H6`)! If persisting fails, abort immediately with 0
    // bytes written to `.home`.
    let luks_phase1: Option<(FileRef, String, String, String, Vec<String>)> = match &storage {
        HomedStorage::Luks2 { luks_uuid, .. } => {
            let img = canonical_home_image_path(&req.user_name);
            reject_symlink_chain(vfs, &img, true)
                .await
                .map_err(Error::from)?;
            let disk_pending = load_pending_keyslots_state(vfs, &req.user_name).await?;
            let file = open_file_ref_root(vfs, &img, abi::O_RDWR)
                .await
                .map_err(Error::from)?;
            match prepare_luks2_passphrase_keyslot_on_file(
                &file,
                &old_pw,
                &new_pw,
                &KdfParams::default(),
            )
            .await
            {
                Ok((old_slot_id, new_slot_id, phase1_io)) => {
                    let mut prior_stale: Vec<String> = state
                        .borrow()
                        .pending_stale_keyslots
                        .get(&(req.user_name.clone(), luks_uuid.clone()))
                        .cloned()
                        .unwrap_or_default();
                    if let Some(disk) = disk_pending
                        && disk.luks_uuid == *luks_uuid
                    {
                        if let Some((a, b)) = disk.candidate_pair {
                            if old_slot_id == a && b != new_slot_id && !prior_stale.contains(&b) {
                                prior_stale.push(b);
                            } else if old_slot_id == b
                                && a != new_slot_id
                                && !prior_stale.contains(&a)
                            {
                                prior_stale.push(a);
                            }
                        }
                        for s in disk.stale_slots {
                            if s != old_slot_id && s != new_slot_id && !prior_stale.contains(&s) {
                                prior_stale.push(s);
                            }
                        }
                    }
                    prior_stale.retain(|s| s != &old_slot_id && s != &new_slot_id);
                    let pre_phase1 = PendingKeyslotRotationState {
                        luks_uuid: luks_uuid.clone(),
                        candidate_pair: Some((old_slot_id.clone(), new_slot_id.clone())),
                        stale_slots: prior_stale.clone(),
                    };
                    if let Err(persist_err) =
                        persist_pending_keyslots_state(vfs, &req.user_name, &pre_phase1).await
                    {
                        let _ = file.close().await;
                        return Err(Error::because(
                            persist_err,
                            format!(
                                "failed to durably record pending keyslot rotation state before LUKS2 commit: {persist_err:?}"
                            ),
                        ));
                    }
                    if let Err(commit_err) = phase1_io.commit_fsynced(&file).await {
                        // Leave `pre_phase1` durably on disk because `commit_fsynced` may have
                        // partially or fully written the new keyslot before failing!
                        let _ = file.close().await;
                        return Err(commit_err);
                    }
                    Some((file, luks_uuid.clone(), old_slot_id, new_slot_id, prior_stale))
                }
                Err(err) => {
                    let _ = file.close().await;
                    return Err(err);
                }
            }
        }
        HomedStorage::CowfsCloud { .. } => None,
    };

    // Phase 2: Write + durably commit `~/.identity` on `ActiveHomedMount.fs`.
    // `R4-B2` + `R5-H10`: On Phase 2 failure, restore `old_id_bytes` AND durably commit + sync it,
    // checking BOTH results! Kill `new_slot_id` ONLY when BOTH `write_identity_raw(&old_id_bytes)`
    // AND `active_fs.commit()` return `Ok(())`! If rollback fails (indeterminate Phase 2), retain
    // BOTH `old_slot_id` and `new_slot_id` AND keep `candidate_pair: Some((old, new))` durably on
    // disk so the next verified `ACTIVATE`/`PASSWD` prunes whichever slot did not match `~/.identity`!
    let phase2_res: Result<(), Error> = async {
        active_fs.write_identity(&req.signed_record).await?;
        active_fs.commit().await.map_err(Error::from)
    }
    .await;
    if let Err(err) = phase2_res {
        let rollback_ok = match active_fs.write_identity_raw(&old_id_bytes).await {
            Ok(()) => active_fs.commit().await.is_ok(),
            Err(_) => false,
        };
        if let Some((file, luks_uuid, _old_slot_id, new_slot_id, mut prior_stale)) = luks_phase1 {
            if rollback_ok {
                match kill_luks2_keyslot_and_put_token_on_file(&file, &new_slot_id, None, None)
                    .await
                {
                    Ok(()) => {
                        let resolved = PendingKeyslotRotationState {
                            luks_uuid,
                            candidate_pair: None,
                            stale_slots: prior_stale,
                        };
                        let _ = persist_pending_keyslots_state(vfs, &req.user_name, &resolved).await;
                    }
                    Err(e) if e.errno == Errno::ENOENT => {
                        let resolved = PendingKeyslotRotationState {
                            luks_uuid,
                            candidate_pair: None,
                            stale_slots: prior_stale,
                        };
                        let _ = persist_pending_keyslots_state(vfs, &req.user_name, &resolved).await;
                    }
                    Err(_) => {
                        if !prior_stale.contains(&new_slot_id) {
                            prior_stale.push(new_slot_id.clone());
                        }
                        {
                            let mut st = state.borrow_mut();
                            let entry = st
                                .pending_stale_keyslots
                                .entry((req.user_name.clone(), luks_uuid.clone()))
                                .or_default();
                            if !entry.contains(&new_slot_id) {
                                entry.push(new_slot_id);
                            }
                        }
                        let updated = PendingKeyslotRotationState {
                            luks_uuid,
                            candidate_pair: None,
                            stale_slots: prior_stale,
                        };
                        let _ = persist_pending_keyslots_state(vfs, &req.user_name, &updated).await;
                    }
                }
            }
            // When `!rollback_ok`, the pre-Phase-2 file with `candidate_pair: Some((old, new))`
            // remains durably on disk for post-reboot reconciliation!
            let _ = file.close().await;
        }
        return Err(err);
    }

    // Phase 2 succeeded durably with a live new keyslot (or cloud volume).
    // Commit in-memory registry and mark `committed_uid` IMMEDIATELY so callers ALWAYS revoke
    // `sudo_timestamps` and refresh local account caches even if Phase 3 or userdb projection
    // subsequently fails (`R2-B2` + `R2-H7`)!
    *committed_uid = Some(active_uid);
    let rev = req.signed_record.record.revision;
    state.borrow_mut().registry = preview;

    // Phase 3: Wipe old LUKS2 keyslot + write updated `os.homed` token (`keyslots: []`), OR
    // persist updated secret-free cloud metadata (`/var/lib/os/homed-cloud/<user>.record.json`).
    let phase3_res = match luks_phase1 {
        Some((file, luks_uuid, old_slot_id, new_slot_id, mut prior_stale)) => {
            let kill_res = kill_luks2_keyslot_and_put_token_on_file(
                &file,
                &old_slot_id,
                Some(HOMED_LUKS_TOKEN_ID),
                Some(tok_val),
            )
            .await;
            if kill_res.is_err() {
                // `R3-H2` + `R4-H4` + `R5-H10`: record the superseded slot both in memory AND
                // durably on disk so a subsequent activation/rotation after reboot prunes it!
                if !prior_stale.contains(&old_slot_id) {
                    prior_stale.push(old_slot_id.clone());
                }
                {
                    let mut st = state.borrow_mut();
                    let entry = st
                        .pending_stale_keyslots
                        .entry((req.user_name.clone(), luks_uuid.clone()))
                        .or_default();
                    if !entry.contains(&old_slot_id) {
                        entry.push(old_slot_id);
                    }
                }
                let updated = PendingKeyslotRotationState {
                    luks_uuid,
                    candidate_pair: None,
                    stale_slots: prior_stale,
                };
                let _ = persist_pending_keyslots_state(vfs, &req.user_name, &updated).await;
            } else {
                prune_pending_stale_keyslots(
                    vfs,
                    state,
                    &file,
                    &req.user_name,
                    &luks_uuid,
                    &new_slot_id,
                )
                .await;
            }
            let _ = file.close().await;
            kill_res
        }
        None => {
            let persist_res = persist_cloud_public_record(vfs, &req.signed_record).await;
            if persist_res.is_ok() {
                state.borrow_mut().cloud_public_records.insert(
                    req.user_name.clone(),
                    req.signed_record.without_privileged(),
                );
            }
            persist_res
        }
    };

    let reg_clone = state.borrow().registry.clone();
    let userdb_res = sync_userdb_projection(vfs, &reg_clone).await;
    phase3_res?;
    userdb_res?;

    Ok((
        active_uid,
        HomedPasswdResp {
            user_name: std::mem::take(&mut req.user_name),
            revision: rev,
        },
    ))
}

/// Core atomic metadata update (`R2-B2`, `R2-H7`, `R2-H11`):
/// - Rejects inactive LUKS2/cloud users with `EBUSY`.
/// - Strictly rejects ANY update carrying a changed `privileged_hash_sha384` or non-matching
///   `privileged.hashed_password` (`Errno::EPERM`) since `UPDATE` never rotates LUKS2 keyslots!
/// - Writes + durably commits `~/.identity` FIRST on `ActiveHomedMount.fs`, updates the LUKS2
///   header token via bounded fsyncing header I/O (or persists cloud metadata) SECOND, and rolls
///   back `~/.identity` + commits on ANY LUKS2 error.
pub async fn update_homed_user_core(
    vfs: &Vfs,
    state: &Rc<RefCell<HomedManagerState>>,
    req: HomedUpdateReq,
) -> Result<HomedUpdateResp, Error> {
    let mut committed_uid = None;
    update_homed_user_tracked(vfs, state, req, &mut committed_uid).await
}

async fn update_homed_user_tracked(
    vfs: &Vfs,
    state: &Rc<RefCell<HomedManagerState>>,
    req: HomedUpdateReq,
    committed_uid: &mut Option<u32>,
) -> Result<HomedUpdateResp, Error> {
    let signers = state.borrow().signers.clone();
    verify_signed_homed_record(&req.signed_record, &signers, false)?;
    let user_name = req.signed_record.record.user_name.clone();

    let active_info = {
        let st = state.borrow();
        st.registry.get_by_name(&user_name).and_then(|u| {
            st.active_mounts
                .get(&user_name)
                .map(|m| (u.record().uid, u.record().storage.clone(), m.fs.clone()))
        })
    };
    let (active_uid, storage, active_fs) = match active_info {
        Some(triple) => triple,
        None => {
            // Reject updates to inactive LUKS2/cloud homes with `EBUSY` so `~/.identity` and the
            // LUKS2 header token can NEVER diverge into permanent `RollbackRejected` lockout!
            let img = canonical_home_image_path(&user_name);
            let has_local = reject_symlink_chain(vfs, &img, true).await.is_ok()
                && vfs
                    .statat(INIT, StartAnchor::Root, &img, false)
                    .await
                    .is_ok();
            let has_cloud_mem = state
                .borrow()
                .cloud_public_records
                .contains_key(&user_name);
            let has_cloud = has_cloud_mem
                || load_cloud_public_record(vfs, &signers, &user_name)
                    .await?
                    .is_some();
            if has_local || has_cloud {
                return Err(Error::because(
                    Errno::EBUSY,
                    format!(
                        "homed user '{user_name}' is inactive; activate before updating so ~/.identity and LUKS2 token stay atomic"
                    ),
                ));
            }
            return Err(Error::because(
                Errno::ENOENT,
                format!("homed user '{user_name}' not found"),
            ));
        }
    };

    // Snapshot existing `~/.identity` directly on `ActiveHomedMount.fs` and strictly forbid ANY
    // credential verifier or `privileged_hash_sha384` change via `HOMED_IOC_UPDATE` (`R2-B2`)!
    let old_id_bytes = active_fs.read_identity_raw().await?;
    let old_id = parse_signed_homed_record_strict(&old_id_bytes)?;
    let mut full_identity = req.signed_record.clone();
    if full_identity.record.privileged_hash_sha384 != old_id.record.privileged_hash_sha384 {
        return Err(Error::because(
            Errno::EPERM,
            "HOMED_IOC_UPDATE cannot change privileged_hash_sha384; use HOMED_IOC_PASSWD to rotate credentials",
        ));
    }
    match &full_identity.privileged {
        None => {
            full_identity.privileged = old_id.privileged;
        }
        Some(new_priv) => {
            let old_hashes = old_id
                .privileged
                .as_ref()
                .map(|p| p.hashed_password.as_slice())
                .unwrap_or(&[]);
            if new_priv.hashed_password.as_slice() != old_hashes {
                return Err(Error::because(
                    Errno::EPERM,
                    "HOMED_IOC_UPDATE cannot modify privileged hashed_password; use HOMED_IOC_PASSWD to rotate credentials",
                ));
            }
        }
    }
    verify_signed_homed_record(&full_identity, &signers, true)?;

    // Validate monotonic revision & immutability BEFORE writing anything to disk.
    let mut preview = state.borrow().registry.clone();
    preview.update_active(full_identity.clone())?;
    let tok_val = encode_homed_luks_token(&full_identity)?;

    // `R3-B2`: For LUKS2 homes, pre-open `<user>.home` and prepare `FlushOrderedLuks2Io`
    // BEFORE modifying `~/.identity` so pre-write failures (missing/symlink/corrupt header) leave
    // `~/.identity` untouched!
    let prepared_luks: Option<(FileRef, FlushOrderedLuks2Io)> =
        if matches!(storage, HomedStorage::Luks2 { .. }) {
            let img = canonical_home_image_path(&user_name);
            reject_symlink_chain(vfs, &img, true)
                .await
                .map_err(Error::from)?;
            let file = open_file_ref_root(vfs, &img, abi::O_RDWR)
                .await
                .map_err(Error::from)?;
            match prepare_luks2_token_io(&file, HOMED_LUKS_TOKEN_ID, tok_val).await {
                Ok(io) => Some((file, io)),
                Err(err) => {
                    let _ = file.close().await;
                    return Err(err);
                }
            }
        } else {
            None
        };

    // Write `~/.identity` (`rev = N+1`) directly on `ActiveHomedMount.fs` and durably commit FIRST!
    // If `~/.identity` commit fails, roll back `~/.identity` — LUKS2 header has NOT been written yet.
    let id_commit_res: Result<(), Error> = async {
        active_fs.write_identity(&full_identity).await?;
        active_fs.commit().await.map_err(Error::from)
    }
    .await;
    if let Err(e) = id_commit_res {
        let _ = active_fs.write_identity_raw(&old_id_bytes).await;
        let _ = active_fs.commit().await;
        if let Some((file, _io)) = prepared_luks {
            let _ = file.close().await;
        }
        return Err(e);
    }

    // `R3-B2`: `~/.identity` (`rev = N+1`) is now durably committed on disk! NEVER roll back
    // `~/.identity` once LUKS2 header write (or cloud metadata persist) begins:
    // - If Batch 1 failed before landing, `identity.revision (N+1) >= token.revision (N)` remains
    //   100% activatable with the unchanged passphrase!
    // - If Batch 1 landed and Batch 2 failed, rolling back `~/.identity` to `N` would cause
    //   permanent `RollbackRejected` lockout (`identity.revision (N) < token.revision (N+1)`).
    // Commit live registry + `committed_uid` IMMEDIATELY so `homed_ioctl` ALWAYS revokes
    // `sudo_timestamps` and refreshes local account caches before returning any error!
    *committed_uid = Some(active_uid);
    let summary = summary_from_signed(
        &full_identity.record,
        &full_identity.signature,
        HomedUserState::Active,
    );
    state.borrow_mut().registry = preview;

    let persist_res = match prepared_luks {
        Some((file, io)) => {
            let res = io.commit_fsynced(&file).await;
            let _ = file.close().await;
            res
        }
        None => {
            let res = persist_cloud_public_record(vfs, &full_identity).await;
            if res.is_ok() {
                state
                    .borrow_mut()
                    .cloud_public_records
                    .insert(user_name.clone(), full_identity.without_privileged());
            }
            res
        }
    };

    let reg_clone = state.borrow().registry.clone();
    let userdb_res = sync_userdb_projection(vfs, &reg_clone).await;
    persist_res?;
    userdb_res?;

    Ok(HomedUpdateResp { user: summary })
}

/// Core atomic portable `.home` export (`H6`): commits active CowFS, streams into a private sibling
/// `0600 root:root` temp file (`O_CREAT | O_EXCL | O_NOFOLLOW`), calls `fsync`, and atomically
/// renames into `dest_path`.
pub async fn export_homed_user_core(
    vfs: &Vfs,
    state: &Rc<RefCell<HomedManagerState>>,
    req: HomedExportReq,
) -> Result<HomedExportResp, Error> {
    if !valid_homed_username(&req.user_name) {
        return Err(Error::because(Errno::EINVAL, "invalid username"));
    }
    let dest = validate_clean_abs_path(&req.dest_path)?;
    reject_symlink_chain(vfs, &dest, true)
        .await
        .map_err(Error::from)?;
    // R2-L8: Compute temp path and random suffix BEFORE opening `src_fd` so an early CSPRNG
    // failure can never leak an open INIT file descriptor.
    let (parent, name) = match dest.rsplit_once('/') {
        Some(("", n)) => ("/", n),
        Some((p, n)) => (p, n),
        None => return Err(Error::from(Errno::EINVAL)),
    };
    let rand_suffix = crate::random_hex(8).map_err(Error::from)?;
    let tmp = if parent == "/" {
        format!("/.{name}.{rand_suffix}.tmp")
    } else {
        format!("{parent}/.{name}.{rand_suffix}.tmp")
    };
    if state.borrow().active_mounts.contains_key(&req.user_name) {
        commit_all_active_homed(state).await.map_err(Error::from)?;
    }
    // `R6-H7`: Load `.pending-keyslots.json` (failing closed on any non-`ENOENT` error) and check
    // in-memory stale slots so we NEVER export raw `.home` bytes carrying unpruned revoked slots!
    let disk_pending = load_pending_keyslots_state(vfs, &req.user_name).await?;
    let has_mem_pending_for_user = state
        .borrow()
        .pending_stale_keyslots
        .iter()
        .any(|((u, _), slots)| u == &req.user_name && !slots.is_empty());
    let src = canonical_home_image_path(&req.user_name);
    reject_symlink_chain(vfs, &src, true)
        .await
        .map_err(Error::from)?;
    let src_fd = vfs
        .openat(INIT, StartAnchor::Root, &src, abi::O_RDONLY | abi::O_NOFOLLOW, 0)
        .await
        .map_err(Error::from)?;
    if disk_pending.is_some() || has_mem_pending_for_user {
        let pending_check: Result<(), Error> = async {
            let src_file = vfs
                .process_fds(INIT)
                .and_then(|t| t.borrow().get(src_fd))
                .map_err(Error::from)?;
            let (luks_info, _, _) = read_luks2_info_and_tokens_from_file(&src_file).await?;
            let disk_blocks = disk_pending.as_ref().is_some_and(|d| {
                d.luks_uuid == luks_info.uuid
                    && (d.candidate_pair.is_some() || !d.stale_slots.is_empty())
            });
            let mem_blocks = state
                .borrow()
                .pending_stale_keyslots
                .get(&(req.user_name.clone(), luks_info.uuid.clone()))
                .is_some_and(|slots| !slots.is_empty());
            if disk_blocks || mem_blocks {
                return Err(Error::because(
                    Errno::EBUSY,
                    format!(
                        "refusing to export '{src}': pending LUKS2 keyslot cleanup exists for UUID {}",
                        luks_info.uuid
                    ),
                ));
            }
            Ok(())
        }
        .await;
        if let Err(e) = pending_check {
            let _ = vfs.close(INIT, src_fd).await;
            return Err(e);
        }
    }
    let dst_fd = match vfs
        .openat(
            INIT,
            StartAnchor::Root,
            &tmp,
            abi::O_WRONLY | abi::O_CREAT | abi::O_EXCL | abi::O_NOFOLLOW,
            0o600,
        )
        .await
    {
        Ok(fd) => fd,
        Err(e) => {
            let _ = vfs.close(INIT, src_fd).await;
            return Err(Error::from(e));
        }
    };
    let copy_res: Result<(u64, String), Error> = async {
        let st = vfs.fstat(INIT, src_fd).await.map_err(Error::from)?;
        if st.kind() != S_IFREG {
            return Err(Error::because(Errno::EINVAL, "source is not a regular file"));
        }
        let mut hasher = Sha384::new();
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut off = 0u64;
        loop {
            let n = vfs.pread(INIT, src_fd, &mut buf, off).await.map_err(Error::from)?;
            if n == 0 {
                break;
            }
            hasher.update(&buf[..n]);
            let mut written = 0usize;
            while written < n {
                let w = vfs
                    .pwrite(INIT, dst_fd, &buf[written..n], off + written as u64)
                    .await
                    .map_err(Error::from)?;
                if w == 0 {
                    return Err(Error::from(Errno::EIO));
                }
                written += w;
            }
            off += n as u64;
        }
        vfs.fsetattr(
            INIT,
            dst_fd,
            &SetAttr {
                mode: Some(0o600),
                uid: Some(0),
                gid: Some(0),
                ..SetAttr::default()
            },
        )
        .await
        .map_err(Error::from)?;
        vfs.fsync(INIT, dst_fd).await.map_err(Error::from)?;
        Ok((off, encode_lower_hex(&hasher.finalize())))
    }
    .await;
    let _ = vfs.close(INIT, src_fd).await;
    let close_dst = vfs.close(INIT, dst_fd).await;
    let (bytes_written, sha384) = match copy_res.and_then(|pair| {
        close_dst.map_err(Error::from)?;
        Ok(pair)
    }) {
        Ok(pair) => pair,
        Err(e) => {
            let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp, false).await;
            return Err(e);
        }
    };
    if let Err(e) = vfs
        .renameat(
            INIT,
            StartAnchor::Root,
            &tmp,
            StartAnchor::Root,
            &dest,
            RenameFlags::empty(),
        )
        .await
    {
        let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp, false).await;
        return Err(Error::from(e));
    }
    Ok(HomedExportResp {
        user_name: req.user_name,
        dest_path: dest,
        bytes_written,
        sha384,
    })
}

/// Core TOCTOU-free portable `.home` import (`H6`): copies source stream into an exclusive private
/// `0600 root:root` temp file in `/home` FIRST (`O_NOFOLLOW`), then validates 4096-byte alignment,
/// size bounds, `HomedStorage::Luks2`, LUKS2 header `luks_uuid` equality against signed token,
/// ML-DSA-87 signature, and static/active collision checks strictly on the copied temp FD before
/// atomic `NOREPLACE` (or replace when `overwrite`) rename into `/home/<user>.home`.
pub async fn import_homed_user_local(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    extra_nss: &[Rc<RefCell<MountNamespace>>],
    req: HomedImportReq,
) -> Result<HomedImportResp, Error> {
    import_homed_user_core(vfs, dm_reg, state, None, extra_nss, req).await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn import_homed_user_core(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    cloud_store: Option<Rc<crate::cowfs_bridge::JsCowfsStore>>,
    extra_nss: &[Rc<RefCell<MountNamespace>>],
    req: HomedImportReq,
) -> Result<HomedImportResp, Error> {
    let snapshot: Vec<Rc<RefCell<MountNamespace>>> = extra_nss.to_vec();
    let (resp, _affected) = import_homed_user_dynamic(
        vfs,
        dm_reg,
        state,
        cloud_store,
        || snapshot.clone(),
        req,
    )
    .await?;
    Ok(resp)
}

#[allow(clippy::too_many_arguments)]
async fn import_homed_user_dynamic(
    vfs: &Vfs,
    dm_reg: &Arc<DmCryptRegistry>,
    state: &Rc<RefCell<HomedManagerState>>,
    cloud_store: Option<Rc<crate::cowfs_bridge::JsCowfsStore>>,
    collect_extra_nss: impl Fn() -> Vec<Rc<RefCell<MountNamespace>>>,
    mut req: HomedImportReq,
) -> Result<(HomedImportResp, Vec<Rc<RefCell<MountNamespace>>>), Error> {
    let pw = req
        .passphrase
        .take()
        .map(|p| Zeroizing::new(p.into_bytes()));
    let src = validate_clean_abs_path(&req.src_path)?;
    reject_symlink_chain(vfs, &src, true)
        .await
        .map_err(Error::from)?;
    reject_symlink_chain(vfs, "/home", true)
        .await
        .map_err(Error::from)?;
    let src_file = open_file_ref_root(vfs, &src, abi::O_RDONLY)
        .await
        .map_err(Error::from)?;
    let src_size = match src_file.metadata().await {
        Ok(meta) => {
            if meta.file_type != abi::fs::FileType::File {
                let _ = src_file.close().await;
                return Err(Error::because(
                    Errno::EINVAL,
                    "import source must be a regular file",
                ));
            }
            if !(MIN_HOMED_IMAGE_BYTES..=MAX_HOMED_IMAGE_BYTES).contains(&meta.size) {
                let _ = src_file.close().await;
                return Err(Error::because(
                    Errno::EFBIG,
                    "import image size out of bounds",
                ));
            }
            if !meta.size.is_multiple_of(4096) {
                let _ = src_file.close().await;
                return Err(Error::because(
                    Errno::EINVAL,
                    "import image size must be 4096-byte aligned",
                ));
            }
            meta.size
        }
        Err(e) => {
            let _ = src_file.close().await;
            return Err(Error::from(e));
        }
    };

    // Step 1: Copy into exclusive `0600 root:root` private temp file FIRST (zero TOCTOU!).
    let tmp = format!(
        "/home/.import.{}.home.tmp",
        crate::random_hex(8).map_err(Error::from)?
    );
    let tmp_fd = match vfs
        .openat(
            INIT,
            StartAnchor::Root,
            &tmp,
            abi::O_RDWR | abi::O_CREAT | abi::O_EXCL | abi::O_NOFOLLOW,
            0o600,
        )
        .await
    {
        Ok(fd) => fd,
        Err(e) => {
            let _ = src_file.close().await;
            return Err(Error::from(e));
        }
    };

    let stage_res: Result<FileRef, Error> = async {
        let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
        let mut copied = 0u64;
        loop {
            let n = src_file.read_at(&mut buf, copied).await.map_err(Error::from)?;
            if n == 0 {
                break;
            }
            if copied.saturating_add(n as u64) > MAX_HOMED_IMAGE_BYTES {
                return Err(Error::because(
                    Errno::EFBIG,
                    "import image grew past maximum allowed size during copy",
                ));
            }
            let mut written = 0usize;
            while written < n {
                let w = vfs
                    .pwrite(INIT, tmp_fd, &buf[written..n], copied + written as u64)
                    .await
                    .map_err(Error::from)?;
                if w == 0 {
                    return Err(Error::from(Errno::EIO));
                }
                written += w;
            }
            copied += n as u64;
        }
        if copied != src_size
            || !(MIN_HOMED_IMAGE_BYTES..=MAX_HOMED_IMAGE_BYTES).contains(&copied)
            || !copied.is_multiple_of(4096)
        {
            return Err(Error::because(
                Errno::EINVAL,
                "copied import image size changed or is not 4096-byte aligned",
            ));
        }
        vfs.fsetattr(
            INIT,
            tmp_fd,
            &SetAttr {
                mode: Some(0o600),
                uid: Some(0),
                gid: Some(0),
                ..SetAttr::default()
            },
        )
        .await
        .map_err(Error::from)?;
        vfs.fsync(INIT, tmp_fd).await.map_err(Error::from)?;
        vfs.process_fds(INIT)
            .and_then(|t| t.borrow().get(tmp_fd))
            .map_err(Error::from)
    }
    .await;
    let _ = src_file.close().await;
    let _ = vfs.close(INIT, tmp_fd).await;
    let tmp_file = match stage_res {
        Ok(f) => f,
        Err(e) => {
            let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp, false).await;
            return Err(e);
        }
    };

    // Step 2: Validate EVERYTHING against the copied private `tmp_file` FD!
    let signers = state.borrow().signers.clone();
    let verify_res: Result<(SignedHomedRecord, String, String), Error> = async {
        let (luks_info, tokens, tmp_size) = read_luks2_info_and_tokens_from_file(&tmp_file).await?;
        if !(MIN_HOMED_IMAGE_BYTES..=MAX_HOMED_IMAGE_BYTES).contains(&tmp_size)
            || !tmp_size.is_multiple_of(4096)
        {
            return Err(Error::because(
                Errno::EINVAL,
                "staged import image size out of bounds or unaligned",
            ));
        }
        if luks_info.data_offset >= tmp_size
            || tmp_size - luks_info.data_offset < cowfs::block_store::BLOCK_STORE_MIN_BYTES
        {
            return Err(Error::because(
                Errno::EINVAL,
                "staged import image too small for LUKS2 metadata + cowfs block store",
            ));
        }
        let tok = decode_homed_luks_token(&tokens)?;
        verify_signed_homed_record(&tok, &signers, false)?;
        let expected_luks_uuid = match &tok.record.storage {
            HomedStorage::Luks2 { luks_uuid, .. } => luks_uuid.as_str(),
            HomedStorage::CowfsCloud { .. } => {
                return Err(Error::because(
                    Errno::EINVAL,
                    "import image token must declare luks2 storage",
                ));
            }
        };
        if luks_info.uuid != expected_luks_uuid {
            return Err(HomedError::IdentityMismatch(format!(
                "LUKS2 header UUID '{}' does not match signed token '{}'",
                luks_info.uuid, expected_luks_uuid
            ))
            .into());
        }
        let (static_passwd, static_group) = read_static_etc_tables(vfs).await?;
        let user_name = tok.record.user_name.clone();
        if state.borrow().registry.get_by_name(&user_name).is_some() {
            return Err(Error::because(
                Errno::EBUSY,
                format!("homed user '{user_name}' is currently active"),
            ));
        }
        state.borrow().registry.check_no_collisions(
            &tok.record,
            &static_passwd,
            &static_group,
        )?;
        let dest = canonical_home_image_path(&user_name);
        reject_symlink_chain(vfs, &dest, true)
            .await
            .map_err(Error::from)?;
        if !req.overwrite && vfs.statat(INIT, StartAnchor::Root, &dest, false).await.is_ok() {
            return Err(Error::because(
                Errno::EEXIST,
                format!("{dest} already exists (pass overwrite=true to replace)"),
            ));
        }
        Ok((tok, dest, luks_info.uuid))
    }
    .await;
    let _ = tmp_file.close().await;
    let (token, dest, imported_luks_uuid) = match verify_res {
        Ok(triple) => triple,
        Err(e) => {
            let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp, false).await;
            return Err(e);
        }
    };

    // Step 3: Atomically rename verified private temp file into `/home/<user>.home`.
    let flags = if req.overwrite {
        RenameFlags::empty()
    } else {
        RenameFlags::NOREPLACE
    };
    if let Err(e) = vfs
        .renameat(
            INIT,
            StartAnchor::Root,
            &tmp,
            StartAnchor::Root,
            &dest,
            flags,
        )
        .await
    {
        let _ = vfs.unlinkat(INIT, StartAnchor::Root, &tmp, false).await;
        return Err(Error::from(e));
    }

    let user_name = token.record.user_name.clone();
    // `R4-H4` + `R5-H10` + `R6-H7`: ONLY clear prior in-memory and durable stale keyslot state
    // whose `luks_uuid` DIFFERS from `imported_luks_uuid`! Re-importing an image with the SAME
    // `luks_uuid` preserves pending revocation tracking so activation prunes superseded slots!
    state
        .borrow_mut()
        .clear_pending_stale_keyslots_for_user_except_uuid(&user_name, &imported_luks_uuid);
    if let Ok(Some(prior)) = load_pending_keyslots_state(vfs, &user_name).await
        && prior.luks_uuid != imported_luks_uuid
    {
        let _ = remove_pending_keyslots_state(vfs, &user_name).await;
    }
    let (summary, affected_nss) = if req.activate {
        let (resp, affected) = activate_homed_user_dynamic(
            vfs,
            dm_reg,
            state,
            cloud_store,
            collect_extra_nss,
            &user_name,
            pw.as_deref().map(Vec::as_slice),
        )
        .await?;
        (resp.user, affected)
    } else {
        (
            summary_from_signed(&token.record, &token.signature, HomedUserState::Inactive),
            Vec::new(),
        )
    };
    Ok((HomedImportResp { user: summary }, affected_nss))
}

async fn scan_inactive_local_homes(
    vfs: &Vfs,
    signers: &TrustedHomedSignerStore,
    active_registry: &HomedRegistry,
) -> Vec<(String, SignedHomedRecord)> {
    let mut out = Vec::new();
    if reject_symlink_chain(vfs, "/home", true).await.is_err() {
        return out;
    }
    let Ok(fd) = vfs
        .openat(
            INIT,
            StartAnchor::Root,
            "/home",
            abi::O_RDONLY | abi::O_DIRECTORY | abi::O_NOFOLLOW,
            0,
        )
        .await
    else {
        return out;
    };
    let entries = vfs
        .readdir(INIT, StartAnchor::DirFd(fd), ".")
        .await
        .unwrap_or_default();
    let _ = vfs.close(INIT, fd).await;
    let mut names: Vec<String> = entries
        .into_iter()
        .filter_map(|e| {
            let user = e.name.strip_suffix(".home")?;
            if valid_homed_username(user) && active_registry.get_by_name(user).is_none() {
                Some(user.to_string())
            } else {
                None
            }
        })
        .collect();
    names.sort();
    for user in names {
        let img = canonical_home_image_path(&user);
        let Ok(file) = open_file_ref_root(vfs, &img, abi::O_RDONLY).await else {
            continue;
        };
        let token_res = async {
            let tokens = read_luks2_tokens_from_file(&file).await?;
            let token = decode_homed_luks_token(&tokens)?;
            if token.record.user_name != user {
                return Err(Error::from(Errno::EINVAL));
            }
            verify_signed_homed_record(&token, signers, false)?;
            Ok(token)
        }
        .await;
        let _ = file.close().await;
        if let Ok(token) = token_res {
            out.push((user, token));
        }
    }
    out
}

fn parse_strict_ioctl_req<T: serde::de::DeserializeOwned>(arg: &Value) -> Result<T, Error> {
    let bytes = Zeroizing::new(if arg.is_null() {
        b"{}".to_vec()
    } else if let Some(s) = arg.as_str() {
        s.as_bytes().to_vec()
    } else {
        serde_json::to_vec(arg).map_err(|_| Error::from(Errno::EINVAL))?
    });
    if bytes.len() > MAX_HOMED_IOCTL_BYTES {
        return Err(Error::because(
            Errno::EFBIG,
            format!("{HOMED_CTL_DEVICE} payload exceeds {MAX_HOMED_IOCTL_BYTES} bytes"),
        ));
    }
    image::parse(&bytes).map_err(|e| Error::because(Errno::EINVAL, e.to_string()))
}

pub(crate) fn is_homed_ioctl(request: u32) -> bool {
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

async fn verify_homed_ctl_fd(
    vfs: &Vfs,
    pid: u32,
    raw_fd: u32,
    require_write: bool,
) -> Result<u32, Error> {
    let file = vfs
        .process_fds(pid)
        .map_err(Error::from)?
        .borrow()
        .get(raw_fd)
        .map_err(Error::from)?;
    if file.access() == vfs::Access::Path {
        return Err(Error::from(Errno::EBADF));
    }
    let meta = file.metadata().await.map_err(Error::from)?;
    let is_chr = (u32::from(meta.mode) & S_IFMT) == S_IFCHR
        || meta.file_type == abi::fs::FileType::CharDevice;
    if !is_chr || meta.rdev.as_deref() != Some("homed-ctl") {
        return Err(Error::from(Errno::ENOTTY));
    }
    if require_write && !file.access().writes() {
        return Err(Error::from(Errno::EBADF));
    }
    let cred = vfs.process_cred(pid).map_err(Error::from)?;
    Ok(cred.identity.id)
}

impl Kernel {
    pub(crate) async fn homed_ioctl(
        &self,
        vfs: &Vfs,
        pid: u32,
        raw_fd: u32,
        request: u32,
        arg: Value,
    ) -> Result<Value, Error> {
        // R2-M15: Zeroize all secret JSON strings inside `arg` on every return / early `?` exit!
        let arg = ZeroizingValue(arg);
        let is_mutating = !matches!(request, HOMED_IOC_LIST | HOMED_IOC_INSPECT);
        let mut caller_uid = verify_homed_ctl_fd(vfs, pid, raw_fd, is_mutating).await?;

        let (homed_state, dm_reg, cloud_store, esp_cowfs, volatile_mode) = {
            let rt = self.vfs_rt.borrow();
            (
                Rc::clone(&rt.homed_state),
                Arc::clone(&rt.dm_reg),
                rt.cowfs_ctx.borrow().store.clone(),
                rt.esp_cowfs.clone(),
                rt.boot_policy.get().is_some_and(|p| p.volatile_mode),
            )
        };

        // Serialize mutating operations across concurrent callers and re-verify live creds/FD
        // after acquiring `op_lock` (eliminating queued privilege-drop / FD-reuse TOCTOU, L3).
        let op_lock = Rc::clone(&homed_state.borrow().op_lock);
        let _guard = if is_mutating {
            let g = op_lock.lock().await;
            caller_uid = verify_homed_ctl_fd(vfs, pid, raw_fd, is_mutating).await?;
            Some(g)
        } else {
            None
        };

        match request {
            HOMED_IOC_LIST => {
                let _req: HomedListReq = parse_strict_ioctl_req(&arg.0)?;
                let (mut users, signers, reg_clone, cloud_recs) = {
                    let st = homed_state.borrow();
                    (
                        st.registry.list_summaries(),
                        st.signers.clone(),
                        st.registry.clone(),
                        st.cloud_public_records.clone(),
                    )
                };
                for (_user, tok) in scan_inactive_local_homes(vfs, &signers, &reg_clone).await {
                    users.push(summary_from_signed(
                        &tok.record,
                        &tok.signature,
                        HomedUserState::Inactive,
                    ));
                }
                for (user, tok) in cloud_recs {
                    if reg_clone.get_by_name(&user).is_none()
                        && !users.iter().any(|u| u.user_name == user)
                    {
                        users.push(summary_from_signed(
                            &tok.record,
                            &tok.signature,
                            HomedUserState::Inactive,
                        ));
                    }
                }
                for (user, tok) in scan_inactive_cloud_homes(vfs, &signers, &reg_clone).await {
                    if !users.iter().any(|u| u.user_name == user) {
                        users.push(summary_from_signed(
                            &tok.record,
                            &tok.signature,
                            HomedUserState::Inactive,
                        ));
                    }
                }
                users.sort_by(|a, b| a.uid.cmp(&b.uid).then_with(|| a.user_name.cmp(&b.user_name)));
                Ok(serde_json::to_value(HomedListResp { users })
                    .map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_INSPECT => {
                let req: HomedInspectReq = parse_strict_ioctl_req(&arg.0)?;
                if !valid_homed_username(&req.user_name) {
                    return Err(Error::because(Errno::EINVAL, "invalid username"));
                }
                let active_opt = {
                    let st = homed_state.borrow();
                    st.registry.get_by_name(&req.user_name).map(|u| {
                        let mnt = st.active_mounts.get(&req.user_name);
                        (
                            u.record().clone(),
                            u.signature().clone(),
                            u.mount_path().to_string(),
                            mnt.and_then(|m| m.mapper_name.clone()),
                        )
                    })
                };
                if let Some((record, signature, mp, mapper_name)) = active_opt {
                    if caller_uid != 0 && caller_uid != record.uid {
                        return Err(Error::from(Errno::EPERM));
                    }
                    return serde_json::to_value(HomedInspectResp {
                        record,
                        signature,
                        state: HomedUserState::Active,
                        active_mount: Some(mp),
                        mapper_name,
                    })
                    .map_err(|_| Error::from(Errno::EIO));
                }
                // Inactive records are strictly root-only to inspect.
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let img = canonical_home_image_path(&req.user_name);
                reject_symlink_chain(vfs, &img, true)
                    .await
                    .map_err(Error::from)?;
                if let Ok(file) = open_file_ref_root(vfs, &img, abi::O_RDONLY).await {
                    let signers = homed_state.borrow().signers.clone();
                    let tok_res = async {
                        let tokens = read_luks2_tokens_from_file(&file).await?;
                        let tok = decode_homed_luks_token(&tokens)?;
                        if tok.record.user_name != req.user_name {
                            return Err(HomedError::IdentityMismatch(format!(
                                "token user_name '{}' does not match '{}'",
                                tok.record.user_name, req.user_name
                            ))
                            .into());
                        }
                        verify_signed_homed_record(&tok, &signers, false)?;
                        Ok::<_, Error>(tok)
                    }
                    .await;
                    let _ = file.close().await;
                    let tok = tok_res?;
                    return serde_json::to_value(HomedInspectResp {
                        record: tok.record,
                        signature: tok.signature,
                        state: HomedUserState::Inactive,
                        active_mount: None,
                        mapper_name: None,
                    })
                    .map_err(|_| Error::from(Errno::EIO));
                }
                let signers = homed_state.borrow().signers.clone();
                let cached_cloud = homed_state
                    .borrow()
                    .cloud_public_records
                    .get(&req.user_name)
                    .cloned();
                let cloud_tok = match cached_cloud {
                    Some(tok) => Some(tok),
                    None => load_cloud_public_record(vfs, &signers, &req.user_name).await?,
                };
                if let Some(tok) = cloud_tok {
                    return serde_json::to_value(HomedInspectResp {
                        record: tok.record,
                        signature: tok.signature,
                        state: HomedUserState::Inactive,
                        active_mount: None,
                        mapper_name: None,
                    })
                    .map_err(|_| Error::from(Errno::EIO));
                }
                Err(Error::because(
                    Errno::ENOENT,
                    format!("homed user '{}' not found", req.user_name),
                ))
            }
            HOMED_IOC_CREATE => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let mut req: HomedCreateReq = parse_strict_ioctl_req(&arg.0)?;
                let passphrase_opt = req
                    .passphrase
                    .take()
                    .map(|p| Zeroizing::new(p.into_bytes()));
                let signers = homed_state.borrow().signers.clone();
                verify_signed_homed_record(&req.signed_record, &signers, true)?;
                let (static_passwd, static_group) = read_static_etc_tables(vfs).await?;
                if homed_state
                    .borrow()
                    .has_pending_deactivate(&req.signed_record.record.user_name)
                {
                    return Err(Error::because(
                        Errno::EBUSY,
                        format!(
                            "homed user '{}' has a pending deactivation cleanup; retry deactivate first",
                            req.signed_record.record.user_name
                        ),
                    ));
                }
                homed_state.borrow().registry.check_no_collisions(
                    &req.signed_record.record,
                    &static_passwd,
                    &static_group,
                )?;

                match &req.signed_record.record.storage {
                    HomedStorage::Luks2 { luks_uuid, .. } => {
                        let Some(ref pw) = passphrase_opt else {
                            return Err(Error::because(
                                Errno::EINVAL,
                                "passphrase is required for luks2 homed creation",
                            ));
                        };
                        if pw.is_empty() {
                            return Err(Error::because(
                                Errno::EINVAL,
                                "passphrase must not be empty",
                            ));
                        }
                        let hashes = req
                            .signed_record
                            .privileged
                            .as_ref()
                            .map(|p| p.hashed_password.as_slice())
                            .unwrap_or(&[]);
                        if !verify_passphrase_any(pw, hashes) {
                            return Err(Error::because(
                                Errno::EINVAL,
                                "passphrase does not match signed record privileged Argon2id verifier",
                            ));
                        }
                        let size = req.image_size_bytes.unwrap_or(DEFAULT_HOMED_IMAGE_BYTES);
                        Box::pin(create_luks2_home_image(
                            vfs,
                            &dm_reg,
                            &req.signed_record,
                            pw,
                            luks_uuid,
                            size,
                        ))
                        .await?;
                        homed_state
                            .borrow_mut()
                            .clear_pending_stale_keyslots_for_user(
                                &req.signed_record.record.user_name,
                            );
                        let _ = remove_pending_keyslots_state(
                            vfs,
                            &req.signed_record.record.user_name,
                        )
                        .await;
                    }
                    HomedStorage::CowfsCloud { volume_id, .. } => {
                        let Some(ref store) = cloud_store else {
                            return Err(Error::because(
                                Errno::ENODEV,
                                "cloud os-cowfs store unavailable for home:<user>",
                            ));
                        };
                        let rec_path =
                            canonical_cloud_record_path(&req.signed_record.record.user_name);
                        reject_symlink_chain(vfs, &rec_path, true)
                            .await
                            .map_err(Error::from)?;
                        match vfs.statat(INIT, StartAnchor::Root, &rec_path, false).await {
                            Ok(_) => {
                                return Err(Error::because(
                                    Errno::EEXIST,
                                    format!("cloud homed record '{rec_path}' already exists"),
                                ));
                            }
                            Err(Errno::ENOENT) => {}
                            Err(e) => return Err(Error::from(e)),
                        }
                        let vol_id = VolumeId(volume_id.clone());
                        match store.read_head(&vol_id).await {
                            Ok(_) => {
                                return Err(Error::because(
                                    Errno::EEXIST,
                                    format!("cloud homed volume '{volume_id}' already exists"),
                                ));
                            }
                            Err(Errno::ENOENT) => {}
                            Err(e) => return Err(Error::from(e)),
                        }
                        let now = crate::cowfs_bridge::now_timespec();
                        CowFs::format_volume_with_role(
                            &**store,
                            &**store,
                            vol_id.clone(),
                            req.signed_record.record.uid,
                            req.signed_record.record.gid,
                            0o700,
                            now,
                            None,
                            Some(abi::volume::VolumeRole::Home.as_str()),
                        )
                        .await
                        .map_err(Error::from)?;
                        // `R3-H9` + `R4-H2`: If opening, writing `~/.identity`, closing, or durably
                        // persisting the secret-free public record fails AFTER volume creation:
                        // - If `persist_cloud_public_record` may have renamed `.record.json` into
                        //   place (e.g. `fsync_dir_root` failed), unlink `.record.json` (and fsync
                        //   dir best-effort) STRICTLY BEFORE calling `store.delete_volume(&vol_id)`
                        //   so we NEVER leave a dangling `.record.json` pointing at a deleted volume!
                        // - Explicitly propagate any compensating unlink or `delete_volume` error!
                        let mut record_publish_attempted = false;
                        let setup_res: Result<(), Error> = async {
                            let cfg = CowFsConfig::local_browser(Rc::new(
                                crate::cowfs_bridge::now_timespec,
                            ))
                            .with_arena(ArenaConfig::fixed_32mib());
                            let fs = CowFs::open(
                                Rc::clone(store),
                                Rc::clone(store),
                                vol_id.clone(),
                                CowFsOpenMode::ReadWrite(WriterMode::Exclusive),
                                cfg,
                            )
                            .await
                            .map_err(Error::from)?;
                            if let Err(e) = write_identity_in_fs(&fs, &req.signed_record).await {
                                let _ = fs.close_clean().await;
                                return Err(e);
                            }
                            fs.close_clean().await.map_err(Error::from)?;
                            // R2-H11 + R3-H9: Durably persist secret-free public signed record
                            // (file + parent dir fsynced) so the cloud home remains discoverable
                            // & activatable across runtime restarts!
                            record_publish_attempted = true;
                            persist_cloud_public_record(vfs, &req.signed_record).await?;
                            Ok(())
                        }
                        .await;
                        if let Err(err) = setup_res {
                            return Err(rollback_failed_cloud_create(
                                vfs,
                                &rec_path,
                                volume_id,
                                record_publish_attempted,
                                err,
                                || store.delete_volume(&vol_id),
                            )
                            .await);
                        }
                        let local_img =
                            canonical_home_image_path(&req.signed_record.record.user_name);
                        let local_img_absent = matches!(
                            vfs.statat(INIT, StartAnchor::Root, &local_img, false).await,
                            Err(Errno::ENOENT)
                        );
                        {
                            let mut st = homed_state.borrow_mut();
                            if local_img_absent {
                                st.clear_pending_stale_keyslots_for_user(
                                    &req.signed_record.record.user_name,
                                );
                            }
                            st.cloud_public_records.insert(
                                req.signed_record.record.user_name.clone(),
                                req.signed_record.without_privileged(),
                            );
                        }
                        if local_img_absent {
                            let _ = remove_pending_keyslots_state(
                                vfs,
                                &req.signed_record.record.user_name,
                            )
                            .await;
                        }
                    }
                }

                let summary = if req.activate {
                    let (resp, affected_nss) = Box::pin(activate_homed_user_dynamic(
                        vfs,
                        &dm_reg,
                        &homed_state,
                        cloud_store,
                        || self.collect_extra_namespaces(vfs),
                        &req.signed_record.record.user_name,
                        passphrase_opt.as_deref().map(Vec::as_slice),
                    ))
                    .await?;
                    self.notify_namespaces_changed(vfs, &affected_nss);
                    self.refresh_local_account_caches(vfs).await;
                    resp.user
                } else {
                    summary_from_signed(
                        &req.signed_record.record,
                        &req.signed_record.signature,
                        HomedUserState::Inactive,
                    )
                };
                Ok(serde_json::to_value(HomedCreateResp { user: summary })
                    .map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_ACTIVATE => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let mut req: HomedActivateReq = parse_strict_ioctl_req(&arg.0)?;
                let pw = req
                    .passphrase
                    .take()
                    .map(|p| Zeroizing::new(p.into_bytes()));
                let (resp, affected_nss) = Box::pin(activate_homed_user_dynamic(
                    vfs,
                    &dm_reg,
                    &homed_state,
                    cloud_store,
                    || self.collect_extra_namespaces(vfs),
                    &req.user_name,
                    pw.as_deref().map(Vec::as_slice),
                ))
                .await?;
                self.notify_namespaces_changed(vfs, &affected_nss);
                self.refresh_local_account_caches(vfs).await;
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_DEACTIVATE => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let req: HomedDeactivateReq = parse_strict_ioctl_req(&arg.0)?;
                let mut effects = DeactivateSideEffects::default();
                let res = Box::pin(deactivate_homed_user_dynamic(
                    vfs,
                    &dm_reg,
                    &homed_state,
                    || self.collect_extra_namespaces(vfs),
                    |u| {
                        let st = self.state.borrow();
                        st.account.uid == u
                            || st.table.all_pids().into_iter().any(|p| {
                                st.table.proc(p).is_some_and(|pr| {
                                    pr.cred.identity.id == u && pr.state != abi::ProcState::Zombie
                                })
                            })
                    },
                    &req.user_name,
                    &mut effects,
                ))
                .await;
                // `R3-H8`: ALWAYS notify namespaces, revoke sudo timestamps, and refresh local
                // account caches whenever unmount or unregister occurred — even if `close_clean`,
                // `remove_mapping`, or `sync_userdb_projection` subsequently failed!
                if effects.unmounted_uid.is_some() || !effects.unmounted_nss.is_empty() {
                    self.notify_namespaces_changed(vfs, &effects.unmounted_nss);
                }
                if let Some(u) = effects.unregistered_uid.or(effects.unmounted_uid) {
                    self.state
                        .borrow_mut()
                        .sudo_timestamps
                        .retain(|&(ts_uid, _), _| ts_uid != u);
                    self.refresh_local_account_caches(vfs).await;
                }
                let (_uid, resp) = res?;
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_PASSWD => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let req: HomedPasswdReq = parse_strict_ioctl_req(&arg.0)?;
                let mut committed_uid = None;
                let res =
                    passwd_homed_user_tracked(vfs, &homed_state, caller_uid, req, &mut committed_uid)
                        .await;
                // R2-H7: Once disk commit succeeded, ALWAYS revoke `sudo_timestamps` and refresh
                // local account caches BEFORE propagating any Phase 3 or userdb projection error!
                if let Some(u) = committed_uid {
                    self.state
                        .borrow_mut()
                        .sudo_timestamps
                        .retain(|&(ts_uid, _), _| ts_uid != u);
                    self.refresh_local_account_caches(vfs).await;
                }
                let (_active_uid, resp) = res?;
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_UPDATE => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let req: HomedUpdateReq = parse_strict_ioctl_req(&arg.0)?;
                let mut committed_uid = None;
                let res =
                    update_homed_user_tracked(vfs, &homed_state, req, &mut committed_uid).await;
                // R2-H7: Once disk commit succeeded, ALWAYS revoke `sudo_timestamps` and refresh
                // local account caches BEFORE propagating any userdb projection error!
                if let Some(u) = committed_uid {
                    self.state
                        .borrow_mut()
                        .sudo_timestamps
                        .retain(|&(ts_uid, _), _| ts_uid != u);
                    self.refresh_local_account_caches(vfs).await;
                }
                let resp = res?;
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_REMOVE => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let req: HomedRemoveReq = parse_strict_ioctl_req(&arg.0)?;
                if !valid_homed_username(&req.user_name) {
                    return Err(Error::because(Errno::EINVAL, "invalid username"));
                }
                if homed_state.borrow().registry.get_by_name(&req.user_name).is_some()
                    || homed_state
                        .borrow()
                        .has_pending_deactivate(&req.user_name)
                {
                    return Err(Error::because(
                        Errno::EBUSY,
                        format!("deactivate homed user '{}' before removing", req.user_name),
                    ));
                }
                // R2-H11 + R3-H9: Validate paths and existence BEFORE erasing in-memory state or
                // storage, distinguishing `ENOENT` from read/verification errors!
                let img = canonical_home_image_path(&req.user_name);
                reject_symlink_chain(vfs, &img, true)
                    .await
                    .map_err(Error::from)?;
                let cloud_rec_path = canonical_cloud_record_path(&req.user_name);
                reject_symlink_chain(vfs, &cloud_rec_path, true)
                    .await
                    .map_err(Error::from)?;

                let has_local = match vfs.statat(INIT, StartAnchor::Root, &img, false).await {
                    Ok(_) => true,
                    Err(Errno::ENOENT) => false,
                    Err(e) => return Err(Error::from(e)),
                };
                let has_cloud_disk =
                    match vfs.statat(INIT, StartAnchor::Root, &cloud_rec_path, false).await {
                        Ok(_) => true,
                        Err(Errno::ENOENT) => false,
                        Err(e) => return Err(Error::from(e)),
                    };
                let cloud_rec_mem = homed_state
                    .borrow()
                    .cloud_public_records
                    .get(&req.user_name)
                    .cloned();
                let cloud_rec = match cloud_rec_mem {
                    Some(r) => Some(r),
                    None if has_cloud_disk => {
                        let signers = homed_state.borrow().signers.clone();
                        // `R3-H9`: NEVER swallow read/parse/signature verification errors into `None`!
                        load_cloud_public_record(vfs, &signers, &req.user_name).await?
                    }
                    None => None,
                };
                let pending_path = canonical_pending_keyslots_path(&req.user_name);
                if req.purge_storage {
                    // `R6-M21`: Validate symlink safety of pending state path BEFORE unlinking
                    // local `.home` storage!
                    reject_symlink_chain(vfs, &pending_path, true)
                        .await
                        .map_err(Error::from)?;
                }
                let has_pending_disk = if req.purge_storage {
                    match vfs
                        .statat(INIT, StartAnchor::Root, &pending_path, false)
                        .await
                    {
                        Ok(_) => true,
                        Err(Errno::ENOENT) => false,
                        Err(e) => return Err(Error::from(e)),
                    }
                } else {
                    false
                };
                let has_pending_mem = homed_state
                    .borrow()
                    .pending_stale_keyslots
                    .keys()
                    .any(|(u, _)| u == &req.user_name);
                let had_cloud = cloud_rec.is_some() || has_cloud_disk;
                if !had_cloud && !has_local {
                    // `R6-M21`: If a previous purging `HOMED_IOC_REMOVE` unlinked `.home` and
                    // failed while cleaning up `.pending-keyslots.json`, let a retry with
                    // `purge_storage = true` complete cleanup instead of failing `ENOENT`!
                    if req.purge_storage && (has_pending_disk || has_pending_mem) {
                        remove_pending_keyslots_state(vfs, &req.user_name)
                            .await
                            .map_err(Error::from)?;
                        homed_state
                            .borrow_mut()
                            .clear_pending_stale_keyslots_for_user(&req.user_name);
                        return serde_json::to_value(HomedRemoveResp {
                            user_name: req.user_name,
                            removed_storage: false,
                        })
                        .map_err(|_| Error::from(Errno::EIO));
                    }
                    return Err(Error::because(
                        Errno::ENOENT,
                        format!("homed user '{}' not found", req.user_name),
                    ));
                }
                // `R3-H9`: If `purge_storage` is requested for a cloud home, validate cloud volume
                // metadata + cloud store availability BEFORE unlinking ANY local image or cloud
                // public record!
                let cloud_purge_vol_id = if req.purge_storage && had_cloud {
                    let Some(ref rec) = cloud_rec else {
                        return Err(Error::because(
                            Errno::EIO,
                            "cannot purge cloud homed volume: verified public record missing",
                        ));
                    };
                    let HomedStorage::CowfsCloud { volume_id, .. } = &rec.record.storage else {
                        return Err(Error::because(
                            Errno::EINVAL,
                            "cloud homed record does not declare cowfs_cloud storage",
                        ));
                    };
                    if cloud_store.is_none() {
                        return Err(Error::because(
                            Errno::ENODEV,
                            "cloud os-cowfs store unavailable; refusing to unlink cloud home record without purging volume",
                        ));
                    }
                    Some(volume_id.clone())
                } else {
                    None
                };

                let mut removed_storage = false;
                let mut purged_local = false;
                if let (Some(volume_id), Some(store)) = (cloud_purge_vol_id, &cloud_store) {
                    match store.delete_volume(&VolumeId(volume_id)).await {
                        Ok(()) | Err(Errno::ENOENT) => {
                            removed_storage = true;
                        }
                        Err(e) => return Err(Error::from(e)),
                    }
                }
                if req.purge_storage && has_local {
                    vfs.unlinkat(INIT, StartAnchor::Root, &img, false)
                        .await
                        .map_err(Error::from)?;
                    let mp = format!("/home/{}", req.user_name);
                    let _ = vfs.unlinkat(INIT, StartAnchor::Root, &mp, true).await;
                    removed_storage = true;
                    purged_local = true;
                }
                if has_cloud_disk {
                    match vfs
                        .unlinkat(INIT, StartAnchor::Root, &cloud_rec_path, false)
                        .await
                    {
                        Ok(()) => {
                            fsync_dir_root(vfs, HOMED_CLOUD_RECORDS_DIR)
                                .await
                                .map_err(Error::from)?;
                        }
                        Err(Errno::ENOENT) => {}
                        Err(e) => return Err(Error::from(e)),
                    }
                }
                // `R6-H7`: Delete `.pending-keyslots.json` and clear in-memory stale slots ONLY
                // when local `.home` storage was ACTUALLY purged (`purge_storage && has_local`)!
                // When `purge_storage == false`, `/home/<user>.home` stays on disk and MUST keep
                // its revocation record intact for future activation!
                if purged_local {
                    remove_pending_keyslots_state(vfs, &req.user_name)
                        .await
                        .map_err(Error::from)?;
                    homed_state
                        .borrow_mut()
                        .clear_pending_stale_keyslots_for_user(&req.user_name);
                }
                homed_state
                    .borrow_mut()
                    .cloud_public_records
                    .remove(&req.user_name);
                Ok(serde_json::to_value(HomedRemoveResp {
                    user_name: req.user_name,
                    removed_storage,
                })
                .map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_EXPORT => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let req: HomedExportReq = parse_strict_ioctl_req(&arg.0)?;
                let resp = export_homed_user_core(vfs, &homed_state, req).await?;
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_IMPORT => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let req: HomedImportReq = parse_strict_ioctl_req(&arg.0)?;
                let activate = req.activate;
                let (resp, affected_nss) = import_homed_user_dynamic(
                    vfs,
                    &dm_reg,
                    &homed_state,
                    cloud_store,
                    || self.collect_extra_namespaces(vfs),
                    req,
                )
                .await?;
                if activate {
                    self.notify_namespaces_changed(vfs, &affected_nss);
                    self.refresh_local_account_caches(vfs).await;
                }
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            HOMED_IOC_ENROLL_SIGNER => {
                if caller_uid != 0 {
                    return Err(Error::from(Errno::EPERM));
                }
                let req: HomedEnrollSignerReq = parse_strict_ioctl_req(&arg.0)?;
                let resp = enroll_homed_signer_checked(
                    vfs,
                    &homed_state,
                    &req.signer,
                    volatile_mode,
                    esp_cowfs.as_ref(),
                )
                .await?;
                Ok(serde_json::to_value(resp).map_err(|_| Error::from(Errno::EIO))?)
            }
            _ => Err(Error::from(Errno::ENOTTY)),
        }
    }
}

fn encode_lower_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

async fn rollback_failed_cloud_create<F, Fut>(
    vfs: &Vfs,
    rec_path: &str,
    volume_id: &str,
    record_publish_attempted: bool,
    err: Error,
    delete_volume: F,
) -> Error
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = vfs::Result<()>>,
{
    if record_publish_attempted {
        match vfs.unlinkat(INIT, StartAnchor::Root, rec_path, false).await {
            Ok(()) => {
                // `R5-H2`: Treat a directory-fsync failure after compensating `unlinkat`
                // identically to an `unlinkat` failure — abort `delete_volume()` and surface the
                // combined error so the cloud volume is NEVER deleted while record removal isn't
                // durable!
                if let Err(sync_err) = fsync_dir_root(vfs, HOMED_CLOUD_RECORDS_DIR).await {
                    return Error::because(
                        err.errno,
                        format!(
                            "{err}; failed to durably fsync removal of published cloud record '{rec_path}' ({sync_err:?}); retained cloud volume '{volume_id}'"
                        ),
                    );
                }
            }
            Err(Errno::ENOENT) => {}
            Err(unlink_err) => {
                return Error::because(
                    err.errno,
                    format!(
                        "{err}; failed to unlink published cloud record '{rec_path}' ({unlink_err:?}); retained cloud volume '{volume_id}'"
                    ),
                );
            }
        }
    }
    if let Err(del_err) = delete_volume().await
        && del_err != Errno::ENOENT
    {
        return Error::because(
            err.errno,
            format!("{err}; compensating delete_volume('{volume_id}') failed ({del_err:?})"),
        );
    }
    err
}

#[cfg(test)]
#[allow(dead_code)]
#[path = "../tests/common/homed_vectors.rs"]
mod homed_vectors;

#[cfg(test)]
mod r3_unit_tests {
    use super::*;
    use abi::homed::{
        HOMED_RECORD_VERSION, HOMED_UID_MIN, HomedPrivileged, HomedRecord, HomedSignature,
        HomedStorage,
    };

    // Deterministic FIPS 204 ML-DSA-87 signatures (seed `[0x44u8; 32]`) over
    // `os.homed.user-record.v1` transcripts for `cloudalice` rev 1 (`old-pw`), rev 2 (`new-pw`),
    // and rev 3 (`Cloud Alice Updated`, `new-pw`).
    const CLOUD_ALICE_R1_SIG_B64: &str = "AEI99reXcWAVYIMfqLTpj-6ma0IKoLR1zTuOp54dUi4Vlw_VP-OK06fXIOeAneVT75t1gPRKWwuIDeXF1x2JwgUo3E6-yZPMFwKOfLGaSuU6B6Qucn51M5gTFNYz1YquqqPAGb-cXZs9CmYehFJl2arxvJKMwrnQZYi7DxtOBOgCf5b6wM96jRkCdjc6jJZ3STF7wDpjSW722jdisrgxCvOtUczy3fjnpRitlVzhiUwq4xJvoCvjF4Dw55w06ZBPX6rJnW_9TCkPgF-6UADDhC2JCj384CjXwQ9kexuPGQJv_XqgDU6qM5TFxq3E6hK3r2cxX1_gGU_k5UONqhMsTWWmBnJw6PX13xmrXggBKQWNIbZS32Qwm7FmXxBOWQe9_X2EQ02zYYfkAiIOc30uSagboySv2vaDLnZv5cDvXEuXRMbg9GQq5p2IOfb2pfybIbaMy_WlluOVdNhKO8xW8LYs0q6TzWiKfIsvGQWXV_oq6CKsg4QMThDmfE67x9v8Dpd9A3bg974b9CHUCAZ_Va_tY-46Zo9xJOa4ujLzdkSRqzlotrClv81CnkbHUE_oyLZUzEGzadhQf5dzTxqWV0EoUbUqq10AbJVXCNzookB2YqGybyBxkJnWnkGOC1OSxBjefBjokpGRbMBPM3jxMi6PAXw57wnjvcMbqcl06PUv7zgnHN7CTOIL8cAiSaHBJuuEmNUSFKOQuaSBRwAkXoX70mj9GUc4HITxQj6aTBAvDhFD8bEVYPYaV0_y81o8MV52QHfzEzK8p8C_-257Tew-BKKhZNhN5bEcWi59HvKogehtT2X5Rq76FPcIazjJ0p9av_ivUuuGi7DycRnkX713ZakChI-zGeFpy8BNCg5crLOBJw89P0HmWGcYWYzxQ02AuipIYH506JSwvoIVj3B70aLW3E5D4A9dEjuud4mY3Fxeo74R9090aZrkyLPSNYb_6x7N73x-hlPR5cMk4YoE6FCBKVaNzpV6cVgCF5IpO9nBo3s2rxetnpzS91HOhThNc3-DW3M-26hz5Pu46BAFNr_zj3ltBQEmiB_Wx9CV_vosPou5bH_uj2_ski95CpbOH3xs2ESadF__3nyMj16VLrJpjf7ScNH1yfpJvMOoMX5yQYsWoQIjKlI-CHMkBIhV00SwJqN0zpZfyvvJGBwiQzL_ntmHnhrvRNVVBSGDDdGqPjQfxauUZ6bHV3qBNFEWeiF-RIHfSUyYxItbecb9hYBg58k7x0XirB81TUAg6djdoWR5XSuyTV7QkLaISSjljYXvPA5WZ6gVkSsST8U7X2TYlOBYft4RQEAo5wEg6G8aeUuVOT2tWNscmIP7GMIqR4pv0JG06UNTUIyK7KFSOh9uh1_RaxC7cgJx5djT8WZRsnkG6WAqOjO-lUDJMxIsLeKuPQXN73KM1Q1k3VzGagKhUDOElwJqqfviBnAsMz3l1WAOl6D0NcvhlUf-SKs32ubxPPdnabCTJxpQuSI0kAl_lrjx9EauhdndmM07fB50xjzIHN2f34v7KBg3JLmpzvAxaleZCZ1UnR7NSD4DcuEDSv9ZHkgzsU_EwsKSMlQfFIFse1MRuDwpRNvUPA0Pys8ULRsyNHO-RQ7P8td-7JbYHiAQSjBNKRDdSSH80lDi2L3ZFeNB-dKVVjNFS07w3cluMjMOmZ-k2gO5F335ORDjID7xyEaqqVTN1Kg0kJTeha72j3RadjXzizqsBggbpRtdiG_q48a3kQgJAUNZLXkMznaKXHjcNLwljv4b0T3XY92DA2Y-IJs42M8oGQcQ0H6OcA7Int7Sm07d2gmwb7QCTRd18hMuDw0pq2beOar6buwztiifFTRQKB4r_quFqI_6oLi7W9Y06LIzkoNIAr9Jf_0y6fJ3IVAzyxQ2XzRcScXnhuChFEdCWGGqjBkE1uacAD7uRL4b3Kq5feKxssJW1nwWso88-APMzlY8AQcdvAtxy8_wbQS0HU5dNZCwn1mJSRe8ZPjeA0vXu_8HgQYNWYyEWeh3N56q2JFhGISG-j494JeqE8X7cHlALi8eFNe3rzZXU-J2Ze3eld4NUfCisfpqn0Omowx2WL-g1M-xEAfoOcL7S5XBgHIeHtVaImfVHtdZhdjx1PMqIbYkzueo2WLm-sDktgZw2TnSmY5dKXChKeEh2hQCbvTpIEAMDdIp-r8kx2rq8TA6QZqzpEKsMFEZ8Wp_gUnIuc-C1Ndm_luIO1z4ZEpDk_peuMjj-mT6iKzBGg8tEWUdG7wxk3Si9y2XweQOE4xJb8T-hQ2pGzW8rux1ktObyNN-xTj2hZKLMIAPsbmTgZLVfjiBuwtv1Z7LLIsnOfilvNdJbgwrtWVDd62BK6mCmt9FBbi7RLTfvioq7jiz4mfeaWH1-_GRTjGOCAmPinRASKwuZqs2rCeJEuRO9hWc5msvWURQ3Ty-28i4SCbMqH2Z8OS6UBLb_bZ4m-jphTOFlEXrUAuCvUqHxWVSJ_NpuXfzB85hHY85Ob7KGbfHBY2NXBMCf753H9dh6-UuwLnpKsmJOjXPCTPcBK3qpZ-aYw7o0fOH1rmV2O_0p0m1re0SPI0m49_kFxU09kcsnIgKViHy_acgz0prlAJXosi2SQ1XX2cXRU9DQ9dLfrdgdP0qcALdUvhh4Mff5tOfHvbwfF0bwOkvnTeNl1Ev4vyTsUlJSHVn8PykkrEN29VMG7k9c6l4IisbkpqQUD6ybJrTmscDa8giveYhp9R9uWuroQqPhZKHbK99bLswES9CyHGV-yxC_oq2MZOk1WcUxvfwaRBZ9ptLX9JoveOe7AFfUpdj97SFzez1V3iwlBvGNIMW0cq55RtkKsc5uZQgMcrhmU6dVBOLYVZMJJtz-RQW6vh6A5lEzqAzPMONWiAMtmHEac_OBAku53_5W48XTdcGuDAi0bmSSjFjdZO1cBEzLvsjnTDILaqlRcDobOluVZmkxtkQ6ZiNaFssTKW8ARmy2vRyD8WWGyDtAs4HidXySUtwww4B4oznQwYWSSmzJgTcYzOfKcSG79dqMFqW2wtVxd0ZBPu4JVGHNqzUtR-YuAMx2xkJfP-hEvL__gSCDzUkIFybJccTihzev9wozjfb9V4Pl32ARy8wr9QkUhM7ebJ8bvVhlNYoGh3yH_u7knXze5w9qNpKaPNm89oMXB_EwTt9udTQ88fKoxkQt2SCthZWxvGrLup2jJ_1PcJ164Pw3CIyAKmW_cc5UFbYQdVbG7dmgrsA10GbWxS-u4k5VXN7dOFPCs03qdW8Gj9iiR5N5XYMP9adHn1DD5kWoSZ0uDwGwwlVLo1SUjYCRRiruHQewIJHe6120HvwcvxtTaMsWqVR0KuH52jGpbB9FMdiyJCFMw-w0cCu35VtDCbqt60cxuK4wfl8SI5U8SDiuGapthqTZH1SxJNg1dwafncdr26aVlJTg734nxrU84birNSHbxQpHRXoMU0PmY1IvdEiTot7KamYf_yQrFGKf-T-aq7cjkZiyrkmMSlNiK9-bSd5pkwc4pLfErtH9EHDYOu8KBacIEKYlk4xYCYfD_BZe7ClsDjF82mcW0uAnTdEHjT8siGGVIe4mvBisoZNGcoKJmZGrj861eBcht9sFoHQGGCvrBSryyw76Yqu8K9NanPPTss4tXKJ3JH10OyLscwUJ00oEWfBiFdatBMUFJsEtsWgtZy1AaWOLn9kmuC-XeFN6cr1QfP5gFEiJDX0Rl2WWv-gQvnDo1oA17qQ_ePey3voH2xA1r_YVBAMs7fAHi18WoVZph-LxRmzHOUu3dSn8oPU9FvL2WhC-Uq05nPTfNL41HoZk8XUuNxb3piUpFdw0RlOf2liXq7PNEBZ21MG4z__jtYImjYBiMFKKpepV47dz4UcBwPlifkKGYj9dlNEWBWuJGFnr7aldFLlIlPUANBmEmPxSyaCHbmhTt2QSLcSwGWNSwcehUvRi3fE4sX2pjRFd1RgAbPZw6BUbzLHKDOb2oDjR-kaNyv15_xPZWJbD7JhHpn3-lf3hFDB4S59ofe9qjztabkKNNArOJY14o42-LOW9ZpbCAA3gcR8iSyGWJZEgpvaxya4RUwAcnC5wb-5aq0NPb_q6lZJAFoZ7OTQfumQ5LUOIs81SCqYvBFpSwhVOI6xfkiNBmYtVzfdl9oePB9abrPN1vMb0QHQiagx6cAKFibRgyak5rzm1u4U452tikMVls-irtcV7R8ug80yULq5cydFpoEBlQGOJF7gL_Obaft9Fm2toTjfYKQXMCAMUq9XGE7_ODVrSBo4frf-SH7A5fQWlEYIXhtEjPfr4dL3-LzH3FeBOlSOkzgAV7gQ3Y37DVugtvlL7_R87zLLorug-Fyfz-MUv1ExJiyotQlHp1b411tbsB2mm3gKhRwjbKk0XmaYOi0jJ2gIrExaD4Pm4N051_Czsb6Twyv3B_RcyUKAKLBFZu8fLgzA2Ewd_asxxyGHzK7gKLqhUDvN1WNpUN8g-JNICIkn4DnhqgYL1C9gGArGcJ89IYGeF8h38GZzjhSS8nhR_dAPWLAysubWKslRv0xmOhaI4ebn69QdpAybDwmxJVxj8qrdZphpimHalj-mRqALndey643S6VAXoiBzEOjh7fJzMHhLAUfBmvS071EGMkP2OOOCW9omacmioL9hKxf1g8WHpB_llkNn5SQEhGmWph8F0E4TsqSNCgfylVxkCHAR-NPb0DY3Mai8sODkaoQ-lKVUfYwofdPc8dsMiuMrC5Fuw9_dTs3EcBKmrhqVk7HJVirY6f3dak1wyixKJbINpAKf7HYST-zdridkrAkmnXsRCWtp8RblVM6fP4DgpK9BdYYBCrEwZEot9DTkRoSM5BIoak7PN7-10zS_g1hHIwwNfW5o9Z9aBoJFlPAQWOnV-do_pKndbQ0eDYvQ3DffVdBXZ9sk2-4jOH0gv3f42wyitfHlb6kzQHV_9uqVJvWmYM5OcoeFhihVWK3tSgu1Ikswn_KJC1Re5MrtzJo1lpzzCdVyC86Ncue58ob_51U0okTSons2u3QYKV4wW8kRDB1UuCMHl88dQoFKoc5_YeUdx2P0wp5p2hdy8_7gAkiGNbeSkugC9UOod6reEDJEIYaBJhVIs2XPynq10KqZDKA9XW0xxiI97sdtscu8e8quBUR9TLX8xAkjfBmNVJo4Cc3Q6PIZ13zT37toHrg6x2tLXYB9dodNT8l164DikZi-ALQMyBtQwd3uFWOZEWtx6j4xTLPI1zgzIr8r7oFLf2Kl08TyX4LiEeNfK2stjoVMsoRKGBfzjE0-7XZefDTTNAfIlTGnXkNdLkK2Znw6_PkbK9t1DNcpYzZ-WG8LX9VgBP1NpBVdkcIfLz3Wdu0c3qMjUW3quxy-CvICfCvyZWR4IEwJYKerU5vVF9i8ygiXCogJK8nDRrnbOqg0Fv0n1hKlfhI_Ts7vD0VLUU283UAmxNSuiH0-AqIzn7JiECqnTd5Gje1alDztzG3EzJB-qb_0lZiacuq4vnpzHpbs4fLFjoMsp821M8kT3bYE1ocuH7dIlb8BygbtcY1qunK4JKZG0yD9cCPMUfPOsL7kXQ74o_w077PJnz01QO0mRTb7hlEmrBkpmIkqW6J4EvXXjmPRPoeBgEbzGKBvsuvfKBUSzKTpVIHc0Y0KpNSIVTQ9KBTTSgVx2nd-_91ZNOK1QTOdvjFpNVOKwK0GilNZB7P-5VvL-xsIe8fjV-iHgXrMQ-4sCvp4MpgUn59ewwi3YFCDkZCKNIfpC8s4Zv4ga3qKt_Nkoj3eP5qTVWfOUd8gYF_UcNdeNboCDsroej83g1YIiEkCuYRlvAh1CsaqroM-p-v_TVZFGSBeSs0y4cGbbjA-6T4lp5D8Oomnbhr2y1cEHvKvoZAytGJ7x11c7U6ZcFFIyMPnouCoAVUEWKeb0tW5LrQ0EZ-ItUOlseAvno2CWwUquuWRvO_INYsBl5UopeXZR7-IMfJRocvIlvIX9vTRSKNQgJeez-7Cas8Co-Uqt0NO9SB8wwFWlZLIQaKBCA4E6kX-U2FsL5MbFoc7zpYUL3_r7_r_GR4qXoWbqQADCw0QFj5wlay7y9Pt9Dt49iZzg4qe1BcsSIMwjay-5ugIOHYAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAHDh0gJiowMw";
    const CLOUD_ALICE_R2_SIG_B64: &str = "NuGAswbKWJM302KL0iThc300K2OU-N1GGk-bTrizO1DHM0f_dO12_6SYt8vTVnMZjPBaf5aj2yk5Pn8ZZv7538Ki9Z4y7Td8jk8ON5xSHLiweLmjrujrTUUOeq-DFe8uuhPvZYW62ef4wsDq4jiz_w8Vd4U9fIFMFULuA79TmIu0MLb8D0YoBIhwE8Ls2XeROcc8tlrvbu0x_wdnwUrhGh-Xv4Obh2bn_yc6b8TdSa3jxu-SOU1q3JOBhsW9Hvk9flMCoBrPE3BnVY1lORYTQK_5DrPQXgfQojfb-enl4w_Or9WZAwa_CFF0o2HRS-NsrXi4dkMTyrDFrxSiWU8S6KdEuBMSK6d9iCPcmAskPVigTXTUVDgXGVSBgQHuQr_3K1L7CMH4gGXg_00oUIyZM8NfS1qyjyDoF3D4ZdU9tMuKaZxH6nqlpvuPwxjcqFz4rTTiyouYTSnb1r65jMM0h-BN0VzDcjPgO5FFEP_zC8CWc2bwxfT_xgbdQacJvv9FHFCqYSEt-5DrzEOgi-rGTpbc8JVXYVCUmc_bYOoaqdSroojZkQR86RLj9OtXss3KE3EniDrx3G3aefjQwxk0GNjOfDQSdfW1aZBHUaR2gEeeHCuV6TeHxfJpu4luwkG-1cUdQB98-uxVs94QRjINqcWE6vpnPPBY9VC4m5ymrPhz17bZFNEzweyrM6taYPA0y0vA9Zp0Ie57V9TOqop5pl1fmvbrVj8waaXyWW8QP6w1xRH8WNAnCuidTXEgLV2-JFnWkhYYQDmGDgBr7CEFGZN52FxUVyaZpZcJ-zclUTANI7yxZtQdyy4yRMeD8vSfZlrtwvAdpTHjjbGtCSL8lKjuN9ddwi_C28caOHQ1XXlqTJTUb6AxoJUWFNTjkZUZrKaom5OYEj4pP4XwFtYg2TMQXJAm2ZgmlVTBIJ9nGT-MuaqbAyxARpkgN2_w6enUdehOKbJUkxlTaHfKW3ktfT3JUV236DQZMquMTcrbJDzcN_Tx22oavRJJ38uGUHGhXAGKgjwIYHudEA8C1q1UV3NTB7WR5iB0zmSUrQUOcQPmR9YxMc4WT5EW4MTLObVVnW7IDbXwTtuOkBUxqs3jhZlSm4z9sEOZmiVft02Z-_CHdnf_4epdy1y1PjDFpyzbroCoI8n0yAJYh5ZQu8Yh2kyVDcuI9YY1Fi7OGh4kEp9mXQpTRdNvG1fXFQLWuI4uG9zY7obZr-JGP66-K8-h1lUTjtuZxbqRWI3ncdlSDWvOAIVxdageaX6X9pRFK1DzqWnOi2MAK6HsiKt5QVS1D8eCwM7uRfqOXk1JmvcntC__rrjA7Bq-o88E3U8hck-Clmejy7BhWz_eDwsQtWsDfXA_wbLNY4esE5Drnrrp3DLLJpn6NPqSIpRnJMDaEExJguNaKfYZNOsAUP_hJYaYNq9Uy1fz4Um0A2Uczx-fVGNrvmQKDmwNT_kh43UQobtm8-GIiP_4GCLe3VKQUE2OSACCQgRGOeiCtsB-fqLX66Y7MPfOaQ-ceYnwn4w3CKyzdud3n-VyUBtBIj_UodVsv4ywsOJxEXMx5oA-IO83U4DvGj9NPck0aXFDUThLTQDBdXv6uyVZa2AY0cn3xwdSw5fA5vK2ANm0U5KbQwjae3chuJktKn9yQOySwFJmRHKyjrvJj81GdkDVmcMZky6U5KlaEraeW0JqDZscuSOYgtM5oYie1kbzEg-pU6etwXSuf2qGnUCYsc60zRCwU5iuSKwVroZnxZ5uteFEBnvLPC4eyv5f-Zn597mwVH8fJp7dsc4tnROCa0ZgNZkpBpbj7HIGveM-3ZAhdj91UWDmicKkx4JajW6K4Cqiyu9zA9ys6aGcwT2zVso-YA03THBI8g886U3v4cuuOQRPtoA_r0WC9pPG7wTKKshAabIhtqGJPltm66U5DwNVceai_bXGHCQ0K460GMuWkXTmr1GPVsjdQu1NgnBSyx78Vp5Jzz1tqEWcqEWcfhnvcrOJoAPsGHD4Yoskbtyo7kcJeJ11nUH9v4GdIyelHawp3u4i4BnGQWihsAFUOwY-VbPvYmWwPGJp5uodhkX7pjLSow52V3gEIJ72Aw80At8oRYdjDTF6JmIRXI_rU5hy2ZFV0-DpLMe1F6xv0P4MKZbIlCa2NI8DyFoIb8e4a4lyEXewDf1aFeYZCOaojq2KWVwVB4sxWn8lPD2igVNztq_yP8DS3-s9twSHkbF2eW6eXXy0z1WSryR9bZ5Iz9D4vhl9UW8d9qF-z_QvSMQnTI_GgYti2VAfYcOeAjWwpDIKe2KkAw6qOcK1Uy99ssMuGaqv8_Cp6M3OVMafTEWAzNbO6QN7wh955QKAQp6V4vp7YznxuQ0goZ3GGzR3_QsYyjkj7kay-3F1anGXpTDtc6gyBx9aHoiJrHo9M6Of-fFEUnHM2Hb2LhZGUf_6uv8Vkj4w41EaSLO24nUcI0IoKOrfOELBBeGEpGwNOZji0Ec5keNsPUqD_ZDc0XPxIjTqNw6p3PaV_0zDgDFw5sLId1iR06160UCvgTSPLVFUoxFjsUwPjT1F3usbKL4FQfjj7N9Hfuc1y31PqIvbn7nzWlKT6lKoKJTSeYFCoMm9QErto8El0hWA0-3_erQi9Tb8hZNC27etIYZgbd961FC0HydICZyqvaBU_8xioU0j_kWxmwbLpugbqpkLxKtxD3oE7b4s_9LHy7_Tt88oUfu7SWEmkX41a4Toc7ZhIw4e1x7EbioAnbtk87mgOX1EDGz_QqspM3RUVHx_EsrPuB9gBF0mXGTUVcA402pz-RSItxjpk1Qd1W2iTfGoKvYMat2ETwnrHVrupXw8tCi_SqK84d_YQllgwVouQIJe-GulJ-L3QWNxViKitGTK4k5fKROiUCNz0FlyyrW36ZtfblbpIjflgqePB9yWjdP73MdRxXdlNrdH2SgbWjCz9TmcfMJvfzkTIo9L1XOnJvV5B4_75Pflyo9d3dG7C_vtd_UfH37hlt7SiMjL81CsNeWQqSF2kwwFRlom7o0RyknB9fFvmDZeIvu8E0mV2isl3aF1Tz41NjKT298ts0tOkWJ5SW9uExhyW6lYHL6QsS5v5djP-1wT2CouaKHKA0Tv0VEw-pDLhmxRm4arejr4GHFNN5K21SHK2Mf1GLWHpRqBvEKD1k66NjG6ia0l4uBw3u7tEGkaOm8zXRFv5f8S8B0YzbLifentcfi2OSq0AGodocMlYrfnQ2mkjpe45nCr2skmurAlJkDhvQ-o8v1MOgBYOYoucJyXT9G1PElJ1IeIGPvXGReiRa5MVsU8Atnx7ctpnSoMJAyWEEy1_qBEnGWs5El39VRKEhV-aurcQQcvm1ZdyjbPmETQywdlNbJ9oHMBnHWRkTbhiLNJ7pohS5POs816BqPE5kWCXqehTvsbjKOGBWImpSIqEPfiPa8GNhD23RF6u1d-hlKVjR4wnesMd9xLHuB7mJDFlFVoJVCqhdqOsxxOhe_WEh1a64Me7IuDC-icBAtoUw5w9WU0PUd1BgLzfGLwGyzxSeFd8soAWZE30XKz5Kfo1xkFCSB8RM-t9I_ndYj5Y5rVCxo4nI3jzs7nZeEhbU0wUlhTT--uY0geB7u0KjvtFzQRb5mynaSjlK5TOCTTjTzvJcmtX_OMX_iOEd8M3WUz_Xpv2b0RjMWKWxK9kRJ7I_6QTCGYMVNfAscjpyDb9JGJG_QqH3yuuVOAehmUFvaRr0krELp3YpCX_8QmDucbWuaFEAvXgN7_w5WFv9kiFxvZpIdd1DJ7kl8-EYih3al15LvDkiyKC0-f3axeXl7InHZOv6um77NvyqvqAt68Burd5GmlgnwStwTwA5ofE5rk9WEHrGkMQuspZuomfvq0W3eki69Uto3xEGbJns-tH-xMRE0rd-WDbfRTLQeKNqeFz7El55E2FnHnnVAeo40YuN6L469yyHB-1wbr3BO-sTl9fp_IJOeRS3qF9XXCt-fXxfYoEbHwNCEZu-jB08N-8T5nWiJHOfr8Wju9D1I1xANfuGiwwjssbVVHGGbTahCDkI4hdSNTzyTRrCizx_URCQZf9mBYEO-AMxK5itBQwZrqntM7F9OaHsutSw6WBrWcESgVN2n4SQr-Au_OOOR_khg_U1V4fU4wySuTeExAQBGLBRBqhdCerBa9jLhpQB-c1l-2JlY0amhqic5ChlsnXUKTIuG7eM8MU6mxBXhpmrx0LgWKGLCtMHHBQu64MkgwdHu8VtN91V3-6_iDkwobci3LIKFQTt7dt3Bi1wWrMGnshKcjoy6up3aAhs8wyqhPxehwgiKZd6sOBDAN8wnK0Jwu2LNDcKbsl5i5DtYkiENVy5SSF8D8Hwkw3zmI0d5sq_BwG8JcDdGC5VIpIV5MPJa1oYbRXZw8pZmcxvclfIAAw7OQS5Oi3NYmgrEX1VX0IVH10kBVssXH2yCzfAMB6FWhGhwJ_ZmLJxhQRUgg5X9CWME9we0Ur28wCLdYJV-ZbZEmcDepGEl2RC1EIFT6m0cbblCvGoJ1dOrlBdKMZE7drVS1H-p0Lo6nYO5ryqXdhMq1AcHp_bit5lOIYBOe91J02Lqad4J6BnDq6ndt1xwke207hKCGRsLnzVQzEYb53L8sDhghAHmKAqjwUMojt9Ep9PhoBtPmWYZPI-U2Fe-prxVMTXKT2Hee247hZakpP95MIMzvUiiP5PQnz4a1vLjOgSUqMt0KHC2rIMiow8nE-Y3gHvOH71PJ8vu68RId0FyJCbgK-2LzDzdpMNzyrfpPCDKQmqG6zQJyzB0vnlnaObNlu9oU73ocyWa5ef3WeMdm9PShmvOYVjMLX0qA8pEQcCKr_Jg44S1AwOJMIbwz78KKnmRx5yMyWVFxN8IIbGHafnZVxQGL55ASfFx45zhEg8IjObiG120K93BydHuOEleNkDRfvlJa9nafu3fXhJxnTiIYblKMTQEtrcYmSP3Q-QzUAUkN9vwo7EH2x7AMUyiop7hYYH_mp90Ll4cU0Br8pRZTZTv8is6Zw1kqacd_uXtwClTD3NUJb0Ym8qSkVSCJYOhM0_57vVZt-9YokCM1AVrSmpqMMhkgz9pGPKdM148H5K2ObGmuBempHdfj1EE22wgDvxAapKLynbgUfyDs2F1DVRth_3WBsFM3ZIxJb_XOaYbiy0HxScrvQjwrXwSUcGIc_m-dMiYH_JJdDN1euyuxnK30qzb54SAtqqh45O6nbt9nM7jLmlLx1s4zSVqrVLXjNBwm9U8-F5U8penksDYBfKcd7JSQ0a-c4dBBKXyCtAkrnUA1FdjZTVpCcIRdCDrRaIh_yTcBHt5DmGSYPLpWjhEmZ8qxrxyWvOToSCprpx2SwPP610fmJDsy03sBmfazpZgrUSmvpXqowOsIEm4-1wqHKNcNZtf1-mKLo6AQTgnV9MoWFs1eQf4_AM4fJVxeJ_qrmkevgINaQcVmjU2lVvJ97lOMXPYzg32u4CxXX2nUSTf3lWWa-VW1AN1pZFwgIefpVonTs8nW76seSbMkqvk2EJzGMrVGOWkSVComfOf3cFCc_9kuyxIkUKgAEUk2q35EMFMcXYeG_svIfQDgBiUpiGg0uNfdn786cYzkTd-SAfEBsp7mlO2wSIbd6cbxD645_kbhR967jFeUleajpt9dR1LPApsupoa0Tj3n1DNbTF2FnRR75q2XUiqAkm_D51z4MXh_OiHrDNceNwiZKEJMPi3ecvUu6Ot1d384T2q3g4Cc3DKXUn4hTBhpOoVqlE87UeDZX5LucLaLdB2U_oYP9wDy18JygjVeRnQR8n1IdZJG9GsTJwOaah8Zpd77KyqwWGyqjrIPBHnHa7k2wyT2zRjtEv7Qxnn01GXXAKzHlw9XeSqMK6V2abJLCe1mW6jIoi_GuQ8wYDEA3vnwd4oL9kGf990TYEEzLhzIu3CPJrb-GUZNPXz8Aotb7wjW5aL1uETdUwuWINfz0Vfe4qt6-t6-PO9JqvL3IksTnPELfXErH-EQTSmcv_h2qhVRcazJ3V5fH9LPZ95rC5sqYlzuS4yJlx3oQgVcYQQRIioxQVaF6u8FFRlzdpzX9QEvYJvl5x1Uc4ucub_b4wovNVRVcnuLl8bl8EZgaW2t1e7_WGFnkAAAAAAAAAAAAAAAAAAAAAACDBQaIy83Ow";
    const CLOUD_ALICE_R3_SIG_B64: &str = "BVYyMr4bBhrTUTMNdcjzakYFfr_oIb3od1XuOdN0JTOg0X4OSgnY5kg5iUjtTSIyt8WB9MJRmEHgYCY6gpTz_YUTn7ZHsEq-zcTGgNlwA78drBnRJCsrVEfFQUR9pjeaQ7AuTkVgHODvmIMvAFBbBSG3kt9DbtNP8Vf0nht6QmNF1Jdqk2FM2RAGkw1UEZrIPVc5RKbmdF8Ze3tD6K_Olzh41G5KQipMpjCyQ9sPBWOHTPGd5gpFhKxh3gnUehEch17qjYlvFumylV4Cz-eHwy5fw4JkxLteLaZQY18d1EY3iASBMkXZgW6t3Rhx0se-MzJZLtjuLR5gLSlCJYuLseZCsJ-YWVDbnsLBdu79g-Vq7LcLEb-yxSL598LaZq_0Y-r-279bhyVVCQ7dzam8HixVLrq43KM2MkMhex8DbHUhMiC8IvAD1a1NFiDdhj8knVkMeaM8_0Gjbp7q7snkvOW21Bpe81ZtU27wHG51u6zYBVmP-01o39BRVgJv0eSmve7KXVFD9DvOEnn52mWfFn1iAna2U-BLz5GXnlQebyLl1sI7MwYVwg2yVMnQgrUDnIake4JiLtsWZD-Ic_aIXVkRP3ncsN5tnv9AoHWt2vZerJDxxLKUCsEv9P9Cq6wnLH25r04P2oxfLQSI_VqPcSdaEzDztQZo2SZW-Kx2JliO3c739wClNIFNBU4DAoecXEe5fy0DXzHBlUE1YCY9t7WSvMiUjZi3c4kz6fUCdwFVqgVWQNU19KzOcg8Qc8kgMn7TiuuU17zrfIJgsFDaJZLd4xXDU3GZYTCxCyx5GQ4rHo_xpfLqoO8DcHnIQ43L9mFk2P0Ylhkx9UZ808CkAlF32qS851w_5x8P7DHf1WE-V4irysPO0_HO_eQrABiNVhwJcvMcLCXf3i0r3_0FigFkeTK-A1ZZZITigJlMAQTGC1DLVNX5gJTCmovM4VzyFZ712A-Qelal3DSfE1dckOIpcj8gQdCFLE5kjSH54570H47Ttlt-cxnfGY3As59zJTpRUquMXDpR5m9dKNkbvZBj6BgWPpAFgnluvo5blie8NES9c-tX7bSo2x_UabDhk3cLpinyrJpyPmNnmr0skaFYPlatAbspE7sbWaDBSKDWuSPtGhqHLoJU8umuf-YjC7INDV69Dor22nvl5SyqzKF8V34vZlJ0nKb0joTrvG3G7QzONO3q9HRIBUhddPnU-4EjxeYEDJrnE0aw9kHqTKchVFoPwRwMBz5QDRzDnHUKks37FjhyvqBVj4-q-F1wxb4gqDRv5OTihM0-c1fanLaLx695eo_tLK_k5A72VRvB1Q9vlHwQKdwF81Rr7Dp9jZyS_ubZQfz5WE8Ca1VkTaCbwkB_zCs0WnhTAlPulMBmgpx2BHSmVSHQ2hxMgToQaNSKO4jX40n6WvlTp-fK7ukHt59WVd4H2X_rEh39FbiKTyfZLS27T2so3b4t0IhoClHEKPWGlmUi5AxzO-osRkD-lB9V3z19KJrV92ZqVXzRYnbdmKzW9wukZwH8TBIU0A5e1SaV17UEHm9UVXYiMLEjNjm-oVJiLRmcHaTn57_I3U4eXNdtXYSuOEnAMa1pfjqvvzbvPLi1LbyYHdrpfTOz9QIKpk4qf6tAwke3g4xYEOy5UUt99WxLLGLLiZ1d6nuH216jfnEREcvwBn3yrXFzptHViEu8KWFEnW_OjGJ1gs10IjAM67biC91IF49_gruUK4iQg9ebcF40eIbq7-HD_FGAsRuHE2mKeNOsQ_C4Ouzxj3lSil-yaXomrfQNMfU2jtVcUFvo19xwqy6ZYesGNgYKDMwgVd3jgPLfy_lyDI3j_8cg-mbqgvgeWIGVF7WXGGtgnHRct0gwgYs9a40Iv7kUdKK0RPWq3MFEaTJywJ5vn87wjorfqmAJu6rn_y1LuAxoanGUz4C1gNwEyCVW3iV21KI9E2tetU1ap3WVM5cjCYfJy1rCnjq-Csh0A1oaUSBE0yOfrpJ2PEYNsGtIRdwSNgrwvMs0PrNXWqi5V7YMExAKuqV7n-eMVShDJXry0Pj_KczHAgZ7CjV2MrZDOPsc9LRwvlDUtCJBrmDjF4CmZ3ctYVN-jI2PCdct3IxOEZBv9JqUiVbLx6YFPNHZTj_O_oxlAtiSj9b1tzrIkhkisKZRcUKhl-gROK1HBcYpzr-FfI3fgiU1VjZxlTDWBJKIcEwU3PKqaTf0i4ph_jGsUPfhT7BJacisknXbpVQZKMPLotQQiD-xwmiaAasyz9OAnkwtjNkGRTniVdgUdlBmXGQGstA5hH_3TUcWKp3XuvHyLpr91lgbTJd2IJ8uMV4nBcHSvyVh4-D-EVu8uCiTFlFI8RuAIcGsDPQDwFGVCZwSL7Nv_Y4abVxof5rDabUCxeBM0K0FNuQTEcvOTFn6MplAyMLOyl1E4eW-AnCGSogUXk-wwfLhB67L1iapwZamYB-rwXduWQOnEaBAmTYCwbjidAnuf4r9BOZmla0W-xcIHTP4qVC-c7nEt_pWQNZ2tZJUV9zEZ7cyJZERdeyJI9xKhwu7Wxp6GZ4xYzQ_KgHlgBRd3cGd7Eo1rhWi_KreG72lz0jORi3Po0566kxmPki1m6FA3OWwiHN5SpLX397i2AzMiXC-5iAAaXN2R_K0_PDPxvO8ZIjV0yRUM-m5ewG8Hp1q5K2Mxf5ZyNiBbdCKwzUhxCgwjdaO1vXc65XG9rYDAs9VhbW3lSWy8UsRt_x5c7HSasmUbCPujASKkS-koex5dku4Rn1Nn3K77rPa--3PvnQIv2Wfp5Zad7RsghyDHtfepP0zcUPa-tV1LD8nEvZsKRQwmlhfGlMfR38f_pvwDOkVppPl3t3BBHDWza2-acxMFRyAXfzZdXnH6LpJgSeR_wBhUaDoDElbBeH9FAEufdKz2pjBJMwiazQvUM5bR14nWgmPTev-tVqqJHrk6SSkaeUnantr0E2IJtVpu0k4BiwvacDcwBFJ2GoLIDibVG5PQyEnVoawLspRz-3kQEZ49ziD1isqN1_YlYF7OfScnTwRUbrAZ2VWwTWpYRUzj-9c6ZrWA2QfQVKbKH07LP9yAw8lwRi6_IYElB4SWjPSPFCdXcMpbx8Wj_b5mjQsyIs2Nh2HD5AVdSHGtlSYagA4hWY7UrNDgBKcQ5n3uqcRrak3kF7BIJ6m4FEcmpjxCx1-J-jnNJvww6-w4E0Z0pgaOrAB1ciR3Byq8r5TTWFQisWrx-iu1T6AYrCWJVTOB89RP8ZeQImufVFDBDdEZ3rwQANSGERW0ZjZFjSVL0KczpNepNZrFI0N0C19OOY7JSmax3oDuXKTW1fu3Zgc4OKsd1pqsxKXMJNdYOc8rNjHeS0vOZQszp5W-mwstdWJXDnPOOcavz7Zu-OdvhKVxSFS0qspgKpQNtKSOSlHv51bAiQVJlEIfWzvq6o_WhajwbslP8_lt_xUYdMLMIx8PnOuZ1Cj8-J4vkQMILZf8CLloaASNLxHd8ZP8UCUm2kUGvjqqiqbVUO6sGU-PH5UXIjswQBIS3jN2a5R6v09BaWcINi6jFtC5bQvCUETaug_zaMMMaGIm9RoOoZ_SN6BdvAl5aU4cdl0xUqcUyrXzOnxUO6HpJLXkoxvpQR82DnL_FQxqs_piVVp2cJRgyryDB5CyHXJo1IESXZNF9qrI3nTNfhYGySA45GE6KC8jnSaIwhfvpL-rfx1l8PosPRz-E4X0x75NQgg13NVrVB8zUASH3ycLsWx0VbE1SNOdioQlCInLx6Q8jyzfwk07htn_rN1k3zsizp5SytoUunE-SpR0MH0wySPvruarlROapdGju-iUlnZjvRy5HeFHJpnb0cZhqfjflXMdozFkk8F88FIY3XbyC4EUP3NcJaKBpt7n6wux4Sf7yVfg7lFC__VN9aXVppES4amFZFtlw5O8LzxpLbqDpqvOUuaBHo2yCG3S_fYmwXJfDUxaF0su-1852RiK30BbYupV1kfDAT1tALsF9yX4KS5ow5iaZODdpuhZ_eKJvyfGDb1SfGqCkWnCiPz75jLGe8YcSWBUB-KvQ2iBGriGMD67y1OV7L08RLDhTxufhQaF2f30mz0xsW0YRWGuLkf_337QncdigWjkJVQ0xllRmshGe1pxzaq1eYx2RaWN6PIEZnf0ryg8ns0po2oecVQ--jOJUuL0XVPuPnzEXTHCuMtMkYRZpRIHzuvZcIRC_M2yuN3KYmE2rAriTC8NO0Gu7TYbK7X6RXBPLzrUS_MsFKs98VsggsbvDfWmsrI3eTJ1NhqywuAOveJjlB8vugORE058LRRR0PNZeObS0Y-Sqa_YqfM0Px0GThotCvlmBMgS4Pcxw7j6oUefXUg4jpwpHmPP3TJCgEZ4hIHb_apJw9G3JgRUfTWKzpEQgJzRoKh_jiZEzIKUwupdaSF5-I7AHBtC074y3VKpsXV0grBnf87MZmCPIePGnsv-UlsF47GD_C5FRPQNyPxMQJ3r4FQDTXSuUsmcTvLVHciG4qbyZ0577wxiZicJW1HTFt6r77wG3gVEIG4gb3gvg_Plomgq-r97QXOH0NU-508zRK5BwQNgkcm6Z7Cve78imiTR9VnGIcpaAioUi2PXnm3WD3bOGxSiguh4OzHbXWo6e09GNErFQCPnri9cR-23ztYLtNaXkd6zBdrNgigR95z9BGA_4d1cKBwWqdjnMZBHhMf09TPGuMhQNsGSq4Qrlfj7MHe_TkKtRPUig3rA5u2dNwahHwapZ22YyZM-wH2EAFdRt7pjV8SXdcgOqI6CDCbKw8hBAuGNBkY7rjKjBOHAMa6m4pAbvNv6h-dC1gfaBQhha7UiX-hoI5FRL1U2fmboU2vVOvh4Ct5_hThoUYTYXEUysNItNYau2XyKuYmvWvTwLaDjbUa9lEHF_WrMLxpNOPjKWRIF8A0sOebsYZqq6-yHpLf3GYlmg4TDHHhkBtpHI4jZ9_FdQQBDcxL5fxqBngYcg50tl36JwtMTGqV-slMtscmqfg6xQrr_Xxni729W-o21sei9OAanCe1950VvRaPbkarmCIK93m4y5BD5Qebu2_buegL1bdIipXhr6bjSoBHd9spzMNERNB4VBiZA5xY1wX2X4tnxgPFFsIMpFeK_XgEsJ7aBhBRvMgfgrLkkaGg8ElInIIc6CLn4bRrizGQD4FLIB0kuP54n9LAqmjlPQ2WS27_u6xzA5t_WxLPrItuFLGbhSnWUvaGOwKCF3pqP0B-9tJhVBarVmZBx-eGkiaA-u3B577p-SldzIgdCiXp6Z-m3eN-_S54mJCUEeARMwHx27sxJU9DtVbLWyty_CgsuYOqOHgCdcaWPku6kDhs9dO4NtvKBhAkRqueh9y3tqIx7lt_GnJ4gwhJCMqyAemeyqP4L57s4qIb-d8atSvGX9eGIlwYsPL1RNFt_cC5vqHsx1rxB6NYI4aeXilfeZkKHsWuO-tbBvjpQhYgOHZOoQhLtpUPN-6j23K3tQOvRSbETcc6Ii2nuj0vJxJp6a2A_an_xfJzCk88-0jvDM3F14Z7y1X79L9uPNSAqfsy7unukdg5ZcoptYIYRZdOXTKmlVc2lMdjYHvqek7Qr90R325ysupxpGJQ40K4-YSSD1aL9F8Qt4bHzk-3i6JFVnkZ8qhB-5D9DN8eo7INAsgkpn47hZxAD9JNTl4aXTAEDPC8XXx8e0lkDzGC20b73JN1U_NqbDS20CKkold2dc4nlHzC5QmlIdAfl7vU--z_M5IqVeq8ziHd1ZT7AMJyto6ZB10erynnJhVChOa8LsdbIJ5yOYWj_pkwUXXGmpVIioLD0WgGO5dpBUL6C2x_XRX30VN5YHjwrtBp-NUXslZpEwg5vOiakZkU_-RCgZhp19o8VAP5HyFhszhdq5lfhEx1AZDVruGaXuPsEy--bgLs-FicbhDnon-17BgpztAeDv-hyI2xLzIHhaLetr9o0nYUL5L11Ycr7O9g1bCFVJ96NjwPiIiwamksfHceChDt7ifnMpSIehgl1Ldkyh2rreJBLWhMlY-us3qR5L_7LD3w92weQUhOl8_jBAoLSldzjauxysvm9wUgQEJlhYvoChAqT7vyGRxNUJah6wRemr4FIzVWepy_wdX-EC9OpazZ6wAAAAAAAAAAAAAAAAAHFBwiKS03Pg";

    fn make_cloud_alice_record(
        key_id: &str,
        rev: u64,
        real_name: &str,
        password: &str,
        sig_b64: &str,
        include_privileged: bool,
    ) -> SignedHomedRecord {
        let phc = kernel::accounts::hash_password(password, [0x33u8; 16]);
        let priv_sec = HomedPrivileged {
            hashed_password: vec![phc],
        };
        let priv_hash = image::digest(&abi::homed::encode_homed_privileged(&priv_sec).unwrap());
        let record = HomedRecord {
            format: HOMED_RECORD_FORMAT.to_string(),
            version: HOMED_RECORD_VERSION,
            user_name: "cloudalice".to_string(),
            uid: HOMED_UID_MIN,
            gid: HOMED_UID_MIN,
            real_name: real_name.to_string(),
            home_directory: "/home/cloudalice".to_string(),
            shell: "/bin/sh".to_string(),
            member_of: vec!["wheel".to_string()],
            environment: Vec::new(),
            quota_bytes: None,
            storage: HomedStorage::CowfsCloud {
                volume_id: "home:cloudalice".to_string(),
                tenant: Some("tenant-test".to_string()),
            },
            pqc_pubkey_b64: None,
            privileged_hash_sha384: priv_hash,
            revision: rev,
            last_change_usec: 1_735_000_000_000_000 + rev,
        };
        SignedHomedRecord {
            record,
            signature: HomedSignature {
                alg: HOMED_SIG_ALG_ML_DSA_87.to_string(),
                signer_key_id: key_id.to_string(),
                sig_b64: sig_b64.to_string(),
            },
            privileged: include_privileged.then_some(priv_sec),
        }
    }

    fn make_test_signer(seed: &[u8; image::ML_DSA_87_SEED_LEN]) -> (String, Vec<u8>) {
        let pk = image::mldsa87_public_key_from_seed(seed);
        let key_id = image::key_id_hex(HOMED_SIG_ALG_ML_DSA_87, &pk);
        let signer = HomedSignerKey {
            key_id: key_id.clone(),
            alg: HOMED_SIG_ALG_ML_DSA_87.to_string(),
            public_key_b64: image::b64url_encode(&pk),
            label: Some("r3-test-signer".to_string()),
            revoked: false,
        };
        (key_id, serde_json::to_vec(&signer).unwrap())
    }

    #[test]
    fn r2_b2_flush_ordered_luks2_io_enforces_bounds_and_flush_barriers() {
        let mut io = FlushOrderedLuks2Io::new(vec![0u8; 128], 64).unwrap();
        io.seek(SeekFrom::Start(0)).unwrap();
        io.write_all(b"hdr0-data").unwrap();
        io.flush().unwrap();
        io.seek(SeekFrom::Start(32)).unwrap();
        io.write_all(b"hdr1-data").unwrap();
        io.flush().unwrap();
        assert_eq!(io.batch_count(), 2);

        // Attempting to write past `max_write_offset` (`64`, e.g. into `>= data_offset`) fails closed!
        io.seek(SeekFrom::Start(60)).unwrap();
        let err = io.write_all(b"overflow!").unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput);
    }

    #[test]
    fn r2_m15_zeroizing_value_clears_nested_strings() {
        let mut val = json!({
            "user_name": "alice",
            "old_passphrase": "secret-old-password",
            "nested": ["secret-new-password", {"k": "inner-secret"}]
        });
        zeroize_json_value(&mut val);
        assert_eq!(val, Value::Null);
    }

    #[test]
    fn r2_h11_cloud_public_record_persists_across_restart_and_remove_validates_paths_first() {
        let kernel = Kernel::new("boot-r2-h11", "inst-r2-h11").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let seed = [0x44u8; image::ML_DSA_87_SEED_LEN];
        let (key_id, signer_json) = make_test_signer(&seed);
        let signed = make_cloud_alice_record(
            &key_id,
            1,
            "Cloud Alice",
            "old-pw",
            CLOUD_ALICE_R1_SIG_B64,
            true,
        );

        vfs::now_or_never(async {
            for d in ["/var", "/var/lib", "/var/lib/os", "/home"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            {
                let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
                homed_state
                    .borrow_mut()
                    .load_pinned_signers(None, &[signer_json], &[])
                    .unwrap();
            }

            // Persist secret-free cloud metadata to `/var/lib/os/homed-cloud/cloudalice.record.json`.
            persist_cloud_public_record(&vfs, &signed).await.unwrap();
            let rec_path = canonical_cloud_record_path("cloudalice");
            let (raw, st) = read_file_capped_nofollow(&vfs, &rec_path, MAX_HOMED_RECORD_JSON_BYTES)
                .await
                .unwrap();
            assert_eq!(st.mode & 0o777, 0o644);
            let raw_text = String::from_utf8(raw).unwrap();
            assert!(
                !raw_text.contains("$argon2id$"),
                "persisted record must be secret-free"
            );

            // Simulate runtime restart: in-memory `cloud_public_records` is completely empty!
            let signers = kernel.vfs_rt.borrow().homed_state.borrow().signers.clone();
            let loaded = load_cloud_public_record(&vfs, &signers, "cloudalice")
                .await
                .unwrap()
                .expect("cloud record must be rediscovered from disk after restart");
            assert_eq!(loaded.record.user_name, "cloudalice");
            assert_eq!(loaded.record.uid, HOMED_UID_MIN);
            assert!(loaded.privileged.is_none());

            let active_registry = kernel.vfs_rt.borrow().homed_state.borrow().registry.clone();
            let scanned = scan_inactive_cloud_homes(&vfs, &signers, &active_registry).await;
            assert_eq!(scanned.len(), 1);
            assert_eq!(scanned[0].0, "cloudalice");

            // Populate in-memory map AND inject a symlink at `/home/cloudalice.home`: `HOMED_IOC_REMOVE`
            // MUST fail with `ELOOP` BEFORE erasing `cloud_public_records`!
            kernel
                .vfs_rt
                .borrow()
                .homed_state
                .borrow_mut()
                .cloud_public_records
                .insert("cloudalice".to_string(), signed.without_privileged());
            vfs.symlinkat(
                INIT,
                "/etc/passwd",
                StartAnchor::Root,
                "/home/cloudalice.home",
            )
            .await
            .unwrap();
            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, HOMED_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            let rm_err = kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_REMOVE,
                    json!({ "user_name": "cloudalice", "purge_storage": false }),
                )
                .await
                .unwrap_err();
            assert_eq!(rm_err.errno, Errno::ELOOP);
            assert!(
                kernel
                    .vfs_rt
                    .borrow()
                    .homed_state
                    .borrow()
                    .cloud_public_records
                    .contains_key("cloudalice"),
                "R2-H11: failed path check on REMOVE must NOT erase in-memory cloud record"
            );

            // Clean up symlink; valid `HOMED_IOC_REMOVE` now removes both disk metadata & map entry!
            vfs.unlinkat(INIT, StartAnchor::Root, "/home/cloudalice.home", false)
                .await
                .unwrap();
            kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_REMOVE,
                    json!({ "user_name": "cloudalice", "purge_storage": false }),
                )
                .await
                .unwrap();
            assert!(
                !kernel
                    .vfs_rt
                    .borrow()
                    .homed_state
                    .borrow()
                    .cloud_public_records
                    .contains_key("cloudalice")
            );
            assert_eq!(
                vfs.statat(INIT, StartAnchor::Root, &rec_path, false)
                    .await
                    .unwrap_err(),
                Errno::ENOENT
            );
            let _ = vfs.close(INIT, ctl_fd).await;
        })
        .unwrap();
    }

    #[test]
    fn r2_h7_passwd_and_update_revoke_sudo_timestamps_even_when_userdb_projection_fails() {
        let kernel = Kernel::new("boot-r2-h7", "inst-r2-h7").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let seed = [0x44u8; image::ML_DSA_87_SEED_LEN];
        let (key_id, signer_json) = make_test_signer(&seed);
        let r1 = make_cloud_alice_record(
            &key_id,
            1,
            "Cloud Alice",
            "old-pw",
            CLOUD_ALICE_R1_SIG_B64,
            true,
        );
        let r2 = make_cloud_alice_record(
            &key_id,
            2,
            "Cloud Alice",
            "new-pw",
            CLOUD_ALICE_R2_SIG_B64,
            true,
        );
        let r3 = make_cloud_alice_record(
            &key_id,
            3,
            "Cloud Alice Updated",
            "new-pw",
            CLOUD_ALICE_R3_SIG_B64,
            false,
        );

        vfs::now_or_never(async {
            for d in ["/var", "/var/lib", "/var/lib/os", "/home", "/run", "/run/systemd"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            // Block `/run/systemd/userdb` with a regular file so `sync_userdb_projection` fails with `ENOTDIR`!
            let blocker = vfs
                .openat(
                    INIT,
                    StartAnchor::Root,
                    HOMED_USERDB_DIR,
                    abi::O_WRONLY | abi::O_CREAT | abi::O_TRUNC,
                    0o644,
                )
                .await
                .unwrap();
            let _ = vfs.close(INIT, blocker).await;

            // Install an active in-memory home mount (`ActiveHomedFs::Mem`) with `~/.identity` at r1.
            let mem_home = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("mem-h7".into()),
                77,
                HOMED_UID_MIN,
                HOMED_UID_MIN,
                0o700,
                Box::new(|| (1, 0)),
            ));
            write_identity_in_fs(&*mem_home, &r1).await.unwrap();
            let backing = Rc::new(MountBacking::new(
                Rc::clone(&mem_home) as Rc<dyn Filesystem>,
                FsType::TmpFs,
            ));
            {
                let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
                let mut st = homed_state.borrow_mut();
                st.load_pinned_signers(None, &[signer_json], &[]).unwrap();
                st.registry
                    .register_active(r1.clone(), &[], &[], "/home/cloudalice")
                    .unwrap();
                st.active_mounts.insert(
                    "cloudalice".to_string(),
                    ActiveHomedMount {
                        mount_point: "/home/cloudalice".to_string(),
                        mount_id: MountId(999),
                        source_label: "mem-h7".to_string(),
                        mflags: MountFlags::default(),
                        locked_flags: 0,
                        backing,
                        mapper_name: None,
                        fs: ActiveHomedFs::Mem { fs: mem_home },
                    },
                );
            }

            // 1. PASSWD: Plant an active sudo timestamp for `HOMED_UID_MIN`!
            kernel
                .state
                .borrow_mut()
                .sudo_timestamps
                .insert((HOMED_UID_MIN, 0), u64::MAX);

            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, HOMED_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            let err = kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_PASSWD,
                    serde_json::to_value(HomedPasswdReq {
                        user_name: "cloudalice".to_string(),
                        old_passphrase: "old-pw".to_string(),
                        new_passphrase: "new-pw".to_string(),
                        signed_record: r2,
                    })
                    .unwrap(),
                )
                .await
                .expect_err("blocked userdb dir must return ENOTDIR");
            assert_eq!(err.errno, Errno::ENOTDIR);

            // R2-H7: Disk commit succeeded, so `sudo_timestamps` MUST ALREADY be revoked and
            // `registry` MUST reflect the rotated credential even though projection errored!
            assert!(
                !kernel
                    .state
                    .borrow()
                    .sudo_timestamps
                    .keys()
                    .any(|(u, _)| *u == HOMED_UID_MIN),
                "R2-H7: PASSWD must revoke sudo_timestamps BEFORE propagating userdb projection error"
            );
            assert_eq!(
                kernel
                    .vfs_rt
                    .borrow()
                    .homed_state
                    .borrow()
                    .registry
                    .authenticate_password("cloudalice", b"new-pw"),
                Ok(true)
            );

            // 2. UPDATE: Re-plant sudo timestamp, run metadata update rev 3 -> userdb projection
            //    still fails with `ENOTDIR`, yet sudo timestamp MUST ALREADY be revoked and
            //    `registry` MUST reflect `real_name == "Cloud Alice Updated"`!
            kernel
                .state
                .borrow_mut()
                .sudo_timestamps
                .insert((HOMED_UID_MIN, 1), u64::MAX);
            let upd_err = kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_UPDATE,
                    serde_json::to_value(HomedUpdateReq { signed_record: r3 }).unwrap(),
                )
                .await
                .expect_err("blocked userdb dir must return ENOTDIR on UPDATE");
            assert_eq!(upd_err.errno, Errno::ENOTDIR);
            assert!(
                !kernel
                    .state
                    .borrow()
                    .sudo_timestamps
                    .keys()
                    .any(|(u, _)| *u == HOMED_UID_MIN),
                "R2-H7: UPDATE must revoke sudo_timestamps BEFORE propagating userdb projection error"
            );
            assert_eq!(
                kernel
                    .vfs_rt
                    .borrow()
                    .homed_state
                    .borrow()
                    .registry
                    .get_by_name("cloudalice")
                    .unwrap()
                    .record()
                    .real_name,
                "Cloud Alice Updated"
            );
            let _ = vfs.close(INIT, ctl_fd).await;
        })
        .unwrap();
    }

    #[test]
    fn r2_h6_deactivate_rechecks_namespaces_after_commit_and_rejects_lingering_backing_ref() {
        let kernel = Kernel::new("boot-r2-h6-homed", "inst-r2-h6-homed").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
        let seed = [0x44u8; image::ML_DSA_87_SEED_LEN];
        let (key_id, _signer_json) = make_test_signer(&seed);
        let r1 = make_cloud_alice_record(
            &key_id,
            1,
            "Cloud Alice",
            "old-pw",
            CLOUD_ALICE_R1_SIG_B64,
            true,
        );

        vfs::now_or_never(async {
            for d in ["/home", "/home/cloudalice", "/run", "/run/systemd"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            let mem_home = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("mem-h6".into()),
                88,
                HOMED_UID_MIN,
                HOMED_UID_MIN,
                0o700,
                Box::new(|| (1, 0)),
            ));
            let backing = Rc::new(MountBacking::new(
                Rc::clone(&mem_home) as Rc<dyn Filesystem>,
                FsType::TmpFs,
            ));
            let sys_ns = vfs.system_namespace();
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let sys_mid = vfs
                .mount_on_namespace(
                    &sys_ns,
                    &root_cred,
                    Rc::clone(&backing),
                    None,
                    "mem-h6",
                    "/home/cloudalice",
                    MountFlags::default(),
                    0,
                    None,
                )
                .await
                .unwrap();
            // Clone an untracked session namespace inheriting `/home/cloudalice` (simulating a
            // concurrent `session_begin` cloning `sys_ns` across the deactivation await!).
            let (cloned_ns, _) = vfs.clone_namespace(&sys_ns);
            {
                let mut st = homed_state.borrow_mut();
                st.registry
                    .register_active(r1, &[], &[], "/home/cloudalice")
                    .unwrap();
                st.active_mounts.insert(
                    "cloudalice".to_string(),
                    ActiveHomedMount {
                        mount_point: "/home/cloudalice".to_string(),
                        mount_id: sys_mid,
                        source_label: "mem-h6".to_string(),
                        mflags: MountFlags::default(),
                        locked_flags: 0,
                        backing: Rc::clone(&backing),
                        mapper_name: None,
                        fs: ActiveHomedFs::Mem { fs: mem_home },
                    },
                );
            }
            drop(backing);

            // 1. If `collect_extra_nss` omits `cloned_ns`, `Rc::strong_count > 1` catches the
            //    lingering mount BEFORE `close_clean()`, rolls back `sys_ns`, and returns `EBUSY`!
            let mut effects1 = DeactivateSideEffects::default();
            let err = match deactivate_homed_user_dynamic(
                &vfs,
                &dm_reg,
                &homed_state,
                Vec::new,
                |_| false,
                "cloudalice",
                &mut effects1,
            )
            .await
            {
                Err(e) => e,
                Ok(_) => panic!("lingering untracked namespace mount must fail with EBUSY"),
            };
            assert_eq!(err.errno, Errno::EBUSY);
            assert!(homed_state.borrow().active_mounts.contains_key("cloudalice"));

            // 2. When `collect_extra_nss` returns `cloned_ns`, BOTH `sys_ns` and `cloned_ns` are
            //    unmounted atomically and deactivation succeeds cleanly!
            let mut effects2 = DeactivateSideEffects::default();
            let (uid, resp) = deactivate_homed_user_dynamic(
                &vfs,
                &dm_reg,
                &homed_state,
                || vec![Rc::clone(&cloned_ns)],
                |_| false,
                "cloudalice",
                &mut effects2,
            )
            .await
            .unwrap();
            assert_eq!(uid, HOMED_UID_MIN);
            assert!(resp.deactivated);
            assert!(!homed_state.borrow().active_mounts.contains_key("cloudalice"));
        })
        .unwrap();
    }

    /// Test-only `Filesystem` wrapper over `MemFs` that delegates all ops, optionally failing
    /// `write_at` with `Errno::EIO` once `fail_writes_after` hits `Some(0)` (optionally scoped to
    /// offsets `< max_fault_offset` so LUKS2 header writes can be faulted independently of CowFS
    /// payload writes!).
    struct FaultInjectMemFs {
        inner: Rc<vfs::memfs::MemFs>,
        fail_writes_after: Rc<RefCell<Option<usize>>>,
        max_fault_offset: Rc<RefCell<Option<u64>>>,
        on_write_arm: Option<Rc<RefCell<Option<usize>>>>,
        fail_sync_after: Rc<RefCell<Option<usize>>>,
        fail_writes_remaining: Option<Rc<RefCell<usize>>>,
    }

    impl vfs::Filesystem for FaultInjectMemFs {
        fn id(&self) -> &abi::fs::FsId {
            self.inner.id()
        }
        fn capabilities(&self) -> abi::contract::FsCapabilities {
            self.inner.capabilities()
        }
        fn root(&self) -> abi::fs::Handle {
            self.inner.root()
        }
        fn lookup<'a>(
            &'a self,
            cred: &'a Cred,
            parent: &'a abi::fs::Handle,
            name: &'a str,
        ) -> vfs::BoxFuture<'a, abi::fs::Entry> {
            self.inner.lookup(cred, parent, name)
        }
        fn parent<'a>(
            &'a self,
            cred: &'a Cred,
            dir: &'a abi::fs::Handle,
        ) -> vfs::BoxFuture<'a, Option<(abi::fs::Entry, String)>> {
            self.inner.parent(cred, dir)
        }
        fn metadata<'a>(
            &'a self,
            cred: &'a Cred,
            h: &'a abi::fs::Handle,
        ) -> vfs::BoxFuture<'a, abi::fs::Metadata> {
            self.inner.metadata(cred, h)
        }
        fn setattr<'a>(
            &'a self,
            cred: &'a Cred,
            h: &'a abi::fs::Handle,
            attr: &'a vfs::SetAttr,
        ) -> vfs::BoxFuture<'a, abi::fs::Metadata> {
            self.inner.setattr(cred, h, attr)
        }
        fn read_dir<'a>(
            &'a self,
            cred: &'a Cred,
            dir: &'a abi::fs::Handle,
        ) -> vfs::BoxFuture<'a, Vec<vfs::DirEntry>> {
            self.inner.read_dir(cred, dir)
        }
        fn read_link<'a>(
            &'a self,
            cred: &'a Cred,
            h: &'a abi::fs::Handle,
        ) -> vfs::BoxFuture<'a, String> {
            self.inner.read_link(cred, h)
        }
        fn create<'a>(
            &'a self,
            cred: &'a Cred,
            parent: &'a abi::fs::Handle,
            name: &'a str,
            mode: u16,
            opts: &'a vfs::OpenOptions,
        ) -> vfs::BoxFuture<'a, (abi::fs::Entry, vfs::OpenRef)> {
            self.inner.create(cred, parent, name, mode, opts)
        }
        fn mkdir<'a>(
            &'a self,
            cred: &'a Cred,
            parent: &'a abi::fs::Handle,
            name: &'a str,
            mode: u16,
        ) -> vfs::BoxFuture<'a, abi::fs::Entry> {
            self.inner.mkdir(cred, parent, name, mode)
        }
        fn mknod<'a>(
            &'a self,
            cred: &'a Cred,
            parent: &'a abi::fs::Handle,
            name: &'a str,
            mode: u16,
            rdev: &'a str,
        ) -> vfs::BoxFuture<'a, abi::fs::Entry> {
            self.inner.mknod(cred, parent, name, mode, rdev)
        }
        fn symlink<'a>(
            &'a self,
            cred: &'a Cred,
            parent: &'a abi::fs::Handle,
            name: &'a str,
            target: &'a str,
        ) -> vfs::BoxFuture<'a, abi::fs::Entry> {
            self.inner.symlink(cred, parent, name, target)
        }
        fn link<'a>(
            &'a self,
            cred: &'a Cred,
            target: &'a abi::fs::Handle,
            dir: &'a abi::fs::Handle,
            name: &'a str,
        ) -> vfs::BoxFuture<'a, abi::fs::Entry> {
            self.inner.link(cred, target, dir, name)
        }
        fn unlink<'a>(
            &'a self,
            cred: &'a Cred,
            parent: &'a abi::fs::Handle,
            name: &'a str,
        ) -> vfs::BoxFuture<'a, ()> {
            self.inner.unlink(cred, parent, name)
        }
        fn rmdir<'a>(
            &'a self,
            cred: &'a Cred,
            parent: &'a abi::fs::Handle,
            name: &'a str,
        ) -> vfs::BoxFuture<'a, ()> {
            self.inner.rmdir(cred, parent, name)
        }
        fn rename<'a>(
            &'a self,
            cred: &'a Cred,
            old_p: &'a abi::fs::Handle,
            old_n: &'a str,
            new_p: &'a abi::fs::Handle,
            new_n: &'a str,
            flags: abi::fs::RenameFlags,
        ) -> vfs::BoxFuture<'a, ()> {
            self.inner.rename(cred, old_p, old_n, new_p, new_n, flags)
        }
        fn getxattr<'a>(
            &'a self,
            cred: &'a Cred,
            h: &'a abi::fs::Handle,
            name: &'a str,
        ) -> vfs::BoxFuture<'a, Vec<u8>> {
            self.inner.getxattr(cred, h, name)
        }
        fn setxattr<'a>(
            &'a self,
            cred: &'a Cred,
            h: &'a abi::fs::Handle,
            name: &'a str,
            value: &'a [u8],
            flags: vfs::XattrFlags,
        ) -> vfs::BoxFuture<'a, ()> {
            self.inner.setxattr(cred, h, name, value, flags)
        }
        fn listxattr<'a>(
            &'a self,
            cred: &'a Cred,
            h: &'a abi::fs::Handle,
        ) -> vfs::BoxFuture<'a, Vec<String>> {
            self.inner.listxattr(cred, h)
        }
        fn removexattr<'a>(
            &'a self,
            cred: &'a Cred,
            h: &'a abi::fs::Handle,
            name: &'a str,
        ) -> vfs::BoxFuture<'a, ()> {
            self.inner.removexattr(cred, h, name)
        }
        fn statfs<'a>(&'a self, cred: &'a Cred) -> vfs::BoxFuture<'a, vfs::StatFs> {
            self.inner.statfs(cred)
        }
        fn open<'a>(
            &'a self,
            cred: &'a Cred,
            h: &'a abi::fs::Handle,
            opts: &'a vfs::OpenOptions,
        ) -> vfs::BoxFuture<'a, vfs::OpenRef> {
            self.inner.open(cred, h, opts)
        }
        fn open_metadata<'a>(
            &'a self,
            open: &'a vfs::OpenRef,
        ) -> vfs::BoxFuture<'a, abi::fs::Metadata> {
            self.inner.open_metadata(open)
        }
        fn read_at<'a>(
            &'a self,
            open: &'a vfs::OpenRef,
            buf: &'a mut [u8],
            off: u64,
        ) -> vfs::BoxFuture<'a, usize> {
            self.inner.read_at(open, buf, off)
        }
        fn write_at<'a>(
            &'a self,
            open: &'a vfs::OpenRef,
            buf: &'a [u8],
            at: vfs::WriteAt,
        ) -> vfs::BoxFuture<'a, vfs::Written> {
            let matches_off = match (*self.max_fault_offset.borrow(), at) {
                (Some(limit), vfs::WriteAt::Offset(off)) => off < limit,
                (Some(_), _) => false,
                (None, _) => true,
            };
            if matches_off {
                let mut rem = self.fail_writes_after.borrow_mut();
                if let Some(left) = rem.as_mut() {
                    if *left == 0 {
                        if let Some(ref budget) = self.fail_writes_remaining {
                            let mut b = budget.borrow_mut();
                            if *b > 0 {
                                *b -= 1;
                                if *b == 0 {
                                    *rem = None;
                                }
                                return Box::pin(async { Err(Errno::EIO) });
                            }
                        } else {
                            return Box::pin(async { Err(Errno::EIO) });
                        }
                    } else {
                        *left -= 1;
                    }
                }
            }
            if let Some(ref arm) = self.on_write_arm {
                *arm.borrow_mut() = Some(0);
            }
            self.inner.write_at(open, buf, at)
        }
        fn set_len<'a>(&'a self, open: &'a vfs::OpenRef, size: u64) -> vfs::BoxFuture<'a, ()> {
            self.inner.set_len(open, size)
        }
        fn sync_all<'a>(&'a self, open: &'a vfs::OpenRef) -> vfs::BoxFuture<'a, ()> {
            let mut rem = self.fail_sync_after.borrow_mut();
            if let Some(left) = rem.as_mut() {
                if *left == 0 {
                    return Box::pin(async { Err(Errno::EIO) });
                }
                *left -= 1;
            }
            drop(rem);
            self.inner.sync_all(open)
        }
        fn release<'a>(&'a self, open: &'a vfs::OpenRef) -> vfs::BoxFuture<'a, ()> {
            self.inner.release(open)
        }
        fn walk<'a>(
            &'a self,
            cred: &'a Cred,
            start: &'a abi::fs::Handle,
            names: &'a [String],
        ) -> vfs::BoxFuture<'a, vfs::Walked> {
            self.inner.walk(cred, start, names)
        }
        fn lock<'a>(
            &'a self,
            open: &'a vfs::OpenRef,
            family: vfs::LockFamily,
            kind: vfs::LockKind,
            range: vfs::LockRange,
        ) -> vfs::BoxFuture<'a, ()> {
            self.inner.lock(open, family, kind, range)
        }
        fn try_lock<'a>(
            &'a self,
            open: &'a vfs::OpenRef,
            family: vfs::LockFamily,
            kind: vfs::LockKind,
            range: vfs::LockRange,
        ) -> vfs::BoxFuture<'a, ()> {
            self.inner.try_lock(open, family, kind, range)
        }
        fn unlock<'a>(
            &'a self,
            open: &'a vfs::OpenRef,
            family: vfs::LockFamily,
            range: vfs::LockRange,
        ) -> vfs::BoxFuture<'a, ()> {
            self.inner.unlock(open, family, range)
        }
        fn test_lock<'a>(
            &'a self,
            open: &'a vfs::OpenRef,
            kind: vfs::LockKind,
            range: vfs::LockRange,
        ) -> vfs::BoxFuture<'a, Option<vfs::Conflict>> {
            self.inner.test_lock(open, kind, range)
        }
    }

    const ALICE_LUKS_UUID: &str = "11111111-2222-3333-4444-555555555555";
    const ALICE_OLD_PASS: &str = "alice-luks2-passphrase-123";
    const ALICE_NEW_PASS: &str = "alice-rotated-passphrase-456";

    fn make_alice_luks_vector_records() -> (
        Vec<u8>,
        SignedHomedRecord,
        SignedHomedRecord,
        SignedHomedRecord,
    ) {
        let seed = [0x11u8; image::ML_DSA_87_SEED_LEN];
        let (key_id, signer_json) = make_test_signer(&seed);
        let old_priv = HomedPrivileged {
            hashed_password: vec![kernel::accounts::hash_password(ALICE_OLD_PASS, [0xAAu8; 16])],
        };
        let new_priv = HomedPrivileged {
            hashed_password: vec![kernel::accounts::hash_password(ALICE_NEW_PASS, [0xBBu8; 16])],
        };
        let old_sha = image::digest(&abi::homed::encode_homed_privileged(&old_priv).unwrap());
        let new_sha = image::digest(&abi::homed::encode_homed_privileged(&new_priv).unwrap());
        let mk_rec = |rev: u64, ts: u64, real_name: &str, sha: &str| HomedRecord {
            format: HOMED_RECORD_FORMAT.to_string(),
            version: HOMED_RECORD_VERSION,
            user_name: "alice".to_string(),
            uid: 60_001,
            gid: 60_001,
            real_name: real_name.to_string(),
            home_directory: "/home/alice".to_string(),
            shell: "/bin/sh".to_string(),
            member_of: vec!["wheel".to_string()],
            environment: Vec::new(),
            quota_bytes: None,
            storage: HomedStorage::Luks2 {
                image_path: "/home/alice.home".to_string(),
                luks_uuid: ALICE_LUKS_UUID.to_string(),
                luks_cipher: abi::homed::HOMED_LUKS_CIPHER.to_string(),
                luks_volume_key_size: abi::homed::HOMED_LUKS_VOLUME_KEY_SIZE,
            },
            pqc_pubkey_b64: None,
            privileged_hash_sha384: sha.to_string(),
            revision: rev,
            last_change_usec: ts,
        };
        let mk_signed = |record: HomedRecord, sig_b64: &str, priv_opt: Option<HomedPrivileged>| {
            SignedHomedRecord {
                record,
                signature: HomedSignature {
                    alg: HOMED_SIG_ALG_ML_DSA_87.to_string(),
                    signer_key_id: key_id.clone(),
                    sig_b64: sig_b64.to_string(),
                },
                privileged: priv_opt,
            }
        };
        let r1 = mk_signed(
            mk_rec(1, 1_735_000_000_000_000, "Alice Homed", &old_sha),
            homed_vectors::ALICE_REV1_SIG_B64,
            Some(old_priv.clone()),
        );
        let r2_same_pw = mk_signed(
            mk_rec(2, 1_735_000_001_000_000, "Alice Homed", &old_sha),
            homed_vectors::ALICE_REV2_SIG_B64,
            Some(old_priv),
        );
        let r2_new_pw = mk_signed(
            mk_rec(2, 1_735_000_002_000_000, "Alice Homed", &new_sha),
            homed_vectors::ALICE_REV2_NEWPW_SIG_B64,
            Some(new_priv),
        );
        (signer_json, r1, r2_same_pw, r2_new_pw)
    }

    #[test]
    fn r4_b2_luks2_update_never_rolls_back_identity_after_commit_and_revokes_sudo() {
        let kernel = Kernel::new("boot-r4-b2", "inst-r4-b2").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
        let (signer_json, rec_v1, rec_v2, _) = make_alice_luks_vector_records();

        vfs::now_or_never(async {
            for d in ["/etc", "/home", "/run", "/run/systemd"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            write_file_atomic_root(&vfs, "/etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n", 0o644, false)
                .await
                .unwrap();
            write_file_atomic_root(&vfs, "/etc/group", b"root:x:0:\nwheel:x:10:\n", 0o644, false)
                .await
                .unwrap();

            // Mount a fault-injecting `MemFs` at `/home` so we can fail LUKS2 Batch 2 header write
            // (`off < data_offset`) AFTER CowFS `~/.identity` commit succeeds (`off >= data_offset`)!
            let fail_after = Rc::new(RefCell::new(None));
            let max_fault_off = Rc::new(RefCell::new(None));
            let home_mem = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("r4-b2-home".into()),
                71,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let home_fault_fs = Rc::new(FaultInjectMemFs {
                inner: Rc::clone(&home_mem),
                fail_writes_after: Rc::clone(&fail_after),
                max_fault_offset: Rc::clone(&max_fault_off),
                on_write_arm: None,
                fail_sync_after: Rc::new(RefCell::new(None)),
                fail_writes_remaining: None,
            });
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(home_fault_fs, FsType::TmpFs)),
                None,
                "fault-home",
                "/home",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            homed_state
                .borrow_mut()
                .load_pinned_signers(None, &[signer_json], &[])
                .unwrap();

            // Create and activate LUKS2 home `alice` at rev 1.
            create_luks2_home_image(
                &vfs,
                &dm_reg,
                &rec_v1,
                ALICE_OLD_PASS.as_bytes(),
                ALICE_LUKS_UUID,
                MIN_HOMED_IMAGE_BYTES,
            )
            .await
            .unwrap();
            activate_homed_user_core(
                &vfs,
                &dm_reg,
                &homed_state,
                None,
                &[],
                "alice",
                Some(ALICE_OLD_PASS.as_bytes()),
            )
            .await
            .unwrap();

            // Plant sudo timestamp and inject a LUKS2 header-area write fault AFTER Batch 1
            // (primary header at offset 0 succeeds; secondary header at offset `hdr_size` fails `EIO`,
            // while CowFS `~/.identity` commit at `>= data_offset` succeeds cleanly!).
            let img_for_off = open_file_ref_root(&vfs, "/home/alice.home", abi::O_RDONLY)
                .await
                .unwrap();
            let (luks_info, _, _) = read_luks2_info_and_tokens_from_file(&img_for_off)
                .await
                .unwrap();
            let _ = img_for_off.close().await;
            kernel
                .state
                .borrow_mut()
                .sudo_timestamps
                .insert((60_001, 0), u64::MAX);
            *max_fault_off.borrow_mut() = Some(luks_info.data_offset);
            *fail_after.borrow_mut() = Some(1);

            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, HOMED_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            let err = kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_UPDATE,
                    serde_json::to_value(HomedUpdateReq {
                        signed_record: rec_v2,
                    })
                    .unwrap(),
                )
                .await
                .expect_err("R3-B2: injected LUKS2 Batch 2 write failure must surface error");
            assert_eq!(err.errno, Errno::EIO);
            *fail_after.borrow_mut() = None;

            // 1. Live registry & sudo timestamps MUST reflect the committed rev 2 identity!
            assert_eq!(
                homed_state
                    .borrow()
                    .registry
                    .get_by_name("alice")
                    .unwrap()
                    .record()
                    .revision,
                2,
                "R3-B2: registry must retain committed rev 2 after LUKS2 write failure"
            );
            assert!(
                !kernel
                    .state
                    .borrow()
                    .sudo_timestamps
                    .keys()
                    .any(|(u, _)| *u == 60_001),
                "R3-B2: sudo_timestamps must be revoked even when LUKS2 token write fails"
            );

            // 2. `~/.identity` MUST NOT have been rolled back — deactivate & re-activate MUST
            //    succeed cleanly with NO `RollbackRejected` lockout!
            let _ = vfs.close(INIT, ctl_fd).await;
            deactivate_homed_user_core(&vfs, &dm_reg, &homed_state, "alice", false)
                .await
                .unwrap();
            let act = activate_homed_user_core(
                &vfs,
                &dm_reg,
                &homed_state,
                None,
                &[],
                "alice",
                Some(ALICE_OLD_PASS.as_bytes()),
            )
            .await
            .expect("R3-B2: re-activation must succeed without RollbackRejected lockout");
            assert_eq!(act.user.revision, 2);
            deactivate_homed_user_core(&vfs, &dm_reg, &homed_state, "alice", false)
                .await
                .unwrap();
        })
        .unwrap();
    }

    #[test]
    fn r4_h2_passwd_phase2_fail_kills_new_slot_and_phase3_fail_prunes_stale_slot() {
        let kernel = Kernel::new("boot-r4-h2", "inst-r4-h2").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
        let (signer_json, rec_v1, _, rec_v2) = make_alice_luks_vector_records();

        vfs::now_or_never(async {
            for d in ["/etc", "/home", "/run", "/run/systemd"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            write_file_atomic_root(&vfs, "/etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n", 0o644, false)
                .await
                .unwrap();
            write_file_atomic_root(&vfs, "/etc/group", b"root:x:0:\nwheel:x:10:\n", 0o644, false)
                .await
                .unwrap();

            let fail_after = Rc::new(RefCell::new(None));
            let max_fault_off = Rc::new(RefCell::new(None));
            let home_mem = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("r4-h2-home".into()),
                72,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let home_fault_fs = Rc::new(FaultInjectMemFs {
                inner: Rc::clone(&home_mem),
                fail_writes_after: Rc::clone(&fail_after),
                max_fault_offset: Rc::clone(&max_fault_off),
                on_write_arm: None,
                fail_sync_after: Rc::new(RefCell::new(None)),
                fail_writes_remaining: None,
            });
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(home_fault_fs, FsType::TmpFs)),
                None,
                "fault-home-h2",
                "/home",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            homed_state
                .borrow_mut()
                .load_pinned_signers(None, &[signer_json], &[])
                .unwrap();
            create_luks2_home_image(
                &vfs,
                &dm_reg,
                &rec_v1,
                ALICE_OLD_PASS.as_bytes(),
                ALICE_LUKS_UUID,
                MIN_HOMED_IMAGE_BYTES,
            )
            .await
            .unwrap();

            // 1. Transient Phase 2 failure test: fail ONLY the first write (`fail_writes_remaining = 1`)
            //    on `bad_mem` so Phase 2 `write_identity` fails with `EIO`, while rollback
            //    `write_identity_raw(&old_id_bytes)` + `commit()` BOTH return `Ok(())` (`rb_ok == true`)!
            //    `R4-B2`: Because rollback durably restored `old_id_bytes`, `new_slot_id` MUST be killed!
            let id_fail_after = Rc::new(RefCell::new(None));
            let id_fail_budget = Rc::new(RefCell::new(1usize));
            let bad_mem_inner = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("r4-h2-bad-mem".into()),
                73,
                60_001,
                60_001,
                0o700,
                Box::new(|| (1, 0)),
            ));
            write_identity_in_fs(&*bad_mem_inner, &rec_v1)
                .await
                .unwrap();
            *id_fail_after.borrow_mut() = Some(0);
            let bad_mem: Rc<dyn Filesystem> = Rc::new(FaultInjectMemFs {
                inner: Rc::clone(&bad_mem_inner),
                fail_writes_after: Rc::clone(&id_fail_after),
                max_fault_offset: Rc::new(RefCell::new(None)),
                on_write_arm: None,
                fail_sync_after: Rc::new(RefCell::new(None)),
                fail_writes_remaining: Some(Rc::clone(&id_fail_budget)),
            });
            let bad_backing = Rc::new(MountBacking::new(Rc::clone(&bad_mem), FsType::TmpFs));
            {
                let mut st = homed_state.borrow_mut();
                st.registry
                    .register_active(rec_v1.clone(), &[], &[], "/home/alice")
                    .unwrap();
                st.active_mounts.insert(
                    "alice".to_string(),
                    ActiveHomedMount {
                        mount_point: "/home/alice".to_string(),
                        mount_id: MountId(800),
                        source_label: "mem".to_string(),
                        mflags: MountFlags::default(),
                        locked_flags: 0,
                        backing: bad_backing,
                        mapper_name: None,
                        fs: ActiveHomedFs::Mem {
                            fs: Rc::clone(&bad_mem),
                        },
                    },
                );
            }

            let mut committed = None;
            let p2_err = passwd_homed_user_tracked(
                &vfs,
                &homed_state,
                0,
                HomedPasswdReq {
                    user_name: "alice".to_string(),
                    old_passphrase: ALICE_OLD_PASS.to_string(),
                    new_passphrase: ALICE_NEW_PASS.to_string(),
                    signed_record: rec_v2.clone(),
                },
                &mut committed,
            )
            .await
            .expect_err("Phase 2 write_identity must fail EIO on fault-injected active_fs");
            assert!(committed.is_none());
            assert_eq!(p2_err.errno, Errno::EIO);

            // Inspect the LUKS2 image directly: `ALICE_NEW_PASS` MUST NOT unlock (new_slot_id
            // was killed because rollback succeeded!) and `ALICE_OLD_PASS` MUST STILL unlock!
            let img_file = open_file_ref_root(&vfs, "/home/alice.home", abi::O_RDWR)
                .await
                .unwrap();
            let sz = img_file.metadata().await.unwrap().size;
            assert!(
                crate::linux_boot::stream_open_luks2(&img_file, sz, ALICE_NEW_PASS.as_bytes())
                    .await
                    .is_err(),
                "R4-B2: unaccepted new_slot_id MUST be killed once old_id_bytes rollback succeeds"
            );
            assert!(
                crate::linux_boot::stream_open_luks2(&img_file, sz, ALICE_OLD_PASS.as_bytes())
                    .await
                    .is_ok(),
                "R4-B2: original keyslot must remain intact after Phase 2 rollback"
            );
            let _ = img_file.close().await;

            // 2. Phase 3 failure test: swap `bad_mem` to arm `fail_after = Some(0)` on
            //    `home_fault_fs` right during Phase 2 so Phase 3 `kill_keyslot` fails `EIO`,
            //    recording `("alice", ALICE_LUKS_UUID) -> old_slot_id` in `pending_stale_keyslots`.
            //    Then clear fault & prune stale keyslot -> `ALICE_OLD_PASS` is wiped cleanly!
            let arm_mem: Rc<dyn Filesystem> = Rc::new(FaultInjectMemFs {
                inner: Rc::clone(&bad_mem_inner),
                fail_writes_after: Rc::new(RefCell::new(None)),
                max_fault_offset: Rc::new(RefCell::new(None)),
                on_write_arm: Some(Rc::clone(&fail_after)),
                fail_sync_after: Rc::new(RefCell::new(None)),
                fail_writes_remaining: None,
            });
            homed_state
                .borrow_mut()
                .active_mounts
                .get_mut("alice")
                .unwrap()
                .fs = ActiveHomedFs::Mem { fs: arm_mem };
            *fail_after.borrow_mut() = None;
            let mut committed3 = None;
            let p3_err = passwd_homed_user_tracked(
                &vfs,
                &homed_state,
                0,
                HomedPasswdReq {
                    user_name: "alice".to_string(),
                    old_passphrase: ALICE_OLD_PASS.to_string(),
                    new_passphrase: ALICE_NEW_PASS.to_string(),
                    signed_record: rec_v2,
                },
                &mut committed3,
            )
            .await
            .expect_err("Phase 3 kill_keyslot must fail on injected EIO");
            assert_eq!(p3_err.errno, Errno::EIO);
            assert_eq!(committed3, Some(60_001));
            assert!(
                !homed_state
                    .borrow()
                    .pending_stale_keyslots
                    .get(&("alice".to_string(), ALICE_LUKS_UUID.to_string()))
                    .is_none_or(Vec::is_empty),
                "R4-H4: failed Phase 3 must track superseded keyslot under (user_name, luks_uuid)"
            );
            *fail_after.borrow_mut() = None;

            let img_file2 = open_file_ref_root(&vfs, "/home/alice.home", abi::O_RDWR)
                .await
                .unwrap();
            let unlocked_new =
                crate::linux_boot::stream_open_luks2(&img_file2, sz, ALICE_NEW_PASS.as_bytes())
                    .await
                    .unwrap();
            prune_pending_stale_keyslots(
                &vfs,
                &homed_state,
                &img_file2,
                "alice",
                ALICE_LUKS_UUID,
                &unlocked_new.keyslot_id,
            )
            .await;
            assert!(
                homed_state.borrow().pending_stale_keyslots.is_empty(),
                "R4-H4: stale keyslot must be drained once pruned"
            );
            assert!(
                crate::linux_boot::stream_open_luks2(&img_file2, sz, ALICE_OLD_PASS.as_bytes())
                    .await
                    .is_err(),
                "R3-H2: superseded old_slot_id must be wiped after prune"
            );
            assert!(
                crate::linux_boot::stream_open_luks2(&img_file2, sz, ALICE_NEW_PASS.as_bytes())
                    .await
                    .is_ok(),
                "R3-H2: rotated new_slot_id must remain valid"
            );
            let _ = img_file2.close().await;
        })
        .unwrap();
    }

    #[test]
    fn r4_h8_deactivate_busy_mapper_stays_trackable_and_userdb_fail_runs_side_effects() {
        let kernel = Kernel::new("boot-r4-h8", "inst-r4-h8").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
        let (signer_json, rec, _, _) = make_alice_luks_vector_records();

        vfs::now_or_never(async {
            for d in ["/etc", "/home", "/run", "/run/systemd"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            write_file_atomic_root(&vfs, "/etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n", 0o644, false)
                .await
                .unwrap();
            write_file_atomic_root(&vfs, "/etc/group", b"root:x:0:\nwheel:x:10:\n", 0o644, false)
                .await
                .unwrap();
            homed_state
                .borrow_mut()
                .load_pinned_signers(None, &[signer_json], &[])
                .unwrap();
            create_luks2_home_image(
                &vfs,
                &dm_reg,
                &rec,
                ALICE_OLD_PASS.as_bytes(),
                ALICE_LUKS_UUID,
                MIN_HOMED_IMAGE_BYTES,
            )
            .await
            .unwrap();
            activate_homed_user_core(
                &vfs,
                &dm_reg,
                &homed_state,
                None,
                &[],
                "alice",
                Some(ALICE_OLD_PASS.as_bytes()),
            )
            .await
            .unwrap();

            // Hold an extra `acquire_mount` guard on `home-alice` so `dm_reg.remove_mapping`
            // fails with `EBUSY`!
            let (_extra_dev, extra_guard) = dm_reg.acquire_mount("home-alice", false).unwrap();
            kernel
                .state
                .borrow_mut()
                .sudo_timestamps
                .insert((60_001, 0), u64::MAX);

            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, HOMED_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            let busy_err = kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_DEACTIVATE,
                    serde_json::to_value(HomedDeactivateReq {
                        user_name: "alice".to_string(),
                    })
                    .unwrap(),
                )
                .await
                .expect_err("R3-H8: busy dm-crypt mapper must fail EBUSY");
            assert_eq!(busy_err.errno, Errno::EBUSY);
            // User MUST stay registered + tracked in `pending_mapper_cleanup`, sudo revoked,
            // and `HOMED_IOC_REMOVE` MUST stay blocked (`EBUSY`)!
            assert!(homed_state.borrow().registry.get_by_name("alice").is_some());
            assert!(homed_state.borrow().pending_mapper_cleanup.contains_key("alice"));
            assert!(
                !kernel
                    .state
                    .borrow()
                    .sudo_timestamps
                    .keys()
                    .any(|(u, _)| *u == 60_001),
                "R3-H8: sudo_timestamps must be revoked even when mapper removal fails EBUSY"
            );
            let rm_err = kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_REMOVE,
                    serde_json::to_value(HomedRemoveReq {
                        user_name: "alice".to_string(),
                        purge_storage: true,
                    })
                    .unwrap(),
                )
                .await
                .expect_err("R3-H8: REMOVE must fail EBUSY while pending mapper cleanup exists");
            assert_eq!(rm_err.errno, Errno::EBUSY);

            // Release the extra mapper holder -> retry `HOMED_IOC_DEACTIVATE` MUST succeed!
            drop(extra_guard);
            // Also block `/run/systemd/userdb` with a regular file to verify userdb failure STILL
            // unregisters + revokes sudo timestamps!
            let _ = vfs.unlinkat(INIT, StartAnchor::Root, HOMED_USERDB_PASSWD, false).await;
            let _ = vfs.unlinkat(INIT, StartAnchor::Root, HOMED_USERDB_GROUP, false).await;
            let _ = vfs.unlinkat(INIT, StartAnchor::Root, HOMED_USERDB_DIR, true).await;
            write_file_atomic_root(&vfs, HOMED_USERDB_DIR, b"block", 0o644, false)
                .await
                .unwrap();
            kernel
                .state
                .borrow_mut()
                .sudo_timestamps
                .insert((60_001, 1), u64::MAX);

            let userdb_err = kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_DEACTIVATE,
                    serde_json::to_value(HomedDeactivateReq {
                        user_name: "alice".to_string(),
                    })
                    .unwrap(),
                )
                .await
                .expect_err("blocked userdb dir must surface ENOTDIR");
            assert_eq!(userdb_err.errno, Errno::ENOTDIR);
            assert!(
                dm_reg.get_device("home-alice").is_none(),
                "R3-H8: retry deactivation must remove dm-crypt mapping"
            );
            assert!(
                homed_state.borrow().registry.get_by_name("alice").is_some(),
                "R4-M14: user must stay registered until userdb projection publishes removal"
            );
            assert!(
                homed_state
                    .borrow()
                    .pending_userdb_unregister
                    .contains("alice"),
                "R4-M14: failed userdb projection must track user in pending_userdb_unregister"
            );
            assert!(homed_state.borrow().pending_mapper_cleanup.is_empty());
            assert!(
                !kernel
                    .state
                    .borrow()
                    .sudo_timestamps
                    .keys()
                    .any(|(u, _)| *u == 60_001),
                "R3-H8: sudo_timestamps must be revoked even when sync_userdb_projection fails"
            );
            // Unblock `/run/systemd/userdb` -> retry `HOMED_IOC_DEACTIVATE` succeeds and unregisters!
            vfs.unlinkat(INIT, StartAnchor::Root, HOMED_USERDB_DIR, false)
                .await
                .unwrap();
            kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_DEACTIVATE,
                    serde_json::to_value(HomedDeactivateReq {
                        user_name: "alice".to_string(),
                    })
                    .unwrap(),
                )
                .await
                .expect("R4-M14: retry deactivation after unblocking userdb must succeed");
            assert!(homed_state.borrow().registry.get_by_name("alice").is_none());
            assert!(homed_state.borrow().pending_userdb_unregister.is_empty());
            let _ = vfs.close(INIT, ctl_fd).await;
        })
        .unwrap();
    }

    #[test]
    fn r4_h9_cloud_remove_preserves_record_on_offline_or_corrupt_record() {
        let kernel = Kernel::new("boot-r4-h9", "inst-r4-h9").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
        let seed = [0x44u8; image::ML_DSA_87_SEED_LEN];
        let (key_id, signer_json) = make_test_signer(&seed);
        let r1 = make_cloud_alice_record(
            &key_id,
            1,
            "Cloud Alice",
            "old-pw",
            CLOUD_ALICE_R1_SIG_B64,
            false,
        );

        vfs::now_or_never(async {
            for d in ["/home", "/var", "/var/lib", "/var/lib/os"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            homed_state
                .borrow_mut()
                .load_pinned_signers(None, &[signer_json], &[])
                .unwrap();

            // 1. Offline (`cloud_store == None`): persist signed public record, then call
            //    `HOMED_IOC_REMOVE { purge_storage: true }` -> MUST fail `ENODEV` and NOT unlink
            //    `/var/lib/os/homed-cloud/cloudalice.record.json`!
            persist_cloud_public_record(&vfs, &r1).await.unwrap();
            let rec_path = canonical_cloud_record_path("cloudalice");
            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, HOMED_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            let err = kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_REMOVE,
                    serde_json::to_value(HomedRemoveReq {
                        user_name: "cloudalice".to_string(),
                        purge_storage: true,
                    })
                    .unwrap(),
                )
                .await
                .expect_err("R3-H9: offline cloud purge must fail ENODEV");
            assert_eq!(err.errno, Errno::ENODEV);
            assert!(
                vfs.statat(INIT, StartAnchor::Root, &rec_path, false)
                    .await
                    .is_ok(),
                "R3-H9: cloud public record must NOT be unlinked when volume deletion cannot run"
            );

            // 2. Corrupt/tampered record on disk -> `HOMED_IOC_REMOVE` MUST propagate error
            //    (NOT swallow read/verify errors into `None`!) and NOT unlink the file!
            let bad_path = canonical_cloud_record_path("badcloud");
            write_file_atomic_root(&vfs, &bad_path, b"{corrupt json", 0o644, false)
                .await
                .unwrap();
            let corrupt_err = kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_REMOVE,
                    serde_json::to_value(HomedRemoveReq {
                        user_name: "badcloud".to_string(),
                        purge_storage: true,
                    })
                    .unwrap(),
                )
                .await
                .expect_err("R3-H9: corrupt cloud record must propagate parse/verify error");
            assert_ne!(corrupt_err.errno, Errno::ENOENT);
            assert!(
                vfs.statat(INIT, StartAnchor::Root, &bad_path, false)
                    .await
                    .is_ok(),
                "R3-H9: corrupt cloud record must NOT be unlinked when verification fails"
            );
            let _ = vfs.close(INIT, ctl_fd).await;
        })
        .unwrap();
    }

    #[test]
    fn r5_b2_passwd_indeterminate_commit_sync_error_retains_both_keyslots() {
        let kernel = Kernel::new("boot-r5-b2", "inst-r5-b2").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
        let (signer_json, rec_v1, _, rec_v2) = make_alice_luks_vector_records();

        vfs::now_or_never(async {
            for d in ["/etc", "/home", "/run", "/run/systemd"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            write_file_atomic_root(&vfs, "/etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n", 0o644, false)
                .await
                .unwrap();
            write_file_atomic_root(&vfs, "/etc/group", b"root:x:0:\nwheel:x:10:\n", 0o644, false)
                .await
                .unwrap();

            let fail_sync_after = Rc::new(RefCell::new(None));
            let home_mem = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("r5-b2-home".into()),
                74,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let home_fault_fs = Rc::new(FaultInjectMemFs {
                inner: Rc::clone(&home_mem),
                fail_writes_after: Rc::new(RefCell::new(None)),
                max_fault_offset: Rc::new(RefCell::new(None)),
                on_write_arm: None,
                fail_sync_after: Rc::clone(&fail_sync_after),
                fail_writes_remaining: None,
            });
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(home_fault_fs, FsType::TmpFs)),
                None,
                "fault-home-r5-b2",
                "/home",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            homed_state
                .borrow_mut()
                .load_pinned_signers(None, &[signer_json], &[])
                .unwrap();
            create_luks2_home_image(
                &vfs,
                &dm_reg,
                &rec_v1,
                ALICE_OLD_PASS.as_bytes(),
                ALICE_LUKS_UUID,
                MIN_HOMED_IMAGE_BYTES,
            )
            .await
            .unwrap();
            activate_homed_user_core(
                &vfs,
                &dm_reg,
                &homed_state,
                None,
                &[],
                "alice",
                Some(ALICE_OLD_PASS.as_bytes()),
            )
            .await
            .unwrap();

            // Phase 1 `stream_add_keyslot_luks2` issues `sync_all` per batch (2 batches = 2
            // header flushes) + 1 final `img_file.sync_all()`. Let Phase 1's 3 syncs succeed,
            // then fail ALL subsequent `sync_all` calls (`EIO`) — so Phase 2 `commit_tx_group()`
            // writes the new `~/.identity` superblock and then `backing.0.sync_all()` fails `EIO`,
            // AND rollback `active_fs.commit()` ALSO fails `EIO`!
            *fail_sync_after.borrow_mut() = Some(3);
            let mut committed = None;
            let err = passwd_homed_user_tracked(
                &vfs,
                &homed_state,
                0,
                HomedPasswdReq {
                    user_name: "alice".to_string(),
                    old_passphrase: ALICE_OLD_PASS.to_string(),
                    new_passphrase: ALICE_NEW_PASS.to_string(),
                    signed_record: rec_v2,
                },
                &mut committed,
            )
            .await
            .expect_err("R4-B2: post-superblock sync_all EIO must fail Phase 2");
            assert_eq!(err.errno, Errno::EIO);
            assert!(committed.is_none());
            *fail_sync_after.borrow_mut() = None;

            // BOTH `old_slot_id` AND `new_slot_id` MUST remain alive so whichever `~/.identity`
            // landed on disk stays 100% unlockable!
            let img_file = open_file_ref_root(&vfs, "/home/alice.home", abi::O_RDONLY)
                .await
                .unwrap();
            let sz = img_file.metadata().await.unwrap().size;
            assert!(
                crate::linux_boot::stream_open_luks2(&img_file, sz, ALICE_OLD_PASS.as_bytes())
                    .await
                    .is_ok(),
                "R4-B2: old_slot_id must stay alive on indeterminate Phase 2 commit/sync error"
            );
            assert!(
                crate::linux_boot::stream_open_luks2(&img_file, sz, ALICE_NEW_PASS.as_bytes())
                    .await
                    .is_ok(),
                "R4-B2: new_slot_id must NOT be killed when Phase 2 rollback commit/sync fails"
            );
            let _ = img_file.close().await;
            deactivate_homed_user_core(&vfs, &dm_reg, &homed_state, "alice", false)
                .await
                .unwrap();
        })
        .unwrap();
    }

    #[test]
    fn r5_h4_pending_stale_keyslots_scoped_by_uuid_and_never_kills_live_unlocked_slot() {
        let kernel = Kernel::new("boot-r5-h4", "inst-r5-h4").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
        let (signer_json, rec_v1, _, _) = make_alice_luks_vector_records();

        vfs::now_or_never(async {
            for d in ["/etc", "/home", "/run", "/run/systemd"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            write_file_atomic_root(&vfs, "/etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n", 0o644, false)
                .await
                .unwrap();
            write_file_atomic_root(&vfs, "/etc/group", b"root:x:0:\nwheel:x:10:\n", 0o644, false)
                .await
                .unwrap();
            homed_state
                .borrow_mut()
                .load_pinned_signers(None, &[signer_json], &[])
                .unwrap();

            // Create a multi-slot replacement `/home/alice.home` image (slot "0" = OLD, slot "1" = NEW).
            create_luks2_home_image(
                &vfs,
                &dm_reg,
                &rec_v1,
                ALICE_OLD_PASS.as_bytes(),
                ALICE_LUKS_UUID,
                MIN_HOMED_IMAGE_BYTES,
            )
            .await
            .unwrap();
            let img_file = open_file_ref_root(&vfs, "/home/alice.home", abi::O_RDWR)
                .await
                .unwrap();
            let sz = img_file.metadata().await.unwrap().size;
            let (_old_slot, added_slot) = add_luks2_passphrase_keyslot_on_file(
                &img_file,
                ALICE_OLD_PASS.as_bytes(),
                ALICE_NEW_PASS.as_bytes(),
                &KdfParams::default(),
            )
            .await
            .unwrap();
            assert_ne!(added_slot, "0");
            let _ = img_file.close().await;

            // Queue stale slot "0" under BOTH an unrelated old image UUID AND the same UUID!
            {
                let mut st = homed_state.borrow_mut();
                st.record_pending_stale_keyslot(
                    "alice",
                    "99999999-8888-7777-6666-555555555555",
                    "0",
                );
                st.record_pending_stale_keyslot("alice", ALICE_LUKS_UUID, "0");
            }

            // Activate using slot "0" (`ALICE_OLD_PASS`): `keep_slot_id == "0"` MUST protect slot "0"
            // AND the unrelated-UUID queue entry MUST NOT touch this image!
            activate_homed_user_core(
                &vfs,
                &dm_reg,
                &homed_state,
                None,
                &[],
                "alice",
                Some(ALICE_OLD_PASS.as_bytes()),
            )
            .await
            .unwrap();
            let img_check = open_file_ref_root(&vfs, "/home/alice.home", abi::O_RDONLY)
                .await
                .unwrap();
            assert!(
                crate::linux_boot::stream_open_luks2(&img_check, sz, ALICE_OLD_PASS.as_bytes())
                    .await
                    .is_ok(),
                "R4-H4: live unlocked slot 0 MUST NEVER be killed on activation"
            );
            assert!(
                crate::linux_boot::stream_open_luks2(&img_check, sz, ALICE_NEW_PASS.as_bytes())
                    .await
                    .is_ok(),
                "R4-H4: second slot must remain intact"
            );
            let _ = img_check.close().await;
            // The matching-UUID entry for live slot "0" was dropped as live, while the unrelated
            // UUID entry stays scoped to its own UUID until explicitly cleared.
            assert!(
                !homed_state
                    .borrow()
                    .pending_stale_keyslots
                    .contains_key(&("alice".to_string(), ALICE_LUKS_UUID.to_string()))
            );
            assert!(homed_state.borrow().pending_stale_keyslots.contains_key(&(
                "alice".to_string(),
                "99999999-8888-7777-6666-555555555555".to_string()
            )));

            // Deactivate and `HOMED_IOC_REMOVE` -> MUST clear ALL pending stale entries for `"alice"`!
            deactivate_homed_user_core(&vfs, &dm_reg, &homed_state, "alice", false)
                .await
                .unwrap();
            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, HOMED_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_REMOVE,
                    serde_json::to_value(HomedRemoveReq {
                        user_name: "alice".to_string(),
                        purge_storage: true,
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
            assert!(
                homed_state.borrow().pending_stale_keyslots.is_empty(),
                "R4-H4: HOMED_IOC_REMOVE must clear all pending_stale_keyslots for user"
            );

            // Re-seed stale slot for `"alice"`, then `HOMED_IOC_CREATE` -> MUST also clear!
            homed_state.borrow_mut().record_pending_stale_keyslot(
                "alice",
                "99999999-8888-7777-6666-555555555555",
                "0",
            );
            kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_CREATE,
                    serde_json::to_value(HomedCreateReq {
                        signed_record: rec_v1,
                        passphrase: Some(ALICE_OLD_PASS.to_string()),
                        image_size_bytes: Some(MIN_HOMED_IMAGE_BYTES),
                        activate: false,
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
            assert!(
                homed_state.borrow().pending_stale_keyslots.is_empty(),
                "R4-H4: HOMED_IOC_CREATE must clear all pending_stale_keyslots for user"
            );
            let _ = vfs.close(INIT, ctl_fd).await;
        })
        .unwrap();
    }

    #[test]
    fn r5_h2_cloud_create_rollback_and_remove_fsync_propagation() {
        let kernel = Kernel::new("boot-r5-h2", "inst-r5-h2").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
        let seed = [0x44u8; image::ML_DSA_87_SEED_LEN];
        let (key_id, signer_json) = make_test_signer(&seed);
        let r1 = make_cloud_alice_record(
            &key_id,
            1,
            "Cloud Alice",
            "old-pw",
            CLOUD_ALICE_R1_SIG_B64,
            false,
        );

        vfs::now_or_never(async {
            for d in ["/home", "/var", "/var/lib", "/var/lib/os", HOMED_CLOUD_RECORDS_DIR] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            let fail_sync_after = Rc::new(RefCell::new(None));
            let cloud_mem = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("r5-h2-cloud-dir".into()),
                75,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let cloud_fault_fs = Rc::new(FaultInjectMemFs {
                inner: Rc::clone(&cloud_mem),
                fail_writes_after: Rc::new(RefCell::new(None)),
                max_fault_offset: Rc::new(RefCell::new(None)),
                on_write_arm: None,
                fail_sync_after: Rc::clone(&fail_sync_after),
                fail_writes_remaining: None,
            });
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(cloud_fault_fs, FsType::TmpFs)),
                None,
                "fault-cloud-records",
                HOMED_CLOUD_RECORDS_DIR,
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            homed_state
                .borrow_mut()
                .load_pinned_signers(None, &[signer_json], &[])
                .unwrap();

            // 1. `R4-H2` CREATE rollback: `.record.json` already renamed into place before
            //    `fsync_dir_root` failed -> `rollback_failed_cloud_create` MUST unlink `.record.json`
            //    BEFORE invoking `delete_volume`, AND propagate any `delete_volume` failure!
            persist_cloud_public_record(&vfs, &r1).await.unwrap();
            let rec_path = canonical_cloud_record_path("cloudalice");
            let saw_unlinked_before_delete = Rc::new(RefCell::new(false));
            let saw_clone = Rc::clone(&saw_unlinked_before_delete);
            let vfs_c = vfs.clone();
            let rec_path_c = rec_path.clone();
            let err = rollback_failed_cloud_create(
                &vfs,
                &rec_path,
                "home:cloudalice",
                true,
                Error::from(Errno::EIO),
                move || async move {
                    *saw_clone.borrow_mut() = matches!(
                        vfs_c.statat(INIT, StartAnchor::Root, &rec_path_c, false).await,
                        Err(Errno::ENOENT)
                    );
                    Err(Errno::EIO)
                },
            )
            .await;
            assert!(
                *saw_unlinked_before_delete.borrow(),
                "R4-H2: .record.json must be unlinked BEFORE compensating delete_volume runs"
            );
            assert!(
                err.to_string().contains("compensating delete_volume"),
                "R4-H2: compensating delete_volume failure must be surfaced, got: {err}"
            );

            // 2. `R4-H2` REMOVE: `fsync_dir_root` failure after unlinking `.record.json` MUST be
            //    propagated (never discarded with `let _ = ...`)!
            persist_cloud_public_record(&vfs, &r1).await.unwrap();
            *fail_sync_after.borrow_mut() = Some(0);
            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, HOMED_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            let rm_err = kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_REMOVE,
                    serde_json::to_value(HomedRemoveReq {
                        user_name: "cloudalice".to_string(),
                        purge_storage: false,
                    })
                    .unwrap(),
                )
                .await
                .expect_err("R4-H2: HOMED_IOC_REMOVE must propagate fsync_dir_root EIO");
            assert_eq!(rm_err.errno, Errno::EIO);
            *fail_sync_after.borrow_mut() = None;
            let _ = vfs.close(INIT, ctl_fd).await;
        })
        .unwrap();
    }

    #[test]
    fn r5_m14_deactivate_close_clean_error_retains_active_mount_until_retry_succeeds() {
        let kernel = Kernel::new("boot-r5-m14", "inst-r5-m14").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
        let (signer_json, rec_v1, _, _) = make_alice_luks_vector_records();

        vfs::now_or_never(async {
            for d in ["/etc", "/home", "/run", "/run/systemd"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            write_file_atomic_root(&vfs, "/etc/passwd", b"root:x:0:0:root:/root:/bin/sh\n", 0o644, false)
                .await
                .unwrap();
            write_file_atomic_root(&vfs, "/etc/group", b"root:x:0:\nwheel:x:10:\n", 0o644, false)
                .await
                .unwrap();
            let fail_sync_after = Rc::new(RefCell::new(None));
            let home_mem = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("r5-m14-home".into()),
                76,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let home_fault_fs = Rc::new(FaultInjectMemFs {
                inner: Rc::clone(&home_mem),
                fail_writes_after: Rc::new(RefCell::new(None)),
                max_fault_offset: Rc::new(RefCell::new(None)),
                on_write_arm: None,
                fail_sync_after: Rc::clone(&fail_sync_after),
                fail_writes_remaining: None,
            });
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(home_fault_fs, FsType::TmpFs)),
                None,
                "fault-home-r5-m14",
                "/home",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            homed_state
                .borrow_mut()
                .load_pinned_signers(None, &[signer_json], &[])
                .unwrap();
            create_luks2_home_image(
                &vfs,
                &dm_reg,
                &rec_v1,
                ALICE_OLD_PASS.as_bytes(),
                ALICE_LUKS_UUID,
                MIN_HOMED_IMAGE_BYTES,
            )
            .await
            .unwrap();
            activate_homed_user_core(
                &vfs,
                &dm_reg,
                &homed_state,
                None,
                &[],
                "alice",
                Some(ALICE_OLD_PASS.as_bytes()),
            )
            .await
            .unwrap();

            // Flush any initial post-activation dirty state first so pre-unmount `commit()`
            // performs exactly 1 `backing.0.sync_all()` (0 dirty tx flushes), then inject `EIO`
            // on the very next `sync_all()` inside post-unmount `active_mnt.fs.close_clean()`!
            let active_fs_pre = homed_state
                .borrow()
                .active_mounts
                .get("alice")
                .unwrap()
                .fs
                .clone();
            active_fs_pre.commit().await.unwrap();
            *fail_sync_after.borrow_mut() = Some(1);
            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, HOMED_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            let err = kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_DEACTIVATE,
                    serde_json::to_value(HomedDeactivateReq {
                        user_name: "alice".to_string(),
                    })
                    .unwrap(),
                )
                .await
                .expect_err("R4-M14: close_clean EIO must surface error");
            assert_eq!(err.errno, Errno::EIO);
            assert!(
                homed_state.borrow().pending_close_cleanup.contains_key("alice"),
                "R4-M14: failed close_clean must retain active_mnt in pending_close_cleanup"
            );
            assert!(
                dm_reg.get_device("home-alice").is_some(),
                "R4-M14: dm-crypt mapper must NOT be removed while close_clean is pending"
            );
            assert!(homed_state.borrow().registry.get_by_name("alice").is_some());
            let rm_err = kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_REMOVE,
                    serde_json::to_value(HomedRemoveReq {
                        user_name: "alice".to_string(),
                        purge_storage: true,
                    })
                    .unwrap(),
                )
                .await
                .expect_err("R4-M14: REMOVE must fail EBUSY while close_clean is pending");
            assert_eq!(rm_err.errno, Errno::EBUSY);

            // Clear sync fault -> retry `HOMED_IOC_DEACTIVATE` completes cleanly!
            *fail_sync_after.borrow_mut() = None;
            kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_DEACTIVATE,
                    serde_json::to_value(HomedDeactivateReq {
                        user_name: "alice".to_string(),
                    })
                    .unwrap(),
                )
                .await
                .expect("R4-M14: retry deactivation after clearing sync fault must succeed");
            assert!(homed_state.borrow().pending_close_cleanup.is_empty());
            assert!(homed_state.borrow().pending_mapper_cleanup.is_empty());
            assert!(homed_state.borrow().pending_userdb_unregister.is_empty());
            assert!(dm_reg.get_device("home-alice").is_none());
            assert!(homed_state.borrow().registry.get_by_name("alice").is_none());
            let _ = vfs.close(INIT, ctl_fd).await;
        })
        .unwrap();
    }

    #[test]
    fn r6_h2_rollback_failed_cloud_create_aborts_delete_on_fsync_dir_failure() {
        let kernel = Kernel::new("boot-r6-h2", "inst-r6-h2").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let seed = [0x44u8; image::ML_DSA_87_SEED_LEN];
        let (key_id, _) = make_test_signer(&seed);
        let r1 = make_cloud_alice_record(
            &key_id,
            1,
            "Cloud Alice",
            "old-pw",
            CLOUD_ALICE_R1_SIG_B64,
            false,
        );

        vfs::now_or_never(async {
            for d in ["/home", "/var", "/var/lib", "/var/lib/os", HOMED_CLOUD_RECORDS_DIR] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            let fail_sync_after = Rc::new(RefCell::new(None));
            let cloud_mem = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("r6-h2-cloud-dir".into()),
                79,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let cloud_fault_fs = Rc::new(FaultInjectMemFs {
                inner: Rc::clone(&cloud_mem),
                fail_writes_after: Rc::new(RefCell::new(None)),
                max_fault_offset: Rc::new(RefCell::new(None)),
                on_write_arm: None,
                fail_sync_after: Rc::clone(&fail_sync_after),
                fail_writes_remaining: None,
            });
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(cloud_fault_fs, FsType::TmpFs)),
                None,
                "fault-cloud-r6-h2",
                HOMED_CLOUD_RECORDS_DIR,
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            persist_cloud_public_record(&vfs, &r1).await.unwrap();
            let rec_path = canonical_cloud_record_path("cloudalice");
            // Arm `fsync_dir_root` failure (`EIO`) immediately so compensating dir fsync fails!
            *fail_sync_after.borrow_mut() = Some(0);
            let delete_called = Rc::new(RefCell::new(false));
            let del_flag = Rc::clone(&delete_called);
            let err = rollback_failed_cloud_create(
                &vfs,
                &rec_path,
                "home:cloudalice",
                true,
                Error::because(Errno::EIO, "initial persist fsync failed"),
                move || async move {
                    *del_flag.borrow_mut() = true;
                    Ok(())
                },
            )
            .await;
            assert!(
                !*delete_called.borrow(),
                "R5-H2: delete_volume() MUST NOT run when compensating fsync_dir_root fails!"
            );
            assert!(
                err.to_string().contains("failed to durably fsync removal")
                    && err.to_string().contains("retained cloud volume"),
                "R5-H2: combined error must report fsync failure & retained volume, got: {err}"
            );
        })
        .unwrap();
    }

    #[test]
    fn r6_h5_failed_activate_rollback_detaches_inherited_cloned_session_mounts() {
        let kernel = Kernel::new("boot-r6-h5", "inst-r6-h5").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
        let (signer_json, rec_v1, _, _) = make_alice_luks_vector_records();

        vfs::now_or_never(async {
            for d in ["/home", "/run", "/run/systemd", "/run/systemd/userdb"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            homed_state
                .borrow_mut()
                .load_pinned_signers(None, &[signer_json], &[])
                .unwrap();
            create_luks2_home_image(
                &vfs,
                &dm_reg,
                &rec_v1,
                ALICE_OLD_PASS.as_bytes(),
                ALICE_LUKS_UUID,
                MIN_HOMED_IMAGE_BYTES,
            )
            .await
            .unwrap();

            // Build a broken session namespace `bad_ns` whose root lacks `/home` so the catch-up
            // loop's `mount_on_namespace(&bad_ns, ...)` fails `ENOENT`!
            let bad_root_fs = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("r6-h5-bad-ns".into()),
                81,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let bad_root_backing = Rc::new(MountBacking::new(
                Rc::clone(&bad_root_fs) as Rc<dyn Filesystem>,
                FsType::TmpFs,
            ));
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let sys_ns = vfs.system_namespace();
            let (bad_ns, _) = vfs.clone_namespace(&sys_ns);
            // Unmount `/home` isn't mounted, so replace `/home` inside `bad_ns` with a regular file
            // mounted or simply clone a separate namespace with `bad_root_backing` at `/home/alice`
            // blocked by making `/home` a non-directory mount!
            let empty_dir_fs = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("r6-h5-empty-home".into()),
                82,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            vfs.mount_on_namespace(
                &bad_ns,
                &root_cred,
                Rc::new(MountBacking::new(empty_dir_fs, FsType::TmpFs)),
                None,
                "empty-home",
                "/home",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();
            let _ = bad_root_backing;

            // Simulate the EXACT `R5-H5` race: on the FIRST `collect_extra_nss()` call (right
            // after `sys_ns` mounts `/home/alice`!), clone `sys_ns` into `cloned_ns` (inheriting
            // `/home/alice` with the SAME `Rc<MountBacking>` so `already_present == true` and
            // `cloned_ns` is NOT pushed to `mounted_in`!) AND return `[cloned_ns, bad_ns]` so
            // `bad_ns` fails `mount_on_namespace(..., "/home/alice")` with `ENOENT`!
            let cloned_ns_holder: Rc<RefCell<Option<Rc<RefCell<MountNamespace>>>>> =
                Rc::new(RefCell::new(None));
            let cloned_ref = Rc::clone(&cloned_ns_holder);
            let vfs_for_cb = vfs.clone();
            let bad_ns_for_cb = Rc::clone(&bad_ns);
            let collect_nss = move || {
                let mut guard = cloned_ref.borrow_mut();
                let cloned = guard
                    .get_or_insert_with(|| vfs_for_cb.clone_namespace(&vfs_for_cb.system_namespace()).0)
                    .clone();
                vec![cloned, Rc::clone(&bad_ns_for_cb)]
            };

            let err = match activate_homed_user_dynamic(
                &vfs,
                &dm_reg,
                &homed_state,
                None,
                collect_nss,
                "alice",
                Some(ALICE_OLD_PASS.as_bytes()),
            )
            .await
            {
                Ok(_) => panic!("R5-H5: bad_ns missing /home/alice must fail activation and roll back"),
                Err(e) => e,
            };
            assert_eq!(err.errno, Errno::ENOENT);

            // CRITICAL `R5-H5` assertions:
            // 1. `cloned_ns` (which inherited `/home/alice` via `clone_namespace` and was NEVER
            //    in `mounted_in`) MUST have ZERO mounts for `/dev/mapper/home-alice`!
            let cloned_ns = cloned_ns_holder
                .borrow()
                .clone()
                .expect("cloned_ns created during activation");
            let cloned_still_has_home = cloned_ns
                .borrow()
                .mounts()
                .values()
                .any(|m| m.source == "/dev/mapper/home-alice");
            assert!(
                !cloned_still_has_home,
                "R5-H5: rollback MUST detach inherited home mount from cloned_ns before close_clean!"
            );
            let sys_still_has_home = vfs
                .system_namespace()
                .borrow()
                .mounts()
                .values()
                .any(|m| m.source == "/dev/mapper/home-alice");
            assert!(!sys_still_has_home, "R5-H5: sys_ns must have no leftover home mount");

            // 2. Because `cloned_ns` detached its `Rc<MountBacking>` (dropping `DmMountGuard`),
            //    `dm_reg.remove_mapping` MUST have succeeded cleanly (ZERO leaked busy mapper)!
            assert!(
                dm_reg.get_device("home-alice").is_none(),
                "R5-H5: dm-crypt mapper home-alice MUST be removed cleanly after rollback!"
            );
            assert!(homed_state.borrow().active_mounts.is_empty());
            assert!(homed_state.borrow().registry.get_by_name("alice").is_none());
        })
        .unwrap();
    }

    #[test]
    fn r6_h10_durable_pending_keyslots_reconcile_across_reboot_phase2_and_phase3() {
        const RECOVERY_PASS: &str = "r6-h10-untracked-recovery-passphrase";

        let kernel = Kernel::new("boot-r6-h10", "inst-r6-h10").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let (signer_json, rec_v1, _, rec_v2) = make_alice_luks_vector_records();

        vfs::now_or_never(async {
            for d in ["/home", "/run", "/run/systemd", "/run/systemd/userdb"] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            let fail_writes_after = Rc::new(RefCell::new(None));
            let fail_sync_after = Rc::new(RefCell::new(None));
            let home_inner = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("r6-h10-home".into()),
                83,
                0,
                0,
                0o755,
                Box::new(|| (1, 0)),
            ));
            let home_fault_fs = Rc::new(FaultInjectMemFs {
                inner: Rc::clone(&home_inner),
                fail_writes_after: Rc::clone(&fail_writes_after),
                max_fault_offset: Rc::new(RefCell::new(None)),
                on_write_arm: None,
                fail_sync_after: Rc::clone(&fail_sync_after),
                fail_writes_remaining: None,
            });
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            vfs.mount_on_namespace(
                &vfs.system_namespace(),
                &root_cred,
                Rc::new(MountBacking::new(home_fault_fs, FsType::TmpFs)),
                None,
                "fault-home-r6-h10",
                "/home",
                MountFlags::default(),
                0,
                None,
            )
            .await
            .unwrap();

            let state_boot1 = Rc::new(RefCell::new(HomedManagerState::new()));
            state_boot1
                .borrow_mut()
                .load_pinned_signers(None, std::slice::from_ref(&signer_json), &[])
                .unwrap();

            create_luks2_home_image(
                &vfs,
                &dm_reg,
                &rec_v1,
                ALICE_OLD_PASS.as_bytes(),
                ALICE_LUKS_UUID,
                MIN_HOMED_IMAGE_BYTES,
            )
            .await
            .unwrap();

            // Enroll a separate legitimate untracked recovery keyslot on `/home/alice.home`!
            {
                let img = open_file_ref_root(&vfs, "/home/alice.home", abi::O_RDWR)
                    .await
                    .unwrap();
                let (_old, _recov) = add_luks2_passphrase_keyslot_on_file(
                    &img,
                    ALICE_OLD_PASS.as_bytes(),
                    RECOVERY_PASS.as_bytes(),
                    &KdfParams::default(),
                )
                .await
                .unwrap();
                let _ = img.close().await;
            }

            // --- Part A: Indeterminate Phase 2 rollback failure -> simulated reboot -> activate! ---
            activate_homed_user_core(
                &vfs,
                &dm_reg,
                &state_boot1,
                None,
                &[],
                "alice",
                Some(ALICE_OLD_PASS.as_bytes()),
            )
            .await
            .unwrap();

            // Let Phase 1's 3 syncs on `/home` succeed, then fail Phase 2 `sync_all` AND rollback
            // `sync_all` (`EIO`) — leaving new `~/.identity` written in the superblock while BOTH
            // `old_slot` and `new_slot` remain alive AND `candidate_pair` is durably persisted!
            *fail_sync_after.borrow_mut() = Some(3);
            let mut committed = None;
            let p2_err = passwd_homed_user_tracked(
                &vfs,
                &state_boot1,
                0,
                HomedPasswdReq {
                    user_name: "alice".to_string(),
                    old_passphrase: ALICE_OLD_PASS.to_string(),
                    new_passphrase: ALICE_NEW_PASS.to_string(),
                    signed_record: rec_v2.clone(),
                },
                &mut committed,
            )
            .await
            .expect_err("Phase 2 sync_all fault must fail EIO");
            assert_eq!(p2_err.errno, Errno::EIO);
            *fail_sync_after.borrow_mut() = None;

            // Verify durable `0o600` file exists in `0o700` `/var/lib/os/homed/` with `candidate_pair`.
            let dir_st = vfs
                .statat(INIT, StartAnchor::Root, HOMED_STATE_DIR, false)
                .await
                .unwrap();
            assert_eq!(dir_st.mode & 0o777, 0o700);
            assert_eq!(dir_st.uid, 0);
            let state_path = canonical_pending_keyslots_path("alice");
            let file_st = vfs
                .statat(INIT, StartAnchor::Root, &state_path, false)
                .await
                .unwrap();
            assert_eq!(file_st.mode & 0o777, 0o600);
            assert_eq!(file_st.uid, 0);
            let persisted = load_pending_keyslots_state(&vfs, "alice")
                .await
                .unwrap()
                .expect("R5-H10: candidate_pair must be durably persisted on disk");
            assert_eq!(persisted.luks_uuid, ALICE_LUKS_UUID);
            assert!(persisted.candidate_pair.is_some());

            deactivate_homed_user_core(&vfs, &dm_reg, &state_boot1, "alice", false)
                .await
                .unwrap();

            // Simulate full REBOOT #1: brand-new empty `HomedManagerState::new()` (0 RAM state)!
            // Case A1 (old `~/.identity` remained on disk after indeterminate Phase 2): activating
            // with `ALICE_OLD_PASS` MUST reconcile `candidate_pair` from disk, kill ONLY `new_slot`,
            // preserve `old_slot` + `RECOVERY_PASS`, and unlink the state file!
            let state_boot2 = Rc::new(RefCell::new(HomedManagerState::new()));
            state_boot2
                .borrow_mut()
                .load_pinned_signers(None, std::slice::from_ref(&signer_json), &[])
                .unwrap();
            assert!(state_boot2.borrow().pending_stale_keyslots.is_empty());
            activate_homed_user_core(
                &vfs,
                &dm_reg,
                &state_boot2,
                None,
                &[],
                "alice",
                Some(ALICE_OLD_PASS.as_bytes()),
            )
            .await
            .expect("R5-H10: post-reboot activation with surviving old passphrase must succeed");
            assert!(
                matches!(
                    vfs.statat(INIT, StartAnchor::Root, &state_path, false).await,
                    Err(Errno::ENOENT)
                ),
                "R5-H10: state file must be unlinked after post-reboot old-slot reconciliation"
            );
            {
                let img = open_file_ref_root(&vfs, "/home/alice.home", abi::O_RDONLY)
                    .await
                    .unwrap();
                let sz = img.metadata().await.unwrap().size;
                assert!(
                    crate::linux_boot::stream_open_luks2(&img, sz, ALICE_NEW_PASS.as_bytes())
                        .await
                        .is_err(),
                    "R5-H10: unaccepted new passphrase keyslot MUST be pruned on post-reboot activate!"
                );
                assert!(
                    crate::linux_boot::stream_open_luks2(&img, sz, ALICE_OLD_PASS.as_bytes())
                        .await
                        .is_ok(),
                    "R5-H10: surviving old passphrase keyslot must remain intact"
                );
                assert!(
                    crate::linux_boot::stream_open_luks2(&img, sz, RECOVERY_PASS.as_bytes())
                        .await
                        .is_ok(),
                    "R5-H10: untracked legitimate recovery keyslot MUST NEVER be pruned!"
                );
                let _ = img.close().await;
            }

            // Case A2 (indeterminate Phase 2 where NEW `~/.identity` landed on disk before
            // post-superblock `sync_all` failed!): let `commit_tx_group()` write rev 2 superblock
            // and fail ONLY `backing.0.sync_all()` + rollback `sync_all()`!
            // First commit `rec_v2` durably and re-run Phase 2 fault so `rec_v2` IS on disk while
            // `candidate_pair` stays persisted on disk:
            let active_cowfs_a2 = state_boot2
                .borrow()
                .active_mounts
                .get("alice")
                .unwrap()
                .fs
                .clone();
            active_cowfs_a2.write_identity(&rec_v2).await.unwrap();
            active_cowfs_a2.commit().await.unwrap();
            let a2_mem = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("r6-h10-a2-mem".into()),
                85,
                60_001,
                60_001,
                0o700,
                Box::new(|| (1, 0)),
            ));
            write_identity_in_fs(&*a2_mem, &rec_v1).await.unwrap();
            let a2_fail = Rc::new(RefCell::new(Some(0usize)));
            let a2_fault_fs: Rc<dyn Filesystem> = Rc::new(FaultInjectMemFs {
                inner: Rc::clone(&a2_mem),
                fail_writes_after: Rc::clone(&a2_fail),
                max_fault_offset: Rc::new(RefCell::new(None)),
                on_write_arm: None,
                fail_sync_after: Rc::new(RefCell::new(None)),
                fail_writes_remaining: None,
            });
            let saved_a2_fs = std::mem::replace(
                &mut state_boot2
                    .borrow_mut()
                    .active_mounts
                    .get_mut("alice")
                    .unwrap()
                    .fs,
                ActiveHomedFs::Mem { fs: a2_fault_fs },
            );
            let mut committed_a2 = None;
            let p2_a2_err = passwd_homed_user_tracked(
                &vfs,
                &state_boot2,
                0,
                HomedPasswdReq {
                    user_name: "alice".to_string(),
                    old_passphrase: ALICE_OLD_PASS.to_string(),
                    new_passphrase: ALICE_NEW_PASS.to_string(),
                    signed_record: rec_v2.clone(),
                },
                &mut committed_a2,
            )
            .await
            .expect_err("Phase 2 + rollback write fault must leave candidate_pair on disk");
            assert_eq!(p2_a2_err.errno, Errno::EIO);
            state_boot2
                .borrow_mut()
                .active_mounts
                .get_mut("alice")
                .unwrap()
                .fs = saved_a2_fs;
            assert!(
                load_pending_keyslots_state(&vfs, "alice")
                    .await
                    .unwrap()
                    .and_then(|s| s.candidate_pair)
                    .is_some()
            );
            deactivate_homed_user_core(&vfs, &dm_reg, &state_boot2, "alice", false)
                .await
                .unwrap();

            // Simulated reboot after Case A2 (rev 2 `~/.identity` IS on disk): activate with
            // `ALICE_NEW_PASS` -> reconciles `candidate_pair`, kills ONLY `old_slot`, keeps
            // `new_slot` + `RECOVERY_PASS`, and unlinks the state file!
            let state_boot2b = Rc::new(RefCell::new(HomedManagerState::new()));
            state_boot2b
                .borrow_mut()
                .load_pinned_signers(None, std::slice::from_ref(&signer_json), &[])
                .unwrap();
            activate_homed_user_core(
                &vfs,
                &dm_reg,
                &state_boot2b,
                None,
                &[],
                "alice",
                Some(ALICE_NEW_PASS.as_bytes()),
            )
            .await
            .expect("R5-H10: post-reboot activation with committed new passphrase must succeed");
            assert!(
                matches!(
                    vfs.statat(INIT, StartAnchor::Root, &state_path, false).await,
                    Err(Errno::ENOENT)
                ),
                "R5-H10: state file must be unlinked after post-reboot new-slot reconciliation"
            );
            {
                let img = open_file_ref_root(&vfs, "/home/alice.home", abi::O_RDONLY)
                    .await
                    .unwrap();
                let sz = img.metadata().await.unwrap().size;
                assert!(
                    crate::linux_boot::stream_open_luks2(&img, sz, ALICE_OLD_PASS.as_bytes())
                        .await
                        .is_err(),
                    "R5-H10: revoked old passphrase keyslot MUST be pruned on post-reboot activate!"
                );
                assert!(
                    crate::linux_boot::stream_open_luks2(&img, sz, ALICE_NEW_PASS.as_bytes())
                        .await
                        .is_ok(),
                    "R5-H10: active new passphrase keyslot must remain intact"
                );
                assert!(
                    crate::linux_boot::stream_open_luks2(&img, sz, RECOVERY_PASS.as_bytes())
                        .await
                        .is_ok(),
                    "R5-H10: untracked legitimate recovery keyslot MUST NEVER be pruned!"
                );
                let _ = img.close().await;
            }
            deactivate_homed_user_core(&vfs, &dm_reg, &state_boot2b, "alice", false)
                .await
                .unwrap();

            // --- Part B: Phase 3 failure -> simulated reboot -> activate reconciles `stale_slots` ---
            // Re-create a clean container for `alice` with `ALICE_OLD_PASS` + `RECOVERY_PASS`.
            let _ = vfs.unlinkat(INIT, StartAnchor::Root, "/home/alice.home", false).await;
            create_luks2_home_image(
                &vfs,
                &dm_reg,
                &rec_v1,
                ALICE_OLD_PASS.as_bytes(),
                ALICE_LUKS_UUID,
                MIN_HOMED_IMAGE_BYTES,
            )
            .await
            .unwrap();
            let (old_slot_id, _recov_slot_id) = {
                let img = open_file_ref_root(&vfs, "/home/alice.home", abi::O_RDWR)
                    .await
                    .unwrap();
                let pair = add_luks2_passphrase_keyslot_on_file(
                    &img,
                    ALICE_OLD_PASS.as_bytes(),
                    RECOVERY_PASS.as_bytes(),
                    &KdfParams::default(),
                )
                .await
                .unwrap();
                let _ = img.close().await;
                pair
            };
            let state_boot3 = Rc::new(RefCell::new(HomedManagerState::new()));
            state_boot3
                .borrow_mut()
                .load_pinned_signers(None, std::slice::from_ref(&signer_json), &[])
                .unwrap();
            activate_homed_user_core(
                &vfs,
                &dm_reg,
                &state_boot3,
                None,
                &[],
                "alice",
                Some(ALICE_OLD_PASS.as_bytes()),
            )
            .await
            .unwrap();
            // Arm `on_write_arm` via a fault-injected `ActiveHomedFs::Mem`? Even cleaner: commit
            // Phase 2 on the real LUKS2 home, then fail Phase 3 by arming `fail_writes_after = Some(0)`
            // via an `ActiveHomedFs` wrapper — or simply count Phase 1+2 syncs!
            // Phase 1 = 3 syncs on `/home`, Phase 2 `commit()` = 1 sync on `/home` (`backing.0.sync_all`
            // after `commit_tx_group`), so `fail_sync_after = Some(5)` lets Phase 1 (3) + Phase 2 (2:
            // `commit_tx_group` pack+head sync + `backing.sync_all`) succeed and fails Phase 3's
            // keyslot kill sync! Let's verify exact count by observing `committed.is_some()`!
            // Even simpler and deterministic: use `FaultInjectMemFs` with `on_write_arm` on the
            // active_fs (matching `r3_h2`) so Phase 3 fails deterministically regardless of sync count!
            let active_cowfs = state_boot3
                .borrow()
                .active_mounts
                .get("alice")
                .unwrap()
                .fs
                .clone();
            // Write `rec_v2` via Phase 2 directly on the real `active_cowfs`, and test Phase 3 EIO
            // by using `arm_writes` on `/home` after Phase 2 succeeds:
            let real_mem = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("r6-h10-p3-mem".into()),
                84,
                60_001,
                60_001,
                0o700,
                Box::new(|| (1, 0)),
            ));
            write_identity_in_fs(&*real_mem, &rec_v1).await.unwrap();
            // Also mirror `rec_v2` onto the real LUKS2 cowfs so post-reboot `activate` verifies `rec_v2`!
            active_cowfs.write_identity(&rec_v2).await.unwrap();
            active_cowfs.commit().await.unwrap();
            let arm_mem: Rc<dyn Filesystem> = Rc::new(FaultInjectMemFs {
                inner: Rc::clone(&real_mem),
                fail_writes_after: Rc::new(RefCell::new(None)),
                max_fault_offset: Rc::new(RefCell::new(None)),
                on_write_arm: Some(Rc::clone(&fail_writes_after)),
                fail_sync_after: Rc::new(RefCell::new(None)),
                fail_writes_remaining: None,
            });
            let saved_fs = std::mem::replace(
                &mut state_boot3
                    .borrow_mut()
                    .active_mounts
                    .get_mut("alice")
                    .unwrap()
                    .fs,
                ActiveHomedFs::Mem { fs: arm_mem },
            );
            let mut committed3 = None;
            let p3_err = passwd_homed_user_tracked(
                &vfs,
                &state_boot3,
                0,
                HomedPasswdReq {
                    user_name: "alice".to_string(),
                    old_passphrase: ALICE_OLD_PASS.to_string(),
                    new_passphrase: ALICE_NEW_PASS.to_string(),
                    signed_record: rec_v2,
                },
                &mut committed3,
            )
            .await
            .expect_err("Phase 3 kill_keyslot must fail EIO");
            assert_eq!(p3_err.errno, Errno::EIO);
            assert_eq!(committed3, Some(60_001));
            *fail_writes_after.borrow_mut() = None;
            state_boot3
                .borrow_mut()
                .active_mounts
                .get_mut("alice")
                .unwrap()
                .fs = saved_fs;

            let p3_disk = load_pending_keyslots_state(&vfs, "alice")
                .await
                .unwrap()
                .expect("R5-H10: failed Phase 3 must persist stale_slots on disk");
            assert_eq!(p3_disk.luks_uuid, ALICE_LUKS_UUID);
            assert!(p3_disk.stale_slots.contains(&old_slot_id));

            deactivate_homed_user_core(&vfs, &dm_reg, &state_boot3, "alice", false)
                .await
                .unwrap();

            // Simulate REBOOT #2 (brand-new empty `HomedManagerState::new()`):
            let state_boot4 = Rc::new(RefCell::new(HomedManagerState::new()));
            state_boot4
                .borrow_mut()
                .load_pinned_signers(None, &[signer_json], &[])
                .unwrap();
            activate_homed_user_core(
                &vfs,
                &dm_reg,
                &state_boot4,
                None,
                &[],
                "alice",
                Some(ALICE_NEW_PASS.as_bytes()),
            )
            .await
            .expect("R5-H10: post-reboot activate after Phase 3 failure must succeed");
            assert!(
                matches!(
                    vfs.statat(INIT, StartAnchor::Root, &state_path, false).await,
                    Err(Errno::ENOENT)
                ),
                "R5-H10: state file must be unlinked after Phase 3 stale-slot reconciliation"
            );
            {
                let img = open_file_ref_root(&vfs, "/home/alice.home", abi::O_RDONLY)
                    .await
                    .unwrap();
                let sz = img.metadata().await.unwrap().size;
                assert!(
                    crate::linux_boot::stream_open_luks2(&img, sz, ALICE_OLD_PASS.as_bytes())
                        .await
                        .is_err(),
                    "R5-H10: Phase 3 stale old_slot MUST be pruned after simulated reboot"
                );
                assert!(
                    crate::linux_boot::stream_open_luks2(&img, sz, RECOVERY_PASS.as_bytes())
                        .await
                        .is_ok(),
                    "R5-H10: recovery keyslot MUST survive Phase 3 stale-slot reconciliation"
                );
                let _ = img.close().await;
            }
            deactivate_homed_user_core(&vfs, &dm_reg, &state_boot4, "alice", false)
                .await
                .unwrap();
        })
        .unwrap();
    }

    #[test]
    fn r7_h6_pre_commit_pending_persistence_and_load_error_propagation() {
        let kernel = Kernel::new("boot-r7-h6", "inst-r7-h6").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
        let (signer_json, rec_v1, _, rec_v2) = make_alice_luks_vector_records();

        vfs::now_or_never(async {
            for d in [
                "/home",
                "/var",
                "/var/lib",
                "/var/lib/os",
                "/run",
                "/run/systemd",
                "/run/systemd/userdb",
            ] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            homed_state
                .borrow_mut()
                .load_pinned_signers(None, &[signer_json], &[])
                .unwrap();
            create_luks2_home_image(
                &vfs,
                &dm_reg,
                &rec_v1,
                ALICE_OLD_PASS.as_bytes(),
                ALICE_LUKS_UUID,
                MIN_HOMED_IMAGE_BYTES,
            )
            .await
            .unwrap();
            activate_homed_user_core(
                &vfs,
                &dm_reg,
                &homed_state,
                None,
                &[],
                "alice",
                Some(ALICE_OLD_PASS.as_bytes()),
            )
            .await
            .unwrap();

            // Snapshot exact LUKS2 metadata prefix of `/home/alice.home` before any rotation!
            let before_prefix = {
                let f = open_file_ref_root(&vfs, "/home/alice.home", abi::O_RDONLY)
                    .await
                    .unwrap();
                let (info, _, _) = read_luks2_info_and_tokens_from_file(&f).await.unwrap();
                let bytes = read_file_ref_exact(&f, 0, info.data_offset as usize)
                    .await
                    .unwrap();
                let _ = f.close().await;
                bytes
            };

            // 1. Corrupt `.pending-keyslots.json` -> `load_pending_keyslots_state` MUST return
            //    `Err(...)` (NEVER `Ok(None)`!), AND `passwd_homed_user_tracked` MUST fail closed
            //    with ZERO bytes written to `/home/alice.home` and WITHOUT overwriting the journal!
            ensure_homed_state_dir(&vfs).await.unwrap();
            let pending_path = canonical_pending_keyslots_path("alice");
            write_file_atomic_root(&vfs, &pending_path, b"{not-valid-json", 0o600, false)
                .await
                .unwrap();
            let load_err = load_pending_keyslots_state(&vfs, "alice")
                .await
                .expect_err("R6-H6: corrupt pending-keyslots.json MUST return Err, not Ok(None)!");
            assert_eq!(load_err.errno, Errno::EINVAL);

            let mut committed = None;
            let passwd_err = passwd_homed_user_tracked(
                &vfs,
                &homed_state,
                0,
                HomedPasswdReq {
                    user_name: "alice".to_string(),
                    old_passphrase: ALICE_OLD_PASS.to_string(),
                    new_passphrase: ALICE_NEW_PASS.to_string(),
                    signed_record: rec_v2.clone(),
                },
                &mut committed,
            )
            .await
            .expect_err("R6-H6: passwd must fail closed when pending state fails to parse");
            assert_eq!(passwd_err.errno, Errno::EINVAL);
            assert!(
                passwd_err.to_string().contains("corrupt JSON"),
                "R6-H6: expected corrupt pending-keyslots error, got: {passwd_err}"
            );
            assert!(committed.is_none());
            // Verify journal was NOT overwritten and 0 bytes were written to `.home`!
            let (still_corrupt, _) =
                read_file_capped_nofollow(&vfs, &pending_path, MAX_PENDING_KEYSLOTS_STATE_BYTES)
                    .await
                    .unwrap();
            assert_eq!(still_corrupt, b"{not-valid-json");

            // 2. Replace `/var/lib/os/homed` with a read-only mount so `persist_pending_keyslots_state`
            //    fails BEFORE Phase 1 `commit_fsynced`: MUST abort with ZERO bytes written to `.home`!
            let _ = vfs.unlinkat(INIT, StartAnchor::Root, &pending_path, false).await;
            let ro_homed_dir = Rc::new(vfs::memfs::MemFs::new(
                abi::fs::FsId("r7-h6-ro-homed".into()),
                96,
                0,
                0,
                0o700,
                Box::new(|| (1, 0)),
            ));
            let mut root_cred = Cred::root();
            root_cred.umask = 0;
            let ro_mid = vfs
                .mount_on_namespace(
                    &vfs.system_namespace(),
                    &root_cred,
                    Rc::new(MountBacking::new(ro_homed_dir, FsType::TmpFs)),
                    None,
                    "ro-homed-state",
                    HOMED_STATE_DIR,
                    MountFlags {
                        rdonly: true,
                        ..MountFlags::default()
                    },
                    0,
                    None,
                )
                .await
                .unwrap();

            let mut committed2 = None;
            let persist_fail = passwd_homed_user_tracked(
                &vfs,
                &homed_state,
                0,
                HomedPasswdReq {
                    user_name: "alice".to_string(),
                    old_passphrase: ALICE_OLD_PASS.to_string(),
                    new_passphrase: ALICE_NEW_PASS.to_string(),
                    signed_record: rec_v2,
                },
                &mut committed2,
            )
            .await
            .expect_err("R6-H6: EROFS persisting pending state must abort before LUKS2 commit");
            assert_eq!(persist_fail.errno, Errno::EROFS);
            assert!(
                persist_fail
                    .to_string()
                    .contains("failed to durably record pending keyslot rotation state before LUKS2 commit"),
                "R6-H6: expected pre-commit persist error, got: {persist_fail}"
            );
            assert!(committed2.is_none());

            // Verify `/home/alice.home` metadata prefix is BIT-FOR-BIT UNCHANGED (0 bytes written)!
            let after_prefix = {
                let f = open_file_ref_root(&vfs, "/home/alice.home", abi::O_RDONLY)
                    .await
                    .unwrap();
                let sz = f.metadata().await.unwrap().size;
                assert!(
                    crate::linux_boot::stream_open_luks2(&f, sz, ALICE_NEW_PASS.as_bytes())
                        .await
                        .is_err(),
                    "R6-H6: new passphrase MUST NOT be written when pre-commit persistence fails!"
                );
                let bytes = read_file_ref_exact(&f, 0, before_prefix.len())
                    .await
                    .unwrap();
                let _ = f.close().await;
                bytes
            };
            assert_eq!(
                before_prefix, after_prefix,
                "R6-H6: ZERO bytes may be written to /home/<user>.home if pending persist fails!"
            );

            vfs.system_namespace().borrow_mut().detach_subtree(ro_mid).unwrap();
            deactivate_homed_user_core(&vfs, &dm_reg, &homed_state, "alice", false)
                .await
                .unwrap();
        })
        .unwrap();
    }

    #[test]
    fn r7_h7_and_m21_non_purging_remove_retains_pending_export_ebusy_and_import_uuid_scoped() {
        let kernel = Kernel::new("boot-r7-h7", "inst-r7-h7").unwrap();
        let vfs = kernel.vfs_rt.borrow().vfs.clone();
        let dm_reg = Arc::clone(&kernel.vfs_rt.borrow().dm_reg);
        let homed_state = Rc::clone(&kernel.vfs_rt.borrow().homed_state);
        let (signer_json, rec_v1, _, _) = make_alice_luks_vector_records();

        vfs::now_or_never(async {
            for d in [
                "/home",
                "/tmp",
                "/var",
                "/var/lib",
                "/var/lib/os",
                "/run",
                "/run/systemd",
                "/run/systemd/userdb",
            ] {
                let _ = vfs.mkdirat(INIT, StartAnchor::Root, d, 0o755).await;
            }
            homed_state
                .borrow_mut()
                .load_pinned_signers(None, &[signer_json], &[])
                .unwrap();
            create_luks2_home_image(
                &vfs,
                &dm_reg,
                &rec_v1,
                ALICE_OLD_PASS.as_bytes(),
                ALICE_LUKS_UUID,
                MIN_HOMED_IMAGE_BYTES,
            )
            .await
            .unwrap();

            // Copy a clean portable image BEFORE seeding pending state so we can test IMPORT later!
            export_homed_user_core(
                &vfs,
                &homed_state,
                HomedExportReq {
                    user_name: "alice".to_string(),
                    dest_path: "/tmp/alice-same-uuid.home".to_string(),
                },
            )
            .await
            .expect("export with no pending state must succeed");

            // Seed both durable `.pending-keyslots.json` AND in-memory stale slot for `ALICE_LUKS_UUID`.
            let pending = PendingKeyslotRotationState {
                luks_uuid: ALICE_LUKS_UUID.to_string(),
                candidate_pair: None,
                stale_slots: vec!["1".to_string()],
            };
            persist_pending_keyslots_state(&vfs, "alice", &pending)
                .await
                .unwrap();
            homed_state
                .borrow_mut()
                .record_pending_stale_keyslot("alice", ALICE_LUKS_UUID, "1");

            // 1. `HOMED_IOC_EXPORT` MUST refuse with `EBUSY` when matching-UUID pending state exists!
            let exp_err = export_homed_user_core(
                &vfs,
                &homed_state,
                HomedExportReq {
                    user_name: "alice".to_string(),
                    dest_path: "/tmp/alice-blocked.home".to_string(),
                },
            )
            .await
            .expect_err("R6-H7: EXPORT with matching-UUID pending cleanup MUST fail EBUSY!");
            assert_eq!(exp_err.errno, Errno::EBUSY);
            assert!(matches!(
                vfs.statat(INIT, StartAnchor::Root, "/tmp/alice-blocked.home", false)
                    .await,
                Err(Errno::ENOENT)
            ));

            // 2. Non-purging `HOMED_IOC_REMOVE` (`purge_storage = false`) retains `/home/alice.home`
            //    AND MUST KEEP both `.pending-keyslots.json` and in-memory stale slots intact!
            let ctl_fd = vfs
                .openat(INIT, StartAnchor::Root, HOMED_CTL_DEVICE, abi::O_RDWR, 0)
                .await
                .unwrap();
            kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_REMOVE,
                    serde_json::to_value(HomedRemoveReq {
                        user_name: "alice".to_string(),
                        purge_storage: false,
                    })
                    .unwrap(),
                )
                .await
                .unwrap();
            assert!(
                vfs.statat(INIT, StartAnchor::Root, "/home/alice.home", false)
                    .await
                    .is_ok(),
                "non-purging remove must keep /home/alice.home"
            );
            assert_eq!(
                load_pending_keyslots_state(&vfs, "alice").await.unwrap(),
                Some(pending.clone()),
                "R6-H7: non-purging REMOVE MUST NOT delete .pending-keyslots.json!"
            );
            assert!(
                homed_state
                    .borrow()
                    .pending_stale_keyslots
                    .contains_key(&("alice".to_string(), ALICE_LUKS_UUID.to_string())),
                "R6-H7: non-purging REMOVE MUST NOT clear in-memory pending_stale_keyslots!"
            );

            // 3. `HOMED_IOC_IMPORT` of an image with the SAME `luks_uuid` MUST PRESERVE pending state!
            import_homed_user_local(
                &vfs,
                &dm_reg,
                &homed_state,
                &[],
                HomedImportReq {
                    src_path: "/tmp/alice-same-uuid.home".to_string(),
                    overwrite: true,
                    activate: false,
                    passphrase: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(
                load_pending_keyslots_state(&vfs, "alice").await.unwrap(),
                Some(pending),
                "R6-H7: IMPORT with SAME luks_uuid MUST preserve .pending-keyslots.json!"
            );
            assert!(
                homed_state
                    .borrow()
                    .pending_stale_keyslots
                    .contains_key(&("alice".to_string(), ALICE_LUKS_UUID.to_string())),
                "R6-H7: IMPORT with SAME luks_uuid MUST preserve in-memory stale slots!"
            );

            // 4. `HOMED_IOC_IMPORT` when prior pending state has a DIFFERENT `luks_uuid` MUST clear it!
            let other_uuid = "99999999-8888-7777-6666-555555555555";
            persist_pending_keyslots_state(
                &vfs,
                "alice",
                &PendingKeyslotRotationState {
                    luks_uuid: other_uuid.to_string(),
                    candidate_pair: None,
                    stale_slots: vec!["2".to_string()],
                },
            )
            .await
            .unwrap();
            homed_state
                .borrow_mut()
                .clear_pending_stale_keyslots_for_user("alice");
            homed_state
                .borrow_mut()
                .record_pending_stale_keyslot("alice", other_uuid, "2");
            import_homed_user_local(
                &vfs,
                &dm_reg,
                &homed_state,
                &[],
                HomedImportReq {
                    src_path: "/tmp/alice-same-uuid.home".to_string(),
                    overwrite: true,
                    activate: false,
                    passphrase: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(
                load_pending_keyslots_state(&vfs, "alice").await.unwrap(),
                None,
                "R6-H7: IMPORT with DIFFERENT luks_uuid must clear prior .pending-keyslots.json"
            );
            assert!(homed_state.borrow().pending_stale_keyslots.is_empty());

            // 5. `R6-M21`: Purging `HOMED_IOC_REMOVE` on orphaned `.pending-keyslots.json` (after
            //    `.home` was already unlinked) completes cleanup instead of stranding `ENOENT`!
            vfs.unlinkat(INIT, StartAnchor::Root, "/home/alice.home", false)
                .await
                .unwrap();
            persist_pending_keyslots_state(
                &vfs,
                "alice",
                &PendingKeyslotRotationState {
                    luks_uuid: ALICE_LUKS_UUID.to_string(),
                    candidate_pair: None,
                    stale_slots: vec!["1".to_string()],
                },
            )
            .await
            .unwrap();
            kernel
                .homed_ioctl(
                    &vfs,
                    INIT,
                    ctl_fd,
                    HOMED_IOC_REMOVE,
                    serde_json::to_value(HomedRemoveReq {
                        user_name: "alice".to_string(),
                        purge_storage: true,
                    })
                    .unwrap(),
                )
                .await
                .expect("R6-M21: purging REMOVE retry must clean up orphaned pending state");
            assert_eq!(
                load_pending_keyslots_state(&vfs, "alice").await.unwrap(),
                None
            );
            let _ = vfs.close(INIT, ctl_fd).await;
        })
        .unwrap();
    }
}
