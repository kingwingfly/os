//! Portable client for a single mounted remote volume. Deadlines use the client's monotonic
//! clock at request transmission. Server wall-clock timestamps are informational only.
use crate::fs::AsyncMutex;
use crate::*;
use abi::Errno;
use abi::fs::Timespec;
use abi::remote_volume::{self as wire, Fence, Operation as Op, Response as Reply};
use cowtree::pack::{PACK_FOOTER_BYTES, decode_pack_footer, decode_pack_trailer_bytes};
use cowtree::store::{CommitOutcome, PinnedView, ScopedStores};
use std::cell::{Cell, RefCell};
use std::{
    collections::{HashMap, HashSet},
    rc::Rc,
};
use vfs::{BoxFuture, Result};

pub struct RemoteHttpReply {
    pub status: u16,
    pub body: Vec<u8>,
    pub content_length: Option<u64>,
}
pub type Renewal = Rc<dyn Fn() -> BoxFuture<'static, ()>>;
pub trait RenewalGuard {}
impl RenewalGuard for () {}
pub trait RemoteVolumeTransport: 'static {
    /// Browser timers continue while the stream sink or source is suspended.
    fn keep_alive(&self, _secs: u64, _renew: Renewal) -> Result<Box<dyn RenewalGuard>> {
        Ok(Box::new(()))
    }
    fn cleanup(&self, cleanup: BoxFuture<'static, ()>) {
        let _ = vfs::now_or_never(cleanup);
    }

    fn monotonic_seconds(&self) -> u64;
    fn fetch<'a>(
        &'a self,
        method: &'a str,
        path: &'a str,
        headers: &'a [(String, String)],
        body: &'a [u8],
    ) -> BoxFuture<'a, RemoteHttpReply>;
}

pub struct RemoteVolumeStore<T> {
    transport: Rc<T>,
    /// A receive or recovery fork owns its writer timer directly for the duration of the operation.
    scoped_writer: Option<std::rc::Weak<Self>>,
    pins: Rc<RefCell<HashMap<String, (u64, u64)>>>,
    tenant: RefCell<String>,
    volume: RefCell<VolumeId>,
    writer: Cell<Option<(Fence, u64)>>,
    last_rekey_required: Cell<bool>,
    /// Optional Wave E genesis `KeyEpochUpdate` consumed by generic `HeadStore::create_volume` /
    /// `reformat_volume_with_lease` so encrypted genesis nodes always publish alongside their wraps.
    pending_initial_epoch: RefCell<Option<KeyEpochUpdate>>,
    /// Optional vault-lock epoch fence checked before and after every mutating upload/staging/
    /// commit/rotate `.await` (returning `Errno::EACCES` if the vault locked mid-flight).
    write_fence: RefCell<Option<Rc<dyn Fn() -> bool>>>,
    /// Optional separate predicate gating read-only receipt reconciliation (`Op::Status`) for an
    /// already-dispatched `op_id`. Falls back to `write_fence` when unset so existing callers
    /// remain completely silent while locked, while browser mounts can allow `Op::Status` receipt
    /// polling after lock + same-identity unlock advances the vault key epoch without lifting the
    /// new-write epoch fence.
    reconcile_fence: RefCell<Option<Rc<dyn Fn() -> bool>>>,
    reads: [AsyncMutex; 4],
    next_read: Cell<usize>,
}

pub type RemoteHeadStore<T> = RemoteVolumeStore<T>;
pub type RemotePackStore<T> = RemoteVolumeStore<T>;
pub type RemoteVolumeBackend<T> = RemoteVolumeStore<T>;

struct Guard;
impl WriterLockGuard for Guard {}
struct ScopedWriterGuard {
    _renewal: Box<dyn RenewalGuard>,
}
impl WriterLockGuard for ScopedWriterGuard {}
impl GcLockGuard for Guard {}
#[derive(Clone)]
struct Pin {
    volume: VolumeId,
    id: String,
    _lifetime: Rc<PinLifetime>,
}
struct PinLifetime {
    _renewal: Option<Box<dyn RenewalGuard>>,
    cleanup: Option<Box<dyn FnOnce()>>,
}
impl Drop for PinLifetime {
    fn drop(&mut self) {
        if let Some(cleanup) = self.cleanup.take() {
            cleanup();
        }
    }
}
impl RoPinGuard for Pin {
    fn retry_guard(&self) -> Option<Box<dyn RoPinGuard>> {
        Some(Box::new(self.clone()))
    }
    fn pin_id(&self) -> Option<&str> {
        Some(&self.id)
    }
    fn volume(&self) -> Option<&VolumeId> {
        Some(&self.volume)
    }
}

fn success_flagged(
    reply: RemoteHttpReply,
    rekey_flag: &Cell<bool>,
) -> Result<RemoteHttpReply> {
    if (200..300).contains(&reply.status) {
        rekey_flag.set(false);
        return Ok(reply);
    }
    match serde_json::from_slice::<wire::VolumeError>(&reply.body) {
        Ok(err) => {
            rekey_flag.set(err.rekey_required);
            Err(err.errno)
        }
        Err(_) => {
            rekey_flag.set(false);
            Err(Errno::EIO)
        }
    }
}

fn validate_genesis_encryption(
    head: &VolumeHead,
    nodes: &[(Digest, Vec<u8>)],
    encryption_mode: Option<VolumeEncryptionMode>,
    initial_epoch: Option<&KeyEpochUpdate>,
) -> Result<()> {
    let has_encrypted_node = nodes.iter().any(|(_, b)| cowtree::is_encrypted_envelope(b));
    let explicit_public = encryption_mode == Some(VolumeEncryptionMode::PublicUnencrypted)
        || (encryption_mode.is_none()
            && head
                .encryption
                .as_ref()
                .is_some_and(|e| e.mode == VolumeEncryptionMode::PublicUnencrypted));
    if explicit_public {
        if has_encrypted_node
            || initial_epoch.is_some()
            || head
                .encryption
                .as_ref()
                .is_some_and(|e| e.mode.is_encrypted())
        {
            return Err(Errno::EINVAL);
        }
        return Ok(());
    }
    let is_encrypted = has_encrypted_node
        || encryption_mode == Some(VolumeEncryptionMode::Encrypted)
        || head
            .encryption
            .as_ref()
            .is_some_and(|e| e.mode.is_encrypted());
    if is_encrypted {
        let Some(upd) = initial_epoch else {
            if !nodes.is_empty() || head.root != cowtree::CasDigest::ZERO {
                return Err(Errno::EINVAL);
            }
            return Ok(());
        };
        upd.validate()?;
        if let Some(ref enc) = head.encryption
            && (!enc.mode.is_encrypted()
                || enc.origin_lineage_id != upd.origin_lineage_id
                || enc.key_epoch != upd.new_key_epoch)
        {
            return Err(Errno::EINVAL);
        }
        for (_, raw) in nodes {
            if !cowtree::is_encrypted_envelope(raw) {
                return Err(Errno::EINVAL);
            }
            let meta = cowtree::inspect_outer_envelope(raw)?;
            if meta.origin_lineage_id != upd.origin_lineage_id
                || meta.key_epoch != upd.new_key_epoch
            {
                return Err(Errno::EINVAL);
            }
        }
        return Ok(());
    }
    if initial_epoch.is_some() {
        return Err(Errno::EINVAL);
    }
    Ok(())
}

impl<T: RemoteVolumeTransport> RemoteVolumeStore<T> {
    pub fn new(volume: VolumeId, transport: T) -> Self {
        Self::shared(volume, Rc::new(transport))
    }
    fn shared(volume: VolumeId, transport: Rc<T>) -> Self {
        Self {
            transport,
            scoped_writer: None,
            pins: Default::default(),
            tenant: Default::default(),
            volume: RefCell::new(volume),
            writer: Cell::new(None),
            last_rekey_required: Cell::new(false),
            pending_initial_epoch: RefCell::new(None),
            write_fence: RefCell::new(None),
            reconcile_fence: RefCell::new(None),
            reads: Default::default(),
            next_read: Cell::new(0),
        }
    }
    fn scoped(&self, volume: &VolumeId) -> Rc<Self> {
        let fence = self.write_fence.borrow().clone();
        let reconcile = self.reconcile_fence.borrow().clone();
        Rc::new_cyclic(|weak| Self {
            scoped_writer: Some(weak.clone()),
            write_fence: RefCell::new(fence),
            reconcile_fence: RefCell::new(reconcile),
            ..Self::shared(volume.clone(), self.transport.clone())
        })
    }

    /// Configure the signed `KeyEpochUpdate` wraps to accompany the next generic
    /// [`HeadStore::create_volume`] or [`HeadStore::reformat_volume_with_lease`] encrypted genesis.
    pub fn set_initial_epoch(&self, update: KeyEpochUpdate) -> Result<()> {
        update.validate()?;
        *self.pending_initial_epoch.borrow_mut() = Some(update);
        Ok(())
    }

    /// Install a synchronous predicate (`true` = unlocked/valid, `false` = locked/fenced) checked
    /// immediately before and after every async pack upload, `StageObjects`, `Commit`/`Receive`,
    /// and `RotateKeyEpoch` `.await`. Returns `Errno::EACCES` when `false`.
    pub fn set_write_fence(&self, fence: Rc<dyn Fn() -> bool>) {
        *self.write_fence.borrow_mut() = Some(fence);
    }

    /// Install a synchronous predicate gating read-only `Op::Status` receipt queries for an
    /// already-dispatched `op_id` (`retry == true` or post-dispatch error recovery). When unset,
    /// `Op::Status` falls back to [`Self::set_write_fence`]. Never authorizes emitting a brand-new
    /// or re-dispatched `Op::Commit` / `Op::Receive` — those ALWAYS check `write_fence`.
    pub fn set_reconcile_fence(&self, fence: Rc<dyn Fn() -> bool>) {
        *self.reconcile_fence.borrow_mut() = Some(fence);
    }

    fn check_write_fence(&self) -> Result<()> {
        if let Some(fence) = self.write_fence.borrow().as_ref()
            && !fence()
        {
            return Err(Errno::EACCES);
        }
        Ok(())
    }

    fn check_reconcile_fence(&self) -> Result<()> {
        let guard = self.reconcile_fence.borrow();
        if let Some(fence) = guard.as_ref() {
            return if fence() { Ok(()) } else { Err(Errno::EACCES) };
        }
        drop(guard);
        self.check_write_fence()
    }
    fn volume(&self) -> VolumeId {
        self.volume.borrow().clone()
    }
    fn lease(&self) -> Result<Fence> {
        self.writer
            .get()
            .filter(|(_, deadline)| self.transport.monotonic_seconds() < *deadline)
            .map(|(f, _)| f)
            .ok_or(Errno::ESTALE)
    }
    fn renewed(&self, head: Fence, sent: u64) -> Result<()> {
        let deadline =
            sent.saturating_add(wire::WRITER_LEASE_TTL_SECS - wire::WRITER_SELF_FENCE_MARGIN_SECS);
        self.writer.set(Some((head, deadline)));
        self.lease().map(|_| ())
    }
    async fn publish(
        &self,
        r: &CommitRequest,
        receive: bool,
        snapshot: Option<&str>,
        retry: bool,
    ) -> CommitOutcome {
        use CommitOutcome::*;
        let status = Op::Status {
            op_id: r.op_id,
            lease: Some(Fence {
                incarnation: r.expected_incarnation,
                fence: r.expected_fence,
            }),
        };
        // Wave E Round-4 H1: Separate read-only receipt reconciliation (`Op::Status` for an
        // already-dispatched `op_id`) from new-write fencing. A stale pre-lock vault generation
        // must NOT block resolving an uncertain commit after lock + same-identity unlock, while
        // brand-new un-dispatched writes and re-dispatches on `Status::Pending` still strictly
        // enforce `write_fence`.
        if retry {
            if self.check_reconcile_fence().is_err() {
                // An earlier attempt already dispatched `r.op_id`, so we cannot report a definite
                // abort without server confirmation.
                return Uncertain;
            }
            let status_res = self.rpc(&r.volume, status.clone()).await;
            match status_res {
                Ok(Reply::Status(wire::Status::Committed(rec))) => {
                    return Self::receipt(r, snapshot, rec);
                }
                Ok(Reply::Status(wire::Status::Aborted { errno })) => return Aborted(errno),
                Ok(Reply::Status(wire::Status::Pending)) => {
                    if self.check_write_fence().is_err() {
                        return Uncertain;
                    }
                }
                Err(e @ (Errno::ESTALE | Errno::EAGAIN)) if self.last_rekey_required.get() => {
                    return Aborted(e);
                }
                _ => return Uncertain,
            }
        } else if self.check_write_fence().is_err() {
            return Aborted(Errno::EACCES);
        }
        if let Err(e) = self.lease() {
            // An unrecorded request may still arrive while the DO considers the fence live.
            return if retry { Uncertain } else { Aborted(e) };
        }
        let op = if receive {
            Op::Receive {
                request: r.clone(),
                snapshot: snapshot.map(str::to_owned),
            }
        } else {
            Op::Commit { request: r.clone() }
        };
        if self.check_write_fence().is_err() {
            return if retry {
                Uncertain
            } else {
                Aborted(Errno::EACCES)
            };
        }
        // Wave E H1: Once `Op::Commit` / `Op::Receive` has been dispatched, NEVER overwrite a
        // verified server `Committed(receipt)` with `Aborted(EACCES)` if the local write fence
        // trips mid-flight; return `Uncertain` instead when the outcome was not confirmed!
        let op_res = self.rpc(&r.volume, op).await;
        match op_res {
            Ok(Reply::Receipt(rec)) => Self::receipt(r, snapshot, rec),
            Err(e @ (Errno::EIO | Errno::ENOTCONN | Errno::ESTALE)) => {
                let op_rekey = self.last_rekey_required.get();
                if self.check_reconcile_fence().is_err() {
                    if op_rekey {
                        self.last_rekey_required.set(true);
                    }
                    return Uncertain;
                }
                let status_res = self.rpc(&r.volume, status).await;
                match status_res {
                    Ok(Reply::Status(wire::Status::Committed(rec))) => {
                        Self::receipt(r, snapshot, rec)
                    }
                    Ok(Reply::Status(wire::Status::Aborted { errno })) => {
                        if op_rekey && errno == Errno::ESTALE {
                            self.last_rekey_required.set(true);
                        }
                        Aborted(errno)
                    }
                    Ok(Reply::Status(wire::Status::Pending)) if e == Errno::ESTALE => {
                        if op_rekey {
                            self.last_rekey_required.set(true);
                        }
                        Aborted(e)
                    }
                    Err(se @ (Errno::ESTALE | Errno::EAGAIN)) if self.last_rekey_required.get() => {
                        Aborted(se)
                    }
                    _ => {
                        if op_rekey {
                            self.last_rekey_required.set(true);
                        }
                        Uncertain
                    }
                }
            }
            Err(e) => Aborted(e),
            _ => Uncertain,
        }
    }
    fn receipt(r: &CommitRequest, snapshot: Option<&str>, receipt: wire::Receipt) -> CommitOutcome {
        let payload = match snapshot {
            Some(name) => serde_json::to_vec(&(r, name)),
            None => serde_json::to_vec(r),
        };
        if receipt.op_id != r.op_id
            || receipt.head.volume != r.volume
            || !payload.is_ok_and(|p| sha384(&p) == receipt.payload_hash)
        {
            return CommitOutcome::Aborted(Errno::EINVAL);
        }
        CommitOutcome::Committed(receipt.head)
    }
    /// Returns `true` when the most recent failed RPC or pack gateway request returned
    /// `VolumeError { errno: ESTALE, rekey_required: true }`.
    pub fn last_rekey_required(&self) -> bool {
        self.last_rekey_required.get()
    }

    /// Fetch authoritative Wave E [`VolumeEncryptionMeta`] for this volume.
    pub async fn get_encryption_meta(&self) -> Result<VolumeEncryptionMeta> {
        match self.rpc(&self.volume(), Op::GetEncryptionMeta {}).await? {
            Reply::EncryptionMeta(meta) => Ok(meta),
            _ => Err(Errno::EIO),
        }
    }

    /// Fetch signed [`StoredDekWrap`] records for `recipient_kid_hex` (optionally filtered to one
    /// `key_epoch`) and the optional sealed `LineageKeyring` blob.
    pub async fn get_dek_wraps(
        &self,
        recipient_kid_hex: impl Into<String>,
        key_epoch: Option<KeyEpoch>,
    ) -> Result<(VolumeEncryptionMeta, Vec<StoredDekWrap>, Option<Vec<u8>>)> {
        let recipient_kid_hex = recipient_kid_hex.into();
        if !is_valid_key_id_hex(&recipient_kid_hex) {
            return Err(Errno::EINVAL);
        }
        match self
            .rpc(
                &self.volume(),
                Op::GetDekWraps {
                    recipient_kid_hex,
                    key_epoch,
                },
            )
            .await?
        {
            Reply::DekWraps {
                meta,
                wraps,
                sealed_keyring,
            } => Ok((meta, wraps, sealed_keyring)),
            _ => Err(Errno::EIO),
        }
    }

    /// Initialize epoch `1` or atomically rotate to `current_epoch + 1` under a live writer fence.
    pub async fn rotate_key_epoch(
        &self,
        lease: Fence,
        update: KeyEpochUpdate,
    ) -> Result<VolumeEncryptionMeta> {
        update.validate()?;
        self.check_write_fence()?;
        let res = self
            .rpc(&self.volume(), Op::RotateKeyEpoch { lease, update })
            .await?;
        self.check_write_fence()?;
        match res {
            Reply::EncryptionMeta(meta) => Ok(meta),
            _ => Err(Errno::EIO),
        }
    }

    /// Explicitly initialize this volume's encryption mode (`Encrypted` or opt-in
    /// `PublicUnencrypted` for immutable signed `cowfs:sr` sysroots).
    pub async fn init_volume_mode(
        &self,
        mode: VolumeEncryptionMode,
        initial_epoch: Option<KeyEpochUpdate>,
    ) -> Result<VolumeEncryptionMeta> {
        if let Some(ref upd) = initial_epoch {
            if !mode.is_encrypted() {
                return Err(Errno::EINVAL);
            }
            upd.validate()?;
        }
        match self
            .rpc(
                &self.volume(),
                Op::InitVolumeMode {
                    mode,
                    initial_epoch,
                },
            )
            .await?
        {
            Reply::EncryptionMeta(meta) => Ok(meta),
            _ => Err(Errno::EIO),
        }
    }

    /// Atomically revoke listed recipient key IDs and flag `rekey_required = true`.
    pub async fn revoke_member_require_rekey(
        &self,
        revoked_recipient_kids: Vec<String>,
    ) -> Result<VolumeEncryptionMeta> {
        validate_revoked_recipient_kids(&revoked_recipient_kids)?;
        match self
            .rpc(
                &self.volume(),
                Op::RevokeMemberRequireRekey {
                    revoked_recipient_kids,
                },
            )
            .await?
        {
            Reply::EncryptionMeta(meta) => Ok(meta),
            _ => Err(Errno::EIO),
        }
    }

    /// Atomically create a volume with explicit Wave E `encryption_mode` and optional epoch `1`
    /// DEK wraps + sealed keyring.
    pub async fn create_volume_with_encryption(
        &self,
        head: &VolumeHead,
        nodes: &[(Digest, Vec<u8>)],
        encryption_mode: Option<VolumeEncryptionMode>,
        initial_epoch: Option<KeyEpochUpdate>,
    ) -> Result<VolumeHead> {
        validate_genesis_encryption(head, nodes, encryption_mode, initial_epoch.as_ref())?;
        self.check_write_fence()?;
        let res = self
            .rpc(
                &head.volume,
                Op::CreateVolume {
                    head: head.clone(),
                    nodes: nodes.to_vec(),
                    encryption_mode,
                    initial_epoch,
                },
            )
            .await?;
        self.check_write_fence()?;
        match res {
            Reply::Head(h) => Ok(h),
            _ => Err(Errno::EIO),
        }
    }

    /// Atomically reformat a leased volume with explicit Wave E `encryption_mode` and optional
    /// fresh epoch `1` DEK wraps + sealed keyring.
    pub async fn reformat_volume_with_encryption(
        &self,
        lease: WriterLease,
        head: &VolumeHead,
        nodes: &[(Digest, Vec<u8>)],
        encryption_mode: Option<VolumeEncryptionMode>,
        initial_epoch: Option<KeyEpochUpdate>,
    ) -> Result<VolumeHead> {
        if let Err(e) =
            validate_genesis_encryption(head, nodes, encryption_mode, initial_epoch.as_ref())
                .and_then(|()| self.check_write_fence())
        {
            let _ = self.release_writer(lease).await;
            return Err(e);
        }
        let r = match self
            .rpc(
                &lease.volume,
                Op::ReformatVolume {
                    expected: lease.head.clone(),
                    head: head.clone(),
                    nodes: nodes.to_vec(),
                    encryption_mode,
                    initial_epoch,
                },
            )
            .await
        {
            Ok(Reply::Head(h)) => self.check_write_fence().map(|()| h),
            Ok(_) => Err(Errno::EIO),
            Err(e) => Err(e),
        };
        let _ = self.release_writer(lease).await;
        r
    }

    async fn rpc(&self, volume: &VolumeId, call: Op) -> Result<Reply> {
        let raw = serde_json::to_vec(&wire::Request {
            version: wire::REMOTE_VOLUME_PROTOCOL,
            volume: volume.clone(),
            call,
        })
        .map_err(|_| Errno::EINVAL)?;
        if raw.len() > wire::CONTROL_BODY_MAX {
            return Err(Errno::EFBIG);
        }
        let reply = success_flagged(
            self.transport
                .fetch("POST", "/api/volumes/rpc", &[], &raw)
                .await?,
            &self.last_rekey_required,
        )?;
        serde_json::from_slice(&reply.body).map_err(|_| Errno::EIO)
    }
    async fn attach(&self, v: &VolumeId, op: Op) -> Result<WriterLease> {
        let sent = self.transport.monotonic_seconds();
        let Reply::Attached {
            head,
            forked_from,
            expires,
        } = self.rpc(v, op).await?
        else {
            return Err(Errno::EIO);
        };
        self.renewed((&head).into(), sent)?;
        self.volume.replace(head.volume.clone());
        let mut lease = WriterLease {
            volume: head.volume.clone(),
            incarnation: head.incarnation,
            fence: head.fence,
            epoch: head.epoch,
            head,
            forked_from,
            expires_at: Some(Timespec {
                sec: expires,
                nsec: 0,
            }),
            guard: Rc::new(Guard),
        };
        if let Some(scope) = self.scoped_writer.clone() {
            match self.writer_timer(scope, &lease) {
                Ok(timer) => lease.guard = Rc::new(timer),
                Err(e) => {
                    let _ = self.release_writer(lease).await;
                    return Err(e);
                }
            }
        }
        Ok(lease)
    }
    fn writer_timer(
        &self,
        scope: std::rc::Weak<Self>,
        lease: &WriterLease,
    ) -> Result<ScopedWriterGuard> {
        let current = lease.clone();
        let timer = self.transport.keep_alive(
            wire::WRITER_RENEW_INTERVAL_SECS,
            Rc::new(move || {
                let store = scope.upgrade();
                let mut current = current.clone();
                Box::pin(async move {
                    if let Some(store) = store {
                        store.renew_writer(&mut current).await?;
                    }
                    Ok(())
                })
            }),
        )?;
        Ok(ScopedWriterGuard { _renewal: timer })
    }
    fn writer_result<R>(&self, fence: Fence, result: Result<R>) -> Result<R> {
        if matches!(result, Err(Errno::ESTALE))
            && !self.last_rekey_required.get()
            && self.writer.get().is_some_and(|(f, _)| f == fence)
        {
            self.writer.set(None);
        }
        result
    }
    async fn pin(
        &self,
        v: &VolumeId,
        snapshot: Option<&str>,
        root: Option<Digest>,
        traversal: bool,
    ) -> Result<(VolumeHead, Box<dyn RoPinGuard>)> {
        let sent = self.transport.monotonic_seconds();
        let Reply::Pinned {
            head,
            pin_id,
            expires,
        } = self
            .rpc(
                v,
                Op::PinRo {
                    snapshot: snapshot.map(str::to_owned),
                    root,
                },
            )
            .await?
        else {
            return Err(Errno::EIO);
        };
        self.pins
            .borrow_mut()
            .insert(pin_id.clone(), (sent + wire::RO_PIN_TTL_SECS, expires));
        let mut scope = Self::shared(v.clone(), self.transport.clone());
        scope.pins = self.pins.clone();
        let scope = Rc::new(scope);
        let release = scope.clone();
        let id = pin_id.clone();
        let mut lifetime = PinLifetime {
            cleanup: Some(Box::new(move || {
                if release.pins.borrow().contains_key(&id) {
                    let transport = release.transport.clone();
                    transport.cleanup(Box::pin(async move { release.unpin(&id).await }));
                }
            })),
            _renewal: None,
        };
        if traversal {
            let id = pin_id.clone();
            lifetime._renewal = Some(self.transport.keep_alive(
                wire::RO_PIN_TTL_SECS / 3,
                Rc::new(move || {
                    let scope = scope.clone();
                    let id = id.clone();
                    Box::pin(async move { scope.renew_ro_pin(&scope.volume(), &id).await })
                }),
            )?);
        }
        Ok((
            head,
            Box::new(Pin {
                volume: v.clone(),
                id: pin_id,
                _lifetime: Rc::new(lifetime),
            }),
        ))
    }
    async fn unpin(&self, id: &str) -> Result<()> {
        if !self.pins.borrow().contains_key(id) {
            return Ok(());
        }
        match self
            .rpc(&self.volume(), Op::UnpinRo { pin_id: id.into() })
            .await
        {
            Ok(Reply::Done) | Err(Errno::EACCES) => {
                self.pins.borrow_mut().remove(id);
                Ok(())
            }
            Ok(_) => Err(Errno::EIO),
            Err(e) => Err(e),
        }
    }
    async fn pack(
        &self,
        method: &str,
        id: &PackId,
        mut headers: Vec<(String, String)>,
        body: &[u8],
    ) -> Result<RemoteHttpReply> {
        digest_from_hex(&id.0)?;
        headers.push(("X-OS-Volume".into(), self.volume().0));
        success_flagged(
            self.transport
                .fetch(
                    method,
                    &format!("/api/volumes/packs/{}", id.0),
                    &headers,
                    body,
                )
                .await?,
            &self.last_rekey_required,
        )
    }
}
impl<T: RemoteVolumeTransport> HeadStore for RemoteVolumeStore<T> {
    fn scoped_stores(&self, v: &VolumeId) -> Option<ScopedStores<Self>> {
        let scoped = self.scoped(v);
        Some((scoped.clone(), scoped))
    }
    fn reserve_receive<'a>(&'a self, v: &'a VolumeId) -> BoxFuture<'a, Option<WriterLease>> {
        Box::pin(async move { self.attach(v, Op::BeginReceive {}).await.map(Some) })
    }
    fn adopt_receive_initial_epoch<'a>(
        &'a self,
        v: &'a VolumeId,
        update: &'a KeyEpochUpdate,
    ) -> BoxFuture<'a, VolumeEncryptionMeta> {
        Box::pin(async move {
            self.check_write_fence()?;
            let meta = self
                .scoped(v)
                .init_volume_mode(VolumeEncryptionMode::Encrypted, Some(update.clone()))
                .await?;
            self.check_write_fence()?;
            Ok(meta)
        })
    }
    fn filesystem_identity(&self, v: &VolumeId) -> String {
        format!("cowfs:remote/{}/{}", self.tenant.borrow(), v.0)
    }
    fn last_rekey_required(&self) -> bool {
        self.last_rekey_required.get()
    }
    fn format_version(&self) -> BoxFuture<'_, Option<u32>> {
        Box::pin(async move {
            let version = abi::contract::Boundary::Volume.version();
            match self
                .rpc(
                    &self.volume(),
                    Op::Hello {
                        versions: vec![version],
                    },
                )
                .await?
            {
                Reply::Version { version: v, .. } if v == version => {}
                _ => return Err(Errno::EPROTONOSUPPORT),
            }
            match self.rpc(&self.volume(), Op::FormatVersion {}).await? {
                Reply::Version { version, tenant } => Ok({
                    self.tenant.replace(tenant);
                    Some(version)
                }),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn grace_window_secs(&self) -> u64 {
        wire::GC_GRACE_WINDOW_SECS
    }
    fn check_writer_deadline(&self) -> Result<()> {
        self.lease().map(|_| ())
    }
    fn create_volume<'a>(
        &'a self,
        head: &'a VolumeHead,
        nodes: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let initial_epoch = self.pending_initial_epoch.borrow_mut().take();
            let encryption_mode = head.encryption.as_ref().map(|e| e.mode).or_else(|| {
                nodes
                    .iter()
                    .any(|(_, b)| cowtree::is_encrypted_envelope(b))
                    .then_some(VolumeEncryptionMode::Encrypted)
            });
            validate_genesis_encryption(head, nodes, encryption_mode, initial_epoch.as_ref())?;
            self.check_write_fence()?;
            let res = self
                .rpc(
                    &head.volume,
                    Op::CreateVolume {
                        head: head.clone(),
                        nodes: nodes.to_vec(),
                        encryption_mode,
                        initial_epoch,
                    },
                )
                .await?;
            self.check_write_fence()?;
            match res {
                Reply::Head(h) => Ok(h),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn read_head<'a>(&'a self, v: &'a VolumeId) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            match self.rpc(v, Op::ReadHead {}).await? {
                Reply::Head(h) => Ok(h),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn list_volumes(&self) -> BoxFuture<'_, Vec<VolumeHead>> {
        Box::pin(async move {
            match self.rpc(&self.volume(), Op::ListVolumes {}).await? {
                Reply::Heads(v) => Ok(v),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn acquire_writer<'a>(
        &'a self,
        v: &'a VolumeId,
        mode: WriterMode,
    ) -> BoxFuture<'a, WriterLease> {
        Box::pin(async move { self.attach(v, Op::AttachRw { mode }).await })
    }
    fn renew_writer<'a>(&'a self, l: &'a mut WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let lease = self.lease()?;
            if lease != Fence::from(&l.head) {
                return Err(Errno::ESTALE);
            }
            let sent = self.transport.monotonic_seconds();
            let expires = match self.rpc(&l.volume, Op::Renew { lease }).await {
                Ok(Reply::Renewed { expires }) => expires,
                Ok(_) => return Err(Errno::EIO),
                Err(Errno::ESTALE) => {
                    if self.writer.get().is_some_and(|(f, _)| f == lease) {
                        self.writer.set(None);
                    }
                    return Err(Errno::ESTALE);
                }
                Err(e) => return Err(e),
            };
            if !self.writer.get().is_some_and(|(f, _)| f == lease) {
                return Err(Errno::ESTALE);
            }
            self.renewed(lease, sent)?;
            l.expires_at = Some(Timespec {
                sec: expires,
                nsec: 0,
            });
            Ok(())
        })
    }
    fn release_writer<'a>(&'a self, l: WriterLease) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let lease = Fence::from(&l.head);
            let result = self.rpc(&l.volume, Op::DetachRw { lease }).await;
            if matches!(
                result,
                Ok(Reply::Done) | Err(Errno::ESTALE | Errno::ENOENT | Errno::EACCES)
            ) && self.writer.get().is_some_and(|(f, _)| f == lease)
            {
                self.writer.set(None);
            }
            match result? {
                Reply::Done => Ok(()),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn pin_ro_root<'a>(
        &'a self,
        v: &'a VolumeId,
        s: Option<&'a str>,
    ) -> BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
        Box::pin(self.pin(v, s, None, false))
    }
    fn pin_view<'a>(
        &'a self,
        v: &'a VolumeId,
        name: Option<&'a str>,
        exact: Option<&'a VolumeHead>,
    ) -> BoxFuture<'a, PinnedView> {
        Box::pin(async move {
            let (head, pin) = self.pin(v, name, exact.map(|h| h.root), true).await?;
            Ok((exact.cloned().unwrap_or(head), Some(pin)))
        })
    }
    fn repin_root<'a>(&'a self, head: &'a VolumeHead) -> BoxFuture<'a, Box<dyn RoPinGuard>> {
        Box::pin(async move {
            self.pin(&head.volume, None, Some(head.root), false)
                .await
                .map(|(_, pin)| pin)
        })
    }
    fn opening_writer_guard(
        self: Rc<Self>,
        lease: &WriterLease,
    ) -> Result<Option<Box<dyn WriterLockGuard>>> {
        if self.scoped_writer.is_some() {
            return Ok(None);
        }
        Ok(Some(Box::new(
            self.writer_timer(Rc::downgrade(&self), lease)?,
        )))
    }
    fn writer_expired(&self) -> bool {
        self.writer.get().is_some_and(|(_, end)| {
            self.transport.monotonic_seconds()
                >= end.saturating_add(wire::WRITER_SELF_FENCE_MARGIN_SECS)
        })
    }
    fn pin_status(&self, id: &str) -> (bool, Option<u64>) {
        self.pins
            .borrow()
            .get(id)
            .map_or((false, None), |&(deadline, expires)| {
                (self.transport.monotonic_seconds() < deadline, Some(expires))
            })
    }
    fn renew_ro_pin<'a>(&'a self, v: &'a VolumeId, id: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            let sent = self.transport.monotonic_seconds();
            match self.rpc(v, Op::RenewRo { pin_id: id.into() }).await? {
                Reply::Renewed { expires } => {
                    if let Some(d) = self.pins.borrow_mut().get_mut(id) {
                        *d = (sent + wire::RO_PIN_TTL_SECS, expires);
                    }
                    Ok(())
                }
                _ => Err(Errno::EIO),
            }
        })
    }
    fn unpin_ro_root<'a>(&'a self, p: Box<dyn RoPinGuard>) -> BoxFuture<'a, ()> {
        Box::pin(async move { self.unpin(p.pin_id().ok_or(Errno::EINVAL)?).await })
    }
    fn get_node<'a>(&'a self, d: &'a Digest) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let bytes = match self.rpc(&self.volume(), Op::GetNode { digest: *d }).await? {
                Reply::Node(b) => Ok(b),
                _ => Err(Errno::EIO),
            }?;
            if bytes.len() > NODE_MAX_BYTES || sha384(&bytes) != *d {
                return Err(Errno::EIO);
            }
            Ok(bytes)
        })
    }
    fn lookup_block<'a>(&'a self, d: &'a Digest) -> BoxFuture<'a, Option<BlockLoc>> {
        Box::pin(async move {
            let loc = match self
                .rpc(&self.volume(), Op::LookupBlock { digest: *d })
                .await?
            {
                Reply::Block(b) => Ok(b),
                _ => Err(Errno::EIO),
            }?;
            if let Some(l) = &loc {
                l.validate()?;
            }
            Ok(loc)
        })
    }
    fn commit_head<'a>(&'a self, r: &'a CommitRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let mut req = r.clone();
            self.prepare_publication(&mut req).await?;
            self.publish(&req, false, None, false).await.into_result()
        })
    }
    fn publish_commit<'a>(
        &'a self,
        r: &'a CommitRequest,
        retry: bool,
    ) -> cowtree::store::Publication<'a> {
        Box::pin(self.publish(r, false, None, retry))
    }
    fn prepare_publication<'a>(&'a self, r: &'a mut CommitRequest) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            const LIMIT: usize = 2 * 1024 * 1024;
            // JSON byte arrays use at most four characters per byte plus the digest and delimiters.
            let mut start = 0;
            let mut size = 0;
            for (i, (_, bytes)) in r.put_nodes.iter().enumerate() {
                let bound = 150 + bytes.len() * 4;
                if size + bound > LIMIT {
                    self.stage_objects(&r.put_nodes[start..i], &[], &[], r.committed_at)
                        .await?;
                    start = i;
                    size = 0;
                }
                size += bound;
            }
            if start != 0 {
                self.stage_objects(&r.put_nodes[start..], &[], &[], r.committed_at)
                    .await?;
                r.put_nodes.clear();
            }
            Ok(())
        })
    }
    fn stage_objects<'a>(
        &'a self,
        nodes: &'a [(Digest, Vec<u8>)],
        packs: &'a [PackMeta],
        blocks: &'a [(Digest, BlockLoc)],
        _: Timespec,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.check_write_fence()?;
            let lease = self.lease()?;
            let call = Op::StageObjects {
                lease,
                nodes: nodes.to_vec(),
                packs: packs.to_vec(),
                blocks: blocks.to_vec(),
            };
            let res = self.rpc(&self.volume(), call).await;
            self.check_write_fence()?;
            match self.writer_result(lease, res)? {
                Reply::Done => Ok(()),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn commit_received_root<'a>(
        &'a self,
        r: &'a ReceiveCommitRequest,
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let destination;
            let mut reservation = None;
            let (store, expected) = match r.expected_lease {
                Some(fence) => (self, fence),
                None => {
                    destination = self.scoped(&r.volume);
                    let lease = destination.attach(&r.volume, Op::BeginReceive {}).await?;
                    let fence = (lease.incarnation, lease.fence, lease.epoch);
                    reservation = Some(lease);
                    (&*destination, fence)
                }
            };
            let (expected_incarnation, expected_fence, expected_epoch) = expected;
            let mut request = CommitRequest {
                op_id: r.op_id,
                volume: r.volume.clone(),
                expected_incarnation,
                expected_fence,
                expected_epoch,
                new_root: r.new_root,
                put_nodes: r.put_nodes.clone(),
                put_packs: r.put_packs.clone(),
                put_blocks: r.put_blocks.clone(),
                committed_at: r.committed_at,
            };
            let result = async {
                store.prepare_publication(&mut request).await?;
                store
                    .publish(&request, true, r.snapshot_name.as_deref(), false)
                    .await
                    .into_result()
            }
            .await;
            if let Some(lease) = reservation {
                store.release_writer(lease).await?;
            }
            result
        })
    }
    fn publish_receive<'a>(
        &'a self,
        r: &'a ReceiveCommitRequest,
        retry: bool,
    ) -> cowtree::store::Publication<'a> {
        Box::pin(async move {
            let Some((expected_incarnation, expected_fence, expected_epoch)) = r.expected_lease
            else {
                return CommitOutcome::Aborted(Errno::EINVAL);
            };
            let request = CommitRequest {
                op_id: r.op_id,
                volume: r.volume.clone(),
                expected_incarnation,
                expected_fence,
                expected_epoch,
                new_root: r.new_root,
                put_nodes: r.put_nodes.clone(),
                put_packs: r.put_packs.clone(),
                put_blocks: r.put_blocks.clone(),
                committed_at: r.committed_at,
            };
            self.publish(&request, true, r.snapshot_name.as_deref(), retry)
                .await
        })
    }
    fn create_snapshot<'a>(
        &'a self,
        v: &'a VolumeId,
        name: &'a str,
        head: &'a VolumeHead,
        _: Timespec,
    ) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async move {
            match self
                .rpc(
                    v,
                    Op::CreateSnapshot {
                        name: name.into(),
                        head: head.clone(),
                    },
                )
                .await?
            {
                Reply::Snapshot(s) => Ok(s),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn get_snapshot<'a>(&'a self, v: &'a VolumeId, name: &'a str) -> BoxFuture<'a, SnapshotRecord> {
        Box::pin(async move {
            match self.rpc(v, Op::GetSnapshot { name: name.into() }).await? {
                Reply::Snapshot(s) => Ok(s),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn list_snapshots<'a>(&'a self, v: &'a VolumeId) -> BoxFuture<'a, Vec<SnapshotRecord>> {
        Box::pin(async move {
            match self.rpc(v, Op::ListSnapshots {}).await? {
                Reply::Snapshots(s) => Ok(s),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn delete_snapshot<'a>(&'a self, v: &'a VolumeId, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.delete_snapshot_checked(&self.read_head(v).await?, name)
                .await
        })
    }
    fn delete_snapshot_checked<'a>(
        &'a self,
        h: &'a VolumeHead,
        name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            match self
                .rpc(
                    &h.volume,
                    Op::DeleteSnapshot {
                        name: name.into(),
                        head: h.clone(),
                    },
                )
                .await?
            {
                Reply::Done => Ok(()),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn fork_volume<'a>(&'a self, r: &'a ForkRequest) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            match self
                .rpc(&r.source_volume, Op::Fork { request: r.clone() })
                .await?
            {
                Reply::Head(h) => Ok(h),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn check_no_readers<'a>(&'a self, v: &'a VolumeId) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            match self.rpc(v, Op::CheckNoReaders {}).await? {
                Reply::Done => Ok(()),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn delete_volume<'a>(&'a self, v: &'a VolumeId) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            match self
                .rpc(
                    v,
                    Op::DeleteVolume {
                        expected: None,
                        only_unmodified: false,
                    },
                )
                .await?
            {
                Reply::Deleted(true) => Ok(()),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn delete_volume_with_lease<'a>(
        &'a self,
        l: WriterLease,
        only_unmodified: bool,
    ) -> BoxFuture<'a, bool> {
        Box::pin(async move {
            let r = match self
                .rpc(
                    &l.volume,
                    Op::DeleteVolume {
                        expected: Some(l.head.clone()),
                        only_unmodified,
                    },
                )
                .await
            {
                Ok(Reply::Deleted(v)) => Ok(v),
                Ok(_) => Err(Errno::EIO),
                Err(e) => Err(e),
            };
            let _ = self.release_writer(l).await;
            r
        })
    }
    fn reformat_volume_with_lease<'a>(
        &'a self,
        l: WriterLease,
        h: &'a VolumeHead,
        n: &'a [(Digest, Vec<u8>)],
    ) -> BoxFuture<'a, VolumeHead> {
        Box::pin(async move {
            let initial_epoch = self.pending_initial_epoch.borrow_mut().take();
            let encryption_mode = h.encryption.as_ref().map(|e| e.mode).or_else(|| {
                n.iter()
                    .any(|(_, b)| cowtree::is_encrypted_envelope(b))
                    .then_some(VolumeEncryptionMode::Encrypted)
            });
            if let Err(e) =
                validate_genesis_encryption(h, n, encryption_mode, initial_epoch.as_ref())
                    .and_then(|()| self.check_write_fence())
            {
                let _ = self.release_writer(l).await;
                return Err(e);
            }
            let r = match self
                .rpc(
                    &l.volume,
                    Op::ReformatVolume {
                        expected: l.head.clone(),
                        head: h.clone(),
                        nodes: n.to_vec(),
                        encryption_mode,
                        initial_epoch,
                    },
                )
                .await
            {
                Ok(Reply::Head(h)) => self.check_write_fence().map(|()| h),
                Ok(_) => Err(Errno::EIO),
                Err(e) => Err(e),
            };
            let _ = self.release_writer(l).await;
            r
        })
    }
    fn run_server_gc(&self) -> BoxFuture<'_, Option<abi::volume::CowfsGcResp>> {
        Box::pin(async move {
            match self.rpc(&self.volume(), Op::RunGc {}).await? {
                Reply::Gc(g) => Ok(Some(g)),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn acquire_gc_lock(&self, _: bool) -> BoxFuture<'_, Box<dyn GcLockGuard>> {
        Box::pin(async { Ok(Box::new(Guard) as Box<dyn GcLockGuard>) })
    }
    fn list_all_roots(&self) -> BoxFuture<'_, Vec<GcRoot>> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn list_indexed_packs(&self) -> BoxFuture<'_, HashSet<PackId>> {
        Box::pin(async move { Ok(self.list_packs().await?.into_iter().collect()) })
    }
    fn prune_abandoned_ephemeral_forks(&self, _: Timespec, _: u64) -> BoxFuture<'_, usize> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
    fn sweep_metadata<'a>(
        &'a self,
        _: &'a HashSet<Digest>,
        _: &'a HashSet<PackId>,
        _: Timespec,
        _: u64,
    ) -> BoxFuture<'a, Vec<PackId>> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
}

impl<T: RemoteVolumeTransport> PackStore for RemoteVolumeStore<T> {
    fn write_pack<'a>(&'a self, id: &'a PackId, bytes: &'a [u8]) -> BoxFuture<'a, PackMeta> {
        Box::pin(async move {
            self.check_write_fence()?;
            let lease = self.lease()?;
            if bytes.len() > PACK_MAX_BYTES {
                return Err(Errno::EFBIG);
            }
            if digest_to_hex(&sha384(bytes)) != id.0 {
                return Err(Errno::EIO);
            }
            let headers = vec![
                ("X-OS-Incarnation".into(), lease.incarnation.to_string()),
                ("X-OS-Fence".into(), lease.fence.to_string()),
            ];
            let res = self.pack("PUT", id, headers, bytes).await;
            self.check_write_fence()?;
            let reply = self.writer_result(lease, res)?;
            let meta: PackMeta = serde_json::from_slice(&reply.body).map_err(|_| Errno::EIO)?;
            if meta.pack_id != *id || meta.size as usize != bytes.len() {
                return Err(Errno::EIO);
            }
            Ok(meta)
        })
    }
    fn read_pack_range<'a>(
        &'a self,
        id: &'a PackId,
        offset: u32,
        len: u32,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async move {
            let end = offset
                .checked_add(len)
                .filter(|n| *n as usize <= PACK_MAX_BYTES)
                .ok_or(Errno::EIO)?;
            let lane = self.next_read.get();
            self.next_read.set((lane + 1) % self.reads.len());
            let _slot = self.reads[lane].lock().await;
            let mut out = Vec::with_capacity(len as usize);
            let mut start = offset;
            while start < end {
                let next = (start + EXTENT_MAX_BYTES).min(end);
                let r = self
                    .pack(
                        "GET",
                        id,
                        vec![("Range".into(), format!("bytes={start}-{}", next - 1))],
                        &[],
                    )
                    .await?;
                if r.status != 206 || r.body.len() != (next - start) as usize {
                    return Err(Errno::EIO);
                }
                out.extend(r.body);
                start = next;
            }
            Ok(out)
        })
    }
    fn verify_pack_trailer<'a>(&'a self, id: &'a PackId) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            self.pack(
                "HEAD",
                id,
                vec![("X-OS-Verify-Trailer".into(), "1".into())],
                &[],
            )
            .await?;
            Ok(())
        })
    }
    fn read_pack_trailer<'a>(&'a self, id: &'a PackId) -> BoxFuture<'a, PackTrailer> {
        Box::pin(async move {
            let size = self.stat_pack(id).await?.ok_or(Errno::ENOENT)?;
            let footer = u32::try_from(size)
                .ok()
                .and_then(|s| s.checked_sub(PACK_FOOTER_BYTES as u32))
                .ok_or(Errno::EIO)?;
            let (len, hash) = decode_pack_footer(
                &self
                    .read_pack_range(id, footer, PACK_FOOTER_BYTES as u32)
                    .await?,
            )?;
            let start = footer.checked_sub(len).ok_or(Errno::EIO)?;
            decode_pack_trailer_bytes(&self.read_pack_range(id, start, len).await?, hash, start)
        })
    }
    fn stat_pack<'a>(&'a self, id: &'a PackId) -> BoxFuture<'a, Option<u64>> {
        Box::pin(async move {
            match self.pack("HEAD", id, Vec::new(), &[]).await {
                Ok(r) => Ok(Some(
                    r.content_length
                        .filter(|n| *n <= PACK_MAX_BYTES as u64)
                        .ok_or(Errno::EIO)?,
                )),
                Err(Errno::ENOENT) => Ok(None),
                Err(e) => Err(e),
            }
        })
    }
    fn list_packs(&self) -> BoxFuture<'_, Vec<PackId>> {
        Box::pin(async move {
            match self.rpc(&self.volume(), Op::ListPacks {}).await? {
                Reply::Packs(p) => Ok(p),
                _ => Err(Errno::EIO),
            }
        })
    }
    fn delete_pack<'a>(&'a self, _: &'a PackId) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::Arc;

    struct ScriptedTransport {
        replies: RefCell<VecDeque<Result<RemoteHttpReply>>>,
        seen_ops: RefCell<Vec<Op>>,
    }

    impl ScriptedTransport {
        fn new(replies: Vec<Result<RemoteHttpReply>>) -> Self {
            Self {
                replies: RefCell::new(replies.into()),
                seen_ops: RefCell::new(Vec::new()),
            }
        }
    }

    impl RemoteVolumeTransport for ScriptedTransport {
        fn monotonic_seconds(&self) -> u64 {
            10
        }
        fn fetch<'a>(
            &'a self,
            _method: &'a str,
            path: &'a str,
            _headers: &'a [(String, String)],
            body: &'a [u8],
        ) -> BoxFuture<'a, RemoteHttpReply> {
            Box::pin(async move {
                if path == "/api/volumes/rpc" {
                    let req: wire::Request = serde_json::from_slice(body).unwrap();
                    self.seen_ops.borrow_mut().push(req.call);
                }
                self.replies
                    .borrow_mut()
                    .pop_front()
                    .unwrap_or(Err(Errno::EIO))
            })
        }
    }

    fn ok_reply(r: &Reply) -> Result<RemoteHttpReply> {
        Ok(RemoteHttpReply {
            status: 200,
            body: serde_json::to_vec(r).unwrap(),
            content_length: None,
        })
    }

    fn err_reply(status: u16, err: wire::VolumeError) -> Result<RemoteHttpReply> {
        Ok(RemoteHttpReply {
            status,
            body: serde_json::to_vec(&err).unwrap(),
            content_length: None,
        })
    }

    #[test]
    fn status_recovery_of_lost_412_propagates_rekey_required_without_fencing() {
        vfs::now_or_never(async {
            let vol = VolumeId("vol-m3".into());
            let lineage = LineageId([0x44; 16]);
            let dek = VolumeDek::from_bytes([0x55; 32]);
            let mut kr = LineageKeyring::new();
            kr.insert(lineage, 1, dek).unwrap();
            let crypto = VolumeCryptoContext::encrypted_rw(lineage, 1, Arc::new(kr)).unwrap();
            let now = Timespec { sec: 10, nsec: 0 };
            let (head, _nodes) = CowFs::<
                RemoteVolumeStore<ScriptedTransport>,
                RemoteVolumeStore<ScriptedTransport>,
            >::build_initial_volume_nodes_with_crypto(
                vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&crypto),
            )
            .unwrap();

            // 1. AttachRw -> 2. Commit reply lost (EIO) -> 3. Status returns HTTP 412 rekey_required!
            // 4. Retry path (`retry = true`): Status returns HTTP 412 rekey_required!
            let transport = ScriptedTransport::new(vec![
                ok_reply(&Reply::Attached {
                    head: head.clone(),
                    forked_from: None,
                    expires: 1000,
                }),
                Err(Errno::EIO),
                err_reply(412, wire::VolumeError::rekey_required()),
                err_reply(412, wire::VolumeError::rekey_required()),
            ]);
            let store = RemoteVolumeStore::new(vol.clone(), transport);
            let _lease = store
                .acquire_writer(&vol, WriterMode::Exclusive)
                .await
                .unwrap();
            let req = CommitRequest {
                op_id: [1u8; 16],
                volume: vol.clone(),
                expected_incarnation: head.incarnation,
                expected_fence: head.fence,
                expected_epoch: head.epoch,
                new_root: head.root,
                put_nodes: Vec::new(),
                put_packs: Vec::new(),
                put_blocks: Vec::new(),
                committed_at: now,
            };
            let outcome = store.publish_commit(&req, false).await;
            assert!(matches!(outcome, CommitOutcome::Aborted(Errno::ESTALE)));
            assert!(store.last_rekey_required());
            assert!(store.check_writer_deadline().is_ok());

            let retry_outcome = store.publish_commit(&req, true).await;
            assert!(matches!(retry_outcome, CommitOutcome::Aborted(Errno::ESTALE)));
            assert!(store.last_rekey_required());
        })
        .unwrap();
    }

    #[test]
    fn encrypted_genesis_requires_and_submits_matching_initial_epoch_wraps() {
        vfs::now_or_never(async {
            let vol = VolumeId("vol-m4".into());
            let lineage = LineageId([0x66; 16]);
            let dek = VolumeDek::from_bytes([0x77; 32]);
            let mut kr = LineageKeyring::new();
            kr.insert(lineage, 1, dek.clone()).unwrap();
            let sealed = kr.seal_keyring(lineage, 1, &dek).unwrap();
            let crypto = VolumeCryptoContext::encrypted_rw(lineage, 1, Arc::new(kr)).unwrap();
            let now = Timespec { sec: 10, nsec: 0 };
            let (head, nodes) = CowFs::<
                RemoteVolumeStore<ScriptedTransport>,
                RemoteVolumeStore<ScriptedTransport>,
            >::build_initial_volume_nodes_with_crypto(
                vol.clone(),
                0,
                0,
                0o755,
                now,
                None,
                Some(&crypto),
            )
            .unwrap();

            let transport = Rc::new(ScriptedTransport::new(vec![ok_reply(&Reply::Head(
                head.clone(),
            ))]));
            let store = RemoteVolumeStore::shared(vol.clone(), transport.clone());

            // Without `initial_epoch`, generic `create_volume` and `create_volume_with_encryption`
            // refuse to publish pre-encrypted genesis nodes (zero RPCs sent).
            assert_eq!(store.create_volume(&head, &nodes).await, Err(Errno::EINVAL));
            assert_eq!(
                store
                    .create_volume_with_encryption(
                        &head,
                        &nodes,
                        Some(VolumeEncryptionMode::Encrypted),
                        None,
                    )
                    .await,
                Err(Errno::EINVAL)
            );
            assert!(transport.seen_ops.borrow().is_empty());

            // Configuring matching `initial_epoch` sends wraps alongside encrypted genesis nodes!
            let kid = "a".repeat(KEY_ID_HEX_LEN);
            let wrap = StoredDekWrap {
                origin_lineage_id: lineage,
                key_epoch: 1,
                recipient_kid_hex: kid.clone(),
                granter_kid_hex: kid,
                wrap_json: "{}".into(),
            };
            let upd = KeyEpochUpdate {
                origin_lineage_id: lineage,
                new_key_epoch: 1,
                wraps: vec![wrap],
                sealed_keyring: sealed,
            };
            store.set_initial_epoch(upd.clone()).unwrap();
            let created = store.create_volume(&head, &nodes).await.unwrap();
            assert_eq!(created.root, head.root);
            let ops = transport.seen_ops.borrow();
            assert_eq!(ops.len(), 1);
            match &ops[0] {
                Op::CreateVolume {
                    encryption_mode,
                    initial_epoch,
                    ..
                } => {
                    assert_eq!(*encryption_mode, Some(VolumeEncryptionMode::Encrypted));
                    assert_eq!(initial_epoch.as_ref(), Some(&upd));
                }
                other => panic!("unexpected op: {other:?}"),
            }
        })
        .unwrap();
    }

    #[test]
    fn write_fence_pre_dispatch_aborts_and_post_dispatch_preserves_receipt_or_uncertain() {
        struct LockOnFetchTransport {
            replies: RefCell<std::collections::VecDeque<Result<RemoteHttpReply>>>,
            seen_ops: RefCell<Vec<Op>>,
            unlocked: Rc<Cell<bool>>,
            trip_on_commit: Cell<bool>,
        }
        impl RemoteVolumeTransport for LockOnFetchTransport {
            fn monotonic_seconds(&self) -> u64 {
                10
            }
            fn fetch<'a>(
                &'a self,
                _method: &'a str,
                path: &'a str,
                _headers: &'a [(String, String)],
                body: &'a [u8],
            ) -> BoxFuture<'a, RemoteHttpReply> {
                Box::pin(async move {
                    if path == "/api/volumes/rpc" {
                        let req: wire::Request = serde_json::from_slice(body).unwrap();
                        if matches!(req.call, Op::Commit { .. } | Op::Receive { .. })
                            && self.trip_on_commit.get()
                        {
                            // Simulate vault lock arriving while the HTTP commit is in flight.
                            self.unlocked.set(false);
                        }
                        self.seen_ops.borrow_mut().push(req.call);
                    }
                    self.replies
                        .borrow_mut()
                        .pop_front()
                        .unwrap_or(Err(Errno::EIO))
                })
            }
        }

        vfs::now_or_never(async {
            let vol = VolumeId("vol-h1-fence".into());
            let now = Timespec { sec: 10, nsec: 0 };
            let head = VolumeHead {
                volume: vol.clone(),
                format_version: cowtree::COWFS_FORMAT_VERSION,
                incarnation: 1,
                fence: 7,
                epoch: 1,
                root: cowtree::CasDigest([0x11; 48]),
                parent_volume: None,
                ephemeral_if_unmodified: false,
                modified: true,
                updated_at: now,
                encryption: None,
            };
            let mut committed_head = head.clone();
            committed_head.epoch = 2;
            committed_head.root = cowtree::CasDigest([0x22; 48]);
            let req = CommitRequest {
                op_id: [0x99; 16],
                volume: vol.clone(),
                expected_incarnation: head.incarnation,
                expected_fence: head.fence,
                expected_epoch: head.epoch,
                new_root: committed_head.root,
                put_nodes: Vec::new(),
                put_packs: Vec::new(),
                put_blocks: Vec::new(),
                committed_at: now,
            };
            let payload_hash = sha384(&serde_json::to_vec(&req).unwrap());
            let receipt = wire::Receipt {
                op_id: req.op_id,
                payload_hash,
                head: committed_head.clone(),
            };

            let unlocked = Rc::new(Cell::new(true));
            let transport = Rc::new(LockOnFetchTransport {
                replies: RefCell::new(
                    vec![
                        ok_reply(&Reply::Attached {
                            head: head.clone(),
                            forked_from: None,
                            expires: 1000,
                        }),
                        ok_reply(&Reply::Receipt(receipt)),
                        Err(Errno::EIO),
                    ]
                    .into(),
                ),
                seen_ops: RefCell::new(Vec::new()),
                unlocked: Rc::clone(&unlocked),
                trip_on_commit: Cell::new(false),
            });
            let store = RemoteVolumeStore::shared(vol.clone(), Rc::clone(&transport));
            let u_flag = Rc::clone(&unlocked);
            store.set_write_fence(Rc::new(move || u_flag.get()));
            let _lease = store
                .acquire_writer(&vol, WriterMode::Exclusive)
                .await
                .unwrap();
            assert_eq!(transport.seen_ops.borrow().len(), 1);

            // 1. Fence tripped BEFORE dispatch (`retry = false`): definite `Aborted(EACCES)`, zero Commit RPC sent!
            unlocked.set(false);
            assert!(matches!(
                store.publish_commit(&req, false).await,
                CommitOutcome::Aborted(Errno::EACCES)
            ));
            assert_eq!(transport.seen_ops.borrow().len(), 1);

            // 2. Fence tripped BEFORE `retry = true` status poll: `Uncertain` (never falsely claim abort!).
            assert!(matches!(
                store.publish_commit(&req, true).await,
                CommitOutcome::Uncertain
            ));
            assert_eq!(transport.seen_ops.borrow().len(), 1);

            // 3. Fence trips WHILE `Op::Commit` is in flight and server returns verified `Receipt`:
            //    MUST preserve `Committed(committed_head)`, NOT rewrite to `Aborted(EACCES)`!
            unlocked.set(true);
            transport.trip_on_commit.set(true);
            match store.publish_commit(&req, false).await {
                CommitOutcome::Committed(h) => assert_eq!(h, committed_head),
                CommitOutcome::Uncertain => panic!("expected Committed receipt, got Uncertain"),
                CommitOutcome::Aborted(e) => {
                    panic!("expected Committed receipt after mid-flight lock, got Aborted({e:?})")
                }
            }
            assert!(!unlocked.get());
            assert_eq!(transport.seen_ops.borrow().len(), 2);

            // 4. Fence trips WHILE `Op::Commit` is in flight and transport returns `EIO`:
            //    MUST return `Uncertain` (NOT `Aborted(EACCES)`) and avoid sending extra RPCs while locked!
            unlocked.set(true);
            transport.trip_on_commit.set(true);
            assert!(matches!(
                store.publish_commit(&req, false).await,
                CommitOutcome::Uncertain
            ));
            assert!(!unlocked.get());
            assert_eq!(transport.seen_ops.borrow().len(), 3);

            // 5. Wave E Round-4 H1: Separate `reconcile_fence` lets read-only `Op::Status` resolve
            //    an uncertain commit AFTER vault lock + unlock advances the vault key epoch while
            //    `write_fence` still blocks brand-new un-dispatched writes and `Status::Pending`
            //    re-dispatches!
            let vault_epoch = Rc::new(Cell::new(0u64));
            let mount_epoch = Rc::new(Cell::new(0u64));
            let same_identity_unlocked = Rc::new(Cell::new(true));
            let wf_ve = Rc::clone(&vault_epoch);
            let wf_me = Rc::clone(&mount_epoch);
            let wf_id = Rc::clone(&same_identity_unlocked);
            store.set_write_fence(Rc::new(move || {
                wf_id.get() && wf_ve.get() == wf_me.get()
            }));
            let rf_id = Rc::clone(&same_identity_unlocked);
            store.set_reconcile_fence(Rc::new(move || rf_id.get()));

            // Simulate lock (epoch 0 -> 1) then same-identity unlock while mount_epoch is still 0.
            same_identity_unlocked.set(false);
            vault_epoch.set(1);
            // While still locked, retry does NOT query Op::Status.
            assert!(matches!(
                store.publish_commit(&req, true).await,
                CommitOutcome::Uncertain
            ));
            assert_eq!(transport.seen_ops.borrow().len(), 3);

            // Unlock with same identity (stale write_fence: vault_epoch=1 != mount_epoch=0).
            same_identity_unlocked.set(true);
            // Brand-new write (`retry = false`) is STILL blocked with Aborted(EACCES)!
            assert!(matches!(
                store.publish_commit(&req, false).await,
                CommitOutcome::Aborted(Errno::EACCES)
            ));
            assert_eq!(transport.seen_ops.borrow().len(), 3);

            // `Status::Pending` on retry MUST NOT re-dispatch `Op::Commit` while write_fence is stale!
            transport
                .replies
                .borrow_mut()
                .push_back(ok_reply(&Reply::Status(wire::Status::Pending)));
            assert!(matches!(
                store.publish_commit(&req, true).await,
                CommitOutcome::Uncertain
            ));
            assert_eq!(transport.seen_ops.borrow().len(), 4);
            assert!(matches!(
                transport.seen_ops.borrow().last(),
                Some(Op::Status { op_id, .. }) if *op_id == req.op_id
            ));

            // `Status::Committed(receipt)` on retry reconciles cleanly despite advanced vault_epoch!
            let rec2 = wire::Receipt {
                op_id: req.op_id,
                payload_hash,
                head: committed_head.clone(),
            };
            transport
                .replies
                .borrow_mut()
                .push_back(ok_reply(&Reply::Status(wire::Status::Committed(rec2))));
            match store.publish_commit(&req, true).await {
                CommitOutcome::Committed(h) => assert_eq!(h, committed_head),
                CommitOutcome::Uncertain => panic!("expected Committed receipt after unlock, got Uncertain"),
                CommitOutcome::Aborted(e) => {
                    panic!("expected Committed receipt after unlock, got Aborted({e:?})")
                }
            }
            assert_eq!(transport.seen_ops.borrow().len(), 5);
            assert!(matches!(
                transport.seen_ops.borrow().last(),
                Some(Op::Status { op_id, .. }) if *op_id == req.op_id
            ));
        })
        .unwrap();
    }
}
