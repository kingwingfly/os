//! POSIX message queue virtual filesystem (`mqueue` fstype, `MQUEUE_MAGIC`, mirroring Linux
//! `ipc/mqueue.c`).
//!
//! Mounted at `/dev/mqueue`:
//! - Flat namespace of named message queues (`mkdir` refused with `EPERM`, `unlink` deletes a
//!   queue, `create`/`open` opens or creates a queue).
//! - Reading `/dev/mqueue/<name>` renders Linux's exact queue status line:
//!   `QSIZE:<bytes>     NOTIFY:0     SIGNO:0     NOTIFY_PID:0\n`
//! - Priority-ordered message delivery via [`MqueueFs::send`] and [`MqueueFs::receive`] with
//!   POSIX `maxmsg`/`msgsize` bounds (`EAGAIN`, `EMSGSIZE`).

use crate::file::WaitQueue;
use crate::fs::libfs::{PSEUDO_GENERATION, PSEUDO_ROOT_INO};
use crate::{
    BoxFuture, Conflict, Cred, DirEntry, Entry, FILE_MAX, FileType, Filesystem, FsId, Handle,
    LockFamily, LockKind, LockRange, Metadata, NodeId, OpenOptions, OpenRef, RenameFlags, Result,
    SetAttr, StatFs, Stop, Timespec, Walked, WriteAt, Written, XattrFlags, check_component,
    profiles,
};
use abi::Errno;
use abi::contract::FsCapabilities;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::rc::Rc;
use std::task::Poll;

pub const DEFAULT_MAXMSG: usize = 10;
pub const DEFAULT_MSGSIZE: usize = 8_192;
pub const MAX_MSG_PRIO: u32 = 32_767;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MqAttr {
    pub maxmsg: usize,
    pub msgsize: usize,
    pub curmsgs: usize,
    pub qsize_bytes: usize,
}

struct MqObject {
    ino: u64,
    linked: bool,
    mode: u16,
    uid: u32,
    gid: u32,
    maxmsg: usize,
    msgsize: usize,
    /// Priority -> FIFO queue of payloads (higher numeric priority is dequeued first).
    messages: BTreeMap<u32, VecDeque<Vec<u8>>>,
    curmsgs: usize,
    qsize_bytes: usize,
    ctime: Timespec,
    mtime: Timespec,
}

impl MqObject {
    fn status_line(&self) -> Vec<u8> {
        format!(
            "QSIZE:{:<10} NOTIFY:{:<5} SIGNO:{:<5} NOTIFY_PID:{:<6}\n",
            self.qsize_bytes, 0, 0, 0
        )
        .into_bytes()
    }

    fn metadata(&self) -> Metadata {
        let len = self.status_line().len() as u64;
        Metadata {
            file_type: FileType::File,
            mode: self.mode & 0o7777,
            nlink: u32::from(self.linked),
            uid: self.uid,
            gid: self.gid,
            size: len,
            atime: self.mtime,
            mtime: self.mtime,
            ctime: self.ctime,
            rdev: None,
            acl: false,
        }
    }
}

struct MqNode {
    inner: RefCell<MqObject>,
    read_waiters: WaitQueue,
    write_waiters: WaitQueue,
}

impl MqNode {
    fn new(obj: MqObject) -> Rc<Self> {
        Rc::new(Self {
            inner: RefCell::new(obj),
            read_waiters: WaitQueue::default(),
            write_waiters: WaitQueue::default(),
        })
    }
}

struct OpenMq {
    queue: Option<Rc<MqNode>>,
    snapshot: Vec<u8>,
}

/// `/dev/mqueue` POSIX message queue filesystem (`mqueue` fstype).
pub struct MqueueFs {
    id: FsId,
    mounted_at: Timespec,
    next_ino: Cell<u64>,
    next_open: Cell<u64>,
    queues: RefCell<BTreeMap<String, Rc<MqNode>>>,
    ino_to_name: RefCell<HashMap<u64, String>>,
    opens: RefCell<HashMap<u64, OpenMq>>,
}

impl MqueueFs {
    pub fn new(id: FsId, mounted_at: Timespec) -> Self {
        Self {
            id,
            mounted_at,
            next_ino: Cell::new(PSEUDO_ROOT_INO + 1),
            next_open: Cell::new(1),
            queues: RefCell::new(BTreeMap::new()),
            ino_to_name: RefCell::new(HashMap::new()),
            opens: RefCell::new(HashMap::new()),
        }
    }

    fn handle_for(&self, ino: u64) -> Handle {
        Handle {
            fs: self.id.clone(),
            node: NodeId {
                ino,
                generation: PSEUDO_GENERATION,
            },
            proof: String::new(),
        }
    }

    fn root_meta(&self) -> Metadata {
        Metadata {
            file_type: FileType::Dir,
            mode: 0o1777,
            nlink: 2,
            uid: 0,
            gid: 0,
            size: 0,
            atime: self.mounted_at,
            mtime: self.mounted_at,
            ctime: self.mounted_at,
            rdev: None,
            acl: false,
        }
    }

    fn pinned_queue(&self, open: &OpenRef) -> Result<Rc<MqNode>> {
        if open.fs != self.id {
            return Err(Errno::EACCES);
        }
        let opens = self.opens.borrow();
        let entry = opens.get(&open.id).ok_or(Errno::EBADF)?;
        entry.queue.as_ref().cloned().ok_or(Errno::EISDIR)
    }

    /// Enqueue a message onto the queue pinned by `open` with POSIX priority `prio`
    /// (`0..=MAX_MSG_PRIO`). Enforces write access (`EBADF`), continues addressing the pinned
    /// queue after `unlink`, and blocks on [`WaitQueue`] when full and `nonblock == false`.
    pub async fn send(
        &self,
        open: &OpenRef,
        prio: u32,
        payload: Vec<u8>,
        nonblock: bool,
    ) -> Result<()> {
        if open.fs != self.id {
            return Err(Errno::EACCES);
        }
        if !open.access.writes() {
            return Err(Errno::EBADF);
        }
        if prio > MAX_MSG_PRIO {
            return Err(Errno::EINVAL);
        }
        let node = self.pinned_queue(open)?;
        if payload.len() > node.inner.borrow().msgsize {
            return Err(Errno::EMSGSIZE);
        }
        let mut pending = Some(payload);
        node.write_waiters
            .wait(|| {
                if !self.opens.borrow().contains_key(&open.id) {
                    return Poll::Ready(Err(Errno::EBADF));
                }
                let mut q = node.inner.borrow_mut();
                if q.curmsgs < q.maxmsg {
                    let msg = pending.take().expect("queued payload");
                    q.qsize_bytes += msg.len();
                    q.curmsgs += 1;
                    q.messages.entry(prio).or_default().push_back(msg);
                    drop(q);
                    node.read_waiters.wake_all();
                    return Poll::Ready(Ok(()));
                }
                if nonblock {
                    return Poll::Ready(Err(Errno::EAGAIN));
                }
                Poll::Pending
            })
            .await
    }

    /// Dequeue the highest-priority oldest message from the queue pinned by `open`.
    /// Enforces read access (`EBADF`), continues addressing the pinned queue after `unlink`,
    /// and blocks on [`WaitQueue`] when empty and `nonblock == false`.
    pub async fn receive(&self, open: &OpenRef, nonblock: bool) -> Result<(u32, Vec<u8>)> {
        if open.fs != self.id {
            return Err(Errno::EACCES);
        }
        if !open.access.reads() {
            return Err(Errno::EBADF);
        }
        let node = self.pinned_queue(open)?;
        node.read_waiters
            .wait(|| {
                if !self.opens.borrow().contains_key(&open.id) {
                    return Poll::Ready(Err(Errno::EBADF));
                }
                let mut q = node.inner.borrow_mut();
                if let Some((&prio, _)) = q.messages.iter().next_back() {
                    let list = q.messages.get_mut(&prio).expect("queue bucket");
                    let msg = list.pop_front().expect("non-empty bucket");
                    if list.is_empty() {
                        q.messages.remove(&prio);
                    }
                    q.curmsgs = q.curmsgs.saturating_sub(1);
                    q.qsize_bytes = q.qsize_bytes.saturating_sub(msg.len());
                    drop(q);
                    node.write_waiters.wake_all();
                    return Poll::Ready(Ok((prio, msg)));
                }
                if nonblock {
                    return Poll::Ready(Err(Errno::EAGAIN));
                }
                Poll::Pending
            })
            .await
    }

    /// Inspect attributes of the queue pinned by `open` (`mq_getattr(3)`).
    pub fn getattr(&self, open: &OpenRef) -> Result<MqAttr> {
        let node = self.pinned_queue(open)?;
        let q = node.inner.borrow();
        Ok(MqAttr {
            maxmsg: q.maxmsg,
            msgsize: q.msgsize,
            curmsgs: q.curmsgs,
            qsize_bytes: q.qsize_bytes,
        })
    }

    fn new_open(&self, node: NodeId, access: crate::Access, queue: Option<Rc<MqNode>>) -> OpenRef {
        let id = self.next_open.get();
        self.next_open.set(id + 1);
        let snapshot = queue
            .as_ref()
            .map(|q| q.inner.borrow().status_line())
            .unwrap_or_default();
        self.opens
            .borrow_mut()
            .insert(id, OpenMq { queue, snapshot });
        OpenRef {
            fs: self.id.clone(),
            id,
            node,
            access,
        }
    }

    fn alloc_ino(&self) -> u64 {
        let ino = self.next_ino.get();
        self.next_ino.set(if ino >= abi::fs::JS_SAFE {
            PSEUDO_ROOT_INO + 1
        } else {
            ino + 1
        });
        ino
    }
}

impl Filesystem for MqueueFs {
    fn id(&self) -> &FsId {
        &self.id
    }

    fn capabilities(&self) -> FsCapabilities {
        profiles::MQUEUE
    }

    fn root(&self) -> Handle {
        self.handle_for(PSEUDO_ROOT_INO)
    }

    fn lookup<'a>(&'a self, _cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, Entry> {
        Box::pin(async move {
            check_component(name)?;
            if dir.fs != self.id || dir.node.ino != PSEUDO_ROOT_INO {
                return Err(Errno::ENOTDIR);
            }
            let queues = self.queues.borrow();
            let q = queues.get(name).ok_or(Errno::ENOENT)?.inner.borrow();
            Ok(Entry {
                handle: self.handle_for(q.ino),
                metadata: q.metadata(),
            })
        })
    }

    fn walk<'a>(
        &'a self,
        _cred: &'a Cred,
        dir: &'a Handle,
        names: &'a [String],
    ) -> BoxFuture<'a, Walked> {
        Box::pin(async move {
            for name in names {
                check_component(name)?;
            }
            if dir.fs != self.id || dir.node.ino != PSEUDO_ROOT_INO {
                return Err(Errno::ENOTDIR);
            }
            if names.is_empty() {
                return Ok(Walked {
                    entries: Vec::new(),
                    stop: None,
                });
            }
            let queues = self.queues.borrow();
            let Some(q) = queues.get(&names[0]) else {
                return Ok(Walked {
                    entries: Vec::new(),
                    stop: Some(Stop::Missing(0)),
                });
            };
            let q = q.inner.borrow();
            let entry = Entry {
                handle: self.handle_for(q.ino),
                metadata: q.metadata(),
            };
            let stop = if names.len() > 1 {
                Some(Stop::NotDirectory(0))
            } else {
                None
            };
            Ok(Walked {
                entries: vec![entry],
                stop,
            })
        })
    }

    fn parent<'a>(
        &'a self,
        _cred: &'a Cred,
        dir: &'a Handle,
    ) -> BoxFuture<'a, Option<(Entry, String)>> {
        Box::pin(async move {
            if dir.fs != self.id {
                return Err(Errno::EACCES);
            }
            if dir.node.ino == PSEUDO_ROOT_INO {
                return Ok(None);
            }
            let name = self
                .ino_to_name
                .borrow()
                .get(&dir.node.ino)
                .cloned()
                .ok_or(Errno::ENOENT)?;
            Ok(Some((
                Entry {
                    handle: self.root(),
                    metadata: self.root_meta(),
                },
                name,
            )))
        })
    }

    fn metadata<'a>(&'a self, _cred: &'a Cred, handle: &'a Handle) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            if handle.fs != self.id {
                return Err(Errno::EACCES);
            }
            if handle.node.ino == PSEUDO_ROOT_INO {
                return Ok(self.root_meta());
            }
            let name = self
                .ino_to_name
                .borrow()
                .get(&handle.node.ino)
                .cloned()
                .ok_or(Errno::ESTALE)?;
            let queues = self.queues.borrow();
            queues
                .get(&name)
                .map(|q| q.inner.borrow().metadata())
                .ok_or(Errno::ESTALE)
        })
    }

    fn setattr<'a>(
        &'a self,
        _cred: &'a Cred,
        handle: &'a Handle,
        attr: &'a SetAttr,
    ) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            if handle.fs != self.id {
                return Err(Errno::EACCES);
            }
            if *attr == SetAttr::default() {
                return self.metadata(_cred, handle).await;
            }
            Err(Errno::EPERM)
        })
    }

    fn read_dir<'a>(&'a self, _cred: &'a Cred, dir: &'a Handle) -> BoxFuture<'a, Vec<DirEntry>> {
        Box::pin(async move {
            if dir.fs != self.id || dir.node.ino != PSEUDO_ROOT_INO {
                return Err(Errno::ENOTDIR);
            }
            let queues = self.queues.borrow();
            Ok(queues
                .iter()
                .map(|(name, q)| DirEntry {
                    name: name.clone(),
                    node: NodeId {
                        ino: q.inner.borrow().ino,
                        generation: PSEUDO_GENERATION,
                    },
                    file_type: FileType::File,
                })
                .collect())
        })
    }

    fn read_link<'a>(&'a self, _cred: &'a Cred, _link: &'a Handle) -> BoxFuture<'a, String> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn create<'a>(
        &'a self,
        cred: &'a Cred,
        dir: &'a Handle,
        name: &'a str,
        mode: u16,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, (Entry, OpenRef)> {
        Box::pin(async move {
            check_component(name)?;
            if dir.fs != self.id || dir.node.ino != PSEUDO_ROOT_INO {
                return Err(Errno::ENOTDIR);
            }
            if self.queues.borrow().contains_key(name) {
                if options.is_create_new() {
                    return Err(Errno::EEXIST);
                }
                let entry = self.lookup(cred, dir, name).await?;
                let open = self.open(cred, &entry.handle, options).await?;
                return Ok((entry, open));
            }
            let access = options.access()?;
            let ino = self.alloc_ino();
            let q = MqObject {
                ino,
                linked: true,
                mode: (mode & 0o777) & !cred.umask,
                uid: cred.identity.id,
                gid: cred.identity.group,
                maxmsg: DEFAULT_MAXMSG,
                msgsize: DEFAULT_MSGSIZE,
                messages: BTreeMap::new(),
                curmsgs: 0,
                qsize_bytes: 0,
                ctime: self.mounted_at,
                mtime: self.mounted_at,
            };
            let entry = Entry {
                handle: self.handle_for(ino),
                metadata: q.metadata(),
            };
            let queue = MqNode::new(q);
            self.queues
                .borrow_mut()
                .insert(name.to_owned(), queue.clone());
            self.ino_to_name.borrow_mut().insert(ino, name.to_owned());
            let open = self.new_open(entry.handle.node, access, Some(queue));
            Ok((entry, open))
        })
    }

    fn mkdir<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _mode: u16,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn mknod<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _mode: u16,
        _rdev: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn symlink<'a>(
        &'a self,
        _cred: &'a Cred,
        _dir: &'a Handle,
        _name: &'a str,
        _target: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn link<'a>(
        &'a self,
        _cred: &'a Cred,
        _target: &'a Handle,
        _dir: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, Entry> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn unlink<'a>(&'a self, cred: &'a Cred, dir: &'a Handle, name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            check_component(name)?;
            if dir.fs != self.id || dir.node.ino != PSEUDO_ROOT_INO {
                return Err(Errno::ENOTDIR);
            }
            let mut queues = self.queues.borrow_mut();
            let q = queues.get(name).ok_or(Errno::ENOENT)?.inner.borrow();
            // Sticky root directory `01777`: owner or root may unlink.
            if cred.identity.id != 0 && cred.identity.id != q.uid {
                return Err(Errno::EPERM);
            }
            let ino = q.ino;
            drop(q);
            queues
                .remove(name)
                .expect("named queue")
                .inner
                .borrow_mut()
                .linked = false;
            self.ino_to_name.borrow_mut().remove(&ino);
            Ok(())
        })
    }

    fn rmdir<'a>(&'a self, _cred: &'a Cred, _dir: &'a Handle, _name: &'a str) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::ENOTDIR) })
    }

    fn rename<'a>(
        &'a self,
        _cred: &'a Cred,
        _from_dir: &'a Handle,
        _from: &'a str,
        _to_dir: &'a Handle,
        _to: &'a str,
        _flags: RenameFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EPERM) })
    }

    fn getxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, Vec<u8>> {
        Box::pin(async { Err(Errno::ENODATA) })
    }

    fn setxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
        _name: &'a str,
        _value: &'a [u8],
        _flags: XattrFlags,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn listxattr<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
    ) -> BoxFuture<'a, Vec<String>> {
        Box::pin(async { Ok(Vec::new()) })
    }

    fn removexattr<'a>(
        &'a self,
        _cred: &'a Cred,
        _handle: &'a Handle,
        _name: &'a str,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EOPNOTSUPP) })
    }

    fn statfs<'a>(&'a self, _cred: &'a Cred) -> BoxFuture<'a, StatFs> {
        Box::pin(async move {
            Ok(StatFs {
                block_size: 4096,
                blocks: 0,
                blocks_free: 0,
                files: self.queues.borrow().len() as u64,
                files_free: 0,
                name_max: abi::NAME_MAX as u64,
            })
        })
    }

    fn open<'a>(
        &'a self,
        cred: &'a Cred,
        handle: &'a Handle,
        options: &'a OpenOptions,
    ) -> BoxFuture<'a, OpenRef> {
        Box::pin(async move {
            if handle.fs != self.id {
                return Err(Errno::EACCES);
            }
            let access = options.access()?;
            if handle.node.ino == PSEUDO_ROOT_INO {
                if access.writes() || options.is_truncate() {
                    return Err(Errno::EISDIR);
                }
                return Ok(self.new_open(handle.node, access, None));
            }
            let name = self
                .ino_to_name
                .borrow()
                .get(&handle.node.ino)
                .cloned()
                .ok_or(Errno::ENOENT)?;
            let queue = self
                .queues
                .borrow()
                .get(&name)
                .cloned()
                .ok_or(Errno::ENOENT)?;
            {
                let q = queue.inner.borrow();
                let node = os_core::permissions::Node::file(q.uid, q.gid, q.mode, String::new(), 0);
                os_core::inode::may_open(&cred.identity, &node, access.mask())?;
            }
            Ok(self.new_open(handle.node, access, Some(queue)))
        })
    }

    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            if open.fs != self.id {
                return Err(Errno::EACCES);
            }
            let opens = self.opens.borrow();
            let o = opens.get(&open.id).ok_or(Errno::EBADF)?;
            Ok(o.queue
                .as_ref()
                .map_or_else(|| self.root_meta(), |q| q.inner.borrow().metadata()))
        })
    }

    fn read_at<'a>(
        &'a self,
        open: &'a OpenRef,
        buf: &'a mut [u8],
        offset: u64,
    ) -> BoxFuture<'a, usize> {
        Box::pin(async move {
            if open.fs != self.id {
                return Err(Errno::EACCES);
            }
            if !open.access.reads() {
                return Err(Errno::EBADF);
            }
            if offset > FILE_MAX || buf.len() as u64 > FILE_MAX - offset {
                return Err(Errno::EINVAL);
            }
            let mut opens = self.opens.borrow_mut();
            let o = opens.get_mut(&open.id).ok_or(Errno::EBADF)?;
            let q = o.queue.as_ref().ok_or(Errno::EISDIR)?;
            if offset == 0 {
                o.snapshot = q.inner.borrow().status_line();
            }
            let bytes = &o.snapshot;
            if offset >= bytes.len() as u64 {
                return Ok(0);
            }
            let start = offset as usize;
            let n = (bytes.len() - start).min(buf.len());
            buf[..n].copy_from_slice(&bytes[start..start + n]);
            Ok(n)
        })
    }

    fn write_at<'a>(
        &'a self,
        _open: &'a OpenRef,
        _buf: &'a [u8],
        _at: WriteAt,
    ) -> BoxFuture<'a, Written> {
        // Linux mqueue files do not support raw write(2); callers use mq_send/mq_receive.
        Box::pin(async { Err(Errno::EBADF) })
    }

    fn set_len<'a>(&'a self, _open: &'a OpenRef, _size: u64) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn sync_all<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if open.fs != self.id || !self.opens.borrow().contains_key(&open.id) {
                return Err(Errno::EBADF);
            }
            Ok(())
        })
    }

    fn lock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _family: LockFamily,
        _kind: LockKind,
        _range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn try_lock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _family: LockFamily,
        _kind: LockKind,
        _range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn unlock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _family: LockFamily,
        _range: LockRange,
    ) -> BoxFuture<'a, ()> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn test_lock<'a>(
        &'a self,
        _open: &'a OpenRef,
        _kind: LockKind,
        _range: LockRange,
    ) -> BoxFuture<'a, Option<Conflict>> {
        Box::pin(async { Err(Errno::EINVAL) })
    }

    fn release<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, ()> {
        Box::pin(async move {
            if open.fs == self.id {
                let removed = self.opens.borrow_mut().remove(&open.id);
                if let Some(OpenMq { queue: Some(q), .. }) = removed {
                    q.read_waiters.wake_all();
                    q.write_waiters.wake_all();
                }
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::now_or_never;
    use std::future::Future;
    use std::task::{Context, Waker};

    #[test]
    fn pinned_open_send_receive_enforces_access_survives_unlink_and_blocks_on_waitqueue() {
        let mq = MqueueFs::new(FsId("mqueue".into()), Timespec { sec: 1, nsec: 0 });
        let cred = Cred::root();
        let mut rw = OpenOptions::new();
        rw.read(true).write(true).create(true).create_new(true);
        let (entry, open_old) = now_or_never(mq.create(&cred, &mq.root(), "q1", 0o600, &rw))
            .unwrap()
            .unwrap();

        let mut ro = OpenOptions::new();
        ro.read(true);
        let open_ro = now_or_never(mq.open(&cred, &entry.handle, &ro))
            .unwrap()
            .unwrap();
        let mut wo = OpenOptions::new();
        wo.write(true);
        let open_wo = now_or_never(mq.open(&cred, &entry.handle, &wo))
            .unwrap()
            .unwrap();

        // Access mode checks enforce EBADF.
        assert_eq!(
            now_or_never(mq.send(&open_ro, 1, b"nope".to_vec(), true)),
            Some(Err(Errno::EBADF))
        );
        assert_eq!(
            now_or_never(mq.receive(&open_wo, true)),
            Some(Err(Errno::EBADF))
        );

        // Blocking receive parks on WaitQueue and wakes when send delivers.
        let mut cx = Context::from_waker(Waker::noop());
        let mut recv_fut = Box::pin(mq.receive(&open_ro, false));
        assert!(recv_fut.as_mut().poll(&mut cx).is_pending());
        now_or_never(mq.send(&open_wo, 5, b"hello".to_vec(), false))
            .unwrap()
            .unwrap();
        assert_eq!(
            recv_fut.as_mut().poll(&mut cx),
            Poll::Ready(Ok((5, b"hello".to_vec())))
        );
        drop(recv_fut);

        // Blocking send parks when queue is full (DEFAULT_MAXMSG) and wakes after receive.
        for i in 0..DEFAULT_MAXMSG {
            now_or_never(mq.send(&open_wo, 1, vec![i as u8], true))
                .unwrap()
                .unwrap();
        }
        assert_eq!(
            now_or_never(mq.send(&open_wo, 1, b"full".to_vec(), true)),
            Some(Err(Errno::EAGAIN))
        );
        let mut send_fut = Box::pin(mq.send(&open_wo, 2, b"waited".to_vec(), false));
        assert!(send_fut.as_mut().poll(&mut cx).is_pending());
        let _ = now_or_never(mq.receive(&open_ro, true)).unwrap().unwrap();
        assert_eq!(send_fut.as_mut().poll(&mut cx), Poll::Ready(Ok(())));
        drop(send_fut);
        // Drain remaining messages.
        for _ in 0..DEFAULT_MAXMSG {
            let _ = now_or_never(mq.receive(&open_ro, true)).unwrap().unwrap();
        }

        // Unlink "q1" and recreate a NEW queue named "q1": old OpenRef stays pinned to old queue!
        now_or_never(mq.unlink(&cred, &mq.root(), "q1"))
            .unwrap()
            .unwrap();
        let (_, open_new) = now_or_never(mq.create(&cred, &mq.root(), "q1", 0o600, &rw))
            .unwrap()
            .unwrap();
        now_or_never(mq.send(&open_old, 3, b"old-queue".to_vec(), true))
            .unwrap()
            .unwrap();
        now_or_never(mq.send(&open_new, 4, b"new-queue".to_vec(), true))
            .unwrap()
            .unwrap();
        assert_eq!(mq.getattr(&open_old).unwrap().qsize_bytes, 9);
        assert_eq!(mq.getattr(&open_new).unwrap().qsize_bytes, 9);
        assert_eq!(
            now_or_never(mq.receive(&open_old, true)).unwrap().unwrap(),
            (3, b"old-queue".to_vec())
        );
        assert_eq!(
            now_or_never(mq.receive(&open_new, true)).unwrap().unwrap(),
            (4, b"new-queue".to_vec())
        );
    }
}
