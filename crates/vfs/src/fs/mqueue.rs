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

struct MqQueue {
    ino: u64,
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

impl MqQueue {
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
            nlink: 1,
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

struct OpenMq {
    name: String,
    is_dir: bool,
    snapshot: Vec<u8>,
}

/// `/dev/mqueue` POSIX message queue filesystem (`mqueue` fstype).
pub struct MqueueFs {
    id: FsId,
    mounted_at: Timespec,
    next_ino: Cell<u64>,
    next_open: Cell<u64>,
    queues: RefCell<BTreeMap<String, MqQueue>>,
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

    /// Enqueue a message onto queue `name` with POSIX priority `prio` (`0..=MAX_MSG_PRIO`).
    pub fn send(&self, name: &str, prio: u32, payload: Vec<u8>) -> Result<()> {
        if prio > MAX_MSG_PRIO {
            return Err(Errno::EINVAL);
        }
        let mut queues = self.queues.borrow_mut();
        let q = queues.get_mut(name).ok_or(Errno::ENOENT)?;
        if payload.len() > q.msgsize {
            return Err(Errno::EMSGSIZE);
        }
        if q.curmsgs >= q.maxmsg {
            return Err(Errno::EAGAIN);
        }
        q.qsize_bytes += payload.len();
        q.curmsgs += 1;
        q.messages.entry(prio).or_default().push_back(payload);
        Ok(())
    }

    /// Dequeue the highest-priority oldest message from queue `name`.
    pub fn receive(&self, name: &str) -> Result<(u32, Vec<u8>)> {
        let mut queues = self.queues.borrow_mut();
        let q = queues.get_mut(name).ok_or(Errno::ENOENT)?;
        let Some((&prio, _)) = q.messages.iter().next_back() else {
            return Err(Errno::EAGAIN);
        };
        let list = q.messages.get_mut(&prio).expect("queue bucket");
        let msg = list.pop_front().expect("non-empty bucket");
        if list.is_empty() {
            q.messages.remove(&prio);
        }
        q.curmsgs = q.curmsgs.saturating_sub(1);
        q.qsize_bytes = q.qsize_bytes.saturating_sub(msg.len());
        Ok((prio, msg))
    }

    /// Inspect queue attributes (`mq_getattr(3)`).
    pub fn getattr(&self, name: &str) -> Result<MqAttr> {
        let queues = self.queues.borrow();
        let q = queues.get(name).ok_or(Errno::ENOENT)?;
        Ok(MqAttr {
            maxmsg: q.maxmsg,
            msgsize: q.msgsize,
            curmsgs: q.curmsgs,
            qsize_bytes: q.qsize_bytes,
        })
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
            let q = queues.get(name).ok_or(Errno::ENOENT)?;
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
            queues.get(&name).map(MqQueue::metadata).ok_or(Errno::ESTALE)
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
                        ino: q.ino,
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
            let exists = self.queues.borrow().contains_key(name);
            if exists && options.is_create_new() {
                return Err(Errno::EEXIST);
            }
            if !exists {
                let ino = self.alloc_ino();
                let effective_mode = (mode & 0o777) & !cred.umask;
                let q = MqQueue {
                    ino,
                    mode: effective_mode,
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
                self.queues.borrow_mut().insert(name.to_string(), q);
                self.ino_to_name.borrow_mut().insert(ino, name.to_string());
            }
            let entry = {
                let queues = self.queues.borrow();
                let q = queues.get(name).ok_or(Errno::ENOENT)?;
                Entry {
                    handle: self.handle_for(q.ino),
                    metadata: q.metadata(),
                }
            };
            let open = self.open(cred, &entry.handle, options).await?;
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
            let q = queues.get(name).ok_or(Errno::ENOENT)?;
            // Sticky root directory `01777`: owner or root may unlink.
            if cred.identity.id != 0 && cred.identity.id != q.uid {
                return Err(Errno::EPERM);
            }
            let ino = q.ino;
            queues.remove(name);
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
        _cred: &'a Cred,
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
                let id = self.next_open.get();
                self.next_open.set(id + 1);
                self.opens.borrow_mut().insert(
                    id,
                    OpenMq {
                        name: String::new(),
                        is_dir: true,
                        snapshot: Vec::new(),
                    },
                );
                return Ok(OpenRef {
                    fs: self.id.clone(),
                    id,
                    node: handle.node,
                    access,
                });
            }
            let name = self
                .ino_to_name
                .borrow()
                .get(&handle.node.ino)
                .cloned()
                .ok_or(Errno::ENOENT)?;
            let snapshot = {
                let queues = self.queues.borrow();
                let q = queues.get(&name).ok_or(Errno::ENOENT)?;
                q.status_line()
            };
            let id = self.next_open.get();
            self.next_open.set(id + 1);
            self.opens.borrow_mut().insert(
                id,
                OpenMq {
                    name,
                    is_dir: false,
                    snapshot,
                },
            );
            Ok(OpenRef {
                fs: self.id.clone(),
                id,
                node: handle.node,
                access,
            })
        })
    }

    fn open_metadata<'a>(&'a self, open: &'a OpenRef) -> BoxFuture<'a, Metadata> {
        Box::pin(async move {
            if open.fs != self.id {
                return Err(Errno::EACCES);
            }
            let (is_dir, name) = {
                let opens = self.opens.borrow();
                let o = opens.get(&open.id).ok_or(Errno::EBADF)?;
                (o.is_dir, o.name.clone())
            };
            if is_dir {
                return Ok(self.root_meta());
            }
            let queues = self.queues.borrow();
            queues
                .get(&name)
                .map(MqQueue::metadata)
                .ok_or(Errno::ENOENT)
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
            let (is_dir, name, cached) = {
                let opens = self.opens.borrow();
                let o = opens.get(&open.id).ok_or(Errno::EBADF)?;
                (o.is_dir, o.name.clone(), o.snapshot.clone())
            };
            if is_dir {
                return Err(Errno::EISDIR);
            }
            let bytes = if offset == 0 {
                let fresh = self
                    .queues
                    .borrow()
                    .get(&name)
                    .map(MqQueue::status_line)
                    .unwrap_or(cached);
                if let Some(o) = self.opens.borrow_mut().get_mut(&open.id) {
                    o.snapshot = fresh.clone();
                }
                fresh
            } else {
                cached
            };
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
                self.opens.borrow_mut().remove(&open.id);
            }
            Ok(())
        })
    }
}
