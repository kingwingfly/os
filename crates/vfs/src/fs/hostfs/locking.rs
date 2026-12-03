use super::{HostFs, HostTree, LockGuard, MetaBatch, MetaStore, ProfileLocks};
use crate::locks::{self, Held, Locks};
use crate::{Conflict, LockFamily, LockKind, LockRange, OpenRef, Result};
use std::collections::{BTreeMap, BTreeSet, HashSet};

struct CancelWaitGuard<'a, L: ProfileLocks> {
    locks: &'a L,
    guard: Option<Box<dyn LockGuard>>,
    armed: bool,
}

impl<L: ProfileLocks> Drop for CancelWaitGuard<'_, L> {
    fn drop(&mut self) {
        // Release the per-ticket Web Lock first so any peer querying `held_locks()` immediately
        // observes the dropped ticket.
        drop(self.guard.take());
        if self.armed {
            self.locks.notify_locks();
        }
    }
}

fn is_empty_table(table: &Locks) -> bool {
    table.held.is_empty()
        && table.waits.is_empty()
        && table.displaced.is_empty()
        && table.acknowledged.is_empty()
        && table.cancelled.is_empty()
}

impl<T: HostTree, M: MetaStore, L: ProfileLocks> HostFs<T, M, L> {
    async fn lock_mutex(&self) -> Result<Box<dyn LockGuard>> {
        let name = format!("os-fs-lock:{}", self.uuid);
        self.locks.acquire(&name, LockKind::Exclusive).await
    }

    /// Resolve the globally-unique cross-tab owner ID for a process/fd-table `local_owner`.
    async fn resolve_posix_owner_id(&self, local_owner: u64, alloc: bool) -> Result<Option<u64>> {
        if let Some(&global_id) = self.local.borrow().posix_owners.get(&local_owner) {
            return Ok(Some(global_id));
        }
        if !alloc {
            return Ok(None);
        }
        let _ns = self.ns_lock(LockKind::Exclusive).await?;
        if let Some(&global_id) = self.local.borrow().posix_owners.get(&local_owner) {
            return Ok(Some(global_id));
        }
        let mut header = self.load_header().await?;
        let global_id = Self::alloc_open_id(&mut header)?;
        self.meta
            .commit(
                MetaBatch {
                    header: Some(header),
                    ..MetaBatch::default()
                },
                false,
            )
            .await?;
        self.local
            .borrow_mut()
            .posix_owners
            .insert(local_owner, global_id);
        Ok(Some(global_id))
    }

    async fn resolve_lock_owner_id(
        &self,
        open: &OpenRef,
        family: LockFamily,
        posix_local: Option<u64>,
        alloc: bool,
    ) -> Result<Option<u64>> {
        match (family, posix_local) {
            (LockFamily::Posix, Some(local_owner)) => {
                self.resolve_posix_owner_id(local_owner, alloc).await
            }
            _ => Ok(Some(open.id)),
        }
    }

    async fn ensure_posix_guard(&self, ino: u64, owner: u64) -> Result<()> {
        if self
            .local
            .borrow()
            .posix_open_guards
            .contains_key(&(ino, owner))
        {
            return Ok(());
        }
        let name = format!("os-fs-posix:{}:{ino}:{owner}", self.uuid);
        let guard = self.locks.acquire(&name, LockKind::Exclusive).await?;
        self.local
            .borrow_mut()
            .posix_open_guards
            .entry((ino, owner))
            .or_insert(guard);
        Ok(())
    }

    fn release_posix_guard_if_unused(&self, ino: u64, owner: u64, table: Option<&Locks>) {
        if !table.is_some_and(|t| t.has_owner_family(owner, LockFamily::Posix)) {
            self.local
                .borrow_mut()
                .posix_open_guards
                .remove(&(ino, owner));
        }
    }

    /// Prune locks and queued waits belonging to crashed tabs (whose `os-fs-open` / `os-fs-posix`
    /// Web Lock is gone) or dropped `LockWait` futures (whose `os-fs-wait` Web Lock is gone).
    fn prune_tables(
        &self,
        tables: &mut BTreeMap<u64, Locks>,
        held_locks: &HashSet<String>,
    ) -> BTreeSet<u64> {
        let mut dirty = BTreeSet::new();
        for (&ino, table) in tables.iter_mut() {
            let mut owner_families: HashSet<(u64, LockFamily)> = HashSet::new();
            for h in &table.held {
                owner_families.insert((h.owner, h.family));
            }
            for w in &table.waits {
                owner_families.insert((w.lock.owner, w.lock.family));
            }
            for d in &table.displaced {
                owner_families.insert((d.lock.owner, d.lock.family));
            }
            for (owner, family) in owner_families {
                let open_lock = format!("os-fs-open:{}:{ino}:{owner}", self.uuid);
                let live = match family {
                    LockFamily::Flock => held_locks.contains(&open_lock),
                    LockFamily::Posix => {
                        let posix_lock = format!("os-fs-posix:{}:{ino}:{owner}", self.uuid);
                        held_locks.contains(&open_lock) || held_locks.contains(&posix_lock)
                    }
                };
                if !live {
                    table.release_family(owner, family);
                    dirty.insert(ino);
                }
            }

            let dropped_waits: Vec<(u64, String)> = table
                .waits
                .iter()
                .filter_map(|w| {
                    let wait_lock = format!(
                        "os-fs-wait:{}:{ino}:{}:{}",
                        self.uuid, w.lock.owner, w.ticket
                    );
                    (!held_locks.contains(&wait_lock)).then(|| (w.lock.owner, w.ticket.clone()))
                })
                .collect();
            for (owner, ticket) in dropped_waits {
                table.cancel(owner, &ticket);
                dirty.insert(ino);
            }
        }
        dirty
    }

    async fn load_and_prune_tables(
        &self,
    ) -> Result<(BTreeMap<u64, Locks>, BTreeSet<u64>, HashSet<String>)> {
        let held_locks = self.locks.held_locks().await?;
        let mut tables: BTreeMap<u64, Locks> =
            self.meta.list_all_locks().await?.into_iter().collect();
        let dirty = self.prune_tables(&mut tables, &held_locks);
        Ok((tables, dirty, held_locks))
    }

    async fn flush_dirty_tables(
        &self,
        tables: &BTreeMap<u64, Locks>,
        dirty: BTreeSet<u64>,
    ) -> Result<()> {
        if dirty.is_empty() {
            return Ok(());
        }
        let mut batch = MetaBatch::default();
        for ino in dirty {
            match tables.get(&ino) {
                Some(table) if !is_empty_table(table) => {
                    batch.put_locks.push((ino, table.clone()));
                }
                _ => batch.delete_locks.push(ino),
            }
        }
        self.meta.commit(batch, false).await
    }

    pub(super) async fn release_open_locks(&self, ino: u64, owner: u64) -> Result<()> {
        let _guard = self.lock_mutex().await?;
        let mut table = self.meta.get_locks(ino).await?;
        let had_any = table.held.iter().any(|h| h.owner == owner)
            || table.waits.iter().any(|w| w.lock.owner == owner)
            || table.displaced.iter().any(|d| d.lock.owner == owner)
            || table.acknowledged.iter().any(|(o, _)| *o == owner)
            || table.cancelled.iter().any(|(o, _)| *o == owner);
        if !had_any {
            return Ok(());
        }
        table.release(owner);
        let mut batch = MetaBatch::default();
        if is_empty_table(&table) {
            batch.delete_locks.push(ino);
        } else {
            batch.put_locks.push((ino, table));
        }
        self.meta.commit(batch, false).await?;
        self.locks.notify_locks();
        Ok(())
    }

    pub(super) async fn do_try_lock(
        &self,
        open: &OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> Result<()> {
        let posix_local = (family == LockFamily::Posix)
            .then(locks::active_posix_lock_owner)
            .flatten();
        self.ensure_version().await?;
        let (ino, access, _) = self.get_open_info(open)?;
        locks::validate(access, family, Some(kind), range)?;
        {
            let _ns = self.ns_lock(self.read_ns_kind()).await?;
            self.validate_inode_by_id(ino).await?;
        }
        let owner = self
            .resolve_lock_owner_id(open, family, posix_local, true)
            .await?
            .expect("allocated lock owner");
        if posix_local.is_some() {
            self.ensure_posix_guard(ino, owner).await?;
        }

        let _guard = self.lock_mutex().await?;
        let (mut tables, mut dirty, _) = self.load_and_prune_tables().await?;
        let mut target = tables.remove(&ino).unwrap_or_default();
        let others: Vec<Locks> = tables.values().cloned().collect();
        let res = target.acquire(
            Held {
                owner,
                family,
                kind,
                range,
                ticket: None,
            },
            None,
            &others,
        );
        // Even on EAGAIN, a flock conversion may have released the old lock before failing.
        dirty.insert(ino);
        if posix_local.is_some() {
            self.release_posix_guard_if_unused(ino, owner, Some(&target));
        }
        tables.insert(ino, target);
        self.flush_dirty_tables(&tables, dirty).await?;
        self.locks.notify_locks();
        res.map(|_| ())
    }

    pub(super) async fn do_lock(
        &self,
        open: &OpenRef,
        family: LockFamily,
        kind: LockKind,
        range: LockRange,
    ) -> Result<()> {
        let posix_local = (family == LockFamily::Posix)
            .then(locks::active_posix_lock_owner)
            .flatten();
        self.ensure_version().await?;
        let (ino, access, _) = self.get_open_info(open)?;
        locks::validate(access, family, Some(kind), range)?;
        {
            let _ns = self.ns_lock(self.read_ns_kind()).await?;
            self.validate_inode_by_id(ino).await?;
        }
        let owner = self
            .resolve_lock_owner_id(open, family, posix_local, true)
            .await?
            .expect("allocated lock owner");
        if posix_local.is_some() {
            self.ensure_posix_guard(ino, owner).await?;
        }

        let ticket = self.locks.new_ticket();
        let wait_lock_name = format!("os-fs-wait:{}:{ino}:{owner}:{ticket}", self.uuid);
        let wait_guard = self
            .locks
            .acquire(&wait_lock_name, LockKind::Exclusive)
            .await?;
        let mut cancel_guard = CancelWaitGuard {
            locks: &self.locks,
            guard: Some(wait_guard),
            armed: true,
        };

        loop {
            self.ensure_version().await?;
            let _ = self.get_open_info(open)?;
            {
                let _ns = self.ns_lock(self.read_ns_kind()).await?;
                self.validate_inode_by_id(ino).await?;
            }

            let (guard, blocking_locks) = {
                let guard = self.lock_mutex().await?;
                let (mut tables, mut dirty, held_locks) = self.load_and_prune_tables().await?;
                let pruned = !dirty.is_empty();
                let mut target = tables.remove(&ino).unwrap_or_default();
                let before_table = serde_json::to_vec(&target).ok();
                let before_held = serde_json::to_vec(&target.held).ok();
                let others: Vec<Locks> = tables.values().cloned().collect();
                let res = target.acquire(
                    Held {
                        owner,
                        family,
                        kind,
                        range,
                        ticket: None,
                    },
                    Some(&ticket),
                    &others,
                );
                match res {
                    Ok(true) => {
                        target.acknowledge(owner, &ticket);
                        target.wake();
                        dirty.insert(ino);
                        tables.insert(ino, target);
                        self.flush_dirty_tables(&tables, dirty).await?;
                        cancel_guard.armed = false;
                        self.locks.notify_locks();
                        return Ok(());
                    }
                    Ok(false) => {
                        let mut blockers = BTreeSet::new();
                        let mut add_blocker = |other_owner: u64, other_family: LockFamily| {
                            if other_owner == owner {
                                return;
                            }
                            let posix_lock =
                                format!("os-fs-posix:{}:{ino}:{other_owner}", self.uuid);
                            if other_family == LockFamily::Posix && held_locks.contains(&posix_lock)
                            {
                                blockers.insert(posix_lock);
                            } else {
                                blockers.insert(format!(
                                    "os-fs-open:{}:{ino}:{other_owner}",
                                    self.uuid
                                ));
                            }
                        };
                        for h in &target.held {
                            add_blocker(h.owner, h.family);
                        }
                        for w in &target.waits {
                            add_blocker(w.lock.owner, w.lock.family);
                        }
                        let table_changed =
                            before_table.as_ref() != serde_json::to_vec(&target).ok().as_ref();
                        let held_changed =
                            before_held.as_ref() != serde_json::to_vec(&target.held).ok().as_ref();
                        if table_changed {
                            dirty.insert(ino);
                        }
                        tables.insert(ino, target);
                        self.flush_dirty_tables(&tables, dirty).await?;
                        if pruned || held_changed {
                            self.locks.notify_locks();
                        }
                        (guard, blockers.into_iter().collect::<Vec<_>>())
                    }
                    Err(err) => {
                        if before_table.as_ref() != serde_json::to_vec(&target).ok().as_ref() {
                            dirty.insert(ino);
                        }
                        if posix_local.is_some() {
                            self.release_posix_guard_if_unused(ino, owner, Some(&target));
                        }
                        tables.insert(ino, target);
                        self.flush_dirty_tables(&tables, dirty).await?;
                        cancel_guard.armed = false;
                        return Err(err);
                    }
                }
            };

            // Arm the BroadcastChannel / local wakeup subscription BEFORE releasing `os-fs-lock`
            // so a holder calling `unlock()` right after `guard` drops cannot lose the notification.
            let mut guard_slot = Some(guard);
            let mut wait_fut = self.locks.wait_for_change(&blocking_locks);
            std::future::poll_fn(|cx| {
                let poll = wait_fut.as_mut().poll(cx);
                drop(guard_slot.take());
                poll
            })
            .await?;
        }
    }

    pub(super) async fn do_unlock(
        &self,
        open: &OpenRef,
        family: LockFamily,
        range: LockRange,
    ) -> Result<()> {
        let posix_local = (family == LockFamily::Posix)
            .then(locks::active_posix_lock_owner)
            .flatten();
        self.ensure_version().await?;
        let (ino, access, _) = self.get_open_info(open)?;
        locks::validate(access, family, None, range)?;
        {
            let _ns = self.ns_lock(self.read_ns_kind()).await?;
            self.validate_inode_by_id(ino).await?;
        }
        let Some(owner) = self
            .resolve_lock_owner_id(open, family, posix_local, false)
            .await?
        else {
            return Ok(());
        };

        let _guard = self.lock_mutex().await?;
        let (mut tables, mut dirty, _) = self.load_and_prune_tables().await?;
        if let Some(target) = tables.get_mut(&ino) {
            target.carve(owner, family, range);
            target.wake();
            dirty.insert(ino);
        }
        if posix_local.is_some() {
            self.release_posix_guard_if_unused(ino, owner, tables.get(&ino));
        }
        self.flush_dirty_tables(&tables, dirty).await?;
        self.locks.notify_locks();
        Ok(())
    }

    pub(super) async fn do_test_lock(
        &self,
        open: &OpenRef,
        kind: LockKind,
        range: LockRange,
    ) -> Result<Option<Conflict>> {
        let posix_local = locks::active_posix_lock_owner();
        self.ensure_version().await?;
        let (ino, access, _) = self.get_open_info(open)?;
        locks::validate(access, LockFamily::Posix, None, range)?;
        {
            let _ns = self.ns_lock(self.read_ns_kind()).await?;
            self.validate_inode_by_id(ino).await?;
        }
        let owner = self
            .resolve_lock_owner_id(open, LockFamily::Posix, posix_local, false)
            .await?
            .unwrap_or(0);

        let _guard = self.lock_mutex().await?;
        let (tables, dirty, _) = self.load_and_prune_tables().await?;
        let conflict = tables.get(&ino).and_then(|target| {
            target.conflict(&Held {
                owner,
                family: LockFamily::Posix,
                kind,
                range,
                ticket: None,
            })
        });
        self.flush_dirty_tables(&tables, dirty).await?;
        Ok(conflict)
    }
}
