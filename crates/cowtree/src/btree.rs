//! Single-map Merkle Copy-on-Write B+tree operations:
//! - SHA-256 verified node reads backed by [`Arena`] LRU (`<= 8 MiB` on wasm32)
//! - O(log N) point lookup (`get`)
//! - O(log N) floor lookup (`find_le`) for extent queries on huge sparse files
//! - O(log N + page) cursor scan (`scan_range`) for 100k+ entry directories
//! - CoW batch commit (`apply_batch`) touching ONLY modified paths and guaranteeing `<= 16 KiB` nodes
//! - Staged read-your-writes overlay (`TreeOverlay`) merging uncommitted puts/deletes with committed tree.

use crate::NODE_MAX_BYTES;
use crate::arena::Arena;
use crate::crypto::{
    ENVELOPE_INTERNAL_ENTRY_MAX_DELTA, ENVELOPE_LEAF_ENTRY_MAX_DELTA,
    ENVELOPE_NODE_SPLIT_HEADER_BYTES, VolumeCryptoContext,
};
use crate::key::TreeKey;
use crate::node::{InternalEntry, KEY_TAIL_MAX_BYTES, LeafEntry, NODE_HEADER_BYTES, Node};
use crate::store::{Digest, HeadStore};
use abi::Errno;
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::ops::Bound;
use std::rc::Rc;
use vfs::Result;

/// Target fill size when splitting oversized nodes so resulting siblings stay well below 16 KiB.
const SPLIT_TARGET_BYTES: usize = (NODE_MAX_BYTES - NODE_HEADER_BYTES) * 3 / 4;
const ENCRYPTED_SPLIT_TARGET_BYTES: usize =
    (NODE_MAX_BYTES - ENVELOPE_NODE_SPLIT_HEADER_BYTES) * 3 / 4;

fn node_budget(crypto: Option<&VolumeCryptoContext>) -> (usize, usize, bool) {
    if crypto.is_some_and(VolumeCryptoContext::is_encrypted) {
        (
            ENVELOPE_NODE_SPLIT_HEADER_BYTES,
            ENCRYPTED_SPLIT_TARGET_BYTES,
            true,
        )
    } else {
        (NODE_HEADER_BYTES, SPLIT_TARGET_BYTES, false)
    }
}

/// In-memory staged mutations for the active transaction group.
/// `Some(bytes)` = upsert, `None` = tombstone delete.
#[derive(Clone, Debug, Default)]
pub struct TreeOverlay {
    ops: BTreeMap<TreeKey, Option<Vec<u8>>>,
    bytes: usize,
}

impl TreeOverlay {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }

    pub fn len(&self) -> usize {
        self.ops.len()
    }

    pub fn dirty_bytes(&self) -> usize {
        self.bytes
    }

    pub fn put(&mut self, key: TreeKey, value: Vec<u8>) {
        let key_bytes = key.heap_bytes();
        let added = key_bytes + value.len();
        if let Some(old) = self.ops.insert(key, Some(value)) {
            let removed = key_bytes + old.as_ref().map_or(0, Vec::len);
            self.bytes = self.bytes.saturating_sub(removed);
        }
        self.bytes += added;
    }

    pub fn delete(&mut self, key: TreeKey) {
        let key_bytes = key.heap_bytes();
        if let Some(old) = self.ops.insert(key, None) {
            let removed = key_bytes + old.as_ref().map_or(0, Vec::len);
            self.bytes = self.bytes.saturating_sub(removed);
        }
        self.bytes += key_bytes;
    }

    pub fn get(&self, key: &TreeKey) -> Option<Option<&[u8]>> {
        self.ops.get(key).map(|v| v.as_deref())
    }

    pub fn contains_key(&self, key: &TreeKey) -> bool {
        self.ops.contains_key(key)
    }

    pub fn clear(&mut self) {
        self.ops.clear();
        self.bytes = 0;
    }

    /// Remove and zeroize every staged plaintext key tail and value buffer in place.
    pub fn clear_and_zeroize(&mut self) {
        use zeroize::Zeroize;
        for (mut key, mut val) in std::mem::take(&mut self.ops) {
            key.ino = 0;
            key.kind = 0;
            key.tail.zeroize();
            if let Some(ref mut bytes) = val {
                bytes.zeroize();
            }
        }
        self.bytes = 0;
    }

    /// Merge `lower` underneath `self`, inserting entries from `lower` only when `self` does not
    /// already override the same key. Used when rolling back a failed committing transaction group
    /// underneath newer live mutations.
    pub fn merge_under(&mut self, lower: TreeOverlay) {
        for (k, v) in lower.ops {
            if !self.ops.contains_key(&k) {
                match v {
                    Some(val) => self.put(k, val),
                    None => self.delete(k),
                }
            }
        }
    }

    /// Build a combined read overlay where `upper` takes precedence over `self`.
    pub fn merged_with(&self, upper: &TreeOverlay) -> TreeOverlay {
        if self.is_empty() {
            return upper.clone();
        }
        if upper.is_empty() {
            return self.clone();
        }
        let mut combined = self.clone();
        for (k, v) in &upper.ops {
            match v {
                Some(val) => combined.put(k.clone(), val.clone()),
                None => combined.delete(k.clone()),
            }
        }
        combined
    }

    pub fn take_sorted_ops(&mut self) -> Vec<(TreeKey, Option<Vec<u8>>)> {
        self.bytes = 0;
        std::mem::take(&mut self.ops).into_iter().collect()
    }

    pub fn clone_sorted_ops(&self) -> Vec<(TreeKey, Option<Vec<u8>>)> {
        self.ops
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect()
    }

    /// Find the largest live (`Some`) entry in `[min_key, max_key]` across optional `lower` and
    /// `upper` overlays (`upper` takes precedence, including tombstones hiding `lower` entries),
    /// in `O(log D)` without cloning either overlay.
    pub fn find_merged_live_le(
        lower: Option<&TreeOverlay>,
        upper: Option<&TreeOverlay>,
        min_key: &TreeKey,
        max_key: &TreeKey,
    ) -> Option<(TreeKey, Vec<u8>)> {
        if min_key > max_key {
            return None;
        }
        let upper_best = upper.and_then(|u| {
            u.ops
                .range((Bound::Included(min_key), Bound::Included(max_key)))
                .rev()
                .find_map(|(k, v)| v.as_ref().map(|bytes| (k, bytes)))
        });
        let lower_min = upper_best.map_or(min_key, |(k, _)| k);
        let lower_best = lower.and_then(|l| {
            let start_bound = if upper_best.is_some() {
                Bound::Excluded(lower_min)
            } else {
                Bound::Included(min_key)
            };
            l.ops
                .range((start_bound, Bound::Included(max_key)))
                .rev()
                .find_map(|(k, v)| {
                    if upper.is_some_and(|u| u.ops.contains_key(k)) {
                        return None;
                    }
                    v.as_ref().map(|bytes| (k, bytes))
                })
        });
        match (upper_best, lower_best) {
            (Some((uk, uv)), Some((lk, lv))) => {
                if lk > uk {
                    Some((lk.clone(), lv.clone()))
                } else {
                    Some((uk.clone(), uv.clone()))
                }
            }
            (Some((uk, uv)), None) => Some((uk.clone(), uv.clone())),
            (None, Some((lk, lv))) => Some((lk.clone(), lv.clone())),
            (None, None) => None,
        }
    }

    /// Collect only tombstone keys in `(after_excl, max_key]` (or `[min_key, max_key]` when
    /// `after_excl` is `None`) across optional `lower` and `upper` overlays (`upper` takes
    /// precedence). Allocates nothing when no tombstones fall in that window.
    pub fn collect_merged_tombstones(
        lower: Option<&TreeOverlay>,
        upper: Option<&TreeOverlay>,
        min_key: &TreeKey,
        after_excl: Option<&TreeKey>,
        max_key: &TreeKey,
    ) -> HashSet<TreeKey> {
        let mut tombstones = HashSet::new();
        let start_bound = match after_excl {
            Some(sk) => {
                if sk >= max_key {
                    return tombstones;
                }
                Bound::Excluded(sk)
            }
            None => {
                if min_key > max_key {
                    return tombstones;
                }
                Bound::Included(min_key)
            }
        };
        if let Some(u) = upper {
            for (k, v) in u.ops.range((start_bound, Bound::Included(max_key))) {
                if v.is_none() {
                    tombstones.insert(k.clone());
                }
            }
        }
        if let Some(l) = lower {
            for (k, v) in l.ops.range((start_bound, Bound::Included(max_key))) {
                if v.is_none() && !upper.is_some_and(|u| u.ops.contains_key(k)) {
                    tombstones.insert(k.clone());
                }
            }
        }
        tombstones
    }

    /// Extract only the merged entries in `[start_key, end_key_excl)` from optional `lower` and
    /// `upper` overlays (`upper` takes precedence) in sorted order, without cloning keys outside
    /// the requested range.
    pub fn collect_merged_range(
        lower: Option<&TreeOverlay>,
        upper: Option<&TreeOverlay>,
        start_key: &TreeKey,
        end_key_excl: &TreeKey,
    ) -> Vec<(TreeKey, Option<Vec<u8>>)> {
        if start_key >= end_key_excl {
            return Vec::new();
        }
        let range = (Bound::Included(start_key), Bound::Excluded(end_key_excl));
        match (lower, upper) {
            (None, None) => Vec::new(),
            (Some(o), None) | (None, Some(o)) => o
                .ops
                .range(range)
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect(),
            (Some(l), Some(u)) => {
                let mut l_it = l.ops.range(range).peekable();
                let mut u_it = u.ops.range(range).peekable();
                let mut out = Vec::new();
                loop {
                    match (l_it.peek(), u_it.peek()) {
                        (None, None) => break,
                        (Some(_), None) => {
                            let (k, v) = l_it.next().unwrap();
                            out.push((k.clone(), v.clone()));
                        }
                        (None, Some(_)) => {
                            let (k, v) = u_it.next().unwrap();
                            out.push((k.clone(), v.clone()));
                        }
                        (Some((lk, _)), Some((uk, _))) => match lk.cmp(uk) {
                            std::cmp::Ordering::Less => {
                                let (k, v) = l_it.next().unwrap();
                                out.push((k.clone(), v.clone()));
                            }
                            std::cmp::Ordering::Greater => {
                                let (k, v) = u_it.next().unwrap();
                                out.push((k.clone(), v.clone()));
                            }
                            std::cmp::Ordering::Equal => {
                                let _ = l_it.next();
                                let (k, v) = u_it.next().unwrap();
                                out.push((k.clone(), v.clone()));
                            }
                        },
                    }
                }
                out
            }
        }
    }
}

enum CryptoSource<'a> {
    Static(Option<&'a VolumeCryptoContext>),
    Live {
        cell: &'a RefCell<Option<VolumeCryptoContext>>,
        lock_epoch: Option<(&'a Cell<u64>, u64)>,
    },
}

/// Stateless CoW B+tree engine borrowing a [`HeadStore`], [`Arena`], and optional Wave E
/// [`VolumeCryptoContext`].
pub struct CowTree<'a, H: HeadStore> {
    store: &'a H,
    arena: &'a RefCell<Arena>,
    crypto: CryptoSource<'a>,
}

impl<'a, H: HeadStore> CowTree<'a, H> {
    pub fn new(store: &'a H, arena: &'a RefCell<Arena>) -> Self {
        Self {
            store,
            arena,
            crypto: CryptoSource::Static(None),
        }
    }

    /// Construct a `CowTree` configured with an optional Wave E [`VolumeCryptoContext`].
    pub fn with_crypto(
        store: &'a H,
        arena: &'a RefCell<Arena>,
        crypto: Option<&'a VolumeCryptoContext>,
    ) -> Self {
        Self {
            store,
            arena,
            crypto: CryptoSource::Static(crypto),
        }
    }

    /// Construct a `CowTree` backed by a live `RefCell<Option<VolumeCryptoContext>>` and optional
    /// monotonic `lock_epoch` cell so NO cloned `VolumeCryptoContext` / `Arc<LineageKeyring>` is
    /// ever retained across `.await` points (Wave E H1).
    ///
    /// If the mount locks or `lock_epoch` advances while an async node fetch is suspended,
    /// `load_node` returns `Err(Errno::EACCES)` without decoding or repopulating `Arena`.
    pub fn with_live_crypto(
        store: &'a H,
        arena: &'a RefCell<Arena>,
        crypto: &'a RefCell<Option<VolumeCryptoContext>>,
        lock_epoch: Option<&'a Cell<u64>>,
    ) -> Self {
        Self {
            store,
            arena,
            crypto: CryptoSource::Live {
                cell: crypto,
                lock_epoch: lock_epoch.map(|c| (c, c.get())),
            },
        }
    }

    fn with_crypto_ref<R>(
        &self,
        f: impl FnOnce(Option<&VolumeCryptoContext>) -> Result<R>,
    ) -> Result<R> {
        match &self.crypto {
            CryptoSource::Static(ctx) => {
                if ctx.is_some_and(VolumeCryptoContext::is_locked) {
                    return Err(Errno::EACCES);
                }
                f(*ctx)
            }
            CryptoSource::Live { cell, lock_epoch } => {
                if let Some((epoch_cell, start_epoch)) = lock_epoch
                    && epoch_cell.get() != *start_epoch
                {
                    return Err(Errno::EACCES);
                }
                let guard = cell.borrow();
                let ctx = guard.as_ref();
                if ctx.is_some_and(VolumeCryptoContext::is_locked) {
                    return Err(Errno::EACCES);
                }
                f(ctx)
            }
        }
    }

    fn check_unlocked(&self) -> Result<()> {
        self.with_crypto_ref(|_| Ok(()))
    }

    /// Load a node by digest from LRU cache or [`HeadStore`], verifying SHA-384 (and decrypting +
    /// validating Option 2 `COWE` v2 envelope when `crypto` is encrypted) before decode.
    pub async fn load_node(&self, digest: &Digest) -> Result<Rc<Node>> {
        self.check_unlocked()?;
        if let Some(hit) = self.arena.borrow_mut().get_node(digest) {
            return Ok(hit);
        }
        let raw = self.store.get_node(digest).await?;
        let raw_len = raw.len();
        let decoded = self.with_crypto_ref(|crypto| match crypto {
            Some(ctx) => ctx.decode_node(digest, &raw),
            None => Node::decode_verified(digest, &raw),
        })?;
        self.check_unlocked()?;
        let node = Rc::new(decoded);
        self.arena
            .borrow_mut()
            .put_node(*digest, raw_len, Rc::clone(&node));
        Ok(node)
    }

    /// Point lookup in the committed tree at `root`.
    pub async fn get(&self, root: &Digest, key: &TreeKey) -> Result<Option<Vec<u8>>> {
        self.check_unlocked()?;
        let mut cur = *root;
        loop {
            let node = self.load_node(&cur).await?;
            match &*node {
                Node::Leaf { entries } => {
                    return Ok(entries
                        .binary_search_by(|e| e.key.cmp(key))
                        .ok()
                        .map(|idx| entries[idx].value.clone()));
                }
                Node::Internal { entries, .. } => {
                    let idx = match entries.binary_search_by(|e| e.key.cmp(key)) {
                        Ok(i) => i,
                        Err(0) => return Ok(None),
                        Err(i) => i - 1,
                    };
                    cur = entries[idx].child;
                }
            }
        }
    }

    /// Point lookup combining `overlay` (uncommitted writes/tombstones) over committed `root`.
    pub async fn get_with_overlay(
        &self,
        root: &Digest,
        overlay: &TreeOverlay,
        key: &TreeKey,
    ) -> Result<Option<Vec<u8>>> {
        self.check_unlocked()?;
        if let Some(staged) = overlay.get(key) {
            return Ok(staged.map(|v| v.to_vec()));
        }
        self.get(root, key).await
    }

    /// Find the largest entry `(k, v)` with `min_key <= k <= max_key` in O(log N).
    pub async fn find_le(
        &self,
        root: &Digest,
        min_key: &TreeKey,
        max_key: &TreeKey,
    ) -> Result<Option<(TreeKey, Vec<u8>)>> {
        self.check_unlocked()?;
        if min_key > max_key {
            return Ok(None);
        }
        let mut cur = *root;
        loop {
            let node = self.load_node(&cur).await?;
            match &*node {
                Node::Leaf { entries } => {
                    let pos = match entries.binary_search_by(|e| e.key.cmp(max_key)) {
                        Ok(i) => i,
                        Err(0) => return Ok(None),
                        Err(i) => i - 1,
                    };
                    let entry = &entries[pos];
                    if &entry.key >= min_key {
                        return Ok(Some((entry.key.clone(), entry.value.clone())));
                    }
                    return Ok(None);
                }
                Node::Internal { entries, .. } => {
                    let pos = match entries.binary_search_by(|e| e.key.cmp(max_key)) {
                        Ok(i) => i,
                        Err(0) => return Ok(None),
                        Err(i) => i - 1,
                    };
                    cur = entries[pos].child;
                }
            }
        }
    }

    /// Find the largest entry `(k, v)` with `min_key <= k < upper_excl` in O(log N).
    pub async fn find_lt(
        &self,
        root: &Digest,
        min_key: &TreeKey,
        upper_excl: &TreeKey,
    ) -> Result<Option<(TreeKey, Vec<u8>)>> {
        self.check_unlocked()?;
        if min_key >= upper_excl {
            return Ok(None);
        }
        let mut cur = *root;
        let mut stack: Vec<(Rc<Node>, usize)> = Vec::new();
        loop {
            let node = self.load_node(&cur).await?;
            match &*node {
                Node::Leaf { entries } => {
                    let pos = match entries.binary_search_by(|e| e.key.cmp(upper_excl)) {
                        Ok(0) | Err(0) => None,
                        Ok(i) | Err(i) => Some(i - 1),
                    };
                    if let Some(p) = pos {
                        let entry = &entries[p];
                        if &entry.key >= min_key {
                            return Ok(Some((entry.key.clone(), entry.value.clone())));
                        }
                        return Ok(None);
                    }
                    // Step back to previous leaf sibling if this leaf had no key < upper_excl.
                    let mut prev_child = None;
                    while let Some((parent, idx)) = stack.pop() {
                        if let Node::Internal { entries, .. } = &*parent
                            && idx > 0
                        {
                            let child = entries[idx - 1].child;
                            stack.push((parent, idx - 1));
                            prev_child = Some(child);
                            break;
                        }
                    }
                    let Some(mut down) = prev_child else {
                        return Ok(None);
                    };
                    loop {
                        let n = self.load_node(&down).await?;
                        match &*n {
                            Node::Leaf { entries } => {
                                if let Some(last) = entries.last()
                                    && &last.key >= min_key
                                    && &last.key < upper_excl
                                {
                                    return Ok(Some((last.key.clone(), last.value.clone())));
                                }
                                return Ok(None);
                            }
                            Node::Internal { entries, .. } => {
                                let last_idx = entries.len().checked_sub(1).ok_or(Errno::EIO)?;
                                down = entries[last_idx].child;
                            }
                        }
                    }
                }
                Node::Internal { entries, .. } => {
                    let idx = match entries.binary_search_by(|e| e.key.cmp(upper_excl)) {
                        Ok(0) | Err(0) => return Ok(None),
                        Ok(i) | Err(i) => i - 1,
                    };
                    cur = entries[idx].child;
                    stack.push((node, idx));
                }
            }
        }
    }

    /// Floor lookup `min_key <= k <= max_key` given a pre-extracted `staged_live` maximum and
    /// `tombstones` set above `staged_live` (eliminates cloning full [`TreeOverlay`] maps across
    /// `.await` points while preserving exact snapshot semantics).
    pub async fn find_le_with_staged(
        &self,
        root: &Digest,
        staged_live: Option<(TreeKey, Vec<u8>)>,
        tombstones: &HashSet<TreeKey>,
        min_key: &TreeKey,
        max_key: &TreeKey,
    ) -> Result<Option<(TreeKey, Vec<u8>)>> {
        self.check_unlocked()?;
        if min_key > max_key {
            return Ok(None);
        }
        if let Some((sk, _)) = &staged_live
            && sk == max_key
        {
            return Ok(staged_live);
        }
        let lower_bound = staged_live.as_ref().map(|(k, _)| k).unwrap_or(min_key);
        let mut exclusive_upper: Option<TreeKey> = None;
        loop {
            let committed = match &exclusive_upper {
                None => self.find_le(root, lower_bound, max_key).await?,
                Some(upper) => self.find_lt(root, lower_bound, upper).await?,
            };
            let Some((ck, cv)) = committed else {
                return Ok(staged_live);
            };
            if let Some((sk, _)) = &staged_live
                && ck <= *sk
            {
                return Ok(staged_live);
            }
            if tombstones.contains(&ck) {
                if ck <= *lower_bound {
                    return Ok(staged_live);
                }
                exclusive_upper = Some(ck);
            } else {
                return Ok(Some((ck, cv)));
            }
        }
    }

    /// Floor lookup `min_key <= k <= max_key` respecting uncommitted puts and deletes in `overlay`.
    pub async fn find_le_with_overlay(
        &self,
        root: &Digest,
        overlay: &TreeOverlay,
        min_key: &TreeKey,
        max_key: &TreeKey,
    ) -> Result<Option<(TreeKey, Vec<u8>)>> {
        self.check_unlocked()?;
        if min_key > max_key {
            return Ok(None);
        }
        let staged_live = TreeOverlay::find_merged_live_le(None, Some(overlay), min_key, max_key);
        let tombstones = TreeOverlay::collect_merged_tombstones(
            None,
            Some(overlay),
            min_key,
            staged_live.as_ref().map(|(k, _)| k),
            max_key,
        );
        self.find_le_with_staged(root, staged_live, &tombstones, min_key, max_key)
            .await
    }

    /// Scan up to `limit` items in `[start_key, end_key_excl)` directly from the committed tree,
    /// touching only `O(log N + limit)` leaf nodes.
    pub async fn scan_range(
        &self,
        root: &Digest,
        start_key: &TreeKey,
        end_key_excl: &TreeKey,
        limit: usize,
    ) -> Result<Vec<(TreeKey, Vec<u8>)>> {
        self.check_unlocked()?;
        if limit == 0 || start_key >= end_key_excl {
            return Ok(Vec::new());
        }
        let mut out = Vec::with_capacity(limit.min(1024));
        let mut stack: Vec<(Rc<Node>, usize)> = Vec::new();
        let mut cur = *root;

        // Descend to the leaf that may contain `start_key`.
        let mut leaf = loop {
            let node = self.load_node(&cur).await?;
            match &*node {
                Node::Leaf { .. } => break node,
                Node::Internal { entries, .. } => {
                    let idx = match entries.binary_search_by(|e| e.key.cmp(start_key)) {
                        Ok(i) => i,
                        Err(0) => 0,
                        Err(i) => i - 1,
                    };
                    cur = entries[idx].child;
                    stack.push((node, idx));
                }
            }
        };

        let mut first_leaf = true;
        loop {
            if let Node::Leaf { entries } = &*leaf {
                let start_idx = if first_leaf {
                    first_leaf = false;
                    match entries.binary_search_by(|e| e.key.cmp(start_key)) {
                        Ok(i) | Err(i) => i,
                    }
                } else {
                    0
                };
                for entry in &entries[start_idx..] {
                    if entry.key >= *end_key_excl {
                        return Ok(out);
                    }
                    out.push((entry.key.clone(), entry.value.clone()));
                    if out.len() >= limit {
                        return Ok(out);
                    }
                }
            }

            // Advance to next sibling leaf via parent stack.
            let mut next_child = None;
            while let Some((parent, idx)) = stack.pop() {
                if let Node::Internal { entries, .. } = &*parent
                    && idx + 1 < entries.len()
                {
                    if entries[idx + 1].key >= *end_key_excl {
                        return Ok(out);
                    }
                    let child = entries[idx + 1].child;
                    stack.push((parent, idx + 1));
                    next_child = Some(child);
                    break;
                }
            }
            let Some(mut down) = next_child else {
                return Ok(out);
            };
            leaf = loop {
                let node = self.load_node(&down).await?;
                match &*node {
                    Node::Leaf { .. } => break node,
                    Node::Internal { entries, .. } => {
                        down = entries[0].child;
                        stack.push((node, 0));
                    }
                }
            };
        }
    }

    /// Scan up to `limit` items in `[start_key, end_key_excl)` merging a pre-extracted sorted
    /// slice `staged` of uncommitted mutations over the committed B+tree without cloning full
    /// [`TreeOverlay`] maps or double-cloning yielded items.
    pub async fn scan_range_with_staged(
        &self,
        root: &Digest,
        staged: Vec<(TreeKey, Option<Vec<u8>>)>,
        start_key: &TreeKey,
        end_key_excl: &TreeKey,
        limit: usize,
    ) -> Result<Vec<(TreeKey, Vec<u8>)>> {
        self.check_unlocked()?;
        if limit == 0 || start_key >= end_key_excl {
            return Ok(Vec::new());
        }
        if staged.is_empty() {
            return self.scan_range(root, start_key, end_key_excl, limit).await;
        }

        let mut staged_it = staged.into_iter().peekable();
        let mut out = Vec::with_capacity(limit.min(1024));
        let mut base_start = start_key.clone();

        while out.len() < limit {
            let need = limit - out.len();
            // Fetch a bounded batch from committed tree (extra margin for tombstones).
            let fetch = need.saturating_add(16).min(1024);
            let base_batch = if base_start < *end_key_excl {
                self.scan_range(root, &base_start, end_key_excl, fetch)
                    .await?
            } else {
                Vec::new()
            };
            let base_exhausted = base_batch.len() < fetch;
            let next_base_start = if !base_exhausted {
                base_batch.last().map(|(k, _)| successor_key(k))
            } else {
                None
            };
            let mut base_it = base_batch.into_iter().peekable();

            while out.len() < limit {
                match (base_it.peek(), staged_it.peek()) {
                    (None, None) => {
                        if base_exhausted {
                            return Ok(out);
                        }
                        break;
                    }
                    (None, Some(_)) => {
                        if !base_exhausted {
                            // Need more base items before emitting staged items past last base key.
                            break;
                        }
                        let (sk, sv) = staged_it.next().unwrap();
                        if let Some(val) = sv {
                            out.push((sk, val));
                        }
                    }
                    (Some(_), None) => {
                        let (bk, bv) = base_it.next().unwrap();
                        out.push((bk, bv));
                    }
                    (Some((bk, _)), Some((sk, _))) => match bk.cmp(sk) {
                        std::cmp::Ordering::Less => {
                            let (bk, bv) = base_it.next().unwrap();
                            out.push((bk, bv));
                        }
                        std::cmp::Ordering::Greater => {
                            let (sk, sv) = staged_it.next().unwrap();
                            if let Some(val) = sv {
                                out.push((sk, val));
                            }
                        }
                        std::cmp::Ordering::Equal => {
                            let _ = base_it.next();
                            let (sk, sv) = staged_it.next().unwrap();
                            if let Some(val) = sv {
                                out.push((sk, val));
                            }
                        }
                    },
                }
            }

            if out.len() >= limit || base_exhausted {
                // Drain remaining staged entries if base is exhausted.
                while out.len() < limit {
                    let Some((sk, sv)) = staged_it.next() else {
                        break;
                    };
                    if let Some(val) = sv {
                        out.push((sk, val));
                    }
                }
                break;
            }
            if let Some(next_start) = next_base_start {
                base_start = next_start;
            } else {
                break;
            }
        }
        Ok(out)
    }

    /// Scan up to `limit` items in `[start_key, end_key_excl)` merging uncommitted `overlay`
    /// changes over the committed B+tree in O(log N + limit) node loads.
    pub async fn scan_range_with_overlay(
        &self,
        root: &Digest,
        overlay: &TreeOverlay,
        start_key: &TreeKey,
        end_key_excl: &TreeKey,
        limit: usize,
    ) -> Result<Vec<(TreeKey, Vec<u8>)>> {
        self.check_unlocked()?;
        if limit == 0 || start_key >= end_key_excl {
            return Ok(Vec::new());
        }
        if overlay.is_empty() {
            return self.scan_range(root, start_key, end_key_excl, limit).await;
        }
        let staged = TreeOverlay::collect_merged_range(None, Some(overlay), start_key, end_key_excl);
        self.scan_range_with_staged(root, staged, start_key, end_key_excl, limit)
            .await
    }

    /// Apply a sorted deduplicated batch of mutations onto `root` via Copy-on-Write, returning
    /// `(new_root_digest, new_nodes_to_persist)`. Unmodified subtrees are never fetched or copied.
    pub async fn apply_batch(
        &self,
        root: &Digest,
        ops: &[(TreeKey, Option<Vec<u8>>)],
    ) -> Result<(Digest, Vec<(Digest, Vec<u8>)>)> {
        self.check_unlocked()?;
        if ops.is_empty() {
            return Ok((*root, Vec::new()));
        }
        // Validate every key and value against B+tree leaf/internal size bounds before mutating.
        let (hdr_bytes, _, encrypted) = self.with_crypto_ref(|ctx| Ok(node_budget(ctx)))?;
        let leaf_delta = if encrypted {
            ENVELOPE_LEAF_ENTRY_MAX_DELTA
        } else {
            0
        };
        for (k, v) in ops {
            if k.tail.len() > KEY_TAIL_MAX_BYTES {
                return Err(Errno::E2BIG);
            }
            if let Some(val) = v
                && hdr_bytes + Node::leaf_entry_encoded_size(k, val.len()) + leaf_delta
                    > NODE_MAX_BYTES
            {
                return Err(Errno::E2BIG);
            }
        }
        let mut pending: PendingNodes = HashMap::new();
        let root_node = self.load_node(root).await?;
        let root_level = root_node.level();
        let mut children = self.apply_node(root, ops, &mut pending).await?;

        if children.is_empty() {
            let d =
                self.with_crypto_ref(|ctx| insert_pending(Node::empty_leaf(), ctx, &mut pending))?;
            let new_nodes = collect_reachable_pending(d, pending);
            return Ok((d, new_nodes));
        }

        if children.len() == 1 {
            // Collapse redundant single-child internal nodes ONLY at the root so all non-root
            // levels remain strictly uniform.
            let mut root_dig = children[0].1;
            loop {
                let node = self.load_node_with_pending(&root_dig, &pending).await?;
                match &*node {
                    Node::Internal { entries, .. } if entries.len() == 1 => {
                        root_dig = entries[0].child;
                    }
                    _ => break,
                }
            }
            let new_nodes = collect_reachable_pending(root_dig, pending);
            return Ok((root_dig, new_nodes));
        }

        // Grow tree height upward until a single root node holds all children.
        let mut level = root_level.checked_add(1).ok_or(Errno::EIO)?;
        loop {
            let prev_count = children.len();
            let entries: Vec<InternalEntry> = children
                .into_iter()
                .map(|(key, child)| InternalEntry { key, child })
                .collect();
            let packed =
                self.with_crypto_ref(|ctx| pack_internal_nodes(level, entries, ctx, &mut pending))?;
            if packed.len() == 1 {
                let root_dig = packed[0].1;
                let new_nodes = collect_reachable_pending(root_dig, pending);
                return Ok((root_dig, new_nodes));
            }
            if packed.len() >= prev_count {
                return Err(Errno::E2BIG);
            }
            children = packed;
            level = level.checked_add(1).ok_or(Errno::EIO)?;
        }
    }

    async fn load_node_with_pending(
        &self,
        digest: &Digest,
        pending: &PendingNodes,
    ) -> Result<Rc<Node>> {
        if let Some((node, _)) = pending.get(digest) {
            return Ok(Rc::clone(node));
        }
        self.load_node(digest).await
    }

    fn apply_node<'b>(
        &'b self,
        digest: &'b Digest,
        ops: &'b [(TreeKey, Option<Vec<u8>>)],
        pending: &'b mut PendingNodes,
    ) -> vfs::BoxFuture<'b, Vec<(TreeKey, Digest)>> {
        Box::pin(async move {
            let node = self.load_node_with_pending(digest, pending).await?;
            match &*node {
                Node::Leaf { entries } => {
                    let merged = merge_leaf_entries(entries, ops);
                    if merged.is_empty() {
                        return Ok(Vec::new());
                    }
                    self.with_crypto_ref(|ctx| pack_leaf_nodes(merged, ctx, pending))
                }
                Node::Internal { level, entries } => {
                    let mut next_children: Vec<InternalEntry> = Vec::with_capacity(entries.len());
                    let mut op_idx = 0usize;
                    let n = entries.len();
                    for i in 0..n {
                        let start = op_idx;
                        if i + 1 < n {
                            let sep = &entries[i + 1].key;
                            while op_idx < ops.len() && ops[op_idx].0 < *sep {
                                op_idx += 1;
                            }
                        } else {
                            op_idx = ops.len();
                        }
                        if start == op_idx {
                            next_children.push(entries[i].clone());
                        } else {
                            let sub = self
                                .apply_node(&entries[i].child, &ops[start..op_idx], pending)
                                .await?;
                            for (min_key, child_digest) in sub {
                                next_children.push(InternalEntry {
                                    key: min_key,
                                    child: child_digest,
                                });
                            }
                        }
                    }
                    if next_children.is_empty() {
                        return Ok(Vec::new());
                    }
                    // Rebalance any single-entry internal children at `level - 1` by merging them
                    // with an adjacent sibling at the same height, preserving uniform tree depth.
                    if *level >= 2 && next_children.len() >= 2 {
                        let mut i = 0usize;
                        while i < next_children.len() {
                            let child_dig = next_children[i].child;
                            let is_single = pending.get(&child_dig).is_some_and(|(n, _)| {
                                matches!(&**n, Node::Internal { entries, .. } if entries.len() < 2)
                            });
                            if is_single && next_children.len() >= 2 {
                                let (left_idx, right_idx) =
                                    if i > 0 { (i - 1, i) } else { (i, i + 1) };
                                let left_dig = next_children[left_idx].child;
                                let right_dig = next_children[right_idx].child;
                                let left_node =
                                    self.load_node_with_pending(&left_dig, pending).await?;
                                let right_node =
                                    self.load_node_with_pending(&right_dig, pending).await?;
                                let (
                                    Node::Internal {
                                        level: l1,
                                        entries: e1,
                                    },
                                    Node::Internal {
                                        level: l2,
                                        entries: e2,
                                    },
                                ) = (&*left_node, &*right_node)
                                else {
                                    return Err(Errno::EIO);
                                };
                                if *l1 != *level - 1 || *l2 != *level - 1 {
                                    return Err(Errno::EIO);
                                }
                                let mut merged = Vec::with_capacity(e1.len() + e2.len());
                                merged.extend(e1.iter().cloned());
                                merged.extend(e2.iter().cloned());
                                let repacked = self.with_crypto_ref(|ctx| {
                                    pack_internal_nodes(*level - 1, merged, ctx, pending)
                                })?;
                                let repacked_entries: Vec<InternalEntry> = repacked
                                    .into_iter()
                                    .map(|(key, child)| InternalEntry { key, child })
                                    .collect();
                                let added = repacked_entries.len();
                                next_children.splice(left_idx..=right_idx, repacked_entries);
                                i = left_idx + added;
                                continue;
                            }
                            i += 1;
                        }
                    }
                    // Always emit nodes at `*level`; single-child root collapse happens only in
                    // `apply_batch` so parent/sibling heights remain strictly uniform.
                    self.with_crypto_ref(|ctx| {
                        pack_internal_nodes(*level, next_children, ctx, pending)
                    })
                }
            }
        })
    }
}

type PendingNodes = HashMap<Digest, (Rc<Node>, Vec<u8>)>;

fn insert_pending(
    node: Node,
    crypto: Option<&VolumeCryptoContext>,
    pending: &mut PendingNodes,
) -> Result<Digest> {
    let (digest, bytes) = match crypto {
        Some(ctx) => ctx.encode_node(&node)?,
        None => node.encode()?,
    };
    pending.entry(digest).or_insert((Rc::new(node), bytes));
    Ok(digest)
}

fn collect_reachable_pending(root: Digest, mut pending: PendingNodes) -> Vec<(Digest, Vec<u8>)> {
    let mut out = Vec::with_capacity(pending.len());
    let mut stack = vec![root];
    while let Some(d) = stack.pop() {
        let Some((node, bytes)) = pending.remove(&d) else {
            continue;
        };
        if let Node::Internal { entries, .. } = &*node {
            for e in entries {
                if pending.contains_key(&e.child) {
                    stack.push(e.child);
                }
            }
        }
        out.push((d, bytes));
    }
    out
}

fn merge_leaf_entries(
    existing: &[LeafEntry],
    ops: &[(TreeKey, Option<Vec<u8>>)],
) -> Vec<LeafEntry> {
    let mut out = Vec::with_capacity(existing.len() + ops.len());
    let (mut i, mut j) = (0usize, 0usize);
    while i < existing.len() || j < ops.len() {
        match (existing.get(i), ops.get(j)) {
            (Some(e), None) => {
                out.push(e.clone());
                i += 1;
            }
            (None, Some((k, v))) => {
                if let Some(bytes) = v {
                    out.push(LeafEntry {
                        key: k.clone(),
                        value: bytes.clone(),
                    });
                }
                j += 1;
            }
            (Some(e), Some((k, v))) => match e.key.cmp(k) {
                std::cmp::Ordering::Less => {
                    out.push(e.clone());
                    i += 1;
                }
                std::cmp::Ordering::Greater => {
                    if let Some(bytes) = v {
                        out.push(LeafEntry {
                            key: k.clone(),
                            value: bytes.clone(),
                        });
                    }
                    j += 1;
                }
                std::cmp::Ordering::Equal => {
                    if let Some(bytes) = v {
                        out.push(LeafEntry {
                            key: k.clone(),
                            value: bytes.clone(),
                        });
                    }
                    i += 1;
                    j += 1;
                }
            },
            (None, None) => break,
        }
    }
    out
}

fn pack_leaf_nodes(
    entries: Vec<LeafEntry>,
    crypto: Option<&VolumeCryptoContext>,
    pending: &mut PendingNodes,
) -> Result<Vec<(TreeKey, Digest)>> {
    let (hdr_bytes, split_target, encrypted) = node_budget(crypto);
    let entry_delta = if encrypted {
        ENVELOPE_LEAF_ENTRY_MAX_DELTA
    } else {
        0
    };
    let total_size = hdr_bytes
        + entries
            .iter()
            .map(|e| Node::leaf_entry_encoded_size(&e.key, e.value.len()) + entry_delta)
            .sum::<usize>();
    if total_size <= NODE_MAX_BYTES {
        let first_key = entries[0].key.clone();
        let digest = insert_pending(Node::Leaf { entries }, crypto, pending)?;
        return Ok(vec![(first_key, digest)]);
    }

    let mut out = Vec::new();
    let mut chunk: Vec<LeafEntry> = Vec::new();
    let mut chunk_bytes = hdr_bytes;
    for entry in entries {
        let sz = Node::leaf_entry_encoded_size(&entry.key, entry.value.len()) + entry_delta;
        if !chunk.is_empty()
            && (chunk_bytes + sz > NODE_MAX_BYTES
                || (chunk_bytes >= split_target && chunk_bytes + sz > split_target))
        {
            let first_key = chunk[0].key.clone();
            let digest = insert_pending(
                Node::Leaf {
                    entries: std::mem::take(&mut chunk),
                },
                crypto,
                pending,
            )?;
            out.push((first_key, digest));
            chunk_bytes = hdr_bytes;
        }
        chunk_bytes += sz;
        chunk.push(entry);
    }
    if !chunk.is_empty() {
        let first_key = chunk[0].key.clone();
        let digest = insert_pending(Node::Leaf { entries: chunk }, crypto, pending)?;
        out.push((first_key, digest));
    }
    Ok(out)
}

fn pack_internal_nodes(
    level: u8,
    entries: Vec<InternalEntry>,
    crypto: Option<&VolumeCryptoContext>,
    pending: &mut PendingNodes,
) -> Result<Vec<(TreeKey, Digest)>> {
    let (hdr_bytes, split_target, encrypted) = node_budget(crypto);
    let entry_delta = if encrypted {
        ENVELOPE_INTERNAL_ENTRY_MAX_DELTA
    } else {
        0
    };
    let total_size = hdr_bytes
        + entries
            .iter()
            .map(|e| Node::internal_entry_encoded_size(&e.key) + entry_delta)
            .sum::<usize>();
    if total_size <= NODE_MAX_BYTES {
        let first_key = entries[0].key.clone();
        let digest = insert_pending(Node::Internal { level, entries }, crypto, pending)?;
        return Ok(vec![(first_key, digest)]);
    }

    let mut chunks: Vec<Vec<InternalEntry>> = Vec::new();
    let mut chunk: Vec<InternalEntry> = Vec::new();
    let mut chunk_bytes = hdr_bytes;
    for entry in entries {
        let sz = Node::internal_entry_encoded_size(&entry.key) + entry_delta;
        if !chunk.is_empty()
            && (chunk_bytes + sz > NODE_MAX_BYTES
                || (chunk_bytes >= split_target && chunk_bytes + sz > split_target))
        {
            chunks.push(std::mem::take(&mut chunk));
            chunk_bytes = hdr_bytes;
        }
        chunk_bytes += sz;
        chunk.push(entry);
    }
    if !chunk.is_empty() {
        chunks.push(chunk);
    }
    // Never leave a trailing 1-entry internal chunk when the preceding chunk has >= 3 entries.
    if chunks.len() >= 2 && chunks.last().is_some_and(|c| c.len() == 1) {
        let prev_idx = chunks.len() - 2;
        if chunks[prev_idx].len() >= 3 {
            let moved = chunks[prev_idx].pop().unwrap();
            chunks.last_mut().unwrap().insert(0, moved);
        }
    }

    let mut out = Vec::with_capacity(chunks.len());
    for chunk in chunks {
        let first_key = chunk[0].key.clone();
        let digest = insert_pending(
            Node::Internal {
                level,
                entries: chunk,
            },
            crypto,
            pending,
        )?;
        out.push((first_key, digest));
    }
    Ok(out)
}

/// Smallest key strictly greater than `key`.
fn successor_key(key: &TreeKey) -> TreeKey {
    let mut tail = key.tail.clone();
    tail.push(0);
    TreeKey {
        ino: key.ino,
        kind: key.kind,
        tail,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arena::ArenaConfig;
    use crate::memory::MemoryHeadStore;
    use crate::store::{CommitRequest, VolumeHead, VolumeId, WriterMode};
    use abi::fs::Timespec;
    use vfs::now_or_never;

    #[test]
    fn btree_handles_large_batch_splits_scans_and_deletes() {
        let store = MemoryHeadStore::new();
        let arena = RefCell::new(Arena::new(ArenaConfig::fixed_32mib()));
        let (empty_digest, empty_bytes) = Node::empty_leaf().encode().unwrap();
        let vol = VolumeId("vol-btree".into());
        let head = VolumeHead {
            format_version: crate::COWFS_FORMAT_VERSION,
            volume: vol.clone(),
            incarnation: 1,
            fence: 1,
            epoch: 0,
            root: empty_digest,
            parent_volume: None,
            ephemeral_if_unmodified: false,
            modified: false,
            updated_at: Timespec { sec: 1, nsec: 0 },
            encryption: None,
        };
        now_or_never(store.create_volume(&head, &[(empty_digest, empty_bytes)]))
            .unwrap()
            .unwrap();
        let lease = now_or_never(store.acquire_writer(&vol, WriterMode::Exclusive))
            .unwrap()
            .unwrap();

        let tree = CowTree::new(&store, &arena);
        let mut ops = Vec::new();
        for i in 1u64..=3000 {
            ops.push((
                TreeKey::dir_index(1, i),
                Some(format!("entry-{i:06}").into_bytes()),
            ));
        }
        let (new_root, put_nodes) = now_or_never(tree.apply_batch(&empty_digest, &ops))
            .unwrap()
            .unwrap();
        for (_, bytes) in &put_nodes {
            assert!(bytes.len() <= NODE_MAX_BYTES);
        }
        let commit = CommitRequest {
            op_id: [1; 16],
            volume: vol.clone(),
            expected_incarnation: lease.incarnation,
            expected_fence: lease.fence,
            expected_epoch: lease.epoch,
            new_root,
            put_nodes,
            put_packs: vec![],
            put_blocks: vec![],
            committed_at: Timespec { sec: 2, nsec: 0 },
        };
        now_or_never(store.commit_head(&commit)).unwrap().unwrap();

        // Point lookup & paged scan across multi-level tree.
        assert_eq!(
            now_or_never(tree.get(&new_root, &TreeKey::dir_index(1, 2500)))
                .unwrap()
                .unwrap(),
            Some(b"entry-002500".to_vec())
        );
        let page = now_or_never(tree.scan_range(
            &new_root,
            &TreeKey::dir_index(1, 1001),
            &TreeKey::kind_end(1, crate::KIND_DIR_INDEX),
            50,
        ))
        .unwrap()
        .unwrap();
        assert_eq!(page.len(), 50);
        assert_eq!(page[0].0, TreeKey::dir_index(1, 1001));
        assert_eq!(page[49].0, TreeKey::dir_index(1, 1050));

        // Floor lookup.
        let le = now_or_never(tree.find_le(
            &new_root,
            &TreeKey::dir_index(1, 0),
            &TreeKey::dir_index(1, 2999),
        ))
        .unwrap()
        .unwrap()
        .unwrap();
        assert_eq!(le.0, TreeKey::dir_index(1, 2999));

        now_or_never(store.release_writer(lease)).unwrap().unwrap();
    }

    #[test]
    fn live_crypto_load_node_rejects_mid_await_lock_without_repopulating_arena() {
        use crate::crypto::{LineageKeyring, VolumeDek};
        use crate::store::{
            BlockLoc, GcLockGuard, GcRoot, PackId, RoPinGuard, SnapshotRecord, VolumeHead,
            WriterLease,
        };
        use abi::remote_volume::LineageId;
        use std::collections::HashSet;
        use std::future::Future;
        use std::pin::Pin;
        use std::sync::Arc;
        use std::task::{Context, Poll, Waker};

        struct YieldOnceStore {
            inner: MemoryHeadStore,
            gate: Rc<Cell<bool>>,
        }
        struct WaitGate {
            gate: Rc<Cell<bool>>,
            bytes: Vec<u8>,
        }
        impl Future for WaitGate {
            type Output = Result<Vec<u8>>;
            fn poll(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<Self::Output> {
                if self.gate.get() {
                    Poll::Ready(Ok(self.bytes.clone()))
                } else {
                    Poll::Pending
                }
            }
        }
        impl HeadStore for YieldOnceStore {
            fn format_version(&self) -> vfs::BoxFuture<'_, Option<u32>> {
                self.inner.format_version()
            }
            fn grace_window_secs(&self) -> u64 {
                self.inner.grace_window_secs()
            }
            fn read_head<'a>(&'a self, v: &'a VolumeId) -> vfs::BoxFuture<'a, VolumeHead> {
                self.inner.read_head(v)
            }
            fn create_volume<'a>(
                &'a self,
                h: &'a VolumeHead,
                n: &'a [(Digest, Vec<u8>)],
            ) -> vfs::BoxFuture<'a, VolumeHead> {
                self.inner.create_volume(h, n)
            }
            fn acquire_writer<'a>(
                &'a self,
                v: &'a VolumeId,
                m: WriterMode,
            ) -> vfs::BoxFuture<'a, WriterLease> {
                self.inner.acquire_writer(v, m)
            }
            fn renew_writer<'a>(&'a self, l: &'a mut WriterLease) -> vfs::BoxFuture<'a, ()> {
                self.inner.renew_writer(l)
            }
            fn release_writer<'a>(&'a self, l: WriterLease) -> vfs::BoxFuture<'a, ()> {
                self.inner.release_writer(l)
            }
            fn commit_head<'a>(&'a self, r: &'a CommitRequest) -> vfs::BoxFuture<'a, VolumeHead> {
                self.inner.commit_head(r)
            }
            fn get_node<'a>(&'a self, d: &'a Digest) -> vfs::BoxFuture<'a, Vec<u8>> {
                let bytes = now_or_never(self.inner.get_node(d)).unwrap().unwrap();
                let gate = Rc::clone(&self.gate);
                Box::pin(WaitGate { gate, bytes })
            }
            fn lookup_block<'a>(&'a self, d: &'a Digest) -> vfs::BoxFuture<'a, Option<BlockLoc>> {
                self.inner.lookup_block(d)
            }
            fn pin_ro_root<'a>(
                &'a self,
                v: &'a VolumeId,
                s: Option<&'a str>,
            ) -> vfs::BoxFuture<'a, (VolumeHead, Box<dyn RoPinGuard>)> {
                self.inner.pin_ro_root(v, s)
            }
            fn unpin_ro_root<'a>(&'a self, p: Box<dyn RoPinGuard>) -> vfs::BoxFuture<'a, ()> {
                self.inner.unpin_ro_root(p)
            }
            fn create_snapshot<'a>(
                &'a self,
                v: &'a VolumeId,
                n: &'a str,
                h: &'a VolumeHead,
                t: Timespec,
            ) -> vfs::BoxFuture<'a, SnapshotRecord> {
                self.inner.create_snapshot(v, n, h, t)
            }
            fn get_snapshot<'a>(
                &'a self,
                v: &'a VolumeId,
                n: &'a str,
            ) -> vfs::BoxFuture<'a, SnapshotRecord> {
                self.inner.get_snapshot(v, n)
            }
            fn list_snapshots<'a>(
                &'a self,
                v: &'a VolumeId,
            ) -> vfs::BoxFuture<'a, Vec<SnapshotRecord>> {
                self.inner.list_snapshots(v)
            }
            fn delete_snapshot<'a>(
                &'a self,
                v: &'a VolumeId,
                n: &'a str,
            ) -> vfs::BoxFuture<'a, ()> {
                self.inner.delete_snapshot(v, n)
            }
            fn fork_volume<'a>(
                &'a self,
                r: &'a crate::ForkRequest,
            ) -> vfs::BoxFuture<'a, VolumeHead> {
                self.inner.fork_volume(r)
            }
            fn delete_volume<'a>(&'a self, v: &'a VolumeId) -> vfs::BoxFuture<'a, ()> {
                self.inner.delete_volume(v)
            }
            fn delete_volume_with_lease<'a>(
                &'a self,
                lease: WriterLease,
                only_if_unmodified_ephemeral: bool,
            ) -> vfs::BoxFuture<'a, bool> {
                self.inner
                    .delete_volume_with_lease(lease, only_if_unmodified_ephemeral)
            }
            fn reformat_volume_with_lease<'a>(
                &'a self,
                lease: WriterLease,
                new_head: &'a VolumeHead,
                initial_nodes: &'a [(Digest, Vec<u8>)],
            ) -> vfs::BoxFuture<'a, VolumeHead> {
                self.inner
                    .reformat_volume_with_lease(lease, new_head, initial_nodes)
            }
            fn acquire_gc_lock(&self, exclusive: bool) -> vfs::BoxFuture<'_, Box<dyn GcLockGuard>> {
                self.inner.acquire_gc_lock(exclusive)
            }
            fn list_all_roots(&self) -> vfs::BoxFuture<'_, Vec<GcRoot>> {
                self.inner.list_all_roots()
            }
            fn list_indexed_packs(&self) -> vfs::BoxFuture<'_, HashSet<PackId>> {
                self.inner.list_indexed_packs()
            }
            fn prune_abandoned_ephemeral_forks(
                &self,
                now: Timespec,
                grace_window_secs: u64,
            ) -> vfs::BoxFuture<'_, usize> {
                self.inner
                    .prune_abandoned_ephemeral_forks(now, grace_window_secs)
            }
            fn sweep_metadata<'a>(
                &'a self,
                keep_nodes: &'a HashSet<Digest>,
                keep_packs: &'a HashSet<PackId>,
                now: Timespec,
                grace_window_secs: u64,
            ) -> vfs::BoxFuture<'a, Vec<PackId>> {
                self.inner
                    .sweep_metadata(keep_nodes, keep_packs, now, grace_window_secs)
            }
        }

        let inner = MemoryHeadStore::new();
        let lin = LineageId([0x44; 16]);
        let dek = VolumeDek::from_bytes([0x55; 32]);
        let mut kr = LineageKeyring::new();
        kr.insert(lin, 1, dek.clone()).unwrap();
        let kr_arc = Arc::new(kr);
        let weak_kr = Arc::downgrade(&kr_arc);
        let enc_ctx = VolumeCryptoContext::encrypted_rw(lin, 1, kr_arc).unwrap();
        let leaf = Node::Leaf {
            entries: vec![LeafEntry {
                key: TreeKey::dir_index(1, 1),
                value: b"secret-node".to_vec(),
            }],
        };
        let (digest, raw) = enc_ctx.encode_node(&leaf).unwrap();
        let vol = VolumeId("vol-live-lock".into());
        let head = VolumeHead {
            volume: vol,
            format_version: crate::COWFS_FORMAT_VERSION,
            incarnation: 1,
            fence: 0,
            epoch: 0,
            root: digest,
            parent_volume: None,
            ephemeral_if_unmodified: false,
            modified: false,
            updated_at: Timespec { sec: 1, nsec: 0 },
            encryption: None,
        };
        now_or_never(inner.create_volume(&head, &[(digest, raw)]))
            .unwrap()
            .unwrap();

        let gate = Rc::new(Cell::new(false));
        let store = YieldOnceStore {
            inner,
            gate: Rc::clone(&gate),
        };
        let arena = RefCell::new(Arena::new(ArenaConfig::platform_default()));
        let crypto_cell = RefCell::new(Some(enc_ctx));
        let lock_epoch = Cell::new(0u64);
        let tree = CowTree::with_live_crypto(&store, &arena, &crypto_cell, Some(&lock_epoch));

        let waker = Waker::noop();
        let mut cx = Context::from_waker(waker);
        let mut fut = Box::pin(tree.load_node(&digest));
        assert!(matches!(fut.as_mut().poll(&mut cx), Poll::Pending));

        // Lock mid-await: zero keyring strong refs remain even while `load_node` is suspended!
        crypto_cell
            .borrow_mut()
            .replace(VolumeCryptoContext::locked_encrypted());
        lock_epoch.set(lock_epoch.get() + 1);
        arena.borrow_mut().purge_and_zeroize_clean_caches();
        assert_eq!(weak_kr.strong_count(), 0);

        // Resume fetch: MUST fail with EACCES and MUST NOT insert node into `arena`.
        gate.set(true);
        assert_eq!(fut.as_mut().poll(&mut cx), Poll::Ready(Err(Errno::EACCES)));
        assert_eq!(arena.borrow().stats().tree_lru_bytes, 0);

        // Even if unlocked again before polling a fetch started in an earlier `lock_epoch`,
        // `lock_epoch` mismatch MUST still reject the stale fetch without caching.
        let mut kr2 = LineageKeyring::new();
        kr2.insert(lin, 1, dek).unwrap();
        let ctx2 = VolumeCryptoContext::encrypted_rw(lin, 1, Arc::new(kr2)).unwrap();
        crypto_cell.borrow_mut().replace(ctx2.clone());
        gate.set(false);
        let tree2 = CowTree::with_live_crypto(&store, &arena, &crypto_cell, Some(&lock_epoch));
        let mut fut2 = Box::pin(tree2.load_node(&digest));
        assert!(matches!(fut2.as_mut().poll(&mut cx), Poll::Pending));
        lock_epoch.set(lock_epoch.get() + 1);
        crypto_cell.borrow_mut().replace(ctx2);
        gate.set(true);
        assert_eq!(fut2.as_mut().poll(&mut cx), Poll::Ready(Err(Errno::EACCES)));
        assert_eq!(arena.borrow().stats().tree_lru_bytes, 0);
    }
}
