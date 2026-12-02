//! cp, as GNU's, over the system calls. Content is shared, not copied: each file is cloned
//! (ioctl FICLONE, as cp --reflink=always does), so a copy of any size takes a few calls. A tree
//! goes a level at a time, each level's calls in a few batches. Whether anything may be read or
//! made is the kernel's to say, call by call.
use crate::files::{Existing, canonical, parsed, yes};
use crate::io::{Io, basename, joined, quote};
use crate::sys::{Sys, calls, lstat, stat};
use crate::walk;
use abi::{
    ACL_ACCESS, ACL_DEFAULT, Call, Errno, Error, FICLONE, O_CREAT, O_EXCL, O_RDONLY, O_TRUNC,
    O_WRONLY, Opened, Stat,
};
use os_core::cli::{files as args, parse};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// What cp's options ask of each copy.
#[derive(Default)]
struct Options {
    recursive: bool,
    /// Links below copied as links, and a file's names kept together (-d, -a).
    links: bool,
    /// Mode, ACLs, owner and group (-p, -a); and other extended attributes (-a).
    preserve: bool,
    xattrs: bool,
    /// Links below followed (-L).
    follow_below: bool,
    interactive: bool,
    no_clobber: bool,
    force: bool,
    verbose: bool,
}

/// Something to copy, as absolute paths and as shown, and how deep below the operand it is.
#[derive(Clone)]
struct Item {
    from: String,
    shown_from: String,
    stat: Stat,
    to: String,
    shown_to: String,
    depth: usize,
}

/// What is done with an item, once what is at its destination is known.
enum Step {
    Skip,
    Mkdir,
    /// Into a directory that is there.
    Merge,
    Symlink {
        replace: bool,
    },
    /// Another name for the copy of a file met before (-d, -a).
    Link {
        first: String,
        replace: bool,
    },
    File {
        replace: bool,
    },
}

struct Copier {
    options: Options,
    /// The copy made of each file with several names, by filesystem and inode (-d, -a).
    seen: BTreeMap<(u64, u64), (String, String)>,
    /// Directories made, or merged into, to finish once what they hold is copied: their mode
    /// may forbid writing in them.
    dirs: Vec<(Item, bool)>,
    /// Directories that could not be made: nothing goes below them.
    failed: BTreeSet<String>,
    status: i32,
}

pub async fn cp(sys: &impl Sys, io: &mut Io<'_>) -> i32 {
    let cp = parsed!(io, args::Cp);
    let options = Options {
        recursive: cp.archive || cp.recursive,
        links: cp.archive || cp.links,
        preserve: cp.archive || cp.preserve,
        xattrs: cp.archive,
        follow_below: cp.dereference,
        interactive: cp.interactive,
        no_clobber: cp.no_clobber,
        force: cp.force,
        verbose: cp.verbose,
    };
    // A link named is followed without -r, and with -L or -H; otherwise copied as one (-P, also
    // in -d and -a).
    let follow_named = cp.dereference
        || cp.command_line
        || !cp.no_dereference && !options.recursive && !options.links;
    let dest = io.path(&cp.dest);
    let into = match stat(sys, &dest).await {
        Ok(found) => found.is_dir(),
        Err(error) if error.errno == Errno::ENOENT => false,
        Err(error) => {
            io.fail(format!("cp: failed to access {}: {error}", quote(&cp.dest)));
            return 1;
        }
    };
    if cp.sources.len() > 1 && !into {
        io.fail(format!("cp: target {} is not a directory", quote(&cp.dest)));
        return 1;
    }
    let mut copier = Copier {
        options,
        seen: BTreeMap::new(),
        dirs: Vec::new(),
        failed: BTreeSet::new(),
        status: 0,
    };
    for typed in &cp.sources {
        if (io.cancelled)() {
            return 130;
        }
        let from = io.path(typed);
        let found = if follow_named {
            stat(sys, &from).await
        } else {
            lstat(sys, &from).await
        };
        let found = match found {
            Ok(found) => found,
            Err(error) => {
                io.fail(format!("cp: cannot stat {}: {error}", quote(typed)));
                copier.status = 1;
                continue;
            }
        };
        let (to, shown_to) = if into {
            let name = basename(typed);
            (joined(&dest, name), joined(&cp.dest, name))
        } else {
            (dest.clone(), cp.dest.clone())
        };
        if found.is_dir() {
            if !copier.options.recursive {
                io.fail(format!(
                    "cp: -r not specified; omitting directory {}",
                    quote(typed)
                ));
                copier.status = 1;
                continue;
            }
            if let (Ok(above), Ok(below)) = (
                canonical(sys, &from, Existing::All).await,
                canonical(sys, &to, Existing::Above).await,
            ) && (below == above || below.starts_with(&format!("{above}/")))
            {
                io.fail(format!(
                    "cp: cannot copy a directory, {}, into itself, {}",
                    quote(typed),
                    quote(&shown_to)
                ));
                copier.status = 1;
                continue;
            }
        }
        let root = Item {
            from,
            shown_from: typed.clone(),
            stat: found,
            to,
            shown_to,
            depth: 0,
        };
        let Some(items) = copier.gather(sys, io, root).await else {
            copier.status = 1;
            continue;
        };
        copier.copy(sys, io, items).await;
    }
    copier.finish_dirs(sys, io).await;
    copier.status
}

/// A call's value, as `T`.
fn value<T: serde::de::DeserializeOwned>(result: Result<Value, Error>) -> Result<T, Error> {
    result.and_then(|value| {
        serde_json::from_value(value).map_err(|e| Error::because(Errno::EIO, e.to_string()))
    })
}

impl Copier {
    /// What copying `root` copies, parents before what they hold: links below followed with
    /// -L. None, said why, if a file in it is still uploading: it is copied once whole, and
    /// nothing of it before.
    async fn gather(&mut self, sys: &impl Sys, io: &mut Io<'_>, root: Item) -> Option<Vec<Item>> {
        let mut items = vec![root];
        let mut todo = if items[0].stat.is_dir() {
            vec![0]
        } else {
            vec![]
        };
        let mut walked = BTreeSet::new();
        while let Some(at) = todo.pop() {
            let top = items[at].clone();
            if !walked.insert((top.stat.dev, top.stat.ino)) {
                io.fail(format!(
                    "cp: {}: directory causes a cycle",
                    quote(&top.shown_from)
                ));
                self.status = 1;
                continue;
            }
            let walk = walk::below(sys, &top.from, None, io.cancelled).await;
            for (rel, _, error) in &walk.unread {
                let shown = if rel.is_empty() {
                    top.shown_from.clone()
                } else {
                    joined(&top.shown_from, rel)
                };
                io.fail(format!(
                    "cp: cannot open directory {}: {error}",
                    quote(&shown)
                ));
                self.status = 1;
            }
            for found in walk.found {
                let shown_from = joined(&top.shown_from, &found.rel);
                let Some(mut stat_found) = found.stat else {
                    io.fail(format!(
                        "cp: cannot stat {}: {}",
                        quote(&shown_from),
                        Errno::EACCES.text()
                    ));
                    self.status = 1;
                    continue;
                };
                if stat_found.is_link() && self.options.follow_below {
                    match stat(sys, &found.abs).await {
                        Ok(followed) => stat_found = followed,
                        Err(error) => {
                            io.fail(format!("cp: cannot stat {}: {error}", quote(&shown_from)));
                            self.status = 1;
                            continue;
                        }
                    }
                    if stat_found.is_dir() {
                        todo.push(items.len());
                    }
                }
                items.push(Item {
                    to: joined(&top.to, &found.rel),
                    shown_to: joined(&top.shown_to, &found.rel),
                    from: found.abs,
                    shown_from,
                    stat: stat_found,
                    depth: top.depth + found.depth,
                });
            }
        }
        if let Some(item) = items
            .iter()
            .find(|item| item.stat.is_file() && item.stat.writing.is_some())
        {
            io.fail(format!(
                "cp: cannot copy {}: still uploading; copy it once it completes",
                quote(&item.shown_from)
            ));
            return None;
        }
        items.sort_by_key(|item| item.depth);
        Some(items)
    }

    /// Copy `items`, a level at a time.
    async fn copy(&mut self, sys: &impl Sys, io: &mut Io<'_>, items: Vec<Item>) {
        let mut start = 0;
        while start < items.len() {
            if (io.cancelled)() {
                self.status = 130;
                return;
            }
            let depth = items[start].depth;
            let end = items[start..]
                .iter()
                .position(|item| item.depth != depth)
                .map_or(items.len(), |n| start + n);
            let level: Vec<Item> = items[start..end]
                .iter()
                .filter(|item| {
                    !self
                        .failed
                        .iter()
                        .any(|dir| item.to.starts_with(&format!("{dir}/")))
                })
                .cloned()
                .collect();
            // Later names of a hard-linked file depend on the first successful copy.
            // Keep independent operations batched, and retry the next name if one fails.
            let mut rest = level.as_slice();
            while !rest.is_empty() {
                let mut pending = BTreeSet::new();
                let end = rest
                    .iter()
                    .position(|item| {
                        self.hard_link_key(&item.stat).is_some_and(|key| {
                            !self.seen.contains_key(&key) && !pending.insert(key)
                        })
                    })
                    .unwrap_or(rest.len());
                self.level(sys, io, &rest[..end]).await;
                rest = &rest[end..];
            }
            start = end;
        }
    }

    fn hard_link_key(&self, stat: &Stat) -> Option<(u64, u64)> {
        (self.options.links && stat.is_file() && stat.nlink > 1).then_some((stat.dev, stat.ino))
    }

    /// What is done with each item of a level, given what is at its destination.
    async fn steps(&mut self, sys: &impl Sys, io: &mut Io<'_>, level: &[Item]) -> Vec<Step> {
        let there = calls::<Stat>(
            sys,
            level
                .iter()
                .map(|item| Call::Lstat {
                    path: item.to.clone(),
                })
                .collect(),
        )
        .await;
        let mut steps = Vec::with_capacity(level.len());
        for (item, there) in level.iter().zip(there) {
            let source = &item.stat;
            let existing = match there {
                Ok(existing) => Some(existing),
                Err(error) if error.errno == Errno::ENOENT => None,
                Err(error) => {
                    self.cannot_create(io, item, &error);
                    steps.push(Step::Skip);
                    continue;
                }
            };
            let first = self
                .hard_link_key(source)
                .and_then(|key| self.seen.get(&key))
                .map(|(to, _)| to.clone());
            let Some(existing) = existing else {
                steps.push(match first {
                    Some(first) => Step::Link {
                        first,
                        replace: false,
                    },
                    None if source.is_dir() => Step::Mkdir,
                    None if source.is_link() => Step::Symlink { replace: false },
                    None => Step::File { replace: false },
                });
                continue;
            };
            let failure =
                if (existing.dev, existing.ino) == (source.dev, source.ino) && !source.is_dir() {
                    Some(format!(
                        "cp: {} and {} are the same file",
                        quote(&item.shown_from),
                        quote(&item.shown_to)
                    ))
                } else if source.is_dir() && !existing.is_dir() {
                    Some(format!(
                        "cp: cannot overwrite non-directory {} with directory {}",
                        quote(&item.shown_to),
                        quote(&item.shown_from)
                    ))
                } else if !source.is_dir() && existing.is_dir() {
                    Some(format!(
                        "cp: cannot overwrite directory {} with non-directory",
                        quote(&item.shown_to)
                    ))
                } else {
                    None
                };
            if let Some(failure) = failure {
                io.fail(failure);
                self.status = 1;
                steps.push(Step::Skip);
                continue;
            }
            if source.is_dir() {
                steps.push(Step::Merge);
                continue;
            }
            if self.options.no_clobber
                || self.options.interactive
                    && !yes(io, format!("cp: overwrite {}?", quote(&item.shown_to))).await
            {
                steps.push(Step::Skip);
                continue;
            }
            if let Some(first) = first {
                steps.push(Step::Link {
                    first,
                    replace: true,
                });
            } else if source.is_link() {
                steps.push(Step::Symlink { replace: true });
            } else {
                // A file is written through a link to one, as open(2) writes; not one leading
                // nowhere.
                if existing.is_link() {
                    match stat(sys, &item.to).await {
                        Ok(target) if (target.dev, target.ino) == (source.dev, source.ino) => {
                            io.fail(format!(
                                "cp: {} and {} are the same file",
                                quote(&item.shown_from),
                                quote(&item.shown_to)
                            ));
                        }
                        Err(_) => io.fail(format!(
                            "cp: not writing through dangling symlink {}",
                            quote(&item.shown_to)
                        )),
                        Ok(_) => {
                            steps.push(Step::File { replace: true });
                            continue;
                        }
                    }
                    self.status = 1;
                    steps.push(Step::Skip);
                    continue;
                }
                steps.push(Step::File { replace: true });
            }
        }
        steps
    }

    /// Copy generated data without reflink content into the destination, made empty already.
    /// The byte-I/O adapter handles writes beyond the inline syscall budget.
    async fn write_read(&self, sys: &impl Sys, item: &Item) -> Result<(), Error> {
        let bytes = sys.read(&item.from).await?;
        sys.write(&item.to, &bytes).await
    }

    fn cannot_create(&mut self, io: &mut Io<'_>, item: &Item, error: &Error) {
        let what = if item.stat.is_dir() {
            "directory"
        } else if item.stat.is_link() {
            "symbolic link"
        } else {
            "regular file"
        };
        io.fail(format!(
            "cp: cannot create {what} {}: {error}",
            quote(&item.shown_to)
        ));
        if item.stat.is_dir() {
            self.failed.insert(item.to.clone());
        }
        self.status = 1;
    }

    async fn level(&mut self, sys: &impl Sys, io: &mut Io<'_>, level: &[Item]) {
        let steps = self.steps(sys, io, level).await;
        // Phase 1: create dirs/symlinks and open ONLY source files (`O_RDONLY`).
        // Never open or truncate a destination before confirming its source is readable
        // (`USER2-P1-12`).
        let mut made: Vec<Call> = Vec::new();
        let mut spans = Vec::with_capacity(level.len());
        for (item, step) in level.iter().zip(&steps) {
            let begin = made.len();
            let replace = matches!(
                step,
                Step::Symlink { replace: true } | Step::Link { replace: true, .. }
            );
            if replace {
                made.push(Call::Unlink {
                    path: item.to.clone(),
                });
            }
            match step {
                Step::Mkdir => made.push(Call::Mkdir {
                    path: item.to.clone(),
                    // Writable and searchable until what it holds is in (finish_dirs).
                    mode: item.stat.perm() & 0o777 | 0o700,
                }),
                Step::Symlink { .. } => made.push(Call::Symlink {
                    target: item.stat.link.clone().unwrap_or_default(),
                    path: item.to.clone(),
                }),
                Step::File { .. } => {
                    made.push(Call::Open {
                        path: item.from.clone(),
                        flags: O_RDONLY,
                        mode: 0,
                        size: None,
                        sha256: None,
                        version: None,
                    });
                }
                _ => {}
            }
            spans.push((begin, made.len()));
        }
        let results = calls::<Value>(sys, made).await;
        // What was copied, said in order once the level is done (-v).
        let mut copied = vec![false; level.len()];
        // Readable source descriptors ready for Phase 2 destination open.
        let mut src_opened: Vec<(usize, u32, bool)> = Vec::new();
        for (index, (item, step)) in level.iter().zip(&steps).enumerate() {
            let (begin, end) = spans[index];
            let mut results = results[begin..end].iter().cloned();
            let replace = matches!(
                step,
                Step::Symlink { replace: true } | Step::Link { replace: true, .. }
            );
            if replace && let Some(Err(error)) = results.next() {
                io.fail(format!(
                    "cp: cannot remove {}: {error}",
                    quote(&item.shown_to)
                ));
                self.status = 1;
                continue;
            }
            match step {
                Step::Mkdir => match results.next().unwrap_or(Err(Errno::EIO.into())) {
                    Ok(_) => {
                        copied[index] = true;
                        self.dirs.push((item.clone(), true));
                    }
                    Err(error) => self.cannot_create(io, item, &error),
                },
                Step::Merge => {
                    copied[index] = true;
                    self.dirs.push((item.clone(), false));
                }
                Step::Symlink { .. } => match results.next().unwrap_or(Err(Errno::EIO.into())) {
                    Ok(_) => copied[index] = true,
                    Err(error) => self.cannot_create(io, item, &error),
                },
                Step::File { replace } => {
                    match value::<Opened>(results.next().unwrap_or(Err(Errno::EIO.into()))) {
                        Ok(reading) => src_opened.push((index, reading.fd, *replace)),
                        Err(error) => {
                            io.fail(format!(
                                "cp: cannot open {} for reading: {error}",
                                quote(&item.shown_from)
                            ));
                            self.status = 1;
                        }
                    }
                }
                Step::Skip | Step::Link { .. } => {}
            }
        }
        // Phase 2: open destinations ONLY for items whose source opened cleanly.
        let mut fds: Vec<Option<(u32, u32, bool)>> = vec![None; level.len()];
        let mut closing: Vec<Call> = Vec::new();
        let mut again: Vec<(usize, u32)> = Vec::new();
        if !src_opened.is_empty() {
            let dst_opens: Vec<Call> = src_opened
                .iter()
                .map(|&(index, _, replace)| open_writing(&level[index], replace))
                .collect();
            let dst_results = calls::<Value>(sys, dst_opens).await;
            for (&(index, src_fd, replace), res) in src_opened.iter().zip(dst_results) {
                let item = &level[index];
                match value::<Opened>(res) {
                    Ok(writing) => {
                        fds[index] = Some((src_fd, writing.fd, writing.created));
                    }
                    Err(error) => {
                        // -f: a file that cannot be written is removed, and made anew while
                        // keeping the already-opened source descriptor pinned.
                        if replace
                            && self.options.force
                            && matches!(error.errno, Errno::EACCES | Errno::EPERM)
                        {
                            again.push((index, src_fd));
                        } else {
                            closing.push(Call::Close { fd: src_fd.into() });
                            self.cannot_create(io, item, &error);
                        }
                    }
                }
            }
        }
        if !closing.is_empty() {
            calls::<Value>(sys, std::mem::take(&mut closing)).await;
        }
        if !again.is_empty() {
            // Unlink read-only targets first, then open fresh destinations only for targets
            // whose unlink succeeded, reusing the pinned `src_fd` without reopening source.
            let unlinks: Vec<Call> = again
                .iter()
                .map(|&(index, _)| Call::Unlink {
                    path: level[index].to.clone(),
                })
                .collect();
            let unlink_results = calls::<Value>(sys, unlinks).await;
            let mut unlinked: Vec<(usize, u32)> = Vec::new();
            for (&(index, src_fd), removed) in again.iter().zip(unlink_results) {
                let item = &level[index];
                match removed {
                    Ok(_) => unlinked.push((index, src_fd)),
                    Err(error) => {
                        io.fail(format!(
                            "cp: cannot remove {}: {error}",
                            quote(&item.shown_to)
                        ));
                        self.status = 1;
                        closing.push(Call::Close { fd: src_fd.into() });
                    }
                }
            }
            if !unlinked.is_empty() {
                let reopen_dst: Vec<Call> = unlinked
                    .iter()
                    .map(|&(index, _)| open_writing(&level[index], false))
                    .collect();
                let reopen_results = calls::<Value>(sys, reopen_dst).await;
                for (&(index, src_fd), res) in unlinked.iter().zip(reopen_results) {
                    let item = &level[index];
                    match value::<Opened>(res) {
                        Ok(writing) => {
                            fds[index] = Some((src_fd, writing.fd, writing.created));
                        }
                        Err(error) => {
                            self.cannot_create(io, item, &error);
                            closing.push(Call::Close { fd: src_fd.into() });
                        }
                    }
                }
            }
            if !closing.is_empty() {
                calls::<Value>(sys, std::mem::take(&mut closing)).await;
            }
        }
        // Each file takes its source's content, and is closed, complete.
        let cloned: Vec<usize> = (0..level.len()).filter(|i| fds[*i].is_some()).collect();
        let mut clones = Vec::new();
        for &index in &cloned {
            let (reading, writing, _) = fds[index].expect("opened");
            clones.extend([
                Call::Ioctl {
                    fd: writing.into(),
                    request: FICLONE,
                    arg: reading.into(),
                },
                Call::Close { fd: writing.into() },
                Call::Close { fd: reading.into() },
            ]);
        }
        let mut results = calls::<Value>(sys, clones).await.into_iter();
        let mut cleanup = Vec::new();
        // What has no content to share (the kernel makes it as it is read: /etc/passwd, /proc,
        // a device's state) is read, and written, as cp --reflink=auto does.
        let mut read = Vec::new();
        let mut recreate = Vec::new();
        for &index in &cloned {
            let item = &level[index];
            let (_, _, created) = fds[index].expect("opened");
            let clone = results.next().unwrap_or(Err(Errno::EIO.into()));
            let closed = results.next().unwrap_or(Err(Errno::EIO.into()));
            results.next();
            match (clone, closed) {
                (Ok(_), Ok(_)) => copied[index] = true,
                (Err(error), Ok(_)) if matches!(error.errno, Errno::EOPNOTSUPP | Errno::EXDEV) => {
                    read.push(index);
                }
                (Err(error), Err(_)) if matches!(error.errno, Errno::EOPNOTSUPP | Errno::EXDEV) => {
                    // Closing a 0-byte fd opened with `expected_size > 0` rolls back the
                    // freshly created destination; recreate it before falling back to byte copy.
                    recreate.push(index);
                    read.push(index);
                }
                (Err(error), _) => {
                    io.fail(format!(
                        "cp: failed to clone {} from {}: {error}",
                        quote(&item.shown_to),
                        quote(&item.shown_from)
                    ));
                    self.status = 1;
                    if created {
                        cleanup.push(Call::Unlink {
                            path: item.to.clone(),
                        });
                    }
                }
                (Ok(_), Err(error)) => {
                    io.fail(format!(
                        "cp: failed to close {}: {error}",
                        quote(&item.shown_to)
                    ));
                    self.status = 1;
                }
            }
        }
        // Chunk recreations strictly within `BATCH_MAX` so every `FdRef::Ref` index stays
        // batch-local and every open/close error is checked (`USER2-P2-13`).
        let mut recreate_failed = BTreeSet::new();
        if !recreate.is_empty() {
            let per_batch = (abi::BATCH_MAX / 2).max(1);
            for chunk in recreate.chunks(per_batch) {
                let mut make_empty = Vec::with_capacity(chunk.len() * 2);
                for &index in chunk {
                    let item = &level[index];
                    let open_idx = make_empty.len();
                    make_empty.push(Call::Open {
                        path: item.to.clone(),
                        flags: O_WRONLY | O_CREAT | O_TRUNC,
                        mode: item.stat.perm() & 0o777,
                        size: None,
                        sha256: None,
                        version: None,
                    });
                    make_empty.push(Call::Close {
                        fd: abi::FdRef::Ref { call: open_idx },
                    });
                }
                let mut res = sys.batch(make_empty).await.into_iter();
                for &index in chunk {
                    let item = &level[index];
                    let opened = res.next().unwrap_or(Err(Errno::EIO.into()));
                    let closed = res.next().unwrap_or(Err(Errno::EIO.into()));
                    if let Err(error) = opened {
                        self.cannot_create(io, item, &error);
                        recreate_failed.insert(index);
                    } else if let Err(error) = closed {
                        io.fail(format!(
                            "cp: failed to close {}: {error}",
                            quote(&item.shown_to)
                        ));
                        self.status = 1;
                        recreate_failed.insert(index);
                    }
                }
            }
        }
        for index in read {
            if recreate_failed.contains(&index) {
                continue;
            }
            let item = &level[index];
            match self.write_read(sys, item).await {
                Ok(()) => copied[index] = true,
                Err(error) => {
                    io.fail(format!(
                        "cp: cannot copy {} to {}: {error}",
                        quote(&item.shown_from),
                        quote(&item.shown_to)
                    ));
                    self.status = 1;
                }
            }
        }
        // Other names of files copied, once those are whole.
        for ((item, step), &success) in level.iter().zip(&steps).zip(&copied) {
            if success
                && matches!(step, Step::File { .. })
                && let Some(key) = self.hard_link_key(&item.stat)
            {
                self.seen
                    .insert(key, (item.to.clone(), item.shown_to.clone()));
            }
            if let Step::Link { first, .. } = step {
                cleanup.push(Call::Link {
                    from: first.clone(),
                    to: item.to.clone(),
                    // The first file may have been written through a destination symlink.
                    follow: true,
                });
            }
        }
        let links: Vec<usize> = (0..level.len())
            .filter(|i| matches!(steps[*i], Step::Link { .. }))
            .collect();
        let results = calls::<Value>(sys, cleanup).await;
        for (&index, result) in links
            .iter()
            .zip(results.iter().rev().take(links.len()).rev())
        {
            let item = &level[index];
            match result {
                Ok(_) => copied[index] = true,
                Err(error) => {
                    let first = self
                        .seen
                        .get(&(item.stat.dev, item.stat.ino))
                        .map(|(_, shown)| shown.clone())
                        .unwrap_or_default();
                    io.fail(format!(
                        "cp: cannot create hard link {} to {}: {error}",
                        quote(&item.shown_to),
                        quote(&first)
                    ));
                    self.status = 1;
                }
            }
        }
        if self.options.verbose {
            for (item, _) in level.iter().zip(&copied).filter(|(_, copied)| **copied) {
                io.say(format!(
                    "{} -> {}",
                    quote(&item.shown_from),
                    quote(&item.shown_to)
                ));
            }
        }
        if self.options.preserve {
            let kept: Vec<Item> = level
                .iter()
                .zip(&steps)
                .zip(0..)
                .filter(|((item, step), index)| {
                    !item.stat.is_dir()
                        && !item.stat.is_link()
                        && matches!(step, Step::File { .. })
                        && copied[*index]
                })
                .map(|((item, _), _)| item.clone())
                .collect();
            self.keep(sys, &kept).await;
        }
    }

    /// Give `items` their sources' owner and group, as far as the copier may, then their mode,
    /// without setuid or setgid if they could not keep both, their ACLs (with -a, their other
    /// extended attributes too), and their times. What cannot be kept is left, as GNU's cp -p
    /// leaves it.
    async fn keep(&mut self, sys: &impl Sys, items: &[Item]) {
        if items.is_empty() {
            return;
        }
        let mut owners = Vec::new();
        for item in items {
            owners.push(Call::Chown {
                path: item.to.clone(),
                uid: Some(item.stat.uid),
                gid: Some(item.stat.gid),
                nofollow: true,
            });
            owners.push(Call::Chown {
                path: item.to.clone(),
                uid: None,
                gid: Some(item.stat.gid),
                nofollow: true,
            });
        }
        let owned = calls::<Value>(sys, owners).await;
        let mut later = Vec::new();
        for (index, item) in items.iter().enumerate() {
            let mut mode = item.stat.perm();
            if owned[index * 2].is_err() {
                mode &= !0o6000;
            }
            later.push(Call::Chmod {
                path: item.to.clone(),
                mode,
            });
        }
        // The ACLs, and with -a every other attribute, as the sources have them.
        let names = calls::<Vec<String>>(
            sys,
            items
                .iter()
                .map(|item| Call::Listxattr {
                    path: item.from.clone(),
                    nofollow: true,
                })
                .collect(),
        )
        .await;
        let mut wanted = Vec::new();
        for (item, names) in items.iter().zip(names) {
            for name in names.unwrap_or_default() {
                let acl = name == ACL_ACCESS || name == ACL_DEFAULT && item.stat.is_dir();
                if acl || self.options.xattrs && !name.starts_with("system.") {
                    wanted.push((item, name));
                }
            }
        }
        let values = calls::<abi::Bytes>(
            sys,
            wanted
                .iter()
                .map(|(item, name)| Call::Getxattr {
                    path: item.from.clone(),
                    name: name.clone(),
                    nofollow: true,
                })
                .collect(),
        )
        .await;
        for ((item, name), value) in wanted.into_iter().zip(values) {
            if let Ok(value) = value {
                later.push(Call::Setxattr {
                    path: item.to.clone(),
                    name,
                    value,
                    flags: 0,
                    nofollow: true,
                });
            }
        }
        // And their times, last, as nothing after it changes them.
        for item in items {
            later.push(Call::Utimens {
                path: item.to.clone(),
                atime: abi::Time::At {
                    sec: item.stat.atime,
                    nsec: item.stat.atime_nsec,
                },
                mtime: abi::Time::At {
                    sec: item.stat.mtime,
                    nsec: item.stat.mtime_nsec,
                },
                nofollow: true,
            });
        }
        calls::<Value>(sys, later).await;
    }

    /// Directories made or merged into, deepest first: those made take the mode they should
    /// have, without the writing their copying needed; with -p, they keep their sources'.
    async fn finish_dirs(&mut self, sys: &impl Sys, _io: &mut Io<'_>) {
        let mut dirs = std::mem::take(&mut self.dirs);
        dirs.sort_by_key(|(item, _)| std::cmp::Reverse(item.to.matches('/').count()));
        if self.options.preserve {
            let items: Vec<Item> = dirs.into_iter().map(|(item, _)| item).collect();
            self.keep(sys, &items).await;
            return;
        }
        let narrowed: Vec<&Item> = dirs
            .iter()
            .filter(|(item, made)| *made && item.stat.perm() & 0o700 != 0o700)
            .map(|(item, _)| item)
            .collect();
        if narrowed.is_empty() {
            return;
        }
        let now = calls::<Stat>(
            sys,
            narrowed
                .iter()
                .map(|item| Call::Lstat {
                    path: item.to.clone(),
                })
                .collect(),
        )
        .await;
        let mut modes = Vec::new();
        for (item, now) in narrowed.iter().zip(now) {
            if let Ok(now) = now {
                // What mkdir gave, less the umask, without what the source does not have.
                modes.push(Call::Chmod {
                    path: item.to.clone(),
                    mode: now.perm() & (item.stat.perm() | !0o777),
                });
            }
        }
        calls::<Value>(sys, modes).await;
    }
}

/// open(2) of where `item` goes, for writing: a new file, or the one there replaced, written
/// through a link to it. The mode is the source's, less the umask, as the kernel takes it.
fn open_writing(item: &Item, replace: bool) -> Call {
    Call::Open {
        path: item.to.clone(),
        flags: O_WRONLY | if replace { O_TRUNC } else { O_CREAT | O_EXCL },
        mode: item.stat.perm() & 0o777,
        size: Some(item.stat.size),
        sha256: None,
        version: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::future::Future;
    use std::task::{Context, Poll, Waker};

    #[derive(Default)]
    struct CopyFs {
        calls: RefCell<Vec<Call>>,
    }

    fn file(dev: u64) -> Stat {
        Stat {
            dev,
            ino: 7,
            nlink: 2,
            mode: abi::S_IFREG | 0o644,
            ..Stat::default()
        }
    }

    impl Sys for CopyFs {
        async fn batch(&self, calls: Vec<Call>) -> Vec<Result<Value, Error>> {
            let results = calls
                .iter()
                .map(|call| {
                    Ok(match call {
                        Call::Lstat { path } if path == "/to/existing" => {
                            serde_json::json!(file(99))
                        }
                        Call::Lstat { path } if path == "/to/back-to-source" => {
                            serde_json::json!(Stat {
                                dev: 1,
                                ino: 600,
                                mode: abi::S_IFLNK | 0o777,
                                ..Default::default()
                            })
                        }
                        Call::Stat { path } if path == "/to/back-to-source" => {
                            serde_json::json!(file(1))
                        }
                        Call::Lstat { .. } => return Err(Errno::ENOENT.into()),
                        Call::Open { path, .. } => serde_json::json!(Opened {
                            fd: if path == "/to/fail" { 9 } else { 8 },
                            created: path.starts_with("/to/"),
                            ..Default::default()
                        }),
                        Call::Ioctl {
                            fd,
                            request: FICLONE,
                            ..
                        } if fd.number() == 9 => return Err(Errno::EIO.into()),
                        Call::Ioctl {
                            request: FICLONE, ..
                        }
                        | Call::Close { .. }
                        | Call::Unlink { .. }
                        | Call::Link { .. } => Value::Null,
                        Call::Getdents { path, .. } if path == "/from/root" => {
                            serde_json::json!([abi::Dirent {
                                name: "mounted".into(),
                                stat: Some(Stat {
                                    mode: abi::S_IFLNK | 0o777,
                                    ..Stat::default()
                                })
                            }])
                        }
                        Call::Stat { path } if path == "/from/root/mounted" => {
                            serde_json::json!(Stat {
                                mode: abi::S_IFDIR,
                                ..file(2)
                            })
                        }
                        Call::Getdents { path, .. } if path == "/from/root/mounted" => {
                            serde_json::json!([abi::Dirent {
                                name: "child".into(),
                                stat: Some(file(2))
                            }])
                        }
                        other => panic!("unexpected copy call {other:?}"),
                    })
                })
                .collect();
            self.calls.borrow_mut().extend(calls);
            results
        }
        async fn read(&self, _: &str) -> Result<Vec<u8>, Error> {
            unreachable!("these files support FICLONE")
        }
    }

    fn ready<F: Future>(future: F) -> F::Output {
        let Poll::Ready(value) = std::pin::pin!(future)
            .as_mut()
            .poll(&mut Context::from_waker(Waker::noop()))
        else {
            panic!("in-memory filesystem unexpectedly blocked")
        };
        value
    }

    fn copier() -> Copier {
        Copier {
            options: Options {
                links: true,
                follow_below: true,
                ..Default::default()
            },
            seen: BTreeMap::new(),
            dirs: vec![],
            failed: BTreeSet::new(),
            status: 0,
        }
    }

    fn io() -> Io<'static> {
        Io {
            args: vec![],
            cwd: "/".into(),
            home: "/".into(),
            now: 0,
            stdin: None,
            out: String::new(),
            err: vec![],
            found: vec![],
            cancelled: &|| false,
            ask: &|_| Box::pin(async { None }),
        }
    }

    fn item(name: &str, dev: u64) -> Item {
        Item {
            from: format!("/from/{name}"),
            to: format!("/to/{name}"),
            stat: file(dev),
            shown_from: name.into(),
            shown_to: name.into(),
            depth: 0,
        }
    }

    #[test]
    fn equal_inodes_on_distinct_devices_are_copied_and_walked() {
        let fs = CopyFs::default();
        let mut copier = copier();
        let mut io = io();
        ready(copier.copy(&fs, &mut io, vec![item("existing", 1), item("other", 2)]));
        let calls = fs.calls.borrow();
        assert_eq!(copier.status, 0, "{:?}", io.err);
        assert_eq!(
            calls
                .iter()
                .filter(|c| matches!(
                    c,
                    Call::Ioctl {
                        request: FICLONE,
                        ..
                    }
                ))
                .count(),
            2
        );
        assert!(!calls.iter().any(|c| matches!(c, Call::Link { .. })));
        drop(calls);
        let mut root = item("root", 1);
        root.stat.mode = abi::S_IFDIR;
        let walked = ready(copier.gather(&fs, &mut io, root)).unwrap();
        assert!(walked.iter().any(|i| i.from == "/from/root/mounted/child"));
        assert_eq!(copier.status, 0, "{:?}", io.err);
    }

    #[test]
    fn same_file_through_a_destination_symlink_is_never_opened_for_writing() {
        let fs = CopyFs::default();
        let mut copier = copier();
        ready(copier.copy(&fs, &mut io(), vec![item("back-to-source", 1)]));
        assert_eq!(copier.status, 1);
        assert!(copier.seen.is_empty());
        assert!(
            !fs.calls
                .borrow()
                .iter()
                .any(|c| matches!(c, Call::Open { .. }))
        );
    }

    #[test]
    fn skipped_and_failed_destinations_never_become_hard_link_sources() {
        let fs = CopyFs::default();
        let mut copier = copier();
        copier.options.no_clobber = true;
        let items = ["existing", "fail", "good", "alias"]
            .map(|n| item(n, 1))
            .to_vec();
        ready(copier.copy(&fs, &mut io(), items));
        assert_eq!(copier.status, 1);
        assert_eq!(copier.seen[&(1, 7)].0, "/to/good");
        let calls = fs.calls.borrow();
        let links: Vec<_> = calls
            .iter()
            .filter_map(|c| match c {
                Call::Link { from, to, .. } => Some((from.as_str(), to.as_str())),
                _ => None,
            })
            .collect();
        assert_eq!(links, [("/to/good", "/to/alias")]);
    }

    #[test]
    fn unreadable_source_never_opens_or_truncates_existing_destination() {
        struct UnreadableSourceFs {
            calls: RefCell<Vec<Call>>,
        }
        impl Sys for UnreadableSourceFs {
            async fn batch(&self, calls: Vec<Call>) -> Vec<Result<Value, Error>> {
                let results = calls
                    .iter()
                    .map(|call| match call {
                        Call::Lstat { path } if path == "/to/existing" => {
                            Ok(serde_json::json!(file(99)))
                        }
                        Call::Open { path, .. } if path == "/from/existing" => {
                            Err(Errno::EACCES.into())
                        }
                        other => panic!("unexpected call after unreadable source: {other:?}"),
                    })
                    .collect();
                self.calls.borrow_mut().extend(calls);
                results
            }
            async fn read(&self, _: &str) -> Result<Vec<u8>, Error> {
                unreachable!()
            }
        }
        let fs = UnreadableSourceFs {
            calls: RefCell::new(Vec::new()),
        };
        let mut copier = copier();
        let mut io = io();
        ready(copier.copy(&fs, &mut io, vec![item("existing", 1)]));
        assert_eq!(copier.status, 1);
        assert!(
            !fs.calls
                .borrow()
                .iter()
                .any(|c| matches!(c, Call::Open { path, .. } if path == "/to/existing")),
            "existing destination must never be opened or truncated when source open fails"
        );
    }

    #[test]
    fn recreate_fallback_past_batch_max_rebases_fd_refs_and_checks_errors() {
        struct FallbackFs {
            recreate_batches: RefCell<Vec<Vec<Call>>>,
            written: RefCell<Vec<String>>,
            next_fd: RefCell<u32>,
        }
        impl Sys for FallbackFs {
            async fn batch(&self, calls: Vec<Call>) -> Vec<Result<Value, Error>> {
                assert!(
                    calls.len() <= abi::BATCH_MAX,
                    "batch length {} exceeded BATCH_MAX {}",
                    calls.len(),
                    abi::BATCH_MAX
                );
                let is_recreate = calls
                    .iter()
                    .any(|c| matches!(c, Call::Close { fd: abi::FdRef::Ref { .. } }));
                if is_recreate {
                    self.recreate_batches.borrow_mut().push(calls.clone());
                }
                let mut out: Vec<Result<Value, Error>> = Vec::with_capacity(calls.len());
                for (i, call) in calls.iter().enumerate() {
                    let res = match call {
                        Call::Lstat { .. } => Err(Errno::ENOENT.into()),
                        Call::Open { path, .. } => {
                            if is_recreate && path == "/to/f5" {
                                Err(Errno::ENOSPC.into())
                            } else {
                                let mut fd = self.next_fd.borrow_mut();
                                let cur = *fd;
                                *fd += 1;
                                Ok(serde_json::json!(Opened {
                                    fd: cur,
                                    created: path.starts_with("/to/"),
                                    ..Default::default()
                                }))
                            }
                        }
                        Call::Ioctl {
                            request: FICLONE, ..
                        } => Err(Errno::EXDEV.into()),
                        Call::Close {
                            fd: abi::FdRef::Ref { call: ref_idx },
                        } => {
                            assert!(
                                *ref_idx < i && *ref_idx < calls.len(),
                                "FdRef::Ref {{ call: {ref_idx} }} out of batch bounds (pos={i}, len={})",
                                calls.len()
                            );
                            if out[*ref_idx].is_err() {
                                Err(Errno::EBADF.into())
                            } else {
                                Ok(Value::Null)
                            }
                        }
                        Call::Close { .. } => {
                            // Simulate rollback on 0-byte close after failed FICLONE (triggers recreate).
                            if i > 0
                                && matches!(
                                    calls.get(i - 1),
                                    Some(Call::Ioctl {
                                        request: FICLONE, ..
                                    })
                                )
                            {
                                Err(Errno::EIO.into())
                            } else {
                                Ok(Value::Null)
                            }
                        }
                        other => panic!("unexpected call {other:?}"),
                    };
                    out.push(res);
                }
                out
            }
            async fn read(&self, _: &str) -> Result<Vec<u8>, Error> {
                Ok(b"payload".to_vec())
            }
            async fn write(&self, path: &str, _: &[u8]) -> Result<(), Error> {
                self.written.borrow_mut().push(path.to_string());
                Ok(())
            }
        }
        let count = (abi::BATCH_MAX / 2) + 10;
        let items: Vec<Item> = (0..count)
            .map(|n| {
                let mut it = item(&format!("f{n}"), 1);
                it.stat.ino = 100 + n as u64;
                it.stat.nlink = 1;
                it
            })
            .collect();
        let fs = FallbackFs {
            recreate_batches: RefCell::new(Vec::new()),
            written: RefCell::new(Vec::new()),
            next_fd: RefCell::new(10),
        };
        let mut copier = copier();
        let mut io = io();
        ready(copier.copy(&fs, &mut io, items));
        // Must have split recreate across at least 2 batches, checking errors on `/to/f5`.
        assert!(fs.recreate_batches.borrow().len() >= 2);
        assert_eq!(copier.status, 1);
        assert!(
            !fs.written.borrow().iter().any(|p| p == "/to/f5"),
            "failed recreate must not proceed to write_read"
        );
        assert_eq!(fs.written.borrow().len(), count - 1);
    }
}
