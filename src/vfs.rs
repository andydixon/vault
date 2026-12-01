// SPDX-License-Identifier: GPL-3.0-or-later

//! The platform-independent filesystem a mount serves, over the existing
//! (frozen) store format. Native adapters (`mount.rs` for FUSE) translate
//! requests into calls here and [`E`] into their own error codes.
//!
//! **Namespace.** The format has no directory records: folders are the
//! prefixes of file names. The tree is built once from the authenticated
//! catalogue and then kept in memory. A name that is both a file and a
//! folder (`a` and `a/b`) cannot be shown both ways; the folder wins and the
//! file is counted in [`Vfs::hidden`] (never renamed or deleted; `vault get`
//! still reaches it). A folder created in the mount lasts only for the
//! session until a file is stored in it. Inode numbers last for the session.
//!
//! **Reads** decrypt and authenticate only the objects a range touches,
//! through a small LRU of decrypted objects (zeroed on eviction). That is
//! object-level integrity: each byte is proven to belong to this file at
//! this offset, but the rest of the file is not checked, unlike `vault get`.
//!
//! **Writes are copy-on-write.** The first change to a file starts a
//! [`Draft`] under a fresh object seed. Changed objects are kept in memory
//! (at most [`DIRTY_OBJECTS`] per file) and then encrypted to the store as
//! objects of the draft's seed, which no record names yet: nothing is ever
//! written in plaintext, and files larger than memory work. A commit (on
//! close, flush or fsync) writes every object of the new version, re-
//! encrypting the ones that did not change, checks the session, then
//! publishes the new record before removing the old one; the old version's
//! objects are deleted last, and only if no other record (a `cp` copy) or
//! open handle still uses them. Committed objects are never modified, so a
//! crash or failure at any point leaves the previous version intact. Objects
//! of an interrupted draft stay behind unreferenced, as after an interrupted
//! `vault add`; nothing deletes unreferenced objects automatically.

use crate::error::{Error, Kind as ErrKind, Result};
use crate::secret::SecretVec;
use crate::store::{CHUNK_DATA, Catalogue, FILE_LIMIT, ID_SIZE, Id, NAME_LIMIT, ObjectSeed, Record, Store, VaultName, object_count};
use crate::util::Instant;
use std::collections::{BTreeMap, HashMap, VecDeque};

/// Inode numbers are indexes into the node table plus one; 1 is the root.
pub const ROOT: u64 = 1;
/// Changed objects kept in memory per file before they are encrypted out.
pub const DIRTY_OBJECTS: usize = 2;

/// Filesystem errors, for the adapters to map to native codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum E {
    NotFound,
    Exists,
    NotDir,
    IsDir,
    NotEmpty,
    Invalid,
    NameTooLong,
    ReadOnly,
    NoSpace,
    TooBig,
    Io,
}

fn io(e: Error) -> E {
    if e.kind == ErrKind::NoSpace { E::NoSpace } else { E::Io }
}

pub type R<T> = std::result::Result<T, E>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Attr {
    pub dir: bool,
    pub size: u64,
    pub mode: u32,
    pub mtime: std::time::SystemTime,
}

struct Node {
    parent: u64,
    name: String,
    kind: Kind,
}

enum Kind {
    Dir(BTreeMap<String, u64>),
    File(File),
}

#[derive(Default)]
struct File {
    open: u32,
    draft: Option<Draft>,
    /// Records this file no longer goes by whose objects an open handle
    /// may still read; reclaimed on the last close.
    orphans: Vec<Record>,
    /// Deleted while open: reads go on (from `orphans`), nothing commits.
    unlinked: bool,
}

/// An uncommitted new version of one file. See the module documentation.
pub struct Draft {
    seed: ObjectSeed,
    size: u64,
    mode: u32,
    mtime: Instant,
    /// The committed version this one started from: its seed and size.
    base: Option<(ObjectSeed, u64)>,
    /// Bytes of the base at or past this offset read as zero (truncation).
    base_limit: u64,
    /// Objects already encrypted under `seed`: their data length on disk,
    /// and how much of it is still valid (the rest reads as zero).
    staged: BTreeMap<u64, (u64, u64)>,
    /// Changed objects in memory: data only, zero beyond their length.
    dirty: BTreeMap<u64, SecretVec>,
    order: VecDeque<u64>,
}

/// Data bytes object `i` holds in a file of `size` bytes.
fn part(size: u64, i: u64) -> u64 {
    size.saturating_sub(i * CHUNK_DATA).min(CHUNK_DATA)
}

fn new_buf() -> SecretVec {
    SecretVec::with_capacity(CHUNK_DATA as usize)
}

pub struct Vfs {
    store: Store,
    cat: Catalogue,
    nodes: Vec<Option<Node>>,
    cache: VecDeque<(Id, SecretVec)>,
    cache_cap: usize,
    handles: HashMap<u64, u64>,
    next_fh: u64,
    writable: bool,
    /// Files not shown because a folder has the same name.
    pub hidden: usize,
}

impl Vfs {
    pub fn new(store: Store, cat: Catalogue, cache_cap: usize, writable: bool) -> Vfs {
        let mut v = Vfs {
            store,
            cat: Catalogue::default(),
            nodes: vec![Some(Node {
                parent: ROOT,
                name: String::new(),
                kind: Kind::Dir(BTreeMap::new()),
            })],
            cache: VecDeque::new(),
            cache_cap,
            handles: HashMap::new(),
            next_fh: 1,
            writable,
            hidden: 0,
        };
        let names: Vec<String> = cat.names().map(str::to_string).collect();
        v.cat = cat;
        for name in names {
            let mut dir = ROOT;
            let parts: Vec<&str> = name.split('/').collect();
            for (k, part) in parts.iter().enumerate() {
                let last = k + 1 == parts.len();
                match (v.lookup(dir, part).ok(), last) {
                    (Some(ino), false) if v.is_dir(ino) => dir = ino,
                    (Some(ino), false) => {
                        // A file where a folder is needed: the folder wins.
                        v.hidden += 1;
                        v.node_mut(ino).expect("live").kind = Kind::Dir(BTreeMap::new());
                        dir = ino;
                    }
                    (Some(_), true) => {
                        v.hidden += 1;
                    }
                    (None, false) => dir = v.add(dir, part, Kind::Dir(BTreeMap::new())),
                    (None, true) => {
                        v.add(dir, part, Kind::File(File::default()));
                    }
                }
            }
        }
        v
    }

    fn add(&mut self, dir: u64, name: &str, kind: Kind) -> u64 {
        self.nodes.push(Some(Node {
            parent: dir,
            name: name.to_string(),
            kind,
        }));
        let ino = self.nodes.len() as u64;
        if let Some(Kind::Dir(c)) = self.node_mut(dir).map(|n| &mut n.kind) {
            c.insert(name.to_string(), ino);
        }
        ino
    }

    fn node(&self, ino: u64) -> Option<&Node> {
        self.nodes.get(ino.checked_sub(1)? as usize)?.as_ref()
    }

    fn node_mut(&mut self, ino: u64) -> Option<&mut Node> {
        self.nodes.get_mut(ino.checked_sub(1)? as usize)?.as_mut()
    }

    fn file_mut(&mut self, ino: u64) -> R<&mut File> {
        match self.node_mut(ino).map(|n| &mut n.kind) {
            Some(Kind::File(f)) => Ok(f),
            Some(Kind::Dir(_)) => Err(E::IsDir),
            None => Err(E::NotFound),
        }
    }

    fn file(&self, ino: u64) -> R<&File> {
        match self.node(ino).map(|n| &n.kind) {
            Some(Kind::File(f)) => Ok(f),
            Some(Kind::Dir(_)) => Err(E::IsDir),
            None => Err(E::NotFound),
        }
    }

    fn is_dir(&self, ino: u64) -> bool {
        matches!(self.node(ino).map(|n| &n.kind), Some(Kind::Dir(_)))
    }

    fn children(&self, ino: u64) -> R<&BTreeMap<String, u64>> {
        match self.node(ino).map(|n| &n.kind) {
            Some(Kind::Dir(c)) => Ok(c),
            Some(Kind::File(_)) => Err(E::NotDir),
            None => Err(E::NotFound),
        }
    }

    /// The vault name of `ino`.
    fn path(&self, mut ino: u64) -> String {
        let mut parts = Vec::new();
        while ino != ROOT {
            let Some(n) = self.node(ino) else { break };
            parts.push(n.name.as_str());
            ino = n.parent;
        }
        parts.reverse();
        parts.join("/")
    }

    /// The validated vault name of `name` inside `dir`.
    fn child_name(&self, dir: u64, name: &str) -> R<VaultName> {
        if name.is_empty() || name == "." || name == ".." || name.contains('/') {
            return Err(E::Invalid);
        }
        let p = self.path(dir);
        let full = if p.is_empty() { name.to_string() } else { format!("{p}/{name}") };
        if full.len() > NAME_LIMIT {
            return Err(E::NameTooLong);
        }
        VaultName::new(&full).ok_or(E::Invalid)
    }

    /// The committed record a file reads from, if any.
    fn record(&self, ino: u64) -> Option<&Record> {
        let f = self.file(ino).ok()?;
        if f.unlinked {
            f.orphans.first()
        } else {
            self.cat.current(&self.path(ino))
        }
    }

    pub fn lookup(&self, dir: u64, name: &str) -> R<u64> {
        self.children(dir)?.get(name).copied().ok_or(E::NotFound)
    }

    pub fn attr(&self, ino: u64) -> R<Attr> {
        let n = self.node(ino).ok_or(E::NotFound)?;
        let ro = if self.writable { 0o777 } else { 0o555 };
        Ok(match &n.kind {
            Kind::Dir(_) => Attr {
                dir: true,
                size: 0,
                mode: 0o755 & ro,
                mtime: std::time::UNIX_EPOCH,
            },
            Kind::File(f) => match (&f.draft, self.record(ino)) {
                (Some(d), _) => Attr {
                    dir: false,
                    size: d.size,
                    mode: d.mode & ro,
                    mtime: d.mtime.to_system(),
                },
                (None, Some(r)) => Attr {
                    dir: false,
                    size: r.size,
                    mode: r.mode & ro,
                    mtime: r.modified.to_system(),
                },
                (None, None) => Attr {
                    dir: false,
                    size: 0,
                    mode: 0o600 & ro,
                    mtime: std::time::UNIX_EPOCH,
                },
            },
        })
    }

    /// Entries of a directory, `.` and `..` first, as (inode, name, is_dir).
    pub fn entries(&self, dir: u64) -> R<Vec<(u64, String, bool)>> {
        let c = self.children(dir)?;
        let parent = self.node(dir).map_or(ROOT, |n| n.parent);
        let mut v = vec![(dir, ".".to_string(), true), (parent, "..".to_string(), true)];
        v.extend(c.iter().map(|(n, &i)| (i, n.clone(), self.is_dir(i))));
        Ok(v)
    }

    pub fn file_count(&self) -> u64 {
        self.cat.len() as u64
    }

    /// Opens a file; returns a handle. `truncate` empties it first.
    pub fn open(&mut self, ino: u64, write: bool, truncate: bool) -> R<u64> {
        if (write || truncate) && !self.writable {
            return Err(E::ReadOnly);
        }
        self.file(ino)?;
        if truncate {
            self.set_size(ino, 0)?;
        }
        self.file_mut(ino)?.open += 1;
        let fh = self.next_fh;
        self.next_fh += 1;
        self.handles.insert(fh, ino);
        Ok(fh)
    }

    /// Creates and opens a new, empty file.
    pub fn create(&mut self, dir: u64, name: &str, mode: u32) -> R<(u64, u64)> {
        if !self.writable {
            return Err(E::ReadOnly);
        }
        let full = self.child_name(dir, name)?;
        // Also a file hidden by a folder: never replaced unseen.
        if self.lookup(dir, name).is_ok() || self.cat.current(full.as_str()).is_some() {
            return Err(E::Exists);
        }
        let draft = Draft {
            seed: self.store.new_seed(),
            size: 0,
            mode: mode & 0o777,
            mtime: Instant::now(),
            base: None,
            base_limit: 0,
            staged: BTreeMap::new(),
            dirty: BTreeMap::new(),
            order: VecDeque::new(),
        };
        let ino = self.add(
            dir,
            name,
            Kind::File(File {
                draft: Some(draft),
                ..File::default()
            }),
        );
        let fh = self.open(ino, true, false)?;
        Ok((ino, fh))
    }

    pub fn mkdir(&mut self, dir: u64, name: &str) -> R<u64> {
        if !self.writable {
            return Err(E::ReadOnly);
        }
        self.child_name(dir, name)?;
        if self.lookup(dir, name).is_ok() {
            return Err(E::Exists);
        }
        Ok(self.add(dir, name, Kind::Dir(BTreeMap::new())))
    }

    /// The draft of `ino`, started from its committed version if needed.
    fn draft(&mut self, ino: u64) -> R<&mut Draft> {
        if self.file(ino)?.draft.is_none() {
            let (base, size, mode, mtime) = match self.record(ino) {
                Some(r) => (Some((r.seed.duplicate(), r.size)), r.size, r.mode, r.modified),
                None => (None, 0, 0o600, Instant::now()),
            };
            let seed = self.store.new_seed();
            self.file_mut(ino)?.draft = Some(Draft {
                seed,
                size,
                mode,
                mtime,
                base,
                base_limit: size,
                staged: BTreeMap::new(),
                dirty: BTreeMap::new(),
                order: VecDeque::new(),
            });
        }
        Ok(self.file_mut(ino)?.draft.as_mut().expect("just set"))
    }

    /// Object `i` of a committed version, through the cache.
    fn committed(&mut self, seed: &ObjectSeed, i: u64, part: u64) -> Result<&SecretVec> {
        let id = seed.object_id(i);
        let at = match self.cache.iter().position(|(k, _)| *k == id) {
            Some(at) => at,
            None => {
                let obj = self.store.object_at(seed, i, part)?;
                if self.cache.len() >= self.cache_cap.max(1) {
                    self.cache.pop_back();
                }
                self.cache.push_front((id, obj));
                0
            }
        };
        let e = self.cache.remove(at).expect("present");
        self.cache.push_front(e);
        Ok(&self.cache[0].1)
    }

    /// The data of object `i` of the draft of `ino`, `part(size, i)` long.
    fn fetch(&mut self, ino: u64, i: u64) -> Result<SecretVec> {
        let mut out = new_buf();
        let (want, staged, base) = {
            let d = self.file(ino).ok().and_then(|f| f.draft.as_ref()).expect("draft");
            let want = part(d.size, i) as usize;
            if let Some(b) = d.dirty.get(&i) {
                out.extend_within_capacity(&b.expose()[..b.len().min(want)]);
                out.resize_within_capacity(want);
                return Ok(out);
            }
            let base = d
                .base
                .as_ref()
                .map(|(s, n)| (s.duplicate(), part(*n, i), part(d.base_limit.min(*n), i)));
            (want, d.staged.get(&i).copied(), base)
        };
        if let Some((disk, valid)) = staged {
            let seed = self.file(ino).ok().and_then(|f| f.draft.as_ref()).expect("draft").seed.duplicate();
            let o = self.store.object_at(&seed, i, disk)?;
            let n = (valid as usize).min(want);
            out.extend_within_capacity(&o.expose()[ID_SIZE..ID_SIZE + n]);
        } else if let Some((seed, bpart, limit)) = base
            && bpart > 0
        {
            let o = self.committed(&seed, i, bpart)?;
            let n = (limit as usize).min(want);
            out.extend_within_capacity(&o.expose()[ID_SIZE..ID_SIZE + n]);
        }
        out.resize_within_capacity(want);
        Ok(out)
    }

    /// Reads up to `size` bytes at `offset`; fewer only at end of file.
    pub fn read(&mut self, ino: u64, offset: u64, size: u32) -> R<zeroize::Zeroizing<Vec<u8>>> {
        let f = self.file(ino)?;
        let len = match (&f.draft, self.record(ino)) {
            (Some(d), _) => d.size,
            (None, Some(r)) => r.size,
            (None, None) => 0,
        };
        let drafting = f.draft.is_some();
        let end = len.min(offset.saturating_add(size as u64));
        let mut out = zeroize::Zeroizing::new(Vec::with_capacity(end.saturating_sub(offset) as usize));
        let mut pos = offset;
        while pos < end {
            let i = pos / CHUNK_DATA;
            let within = (pos % CHUNK_DATA) as usize;
            let take = (part(len, i) as usize - within).min((end - pos) as usize);
            if drafting {
                let b = self.fetch(ino, i).map_err(io)?;
                out.extend_from_slice(&b.expose()[within..within + take]);
            } else {
                let r = self.record(ino).expect("record");
                let (seed, p) = (r.seed.duplicate(), r.part(i));
                let o = self.committed(&seed, i, p).map_err(io)?;
                out.extend_from_slice(&o.expose()[ID_SIZE + within..ID_SIZE + within + take]);
            }
            pos += take as u64;
        }
        Ok(out)
    }

    /// Writes `data` at `offset`, extending the file as needed.
    pub fn write(&mut self, ino: u64, offset: u64, data: &[u8]) -> R<u32> {
        if !self.writable {
            return Err(E::ReadOnly);
        }
        let end = offset.checked_add(data.len() as u64).ok_or(E::TooBig)?;
        if end > FILE_LIMIT {
            return Err(E::TooBig);
        }
        let d = self.draft(ino)?;
        d.size = d.size.max(end);
        d.mtime = Instant::now();
        let mut pos = offset;
        while pos < end {
            let i = pos / CHUNK_DATA;
            let within = (pos % CHUNK_DATA) as usize;
            let take = (CHUNK_DATA as usize - within).min((end - pos) as usize);
            let has = self.draft(ino)?.dirty.contains_key(&i);
            if !has {
                let b = self.fetch(ino, i).map_err(io)?;
                let d = self.draft(ino)?;
                d.dirty.insert(i, b);
                d.order.push_back(i);
            }
            let d = self.draft(ino)?;
            let b = d.dirty.get_mut(&i).expect("dirty");
            if b.len() < within + take {
                b.resize_within_capacity(within + take);
            }
            let src = &data[(pos - offset) as usize..(pos - offset) as usize + take];
            b.expose_mut()[within..within + take].copy_from_slice(src);
            pos += take as u64;
            self.spill(ino, Some(i))?;
        }
        Ok(data.len() as u32)
    }

    /// The store and the draft of `ino`, borrowed together.
    fn store_and_draft(&mut self, ino: u64) -> (&Store, &mut Draft) {
        let Vfs { store, nodes, .. } = self;
        match nodes[(ino - 1) as usize].as_mut().map(|n| &mut n.kind) {
            Some(Kind::File(File { draft: Some(d), .. })) => (store, d),
            _ => unreachable!("no draft"),
        }
    }

    /// Encrypts changed objects out until at most `DIRTY_OBJECTS` remain
    /// (none with `keep` None), never `keep` itself.
    fn spill(&mut self, ino: u64, keep: Option<u64>) -> R<()> {
        let limit = if keep.is_some() { DIRTY_OBJECTS } else { 0 };
        loop {
            let (store, d) = self.store_and_draft(ino);
            if d.dirty.len() <= limit {
                return Ok(());
            }
            let Some(at) = d.order.iter().position(|&j| Some(j) != keep) else {
                return Ok(());
            };
            let j = d.order.remove(at).expect("present");
            let Some(b) = d.dirty.get(&j) else { continue };
            store.put_object(&d.seed, j, b.expose()).map_err(io)?;
            let n = b.len() as u64;
            d.staged.insert(j, (n, n));
            d.dirty.remove(&j);
        }
    }

    fn set_size(&mut self, ino: u64, size: u64) -> R<()> {
        if size > FILE_LIMIT {
            return Err(E::TooBig);
        }
        let store_seed;
        let gone: Vec<u64>;
        {
            let d = self.draft(ino)?;
            d.mtime = Instant::now();
            if size < d.size {
                d.base_limit = d.base_limit.min(size);
                let count = if size == 0 { 0 } else { object_count(size) };
                d.dirty.retain(|&i, _| i < count);
                d.order.retain(|&i| i < count);
                if let Some(b) = count.checked_sub(1).and_then(|i| d.dirty.get_mut(&i)) {
                    let p = part(size, count - 1) as usize;
                    if b.len() > p {
                        b.resize_within_capacity(p);
                    }
                }
                gone = d.staged.range(count..).map(|(&i, _)| i).collect();
                for i in &gone {
                    d.staged.remove(i);
                }
                if let Some(i) = count.checked_sub(1)
                    && let Some(s) = d.staged.get_mut(&i)
                {
                    s.1 = s.1.min(part(size, i));
                }
            } else {
                gone = Vec::new();
            }
            d.size = size;
            store_seed = d.seed.duplicate();
        }
        for i in gone {
            self.store.remove_object(&store_seed, i).map_err(io)?;
        }
        Ok(())
    }

    /// Changes size, mode or modification time.
    pub fn setattr(&mut self, ino: u64, size: Option<u64>, mode: Option<u32>, mtime: Option<std::time::SystemTime>) -> R<Attr> {
        if self.is_dir(ino) {
            if size.is_some() {
                return Err(E::IsDir);
            }
            // Folders have no metadata of their own to keep.
            return self.attr(ino);
        }
        if (size.is_some() || mode.is_some() || mtime.is_some()) && !self.writable {
            return Err(E::ReadOnly);
        }
        if let Some(s) = size {
            self.set_size(ino, s)?;
        }
        if mode.is_some() || mtime.is_some() {
            let drafting = self.file(ino)?.draft.is_some();
            if drafting || self.record(ino).is_none() {
                let d = self.draft(ino)?;
                if let Some(m) = mode {
                    d.mode = m & 0o777;
                }
                if let Some(t) = mtime {
                    d.mtime = Instant::from_system(t);
                }
            } else if !self.file(ino)?.unlinked {
                // Metadata only: a new record sharing the same objects.
                let name = VaultName::new(&self.path(ino)).ok_or(E::Invalid)?;
                let id = self.store.new_record_id(name.as_str().as_bytes());
                let r = self.record(ino).expect("record");
                let mut new = r.copy_as(name, id);
                new.added = Instant::now();
                if let Some(m) = mode {
                    new.mode = m & 0o777;
                }
                if let Some(t) = mtime {
                    new.modified = Instant::from_system(t);
                }
                let old = self.store.replace(&mut self.cat, new).map_err(io)?;
                self.retire(ino, old)?;
            }
        }
        self.attr(ino)
    }

    /// Old records of `ino`: reclaimed now, or kept while it is open (in
    /// front, so a file unlinked meanwhile reads its newest version).
    fn retire(&mut self, ino: u64, old: Vec<Record>) -> R<()> {
        match self.file_mut(ino) {
            Ok(f) if f.open > 0 => {
                f.orphans.splice(0..0, old);
                Ok(())
            }
            _ => self.store.reclaim(&self.cat, &old).map_err(io),
        }
    }

    /// Commits the draft of `ino`, if any. `live` is asked last, just
    /// before the record is published: false aborts the commit.
    pub fn commit(&mut self, ino: u64, live: &dyn Fn() -> bool) -> R<()> {
        let f = self.file(ino)?;
        if f.draft.is_none() || f.unlinked {
            return Ok(());
        }
        let name = VaultName::new(&self.path(ino)).ok_or(E::Invalid)?;
        let (size, count) = {
            let d = f.draft.as_ref().expect("draft");
            (d.size, object_count(d.size))
        };
        for i in 0..count {
            let p = part(size, i);
            let d = self.file(ino)?.draft.as_ref().expect("draft");
            if !d.dirty.contains_key(&i) && d.staged.get(&i) == Some(&(p, p)) {
                continue;
            }
            let b = self.fetch(ino, i).map_err(io)?;
            let (store, d) = self.store_and_draft(ino);
            store.put_object(&d.seed, i, b.expose()).map_err(io)?;
            d.staged.insert(i, (p, p));
            d.dirty.remove(&i);
            d.order.retain(|&j| j != i);
        }
        if !live() {
            return Err(E::Io);
        }
        let d = self.file(ino)?.draft.as_ref().expect("draft");
        let rec = Record {
            name,
            seed: d.seed.duplicate(),
            size,
            mode: d.mode,
            modified: d.mtime,
            added: Instant::now(),
            id: self.store.new_record_id(&d.seed.object_id(u64::MAX).0),
        };
        let old = self.store.replace(&mut self.cat, rec).map_err(io)?;
        self.file_mut(ino)?.draft = None;
        self.retire(ino, old)
    }

    /// Commits every draft (at unmount).
    pub fn commit_all(&mut self, live: &dyn Fn() -> bool) -> R<()> {
        let mut first = Ok(());
        for ino in 1..=self.nodes.len() as u64 {
            if self.file(ino).is_ok_and(|f| f.draft.is_some())
                && let Err(e) = self.commit(ino, live)
            {
                first = first.and(Err(e));
            }
        }
        first
    }

    /// Closes a handle; the last close of a file commits it.
    pub fn release(&mut self, fh: u64, live: &dyn Fn() -> bool) -> R<()> {
        let Some(ino) = self.handles.remove(&fh) else { return Ok(()) };
        let r = self.commit(ino, live);
        let f = self.file_mut(ino)?;
        f.open = f.open.saturating_sub(1);
        if f.open == 0 {
            let orphans = std::mem::take(&mut f.orphans);
            let unlinked = f.unlinked;
            if unlinked {
                self.discard(ino);
                self.nodes[(ino - 1) as usize] = None;
            }
            self.store.reclaim(&self.cat, &orphans).map_err(io)?;
        }
        r
    }

    /// Drops the draft of `ino`, deleting the objects it had written.
    fn discard(&mut self, ino: u64) {
        let Ok(f) = self.file_mut(ino) else { return };
        if let Some(d) = f.draft.take() {
            for &i in d.staged.keys() {
                let _ = self.store.remove_object(&d.seed, i);
            }
        }
    }

    pub fn unlink(&mut self, dir: u64, name: &str) -> R<()> {
        if !self.writable {
            return Err(E::ReadOnly);
        }
        let ino = self.lookup(dir, name)?;
        self.file(ino)?;
        let path = self.path(ino);
        let old = self.store.detach(&mut self.cat, &path).map_err(io)?;
        self.discard(ino);
        if let Some(Kind::Dir(c)) = self.node_mut(dir).map(|n| &mut n.kind) {
            c.remove(name);
        }
        let f = self.file_mut(ino)?;
        if f.open > 0 {
            f.unlinked = true;
            f.orphans.splice(0..0, old);
            Ok(())
        } else {
            self.nodes[(ino - 1) as usize] = None;
            self.store.reclaim(&self.cat, &old).map_err(io)
        }
    }

    pub fn rmdir(&mut self, dir: u64, name: &str) -> R<()> {
        if !self.writable {
            return Err(E::ReadOnly);
        }
        let ino = self.lookup(dir, name)?;
        if !self.children(ino)?.is_empty() {
            return Err(E::NotEmpty);
        }
        if let Some(Kind::Dir(c)) = self.node_mut(dir).map(|n| &mut n.kind) {
            c.remove(name);
        }
        self.nodes[(ino - 1) as usize] = None;
        Ok(())
    }

    /// Files at or under `ino`.
    fn files_under(&self, ino: u64, out: &mut Vec<u64>) {
        match self.node(ino).map(|n| &n.kind) {
            Some(Kind::File(_)) => out.push(ino),
            Some(Kind::Dir(c)) => c.values().for_each(|&i| self.files_under(i, out)),
            None => {}
        }
    }

    /// Renames, replacing an existing target unless `noreplace`. A file's
    /// new record is durable before its old one is removed. A folder is
    /// renamed one file at a time: an interruption leaves some files under
    /// each name, none lost.
    pub fn rename(&mut self, dir: u64, name: &str, newdir: u64, newname: &str, noreplace: bool) -> R<()> {
        if !self.writable {
            return Err(E::ReadOnly);
        }
        let src = self.lookup(dir, name)?;
        self.child_name(newdir, newname)?;
        // Not into itself or below.
        let mut a = newdir;
        loop {
            if a == src {
                return Err(E::Invalid);
            }
            if a == ROOT {
                break;
            }
            a = self.node(a).map_or(ROOT, |n| n.parent);
        }
        let target = self.lookup(newdir, newname).ok();
        if let Some(t) = target {
            if t == src {
                return Ok(());
            }
            if noreplace {
                return Err(E::Exists);
            }
            match (self.is_dir(src), self.is_dir(t)) {
                (false, true) => return Err(E::IsDir),
                (true, false) => return Err(E::NotDir),
                (true, true) if !self.children(t)?.is_empty() => return Err(E::NotEmpty),
                _ => {}
            }
        }
        let old_prefix = self.path(src);
        let p = self.path(newdir);
        let new_prefix = if p.is_empty() {
            newname.to_string()
        } else {
            format!("{p}/{newname}")
        };
        let mut files = Vec::new();
        self.files_under(src, &mut files);
        let moves: Vec<(u64, String, String)> = files
            .into_iter()
            .map(|f| {
                let old = self.path(f);
                let new = format!("{new_prefix}{}", &old[old_prefix.len()..]);
                (f, old, new)
            })
            .collect();
        let replaced_file = target.filter(|&t| !self.is_dir(t)).map(|t| self.path(t));
        for (_, _, new) in &moves {
            if new.len() > NAME_LIMIT {
                return Err(E::NameTooLong);
            }
            VaultName::new(new).ok_or(E::Invalid)?;
            // A file hidden by a folder is never replaced unseen.
            if self.cat.current(new).is_some() && replaced_file.as_deref() != Some(new.as_str()) {
                return Err(E::Exists);
            }
        }
        for (f, old, new) in &moves {
            if self.file(*f)?.unlinked || self.cat.current(old).is_none() {
                continue;
            }
            let name = VaultName::new(new).expect("checked");
            let id = self.store.new_record_id(new.as_bytes());
            let mut rec = self.cat.current(old).expect("current").copy_as(name, id);
            rec.added = Instant::now();
            let replaced = self.store.replace(&mut self.cat, rec).map_err(io)?;
            if let Some(t) = target.filter(|t| !self.is_dir(*t)) {
                self.retire(t, replaced)?;
            } else {
                self.store.reclaim(&self.cat, &replaced).map_err(io)?;
            }
            let gone = self.store.detach(&mut self.cat, old).map_err(io)?;
            self.store.reclaim(&self.cat, &gone).map_err(io)?;
        }
        if let Some(t) = target {
            if self.is_dir(t) {
                self.nodes[(t - 1) as usize] = None;
            } else if self.file(t)?.open == 0 {
                self.discard(t);
                self.nodes[(t - 1) as usize] = None;
            } else {
                self.discard(t);
                self.file_mut(t)?.unlinked = true;
            }
        }
        if let Some(Kind::Dir(c)) = self.node_mut(dir).map(|n| &mut n.kind) {
            c.remove(name);
        }
        if let Some(Kind::Dir(c)) = self.node_mut(newdir).map(|n| &mut n.kind) {
            c.insert(newname.to_string(), src);
        }
        let n = self.node_mut(src).expect("live");
        n.parent = newdir;
        n.name = newname.to_string();
        Ok(())
    }

    /// Drops (and so zeroes) every cached object and every draft's
    /// in-memory data, without committing anything.
    pub fn clear(&mut self) {
        self.cache.clear();
        for n in self.nodes.iter_mut().flatten() {
            if let Kind::File(f) = &mut n.kind
                && let Some(d) = &mut f.draft
            {
                d.dirty.clear();
            }
        }
    }
}

#[cfg(test)]
mod tests;
