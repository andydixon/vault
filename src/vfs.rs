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
//! **Memory.** All plaintext the filesystem holds (decrypted objects for
//! reading, changed objects being written, and one working buffer) lives
//! in the slots of one [`SecureArena`]: guard pages around each slot,
//! excluded from core dumps and forks, locked when the limit allows,
//! zeroed whenever a slot is released. The number of slots is fixed when
//! the mount starts, so memory use is bounded however many files are open:
//! when the slots run out, cached objects are evicted first, then the
//! oldest changed object is encrypted out to the store.
//!
//! **Reads** decrypt and authenticate only the objects a range touches,
//! through a small LRU of decrypted objects (zeroed on eviction). That is
//! object-level integrity: each byte is proven to belong to this file at
//! this offset, but the rest of the file is not checked, unlike `vault get`.
//! [`Vfs::plan`] lets the adapter decrypt a committed object without
//! holding the filesystem lock: the object is marked in flight, so other
//! requests for it wait for that one decryption instead of repeating it,
//! and requests for other data go on meanwhile. A file read straight
//! through also gets its next object decrypted ahead of the reader.
//!
//! **Writes are copy-on-write.** The first change to a file starts a
//! [`Draft`] under a fresh object seed. Changed objects are kept in memory
//! (at most the mount's dirty budget, across all files) and then encrypted to the store as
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

use crate::error::{Error, Kind as ErrKind};
use crate::platform::memory::{ArenaStatus, SecureArena};
use crate::secret::SecretVec;
use crate::store::{CHUNK_DATA, Catalogue, FILE_LIMIT, ID_SIZE, Id, NAME_LIMIT, ObjectSeed, Record, Store, VaultName, object_count};
use crate::util::Instant;
use std::collections::{BTreeMap, HashMap, VecDeque};

/// Inode numbers are indexes into the node table plus one; 1 is the root.
pub const ROOT: u64 = 1;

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
    /// Where the last read ended: a read starting here is sequential.
    next_read: u64,
}

/// A committed object to decrypt without holding the filesystem lock,
/// into a buffer reserved for it; hand it back with [`Vfs::finish`].
pub struct Fetch {
    id: Id,
    seed: ObjectSeed,
    i: u64,
    part: u64,
    buf: SecretVec,
    epoch: u64,
}

impl Fetch {
    /// Decrypts and authenticates the object.
    pub fn run(&mut self, store: &Store) -> crate::error::Result<()> {
        store.object_into(&self.seed, self.i, self.part, &mut self.buf)
    }
}

/// What [`Vfs::plan`] needs before a read can be answered.
pub enum Plan {
    /// The data, and perhaps the next object to decrypt ahead of the reader.
    Ready(zeroize::Zeroizing<Vec<u8>>, Option<Fetch>),
    /// Another request is decrypting what this one needs: plan again later.
    Wait,
    /// Run this, [`Vfs::finish`] it, then plan again.
    Fetch(Fetch),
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
}

/// Data bytes object `i` holds in a file of `size` bytes.
fn part(size: u64, i: u64) -> u64 {
    size.saturating_sub(i * CHUNK_DATA).min(CHUNK_DATA)
}

/// Where the current data of one object is, for copying out.
#[derive(Clone, Copy)]
enum Src {
    Zero,
    /// In the draft's dirty map; its length, capped at the object's.
    Dirty(usize),
    /// Decrypted in the work buffer: valid data bytes after the ID.
    Work(usize),
    /// Decrypted in cache entry 0 (the front): valid data bytes.
    Cache(usize),
}

pub struct Vfs {
    store: Option<std::sync::Arc<Store>>,
    /// A VAULT 3 vault: every operation goes there instead.
    v3: Option<Box<crate::v3::fs::V3Fs>>,
    cat: Catalogue,
    nodes: Vec<Option<Node>>,
    arena: SecureArena,
    /// Encryption and decryption happen here: one slot, always held.
    work: SecretVec,
    cache: VecDeque<(Id, SecretVec)>,
    cache_cap: usize,
    /// Objects being decrypted outside the lock; with the cache, never
    /// more than `cache_cap` buffers.
    inflight: std::collections::HashSet<Id>,
    /// Bumped by [`Vfs::clear`]: a fetch started before then is dropped.
    epoch: u64,
    dirty_cap: usize,
    /// Every dirty object, oldest first: (inode, object index).
    dirty_order: VecDeque<(u64, u64)>,
    handles: HashMap<u64, u64>,
    next_fh: u64,
    writable: bool,
    /// Files not shown because a folder has the same name.
    pub hidden: usize,
}

impl Vfs {
    /// A filesystem caching up to `cache` decrypted objects and holding up
    /// to `dirty` changed ones (at least one when writable), all in one
    /// arena of `cache + dirty + 1` slots.
    pub fn new(store: Store, cat: Catalogue, cache: usize, dirty: usize, writable: bool) -> std::io::Result<Vfs> {
        let dirty = if writable { dirty.max(1) } else { 0 };
        let arena = SecureArena::new(cache + dirty + 1, crate::store::OBJECT_BUF)?;
        let work = SecretVec::in_slot(arena.alloc().expect("a fresh arena has slots"));
        let mut v = Vfs {
            store: Some(std::sync::Arc::new(store)),
            v3: None,
            cat: Catalogue::default(),
            nodes: vec![Some(Node {
                parent: ROOT,
                name: String::new(),
                kind: Kind::Dir(BTreeMap::new()),
            })],
            arena,
            work,
            cache: VecDeque::new(),
            cache_cap: cache,
            inflight: Default::default(),
            epoch: 0,
            dirty_cap: dirty,
            dirty_order: VecDeque::new(),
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
        Ok(v)
    }

    /// A filesystem over a VAULT 3 vault (`crate::v3::fs`).
    pub fn new_v3(vault: crate::v3::Vault, writable: bool) -> std::io::Result<Vfs> {
        let arena = SecureArena::new(1, crate::store::OBJECT_BUF)?;
        let work = SecretVec::in_slot(arena.alloc().expect("a fresh arena has slots"));
        Ok(Vfs {
            store: None,
            v3: Some(Box::new(crate::v3::fs::V3Fs::new(vault, writable))),
            cat: Catalogue::default(),
            nodes: Vec::new(),
            arena,
            work,
            cache: VecDeque::new(),
            cache_cap: 0,
            inflight: Default::default(),
            epoch: 0,
            dirty_cap: 0,
            dirty_order: VecDeque::new(),
            handles: HashMap::new(),
            next_fh: 1,
            writable,
            hidden: 0,
        })
    }

    pub fn is_v2(&self) -> bool {
        self.v3.is_none()
    }

    /// The publication gate of a VAULT 3 vault, for revoking without
    /// taking the filesystem lock.
    pub fn gate(&self) -> Option<std::sync::Arc<crate::v3::vault::Gate>> {
        self.v3.as_ref().map(|x| std::sync::Arc::clone(&x.vault.gate))
    }

    /// What the plaintext buffers got from the system.
    pub fn memory(&self) -> ArenaStatus {
        self.arena.status()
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
        if let Some(x) = &self.v3 {
            return x.lookup(dir, name);
        }
        self.children(dir)?.get(name).copied().ok_or(E::NotFound)
    }

    pub fn attr(&self, ino: u64) -> R<Attr> {
        if let Some(x) = &self.v3 {
            return x.attr(ino);
        }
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
        if let Some(x) = &self.v3 {
            return x.entries(dir);
        }
        let c = self.children(dir)?;
        let parent = self.node(dir).map_or(ROOT, |n| n.parent);
        let mut v = vec![(dir, ".".to_string(), true), (parent, "..".to_string(), true)];
        v.extend(c.iter().map(|(n, &i)| (i, n.clone(), self.is_dir(i))));
        Ok(v)
    }

    pub fn file_count(&self) -> u64 {
        if let Some(x) = &self.v3 {
            return x.file_count();
        }
        self.cat.len() as u64
    }

    /// Opens a file; returns a handle. `truncate` empties it first.
    pub fn open(&mut self, ino: u64, write: bool, truncate: bool) -> R<u64> {
        if let Some(x) = &mut self.v3 {
            return x.open(ino, write, truncate);
        }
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
        if let Some(x) = &mut self.v3 {
            return x.create(dir, name, mode);
        }
        if !self.writable {
            return Err(E::ReadOnly);
        }
        let full = self.child_name(dir, name)?;
        // Also a file hidden by a folder: never replaced unseen.
        if self.lookup(dir, name).is_ok() || self.cat.current(full.as_str()).is_some() {
            return Err(E::Exists);
        }
        let draft = Draft {
            seed: self.store.as_deref().expect("VAULT 2 only").new_seed(),
            size: 0,
            mode: mode & 0o777,
            mtime: Instant::now(),
            base: None,
            base_limit: 0,
            staged: BTreeMap::new(),
            dirty: BTreeMap::new(),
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
        if let Some(x) = &mut self.v3 {
            return x.mkdir(dir, name);
        }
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
            let seed = self.store.as_deref().expect("VAULT 2 only").new_seed();
            self.file_mut(ino)?.draft = Some(Draft {
                seed,
                size,
                mode,
                mtime,
                base,
                base_limit: size,
                staged: BTreeMap::new(),
                dirty: BTreeMap::new(),
            });
        }
        Ok(self.file_mut(ino)?.draft.as_mut().expect("just set"))
    }

    /// A free slot, evicting cached objects and then encrypting out the
    /// oldest changed object until one is free.
    fn alloc(&mut self) -> R<SecretVec> {
        loop {
            if let Some(s) = self.arena.alloc() {
                return Ok(SecretVec::in_slot(s));
            }
            if self.cache.pop_back().is_some() {
                continue;
            }
            let Some(&(ino, i)) = self.dirty_order.front() else {
                return Err(E::NoSpace);
            };
            self.spill_one(ino, i)?;
        }
    }

    /// Decrypts object `i` of `seed`, holding `part` data bytes, into the
    /// work buffer.
    fn decrypt_to_work(&mut self, seed: &ObjectSeed, i: u64, part: u64) -> R<()> {
        self.work.clear();
        self.store
            .as_deref()
            .expect("VAULT 2 only")
            .object_into(seed, i, part, &mut self.work)
            .map_err(io)
    }

    /// Object `i` of a committed version: through the cache if `cached`
    /// (and the mount has one), otherwise into the work buffer.
    fn committed(&mut self, seed: &ObjectSeed, i: u64, part: u64, valid: usize, cached: bool) -> R<Src> {
        if !cached || self.cache_cap == 0 {
            self.decrypt_to_work(seed, i, part)?;
            return Ok(Src::Work(valid));
        }
        let id = seed.object_id(i);
        if let Some(at) = self.cache.iter().position(|(k, _)| *k == id) {
            let e = self.cache.remove(at).expect("present");
            self.cache.push_front(e);
            return Ok(Src::Cache(valid));
        }
        let mut buf = if self.cache.len() >= self.cache_cap {
            let mut b = self.cache.pop_back().expect("full").1;
            b.clear();
            b
        } else {
            self.alloc()?
        };
        self.store
            .as_deref()
            .expect("VAULT 2 only")
            .object_into(seed, i, part, &mut buf)
            .map_err(io)?;
        self.cache.push_front((id, buf));
        Ok(Src::Cache(valid))
    }

    /// Where the current data of object `i` of the draft of `ino` is.
    fn locate(&mut self, ino: u64, i: u64, cached: bool) -> R<Src> {
        let (want, staged, base, seed) = {
            let d = self.file(ino)?.draft.as_ref().expect("draft");
            let want = part(d.size, i) as usize;
            if let Some(b) = d.dirty.get(&i) {
                return Ok(Src::Dirty(b.len().min(want)));
            }
            let base = d
                .base
                .as_ref()
                .map(|(s, n)| (s.duplicate(), part(*n, i), part(d.base_limit.min(*n), i)));
            (want, d.staged.get(&i).copied(), base, d.seed.duplicate())
        };
        if let Some((disk, valid)) = staged {
            self.decrypt_to_work(&seed, i, disk)?;
            return Ok(Src::Work((valid as usize).min(want)));
        }
        match base {
            Some((seed, bpart, limit)) if bpart > 0 && limit > 0 => self.committed(&seed, i, bpart, (limit as usize).min(want), cached),
            _ => Ok(Src::Zero),
        }
    }

    /// The valid data bytes `src` names, for object `i` of `ino`.
    fn data(&self, ino: u64, i: u64, src: Src) -> &[u8] {
        match src {
            Src::Zero => &[],
            Src::Dirty(n) => {
                let d = self.file(ino).ok().and_then(|f| f.draft.as_ref()).expect("draft");
                &d.dirty[&i].expose()[..n]
            }
            Src::Work(n) => &self.work.expose()[ID_SIZE..ID_SIZE + n],
            Src::Cache(n) => &self.cache[0].1.expose()[ID_SIZE..ID_SIZE + n],
        }
    }

    /// Reads up to `size` bytes at `offset`; fewer only at end of file.
    pub fn read(&mut self, ino: u64, offset: u64, size: u32) -> R<zeroize::Zeroizing<Vec<u8>>> {
        if let Some(x) = &self.v3 {
            return x.read(ino, offset, size);
        }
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
            let src = if drafting {
                self.locate(ino, i, true)?
            } else {
                let r = self.record(ino).expect("record");
                let (seed, p) = (r.seed.duplicate(), r.part(i));
                self.committed(&seed, i, p, p as usize, true)?
            };
            let have = self.data(ino, i, src);
            let from = within.min(have.len());
            let n = (have.len() - from).min(take);
            out.extend_from_slice(&have[from..from + n]);
            let filled = out.len() + take - n;
            out.resize(filled, 0);
            pos += take as u64;
        }
        Ok(out)
    }

    /// The store, for running a [`Fetch`] without the lock.
    pub fn store(&self) -> std::sync::Arc<Store> {
        std::sync::Arc::clone(self.store.as_ref().expect("VAULT 2 only"))
    }

    /// [`Vfs::read`], except that a committed object missing from the
    /// cache is handed back as a [`Fetch`] rather than decrypted here, and
    /// a sequential read asks for the file's next object ahead of time.
    /// Files being changed, mounts without a cache and reads across two
    /// objects are read here, as by [`Vfs::read`].
    pub fn plan(&mut self, ino: u64, offset: u64, size: u32) -> R<Plan> {
        if let Some(x) = &self.v3 {
            return x.read(ino, offset, size).map(|d| Plan::Ready(d, None));
        }
        let f = self.file(ino)?;
        let sequential = f.next_read == offset;
        let committed = match (&f.draft, self.record(ino)) {
            (None, Some(r)) if self.cache_cap > 0 => Some((r.seed.duplicate(), r.size)),
            _ => None,
        };
        let mut ahead = None;
        if let Some((seed, len)) = committed {
            let end = len.min(offset.saturating_add(size as u64));
            if offset < end {
                let (first, last) = (offset / CHUNK_DATA, (end - 1) / CHUNK_DATA);
                if first != last {
                    // Read below with every buffer available, so a small
                    // cache cannot evict one half while getting the other.
                    if !self.inflight.is_empty() {
                        return Ok(Plan::Wait);
                    }
                } else {
                    let id = seed.object_id(first);
                    if self.inflight.contains(&id) {
                        return Ok(Plan::Wait);
                    }
                    if !self.cache.iter().any(|(k, _)| *k == id) {
                        if self.inflight.len() >= self.cache_cap {
                            return Ok(Plan::Wait);
                        }
                        return Ok(Plan::Fetch(self.start(&seed, len, first)?));
                    }
                }
                // Ahead only with room for two objects, so the one being
                // read is never evicted to make room for the next.
                let next = last + 1;
                if sequential && self.cache_cap >= 2 && next * CHUNK_DATA < len && self.inflight.len() < self.cache_cap {
                    let id = seed.object_id(next);
                    if !self.inflight.contains(&id) && !self.cache.iter().any(|(k, _)| *k == id) {
                        ahead = Some((seed, len, next));
                    }
                }
            }
        }
        let data = self.read(ino, offset, size)?;
        self.file_mut(ino)?.next_read = offset + data.len() as u64;
        let ahead = match ahead {
            Some((seed, len, i)) => self.start(&seed, len, i).ok(),
            None => None,
        };
        Ok(Plan::Ready(data, ahead))
    }

    /// Reserves a buffer for object `i` of the committed version `seed`
    /// (of `len` bytes) and marks it in flight.
    fn start(&mut self, seed: &ObjectSeed, len: u64, i: u64) -> R<Fetch> {
        let reuse = if self.cache.len() + self.inflight.len() >= self.cache_cap {
            self.cache.pop_back().map(|(_, mut b)| {
                b.clear();
                b
            })
        } else {
            None
        };
        let buf = match reuse {
            Some(b) => b,
            None => self.alloc()?,
        };
        let id = seed.object_id(i);
        self.inflight.insert(id);
        Ok(Fetch {
            id,
            seed: seed.duplicate(),
            i,
            part: part(len, i),
            buf,
            epoch: self.epoch,
        })
    }

    /// Takes back a [`Fetch`]: cached if it `ok` decrypted and nothing was
    /// cleared meanwhile, otherwise dropped (and so zeroed).
    pub fn finish(&mut self, f: Fetch, ok: bool) {
        if self.v3.is_some() {
            return;
        }
        self.inflight.remove(&f.id);
        if ok && f.epoch == self.epoch {
            while self.cache.len() >= self.cache_cap {
                self.cache.pop_back();
            }
            self.cache.push_front((f.id, f.buf));
        }
    }

    /// Writes `data` at `offset`, extending the file as needed.
    pub fn write(&mut self, ino: u64, offset: u64, data: &[u8]) -> R<u32> {
        if let Some(x) = &mut self.v3 {
            return x.write(ino, offset, data);
        }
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
            if !self.draft(ino)?.dirty.contains_key(&i) {
                while self.dirty_order.len() >= self.dirty_cap {
                    let (n, j) = self.dirty_order[0];
                    self.spill_one(n, j)?;
                }
                // The slot first: allocating may evict what `locate` finds.
                let mut b = self.alloc()?;
                let src = self.locate(ino, i, true)?;
                b.extend_within_capacity(self.data(ino, i, src));
                self.draft(ino)?.dirty.insert(i, b);
                self.dirty_order.push_back((ino, i));
            }
            let d = self.draft(ino)?;
            let b = d.dirty.get_mut(&i).expect("dirty");
            if b.len() < within + take {
                b.resize_within_capacity(within + take);
            }
            let src = &data[(pos - offset) as usize..(pos - offset) as usize + take];
            b.expose_mut()[within..within + take].copy_from_slice(src);
            pos += take as u64;
        }
        Ok(data.len() as u32)
    }

    /// The store, the work buffer and the draft of `ino`, borrowed together.
    fn parts(&mut self, ino: u64) -> (&Store, &mut SecretVec, &mut Draft) {
        let Vfs { store, nodes, work, .. } = self;
        match nodes[(ino - 1) as usize].as_mut().map(|n| &mut n.kind) {
            Some(Kind::File(File { draft: Some(d), .. })) => (store.as_deref().expect("VAULT 2 only"), work, d),
            _ => unreachable!("no draft"),
        }
    }

    /// Encrypts changed object `i` of `ino` out to the store under the
    /// draft's seed, freeing its slot.
    fn spill_one(&mut self, ino: u64, i: u64) -> R<()> {
        let (store, work, d) = self.parts(ino);
        let Some(b) = d.dirty.get(&i) else {
            self.dirty_order.retain(|&k| k != (ino, i));
            return Ok(());
        };
        work.clear();
        work.extend_within_capacity(&d.seed.object_id(i).0);
        work.extend_within_capacity(b.expose());
        let n = b.len() as u64;
        // The only copy of this data stays in memory until the store has
        // it: a failed write (a full disk, say) must not lose it and let a
        // later commit publish the file without it.
        store.put_object_buf(&d.seed, i, work).map_err(io)?;
        d.dirty.remove(&i);
        d.staged.insert(i, (n, n));
        self.dirty_order.retain(|&k| k != (ino, i));
        Ok(())
    }

    fn set_size(&mut self, ino: u64, size: u64) -> R<()> {
        if size > FILE_LIMIT {
            return Err(E::TooBig);
        }
        let store_seed;
        let gone: Vec<u64>;
        let count = if size == 0 { 0 } else { object_count(size) };
        {
            let d = self.draft(ino)?;
            d.mtime = Instant::now();
            if size < d.size {
                d.base_limit = d.base_limit.min(size);
                d.dirty.retain(|&i, _| i < count);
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
        self.dirty_order.retain(|&(n, i)| n != ino || i < count);
        for i in gone {
            self.store
                .as_deref()
                .expect("VAULT 2 only")
                .remove_object(&store_seed, i)
                .map_err(io)?;
        }
        Ok(())
    }

    /// Changes size, mode or modification time.
    pub fn setattr(&mut self, ino: u64, size: Option<u64>, mode: Option<u32>, mtime: Option<std::time::SystemTime>) -> R<Attr> {
        if let Some(x) = &mut self.v3 {
            return x.setattr(ino, size, mode, mtime);
        }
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
                let id = self.store.as_deref().expect("VAULT 2 only").new_record_id(name.as_str().as_bytes());
                let r = self.record(ino).expect("record");
                let mut new = r.copy_as(name, id);
                new.added = Instant::now();
                if let Some(m) = mode {
                    new.mode = m & 0o777;
                }
                if let Some(t) = mtime {
                    new.modified = Instant::from_system(t);
                }
                let old = self
                    .store
                    .as_deref()
                    .expect("VAULT 2 only")
                    .replace(&mut self.cat, new)
                    .map_err(io)?;
                self.retire(ino, old)?;
            }
        }
        self.attr(ino)
    }

    /// Deletes the objects of `old` (records already removed) that
    /// nothing uses: no record in the catalogue and no open file's
    /// retired records. Copies share objects, so a file deleted while
    /// open may read the same objects as the record being reclaimed; they
    /// go when that file's last handle closes.
    fn reclaim(&self, old: &[Record]) -> R<()> {
        let held: std::collections::HashSet<Id> = self
            .nodes
            .iter()
            .flatten()
            .filter_map(|n| match &n.kind {
                Kind::File(f) => Some(&f.orphans),
                Kind::Dir(_) => None,
            })
            .flatten()
            .map(|r| r.seed.object_id(0))
            .collect();
        self.store
            .as_deref()
            .expect("VAULT 2 only")
            .reclaim_unless(&self.cat, old, &held)
            .map_err(io)
    }

    /// Old records of `ino`: reclaimed now, or kept while it is open (in
    /// front, so a file unlinked meanwhile reads its newest version).
    fn retire(&mut self, ino: u64, old: Vec<Record>) -> R<()> {
        match self.file_mut(ino) {
            Ok(f) if f.open > 0 => {
                f.orphans.splice(0..0, old);
                Ok(())
            }
            _ => self.reclaim(&old),
        }
    }

    /// Commits the draft of `ino`, if any. `live` is asked last, just
    /// before the record is published: false aborts the commit.
    pub fn commit(&mut self, ino: u64, live: &dyn Fn() -> bool) -> R<()> {
        if let Some(x) = &mut self.v3 {
            return x.commit(ino, live);
        }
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
            let dirty = d.dirty.contains_key(&i);
            if !dirty && d.staged.get(&i) == Some(&(p, p)) {
                continue;
            }
            let p = p as usize;
            if dirty {
                let (store, work, d) = self.parts(ino);
                let b = d.dirty.get(&i).expect("dirty");
                work.clear();
                work.extend_within_capacity(&d.seed.object_id(i).0);
                work.extend_within_capacity(&b.expose()[..b.len().min(p)]);
                work.resize_within_capacity(ID_SIZE + p);
                // Kept until it is stored, as in `spill_one`.
                store.put_object_buf(&d.seed, i, work).map_err(io)?;
                d.dirty.remove(&i);
                d.staged.insert(i, (p as u64, p as u64));
                self.dirty_order.retain(|&k| k != (ino, i));
                continue;
            }
            // Unchanged or staged: decrypted straight into the work buffer
            // (not the cache), re-labelled and re-encrypted in place.
            let n = match self.locate(ino, i, false)? {
                Src::Work(n) => n,
                _ => {
                    self.work.clear();
                    0
                }
            };
            let (store, work, d) = self.parts(ino);
            work.resize_within_capacity(ID_SIZE + n);
            if n == 0 {
                work.resize_within_capacity(0);
                work.extend_within_capacity(&d.seed.object_id(i).0);
            } else {
                work.expose_mut()[..ID_SIZE].copy_from_slice(&d.seed.object_id(i).0);
            }
            work.resize_within_capacity(ID_SIZE + p);
            store.put_object_buf(&d.seed, i, work).map_err(io)?;
            d.staged.insert(i, (p as u64, p as u64));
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
            id: self
                .store
                .as_deref()
                .expect("VAULT 2 only")
                .new_record_id(&d.seed.object_id(u64::MAX).0),
        };
        let old = self
            .store
            .as_deref()
            .expect("VAULT 2 only")
            .replace(&mut self.cat, rec)
            .map_err(io)?;
        self.file_mut(ino)?.draft = None;
        self.retire(ino, old)
    }

    /// Commits every draft (at unmount).
    pub fn commit_all(&mut self, live: &dyn Fn() -> bool) -> R<()> {
        if let Some(x) = &mut self.v3 {
            return x.commit_all(live);
        }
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

    /// The file an open handle refers to.
    pub fn handle(&self, fh: u64) -> Option<u64> {
        if let Some(x) = &self.v3 {
            return x.handle(fh);
        }
        self.handles.get(&fh).copied()
    }

    /// Closes a handle; the last close of a file commits it.
    pub fn release(&mut self, fh: u64, live: &dyn Fn() -> bool) -> R<()> {
        if let Some(x) = &mut self.v3 {
            return x.release(fh, live);
        }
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
            self.reclaim(&orphans)?;
        }
        r
    }

    /// Drops the draft of `ino`, deleting the objects it had written.
    fn discard(&mut self, ino: u64) {
        self.dirty_order.retain(|&(n, _)| n != ino);
        let Ok(f) = self.file_mut(ino) else { return };
        if let Some(d) = f.draft.take() {
            for &i in d.staged.keys() {
                let _ = self.store.as_deref().expect("VAULT 2 only").remove_object(&d.seed, i);
            }
        }
    }

    pub fn unlink(&mut self, dir: u64, name: &str) -> R<()> {
        if let Some(x) = &mut self.v3 {
            return x.unlink(dir, name);
        }
        if !self.writable {
            return Err(E::ReadOnly);
        }
        let ino = self.lookup(dir, name)?;
        self.file(ino)?;
        let path = self.path(ino);
        let old = self
            .store
            .as_deref()
            .expect("VAULT 2 only")
            .detach(&mut self.cat, &path)
            .map_err(io)?;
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
            self.reclaim(&old)
        }
    }

    pub fn rmdir(&mut self, dir: u64, name: &str) -> R<()> {
        if let Some(x) = &mut self.v3 {
            return x.rmdir(dir, name);
        }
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
        if let Some(x) = &mut self.v3 {
            return x.rename(dir, name, newdir, newname, noreplace);
        }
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
            let id = self.store.as_deref().expect("VAULT 2 only").new_record_id(new.as_bytes());
            let mut rec = self.cat.current(old).expect("current").copy_as(name, id);
            rec.added = Instant::now();
            let replaced = self
                .store
                .as_deref()
                .expect("VAULT 2 only")
                .replace(&mut self.cat, rec)
                .map_err(io)?;
            if let Some(t) = target.filter(|t| !self.is_dir(*t)) {
                self.retire(t, replaced)?;
            } else {
                self.reclaim(&replaced)?;
            }
            let gone = self
                .store
                .as_deref()
                .expect("VAULT 2 only")
                .detach(&mut self.cat, old)
                .map_err(io)?;
            self.reclaim(&gone)?;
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
    /// Drops every uncommitted draft, deleting the objects it had written
    /// (only this session's own draft objects; nothing a record names).
    pub fn discard_all(&mut self) {
        if let Some(x) = &mut self.v3 {
            return x.discard_all();
        }
        for ino in 1..=self.nodes.len() as u64 {
            if self.file(ino).is_ok_and(|f| f.draft.is_some()) {
                self.discard(ino);
            }
        }
    }

    pub fn clear(&mut self) {
        if let Some(x) = &self.v3 {
            // Revocation: the vault refuses everything from now on.
            x.vault.revoke();
            return;
        }
        self.epoch += 1;
        self.cache.clear();
        self.work.clear();
        self.dirty_order.clear();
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
