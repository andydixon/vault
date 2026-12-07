// SPDX-License-Identifier: GPL-3.0-or-later

//! Time Machine (snapshots, version history, recycle bin) and the
//! Observatory (storage accounting, garbage collection, scrubbing) for one
//! identity (docs/SNAPSHOTS.md, VERSION_HISTORY.md, RECYCLE_BIN.md,
//! GARBAGE_COLLECTION.md, INTEGRITY_SCRUBBING.md).

use super::crypto::{NONCE, OWNER};
use super::vault::{Chunk, Inode, Map, NodeKind, ROOT_INO, Snapshot, TrashItem, Vault, Version, keys, now_ns};
use crate::error::{Error, Kind, Result};
use crate::store::Id;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};

fn err(kind: Kind, msg: impl Into<String>) -> Error {
    Error::new(msg).with_kind(kind)
}

fn json<T: for<'a> serde::Deserialize<'a>>(b: &[u8], what: &str) -> Result<T> {
    serde_json::from_slice(b).map_err(|_| err(Kind::Corrupt, format!("a {what} entry is malformed")))
}

fn split(path: &str) -> (String, String) {
    let p = path.trim_matches('/');
    match p.rsplit_once('/') {
        Some((d, n)) => (d.to_string(), n.to_string()),
        None => (String::new(), p.to_string()),
    }
}

/// Every named inode of a committed tree, by path ("/a/b"), from the
/// directory entries (authoritative); a loop or an entry naming a
/// missing inode is skipped.
pub fn files(v: &Vault, tree: Option<&str>) -> Result<BTreeMap<String, (u64, Inode)>> {
    let mut inodes = HashMap::new();
    for (k, val) in v.scan_tree(tree, b"i")? {
        inodes.insert(keys::u64_at(&k, 1), json::<Inode>(&val, "inode")?);
    }
    let mut children: HashMap<u64, Vec<(String, u64)>> = HashMap::new();
    for (k, val) in v.scan_tree(tree, b"d")? {
        let name = String::from_utf8_lossy(&k[9..]).into_owned();
        let ino = u64::from_be_bytes(val[..8].try_into().unwrap_or([0; 8]));
        children.entry(keys::u64_at(&k, 1)).or_default().push((name, ino));
    }
    let mut out = BTreeMap::new();
    let mut seen = HashSet::from([ROOT_INO]);
    let mut todo = vec![(ROOT_INO, String::new())];
    while let Some((dir, path)) = todo.pop() {
        for (name, ino) in children.get(&dir).into_iter().flatten() {
            let Some(i) = inodes.get(ino) else { continue };
            if !seen.insert(*ino) {
                continue;
            }
            let p = format!("{path}/{name}");
            if i.k == NodeKind::Dir {
                todo.push((*ino, p.clone()));
            }
            out.insert(p, (*ino, i.clone()));
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------- snapshots

pub fn snapshots(v: &Vault) -> Result<Vec<(u64, Snapshot)>> {
    v.entries(b"s")?
        .iter()
        .map(|(k, val)| Ok((keys::u64_at(k, 1), json(val, "snapshot")?)))
        .collect()
}

/// A snapshot by name or number.
pub fn snapshot(v: &Vault, which: &str) -> Result<(u64, Snapshot)> {
    let all = snapshots(v)?;
    all.iter()
        .rev()
        .find(|(_, s)| s.name == which)
        .or_else(|| which.parse::<u64>().ok().and_then(|n| all.iter().find(|(seq, _)| *seq == n)))
        .cloned()
        .ok_or_else(|| err(Kind::NotFound, format!("{which}: no such snapshot")))
}

/// Commits, then records the committed tree as a snapshot.
pub fn snapshot_create(v: &Vault, name: &str, desc: &str) -> Result<u64> {
    if name.is_empty() || name.len() > 200 || name.parse::<u64>().is_ok() {
        return Err(err(
            Kind::Invalid,
            "a snapshot name must be text of at most 200 bytes, not a number",
        ));
    }
    if snapshots(v)?.iter().any(|(_, s)| s.name == name) {
        return Err(err(Kind::Exists, format!("snapshot {name} already exists")));
    }
    v.commit()?;
    let r = v.root()?;
    let seq = v.next_seq()?;
    let s = Snapshot {
        name: name.to_string(),
        desc: desc.to_string(),
        time: now_ns(),
        generation: r.generation,
        tree: r.tree,
    };
    v.put_entry(&keys::snapshot(seq), &s)?;
    v.commit()?;
    Ok(seq)
}

pub fn snapshot_delete(v: &Vault, which: &str) -> Result<Snapshot> {
    let (seq, s) = snapshot(v, which)?;
    v.remove_entry(&keys::snapshot(seq))?;
    v.commit()?;
    Ok(s)
}

#[derive(Debug, PartialEq, Eq, Serialize)]
pub enum Change {
    Added,
    Removed,
    Modified,
}

/// Differences from `a` to `b` (None: the live tree).
pub fn diff(v: &Vault, a: Option<&Snapshot>, b: Option<&Snapshot>) -> Result<Vec<(Change, String)>> {
    v.commit()?;
    let live = v.tree_root()?;
    let fa = files(v, a.map_or(live.as_deref(), |s| s.tree.as_deref()))?;
    let fb = files(v, b.map_or(live.as_deref(), |s| s.tree.as_deref()))?;
    let mut out = Vec::new();
    for (p, (_, i)) in &fa {
        match fb.get(p) {
            None => out.push((Change::Removed, p.clone())),
            Some((_, j)) if i.k == NodeKind::File && (i.map != j.map || i.size != j.size || i.mode != j.mode) => {
                out.push((Change::Modified, p.clone()))
            }
            _ => {}
        }
    }
    for p in fb.keys() {
        if !fa.contains_key(p) {
            out.push((Change::Added, p.clone()));
        }
    }
    out.sort_by(|x, y| x.1.cmp(&y.1));
    Ok(out)
}

/// Restores `path` (a file or directory; "" for everything) from a
/// snapshot into the live tree as one transaction, after a protective
/// snapshot. Live files in the way go to the recycle bin; with `to`, the
/// restored tree goes there instead. Returns the paths restored.
pub fn snapshot_restore(v: &Vault, which: &str, path: &str, to: Option<&str>) -> Result<Vec<String>> {
    let (_, snap) = snapshot(v, which)?;
    let src = files(v, snap.tree.as_deref())?;
    let base = format!("/{}", path.trim_matches('/'));
    let base = if base == "/" { String::new() } else { base };
    let chosen: Vec<(&String, &(u64, Inode))> = src
        .iter()
        .filter(|(p, _)| base.is_empty() || **p == base || p.starts_with(&format!("{base}/")))
        .collect();
    if chosen.is_empty() {
        return Err(err(Kind::NotFound, format!("{path}: not in snapshot {}", snap.name)));
    }
    let names: HashSet<String> = snapshots(v)?.into_iter().map(|s| s.1.name).collect();
    let stem = format!("before-restore-{}", now_ns() / 1_000_000_000);
    let name = (1..)
        .map(|n| if n == 1 { stem.clone() } else { format!("{stem}-{n}") })
        .find(|n| !names.contains(n))
        .expect("unbounded");
    snapshot_create(
        v,
        &name,
        &format!(
            "automatic, before restoring {} from {}",
            if base.is_empty() { "everything" } else { &base },
            snap.name
        ),
    )?;
    let parent_len = base.rfind('/').unwrap_or(0);
    let mut restored = Vec::new();
    for (p, (_, i)) in chosen {
        let target = match to {
            // Into the directory `t`, as `cp -r` would.
            Some(t) => format!("/{}/{}", t.trim_matches('/'), p[parent_len..].trim_start_matches('/')),
            None => p.clone(),
        };
        let (dir, name) = split(&target);
        let parent = v.mkdir_all(&dir)?;
        match i.k {
            NodeKind::Dir => {
                v.mkdir_all(&target)?;
            }
            NodeKind::File => {
                if v.lookup(parent, &name)?.is_some() {
                    match v.stat(v.lookup(parent, &name)?.expect("looked up"))?.kind {
                        NodeKind::File => {
                            v.unlink(parent, &name, false)?;
                        }
                        NodeKind::Dir => return Err(err(Kind::IsDir, format!("{target}: a directory is in the way"))),
                    }
                }
                let ino = v.create_from(parent, &name, i.mode, i.mtime, i.size, &i.map)?;
                let _ = ino;
                restored.push(target);
            }
        }
    }
    v.commit()?;
    Ok(restored)
}

// ---------------------------------------------------------------- history

pub fn versions(v: &Vault, ino: u64) -> Result<Vec<(u64, Version)>> {
    v.entries(&keys::version_prefix(ino))?
        .iter()
        .map(|(k, val)| Ok((keys::u64_at(k, 9), json(val, "version")?)))
        .collect()
}

fn version(v: &Vault, ino: u64, n: u64) -> Result<Version> {
    v.get_entry(&keys::version(ino, n))?
        .ok_or_else(|| err(Kind::NotFound, format!("no version {n}")))
}

pub fn as_inode(ver: &Version) -> Inode {
    Inode {
        k: NodeKind::File,
        mode: ver.mode,
        mtime: ver.mtime,
        ctime: ver.time,
        size: ver.size,
        parent: 0,
        name: String::new(),
        map: ver.map.clone(),
    }
}

/// Restores version `n` of `ino` in place (the current content becomes a
/// version) or, with `copy`, as a new file at that path.
pub fn version_restore(v: &Vault, ino: u64, n: u64, copy: Option<&str>) -> Result<()> {
    let ver = version(v, ino, n)?;
    match copy {
        Some(path) => {
            let (dir, name) = split(path);
            let parent = v.mkdir_all(&dir)?;
            v.create_from(parent, &name, ver.mode, ver.mtime, ver.size, &ver.map)?;
        }
        None => v.set_content(ino, ver.size, &ver.map, "before restore")?,
    }
    v.commit()?;
    Ok(())
}

pub fn version_remove(v: &Vault, ino: u64, n: u64) -> Result<()> {
    version(v, ino, n)?;
    v.remove_entry(&keys::version(ino, n))?;
    v.commit()?;
    Ok(())
}

pub fn version_pin(v: &Vault, ino: u64, n: u64, pinned: bool, label: Option<&str>) -> Result<()> {
    let mut ver = version(v, ino, n)?;
    ver.pinned = pinned;
    if let Some(l) = label {
        ver.label = l.to_string();
    }
    v.put_entry(&keys::version(ino, n), &ver)?;
    v.commit()?;
    Ok(())
}

// ---------------------------------------------------------------- recycle bin

pub fn trash(v: &Vault) -> Result<Vec<(u64, TrashItem, u64)>> {
    let mut out = Vec::new();
    for (k, val) in v.entries(b"t")? {
        let item: TrashItem = json(&val, "recycle bin")?;
        let size = v.inode_of(item.inode).map(|i| i.size).unwrap_or(0);
        out.push((keys::u64_at(&k, 1), item, size));
    }
    Ok(out)
}

fn trash_item(v: &Vault, seq: u64) -> Result<TrashItem> {
    v.get_entry(&keys::trash(seq))?
        .ok_or_else(|| err(Kind::NotFound, format!("{seq}: not in the recycle bin")))
}

/// Puts an item back at its old path, or at `to`.
pub fn trash_restore(v: &Vault, seq: u64, to: Option<&str>) -> Result<String> {
    let item = trash_item(v, seq)?;
    let path = to.unwrap_or(&item.path).to_string();
    let (dir, name) = split(&path);
    let parent = v.mkdir_all(&dir)?;
    v.link_inode(item.inode, parent, &name)?;
    v.remove_entry(&keys::trash(seq))?;
    v.commit()?;
    Ok(format!("/{}", path.trim_matches('/')))
}

/// Removes items for good (their data goes at the next `vault gc`).
pub fn trash_remove(v: &Vault, seqs: &[u64]) -> Result<u64> {
    let mut n = 0;
    for &seq in seqs {
        let item = trash_item(v, seq)?;
        v.forget_inode(item.inode)?;
        v.remove_entry(&keys::trash(seq))?;
        n += 1;
    }
    v.commit()?;
    Ok(n)
}

// ---------------------------------------------------------------- accounting

#[derive(Debug, Default, Serialize)]
pub struct Usage {
    pub objects: u64,
    pub bytes: u64,
}

impl Usage {
    fn add(&mut self, size: u64) {
        self.objects += 1;
        self.bytes += size;
    }
}

/// This identity's storage, each object counted once, in the first
/// category that holds it (live, versions, recycle bin, snapshots,
/// metadata), plus what the directory holds that is not this identity's.
#[derive(Debug, Default, Serialize)]
pub struct Storage {
    pub logical: u64,
    pub files: u64,
    pub dirs: u64,
    pub live: Usage,
    pub versions: Usage,
    pub trash: Usage,
    pub snapshots: Usage,
    pub metadata: Usage,
    /// Logical bytes of chunks referenced more than once, counted once.
    pub dedup_saved: u64,
    /// Ours, but referenced by nothing (what `vault gc` would remove).
    pub unreferenced: Usage,
    /// Not this identity's: other identities, filler, legacy data.
    pub other: Usage,
    pub snapshot_count: u64,
    pub version_count: u64,
    pub trash_count: u64,
}

fn chunks_of(v: &Vault, m: &Map, out: &mut Vec<Chunk>) -> Result<()> {
    out.extend(v.map_entries(m)?.into_iter().map(|e| e.1));
    Ok(())
}

pub fn storage(v: &Vault) -> Result<Storage> {
    v.commit()?;
    let mut s = Storage::default();
    let r = v.root()?;
    (s.logical, s.files, s.dirs) = (r.stats.logical, r.stats.files, r.stats.dirs);
    let sizes: HashMap<Id, u64> = v.objs.list()?.into_iter().collect();
    let reachable = v.reachable()?;
    let mut counted: HashSet<Id> = HashSet::new();
    let count = |set: &mut Usage, id: Id, counted: &mut HashSet<Id>| {
        if counted.insert(id) {
            set.add(sizes.get(&id).copied().unwrap_or(0));
        }
    };
    let (mut live, mut vers, mut bin) = (Vec::new(), Vec::new(), Vec::new());
    let mut refs: HashMap<String, (u64, u32)> = HashMap::new();
    for (k, val) in v.entries(b"")? {
        match k.first() {
            Some(b'i') => {
                let i: Inode = json(&val, "inode")?;
                let mut cs = Vec::new();
                chunks_of(v, &i.map, &mut cs)?;
                for c in &cs {
                    let e = refs.entry(c.o.clone()).or_insert((0, c.n));
                    e.0 += 1;
                }
                if i.parent == 0 { bin.extend(cs) } else { live.extend(cs) }
            }
            Some(b'h') => {
                s.version_count += 1;
                chunks_of(v, &json::<Version>(&val, "version")?.map, &mut vers)?;
            }
            Some(b't') => s.trash_count += 1,
            Some(b's') => s.snapshot_count += 1,
            _ => {}
        }
    }
    s.dedup_saved = refs.values().map(|(n, size)| (n.saturating_sub(1)) * *size as u64).sum();
    for (set, cs) in [(&mut s.live, &live), (&mut s.versions, &vers), (&mut s.trash, &bin)] {
        for c in cs {
            if let Some(id) = Id::parse(&c.o) {
                count(set, id, &mut counted);
            }
        }
    }
    // Snapshot-only chunks, then pages and roots.
    let mut pages: HashSet<Id> = HashSet::new();
    v.pages_of(&mut pages)?;
    for id in &reachable {
        if !counted.contains(id) && !pages.contains(id) {
            count(&mut s.snapshots, *id, &mut counted);
        }
    }
    for id in &reachable {
        count(&mut s.metadata, *id, &mut counted);
    }
    for (id, size) in &sizes {
        if counted.contains(id) {
            continue;
        }
        let ours = v
            .objs
            .read_prefix(id, NONCE + OWNER)
            .map(|p| v.keys().owns(id, &p))
            .unwrap_or(false);
        if ours { s.unreferenced.add(*size) } else { s.other.add(*size) }
    }
    Ok(s)
}

// ---------------------------------------------------------------- collection

#[derive(Debug, Default, Serialize)]
pub struct GcReport {
    pub examined: u64,
    pub reachable: u64,
    pub removed: Usage,
    /// Not this identity's: never touched.
    pub other: u64,
    pub expired_trash: u64,
    pub expired_versions: u64,
    pub stale_fingerprints: u64,
    pub temporary_files: u64,
    pub dry_run: bool,
    pub cancelled: bool,
}

/// Mark and sweep for this identity. Applies the recycle-bin and version
/// age limits first, then removes objects that carry this identity's
/// ownership tag and that nothing (live tree, versions, bin, snapshots)
/// references. Other identities' objects, filler and `legacy/` are never
/// touched. Safe to interrupt: an unreferenced object is never needed.
///
/// Refuses while a root slot is damaged: the vault then runs from the
/// other slot, the lost commit's pages and chunks look unreferenced, and
/// they are all `vault recover` could rebuild that commit from.
pub fn gc(v: &Vault, dry_run: bool, batch: usize, cancel: &AtomicBool, progress: &mut dyn FnMut(&GcReport)) -> Result<GcReport> {
    let mut rep = GcReport {
        dry_run,
        ..GcReport::default()
    };
    if v.root_slot_damaged() {
        return Err(err(
            Kind::Corrupt,
            format!("{ROOT_SLOT_DAMAGED}; nothing was removed: {ROOT_SLOT_ADVICE}"),
        ));
    }
    v.commit()?;
    let st = v.settings()?;
    let now = now_ns();
    let day = 86_400 * 1_000_000_000i64;
    if st.trash.days > 0 {
        let old: Vec<u64> = trash(v)?
            .into_iter()
            .filter(|(_, t, _)| now - t.time > st.trash.days as i64 * day)
            .map(|e| e.0)
            .collect();
        rep.expired_trash = old.len() as u64;
        if !dry_run && !old.is_empty() {
            trash_remove(v, &old)?;
        }
    }
    if st.history.days > 0 || st.history.budget > 0 {
        let mut all: Vec<(Vec<u8>, Version)> = Vec::new();
        for (k, val) in v.entries(b"h")? {
            all.push((k.to_vec(), json(&val, "version")?));
        }
        all.sort_by_key(|e| std::cmp::Reverse(e.1.time));
        let mut total = 0u64;
        for (k, ver) in all {
            total += ver.size;
            let old = st.history.days > 0 && now - ver.time > st.history.days as i64 * day;
            let over = st.history.budget > 0 && total > st.history.budget;
            if !ver.pinned && (old || over) {
                rep.expired_versions += 1;
                if !dry_run {
                    v.remove_entry(&k)?;
                }
            }
        }
        if !dry_run {
            v.commit()?;
        }
    }
    let reachable = v.reachable()?;
    rep.reachable = reachable.len() as u64;
    // Fingerprints must not keep, or point at, collected chunks.
    let mut stale = Vec::new();
    for (k, val) in v.entries(b"f")? {
        let c: Chunk = json(&val, "fingerprint")?;
        if Id::parse(&c.o).is_none_or(|id| !reachable.contains(&id)) {
            stale.push(k.to_vec());
        }
    }
    rep.stale_fingerprints = stale.len() as u64;
    if !dry_run && !stale.is_empty() {
        for k in &stale {
            v.remove_entry(k)?;
        }
        v.commit()?;
    }
    let reachable = if dry_run || stale.is_empty() { reachable } else { v.reachable()? };
    let mut pending = Vec::new();
    for (id, size) in v.objs.list()? {
        rep.examined += 1;
        if reachable.contains(&id) {
            continue;
        }
        let ours = v
            .objs
            .read_prefix(&id, NONCE + OWNER)
            .map(|p| v.keys().owns(&id, &p))
            .unwrap_or(false);
        if !ours {
            rep.other += 1;
            continue;
        }
        pending.push((id, size));
    }
    // One more commit before anything is removed: it puts the tree just
    // marked into the other root slot too. Until now that slot held the
    // previous commit, whose pages are about to go; were the newer slot
    // lost during or after the sweep, the vault would fall back to a root
    // naming deleted pages. (The tree is unchanged, so `reachable` holds.)
    if !dry_run && !pending.is_empty() {
        v.adjust_stats(|_| {})?;
        v.commit()?;
    }
    for group in pending.chunks(batch.max(1)) {
        if cancel.load(Ordering::SeqCst) {
            rep.cancelled = true;
            break;
        }
        for (id, size) in group {
            if !dry_run {
                v.objs.remove(id)?;
            }
            rep.removed.add(*size);
        }
        if !dry_run {
            v.objs.sync()?;
        }
        progress(&rep);
    }
    if !dry_run && !rep.cancelled {
        rep.temporary_files = v.objs.remove_temporaries()?;
        let removed = rep.removed.bytes;
        v.adjust_stats(|s| s.physical = s.physical.saturating_sub(removed))?;
        v.commit()?;
    }
    Ok(rep)
}

/// What `verify`, `scrub` and `gc` say about a damaged root slot.
pub const ROOT_SLOT_DAMAGED: &str = "a root slot is damaged or missing, so the newest commit may be lost";
pub const ROOT_SLOT_ADVICE: &str =
    "vault recover can rebuild from what is left of it, and vault gc would delete that (the next change to the vault overwrites the slot)";

// ---------------------------------------------------------------- scrubbing

#[derive(Debug, PartialEq, Eq, Serialize, Clone, Copy)]
pub enum Damage {
    Missing,
    Corrupt,
    Unreadable,
}

#[derive(Debug, Serialize)]
pub struct Problem {
    pub class: Damage,
    pub object: String,
    pub what: String,
    /// Files that need the object.
    pub paths: Vec<String>,
}

#[derive(Debug, Default, Serialize)]
pub struct ScrubReport {
    pub pages: u64,
    pub chunks: u64,
    pub bytes: u64,
    pub problems: Vec<Problem>,
    pub cancelled: bool,
    /// Where an incremental scrub stopped (resume from here).
    pub cursor: Option<u64>,
}

fn classify(e: &Error) -> Damage {
    match e.kind {
        Kind::NotFound => Damage::Missing,
        Kind::Corrupt => Damage::Corrupt,
        _ => Damage::Unreadable,
    }
}

/// Reads and authenticates everything this identity references: every
/// metadata page, and (unless `metadata_only`) every chunk of every file,
/// version and snapshot. Rate-limited to `rate` bytes a second when given.
/// An incremental scrub starts at inode `from` and stops after `budget`
/// bytes, returning the cursor.
pub fn scrub(
    v: &Vault,
    metadata_only: bool,
    rate: Option<u64>,
    from: u64,
    budget: Option<u64>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&ScrubReport),
) -> Result<ScrubReport> {
    let mut rep = ScrubReport::default();
    let start = std::time::Instant::now();
    if v.root_slot_damaged() {
        rep.problems.push(Problem {
            class: Damage::Corrupt,
            object: String::new(),
            what: format!("{ROOT_SLOT_DAMAGED}; {ROOT_SLOT_ADVICE}"),
            paths: vec![],
        });
    }
    let mut pages = HashSet::new();
    if let Err(e) = v.pages_of(&mut pages) {
        rep.problems.push(Problem {
            class: classify(&e),
            object: String::new(),
            what: e.msg,
            paths: vec![],
        });
    }
    rep.pages = pages.len() as u64;
    if metadata_only {
        return Ok(rep);
    }
    let live = files(v, v.tree_root()?.as_deref())?;
    let path_of: HashMap<u64, String> = live.iter().map(|(p, (ino, _))| (*ino, p.clone())).collect();
    let mut maps: Vec<(u64, String, Map)> = Vec::new();
    for (k, val) in v.entries(b"")? {
        match k.first() {
            Some(b'i') => {
                let ino = keys::u64_at(&k, 1);
                let i: Inode = json(&val, "inode")?;
                let p = path_of.get(&ino).cloned().unwrap_or_else(|| "(recycle bin)".into());
                maps.push((ino, p, i.map));
            }
            Some(b'h') => {
                let ino = keys::u64_at(&k, 1);
                let p = format!("{} (version)", path_of.get(&ino).cloned().unwrap_or_default());
                maps.push((ino, p, json::<Version>(&val, "version")?.map));
            }
            _ => {}
        }
    }
    for (_, s) in snapshots(v)? {
        for (p, (ino, i)) in files(v, s.tree.as_deref())? {
            maps.push((ino, format!("{p} (snapshot {})", s.name), i.map));
        }
    }
    maps.sort_by_key(|m| m.0);
    let mut seen: HashMap<String, Option<usize>> = HashMap::new();
    let cs = v.settings()?.chunk_data();
    let mut buf = crate::secret::SecretVec::with_capacity(cs);
    let mut spent = 0u64;
    for (ino, path, map) in maps {
        if ino < from {
            continue;
        }
        if cancel.load(Ordering::SeqCst) {
            rep.cancelled = true;
            rep.cursor = Some(ino);
            break;
        }
        if budget.is_some_and(|b| spent >= b) {
            rep.cursor = Some(ino);
            break;
        }
        let entries = match v.map_entries(&map) {
            Ok(e) => e,
            Err(e) => {
                rep.problems.push(Problem {
                    class: classify(&e),
                    object: map.tree.clone().unwrap_or_default(),
                    what: e.msg,
                    paths: vec![path],
                });
                continue;
            }
        };
        for (_, c) in entries {
            if let Some(known) = seen.get(&c.o) {
                if let Some(i) = known {
                    rep.problems[*i].paths.push(path.clone());
                }
                continue;
            }
            match v.load_chunk(&c, &mut buf) {
                Ok(()) => {
                    rep.chunks += 1;
                    rep.bytes += c.n as u64;
                    spent += c.n as u64;
                    seen.insert(c.o.clone(), None);
                }
                Err(e) => {
                    seen.insert(c.o.clone(), Some(rep.problems.len()));
                    rep.problems.push(Problem {
                        class: classify(&e),
                        object: c.o.clone(),
                        what: e.msg,
                        paths: vec![path.clone()],
                    });
                }
            }
            if let Some(r) = rate.filter(|&r| r > 0) {
                let due = std::time::Duration::from_secs_f64(rep.bytes as f64 / r as f64);
                if let Some(wait) = due.checked_sub(start.elapsed()) {
                    std::thread::sleep(wait);
                }
            }
        }
        progress(&rep);
    }
    Ok(rep)
}

/// Inode numbers a path names: "/" components resolved in the live tree.
pub fn resolve(v: &Vault, path: &str) -> Result<u64> {
    v.resolve(path)
}

/// A VAULT 3 vault as a [`crate::store::Sink`], for `absorb`, `add URL`
/// and `mirror`. Each file is its own transaction, as with VAULT 2: it is
/// committed once all of it is written, and a file that fails (a short
/// archive, a dropped download) is rolled back, leaving the vault as the
/// last file left it. Parent directories are created as needed; a file
/// that already exists is replaced (its old content goes to the version
/// history when that is enabled).
pub struct VaultSink<'a>(pub &'a Vault);

impl crate::store::Sink for VaultSink<'_> {
    fn add_reader(
        &mut self,
        src: &mut dyn std::io::Read,
        size: u64,
        mode: u32,
        mtime: crate::util::Instant,
        name: &crate::store::VaultName,
    ) -> Result<crate::store::Added> {
        let v = self.0;
        if size > crate::store::FILE_LIMIT {
            crate::bail!("{name}: larger than 1 TiB");
        }
        let r = (|| -> Result<bool> {
            let (dir, file) = split(name.as_str());
            let parent = v.mkdir_all(&dir)?;
            let (ino, replaced) = match v.lookup(parent, &file)? {
                Some(i) if v.stat(i)?.kind == NodeKind::Dir => {
                    return Err(err(Kind::IsDir, format!("{name}: is a directory")));
                }
                Some(i) => {
                    v.truncate(i, 0)?;
                    (i, true)
                }
                None => (v.create(parent, &file, mode)?, false),
            };
            let mut buf = zeroize::Zeroizing::new(vec![0u8; (4 << 20).min(size.max(1)) as usize]);
            let mut off = 0u64;
            while off < size {
                let want = (size - off).min(buf.len() as u64) as usize;
                let n = match crate::crypto::stream::read_full(src, &mut buf[..want]) {
                    Ok(n) => n,
                    Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => 0,
                    Err(e) => return Err(Error::from(e)),
                };
                if n < want {
                    return Err(err(Kind::SourceShort, "source ended early"));
                }
                v.write(ino, off, &buf[..n])?;
                off += n as u64;
            }
            let ns = mtime.secs.saturating_mul(1_000_000_000).saturating_add(mtime.nanos as i64);
            v.set_attr(ino, Some(mode & 0o777), Some(ns))?;
            v.commit()?;
            Ok(replaced)
        })();
        match r {
            Ok(replaced) => Ok(crate::store::Added { replaced }),
            Err(e) => {
                // Callers such as mirror go on to the next file; if the
                // partial one cannot be dropped, publish nothing more.
                if v.rollback().is_err() {
                    v.revoke();
                }
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests;
