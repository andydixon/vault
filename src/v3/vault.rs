// SPDX-License-Identifier: GPL-3.0-or-later

//! One identity's view of a VAULT 3 vault: its key record, root slots and
//! metadata tree, the namespace (persistent directories, stable inode
//! numbers, atomic rename), chunked file data with copy-on-write and
//! sparse holes, and the commit that publishes it all
//! (docs/VAULT3_FORMAT.md, docs/TRANSACTIONS.md).
//!
//! Changes accumulate in memory (changed tree nodes, dirty chunks) until
//! [`Vault::commit`]. Dirty chunks beyond a bound are written early as
//! unreachable objects, so files larger than memory can be written; only
//! the root publication makes anything visible.

use super::crypto::{self, Class, FLAG_ZSTD, Keys, MAX_OBJECT, Padding};
use super::objects::Objects;
use super::tree::{Bytes, Pages, Tree};
use crate::crypto::fury;
use crate::crypto::kem::Identity;
use crate::error::{Error, Kind, Result};
use crate::secret::{SecretArray, SecretVec};
use crate::store::Id;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use zeroize::Zeroizing;

pub const KEY_RECORD: usize = 16384;
pub const ROOT_INO: u64 = 1;
/// Largest logical file size (sparse files included).
pub const MAX_FILE: u64 = 1 << 48;
pub const MAX_NAME: usize = 255;
const MAX_ROOT_BODY: usize = 4096 - crypto::OVERHEAD;
const INLINE_CHUNKS: usize = 32;
const KEY_MAGIC: &[u8] = b"VAULT3-KEY\x01";
/// Dirty chunk bytes kept in memory before they are written early.
const DIRTY_LIMIT: usize = 64 << 20;
const PAGE_CACHE: usize = 512;
/// Directory levels walked towards the root before giving up.
const MAX_DEPTH: usize = 4096;

fn err(kind: Kind, msg: impl Into<String>) -> Error {
    Error::new(msg).with_kind(kind)
}

pub fn now_ns() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as i64)
        .unwrap_or(0)
}

fn id_hex(id: &Id) -> String {
    id.hex()
}

fn parse_id(s: &str) -> Result<Id> {
    Id::parse(s).ok_or_else(|| err(Kind::Corrupt, "metadata names an invalid object"))
}

// ---------------------------------------------------------------- settings

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Compress {
    Off,
    Fast,
    Balanced,
    Maximum,
}

impl Compress {
    pub fn level(self) -> Option<i32> {
        match self {
            Compress::Off => None,
            Compress::Fast => Some(1),
            Compress::Balanced => Some(3),
            Compress::Maximum => Some(19),
        }
    }

    pub fn parse(s: &str) -> Option<Compress> {
        Some(match s {
            "off" => Compress::Off,
            "fast" => Compress::Fast,
            "balanced" => Compress::Balanced,
            "maximum" => Compress::Maximum,
            _ => return None,
        })
    }
}

/// Version history policy (docs/VERSION_HISTORY.md). `keep` 0 is off.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    pub keep: u32,
    /// Versions older than this many days may be removed (0: no age limit).
    pub days: u32,
    /// Bytes of retained versions per vault (0: unlimited).
    pub budget: u64,
    /// Changes within this many seconds of the last version are coalesced.
    pub coalesce: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Trash {
    pub enabled: bool,
    /// Days an item stays before `vault gc` may remove it (0: until emptied).
    pub days: u32,
}

/// Limits in bytes (0: none) and the warning threshold in per cent.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Quota {
    pub logical: u64,
    pub physical: u64,
    pub warn: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    /// Chunk object bucket: 262144, 1048576 or 4194304.
    pub chunk: u32,
    pub padding: Padding,
    pub compress: Compress,
    pub dedup: bool,
    pub history: History,
    pub trash: Trash,
    #[serde(default)]
    pub quota: Quota,
    /// Refuse names Windows cannot hold (CON, AUX, trailing dots …).
    #[serde(default)]
    pub portable_names: bool,
}

pub const CHUNK_SIZES: [u32; 3] = [262_144, 1_048_576, 4_194_304];

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            chunk: 1_048_576,
            padding: Padding::Balanced,
            compress: Compress::Balanced,
            dedup: true,
            history: History {
                keep: 10,
                days: 0,
                budget: 0,
                coalesce: 300,
            },
            trash: Trash { enabled: true, days: 30 },
            quota: Quota {
                warn: 90,
                ..Quota::default()
            },
            portable_names: false,
        }
    }
}

impl Settings {
    /// For hardened and maximum profiles: no size-revealing features.
    pub fn hardened() -> Settings {
        Settings {
            padding: Padding::Conservative,
            compress: Compress::Off,
            dedup: false,
            ..Settings::default()
        }
    }

    /// Data bytes per chunk.
    pub fn chunk_data(&self) -> usize {
        self.chunk as usize - crypto::OVERHEAD
    }

    pub fn check(&self) -> Result<()> {
        if !CHUNK_SIZES.contains(&self.chunk) {
            return Err(err(Kind::Invalid, "chunk size must be 256K, 1M or 4M"));
        }
        Ok(())
    }
}

// ---------------------------------------------------------------- root

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stats {
    /// Logical bytes of live files.
    pub logical: u64,
    pub files: u64,
    pub dirs: u64,
    /// Bytes of objects this identity has written and not collected
    /// (an estimate; `vault storage` measures).
    #[serde(default)]
    pub physical: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Root {
    pub v: u32,
    #[serde(rename = "gen")]
    pub generation: u64,
    pub tree: Option<String>,
    pub created: i64,
    pub time: i64,
    pub next_ino: u64,
    pub next_seq: u64,
    pub settings: Settings,
    pub stats: Stats,
    /// A multi-step operation in progress (import, restore, collect).
    #[serde(default)]
    pub intent: Option<serde_json::Value>,
}

impl Root {
    fn new(settings: Settings) -> Root {
        let t = now_ns();
        Root {
            v: 1,
            generation: 0,
            tree: None,
            created: t,
            time: t,
            next_ino: ROOT_INO + 1,
            next_seq: 1,
            settings,
            stats: Stats {
                dirs: 1,
                ..Stats::default()
            },
            intent: None,
        }
    }
}

// ---------------------------------------------------------------- inodes

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum NodeKind {
    #[serde(rename = "f")]
    File,
    #[serde(rename = "d")]
    Dir,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Chunk {
    pub o: String,
    pub n: u32,
    #[serde(default)]
    pub z: u8,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Map {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub inline: BTreeMap<u64, Chunk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tree: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Inode {
    pub k: NodeKind,
    pub mode: u32,
    pub mtime: i64,
    pub ctime: i64,
    pub size: u64,
    pub parent: u64,
    pub name: String,
    #[serde(default)]
    pub map: Map,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attr {
    pub ino: u64,
    pub kind: NodeKind,
    pub mode: u32,
    pub mtime: i64,
    pub ctime: i64,
    pub size: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Version {
    pub time: i64,
    pub size: u64,
    pub mtime: i64,
    pub mode: u32,
    pub map: Map,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub pinned: bool,
    #[serde(default)]
    pub why: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TrashItem {
    pub path: String,
    pub time: i64,
    pub inode: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Snapshot {
    pub name: String,
    #[serde(default)]
    pub desc: String,
    pub time: i64,
    #[serde(rename = "gen")]
    pub generation: u64,
    pub tree: Option<String>,
}

pub mod keys {
    pub fn inode(ino: u64) -> Vec<u8> {
        let mut k = b"i".to_vec();
        k.extend_from_slice(&ino.to_be_bytes());
        k
    }
    pub fn dirent(parent: u64, name: &str) -> Vec<u8> {
        let mut k = dir_prefix(parent);
        k.extend_from_slice(name.as_bytes());
        k
    }
    pub fn dir_prefix(parent: u64) -> Vec<u8> {
        let mut k = b"d".to_vec();
        k.extend_from_slice(&parent.to_be_bytes());
        k
    }
    pub fn version(ino: u64, seq: u64) -> Vec<u8> {
        let mut k = version_prefix(ino);
        k.extend_from_slice(&seq.to_be_bytes());
        k
    }
    pub fn version_prefix(ino: u64) -> Vec<u8> {
        let mut k = b"h".to_vec();
        k.extend_from_slice(&ino.to_be_bytes());
        k
    }
    pub fn trash(seq: u64) -> Vec<u8> {
        let mut k = b"t".to_vec();
        k.extend_from_slice(&seq.to_be_bytes());
        k
    }
    pub fn snapshot(seq: u64) -> Vec<u8> {
        let mut k = b"s".to_vec();
        k.extend_from_slice(&seq.to_be_bytes());
        k
    }
    pub fn fingerprint(fp: &[u8; 32]) -> Vec<u8> {
        let mut k = b"f".to_vec();
        k.extend_from_slice(fp);
        k
    }
    pub const IMPORT: &[u8] = b"m";
    pub fn u64_at(k: &[u8], at: usize) -> u64 {
        u64::from_be_bytes(k[at..at + 8].try_into().expect("eight bytes"))
    }
}

/// Checks one path component.
pub fn check_name(name: &str, portable: bool) -> Result<()> {
    let bad = |why: &str| Err(err(Kind::Invalid, format!("{name:?}: {why}")));
    if name.is_empty() || name == "." || name == ".." {
        return bad("not a file name");
    }
    if name.len() > MAX_NAME {
        return bad("name longer than 255 bytes");
    }
    if name.contains('/') || name.contains('\0') {
        return bad("names cannot contain / or NUL");
    }
    if portable {
        if name.ends_with('.') || name.ends_with(' ') || name.chars().any(|c| "<>:\"\\|?*".contains(c) || (c as u32) < 32) {
            return bad("not a portable name (Windows refuses it)");
        }
        let stem = name.split('.').next().unwrap_or_default().to_ascii_uppercase();
        let reserved = ["CON", "PRN", "AUX", "NUL"].contains(&stem.as_str())
            || ((stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.len() == 4
                && stem.as_bytes()[3].is_ascii_digit()
                && stem.as_bytes()[3] != b'0');
        if reserved {
            return bad("a reserved name on Windows");
        }
    }
    Ok(())
}

// ---------------------------------------------------------------- gate

/// The session's publication gate: a commit publishes only while the
/// gate is live, and revocation never waits for storage
/// (docs/SENTINEL.md, "Transactions").
#[derive(Default)]
pub struct Gate(AtomicU8);

const LIVE: u8 = 0;
const PUBLISHING: u8 = 1;
const REVOKED: u8 = 2;

impl Gate {
    /// Enters publication; false once revoked.
    fn enter(&self) -> bool {
        self.0
            .compare_exchange(LIVE, PUBLISHING, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    fn leave(&self) {
        let _ = self.0.compare_exchange(PUBLISHING, LIVE, Ordering::SeqCst, Ordering::SeqCst);
    }

    /// Revokes without waiting. Returns whether a publication decided
    /// before revocation was in flight (it completes; nothing after it).
    pub fn revoke(&self) -> bool {
        self.0.swap(REVOKED, Ordering::SeqCst) == PUBLISHING
    }

    pub fn revoked(&self) -> bool {
        self.0.load(Ordering::SeqCst) == REVOKED
    }
}

// ---------------------------------------------------------------- pages

/// Encrypted pages with a small cache of decrypted bodies.
pub struct PageIo {
    objs: Arc<Objects>,
    keys: Arc<Keys>,
    padding: Mutex<Padding>,
    cache: Mutex<HashMap<Id, Bytes>>,
    /// Bytes of objects written through this handle.
    pub written: std::sync::atomic::AtomicU64,
}

impl Pages for PageIo {
    fn load(&self, id: &Id) -> Result<Bytes> {
        if let Some(b) = self.cache.lock().unwrap_or_else(|e| e.into_inner()).get(id) {
            return Ok(b.clone());
        }
        let file = self.objs.read(id).map_err(|e| missing(e, "metadata page"))?;
        let mut out = SecretVec::with_capacity(file.len());
        if self.keys.open(Class::Page, id, &file, &mut out).is_none() {
            return Err(err(Kind::Corrupt, format!("metadata page {} failed authentication", id.hex())));
        }
        let b = Zeroizing::new(out.expose().to_vec());
        let mut c = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if c.len() >= PAGE_CACHE {
            c.clear();
        }
        c.insert(*id, b.clone());
        Ok(b)
    }

    fn store(&self, body: &[u8]) -> Result<Id> {
        let mut rng = crate::rng::os();
        let id = Id(rng.array());
        let padding = *self.padding.lock().unwrap_or_else(|e| e.into_inner());
        let file = self
            .keys
            .seal(Class::Page, &id, 0, body, padding, &mut rng)
            .ok_or_else(|| Error::new("metadata page too large"))?;
        self.objs.create(&id, &file)?;
        self.written.fetch_add(file.len() as u64, Ordering::Relaxed);
        Ok(id)
    }
}

fn missing(e: Error, what: &str) -> Error {
    if e.kind == Kind::NotFound {
        err(Kind::NotFound, format!("{what} missing: {}", e.msg))
    } else {
        e
    }
}

// ---------------------------------------------------------------- vault

struct State {
    root: Root,
    /// The generation on disk when this view was read or last committed.
    base_gen: u64,
    tree: Tree,
    /// Chunk maps being changed, for files with tree maps.
    maps: HashMap<u64, Tree>,
    /// Chunks written but not yet stored: (ino, index) → data.
    dirty: HashMap<(u64, u64), SecretVec>,
    /// Files whose pre-change state is already saved as a version (or
    /// that did not exist at the last commit).
    touched: HashSet<u64>,
    /// Whether anything changed since the last commit.
    changed: bool,
    key_written: bool,
    /// Which of the two key record copies are absent; the next commit
    /// writes them.
    key_missing: [bool; 2],
}

pub struct Vault {
    dir: std::path::PathBuf,
    pub objs: Arc<Objects>,
    keys: Arc<Keys>,
    pages: PageIo,
    k_loc: SecretArray<32>,
    k_id: SecretArray<32>,
    recipient: crate::crypto::kem::Recipient,
    state: Mutex<State>,
    pub gate: Arc<Gate>,
    pub read_only: bool,
    /// A root slot was damaged or missing when this view was opened.
    slot_damaged: bool,
    /// The last chunks decrypted, by object ID (objects never change, so
    /// an entry cannot go stale): sequential reads smaller than a chunk
    /// decrypt it once.
    chunks: Mutex<std::collections::VecDeque<(String, SecretVec)>>,
}

/// Decrypted chunks kept for reads.
const CHUNK_CACHE: usize = 4;

/// Locator labels.
fn key_label(i: u8) -> String {
    format!("key/{i}")
}
fn root_label(i: u64) -> String {
    format!("root/{}", i % 2)
}

impl Vault {
    /// Opens `dir` (a VAULT 3 vault whose ID is `vault_id`) as `identity`.
    /// An identity that has never written sees an empty vault.
    pub fn open(dir: &Path, vault_id: [u8; 16], identity: &Identity, settings: Option<Settings>) -> Result<Vault> {
        Vault::open_with(dir, vault_id, identity, settings, None)
    }

    /// A read-only view of `root` instead of the newest root slot (a
    /// snapshot, or a root Lifeboat chose). Nothing is ever written.
    pub fn open_view(dir: &Path, vault_id: [u8; 16], identity: &Identity, root: Root) -> Result<Vault> {
        Vault::open_with(dir, vault_id, identity, None, Some(root))
    }

    fn open_with(dir: &Path, vault_id: [u8; 16], identity: &Identity, settings: Option<Settings>, view: Option<Root>) -> Result<Vault> {
        let mut o = Objects::new(dir);
        o.read_only = view.is_some();
        let objs = Arc::new(o);
        let k_loc = crypto::locator_key(&vault_id, identity.seed());
        let (k_id, key_written) = match read_key_record(&objs, &k_loc, identity)? {
            Some(k) => (k, true),
            None if view.is_some() => return Err(err(Kind::NotFound, "this key has no data in the vault")),
            None => (SecretArray::from_slice(&crate::rng::os().array::<32>()).expect("32 bytes"), false),
        };
        let key_missing = [0, 1].map(|i| !objs.exists(&crypto::locator(&k_loc, &key_label(i))));
        let keys = Arc::new(Keys::derive(vault_id, &k_id));
        let read_only = view.is_some();
        let (root, slot_damaged) = match view {
            Some(r) => (Some(r), false),
            None if key_written => read_root(&objs, &keys, &k_loc)?,
            None => (None, false),
        };
        let fresh = root.is_none();
        let root = match root {
            Some(r) => r,
            None => {
                let s = settings.unwrap_or_default();
                s.check()?;
                Root::new(s)
            }
        };
        let pages = PageIo {
            objs: Arc::clone(&objs),
            keys: Arc::clone(&keys),
            padding: Mutex::new(root.settings.padding),
            cache: Mutex::new(HashMap::new()),
            written: Default::default(),
        };
        let tree = Tree::at(root.tree.as_deref().map(parse_id).transpose()?);
        let v = Vault {
            dir: dir.to_path_buf(),
            objs,
            keys,
            pages,
            k_loc,
            k_id,
            recipient: identity.recipient(),
            state: Mutex::new(State {
                base_gen: root.generation,
                root,
                tree,
                maps: HashMap::new(),
                dirty: HashMap::new(),
                touched: HashSet::new(),
                changed: false,
                key_written,
                key_missing,
            }),
            gate: Arc::new(Gate::default()),
            chunks: Mutex::new(Default::default()),
            read_only,
            slot_damaged,
        };
        if fresh {
            let mut st = v.lock()?;
            let t = now_ns();
            let dir = Inode {
                k: NodeKind::Dir,
                mode: 0o700,
                mtime: t,
                ctime: t,
                size: 0,
                parent: ROOT_INO,
                name: String::new(),
                map: Map::default(),
            };
            v.put_inode(&mut st, ROOT_INO, &dir)?;
            st.changed = false;
        }
        Ok(v)
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn keys(&self) -> &Keys {
        &self.keys
    }

    pub fn pages(&self) -> &PageIo {
        &self.pages
    }

    /// Whether this identity has a key record here (has ever committed).
    pub fn exists(&self) -> bool {
        self.lock().map(|s| s.key_written).unwrap_or(false)
    }

    /// Whether one of this identity's two root slots was damaged or
    /// missing when the vault was opened. The other slot was used, so the
    /// newest commit may be lost: its pages and chunks are then
    /// unreferenced, and only `vault recover` can still rebuild from them.
    /// Stays true for the life of this view, although the next commit
    /// overwrites the damaged slot.
    pub fn root_slot_damaged(&self) -> bool {
        self.slot_damaged
    }

    fn lock(&self) -> Result<MutexGuard<'_, State>> {
        if self.gate.revoked() {
            return Err(err(Kind::Revoked, "the session was revoked"));
        }
        Ok(self.state.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn writable(&self) -> Result<MutexGuard<'_, State>> {
        if self.read_only {
            return Err(err(Kind::ReadOnly, "the vault is open read-only"));
        }
        self.lock()
    }

    pub fn root(&self) -> Result<Root> {
        Ok(self.lock()?.root.clone())
    }

    pub fn settings(&self) -> Result<Settings> {
        Ok(self.lock()?.root.settings.clone())
    }

    pub fn set_settings(&self, s: Settings) -> Result<()> {
        s.check()?;
        let mut st = self.writable()?;
        if s.chunk != st.root.settings.chunk && st.root.stats.files > 0 {
            return Err(err(Kind::Invalid, "the chunk size is fixed once files exist"));
        }
        *self.pages.padding.lock().unwrap_or_else(|e| e.into_inner()) = s.padding;
        st.root.settings = s;
        st.changed = true;
        Ok(())
    }

    // ---- tree helpers (callers hold the state lock)

    fn get_json<T: for<'a> Deserialize<'a>>(&self, st: &State, key: &[u8]) -> Result<Option<T>> {
        match st.tree.get(&self.pages, key)? {
            None => Ok(None),
            Some(v) => serde_json::from_slice(&v)
                .map(Some)
                .map_err(|_| err(Kind::Corrupt, "a metadata entry is malformed")),
        }
    }

    fn put_json<T: Serialize>(&self, st: &mut State, key: &[u8], v: &T) -> Result<()> {
        let b = Zeroizing::new(serde_json::to_vec(v).expect("serialisable"));
        st.tree.insert(&self.pages, key, &b)?;
        st.changed = true;
        Ok(())
    }

    fn inode(&self, st: &State, ino: u64) -> Result<Inode> {
        self.get_json(st, &keys::inode(ino))?
            .ok_or_else(|| err(Kind::NotFound, format!("inode {ino} not found")))
    }

    fn put_inode(&self, st: &mut State, ino: u64, i: &Inode) -> Result<()> {
        self.put_json(st, &keys::inode(ino), i)
    }

    fn child(&self, st: &State, parent: u64, name: &str) -> Result<Option<u64>> {
        Ok(st
            .tree
            .get(&self.pages, &keys::dirent(parent, name))?
            .map(|v| u64::from_be_bytes(v[..8].try_into().unwrap_or([0; 8]))))
    }

    fn next_ino(st: &mut State) -> u64 {
        let i = st.root.next_ino;
        st.root.next_ino += 1;
        i
    }

    pub fn next_seq(&self) -> Result<u64> {
        let mut st = self.writable()?;
        Ok(Self::seq(&mut st))
    }

    fn seq(st: &mut State) -> u64 {
        let s = st.root.next_seq;
        st.root.next_seq += 1;
        s
    }

    // ---- namespace

    pub fn lookup(&self, parent: u64, name: &str) -> Result<Option<u64>> {
        let st = self.lock()?;
        self.child(&st, parent, name)
    }

    pub fn stat(&self, ino: u64) -> Result<Attr> {
        let st = self.lock()?;
        let i = self.inode(&st, ino)?;
        Ok(Attr {
            ino,
            kind: i.k,
            mode: i.mode,
            mtime: i.mtime,
            ctime: i.ctime,
            size: i.size,
        })
    }

    pub fn inode_of(&self, ino: u64) -> Result<Inode> {
        self.inode(&*self.lock()?, ino)
    }

    /// The entries of a directory, sorted by name.
    pub fn readdir(&self, ino: u64) -> Result<Vec<(String, u64)>> {
        let st = self.lock()?;
        if self.inode(&st, ino)?.k != NodeKind::Dir {
            return Err(err(Kind::NotDir, "not a directory"));
        }
        let p = keys::dir_prefix(ino);
        let mut out = Vec::new();
        for (k, v) in st.tree.prefix(&self.pages, &p)? {
            let name = String::from_utf8(k[p.len()..].to_vec()).map_err(|_| err(Kind::Corrupt, "a file name is not UTF-8"))?;
            out.push((name, u64::from_be_bytes(v[..8].try_into().unwrap_or([0; 8]))));
        }
        Ok(out)
    }

    /// The inode at a slash-separated path ("" or "/" is the root).
    pub fn resolve(&self, path: &str) -> Result<u64> {
        let st = self.lock()?;
        let mut ino = ROOT_INO;
        for part in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
            if self.inode(&st, ino)?.k != NodeKind::Dir {
                return Err(err(Kind::NotDir, format!("{path}: not a directory")));
            }
            ino = self
                .child(&st, ino, part)?
                .ok_or_else(|| err(Kind::NotFound, format!("{path}: no such file or directory")))?;
        }
        Ok(ino)
    }

    /// The path of an inode, from the authoritative directory entries.
    pub fn path_of(&self, ino: u64) -> Result<String> {
        let st = self.lock()?;
        self.path_in(&st, ino)
    }

    fn path_in(&self, st: &State, mut ino: u64) -> Result<String> {
        let mut parts = Vec::new();
        for _ in 0..=MAX_DEPTH {
            if ino == ROOT_INO {
                parts.reverse();
                return Ok(format!("/{}", parts.join("/")));
            }
            let i = self.inode(st, ino)?;
            if i.parent == 0 {
                return Err(err(Kind::NotFound, "in the recycle bin"));
            }
            parts.push(i.name);
            ino = i.parent;
        }
        Err(err(Kind::Corrupt, "directory loop"))
    }

    fn make(&self, parent: u64, name: &str, mode: u32, k: NodeKind) -> Result<u64> {
        let mut st = self.writable()?;
        check_name(name, st.root.settings.portable_names)?;
        let mut p = self.inode(&st, parent)?;
        if p.k != NodeKind::Dir {
            return Err(err(Kind::NotDir, "not a directory"));
        }
        if self.child(&st, parent, name)?.is_some() {
            return Err(err(Kind::Exists, format!("{name}: already exists")));
        }
        let ino = Self::next_ino(&mut st);
        let t = now_ns();
        let i = Inode {
            k,
            mode,
            mtime: t,
            ctime: t,
            size: 0,
            parent,
            name: name.to_string(),
            map: Map::default(),
        };
        self.put_inode(&mut st, ino, &i)?;
        st.tree.insert(&self.pages, &keys::dirent(parent, name), &ino.to_be_bytes())?;
        p.mtime = t;
        self.put_inode(&mut st, parent, &p)?;
        match k {
            NodeKind::File => st.root.stats.files += 1,
            NodeKind::Dir => st.root.stats.dirs += 1,
        }
        st.touched.insert(ino);
        Ok(ino)
    }

    pub fn create(&self, parent: u64, name: &str, mode: u32) -> Result<u64> {
        self.make(parent, name, mode & 0o7777, NodeKind::File)
    }

    pub fn mkdir(&self, parent: u64, name: &str, mode: u32) -> Result<u64> {
        self.make(parent, name, mode & 0o7777, NodeKind::Dir)
    }

    /// `mkdir -p`: every directory of `path`, returning the last.
    pub fn mkdir_all(&self, path: &str) -> Result<u64> {
        let mut ino = ROOT_INO;
        for part in path.split('/').filter(|p| !p.is_empty() && *p != ".") {
            ino = match self.lookup(ino, part)? {
                Some(c) if self.stat(c)?.kind == NodeKind::Dir => c,
                Some(_) => return Err(err(Kind::NotDir, format!("{part}: not a directory"))),
                None => self.mkdir(ino, part, 0o700)?,
            };
        }
        Ok(ino)
    }

    pub fn set_attr(&self, ino: u64, mode: Option<u32>, mtime: Option<i64>) -> Result<()> {
        let mut st = self.writable()?;
        let mut i = self.inode(&st, ino)?;
        if let Some(m) = mode {
            i.mode = m & 0o7777;
        }
        if let Some(t) = mtime {
            i.mtime = t;
        }
        i.ctime = now_ns();
        self.put_inode(&mut st, ino, &i)
    }

    /// Removes a file: into the recycle bin when it is enabled and
    /// `permanent` is false. Returns whether it went to the bin.
    pub fn unlink(&self, parent: u64, name: &str, permanent: bool) -> Result<bool> {
        let mut st = self.writable()?;
        let ino = self
            .child(&st, parent, name)?
            .ok_or_else(|| err(Kind::NotFound, format!("{name}: not found")))?;
        let i = self.inode(&st, ino)?;
        if i.k == NodeKind::Dir {
            return Err(err(Kind::IsDir, format!("{name}: is a directory")));
        }
        let path = self.path_in(&st, ino)?;
        st.tree.remove(&self.pages, &keys::dirent(parent, name))?;
        self.touch_dir(&mut st, parent)?;
        let to_bin = !permanent && st.root.settings.trash.enabled;
        self.detach(&mut st, ino, i, if to_bin { Some(path) } else { None })?;
        Ok(to_bin)
    }

    /// An inode no longer named: into the bin (with `path`) or dropped.
    fn detach(&self, st: &mut State, ino: u64, mut i: Inode, bin: Option<String>) -> Result<()> {
        self.flush_file(st, ino)?;
        let mut i2 = self.inode(st, ino)?;
        i.map = std::mem::take(&mut i2.map);
        st.root.stats.files = st.root.stats.files.saturating_sub(1);
        st.root.stats.logical = st.root.stats.logical.saturating_sub(i.size);
        match bin {
            Some(path) => {
                i.parent = 0;
                self.put_inode(st, ino, &i)?;
                let seq = Self::seq(st);
                self.put_json(
                    st,
                    &keys::trash(seq),
                    &TrashItem {
                        path,
                        time: now_ns(),
                        inode: ino,
                    },
                )?;
            }
            None => self.drop_inode(st, ino)?,
        }
        Ok(())
    }

    fn drop_inode(&self, st: &mut State, ino: u64) -> Result<()> {
        st.tree.remove(&self.pages, &keys::inode(ino))?;
        for (k, _) in st.tree.prefix(&self.pages, &keys::version_prefix(ino))? {
            st.tree.remove(&self.pages, &k)?;
        }
        st.maps.remove(&ino);
        st.changed = true;
        Ok(())
    }

    pub fn rmdir(&self, parent: u64, name: &str) -> Result<()> {
        let mut st = self.writable()?;
        let ino = self
            .child(&st, parent, name)?
            .ok_or_else(|| err(Kind::NotFound, format!("{name}: not found")))?;
        if ino == ROOT_INO {
            return Err(err(Kind::Invalid, "cannot remove the root"));
        }
        if self.inode(&st, ino)?.k != NodeKind::Dir {
            return Err(err(Kind::NotDir, format!("{name}: not a directory")));
        }
        if !st.tree.prefix(&self.pages, &keys::dir_prefix(ino))?.is_empty() {
            return Err(err(Kind::NotEmpty, format!("{name}: directory not empty")));
        }
        st.tree.remove(&self.pages, &keys::dirent(parent, name))?;
        st.tree.remove(&self.pages, &keys::inode(ino))?;
        st.root.stats.dirs = st.root.stats.dirs.saturating_sub(1);
        self.touch_dir(&mut st, parent)
    }

    fn touch_dir(&self, st: &mut State, ino: u64) -> Result<()> {
        let mut p = self.inode(st, ino)?;
        p.mtime = now_ns();
        self.put_inode(st, ino, &p)
    }

    /// Renames atomically. An existing target is replaced only when
    /// `replace` is true, and only by the same kind (an empty directory
    /// for a directory); a replaced file goes to the recycle bin.
    pub fn rename(&self, op: u64, on: &str, np: u64, nn: &str, replace: bool) -> Result<()> {
        let mut st = self.writable()?;
        check_name(nn, st.root.settings.portable_names)?;
        let ino = self
            .child(&st, op, on)?
            .ok_or_else(|| err(Kind::NotFound, format!("{on}: not found")))?;
        if op == np && on == nn {
            return Ok(());
        }
        let mut i = self.inode(&st, ino)?;
        if self.inode(&st, np)?.k != NodeKind::Dir {
            return Err(err(Kind::NotDir, "not a directory"));
        }
        if i.k == NodeKind::Dir {
            // Not into itself or below it.
            let mut p = np;
            let mut levels = 0;
            while p != ROOT_INO {
                if p == ino {
                    return Err(err(Kind::Invalid, "cannot move a directory into itself"));
                }
                // Too deep to prove the move makes no loop: refuse it.
                levels += 1;
                if levels > MAX_DEPTH {
                    return Err(err(Kind::Invalid, "cannot move a directory more than 4096 levels deep"));
                }
                p = self.inode(&st, p)?.parent;
            }
        }
        if let Some(t) = self.child(&st, np, nn)? {
            if t == ino {
                return Ok(());
            }
            if !replace {
                return Err(err(Kind::Exists, format!("{nn}: already exists")));
            }
            let ti = self.inode(&st, t)?;
            match (i.k, ti.k) {
                (NodeKind::File, NodeKind::File) => {
                    let path = self.path_in(&st, t)?;
                    st.tree.remove(&self.pages, &keys::dirent(np, nn))?;
                    let bin = st.root.settings.trash.enabled.then_some(path);
                    self.detach(&mut st, t, ti, bin)?;
                }
                (NodeKind::Dir, NodeKind::Dir) => {
                    if !st.tree.prefix(&self.pages, &keys::dir_prefix(t))?.is_empty() {
                        return Err(err(Kind::NotEmpty, format!("{nn}: directory not empty")));
                    }
                    st.tree.remove(&self.pages, &keys::dirent(np, nn))?;
                    st.tree.remove(&self.pages, &keys::inode(t))?;
                    st.root.stats.dirs = st.root.stats.dirs.saturating_sub(1);
                }
                (NodeKind::Dir, NodeKind::File) => return Err(err(Kind::NotDir, format!("{nn}: not a directory"))),
                (NodeKind::File, NodeKind::Dir) => return Err(err(Kind::IsDir, format!("{nn}: is a directory"))),
            }
        }
        st.tree.remove(&self.pages, &keys::dirent(op, on))?;
        st.tree.insert(&self.pages, &keys::dirent(np, nn), &ino.to_be_bytes())?;
        i.parent = np;
        i.name = nn.to_string();
        i.ctime = now_ns();
        self.put_inode(&mut st, ino, &i)?;
        self.touch_dir(&mut st, op)?;
        if np != op {
            self.touch_dir(&mut st, np)?;
        }
        Ok(())
    }

    // ---- chunk maps

    fn map_get(&self, st: &State, ino: u64, i: &Inode, idx: u64) -> Result<Option<Chunk>> {
        let get_tree = |t: &Tree| -> Result<Option<Chunk>> {
            match t.get(&self.pages, &idx.to_be_bytes())? {
                None => Ok(None),
                Some(v) => serde_json::from_slice(&v)
                    .map(Some)
                    .map_err(|_| err(Kind::Corrupt, "a chunk map entry is malformed")),
            }
        };
        if let Some(t) = st.maps.get(&ino) {
            return get_tree(t);
        }
        match &i.map.tree {
            Some(id) => get_tree(&Tree::at(Some(parse_id(id)?))),
            None => Ok(i.map.inline.get(&idx).cloned()),
        }
    }

    /// Every chunk of a map, in index order.
    pub fn map_entries(&self, map: &Map) -> Result<Vec<(u64, Chunk)>> {
        match &map.tree {
            None => Ok(map.inline.iter().map(|(k, v)| (*k, v.clone())).collect()),
            Some(id) => {
                let t = Tree::at(Some(parse_id(id)?));
                let mut out = Vec::new();
                for (k, v) in t.prefix(&self.pages, b"")? {
                    let c: Chunk = serde_json::from_slice(&v).map_err(|_| err(Kind::Corrupt, "a chunk map entry is malformed"))?;
                    out.push((keys::u64_at(&k, 0), c));
                }
                Ok(out)
            }
        }
    }

    fn map_set(&self, st: &mut State, ino: u64, i: &mut Inode, idx: u64, c: Option<Chunk>) -> Result<()> {
        if !st.maps.contains_key(&ino) && i.map.tree.is_none() {
            let fits = c.is_none() || i.map.inline.len() < INLINE_CHUNKS || i.map.inline.contains_key(&idx);
            if fits {
                match c {
                    Some(c) => i.map.inline.insert(idx, c),
                    None => i.map.inline.remove(&idx),
                };
                return Ok(());
            }
            // Outgrew the inode: move to a tree.
            let mut t = Tree::empty();
            for (k, v) in std::mem::take(&mut i.map.inline) {
                t.insert(&self.pages, &k.to_be_bytes(), &serde_json::to_vec(&v).expect("serialisable"))?;
            }
            st.maps.insert(ino, t);
        } else if let std::collections::hash_map::Entry::Vacant(e) = st.maps.entry(ino) {
            let t = Tree::at(Some(parse_id(i.map.tree.as_deref().expect("tree map"))?));
            e.insert(t);
        }
        let t = st.maps.get_mut(&ino).expect("just inserted");
        match c {
            Some(c) => t.insert(&self.pages, &idx.to_be_bytes(), &serde_json::to_vec(&c).expect("serialisable"))?,
            None => {
                t.remove(&self.pages, &idx.to_be_bytes())?;
            }
        }
        Ok(())
    }

    /// Writes a file's changed chunk map into its inode.
    fn flush_map(&self, st: &mut State, ino: u64, generation: u64) -> Result<()> {
        let Some(mut t) = st.maps.remove(&ino) else { return Ok(()) };
        let root = t.flush(&self.pages, generation)?;
        let mut i = self.inode(st, ino)?;
        i.map.tree = root.map(|r| id_hex(&r));
        self.put_inode(st, ino, &i)
    }

    // ---- chunks

    fn chunk_data(&self, st: &State) -> usize {
        st.root.settings.chunk_data()
    }

    /// Reads a stored chunk's data (zero-padded to `n`) into `out`.
    pub fn load_chunk(&self, c: &Chunk, out: &mut SecretVec) -> Result<()> {
        let id = parse_id(&c.o)?;
        let file = self.objs.read(&id).map_err(|e| missing(e, "chunk"))?;
        let mut plain = SecretVec::with_capacity(file.len());
        let flags = self
            .keys
            .open(Class::Chunk, &id, &file, &mut plain)
            .ok_or_else(|| err(Kind::Corrupt, format!("chunk {} failed authentication", id.hex())))?;
        let n = c.n as usize;
        if n > out.capacity() {
            return Err(err(Kind::Corrupt, "a chunk is larger than the chunk size"));
        }
        out.clear();
        if flags & FLAG_ZSTD != 0 {
            // Authenticated above; decompression is bounded by `n`.
            out.resize_within_capacity(n);
            let got = zstd::bulk::decompress_to_buffer(plain.expose(), out.expose_mut())
                .map_err(|_| err(Kind::Corrupt, "a chunk does not decompress"))?;
            if got != n {
                return Err(err(Kind::Corrupt, "a chunk decompresses to the wrong size"));
            }
        } else {
            if plain.len() != n {
                return Err(err(Kind::Corrupt, "a chunk has the wrong size"));
            }
            out.extend_within_capacity(plain.expose());
        }
        Ok(())
    }

    /// Stores chunk data as an object (or reuses an identical one).
    fn store_chunk(&self, st: &mut State, data: &[u8]) -> Result<Chunk> {
        let s = st.root.settings.clone();
        let fp = s.dedup.then(|| self.keys.fingerprint(data));
        if let Some(fp) = &fp
            && let Some(c) = self.get_json::<Chunk>(st, &keys::fingerprint(fp))?
        {
            let mut have = SecretVec::with_capacity(s.chunk_data());
            // Verify on a hit: never trust the fingerprint alone.
            if c.n as usize == data.len() && self.load_chunk(&c, &mut have).is_ok() && have.expose() == data {
                return Ok(c);
            }
        }
        let mut body = Zeroizing::new(Vec::new());
        let mut flags = 0;
        if let Some(level) = s.compress.level()
            && let Ok(z) = zstd::bulk::compress(data, level)
        {
            let z = Zeroizing::new(z);
            if z.len() < data.len() {
                body = z;
                flags = FLAG_ZSTD;
            }
        }
        let body: &[u8] = if flags == 0 { data } else { &body };
        let mut rng = crate::rng::os();
        let id = Id(rng.array());
        let file = self
            .keys
            .seal(Class::Chunk, &id, flags, body, s.padding, &mut rng)
            .ok_or_else(|| Error::new("chunk too large"))?;
        self.objs.create(&id, &file)?;
        st.root.stats.physical += file.len() as u64;
        let c = Chunk {
            o: id_hex(&id),
            n: data.len() as u32,
            z: (flags != 0) as u8,
        };
        if let Some(fp) = &fp {
            self.put_json(st, &keys::fingerprint(fp), &c)?;
        }
        Ok(c)
    }

    /// Saves the pre-change state of a file as a version, once per commit
    /// and subject to coalescing.
    fn before_change(&self, st: &mut State, ino: u64, i: &Inode) -> Result<()> {
        if !st.touched.insert(ino) {
            return Ok(());
        }
        let h = st.root.settings.history.clone();
        if h.keep == 0 || (i.size == 0 && i.map == Map::default()) {
            return Ok(());
        }
        let now = now_ns();
        let existing = st.tree.prefix(&self.pages, &keys::version_prefix(ino))?;
        if let Some((_, last)) = existing.last() {
            let last: Version = serde_json::from_slice(last).map_err(|_| err(Kind::Corrupt, "a version entry is malformed"))?;
            if now - last.time < (h.coalesce as i64).saturating_mul(1_000_000_000) && !last.pinned {
                return Ok(());
            }
        }
        let seq = Self::seq(st);
        let v = Version {
            time: now,
            size: i.size,
            mtime: i.mtime,
            mode: i.mode,
            map: i.map.clone(),
            label: String::new(),
            pinned: false,
            why: "changed".into(),
        };
        self.put_json(st, &keys::version(ino, seq), &v)?;
        // Latest-N retention; pinned versions do not count and stay.
        let mut unpinned: Vec<Vec<u8>> = Vec::new();
        for (k, v) in st.tree.prefix(&self.pages, &keys::version_prefix(ino))? {
            let v: Version = serde_json::from_slice(&v).map_err(|_| err(Kind::Corrupt, "a version entry is malformed"))?;
            let old = h.days > 0 && now - v.time > h.days as i64 * 86_400 * 1_000_000_000;
            if !v.pinned {
                if old {
                    st.tree.remove(&self.pages, &k)?;
                } else {
                    unpinned.push(k.to_vec());
                }
            }
        }
        while unpinned.len() > h.keep as usize {
            let k = unpinned.remove(0);
            st.tree.remove(&self.pages, &k)?;
        }
        Ok(())
    }

    /// Writes `data` at `offset`.
    pub fn write(&self, ino: u64, offset: u64, data: &[u8]) -> Result<()> {
        let mut st = self.writable()?;
        let mut i = self.inode(&st, ino)?;
        if i.k != NodeKind::File {
            return Err(err(Kind::IsDir, "is a directory"));
        }
        let end = offset
            .checked_add(data.len() as u64)
            .filter(|&e| e <= MAX_FILE)
            .ok_or_else(|| err(Kind::Invalid, "file too large"))?;
        if data.is_empty() {
            return Ok(());
        }
        self.check_quota(&st, end.saturating_sub(i.size))?;
        self.before_change(&mut st, ino, &i)?;
        let cs = self.chunk_data(&st) as u64;
        let mut pos = offset;
        while pos < end {
            let idx = pos / cs;
            let within = (pos % cs) as usize;
            let n = ((cs - pos % cs).min(end - pos)) as usize;
            let src = &data[(pos - offset) as usize..(pos - offset) as usize + n];
            if !st.dirty.contains_key(&(ino, idx)) {
                let mut buf = SecretVec::with_capacity(cs as usize);
                // A whole-chunk overwrite needs nothing old.
                if !(within == 0 && n == cs as usize)
                    && let Some(c) = self.map_get(&st, ino, &i, idx)?
                {
                    self.load_chunk(&c, &mut buf)?;
                }
                st.dirty.insert((ino, idx), buf);
            }
            let buf = st.dirty.get_mut(&(ino, idx)).expect("inserted");
            if buf.len() < within + n {
                buf.resize_within_capacity(within + n);
            }
            buf.expose_mut()[within..within + n].copy_from_slice(src);
            pos += n as u64;
        }
        if end > i.size {
            st.root.stats.logical += end - i.size;
            i.size = end;
        }
        let t = now_ns();
        i.mtime = t;
        i.ctime = t;
        self.put_inode(&mut st, ino, &i)?;
        if st.dirty.len() * cs as usize > DIRTY_LIMIT {
            self.flush_dirty(&mut st, None)?;
        }
        Ok(())
    }

    fn check_quota(&self, st: &State, more: u64) -> Result<()> {
        let q = &st.root.settings.quota;
        if q.logical > 0 && st.root.stats.logical + more > q.logical {
            return Err(err(Kind::Quota, "the logical quota is full"));
        }
        if q.physical > 0 && st.root.stats.physical + more > q.physical {
            return Err(err(Kind::Quota, "the physical quota is full"));
        }
        Ok(())
    }

    /// Stores dirty chunks (of one file, or all) as objects.
    fn flush_dirty(&self, st: &mut State, only: Option<u64>) -> Result<()> {
        let mut todo: Vec<(u64, u64)> = st.dirty.keys().filter(|(ino, _)| only.is_none_or(|o| o == *ino)).copied().collect();
        todo.sort_unstable();
        for (ino, idx) in todo {
            let buf = st.dirty.remove(&(ino, idx)).expect("listed");
            let mut i = match self.inode(st, ino) {
                Ok(i) => i,
                Err(e) if e.kind == Kind::NotFound => continue,
                Err(e) => return Err(e),
            };
            // Trailing zeros past the file's end are not stored.
            let cs = self.chunk_data(st) as u64;
            let limit = i.size.saturating_sub(idx * cs).min(cs) as usize;
            let data = &buf.expose()[..buf.len().min(limit)];
            let c = if data.is_empty() || data.iter().all(|&b| b == 0) {
                None
            } else {
                Some(self.store_chunk(st, data)?)
            };
            self.map_set(st, ino, &mut i, idx, c)?;
            self.put_inode(st, ino, &i)?;
        }
        Ok(())
    }

    fn flush_file(&self, st: &mut State, ino: u64) -> Result<()> {
        self.flush_dirty(st, Some(ino))?;
        let generation = st.root.generation + 1;
        self.flush_map(st, ino, generation)
    }

    /// Reads up to `len` bytes at `offset` (fewer at the end of the file).
    pub fn read(&self, ino: u64, offset: u64, len: usize) -> Result<Zeroizing<Vec<u8>>> {
        let st = self.lock()?;
        let i = self.inode(&st, ino)?;
        if i.k != NodeKind::File {
            return Err(err(Kind::IsDir, "is a directory"));
        }
        self.read_map(&st, ino, &i, offset, len)
    }

    fn read_map(&self, st: &State, ino: u64, i: &Inode, offset: u64, len: usize) -> Result<Zeroizing<Vec<u8>>> {
        let end = offset.saturating_add(len as u64).min(i.size);
        let mut out = Zeroizing::new(Vec::with_capacity(end.saturating_sub(offset) as usize));
        let cs = self.chunk_data(st) as u64;
        let mut pos = offset;
        while pos < end {
            let idx = pos / cs;
            let within = (pos % cs) as usize;
            let n = (cs - pos % cs).min(end - pos) as usize;
            let src: &[u8] = if let Some(d) = st.dirty.get(&(ino, idx)) {
                d.expose()
            } else if let Some(c) = self.map_get(st, ino, i, idx)? {
                let mut cache = self.chunks.lock().unwrap_or_else(|e| e.into_inner());
                if !cache.iter().any(|(o, _)| *o == c.o) {
                    let mut b = SecretVec::with_capacity(cs as usize);
                    self.load_chunk(&c, &mut b)?;
                    if cache.len() >= CHUNK_CACHE {
                        cache.pop_front();
                    }
                    cache.push_back((c.o.clone(), b));
                }
                let d = cache.iter().find(|(o, _)| *o == c.o).expect("just cached").1.expose();
                let have = d.len().saturating_sub(within).min(n);
                out.extend_from_slice(&d[within.min(d.len())..within.min(d.len()) + have]);
                let l = out.len();
                out.resize(l + n - have, 0);
                pos += n as u64;
                continue;
            } else {
                &[]
            };
            let have = src.len().saturating_sub(within).min(n);
            out.extend_from_slice(&src[within.min(src.len())..within.min(src.len()) + have]);
            let l = out.len();
            out.resize(l + n - have, 0);
            pos += n as u64;
        }
        Ok(out)
    }

    /// Reads from a map that is not the live file (a version or a
    /// snapshot's inode).
    pub fn read_inode(&self, i: &Inode, offset: u64, len: usize) -> Result<Zeroizing<Vec<u8>>> {
        let st = self.lock()?;
        // ino 0 never has dirty chunks or a changed map.
        self.read_map(&st, 0, i, offset, len)
    }

    /// Sets the size: shrinking drops chunks past the end and zeroes the
    /// rest of the last one; growing leaves a hole.
    pub fn truncate(&self, ino: u64, size: u64) -> Result<()> {
        let mut st = self.writable()?;
        let mut i = self.inode(&st, ino)?;
        if i.k != NodeKind::File {
            return Err(err(Kind::IsDir, "is a directory"));
        }
        if size > MAX_FILE {
            return Err(err(Kind::Invalid, "file too large"));
        }
        if size == i.size {
            return Ok(());
        }
        self.check_quota(&st, size.saturating_sub(i.size))?;
        self.before_change(&mut st, ino, &i)?;
        let cs = self.chunk_data(&st) as u64;
        if size < i.size {
            let keep = size.div_ceil(cs);
            st.dirty.retain(|&(f, idx), _| f != ino || idx < keep);
            let drop: Vec<u64> = self.map_entries_live(&st, ino, &i)?.into_iter().filter(|&k| k >= keep).collect();
            for idx in drop {
                self.map_set(&mut st, ino, &mut i, idx, None)?;
            }
            // Zero the tail of the last chunk so growing again reads zeros.
            if !size.is_multiple_of(cs) {
                let idx = size / cs;
                let cut = (size % cs) as usize;
                if !st.dirty.contains_key(&(ino, idx))
                    && let Some(c) = self.map_get(&st, ino, &i, idx)?
                {
                    let mut buf = SecretVec::with_capacity(cs as usize);
                    self.load_chunk(&c, &mut buf)?;
                    st.dirty.insert((ino, idx), buf);
                }
                if let Some(b) = st.dirty.get_mut(&(ino, idx))
                    && b.len() > cut
                {
                    b.expose_mut()[cut..].fill(0);
                    b.resize_within_capacity(cut);
                }
            }
            st.root.stats.logical = st.root.stats.logical.saturating_sub(i.size - size);
        } else {
            st.root.stats.logical += size - i.size;
        }
        i.size = size;
        let t = now_ns();
        i.mtime = t;
        i.ctime = t;
        self.put_inode(&mut st, ino, &i)
    }

    fn map_entries_live(&self, st: &State, ino: u64, i: &Inode) -> Result<Vec<u64>> {
        if let Some(t) = st.maps.get(&ino) {
            return Ok(t.prefix(&self.pages, b"")?.iter().map(|(k, _)| keys::u64_at(k, 0)).collect());
        }
        Ok(self.map_entries(&i.map)?.into_iter().map(|(k, _)| k).collect())
    }

    // ---- versions, trash, snapshots (the tree entries; policy in history.rs)

    pub fn entries(&self, prefix: &[u8]) -> Result<Vec<(Bytes, Bytes)>> {
        let st = self.lock()?;
        st.tree.prefix(&self.pages, prefix)
    }

    pub fn get_entry<T: for<'a> Deserialize<'a>>(&self, key: &[u8]) -> Result<Option<T>> {
        let st = self.lock()?;
        self.get_json(&st, key)
    }

    pub fn put_entry<T: Serialize>(&self, key: &[u8], v: &T) -> Result<()> {
        let mut st = self.writable()?;
        self.put_json(&mut st, key, v)
    }

    pub fn remove_entry(&self, key: &[u8]) -> Result<bool> {
        let mut st = self.writable()?;
        st.changed = true;
        st.tree.remove(&self.pages, key)
    }

    /// Writes an inode directly (restore, import). The caller keeps the
    /// statistics right with [`Vault::adjust_stats`].
    pub fn put_inode_raw(&self, ino: u64, i: &Inode) -> Result<()> {
        let mut st = self.writable()?;
        self.put_inode(&mut st, ino, i)
    }

    pub fn adjust_stats(&self, f: impl FnOnce(&mut Stats)) -> Result<()> {
        let mut st = self.writable()?;
        f(&mut st.root.stats);
        st.changed = true;
        Ok(())
    }

    pub fn set_intent(&self, intent: Option<serde_json::Value>) -> Result<()> {
        let mut st = self.writable()?;
        st.root.intent = intent;
        st.changed = true;
        Ok(())
    }

    /// Links an existing inode (from the bin) under `parent` as `name`.
    pub fn link_inode(&self, ino: u64, parent: u64, name: &str) -> Result<()> {
        let mut st = self.writable()?;
        check_name(name, st.root.settings.portable_names)?;
        if self.child(&st, parent, name)?.is_some() {
            return Err(err(Kind::Exists, format!("{name}: already exists")));
        }
        let mut i = self.inode(&st, ino)?;
        i.parent = parent;
        i.name = name.to_string();
        i.ctime = now_ns();
        st.root.stats.files += (i.k == NodeKind::File) as u64;
        st.root.stats.dirs += (i.k == NodeKind::Dir) as u64;
        st.root.stats.logical += i.size;
        self.put_inode(&mut st, ino, &i)?;
        st.tree.insert(&self.pages, &keys::dirent(parent, name), &ino.to_be_bytes())?;
        self.touch_dir(&mut st, parent)
    }

    /// Creates a file whose content is an existing map (restore, copy):
    /// no data is copied; the chunks become shared.
    pub fn create_from(&self, parent: u64, name: &str, mode: u32, mtime: i64, size: u64, map: &Map) -> Result<u64> {
        let ino = self.create(parent, name, mode)?;
        let mut st = self.writable()?;
        self.check_quota(&st, size)?;
        let mut i = self.inode(&st, ino)?;
        i.map = map.clone();
        i.size = size;
        i.mtime = mtime;
        st.root.stats.logical += size;
        self.put_inode(&mut st, ino, &i)?;
        Ok(ino)
    }

    /// Replaces a file's content with an existing map (restoring a
    /// version); the current content becomes a version first.
    pub fn set_content(&self, ino: u64, size: u64, map: &Map, why: &str) -> Result<()> {
        let mut st = self.writable()?;
        let mut i = self.inode(&st, ino)?;
        if i.k != NodeKind::File {
            return Err(err(Kind::IsDir, "is a directory"));
        }
        self.flush_file(&mut st, ino)?;
        let cur = self.inode(&st, ino)?;
        st.touched.remove(&ino);
        let coalesce = std::mem::replace(&mut st.root.settings.history.coalesce, 0);
        let r = self.before_change(&mut st, ino, &cur);
        st.root.settings.history.coalesce = coalesce;
        r?;
        if let Some((k, v)) = st.tree.prefix(&self.pages, &keys::version_prefix(ino))?.pop() {
            let mut v: Version = serde_json::from_slice(&v).map_err(|_| err(Kind::Corrupt, "a version entry is malformed"))?;
            if v.map == cur.map {
                v.why = why.to_string();
                self.put_json(&mut st, &k, &v)?;
            }
        }
        st.dirty.retain(|&(f, _), _| f != ino);
        st.root.stats.logical = st.root.stats.logical.saturating_sub(cur.size) + size;
        i.map = map.clone();
        i.size = size;
        i.mtime = now_ns();
        i.ctime = i.mtime;
        self.put_inode(&mut st, ino, &i)
    }

    /// Forgets an inode in the bin and its versions.
    pub fn forget_inode(&self, ino: u64) -> Result<()> {
        let mut st = self.writable()?;
        self.drop_inode(&mut st, ino)
    }

    /// Whether there are uncommitted changes.
    pub fn changed(&self) -> bool {
        self.lock().map(|s| s.changed || !s.dirty.is_empty()).unwrap_or(false)
    }

    /// Drops uncommitted changes, returning to the last committed state.
    pub fn rollback(&self) -> Result<()> {
        let mut st = self.lock()?;
        st.tree = Tree::at(st.root.tree.as_deref().map(parse_id).transpose()?);
        st.maps.clear();
        st.dirty.clear();
        st.touched.clear();
        st.changed = false;
        // Settings and counters come back from disk.
        if st.key_written
            && let Some(r) = read_root(&self.objs, &self.keys, &self.k_loc)?.0
        {
            st.tree = Tree::at(r.tree.as_deref().map(parse_id).transpose()?);
            st.base_gen = r.generation;
            st.root = r;
        }
        Ok(())
    }

    /// Publishes every change as one transaction. Returns the new
    /// generation (unchanged when there was nothing to commit).
    pub fn commit(&self) -> Result<u64> {
        let mut st = self.writable()?;
        if !st.changed && st.dirty.is_empty() && st.maps.is_empty() {
            return Ok(st.root.generation);
        }
        let generation = st.root.generation + 1;
        // 1. Data, then chunk maps, then the tree.
        self.flush_dirty(&mut st, None)?;
        let inos: Vec<u64> = st.maps.keys().copied().collect();
        for ino in inos {
            self.flush_map(&mut st, ino, generation)?;
        }
        let tree_root = st.tree.flush(&self.pages, generation)?;
        st.root.stats.physical += self.pages.written.swap(0, Ordering::Relaxed);
        // 2. The key record, the first time; later, a copy that an
        // interrupted first commit (or anything else) left absent.
        if st.key_missing.contains(&true) {
            self.write_key_record(&mut st)?;
        }
        // 3. Every new object durable before the root names it.
        self.objs.sync()?;
        let mut root = st.root.clone();
        root.generation = generation;
        root.tree = tree_root.map(|r| id_hex(&r));
        root.time = now_ns();
        let body = Zeroizing::new(serde_json::to_vec(&root).expect("serialisable"));
        if body.len() > MAX_ROOT_BODY {
            return Err(Error::new("vault settings too large for the root"));
        }
        let file = self
            .keys
            .seal(
                Class::Root,
                &crypto::locator(&self.k_loc, &root_label(generation)),
                0,
                &body,
                Padding::Conservative,
                &mut crate::rng::os(),
            )
            .expect("root fits a bucket");
        // 4. Conflict check and publication behind the session gate.
        if st.key_written {
            let on_disk = read_root(&self.objs, &self.keys, &self.k_loc)?.0.map_or(0, |r| r.generation);
            if on_disk != st.base_gen {
                return Err(err(Kind::Conflict, "another process changed this vault; changes were not saved"));
            }
        }
        if !self.gate.enter() {
            return Err(err(
                Kind::Revoked,
                "the session was revoked before the commit; changes were not saved",
            ));
        }
        let r = self.objs.replace(&crypto::locator(&self.k_loc, &root_label(generation)), &file);
        self.gate.leave();
        r?;
        st.key_written = true;
        st.root = root;
        st.base_gen = generation;
        st.touched.clear();
        st.changed = false;
        Ok(generation)
    }

    /// Writes the key record copies that are absent. Both copies hold the
    /// same bytes: when one exists (the one this view was opened with, or
    /// one an earlier attempt of this commit wrote), the other is made
    /// from it.
    fn write_key_record(&self, st: &mut State) -> Result<()> {
        let id = |i: usize| crypto::locator(&self.k_loc, &key_label(i as u8));
        let file = match st.key_missing.iter().position(|missing| !missing) {
            Some(have) => {
                let file = self.objs.read(&id(have))?;
                if file.len() != KEY_RECORD {
                    return Err(err(Kind::Corrupt, "this identity's key record is damaged (vault recover can help)"));
                }
                file
            }
            None => {
                let mut plain = SecretVec::with_capacity(KEY_MAGIC.len() + 40);
                plain.extend_within_capacity(KEY_MAGIC);
                plain.extend_within_capacity(self.k_id.expose());
                plain.extend_within_capacity(&now_ns().to_le_bytes());
                let mut rng = crate::rng::os();
                let mut ct = Vec::new();
                fury::encrypt_to(&mut ct, &self.recipient, plain.expose(), &mut rng);
                let mut file = vec![0u8; KEY_RECORD];
                rng.fill(&mut file);
                if ct.len() + 4 > KEY_RECORD {
                    return Err(Error::new("key record too large"));
                }
                file[..4].copy_from_slice(&(ct.len() as u32).to_le_bytes());
                file[4..4 + ct.len()].copy_from_slice(&ct);
                file
            }
        };
        for i in 0..2 {
            if st.key_missing[i] {
                self.objs.create(&id(i), &file)?;
                st.key_missing[i] = false;
            }
        }
        Ok(())
    }

    /// Every object this identity's committed state references: key
    /// records, root slots, pages and chunks, from the live tree,
    /// versions, the recycle bin and every snapshot that still exists.
    pub fn reachable(&self) -> Result<HashSet<Id>> {
        let (mut pages, mut chunks) = (HashSet::new(), HashSet::new());
        self.walk(&mut pages, &mut chunks)?;
        for i in 0..2 {
            pages.insert(crypto::locator(&self.k_loc, &key_label(i)));
            pages.insert(crypto::locator(&self.k_loc, &root_label(i as u64)));
        }
        pages.extend(chunks);
        Ok(pages)
    }

    /// Every metadata page (tree and chunk-map pages, snapshots
    /// included), each authenticated and decoded on the way.
    pub fn pages_of(&self, pages: &mut HashSet<Id>) -> Result<()> {
        self.walk(pages, &mut HashSet::new())
    }

    fn walk(&self, seen: &mut HashSet<Id>, chunks: &mut HashSet<Id>) -> Result<()> {
        let st = self.lock()?;
        // Snapshots are followed from the committed tree only. A
        // snapshot's own tree also lists the snapshots that existed when
        // it was taken; following those would keep a deleted snapshot's
        // data for as long as any later snapshot exists.
        let mut trees = vec![(st.root.tree.clone(), true)];
        drop(st);
        let mut done_trees = HashSet::new();
        while let Some((t, live)) = trees.pop() {
            let Some(t) = t else { continue };
            if !done_trees.insert(t.clone()) {
                continue;
            }
            let tree = Tree::at(Some(parse_id(&t)?));
            tree.pages(&self.pages, &mut |id| seen.insert(*id))?;
            for (k, v) in tree.prefix(&self.pages, b"")? {
                let m: Map = match k.first() {
                    Some(b'i') => {
                        serde_json::from_slice::<Inode>(&v)
                            .map_err(|_| err(Kind::Corrupt, "an inode is malformed"))?
                            .map
                    }
                    Some(b'h') => {
                        serde_json::from_slice::<Version>(&v)
                            .map_err(|_| err(Kind::Corrupt, "a version is malformed"))?
                            .map
                    }
                    Some(b's') => {
                        if live {
                            let s: Snapshot = serde_json::from_slice(&v).map_err(|_| err(Kind::Corrupt, "a snapshot is malformed"))?;
                            trees.push((s.tree, false));
                        }
                        continue;
                    }
                    _ => continue,
                };
                if let Some(mt) = &m.tree {
                    let id = parse_id(mt)?;
                    if seen.contains(&id) {
                        continue;
                    }
                    Tree::at(Some(id)).pages(&self.pages, &mut |p| seen.insert(*p))?;
                }
                for (_, c) in self.map_entries(&m)? {
                    chunks.insert(parse_id(&c.o)?);
                }
            }
        }
        Ok(())
    }

    /// Calls `f` on every entry of the committed tree `tree` (a snapshot).
    pub fn scan_tree(&self, tree: Option<&str>, prefix: &[u8]) -> Result<Vec<(Bytes, Bytes)>> {
        let _st = self.lock()?;
        Tree::at(tree.map(parse_id).transpose()?).prefix(&self.pages, prefix)
    }

    /// The committed tree root.
    pub fn tree_root(&self) -> Result<Option<String>> {
        Ok(self.lock()?.root.tree.clone())
    }

    /// Clears keys from memory: nothing more can be read or written.
    /// Ends the session: nothing more is published, and decrypted caches
    /// are dropped (zeroed) unless a reader holds them right now.
    pub fn revoke(&self) {
        self.gate.revoke();
        if let Ok(mut c) = self.chunks.try_lock() {
            c.clear();
        }
        if let Ok(mut c) = self.pages.cache.try_lock() {
            c.clear();
        }
    }
}

/// The key record, if this identity has one.
pub(crate) fn read_key_record(objs: &Objects, k_loc: &SecretArray<32>, identity: &Identity) -> Result<Option<SecretArray<32>>> {
    let mut seen = false;
    for i in 0..2 {
        let id = crypto::locator(k_loc, &key_label(i));
        let file = match objs.read(&id) {
            Ok(f) => f,
            Err(_) if !objs.exists(&id) => continue,
            Err(e) => return Err(e),
        };
        seen = true;
        if file.len() != KEY_RECORD {
            continue;
        }
        let len = u32::from_le_bytes(file[..4].try_into().expect("4")) as usize;
        if len > KEY_RECORD - 4 {
            continue;
        }
        let Ok(plain) = fury::decrypt_bounded(&file[4..4 + len], identity, 64) else {
            continue;
        };
        let p = plain.expose();
        if p.len() == KEY_MAGIC.len() + 40 && p.starts_with(KEY_MAGIC) {
            return Ok(SecretArray::from_slice(&p[KEY_MAGIC.len()..KEY_MAGIC.len() + 32]));
        }
    }
    if seen {
        return Err(err(Kind::Corrupt, "this identity's key record is damaged (vault recover can help)"));
    }
    Ok(None)
}

/// The newer valid root slot, and whether the other slot is damaged (it
/// does not authenticate or decode, or it is missing although two commits
/// have been made). Which root is chosen does not depend on that.
pub(crate) fn read_root(objs: &Objects, keys: &Keys, k_loc: &SecretArray<32>) -> Result<(Option<Root>, bool)> {
    let mut best: Option<Root> = None;
    let mut damaged = false;
    let mut absent = false;
    for slot in 0..2u64 {
        let id = crypto::locator(k_loc, &root_label(slot));
        let file = match objs.read(&id) {
            Ok(f) => f,
            Err(_) if !objs.exists(&id) => {
                absent = true;
                continue;
            }
            Err(e) => return Err(e),
        };
        let mut out = SecretVec::with_capacity(file.len().min(MAX_OBJECT));
        if keys.open(Class::Root, &id, &file, &mut out).is_none() {
            damaged = true;
            continue;
        }
        let Ok(r) = serde_json::from_slice::<Root>(out.expose()) else {
            damaged = true;
            continue;
        };
        if r.v != 1 {
            return Err(err(Kind::Unsupported, "this vault's root is a newer version; use a newer vault"));
        }
        // A slot holds only generations of its parity.
        if r.generation % 2 != slot {
            damaged = true;
            continue;
        }
        if best.as_ref().is_none_or(|b| r.generation > b.generation) {
            best = Some(r);
        }
    }
    if best.is_none() && damaged {
        return Err(err(Kind::Corrupt, "both root slots are damaged (vault recover can help)"));
    }
    // From the second commit on both slots exist.
    damaged |= absent && best.as_ref().is_some_and(|r| r.generation >= 2);
    Ok((best, damaged))
}

#[cfg(test)]
pub(crate) mod tests;
