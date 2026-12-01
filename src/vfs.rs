// SPDX-License-Identifier: GPL-3.0-or-later

//! The platform-independent, read-only view a mount serves: a directory
//! tree built once from the authenticated catalogue, and range reads that
//! decrypt and authenticate only the objects a range touches.
//!
//! The format has no directory records, so folders are the prefixes of
//! file names, and a name that is both a file and a folder (`a` and `a/b`)
//! cannot be shown both ways. The folder wins; the file is counted in
//! [`Tree::hidden`] so the mount can say so, and stays reachable with
//! `vault get`. Nothing is renamed.
//!
//! An object read is authenticated whole before any byte of it is used.
//! That is object-level integrity: a range read proves each byte came from
//! this file at this offset, but unlike `vault get` it does not check the
//! rest of the file.

use crate::error::Result;
use crate::secret::SecretVec;
use crate::store::{CHUNK_DATA, ID_SIZE, Id, Record, Store};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use zeroize::Zeroizing;

/// Inode numbers are indexes into [`Tree::nodes`] plus one; 1 is the root.
pub const ROOT: u64 = 1;

pub enum Node {
    Dir { parent: u64, children: BTreeMap<String, u64> },
    File { parent: u64, rec: Record },
}

pub struct Tree {
    nodes: Vec<Node>,
    /// Files not shown because a folder has the same name.
    pub hidden: usize,
}

impl Tree {
    pub fn build(records: impl Iterator<Item = Record>) -> Tree {
        let mut t = Tree {
            nodes: vec![Node::Dir {
                parent: ROOT,
                children: BTreeMap::new(),
            }],
            hidden: 0,
        };
        for rec in records {
            let name = rec.name.as_str().to_string();
            let mut dir = ROOT;
            let mut parts = name.split('/').peekable();
            while let Some(part) = parts.next() {
                let last = parts.peek().is_none();
                let existing = t.children(dir).and_then(|c| c.get(part)).copied();
                match (existing, last) {
                    (Some(ino), false) if matches!(t.node(ino), Some(Node::Dir { .. })) => dir = ino,
                    (Some(ino), false) => {
                        // A file where a folder is needed: the folder wins.
                        t.hidden += 1;
                        t.nodes[(ino - 1) as usize] = Node::Dir {
                            parent: dir,
                            children: BTreeMap::new(),
                        };
                        dir = ino;
                    }
                    (Some(_), true) => {
                        t.hidden += 1;
                        break;
                    }
                    (None, false) => {
                        dir = t.add(
                            dir,
                            part,
                            Node::Dir {
                                parent: dir,
                                children: BTreeMap::new(),
                            },
                        )
                    }
                    (None, true) => {
                        t.add(dir, part, Node::File { parent: dir, rec });
                        break;
                    }
                }
            }
        }
        t
    }

    fn add(&mut self, dir: u64, name: &str, n: Node) -> u64 {
        self.nodes.push(n);
        let ino = self.nodes.len() as u64;
        if let Some(Node::Dir { children, .. }) = self.nodes.get_mut((dir - 1) as usize) {
            children.insert(name.to_string(), ino);
        }
        ino
    }

    pub fn node(&self, ino: u64) -> Option<&Node> {
        self.nodes.get(ino.checked_sub(1)? as usize)
    }

    pub fn children(&self, ino: u64) -> Option<&BTreeMap<String, u64>> {
        match self.node(ino)? {
            Node::Dir { children, .. } => Some(children),
            Node::File { .. } => None,
        }
    }

    pub fn lookup(&self, dir: u64, name: &str) -> Option<u64> {
        self.children(dir)?.get(name).copied()
    }

    pub fn files(&self) -> usize {
        self.nodes.iter().filter(|n| matches!(n, Node::File { .. })).count()
    }

    pub fn len(&self) -> usize {
        self.nodes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.nodes.is_empty()
    }
}

/// Range reads through a small LRU of decrypted objects, keyed by object
/// ID (so files copied with `cp` share entries). Entries are zeroed when
/// evicted or cleared. They are not memory-locked: at up to 4 MiB each
/// they would exceed the usual locked-memory limit.
pub struct Reader {
    store: Store,
    cache: Mutex<VecDeque<(Id, SecretVec)>>,
    capacity: usize,
}

impl Reader {
    pub fn new(store: Store, capacity: usize) -> Reader {
        Reader {
            store,
            cache: Mutex::new(VecDeque::new()),
            capacity,
        }
    }

    /// Up to `size` bytes of `rec` from `offset`; fewer only at end of file.
    pub fn read(&self, rec: &Record, offset: u64, size: u32) -> Result<Zeroizing<Vec<u8>>> {
        let end = rec.size.min(offset.saturating_add(size as u64));
        let mut out = Zeroizing::new(Vec::with_capacity(end.saturating_sub(offset) as usize));
        let mut pos = offset;
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        while pos < end {
            let i = pos / CHUNK_DATA;
            let within = (pos % CHUNK_DATA) as usize;
            let take = (rec.part(i) as usize - within).min((end - pos) as usize);
            let id = rec.seed.object_id(i);
            let at = match cache.iter().position(|(k, _)| *k == id) {
                Some(at) => at,
                None => {
                    let obj = self.store.object(rec, i)?;
                    if self.capacity == 0 {
                        out.extend_from_slice(&obj.expose()[ID_SIZE + within..ID_SIZE + within + take]);
                        pos += take as u64;
                        continue;
                    }
                    if cache.len() >= self.capacity {
                        cache.pop_back();
                    }
                    cache.push_front((id, obj));
                    0
                }
            };
            let e = cache.remove(at).expect("present");
            out.extend_from_slice(&e.1.expose()[ID_SIZE + within..ID_SIZE + within + take]);
            cache.push_front(e);
            pos += take as u64;
        }
        Ok(out)
    }

    /// Drops (and so zeroes) every cached object.
    pub fn clear(&self) {
        self.cache.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kem::Identity;
    use crate::pipeline::Pool;
    use crate::rng::Entropy;
    use crate::store::{Catalogue, VaultName};
    use crate::testutil::TempDir;
    use std::sync::Arc;

    fn vault(tag: &str) -> (TempDir, Store) {
        let d = TempDir::new(tag);
        let pool = Arc::new(Pool::new(2));
        Store::init(&d.0, 0, Arc::clone(&pool)).unwrap();
        let id = Identity::generate(&mut crate::rng::os());
        let s = Store::open_with(&d.0, id, pool, Entropy::Os);
        (d, s)
    }

    fn add(s: &Store, cat: &mut Catalogue, n: &str, body: &[u8]) {
        let name = VaultName::new(n).unwrap();
        s.add_reader(cat, &mut &body[..], body.len() as u64, 0o644, crate::util::Instant::now(), &name)
            .unwrap();
    }

    #[test]
    fn tree_shape_and_collisions() {
        let (_d, s) = vault("tree");
        let mut cat = Catalogue::default();
        for n in ["a", "a/b", "c/d/e", "c/f", "g"] {
            add(&s, &mut cat, n, n.as_bytes());
        }
        let t = Tree::build(cat.into_current());
        assert_eq!(t.hidden, 1, "file a shadowed by folder a");
        let root: Vec<_> = t.children(ROOT).unwrap().keys().cloned().collect();
        assert_eq!(root, ["a", "c", "g"]);
        let a = t.lookup(ROOT, "a").unwrap();
        assert!(t.lookup(a, "b").is_some());
        let c = t.lookup(ROOT, "c").unwrap();
        let d = t.lookup(c, "d").unwrap();
        assert!(matches!(t.node(t.lookup(d, "e").unwrap()), Some(Node::File { .. })));
        assert_eq!(t.files(), 4);
        assert!(t.node(0).is_none() && t.node(999).is_none());
    }

    #[test]
    fn range_reads_across_objects() {
        let (_d, s) = vault("range");
        let mut cat = Catalogue::default();
        let size = (CHUNK_DATA * 2 + 1234) as usize;
        let body: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
        add(&s, &mut cat, "big", &body);
        add(&s, &mut cat, "empty", b"");
        let mut recs: Vec<_> = cat.into_current().collect();
        let empty = recs.pop().unwrap();
        let big = recs.pop().unwrap();
        for cap in [0, 1, 4] {
            let r = Reader::new(
                Store::open_with(
                    s.root(),
                    Identity::generate(&mut crate::rng::os()),
                    Arc::new(Pool::new(1)),
                    Entropy::Os,
                ),
                cap,
            );
            // A reader with the wrong identity reads nothing.
            assert!(r.read(&big, 0, 10).is_err());
        }
        let r = Reader::new(s, 2);
        let cd = CHUNK_DATA as usize;
        for (off, len) in [
            (0, 10),
            (cd - 5, 10),
            (cd * 2 - 1, 4096),
            (size - 3, 100),
            (size, 10),
            (size + 9, 10),
            (1, 0),
        ] {
            let got = r.read(&big, off as u64, len).unwrap();
            let want = &body[off.min(size)..(off + len as usize).min(size)];
            assert_eq!(&got[..], want, "offset {off} length {len}");
        }
        assert!(r.read(&empty, 0, 100).unwrap().is_empty());
        // One that spans three objects with a cache of two.
        let got = r.read(&big, 3, (CHUNK_DATA * 2) as u32 + 100).unwrap();
        assert_eq!(&got[..], &body[3..(CHUNK_DATA * 2) as usize + 103]);
        r.clear();
        assert!(r.cache.lock().unwrap().is_empty());
    }

    #[test]
    fn tampered_object_returns_nothing() {
        let (d, s) = vault("tamper");
        let mut cat = Catalogue::default();
        add(&s, &mut cat, "f", &vec![7u8; 100_000]);
        let rec = cat.into_current().next().unwrap();
        let p = s.path(crate::store::OBJECTS, &rec.seed.object_id(0));
        let mut ct = std::fs::read(&p).unwrap();
        let n = ct.len();
        ct[n - 40] ^= 1;
        std::fs::write(&p, ct).unwrap();
        let r = Reader::new(s, 4);
        assert!(r.read(&rec, 0, 10).is_err());
        drop(d);
    }
}
