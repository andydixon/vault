// SPDX-License-Identifier: GPL-3.0-or-later

//! A copy-on-write B+tree of byte keys and values whose nodes are pages
//! (docs/VAULT3_FORMAT.md, section 7). Changes copy the path from the root
//! to each touched leaf into memory; [`Tree::flush`] writes those nodes as
//! new pages, bottom up, and returns the new root. Pages already written
//! are never changed, so an older root still describes its whole tree.

use crate::error::{Error, Result};
use crate::store::Id;
use zeroize::Zeroizing;

pub const MAX_KEY: usize = 1024;
pub const MAX_VALUE: usize = 16384;
pub const MAX_BODY: usize = 61440;
pub const MAX_DEPTH: usize = 16;
const HEADER: usize = 12;

pub type Bytes = Zeroizing<Vec<u8>>;
/// A scan callback: continue while it returns `Ok(true)`.
pub type Visit<'a> = &'a mut dyn FnMut(&[u8], &[u8]) -> Result<bool>;

/// Where pages come from and go to (the vault encrypts them).
pub trait Pages {
    /// A page's body, authenticated.
    fn load(&self, id: &Id) -> Result<Bytes>;
    /// Writes a new page, returning its ID.
    fn store(&self, body: &[u8]) -> Result<Id>;
}

#[derive(Clone)]
enum Child {
    Page(Id),
    Mem(Box<Node>),
}

#[derive(Clone)]
enum Node {
    Leaf(Vec<(Bytes, Bytes)>),
    Branch { level: u8, kids: Vec<(Bytes, Child)> },
}

fn bytes(b: &[u8]) -> Bytes {
    Zeroizing::new(b.to_vec())
}

fn malformed(id: &Id) -> Error {
    Error::new(format!("metadata page {} is malformed", id.hex()))
}

impl Node {
    fn level(&self) -> u8 {
        match self {
            Node::Leaf(_) => 0,
            Node::Branch { level, .. } => *level,
        }
    }

    fn size(&self) -> usize {
        HEADER
            + match self {
                Node::Leaf(e) => e.iter().map(|(k, v)| 6 + k.len() + v.len()).sum::<usize>(),
                Node::Branch { kids, .. } => kids.iter().map(|(k, _)| 18 + k.len()).sum(),
            }
    }

    fn encode(&self, generation: u64) -> Bytes {
        let mut b = Zeroizing::new(Vec::with_capacity(self.size()));
        let (kind, count) = match self {
            Node::Leaf(e) => (1u8, e.len()),
            Node::Branch { kids, .. } => (2, kids.len()),
        };
        b.push(kind);
        b.push(self.level());
        b.extend_from_slice(&(count as u16).to_le_bytes());
        b.extend_from_slice(&generation.to_le_bytes());
        match self {
            Node::Leaf(e) => {
                for (k, v) in e {
                    b.extend_from_slice(&(k.len() as u16).to_le_bytes());
                    b.extend_from_slice(k);
                    b.extend_from_slice(&(v.len() as u32).to_le_bytes());
                    b.extend_from_slice(v);
                }
            }
            Node::Branch { kids, .. } => {
                for (k, c) in kids {
                    let Child::Page(id) = c else {
                        unreachable!("flushed children first")
                    };
                    b.extend_from_slice(&(k.len() as u16).to_le_bytes());
                    b.extend_from_slice(k);
                    b.extend_from_slice(&id.0);
                }
            }
        }
        b
    }

    /// Decodes and checks a page: sizes, ordering, and its level.
    fn decode(id: &Id, b: &[u8], want_level: Option<u8>) -> Result<Node> {
        let bad = || malformed(id);
        if b.len() < HEADER || b.len() > MAX_BODY {
            return Err(bad());
        }
        let (kind, level, count) = (b[0], b[1], u16::from_le_bytes([b[2], b[3]]) as usize);
        if want_level.is_some_and(|w| w != level) || level as usize >= MAX_DEPTH || (kind == 1) != (level == 0) {
            return Err(bad());
        }
        let mut pos = HEADER;
        let mut take = |n: usize| -> Result<&[u8]> {
            let s = b.get(pos..pos + n).ok_or_else(bad)?;
            pos += n;
            Ok(s)
        };
        let mut keys: Vec<Bytes> = Vec::with_capacity(count.min(4096));
        let node = match kind {
            1 => {
                let mut e = Vec::with_capacity(count.min(4096));
                for _ in 0..count {
                    let kl = u16::from_le_bytes(take(2)?.try_into().expect("2")) as usize;
                    if kl > MAX_KEY {
                        return Err(bad());
                    }
                    let k = bytes(take(kl)?);
                    let vl = u32::from_le_bytes(take(4)?.try_into().expect("4")) as usize;
                    if vl > MAX_VALUE {
                        return Err(bad());
                    }
                    let v = bytes(take(vl)?);
                    keys.push(k.clone());
                    e.push((k, v));
                }
                Node::Leaf(e)
            }
            2 => {
                let mut kids = Vec::with_capacity(count.min(4096));
                for _ in 0..count {
                    let kl = u16::from_le_bytes(take(2)?.try_into().expect("2")) as usize;
                    if kl > MAX_KEY {
                        return Err(bad());
                    }
                    let k = bytes(take(kl)?);
                    let c = Id(take(16)?.try_into().expect("16"));
                    keys.push(k.clone());
                    kids.push((k, Child::Page(c)));
                }
                if kids.is_empty() || !kids[0].0.is_empty() {
                    return Err(bad());
                }
                Node::Branch { level, kids }
            }
            _ => return Err(bad()),
        };
        if pos != b.len() || keys.windows(2).any(|w| w[0][..] >= w[1][..]) {
            return Err(bad());
        }
        Ok(node)
    }
}

/// Fuzzing: decodes a page body and re-encodes what was accepted (with
/// the body's own generation), so callers can check it is canonical.
#[doc(hidden)]
pub fn page_roundtrip(body: &[u8]) -> Option<Bytes> {
    let node = Node::decode(&Id([0; 16]), body, None).ok()?;
    Some(node.encode(u64::from_le_bytes(body[4..12].try_into().ok()?)))
}

/// A tree: its root (a page, or nodes changed since the last flush).
#[derive(Clone)]
pub struct Tree {
    root: Option<Child>,
}

/// The index of the child of `kids` whose range holds `key`.
fn child_for(kids: &[(Bytes, Child)], key: &[u8]) -> usize {
    kids.partition_point(|(k, _)| k.as_slice() <= key).saturating_sub(1)
}

impl Tree {
    pub fn empty() -> Tree {
        Tree { root: None }
    }

    pub fn at(root: Option<Id>) -> Tree {
        Tree {
            root: root.map(Child::Page),
        }
    }

    /// The root page, if nothing has changed since the last flush.
    pub fn root_page(&self) -> Option<Option<Id>> {
        match &self.root {
            None => Some(None),
            Some(Child::Page(id)) => Some(Some(*id)),
            Some(Child::Mem(_)) => None,
        }
    }

    pub fn is_dirty(&self) -> bool {
        matches!(self.root, Some(Child::Mem(_)))
    }

    fn load(pages: &dyn Pages, id: &Id, level: Option<u8>) -> Result<Node> {
        let b = pages.load(id)?;
        Node::decode(id, &b, level)
    }

    pub fn get(&self, pages: &dyn Pages, key: &[u8]) -> Result<Option<Bytes>> {
        let mut owned;
        let mut node: &Node = match &self.root {
            None => return Ok(None),
            Some(Child::Mem(n)) => n,
            Some(Child::Page(id)) => {
                owned = Tree::load(pages, id, None)?;
                &owned
            }
        };
        for _ in 0..=MAX_DEPTH {
            match node {
                Node::Leaf(e) => {
                    return Ok(e.binary_search_by(|(k, _)| k.as_slice().cmp(key)).ok().map(|i| e[i].1.clone()));
                }
                Node::Branch { level, kids } => match &kids[child_for(kids, key)].1 {
                    Child::Mem(n) => node = n,
                    Child::Page(id) => {
                        let next = Tree::load(pages, id, Some(level - 1))?;
                        owned = next;
                        node = &owned;
                    }
                },
            }
        }
        Err(Error::new("metadata tree too deep"))
    }

    /// Calls `f` for each entry with a key ≥ `from`, in order, while it
    /// returns `Ok(true)`.
    pub fn scan(&self, pages: &dyn Pages, from: &[u8], f: Visit<'_>) -> Result<()> {
        fn walk(pages: &dyn Pages, c: &Child, level: Option<u8>, from: &[u8], depth: usize, f: Visit<'_>) -> Result<bool> {
            if depth > MAX_DEPTH {
                return Err(Error::new("metadata tree too deep"));
            }
            let owned;
            let node = match c {
                Child::Mem(n) => &**n,
                Child::Page(id) => {
                    owned = Tree::load(pages, id, level)?;
                    &owned
                }
            };
            match node {
                Node::Leaf(e) => {
                    let start = e.partition_point(|(k, _)| k.as_slice() < from);
                    for (k, v) in &e[start..] {
                        if !f(k, v)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
                Node::Branch { level, kids } => {
                    for (_, c) in &kids[child_for(kids, from)..] {
                        if !walk(pages, c, Some(level - 1), from, depth + 1, f)? {
                            return Ok(false);
                        }
                    }
                    Ok(true)
                }
            }
        }
        match &self.root {
            None => Ok(()),
            Some(c) => walk(pages, c, None, from, 0, f).map(|_| ()),
        }
    }

    /// Every entry whose key starts with `prefix`.
    pub fn prefix(&self, pages: &dyn Pages, prefix: &[u8]) -> Result<Vec<(Bytes, Bytes)>> {
        let mut out = Vec::new();
        self.scan(pages, prefix, &mut |k, v| {
            if !k.starts_with(prefix) {
                return Ok(false);
            }
            out.push((bytes(k), bytes(v)));
            Ok(true)
        })?;
        Ok(out)
    }

    /// Loads a page child into memory so it can be changed.
    fn own(pages: &dyn Pages, c: &mut Child, level: Option<u8>) -> Result<()> {
        if let Child::Page(id) = c {
            let n = Tree::load(pages, id, level)?;
            *c = Child::Mem(Box::new(n));
        }
        Ok(())
    }

    pub fn insert(&mut self, pages: &dyn Pages, key: &[u8], value: &[u8]) -> Result<()> {
        if key.len() > MAX_KEY || value.len() > MAX_VALUE {
            crate::bail!("metadata entry too large");
        }
        let root = self.root.get_or_insert_with(|| Child::Mem(Box::new(Node::Leaf(Vec::new()))));
        Tree::own(pages, root, None)?;
        let Child::Mem(node) = root else { unreachable!() };
        if let Some((sep, right)) = insert(pages, node, key, value, 0)? {
            let left = std::mem::replace(&mut **node, Node::Leaf(Vec::new()));
            let level = left.level() + 1;
            **node = Node::Branch {
                level,
                kids: vec![(bytes(&[]), Child::Mem(Box::new(left))), (sep, Child::Mem(Box::new(right)))],
            };
        }
        Ok(())
    }

    /// Removes `key`; whether it was there.
    pub fn remove(&mut self, pages: &dyn Pages, key: &[u8]) -> Result<bool> {
        let Some(root) = self.root.as_mut() else { return Ok(false) };
        Tree::own(pages, root, None)?;
        let Child::Mem(node) = root else { unreachable!() };
        let found = remove(pages, node, key, 0)?;
        // An empty tree, or a branch with one child, shrinks.
        while let Some(Child::Mem(node)) = self.root.as_mut() {
            match &mut **node {
                Node::Leaf(e) if e.is_empty() => {
                    self.root = None;
                    break;
                }
                Node::Branch { kids, .. } if kids.len() == 1 => {
                    let (_, only) = kids.pop().expect("one");
                    self.root = Some(only);
                }
                _ => break,
            }
        }
        Ok(found)
    }

    /// Writes every changed node; returns the root page.
    pub fn flush(&mut self, pages: &dyn Pages, generation: u64) -> Result<Option<Id>> {
        fn write(pages: &dyn Pages, c: &mut Child, generation: u64) -> Result<Id> {
            match c {
                Child::Page(id) => Ok(*id),
                Child::Mem(node) => {
                    if let Node::Branch { kids, .. } = &mut **node {
                        for (_, k) in kids.iter_mut() {
                            let id = write(pages, k, generation)?;
                            *k = Child::Page(id);
                        }
                    }
                    let id = pages.store(&node.encode(generation))?;
                    *c = Child::Page(id);
                    Ok(id)
                }
            }
        }
        match self.root.as_mut() {
            None => Ok(None),
            Some(c) => write(pages, c, generation).map(Some),
        }
    }

    /// Every page ID reachable from the root (for garbage collection and
    /// scrubbing), with each page's decoded body checked.
    pub fn pages(&self, pages: &dyn Pages, out: &mut dyn FnMut(&Id) -> bool) -> Result<()> {
        fn walk(pages: &dyn Pages, id: &Id, level: Option<u8>, depth: usize, out: &mut dyn FnMut(&Id) -> bool) -> Result<()> {
            if depth > MAX_DEPTH {
                return Err(Error::new("metadata tree too deep"));
            }
            // `out` says whether to descend (false: already seen).
            if !out(id) {
                return Ok(());
            }
            if let Node::Branch { level, kids } = Tree::load(pages, id, level)? {
                for (_, c) in kids {
                    if let Child::Page(c) = c {
                        walk(pages, &c, Some(level - 1), depth + 1, out)?;
                    }
                }
            }
            Ok(())
        }
        match &self.root {
            None => Ok(()),
            Some(Child::Page(id)) => walk(pages, id, None, 0, out),
            Some(Child::Mem(_)) => crate::bail!("flush the tree first"),
        }
    }
}

fn split_leaf(e: &mut Vec<(Bytes, Bytes)>) -> (Bytes, Node) {
    let total: usize = e.iter().map(|(k, v)| 6 + k.len() + v.len()).sum();
    let mut acc = 0;
    let mut at = e.len() / 2;
    for (i, (k, v)) in e.iter().enumerate() {
        acc += 6 + k.len() + v.len();
        if acc * 2 >= total {
            at = (i + 1).clamp(1, e.len() - 1);
            break;
        }
    }
    let right = e.split_off(at);
    (right[0].0.clone(), Node::Leaf(right))
}

fn insert(pages: &dyn Pages, node: &mut Node, key: &[u8], value: &[u8], depth: usize) -> Result<Option<(Bytes, Node)>> {
    if depth > MAX_DEPTH {
        crate::bail!("metadata tree too deep");
    }
    match node {
        Node::Leaf(e) => {
            match e.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
                Ok(i) => e[i].1 = bytes(value),
                Err(i) => e.insert(i, (bytes(key), bytes(value))),
            }
            if node.size() > MAX_BODY {
                let Node::Leaf(e) = node else { unreachable!() };
                return Ok(Some(split_leaf(e)));
            }
            Ok(None)
        }
        Node::Branch { level, kids } => {
            let i = child_for(kids, key);
            let lvl = *level;
            Tree::own(pages, &mut kids[i].1, Some(lvl - 1))?;
            let Child::Mem(child) = &mut kids[i].1 else { unreachable!() };
            if let Some((sep, right)) = insert(pages, child, key, value, depth + 1)? {
                kids.insert(i + 1, (sep, Child::Mem(Box::new(right))));
            }
            if node.size() > MAX_BODY {
                let Node::Branch { level, kids } = node else { unreachable!() };
                let at = kids.len() / 2;
                let mut right = kids.split_off(at);
                let sep = std::mem::replace(&mut right[0].0, bytes(&[]));
                return Ok(Some((
                    sep,
                    Node::Branch {
                        level: *level,
                        kids: right,
                    },
                )));
            }
            Ok(None)
        }
    }
}

fn remove(pages: &dyn Pages, node: &mut Node, key: &[u8], depth: usize) -> Result<bool> {
    if depth > MAX_DEPTH {
        crate::bail!("metadata tree too deep");
    }
    match node {
        Node::Leaf(e) => match e.binary_search_by(|(k, _)| k.as_slice().cmp(key)) {
            Ok(i) => {
                e.remove(i);
                Ok(true)
            }
            Err(_) => Ok(false),
        },
        Node::Branch { level, kids } => {
            let i = child_for(kids, key);
            let lvl = *level;
            Tree::own(pages, &mut kids[i].1, Some(lvl - 1))?;
            let Child::Mem(child) = &mut kids[i].1 else { unreachable!() };
            let found = remove(pages, child, key, depth + 1)?;
            let empty = match &**child {
                Node::Leaf(e) => e.is_empty(),
                Node::Branch { kids, .. } => kids.is_empty(),
            };
            if empty && kids.len() > 1 {
                kids.remove(i);
                kids[0].0 = bytes(&[]);
            }
            Ok(found)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    use std::collections::HashMap;

    #[derive(Default)]
    struct Mem(RefCell<HashMap<Id, Vec<u8>>>, RefCell<u64>);

    impl Pages for Mem {
        fn load(&self, id: &Id) -> Result<Bytes> {
            self.0.borrow().get(id).map(|b| bytes(b)).ok_or_else(|| Error::new("missing page"))
        }
        fn store(&self, body: &[u8]) -> Result<Id> {
            let mut n = self.1.borrow_mut();
            *n += 1;
            let mut id = [0u8; 16];
            id[..8].copy_from_slice(&n.to_le_bytes());
            self.0.borrow_mut().insert(Id(id), body.to_vec());
            Ok(Id(id))
        }
    }

    fn key(i: u32) -> Vec<u8> {
        format!("k{:08}", i.wrapping_mul(2_654_435_761) % 1_000_000).into_bytes()
    }

    #[test]
    fn insert_get_scan_remove_across_splits_and_flushes() {
        let p = Mem::default();
        let mut t = Tree::empty();
        let mut model = std::collections::BTreeMap::new();
        for i in 0..6000u32 {
            let v = vec![i as u8; (i % 97) as usize * 7];
            t.insert(&p, &key(i), &v).unwrap();
            model.insert(key(i), v);
            if i % 1500 == 0 {
                t.flush(&p, i as u64).unwrap();
            }
        }
        let root = t.flush(&p, 9).unwrap().unwrap();
        let old = Tree::at(Some(root));
        for i in (0..6000u32).step_by(2) {
            assert!(t.remove(&p, &key(i)).unwrap());
            model.remove(&key(i));
        }
        assert!(!t.remove(&p, b"absent").unwrap());
        t.flush(&p, 10).unwrap();
        for i in 0..6000u32 {
            assert_eq!(t.get(&p, &key(i)).unwrap().map(|v| v.to_vec()), model.get(&key(i)).cloned());
            // The older root still sees everything.
            assert!(old.get(&p, &key(i)).unwrap().is_some());
        }
        let mut seen = Vec::new();
        t.scan(&p, b"", &mut |k, _| {
            seen.push(k.to_vec());
            Ok(true)
        })
        .unwrap();
        assert_eq!(seen, model.keys().cloned().collect::<Vec<_>>());
        let pre = t.prefix(&p, b"k0001").unwrap();
        assert_eq!(pre.len(), model.keys().filter(|k| k.starts_with(b"k0001")).count());
        let mut n = 0;
        t.pages(&p, &mut |_| {
            n += 1;
            true
        })
        .unwrap();
        assert!(n > 3);
        // Remove everything: the tree becomes empty.
        for k in model.keys() {
            t.remove(&p, k).unwrap();
        }
        assert_eq!(t.flush(&p, 11).unwrap(), None);
    }

    #[test]
    fn malformed_pages_are_refused() {
        let id = Id([0; 16]);
        let good = Node::Leaf(vec![(bytes(b"a"), bytes(b"1")), (bytes(b"b"), bytes(b"2"))]).encode(1);
        assert!(Node::decode(&id, &good, Some(0)).is_ok());
        assert!(Node::decode(&id, &good, Some(1)).is_err(), "wrong level");
        let mut unsorted = Node::Leaf(vec![(bytes(b"b"), bytes(b"1")), (bytes(b"a"), bytes(b"2"))]).encode(1);
        assert!(Node::decode(&id, &unsorted, None).is_err());
        unsorted.truncate(20);
        assert!(Node::decode(&id, &unsorted, None).is_err(), "truncated");
        let mut long = good.to_vec();
        long.push(0);
        assert!(Node::decode(&id, &long, None).is_err(), "trailing bytes");
        let mut count = good.to_vec();
        count[2] = 0xff;
        assert!(Node::decode(&id, &count, None).is_err(), "count too large");
        assert!(
            Node::decode(&id, &[2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], None).is_err(),
            "branch at level 0"
        );
    }

    /// What the fuzz target checks, on mutations of real pages: never a
    /// panic, and nothing non-canonical accepted.
    #[test]
    fn mutated_pages_are_refused_or_canonical() {
        let mut rng = crate::rng::Entropy::Seeded([3; 32]).rng(b"tree");
        let mut keys: Vec<Vec<u8>> = (0..20u32).map(key).collect();
        keys.sort();
        let leaf = Node::Leaf(keys.iter().map(|k| (bytes(k), bytes(&k[..4]))).collect()).encode(9);
        let branch = Node::Branch {
            level: 1,
            kids: (0..5usize)
                .map(|i| (if i == 0 { bytes(b"") } else { bytes(&keys[i]) }, Child::Page(Id([i as u8; 16]))))
                .collect(),
        }
        .encode(9);
        for page in [&leaf, &branch] {
            assert_eq!(page_roundtrip(page).as_deref().map(|v| &v[..]), Some(&page[..]));
            for _ in 0..3000 {
                let mut b = page.to_vec();
                for _ in 0..1 + rng.below(4) {
                    match rng.below(3) {
                        0 if !b.is_empty() => {
                            let i = rng.below(b.len() as u64) as usize;
                            b[i] ^= 1 << rng.below(8);
                        }
                        1 => b.truncate(rng.below(b.len() as u64 + 1) as usize),
                        _ => b.push(rng.below(256) as u8),
                    }
                }
                if let Some(again) = page_roundtrip(&b) {
                    assert_eq!(&again[..], &b[..], "non-canonical page accepted");
                }
            }
        }
    }
}
