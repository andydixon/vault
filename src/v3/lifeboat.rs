// SPDX-License-Identifier: GPL-3.0-or-later

//! Lifeboat: recovery from a damaged VAULT 3 vault (docs/LIFEBOAT.md).
//! The source is only read. A scan classifies every object this identity
//! owns; recovery takes the newest root whose metadata is complete or,
//! failing that, rebuilds the namespace from the newest copy of each inode
//! found in any readable page. Files with missing chunks are recovered
//! partially, the missing ranges zero-filled and listed.

use super::crypto::{Class, Keys, MAX_OBJECT, NONCE, OWNER};
use super::objects::Objects;
use super::tree::Tree;
use super::vault::{Inode, NodeKind, Root, Settings, Vault, keys, read_key_record};
use crate::crypto::kem::Identity;
use crate::error::{Error, Kind, Result};
use crate::platform::fs as pfs;
use crate::secret::SecretVec;
use crate::store::Id;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Found {
    Root,
    Page,
    Chunk,
    /// Carries this identity's ownership tag but fails authentication.
    Damaged,
}

#[derive(Debug, Default, Serialize)]
pub struct Scan {
    pub objects: u64,
    pub bytes: u64,
    pub roots: Vec<(u64, String)>,
    pub pages: u64,
    pub chunks: u64,
    pub damaged: Vec<String>,
    /// Not this identity's (other identities, filler).
    pub other: u64,
    /// The newest generation whose tree and every chunk are present.
    pub intact: Option<u64>,
    /// The newest generation whose metadata is complete (chunks may not be).
    pub metadata: Option<u64>,
    #[serde(skip)]
    found: HashMap<Id, Found>,
    #[serde(skip)]
    root_bodies: Vec<Root>,
    #[serde(skip)]
    leaf_gens: Vec<(Id, u64)>,
}

#[derive(Debug, Default, Serialize)]
pub struct Recovered {
    pub method: String,
    pub generation: Option<u64>,
    pub files: u64,
    pub complete: u64,
    pub partial: Vec<(String, Vec<(u64, u64)>)>,
    pub dirs: u64,
    pub bytes: u64,
}

fn keys_for(dir: &Path, vid: [u8; 16], me: &Identity) -> Result<(Objects, Keys)> {
    let mut objs = Objects::new(dir);
    objs.read_only = true;
    let k_loc = super::crypto::locator_key(&vid, me.seed());
    let k_id = read_key_record(&objs, &k_loc, me)?
        .ok_or_else(|| Error::new("this key has no data in the vault (no key record)").with_kind(Kind::NotFound))?;
    let keys = Keys::derive(vid, &k_id);
    Ok((objs, keys))
}

/// Classifies every object; checks which roots are usable.
pub fn scan(dir: &Path, vid: [u8; 16], me: &Identity, progress: &mut dyn FnMut(u64)) -> Result<Scan> {
    let (objs, keys) = keys_for(dir, vid, me)?;
    let mut s = Scan::default();
    let mut out = SecretVec::with_capacity(MAX_OBJECT);
    for (id, size) in objs.list()? {
        s.objects += 1;
        s.bytes += size;
        if s.objects % 1024 == 0 {
            progress(s.objects);
        }
        let Ok(prefix) = objs.read_prefix(&id, NONCE + OWNER) else {
            continue;
        };
        if !keys.owns(&id, &prefix) {
            s.other += 1;
            continue;
        }
        let Ok(file) = objs.read(&id) else {
            s.damaged.push(id.hex());
            s.found.insert(id, Found::Damaged);
            continue;
        };
        let class = [Class::Root, Class::Page, Class::Chunk]
            .into_iter()
            .find(|&c| keys.open(c, &id, &file, &mut out).is_some());
        match class {
            Some(Class::Root) => match serde_json::from_slice::<Root>(out.expose()) {
                Ok(r) => {
                    s.roots.push((r.generation, id.hex()));
                    s.root_bodies.push(r);
                    s.found.insert(id, Found::Root);
                }
                Err(_) => {
                    s.damaged.push(id.hex());
                    s.found.insert(id, Found::Damaged);
                }
            },
            Some(Class::Page) => {
                s.pages += 1;
                let b = out.expose();
                if b.len() >= 12 && b[0] == 1 {
                    s.leaf_gens.push((id, u64::from_le_bytes(b[4..12].try_into().expect("8"))));
                }
                s.found.insert(id, Found::Page);
            }
            Some(Class::Chunk) => {
                s.chunks += 1;
                s.found.insert(id, Found::Chunk);
            }
            None => {
                s.damaged.push(id.hex());
                s.found.insert(id, Found::Damaged);
            }
        }
    }
    let k_loc = super::crypto::locator_key(&vid, me.seed());
    let locators: Vec<Id> = ["key/0", "key/1", "root/0", "root/1"]
        .iter()
        .map(|l| super::crypto::locator(&k_loc, l))
        .collect();
    s.roots.sort_by_key(|r| std::cmp::Reverse(r.0));
    s.root_bodies.sort_by_key(|r| std::cmp::Reverse(r.generation));
    for r in &s.root_bodies {
        let Ok(v) = Vault::open_view(dir, vid, me, r.clone()) else {
            continue;
        };
        let Ok(reach) = v.reachable() else { continue };
        if s.metadata.is_none() {
            s.metadata = Some(r.generation);
        }
        // Key records and root slots are found by locator, not walked.
        let chunks_ok = reach
            .iter()
            .filter(|id| !locators.contains(id))
            .all(|id| matches!(s.found.get(id), Some(Found::Chunk | Found::Page)));
        if chunks_ok && s.intact.is_none() {
            s.intact = Some(r.generation);
            break;
        }
    }
    Ok(s)
}

/// The directory `rel` (slash-separated) inside the plain output `out`,
/// created as needed. As with `get -r`, every component must be a plain
/// name and is opened without following symlinks, so no recovered name
/// (they come from the vault's metadata, here perhaps from stray pages)
/// can place a file outside `out`.
fn plain_dir(out: &Path, rel: &str) -> Result<pfs::Dir> {
    let mut dir = pfs::Dir::open(out).map_err(|e| Error::io("open", out, &e))?;
    for part in rel.split('/').filter(|p| !p.is_empty()) {
        dir = dir.subdir(std::ffi::OsStr::new(part)).map_err(|e| {
            Error::new(format!(
                "{}: {}",
                crate::util::printable(&dir.path().join(part).to_string_lossy()),
                crate::util::io_reason(&e)
            ))
        })?;
    }
    Ok(dir)
}

/// The files to recover: from a root, or rebuilt from leaf pages.
/// How, from which generation, with which settings, and what.
type Plan = (String, Option<u64>, Settings, BTreeMap<String, Inode>);

fn plan(dir: &Path, vid: [u8; 16], me: &Identity, s: &Scan) -> Result<Plan> {
    let chosen = s.intact.or(s.metadata);
    if let Some(g) = chosen {
        let r = s.root_bodies.iter().find(|r| r.generation == g).expect("scanned").clone();
        let settings = r.settings.clone();
        let v = Vault::open_view(dir, vid, me, r)?;
        let files = super::ops::files(&v, v.tree_root()?.as_deref())?;
        let method = if s.intact == Some(g) {
            "intact root"
        } else {
            "root with missing data"
        };
        return Ok((
            method.into(),
            Some(g),
            settings,
            files.into_iter().map(|(p, (_, i))| (p, i)).collect(),
        ));
    }
    // No usable root: the newest copy of each inode in any leaf page.
    let settings = s.root_bodies.first().map(|r| r.settings.clone()).unwrap_or_default();
    let fake = Root { tree: None, ..s.root_bodies.first().cloned().unwrap_or_else(|| serde_json::from_value(serde_json::json!({"v":1,"gen":0,"tree":null,"created":0,"time":0,"next_ino":2,"next_seq":1,"settings":settings,"stats":{"logical":0,"files":0,"dirs":0}})).expect("valid root")) };
    let v = Vault::open_view(dir, vid, me, fake)?;
    let mut newest: HashMap<u64, (u64, Inode)> = HashMap::new();
    for (page, g) in &s.leaf_gens {
        let Ok(entries) = Tree::at(Some(*page)).prefix(v.pages(), b"i") else {
            continue;
        };
        for (k, val) in entries {
            if k.len() != 9 {
                continue;
            }
            let Ok(i) = serde_json::from_slice::<Inode>(&val) else { continue };
            let ino = keys::u64_at(&k, 1);
            if newest.get(&ino).is_none_or(|(og, _)| g > og) {
                newest.insert(ino, (*g, i));
            }
        }
    }
    let mut files = BTreeMap::new();
    for (ino, (_, i)) in &newest {
        let mut parts = vec![i.name.clone()];
        let mut p = i.parent;
        let mut ok = i.parent != 0;
        for _ in 0..4096 {
            if p == super::vault::ROOT_INO || p == 0 {
                break;
            }
            match newest.get(&p) {
                Some((_, d)) => {
                    parts.push(d.name.clone());
                    p = d.parent;
                }
                None => {
                    // Parent lost: keep the file under lost+found.
                    parts.push(format!("lost+found/{p}"));
                    break;
                }
            }
        }
        if *ino == super::vault::ROOT_INO {
            ok = false;
        }
        if ok {
            parts.reverse();
            files.insert(format!("/{}", parts.join("/")), i.clone());
        }
    }
    Ok(("rebuilt from pages".into(), None, settings, files))
}

/// Recovers this identity's files into a new VAULT 3 vault at `out`
/// (encrypted to the same key), or, with `plain`, into a directory of
/// ordinary files. The report also goes into the new vault.
pub fn recover(dir: &Path, vid: [u8; 16], me: &Identity, s: &Scan, out: &Path, plain: bool, dry_run: bool) -> Result<Recovered> {
    let (method, generation, settings, files) = plan(dir, vid, me, s)?;
    let src_root = generation.and_then(|g| s.root_bodies.iter().find(|r| r.generation == g).cloned());
    let src = Vault::open_view(dir, vid, me, src_root.unwrap_or_else(|| s.root_bodies.first().cloned().unwrap_or_else(|| serde_json::from_value(serde_json::json!({"v":1,"gen":0,"tree":null,"created":0,"time":0,"next_ino":2,"next_seq":1,"settings":settings,"stats":{"logical":0,"files":0,"dirs":0}})).expect("valid root"))))?;
    let mut rep = Recovered {
        method,
        generation,
        ..Recovered::default()
    };
    if out.exists() && std::fs::read_dir(out).map_err(|e| Error::io("read", out, &e))?.next().is_some() {
        return Err(Error::new(format!("{} is not empty; recover into a new directory", out.display())).with_kind(Kind::Exists));
    }
    let dst = if dry_run || plain {
        None
    } else {
        let id = super::init(out, 0)?;
        Some(Vault::open(
            out,
            id,
            me,
            Some(Settings {
                chunk: settings.chunk,
                ..settings.clone()
            }),
        )?)
    };
    if plain && !dry_run {
        crate::platform::fs::create_private_dir_all(out).map_err(|e| Error::io("mkdir", out, &e))?;
    }
    let cs = settings.chunk_data() as u64;
    let mut buf = SecretVec::with_capacity(MAX_OBJECT);
    for (path, i) in &files {
        if i.k == NodeKind::Dir {
            rep.dirs += 1;
            if let Some(d) = &dst {
                d.mkdir_all(path)?;
            } else if plain && !dry_run {
                plain_dir(out, path)?;
            }
            continue;
        }
        rep.files += 1;
        let entries = src.map_entries(&i.map).unwrap_or_default();
        let mut missing = Vec::new();
        if i.map.tree.is_some() && entries.is_empty() && i.size > 0 {
            missing.push((0, i.size));
        }
        let (ddir, name) = path.rsplit_once('/').unwrap_or(("", path));
        let mut sink: Option<(pfs::Dir, std::fs::File, std::ffi::OsString)> = None;
        if let Some(d) = &dst {
            let parent = d.mkdir_all(ddir)?;
            let ino = d.create(parent, name, i.mode)?;
            d.truncate(ino, i.size)?;
            sink = None;
            for (idx, c) in &entries {
                let at = idx * cs;
                match src.load_chunk(c, &mut buf) {
                    Ok(()) => d.write(ino, at, buf.expose())?,
                    Err(_) => missing.push((at, (c.n as u64).min(i.size.saturating_sub(at)))),
                }
                rep.bytes += c.n as u64;
            }
            d.set_attr(ino, None, Some(i.mtime))?;
            d.commit()?;
        } else if plain && !dry_run {
            let pdir = plain_dir(out, ddir)?;
            let (f, tmp) = pdir
                .create_temp(".vault-recover-")
                .map_err(|e| Error::io("open", pdir.path(), &e))?;
            sink = Some((pdir, f, tmp));
        } else {
            for (idx, c) in &entries {
                if !src.objs.exists(&Id::parse(&c.o).unwrap_or(Id([0; 16])))
                    || s.found.get(&Id::parse(&c.o).unwrap_or(Id([0; 16]))) != Some(&Found::Chunk)
                {
                    missing.push((idx * cs, c.n as u64));
                }
            }
        }
        if let Some((pdir, mut f, tmp)) = sink {
            use std::io::{Seek, SeekFrom, Write};
            let p = pdir.path().join(name);
            // Published under its name (a checked component, replacing
            // nothing) once written; never left under the temporary one.
            let r = (|| -> Result<()> {
                f.set_len(i.size).map_err(|e| Error::io("truncate", &p, &e))?;
                for (idx, c) in &entries {
                    let at = idx * cs;
                    match src.load_chunk(c, &mut buf) {
                        Ok(()) => {
                            f.seek(SeekFrom::Start(at))
                                .and_then(|_| f.write_all(buf.expose()))
                                .map_err(|e| Error::io("write", &p, &e))?;
                        }
                        Err(_) => missing.push((at, c.n as u64)),
                    }
                    rep.bytes += c.n as u64;
                }
                f.sync_all().map_err(|e| Error::io("sync", &p, &e))?;
                pdir.publish(&tmp, std::ffi::OsStr::new(name))
                    .map_err(|e| Error::io("publish", &p, &e))
            })();
            if r.is_err() {
                let _ = pdir.remove(&tmp);
            }
            r?;
        }
        if missing.is_empty() {
            rep.complete += 1;
        } else {
            rep.partial.push((path.clone(), missing));
        }
    }
    if let Some(d) = &dst {
        let text = report_text(&rep);
        let ino = d.create(super::vault::ROOT_INO, "LIFEBOAT-REPORT.txt", 0o600)?;
        d.write(ino, 0, text.as_bytes())?;
        d.commit()?;
    }
    Ok(rep)
}

pub fn report_text(r: &Recovered) -> String {
    let mut t = format!(
        "method: {}\ngeneration: {}\nfiles: {} ({} complete, {} partial)\ndirectories: {}\n",
        r.method,
        r.generation.map_or("none".into(), |g| g.to_string()),
        r.files,
        r.complete,
        r.partial.len(),
        r.dirs
    );
    for (p, ranges) in &r.partial {
        t.push_str(&format!("partial {p}:"));
        for (a, n) in ranges {
            t.push_str(&format!(" missing {a}+{n}"));
        }
        t.push('\n');
    }
    t
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v3::vault::tests::{fresh, ident};

    fn random(n: usize) -> Vec<u8> {
        let mut b = vec![0u8; n];
        crate::rng::os().fill(&mut b);
        b
    }

    #[test]
    fn recovers_intact_partial_and_rebuilt() {
        let (d, dir, vid) = fresh("v3-lifeboat");
        let me = ident();
        let v = Vault::open(
            &dir,
            vid,
            &me,
            Some(Settings {
                chunk: 262_144,
                ..Settings::default()
            }),
        )
        .unwrap();
        let docs = v.mkdir(1, "docs", 0o700).unwrap();
        let a = v.create(docs, "a", 0o600).unwrap();
        let data = random(600_000);
        v.write(a, 0, &data).unwrap();
        let b = v.create(1, "b", 0o600).unwrap();
        v.write(b, 0, b"bee").unwrap();
        v.commit().unwrap();
        // Intact.
        let s = scan(&dir, vid, &me, &mut |_| {}).unwrap();
        assert_eq!(s.intact, Some(1));
        assert!(s.damaged.is_empty() && s.other > 0);
        let out = d.0.join("r1");
        let r = recover(&dir, vid, &me, &s, &out, false, false).unwrap();
        assert_eq!((r.files, r.complete, r.method.as_str()), (2, 2, "intact root"));
        let oid = match crate::v3::detect(&out).unwrap() {
            crate::v3::Format::V3 { id } => id,
            _ => unreachable!(),
        };
        let w = Vault::open(&out, oid, &me, None).unwrap();
        assert_eq!(&w.read(w.resolve("docs/a").unwrap(), 0, 600_000).unwrap()[..], &data[..]);
        // A lost chunk: partial, with the range named; plain output.
        let c = v.map_entries(&v.inode_of(a).unwrap().map).unwrap()[1].1.clone();
        std::fs::remove_file(v.objs.path(&Id::parse(&c.o).unwrap())).unwrap();
        let s = scan(&dir, vid, &me, &mut |_| {}).unwrap();
        assert_eq!((s.intact, s.metadata), (None, Some(1)));
        let out = d.0.join("r2");
        let r = recover(&dir, vid, &me, &s, &out, true, false).unwrap();
        assert_eq!(r.partial, vec![("/docs/a".to_string(), vec![(262_080, 262_080)])]);
        let got = std::fs::read(out.join("docs/a")).unwrap();
        assert_eq!(&got[..262_080], &data[..262_080]);
        assert!(got[262_080..524_160].iter().all(|&b| b == 0));
        assert_eq!(std::fs::read(out.join("b")).unwrap(), b"bee");
        // Both roots gone: rebuilt from pages.
        let k_loc = crate::v3::crypto::locator_key(&vid, me.seed());
        for slot in ["root/0", "root/1"] {
            let _ = std::fs::remove_file(v.objs.path(&crate::v3::crypto::locator(&k_loc, slot)));
        }
        let s = scan(&dir, vid, &me, &mut |_| {}).unwrap();
        assert!(s.roots.is_empty());
        let r = recover(&dir, vid, &me, &s, &d.0.join("r3"), false, true).unwrap();
        assert_eq!(r.method, "rebuilt from pages");
        assert_eq!(r.files, 2);
        assert_eq!(r.partial.len(), 1);
    }

    /// O-19: names come from authenticated metadata, but `--plain` writes
    /// them to an ordinary directory, so each component is checked as
    /// `get -r` checks it. A directory entry named `../escaped` (which
    /// nothing in this program creates) must not leave the output.
    #[test]
    fn plain_recovery_stays_inside_the_output() {
        let (d, dir, vid) = fresh("v3-lifeboat-plain");
        let me = ident();
        let v = Vault::open(&dir, vid, &me, None).unwrap();
        let ok = v.create(1, "ok", 0o600).unwrap();
        v.write(ok, 0, b"fine").unwrap();
        // The entry's value is the inode number, big-endian; these eight
        // bytes are also what `put_entry` writes for a six-letter string.
        let ino = u64::from_be_bytes(*b"\"aaaaaa\"");
        let mut i = v.inode_of(ok).unwrap();
        i.name = "../escaped".into();
        i.map = Default::default();
        i.size = 0;
        v.put_inode_raw(ino, &i).unwrap();
        v.put_entry(&keys::dirent(1, "../escaped"), &"aaaaaa").unwrap();
        v.commit().unwrap();
        let listed = crate::v3::ops::files(&v, v.tree_root().unwrap().as_deref()).unwrap();
        assert!(listed.contains_key("/../escaped"), "{:?}", listed.keys());

        let s = scan(&dir, vid, &me, &mut |_| {}).unwrap();
        let out = d.0.join("out");
        let e = recover(&dir, vid, &me, &s, &out, true, false).unwrap_err();
        assert!(e.msg.contains("invalid path component"), "{e}");
        assert!(!d.0.join("escaped").exists(), "wrote outside the output directory");
        let left: Vec<_> = std::fs::read_dir(&out).unwrap().flatten().map(|e| e.file_name()).collect();
        assert!(left.iter().all(|n| n == "ok"), "no temporary file is left: {left:?}");

        // Nor through a symlink planted inside the output.
        #[cfg(unix)]
        {
            let outside = d.0.join("outside");
            std::fs::create_dir(&outside).unwrap();
            let out = d.0.join("out2");
            std::fs::create_dir(&out).unwrap();
            std::os::unix::fs::symlink(&outside, out.join("docs")).unwrap();
            assert!(plain_dir(&out, "/docs/sub").is_err());
            assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
            assert!(plain_dir(&out, "/real/sub").unwrap().path().ends_with("real/sub"));
        }
    }
}
