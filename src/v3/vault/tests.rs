// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::testutil::TempDir;

pub(crate) fn ident() -> Identity {
    Identity::generate(&mut crate::rng::os())
}

pub(crate) fn fresh(tag: &str) -> (TempDir, std::path::PathBuf, [u8; 16]) {
    let d = TempDir::new(tag);
    let dir = d.0.join("v");
    let id = crate::v3::init(&dir, 0).unwrap();
    (d, dir, id)
}

fn small() -> Settings {
    Settings {
        chunk: 262_144,
        ..Settings::default()
    }
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u32).wrapping_mul(2_654_435_761).to_le_bytes()[seed as usize % 4] ^ seed)
        .collect()
}

#[test]
fn files_and_directories_survive_reopening() {
    let (_d, dir, vid) = fresh("v3-basic");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, Some(small())).unwrap();
    assert!(!v.exists());
    let docs = v.mkdir(ROOT_INO, "docs", 0o755).unwrap();
    let empty = v.mkdir(docs, "empty", 0o700).unwrap();
    let f = v.create(docs, "a.bin", 0o644).unwrap();
    let data = pattern(700_000, 7);
    v.write(f, 0, &data).unwrap();
    assert_eq!(&v.read(f, 0, data.len()).unwrap()[..], &data[..], "dirty reads");
    assert_eq!(v.commit().unwrap(), 1);
    drop(v);

    let v = Vault::open(&dir, vid, &me, None).unwrap();
    assert!(v.exists());
    assert_eq!(v.resolve("/docs/a.bin").unwrap(), f);
    assert_eq!(v.resolve("docs/empty").unwrap(), empty, "empty directories persist");
    assert_eq!(&v.read(f, 0, 10_000_000).unwrap()[..], &data[..]);
    assert_eq!(
        &v.read(f, 262_000, 1000).unwrap()[..],
        &data[262_000..263_000],
        "across a chunk boundary"
    );
    assert_eq!(
        v.readdir(docs).unwrap().iter().map(|e| e.0.as_str()).collect::<Vec<_>>(),
        ["a.bin", "empty"]
    );
    let r = v.root().unwrap();
    assert_eq!((r.stats.files, r.stats.dirs, r.stats.logical), (1, 3, 700_000));
    assert_eq!(v.path_of(f).unwrap(), "/docs/a.bin");
}

#[test]
fn small_random_writes_rewrite_one_chunk() {
    let (_d, dir, vid) = fresh("v3-cow");
    let me = ident();
    let v = Vault::open(
        &dir,
        vid,
        &me,
        Some(Settings {
            compress: Compress::Off,
            dedup: false,
            ..small()
        }),
    )
    .unwrap();
    let f = v.create(ROOT_INO, "big", 0o600).unwrap();
    let data = pattern(4 * 262_080, 3);
    v.write(f, 0, &data).unwrap();
    v.commit().unwrap();
    let before: HashSet<_> = v.objs.list().unwrap().into_iter().map(|e| e.0).collect();
    v.write(f, 300_000, b"four").unwrap();
    v.commit().unwrap();
    let after: Vec<_> = v.objs.list().unwrap().into_iter().filter(|e| !before.contains(&e.0)).collect();
    let chunks = after.iter().filter(|e| e.1 == 262_144).count();
    assert_eq!(chunks, 1, "one new chunk: {after:?}");
    let mut want = data.clone();
    want[300_000..300_004].copy_from_slice(b"four");
    assert_eq!(&v.read(f, 0, want.len()).unwrap()[..], &want[..]);
}

#[test]
fn sparse_files_truncate_and_holes() {
    let (_d, dir, vid) = fresh("v3-sparse");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, Some(small())).unwrap();
    let f = v.create(ROOT_INO, "s", 0o600).unwrap();
    v.write(f, 10 << 30, b"end").unwrap();
    v.commit().unwrap();
    assert_eq!(v.stat(f).unwrap().size, (10 << 30) + 3);
    assert_eq!(&v.read(f, 5 << 30, 4).unwrap()[..], &[0; 4]);
    assert_eq!(&v.read(f, 10 << 30, 10).unwrap()[..], b"end");
    let i = v.inode_of(f).unwrap();
    assert_eq!(v.map_entries(&i.map).unwrap().len(), 1, "only one chunk stored");
    // Shrink into a chunk, grow again: the old bytes must not come back.
    v.truncate(f, (10 << 30) + 1).unwrap();
    v.truncate(f, (10 << 30) + 3).unwrap();
    v.commit().unwrap();
    assert_eq!(&v.read(f, 10 << 30, 3).unwrap()[..], b"e\0\0");
    assert!(v.write(f, MAX_FILE, b"x").is_err());
    v.truncate(f, 0).unwrap();
    v.commit().unwrap();
    assert!(v.map_entries(&v.inode_of(f).unwrap().map).unwrap().is_empty());
}

#[test]
fn many_chunks_move_the_map_into_a_tree() {
    let (_d, dir, vid) = fresh("v3-map");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, Some(small())).unwrap();
    let f = v.create(ROOT_INO, "m", 0o600).unwrap();
    for i in 0..40u64 {
        v.write(f, i * 262_080 * 2, &[i as u8 + 1; 10]).unwrap();
    }
    v.commit().unwrap();
    let i = v.inode_of(f).unwrap();
    assert!(i.map.tree.is_some() && i.map.inline.is_empty());
    assert_eq!(v.map_entries(&i.map).unwrap().len(), 40);
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    assert_eq!(&v.read(f, 39 * 262_080 * 2, 10).unwrap()[..], &[40; 10]);
}

#[test]
fn rename_replace_and_errors() {
    let (_d, dir, vid) = fresh("v3-rename");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    let a = v.mkdir(ROOT_INO, "a", 0o700).unwrap();
    let b = v.mkdir(a, "b", 0o700).unwrap();
    let x = v.create(b, "x", 0o600).unwrap();
    v.write(x, 0, b"xx").unwrap();
    let y = v.create(ROOT_INO, "y", 0o600).unwrap();
    v.write(y, 0, b"yy").unwrap();
    assert_eq!(
        v.rename(ROOT_INO, "a", b, "a", false).unwrap_err().kind,
        Kind::Invalid,
        "into itself"
    );
    assert_eq!(v.rename(ROOT_INO, "y", b, "x", false).unwrap_err().kind, Kind::Exists);
    v.rename(ROOT_INO, "y", b, "x", true).unwrap();
    assert_eq!(v.resolve("a/b/x").unwrap(), y, "the inode survives the rename");
    assert_eq!(&v.read(y, 0, 2).unwrap()[..], b"yy");
    assert_eq!(v.rmdir(a, "b").unwrap_err().kind, Kind::NotEmpty);
    assert_eq!(v.unlink(ROOT_INO, "a", false).unwrap_err().kind, Kind::IsDir);
    assert_eq!(v.create(ROOT_INO, "a", 0).unwrap_err().kind, Kind::Exists);
    assert_eq!(v.create(ROOT_INO, "..", 0).unwrap_err().kind, Kind::Invalid);
    v.rename(a, "b", ROOT_INO, "moved", false).unwrap();
    v.commit().unwrap();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    assert_eq!(v.resolve("moved/x").unwrap(), y);
    assert!(v.resolve("a/b").is_err());
    // The replaced file went to the recycle bin.
    let bin = v.entries(b"t").unwrap();
    assert_eq!(bin.len(), 1);
    let item: TrashItem = serde_json::from_slice(&bin[0].1).unwrap();
    assert_eq!((item.path.as_str(), item.inode), ("/a/b/x", x));
}

#[test]
fn portable_names() {
    for bad in ["CON", "aux.txt", "com1", "a:b", "trailing.", "x?"] {
        assert!(check_name(bad, true).is_err(), "{bad}");
        assert!(check_name(bad, false).is_ok() || bad.contains('/'), "{bad}");
    }
    for ok in ["COM0", "console", "Résumé.pdf", "日本"] {
        assert!(check_name(ok, true).is_ok(), "{ok}");
    }
}

#[test]
fn identities_are_separate_and_decoys_see_nothing() {
    let (_d, dir, vid) = fresh("v3-ids");
    let (me, decoy) = (ident(), ident());
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    let f = v.create(ROOT_INO, "secret", 0o600).unwrap();
    v.write(f, 0, b"hidden").unwrap();
    v.commit().unwrap();
    let d = Vault::open(&dir, vid, &decoy, None).unwrap();
    assert!(!d.exists());
    assert!(d.readdir(ROOT_INO).unwrap().is_empty());
    let g = d.create(ROOT_INO, "public", 0o600).unwrap();
    d.write(g, 0, b"visible").unwrap();
    d.commit().unwrap();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    assert_eq!(v.readdir(ROOT_INO).unwrap().len(), 1);
    // Each owns only its own objects.
    let mine = v.reachable().unwrap();
    let theirs = Vault::open(&dir, vid, &decoy, None).unwrap().reachable().unwrap();
    assert!(mine.is_disjoint(&theirs));
    for id in &theirs {
        if let Ok(p) = v.objs.read_prefix(id, 40) {
            assert!(!v.keys().owns(id, &p));
        }
    }
}

#[test]
fn conflicts_are_detected_and_nothing_is_lost() {
    let (_d, dir, vid) = fresh("v3-conflict");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    v.mkdir(ROOT_INO, "base", 0o700).unwrap();
    v.commit().unwrap();
    let a = Vault::open(&dir, vid, &me, None).unwrap();
    let b = Vault::open(&dir, vid, &me, None).unwrap();
    a.mkdir(ROOT_INO, "from-a", 0o700).unwrap();
    b.mkdir(ROOT_INO, "from-b", 0o700).unwrap();
    a.commit().unwrap();
    assert_eq!(b.commit().unwrap_err().kind, Kind::Conflict);
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    assert!(v.resolve("from-a").is_ok() && v.resolve("from-b").is_err());
}

#[test]
fn revocation_refuses_reads_and_commits() {
    let (_d, dir, vid) = fresh("v3-revoke");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    v.mkdir(ROOT_INO, "x", 0o700).unwrap();
    assert!(!v.gate.revoke());
    assert_eq!(v.commit().unwrap_err().kind, Kind::Revoked);
    assert_eq!(v.stat(ROOT_INO).unwrap_err().kind, Kind::Revoked);
    // Nothing was published.
    assert!(!Vault::open(&dir, vid, &me, None).unwrap().exists());
}

#[test]
fn a_damaged_newer_root_falls_back_to_the_older() {
    let (_d, dir, vid) = fresh("v3-slots");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    v.mkdir(ROOT_INO, "one", 0o700).unwrap();
    v.commit().unwrap();
    v.mkdir(ROOT_INO, "two", 0o700).unwrap();
    assert_eq!(v.commit().unwrap(), 2);
    let k_loc = crypto::locator_key(&vid, me.seed());
    let slot = v.objs.path(&crypto::locator(&k_loc, "root/0"));
    let mut b = std::fs::read(&slot).unwrap();
    b[200] ^= 1;
    std::fs::write(&slot, &b).unwrap();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    assert_eq!(v.root().unwrap().generation, 1);
    assert!(v.resolve("one").is_ok() && v.resolve("two").is_err());
}

#[test]
fn deduplication_shares_identical_chunks_and_compression_shrinks() {
    let (_d, dir, vid) = fresh("v3-dedup");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, Some(small())).unwrap();
    let data = pattern(500_000, 9);
    for name in ["one", "two"] {
        let f = v.create(ROOT_INO, name, 0o600).unwrap();
        v.write(f, 0, &data).unwrap();
    }
    v.commit().unwrap();
    let m1 = v.inode_of(v.resolve("one").unwrap()).unwrap().map;
    let m2 = v.inode_of(v.resolve("two").unwrap()).unwrap().map;
    assert_eq!(m1, m2, "identical chunks are shared");
    // Text compresses: the chunk is smaller than the chunk bucket.
    let f = v.create(ROOT_INO, "text", 0o600).unwrap();
    v.write(f, 0, &b"all work and no play ".repeat(10_000)).unwrap();
    v.commit().unwrap();
    let c = &v.map_entries(&v.inode_of(f).unwrap().map).unwrap()[0].1;
    assert_eq!(c.z, 1);
    assert!(v.objs.read(&Id::parse(&c.o).unwrap()).unwrap().len() < 262_144);
    assert_eq!(&v.read(f, 0, 21).unwrap()[..], b"all work and no play ");
    // With deduplication off, a second copy gets its own chunks.
    v.set_settings(Settings { dedup: false, ..small() }).unwrap();
    let g = v.create(ROOT_INO, "three", 0o600).unwrap();
    v.write(g, 0, &data).unwrap();
    v.commit().unwrap();
    assert_ne!(v.inode_of(g).unwrap().map, m1);
}

#[test]
fn versions_are_kept_on_change() {
    let (_d, dir, vid) = fresh("v3-versions");
    let me = ident();
    let mut s = Settings::default();
    s.history.coalesce = 0;
    s.history.keep = 2;
    let v = Vault::open(&dir, vid, &me, Some(s)).unwrap();
    let f = v.create(ROOT_INO, "doc", 0o600).unwrap();
    for text in ["one", "two", "three", "four"] {
        v.truncate(f, 0).unwrap();
        v.write(f, 0, text.as_bytes()).unwrap();
        v.commit().unwrap();
    }
    let vs = v.entries(&keys::version_prefix(f)).unwrap();
    assert_eq!(vs.len(), 2, "latest two kept");
    let old: Version = serde_json::from_slice(&vs[0].1).unwrap();
    let i = Inode {
        k: NodeKind::File,
        mode: 0,
        mtime: 0,
        ctime: 0,
        size: old.size,
        parent: 0,
        name: String::new(),
        map: old.map,
    };
    assert_eq!(&v.read_inode(&i, 0, 10).unwrap()[..], b"two");
}

#[test]
fn rollback_and_files_larger_than_the_dirty_limit() {
    let (_d, dir, vid) = fresh("v3-large");
    let me = ident();
    let v = Vault::open(
        &dir,
        vid,
        &me,
        Some(Settings {
            compress: Compress::Off,
            ..Settings::default()
        }),
    )
    .unwrap();
    let f = v.create(ROOT_INO, "big", 0o600).unwrap();
    let block = pattern(1 << 20, 1);
    for i in 0..80u64 {
        v.write(f, i << 20, &block).unwrap();
    }
    v.commit().unwrap();
    assert_eq!(&v.read(f, 79 << 20, 16).unwrap()[..], &block[..16]);
    v.mkdir(ROOT_INO, "scratch", 0o700).unwrap();
    v.rollback().unwrap();
    assert!(v.resolve("scratch").is_err());
    assert_eq!(v.stat(f).unwrap().size, 80 << 20);
}

/// The leakage review's checks on what the storage host sees after
/// ordinary use (files, directories, history, snapshot, gc): every object
/// a bucket size (or the fixed key-record size), every mtime and shard
/// directory mtime the epoch, no plaintext and no names anywhere.
#[test]
fn storage_host_sees_only_padded_epoch_ciphertext() {
    let (_d, dir, vid) = fresh("v3-leak");
    let v = Vault::open(&dir, vid, &ident(), None).unwrap();
    let secret = b"SECRET-PLAINTEXT-7d2e";
    let docs = v.mkdir(ROOT_INO, "confidential-folder", 0o700).unwrap();
    for i in 0..5u8 {
        let f = v.create(docs, &format!("name-{i}.txt"), 0o600).unwrap();
        let mut body = secret.repeat(1000 * (i as usize + 1));
        body.push(i);
        v.write(f, 0, &body).unwrap();
        v.commit().unwrap();
    }
    crate::v3::ops::snapshot_create(&v, "snap-name", "").unwrap();
    let f = v.lookup(docs, "name-0.txt").unwrap().unwrap();
    v.write(f, 3, b"changed").unwrap();
    v.commit().unwrap();
    v.unlink(docs, "name-1.txt", false).unwrap();
    v.commit().unwrap();
    crate::v3::ops::gc(&v, false, 64, &std::sync::atomic::AtomicBool::new(false), &mut |_| {}).unwrap();

    let sizes: std::collections::HashSet<usize> = crypto::buckets(crypto::Padding::Balanced).into_iter().chain([KEY_RECORD]).collect();
    let mut seen = 0;
    let mut stack = vec![dir.join("objects")];
    while let Some(p) = stack.pop() {
        for e in std::fs::read_dir(&p).unwrap().flatten() {
            let m = e.metadata().unwrap();
            assert_eq!(m.modified().unwrap(), std::time::UNIX_EPOCH, "mtime of {}", e.path().display());
            if m.is_dir() {
                stack.push(e.path());
                continue;
            }
            seen += 1;
            assert!(sizes.contains(&(m.len() as usize)), "{} is {} bytes", e.path().display(), m.len());
            let b = std::fs::read(e.path()).unwrap();
            for needle in [&secret[..], b"confidential-folder", b"name-0", b"snap-name"] {
                assert!(!b.windows(needle.len()).any(|w| w == needle), "plaintext in {}", e.path().display());
            }
        }
    }
    assert!(seen > 10);
    // Outside objects/: only the marker, which holds the format and ID.
    let mut top: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .collect();
    top.sort();
    assert_eq!(top, [".vault", "objects"]);
}

/// O-09(a): the fallback itself is unchanged, but it is no longer silent.
#[test]
fn a_damaged_or_missing_root_slot_is_reported() {
    let (_d, dir, vid) = fresh("v3-slot-report");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    v.mkdir(ROOT_INO, "one", 0o700).unwrap();
    v.commit().unwrap();
    // After one commit the other slot has never existed: not damage.
    assert!(!Vault::open(&dir, vid, &me, None).unwrap().root_slot_damaged());
    v.mkdir(ROOT_INO, "two", 0o700).unwrap();
    v.commit().unwrap();
    v.mkdir(ROOT_INO, "three", 0o700).unwrap();
    assert_eq!(v.commit().unwrap(), 3);
    assert!(!v.root_slot_damaged());
    assert!(!Vault::open(&dir, vid, &me, None).unwrap().root_slot_damaged());
    let k_loc = crypto::locator_key(&vid, me.seed());
    let newer = v.objs.path(&crypto::locator(&k_loc, "root/1"));
    let good = std::fs::read(&newer).unwrap();
    let mut bad = good.clone();
    bad[200] ^= 1;
    std::fs::write(&newer, &bad).unwrap();
    let w = Vault::open(&dir, vid, &me, None).unwrap();
    assert_eq!(w.root().unwrap().generation, 2, "the choice of root is as before");
    assert!(w.root_slot_damaged());
    std::fs::remove_file(&newer).unwrap();
    let w = Vault::open(&dir, vid, &me, None).unwrap();
    assert_eq!(w.root().unwrap().generation, 2);
    assert!(w.root_slot_damaged(), "a slot that must exist is missing");
    // The older slot damaged instead: the newest commit is in use, and the
    // loss of the fallback is still worth saying.
    std::fs::write(&newer, &good).unwrap();
    let older = v.objs.path(&crypto::locator(&k_loc, "root/0"));
    let mut b = std::fs::read(&older).unwrap();
    b[200] ^= 1;
    std::fs::write(&older, &b).unwrap();
    let w = Vault::open(&dir, vid, &me, None).unwrap();
    assert_eq!(w.root().unwrap().generation, 3);
    assert!(w.root_slot_damaged());
    // The next commit rewrites the damaged slot.
    w.mkdir(ROOT_INO, "four", 0o700).unwrap();
    assert_eq!(w.commit().unwrap(), 4);
    assert!(!Vault::open(&dir, vid, &me, None).unwrap().root_slot_damaged());
}

/// O-09(e): a key record left with one copy (a first commit interrupted
/// between the two, or a copy lost later) gets its second copy back at
/// the next commit, byte for byte.
#[test]
fn a_missing_key_record_copy_is_written_again() {
    let (_d, dir, vid) = fresh("v3-keycopy");
    let me = ident();
    let k_loc = crypto::locator_key(&vid, me.seed());
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    let key = |i: u8| v.objs.path(&crypto::locator(&k_loc, &key_label(i)));
    v.mkdir(ROOT_INO, "one", 0o700).unwrap();
    v.commit().unwrap();
    assert_eq!(std::fs::read(key(0)).unwrap(), std::fs::read(key(1)).unwrap());
    // As an interrupted first commit leaves it: one copy, no root.
    std::fs::remove_file(key(1)).unwrap();
    for slot in 0..2 {
        let _ = std::fs::remove_file(v.objs.path(&crypto::locator(&k_loc, &root_label(slot))));
    }
    let w = Vault::open(&dir, vid, &me, None).unwrap();
    assert!(w.exists() && w.resolve("one").is_err(), "the key record alone: an empty vault");
    assert!(!key(1).exists(), "opening writes nothing");
    w.mkdir(ROOT_INO, "again", 0o700).unwrap();
    w.commit().unwrap();
    assert_eq!(std::fs::read(key(0)).unwrap(), std::fs::read(key(1)).unwrap());
    // Either copy alone opens the vault, and the other comes back.
    for lost in [0, 1] {
        std::fs::remove_file(key(lost)).unwrap();
        let w = Vault::open(&dir, vid, &me, None).unwrap();
        assert!(w.resolve("again").is_ok());
        w.mkdir(ROOT_INO, &format!("after-{lost}"), 0o700).unwrap();
        w.commit().unwrap();
        assert_eq!(std::fs::read(key(0)).unwrap(), std::fs::read(key(1)).unwrap());
    }
    // A commit that changes nothing else does not touch them.
    let w = Vault::open(&dir, vid, &me, None).unwrap();
    assert_eq!(w.commit().unwrap(), w.root().unwrap().generation);
}

/// O-09(f): beyond the depth the loop check can walk, a directory move
/// is refused; it used to be allowed unchecked, which could make a loop.
#[test]
fn rename_refuses_what_it_cannot_prove_loop_free() {
    let (_d, dir, vid) = fresh("v3-deep");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    let top = v.mkdir(ROOT_INO, "top", 0o700).unwrap();
    let mut deepest = top;
    let mut at_limit = top;
    for level in 1..MAX_DEPTH + 4 {
        deepest = v.mkdir(deepest, "d", 0o700).unwrap();
        if level == MAX_DEPTH - 1 {
            at_limit = deepest;
        }
    }
    // `top` into its own descendant, more than 4096 levels down.
    let e = v.rename(ROOT_INO, "top", deepest, "loop", false).unwrap_err();
    assert_eq!(e.kind, Kind::Invalid);
    assert!(e.msg.contains("4096 levels"), "{e}");
    assert_eq!(v.lookup(ROOT_INO, "top").unwrap(), Some(top), "nothing moved");
    // An unrelated directory is refused there too, and allowed at the limit.
    v.mkdir(ROOT_INO, "other", 0o700).unwrap();
    assert_eq!(v.rename(ROOT_INO, "other", deepest, "o", false).unwrap_err().kind, Kind::Invalid);
    v.rename(ROOT_INO, "other", at_limit, "o", false).unwrap();
    // Files cannot make a loop and still move anywhere.
    v.create(ROOT_INO, "f", 0o600).unwrap();
    v.rename(ROOT_INO, "f", deepest, "f", false).unwrap();
}

/// O-09(g): a symlink or FIFO planted where an object belongs is refused,
/// at once, instead of being followed or waited on.
#[cfg(unix)]
#[test]
fn planted_objects_are_refused() {
    let (d, dir, vid) = fresh("v3-planted");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    let f = v.create(ROOT_INO, "f", 0o600).unwrap();
    v.write(f, 0, b"content").unwrap();
    v.commit().unwrap();
    let chunk = v.map_entries(&v.inode_of(f).unwrap().map).unwrap()[0].1.clone();
    let path = v.objs.path(&parse_id(&chunk.o).unwrap());
    let moved = d.0.join("moved");
    std::fs::rename(&path, &moved).unwrap();
    let mut buf = SecretVec::with_capacity(v.settings().unwrap().chunk_data());
    std::os::unix::fs::symlink(&moved, &path).unwrap();
    let e = v.load_chunk(&chunk, &mut buf).unwrap_err();
    assert!(e.msg.contains("not a regular file"), "{e}");
    std::fs::remove_file(&path).unwrap();
    crate::testutil::fifo(&path);
    let e = v.load_chunk(&chunk, &mut buf).unwrap_err();
    assert!(e.msg.contains("not a regular file"), "{e}");
    assert!(v.objs.read_prefix(&parse_id(&chunk.o).unwrap(), 8).is_err());
    // A FIFO as a root slot: opening fails, it does not hang.
    let k_loc = crypto::locator_key(&vid, me.seed());
    let slot = v.objs.path(&crypto::locator(&k_loc, "root/1"));
    std::fs::remove_file(&slot).unwrap();
    crate::testutil::fifo(&slot);
    assert!(Vault::open(&dir, vid, &me, None).is_err());
}
