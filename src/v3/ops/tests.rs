// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::v3::vault::tests::{fresh, ident};
use crate::v3::vault::{Settings, Vault};

fn put(v: &Vault, path: &str, data: &[u8]) -> u64 {
    let (dir, name) = split(path);
    let parent = v.mkdir_all(&dir).unwrap();
    let ino = match v.lookup(parent, &name).unwrap() {
        Some(i) => {
            v.truncate(i, 0).unwrap();
            i
        }
        None => v.create(parent, &name, 0o600).unwrap(),
    };
    v.write(ino, 0, data).unwrap();
    ino
}

fn random(n: usize) -> Vec<u8> {
    let mut b = vec![0u8; n];
    crate::rng::os().fill(&mut b);
    b
}

fn text(v: &Vault, path: &str) -> String {
    let ino = v.resolve(path).unwrap();
    String::from_utf8(v.read(ino, 0, 1 << 20).unwrap().to_vec()).unwrap()
}

#[test]
fn snapshots_diff_and_restore() {
    let (_d, dir, vid) = fresh("v3-snap");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    put(&v, "docs/a", b"alpha");
    put(&v, "docs/b", b"beta");
    snapshot_create(&v, "first", "").unwrap();
    assert_eq!(snapshot_create(&v, "first", "").unwrap_err().kind, Kind::Exists);
    put(&v, "docs/a", b"changed");
    let p = v.resolve("docs").unwrap();
    v.unlink(p, "b", true).unwrap();
    put(&v, "docs/c", b"new");
    v.commit().unwrap();
    let (_, first) = snapshot(&v, "first").unwrap();
    let d = diff(&v, Some(&first), None).unwrap();
    assert_eq!(
        d,
        vec![
            (Change::Modified, "/docs/a".into()),
            (Change::Removed, "/docs/b".into()),
            (Change::Added, "/docs/c".into())
        ]
    );
    // Restore one file as a copy elsewhere, then everything in place.
    snapshot_restore(&v, "first", "docs/b", Some("old")).unwrap();
    assert_eq!(text(&v, "old/b"), "beta");
    snapshot_restore(&v, "first", "", None).unwrap();
    assert_eq!(text(&v, "docs/a"), "alpha");
    assert_eq!(text(&v, "docs/b"), "beta");
    assert_eq!(text(&v, "docs/c"), "new", "files not in the snapshot stay");
    // A protective snapshot was taken each time; the changed file is in the bin.
    let names: Vec<String> = snapshots(&v).unwrap().into_iter().map(|s| s.1.name).collect();
    assert_eq!(names.len(), 3);
    assert!(names[1].starts_with("before-restore-"));
    assert!(trash(&v).unwrap().iter().any(|t| t.1.path == "/docs/a"));
    let s = snapshot_delete(&v, "first").unwrap();
    assert_eq!(s.name, "first");
    assert!(snapshot(&v, "first").is_err());
}

#[test]
fn history_restore_copy_pin_and_remove() {
    let (_d, dir, vid) = fresh("v3-hist");
    let me = ident();
    let mut s = Settings::default();
    s.history.coalesce = 0;
    let v = Vault::open(&dir, vid, &me, Some(s)).unwrap();
    let f = put(&v, "notes", b"v1");
    v.commit().unwrap();
    put(&v, "notes", b"v2");
    v.commit().unwrap();
    put(&v, "notes", b"v3");
    v.commit().unwrap();
    let vs = versions(&v, f).unwrap();
    assert_eq!(vs.len(), 2);
    let (n1, n2) = (vs[0].0, vs[1].0);
    version_restore(&v, f, n1, Some("notes-v1")).unwrap();
    assert_eq!(text(&v, "notes-v1"), "v1");
    version_restore(&v, f, n1, None).unwrap();
    assert_eq!(text(&v, "notes"), "v1");
    let vs = versions(&v, f).unwrap();
    assert_eq!(vs.last().unwrap().1.why, "before restore");
    let cur = vs.last().unwrap().0;
    assert_eq!(
        String::from_utf8(v.read_inode(&as_inode(&vs.last().unwrap().1), 0, 10).unwrap().to_vec()).unwrap(),
        "v3"
    );
    version_pin(&v, f, n2, true, Some("keep")).unwrap();
    version_remove(&v, f, cur).unwrap();
    let vs = versions(&v, f).unwrap();
    assert!(vs.iter().any(|x| x.0 == n2 && x.1.pinned && x.1.label == "keep"));
    assert!(!vs.iter().any(|x| x.0 == cur));
}

#[test]
fn recycle_bin_restore_and_remove() {
    let (_d, dir, vid) = fresh("v3-bin");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    put(&v, "a/x", b"xx");
    put(&v, "a/y", b"yy");
    let a = v.resolve("a").unwrap();
    assert!(v.unlink(a, "x", false).unwrap());
    assert!(v.unlink(a, "y", false).unwrap());
    v.commit().unwrap();
    assert_eq!(v.root().unwrap().stats.files, 0);
    let items = trash(&v).unwrap();
    assert_eq!(items.len(), 2);
    assert_eq!(items[0].2, 2, "size shown");
    assert_eq!(trash_restore(&v, items[0].0, None).unwrap(), "/a/x");
    assert_eq!(text(&v, "a/x"), "xx");
    trash_restore(&v, items[1].0, Some("elsewhere/y2")).unwrap();
    assert_eq!(text(&v, "elsewhere/y2"), "yy");
    v.unlink(a, "x", false).unwrap();
    v.commit().unwrap();
    let left = trash(&v).unwrap();
    assert_eq!(trash_remove(&v, &[left[0].0]).unwrap(), 1);
    assert!(trash(&v).unwrap().is_empty());
}

#[test]
fn gc_removes_only_this_identitys_unreferenced_objects() {
    let (_d, dir, vid) = fresh("v3-gc");
    let (me, other) = (ident(), ident());
    let o = Vault::open(&dir, vid, &other, None).unwrap();
    put(&o, "theirs", &vec![5u8; 100_000]);
    o.commit().unwrap();
    let mut s = Settings::default();
    s.history.keep = 0;
    s.trash.enabled = false;
    let v = Vault::open(&dir, vid, &me, Some(s)).unwrap();
    put(&v, "keep", &vec![1u8; 300_000]);
    put(&v, "drop", &random(320_000));
    v.commit().unwrap();
    snapshot_create(&v, "snap", "").unwrap();
    v.unlink(1, "keep", true).unwrap();
    v.unlink(1, "drop", true).unwrap();
    v.commit().unwrap();
    let cancel = AtomicBool::new(false);
    let r = gc(&v, false, 4, &cancel, &mut |_| {}).unwrap();
    // Only pages of superseded generations go; the snapshot holds the data.
    assert_eq!(r.removed.objects, r.removed.bytes / 4096, "{r:?}");
    let (_, snap) = snapshot(&v, "snap").unwrap();
    let held = files(&v, snap.tree.as_deref()).unwrap();
    for (_, i) in held.values() {
        assert_eq!(v.read_inode(i, 0, 1 << 20).unwrap().len() as u64, i.size);
    }
    snapshot_delete(&v, "snap").unwrap();
    let before = v.objs.list().unwrap().len();
    let dry = gc(&v, true, 4, &cancel, &mut |_| {}).unwrap();
    assert!(dry.removed.objects > 0);
    assert_eq!(v.objs.list().unwrap().len(), before, "a dry run removes nothing");
    let r = gc(&v, false, 4, &cancel, &mut |_| {}).unwrap();
    assert!(r.removed.objects >= dry.removed.objects && r.other > 0, "{r:?}");
    // The other identity and the filler are intact.
    let o = Vault::open(&dir, vid, &other, None).unwrap();
    assert_eq!(text(&o, "theirs").len(), 100_000);
    let st = storage(&v).unwrap();
    assert_eq!(st.unreferenced.objects, 0);
    assert!(st.other.objects > 0);
}

#[test]
fn scrub_finds_damage_and_names_files() {
    let (_d, dir, vid) = fresh("v3-scrub");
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
    let f = put(&v, "one", &random(640_000));
    put(&v, "two", b"fine");
    v.commit().unwrap();
    let cancel = AtomicBool::new(false);
    let ok = scrub(&v, false, None, 0, None, &cancel, &mut |_| {}).unwrap();
    assert!(ok.problems.is_empty() && ok.chunks == 4, "{ok:?}");
    let entries = v.map_entries(&v.inode_of(f).unwrap().map).unwrap();
    let bad = v.objs.path(&Id::parse(&entries[1].1.o).unwrap());
    let mut b = std::fs::read(&bad).unwrap();
    b[1000] ^= 1;
    std::fs::write(&bad, &b).unwrap();
    std::fs::remove_file(v.objs.path(&Id::parse(&entries[2].1.o).unwrap())).unwrap();
    let r = scrub(&v, false, None, 0, None, &cancel, &mut |_| {}).unwrap();
    let classes: Vec<Damage> = r.problems.iter().map(|p| p.class).collect();
    assert_eq!(classes, vec![Damage::Corrupt, Damage::Missing], "{r:?}");
    assert_eq!(r.problems[0].paths, vec!["/one".to_string()]);
    let m = scrub(&v, true, None, 0, None, &cancel, &mut |_| {}).unwrap();
    assert!(m.problems.is_empty() && m.pages > 0);
    let part = scrub(&v, false, None, 0, Some(1), &cancel, &mut |_| {}).unwrap();
    assert!(part.cursor.is_some());
}

#[test]
fn sink_adds_replaces_and_rolls_back() {
    use crate::store::{Sink, VaultName};
    let (_d, dir, vid) = fresh("v3-sink");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    let t = crate::util::Instant {
        secs: 1_600_000_000,
        nanos: 5,
    };
    let name = VaultName::new("a/b/c.txt").unwrap();
    let mut sink = VaultSink(&v);
    assert!(!sink.add_reader(&mut &b"first"[..], 5, 0o640, t, &name).unwrap().replaced);
    assert_eq!(text(&v, "a/b/c.txt"), "first");
    let a = v.stat(v.resolve("a/b/c.txt").unwrap()).unwrap();
    assert_eq!((a.mode, a.mtime), (0o640, 1_600_000_000_000_000_005));
    assert!(sink.add_reader(&mut &b"second"[..], 6, 0o600, t, &name).unwrap().replaced);
    assert_eq!(text(&v, "a/b/c.txt"), "second");
    // A short source stores nothing and leaves the last commit intact.
    let other = VaultName::new("a/d.txt").unwrap();
    let e = sink.add_reader(&mut &b"abc"[..], 10, 0o600, t, &other).unwrap_err();
    assert_eq!(e.kind, Kind::SourceShort);
    assert!(v.resolve("a/d.txt").is_err());
    let e = sink.add_reader(&mut &b"abc"[..], 10, 0o600, t, &name).unwrap_err();
    assert_eq!(e.kind, Kind::SourceShort);
    assert_eq!(text(&v, "a/b/c.txt"), "second");
    // Committed: a fresh view sees it.
    let w = Vault::open(&dir, vid, &me, None).unwrap();
    assert_eq!(text(&w, "a/b/c.txt"), "second");
    // A directory is not overwritten.
    let e = sink
        .add_reader(&mut &b"x"[..], 1, 0o600, t, &VaultName::new("a/b").unwrap())
        .unwrap_err();
    assert_eq!(e.kind, Kind::IsDir);
}

fn copy_dir(from: &std::path::Path, to: &std::path::Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap().flatten() {
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &to.join(e.file_name()));
        } else {
            std::fs::copy(e.path(), to.join(e.file_name())).unwrap();
        }
    }
}

fn root_slot(v: &Vault, vid: &[u8; 16], me: &crate::crypto::kem::Identity, slot: u64) -> std::path::PathBuf {
    let k_loc = crate::v3::crypto::locator_key(vid, me.seed());
    v.objs.path(&crate::v3::crypto::locator(&k_loc, &format!("root/{slot}")))
}

fn flip(p: &std::path::Path) {
    let mut b = std::fs::read(p).unwrap();
    b[200] ^= 1;
    std::fs::write(p, &b).unwrap();
}

fn no_history() -> Settings {
    let mut s = Settings::default();
    s.history.keep = 0;
    s.trash.enabled = false;
    s
}

/// O-09(a): with the newer root slot damaged the vault runs one commit
/// back, and that commit's data looks unreferenced. The scrub says so and
/// collection refuses, so `vault recover` still has it to rebuild from.
#[test]
fn a_damaged_root_slot_is_reported_and_stops_collection() {
    let (_d, dir, vid) = fresh("v3-gc-slot");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, Some(no_history())).unwrap();
    put(&v, "old", &random(300_000));
    v.commit().unwrap();
    put(&v, "new", &random(300_000));
    assert_eq!(v.commit().unwrap(), 2);
    let cancel = AtomicBool::new(false);
    assert!(scrub(&v, false, None, 0, None, &cancel, &mut |_| {}).unwrap().problems.is_empty());
    flip(&root_slot(&v, &vid, &me, 0));
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    assert!(v.resolve("old").is_ok() && v.resolve("new").is_err(), "one commit back, as before");
    let rep = scrub(&v, false, None, 0, None, &cancel, &mut |_| {}).unwrap();
    assert_eq!(rep.problems.len(), 1, "{rep:?}");
    assert!(rep.problems[0].what.contains("root slot") && rep.problems[0].what.contains("vault recover"));
    let before = v.objs.list().unwrap();
    for dry in [true, false] {
        let e = gc(&v, dry, 4, &cancel, &mut |_| {}).unwrap_err();
        assert_eq!(e.kind, Kind::Corrupt);
        assert!(e.msg.contains("vault recover") && e.msg.contains("nothing was removed"), "{e}");
    }
    assert_eq!(v.objs.list().unwrap(), before);
    // What collection would have deleted is what Lifeboat needs: the lost
    // commit is still whole.
    let s = crate::v3::lifeboat::scan(&dir, vid, &me, &mut |_| {}).unwrap();
    assert_eq!(s.intact, Some(1));
    assert_eq!(s.chunks, 2, "both files' chunks are still there");
    // Once the vault is changed again the slot is rewritten and
    // collection works.
    put(&v, "newer", b"x");
    v.commit().unwrap();
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    assert!(scrub(&v, false, None, 0, None, &cancel, &mut |_| {}).unwrap().problems.is_empty());
    assert!(gc(&v, false, 4, &cancel, &mut |_| {}).unwrap().removed.objects > 0);
}

/// O-09(b): while collection deletes, and after, the fallback root slot
/// names only pages that still exist.
#[test]
fn gc_never_leaves_the_fallback_root_naming_deleted_pages() {
    let (d, dir, vid) = fresh("v3-gc-fallback");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, Some(no_history())).unwrap();
    put(&v, "a", &random(300_000));
    v.commit().unwrap();
    put(&v, "a", &random(300_000));
    put(&v, "b", b"bee");
    v.commit().unwrap();
    // The vault as a crash would leave it once the sweep has deleted.
    let mid = d.0.join("mid");
    let cancel = AtomicBool::new(false);
    let mut swept = 0;
    let r = gc(&v, false, usize::MAX, &cancel, &mut |_| {
        swept += 1;
        copy_dir(&dir, &mid);
    })
    .unwrap();
    assert_eq!(swept, 1);
    assert!(r.removed.objects > 0);
    drop(v);
    for at in [&mid, &dir] {
        let w = Vault::open(at, vid, &me, None).unwrap();
        let newer = w.root().unwrap().generation;
        flip(&root_slot(&w, &vid, &me, newer % 2));
        let w = Vault::open(at, vid, &me, None).unwrap();
        assert_eq!(w.root().unwrap().generation, newer - 1, "the fallback slot");
        let rep = scrub(&w, false, None, 0, None, &cancel, &mut |_| {}).unwrap();
        assert_eq!(rep.problems.len(), 1, "only the damaged slot itself: {rep:?}");
        assert_eq!(text(&w, "b"), "bee");
        assert_eq!(w.read(w.resolve("a").unwrap(), 0, 1 << 20).unwrap().len(), 300_000);
    }
}

/// O-09(c): a deleted snapshot's data goes at the next collection even
/// though a later snapshot's tree still lists it.
#[test]
fn a_deleted_snapshot_is_reclaimed_despite_later_snapshots() {
    let (_d, dir, vid) = fresh("v3-snap-gc");
    let me = ident();
    let v = Vault::open(&dir, vid, &me, Some(no_history())).unwrap();
    let a = put(&v, "a", &random(300_000));
    v.commit().unwrap();
    let chunk = v.map_entries(&v.inode_of(a).unwrap().map).unwrap()[0].1.clone();
    let chunk = v.objs.path(&Id::parse(&chunk.o).unwrap());
    snapshot_create(&v, "first", "").unwrap();
    v.unlink(1, "a", true).unwrap();
    put(&v, "b", &random(300_000));
    snapshot_create(&v, "second", "").unwrap();
    snapshot_create(&v, "third", "").unwrap();
    let cancel = AtomicBool::new(false);
    gc(&v, false, 64, &cancel, &mut |_| {}).unwrap();
    assert!(chunk.exists(), "held by the first snapshot");
    snapshot_delete(&v, "first").unwrap();
    let r = gc(&v, false, 64, &cancel, &mut |_| {}).unwrap();
    assert!(r.removed.bytes >= 300_000, "{r:?}");
    assert!(!chunk.exists(), "the deleted snapshot's data is reclaimed");
    // The later snapshots and the live tree are whole.
    let v = Vault::open(&dir, vid, &me, None).unwrap();
    let rep = scrub(&v, false, None, 0, None, &cancel, &mut |_| {}).unwrap();
    assert!(rep.problems.is_empty(), "{rep:?}");
    for name in ["second", "third"] {
        let (_, s) = snapshot(&v, name).unwrap();
        let held = files(&v, s.tree.as_deref()).unwrap();
        assert_eq!(held.keys().collect::<Vec<_>>(), ["/b"]);
        for (_, i) in held.values() {
            assert_eq!(v.read_inode(i, 0, 1 << 20).unwrap().len() as u64, i.size);
        }
    }
    assert_eq!(storage(&v).unwrap().unreferenced.objects, 0);
    snapshot_restore(&v, "second", "", Some("back")).unwrap();
    assert_eq!(v.stat(v.resolve("back/b").unwrap()).unwrap().size, 300_000);
}
