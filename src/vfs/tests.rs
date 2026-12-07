// SPDX-License-Identifier: GPL-3.0-or-later

use super::*;
use crate::crypto::kem::Identity;
use crate::pipeline::Pool;
use crate::rng::Entropy;
use crate::testutil::TempDir;
use std::sync::Arc;

struct V {
    _d: TempDir,
    root: std::path::PathBuf,
    suite: u16,
    seed: Vec<u8>,
}

impl V {
    fn new(tag: &str) -> V {
        let d = TempDir::new(tag);
        Store::init(&d.0, 0, Arc::new(Pool::new(2))).unwrap();
        let id = Identity::generate(&mut crate::rng::os());
        V {
            root: d.0.clone(),
            suite: id.suite_id(),
            seed: id.seed().to_vec(),
            _d: d,
        }
    }

    fn store(&self) -> Store {
        let id = Identity::from_suite_seed(self.suite, &self.seed).unwrap();
        Store::open_with(&self.root, id, Arc::new(Pool::new(2)), Entropy::Os)
    }

    /// A fresh filesystem over what is on disk now.
    fn fs(&self, writable: bool) -> Vfs {
        let s = self.store();
        let cat = s.catalogue().unwrap();
        Vfs::new(s, cat, 2, 2, writable).unwrap()
    }

    fn add(&self, n: &str, body: &[u8]) {
        let s = self.store();
        let mut cat = s.catalogue().unwrap();
        let name = VaultName::new(n).unwrap();
        s.add_reader(&mut cat, &mut &body[..], body.len() as u64, 0o644, Instant::now(), &name)
            .unwrap();
    }

    fn objects(&self) -> usize {
        walk(&self.root.join("objects"))
    }
}

fn walk(p: &std::path::Path) -> usize {
    std::fs::read_dir(p)
        .unwrap()
        .flatten()
        .map(|e| if e.path().is_dir() { walk(&e.path()) } else { 1 })
        .sum()
}

fn yes() -> bool {
    true
}

fn no() -> bool {
    false
}

/// Looks up a slash-separated path.
fn ino(v: &Vfs, path: &str) -> u64 {
    path.split('/')
        .fold(ROOT, |d, n| v.lookup(d, n).unwrap_or_else(|_| panic!("{path}")))
}

fn read_all(v: &mut Vfs, path: &str) -> Vec<u8> {
    let i = ino(v, path);
    let size = v.attr(i).unwrap().size;
    v.read(i, 0, size as u32 + 10).unwrap().to_vec()
}

fn pattern(n: usize, k: usize) -> Vec<u8> {
    (0..n).map(|i| (i * k % 251) as u8).collect()
}

#[test]
fn tree_shape_and_collisions() {
    let v = V::new("vfs-tree");
    for n in ["a", "a/b", "c/d/e", "c/f", "g"] {
        v.add(n, n.as_bytes());
    }
    let mut fs = v.fs(false);
    assert_eq!(fs.hidden, 1, "file a shadowed by folder a");
    let names: Vec<String> = fs.entries(ROOT).unwrap().into_iter().map(|e| e.1).collect();
    assert_eq!(names, [".", "..", "a", "c", "g"]);
    assert!(fs.attr(ino(&fs, "a")).unwrap().dir);
    assert_eq!(read_all(&mut fs, "c/d/e"), b"c/d/e");
    // The hidden file "a" survives emptying and removing the folder.
    let mut fs = v.fs(true);
    fs.unlink(ino(&fs, "a"), "b").unwrap();
    fs.rmdir(ROOT, "a").unwrap();
    assert_eq!(fs.create(ROOT, "a", 0o600).err(), Some(E::Exists));
    assert_eq!(fs.rename(ROOT, "g", ROOT, "a", false), Err(E::Exists));
    assert_eq!(v.store().catalogue().unwrap().current("a").map(|r| r.size), Some(1));
    assert_eq!(fs.lookup(ROOT, "zz"), Err(E::NotFound));
    assert!(fs.attr(0).is_err() && fs.attr(999).is_err());
}

#[test]
fn read_only_refuses_changes() {
    let v = V::new("vfs-ro");
    v.add("f", b"x");
    let mut fs = v.fs(false);
    let f = ino(&fs, "f");
    assert_eq!(fs.open(f, true, false), Err(E::ReadOnly));
    assert_eq!(fs.create(ROOT, "g", 0o644).err(), Some(E::ReadOnly));
    assert_eq!(fs.unlink(ROOT, "f"), Err(E::ReadOnly));
    assert_eq!(fs.attr(f).unwrap().mode, 0o644 & 0o555);
    let h = fs.open(f, false, false).unwrap();
    assert_eq!(fs.write(f, 0, b"y"), Err(E::ReadOnly));
    fs.release(h, &yes).unwrap();
}

#[test]
fn create_write_commit_and_reopen() {
    let v = V::new("vfs-create");
    let mut fs = v.fs(true);
    let d = fs.mkdir(ROOT, "docs").unwrap();
    let (f, h) = fs.create(d, "note.txt", 0o640).unwrap();
    assert_eq!(fs.create(d, "note.txt", 0o640).err(), Some(E::Exists));
    fs.write(f, 0, b"hello").unwrap();
    fs.write(f, 5, b", world").unwrap();
    assert_eq!(read_all(&mut fs, "docs/note.txt"), b"hello, world");
    fs.release(h, &yes).unwrap();
    // On disk: a normal record, as `vault add` would have written.
    let mut again = v.fs(true);
    assert_eq!(read_all(&mut again, "docs/note.txt"), b"hello, world");
    assert_eq!(again.attr(ino(&again, "docs/note.txt")).unwrap().mode, 0o640);
    assert_eq!(v.store().catalogue().unwrap().len(), 1);
    // Bad names never reach the store.
    assert_eq!(fs.create(ROOT, "..", 0o600).err(), Some(E::Invalid));
    assert_eq!(fs.create(ROOT, &"n".repeat(NAME_LIMIT + 1), 0o600).err(), Some(E::NameTooLong));
    assert_eq!(fs.write(f, FILE_LIMIT, b"x"), Err(E::TooBig));
}

#[test]
fn copy_on_write_across_objects_keeps_copies() {
    let v = V::new("vfs-cow");
    let cd = CHUNK_DATA as usize;
    let body = pattern(cd * 2 + 1234, 31);
    v.add("big", &body);
    {
        let s = v.store();
        let mut cat = s.catalogue().unwrap();
        s.copy_all(&mut cat, &[("big".into(), VaultName::new("copy").unwrap())], false, &mut |_, _| {})
            .unwrap();
    }
    let before = v.objects();
    let mut fs = v.fs(true);
    let f = ino(&fs, "big");
    let h = fs.open(f, true, false).unwrap();
    fs.write(f, cd as u64 - 2, b"XXXX").unwrap();
    let mut want = body.clone();
    want[cd - 2..cd + 2].copy_from_slice(b"XXXX");
    assert_eq!(fs.read(f, cd as u64 - 4, 8).unwrap().to_vec(), want[cd - 4..cd + 4]);
    fs.release(h, &yes).unwrap();
    let mut fs = v.fs(true);
    assert_eq!(read_all(&mut fs, "big"), want);
    assert_eq!(read_all(&mut fs, "copy"), body, "the copy shares the old objects");
    // The old objects are still the copy's: nothing reclaimed, three new.
    assert_eq!(v.objects(), before + 3);
    // Now nothing else uses the copy's objects: removing it reclaims them.
    fs.unlink(ROOT, "copy").unwrap();
    assert_eq!(v.objects(), before);
}

#[test]
fn truncate_then_extend_reads_zeros() {
    let v = V::new("vfs-trunc");
    v.add("f", b"abcdef");
    let mut fs = v.fs(true);
    let f = ino(&fs, "f");
    let h = fs.open(f, true, false).unwrap();
    fs.setattr(f, Some(2), None, None).unwrap();
    fs.write(f, 6, b"z").unwrap();
    assert_eq!(read_all(&mut fs, "f"), b"ab\0\0\0\0z");
    fs.release(h, &yes).unwrap();
    assert_eq!(read_all(&mut v.fs(false), "f"), b"ab\0\0\0\0z");
    // O_TRUNC, then a size-only extension.
    let mut fs = v.fs(true);
    let h = fs.open(f, true, true).unwrap();
    assert_eq!(fs.attr(f).unwrap().size, 0);
    fs.setattr(f, Some(3), None, None).unwrap();
    fs.release(h, &yes).unwrap();
    assert_eq!(read_all(&mut v.fs(false), "f"), b"\0\0\0");
}

#[test]
fn large_drafts_spill_encrypted_and_truncate() {
    let v = V::new("vfs-spill");
    let cd = CHUNK_DATA as usize;
    let body = pattern(cd * 3 + 10, 7);
    let mut fs = v.fs(true);
    let (f, h) = fs.create(ROOT, "big", 0o600).unwrap();
    for (k, piece) in body.chunks(1 << 20).enumerate() {
        fs.write(f, (k << 20) as u64, piece).unwrap();
    }
    assert!(fs.file(f).unwrap().draft.as_ref().unwrap().dirty.len() <= 2);
    assert!(!fs.file(f).unwrap().draft.as_ref().unwrap().staged.is_empty(), "spilled");
    assert_eq!(read_all(&mut fs, "big"), body, "reads a spilled draft");
    // Truncate into a spilled object, then extend: the tail reads as zero.
    fs.setattr(f, Some(100), None, None).unwrap();
    fs.setattr(f, Some(200), None, None).unwrap();
    let mut want = body[..100].to_vec();
    want.resize(200, 0);
    assert_eq!(read_all(&mut fs, "big"), want);
    fs.release(h, &yes).unwrap();
    assert_eq!(read_all(&mut v.fs(false), "big"), want);
}

#[test]
fn failed_commit_keeps_the_old_version() {
    let v = V::new("vfs-abort");
    v.add("f", b"old");
    let mut fs = v.fs(true);
    let f = ino(&fs, "f");
    let h = fs.open(f, true, false).unwrap();
    fs.write(f, 0, b"new!").unwrap();
    // The session ended before the commit: nothing is published.
    assert_eq!(fs.commit(f, &no), Err(E::Io));
    assert_eq!(fs.release(h, &no), Err(E::Io));
    drop(fs);
    assert_eq!(read_all(&mut v.fs(false), "f"), b"old");
}

/// A commit whose object write fails keeps the changed data, so the next
/// commit stores it. It used to drop the data first, and the retry then
/// published the file with the old (or zero) content in its place.
#[cfg(unix)]
#[test]
fn failed_object_write_keeps_the_changes() {
    use std::os::unix::fs::PermissionsExt;
    let v = V::new("vfs-enospc");
    v.add("f", b"old!");
    let mut fs = v.fs(true);
    let f = ino(&fs, "f");
    let h = fs.open(f, true, false).unwrap();
    fs.write(f, 0, b"new!").unwrap();
    // No object can be created: every shard directory is read-only.
    let shards = |mode: u32| {
        for d in std::fs::read_dir(v.root.join("objects")).unwrap() {
            let d = d.unwrap().path();
            std::fs::set_permissions(&d, std::fs::Permissions::from_mode(mode)).unwrap();
        }
    };
    shards(0o500);
    let failed = fs.commit(f, &yes);
    shards(0o700);
    if failed.is_ok() {
        return; // root ignores directory modes; nothing to test
    }
    fs.commit(f, &yes).unwrap();
    fs.release(h, &yes).unwrap();
    drop(fs);
    assert_eq!(read_all(&mut v.fs(false), "f"), b"new!");
}

#[test]
fn uncommitted_drafts_are_removed_at_the_end() {
    let v = V::new("vfs-discard");
    v.add("f", b"old");
    let before = v.objects();
    let mut fs = v.fs(true);
    let f = ino(&fs, "f");
    let h = fs.open(f, true, false).unwrap();
    let body = pattern(CHUNK_DATA as usize * 3, 3);
    for (k, piece) in body.chunks(1 << 20).enumerate() {
        fs.write(f, (k << 20) as u64, piece).unwrap();
    }
    assert!(v.objects() > before, "spilled to the store");
    // Saving fails (here: the session ended), as on a full disk.
    assert_eq!(fs.release(h, &no), Err(E::Io));
    fs.discard_all();
    assert_eq!(v.objects(), before, "only the draft's own objects were removed");
    drop(fs);
    assert_eq!(read_all(&mut v.fs(false), "f"), b"old");
}

#[test]
fn unlink_while_open_and_reclaim() {
    let v = V::new("vfs-unlink");
    let before = v.objects();
    v.add("f", b"content");
    let mut fs = v.fs(true);
    let f = ino(&fs, "f");
    let h = fs.open(f, false, false).unwrap();
    fs.unlink(ROOT, "f").unwrap();
    assert_eq!(fs.lookup(ROOT, "f"), Err(E::NotFound));
    assert_eq!(fs.read(f, 0, 100).unwrap().to_vec(), b"content", "still readable while open");
    assert_eq!(v.objects(), before + 1);
    fs.release(h, &yes).unwrap();
    assert_eq!(v.objects(), before, "reclaimed at the last close");
    assert!(v.store().catalogue().unwrap().is_empty());
}

#[test]
fn rename_replaces_atomically_and_moves_folders() {
    let v = V::new("vfs-rename");
    v.add("a", b"A");
    v.add("b", b"B");
    v.add("dir/x", b"X");
    v.add("dir/sub/y", b"Y");
    let before = v.objects();
    let mut fs = v.fs(true);
    assert_eq!(fs.rename(ROOT, "a", ROOT, "b", true), Err(E::Exists));
    fs.rename(ROOT, "a", ROOT, "b", false).unwrap();
    assert_eq!(read_all(&mut fs, "b"), b"A");
    assert_eq!(v.objects(), before - 1, "the replaced file's objects are reclaimed");
    let dir = ino(&fs, "dir");
    assert_eq!(fs.rename(ROOT, "dir", dir, "inside", false), Err(E::Invalid));
    let other = fs.mkdir(ROOT, "other").unwrap();
    fs.rename(ROOT, "dir", other, "moved", false).unwrap();
    assert_eq!(fs.rmdir(ROOT, "other"), Err(E::NotEmpty));
    let mut names: Vec<String> = v.store().catalogue().unwrap().names().map(str::to_string).collect();
    names.sort();
    assert_eq!(names, ["b", "other/moved/sub/y", "other/moved/x"]);
    let mut again = v.fs(false);
    assert_eq!(read_all(&mut again, "other/moved/sub/y"), b"Y");
    // Empty folders last for the session only.
    fs.mkdir(ROOT, "empty").unwrap();
    fs.rmdir(ROOT, "empty").unwrap();
    assert_eq!(fs.rmdir(ROOT, "empty"), Err(E::NotFound));
}

#[test]
fn metadata_changes_share_objects() {
    let v = V::new("vfs-meta");
    v.add("f", b"data");
    let before = v.objects();
    let mut fs = v.fs(true);
    let f = ino(&fs, "f");
    let t = std::time::UNIX_EPOCH + std::time::Duration::from_secs(1_700_000_000);
    fs.setattr(f, None, Some(0o600), Some(t)).unwrap();
    assert_eq!(v.objects(), before, "no data rewritten");
    let mut again = v.fs(true);
    let a = again.attr(ino(&again, "f")).unwrap();
    assert_eq!((a.mode, a.mtime), (0o600, t));
    assert_eq!(read_all(&mut again, "f"), b"data");
    assert_eq!(v.store().catalogue().unwrap().len(), 1);
}

/// Runs `plan` to completion on one thread, as the adapter does, counting
/// the decryptions it had to run itself.
fn planned(v: &mut Vfs, ino: u64, off: u64, size: u32, fetched: &mut usize) -> (Vec<u8>, Option<Fetch>) {
    loop {
        match v.plan(ino, off, size).unwrap() {
            Plan::Ready(d, ahead) => return (d.to_vec(), ahead),
            Plan::Wait => panic!("nothing else is in flight"),
            Plan::Fetch(mut f) => {
                *fetched += 1;
                let s = v.store();
                f.run(&s).unwrap();
                v.finish(f, true);
            }
        }
    }
}

#[test]
fn plan_fetches_once_reads_ahead_and_coalesces() {
    let t = V::new("vfs-plan");
    let n = 2 * CHUNK_DATA as usize + 100;
    let body = pattern(n, 7);
    t.add("big", &body);
    let mut v = t.fs(false);
    let i = ino(&v, "big");
    let mut fetched = 0;
    // First read: object 0 fetched outside the lock; sequential from 0, so
    // object 1 is asked for ahead.
    let (d, ahead) = planned(&mut v, i, 0, 4096, &mut fetched);
    assert_eq!((d.as_slice(), fetched), (&body[..4096], 1));
    let mut ahead = ahead.expect("read-ahead of object 1");
    // A reader of object 1 meanwhile waits for that decryption, not its own.
    let one = CHUNK_DATA;
    assert!(matches!(v.plan(i, one, 10).unwrap(), Plan::Wait));
    let s = v.store();
    ahead.run(&s).unwrap();
    v.finish(ahead, true);
    let (d, _) = planned(&mut v, i, one, 10, &mut fetched);
    assert_eq!((d.as_slice(), fetched), (&body[one as usize..one as usize + 10], 1));
    // A read across the object boundary is served whole.
    let (d, _) = planned(&mut v, i, one - 5, 10, &mut fetched);
    assert_eq!(d.as_slice(), &body[one as usize - 5..one as usize + 5]);
    // Random access does not read ahead.
    let mut v = t.fs(false);
    let (_, ahead) = planned(&mut v, i, 100, 10, &mut fetched);
    assert!(ahead.is_none());
}

#[test]
fn fetch_after_clear_is_dropped() {
    let t = V::new("vfs-plan-clear");
    t.add("f", &pattern(1000, 3));
    let mut v = t.fs(false);
    let i = ino(&v, "f");
    let Plan::Fetch(mut f) = v.plan(i, 0, 10).unwrap() else {
        panic!("expected a fetch")
    };
    let s = v.store();
    f.run(&s).unwrap();
    v.clear();
    v.finish(f, true);
    // Still not cached: the next plan fetches again.
    assert!(matches!(v.plan(i, 0, 10).unwrap(), Plan::Fetch(_)));
}

/// O-09(i): a copy shares its objects with the original. Removing the
/// copy while the original is deleted but still open must not take the
/// objects from under the open handle; they go at its last close.
#[test]
fn reclaim_spares_objects_an_open_unlinked_file_still_reads() {
    let v = V::new("vfs-shared-orphan");
    let before = v.objects();
    let body = pattern(CHUNK_DATA as usize + 999, 7);
    v.add("f", &body);
    {
        let s = v.store();
        let mut cat = s.catalogue().unwrap();
        s.copy_all(&mut cat, &[("f".into(), VaultName::new("copy").unwrap())], false, &mut |_, _| {})
            .unwrap();
    }
    assert_eq!(v.objects(), before + 2);
    let mut fs = v.fs(true);
    let f = ino(&fs, "f");
    let h = fs.open(f, false, false).unwrap();
    fs.unlink(ROOT, "f").unwrap();
    fs.unlink(ROOT, "copy").unwrap();
    assert_eq!(v.objects(), before + 2, "the open file still needs them");
    assert_eq!(fs.read(f, 0, body.len() as u32 + 10).unwrap().to_vec(), body);
    fs.release(h, &yes).unwrap();
    assert_eq!(v.objects(), before, "reclaimed at the last close");
    assert!(v.store().catalogue().unwrap().is_empty());
}
