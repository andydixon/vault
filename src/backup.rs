// SPDX-License-Identifier: GPL-3.0-or-later

//! Backups of a vault directory (VAULT 2 or 3) into a content-addressed
//! store (docs/BACKUP_FORMAT.md):
//!
//! ```text
//! DEST/.vault-backup              "VAULT BACKUP 1\n"
//! DEST/blobs/ab/<sha256 hex>      each distinct file once, as stored
//! DEST/generations/<n>.json       one manifest per backup, written last
//! DEST/verified                   generations verified, one per line
//! DEST/.lock                      held exclusively by create and prune
//! ```
//!
//! Everything copied is already ciphertext (or filler), so a backup needs
//! no key and adds nothing readable. *Opaque* backups copy the whole
//! vault; *identity* backups copy only the objects one identity's state
//! references (chosen by the caller), which reveals that subset to whoever
//! holds the backup (docs/INFORMATION_LEAKAGE.md). Incremental by
//! content: a blob already present is not copied again; an interrupted
//! backup leaves only blobs, reused by the next run, because a manifest is
//! written only after every blob it names is durable. `create` and
//! `prune` hold the destination's lock, so two backups cannot choose the
//! same generation and a prune cannot remove blobs a running backup is
//! about to name; a manifest is published without replacing, so even
//! without a working lock an existing generation is never overwritten.

use crate::error::{Error, Kind, Result};
use crate::platform::fs as pfs;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub const MARKER: &str = ".vault-backup";
pub const MARKER_CONTENT: &[u8] = b"VAULT BACKUP 1\n";
pub const LOCK_NAME: &str = ".lock";
const MAX_MANIFEST: u64 = 1 << 30;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Entry {
    pub path: String,
    pub size: u64,
    pub sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Manifest {
    pub v: u32,
    pub generation: u64,
    /// "opaque" or "identity".
    pub mode: String,
    pub created: i64,
    /// The source vault's marker, as text (format and vault ID).
    pub source: String,
    pub entries: Vec<Entry>,
}

impl Manifest {
    pub fn bytes(&self) -> u64 {
        self.entries.iter().map(|e| e.size).sum()
    }
}

#[derive(Debug, Default, Serialize)]
pub struct Report {
    pub generation: u64,
    pub files: u64,
    pub bytes: u64,
    pub new_blobs: u64,
    pub new_bytes: u64,
    pub dry_run: bool,
}

fn err(kind: Kind, msg: impl Into<String>) -> Error {
    Error::new(msg).with_kind(kind)
}

fn hash_file(p: &Path) -> Result<(String, u64)> {
    let mut f = std::fs::File::open(p).map_err(|e| Error::io("open", p, &e))?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let k = f.read(&mut buf).map_err(|e| Error::io("read", p, &e))?;
        if k == 0 {
            break;
        }
        h.update(&buf[..k]);
        n += k as u64;
    }
    Ok((crate::store::hex(&h.finalize()), n))
}

fn blob(dest: &Path, sha: &str) -> PathBuf {
    dest.join("blobs").join(&sha[..2]).join(sha)
}

/// Every regular file of a vault directory, relative, with `/`
/// separators; the lock file and temporary files are left out.
pub fn vault_files(src: &Path) -> Result<Vec<String>> {
    let mut out = Vec::new();
    let mut todo = vec![PathBuf::new()];
    while let Some(rel) = todo.pop() {
        let dir = src.join(&rel);
        for e in std::fs::read_dir(&dir).map_err(|e| Error::io("read", &dir, &e))? {
            let e = e.map_err(|e| Error::io("read", &dir, &e))?;
            let name = e.file_name().to_string_lossy().into_owned();
            let t = e.file_type().map_err(|e| Error::io("stat", &e_path(&dir, &name), &e))?;
            let r = rel.join(&name);
            if t.is_dir() {
                todo.push(r);
            } else if t.is_file() && name != ".lock" && !name.starts_with(".pending-") && !name.starts_with(".vault-get-") {
                out.push(r.to_string_lossy().replace('\\', "/"));
            }
        }
    }
    out.sort();
    Ok(out)
}

fn e_path(d: &Path, n: &str) -> PathBuf {
    d.join(n)
}

fn open_dest(dest: &Path, create: bool) -> Result<()> {
    let m = dest.join(MARKER);
    match std::fs::read(&m) {
        Ok(b) if b == MARKER_CONTENT => return Ok(()),
        Ok(_) => {
            return Err(err(
                Kind::Invalid,
                format!("{} is not a vault backup this version knows", dest.display()),
            ));
        }
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => return Err(Error::io("read", &m, &e)),
        Err(_) => {}
    }
    if !create {
        return Err(err(Kind::NotFound, format!("{} is not a vault backup", dest.display())));
    }
    if dest.exists() && std::fs::read_dir(dest).map_err(|e| Error::io("read", dest, &e))?.next().is_some() {
        return Err(err(Kind::Exists, format!("{} is not empty and not a vault backup", dest.display())));
    }
    for d in ["blobs", "generations"] {
        let p = dest.join(d);
        pfs::create_private_dir_all(&p).map_err(|e| Error::io("mkdir", &p, &e))?;
    }
    let mut f = pfs::create_new_private(&m).map_err(|e| Error::io("open", &m, &e))?;
    f.write_all(MARKER_CONTENT)
        .and_then(|_| f.sync_all())
        .map_err(|e| Error::io("write", &m, &e))?;
    pfs::sync_dir(dest).map_err(|e| Error::io("sync", dest, &e))
}

/// The destination's exclusive lock (the vault lock's mechanism), waiting
/// for another writer to finish. Dropping it releases it.
fn lock_dest(dest: &Path) -> Result<crate::platform::lock::Lock> {
    let p = dest.join(LOCK_NAME);
    let mut waiting = || eprintln!("waiting for another backup process to finish");
    crate::platform::lock::acquire(&p, true, &mut waiting).map_err(|e| Error::io("lock", &p, &e))
}

/// Writes `bytes` (or a file's content) to `dst` via a temporary file,
/// replacing `dst` if it exists.
fn write_durably(dir: &Path, dst: &Path, src: &mut dyn Read) -> Result<String> {
    write_file(dir, dst, src, true)
}

/// As [`write_durably`]; with `replace` false an existing `dst` is an
/// error and is left as it was.
fn write_file(dir: &Path, dst: &Path, src: &mut dyn Read, replace: bool) -> Result<String> {
    let (mut f, tmp) = pfs::create_temp(dir, ".tmp-").map_err(|e| Error::io("open", dir, &e))?;
    let r = (|| -> Result<String> {
        let mut h = Sha256::new();
        let mut buf = vec![0u8; 1 << 20];
        loop {
            let k = src.read(&mut buf).map_err(|e| Error::io("read", dst, &e))?;
            if k == 0 {
                break;
            }
            h.update(&buf[..k]);
            f.write_all(&buf[..k]).map_err(|e| Error::io("write", &tmp, &e))?;
        }
        f.sync_all().map_err(|e| Error::io("sync", &tmp, &e))?;
        if replace {
            std::fs::rename(&tmp, dst).map_err(|e| Error::io("rename", dst, &e))?;
        } else {
            pfs::publish(&tmp, dst).map_err(|e| match e.kind() {
                std::io::ErrorKind::AlreadyExists => err(Kind::Exists, format!("{} already exists", dst.display())),
                _ => Error::io("rename", dst, &e),
            })?;
        }
        pfs::sync_dir(dir).map_err(|e| Error::io("sync", dir, &e))?;
        Ok(crate::store::hex(&h.finalize()))
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

pub fn generations(dest: &Path) -> Result<Vec<u64>> {
    open_dest(dest, false)?;
    let d = dest.join("generations");
    let mut out = Vec::new();
    for e in std::fs::read_dir(&d).map_err(|e| Error::io("read", &d, &e))?.flatten() {
        if let Some(n) = e
            .file_name()
            .to_str()
            .and_then(|n| n.strip_suffix(".json"))
            .and_then(|n| n.parse().ok())
        {
            out.push(n);
        }
    }
    out.sort_unstable();
    Ok(out)
}

pub fn manifest(dest: &Path, generation: u64) -> Result<Manifest> {
    let p = dest.join("generations").join(format!("{generation}.json"));
    let f = std::fs::File::open(&p).map_err(|e| Error::io("open", &p, &e))?;
    let mut b = Vec::new();
    f.take(MAX_MANIFEST).read_to_end(&mut b).map_err(|e| Error::io("read", &p, &e))?;
    parse_manifest(&b, generation).map_err(|why| err(Kind::Corrupt, format!("{}: {why}", p.display())))
}

/// Parses and checks a manifest: paths relative without `..`, hashes
/// lower-case SHA-256 hex.
pub fn parse_manifest(b: &[u8], generation: u64) -> std::result::Result<Manifest, &'static str> {
    let m: Manifest = serde_json::from_slice(b).map_err(|_| "not a valid manifest")?;
    if m.v != 1 || m.generation != generation {
        return Err("not a valid manifest");
    }
    for e in &m.entries {
        let bad_path = e.path.is_empty()
            || e.path.starts_with('/')
            || e.path.split('/').any(|c| c.is_empty() || c == "." || c == "..")
            || e.path.contains('\\')
            // "C:/x" would replace the output directory on Windows, where a
            // joined path with a drive prefix is taken as absolute.
            || e.path.contains(':');
        if bad_path || e.sha256.len() != 64 || !e.sha256.bytes().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()) {
            return Err("an entry is invalid");
        }
    }
    Ok(m)
}

/// Backs up `src` to `dest`. `only` limits an identity backup to those
/// relative paths (the marker is always included).
pub fn create(src: &Path, dest: &Path, only: Option<&HashSet<String>>, dry_run: bool, progress: &mut dyn FnMut(&str)) -> Result<Report> {
    let marker =
        std::fs::read(src.join(crate::store::MARKER_NAME)).map_err(|e| Error::io("read", &src.join(crate::store::MARKER_NAME), &e))?;
    crate::v3::detect(src)?;
    // Held until the manifest is published: the generation number and
    // the blobs found present stay valid.
    let _lock = if dry_run {
        None
    } else {
        open_dest(dest, true)?;
        Some(lock_dest(dest)?)
    };
    let generation = if dest.join(MARKER).exists() {
        generations(dest)?.last().copied().unwrap_or(0) + 1
    } else {
        1
    };
    let mut rep = Report {
        generation,
        dry_run,
        ..Report::default()
    };
    let mut entries = Vec::new();
    for rel in vault_files(src)? {
        if let Some(only) = only
            && rel != crate::store::MARKER_NAME
            && !only.contains(&rel)
        {
            continue;
        }
        let p = src.join(&rel);
        let (sha, size) = hash_file(&p)?;
        rep.files += 1;
        rep.bytes += size;
        let b = blob(dest, &sha);
        // A blob of another size is not this content, whatever its name
        // says; it is written again. (Its content is not re-read here:
        // that is `verify`'s work.)
        if !std::fs::metadata(&b).is_ok_and(|m| m.is_file() && m.len() == size) {
            rep.new_blobs += 1;
            rep.new_bytes += size;
            if !dry_run {
                let shard = b.parent().expect("sharded").to_path_buf();
                pfs::create_private_dir_all(&shard).map_err(|e| Error::io("mkdir", &shard, &e))?;
                let mut f = std::fs::File::open(&p).map_err(|e| Error::io("open", &p, &e))?;
                let got = write_durably(&shard, &b, &mut f)?;
                if got != sha {
                    let _ = std::fs::remove_file(&b);
                    return Err(err(
                        Kind::Conflict,
                        format!("{rel} changed during the backup; nothing was recorded"),
                    ));
                }
                progress(&rel);
            }
        }
        entries.push(Entry {
            path: rel,
            size,
            sha256: sha,
        });
    }
    if dry_run {
        return Ok(rep);
    }
    let m = Manifest {
        v: 1,
        generation,
        mode: if only.is_some() { "identity" } else { "opaque" }.into(),
        created: crate::v3::vault::now_ns(),
        source: String::from_utf8_lossy(&marker).trim_end().replace('\n', " "),
        entries,
    };
    let body = serde_json::to_vec_pretty(&m).expect("serialisable");
    let gdir = dest.join("generations");
    write_file(&gdir, &gdir.join(format!("{generation}.json")), &mut &body[..], false)?;
    Ok(rep)
}

#[derive(Debug, Default, Serialize)]
pub struct Verification {
    pub generation: u64,
    pub checked: u64,
    pub missing: Vec<String>,
    pub damaged: Vec<String>,
}

impl Verification {
    pub fn ok(&self) -> bool {
        self.missing.is_empty() && self.damaged.is_empty()
    }
}

/// Re-reads every blob a generation names; records a clean result.
pub fn verify(dest: &Path, generation: u64) -> Result<Verification> {
    let m = manifest(dest, generation)?;
    let mut v = Verification {
        generation,
        ..Verification::default()
    };
    let mut done = HashSet::new();
    for e in &m.entries {
        if !done.insert(e.sha256.clone()) {
            continue;
        }
        v.checked += 1;
        match hash_file(&blob(dest, &e.sha256)) {
            Ok((h, n)) if h == e.sha256 && n == e.size => {}
            Ok(_) => v.damaged.push(e.path.clone()),
            Err(_) => v.missing.push(e.path.clone()),
        }
    }
    if v.ok() {
        let mut list = verified(dest)?;
        if list.insert(generation) {
            let text: String = list.iter().map(|g| format!("{g}\n")).collect();
            write_durably(dest, &dest.join("verified"), &mut text.as_bytes())?;
        }
    }
    Ok(v)
}

pub fn verified(dest: &Path) -> Result<BTreeSet<u64>> {
    match std::fs::read_to_string(dest.join("verified")) {
        Ok(s) => Ok(s.lines().filter_map(|l| l.trim().parse().ok()).collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeSet::new()),
        Err(e) => Err(Error::io("read", &dest.join("verified"), &e)),
    }
}

/// Restores a generation into `out`, which must not exist (or be an
/// empty directory). Every file is checked against its hash as it is
/// written; nothing is left behind on failure but what was written.
pub fn restore(dest: &Path, generation: u64, out: &Path) -> Result<u64> {
    let m = manifest(dest, generation)?;
    if out.exists() && std::fs::read_dir(out).map_err(|e| Error::io("read", out, &e))?.next().is_some() {
        return Err(err(
            Kind::Exists,
            format!("{} is not empty; restore into a new directory", out.display()),
        ));
    }
    pfs::create_private_dir_all(out).map_err(|e| Error::io("mkdir", out, &e))?;
    let mut dirs = BTreeSet::new();
    for e in &m.entries {
        let p = out.join(&e.path);
        let parent = p.parent().expect("relative path").to_path_buf();
        pfs::create_private_dir_all(&parent).map_err(|e| Error::io("mkdir", &parent, &e))?;
        dirs.insert(parent.clone());
        let src = blob(dest, &e.sha256);
        let mut f = std::fs::File::open(&src).map_err(|err| Error::io("open", &src, &err).with_kind(Kind::NotFound))?;
        let got = write_durably(&parent, &p, &mut f)?;
        if got != e.sha256 {
            return Err(err(Kind::Corrupt, format!("{}: the backup copy is damaged", e.path)));
        }
        if e.path != crate::store::MARKER_NAME {
            pfs::set_epoch(&p).map_err(|e| Error::io("chtimes", &p, &e))?;
        }
    }
    // Shard directories are dated to the epoch, as in a vault.
    for d in dirs.iter().rev() {
        if d != out {
            pfs::set_epoch(d).map_err(|e| Error::io("chtimes", d, &e))?;
        }
    }
    // Every shard exists in a vault, even empty ones.
    for top in ["objects", "records"] {
        if out.join(top).exists() {
            for b in 0..=255u8 {
                let d = out.join(top).join(format!("{b:02x}"));
                if !d.exists() {
                    pfs::create_private_dir(&d).map_err(|e| Error::io("mkdir", &d, &e))?;
                    pfs::set_epoch(&d).map_err(|e| Error::io("chtimes", &d, &e))?;
                }
            }
        }
    }
    Ok(m.entries.len() as u64)
}

#[derive(Debug, Default, Serialize)]
pub struct Pruned {
    pub generations: Vec<u64>,
    pub blobs: u64,
    pub bytes: u64,
    pub dry_run: bool,
}

/// Keeps the newest `keep` generations (at least one) and always the
/// newest verified one; removes blobs no remaining generation names.
pub fn prune(dest: &Path, keep: usize, dry_run: bool) -> Result<Pruned> {
    open_dest(dest, false)?;
    let _lock = if dry_run { None } else { Some(lock_dest(dest)?) };
    let gens = generations(dest)?;
    let keep = keep.max(1);
    let last_verified = verified(dest)?.into_iter().filter(|g| gens.contains(g)).max();
    let drop: Vec<u64> = gens
        .iter()
        .rev()
        .skip(keep)
        .copied()
        .filter(|g| Some(*g) != last_verified)
        .collect();
    let mut rep = Pruned {
        generations: drop.clone(),
        dry_run,
        ..Pruned::default()
    };
    let mut wanted = HashSet::new();
    for g in gens.iter().filter(|g| !drop.contains(g)) {
        // An unreadable manifest stops pruning: its blobs are unknown.
        for e in manifest(dest, *g)?.entries {
            wanted.insert(e.sha256);
        }
    }
    if !dry_run {
        for g in &drop {
            let p = dest.join("generations").join(format!("{g}.json"));
            std::fs::remove_file(&p).map_err(|e| Error::io("remove", &p, &e))?;
        }
        let gd = dest.join("generations");
        pfs::sync_dir(&gd).map_err(|e| Error::io("sync", &gd, &e))?;
    }
    let bd = dest.join("blobs");
    for shard in std::fs::read_dir(&bd).map_err(|e| Error::io("read", &bd, &e))?.flatten() {
        for e in std::fs::read_dir(shard.path())
            .map_err(|e| Error::io("read", &shard.path(), &e))?
            .flatten()
        {
            let name = e.file_name().to_string_lossy().into_owned();
            if name.len() == 64 && !wanted.contains(&name) {
                rep.blobs += 1;
                rep.bytes += e.metadata().map(|m| m.len()).unwrap_or(0);
                if !dry_run {
                    std::fs::remove_file(e.path()).map_err(|err| Error::io("remove", &e.path(), &err))?;
                }
            }
        }
    }
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    #[test]
    fn backup_incremental_verify_restore_and_prune() {
        let d = TempDir::new("backup");
        let src = d.0.join("v");
        crate::v3::init(&src, 0).unwrap();
        let me = crate::crypto::kem::Identity::generate(&mut crate::rng::os());
        let vid = match crate::v3::detect(&src).unwrap() {
            crate::v3::Format::V3 { id } => id,
            _ => unreachable!(),
        };
        let v = crate::v3::Vault::open(&src, vid, &me, None).unwrap();
        let f = v.create(1, "f", 0o600).unwrap();
        v.write(f, 0, b"first").unwrap();
        v.commit().unwrap();
        let dest = d.0.join("b");
        let dry = create(&src, &dest, None, true, &mut |_| {}).unwrap();
        assert!(!dest.exists() && dry.new_blobs == dry.files);
        let r1 = create(&src, &dest, None, false, &mut |_| {}).unwrap();
        assert_eq!(r1.generation, 1);
        v.write(f, 0, b"second").unwrap();
        v.commit().unwrap();
        let r2 = create(&src, &dest, None, false, &mut |_| {}).unwrap();
        assert!(r2.new_blobs < r1.new_blobs, "incremental: {r2:?}");
        assert!(verify(&dest, 1).unwrap().ok());
        // Restore generation 1 and read the old content.
        let out = d.0.join("restored");
        restore(&dest, 1, &out).unwrap();
        assert!(restore(&dest, 1, &out).is_err(), "never into a non-empty directory");
        let w = crate::v3::Vault::open(&out, vid, &me, None).unwrap();
        assert_eq!(&w.read(f, 0, 10).unwrap()[..], b"first");
        // Identity backup: only what that identity references.
        let only: HashSet<String> = v
            .reachable()
            .unwrap()
            .iter()
            .map(|id| format!("objects/{}/{}", id.shard(), id.hex()))
            .collect();
        let r3 = create(&src, &dest, Some(&only), false, &mut |_| {}).unwrap();
        assert!(r3.files < r2.files);
        assert_eq!(manifest(&dest, 3).unwrap().mode, "identity");
        // Prune to one, but the verified generation 1 stays.
        let p = prune(&dest, 1, false).unwrap();
        assert_eq!(p.generations, vec![2]);
        assert_eq!(generations(&dest).unwrap(), vec![1, 3]);
        assert!(verify(&dest, 1).unwrap().ok() && verify(&dest, 3).unwrap().ok());
        // Damage is found.
        let m = manifest(&dest, 3).unwrap();
        let victim = blob(&dest, &m.entries.last().unwrap().sha256);
        std::fs::write(&victim, b"bad").unwrap();
        assert!(!verify(&dest, 3).unwrap().ok());
    }

    /// A manifest never replaces one that is already there, and a blob
    /// whose size does not match its name's content is written again.
    #[test]
    fn manifests_are_not_replaced_and_short_blobs_are_rewritten() {
        let d = TempDir::new("backup-publish");
        let src = d.0.join("v");
        crate::v3::init(&src, 0).unwrap();
        let dest = d.0.join("b");
        assert_eq!(create(&src, &dest, None, false, &mut |_| {}).unwrap().generation, 1);
        assert!(dest.join(LOCK_NAME).exists());
        let g = dest.join("generations");
        let first = std::fs::read(g.join("1.json")).unwrap();
        let e = write_file(&g, &g.join("1.json"), &mut &b"other"[..], false).unwrap_err();
        assert_eq!(e.kind, Kind::Exists, "{e}");
        assert_eq!(std::fs::read(g.join("1.json")).unwrap(), first);
        let left: Vec<_> = std::fs::read_dir(&g).unwrap().flatten().map(|e| e.file_name()).collect();
        assert_eq!(left, ["1.json"], "a temporary file was left behind");
        // Truncate a blob: the next backup writes it again, and verifies.
        let m = manifest(&dest, 1).unwrap();
        let victim = m.entries.iter().find(|e| e.size > 0).unwrap();
        std::fs::write(blob(&dest, &victim.sha256), b"").unwrap();
        let r = create(&src, &dest, None, false, &mut |_| {}).unwrap();
        assert_eq!((r.generation, r.new_blobs), (2, 1));
        assert!(verify(&dest, 2).unwrap().ok());
    }

    #[test]
    fn manifests_with_escaping_paths_are_refused() {
        let h = "0".repeat(64);
        let m = |path: &str| {
            format!(
                r#"{{"v":1,"generation":1,"mode":"opaque","created":0,"source":"","entries":[{{"path":"{path}","size":1,"sha256":"{h}"}}]}}"#
            )
        };
        assert!(parse_manifest(m("objects/ab/x").as_bytes(), 1).is_ok());
        for bad in [
            "C:/Users/x/Startup/a.bat",
            "objects/a:b",
            "",
            "/etc/passwd",
            "../x",
            "a/../b",
            "a//b",
            "a/./b",
            "a\\\\b",
        ] {
            assert!(parse_manifest(m(bad).as_bytes(), 1).is_err(), "{bad}");
        }
        assert!(parse_manifest(m("x").as_bytes(), 2).is_err(), "other generation");
        assert!(parse_manifest(m("x").replace(&h, &"A".repeat(64)).as_bytes(), 1).is_err());
        assert!(parse_manifest(b"{", 1).is_err());
    }
}
