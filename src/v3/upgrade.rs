// SPDX-License-Identifier: GPL-3.0-or-later

//! Upgrading a VAULT 2 vault to VAULT 3 (docs/VAULT2_UPGRADE.md,
//! MIGRATION_RECOVERY.md). Never in place and never destructive:
//!
//! 1. `start`: a new VAULT 3 vault at DEST, then a byte-for-byte copy of
//!    the whole VAULT 2 directory (every identity's records, objects and
//!    filler) into `DEST/legacy/`, each file checked by SHA-256 against
//!    the source, and a manifest written last (`DEST/legacy.manifest`).
//! 2. `import`: one identity at a time (each with its own key), files are
//!    read from the legacy copy and written into the VAULT 3 namespace, in
//!    batches, each batch committed together with the encrypted import
//!    state (which names are done), so an interruption resumes cleanly.
//! 3. `verify`: every imported file is compared, by SHA-256 of its
//!    plaintext, with the legacy copy.
//! 4. `activate`: only after verification; records that this identity
//!    now uses the VAULT 3 namespace.
//!
//! The source is only read. `cancel` removes what one identity imported;
//! the legacy copy stays, and the source was never touched.

use super::vault::{ROOT_INO, Vault, keys, now_ns};
use crate::crypto::kem::Identity;
use crate::error::{Error, Kind, Result};
use crate::pipeline::Pool;
use crate::store::{ID_SIZE, Store, object_count};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

pub const MANIFEST: &str = "legacy.manifest";
const BATCH_FILES: usize = 64;
const BATCH_BYTES: u64 = 256 << 20;

fn err(kind: Kind, msg: impl Into<String>) -> Error {
    Error::new(msg).with_kind(kind)
}

/// One identity's import state, kept encrypted in its metadata tree.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct State {
    pub started: i64,
    /// VAULT 2 name → VAULT 3 path, for every file imported.
    pub done: BTreeMap<String, String>,
    pub total: u64,
    pub finished: bool,
    pub verified: bool,
    pub activated: bool,
    /// Names that could not be placed at their own path.
    #[serde(default)]
    pub renamed: Vec<(String, String)>,
}

pub fn state(v: &Vault) -> Result<Option<State>> {
    v.get_entry(keys::IMPORT)
}

/// Whether writes must wait: an import has started and not finished.
pub fn importing(v: &Vault) -> Result<bool> {
    Ok(state(v)?.is_some_and(|s| !s.finished))
}

#[derive(Debug, Default, Serialize)]
pub struct Survey {
    pub files: u64,
    pub bytes: u64,
    pub own_files: u64,
    pub own_bytes: u64,
    /// Bytes free where DEST will be, if known.
    pub free: Option<u64>,
}

/// What an upgrade would copy and import (`--dry-run`).
pub fn survey(src: &Path, me: Identity, pool: Arc<Pool>, dest: &Path) -> Result<Survey> {
    if super::detect(src)? != super::Format::V2 {
        return Err(err(Kind::Invalid, format!("{} is not a VAULT 2 vault", src.display())));
    }
    let mut s = Survey::default();
    for rel in crate::backup::vault_files(src)? {
        s.files += 1;
        s.bytes += std::fs::metadata(src.join(&rel)).map(|m| m.len()).unwrap_or(0);
    }
    let store = Store::open(src, me, pool)?;
    for (_, r) in store.catalogue()?.iter() {
        s.own_files += 1;
        s.own_bytes += r.size;
    }
    let probe = dest.ancestors().find(|p| p.exists()).unwrap_or(Path::new("."));
    s.free = crate::platform::fs::space(probe).map(|(_, avail, _, _)| avail);
    Ok(s)
}

fn sha_file(p: &Path) -> Result<String> {
    use std::io::Read;
    let mut f = std::fs::File::open(p).map_err(|e| Error::io("open", p, &e))?;
    let mut h = Sha256::new();
    let mut b = vec![0u8; 1 << 20];
    loop {
        let n = f.read(&mut b).map_err(|e| Error::io("read", p, &e))?;
        if n == 0 {
            break;
        }
        h.update(&b[..n]);
    }
    Ok(crate::store::hex(&h.finalize()))
}

/// Creates DEST and copies the VAULT 2 tree into `DEST/legacy/`,
/// verified file by file; resumable (finished copies are re-checked, not
/// re-copied). Returns DEST's vault ID.
pub fn start(src: &Path, dest: &Path, progress: &mut dyn FnMut(&str)) -> Result<[u8; 16]> {
    if super::detect(src)? != super::Format::V2 {
        return Err(err(Kind::Invalid, format!("{} is not a VAULT 2 vault", src.display())));
    }
    if let (Ok(a), Ok(b)) = (
        std::fs::canonicalize(src),
        std::fs::canonicalize(dest.parent().unwrap_or(Path::new("."))),
    ) && b.starts_with(&a)
    {
        return Err(err(Kind::Invalid, "the destination cannot be inside the source vault"));
    }
    let id = match super::detect(dest) {
        Ok(super::Format::V3 { id }) if dest.join(super::LEGACY).exists() => id,
        Ok(_) => return Err(err(Kind::Exists, format!("{} is already a vault", dest.display()))),
        Err(_) => {
            if dest.exists() && std::fs::read_dir(dest).map_err(|e| Error::io("read", dest, &e))?.next().is_some() {
                return Err(err(Kind::Exists, format!("{} is not empty", dest.display())));
            }
            super::init(dest, 0)?
        }
    };
    let legacy = dest.join(super::LEGACY);
    let mut manifest = String::new();
    for rel in crate::backup::vault_files(src)? {
        let from = src.join(&rel);
        let to = legacy.join(&rel);
        let want = sha_file(&from)?;
        let have = if to.exists() { Some(sha_file(&to)?) } else { None };
        if have.as_deref() != Some(want.as_str()) {
            let parent = to.parent().expect("relative").to_path_buf();
            crate::platform::fs::create_private_dir_all(&parent).map_err(|e| Error::io("mkdir", &parent, &e))?;
            let (mut f, tmp) = crate::platform::fs::create_temp(&parent, ".pending-").map_err(|e| Error::io("open", &parent, &e))?;
            let r = (|| -> Result<()> {
                let mut s = std::fs::File::open(&from).map_err(|e| Error::io("open", &from, &e))?;
                std::io::copy(&mut s, &mut f).map_err(|e| Error::io("copy", &to, &e))?;
                f.sync_all().map_err(|e| Error::io("sync", &tmp, &e))?;
                std::fs::rename(&tmp, &to).map_err(|e| Error::io("rename", &to, &e))
            })();
            if r.is_err() {
                let _ = std::fs::remove_file(&tmp);
            }
            r?;
            if sha_file(&to)? != want {
                return Err(err(Kind::Corrupt, format!("{rel}: the copy does not match the source")));
            }
            progress(&rel);
        }
        if rel != crate::store::MARKER_NAME {
            crate::platform::fs::set_epoch(&to).map_err(|e| Error::io("chtimes", &to, &e))?;
        }
        manifest.push_str(&format!(
            "{want}  {}  {rel}\n",
            std::fs::metadata(&from).map(|m| m.len()).unwrap_or(0)
        ));
    }
    // Directories as VAULT 2 has them: every shard, dated to the epoch.
    for top in [crate::store::RECORDS, crate::store::OBJECTS] {
        for b in 0..=255u8 {
            let d = legacy.join(top).join(format!("{b:02x}"));
            crate::platform::fs::create_private_dir_all(&d).map_err(|e| Error::io("mkdir", &d, &e))?;
            crate::platform::fs::set_epoch(&d).map_err(|e| Error::io("chtimes", &d, &e))?;
            crate::platform::fs::sync_dir(&d).map_err(|e| Error::io("sync", &d, &e))?;
        }
        let d = legacy.join(top);
        crate::platform::fs::set_epoch(&d).map_err(|e| Error::io("chtimes", &d, &e))?;
    }
    let m = dest.join(MANIFEST);
    let tmp = dest.join(".legacy.manifest.tmp");
    // Synced through the handle it was written with: Windows refuses to
    // flush a file opened only for reading.
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp).map_err(|e| Error::io("open", &tmp, &e))?;
        f.write_all(manifest.as_bytes()).map_err(|e| Error::io("write", &tmp, &e))?;
        f.sync_all().map_err(|e| Error::io("sync", &tmp, &e))?;
    }
    std::fs::rename(&tmp, &m).map_err(|e| Error::io("rename", &m, &e))?;
    crate::platform::fs::sync_dir(dest).map_err(|e| Error::io("sync", dest, &e))?;
    Ok(id)
}

/// Re-checks the legacy copy against its manifest (and, if given, the
/// source). Returns the files that differ.
pub fn check_legacy(dest: &Path, src: Option<&Path>) -> Result<Vec<String>> {
    let m =
        std::fs::read_to_string(dest.join(MANIFEST)).map_err(|e| Error::io("read", &dest.join(MANIFEST), &e).with_kind(Kind::NotFound))?;
    let mut bad = Vec::new();
    for line in m.lines() {
        let mut it = line.splitn(3, "  ");
        let (Some(sha), Some(_), Some(rel)) = (it.next(), it.next(), it.next()) else {
            return Err(err(Kind::Corrupt, "the legacy manifest is malformed"));
        };
        if rel.split('/').any(|c| c == ".." || c.is_empty()) {
            return Err(err(Kind::Corrupt, "the legacy manifest is malformed"));
        }
        let ok = sha_file(&dest.join(super::LEGACY).join(rel)).is_ok_and(|h| h == sha)
            && src.is_none_or(|s| sha_file(&s.join(rel)).is_ok_and(|h| h == sha));
        if !ok {
            bad.push(rel.to_string());
        }
    }
    Ok(bad)
}

fn legacy_store(dest: &Path, me: Identity, pool: Arc<Pool>) -> Result<Store> {
    if !dest.join(MANIFEST).exists() {
        return Err(err(
            Kind::Invalid,
            "the legacy copy is not complete; run vault upgrade --to 3 --output DEST again",
        ));
    }
    Store::open(&dest.join(super::LEGACY), me, pool)
}

#[derive(Debug, Default, Serialize)]
pub struct Imported {
    pub files: u64,
    pub bytes: u64,
    pub remaining: u64,
    pub cancelled: bool,
}

/// Imports (or continues importing) one identity's files.
pub fn import(
    v: &Vault,
    dest: &Path,
    me: Identity,
    pool: Arc<Pool>,
    cancel: &AtomicBool,
    progress: &mut dyn FnMut(&str),
) -> Result<Imported> {
    let store = legacy_store(dest, me, pool)?;
    let cat = store.catalogue()?;
    let mut st = state(v)?.unwrap_or_else(|| State {
        started: now_ns(),
        ..State::default()
    });
    if st.activated {
        return Err(err(Kind::Invalid, "this identity's import is already activated"));
    }
    st.total = cat.len() as u64;
    let mut rep = Imported::default();
    let (mut batch_files, mut batch_bytes) = (0usize, 0u64);
    for (name, rec) in cat.iter() {
        if st.done.contains_key(name) {
            continue;
        }
        if cancel.load(Ordering::SeqCst) {
            rep.cancelled = true;
            break;
        }
        let path = place(v, name)?;
        if path != format!("/{name}") {
            st.renamed.push((name.to_string(), path.clone()));
        }
        let (dir, base) = path.rsplit_once('/').expect("absolute");
        let parent = v.mkdir_all(dir)?;
        let ino = v.create(parent, base, rec.mode)?;
        for i in 0..object_count(rec.size) {
            let obj = store.object(rec, i)?;
            let part = rec.part(i) as usize;
            v.write(ino, i * crate::store::CHUNK_DATA, &obj.expose()[ID_SIZE..ID_SIZE + part])?;
        }
        v.truncate(ino, rec.size)?;
        v.set_attr(
            ino,
            Some(rec.mode),
            Some(
                rec.modified
                    .secs
                    .saturating_mul(1_000_000_000)
                    .saturating_add(rec.modified.nanos as i64),
            ),
        )?;
        st.done.insert(name.to_string(), path);
        rep.files += 1;
        rep.bytes += rec.size;
        batch_files += 1;
        batch_bytes += rec.size;
        progress(name);
        if batch_files >= BATCH_FILES || batch_bytes >= BATCH_BYTES {
            v.put_entry(keys::IMPORT, &st)?;
            v.commit()?;
            (batch_files, batch_bytes) = (0, 0);
        }
    }
    st.finished = st.done.len() as u64 == st.total;
    rep.remaining = st.total.saturating_sub(st.done.len() as u64);
    v.put_entry(keys::IMPORT, &st)?;
    v.commit()?;
    Ok(rep)
}

/// A path component VAULT 3 can hold. VAULT 2 limits only the whole name
/// (1024 bytes); a component over 255 bytes is cut at a character boundary
/// and ends in a hash of the whole of it, so different long names stay
/// different and the same name always gets the same place.
fn fit(part: &str) -> String {
    use super::vault::MAX_NAME;
    if part.len() <= MAX_NAME {
        return part.to_string();
    }
    let tag = format!("~{}", &crate::store::hex(&Sha256::digest(part.as_bytes()))[..16]);
    let mut cut = MAX_NAME - tag.len();
    while !part.is_char_boundary(cut) {
        cut -= 1;
    }
    format!("{}{tag}", &part[..cut])
}

/// A free VAULT 3 path for a VAULT 2 name: its own, unless a file sits
/// where a directory must be (VAULT 2 allows `a` and `a/b` together) or a
/// component is longer than VAULT 3 allows (see [`fit`]).
fn place(v: &Vault, name: &str) -> Result<String> {
    let parts: Vec<String> = name.split('/').map(fit).collect();
    let want = format!("/{}", parts.join("/"));
    let mut ino = ROOT_INO;
    let mut clash = false;
    for p in &parts[..parts.len() - 1] {
        match v.lookup(ino, p)? {
            Some(c) if v.stat(c)?.kind == super::vault::NodeKind::Dir => ino = c,
            Some(_) => {
                clash = true;
                break;
            }
            None => break,
        }
    }
    if !clash && v.resolve(&want).is_err() {
        return Ok(want);
    }
    let (last, dirs) = parts.split_last().expect("a name has a component");
    for n in 1.. {
        // The marks can push a component over the limit again.
        let mut alt: Vec<String> = dirs.iter().map(|p| fit(&format!("{p} (from VAULT 2)"))).collect();
        alt.push(if n == 1 { last.clone() } else { fit(&format!("{last} {n}")) });
        let alt = format!("/{}", alt.join("/"));
        if v.resolve(&alt).is_err() {
            return Ok(alt);
        }
    }
    unreachable!()
}

#[derive(Debug, Default, Serialize)]
pub struct Verified {
    pub checked: u64,
    pub mismatched: Vec<String>,
    pub missing: Vec<String>,
}

/// Compares every imported file with the legacy copy, by plaintext hash.
pub fn verify(v: &Vault, dest: &Path, me: Identity, pool: Arc<Pool>) -> Result<Verified> {
    let store = legacy_store(dest, me, pool)?;
    let cat = store.catalogue()?;
    let mut st = state(v)?.ok_or_else(|| err(Kind::NotFound, "nothing has been imported for this key"))?;
    let mut rep = Verified::default();
    for (name, path) in &st.done {
        let Some(rec) = cat.current(name) else {
            rep.missing.push(name.clone());
            continue;
        };
        let mut a = Sha256::new();
        for i in 0..object_count(rec.size) {
            let obj = store.object(rec, i)?;
            a.update(&obj.expose()[ID_SIZE..ID_SIZE + rec.part(i) as usize]);
        }
        let mut b = Sha256::new();
        match v.resolve(path) {
            Ok(ino) => {
                let size = v.stat(ino)?.size;
                let mut off = 0;
                while off < size {
                    let chunk = v.read(ino, off, 4 << 20)?;
                    b.update(&chunk[..]);
                    off += chunk.len() as u64;
                }
                if a.finalize() != b.finalize() || size != rec.size {
                    rep.mismatched.push(name.clone());
                }
            }
            Err(_) => rep.missing.push(name.clone()),
        }
        rep.checked += 1;
    }
    st.verified = st.finished && rep.mismatched.is_empty() && rep.missing.is_empty();
    v.put_entry(keys::IMPORT, &st)?;
    v.commit()?;
    Ok(rep)
}

/// Marks the import activated; refuses unless finished and verified.
pub fn activate(v: &Vault) -> Result<()> {
    let mut st = state(v)?.ok_or_else(|| err(Kind::NotFound, "nothing has been imported for this key"))?;
    if !st.finished || !st.verified {
        return Err(err(Kind::Invalid, "the import must finish and pass vault upgrade --verify first"));
    }
    st.activated = true;
    v.put_entry(keys::IMPORT, &st)?;
    v.commit()?;
    Ok(())
}

/// Removes everything this identity imported (permanently) and its state.
pub fn cancel(v: &Vault) -> Result<u64> {
    let st = state(v)?.ok_or_else(|| err(Kind::NotFound, "nothing has been imported for this key"))?;
    if st.activated {
        return Err(err(Kind::Invalid, "the import is activated; it cannot be cancelled"));
    }
    let mut n = 0;
    for path in st.done.values() {
        let (dir, base) = path.rsplit_once('/').expect("absolute");
        if let Ok(parent) = v.resolve(dir)
            && v.unlink(parent, base, true).is_ok()
        {
            n += 1;
        }
    }
    v.remove_entry(keys::IMPORT)?;
    v.commit()?;
    Ok(n)
}

/// Writes this identity's VAULT 3 files into a new VAULT 2 vault (the
/// optional way back). Directories become name prefixes; empty
/// directories, history and snapshots have no VAULT 2 form and are left
/// out (reported).
pub fn export_v2(v: &Vault, out: &Path, me: Identity, pool: Arc<Pool>, filler: u64, progress: &mut dyn FnMut(&str)) -> Result<(u64, u64)> {
    Store::init(out, filler, Arc::clone(&pool))?;
    let store = Store::open(out, me, pool)?;
    let mut cat = store.catalogue()?;
    let (mut files, mut skipped) = (0, 0);
    for (path, (ino, i)) in super::ops::files(v, v.tree_root()?.as_deref())? {
        if i.k == super::vault::NodeKind::Dir {
            if v.readdir(ino)?.is_empty() {
                skipped += 1;
            }
            continue;
        }
        let name = crate::store::VaultName::new(path.trim_start_matches('/'))
            .ok_or_else(|| err(Kind::Invalid, format!("{path}: not a valid VAULT 2 name")))?;
        let mut r = Reader {
            v,
            ino,
            off: 0,
            size: i.size,
        };
        let mtime = crate::util::Instant {
            secs: i.mtime.div_euclid(1_000_000_000),
            nanos: i.mtime.rem_euclid(1_000_000_000) as u32,
        };
        store.add_reader(&mut cat, &mut r, i.size, i.mode, mtime, &name)?;
        files += 1;
        progress(&path);
    }
    Ok((files, skipped))
}

struct Reader<'a> {
    v: &'a Vault,
    ino: u64,
    off: u64,
    size: u64,
}

impl std::io::Read for Reader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.off >= self.size {
            return Ok(0);
        }
        let b = self
            .v
            .read(self.ino, self.off, buf.len())
            .map_err(|e| std::io::Error::other(e.msg))?;
        buf[..b.len()].copy_from_slice(&b);
        self.off += b.len() as u64;
        Ok(b.len())
    }
}

#[cfg(test)]
mod tests;
