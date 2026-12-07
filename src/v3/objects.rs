// SPDX-License-Identifier: GPL-3.0-or-later

//! The object directory of a VAULT 3 vault: `objects/xx/<id>`, every file
//! and shard dated to the epoch. New objects are published without
//! replacing anything; root slots are the only files ever replaced.

use super::crypto::MAX_OBJECT;
use crate::error::{Error, Result};
use crate::platform::fs as pfs;
use crate::store::Id;
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;

pub const OBJECTS: &str = "objects";

pub struct Objects {
    dir: PathBuf,
    /// Skips fsync (tests and benchmarks only).
    pub no_sync: bool,
    /// Shards with new entries not yet synced (synced before a root).
    unsynced: Mutex<BTreeSet<u8>>,
    /// Never written to (forensic or read-only use).
    pub read_only: bool,
}

impl Objects {
    pub fn new(vault: &Path) -> Objects {
        Objects {
            dir: vault.join(OBJECTS),
            no_sync: cfg!(test),
            unsynced: Mutex::new(BTreeSet::new()),
            read_only: false,
        }
    }

    pub fn path(&self, id: &Id) -> PathBuf {
        self.dir.join(id.shard()).join(id.hex())
    }

    /// Creates `objects/00` … `objects/ff`.
    pub fn create_dirs(&self) -> Result<()> {
        pfs::create_private_dir(&self.dir).map_err(|e| Error::io("mkdir", &self.dir, &e))?;
        for b in 0..=255u8 {
            let d = self.dir.join(format!("{b:02x}"));
            pfs::create_private_dir(&d).map_err(|e| Error::io("mkdir", &d, &e))?;
            pfs::set_epoch(&d).map_err(|e| Error::io("chtimes", &d, &e))?;
        }
        pfs::sync_dir(&self.dir).map_err(|e| Error::io("sync", &self.dir, &e))
    }

    /// The whole object file, refusing anything larger than an object and
    /// anything that is not a regular file (a planted symlink or FIFO).
    pub fn read(&self, id: &Id) -> Result<Vec<u8>> {
        let p = self.path(id);
        let f = pfs::open_regular(&p, false).map_err(|e| {
            let k = e.kind();
            let e = Error::io("open", &p, &e);
            if k == std::io::ErrorKind::NotFound {
                e.with_kind(crate::error::Kind::NotFound)
            } else {
                e
            }
        })?;
        let mut b = Vec::new();
        f.take(MAX_OBJECT as u64 + 1)
            .read_to_end(&mut b)
            .map_err(|e| Error::io("read", &p, &e))?;
        if b.len() > MAX_OBJECT {
            crate::bail!("{}: larger than any object", p.display());
        }
        Ok(b)
    }

    /// The first `n` bytes (for ownership checks), or fewer.
    pub fn read_prefix(&self, id: &Id, n: usize) -> Result<Vec<u8>> {
        let p = self.path(id);
        let f = pfs::open_regular(&p, false).map_err(|e| Error::io("open", &p, &e))?;
        let mut b = Vec::with_capacity(n);
        f.take(n as u64).read_to_end(&mut b).map_err(|e| Error::io("read", &p, &e))?;
        Ok(b)
    }

    pub fn exists(&self, id: &Id) -> bool {
        self.path(id).symlink_metadata().is_ok()
    }

    fn temp(&self, shard: &Path) -> Result<(std::fs::File, PathBuf)> {
        pfs::create_temp(shard, ".pending-").map_err(|e| Error::io("open", shard, &e))
    }

    fn write_temp(&self, shard: &Path, bytes: &[u8]) -> Result<PathBuf> {
        if self.read_only {
            crate::bail!("the vault is open read-only");
        }
        let (mut f, tmp) = self.temp(shard)?;
        let r = (|| -> Result<()> {
            f.write_all(bytes).map_err(|e| Error::io("write", &tmp, &e))?;
            if !self.no_sync {
                f.sync_all().map_err(|e| Error::io("sync", &tmp, &e))?;
            }
            drop(f);
            pfs::set_epoch(&tmp).map_err(|e| Error::io("chtimes", &tmp, &e))
        })();
        if let Err(e) = r {
            let _ = std::fs::remove_file(&tmp);
            return Err(e);
        }
        Ok(tmp)
    }

    /// Publishes a new object; fails if the ID is taken. The shard is
    /// synced later, by [`Objects::sync`], before any root names it.
    pub fn create(&self, id: &Id, bytes: &[u8]) -> Result<()> {
        let dst = self.path(id);
        let shard = dst.parent().expect("sharded").to_path_buf();
        let tmp = self.write_temp(&shard, bytes)?;
        if let Err(e) = pfs::publish(&tmp, &dst) {
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::io("publish", &dst, &e));
        }
        // Pinned at once, not only in `sync`: a run that fails or is
        // interrupted before it commits must not leave the shard showing
        // when it was written.
        pfs::set_epoch(&shard).map_err(|e| Error::io("chtimes", &shard, &e))?;
        self.unsynced.lock().unwrap_or_else(|e| e.into_inner()).insert(id.0[0]);
        Ok(())
    }

    /// Makes every object created so far durable (their shard entries).
    pub fn sync(&self) -> Result<()> {
        let shards = std::mem::take(&mut *self.unsynced.lock().unwrap_or_else(|e| e.into_inner()));
        for s in shards {
            let d = self.dir.join(format!("{s:02x}"));
            pfs::set_epoch(&d).map_err(|e| Error::io("chtimes", &d, &e))?;
            if !self.no_sync {
                pfs::sync_dir(&d).map_err(|e| Error::io("sync", &d, &e))?;
            }
        }
        Ok(())
    }

    /// Atomically replaces (or creates) a root slot, durably.
    pub fn replace(&self, id: &Id, bytes: &[u8]) -> Result<()> {
        let dst = self.path(id);
        let shard = dst.parent().expect("sharded").to_path_buf();
        let tmp = self.write_temp(&shard, bytes)?;
        if let Err(e) = std::fs::rename(&tmp, &dst) {
            let _ = std::fs::remove_file(&tmp);
            return Err(Error::io("rename", &dst, &e));
        }
        pfs::set_epoch(&shard).map_err(|e| Error::io("chtimes", &shard, &e))?;
        if !self.no_sync {
            pfs::sync_dir(&shard).map_err(|e| Error::io("sync", &shard, &e))?;
        }
        Ok(())
    }

    /// Removes an object (absent counts as removed).
    pub fn remove(&self, id: &Id) -> Result<()> {
        if self.read_only {
            crate::bail!("the vault is open read-only");
        }
        let p = self.path(id);
        match std::fs::remove_file(&p) {
            Ok(()) => {
                if let Some(shard) = p.parent() {
                    pfs::set_epoch(shard).map_err(|e| Error::io("chtimes", shard, &e))?;
                }
                self.unsynced.lock().unwrap_or_else(|e| e.into_inner()).insert(id.0[0]);
                Ok(())
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(Error::io("remove", &p, &e)),
        }
    }

    /// Removes temporary files left by interrupted writes. Only safe
    /// with the vault's exclusive lock held (nothing is writing).
    pub fn remove_temporaries(&self) -> Result<u64> {
        let mut n = 0;
        for b in 0..=255u8 {
            let d = self.dir.join(format!("{b:02x}"));
            let Ok(entries) = std::fs::read_dir(&d) else { continue };
            for e in entries.flatten() {
                if e.file_name().to_string_lossy().starts_with(".pending-") {
                    let p = e.path();
                    std::fs::remove_file(&p).map_err(|e| Error::io("remove", &p, &e))?;
                    self.unsynced.lock().unwrap_or_else(|e| e.into_inner()).insert(b);
                    n += 1;
                }
            }
        }
        self.sync()?;
        Ok(n)
    }

    /// Every object: its ID and file size. Stray files are skipped.
    pub fn list(&self) -> Result<Vec<(Id, u64)>> {
        let mut out = Vec::new();
        for b in 0..=255u8 {
            let d = self.dir.join(format!("{b:02x}"));
            let entries = match std::fs::read_dir(&d) {
                Ok(e) => e,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
                Err(e) => return Err(Error::io("read", &d, &e)),
            };
            for e in entries.flatten() {
                let name = e.file_name();
                let Some(id) = name.to_str().and_then(Id::parse) else { continue };
                if id.0[0] != b {
                    continue;
                }
                let size = e.metadata().map(|m| m.len()).unwrap_or(0);
                out.push((id, size));
            }
        }
        Ok(out)
    }
}
