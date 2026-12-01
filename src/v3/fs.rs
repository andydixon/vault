// SPDX-License-Identifier: GPL-3.0-or-later

//! The mount adapter's view of a VAULT 3 vault: the operations `Vfs`
//! offers the FUSE adapters, on [`Vault`] inode numbers (stable across
//! renames and remounts). Directory changes commit at once; file data
//! commits when the last handle closes, on fsync, and with any directory
//! change (docs/VFS.md, "VAULT 3"). Nothing commits once the session has
//! ended: file commits ask `live`, and every commit passes the vault's
//! publication gate, which revocation closes without waiting.

use super::vault::{NodeKind, Vault};
use crate::error::{Error, Kind};
use crate::vfs::{Attr, E, R};
use std::collections::{HashMap, HashSet};

pub struct V3Fs {
    pub vault: Vault,
    handles: HashMap<u64, u64>,
    next_fh: u64,
    writable: bool,
    /// Files written since their last commit.
    changed: HashSet<u64>,
}

pub fn errno(e: Error) -> E {
    match e.kind {
        Kind::NotFound => E::NotFound,
        Kind::Exists => E::Exists,
        Kind::NotDir => E::NotDir,
        Kind::IsDir => E::IsDir,
        Kind::NotEmpty => E::NotEmpty,
        Kind::ReadOnly => E::ReadOnly,
        Kind::NoSpace | Kind::Quota => E::NoSpace,
        Kind::Invalid if e.msg.contains("longer than") => E::NameTooLong,
        Kind::Invalid if e.msg.contains("too large") => E::TooBig,
        Kind::Invalid => E::Invalid,
        _ => E::Io,
    }
}

fn time(ns: i64) -> std::time::SystemTime {
    if ns >= 0 {
        std::time::UNIX_EPOCH + std::time::Duration::from_nanos(ns as u64)
    } else {
        std::time::UNIX_EPOCH - std::time::Duration::from_nanos(ns.unsigned_abs())
    }
}

impl V3Fs {
    pub fn new(vault: Vault, writable: bool) -> V3Fs {
        V3Fs {
            vault,
            handles: HashMap::new(),
            next_fh: 1,
            writable,
            changed: HashSet::new(),
        }
    }

    fn writable(&self) -> R<()> {
        if self.writable { Ok(()) } else { Err(E::ReadOnly) }
    }

    fn save(&mut self, live: &dyn Fn() -> bool) -> R<()> {
        if !live() {
            return Err(E::Io);
        }
        self.vault.commit().map_err(errno)?;
        self.changed.clear();
        Ok(())
    }

    pub fn lookup(&self, dir: u64, name: &str) -> R<u64> {
        self.vault.lookup(dir, name).map_err(errno)?.ok_or(E::NotFound)
    }

    pub fn attr(&self, ino: u64) -> R<Attr> {
        let a = self.vault.stat(ino).map_err(errno)?;
        Ok(Attr {
            dir: a.kind == NodeKind::Dir,
            size: a.size,
            mode: a.mode,
            mtime: time(a.mtime),
        })
    }

    pub fn entries(&self, dir: u64) -> R<Vec<(u64, String, bool)>> {
        let mut out = Vec::new();
        for (name, ino) in self.vault.readdir(dir).map_err(errno)? {
            let d = self.vault.stat(ino).map_err(errno)?.kind == NodeKind::Dir;
            out.push((ino, name, d));
        }
        Ok(out)
    }

    pub fn file_count(&self) -> u64 {
        self.vault.root().map(|r| r.stats.files).unwrap_or(0)
    }

    pub fn open(&mut self, ino: u64, write: bool, truncate: bool) -> R<u64> {
        if self.vault.stat(ino).map_err(errno)?.kind == NodeKind::Dir {
            return Err(E::IsDir);
        }
        if write || truncate {
            self.writable()?;
        }
        if truncate {
            self.vault.truncate(ino, 0).map_err(errno)?;
            self.changed.insert(ino);
        }
        let fh = self.next_fh;
        self.next_fh += 1;
        self.handles.insert(fh, ino);
        Ok(fh)
    }

    pub fn create(&mut self, dir: u64, name: &str, mode: u32) -> R<(u64, u64)> {
        self.writable()?;
        let ino = self.vault.create(dir, name, mode).map_err(errno)?;
        self.save(&|| true)?;
        let fh = self.open(ino, true, false)?;
        Ok((ino, fh))
    }

    pub fn mkdir(&mut self, dir: u64, name: &str) -> R<u64> {
        self.writable()?;
        let ino = self.vault.mkdir(dir, name, 0o700).map_err(errno)?;
        self.save(&|| true)?;
        Ok(ino)
    }

    pub fn read(&self, ino: u64, offset: u64, size: u32) -> R<zeroize::Zeroizing<Vec<u8>>> {
        self.vault.read(ino, offset, size as usize).map_err(errno)
    }

    pub fn write(&mut self, ino: u64, offset: u64, data: &[u8]) -> R<u32> {
        self.writable()?;
        self.vault.write(ino, offset, data).map_err(errno)?;
        self.changed.insert(ino);
        Ok(data.len() as u32)
    }

    pub fn setattr(&mut self, ino: u64, size: Option<u64>, mode: Option<u32>, mtime: Option<std::time::SystemTime>) -> R<Attr> {
        if size.is_some() || mode.is_some() || mtime.is_some() {
            self.writable()?;
        }
        if let Some(s) = size {
            self.vault.truncate(ino, s).map_err(errno)?;
            self.changed.insert(ino);
        }
        let ns = mtime.map(|t| match t.duration_since(std::time::UNIX_EPOCH) {
            Ok(d) => d.as_nanos() as i64,
            Err(e) => -(e.duration().as_nanos() as i64),
        });
        if mode.is_some() || ns.is_some() {
            self.vault.set_attr(ino, mode, ns).map_err(errno)?;
            self.changed.insert(ino);
        }
        self.attr(ino)
    }

    pub fn commit(&mut self, ino: u64, live: &dyn Fn() -> bool) -> R<()> {
        if self.changed.contains(&ino) { self.save(live) } else { Ok(()) }
    }

    pub fn commit_all(&mut self, live: &dyn Fn() -> bool) -> R<()> {
        if self.vault.changed() { self.save(live) } else { Ok(()) }
    }

    pub fn handle(&self, fh: u64) -> Option<u64> {
        self.handles.get(&fh).copied()
    }

    pub fn release(&mut self, fh: u64, live: &dyn Fn() -> bool) -> R<()> {
        let Some(ino) = self.handles.remove(&fh) else { return Ok(()) };
        let still_open = self.handles.values().any(|&i| i == ino);
        if !still_open && self.changed.contains(&ino) {
            return self.save(live);
        }
        Ok(())
    }

    pub fn unlink(&mut self, dir: u64, name: &str) -> R<()> {
        self.writable()?;
        // shortcut: with the recycle bin off, a handle still open on the
        // removed file reads nothing more (POSIX keeps it readable).
        self.vault.unlink(dir, name, false).map_err(errno)?;
        self.save(&|| true)
    }

    pub fn rmdir(&mut self, dir: u64, name: &str) -> R<()> {
        self.writable()?;
        self.vault.rmdir(dir, name).map_err(errno)?;
        self.save(&|| true)
    }

    pub fn rename(&mut self, dir: u64, name: &str, newdir: u64, newname: &str, noreplace: bool) -> R<()> {
        self.writable()?;
        self.vault.rename(dir, name, newdir, newname, !noreplace).map_err(errno)?;
        self.save(&|| true)
    }

    /// Unmounting after a failure: nothing uncommitted is kept.
    pub fn discard_all(&mut self) {
        let _ = self.vault.rollback();
        self.changed.clear();
    }
}
