// SPDX-License-Identifier: GPL-3.0-or-later

//! The path adapter for the FUSE 3 high-level API (`platform::fuse3`):
//! each request names a path, resolved from the root one component at a
//! time; reads and writes go by the handle `open` returned, so a file
//! removed while open (`hard_remove`) keeps working until it is closed.

use super::{Core, Refused};
use crate::platform::fuse3::{Fail, Ops, R, Space, Stat};
use crate::vfs::{E, ROOT, Vfs};
use std::time::SystemTime;

pub(super) struct PathFs(pub(super) Core);

fn fail(r: Refused) -> Fail {
    match r {
        Refused::Revoked => Fail::Access,
        Refused::Vfs(e) => match e {
            E::NotFound => Fail::NotFound,
            E::Exists => Fail::Exists,
            E::NotDir => Fail::NotDir,
            E::IsDir => Fail::IsDir,
            E::NotEmpty => Fail::NotEmpty,
            E::Invalid => Fail::Invalid,
            E::NameTooLong => Fail::NameTooLong,
            E::ReadOnly => Fail::ReadOnly,
            E::NoSpace => Fail::NoSpace,
            E::TooBig => Fail::TooBig,
            E::Io => Fail::Io,
        },
    }
}

fn resolve(v: &Vfs, path: &str) -> crate::vfs::R<u64> {
    path.split('/').filter(|c| !c.is_empty()).try_fold(ROOT, |d, n| v.lookup(d, n))
}

/// `/a/b/c` → (`/a/b`, `c`).
fn split(path: &str) -> R<(&str, &str)> {
    match path.trim_end_matches('/').rsplit_once('/') {
        Some((d, n)) if !n.is_empty() => Ok((d, n)),
        _ => Err(Fail::Invalid),
    }
}

/// The file a request is about: its handle's, else its path's.
fn target(v: &Vfs, path: &str, fh: Option<u64>) -> crate::vfs::R<u64> {
    match fh.and_then(|h| v.handle(h)) {
        Some(ino) => Ok(ino),
        None => resolve(v, path),
    }
}

fn by_handle(v: &Vfs, fh: u64) -> crate::vfs::R<u64> {
    v.handle(fh).ok_or(E::Invalid)
}

impl PathFs {
    fn with<T>(&self, f: impl FnOnce(&mut Vfs) -> crate::vfs::R<T>) -> R<T> {
        self.0.with(f).map_err(fail)
    }
}

impl Ops for PathFs {
    fn owner(&self) -> (u32, u32) {
        (self.0.uid, self.0.gid)
    }

    fn getattr(&self, path: &str, fh: Option<u64>) -> R<Stat> {
        self.with(|v| {
            let ino = target(v, path, fh)?;
            let a = v.attr(ino)?;
            Ok(Stat {
                ino,
                dir: a.dir,
                mode: a.mode,
                size: a.size,
                mtime: a.mtime,
            })
        })
    }

    fn opendir(&self, path: &str) -> R<()> {
        self.with(|v| v.entries(resolve(v, path)?).map(|_| ()))
    }

    fn readdir(&self, path: &str) -> R<Vec<String>> {
        self.with(|v| Ok(v.entries(resolve(v, path)?)?.into_iter().map(|(_, name, _)| name).collect()))
    }

    fn open(&self, path: &str, write: bool, truncate: bool) -> R<u64> {
        self.with(|v| {
            let ino = resolve(v, path)?;
            v.open(ino, write, truncate)
        })
    }

    fn create(&self, path: &str, mode: u32) -> R<u64> {
        let (d, n) = split(path)?;
        self.with(|v| {
            let dir = resolve(v, d)?;
            v.create(dir, n, mode).map(|(_, fh)| fh)
        })
    }

    fn read(&self, fh: u64, offset: u64, size: u32) -> R<zeroize::Zeroizing<Vec<u8>>> {
        self.with(|v| {
            let ino = by_handle(v, fh)?;
            v.read(ino, offset, size)
        })
    }

    fn write(&self, fh: u64, offset: u64, data: &[u8]) -> R<u32> {
        self.with(|v| {
            let ino = by_handle(v, fh)?;
            v.write(ino, offset, data)
        })
    }

    fn flush(&self, fh: u64) -> R<()> {
        let live = self.0.live();
        self.with(|v| {
            let ino = by_handle(v, fh)?;
            v.commit(ino, &live)
        })
    }

    fn release(&self, fh: u64) -> R<()> {
        self.0.release(fh).map_err(fail)
    }

    fn mkdir(&self, path: &str) -> R<()> {
        let (d, n) = split(path)?;
        self.with(|v| {
            let dir = resolve(v, d)?;
            v.mkdir(dir, n).map(|_| ())
        })
    }

    fn unlink(&self, path: &str) -> R<()> {
        let (d, n) = split(path)?;
        self.with(|v| {
            let dir = resolve(v, d)?;
            v.unlink(dir, n)
        })
    }

    fn rmdir(&self, path: &str) -> R<()> {
        let (d, n) = split(path)?;
        self.with(|v| {
            let dir = resolve(v, d)?;
            v.rmdir(dir, n)
        })
    }

    fn rename(&self, from: &str, to: &str, noreplace: bool) -> R<()> {
        let ((da, na), (db, nb)) = (split(from)?, split(to)?);
        self.with(|v| {
            let (a, b) = (resolve(v, da)?, resolve(v, db)?);
            v.rename(a, na, b, nb, noreplace)
        })
    }

    fn setattr(&self, path: &str, fh: Option<u64>, size: Option<u64>, mode: Option<u32>, mtime: Option<SystemTime>) -> R<()> {
        self.with(|v| {
            let ino = target(v, path, fh)?;
            v.setattr(ino, size, mode, mtime).map(|_| ())
        })
    }

    fn statfs(&self) -> R<Space> {
        self.0.space().map_err(fail)
    }

    fn destroy(&self) {
        self.0.destroy();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths_split_into_parent_and_name() {
        assert_eq!(split("/a/b/c").unwrap(), ("/a/b", "c"));
        assert_eq!(split("/c").unwrap(), ("", "c"));
        assert_eq!(split("/c/").unwrap(), ("", "c"));
        assert!(split("/").is_err());
        assert!(split("").is_err());
    }
}
