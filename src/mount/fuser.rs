// SPDX-License-Identifier: GPL-3.0-or-later

//! The `fuser` adapter (Linux): the kernel's inode-based requests mapped
//! onto [`Vfs`], with no C library involved.

use super::{Core, Refused};
use crate::vfs::{Attr, E, R, Vfs};
use std::ffi::OsStr;
use std::path::Path;
use std::time::Duration;

pub(super) struct Fs(pub(super) Core);

const TTL: Duration = Duration::from_secs(1);

fn refused(r: Refused) -> fuser::Errno {
    match r {
        Refused::Revoked => fuser::Errno::EACCES,
        Refused::Vfs(e) => errno(e),
    }
}

fn errno(e: E) -> fuser::Errno {
    use fuser::Errno as N;
    match e {
        E::NotFound => N::ENOENT,
        E::Exists => N::EEXIST,
        E::NotDir => N::ENOTDIR,
        E::IsDir => N::EISDIR,
        E::NotEmpty => N::ENOTEMPTY,
        E::Invalid => N::EINVAL,
        E::NameTooLong => N::ENAMETOOLONG,
        E::ReadOnly => N::EROFS,
        E::NoSpace => N::ENOSPC,
        E::TooBig => N::EFBIG,
        E::Io => N::EIO,
    }
}

impl Fs {
    fn file_attr(&self, ino: u64, a: Attr) -> fuser::FileAttr {
        let kind = if a.dir {
            fuser::FileType::Directory
        } else {
            fuser::FileType::RegularFile
        };
        fuser::FileAttr {
            ino: fuser::INodeNo(ino),
            size: a.size,
            blocks: a.size.div_ceil(512),
            atime: a.mtime,
            mtime: a.mtime,
            ctime: a.mtime,
            crtime: a.mtime,
            kind,
            perm: a.mode as u16,
            nlink: if a.dir { 2 } else { 1 },
            uid: self.0.uid,
            gid: self.0.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    fn with<T>(&self, f: impl FnOnce(&mut Vfs) -> R<T>) -> std::result::Result<T, fuser::Errno> {
        self.0.with(f).map_err(refused)
    }

    fn live(&self) -> impl Fn() -> bool + '_ {
        self.0.live()
    }

    fn name(n: &OsStr) -> std::result::Result<&str, fuser::Errno> {
        n.to_str().ok_or(fuser::Errno::EINVAL)
    }

    fn entry(&self, ino: u64, reply: fuser::ReplyEntry) {
        match self.with(|v| v.attr(ino)) {
            Ok(a) => reply.entry(&TTL, &self.file_attr(ino, a), fuser::Generation(0)),
            Err(e) => reply.error(e),
        }
    }
}

impl fuser::Filesystem for Fs {
    fn destroy(&mut self) {
        self.0.destroy();
    }

    fn lookup(&self, _: &fuser::Request, parent: fuser::INodeNo, name: &OsStr, reply: fuser::ReplyEntry) {
        match Self::name(name).and_then(|n| self.with(|v| v.lookup(parent.0, n))) {
            Ok(ino) => self.entry(ino, reply),
            Err(e) => reply.error(e),
        }
    }

    fn getattr(&self, _: &fuser::Request, ino: fuser::INodeNo, _: Option<fuser::FileHandle>, reply: fuser::ReplyAttr) {
        match self.with(|v| v.attr(ino.0)) {
            Ok(a) => reply.attr(&TTL, &self.file_attr(ino.0, a)),
            Err(e) => reply.error(e),
        }
    }

    fn setattr(
        &self,
        _: &fuser::Request,
        ino: fuser::INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        _: Option<fuser::TimeOrNow>,
        mtime: Option<fuser::TimeOrNow>,
        _: Option<std::time::SystemTime>,
        _: Option<fuser::FileHandle>,
        _: Option<std::time::SystemTime>,
        _: Option<std::time::SystemTime>,
        _: Option<std::time::SystemTime>,
        _: Option<fuser::BsdFileFlags>,
        _: bool,
        reply: fuser::ReplyAttr,
    ) {
        if uid.is_some_and(|u| u != self.0.uid) || gid.is_some_and(|g| g != self.0.gid) {
            return reply.error(fuser::Errno::EPERM);
        }
        let mtime = mtime.map(|t| match t {
            fuser::TimeOrNow::SpecificTime(t) => t,
            fuser::TimeOrNow::Now => std::time::SystemTime::now(),
        });
        match self.with(|v| v.setattr(ino.0, size, mode, mtime)) {
            Ok(a) => reply.attr(&TTL, &self.file_attr(ino.0, a)),
            Err(e) => reply.error(e),
        }
    }

    fn open(&self, _: &fuser::Request, ino: fuser::INodeNo, flags: fuser::OpenFlags, _: bool, reply: fuser::ReplyOpen) {
        let write = !matches!(flags.acc_mode(), fuser::OpenAccMode::O_RDONLY);
        let trunc = flags.0 & rustix::fs::OFlags::TRUNC.bits() as i32 != 0;
        match self.with(|v| v.open(ino.0, write, trunc)) {
            Ok(fh) => reply.opened(fuser::FileHandle(fh), fuser::FopenFlags::FOPEN_DIRECT_IO),
            Err(e) => reply.error(e),
        }
    }

    fn create(
        &self,
        _: &fuser::Request,
        parent: fuser::INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        _: i32,
        _: bool,
        _: fuser::Owner,
        reply: fuser::ReplyCreate,
    ) {
        let r = Self::name(name).and_then(|n| {
            self.with(|v| {
                let (ino, fh) = v.create(parent.0, n, mode & !umask)?;
                Ok((ino, fh, v.attr(ino)?))
            })
        });
        match r {
            Ok((ino, fh, a)) => reply.created(
                &TTL,
                &self.file_attr(ino, a),
                fuser::Generation(0),
                fuser::FileHandle(fh),
                fuser::FopenFlags::FOPEN_DIRECT_IO,
            ),
            Err(e) => reply.error(e),
        }
    }

    fn read(
        &self,
        _: &fuser::Request,
        ino: fuser::INodeNo,
        _: fuser::FileHandle,
        offset: u64,
        size: u32,
        _: fuser::OpenFlags,
        _: Option<fuser::LockOwner>,
        reply: fuser::ReplyData,
    ) {
        match self.0.read(|_| Ok(ino.0), offset, size).map_err(refused) {
            Ok(data) => reply.data(&data),
            Err(e) => reply.error(e),
        }
    }

    fn write(
        &self,
        _: &fuser::Request,
        ino: fuser::INodeNo,
        _: fuser::FileHandle,
        offset: u64,
        data: &[u8],
        _: fuser::WriteFlags,
        _: fuser::OpenFlags,
        _: Option<fuser::LockOwner>,
        reply: fuser::ReplyWrite,
    ) {
        match self.with(|v| v.write(ino.0, offset, data)) {
            Ok(n) => reply.written(n),
            Err(e) => reply.error(e),
        }
    }

    fn flush(&self, _: &fuser::Request, ino: fuser::INodeNo, _: fuser::FileHandle, _: fuser::LockOwner, reply: fuser::ReplyEmpty) {
        let live = self.live();
        match self.with(|v| v.commit(ino.0, &live)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn fsync(&self, _: &fuser::Request, ino: fuser::INodeNo, _: fuser::FileHandle, _: bool, reply: fuser::ReplyEmpty) {
        let live = self.live();
        match self.with(|v| v.commit(ino.0, &live)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn release(
        &self,
        _: &fuser::Request,
        _: fuser::INodeNo,
        fh: fuser::FileHandle,
        _: fuser::OpenFlags,
        _: Option<fuser::LockOwner>,
        _: bool,
        reply: fuser::ReplyEmpty,
    ) {
        match self.0.release(fh.0) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(refused(e)),
        }
    }

    fn opendir(&self, _: &fuser::Request, ino: fuser::INodeNo, _: fuser::OpenFlags, reply: fuser::ReplyOpen) {
        match self.with(|v| v.entries(ino.0).map(|_| ())) {
            Ok(()) => reply.opened(fuser::FileHandle(0), fuser::FopenFlags::empty()),
            Err(e) => reply.error(e),
        }
    }

    fn readdir(&self, _: &fuser::Request, ino: fuser::INodeNo, _: fuser::FileHandle, offset: u64, mut reply: fuser::ReplyDirectory) {
        let entries = match self.with(|v| v.entries(ino.0)) {
            Ok(e) => e,
            Err(e) => return reply.error(e),
        };
        for (k, (i, name, dir)) in entries.into_iter().enumerate().skip(offset as usize) {
            let kind = if dir {
                fuser::FileType::Directory
            } else {
                fuser::FileType::RegularFile
            };
            if reply.add(fuser::INodeNo(i), k as u64 + 1, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn mkdir(&self, _: &fuser::Request, parent: fuser::INodeNo, name: &OsStr, _: u32, _: u32, _: fuser::Owner, reply: fuser::ReplyEntry) {
        match Self::name(name).and_then(|n| self.with(|v| v.mkdir(parent.0, n))) {
            Ok(ino) => self.entry(ino, reply),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&self, _: &fuser::Request, parent: fuser::INodeNo, name: &OsStr, reply: fuser::ReplyEmpty) {
        match Self::name(name).and_then(|n| self.with(|v| v.unlink(parent.0, n))) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn rmdir(&self, _: &fuser::Request, parent: fuser::INodeNo, name: &OsStr, reply: fuser::ReplyEmpty) {
        match Self::name(name).and_then(|n| self.with(|v| v.rmdir(parent.0, n))) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn rename(
        &self,
        _: &fuser::Request,
        parent: fuser::INodeNo,
        name: &OsStr,
        newparent: fuser::INodeNo,
        newname: &OsStr,
        flags: fuser::RenameFlags,
        _: Option<fuser::Owner>,
        reply: fuser::ReplyEmpty,
    ) {
        // Exchanging two names cannot be done atomically in this format.
        if flags.intersects(fuser::RenameFlags::RENAME_EXCHANGE | fuser::RenameFlags::RENAME_WHITEOUT) {
            return reply.error(fuser::Errno::EINVAL);
        }
        let noreplace = flags.contains(fuser::RenameFlags::RENAME_NOREPLACE);
        let r = Self::name(name)
            .and_then(|a| Self::name(newname).map(|b| (a, b)))
            .and_then(|(a, b)| self.with(|v| v.rename(parent.0, a, newparent.0, b, noreplace)));
        match r {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn symlink(&self, _: &fuser::Request, _: fuser::INodeNo, _: &OsStr, _: &Path, _: fuser::Owner, reply: fuser::ReplyEntry) {
        reply.error(fuser::Errno::EPERM);
    }

    fn link(&self, _: &fuser::Request, _: fuser::INodeNo, _: fuser::INodeNo, _: &OsStr, reply: fuser::ReplyEntry) {
        reply.error(fuser::Errno::EPERM);
    }

    fn statfs(&self, _: &fuser::Request, _: fuser::INodeNo, reply: fuser::ReplyStatfs) {
        match self.0.space() {
            Ok(s) => reply.statfs(s.blocks, s.bfree, s.bavail, s.files, s.ffree, 4096, 255, 4096),
            Err(e) => reply.error(refused(e)),
        }
    }
}
