// SPDX-License-Identifier: GPL-3.0-or-later

//! The FUSE 3 high-level (path) API, loaded at run time, so the binary
//! needs no FUSE library to build or to run its other commands:
//!
//! - Linux and FreeBSD: libfuse 3 (`libfuse3.so.4` or `.so.3`); on Linux
//!   this is the alternative to the `fuser` backend, chosen with
//!   `VAULT_MOUNT_BACKEND=libfuse3`;
//! - macOS: macFUSE's libfuse 3, or FUSE-T (its `libfuse3` library, not the libfuse 2 `libfuse-t.dylib`);
//! - Windows: WinFsp's FUSE 3 layer (`winfsp-x64.dll`), whose functions
//!   take an extra environment argument and whose `stat` has its own
//!   layout.
//!
//! `VAULT_LIBFUSE` names another library file to load instead.
//!
//! Only the start of `struct fuse_operations` (up to `utimens`) is passed,
//! with its size, so every implementation zeroes the rest. Of `struct
//! fuse_file_info` only `flags`, the `direct_io` bit and `fh` are touched,
//! which sit at the same offsets in libfuse 3.0 to 3.18 and WinFsp.
//! Paths are UTF-8 (WinFsp converts from UTF-16). One filesystem per
//! process: the callbacks find it in a static, not in `fuse_get_context`.
//!
//! Verified only with libfuse 3 on Linux; the other layouts and library
//! names follow their headers and are unverified.

use std::ffi::{CStr, CString, c_char, c_int, c_uint, c_void};
use std::io;
use std::path::Path;
use std::sync::OnceLock;
use std::time::SystemTime;

/// Why an operation failed, mapped to each platform's errno.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fail {
    NotFound,
    Exists,
    NotDir,
    IsDir,
    NotEmpty,
    Invalid,
    NameTooLong,
    ReadOnly,
    NoSpace,
    TooBig,
    Io,
    /// The session no longer admits requests.
    Access,
    Perm,
    BadHandle,
}

pub type R<T> = Result<T, Fail>;

/// A file's or directory's attributes.
pub struct Stat {
    pub ino: u64,
    pub dir: bool,
    /// Permission bits.
    pub mode: u32,
    pub size: u64,
    pub mtime: SystemTime,
}

/// Capacity in 4096-byte blocks, and file counts.
pub struct Space {
    pub blocks: u64,
    pub bfree: u64,
    pub bavail: u64,
    pub files: u64,
    pub ffree: u64,
}

/// The filesystem, by path; handles are what `open`/`create` returned.
pub trait Ops: Send + Sync {
    fn owner(&self) -> (u32, u32);
    fn getattr(&self, path: &str, fh: Option<u64>) -> R<Stat>;
    fn opendir(&self, path: &str) -> R<()>;
    fn readdir(&self, path: &str) -> R<Vec<String>>;
    fn open(&self, path: &str, write: bool, truncate: bool) -> R<u64>;
    fn create(&self, path: &str, mode: u32) -> R<u64>;
    fn read(&self, fh: u64, offset: u64, size: u32) -> R<zeroize::Zeroizing<Vec<u8>>>;
    fn write(&self, fh: u64, offset: u64, data: &[u8]) -> R<u32>;
    /// `flush` and `fsync`: commit the file.
    fn flush(&self, fh: u64) -> R<()>;
    fn release(&self, fh: u64) -> R<()>;
    fn mkdir(&self, path: &str) -> R<()>;
    fn unlink(&self, path: &str) -> R<()>;
    fn rmdir(&self, path: &str) -> R<()>;
    fn rename(&self, from: &str, to: &str, noreplace: bool) -> R<()>;
    fn setattr(&self, path: &str, fh: Option<u64>, size: Option<u64>, mode: Option<u32>, mtime: Option<SystemTime>) -> R<()>;
    fn statfs(&self) -> R<Space>;
    /// Unmounted: save what is left.
    fn destroy(&self);
}

#[cfg(unix)]
mod t {
    pub type Stat = libc::stat;
    pub type StatVfs = libc::statvfs;
    pub type Mode = libc::mode_t;
    pub type Off = libc::off_t;
    pub type Uid = libc::uid_t;
    pub type Gid = libc::gid_t;
    pub type Timespec = libc::timespec;
    pub const O_TRUNC: i32 = libc::O_TRUNC;
    pub const O_ACCMODE: i32 = libc::O_ACCMODE;
}

/// WinFsp's `fuse_stat`, `fuse_statvfs` and `fuse_timespec` (64-bit,
/// non-Cygwin), from `winfsp/fuse_common.h`. Unverified.
#[cfg(windows)]
mod t {
    #[repr(C)]
    pub struct Timespec {
        pub tv_sec: isize,
        pub tv_nsec: isize,
    }
    #[repr(C)]
    pub struct Stat {
        pub st_dev: u32,
        pub st_ino: u64,
        pub st_mode: u32,
        pub st_nlink: u16,
        pub st_uid: u32,
        pub st_gid: u32,
        pub st_rdev: u32,
        pub st_size: i64,
        pub st_atim: Timespec,
        pub st_mtim: Timespec,
        pub st_ctim: Timespec,
        pub st_blksize: i32,
        pub st_blocks: i64,
        pub st_birthtim: Timespec,
    }
    #[repr(C)]
    pub struct StatVfs {
        pub f_bsize: u32,
        pub f_frsize: u32,
        pub f_blocks: u64,
        pub f_bfree: u64,
        pub f_bavail: u64,
        pub f_files: u64,
        pub f_ffree: u64,
        pub f_favail: u64,
        pub f_fsid: u32,
        pub f_flag: u32,
        pub f_namemax: u32,
    }
    pub type Mode = u32;
    pub type Off = i64;
    pub type Uid = u32;
    pub type Gid = u32;
    pub const O_TRUNC: i32 = 0x0200;
    pub const O_ACCMODE: i32 = 3;
}

/// errno values: the C library's on Unix, the Microsoft C runtime's (which
/// WinFsp's 'W' environment uses) on Windows.
fn errno(f: Fail) -> c_int {
    #[cfg(unix)]
    use libc::{EACCES, EBADF, EEXIST, EFBIG, EINVAL, EIO, EISDIR, ENAMETOOLONG, ENOENT, ENOSPC, ENOTDIR, ENOTEMPTY, EPERM, EROFS};
    #[cfg(windows)]
    const_errno! {EPERM = 1, ENOENT = 2, EIO = 5, EBADF = 9, EACCES = 13, EEXIST = 17, ENOTDIR = 20, EISDIR = 21, EINVAL = 22, EFBIG = 27, ENOSPC = 28, EROFS = 30, ENAMETOOLONG = 38, ENOTEMPTY = 41}
    match f {
        Fail::NotFound => ENOENT,
        Fail::Exists => EEXIST,
        Fail::NotDir => ENOTDIR,
        Fail::IsDir => EISDIR,
        Fail::NotEmpty => ENOTEMPTY,
        Fail::Invalid => EINVAL,
        Fail::NameTooLong => ENAMETOOLONG,
        Fail::ReadOnly => EROFS,
        Fail::NoSpace => ENOSPC,
        Fail::TooBig => EFBIG,
        Fail::Io => EIO,
        Fail::Access => EACCES,
        Fail::Perm => EPERM,
        Fail::BadHandle => EBADF,
    }
}

#[cfg(windows)]
macro_rules! const_errno {
    ($($n:ident = $v:expr),*) => { $(const $n: c_int = $v;)* };
}
#[cfg(windows)]
use const_errno;

/// The prefix of `struct fuse_file_info` that is used.
#[repr(C)]
struct FileInfo {
    flags: c_int,
    /// writepage:1, direct_io:1, keep_cache:1, …
    bits: c_uint,
    _padding2: c_uint,
    fh: u64,
}
const DIRECT_IO: c_uint = 1 << 1;

/// The start of `struct fuse_config`, the same in libfuse 3.0 to 3.18 and
/// WinFsp (`fuse3_config`).
#[repr(C)]
struct Config {
    set_gid: c_int,
    gid: c_uint,
    set_uid: c_int,
    uid: c_uint,
    set_mode: c_int,
    umask: c_uint,
    entry_timeout: f64,
    negative_timeout: f64,
    attr_timeout: f64,
    intr: c_int,
    intr_signal: c_int,
    remember: c_int,
    hard_remove: c_int,
    use_ino: c_int,
    readdir_ino: c_int,
    direct_io: c_int,
    kernel_cache: c_int,
}

#[repr(C)]
struct Args {
    argc: c_int,
    argv: *mut *mut c_char,
    allocated: c_int,
}

type P = *const c_char;
type Fi = *mut FileInfo;
type Filler = Option<unsafe extern "C" fn(*mut c_void, P, *const t::Stat, t::Off, c_int) -> c_int>;
type Unused = Option<unsafe extern "C" fn()>;

/// `struct fuse_operations` up to `utimens`, in libfuse 3 order.
#[repr(C)]
struct Operations {
    getattr: Option<unsafe extern "C" fn(P, *mut t::Stat, Fi) -> c_int>,
    readlink: Unused,
    mknod: Unused,
    mkdir: Option<unsafe extern "C" fn(P, t::Mode) -> c_int>,
    unlink: Option<unsafe extern "C" fn(P) -> c_int>,
    rmdir: Option<unsafe extern "C" fn(P) -> c_int>,
    symlink: Unused,
    rename: Option<unsafe extern "C" fn(P, P, c_uint) -> c_int>,
    link: Unused,
    chmod: Option<unsafe extern "C" fn(P, t::Mode, Fi) -> c_int>,
    chown: Option<unsafe extern "C" fn(P, t::Uid, t::Gid, Fi) -> c_int>,
    truncate: Option<unsafe extern "C" fn(P, t::Off, Fi) -> c_int>,
    open: Option<unsafe extern "C" fn(P, Fi) -> c_int>,
    read: Option<unsafe extern "C" fn(P, *mut c_char, usize, t::Off, Fi) -> c_int>,
    write: Option<unsafe extern "C" fn(P, *const c_char, usize, t::Off, Fi) -> c_int>,
    statfs: Option<unsafe extern "C" fn(P, *mut t::StatVfs) -> c_int>,
    flush: Option<unsafe extern "C" fn(P, Fi) -> c_int>,
    release: Option<unsafe extern "C" fn(P, Fi) -> c_int>,
    fsync: Option<unsafe extern "C" fn(P, c_int, Fi) -> c_int>,
    setxattr: Unused,
    getxattr: Unused,
    listxattr: Unused,
    removexattr: Unused,
    opendir: Option<unsafe extern "C" fn(P, Fi) -> c_int>,
    readdir: Option<unsafe extern "C" fn(P, *mut c_void, Filler, t::Off, Fi, c_int) -> c_int>,
    releasedir: Unused,
    fsyncdir: Unused,
    init: Option<unsafe extern "C" fn(*mut c_void, *mut Config) -> *mut c_void>,
    destroy: Option<unsafe extern "C" fn(*mut c_void)>,
    access: Unused,
    create: Option<unsafe extern "C" fn(P, t::Mode, Fi) -> c_int>,
    lock: Unused,
    utimens: Option<unsafe extern "C" fn(P, *const t::Timespec, Fi) -> c_int>,
}

static FS: OnceLock<Box<dyn Ops>> = OnceLock::new();

/// Runs a callback body: a panic or a missing filesystem is EIO, never an
/// unwind into C.
fn call(f: impl FnOnce(&dyn Ops) -> R<c_int>) -> c_int {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| FS.get().map(|fs| f(&**fs)))) {
        Ok(Some(Ok(n))) => n,
        Ok(Some(Err(e))) => -errno(e),
        _ => -errno(Fail::Io),
    }
}

/// SAFETY: `p` is null or a NUL-terminated string valid for the call.
unsafe fn path<'a>(p: P) -> R<&'a str> {
    if p.is_null() {
        // No path: an unlinked file (hard_remove); callers use the handle.
        return Ok("");
    }
    // SAFETY: per the contract.
    unsafe { CStr::from_ptr(p) }.to_str().map_err(|_| Fail::Invalid)
}

/// SAFETY: `fi` is null or a valid `fuse_file_info` for the call.
unsafe fn handle(fi: Fi) -> Option<u64> {
    // SAFETY: per the contract.
    unsafe { fi.as_ref() }.map(|f| f.fh)
}

fn time(t: SystemTime) -> (i64, i64) {
    match t.duration_since(SystemTime::UNIX_EPOCH) {
        Ok(d) => (d.as_secs() as i64, d.subsec_nanos() as i64),
        Err(e) => (-(e.duration().as_secs() as i64), 0),
    }
}

#[cfg(unix)]
fn fill(st: &mut t::Stat, s: &Stat, (uid, gid): (u32, u32)) {
    let kind = if s.dir { libc::S_IFDIR } else { libc::S_IFREG };
    st.st_ino = s.ino as _;
    st.st_mode = kind | (s.mode & 0o7777) as t::Mode;
    st.st_nlink = if s.dir { 2 } else { 1 };
    st.st_uid = uid;
    st.st_gid = gid;
    st.st_size = s.size as _;
    st.st_blocks = s.size.div_ceil(512) as _;
    st.st_blksize = 4096;
    let (sec, nsec) = time(s.mtime);
    st.st_mtime = sec as _;
    st.st_mtime_nsec = nsec as _;
    st.st_atime = sec as _;
    st.st_atime_nsec = nsec as _;
    st.st_ctime = sec as _;
    st.st_ctime_nsec = nsec as _;
}

#[cfg(windows)]
fn fill(st: &mut t::Stat, s: &Stat, (uid, gid): (u32, u32)) {
    const S_IFDIR: u32 = 0o040000;
    const S_IFREG: u32 = 0o100000;
    st.st_ino = s.ino;
    st.st_mode = if s.dir { S_IFDIR } else { S_IFREG } | (s.mode & 0o7777);
    st.st_nlink = if s.dir { 2 } else { 1 };
    st.st_uid = uid;
    st.st_gid = gid;
    st.st_size = s.size as i64;
    st.st_blocks = s.size.div_ceil(512) as i64;
    st.st_blksize = 4096;
    let (sec, nsec) = time(s.mtime);
    for ts in [&mut st.st_atim, &mut st.st_mtim, &mut st.st_ctim, &mut st.st_birthtim] {
        *ts = t::Timespec {
            tv_sec: sec as isize,
            tv_nsec: nsec as isize,
        };
    }
}

unsafe extern "C" fn op_getattr(p: P, st: *mut t::Stat, fi: Fi) -> c_int {
    call(|fs| {
        // SAFETY: libfuse passes a valid path (or none) and file info.
        let s = fs.getattr(unsafe { path(p) }?, unsafe { handle(fi) })?;
        // SAFETY: `st` points to a stat buffer for us to fill; all-zero is
        // a valid value of this plain C struct.
        let st = unsafe {
            st.write(std::mem::zeroed());
            &mut *st
        };
        fill(st, &s, fs.owner());
        Ok(0)
    })
}

unsafe extern "C" fn op_mkdir(p: P, _: t::Mode) -> c_int {
    // SAFETY: a valid path.
    call(|fs| fs.mkdir(unsafe { path(p) }?).map(|()| 0))
}

unsafe extern "C" fn op_unlink(p: P) -> c_int {
    // SAFETY: a valid path.
    call(|fs| fs.unlink(unsafe { path(p) }?).map(|()| 0))
}

unsafe extern "C" fn op_rmdir(p: P) -> c_int {
    // SAFETY: a valid path.
    call(|fs| fs.rmdir(unsafe { path(p) }?).map(|()| 0))
}

/// `RENAME_NOREPLACE` (Linux, FreeBSD, WinFsp) or `RENAME_EXCL` (macOS);
/// any other flag (exchange, swap, whiteout) cannot be done atomically.
#[cfg(target_vendor = "apple")]
const NOREPLACE: c_uint = 0x4;
#[cfg(not(target_vendor = "apple"))]
const NOREPLACE: c_uint = 0x1;

unsafe extern "C" fn op_rename(a: P, b: P, flags: c_uint) -> c_int {
    call(|fs| {
        if flags & !NOREPLACE != 0 {
            return Err(Fail::Invalid);
        }
        // SAFETY: valid paths.
        fs.rename(unsafe { path(a) }?, unsafe { path(b) }?, flags & NOREPLACE != 0)
            .map(|()| 0)
    })
}

// mode_t is u16 on macOS and FreeBSD, tv_sec isize on WinFsp.
#[allow(clippy::unnecessary_cast)]
unsafe extern "C" fn op_chmod(p: P, mode: t::Mode, fi: Fi) -> c_int {
    // SAFETY: a valid path and file info.
    call(|fs| {
        fs.setattr(unsafe { path(p) }?, unsafe { handle(fi) }, None, Some(mode as u32 & 0o7777), None)
            .map(|()| 0)
    })
}

unsafe extern "C" fn op_chown(p: P, uid: t::Uid, gid: t::Gid, fi: Fi) -> c_int {
    call(|fs| {
        let (u, g) = fs.owner();
        // -1 leaves an ID unchanged; anything else but our own is refused.
        if (uid != t::Uid::MAX && uid != u) || (gid != t::Gid::MAX && gid != g) {
            return Err(Fail::Perm);
        }
        // SAFETY: a valid path and file info.
        fs.getattr(unsafe { path(p) }?, unsafe { handle(fi) }).map(|_| 0)
    })
}

unsafe extern "C" fn op_truncate(p: P, size: t::Off, fi: Fi) -> c_int {
    call(|fs| {
        let size = u64::try_from(size).map_err(|_| Fail::Invalid)?;
        // SAFETY: a valid path and file info.
        fs.setattr(unsafe { path(p) }?, unsafe { handle(fi) }, Some(size), None, None)
            .map(|()| 0)
    })
}

/// SAFETY: `fi` is a valid, writable `fuse_file_info`.
unsafe fn opened(fi: Fi, fh: u64) {
    // SAFETY: per the contract.
    let f = unsafe { &mut *fi };
    f.fh = fh;
    // Every read reaches the worker: no page cache outlives the session.
    f.bits |= DIRECT_IO;
}

unsafe extern "C" fn op_open(p: P, fi: Fi) -> c_int {
    call(|fs| {
        // SAFETY: libfuse passes valid file info to open.
        let flags = unsafe { (*fi).flags };
        let write = flags & t::O_ACCMODE != 0;
        // SAFETY: a valid path.
        let fh = fs.open(unsafe { path(p) }?, write, flags & t::O_TRUNC != 0)?;
        // SAFETY: as above.
        unsafe { opened(fi, fh) };
        Ok(0)
    })
}

// mode_t is u16 on macOS and FreeBSD, tv_sec isize on WinFsp.
#[allow(clippy::unnecessary_cast)]
unsafe extern "C" fn op_create(p: P, mode: t::Mode, fi: Fi) -> c_int {
    call(|fs| {
        // SAFETY: a valid path.
        let fh = fs.create(unsafe { path(p) }?, mode as u32 & 0o7777)?;
        // SAFETY: libfuse passes valid file info to create.
        unsafe { opened(fi, fh) };
        Ok(0)
    })
}

unsafe extern "C" fn op_read(_: P, buf: *mut c_char, size: usize, off: t::Off, fi: Fi) -> c_int {
    call(|fs| {
        // SAFETY: valid file info.
        let fh = unsafe { handle(fi) }.ok_or(Fail::BadHandle)?;
        let off = u64::try_from(off).map_err(|_| Fail::Invalid)?;
        let size = u32::try_from(size).unwrap_or(u32::MAX).min(c_int::MAX as u32);
        let data = fs.read(fh, off, size)?;
        let n = data.len().min(size as usize);
        // SAFETY: `buf` holds `size` writable bytes, and n <= size.
        unsafe { std::ptr::copy_nonoverlapping(data.as_ptr(), buf.cast::<u8>(), n) };
        Ok(n as c_int)
    })
}

unsafe extern "C" fn op_write(_: P, buf: *const c_char, size: usize, off: t::Off, fi: Fi) -> c_int {
    call(|fs| {
        // SAFETY: valid file info.
        let fh = unsafe { handle(fi) }.ok_or(Fail::BadHandle)?;
        let off = u64::try_from(off).map_err(|_| Fail::Invalid)?;
        let size = size.min(c_int::MAX as usize);
        let data = if size == 0 || buf.is_null() {
            // An empty write may come with a null buffer, which a slice
            // must never be built from.
            &[][..]
        } else {
            // SAFETY: `buf` is not null and holds `size` readable bytes for
            // the call.
            unsafe { std::slice::from_raw_parts(buf.cast::<u8>(), size) }
        };
        fs.write(fh, off, data).map(|n| n as c_int)
    })
}

unsafe extern "C" fn op_statfs(_: P, out: *mut t::StatVfs) -> c_int {
    call(|fs| {
        let s = fs.statfs()?;
        // SAFETY: `out` is a buffer for us to fill; all-zero is valid.
        let v = unsafe {
            out.write(std::mem::zeroed());
            &mut *out
        };
        v.f_bsize = 4096;
        v.f_frsize = 4096;
        v.f_blocks = s.blocks as _;
        v.f_bfree = s.bfree as _;
        v.f_bavail = s.bavail as _;
        v.f_files = s.files as _;
        v.f_ffree = s.ffree as _;
        v.f_favail = s.ffree as _;
        v.f_namemax = 255;
        Ok(0)
    })
}

unsafe extern "C" fn op_flush(_: P, fi: Fi) -> c_int {
    // SAFETY: valid file info.
    call(|fs| fs.flush(unsafe { handle(fi) }.ok_or(Fail::BadHandle)?).map(|()| 0))
}

unsafe extern "C" fn op_fsync(_: P, _: c_int, fi: Fi) -> c_int {
    // SAFETY: valid file info.
    call(|fs| fs.flush(unsafe { handle(fi) }.ok_or(Fail::BadHandle)?).map(|()| 0))
}

unsafe extern "C" fn op_release(_: P, fi: Fi) -> c_int {
    // SAFETY: valid file info.
    call(|fs| fs.release(unsafe { handle(fi) }.ok_or(Fail::BadHandle)?).map(|()| 0))
}

unsafe extern "C" fn op_opendir(p: P, _: Fi) -> c_int {
    // SAFETY: a valid path.
    call(|fs| fs.opendir(unsafe { path(p) }?).map(|()| 0))
}

unsafe extern "C" fn op_readdir(p: P, buf: *mut c_void, filler: Filler, _: t::Off, _: Fi, _: c_int) -> c_int {
    call(|fs| {
        let filler = filler.ok_or(Fail::Io)?;
        // SAFETY: a valid path.
        let names = fs.readdir(unsafe { path(p) }?)?;
        for n in [".".to_string(), "..".to_string()].into_iter().chain(names) {
            let Ok(c) = CString::new(n) else { continue };
            // SAFETY: the filler and buffer libfuse gave us, with a valid
            // name, no attributes and offset 0 (the whole listing at once).
            if unsafe { filler(buf, c.as_ptr(), std::ptr::null(), 0, 0) } != 0 {
                break;
            }
        }
        Ok(0)
    })
}

/// Settings that are not mount options in libfuse 3: a file removed while
/// open stays reachable by its handle (never renamed to `.fuse_hidden…`),
/// no page cache, and attributes trusted for one second.
unsafe extern "C" fn op_init(_: *mut c_void, cfg: *mut Config) -> *mut c_void {
    // SAFETY: libfuse passes its configuration for us to adjust, valid for
    // the call; only fields of the common prefix are written.
    if let Some(c) = unsafe { cfg.as_mut() } {
        c.hard_remove = 1;
        c.direct_io = 1;
        c.kernel_cache = 0;
        c.entry_timeout = 1.0;
        c.attr_timeout = 1.0;
        c.negative_timeout = 0.0;
    }
    // The private data stays null: the callbacks use FS.
    std::ptr::null_mut()
}

unsafe extern "C" fn op_destroy(_: *mut c_void) {
    call(|fs| {
        fs.destroy();
        Ok(0)
    });
}

/// `UTIME_OMIT` (keep) and `UTIME_NOW`; `None` for an ordinary time.
#[cfg(unix)]
fn special(t: &t::Timespec) -> Option<Option<SystemTime>> {
    match t.tv_nsec {
        libc::UTIME_OMIT => Some(None),
        libc::UTIME_NOW => Some(Some(SystemTime::now())),
        _ => None,
    }
}

/// WinFsp passes ordinary times only.
#[cfg(windows)]
fn special(_: &t::Timespec) -> Option<Option<SystemTime>> {
    None
}

// mode_t is u16 on macOS and FreeBSD, tv_sec isize on WinFsp.
#[allow(clippy::unnecessary_cast)]
unsafe extern "C" fn op_utimens(p: P, tv: *const t::Timespec, fi: Fi) -> c_int {
    call(|fs| {
        let mtime = if tv.is_null() {
            Some(SystemTime::now())
        } else {
            // SAFETY: tv points to two timespecs, access then modification.
            let m = unsafe { &*tv.add(1) };
            special(m).unwrap_or_else(|| {
                let d = std::time::Duration::new(m.tv_sec.unsigned_abs() as u64, m.tv_nsec.clamp(0, 999_999_999) as u32);
                Some(if m.tv_sec < 0 {
                    SystemTime::UNIX_EPOCH - d
                } else {
                    SystemTime::UNIX_EPOCH + d
                })
            })
        };
        // SAFETY: a valid path and file info.
        fs.setattr(unsafe { path(p) }?, unsafe { handle(fi) }, None, None, mtime)
            .map(|()| 0)
    })
}

static OPERATIONS: Operations = Operations {
    getattr: Some(op_getattr),
    readlink: None,
    mknod: None,
    mkdir: Some(op_mkdir),
    unlink: Some(op_unlink),
    rmdir: Some(op_rmdir),
    symlink: None,
    rename: Some(op_rename),
    link: None,
    chmod: Some(op_chmod),
    chown: Some(op_chown),
    truncate: Some(op_truncate),
    open: Some(op_open),
    read: Some(op_read),
    write: Some(op_write),
    statfs: Some(op_statfs),
    flush: Some(op_flush),
    release: Some(op_release),
    fsync: Some(op_fsync),
    setxattr: None,
    getxattr: None,
    listxattr: None,
    removexattr: None,
    opendir: Some(op_opendir),
    readdir: Some(op_readdir),
    releasedir: None,
    fsyncdir: None,
    init: Some(op_init),
    destroy: Some(op_destroy),
    access: None,
    create: Some(op_create),
    lock: None,
    utimens: Some(op_utimens),
};

/// WinFsp's `struct fsp_fuse_env` for the Microsoft C runtime ('W').
#[cfg(windows)]
#[repr(C)]
struct Env {
    environment: c_uint,
    memalloc: unsafe extern "C" fn(usize) -> *mut c_void,
    memfree: unsafe extern "C" fn(*mut c_void),
    daemonize: unsafe extern "C" fn(c_int) -> c_int,
    set_signal_handlers: unsafe extern "C" fn(*mut c_void) -> c_int,
    conv_to_win_path: Unused,
    winpid_to_pid: Unused,
    reserved: [Unused; 2],
}

#[cfg(windows)]
unsafe extern "C" {
    fn malloc(n: usize) -> *mut c_void;
    fn free(p: *mut c_void);
}

type F = *mut c_void;

/// The library and its functions, loaded once.
struct Api {
    _lib: libloading::Library,
    #[cfg(windows)]
    env: Env,
    #[cfg(unix)]
    new: unsafe extern "C" fn(*mut Args, *const Operations, usize, *mut c_void) -> F,
    #[cfg(unix)]
    mount: unsafe extern "C" fn(F, P) -> c_int,
    #[cfg(unix)]
    looped: unsafe extern "C" fn(F) -> c_int,
    /// The multi-threaded loop taking `clone_fd`, where the library has it.
    #[cfg(unix)]
    looped_mt: Option<unsafe extern "C" fn(F, c_int) -> c_int>,
    #[cfg(unix)]
    exit: unsafe extern "C" fn(F),
    #[cfg(unix)]
    unmount: unsafe extern "C" fn(F),
    #[cfg(unix)]
    destroy: unsafe extern "C" fn(F),
    #[cfg(windows)]
    new: unsafe extern "C" fn(*const Env, *mut Args, *const Operations, usize, *mut c_void) -> F,
    #[cfg(windows)]
    mount: unsafe extern "C" fn(*const Env, F, P) -> c_int,
    #[cfg(windows)]
    looped: unsafe extern "C" fn(*const Env, F) -> c_int,
    #[cfg(windows)]
    looped_mt: Option<unsafe extern "C" fn(*const Env, F, c_int) -> c_int>,
    #[cfg(windows)]
    exit: unsafe extern "C" fn(*const Env, F),
    #[cfg(windows)]
    unmount: unsafe extern "C" fn(*const Env, F),
    #[cfg(windows)]
    destroy: unsafe extern "C" fn(*const Env, F),
}

// SAFETY: the function pointers are plain code addresses and the library
// stays loaded for the life of the process; the C functions are documented
// as callable from any thread (fuse_exit and fuse_unmount in particular).
unsafe impl Send for Api {}
unsafe impl Sync for Api {}

static API: OnceLock<Api> = OnceLock::new();
/// The mounted filesystem, for [`exit`], while its handle is alive:
/// [`Mount::run`] takes it out before destroying the handle, and `exit`
/// calls the library with the lock held, so it never uses a freed one.
static MOUNTED: std::sync::Mutex<Option<Handle>> = std::sync::Mutex::new(None);

#[derive(Clone, Copy)]
struct Handle(F);
// SAFETY: `struct fuse` is used from the loop thread and, through
// fuse_exit, from others, which libfuse allows.
unsafe impl Send for Handle {}
unsafe impl Sync for Handle {}

fn candidates() -> Vec<std::ffi::OsString> {
    if let Some(p) = std::env::var_os("VAULT_LIBFUSE").filter(|p| !p.is_empty()) {
        return vec![p];
    }
    #[cfg(target_os = "linux")]
    let names = ["libfuse3.so.4", "libfuse3.so.3"];
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd"))]
    let names = ["libfuse3.so.4", "libfuse3.so.3", "/usr/local/lib/libfuse3.so"];
    #[cfg(target_vendor = "apple")]
    let names = [
        "/usr/local/lib/libfuse3.4.dylib",
        "/usr/local/lib/libfuse3.dylib",
        // Not libfuse-t.dylib: that is FUSE-T's libfuse 2 library, whose
        // `fuse_new` and `fuse_mount` take different arguments.
    ];
    #[cfg(windows)]
    return {
        // Never the bare name: the search order includes the current
        // directory. WinFsp installs into Program Files (x86)\WinFsp\bin.
        let dll = if cfg!(target_arch = "aarch64") {
            "winfsp-a64.dll"
        } else if cfg!(target_arch = "x86_64") {
            "winfsp-x64.dll"
        } else {
            "winfsp-x86.dll"
        };
        let base = std::env::var_os("ProgramFiles(x86)")
            .or_else(|| std::env::var_os("ProgramFiles"))
            .unwrap_or_else(|| r"C:\Program Files (x86)".into());
        vec![std::path::PathBuf::from(base).join("WinFsp").join("bin").join(dll).into_os_string()]
    };
    #[cfg(not(windows))]
    names.into_iter().map(Into::into).collect()
}

/// Which FUSE library would be used, for `vault doctor`.
pub fn available() -> io::Result<String> {
    load()?;
    Ok(LOADED.get().cloned().unwrap_or_default())
}

static LOADED: OnceLock<String> = OnceLock::new();

fn load() -> io::Result<&'static Api> {
    if let Some(a) = API.get() {
        return Ok(a);
    }
    let mut last = None;
    for name in candidates() {
        // SAFETY: loading a FUSE library runs its initialisers, which only
        // set up its own state.
        match unsafe { libloading::Library::new(&name) } {
            Ok(lib) => {
                let api = bind(lib).map_err(|e| io::Error::other(format!("{}: {e}", name.to_string_lossy())))?;
                let _ = LOADED.set(name.to_string_lossy().into_owned());
                return Ok(API.get_or_init(|| api));
            }
            Err(e) => last = Some(e),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!(
            "no FUSE library found ({}); {}",
            last.map_or_else(String::new, |e| e.to_string()),
            INSTALL
        ),
    ))
}

#[cfg(target_os = "linux")]
const INSTALL: &str = "install libfuse 3 (the fuse3 package)";
#[cfg(any(target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd"))]
const INSTALL: &str = "install fusefs-libs3 and load the fusefs kernel module";
#[cfg(target_vendor = "apple")]
const INSTALL: &str = "install macFUSE (macfuse.github.io) or FUSE-T (fuse-t.org)";
#[cfg(windows)]
const INSTALL: &str = "install WinFsp (winfsp.dev)";

/// The first of `names` that `lib` exports, read as `T`.
///
/// SAFETY: `T` must be the symbol's true type.
unsafe fn get<T: Copy>(lib: &libloading::Library, names: &[&str]) -> Result<T, libloading::Error> {
    let mut err = None;
    for n in names {
        // SAFETY: per the contract.
        match unsafe { lib.get::<T>(n.as_bytes()) } {
            Ok(s) => return Ok(*s),
            Err(e) => err = Some(e),
        }
    }
    Err(err.expect("at least one name"))
}

fn bind(lib: libloading::Library) -> Result<Api, libloading::Error> {
    // SAFETY: each symbol is read with the type its header declares
    // (`fuse_new_31` is libfuse's 3.1 `fuse_new`, the one taking no mount
    // point; other libraries export that as `fuse_new`).
    unsafe {
        #[cfg(unix)]
        let api = Api {
            // A library that also exports `fuse_new_compat25` is libfuse 2,
            // where plain `fuse_new` has another signature: calling it
            // through this one would be undefined behaviour.
            new: if get::<unsafe extern "C" fn()>(&lib, &["fuse_new_compat25"]).is_ok() {
                get(&lib, &["fuse_new_31"])?
            } else {
                get(&lib, &["fuse_new_31", "fuse_new"])?
            },
            mount: get(&lib, &["fuse_mount"])?,
            looped: get(&lib, &["fuse_loop"])?,
            // Only the 3.0 signature, by its own name: plain `fuse_loop_mt`
            // is a different function in libfuse 3.0, 3.2 and 3.12.
            looped_mt: get(&lib, &["fuse_loop_mt_31"]).ok(),
            exit: get(&lib, &["fuse_exit"])?,
            unmount: get(&lib, &["fuse_unmount"])?,
            destroy: get(&lib, &["fuse_destroy"])?,
            _lib: lib,
        };
        #[cfg(windows)]
        let api = Api {
            env: Env {
                environment: b'W' as c_uint,
                memalloc: malloc,
                memfree: free,
                daemonize: get(&lib, &["fsp_fuse_daemonize"])?,
                set_signal_handlers: get(&lib, &["fsp_fuse_set_signal_handlers"])?,
                conv_to_win_path: None,
                winpid_to_pid: None,
                reserved: [None; 2],
            },
            new: get(&lib, &["fsp_fuse3_new"])?,
            mount: get(&lib, &["fsp_fuse3_mount"])?,
            looped: get(&lib, &["fsp_fuse3_loop"])?,
            looped_mt: get(&lib, &["fsp_fuse3_loop_mt_31"]).ok(),
            exit: get(&lib, &["fsp_fuse3_exit"])?,
            unmount: get(&lib, &["fsp_fuse3_unmount"])?,
            destroy: get(&lib, &["fsp_fuse3_destroy"])?,
            _lib: lib,
        };
        Ok(api)
    }
}

/// Calls an API function, adding WinFsp's environment argument.
macro_rules! api {
    ($a:expr, $f:ident, $($arg:expr),*) => {{
        #[cfg(unix)]
        let r = ($a.$f)($($arg),*);
        #[cfg(windows)]
        let r = ($a.$f)(&$a.env, $($arg),*);
        r
    }};
}

/// A mounted filesystem whose loop has not run yet.
pub struct Mount {
    api: &'static Api,
    f: Handle,
}

/// Mounts `fs` at `mnt` with mount options `opts` (`-o` syntax); one per
/// process. The loop runs in [`Mount::run`].
pub fn mount(mnt: &Path, opts: &str, fs: Box<dyn Ops>) -> io::Result<Mount> {
    let api = load()?;
    if FS.set(fs).is_err() {
        return Err(io::Error::other("a filesystem is already mounted in this process"));
    }
    let c = |s: &str| CString::new(s).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput));
    let mnt_c = c(mnt.to_str().ok_or_else(|| io::Error::other("the mount point is not valid UTF-8"))?)?;
    // argv lives for the process: libfuse may keep pointers into it.
    let argv: &'static mut [*mut c_char] = Box::leak(Box::new([
        c("vault")?.into_raw(),
        c("-o")?.into_raw(),
        c(opts)?.into_raw(),
        std::ptr::null_mut(),
    ]));
    let mut args = Args {
        argc: 3,
        argv: argv.as_mut_ptr(),
        allocated: 0,
    };
    // SAFETY: valid arguments, our static operations with their true size,
    // no private data (the callbacks use FS).
    let f = unsafe {
        api!(
            api,
            new,
            &mut args,
            &OPERATIONS,
            std::mem::size_of::<Operations>(),
            std::ptr::null_mut()
        )
    };
    if f.is_null() {
        return Err(io::Error::other("the FUSE library refused the options"));
    }
    // SAFETY: `f` was just created; the mount point is a valid C string.
    if unsafe { api!(api, mount, f, mnt_c.as_ptr()) } != 0 {
        // SAFETY: not mounted, not used again.
        unsafe { api!(api, destroy, f) };
        return Err(io::Error::other(format!("cannot mount {}", mnt.display())));
    }
    *MOUNTED.lock().unwrap_or_else(|e| e.into_inner()) = Some(Handle(f));
    Ok(Mount { api, f: Handle(f) })
}

impl Mount {
    /// Serves until unmounted or [`exit`], on several threads where the
    /// library can (the operations are `Sync`); then unmounts and
    /// destroys, which calls [`Ops::destroy`].
    pub fn run(self) {
        let (api, f) = (self.api, self.f.0);
        // SAFETY: `f` is mounted; the loop and the teardown are started
        // from this thread only, once; the loop returns after its threads.
        unsafe {
            match api.looped_mt {
                Some(mt) => {
                    #[cfg(unix)]
                    let r = mt(f, 0);
                    #[cfg(windows)]
                    let r = mt(&api.env, f, 0);
                    r
                }
                None => api!(api, looped, f),
            };
        }
        // Before the handle is freed: an `exit` in progress finishes
        // first, and a later one finds nothing to use.
        MOUNTED.lock().unwrap_or_else(|e| e.into_inner()).take();
        // SAFETY: the loop has returned and this thread is the only user
        // of `f` left (`exit` can no longer reach it); unmounted, then
        // destroyed, once.
        unsafe {
            api!(api, unmount, f);
            api!(api, destroy, f);
        }
    }
}

/// Asks the running loop to stop (WinFsp stops at once; libfuse at its
/// next request, so on Unix the caller unmounts as well). False when
/// nothing is mounted, or the loop has already ended and the filesystem
/// is being torn down.
pub fn exit() -> bool {
    // Held across the call: `Mount::run` cannot destroy the handle
    // meanwhile.
    let mounted = MOUNTED.lock().unwrap_or_else(|e| e.into_inner());
    match (API.get(), *mounted) {
        (Some(api), Some(f)) => {
            // SAFETY: fuse_exit only sets a flag (or, on WinFsp, signals the
            // dispatcher) and may be called from any thread; the handle is
            // alive, since `run` takes it from MOUNTED, under the lock held
            // here, before destroying it.
            unsafe { api!(api, exit, f.0) };
            true
        }
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn file_info_offsets_match_the_headers() {
        assert_eq!(std::mem::offset_of!(FileInfo, fh), 16);
        assert_eq!(std::mem::offset_of!(FileInfo, bits), 4);
        assert_eq!(std::mem::offset_of!(Args, argv), 8);
        assert_eq!(std::mem::offset_of!(Config, entry_timeout), 24);
        assert_eq!(std::mem::offset_of!(Config, hard_remove), 60);
        assert_eq!(std::mem::offset_of!(Config, kernel_cache), 76);
        // getattr … utimens: 33 pointers.
        assert_eq!(std::mem::size_of::<Operations>(), 33 * std::mem::size_of::<usize>());
    }

    #[test]
    fn exit_without_a_mount_does_nothing() {
        assert!(!exit());
    }

    #[test]
    fn errnos_are_negative_and_distinct() {
        let all = [
            Fail::NotFound,
            Fail::Exists,
            Fail::NotDir,
            Fail::IsDir,
            Fail::NotEmpty,
            Fail::Invalid,
            Fail::Access,
            Fail::Perm,
        ];
        let mut v: Vec<_> = all.iter().map(|&f| errno(f)).collect();
        assert!(v.iter().all(|&e| e > 0));
        v.sort();
        v.dedup();
        assert_eq!(v.len(), all.len());
    }
}
