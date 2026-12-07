// SPDX-License-Identifier: GPL-3.0-or-later

//! Filesystem primitives with the guarantees the store and extraction need.
//!
//! - [`publish`] moves a finished temporary file to its final name without
//!   ever replacing anything there, symlinks (dangling or not) included:
//!   `renameat2(RENAME_NOREPLACE)` on Linux, `renameatx_np(RENAME_EXCL)` on
//!   macOS, `link`+`unlink` on other Unix systems and when a Linux
//!   filesystem lacks RENAME_NOREPLACE, and `MoveFileExW` without
//!   `MOVEFILE_REPLACE_EXISTING` on Windows. There is no check-then-rename
//!   fallback: if no atomic primitive works, publishing fails.
//! - [`Dir`] creates and publishes files relative to an open directory. On
//!   Unix every path component below the chosen destination is opened with
//!   `O_NOFOLLOW|O_DIRECTORY`, so a symlink planted inside the destination
//!   cannot redirect extraction elsewhere. Windows has no `openat`; there
//!   each component is checked not to be a symlink or junction before use,
//!   which narrows but does not close the race (see SECURITY.md).
//! - [`sync_dir`] makes a directory's entries durable where the OS allows
//!   it (Unix). Windows offers no directory fsync through these APIs; NTFS
//!   journals metadata, and that is the durability on offer there.

use std::ffi::OsStr;
use std::fs::{File, OpenOptions};
use std::io;
use std::path::{Path, PathBuf};

#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

pub fn create_private_dir_all(p: &Path) -> io::Result<()> {
    let mut b = std::fs::DirBuilder::new();
    b.recursive(true);
    #[cfg(unix)]
    b.mode(0o700);
    b.create(p)
}

pub fn create_private_dir(p: &Path) -> io::Result<()> {
    #[cfg_attr(not(unix), allow(unused_mut))]
    let mut b = std::fs::DirBuilder::new();
    #[cfg(unix)]
    b.mode(0o700);
    b.create(p)
}

/// Creates a new file readable only by its owner; fails if `p` exists.
pub fn create_new_private(p: &Path) -> io::Result<File> {
    let mut o = OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    o.mode(0o600);
    o.open(p)
}

/// Opens an existing file of the vault for reading. The last path
/// component is never followed if it is a symlink, a FIFO or device there
/// cannot block the open, and anything but a regular file is refused: the
/// storage host can plant such things where a marker, lock, record or
/// object belongs. `noatime` asks Linux not to update the access time.
pub fn open_regular(p: &Path, noatime: bool) -> io::Result<File> {
    #[cfg(unix)]
    let f = {
        use rustix::fs::OFlags;
        let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK;
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let flags = if noatime { flags | OFlags::NOATIME } else { flags };
        let _ = noatime;
        match OpenOptions::new().read(true).custom_flags(flags.bits() as i32).open(p) {
            Ok(f) => f,
            Err(e) => {
                // ELOOP (EMLINK on some systems) is how O_NOFOLLOW refuses.
                let link = std::fs::symlink_metadata(p).is_ok_and(|m| m.file_type().is_symlink());
                return Err(if link { not_regular() } else { e });
            }
        }
    };
    // Windows has no O_NOFOLLOW through these APIs and no FIFOs in a
    // directory; the check narrows the race without closing it.
    #[cfg(not(unix))]
    let f = {
        let _ = noatime;
        if std::fs::symlink_metadata(p)?.file_type().is_symlink() {
            return Err(not_regular());
        }
        File::open(p)?
    };
    require_regular(&f)?;
    Ok(f)
}

/// Refuses an open file that is not a regular file.
pub fn require_regular(f: &File) -> io::Result<()> {
    if f.metadata()?.is_file() { Ok(()) } else { Err(not_regular()) }
}

fn not_regular() -> io::Error {
    io::Error::other("not a regular file")
}

/// The whole of a small file, opened as [`open_regular`] does, reading at
/// most `limit + 1` bytes: a result longer than `limit` means the file is
/// larger than anything valid.
pub fn read_limited(p: &Path, limit: usize) -> io::Result<Vec<u8>> {
    use io::Read;
    let mut b = Vec::new();
    open_regular(p, false)?.take(limit as u64 + 1).read_to_end(&mut b)?;
    Ok(b)
}

pub fn sync_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        File::open(dir)?.sync_all()
    }
    #[cfg(not(unix))]
    {
        let _ = dir;
        Ok(())
    }
}

/// Sets a path's access and modification times to the Unix epoch,
/// following symlinks, as Go's `os.Chtimes(p, epoch, epoch)`.
pub fn set_epoch(p: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use rustix::fs::{AtFlags, CWD, Timespec, Timestamps, utimensat};
        let z = Timespec { tv_sec: 0, tv_nsec: 0 };
        utimensat(
            CWD,
            p,
            &Timestamps {
                last_access: z,
                last_modification: z,
            },
            AtFlags::empty(),
        )?;
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let f = open_for_times(p)?;
        f.set_times(
            std::fs::FileTimes::new()
                .set_accessed(std::time::UNIX_EPOCH)
                .set_modified(std::time::UNIX_EPOCH),
        )
    }
}

#[cfg(windows)]
fn open_for_times(p: &Path) -> io::Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_ATTRIBUTES};
    OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(p)
}

#[cfg(not(any(unix, windows)))]
fn open_for_times(p: &Path) -> io::Result<File> {
    OpenOptions::new().write(true).open(p)
}

fn random_suffix() -> String {
    let b: [u8; 8] = crate::rng::os().array();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// Creates `dir/<prefix><random>` exclusively, mode 0600.
pub fn create_temp(dir: &Path, prefix: &str) -> io::Result<(File, PathBuf)> {
    loop {
        let p = dir.join(format!("{prefix}{}", random_suffix()));
        match create_new_private(&p) {
            Ok(f) => return Ok((f, p)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
}

/// What [`can_publish`] found a directory's filesystem unable to do.
pub const NO_PUBLISH: &str = "this filesystem cannot store changes safely: it has neither an atomic no-replace rename nor hard links (exFAT and FAT volumes on macOS are like this)";

/// Whether a file can be published in `dir` without ever replacing one:
/// tries it with an empty temporary file, which is removed again. `false`
/// only when the filesystem lacks both primitives; any other failure
/// (permissions, a full disk) is the caller's error to report.
pub fn can_publish(dir: &Path) -> io::Result<bool> {
    let (f, tmp) = create_temp(dir, ".probe-")?;
    drop(f);
    let dst = dir.join(format!(".probe-{}", random_suffix()));
    let r = publish_inner(&tmp, &dst);
    let _ = std::fs::remove_file(&tmp);
    let _ = std::fs::remove_file(&dst);
    match r {
        Ok(()) => Ok(true),
        Err(e) if unsupported(&e) => Ok(false),
        Err(e) => Err(e),
    }
}

/// Whether `e` is [`no_atomic`]'s: the rename flag is unsupported and the
/// hard link failed too.
fn unsupported(e: &io::Error) -> bool {
    e.kind() == io::ErrorKind::Unsupported || e.to_string().starts_with(NO_ATOMIC)
}

#[cfg(not(windows))]
const NO_ATOMIC: &str = "this filesystem offers no atomic no-replace rename or hard link";
#[cfg(windows)]
const NO_ATOMIC: &str = "\0";

fn exists_error(dst: &Path) -> io::Error {
    io::Error::new(io::ErrorKind::AlreadyExists, format!("{} already exists", dst.display()))
}

/// Renames `tmp` to `dst` only if `dst` does not exist (in any form). On
/// failure `tmp` is left for the caller to remove.
pub fn publish(tmp: &Path, dst: &Path) -> io::Result<()> {
    let r = publish_inner(tmp, dst);
    match r {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Err(exists_error(dst)),
        r => r,
    }
}

#[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
fn publish_inner(tmp: &Path, dst: &Path) -> io::Result<()> {
    use rustix::fs::{CWD, RenameFlags, renameat_with};
    match renameat_with(CWD, tmp, CWD, dst, RenameFlags::NOREPLACE) {
        Ok(()) => Ok(()),
        Err(e) if e == rustix::io::Errno::INVAL || e == rustix::io::Errno::NOSYS || e == rustix::io::Errno::NOTSUP => {
            link_publish(tmp, dst)
        }
        Err(e) => Err(e.into()),
    }
}

#[cfg(all(unix, not(any(target_os = "linux", target_os = "android", target_vendor = "apple"))))]
fn publish_inner(tmp: &Path, dst: &Path) -> io::Result<()> {
    link_publish(tmp, dst)
}

#[cfg(not(any(unix, windows)))]
fn publish_inner(tmp: &Path, dst: &Path) -> io::Result<()> {
    link_publish(tmp, dst)
}

/// `link` never replaces an existing name, so link-then-unlink is an
/// atomic no-clobber publish wherever hard links work.
#[cfg(not(windows))]
fn link_publish(tmp: &Path, dst: &Path) -> io::Result<()> {
    std::fs::hard_link(tmp, dst).map_err(no_atomic)?;
    // The data is safely at dst; failing to drop the temporary name is only
    // worth a warning.
    if let Err(e) = std::fs::remove_file(tmp) {
        eprintln!(
            "vault: could not remove temporary file {}: {}",
            tmp.display(),
            crate::util::io_reason(&e)
        );
    }
    Ok(())
}

/// A filesystem with neither RENAME_NOREPLACE nor hard links cannot publish
/// without risking a replace; say so rather than fall back.
#[cfg(not(windows))]
fn no_atomic(e: io::Error) -> io::Error {
    if e.kind() == io::ErrorKind::AlreadyExists {
        return e;
    }
    io::Error::new(e.kind(), format!("{NO_ATOMIC} ({})", crate::util::io_reason(&e)))
}

#[cfg(windows)]
fn publish_inner(tmp: &Path, dst: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};
    let w = |p: &Path| -> Vec<u16> { p.as_os_str().encode_wide().chain(Some(0)).collect() };
    let (a, b) = (w(tmp), w(dst));
    // SAFETY: both arguments are NUL-terminated UTF-16 strings that outlive
    // the call; MoveFileExW does not retain them.
    let ok = unsafe { MoveFileExW(a.as_ptr(), b.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
}

/// Sets permission bits as Go's `File.Chmod` does: all of `mode & 0o777`
/// on Unix, only the read-only attribute on Windows.
pub fn set_mode(f: &File, mode: u32) -> io::Result<()> {
    #[cfg(unix)]
    {
        f.set_permissions(std::fs::Permissions::from_mode(mode & 0o777))
    }
    #[cfg(not(unix))]
    {
        let mut p = f.metadata()?.permissions();
        p.set_readonly(mode & 0o200 == 0);
        f.set_permissions(p)
    }
}

/// A destination directory that files are created and published inside
/// without following symlinks below it.
pub struct Dir {
    path: PathBuf,
    #[cfg(unix)]
    fd: rustix::fd::OwnedFd,
}

impl Dir {
    /// Opens the chosen destination itself; a symlink here is followed,
    /// because the user named it. An empty path is the current directory
    /// (and names inside it are shown without a "./").
    pub fn open(path: &Path) -> io::Result<Dir> {
        let real = if path.as_os_str().is_empty() { Path::new(".") } else { path };
        #[cfg(unix)]
        {
            use rustix::fs::{CWD, Mode, OFlags, openat};
            let fd = openat(CWD, real, OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC, Mode::empty())?;
            Ok(Dir {
                path: path.to_path_buf(),
                fd,
            })
        }
        #[cfg(not(unix))]
        {
            if !std::fs::metadata(real)?.is_dir() {
                return Err(io::Error::new(
                    io::ErrorKind::NotADirectory,
                    format!("{} is not a directory", path.display()),
                ));
            }
            Ok(Dir { path: path.to_path_buf() })
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Opens (creating with mode 0700 if missing) the subdirectory `name`,
    /// refusing a symlink or anything that is not a directory.
    pub fn subdir(&self, name: &OsStr) -> io::Result<Dir> {
        check_component(name)?;
        let path = self.path.join(name);
        #[cfg(unix)]
        {
            use rustix::fs::{Mode, OFlags, mkdirat, openat};
            let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
            let open = || openat(&self.fd, name, flags, Mode::empty());
            let fd = match open() {
                Ok(fd) => fd,
                Err(rustix::io::Errno::NOENT) => {
                    match mkdirat(&self.fd, name, Mode::from_raw_mode(0o700)) {
                        Ok(()) | Err(rustix::io::Errno::EXIST) => {}
                        Err(e) => return Err(e.into()),
                    }
                    open().map_err(|e| refuse(e, &path))?
                }
                Err(e) => return Err(refuse(e, &path)),
            };
            Ok(Dir { path, fd })
        }
        #[cfg(not(unix))]
        {
            match std::fs::symlink_metadata(&path) {
                Ok(m) if m.is_dir() && !m.file_type().is_symlink() && !is_reparse(&m) => {}
                Ok(_) => {
                    return Err(io::Error::other(format!("{} is not a directory, or is a link", path.display())));
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => match create_private_dir(&path) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => return self.subdir(name),
                    Err(e) => return Err(e),
                },
                Err(e) => return Err(e),
            }
            Ok(Dir { path })
        }
    }

    /// Creates a private temporary file in this directory.
    pub fn create_temp(&self, prefix: &str) -> io::Result<(File, std::ffi::OsString)> {
        loop {
            let name: std::ffi::OsString = format!("{prefix}{}", random_suffix()).into();
            #[cfg(unix)]
            let r = {
                use rustix::fs::{Mode, OFlags, openat};
                openat(
                    &self.fd,
                    &name,
                    OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC,
                    Mode::from_raw_mode(0o600),
                )
                .map(File::from)
                .map_err(io::Error::from)
            };
            #[cfg(not(unix))]
            let r = create_new_private(&self.path.join(&name));
            match r {
                Ok(f) => return Ok((f, name)),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
    }

    /// Publishes `tmp` as `name` in this directory, never replacing
    /// anything already there.
    pub fn publish(&self, tmp: &OsStr, name: &OsStr) -> io::Result<()> {
        check_component(name)?;
        let dst = self.path.join(name);
        #[cfg(any(target_os = "linux", target_os = "android", target_vendor = "apple"))]
        {
            use rustix::fs::{RenameFlags, renameat_with};
            match renameat_with(&self.fd, tmp, &self.fd, name, RenameFlags::NOREPLACE) {
                Ok(()) => return Ok(()),
                Err(rustix::io::Errno::EXIST) => return Err(exists_error(&dst)),
                Err(e) if e == rustix::io::Errno::INVAL || e == rustix::io::Errno::NOSYS || e == rustix::io::Errno::NOTSUP => {}
                Err(e) => return Err(e.into()),
            }
        }
        #[cfg(unix)]
        {
            use rustix::fs::{AtFlags, linkat, unlinkat};
            match linkat(&self.fd, tmp, &self.fd, name, AtFlags::empty()) {
                Ok(()) => {}
                Err(rustix::io::Errno::EXIST) => return Err(exists_error(&dst)),
                Err(e) => return Err(no_atomic(e.into())),
            }
            if let Err(e) = unlinkat(&self.fd, tmp, AtFlags::empty()) {
                eprintln!("vault: could not remove temporary file {}: {e}", self.path.join(tmp).display());
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            publish(&self.path.join(tmp), &dst)
        }
    }

    pub fn remove(&self, name: &OsStr) -> io::Result<()> {
        #[cfg(unix)]
        {
            rustix::fs::unlinkat(&self.fd, name, rustix::fs::AtFlags::empty())?;
            Ok(())
        }
        #[cfg(not(unix))]
        {
            std::fs::remove_file(self.path.join(name))
        }
    }

    pub fn sync(&self) -> io::Result<()> {
        #[cfg(unix)]
        {
            rustix::fs::fsync(&self.fd)?;
        }
        Ok(())
    }
}

#[cfg(unix)]
fn refuse(e: rustix::io::Errno, path: &Path) -> io::Error {
    if e == rustix::io::Errno::LOOP || e == rustix::io::Errno::NOTDIR {
        io::Error::other(format!(
            "{} is not a directory, or is a symlink; refusing to extract through it",
            path.display()
        ))
    } else {
        e.into()
    }
}

#[cfg(windows)]
fn is_reparse(m: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    m.file_attributes() & windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT != 0
}

#[cfg(not(any(unix, windows)))]
fn is_reparse(_: &std::fs::Metadata) -> bool {
    false
}

/// On Windows, also refuse names NTFS would treat specially: alternate
/// data streams (`a:b`), reserved device names, trailing dots or spaces.
fn windows_safe(name: &OsStr) -> bool {
    if !cfg!(windows) {
        return true;
    }
    let Some(n) = name.to_str() else { return false };
    let stem = n.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$")
        || ((stem.starts_with("COM") || stem.starts_with("LPT")) && stem.len() == 4 && stem.as_bytes()[3].is_ascii_digit());
    !n.contains([':', '<', '>', '"', '|', '?', '*']) && !n.ends_with(['.', ' ']) && !reserved
}

/// A single, plain path component: no separators, not "." or "..".
fn check_component(name: &OsStr) -> io::Result<()> {
    let ok = !name.is_empty()
        && name != "."
        && name != ".."
        && Path::new(name).components().count() == 1
        && matches!(Path::new(name).components().next(), Some(std::path::Component::Normal(_)))
        && windows_safe(name);
    if ok {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("invalid path component {:?}", name),
        ))
    }
}

/// Capacity of the filesystem holding `p`: `(total, free, available)`
/// bytes and free file slots, or `None` if the system will not say.
#[cfg(unix)]
pub fn space(p: &Path) -> Option<(u64, u64, u64, u64)> {
    let s = rustix::fs::statvfs(p).ok()?;
    let f = s.f_frsize;
    Some((s.f_blocks * f, s.f_bfree * f, s.f_bavail * f, s.f_ffree))
}

/// Windows: `GetDiskFreeSpaceExW`; free file slots are not limited.
#[cfg(windows)]
pub fn space(p: &Path) -> Option<(u64, u64, u64, u64)> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW;
    let w: Vec<u16> = p.as_os_str().encode_wide().chain(Some(0)).collect();
    let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
    // SAFETY: a NUL-terminated path and three locals to write.
    (unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, &mut total, &mut free) } != 0).then_some((total, free, avail, u32::MAX as u64))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tmpdir(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("vault-fs-{tag}-{}-{}", std::process::id(), random_suffix()));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn publish_never_replaces() {
        let d = tmpdir("pub");
        let (_, t1) = create_temp(&d, ".t-").unwrap();
        std::fs::write(&t1, b"one").unwrap();
        publish(&t1, &d.join("out")).unwrap();
        let (_, t2) = create_temp(&d, ".t-").unwrap();
        std::fs::write(&t2, b"two").unwrap();
        let e = publish(&t2, &d.join("out")).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(d.join("out")).unwrap(), b"one");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(d.join("nowhere"), d.join("dangling")).unwrap();
            assert_eq!(publish(&t2, &d.join("dangling")).unwrap_err().kind(), io::ErrorKind::AlreadyExists);
            assert!(!d.join("nowhere").exists(), "followed a dangling symlink");
        }
        std::fs::remove_dir_all(d).unwrap();
    }

    /// Many threads race to publish the same name: exactly one wins and
    /// every loser's file is left for it to clean up.
    #[test]
    fn concurrent_publishers() {
        let d = tmpdir("race");
        let wins = std::sync::atomic::AtomicUsize::new(0);
        std::thread::scope(|s| {
            for i in 0..16 {
                let (d, wins) = (&d, &wins);
                s.spawn(move || {
                    let dir = Dir::open(d).unwrap();
                    let (mut f, t) = dir.create_temp(".t-").unwrap();
                    std::io::Write::write_all(&mut f, format!("{i}").as_bytes()).unwrap();
                    match dir.publish(&t, OsStr::new("same")) {
                        Ok(()) => {
                            wins.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        }
                        Err(e) => {
                            assert_eq!(e.kind(), io::ErrorKind::AlreadyExists);
                            dir.remove(&t).unwrap();
                        }
                    }
                });
            }
        });
        assert_eq!(wins.into_inner(), 1);
        assert_eq!(std::fs::read_dir(&d).unwrap().count(), 1);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn subdir_refuses_symlinks() {
        let d = tmpdir("conf");
        let outside = tmpdir("outside");
        std::os::unix::fs::symlink(&outside, d.join("evil")).unwrap();
        let dir = Dir::open(&d).unwrap();
        assert!(dir.subdir(OsStr::new("evil")).is_err());
        assert!(dir.subdir(OsStr::new("..")).is_err());
        assert!(dir.subdir(OsStr::new("a/b")).is_err());
        let sub = dir.subdir(OsStr::new("ok")).unwrap();
        assert!(sub.path().ends_with("ok"));
        std::fs::write(d.join("file"), b"").unwrap();
        assert!(dir.subdir(OsStr::new("file")).is_err());
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0);
        std::fs::remove_dir_all(d).unwrap();
        std::fs::remove_dir_all(outside).unwrap();
    }

    /// An ordinary filesystem can publish, and the probe leaves nothing.
    #[test]
    fn the_publish_probe_leaves_nothing_behind() {
        let t = crate::testutil::TempDir::new("probe");
        assert!(can_publish(&t.0).unwrap());
        assert_eq!(std::fs::read_dir(&t.0).unwrap().count(), 0);
        assert!(unsupported(&no_atomic(io::Error::from(io::ErrorKind::Unsupported))));
        assert!(!unsupported(&io::Error::from(io::ErrorKind::PermissionDenied)));
    }

    /// A planted symlink, FIFO or directory is refused at once; a FIFO
    /// with no writer would otherwise block the open for ever.
    #[cfg(unix)]
    #[test]
    fn open_regular_refuses_links_and_fifos() {
        let d = tmpdir("regular");
        std::fs::write(d.join("real"), b"data").unwrap();
        assert_eq!(read_limited(&d.join("real"), 16).unwrap(), b"data");
        assert_eq!(
            read_limited(&d.join("real"), 2).unwrap().len(),
            3,
            "one byte past the limit, no more"
        );
        std::os::unix::fs::symlink(d.join("real"), d.join("link")).unwrap();
        crate::testutil::fifo(&d.join("fifo"));
        std::fs::create_dir(d.join("dir")).unwrap();
        for name in ["link", "fifo", "dir"] {
            let e = open_regular(&d.join(name), false).unwrap_err();
            assert_eq!(e.to_string(), "not a regular file", "{name}");
        }
        assert_eq!(open_regular(&d.join("absent"), false).unwrap_err().kind(), io::ErrorKind::NotFound);
        std::fs::remove_dir_all(d).unwrap();
    }

    #[test]
    fn epoch_times() {
        let d = tmpdir("epoch");
        let f = d.join("f");
        std::fs::write(&f, b"x").unwrap();
        set_epoch(&f).unwrap();
        set_epoch(&d).unwrap();
        for p in [&f, &d] {
            assert_eq!(std::fs::metadata(p).unwrap().modified().unwrap(), std::time::UNIX_EPOCH);
        }
        std::fs::remove_dir_all(d).unwrap();
    }
}
