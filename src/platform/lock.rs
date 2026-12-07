// SPDX-License-Identifier: GPL-3.0-or-later

//! The vault lock on `DIR/.lock`, interoperable with the Go version on the
//! same store:
//!
//! - Unix: classic POSIX record locks (`fcntl(F_SETLK/F_SETLKW)` over the
//!   whole file), exactly what Go uses. Not `flock(2)`, which does not
//!   exclude `fcntl` locks on Linux, and not OFD locks. The kernel drops
//!   them when the process dies. POSIX record locks belong to the process,
//!   so this process must hold the lock file open only once.
//! - Windows: `LockFileEx` on byte 0, as Go does; released on death.
//! - Elsewhere: an exclusive `O_EXCL` lock file. A crash leaves it behind;
//!   after a minute of waiting the error names it for manual removal.
//!
//! Readers take the lock shared, writers exclusive. If it is held in a
//! conflicting mode, `waiting` is called once and the call blocks.

use std::fs::File;
use std::io;
use std::path::Path;

pub const LOCK_NAME: &str = ".lock";

/// A held lock; dropping it releases the lock.
pub struct Lock {
    _file: Option<File>,
    #[cfg(not(any(unix, windows)))]
    remove: Option<std::path::PathBuf>,
}

impl Drop for Lock {
    fn drop(&mut self) {
        #[cfg(not(any(unix, windows)))]
        if let Some(p) = self.remove.take() {
            let _ = std::fs::remove_file(p);
        }
    }
}

#[cfg(unix)]
fn acquire_with(path: &Path, exclusive: bool, wait: &mut dyn FnMut() -> bool) -> io::Result<Lock> {
    use rustix::fs::{FlockOperation, fcntl_lock};
    use std::os::unix::fs::OpenOptionsExt;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        // A planted symlink is not followed and a planted FIFO cannot
        // block the open; neither is a lock file.
        .custom_flags((rustix::fs::OFlags::NOFOLLOW | rustix::fs::OFlags::NONBLOCK).bits() as i32)
        .open(path)?;
    super::fs::require_regular(&f)?;
    let (try_op, wait_op) = if exclusive {
        (FlockOperation::NonBlockingLockExclusive, FlockOperation::LockExclusive)
    } else {
        (FlockOperation::NonBlockingLockShared, FlockOperation::LockShared)
    };
    match fcntl_lock(&f, try_op) {
        Ok(()) => {}
        Err(e) if e == rustix::io::Errno::AGAIN || e == rustix::io::Errno::ACCESS => {
            if !wait() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            loop {
                match fcntl_lock(&f, wait_op) {
                    Ok(()) => break,
                    Err(rustix::io::Errno::INTR) => continue,
                    Err(e) => return Err(e.into()),
                }
            }
        }
        Err(e) => return Err(e.into()),
    }
    Ok(Lock { _file: Some(f) })
}

/// A shared lock that writes nothing: the lock file is opened read-only,
/// never created, without updating its access time. `Ok(None)` when the
/// vault has no lock file yet (then nothing can be locked without writing,
/// and the caller must say so). Fails at once if a writer holds it.
#[cfg(unix)]
pub fn acquire_read_only(path: &Path) -> io::Result<Option<Lock>> {
    use rustix::fs::{FlockOperation, Mode, OFlags, fcntl_lock, open};
    let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    let fd = open(path, flags | OFlags::NOATIME, Mode::empty()).or_else(|_| open(path, flags, Mode::empty()));
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let fd = open(path, flags, Mode::empty());
    let fd = match fd {
        Ok(fd) => fd,
        Err(rustix::io::Errno::NOENT) => return Ok(None),
        Err(e) => return Err(e.into()),
    };
    let f = File::from(fd);
    super::fs::require_regular(&f)?;
    fcntl_lock(&f, FlockOperation::NonBlockingLockShared)?;
    Ok(Some(Lock { _file: Some(f) }))
}

/// Windows: the lock file opened for reading only, never created, and a
/// shared `LockFileEx` that fails at once if a writer holds it. Unverified.
#[cfg(windows)]
pub fn acquire_read_only(path: &Path) -> io::Result<Option<Lock>> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{LOCKFILE_FAIL_IMMEDIATELY, LockFileEx};
    use windows_sys::Win32::System::IO::OVERLAPPED;
    let f = match std::fs::OpenOptions::new().read(true).open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    // SAFETY: as in `acquire`: a valid handle and a zeroed OVERLAPPED that
    // outlives this synchronous call.
    let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
    // SAFETY: as above.
    if unsafe { LockFileEx(f.as_raw_handle() as _, LOCKFILE_FAIL_IMMEDIATELY, 0, 1, 0, &mut ov) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(Some(Lock { _file: Some(f) }))
}

#[cfg(windows)]
fn acquire_with(path: &Path, exclusive: bool, wait: &mut dyn FnMut() -> bool) -> io::Result<Lock> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::ERROR_LOCK_VIOLATION;
    use windows_sys::Win32::Storage::FileSystem::{LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx};
    use windows_sys::Win32::System::IO::OVERLAPPED;
    let f = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(path)?;
    let flags = if exclusive { LOCKFILE_EXCLUSIVE_LOCK } else { 0 };
    let lock = |flags: u32| -> io::Result<()> {
        // SAFETY: the handle is valid for the life of `f`; the OVERLAPPED is
        // zeroed (offset 0) and outlives this synchronous call.
        let mut ov: OVERLAPPED = unsafe { std::mem::zeroed() };
        let ok = unsafe { LockFileEx(f.as_raw_handle() as _, flags, 0, 1, 0, &mut ov) };
        if ok == 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
    };
    match lock(flags | LOCKFILE_FAIL_IMMEDIATELY) {
        Ok(()) => {}
        Err(e) if e.raw_os_error() == Some(ERROR_LOCK_VIOLATION as i32) => {
            if !wait() {
                return Err(io::ErrorKind::WouldBlock.into());
            }
            lock(flags)?;
        }
        Err(e) => return Err(e),
    }
    Ok(Lock { _file: Some(f) })
}

#[cfg(not(any(unix, windows)))]
fn acquire_with(path: &Path, _exclusive: bool, wait: &mut dyn FnMut() -> bool) -> io::Result<Lock> {
    for i in 0.. {
        match super::fs::create_new_private(path) {
            Ok(_) => {
                return Ok(Lock {
                    _file: None,
                    remove: Some(path.to_path_buf()),
                });
            }
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(e),
        }
        if i == 0 && !wait() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if i == 600 {
            return Err(io::Error::other(format!(
                "vault still locked after a minute; if no other vault process is running, remove {}",
                path.display()
            )));
        }
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    unreachable!()
}

/// Takes the lock at `path`, shared or exclusive, creating the file if
/// needed. If another process holds it, calls `waiting` once and then
/// waits for it.
pub fn acquire(path: &Path, exclusive: bool, waiting: &mut dyn FnMut()) -> io::Result<Lock> {
    acquire_with(path, exclusive, &mut || {
        waiting();
        true
    })
}

/// As `lock_vault`, but never waits: `Ok(None)` if another process holds
/// the lock (a writable mount holds it until it is locked).
pub fn try_lock_vault(root: &Path, exclusive: bool) -> Result<Option<Lock>, String> {
    let path = root.join(LOCK_NAME);
    match acquire_with(&path, exclusive, &mut || false) {
        Ok(l) => Ok(Some(l)),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
        Err(e) if !exclusive && e.kind() == io::ErrorKind::ReadOnlyFilesystem => Ok(Some(Lock {
            _file: None,
            #[cfg(not(any(unix, windows)))]
            remove: None,
        })),
        Err(e) => Err(format!("cannot lock the vault: {}", crate::util::io_msg("lock", &path, &e))),
    }
}

/// Locks the vault at `root`. A shared (reader) lock on a read-only
/// filesystem, where nothing can be writing, proceeds without a lock; every
/// other failure is reported.
pub fn lock_vault(root: &Path, exclusive: bool) -> Result<Lock, String> {
    let path = root.join(LOCK_NAME);
    let mut waiting = || eprintln!("waiting for another vault process to finish (a mounted vault holds it until vault unmount)");
    match acquire(&path, exclusive, &mut waiting) {
        Ok(l) => Ok(l),
        Err(e) if !exclusive && e.kind() == io::ErrorKind::ReadOnlyFilesystem => Ok(Lock {
            _file: None,
            #[cfg(not(any(unix, windows)))]
            remove: None,
        }),
        Err(e) => Err(format!("cannot lock the vault: {}", crate::util::io_msg("lock", &path, &e))),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A symlink or FIFO planted as `.lock` is refused without waiting
    /// and without creating anything through the link.
    #[test]
    fn planted_lock_files_are_refused() {
        let d = crate::testutil::TempDir::new("lock-planted");
        let lock = d.0.join(LOCK_NAME);
        std::os::unix::fs::symlink(d.0.join("elsewhere"), &lock).unwrap();
        assert!(try_lock_vault(&d.0, true).is_err());
        assert!(acquire_read_only(&lock).is_err());
        assert!(!d.0.join("elsewhere").exists(), "created a file through the symlink");
        std::fs::remove_file(&lock).unwrap();
        crate::testutil::fifo(&lock);
        for exclusive in [false, true] {
            let e = try_lock_vault(&d.0, exclusive).err().expect("a FIFO is not a lock file");
            assert!(e.contains("not a regular file"), "{e}");
        }
        assert!(acquire_read_only(&lock).is_err());
        std::fs::remove_file(&lock).unwrap();
        assert!(try_lock_vault(&d.0, true).unwrap().is_some());
    }
}
