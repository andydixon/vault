// SPDX-License-Identifier: GPL-3.0-or-later

use std::ffi::{CStr, CString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::{Duration, Instant};

/// Check the mount table without querying the FUSE-T NFS server or touching
/// a mount point that may be in the middle of detaching.
fn mounted_from(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut entries: Vec<libc::statfs> = Vec::new();
    loop {
        // SAFETY: a null buffer asks the kernel for the number of entries.
        let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        entries.reserve(count as usize + 8);
        let bytes = (entries.capacity() * size_of::<libc::statfs>())
            .try_into()
            .map_err(|_| io::Error::other("mount table is too large"))?;
        // SAFETY: entries has at least bytes of writable capacity.
        let filled = unsafe { libc::getfsstat(entries.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
        if filled < 0 {
            return Err(io::Error::last_os_error());
        }
        let filled = filled as usize;
        if filled >= entries.capacity() {
            entries.reserve(filled + 8);
            continue;
        }
        // SAFETY: getfsstat initialised the returned number of entries.
        unsafe { entries.set_len(filled) };
        return Ok(entries.iter().rev().find_map(|entry| {
            // SAFETY: these statfs fields are fixed-size, NUL-terminated strings written by Darwin.
            let mounted_on = unsafe { CStr::from_ptr(entry.f_mntonname.as_ptr()) };
            if mounted_on.to_bytes() != path.as_os_str().as_bytes() {
                return None;
            }
            let from = unsafe { CStr::from_ptr(entry.f_mntfromname.as_ptr()) };
            Some(from.to_bytes().to_vec())
        }));
    }
}

pub(super) fn is_vault_mount(path: &Path) -> bool {
    mounted_from(path)
        .ok()
        .flatten()
        .is_some_and(|source| source == b"fuse-t:/Vault" || source.windows(b"vault".len()).any(|part| part == b"vault"))
}

pub(super) fn wait_for_mount(path: &Path, limit: Duration) -> io::Result<()> {
    let deadline = Instant::now() + limit;
    loop {
        if mounted_from(path)?.is_some() {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "macOS did not attach the volume"));
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

pub(super) fn unmount(path: &Path, force: bool) -> io::Result<()> {
    // The worker records a canonical mount point before starting FUSE.
    // Pass the mount point directly to Darwin so no shell helper can outlive
    // the worker and detach a newer volume at the same path.
    let target = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // SAFETY: target is a live, NUL-terminated path.
    if unsafe { libc::unmount(target.as_ptr(), if force { libc::MNT_FORCE } else { 0 }) } != 0 {
        let error = io::Error::last_os_error();
        if mounted_from(path)?.is_some() {
            return Err(error);
        }
    }
    if mounted_from(path)?.is_some() {
        return Err(io::Error::other("macOS still reports this volume as mounted"));
    }
    Ok(())
}
