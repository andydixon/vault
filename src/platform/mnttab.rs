// SPDX-License-Identifier: GPL-3.0-or-later

//! macOS's mount table and `unmount(2)`, for `mount/macos.rs`: the two
//! system calls it needs, behind safe functions.

use std::ffi::{CStr, CString};
use std::io;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

/// What is mounted at exactly `path` (the source name of the last such
/// entry), read from the kernel's table without querying any filesystem:
/// neither the FUSE-T NFS server nor a mount point that may be in the
/// middle of detaching is touched.
pub fn mounted_from(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut entries: Vec<libc::statfs> = Vec::new();
    loop {
        // SAFETY: a null buffer of size 0 only asks the kernel for the
        // number of entries; nothing is written.
        let count = unsafe { libc::getfsstat(std::ptr::null_mut(), 0, libc::MNT_NOWAIT) };
        if count < 0 {
            return Err(io::Error::last_os_error());
        }
        entries.reserve(count as usize + 8);
        let bytes = (entries.capacity() * size_of::<libc::statfs>())
            .try_into()
            .map_err(|_| io::Error::other("mount table is too large"))?;
        // SAFETY: `entries` owns `bytes` bytes of writable, suitably
        // aligned capacity, and the kernel writes at most that much.
        let filled = unsafe { libc::getfsstat(entries.as_mut_ptr(), bytes, libc::MNT_NOWAIT) };
        if filled < 0 {
            return Err(io::Error::last_os_error());
        }
        let filled = filled as usize;
        if filled >= entries.capacity() {
            // Possibly cut short by mounts made in between: ask again.
            entries.reserve(filled + 8);
            continue;
        }
        // SAFETY: getfsstat initialised the first `filled` entries, and
        // `filled` is below the capacity (checked above); statfs is plain
        // data with no destructor.
        unsafe { entries.set_len(filled) };
        return Ok(entries.iter().rev().find_map(|entry| {
            // SAFETY: f_mntonname is a fixed-size array inside `entry`
            // that the kernel fills with a NUL-terminated string, so the
            // read stays within it.
            let mounted_on = unsafe { CStr::from_ptr(entry.f_mntonname.as_ptr()) };
            if mounted_on.to_bytes() != path.as_os_str().as_bytes() {
                return None;
            }
            // SAFETY: as for f_mntonname: a NUL-terminated string written
            // by the kernel into a fixed-size array of `entry`.
            let from = unsafe { CStr::from_ptr(entry.f_mntfromname.as_ptr()) };
            Some(from.to_bytes().to_vec())
        }));
    }
}

/// `unmount(2)` on `path`, with `MNT_FORCE` when `force`. The mount point
/// goes straight to the kernel, so no helper process can outlive the
/// caller and detach a newer volume at the same path.
pub fn unmount(path: &Path, force: bool) -> io::Result<()> {
    let target = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    // SAFETY: `target` is a live, NUL-terminated path for the length of
    // the call; unmount keeps no pointer to it.
    if unsafe { libc::unmount(target.as_ptr(), if force { libc::MNT_FORCE } else { 0 }) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_root_is_in_the_mount_table() {
        let root = mounted_from(Path::new("/")).unwrap();
        assert!(root.is_some_and(|from| !from.is_empty()));
        assert_eq!(mounted_from(Path::new("/nonexistent-vault-test")).unwrap(), None);
        // Exactly: a directory inside a mount is not a mount point.
        assert_eq!(mounted_from(&std::env::temp_dir().join("vault-not-a-mount")).unwrap(), None);
    }

    #[test]
    fn unmounting_nothing_is_an_error() {
        assert!(unmount(Path::new("/nonexistent-vault-test"), false).is_err());
        assert!(unmount(Path::new("/nonexistent\0vault"), false).is_err());
    }
}
