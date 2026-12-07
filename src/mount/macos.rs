// SPDX-License-Identifier: GPL-3.0-or-later

//! Mounts on macOS: what the mount table says and how a volume is
//! detached. The system calls are in `platform::mnttab`.

use crate::platform::mnttab::mounted_from;
use std::io;
use std::path::Path;
use std::time::{Duration, Instant};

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
    if let Err(error) = crate::platform::mnttab::unmount(path, force)
        && mounted_from(path)?.is_some()
    {
        return Err(error);
    }
    if mounted_from(path)?.is_some() {
        return Err(io::Error::other("macOS still reports this volume as mounted"));
    }
    Ok(())
}
