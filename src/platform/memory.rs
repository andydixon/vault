// SPDX-License-Identifier: GPL-3.0-or-later

//! Locked, non-dumpable memory for the agent's secret.
//!
//! [`LockedBuf`] is an anonymous private mapping of whole pages: it never
//! moves or grows, it is `mlock`ed (kept out of swap) before any secret is
//! written into it and, on Linux, excluded from core dumps with
//! `MADV_DONTDUMP`. On drop it is cleared with volatile writes, unlocked and
//! unmapped, in that order. Every system call result is checked; a failure
//! is an error, never a silent downgrade.
//!
//! [`harden_process`] sets the core-file size limit to zero and, on Linux,
//! `PR_SET_DUMPABLE` to 0, which also stops same-user `ptrace` and
//! `/proc/PID/mem` access. Other Unix systems get the rlimit only. Windows
//! is not supported by the agent (see SECURITY.md).

#[cfg(unix)]
use std::io;

#[cfg(unix)]
pub struct LockedBuf {
    ptr: std::ptr::NonNull<u8>,
    len: usize,
    map_len: usize,
}

// SAFETY: the buffer is uniquely owned; no aliasing pointers escape except
// through borrows of self.
#[cfg(unix)]
unsafe impl Send for LockedBuf {}

#[cfg(unix)]
impl LockedBuf {
    pub fn new(len: usize) -> io::Result<LockedBuf> {
        use rustix::mm::{MapFlags, ProtFlags, mlock, mmap_anonymous, munmap};
        let page = rustix::param::page_size();
        let map_len = len.div_ceil(page).max(1) * page;
        // SAFETY: a fresh anonymous private mapping at an address of the
        // kernel's choosing aliases nothing.
        let p = unsafe { mmap_anonymous(std::ptr::null_mut(), map_len, ProtFlags::READ | ProtFlags::WRITE, MapFlags::PRIVATE)? };
        let unmap = |p| {
            // SAFETY: p/map_len is exactly the mapping created above.
            let _ = unsafe { munmap(p, map_len) };
        };
        // SAFETY: the range is the mapping just created.
        if let Err(e) = unsafe { mlock(p, map_len) } {
            unmap(p);
            return Err(io::Error::new(e.kind(), format!("cannot lock agent memory (mlock): {e}")));
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        {
            use rustix::mm::{Advice, madvise};
            // SAFETY: the range is the mapping just created.
            if let Err(e) = unsafe { madvise(p, map_len, Advice::LinuxDontDump) } {
                // SAFETY: as above.
                let _ = unsafe { rustix::mm::munlock(p, map_len) };
                unmap(p);
                return Err(io::Error::new(
                    e.kind(),
                    format!("cannot exclude agent memory from core dumps: {e}"),
                ));
            }
        }
        let ptr = std::ptr::NonNull::new(p.cast::<u8>()).expect("mmap returned null");
        Ok(LockedBuf { ptr, len, map_len })
    }

    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: ptr is valid for map_len >= len bytes for the life of self.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as above, and &mut self guarantees exclusivity.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }

    pub fn clear(&mut self) {
        // SAFETY: as above, over the whole mapping.
        let all = unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.map_len) };
        zeroize::Zeroize::zeroize(all);
    }
}

#[cfg(unix)]
impl Drop for LockedBuf {
    fn drop(&mut self) {
        self.clear();
        let p = self.ptr.as_ptr().cast();
        // SAFETY: p/map_len is the mapping owned by self, not used again.
        unsafe {
            let _ = rustix::mm::munlock(p, self.map_len);
            let _ = rustix::mm::munmap(p, self.map_len);
        }
    }
}

/// What a [`SecureArena`] actually got from the system.
#[cfg(unix)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArenaStatus {
    /// `mlock` succeeded: the slots cannot be swapped out.
    pub locked: bool,
    /// Excluded from core dumps (`MADV_DONTDUMP`, Linux).
    pub no_dump: bool,
    /// Not inherited by a forked child (`MADV_WIPEONFORK`, Linux).
    pub wipe_on_fork: bool,
}

/// A fixed number of equal slots for plaintext (decrypted objects, changed
/// file data), in one anonymous mapping with an inaccessible guard page
/// before and after every slot:
///
/// `[guard][slot 0][guard][slot 1][guard] … [slot n−1][guard]`
///
/// A slot is handed out at most once at a time and zeroed (volatile) when
/// it comes back; the whole mapping is zeroed, unlocked and unmapped when
/// the last slot and the arena are gone. Memory use is bounded by
/// construction: when every slot is in use, [`SecureArena::alloc`] says
/// so and the caller evicts or spills.
///
/// Locking is attempted for the whole mapping; when `RLIMIT_MEMLOCK` is too
/// small it fails and [`ArenaStatus::locked`] is false, which the caller
/// reports, or refuses when its policy requires locked buffers.
#[cfg(unix)]
pub struct SecureArena(std::sync::Arc<Arena>);

#[cfg(unix)]
struct Arena {
    base: std::ptr::NonNull<u8>,
    map_len: usize,
    page: usize,
    slot_len: usize,
    free: std::sync::Mutex<Vec<usize>>,
    status: ArenaStatus,
}

// SAFETY: the mapping is owned by the Arena; each slot's bytes are reached
// only through the one Slot holding its index (the free list hands an
// index out once), so sharing the Arena between threads shares no bytes.
#[cfg(unix)]
unsafe impl Send for Arena {}
#[cfg(unix)]
unsafe impl Sync for Arena {}

/// One slot of a [`SecureArena`], exclusively owned.
#[cfg(unix)]
pub struct Slot {
    arena: std::sync::Arc<Arena>,
    index: usize,
}

#[cfg(unix)]
impl Arena {
    fn slot_ptr(&self, i: usize) -> *mut u8 {
        // SAFETY (of the arithmetic): within the mapping by construction:
        // guard, then i × (slot + guard).
        self.base.as_ptr().wrapping_add(self.page + i * (self.slot_len + self.page))
    }
}

#[cfg(unix)]
impl SecureArena {
    /// `slots` slots of at least `len` bytes each.
    pub fn new(slots: usize, len: usize) -> io::Result<SecureArena> {
        use rustix::mm::{MapFlags, MprotectFlags, ProtFlags, mmap_anonymous, mprotect};
        assert!(slots > 0 && len > 0);
        let page = rustix::param::page_size();
        let slot_len = len.div_ceil(page) * page;
        let map_len = page + slots * (slot_len + page);
        // SAFETY: a fresh anonymous private mapping aliases nothing.
        let p = unsafe { mmap_anonymous(std::ptr::null_mut(), map_len, ProtFlags::READ | ProtFlags::WRITE, MapFlags::PRIVATE)? };
        let base = std::ptr::NonNull::new(p.cast::<u8>()).expect("mmap never returns null");
        let unmap = |e: rustix::io::Errno| {
            // SAFETY: the mapping just created, not yet shared.
            let _ = unsafe { rustix::mm::munmap(p, map_len) };
            io::Error::from(e)
        };
        for g in 0..=slots {
            let at = base.as_ptr().wrapping_add(g * (slot_len + page));
            // SAFETY: a page-aligned page inside our own mapping.
            unsafe { mprotect(at.cast(), page, MprotectFlags::empty()) }.map_err(unmap)?;
        }
        // SAFETY: our own mapping.
        let locked = unsafe { rustix::mm::mlock(p, map_len) }.is_ok();
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let (no_dump, wipe_on_fork) = {
            use rustix::mm::{Advice, madvise};
            // SAFETY: advice on our own mapping; neither changes its contents.
            unsafe {
                (
                    madvise(p, map_len, Advice::LinuxDontDump).is_ok(),
                    madvise(p, map_len, Advice::LinuxWipeOnFork).is_ok(),
                )
            }
        };
        #[cfg(not(any(target_os = "linux", target_os = "android")))]
        let (no_dump, wipe_on_fork) = (false, false);
        Ok(SecureArena(std::sync::Arc::new(Arena {
            base,
            map_len,
            page,
            slot_len,
            free: std::sync::Mutex::new((0..slots).rev().collect()),
            status: ArenaStatus {
                locked,
                no_dump,
                wipe_on_fork,
            },
        })))
    }

    pub fn alloc(&self) -> Option<Slot> {
        let i = self.0.free.lock().unwrap_or_else(|e| e.into_inner()).pop()?;
        Some(Slot {
            arena: std::sync::Arc::clone(&self.0),
            index: i,
        })
    }

    pub fn status(&self) -> ArenaStatus {
        self.0.status
    }

    pub fn slot_len(&self) -> usize {
        self.0.slot_len
    }

    pub fn free(&self) -> usize {
        self.0.free.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

#[cfg(unix)]
impl Slot {
    pub fn as_slice(&self) -> &[u8] {
        // SAFETY: this slot's bytes, readable and writable, owned by self.
        unsafe { std::slice::from_raw_parts(self.arena.slot_ptr(self.index), self.arena.slot_len) }
    }

    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        // SAFETY: as above, and &mut self makes the borrow unique.
        unsafe { std::slice::from_raw_parts_mut(self.arena.slot_ptr(self.index), self.arena.slot_len) }
    }
}

#[cfg(unix)]
impl Drop for Slot {
    fn drop(&mut self) {
        zero(self.as_mut_slice());
        self.arena.free.lock().unwrap_or_else(|e| e.into_inner()).push(self.index);
    }
}

#[cfg(unix)]
impl Drop for Arena {
    fn drop(&mut self) {
        for i in 0..(self.map_len - self.page) / (self.slot_len + self.page) {
            // SAFETY: every slot is back (no Slot outlives its Arc).
            zero(unsafe { std::slice::from_raw_parts_mut(self.slot_ptr(i), self.slot_len) });
        }
        let p = self.base.as_ptr().cast();
        // SAFETY: the whole mapping, owned by self and no longer used.
        unsafe {
            let _ = rustix::mm::munlock(p, self.map_len);
            let _ = rustix::mm::munmap(p, self.map_len);
        }
    }
}

#[cfg(unix)]
fn zero(b: &mut [u8]) {
    use zeroize::Zeroize;
    b.zeroize();
}

/// Elsewhere (Windows so far): ordinary heap slots, bounded and zeroed
/// the same way, but with no guard pages, locking or dump exclusion, and
/// a status that says so.
#[cfg(not(unix))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArenaStatus {
    pub locked: bool,
    pub no_dump: bool,
    pub wipe_on_fork: bool,
}

#[cfg(not(unix))]
pub struct SecureArena {
    slot_len: usize,
    free: std::sync::Arc<std::sync::Mutex<usize>>,
}

#[cfg(not(unix))]
pub struct Slot {
    buf: Box<[u8]>,
    free: std::sync::Arc<std::sync::Mutex<usize>>,
}

#[cfg(not(unix))]
impl SecureArena {
    pub fn new(slots: usize, len: usize) -> std::io::Result<SecureArena> {
        Ok(SecureArena {
            slot_len: len,
            free: std::sync::Arc::new(std::sync::Mutex::new(slots)),
        })
    }
    pub fn alloc(&self) -> Option<Slot> {
        let mut f = self.free.lock().unwrap_or_else(|e| e.into_inner());
        *f = f.checked_sub(1)?;
        Some(Slot {
            buf: vec![0u8; self.slot_len].into_boxed_slice(),
            free: std::sync::Arc::clone(&self.free),
        })
    }
    pub fn status(&self) -> ArenaStatus {
        ArenaStatus {
            locked: false,
            no_dump: false,
            wipe_on_fork: false,
        }
    }
    pub fn slot_len(&self) -> usize {
        self.slot_len
    }
    pub fn free(&self) -> usize {
        *self.free.lock().unwrap_or_else(|e| e.into_inner())
    }
}

#[cfg(not(unix))]
impl Slot {
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.buf
    }
}

#[cfg(not(unix))]
impl Drop for Slot {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.buf.zeroize();
        *self.free.lock().unwrap_or_else(|e| e.into_inner()) += 1;
    }
}

/// Locks the pages holding `b` in memory (best effort for heap data that
/// cannot be placed in a dedicated mapping, such as derived key schedules
/// owned by a library type). Pages shared with other data are locked too;
/// they stay locked until the process exits.
#[cfg(unix)]
pub fn lock_region<T: ?Sized>(b: &T) -> io::Result<()> {
    let len = std::mem::size_of_val(b);
    if len == 0 {
        return Ok(());
    }
    let at = (b as *const T).cast::<u8>() as usize;
    let page = rustix::param::page_size();
    let start = at & !(page - 1);
    let end = (at + len).div_ceil(page) * page;
    // SAFETY: mlock reads nothing and changes no contents; the range covers
    // pages that are mapped because `b` lies in them.
    unsafe { rustix::mm::mlock(start as *mut _, end - start) }.map_err(io::Error::from)
}

/// Kilobytes of this process's memory currently locked (`VmLck`), Linux.
pub fn locked_kib() -> Option<u64> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let l = s.lines().find(|l| l.starts_with("VmLck:"))?;
    l.split_whitespace().nth(1)?.parse().ok()
}

/// The soft `RLIMIT_MEMLOCK` in bytes, `None` if unlimited.
#[cfg(unix)]
pub fn memlock_limit() -> Option<u64> {
    rustix::process::getrlimit(rustix::process::Resource::Memlock).current
}

/// No core dumps; on Linux, not dumpable (and so not ptrace-able).
#[cfg(unix)]
pub fn harden_process() -> io::Result<()> {
    use rustix::process::{Resource, Rlimit, setrlimit};
    setrlimit(
        Resource::Core,
        Rlimit {
            current: Some(0),
            maximum: Some(0),
        },
    )
    .map_err(|e| io::Error::new(e.kind(), format!("cannot disable core dumps: {e}")))?;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        use rustix::process::{DumpableBehavior, dumpable_behavior, set_dumpable_behavior};
        set_dumpable_behavior(DumpableBehavior::NotDumpable)
            .map_err(|e| io::Error::new(e.kind(), format!("cannot make the agent undumpable: {e}")))?;
        if dumpable_behavior()? != DumpableBehavior::NotDumpable {
            return Err(io::Error::other("the agent is still dumpable"));
        }
    }
    Ok(())
}

#[cfg(test)]
#[cfg(unix)]
mod tests {
    use super::*;

    #[test]
    fn arena_slots_are_bounded_zeroed_and_guarded() {
        let a = SecureArena::new(2, 5000).unwrap();
        assert_eq!(a.slot_len() % rustix::param::page_size(), 0);
        assert!(a.status().no_dump && a.status().wipe_on_fork);
        let mut x = a.alloc().unwrap();
        let y = a.alloc().unwrap();
        assert!(a.alloc().is_none(), "bounded");
        x.as_mut_slice().fill(0xa5);
        assert!(y.as_slice().iter().all(|&b| b == 0));
        drop(x);
        let x = a.alloc().unwrap();
        assert!(x.as_slice().iter().all(|&b| b == 0), "zeroed on return");
        drop((x, y));
        assert_eq!(a.free(), 2);
    }

    /// Run by `guard_pages_fault` in a child process: writes one byte past
    /// the end of a slot, which must kill the process.
    #[test]
    #[ignore]
    fn guard_child() {
        if std::env::var_os("VAULT_GUARD_CHILD").is_none() {
            return;
        }
        let a = SecureArena::new(1, 10).unwrap();
        let mut s = a.alloc().unwrap();
        let end = s.as_mut_slice().as_mut_ptr().wrapping_add(a.slot_len());
        // SAFETY: deliberately not: the guard page must fault.
        unsafe { std::ptr::write_volatile(end, 1) };
        unreachable!("wrote into a guard page");
    }

    #[test]
    fn guard_pages_fault() {
        use std::os::unix::process::ExitStatusExt;
        let st = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "platform::memory::tests::guard_child", "--ignored", "--nocapture"])
            .env("VAULT_GUARD_CHILD", "1")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap();
        assert_eq!(st.signal(), Some(rustix::process::Signal::SEGV.as_raw()), "{st:?}");
    }

    #[test]
    fn lock_region_locks() {
        let v = vec![1u8; 100];
        lock_region(&v).unwrap();
        assert!(locked_kib().unwrap() >= 4);
    }

    #[test]
    fn locked_buf() {
        let mut b = LockedBuf::new(34).unwrap();
        assert_eq!(b.as_slice().len(), 34);
        b.as_mut_slice()[0] = 7;
        b.clear();
        assert!(b.as_slice().iter().all(|&x| x == 0));
    }
}
