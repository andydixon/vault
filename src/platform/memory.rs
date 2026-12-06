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
//! `/proc/PID/mem` access; macOS gets `PT_DENY_ATTACH` and FreeBSD
//! `PROC_TRACE_CTL_DISABLE` (both unverified). On Windows (unverified) the
//! same types use `VirtualAlloc`/`VirtualLock`, and hardening only turns off
//! the crash dialogue: a process of the same user can still read memory.

use std::io;

/// The system calls, per platform. Every pointer passed in is a mapping
/// made by [`os::map`] (or, for `lock`, pages known to be mapped).
#[cfg(unix)]
mod os {
    use std::io;

    pub fn page() -> usize {
        rustix::param::page_size()
    }

    pub fn map(len: usize) -> io::Result<*mut u8> {
        use rustix::mm::{MapFlags, ProtFlags, mmap_anonymous};
        // SAFETY: a fresh anonymous private mapping at an address of the
        // kernel's choosing aliases nothing.
        let p = unsafe { mmap_anonymous(std::ptr::null_mut(), len, ProtFlags::READ | ProtFlags::WRITE, MapFlags::PRIVATE)? };
        Ok(p.cast())
    }

    /// SAFETY: `p`/`len` is a whole mapping from [`map`], not used again.
    pub unsafe fn unmap(p: *mut u8, len: usize) {
        // SAFETY: per the contract.
        let _ = unsafe { rustix::mm::munmap(p.cast(), len) };
    }

    /// SAFETY: `p`/`len` lies within a mapping from [`map`], page-aligned.
    pub unsafe fn protect_none(p: *mut u8, len: usize) -> io::Result<()> {
        // SAFETY: per the contract.
        unsafe { rustix::mm::mprotect(p.cast(), len, rustix::mm::MprotectFlags::empty()) }.map_err(io::Error::from)
    }

    /// SAFETY: the pages of `p`/`len` are mapped.
    pub unsafe fn lock(p: *mut u8, len: usize) -> io::Result<()> {
        // SAFETY: mlock changes no contents; per the contract.
        unsafe { rustix::mm::mlock(p.cast(), len) }.map_err(io::Error::from)
    }

    /// SAFETY: as for [`lock`].
    pub unsafe fn unlock(p: *mut u8, len: usize) {
        // SAFETY: per the contract.
        let _ = unsafe { rustix::mm::munlock(p.cast(), len) };
    }

    /// Excludes the mapping from core dumps and forked children:
    /// `(no_dump, wipe_on_fork)`. SAFETY: `p`/`len` is a mapping from [`map`].
    #[cfg(any(target_os = "linux", target_os = "android"))]
    pub unsafe fn exclude(p: *mut u8, len: usize) -> (bool, bool) {
        use rustix::mm::{Advice, madvise};
        // SAFETY: advice on our own mapping; neither changes its contents.
        unsafe {
            (
                madvise(p.cast(), len, Advice::LinuxDontDump).is_ok(),
                madvise(p.cast(), len, Advice::LinuxWipeOnFork).is_ok(),
            )
        }
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    pub unsafe fn exclude(_: *mut u8, _: usize) -> (bool, bool) {
        (false, false)
    }
}

/// Windows: `VirtualAlloc`, `VirtualProtect(PAGE_NOACCESS)` guards and
/// `VirtualLock`, growing the working-set quota as needed. Unverified.
#[cfg(windows)]
mod os {
    use std::io;
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc, VirtualFree, VirtualLock, VirtualProtect,
        VirtualUnlock,
    };

    pub fn page() -> usize {
        use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
        // SAFETY: GetSystemInfo fills the struct we pass; all-zero is valid.
        let mut si: SYSTEM_INFO = unsafe { std::mem::zeroed() };
        // SAFETY: as above.
        unsafe { GetSystemInfo(&mut si) };
        si.dwPageSize as usize
    }

    pub fn map(len: usize) -> io::Result<*mut u8> {
        // SAFETY: a fresh private allocation at an address of the system's choosing.
        let p = unsafe { VirtualAlloc(std::ptr::null(), len, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE) };
        if p.is_null() {
            Err(io::Error::last_os_error())
        } else {
            Ok(p.cast())
        }
    }

    /// SAFETY: `p` is an allocation from [`map`], not used again.
    pub unsafe fn unmap(p: *mut u8, _: usize) {
        // SAFETY: per the contract; MEM_RELEASE takes size 0.
        unsafe { VirtualFree(p.cast(), 0, MEM_RELEASE) };
    }

    /// SAFETY: `p`/`len` lies within an allocation from [`map`].
    pub unsafe fn protect_none(p: *mut u8, len: usize) -> io::Result<()> {
        let mut old = 0;
        // SAFETY: per the contract; `old` is a local.
        if unsafe { VirtualProtect(p.cast(), len, PAGE_NOACCESS, &mut old) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    /// SAFETY: the pages of `p`/`len` are committed.
    pub unsafe fn lock(p: *mut u8, len: usize) -> io::Result<()> {
        use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessWorkingSetSize, SetProcessWorkingSetSize};
        // SAFETY: per the contract; locking changes no contents.
        if unsafe { VirtualLock(p.cast(), len) } != 0 {
            return Ok(());
        }
        // The working set's minimum bounds what may be locked: raise it.
        let (mut min, mut max) = (0usize, 0usize);
        // SAFETY: the pseudo-handle of this process and two locals.
        let grown = unsafe {
            let h = GetCurrentProcess();
            GetProcessWorkingSetSize(h, &mut min, &mut max) != 0
                && SetProcessWorkingSetSize(h, min + len + page(), max.max(min + len) + len + page()) != 0
        };
        // SAFETY: as above.
        if grown && unsafe { VirtualLock(p.cast(), len) } != 0 {
            return Ok(());
        }
        Err(io::Error::last_os_error())
    }

    /// SAFETY: as for [`lock`].
    pub unsafe fn unlock(p: *mut u8, len: usize) {
        // SAFETY: per the contract.
        unsafe { VirtualUnlock(p.cast(), len) };
    }

    /// Windows has no per-region dump exclusion and no fork.
    pub unsafe fn exclude(_: *mut u8, _: usize) -> (bool, bool) {
        (false, false)
    }
}

pub struct LockedBuf {
    ptr: std::ptr::NonNull<u8>,
    len: usize,
    map_len: usize,
}

// SAFETY: the buffer is uniquely owned; no aliasing pointers escape except
// through borrows of self.
unsafe impl Send for LockedBuf {}

impl LockedBuf {
    pub fn new(len: usize) -> io::Result<LockedBuf> {
        let page = os::page();
        let map_len = len.div_ceil(page).max(1) * page;
        let p = os::map(map_len)?;
        // SAFETY: the mapping just created.
        if let Err(e) = unsafe { os::lock(p, map_len) } {
            // SAFETY: as above, not used again.
            unsafe { os::unmap(p, map_len) };
            return Err(io::Error::new(e.kind(), format!("cannot lock agent memory: {e}")));
        }
        #[cfg(any(target_os = "linux", target_os = "android"))]
        // SAFETY: the mapping just created.
        if !unsafe { os::exclude(p, map_len) }.0 {
            // SAFETY: as above, not used again.
            unsafe {
                os::unlock(p, map_len);
                os::unmap(p, map_len);
            }
            return Err(io::Error::other("cannot exclude agent memory from core dumps"));
        }
        let ptr = std::ptr::NonNull::new(p).expect("mapping is never null");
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

impl Drop for LockedBuf {
    fn drop(&mut self) {
        self.clear();
        // SAFETY: the mapping owned by self, not used again.
        unsafe {
            os::unlock(self.ptr.as_ptr(), self.map_len);
            os::unmap(self.ptr.as_ptr(), self.map_len);
        }
    }
}

/// What a [`SecureArena`] actually got from the system.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ArenaStatus {
    /// Locked (`mlock`, `VirtualLock`): the slots cannot be swapped out.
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
/// Locking is attempted for every slot (the guard pages hold nothing and
/// cannot be locked); when the locked-memory limit is too small it fails and [`ArenaStatus::locked`] is false, which the
/// caller reports, or refuses when its policy requires locked buffers.
pub struct SecureArena(std::sync::Arc<Arena>);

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
unsafe impl Send for Arena {}
unsafe impl Sync for Arena {}

/// One slot of a [`SecureArena`], exclusively owned.
pub struct Slot {
    arena: std::sync::Arc<Arena>,
    index: usize,
}

impl Arena {
    fn slot_ptr(&self, i: usize) -> *mut u8 {
        // SAFETY (of the arithmetic): within the mapping by construction:
        // guard, then i × (slot + guard).
        self.base.as_ptr().wrapping_add(self.page + i * (self.slot_len + self.page))
    }
}

impl SecureArena {
    /// `slots` slots of at least `len` bytes each.
    pub fn new(slots: usize, len: usize) -> io::Result<SecureArena> {
        assert!(slots > 0 && len > 0);
        let page = os::page();
        let slot_len = len.div_ceil(page) * page;
        let map_len = page + slots * (slot_len + page);
        let p = os::map(map_len)?;
        let base = std::ptr::NonNull::new(p).expect("mapping is never null");
        for g in 0..=slots {
            let at = base.as_ptr().wrapping_add(g * (slot_len + page));
            // SAFETY: a page-aligned page inside our own mapping.
            if let Err(e) = unsafe { os::protect_none(at, page) } {
                // SAFETY: the mapping just created, not yet shared.
                unsafe { os::unmap(p, map_len) };
                return Err(e);
            }
        }
        // Slot by slot: a range that includes the inaccessible guard pages
        // cannot be locked (mlock reports ENOMEM for them), which would
        // leave every arena reported as unlocked.
        let mut locked = true;
        for i in 0..slots {
            let at = p.wrapping_add(page + i * (slot_len + page));
            // SAFETY: a slot's pages inside our own mapping.
            locked &= unsafe { os::lock(at, slot_len) }.is_ok();
        }
        // SAFETY: our own mapping.
        let (no_dump, wipe_on_fork) = unsafe { os::exclude(p, map_len) };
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

impl Drop for Slot {
    fn drop(&mut self) {
        zero(self.as_mut_slice());
        self.arena.free.lock().unwrap_or_else(|e| e.into_inner()).push(self.index);
    }
}

impl Drop for Arena {
    fn drop(&mut self) {
        for i in 0..(self.map_len - self.page) / (self.slot_len + self.page) {
            // SAFETY: every slot is back (no Slot outlives its Arc).
            zero(unsafe { std::slice::from_raw_parts_mut(self.slot_ptr(i), self.slot_len) });
        }
        for i in 0..(self.map_len - self.page) / (self.slot_len + self.page) {
            // SAFETY: a slot's pages, as locked in `new`; no longer used.
            unsafe { os::unlock(self.slot_ptr(i), self.slot_len) };
        }
        // SAFETY: the whole mapping, owned by self and no longer used.
        unsafe { os::unmap(self.base.as_ptr(), self.map_len) };
    }
}

fn zero(b: &mut [u8]) {
    use zeroize::Zeroize;
    b.zeroize();
}

/// Locks the pages holding `b` in memory (best effort for heap data that
/// cannot be placed in a dedicated mapping, such as derived key schedules
/// owned by a library type). Pages shared with other data are locked too;
/// they stay locked until the process exits.
pub fn lock_region<T: ?Sized>(b: &T) -> io::Result<()> {
    let len = std::mem::size_of_val(b);
    if len == 0 {
        return Ok(());
    }
    let at = (b as *const T).cast::<u8>() as usize;
    let page = os::page();
    let start = at & !(page - 1);
    let end = (at + len).div_ceil(page) * page;
    // SAFETY: locking changes no contents; the range covers pages that are
    // mapped because `b` lies in them.
    unsafe { os::lock(start as *mut u8, end - start) }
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

/// Windows: no fixed limit; locking grows the working set as it goes.
#[cfg(windows)]
pub fn memlock_limit() -> Option<u64> {
    None
}

/// Whether [`harden_process`] stops other processes of this user from
/// attaching a debugger or reading this one's memory.
pub const DEBUG_BLOCKED: bool = cfg!(any(
    target_os = "linux",
    target_os = "android",
    target_vendor = "apple",
    target_os = "freebsd"
));
/// Whether [`harden_process`] stops core dumps of this process.
pub const DUMPS_BLOCKED: bool = cfg!(unix);

/// No core dumps; not traceable where the system allows it: Linux
/// `PR_SET_DUMPABLE` 0, macOS `PT_DENY_ATTACH`, FreeBSD
/// `PROC_TRACE_CTL_DISABLE`.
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
    #[cfg(target_vendor = "apple")]
    // SAFETY: PT_DENY_ATTACH takes no address or data; it only marks this
    // process as refusing debuggers. Unverified.
    if unsafe { libc::ptrace(libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) } != 0 {
        return Err(io::Error::new(
            io::Error::last_os_error().kind(),
            "cannot refuse debuggers (PT_DENY_ATTACH)",
        ));
    }
    #[cfg(target_os = "freebsd")]
    {
        let mut arg: libc::c_int = libc::PROC_TRACE_CTL_DISABLE;
        // SAFETY: procctl on our own process with a pointer to a local int.
        // Unverified.
        if unsafe { libc::procctl(libc::P_PID, 0, libc::PROC_TRACE_CTL, (&raw mut arg).cast()) } != 0 {
            return Err(io::Error::new(
                io::Error::last_os_error().kind(),
                "cannot refuse debuggers (PROC_TRACE_CTL)",
            ));
        }
    }
    Ok(())
}

/// Windows: no crash dialogue (and so no interactive dump from it). A
/// process of the same user can still read this one's memory; see
/// [`DEBUG_BLOCKED`]. Unverified.
#[cfg(windows)]
pub fn harden_process() -> io::Result<()> {
    use windows_sys::Win32::System::Diagnostics::Debug::{SEM_FAILCRITICALERRORS, SEM_NOGPFAULTERRORBOX, SetErrorMode};
    // SAFETY: sets a process flag; no memory is passed.
    unsafe { SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX) };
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
        // Dump and fork exclusion exist on Linux only.
        assert_eq!(
            a.status().no_dump && a.status().wipe_on_fork,
            cfg!(any(target_os = "linux", target_os = "android"))
        );
        // Where an ordinary mapping of this size can be locked, so can the
        // slots, guard pages notwithstanding.
        if LockedBuf::new(2 * a.slot_len()).is_ok() {
            assert!(a.status().locked, "slots are locked");
        }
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
        // A write to an inaccessible page is SIGSEGV on Linux and SIGBUS on
        // macOS and the BSDs.
        let sig = st.signal();
        assert!(
            sig == Some(rustix::process::Signal::SEGV.as_raw()) || sig == Some(rustix::process::Signal::BUS.as_raw()),
            "{st:?}"
        );
    }

    #[test]
    fn lock_region_locks() {
        let v = vec![1u8; 100];
        lock_region(&v).unwrap();
        // `VmLck` is read from /proc, which only Linux has.
        if cfg!(any(target_os = "linux", target_os = "android")) {
            assert!(locked_kib().unwrap() >= 4);
        }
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
