// SPDX-License-Identifier: GPL-3.0-or-later

//! The two clocks a session needs: time since boot including time asleep,
//! and excluding it. Their difference grows only while the machine sleeps.

use std::time::Duration;

/// Whether [`boot_awake`]'s two clocks are known to differ by the time
/// spent asleep. Where not (FreeBSD and its relatives), a sleep is not
/// seen from the clocks, and mounts report that protection unsupported.
pub const SEES_SLEEP: bool = !cfg!(any(target_os = "freebsd", target_os = "dragonfly", target_os = "netbsd"));

/// `(including sleep, excluding sleep)`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub fn boot_awake() -> (Duration, Duration) {
    use rustix::time::{ClockId, clock_gettime};
    let d = |t: rustix::time::Timespec| Duration::new(t.tv_sec as u64, t.tv_nsec as u32);
    (d(clock_gettime(ClockId::Boottime)), d(clock_gettime(ClockId::Monotonic)))
}

/// macOS: `CLOCK_MONOTONIC_RAW` keeps counting while asleep,
/// `CLOCK_UPTIME_RAW` does not (clock_gettime(3)). Unverified.
#[cfg(target_vendor = "apple")]
pub fn boot_awake() -> (Duration, Duration) {
    let get = |id| {
        let mut t = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        // SAFETY: clock_gettime writes one timespec to a local; both IDs
        // exist on macOS 10.12 and later, so it cannot fail.
        unsafe { libc::clock_gettime(id, &mut t) };
        Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
    };
    (get(libc::CLOCK_MONOTONIC_RAW), get(libc::CLOCK_UPTIME_RAW))
}

/// FreeBSD: `CLOCK_BOOTTIME` is an alias of `CLOCK_UPTIME`, and whether
/// either counts suspended time is not documented, so a sleep may go
/// unnoticed by the clocks (the countdown itself still holds). Unverified.
#[cfg(any(target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd", target_os = "netbsd"))]
pub fn boot_awake() -> (Duration, Duration) {
    use rustix::time::{ClockId, clock_gettime};
    let d = |t: rustix::time::Timespec| Duration::new(t.tv_sec as u64, t.tv_nsec as u32);
    #[cfg(target_os = "openbsd")]
    let boot = ClockId::Boottime;
    #[cfg(not(target_os = "openbsd"))]
    let boot = ClockId::Monotonic;
    #[cfg(any(target_os = "freebsd", target_os = "dragonfly", target_os = "openbsd"))]
    let awake = ClockId::Uptime;
    #[cfg(target_os = "netbsd")]
    let awake = ClockId::Monotonic;
    (d(clock_gettime(boot)), d(clock_gettime(awake)))
}

/// Windows: the interrupt time counts sleep and hibernation, the unbiased
/// interrupt time does not; both in 100 ns units. Unverified.
#[cfg(windows)]
pub fn boot_awake() -> (Duration, Duration) {
    use windows_sys::Win32::System::WindowsProgramming::{QueryInterruptTime, QueryUnbiasedInterruptTime};
    let (mut b, mut a) = (0u64, 0u64);
    // SAFETY: each writes one u64 through a pointer to a local; the
    // unbiased call cannot fail on Windows 7 or later.
    unsafe {
        QueryInterruptTime(&mut b);
        QueryUnbiasedInterruptTime(&mut a);
    }
    (Duration::from_nanos(b * 100), Duration::from_nanos(a * 100))
}

#[cfg(test)]
mod tests {
    #[test]
    fn awake_never_exceeds_boot_and_both_advance() {
        let (b1, a1) = super::boot_awake();
        std::thread::sleep(std::time::Duration::from_millis(20));
        let (b2, a2) = super::boot_awake();
        assert!(b2 > b1 && a2 > a1);
        assert!(a2 <= b2 + std::time::Duration::from_secs(1));
    }
}
