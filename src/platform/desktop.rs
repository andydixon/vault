// SPDX-License-Identifier: GPL-3.0-or-later

//! The login session as the desktop sees it, outside Linux (where logind
//! says the same over D-Bus): whether the screen is locked or the session
//! switched away, and how long since the last keyboard or mouse input.
//! `None` means it cannot be told from here. Unverified.

use std::time::Duration;

/// macOS: the window server's session dictionary. The screen counts as
/// locked when `CGSSessionScreenIsLocked` is set or the session is not on
/// the console (fast user switching).
#[cfg(target_vendor = "apple")]
mod imp {
    use std::ffi::{c_char, c_void};
    use std::time::Duration;

    type Ref = *const c_void;
    const UTF8: u32 = 0x0800_0100;

    #[link(name = "CoreFoundation", kind = "framework")]
    unsafe extern "C" {
        fn CFStringCreateWithCString(alloc: Ref, s: *const c_char, enc: u32) -> Ref;
        fn CFDictionaryGetValue(d: Ref, k: Ref) -> Ref;
        fn CFBooleanGetValue(b: Ref) -> u8;
        fn CFGetTypeID(r: Ref) -> usize;
        fn CFBooleanGetTypeID() -> usize;
        fn CFRelease(r: Ref);
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    unsafe extern "C" {
        fn CGSessionCopyCurrentDictionary() -> Ref;
        fn CGEventSourceSecondsSinceLastEventType(state: i32, kind: u32) -> f64;
    }

    /// A boolean entry of `d`, `None` when absent.
    ///
    /// SAFETY: `d` is a live CFDictionary.
    unsafe fn flag(d: Ref, key: &std::ffi::CStr) -> Option<bool> {
        // SAFETY: a valid C string; the CFString is released below; values
        // from the dictionary are borrowed, never released.
        unsafe {
            let k = CFStringCreateWithCString(std::ptr::null(), key.as_ptr(), UTF8);
            if k.is_null() {
                return None;
            }
            let v = CFDictionaryGetValue(d, k);
            CFRelease(k);
            (!v.is_null() && CFGetTypeID(v) == CFBooleanGetTypeID()).then(|| CFBooleanGetValue(v) != 0)
        }
    }

    pub fn screen_locked() -> Option<bool> {
        // SAFETY: the copied dictionary is ours and released once.
        unsafe {
            let d = CGSessionCopyCurrentDictionary();
            if d.is_null() {
                return None;
            }
            let locked = flag(d, c"CGSSessionScreenIsLocked").unwrap_or(false);
            let console = flag(d, c"kCGSSessionOnConsoleKey").unwrap_or(true);
            CFRelease(d);
            Some(locked || !console)
        }
    }

    pub fn input_idle() -> Option<Duration> {
        // kCGEventSourceStateCombinedSessionState, kCGAnyInputEventType.
        // SAFETY: plain values in, a number out.
        let s = unsafe { CGEventSourceSecondsSinceLastEventType(0, u32::MAX) };
        (s.is_finite() && s >= 0.0).then(|| Duration::from_secs_f64(s))
    }
}

/// Windows: the terminal-services session state of this session (locked,
/// or not the active console session), and `GetLastInputInfo`.
#[cfg(windows)]
mod imp {
    use std::time::Duration;
    use windows_sys::Win32::System::RemoteDesktop::{
        WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSActive, WTSFreeMemory, WTSINFOEXW, WTSQuerySessionInformationW, WTSSessionInfoEx,
    };

    /// `WTS_SESSIONSTATE_LOCK` (Windows 8 and later; inverted on Windows 7,
    /// which is not supported).
    const LOCKED: i32 = 0;

    pub fn screen_locked() -> Option<bool> {
        let mut buf: *mut u16 = std::ptr::null_mut();
        let mut len = 0u32;
        // SAFETY: the buffer is allocated by the call and freed with
        // WTSFreeMemory; it holds a WTSINFOEXW when the call succeeds.
        unsafe {
            if WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTSSessionInfoEx, &mut buf, &mut len) == 0
                || buf.is_null()
            {
                return None;
            }
            let info = &*buf.cast::<WTSINFOEXW>();
            let r = (info.Level == 1 && len as usize >= std::mem::size_of::<WTSINFOEXW>()).then(|| {
                let l = &info.Data.WTSInfoExLevel1;
                l.SessionFlags == LOCKED || l.SessionState != WTSActive
            });
            WTSFreeMemory(buf.cast());
            r
        }
    }

    pub fn input_idle() -> Option<Duration> {
        use windows_sys::Win32::System::SystemInformation::GetTickCount;
        use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
        let mut li = LASTINPUTINFO {
            cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
            dwTime: 0,
        };
        // SAFETY: a local struct with its size set, as documented.
        if unsafe { GetLastInputInfo(&mut li) } == 0 {
            return None;
        }
        // SAFETY: no arguments.
        let now = unsafe { GetTickCount() };
        Some(Duration::from_millis(now.wrapping_sub(li.dwTime) as u64))
    }
}

#[cfg(not(any(target_vendor = "apple", windows)))]
mod imp {
    pub fn screen_locked() -> Option<bool> {
        None
    }
    pub fn input_idle() -> Option<std::time::Duration> {
        None
    }
}

/// Whether the screen is locked or this session is switched away.
pub fn screen_locked() -> Option<bool> {
    imp::screen_locked()
}

/// How long since the last keyboard or mouse input in this session.
pub fn input_idle() -> Option<Duration> {
    imp::input_idle()
}
