// SPDX-License-Identifier: GPL-3.0-or-later

//! The login session as the desktop sees it, outside Linux (where logind
//! says the same over D-Bus): whether the screen is locked or the session
//! switched away, and how long since the last keyboard or mouse input.
//! `None` means it cannot be told from here. Unverified.

use std::time::Duration;

/// macOS: the window server's session dictionary. The screen counts as
/// locked when `CGSSessionScreenIsLocked` is set or the session is not on
/// the console (fast user switching). CoreFoundation and CoreGraphics are
/// loaded at run time, so building needs no Apple SDK.
#[cfg(target_vendor = "apple")]
mod imp {
    use std::ffi::{c_char, c_void};
    use std::sync::OnceLock;
    use std::time::Duration;

    type Ref = *const c_void;
    const UTF8: u32 = 0x0800_0100;

    struct Api {
        _cf: libloading::Library,
        _cg: libloading::Library,
        string: unsafe extern "C" fn(Ref, *const c_char, u32) -> Ref,
        get: unsafe extern "C" fn(Ref, Ref) -> Ref,
        boolean: unsafe extern "C" fn(Ref) -> u8,
        type_of: unsafe extern "C" fn(Ref) -> usize,
        bool_type: unsafe extern "C" fn() -> usize,
        release: unsafe extern "C" fn(Ref),
        session: unsafe extern "C" fn() -> Ref,
        idle: unsafe extern "C" fn(i32, u32) -> f64,
    }

    fn api() -> Option<&'static Api> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(|| {
            // SAFETY: Apple's system frameworks, loaded from their fixed
            // paths; each symbol is read with its documented C type.
            unsafe {
                let cf = libloading::Library::new("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation").ok()?;
                let cg = libloading::Library::new("/System/Library/Frameworks/CoreGraphics.framework/CoreGraphics").ok()?;
                Some(Api {
                    string: *cf.get(b"CFStringCreateWithCString").ok()?,
                    get: *cf.get(b"CFDictionaryGetValue").ok()?,
                    boolean: *cf.get(b"CFBooleanGetValue").ok()?,
                    type_of: *cf.get(b"CFGetTypeID").ok()?,
                    bool_type: *cf.get(b"CFBooleanGetTypeID").ok()?,
                    release: *cf.get(b"CFRelease").ok()?,
                    session: *cg.get(b"CGSessionCopyCurrentDictionary").ok()?,
                    idle: *cg.get(b"CGEventSourceSecondsSinceLastEventType").ok()?,
                    _cf: cf,
                    _cg: cg,
                })
            }
        })
        .as_ref()
    }

    /// A boolean entry of `d`, `None` when absent.
    ///
    /// SAFETY: `d` is a live CFDictionary.
    unsafe fn flag(a: &Api, d: Ref, key: &std::ffi::CStr) -> Option<bool> {
        // SAFETY: a valid C string; the CFString is released below; values
        // from the dictionary are borrowed, never released.
        unsafe {
            let k = (a.string)(std::ptr::null(), key.as_ptr(), UTF8);
            if k.is_null() {
                return None;
            }
            let v = (a.get)(d, k);
            (a.release)(k);
            (!v.is_null() && (a.type_of)(v) == (a.bool_type)()).then(|| (a.boolean)(v) != 0)
        }
    }

    pub fn screen_locked() -> Option<bool> {
        let a = api()?;
        // SAFETY: the copied dictionary is ours and released once.
        unsafe {
            let d = (a.session)();
            if d.is_null() {
                return None;
            }
            let locked = flag(a, d, c"CGSSessionScreenIsLocked").unwrap_or(false);
            let console = flag(a, d, c"kCGSSessionOnConsoleKey").unwrap_or(true);
            (a.release)(d);
            Some(locked || !console)
        }
    }

    pub fn input_idle() -> Option<Duration> {
        let a = api()?;
        // kCGEventSourceStateCombinedSessionState, kCGAnyInputEventType.
        // SAFETY: plain values in, a number out.
        let s = unsafe { (a.idle)(0, u32::MAX) };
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
