// SPDX-License-Identifier: GPL-3.0-or-later

//! Notice before the system suspends, outside Linux (logind serves Linux):
//! Windows' suspend/resume notification callback and macOS's
//! `IORegisterForSystemPower`. Both unverified at run time. The callback
//! runs before sleep is allowed to proceed (macOS waits for our reply;
//! Windows gives a short window), so the mount is revoked first.

use std::io;

pub type Callback = Box<dyn Fn() + Send + Sync>;

#[cfg(windows)]
pub fn on_suspend(f: Callback) -> io::Result<()> {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Power::{DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS, PowerRegisterSuspendResumeNotification};
    const DEVICE_NOTIFY_CALLBACK: u32 = 2;
    const PBT_APMSUSPEND: u32 = 4;

    unsafe extern "system" fn notify(ctx: *const c_void, kind: u32, _setting: *const c_void) -> u32 {
        if kind == PBT_APMSUSPEND {
            // SAFETY: the context is the leaked callback below, never freed.
            let f = unsafe { &*(ctx as *const Callback) };
            f();
        }
        0
    }
    // Both live for the process: the registration is never withdrawn.
    let ctx: &'static Callback = Box::leak(Box::new(f));
    let params: &'static mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS = Box::leak(Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
        Callback: Some(notify),
        Context: (ctx as *const Callback).cast_mut().cast(),
    }));
    let mut handle: *mut c_void = std::ptr::null_mut();
    // SAFETY: a callback registration with parameters that outlive it.
    let r = unsafe {
        PowerRegisterSuspendResumeNotification(
            DEVICE_NOTIFY_CALLBACK,
            (params as *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS).cast(),
            &mut handle,
        )
    };
    if r != 0 {
        return Err(io::Error::from_raw_os_error(r as i32));
    }
    Ok(())
}

#[cfg(target_vendor = "apple")]
pub fn on_suspend(f: Callback) -> io::Result<()> {
    use std::ffi::c_void;
    use std::sync::OnceLock;
    const CAN_SLEEP: u32 = 0xe000_0270;
    const WILL_SLEEP: u32 = 0xe000_0280;
    static ROOT: OnceLock<u32> = OnceLock::new();
    static CALLBACK: OnceLock<Callback> = OnceLock::new();

    unsafe extern "C" fn notify(_refcon: *mut c_void, _service: u32, kind: u32, arg: *mut c_void) {
        let (Some(a), Some(&root)) = (super::usbdev::apple_api(), ROOT.get()) else {
            return;
        };
        if kind == WILL_SLEEP
            && let Some(f) = CALLBACK.get()
        {
            f();
        }
        if kind == WILL_SLEEP || kind == CAN_SLEEP {
            // SAFETY: the notification ID the system gave us, answered once.
            unsafe { (a.allow_power)(root, arg as isize) };
        }
    }

    let a = super::usbdev::apple_api().ok_or_else(|| io::Error::other("IOKit is not available"))?;
    if CALLBACK.set(f).is_err() {
        return Err(io::Error::other("suspend notices are already registered"));
    }
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::Builder::new().name("power".into()).spawn(move || {
        // SAFETY: registration on this thread, whose run loop then serves
        // the notification port for the life of the process.
        unsafe {
            let mut port: *const c_void = std::ptr::null();
            let mut notifier = 0u32;
            let root = (a.register_power)(std::ptr::null_mut(), &mut port, notify, &mut notifier);
            if root == 0 || port.is_null() {
                let _ = tx.send(false);
                return;
            }
            let _ = ROOT.set(root);
            let src = (a.port_source)(port);
            (a.run_loop_add)((a.run_loop_current)(), src, *a.default_mode);
            let _ = tx.send(true);
            (a.run_loop_run)();
        }
    })?;
    match rx.recv() {
        Ok(true) => Ok(()),
        _ => Err(io::Error::other("cannot register for power notifications")),
    }
}

#[cfg(not(any(windows, target_vendor = "apple")))]
pub fn on_suspend(_f: Callback) -> io::Result<()> {
    Err(io::Error::new(io::ErrorKind::Unsupported, "no suspend notices on this platform"))
}
