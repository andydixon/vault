// SPDX-License-Identifier: GPL-3.0-or-later

//! The tray icon and menu, the emergency-lock shortcut and notifications
//! on Windows and macOS: the same [`tray::Tray`], [`shortcut::start`] and
//! [`notify::send`] as `shell` provides over D-Bus on Linux.
//!
//! - Windows: `Shell_NotifyIconW` on a message-only window with its own
//!   message loop, the menu built when it is opened, `RegisterHotKey` for
//!   Ctrl+Alt+Shift+L, balloon notifications from the same icon.
//! - macOS: `NSStatusItem` with an `NSMenu` (rebuilt on the main thread by
//!   [`tray::Tray::pump`]), Carbon's `RegisterEventHotKey` for
//!   Ctrl+Option+Shift+L, and notifications through `osascript`.
//!
//! Both are written to the platform documentation and type-checked, but
//! not run: unverified.

pub use crate::shell::Action;
use crate::shell::{LOCK_ALL_LABEL, OPEN_LABEL, QUIT_LABEL};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock};

type Handler = Arc<dyn Fn(Action) + Send + Sync>;
type Mounts = Vec<(PathBuf, String)>;

/// Menu item IDs (as on Linux): mounts from [`MOUNT`] up.
const OPEN: usize = 1;
const LOCK_ALL: usize = 2;
const QUIT: usize = 3;
const MOUNT: usize = 100;

/// One tray per process: the handler and the mounts it shows.
struct Shared {
    on: Handler,
    mounts: Mutex<(Mounts, bool)>,
}

static SHARED: OnceLock<Shared> = OnceLock::new();

fn shared() -> Option<&'static Shared> {
    SHARED.get()
}

/// What item `id` asks for.
fn action(id: usize) -> Option<Action> {
    match id {
        OPEN => Some(Action::Open),
        LOCK_ALL => Some(Action::LockAll),
        QUIT => Some(Action::Quit),
        n if n >= MOUNT => {
            let m = shared()?.mounts.lock().unwrap_or_else(|e| e.into_inner());
            m.0.get(n - MOUNT).map(|(p, _)| Action::Lock(p.clone()))
        }
        _ => None,
    }
}

/// The menu: (id, label), id 0 being a separator.
fn items() -> Vec<(usize, String)> {
    let mounts = shared()
        .map(|s| s.mounts.lock().unwrap_or_else(|e| e.into_inner()).0.clone())
        .unwrap_or_default();
    let mut v = vec![(OPEN, OPEN_LABEL.to_string()), (0, String::new())];
    for (i, (_, label)) in mounts.iter().enumerate() {
        v.push((MOUNT + i, format!("Lock {label}")));
    }
    if !mounts.is_empty() {
        v.push((LOCK_ALL, LOCK_ALL_LABEL.into()));
        v.push((0, String::new()));
    }
    v.push((QUIT, QUIT_LABEL.into()));
    v
}

pub mod tray {
    use super::*;

    pub struct Tray(());

    impl Tray {
        /// Shows these mounts in the menu, each with its label.
        pub fn set_mounts(&self, mounts: Mounts) {
            if let Some(s) = shared() {
                let mut m = s.mounts.lock().unwrap_or_else(|e| e.into_inner());
                if m.0 != mounts {
                    *m = (mounts, true);
                }
            }
        }

        /// On the main thread, applies changes to the menu (macOS; on
        /// Windows the menu is built when opened).
        pub fn pump(&self) {
            #[cfg(target_os = "macos")]
            imp::rebuild_if_changed();
        }
    }

    /// Shows the icon (64×64 RGBA) with its menu; `on` runs on the
    /// platform's UI thread.
    pub fn start(icon: &[u8], on: Handler) -> Result<Tray, String> {
        if SHARED
            .set(Shared {
                on,
                mounts: Mutex::new((Vec::new(), true)),
            })
            .is_err()
        {
            return Err("the tray is already running".into());
        }
        imp::start(icon)?;
        Ok(Tray(()))
    }
}

pub mod shortcut {
    use super::*;

    /// The bound trigger, or why there is none.
    pub type State = Arc<Mutex<Result<String, String>>>;

    pub fn start(on: Arc<dyn Fn() + Send + Sync>, state: State) {
        let r = imp::hotkey(on);
        *state.lock().unwrap_or_else(|e| e.into_inner()) = r;
    }
}

/// The Dock icon (macOS): shown while the window is, hidden while Vault
/// runs from its menu-bar item alone. A Dock icon the user kept in the
/// Dock stays, as for any app that is not running. Main thread only;
/// nothing elsewhere.
pub mod dock {
    pub fn set_visible(_visible: bool) {
        #[cfg(target_os = "macos")]
        super::imp::dock(_visible);
    }
}

pub mod notify {
    pub fn send(summary: &str, body: &str) -> Result<(), String> {
        super::imp::notify(summary, body)
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::Graphics::Gdi::{CreateBitmap, DeleteObject};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{MOD_ALT, MOD_CONTROL, MOD_NOREPEAT, MOD_SHIFT, RegisterHotKey};
    use windows_sys::Win32::UI::Shell::{
        NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_MODIFY, NIM_SETVERSION, NOTIFYICON_VERSION_4, NOTIFYICONDATAW,
        Shell_NotifyIconW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW, DestroyMenu, DispatchMessageW, GetCursorPos,
        GetMessageW, HICON, HWND_MESSAGE, ICONINFO, MF_SEPARATOR, MF_STRING, MSG, PostMessageW, RegisterClassW, SetForegroundWindow,
        TPM_RETURNCMD, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_APP, WM_CONTEXTMENU, WM_HOTKEY, WM_LBUTTONUP, WM_NULL,
        WM_RBUTTONUP, WNDCLASSW,
    };

    const CALLBACK: u32 = WM_APP + 1;
    /// NIN_SELECT and NIN_KEYSELECT (WM_USER, WM_USER + 1).
    const SELECT: u32 = 0x0400;
    const KEYSELECT: u32 = 0x0401;

    /// The tray window, for notifications from other threads.
    static WINDOW: OnceLock<usize> = OnceLock::new();

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn copy(dst: &mut [u16], s: &str) {
        let room = dst.len() - 1;
        for (d, c) in dst.iter_mut().zip(s.encode_utf16().take(room).chain(Some(0))) {
            *d = c;
        }
    }

    fn data(hwnd: HWND) -> NOTIFYICONDATAW {
        // SAFETY: NOTIFYICONDATAW is a plain C struct of integers, handles,
        // arrays and a GUID, for which all-zero bytes are a valid value.
        let mut n: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        n.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        n.hWnd = hwnd;
        n.uID = 1;
        n
    }

    /// An icon from 64×64 RGBA pixels; none (null) from anything else.
    fn icon(rgba: &[u8]) -> HICON {
        let bgra: Vec<u8> = rgba.as_chunks::<4>().0.iter().flat_map(|p| [p[2], p[1], p[0], p[3]]).collect();
        let mask = vec![0u8; 64 * 64 / 8];
        if bgra.len() != 64 * 64 * 4 {
            return std::ptr::null_mut();
        }
        // SAFETY: CreateBitmap reads 64×64 pixels of 32 bits from `bgra`
        // and of 1 bit from `mask`, the lengths checked and allocated just
        // above, and copies them. `info` is a live local during
        // CreateIconIndirect, which copies both bitmaps into the icon, so
        // they are deleted here and not used again; DeleteObject and
        // CreateIconIndirect accept a null handle if a bitmap failed.
        unsafe {
            let color = CreateBitmap(64, 64, 1, 32, bgra.as_ptr().cast());
            let mono = CreateBitmap(64, 64, 1, 1, mask.as_ptr().cast());
            let info = ICONINFO {
                fIcon: 1,
                xHotspot: 0,
                yHotspot: 0,
                hbmMask: mono,
                hbmColor: color,
            };
            let h = CreateIconIndirect(&info);
            DeleteObject(color);
            DeleteObject(mono);
            h
        }
    }

    fn menu(hwnd: HWND) {
        // SAFETY: `hwnd` is the tray window, passed by its own window
        // procedure on the thread that owns it. The popup menu is created,
        // null-checked, shown and destroyed here and its handle goes
        // nowhere else. Each label's wide string is a temporary that lives
        // until its AppendMenuW returns, and the call copies it; `p` is a
        // live local for GetCursorPos; the null pointers are for arguments
        // documented as optional.
        unsafe {
            let m = CreatePopupMenu();
            if m.is_null() {
                return;
            }
            for (id, label) in items() {
                if id == 0 {
                    AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
                } else {
                    AppendMenuW(m, MF_STRING, id, wide(&label).as_ptr());
                }
            }
            let mut p = POINT { x: 0, y: 0 };
            GetCursorPos(&mut p);
            // Without this the menu does not close when clicking elsewhere.
            SetForegroundWindow(hwnd);
            let id = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON, p.x, p.y, 0, hwnd, std::ptr::null());
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(m);
            if id > 0
                && let (Some(a), Some(s)) = (action(id as usize), shared())
            {
                (s.on)(a);
            }
        }
    }

    /// The tray window's procedure.
    ///
    /// # Safety
    ///
    /// For the system to call, as the window procedure of a window of the
    /// class registered in `start`.
    unsafe extern "system" fn proc(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
        if msg == CALLBACK {
            match (l & 0xffff) as u32 {
                WM_LBUTTONUP | SELECT | KEYSELECT => {
                    if let Some(s) = shared() {
                        (s.on)(Action::Open);
                    }
                }
                WM_RBUTTONUP | WM_CONTEXTMENU => menu(hwnd),
                _ => {}
            }
            return 0;
        }
        // SAFETY: the system's default handling, with the arguments of
        // this very call to the window procedure, unchanged.
        unsafe { DefWindowProcW(hwnd, msg, w, l) }
    }

    pub fn start(rgba: &[u8]) -> Result<(), String> {
        let rgba = rgba.to_vec();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("tray".into())
            .spawn(move || {
                // SAFETY: a window class and a message-only window created
                // and owned by this thread, which runs their message loop
                // until the process exits, so `proc` and the window stay
                // valid for every message. WNDCLASSW and MSG are plain C
                // structs for which all-zero is valid (a null handle, no
                // procedure); `class` and `title` are NUL-terminated and
                // outlive the calls given their pointers; `hwnd` is checked
                // before use; `n` comes from `data` and only the `uVersion`
                // member of its union is written, the one NIM_SETVERSION
                // reads; `msg` is a live local for the message calls.
                unsafe {
                    let inst = GetModuleHandleW(std::ptr::null());
                    let class = wide("VaultTray");
                    let mut wc: WNDCLASSW = std::mem::zeroed();
                    wc.lpfnWndProc = Some(proc);
                    wc.hInstance = inst;
                    wc.lpszClassName = class.as_ptr();
                    RegisterClassW(&wc);
                    let title = wide("Vault");
                    let hwnd = CreateWindowExW(
                        0,
                        class.as_ptr(),
                        title.as_ptr(),
                        0,
                        0,
                        0,
                        0,
                        0,
                        HWND_MESSAGE,
                        std::ptr::null_mut(),
                        inst,
                        std::ptr::null(),
                    );
                    if hwnd.is_null() {
                        let _ = tx.send(Err("cannot create the tray window".to_string()));
                        return;
                    }
                    let mut n = data(hwnd);
                    n.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
                    n.uCallbackMessage = CALLBACK;
                    n.hIcon = icon(&rgba);
                    copy(&mut n.szTip, "Vault");
                    if Shell_NotifyIconW(NIM_ADD, &n) == 0 {
                        let _ = tx.send(Err("the notification area refused the icon".to_string()));
                        return;
                    }
                    n.Anonymous.uVersion = NOTIFYICON_VERSION_4;
                    Shell_NotifyIconW(NIM_SETVERSION, &n);
                    let _ = WINDOW.set(hwnd as usize);
                    let _ = tx.send(Ok(()));
                    let mut msg: MSG = std::mem::zeroed();
                    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        rx.recv().map_err(|_| "the tray thread ended".to_string())?
    }

    pub fn hotkey(on: Arc<dyn Fn() + Send + Sync>) -> Result<String, String> {
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::Builder::new()
            .name("shortcut".into())
            .spawn(move || {
                // SAFETY: a hot key registered to this thread (a null
                // window), whose own message loop below receives its
                // WM_HOTKEY. MSG is a plain C struct for which all-zero is
                // valid, and `msg` is a live local for GetMessageW.
                unsafe {
                    if RegisterHotKey(
                        std::ptr::null_mut(),
                        1,
                        MOD_CONTROL | MOD_ALT | MOD_SHIFT | MOD_NOREPEAT,
                        u32::from(b'L'),
                    ) == 0
                    {
                        let _ = tx.send(Err("Ctrl+Alt+Shift+L is taken by another application".to_string()));
                        return;
                    }
                    let _ = tx.send(Ok("Ctrl+Alt+Shift+L".to_string()));
                    let mut msg: MSG = std::mem::zeroed();
                    while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                        if msg.message == WM_HOTKEY {
                            on();
                        }
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        rx.recv().map_err(|_| "the shortcut thread ended".to_string())?
    }

    pub fn notify(summary: &str, body: &str) -> Result<(), String> {
        let hwnd = *WINDOW.get().ok_or("notifications need the tray icon")? as HWND;
        let mut n = data(hwnd);
        n.uFlags = NIF_INFO;
        copy(&mut n.szInfoTitle, summary);
        copy(&mut n.szInfo, body);
        // SAFETY: `n` is a live, fully initialised NOTIFYICONDATAW with its
        // size set (see `data`) and NUL-terminated texts (see `copy`); the
        // call only reads it. A window handle that is no longer valid makes
        // the call fail, nothing worse.
        if unsafe { Shell_NotifyIconW(NIM_MODIFY, &n) } == 0 {
            return Err("the notification was refused".into());
        }
        Ok(())
    }
}

#[cfg(target_os = "macos")]
mod imp {
    use super::*;
    use objc2::rc::Retained;
    use objc2::runtime::{NSObject, Sel};
    use objc2::{MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
    use objc2_app_kit::{NSApplication, NSApplicationActivationPolicy, NSImage, NSMenu, NSMenuItem, NSStatusBar, NSStatusItem};
    use objc2_foundation::{NSData, NSSize, NSString};
    use std::cell::RefCell;
    use std::ffi::c_void;

    define_class!(
        // SAFETY: NSObject has no subclassing requirements and this class
        // does not implement Drop.
        #[unsafe(super(NSObject))]
        #[thread_kind = MainThreadOnly]
        #[name = "VaultTrayTarget"]
        struct Target;

        impl Target {
            // SAFETY: `menuAction:` takes one object and returns nothing,
            // as this method does. It is sent only by the menu items made
            // in `rebuild_if_changed`, so the sender is an NSMenuItem.
            #[unsafe(method(menuAction:))]
            fn menu_action(&self, sender: &NSMenuItem) {
                if let (Some(a), Some(s)) = (action(sender.tag() as usize), shared()) {
                    (s.on)(a);
                }
            }
        }
    );

    struct Ui {
        item: Retained<NSStatusItem>,
        menu: Retained<NSMenu>,
        target: Retained<Target>,
    }

    thread_local! {
        static UI: RefCell<Option<Ui>> = const { RefCell::new(None) };
    }

    const PNG: &[u8] = include_bytes!("../../assets/icons/vault_32.png");

    pub fn start(_: &[u8]) -> Result<(), String> {
        let mtm = MainThreadMarker::new().ok_or("the tray must be started on the main thread")?;
        let item = NSStatusBar::systemStatusBar().statusItemWithLength(-1.0);
        if let Some(button) = item.button(mtm) {
            let data = NSData::with_bytes(PNG);
            if let Some(img) = NSImage::initWithData(mtm.alloc::<NSImage>(), &data) {
                img.setSize(NSSize::new(18.0, 18.0));
                button.setImage(Some(&img));
            } else {
                button.setTitle(&NSString::from_str("Vault"));
            }
        }
        let menu = NSMenu::new(mtm);
        item.setMenu(Some(&menu));
        // SAFETY: `init` on a freshly allocated instance of our NSObject
        // subclass, which has no instance variables to set up; it returns
        // the initialised object, as the `Retained<Target>` type says.
        let target: Retained<Target> = unsafe { msg_send![Target::alloc(mtm), init] };
        UI.with(|u| *u.borrow_mut() = Some(Ui { item, menu, target }));
        rebuild_if_changed();
        Ok(())
    }

    /// Regular (Dock icon, app menu) or accessory (menu-bar item only).
    pub fn dock(visible: bool) {
        let Some(mtm) = MainThreadMarker::new() else { return };
        let app = NSApplication::sharedApplication(mtm);
        let policy = if visible {
            NSApplicationActivationPolicy::Regular
        } else {
            NSApplicationActivationPolicy::Accessory
        };
        app.setActivationPolicy(policy);
        if visible {
            // `activate` needs macOS 14; this works on every supported release.
            #[allow(deprecated)]
            app.activateIgnoringOtherApps(true);
        }
    }

    /// Rebuilds the menu if the mounts changed (main thread only).
    pub fn rebuild_if_changed() {
        let Some(mtm) = MainThreadMarker::new() else { return };
        let changed = shared().is_some_and(|s| std::mem::take(&mut s.mounts.lock().unwrap_or_else(|e| e.into_inner()).1));
        if !changed {
            return;
        }
        UI.with(|u| {
            let u = u.borrow();
            let Some(ui) = u.as_ref() else { return };
            let _ = &ui.item;
            ui.menu.removeAllItems();
            let sel: Sel = sel!(menuAction:);
            for (id, label) in items() {
                let it = if id == 0 {
                    NSMenuItem::separatorItem(mtm)
                } else {
                    // SAFETY: a freshly allocated item is initialised once,
                    // on the main thread (`mtm`), with the selector Target
                    // implements for exactly this sender. An item does not
                    // retain its target: `ui.target` is kept in `UI` beside
                    // the menu and never removed, so it outlives the item.
                    unsafe {
                        let it = NSMenuItem::initWithTitle_action_keyEquivalent(
                            NSMenuItem::alloc(mtm),
                            &NSString::from_str(&label),
                            Some(sel),
                            &NSString::from_str(""),
                        );
                        it.setTarget(Some(&ui.target));
                        it.setTag(id as isize);
                        it
                    }
                };
                ui.menu.addItem(&it);
            }
        });
    }

    #[repr(C)]
    struct EventTypeSpec {
        class: u32,
        kind: u32,
    }

    #[repr(C)]
    struct HotKeyId {
        signature: u32,
        id: u32,
    }

    // SAFETY: the declarations match Carbon's CarbonEvents.h: EventTargetRef,
    // EventHandlerRef and EventHotKeyRef are pointers, OSStatus is an i32,
    // EventTypeSpec and EventHotKeyID are the two-u32 structs above (the
    // latter passed by value), and the handler has the C calling convention.
    #[link(name = "Carbon", kind = "framework")]
    unsafe extern "C" {
        fn GetApplicationEventTarget() -> *mut c_void;
        fn InstallEventHandler(
            target: *mut c_void,
            handler: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut c_void) -> i32,
            count: u32,
            types: *const EventTypeSpec,
            data: *mut c_void,
            out: *mut *mut c_void,
        ) -> i32;
        fn RegisterEventHotKey(code: u32, modifiers: u32, id: HotKeyId, target: *mut c_void, options: u32, out: *mut *mut c_void) -> i32;
    }

    static HOTKEY: OnceLock<Arc<dyn Fn() + Send + Sync>> = OnceLock::new();

    /// The hot key's event handler: it uses none of its arguments.
    ///
    /// # Safety
    ///
    /// For Carbon to call, as the handler installed in `hotkey`.
    unsafe extern "C" fn pressed(_: *mut c_void, _: *mut c_void, _: *mut c_void) -> i32 {
        if let Some(f) = HOTKEY.get() {
            f();
        }
        0
    }

    pub fn hotkey(on: Arc<dyn Fn() + Send + Sync>) -> Result<String, String> {
        // kEventClassKeyboard 'keyb', kEventHotKeyPressed; kVK_ANSI_L;
        // controlKey | optionKey | shiftKey.
        const KEYB: u32 = u32::from_be_bytes(*b"keyb");
        const PRESSED: u32 = 5;
        const L: u32 = 0x25;
        const MODS: u32 = 0x1000 | 0x0800 | 0x0200;
        if HOTKEY.set(on).is_err() {
            return Err("the shortcut is already registered".into());
        }
        let spec = EventTypeSpec {
            class: KEYB,
            kind: PRESSED,
        };
        let (mut handler, mut key) = (std::ptr::null_mut(), std::ptr::null_mut());
        // SAFETY: the application's own event target; `pressed` is a
        // function, valid for the life of the process, and is given no user
        // data; `spec` is a live local, one entry as the count says, which
        // InstallEventHandler copies; `handler` and `key` are live locals
        // that receive references we never release, so the handler and the
        // hot key stay installed until the process exits.
        let r = unsafe {
            let t = GetApplicationEventTarget();
            match InstallEventHandler(t, pressed, 1, &spec, std::ptr::null_mut(), &mut handler) {
                0 => RegisterEventHotKey(
                    L,
                    MODS,
                    HotKeyId {
                        signature: u32::from_be_bytes(*b"VLT1"),
                        id: 1,
                    },
                    t,
                    0,
                    &mut key,
                ),
                e => e,
            }
        };
        if r != 0 {
            return Err(format!("Ctrl+Option+Shift+L could not be registered (error {r})"));
        }
        Ok("Ctrl+Option+Shift+L".into())
    }

    pub fn notify(summary: &str, body: &str) -> Result<(), String> {
        // The texts are arguments, never part of the script.
        std::process::Command::new("/usr/bin/osascript")
            .args([
                "-e",
                "on run argv",
                "-e",
                "display notification (item 2 of argv) with title (item 1 of argv)",
                "-e",
                "end run",
            ])
            .args([summary, body])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map_err(|e| e.to_string())
            .and_then(|s| if s.success() { Ok(()) } else { Err("osascript failed".into()) })
    }
}
