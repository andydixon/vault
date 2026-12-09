// SPDX-License-Identifier: GPL-3.0-or-later

//! Vault Desktop: unlock a vault, mount it under a session policy, and
//! watch or end the session; manage tether devices; see what the system
//! protects and what happened.
//!
//! The window enforces nothing. Each mount is served by its own helper
//! process (`vault::mount`), which owns the key and the session and locks
//! itself whether or not this window is open, with a watchdog of its own.
//! This process only collects the passphrase, hands the unlocked key to the
//! helper over a pipe, and sends control requests (extend, lock, emergency
//! lock) to the helper's private socket. The same helper serves
//! `vault mount`.
//!
//! The passphrase is typed into a buffer reserved up front, so editing it
//! does not normally reallocate and leave copies behind; it is zeroed when
//! used. The windowing toolkit and the operating system's input path may
//! still hold copies of the keystrokes, which this process cannot clear.

#![cfg_attr(windows, windows_subsystem = "windows")]

mod data;
#[cfg(any(windows, target_os = "macos"))]
mod native;
mod shell;

// The tray, its menu and the emergency-lock shortcut: over D-Bus on Linux,
// natively on Windows and macOS.
#[cfg(any(windows, target_os = "macos"))]
use native::tray;
#[cfg(target_os = "linux")]
use shell::tray;

use eframe::egui::{self, Color32, RichText};
use shell::Settings;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use vault::sentinel::Status as Prot;
use zeroize::Zeroizing;

/// Where mounting is built (docs/PLATFORM_SUPPORT.md: tested on Linux only).
const SUPPORTED: bool = cfg!(any(target_os = "linux", windows, target_os = "macos"));
/// The last entry means a custom number of minutes.
const COUNTDOWNS: [(&str, u64); 10] = [
    ("5 minutes", 300),
    ("15 minutes", 900),
    ("30 minutes", 1800),
    ("1 hour", 3600),
    ("2 hours", 7200),
    ("4 hours", 14_400),
    ("8 hours", 28_800),
    ("24 hours", 86_400),
    ("No countdown", 0),
    ("Custom…", 0),
];
const CUSTOM: usize = COUNTDOWNS.len() - 1;
/// Read cache by use: the profile's own size, or a preset
/// (`vault::sentinel::CACHE_PRESETS`).
const CACHE: [(&str, Option<&str>); 4] = [
    ("Profile default", None),
    ("Documents (8 MiB)", Some("documents")),
    ("Photos (64 MiB)", Some("photos")),
    ("Media (128 MiB)", Some("media")),
];

const IDLE: [(&str, u64); 5] = [
    ("Off", 0),
    ("5 minutes", 300),
    ("15 minutes", 900),
    ("30 minutes", 1800),
    ("1 hour", 3600),
];
const EXTENSIONS: [(&str, u64); 4] = [("+5 min", 300), ("+15 min", 900), ("+30 min", 1800), ("+1 hour", 3600)];
const PROFILES: [&str; 3] = ["standard", "hardened", "maximum"];
const PASS_CAPACITY: usize = 1024;
const ICON: &[u8] = include_bytes!("../../assets/icons/vault_64.rgba");

fn main() -> eframe::Result {
    // The mount helper and its watchdog are this same executable, started
    // with hidden arguments.
    {
        let a: Vec<std::ffi::OsString> = std::env::args_os().collect();
        if a.len() == 6 && a[1] == vault::mount::MOUNT_CMD {
            let s = |i: usize| Path::new(&a[i]).to_path_buf();
            std::process::exit(vault::mount::run(&s(2), &s(3), &s(4), &a[5].to_string_lossy()));
        }
        if a.len() == 6 && a[1] == vault::sentinel::watchdog::CMD {
            std::process::exit(vault::sentinel::watchdog::run(
                &a[2].to_string_lossy(),
                Path::new(&a[3]),
                Path::new(&a[4]),
                a[5] == "log",
            ));
        }
    }
    // The passphrase passes through this process: no core dumps, and where
    // the system allows it not debuggable by other processes of this user.
    let hardened = vault::platform::memory::harden_process().is_ok() && vault::platform::memory::DEBUG_BLOCKED;
    let icon = egui::IconData {
        rgba: ICON.to_vec(),
        width: 64,
        height: 64,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Vault")
            .with_app_id("cx.dixon.vault")
            .with_inner_size([680.0, 780.0])
            .with_min_inner_size([460.0, 520.0])
            .with_icon(Arc::new(icon)),
        ..Default::default()
    };
    eframe::run_native(
        "Vault",
        options,
        Box::new(move |cc| {
            theme::apply(&cc.egui_ctx);
            Ok(Box::new(App::new(cc.egui_ctx.clone(), hardened)))
        }),
    )
}

/// One mount, as its helper reports it.
#[derive(Clone, PartialEq)]
struct Row {
    mountpoint: PathBuf,
    left: Option<u64>,
    idle: Option<u64>,
    writable: bool,
    forensic: bool,
    profile: String,
    phase: String,
    extend: String,
    protections: Vec<(String, Prot)>,
}

/// What the unlock form asks for, besides paths and the passphrase.
#[derive(Clone)]
struct Opts {
    profile: vault::sentinel::Profile,
    ttl: u64,
    idle: u64,
    sleep: bool,
    screen: bool,
    read_only: bool,
    forensic: bool,
    device: Option<String>,
    /// A `--cache` preset, or the profile's size.
    cache: Option<&'static str>,
}

/// A USB device, attached or registered.
#[derive(Clone, PartialEq)]
struct Device {
    port: String,
    name: String,
    id: Option<String>,
    caps: String,
    registered: Option<String>,
}

mod backend {
    use super::*;
    use vault::sentinel::usb;

    pub fn mounts() -> Vec<Row> {
        vault::mount::list()
            .unwrap_or_default()
            .into_iter()
            .map(|s| Row {
                mountpoint: s.mountpoint,
                left: s.left,
                idle: s.idle,
                writable: s.writable,
                forensic: s.forensic,
                profile: s.profile,
                phase: s.phase,
                extend: s.extend,
                protections: s.protections,
            })
            .collect()
    }

    pub fn mount(dir: &Path, key: &Path, mnt: &Path, pass: Zeroizing<String>, o: Opts) -> Result<String, String> {
        let s = |e: vault::error::Error| e.to_string();
        let d = |n: u64| (n > 0).then(|| Duration::from_secs(n));
        let mut opts = vault::sentinel::Options::profile(o.profile);
        opts.policy.ttl = d(o.ttl);
        opts.policy.idle = d(o.idle);
        opts.policy.lock_on_sleep = o.sleep;
        if !o.screen {
            opts.screen_lock = vault::sentinel::Want::Off;
            opts.policy.lock_on_screen_lock = false;
        }
        opts.forensic = o.forensic;
        opts.writable = !o.read_only && !o.forensic;
        if let Some(c) = o.cache.and_then(vault::sentinel::parse_cache) {
            opts.cache = c;
        }
        if let Some(name) = &o.device {
            let list = usb::load(&usb::registry_path().map_err(s)?).map_err(s)?;
            opts.device = Some(usb::resolve(&list, name).ok_or_else(|| format!("No registered device {name:?}."))?);
        }
        opts.check()?;
        // The default mount point (~/Vault) does not exist on first run.
        #[cfg(unix)]
        if !mnt.exists() && mnt.parent().is_some_and(Path::is_dir) {
            use std::os::unix::fs::DirBuilderExt;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(mnt)
                .map_err(|e| format!("Could not create the folder {}: {e}.", mnt.display()))?;
        }
        vault::mount::check_mountpoint(mnt, dir, key)
            .map_err(|e| format!("Cannot mount there: {e}. Choose an empty folder of yours, outside the vault."))?;
        let id = vault::keyfile::unlock(key, pass.as_bytes()).map_err(|e| match e {
            vault::keyfile::Error::IncorrectPassphrase => "Wrong passphrase for this key file.".to_string(),
            vault::keyfile::Error::NotAKeyFile => format!("{} is not a vault key file.", key.display()),
            e => format!("The key file could not be read: {e}."),
        })?;
        drop(pass);
        let hidden = vault::mount::start(dir, mnt, &id, &opts).map_err(s)?;
        id.close();
        Ok(match hidden {
            0 => format!("Mounted at {}.", mnt.display()),
            n => format!(
                "Mounted at {}. {n} files are hidden by a folder of the same name; vault get still reaches them.",
                mnt.display()
            ),
        })
    }

    pub fn control(mnt: &Path, req: &str) -> Result<String, String> {
        let r = vault::mount::control(mnt, req).map_err(|e| e.to_string())?;
        match r.strip_prefix("ok") {
            Some(rest) => Ok(rest.trim().to_string()),
            None => Err(r.strip_prefix("error ").unwrap_or(&r).to_string()),
        }
    }

    /// Extends, proving the passphrase when one is given.
    pub fn extend(mnt: &Path, secs: u64, proof: Option<(PathBuf, Zeroizing<String>)>) -> Result<u64, String> {
        let s = |e: vault::error::Error| e.to_string();
        match proof {
            None => vault::mount::extend(mnt, secs, None).map_err(s),
            Some((key, pass)) => {
                let id = vault::keyfile::unlock(&key, pass.as_bytes()).map_err(|_| "Re-authentication failed.".to_string())?;
                drop(pass);
                let r = vault::mount::extend(mnt, secs, Some(id.seed())).map_err(s);
                id.close();
                r
            }
        }
    }

    pub fn devices() -> Result<Vec<Device>, String> {
        let reg = usb::load(&usb::registry_path().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let attached = usb::list();
        let mut out: Vec<Device> = attached
            .iter()
            .map(|d| Device {
                port: d.port.clone(),
                name: d.name(),
                id: d.id(),
                caps: d.capabilities.join(", "),
                registered: reg.iter().find(|e| Some(&e.id) == d.id().as_ref()).map(|e| e.name.clone()),
            })
            .collect();
        for e in &reg {
            if !attached.iter().any(|d| d.id().as_ref() == Some(&e.id)) {
                out.push(Device {
                    port: String::new(),
                    name: e.description.clone(),
                    id: Some(e.id.clone()),
                    caps: "not attached".into(),
                    registered: Some(e.name.clone()),
                });
            }
        }
        Ok(out)
    }

    pub fn register(name: &str, d: &Device) -> Result<String, String> {
        let path = usb::registry_path().map_err(|e| e.to_string())?;
        let mut reg = usb::load(&path).map_err(|e| e.to_string())?;
        let id =
            d.id.clone()
                .ok_or("This device has no serial number, so it cannot be told apart from another of its kind.")?;
        if name.is_empty() || reg.iter().any(|e| e.name == name) {
            return Err("Choose a name no other device has.".into());
        }
        reg.push(usb::Enrolled {
            name: name.to_string(),
            id,
            description: d.name.clone(),
        });
        usb::save(&path, &reg).map_err(|e| e.to_string())?;
        Ok(format!("Registered {name}."))
    }

    pub fn unregister(name: &str) -> Result<String, String> {
        let path = usb::registry_path().map_err(|e| e.to_string())?;
        let mut reg = usb::load(&path).map_err(|e| e.to_string())?;
        reg.retain(|e| e.name != name);
        usb::save(&path, &reg).map_err(|e| e.to_string())?;
        Ok(format!("Removed {name}."))
    }

    /// Makes a credential on the attached security key (one touch) and
    /// registers it for authenticated tethering.
    pub fn register_fido(name: &str) -> Result<String, String> {
        #[cfg(target_os = "linux")]
        {
            let path = usb::registry_path().map_err(|e| e.to_string())?;
            let mut reg = usb::load(&path).map_err(|e| e.to_string())?;
            if name.is_empty() || reg.iter().any(|e| e.name == name) {
                return Err("Choose a name no other device has.".into());
            }
            let (cred, description) = vault::sentinel::fido::enrol(&|| {}).map_err(|e| e.to_string())?;
            reg.push(usb::Enrolled {
                name: name.to_string(),
                id: cred.encode(),
                description,
            });
            usb::save(&path, &reg).map_err(|e| e.to_string())?;
            Ok(format!("Registered {name} as a security key."))
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = name;
            Err("Security keys can be registered on Linux only.".into())
        }
    }
}

/// Writes a new key file and creates an empty vault, like `vault genkey`
/// and `vault init`. An empty decoy leaves the second slot random.
fn create_vault(dir: &Path, key: &Path, pass: Zeroizing<String>, decoy: Zeroizing<String>) -> Result<String, String> {
    if pass.is_empty() {
        return Err("Choose a passphrase.".into());
    }
    if *pass == *decoy {
        return Err("The decoy passphrase must differ from the passphrase.".into());
    }
    if key.exists() {
        return Err(format!("{} already exists; choose another key file.", key.display()));
    }
    if dir.join(vault::store::MARKER_NAME).exists() {
        return Err(format!("{} is already a vault.", dir.display()));
    }
    if let Some(parent) = key.parent() {
        vault::platform::fs::create_private_dir_all(parent).map_err(|e| e.to_string())?;
    }
    vault::keyfile::write(key, pass.as_bytes(), decoy.as_bytes()).map_err(|e| e.to_string())?;
    drop((pass, decoy));
    let pool = Arc::new(vault::pipeline::Pool::new(vault::pipeline::Pool::default_workers()));
    vault::store::Store::init(dir, 0, pool).map_err(|e| e.to_string())?;
    Ok(format!(
        "Created a vault at {} with its key at {}. Keep the key file off the storage that holds the vault.",
        dir.display(),
        key.display()
    ))
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Mounts,
    Data,
    Devices,
    Diagnostics,
    Activity,
    Settings,
}

#[cfg(any(target_os = "linux", windows, target_os = "macos"))]
type TrayHandle = Arc<tray::Tray>;
#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
type TrayHandle = ();

/// Emergency-locks every mount; the number that could not be locked.
fn lock_all_now() -> usize {
    backend::mounts()
        .iter()
        .filter(|r| backend::control(&r.mountpoint, "emergency").is_err())
        .count()
}

struct App {
    settings: Settings,
    page: Page,
    pass: Zeroizing<String>,
    /// Passphrase for re-authenticated extensions, separate from unlocking.
    extend_pass: Zeroizing<String>,
    countdown: usize,
    custom_minutes: u32,
    idle: usize,
    lock_on_sleep: bool,
    lock_on_screen: bool,
    read_only: bool,
    forensic: bool,
    device: Option<String>,
    cache: usize,
    mounts: Arc<Mutex<Vec<Row>>>,
    task: Option<mpsc::Receiver<Result<String, String>>>,
    message: Option<Result<String, String>>,
    devices: Option<Result<Vec<Device>, String>>,
    new_device_name: String,
    checks: Option<Vec<vault::doctor::Check>>,
    activity: Vec<String>,
    notify_on: Arc<AtomicBool>,
    discreet: Arc<AtomicBool>,
    tray: Result<TrayHandle, String>,
    #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
    shortcut: Arc<Mutex<Result<String, String>>>,
    creating: bool,
    new_pass: [Zeroizing<String>; 4],
    hardened: bool,
    data: data::Data,
    /// Mounts seen last frame: when one ends, the Data page is cleared.
    mounted_before: usize,
}

/// The CLI's defaults: $VAULT_DIR / $VAULT_KEY, else under ~/.vault.
fn default_path(env: &str, name: &str) -> String {
    std::env::var_os(env)
        .map(PathBuf::from)
        .unwrap_or_else(|| vault::util::home_dir().unwrap_or_default().join(".vault").join(name))
        .display()
        .to_string()
}

fn profile(name: &str) -> vault::sentinel::Profile {
    vault::sentinel::Profile::parse(name).unwrap_or(vault::sentinel::Profile::Standard)
}

impl App {
    fn new(ctx: egui::Context, hardened: bool) -> App {
        let settings = Settings::load(Settings {
            vault_dir: default_path("VAULT_DIR", "store"),
            key: default_path("VAULT_KEY", "key"),
            mountpoint: vault::util::home_dir().unwrap_or_default().join("Vault").display().to_string(),
            profile: "standard".into(),
            notifications: true,
            discreet: true,
        });
        let notify_on = Arc::new(AtomicBool::new(settings.notifications));
        let discreet = Arc::new(AtomicBool::new(settings.discreet));
        let mounts = Arc::new(Mutex::new(Vec::new()));
        let tray = Self::start_tray(&ctx);
        #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
        let tray_menu = tray.as_ref().ok().cloned();
        // Status comes from the helpers' sockets, off the UI thread; the
        // window repaints only when something changed.
        {
            let (shared, ctx, notify_on, discreet) = (Arc::clone(&mounts), ctx.clone(), Arc::clone(&notify_on), Arc::clone(&discreet));
            std::thread::spawn(move || {
                #[cfg(target_os = "linux")]
                let bus = zbus::blocking::Connection::session().ok();
                let mut before: Vec<(PathBuf, Option<u64>)> = Vec::new();
                loop {
                    let rows = backend::mounts();
                    let now: Vec<_> = rows.iter().map(|r| (r.mountpoint.clone(), r.left)).collect();
                    if notify_on.load(Ordering::Relaxed) {
                        for (_summary, _body) in shell::events(&before, &now, discreet.load(Ordering::Relaxed)) {
                            #[cfg(target_os = "linux")]
                            if let Some(b) = &bus {
                                let _ = shell::notify::send(b, &_summary, &_body);
                            }
                            #[cfg(any(windows, target_os = "macos"))]
                            let _ = native::notify::send(&_summary, &_body);
                        }
                    }
                    #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
                    if let Some(t) = &tray_menu {
                        let discreet = discreet.load(Ordering::Relaxed);
                        t.set_mounts(
                            rows.iter()
                                .enumerate()
                                .map(|(n, r)| {
                                    let label = if discreet {
                                        format!("vault {}", n + 1)
                                    } else {
                                        r.mountpoint
                                            .file_name()
                                            .map_or_else(|| r.mountpoint.display().to_string(), |f| f.to_string_lossy().into_owned())
                                    };
                                    (r.mountpoint.clone(), label)
                                })
                                .collect(),
                        );
                    }
                    before = now;
                    let mut cur = shared.lock().unwrap_or_else(|e| e.into_inner());
                    if *cur != rows {
                        *cur = rows;
                        ctx.request_repaint();
                    }
                    drop(cur);
                    std::thread::sleep(Duration::from_secs(1));
                }
            });
        }
        #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
        let shortcut: Arc<Mutex<Result<String, String>>> = Arc::new(Mutex::new(Err("waiting for the desktop".into())));
        #[cfg(any(windows, target_os = "macos"))]
        native::shortcut::start(
            Arc::new(|| {
                std::thread::spawn(lock_all_now);
            }),
            Arc::clone(&shortcut),
        );
        #[cfg(target_os = "linux")]
        match zbus::blocking::Connection::session() {
            Ok(c) => shell::shortcut::start(
                c,
                Arc::new(|| {
                    std::thread::spawn(lock_all_now);
                }),
                Arc::clone(&shortcut),
            ),
            Err(e) => *shortcut.lock().unwrap_or_else(|e| e.into_inner()) = Err(format!("no session bus ({e})")),
        }
        let p = profile(&settings.profile);
        let mut app = App {
            settings,
            page: Page::Mounts,
            pass: Zeroizing::new(String::with_capacity(PASS_CAPACITY)),
            extend_pass: Zeroizing::new(String::with_capacity(PASS_CAPACITY)),
            countdown: 3,
            custom_minutes: 90,
            idle: 0,
            lock_on_sleep: true,
            lock_on_screen: true,
            read_only: false,
            forensic: false,
            device: None,
            cache: 0,
            mounts,
            task: None,
            message: None,
            devices: None,
            new_device_name: String::new(),
            checks: None,
            activity: Vec::new(),
            notify_on,
            discreet,
            tray,
            #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
            shortcut,
            creating: false,
            new_pass: std::array::from_fn(|_| Zeroizing::new(String::with_capacity(PASS_CAPACITY))),
            hardened,
            data: data::Data::default(),
            mounted_before: 0,
        };
        app.apply_profile(p);
        app
    }

    #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
    fn start_tray(ctx: &egui::Context) -> Result<TrayHandle, String> {
        use shell::Action;
        let c = ctx.clone();
        let on: Arc<dyn Fn(Action) + Send + Sync> = Arc::new(move |a| match a {
            Action::Open => {
                c.send_viewport_cmd(egui::ViewportCommand::Visible(true));
                c.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
                c.send_viewport_cmd(egui::ViewportCommand::Focus);
            }
            // Off the tray's thread: a lock can take a while.
            Action::LockAll => {
                std::thread::spawn(lock_all_now);
            }
            Action::Lock(m) => {
                std::thread::spawn(move || backend::control(&m, "lock"));
            }
            Action::Quit => c.send_viewport_cmd(egui::ViewportCommand::Close),
        });
        #[cfg(target_os = "linux")]
        let t = {
            let conn = zbus::blocking::Connection::session().map_err(|e| format!("no session bus ({e})"))?;
            tray::start(&conn, tray::argb(ICON, 64, 64), on)?
        };
        #[cfg(any(windows, target_os = "macos"))]
        let t = tray::start(ICON, on)?;
        Ok(Arc::new(t))
    }

    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    fn start_tray(_: &egui::Context) -> Result<TrayHandle, String> {
        Err("not available on this platform".into())
    }

    /// The form's defaults for a profile; each can still be changed.
    fn apply_profile(&mut self, p: vault::sentinel::Profile) {
        let o = vault::sentinel::Options::profile(p);
        let secs = o.policy.ttl.map_or(0, |d| d.as_secs());
        self.countdown = COUNTDOWNS[..CUSTOM].iter().position(|c| c.1 == secs).unwrap_or(3);
        let idle = o.policy.idle.map_or(0, |d| d.as_secs());
        self.idle = IDLE.iter().position(|c| c.1 == idle).unwrap_or(0);
        self.lock_on_screen = o.screen_lock != vault::sentinel::Want::Off;
        self.settings.profile = p.name().into();
    }

    /// Runs `f` off the UI thread; its result becomes the message.
    fn run(&mut self, ctx: &egui::Context, f: impl FnOnce() -> Result<String, String> + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(f());
            ctx.request_repaint();
        });
        self.task = Some(rx);
        self.message = None;
    }

    fn poll(&mut self) {
        if let Some(rx) = &self.task
            && let Ok(r) = rx.try_recv()
        {
            self.message = Some(r);
            self.task = None;
            // Whatever it was may have changed the device list.
            self.devices = None;
        }
    }

    fn unlock(&mut self, ctx: &egui::Context) {
        let pass = std::mem::replace(&mut self.pass, Zeroizing::new(String::with_capacity(PASS_CAPACITY)));
        let (dir, key, mnt) = (
            PathBuf::from(&self.settings.vault_dir),
            PathBuf::from(&self.settings.key),
            PathBuf::from(&self.settings.mountpoint),
        );
        let ttl = if self.countdown == CUSTOM {
            u64::from(self.custom_minutes.max(1)) * 60
        } else {
            COUNTDOWNS[self.countdown].1
        };
        let o = Opts {
            profile: profile(&self.settings.profile),
            ttl,
            idle: IDLE[self.idle].1,
            sleep: self.lock_on_sleep,
            screen: self.lock_on_screen,
            read_only: self.read_only,
            forensic: self.forensic,
            device: self.device.clone(),
            cache: CACHE[self.cache].1,
        };
        // Paths and preferences only.
        let _ = self.settings.save();
        self.run(ctx, move || backend::mount(&dir, &key, &mnt, pass, o));
    }

    fn unlock_card(&mut self, ui: &mut egui::Ui) {
        theme::card(ui, |ui| {
            ui.label(RichText::new("Unlock a vault").heading());
            if !Path::new(&self.settings.vault_dir).join(vault::store::MARKER_NAME).exists() {
                ui.label(theme::muted(
                    ui,
                    "There is no vault at this folder yet. Create one below, or change the folder.",
                ));
            }
            ui.add_space(theme::SP[0]);
            let busy = self.task.is_some();
            egui::Grid::new("unlock")
                .num_columns(2)
                .spacing([theme::SP[1], theme::SP[0] + 2.0])
                .show(ui, |ui| {
                    let field = |ui: &mut egui::Ui, label: &str, v: &mut String| {
                        let l = ui.label(theme::muted(ui, label));
                        ui.add(egui::TextEdit::singleline(v).desired_width(f32::INFINITY)).labelled_by(l.id);
                        ui.end_row();
                    };
                    field(ui, "Vault folder", &mut self.settings.vault_dir);
                    field(ui, "Key file", &mut self.settings.key);
                    field(ui, "Mount at", &mut self.settings.mountpoint);
                    let l = ui.label(theme::muted(ui, "Passphrase"));
                    let r = ui
                        .add(
                            egui::TextEdit::singleline(&mut *self.pass)
                                .password(true)
                                .desired_width(f32::INFINITY),
                        )
                        .labelled_by(l.id);
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !self.pass.is_empty() && !busy && SUPPORTED {
                        self.unlock(ui.ctx());
                    }
                    ui.end_row();
                    let l = ui.label(theme::muted(ui, "Profile"));
                    let mut chosen = self.settings.profile.clone();
                    egui::ComboBox::from_id_salt("profile")
                        .selected_text(chosen.as_str())
                        .show_ui(ui, |ui| {
                            for p in PROFILES {
                                ui.selectable_value(&mut chosen, p.to_string(), p);
                            }
                        })
                        .response
                        .labelled_by(l.id);
                    if chosen != self.settings.profile {
                        self.apply_profile(profile(&chosen));
                    }
                    ui.end_row();
                    let l = ui.label(theme::muted(ui, "Lock after"));
                    ui.horizontal(|ui| {
                        egui::ComboBox::from_id_salt("countdown")
                            .selected_text(COUNTDOWNS[self.countdown].0)
                            .show_ui(ui, |ui| {
                                for (i, (name, _)) in COUNTDOWNS.iter().enumerate() {
                                    ui.selectable_value(&mut self.countdown, i, *name);
                                }
                            })
                            .response
                            .labelled_by(l.id);
                        if self.countdown == CUSTOM {
                            ui.add(egui::DragValue::new(&mut self.custom_minutes).range(1..=10_080).suffix(" min"))
                                .labelled_by(l.id);
                        }
                    });
                    ui.end_row();
                    let l = ui.label(theme::muted(ui, "Idle timeout"));
                    egui::ComboBox::from_id_salt("idle")
                        .selected_text(IDLE[self.idle].0)
                        .show_ui(ui, |ui| {
                            for (i, (name, _)) in IDLE.iter().enumerate() {
                                ui.selectable_value(&mut self.idle, i, *name);
                            }
                        })
                        .response
                        .labelled_by(l.id);
                    ui.end_row();
                    let l = ui.label(theme::muted(ui, "Read cache"));
                    egui::ComboBox::from_id_salt("cache")
                        .selected_text(CACHE[self.cache].0)
                        .show_ui(ui, |ui| {
                            for (i, (name, _)) in CACHE.iter().enumerate() {
                                ui.selectable_value(&mut self.cache, i, *name);
                            }
                        })
                        .response
                        .labelled_by(l.id);
                    ui.end_row();
                    let l = ui.label(theme::muted(ui, "Require device"));
                    let names: Vec<String> = match &self.devices {
                        Some(Ok(d)) => d.iter().filter_map(|d| d.registered.clone()).collect(),
                        _ => Vec::new(),
                    };
                    egui::ComboBox::from_id_salt("device")
                        .selected_text(self.device.clone().unwrap_or_else(|| "None".into()))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut self.device, None, "None");
                            for n in names {
                                ui.selectable_value(&mut self.device, Some(n.clone()), n);
                            }
                        })
                        .response
                        .labelled_by(l.id);
                    ui.end_row();
                    ui.label("");
                    ui.checkbox(&mut self.lock_on_sleep, "Lock when the computer sleeps");
                    ui.end_row();
                    ui.label("");
                    ui.checkbox(&mut self.lock_on_screen, "Lock when the screen locks or the session is switched");
                    ui.end_row();
                    ui.label("");
                    ui.horizontal(|ui| {
                        ui.checkbox(&mut self.read_only, "Read-only");
                        ui.checkbox(&mut self.forensic, "Forensic (writes nothing to the vault)");
                    });
                    ui.end_row();
                });
            ui.add_space(theme::SP[1]);
            ui.horizontal(|ui| {
                let ok = SUPPORTED && !busy && !self.pass.is_empty();
                if ui.add_enabled(ok, theme::primary(ui, "Unlock and mount")).clicked() {
                    self.unlock(ui.ctx());
                }
                if busy {
                    ui.spinner();
                    ui.label(theme::muted(ui, "Working…"));
                }
            });
            ui.add_space(theme::SP[0]);
            let note = if SUPPORTED {
                "Files are saved into the vault when they are closed; while a vault is mounted writable, other vault commands wait. Closing this window does not end a mount: each locks itself on time, and unsaved changes are lost then."
            } else {
                "Mounting is not available on this platform (see docs/PLATFORM_SUPPORT.md). The command-line vault works here."
            };
            ui.label(theme::muted(ui, note));
        });
    }

    fn create_card(&mut self, ui: &mut egui::Ui) {
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Create a vault").heading());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button(if self.creating { "Cancel" } else { "New vault…" }).clicked() {
                        self.creating = !self.creating;
                        for p in &mut self.new_pass {
                            p.clear();
                        }
                    }
                });
            });
            if !self.creating {
                ui.label(theme::muted(ui, "A new key file and an empty vault, at the folder and key file paths above.").small());
                return;
            }
            egui::Grid::new("create")
                .num_columns(2)
                .spacing([theme::SP[1], theme::SP[0] + 2.0])
                .show(ui, |ui| {
                    for (i, label) in ["Passphrase", "Again", "Decoy passphrase (optional)", "Decoy again"]
                        .iter()
                        .enumerate()
                    {
                        let l = ui.label(theme::muted(ui, label));
                        ui.add(
                            egui::TextEdit::singleline(&mut *self.new_pass[i])
                                .password(true)
                                .desired_width(f32::INFINITY),
                        )
                        .labelled_by(l.id);
                        ui.end_row();
                    }
                });
            let [p, p2, d, d2] = &self.new_pass;
            let problem = if p.is_empty() {
                Some("Choose a passphrase.")
            } else if p != p2 {
                Some("The passphrases do not match.")
            } else if d != d2 {
                Some("The decoy passphrases do not match.")
            } else if !d.is_empty() && d == p {
                Some("The decoy passphrase must differ.")
            } else {
                None
            };
            ui.label(
                theme::muted(
                    ui,
                    problem.unwrap_or("The decoy passphrase opens a second, separate set of files that cannot be told apart from the first. Leave it empty for none."),
                )
                .small(),
            );
            if ui
                .add_enabled(problem.is_none() && self.task.is_none(), theme::primary(ui, "Create"))
                .clicked()
            {
                let take = |z: &mut Zeroizing<String>| std::mem::replace(z, Zeroizing::new(String::with_capacity(PASS_CAPACITY)));
                let (pass, decoy) = (take(&mut self.new_pass[0]), take(&mut self.new_pass[2]));
                self.new_pass[1].clear();
                self.new_pass[3].clear();
                self.creating = false;
                let (dir, key) = (PathBuf::from(&self.settings.vault_dir), PathBuf::from(&self.settings.key));
                let _ = self.settings.save();
                self.run(ui.ctx(), move || create_vault(&dir, &key, pass, decoy));
            }
        });
    }

    fn session_card(&mut self, ui: &mut egui::Ui, row: &Row) {
        theme::card(ui, |ui| {
            let name = row
                .mountpoint
                .file_name()
                .map_or_else(|| row.mountpoint.display().to_string(), |n| n.to_string_lossy().into_owned());
            ui.label(RichText::new(name).heading());
            let how = if row.forensic {
                "forensic, read-only"
            } else if row.writable {
                "writable"
            } else {
                "read-only"
            };
            ui.label(theme::muted(
                ui,
                &format!("Mounted {how}, {} profile, at {}", row.profile, row.mountpoint.display()),
            ));
            match row.phase.as_str() {
                "mounted" => {}
                "locking" => {
                    ui.label(theme::muted(ui, "Locking now."));
                }
                "revoked" => {
                    ui.label(theme::muted(ui, "Locked; unmounting."));
                }
                p => {
                    ui.label(theme::muted(ui, &format!("State: {p}")));
                }
            }
            ui.add_space(theme::SP[2]);
            ui.vertical_centered(|ui| {
                ui.label(theme::muted(ui, "Time until automatic lock"));
                let t = row.left.map_or_else(|| "No countdown".to_string(), clock);
                ui.label(RichText::new(t).monospace().strong().size(44.0));
                let can = row.left.is_some() && self.task.is_none() && row.extend != "never";
                let needs_pass = row.extend == "passphrase";
                if needs_pass && row.left.is_some() {
                    ui.horizontal(|ui| {
                        ui.add_space((ui.available_width() - 320.0).max(0.0) / 2.0);
                        let l = ui.label(theme::muted(ui, "Passphrase to extend"));
                        ui.add(
                            egui::TextEdit::singleline(&mut *self.extend_pass)
                                .password(true)
                                .desired_width(160.0),
                        )
                        .labelled_by(l.id);
                    });
                }
                ui.horizontal(|ui| {
                    ui.add_space((ui.available_width() - 4.0 * 92.0).max(0.0) / 2.0);
                    for (label, secs) in EXTENSIONS {
                        let enabled = can && (!needs_pass || !self.extend_pass.is_empty());
                        if ui
                            .add_enabled(enabled, egui::Button::new(label).min_size(egui::vec2(84.0, 30.0)))
                            .clicked()
                        {
                            let m = row.mountpoint.clone();
                            let proof = needs_pass.then(|| {
                                (
                                    PathBuf::from(&self.settings.key),
                                    std::mem::replace(&mut self.extend_pass, Zeroizing::new(String::with_capacity(PASS_CAPACITY))),
                                )
                            });
                            self.run(ui.ctx(), move || {
                                backend::extend(&m, secs, proof).map(|left| format!("Extended: {} left.", human(left)))
                            });
                        }
                    }
                });
                if row.extend == "never" && row.left.is_some() {
                    ui.label(theme::muted(ui, "This session's policy does not allow extending it.").small());
                }
            });
            ui.add_space(theme::SP[2]);
            ui.label(theme::muted(ui, "Session protection"));
            let idle = row
                .idle
                .map_or(theme::Status::Off, |s| theme::Status::Active(format!("{} without use", human(s))));
            theme::status_row(
                ui,
                "Countdown",
                if row.left.is_some() {
                    theme::Status::Active(String::new())
                } else {
                    theme::Status::Off
                },
            );
            theme::status_row(ui, "Idle timeout", idle);
            let mut prots = row.protections.clone();
            prots.sort_by_key(|(k, _)| PROTECTION_ORDER.iter().position(|o| o == k).unwrap_or(usize::MAX));
            for (k, p) in prots {
                theme::status_row(ui, protection_label(&k), theme::Status::from(p));
            }
            ui.add_space(theme::SP[1]);
            ui.horizontal(|ui| {
                if ui.button("Open folder").clicked() {
                    open(&row.mountpoint);
                }
                if self.task.is_some() {
                    ui.spinner();
                }
                if ui.add_enabled(self.task.is_none(), egui::Button::new("Lock")).clicked() {
                    let m = row.mountpoint.clone();
                    self.run(ui.ctx(), move || {
                        backend::control(&m, "lock").map(|_| format!("Locked {}.", m.display()))
                    });
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(theme::danger(ui, "Emergency lock")).clicked() {
                        let m = row.mountpoint.clone();
                        self.run(ui.ctx(), move || {
                            backend::control(&m, "emergency")
                                .map(|_| format!("{} was locked; open files can no longer be read.", m.display()))
                        });
                    }
                });
            });
        });
    }

    fn devices_page(&mut self, ui: &mut egui::Ui) {
        if self.devices.is_none() {
            self.devices = Some(backend::devices());
        }
        theme::card(ui, |ui| {
            ui.label(RichText::new("Devices").heading());
            ui.label(
                theme::muted(
                    ui,
                    "A mount can require a registered device and lock the moment it is removed. A USB device is checked for presence only: anyone can make one that reports the same identifiers. A FIDO2 security key registered as such proves itself with a signature over a fresh challenge at every check.",
                ),
            );
            ui.add_space(theme::SP[1]);
            ui.horizontal(|ui| {
                let l = ui.label(theme::muted(ui, "Name for a new registration"));
                ui.add(egui::TextEdit::singleline(&mut self.new_device_name).desired_width(160.0))
                    .labelled_by(l.id);
                if ui.button("Refresh").clicked() {
                    self.devices = None;
                }
                let ok = !self.new_device_name.trim().is_empty() && self.task.is_none();
                if ui
                    .add_enabled(ok, egui::Button::new("Register security key"))
                    .on_hover_text("Makes a new credential on the attached FIDO2 key: touch it when it flashes")
                    .clicked()
                {
                    let n = self.new_device_name.trim().to_string();
                    self.new_device_name.clear();
                    self.run(ui.ctx(), move || backend::register_fido(&n));
                }
            });
            ui.add_space(theme::SP[0]);
            let list = self.devices.clone().unwrap_or(Ok(Vec::new()));
            match list {
                Err(e) => {
                    ui.label(e);
                }
                Ok(list) => {
                    egui::Grid::new("devices").num_columns(4).striped(true).show(ui, |ui| {
                        for d in &list {
                            ui.label(&d.name);
                            ui.label(theme::muted(ui, if d.caps.is_empty() { "-" } else { &d.caps }).small());
                            ui.label(theme::muted(ui, d.id.as_deref().unwrap_or("no serial number")).small().monospace());
                            match &d.registered {
                                Some(n) => {
                                    if ui.button(format!("Remove {n}")).clicked() {
                                        let n = n.clone();
                                        self.run(ui.ctx(), move || backend::unregister(&n));
                                    }
                                }
                                None => {
                                    let ok = d.id.is_some() && !self.new_device_name.trim().is_empty() && self.task.is_none();
                                    if ui.add_enabled(ok, egui::Button::new("Register")).clicked() {
                                        let (n, d) = (self.new_device_name.trim().to_string(), d.clone());
                                        self.new_device_name.clear();
                                        self.run(ui.ctx(), move || backend::register(&n, &d));
                                    }
                                }
                            }
                            ui.end_row();
                        }
                    });
                }
            }
        });
    }

    fn diagnostics_page(&mut self, ui: &mut egui::Ui) {
        if self.checks.is_none() {
            self.checks = Some(vault::doctor::run());
        }
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Security diagnostics").heading());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Check again").clicked() {
                        self.checks = None;
                    }
                });
            });
            ui.label(theme::muted(ui, "What this computer provides right now. There is no overall score.").small());
            ui.add_space(theme::SP[1]);
            for c in self.checks.clone().unwrap_or_default() {
                theme::status_row(ui, c.name, theme::Status::from(c.status));
                ui.label(theme::muted(ui, &c.detail).small());
                ui.add_space(theme::SP[0]);
            }
            if !self.hardened {
                theme::status_row(ui, "this window", theme::Status::Failed);
                ui.label(
                    theme::muted(
                        ui,
                        "Core dumps could not be disabled for this window; the passphrase typed here is less protected.",
                    )
                    .small(),
                );
            }
        });
    }

    fn activity_page(&mut self, ui: &mut egui::Ui) {
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Activity").heading());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Refresh").clicked() {
                        self.activity = vault::activity::tail(200);
                    }
                });
            });
            ui.label(
                theme::muted(
                    ui,
                    "When mounts started and ended, and why. Never names, paths or keys. Kept on this computer only; off by default for the hardened and maximum profiles.",
                )
                .small(),
            );
            ui.add_space(theme::SP[1]);
            if self.activity.is_empty() {
                ui.label(theme::muted(ui, "Nothing recorded."));
            }
            for l in self.activity.iter().rev() {
                ui.label(RichText::new(l).monospace().small());
            }
        });
    }

    fn settings_page(&mut self, ui: &mut egui::Ui) {
        theme::card(ui, |ui| {
            ui.label(RichText::new("Settings").heading());
            ui.add_space(theme::SP[0]);
            let mut n = self.settings.notifications;
            ui.checkbox(&mut n, "Notify when a vault locks, and five minutes before it does");
            let mut d = self.settings.discreet;
            ui.checkbox(&mut d, "Discreet notifications (never name a vault)");
            if (n, d) != (self.settings.notifications, self.settings.discreet) {
                self.settings.notifications = n;
                self.settings.discreet = d;
                self.notify_on.store(n, Ordering::Relaxed);
                self.discreet.store(d, Ordering::Relaxed);
                if let Err(e) = self.settings.save() {
                    self.message = Some(Err(format!("Settings were not saved: {e}")));
                }
            }
            ui.add_space(theme::SP[1]);
            theme::status_row(
                ui,
                "Tray icon",
                match &self.tray {
                    Ok(_) => theme::Status::Active(String::new()),
                    Err(_) => theme::Status::Unsupported,
                },
            );
            if let Err(e) = &self.tray {
                ui.label(theme::muted(ui, e).small());
            }
            #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
            let sc = self.shortcut.lock().unwrap_or_else(|e| e.into_inner()).clone();
            #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
            let sc: Result<String, String> = Err("not available on this platform".into());
            match sc {
                Ok(t) => theme::status_row(ui, "Emergency-lock shortcut", theme::Status::Active(t)),
                Err(e) => {
                    theme::status_row(ui, "Emergency-lock shortcut", theme::Status::Unsupported);
                    ui.label(
                        theme::muted(
                            ui,
                            &format!("{e}. The desktop's GlobalShortcuts portal is needed (KDE Plasma, GNOME 48 or later); otherwise bind vault lock --all --emergency to a key in the desktop's settings."),
                        )
                        .small(),
                    );
                }
            }
            ui.add_space(theme::SP[1]);
            ui.label(
                theme::muted(
                    ui,
                    "Saved: folder and key paths, mount point, profile and these choices. Never a passphrase.",
                )
                .small(),
            );
        });
    }
}

/// Session-ending protections first, then memory.
const PROTECTION_ORDER: [&str; 13] = [
    "sleep-before-suspend",
    "sleep-on-resume",
    "screen-lock",
    "logout",
    "device",
    "system-idle",
    "watchdog",
    "key-memory",
    "buffers-locked",
    "guard-pages",
    "no-core-dumps",
    "not-debuggable",
    "direct-io",
];

fn protection_label(k: &str) -> &str {
    match k {
        "key-memory" => "Key locked in memory",
        "buffers-locked" => "Plaintext buffers locked in memory",
        "no-core-dumps" => "No core dumps",
        "not-debuggable" => "Not debuggable by other processes",
        "guard-pages" => "Guard pages around plaintext",
        "sleep-on-resume" => "Lock on wake from sleep",
        "sleep-before-suspend" => "Lock before suspend",
        "screen-lock" => "Lock on screen lock or switch",
        "logout" => "Lock at logout",
        "system-idle" => "System idle monitoring",
        "device" => "Hardware tether",
        "watchdog" => "Watchdog",
        "direct-io" => "No kernel page cache",
        other => other,
    }
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll();
        #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
        if let Ok(t) = &self.tray {
            t.pump();
        }
        let mounts = self.mounts.lock().unwrap_or_else(|e| e.into_inner()).clone();
        // A session ended (revoked, expired or locked): forget what the
        // Data page showed, as the mount forgot its plaintext.
        if mounts.len() < self.mounted_before {
            self.data.clear();
        }
        self.mounted_before = mounts.len();
        egui::Panel::top("bar").show(ui, |ui| {
            ui.add_space(theme::SP[0]);
            let n = mounts.len();
            let lockable = n > 0 || self.data.running() > 0;
            let mut lock_all = false;
            // Lock all sits at the end of the tab row when it fits, else on a row of its own.
            let mut fitted = false;
            ui.horizontal(|ui| {
                ui.label(RichText::new("VAULT").strong().size(15.0).extra_letter_spacing(3.0));
                ui.add_space(theme::SP[1]);
                for (p, label) in [
                    (Page::Mounts, "Mounts"),
                    (Page::Data, "Data"),
                    (Page::Devices, "Devices"),
                    (Page::Diagnostics, "Diagnostics"),
                    (Page::Activity, "Activity"),
                    (Page::Settings, "Settings"),
                ] {
                    if ui.selectable_label(self.page == p, label).clicked() {
                        if self.page != p {
                            self.message = None;
                        }
                        self.page = p;
                        if p == Page::Activity {
                            self.activity = vault::activity::tail(200);
                        }
                    }
                }
                if lockable && ui.available_width() >= theme::LOCK_ALL_WIDTH {
                    fitted = true;
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        lock_all = theme::lock_all(ui, n);
                    });
                }
            });
            if lockable && !fitted {
                ui.horizontal(|ui| {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        lock_all = theme::lock_all(ui, n);
                    });
                });
            }
            if lock_all {
                self.data.clear();
                self.run(ui.ctx(), move || match lock_all_now() {
                    0 => Ok("Every vault was locked.".into()),
                    n => Err(format!("{n} could not be locked; see vault mounts.")),
                });
            }
            ui.add_space(theme::SP[0]);
        });
        egui::CentralPanel::default_margins().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                if let Some(m) = &self.message {
                    if theme::banner(ui, m) {
                        self.message = None;
                    }
                    ui.add_space(theme::SP[1]);
                }
                match self.page {
                    Page::Mounts => {
                        if self.devices.is_none() {
                            self.devices = Some(backend::devices());
                        }
                        for row in &mounts {
                            self.session_card(ui, row);
                            ui.add_space(theme::SP[1]);
                        }
                        self.unlock_card(ui);
                        ui.add_space(theme::SP[1]);
                        self.create_card(ui);
                    }
                    Page::Data => {
                        let (dir, key) = (self.settings.vault_dir.clone(), self.settings.key.clone());
                        self.data.page(ui, &dir, &key);
                    }
                    Page::Devices => self.devices_page(ui),
                    Page::Diagnostics => self.diagnostics_page(ui),
                    Page::Activity => self.activity_page(ui),
                    Page::Settings => self.settings_page(ui),
                }
            });
        });
        // The countdown is shown to the second.
        if mounts.iter().any(|r| r.left.is_some()) {
            ui.ctx().request_repaint_after(Duration::from_millis(500));
        }
    }
}

/// `hh:mm:ss`.
fn clock(secs: u64) -> String {
    format!("{:02}:{:02}:{:02}", secs / 3600, secs / 60 % 60, secs % 60)
}

/// `1 h 30 min`, `15 min`, `45 s`.
fn human(secs: u64) -> String {
    match (secs / 3600, secs / 60 % 60) {
        (0, 0) => format!("{secs} s"),
        (0, m) => format!("{m} min"),
        (h, 0) => format!("{h} h"),
        (h, m) => format!("{h} h {m} min"),
    }
}

fn open(p: &Path) {
    let tool = if cfg!(target_os = "macos") {
        "open"
    } else if cfg!(windows) {
        "explorer"
    } else {
        "xdg-open"
    };
    let _ = std::process::Command::new(tool).arg(p).spawn();
}

/// Salvage's design tokens and widgets, mostly monochrome: colour only for
/// the primary action, danger and session status.
mod theme {
    use super::*;

    #[derive(Clone, Copy)]
    pub struct Pair(Color32, Color32);
    impl Pair {
        pub fn get(self, v: &egui::Visuals) -> Color32 {
            if v.dark_mode { self.1 } else { self.0 }
        }
    }
    const fn rgb(r: u8, g: u8, b: u8) -> Color32 {
        Color32::from_rgb(r, g, b)
    }
    pub const BG: Pair = Pair(rgb(243, 244, 247), rgb(30, 32, 36));
    pub const CARD: Pair = Pair(Color32::WHITE, rgb(40, 43, 48));
    pub const LINE: Pair = Pair(rgb(222, 225, 230), rgb(60, 64, 70));
    pub const MUTED: Pair = Pair(rgb(96, 102, 112), rgb(168, 174, 184));
    pub const ACCENT: Pair = Pair(rgb(30, 32, 36), rgb(232, 234, 238));
    pub const ACCENT_TEXT: Pair = Pair(Color32::WHITE, rgb(30, 32, 36));
    pub const DANGER: Pair = Pair(rgb(185, 30, 30), rgb(200, 48, 48));
    pub const GOOD: Pair = Pair(rgb(0, 120, 40), rgb(110, 200, 110));
    pub const WARN: Pair = Pair(rgb(150, 90, 0), rgb(240, 170, 60));
    pub const ERROR_SOFT: Pair = Pair(rgb(252, 228, 228), rgb(80, 40, 40));
    pub const OK_SOFT: Pair = Pair(rgb(224, 244, 226), rgb(36, 66, 42));
    pub const RADIUS: f32 = 10.0;
    pub const RADIUS_SM: f32 = 6.0;
    pub const SP: [f32; 3] = [6.0, 12.0, 20.0];

    pub fn apply(ctx: &egui::Context) {
        for theme in [egui::Theme::Light, egui::Theme::Dark] {
            ctx.style_mut_of(theme, |s| {
                use egui::{FontFamily, FontId, TextStyle::*};
                s.spacing.item_spacing = egui::vec2(8.0, 6.0);
                s.spacing.button_padding = egui::vec2(12.0, 5.0);
                s.spacing.interact_size.y = 26.0;
                s.text_styles = [
                    (Small, FontId::new(11.0, FontFamily::Proportional)),
                    (Body, FontId::new(13.5, FontFamily::Proportional)),
                    (Button, FontId::new(13.5, FontFamily::Proportional)),
                    (Heading, FontId::new(20.0, FontFamily::Proportional)),
                    (Monospace, FontId::new(13.0, FontFamily::Monospace)),
                ]
                .into();
                let v = &mut s.visuals;
                let dark = v.dark_mode;
                let g = |p: Pair| if dark { p.1 } else { p.0 };
                v.panel_fill = g(BG);
                v.window_fill = g(CARD);
                v.extreme_bg_color = if dark { Color32::from_gray(24) } else { Color32::WHITE };
                // Selected tabs and selected text: the primary button's pair.
                v.selection.bg_fill = g(ACCENT);
                v.selection.stroke = egui::Stroke::new(1.0, g(ACCENT_TEXT));
                let w = &mut v.widgets;
                for ws in [&mut w.noninteractive, &mut w.inactive, &mut w.hovered, &mut w.active, &mut w.open] {
                    ws.corner_radius = RADIUS_SM.into();
                }
                w.noninteractive.bg_stroke.color = g(LINE);
                w.inactive.bg_stroke = egui::Stroke::new(1.0, g(LINE));
                w.hovered.bg_stroke = egui::Stroke::new(1.0, g(MUTED));
            });
        }
    }

    pub fn muted(ui: &egui::Ui, t: &str) -> RichText {
        RichText::new(t).color(MUTED.get(ui.visuals()))
    }

    pub fn card<R>(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
        let v = ui.visuals();
        egui::Frame::new()
            .fill(CARD.get(v))
            .stroke(egui::Stroke::new(1.0, LINE.get(v)))
            .corner_radius(RADIUS)
            .inner_margin(egui::Margin::same(SP[2] as i8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                add(ui)
            })
            .inner
    }

    fn filled(t: &str, fill: Color32, text: Color32) -> egui::Button<'static> {
        egui::Button::new(RichText::new(t).color(text))
            .fill(fill)
            .stroke(egui::Stroke::NONE)
            .corner_radius(RADIUS_SM)
            .min_size(egui::vec2(120.0, 32.0))
    }

    pub fn primary(ui: &egui::Ui, t: &str) -> egui::Button<'static> {
        filled(t, ACCENT.get(ui.visuals()), ACCENT_TEXT.get(ui.visuals()))
    }

    pub fn danger(ui: &egui::Ui, t: &str) -> egui::Button<'static> {
        filled(t, DANGER.get(ui.visuals()), Color32::WHITE)
    }

    /// Room the header's Lock all needs at the end of the tab row.
    pub const LOCK_ALL_WIDTH: f32 = 96.0;

    /// The header's Lock all, as tall as the tabs; true when clicked.
    pub fn lock_all(ui: &mut egui::Ui, mounted: usize) -> bool {
        let tip = match mounted {
            0 => "Ends the Data page's running operations".to_string(),
            1 => "Locks the 1 mounted vault at once".to_string(),
            n => format!("Locks all {n} mounted vaults at once"),
        };
        let h = ui.spacing().interact_size.y;
        ui.add(danger(ui, "Lock all").min_size(egui::vec2(LOCK_ALL_WIDTH - 8.0, h)))
            .on_hover_text(tip)
            .clicked()
    }

    pub enum Status {
        Active(String),
        Off,
        Unsupported,
        Failed,
        Unverified,
    }

    impl From<vault::sentinel::Status> for Status {
        fn from(s: vault::sentinel::Status) -> Status {
            use vault::sentinel::Status as S;
            match s {
                S::Active => Status::Active(String::new()),
                S::DisabledByUser => Status::Off,
                S::Unsupported => Status::Unsupported,
                S::Failed => Status::Failed,
                S::Unverified => Status::Unverified,
            }
        }
    }

    /// One protection and its real state: never a tick for something that
    /// is not in force.
    pub fn status_row(ui: &mut egui::Ui, what: &str, s: Status) {
        let v = ui.visuals().clone();
        ui.horizontal(|ui| {
            ui.label(what);
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| match s {
                Status::Active(detail) => {
                    ui.label(RichText::new("Active").color(GOOD.get(&v)).strong());
                    if !detail.is_empty() {
                        ui.label(muted(ui, &detail).small());
                    }
                }
                Status::Off => {
                    ui.label(muted(ui, "Off"));
                }
                Status::Unsupported => {
                    ui.label(RichText::new("Not available").color(WARN.get(&v)));
                }
                Status::Failed => {
                    ui.label(RichText::new("Failed").color(DANGER.get(&v)).strong());
                }
                Status::Unverified => {
                    ui.label(RichText::new("Unverified").color(WARN.get(&v)));
                }
            });
        });
    }

    /// A task's result; true when the user dismissed it.
    pub fn banner(ui: &mut egui::Ui, m: &Result<String, String>) -> bool {
        let v = ui.visuals().clone();
        let (fill, text) = match m {
            Ok(t) => (OK_SOFT.get(&v), t),
            Err(t) => (ERROR_SOFT.get(&v), t),
        };
        egui::Frame::new()
            .fill(fill)
            .corner_radius(RADIUS_SM)
            .inner_margin(egui::Margin::same(SP[1] as i8))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(text.as_str());
                ui.small_button("Dismiss").clicked()
            })
            .inner
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn create_vault_writes_key_and_store() {
        let d = std::env::temp_dir().join(format!("vault-desktop-create-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        let (dir, key) = (d.join("store"), d.join("keys").join("key"));
        let z = |s: &str| Zeroizing::new(s.to_string());
        assert!(create_vault(&dir, &key, z("pw"), z("pw")).is_err(), "decoy must differ");
        create_vault(&dir, &key, z("pw"), z("decoy")).unwrap();
        assert!(dir.join(vault::store::MARKER_NAME).exists());
        assert!(vault::keyfile::unlock(&key, b"pw").is_ok());
        assert!(vault::keyfile::unlock(&key, b"decoy").is_ok());
        assert!(vault::keyfile::unlock(&key, b"wrong").is_err());
        assert!(create_vault(&dir, &key, z("pw"), z("")).unwrap_err().contains("already exists"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn clock_format() {
        assert_eq!(clock(0), "00:00:00");
        assert_eq!(clock(47 * 60 + 12), "00:47:12");
        assert_eq!(clock(3600 * 25 + 59), "25:00:59");
        assert_eq!(human(45), "45 s");
        assert_eq!(human(900), "15 min");
        assert_eq!(human(7200), "2 h");
        assert_eq!(human(5400), "1 h 30 min");
    }
}
