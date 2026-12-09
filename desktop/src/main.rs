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
mod theme;

// The tray, its menu and the emergency-lock shortcut: over D-Bus on Linux,
// natively on Windows and macOS.
#[cfg(any(windows, target_os = "macos"))]
use native::tray;
#[cfg(target_os = "linux")]
use shell::tray;

use eframe::egui::{self, RichText};
use shell::Settings;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use vault::sentinel::Status as Prot;
use zeroize::{Zeroize, Zeroizing};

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
            .with_inner_size([1100.0, 780.0])
            .with_min_inner_size([590.0, 480.0])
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
        check_mount_inputs(dir, key)?;
        let id = vault::keyfile::unlock(key, pass.as_bytes()).map_err(|e| match e {
            vault::keyfile::Error::IncorrectPassphrase => "Wrong passphrase for this key file.".to_string(),
            vault::keyfile::Error::NotAKeyFile => {
                format!(
                    "{} is not a vault key file. Choose the vault’s key file under Edit locations.",
                    key.display()
                )
            }
            e => format!("Cannot read the key file ({e})."),
        })?;
        drop(pass);
        prepare_mountpoint(mnt, dir, key)?;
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

    pub(super) fn check_mount_inputs(dir: &Path, key: &Path) -> Result<(), String> {
        let check = |path: &Path, label: &str, directory: bool| {
            let meta = std::fs::metadata(path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    let remedy = if directory {
                        "Choose an existing vault under Edit locations, or use Create vault."
                    } else {
                        "Choose the vault’s key file under Edit locations."
                    };
                    format!("{label} {} does not exist. {remedy}", path.display())
                } else {
                    format!("Cannot access {label} {} ({e}).", path.display())
                }
            })?;
            if (directory && !meta.is_dir()) || (!directory && !meta.is_file()) {
                return Err(format!(
                    "{} is not a {}.",
                    path.display(),
                    if directory { "folder" } else { "regular file" }
                ));
            }
            Ok(())
        };
        check(dir, "Vault folder", true)?;
        vault::v3::detect(dir).map_err(|e| format!("Check the Vault folder under Edit locations. {e}"))?;
        check(key, "Key file", false)
    }

    pub(super) fn prepare_mountpoint(mnt: &Path, dir: &Path, key: &Path) -> Result<(), String> {
        // On Windows the filesystem driver creates the mount point.
        #[cfg(unix)]
        if let Err(e) = std::fs::symlink_metadata(mnt)
            && e.kind() == std::io::ErrorKind::NotFound
        {
            let name = mnt.file_name().ok_or("Choose a folder under Mount at.")?;
            let parent = mnt.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
            let parent = std::fs::canonicalize(parent)
                .map_err(|e| format!("Cannot access the parent folder for Mount at ({e}). Choose a folder with an existing parent."))?;
            let dest = parent.join(name);
            let source = std::fs::canonicalize(dir).map_err(|e| format!("Cannot access the vault folder ({e})."))?;
            let key_file = std::fs::canonicalize(key).map_err(|e| format!("Cannot access the key file ({e})."))?;
            if dest.starts_with(&source) || source.starts_with(&dest) || key_file.starts_with(&dest) {
                return Err(format!("Mount at {} overlaps the vault folder or key file.", dest.display()));
            }
            if let Err(e) = vault::platform::fs::create_private_dir(&dest)
                && e.kind() != std::io::ErrorKind::AlreadyExists
            {
                return Err(format!("Cannot create mount folder {} ({e}).", dest.display()));
            }
        }

        vault::mount::check_mountpoint(mnt, dir, key).map_err(|e| format!("Check Mount at under Edit locations. {e}"))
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
    if dir.as_os_str().is_empty() || key.as_os_str().is_empty() {
        return Err("Choose a vault folder and a key file.".into());
    }
    if key.symlink_metadata().is_ok() {
        return Err(format!("{} already exists; choose another key file.", key.display()));
    }
    if dir.join(vault::store::MARKER_NAME).symlink_metadata().is_ok() {
        return Err(format!("{} is already a vault.", dir.display()));
    }
    vault::platform::fs::create_private_dir_all(dir).map_err(|e| format!("Cannot create vault folder {} ({e}).", dir.display()))?;
    vault::keyfile::write(key, pass.as_bytes(), decoy.as_bytes()).map_err(|e| e.to_string())?;
    drop((pass, decoy));
    vault::v3::init(dir, 0).map_err(|e| {
        format!(
            "Could not initialise the VAULT 3 folder. The key file was created at {}. {e}",
            key.display()
        )
    })?;
    Ok(format!(
        "Created a VAULT 3 vault at {} with its key at {}. Keep the key file off the storage that holds the vault.",
        dir.display(),
        key.display()
    ))
}

#[derive(Clone, Copy, PartialEq)]
enum Page {
    Vaults,
    Sessions,
    History,
    Storage,
    Backups,
    Recovery,
    Upgrade,
    Operations,
    Devices,
    Diagnostics,
    Activity,
    Settings,
}

impl Page {
    fn label(self) -> &'static str {
        match self {
            Self::Vaults => "Vaults",
            Self::Sessions => "Sessions",
            Self::History => "History",
            Self::Storage => "Storage & integrity",
            Self::Backups => "Backups",
            Self::Recovery => "Recovery",
            Self::Upgrade => "Upgrade",
            Self::Operations => "Operations",
            Self::Devices => "Hardware",
            Self::Diagnostics => "Diagnostics",
            Self::Activity => "Activity",
            Self::Settings => "Settings",
        }
    }

    fn description(self) -> &'static str {
        match self {
            Self::Vaults => "Unlock and mount encrypted storage.",
            Self::Sessions => "Manage mounted vaults and their Sentinel protections.",
            Self::History => "Find earlier versions, deleted files and snapshots.",
            Self::Storage => "Inspect disk usage and check the integrity of vault data.",
            Self::Backups => "Create and verify encrypted copies of your vault.",
            Self::Recovery => "Scan a damaged vault with Lifeboat.",
            Self::Upgrade => "Move to VAULT 3 while keeping the original vault.",
            Self::Operations => "Follow progress and review results.",
            Self::Devices => "Register a hardware tether for your sessions.",
            Self::Diagnostics => "Check the protections available on this computer.",
            Self::Activity => "Review when sessions started and ended.",
            Self::Settings => "Manage desktop notifications and shortcuts.",
        }
    }
}

const NAVIGATION: [(&str, &[Page]); 3] = [
    ("Vault", &[Page::Vaults, Page::Sessions, Page::Operations]),
    (
        "Data",
        &[Page::History, Page::Storage, Page::Backups, Page::Recovery, Page::Upgrade],
    ),
    ("Desktop", &[Page::Devices, Page::Diagnostics, Page::Activity, Page::Settings]),
];

#[cfg(any(target_os = "linux", windows, target_os = "macos"))]
type TrayHandle = Arc<tray::Tray>;
#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
type TrayHandle = ();

/// Set by the tray's Quit, on the tray's thread: the UI thread decides,
/// since operations may be running.
static QUIT_ASKED: AtomicBool = AtomicBool::new(false);
/// Set once quitting is decided: the next close request ends the process
/// instead of hiding the window.
static QUITTING: AtomicBool = AtomicBool::new(false);
/// Set by the tray's Open: the window (and on macOS the Dock icon) comes
/// back on the next logic pass, on the UI thread.
static SHOW: AtomicBool = AtomicBool::new(false);

/// What Quit says instead of quitting while `running` operations would
/// be ended by it; `again` is how to insist.
fn quit_warning(running: usize, again: &str) -> String {
    match running {
        1 => format!("1 operation is still running, and quitting ends it. {again} to quit anyway, or wait for it to finish."),
        n => format!("{n} operations are still running, and quitting ends them. {again} to quit anyway, or wait for them to finish."),
    }
}

/// Emergency-locks every mount; the number that could not be locked.
fn lock_all_now() -> usize {
    // Each control endpoint is asked itself: a worker that cannot report
    // its status is still locked, or counted as a failure. Not being able
    // to look for workers at all is a failure too.
    match vault::mount::lock_all(true) {
        Ok(all) => all.iter().filter(|(_, r)| r.is_err()).count(),
        Err(_) => 1,
    }
}

#[derive(Default)]
enum Refresh<T> {
    #[default]
    Empty,
    Pending(mpsc::Receiver<T>),
    Ready(T),
}

impl<T: Send + 'static> Refresh<T> {
    fn get(&mut self, ctx: &egui::Context, work: impl FnOnce() -> T + Send + 'static) -> Option<&T> {
        if let Self::Pending(rx) = self {
            match rx.try_recv() {
                Ok(value) => *self = Self::Ready(value),
                Err(mpsc::TryRecvError::Disconnected) => *self = Self::Empty,
                Err(mpsc::TryRecvError::Empty) => return None,
            }
        }
        if let Self::Ready(data) = self {
            return Some(data);
        }
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(work());
            ctx.request_repaint();
        });
        *self = Self::Pending(rx);
        None
    }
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
    mounts: Arc<Mutex<Option<Vec<Row>>>>,
    task: Option<mpsc::Receiver<Result<String, String>>>,
    /// An emergency lock in progress. Apart from `task`, so that it neither
    /// waits for a running task nor discards that task's result.
    locking: Option<mpsc::Receiver<Result<String, String>>>,
    /// The message is a failed lock: a finishing task does not replace it.
    lock_failed: bool,
    message: Option<Result<String, String>>,
    devices: Refresh<Result<Vec<Device>, String>>,
    new_device_name: String,
    checks: Refresh<Vec<vault::doctor::Check>>,
    activity: Vec<String>,
    notify_on: Arc<AtomicBool>,
    discreet: Arc<AtomicBool>,
    tray: Result<TrayHandle, String>,
    #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
    shortcut: Arc<Mutex<Result<String, String>>>,
    creating: bool,
    locations_open: bool,
    probe: Option<(String, mpsc::Receiver<Option<vault::v3::Format>>)>,
    detected: Option<(String, Option<vault::v3::Format>)>,
    new_pass: [Zeroizing<String>; 4],
    hardened: bool,
    data: data::Data,
    /// Mounted paths seen last frame, for clearing data views when a session ends.
    mounted_before: Vec<PathBuf>,
    mounts_observed: bool,
    /// The page was just opened: its first field takes the keyboard focus.
    /// Set by `navigate`, moved to `focus` when the page is next drawn.
    focus_next: bool,
    focus: bool,
    /// The registered device whose removal is being confirmed.
    confirm_remove: Option<String>,
    /// Quit was refused once because operations were running.
    quit_warned: bool,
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
        let mounts = Arc::new(Mutex::new(None));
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
                    if cur.as_ref() != Some(&rows) {
                        *cur = Some(rows);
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
        // First run: open on Create vault when the configured folder holds no vault.
        let no_vault = Path::new(&settings.vault_dir)
            .join(vault::store::MARKER_NAME)
            .symlink_metadata()
            .is_err();
        let mut app = App {
            settings,
            page: Page::Vaults,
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
            locking: None,
            lock_failed: false,
            message: None,
            devices: Refresh::Empty,
            new_device_name: String::new(),
            checks: Refresh::Empty,
            activity: Vec::new(),
            notify_on,
            discreet,
            tray,
            #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
            shortcut,
            creating: no_vault,
            locations_open: false,
            probe: None,
            detected: None,
            new_pass: std::array::from_fn(|_| Zeroizing::new(String::with_capacity(PASS_CAPACITY))),
            hardened,
            data: data::Data::default(),
            mounted_before: Vec::new(),
            mounts_observed: false,
            focus_next: true,
            focus: false,
            confirm_remove: None,
            quit_warned: false,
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
                SHOW.store(true, Ordering::SeqCst);
                c.request_repaint();
            }
            // Off the tray's thread: a lock can take a while.
            Action::LockAll => {
                std::thread::spawn(lock_all_now);
            }
            Action::Lock(m) => {
                std::thread::spawn(move || backend::control(&m, "lock"));
            }
            Action::Quit => {
                QUIT_ASKED.store(true, Ordering::SeqCst);
                c.request_repaint();
            }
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
        self.lock_failed = false;
    }

    /// As `run`, for an emergency lock: on its own channel.
    fn run_lock(&mut self, ctx: &egui::Context, f: impl FnOnce() -> Result<String, String> + Send + 'static) {
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let _ = tx.send(f());
            ctx.request_repaint();
        });
        self.locking = Some(rx);
    }

    fn poll(&mut self) {
        let done = match &self.task {
            Some(rx) => match rx.try_recv() {
                Ok(r) => Some(r),
                // The task ended without a result (it panicked): say so
                // rather than leave every action disabled until restart.
                Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(Err("The operation stopped unexpectedly.".into())),
                Err(std::sync::mpsc::TryRecvError::Empty) => None,
            },
            None => None,
        };
        let locked = match &self.locking {
            Some(rx) => match rx.try_recv() {
                Ok(r) => Some(r),
                Err(std::sync::mpsc::TryRecvError::Disconnected) => Some(Err("The lock stopped unexpectedly. See Sessions.".into())),
                Err(std::sync::mpsc::TryRecvError::Empty) => None,
            },
            None => None,
        };
        if let Some(r) = locked {
            self.lock_failed = r.is_err();
            self.message = Some(r);
            self.locking = None;
        }
        if let Some(r) = done {
            // A lock that failed stays on screen until the next action.
            if !self.lock_failed {
                self.message = Some(r);
            }
            self.task = None;
            // Whatever it was may have changed the device list.
            self.devices = Refresh::Empty;
            self.detected = None;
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

    fn probe_format(&mut self, ctx: &egui::Context) -> Option<vault::v3::Format> {
        if let Some((path, rx)) = &self.probe {
            match rx.try_recv() {
                Ok(format) => {
                    self.detected = Some((path.clone(), format));
                    self.probe = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => self.probe = None,
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        let path = &self.settings.vault_dir;
        if let Some((checked, format)) = &self.detected
            && checked == path
        {
            return *format;
        }
        if self.probe.is_none() && !path.trim().is_empty() {
            let (tx, rx) = mpsc::channel();
            let dir = path.clone();
            let ctx = ctx.clone();
            self.probe = Some((dir.clone(), rx));
            std::thread::spawn(move || {
                let _ = tx.send(vault::v3::detect(Path::new(&dir)).ok());
                ctx.request_repaint();
            });
        }
        None
    }

    fn vaults_page(&mut self, ui: &mut egui::Ui, mounts: &[Row]) {
        let format = self.probe_format(ui.ctx());
        let path = Path::new(&self.settings.vault_dir);
        let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("Vault folder");
        let mounted = mounts
            .iter()
            .any(|r| r.mountpoint == Path::new(&self.settings.mountpoint) && r.phase == "mounted");
        let checked = self.detected.as_ref().is_some_and(|(p, _)| *p == self.settings.vault_dir);
        let format_label = match format {
            Some(vault::v3::Format::V2) => "VAULT 2",
            Some(vault::v3::Format::V3 { .. }) => "VAULT 3",
            None if checked => "No vault at this folder",
            None => "Checking format…",
        };
        theme::vault_overview(ui, name, format_label, mounted, !self.mounts_observed);
        if mounted && ui.button("View active session").clicked() {
            self.navigate(Page::Sessions);
        }
        ui.add_space(theme::SP[2]);
        self.unlock_card(ui);

        if format == Some(vault::v3::Format::V2) {
            ui.add_space(theme::SP[1]);
            theme::card(ui, |ui| {
                ui.label(RichText::new("Upgrade available").strong());
                ui.label(theme::muted(
                    ui,
                    "VAULT 3 adds snapshots, file history and integrity checks. You can keep using this vault as it is.",
                ));
                if ui.button("Review upgrade…").clicked() {
                    self.navigate(Page::Upgrade);
                }
            });
        }
    }

    fn unlock_card(&mut self, ui: &mut egui::Ui) {
        theme::card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                let mount = ui.selectable_value(&mut self.creating, false, "Mount vault");
                let create = ui.selectable_value(&mut self.creating, true, "Create vault");
                if mount.changed() || create.changed() {
                    self.focus = true;
                }
            });
            ui.separator();
            ui.add_space(theme::SP[0]);
            if self.creating {
                self.pass.zeroize();
                self.locations(ui, false);
                ui.separator();
                self.create_form(ui);
                return;
            }
            for p in &mut self.new_pass {
                p.zeroize();
            }
            let busy = self.task.is_some();
            let response = theme::field(ui, "Passphrase", &mut self.pass, true, "Enter your vault passphrase");
            let enter = theme::submitted(ui, &response);
            if std::mem::take(&mut self.focus) {
                response.request_focus();
            }
            ui.add_space(theme::SP[0]);
            if ui
                .selectable_label(
                    self.locations_open,
                    if self.locations_open {
                        "Hide locations"
                    } else {
                        "Edit locations…"
                    },
                )
                .clicked()
            {
                self.locations_open = !self.locations_open;
            }
            if self.locations_open {
                self.locations(ui, true);
            } else {
                ui.label(theme::muted(ui, &format!("Mount at {}", self.settings.mountpoint)).small());
            }
            ui.add_space(theme::SP[1]);
            egui::CollapsingHeader::new("Session options")
                .id_salt("session-policy")
                .show(ui, |ui| self.unlock_options(ui));
            let access = if self.forensic {
                "Forensic"
            } else if self.read_only {
                "Read-only"
            } else {
                "Read/write"
            };
            let duration = if self.countdown == CUSTOM {
                format!("Locks after {} min", self.custom_minutes)
            } else if self.countdown == COUNTDOWNS.len() - 2 {
                "No countdown".into()
            } else {
                format!("Locks after {}", COUNTDOWNS[self.countdown].0)
            };
            ui.label(theme::muted(ui, &format!("{access}  ·  {duration}  ·  {} profile", self.settings.profile)).small());
            ui.add_space(theme::SP[1]);
            let enabled = SUPPORTED && !busy && !self.pass.is_empty();
            if (ui.add_enabled(enabled, theme::primary(ui, "Unlock and mount")).clicked() || enter) && enabled {
                self.unlock(ui.ctx());
            }
            ui.add_space(theme::SP[0]);
            let note = if SUPPORTED {
                "Close files to save changes to the vault. Closing this window keeps Vault running from its tray or menu-bar icon, with mounts running; choose Quit there to exit. Quitting does not lock mounted vaults; their sessions carry on. When a vault locks, unsaved changes are lost."
            } else {
                "Mounting is unavailable on this platform. You can use the Vault command line."
            };
            ui.label(theme::muted(ui, note).small());
        });
    }

    fn locations(&mut self, ui: &mut egui::Ui, mountpoint: bool) {
        let folder = theme::field(ui, "Vault folder", &mut self.settings.vault_dir, false, "");
        let key = theme::field(ui, "Key file", &mut self.settings.key, false, "");
        if std::mem::take(&mut self.focus) {
            folder.request_focus();
        }
        if folder.changed() || key.changed() {
            self.data.clear();
        }
        if mountpoint {
            let hint = if cfg!(windows) {
                "A free drive letter or a new folder"
            } else {
                "An empty folder or a new folder"
            };
            theme::field(ui, "Mount at", &mut self.settings.mountpoint, false, hint);
        }
    }

    fn unlock_options(&mut self, ui: &mut egui::Ui) {
        ui.horizontal_wrapped(|ui| {
            let mut chosen = self.settings.profile.as_str();
            egui::ComboBox::from_label("Profile").selected_text(chosen).show_ui(ui, |ui| {
                for p in PROFILES {
                    ui.selectable_value(&mut chosen, p, p);
                }
            });
            if chosen != self.settings.profile {
                self.apply_profile(profile(chosen));
            }
            egui::ComboBox::from_label("Lock after")
                .selected_text(COUNTDOWNS[self.countdown].0)
                .show_ui(ui, |ui| {
                    for (i, (name, _)) in COUNTDOWNS.iter().enumerate() {
                        ui.selectable_value(&mut self.countdown, i, *name);
                    }
                });
            if self.countdown == CUSTOM {
                ui.add(egui::DragValue::new(&mut self.custom_minutes).range(1..=10_080).suffix(" min"))
                    .on_hover_text("Minutes until the vault locks");
            }
        });
        ui.horizontal_wrapped(|ui| {
            egui::ComboBox::from_label("Idle timeout")
                .selected_text(IDLE[self.idle].0)
                .show_ui(ui, |ui| {
                    for (i, (name, _)) in IDLE.iter().enumerate() {
                        ui.selectable_value(&mut self.idle, i, *name);
                    }
                });
            egui::ComboBox::from_label("Read cache")
                .selected_text(CACHE[self.cache].0)
                .show_ui(ui, |ui| {
                    for (i, (name, _)) in CACHE.iter().enumerate() {
                        ui.selectable_value(&mut self.cache, i, *name);
                    }
                });
        });
        egui::ComboBox::from_label("Hardware tether")
            .selected_text(self.device.as_deref().unwrap_or("None"))
            .show_ui(ui, |ui| {
                ui.selectable_value(&mut self.device, None, "None");
                if let Some(Ok(devices)) = self.devices.get(ui.ctx(), backend::devices) {
                    for name in devices.iter().filter_map(|d| d.registered.as_ref()) {
                        ui.selectable_value(&mut self.device, Some(name.clone()), name);
                    }
                }
            });
        ui.checkbox(&mut self.lock_on_sleep, "Lock when the computer sleeps");
        ui.checkbox(&mut self.lock_on_screen, "Lock when the screen locks or the session is switched");
        ui.horizontal_wrapped(|ui| {
            ui.checkbox(&mut self.read_only, "Read-only");
            ui.checkbox(&mut self.forensic, "Forensic (writes nothing to the vault)");
        });
    }

    fn create_form(&mut self, ui: &mut egui::Ui) {
        ui.label(theme::muted(ui, "Creates a VAULT 3 vault and key file at the locations above."));
        ui.add_space(theme::SP[0]);
        let mut enter = false;
        for (label, pass) in [
            "Passphrase",
            "Confirm passphrase",
            "Decoy passphrase (optional)",
            "Confirm decoy passphrase",
        ]
        .into_iter()
        .zip(&mut self.new_pass)
        {
            let field = theme::field(ui, label, pass, true, "");
            enter |= theme::submitted(ui, &field);
        }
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
        ui.label(theme::muted(ui, problem.unwrap_or("A decoy passphrase opens a separate set of files.")).small());
        ui.add_space(theme::SP[0]);
        let enabled = problem.is_none() && self.task.is_none();
        if (ui.add_enabled(enabled, theme::primary(ui, "Create vault")).clicked() || enter) && enabled {
            let take = |z: &mut Zeroizing<String>| std::mem::replace(z, Zeroizing::new(String::with_capacity(PASS_CAPACITY)));
            let (pass, decoy) = (take(&mut self.new_pass[0]), take(&mut self.new_pass[2]));
            self.new_pass[1].zeroize();
            self.new_pass[3].zeroize();
            self.creating = false;
            let (dir, key) = (PathBuf::from(&self.settings.vault_dir), PathBuf::from(&self.settings.key));
            let _ = self.settings.save();
            self.run(ui.ctx(), move || create_vault(&dir, &key, pass, decoy));
        }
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
                &format!("{how} · {} profile · {}", row.profile, row.mountpoint.display()),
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
            ui.add_space(theme::SP[1]);
            if let Some(left) = row.left {
                theme::section_label(ui, "Automatic lock");
                let tint = if left <= 300 {
                    theme::WARN.get(ui.visuals())
                } else {
                    ui.visuals().text_color()
                };
                ui.label(RichText::new(clock(left)).color(tint).monospace().size(38.0));
                let needs_pass = row.extend == "passphrase";
                if needs_pass {
                    theme::field(ui, "Passphrase to extend", &mut self.extend_pass, true, "");
                }
                if row.extend == "never" {
                    ui.label(theme::muted(ui, "This session’s policy does not allow extending it.").small());
                } else {
                    ui.horizontal_wrapped(|ui| {
                        for (label, secs) in EXTENSIONS {
                            let enabled = self.task.is_none() && (!needs_pass || !self.extend_pass.is_empty());
                            if ui.add_enabled(enabled, egui::Button::new(label)).clicked() {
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
                }
            } else {
                ui.label(theme::muted(ui, "No automatic lock countdown"));
            }
            ui.add_space(theme::SP[1]);
            ui.separator();
            theme::section_label(ui, "Session protection");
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
            ui.horizontal_wrapped(|ui| {
                if ui.add(theme::primary(ui, "Open folder")).clicked() {
                    open(&row.mountpoint);
                }
                if ui.add_enabled(self.task.is_none(), egui::Button::new("Lock")).clicked() {
                    let m = row.mountpoint.clone();
                    self.data.clear();
                    self.run(ui.ctx(), move || {
                        backend::control(&m, "lock").map(|_| format!("Locked {}.", m.display()))
                    });
                }
                if ui.add(theme::danger(ui, "Emergency lock")).clicked() {
                    let m = row.mountpoint.clone();
                    self.data.clear();
                    self.run_lock(ui.ctx(), move || {
                        backend::control(&m, "emergency").map(|_| format!("{} was locked; open files can no longer be read.", m.display()))
                    });
                }
            });
        });
    }

    fn devices_page(&mut self, ui: &mut egui::Ui) {
        theme::card(ui, |ui| {
            ui.label(RichText::new("Tether devices").heading());
            ui.label(
                theme::muted(
                    ui,
                    "A mount can require a registered device and lock the moment it is removed. A USB device is checked for presence only: anyone can make one that reports the same identifiers. A FIDO2 security key registered as such proves itself with a signature over a fresh challenge at every check.",
                )
                .small(),
            );
            ui.add_space(theme::SP[1]);
            ui.horizontal_wrapped(|ui| {
                let label = ui.label(theme::muted(ui, "Registration name"));
                let name = ui
                    .add(egui::TextEdit::singleline(&mut self.new_device_name).desired_width(160.0))
                    .labelled_by(label.id);
                if std::mem::take(&mut self.focus) {
                    name.request_focus();
                }
                if ui.button("Refresh").clicked() {
                    self.devices = Refresh::Empty;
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
            match self.devices.get(ui.ctx(), backend::devices).cloned() {
                None => theme::working(ui, "Looking for hardware…"),
                Some(Err(e)) => {
                    ui.label(e);
                }
                Some(Ok(list)) if list.is_empty() => {
                    ui.label(theme::muted(ui, "No devices found."));
                }
                Some(Ok(list)) => {
                    for d in list {
                        ui.separator();
                        ui.label(RichText::new(&d.name).strong());
                        ui.horizontal_wrapped(|ui| {
                            if !d.caps.is_empty() {
                                ui.label(theme::muted(ui, &d.caps).small());
                            }
                            ui.label(theme::muted(ui, d.id.as_deref().unwrap_or("No serial number")).small().monospace());
                            if let Some(name) = &d.registered {
                                // Asked about below, not done at one click.
                                if self.confirm_remove.as_ref() != Some(name)
                                    && ui
                                        .add_enabled(self.task.is_none(), egui::Button::new(format!("Remove {name}")))
                                        .clicked()
                                {
                                    self.confirm_remove = Some(name.clone());
                                }
                            } else {
                                let enabled = d.id.is_some() && !self.new_device_name.trim().is_empty() && self.task.is_none();
                                if ui.add_enabled(enabled, egui::Button::new("Register")).clicked() {
                                    let name = self.new_device_name.trim().to_string();
                                    self.new_device_name.clear();
                                    let d = d.clone();
                                    self.run(ui.ctx(), move || backend::register(&name, &d));
                                }
                            }
                        });
                        if let Some(name) = d.registered.as_ref().filter(|n| self.confirm_remove.as_ref() == Some(n)) {
                            let question = format!("Remove {name} from the registered devices? New sessions can no longer require it.");
                            match theme::confirm(ui, &question, self.task.is_none()) {
                                Some(true) => {
                                    self.confirm_remove = None;
                                    let name = name.clone();
                                    self.run(ui.ctx(), move || backend::unregister(&name));
                                }
                                Some(false) => self.confirm_remove = None,
                                None => {}
                            }
                        }
                    }
                }
            }
        });
    }

    fn diagnostics_page(&mut self, ui: &mut egui::Ui) {
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Protection checks").heading());
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Check again").clicked() {
                        self.checks = Refresh::Empty;
                    }
                });
            });
            ui.label(theme::muted(ui, "What this computer provides right now. There is no overall score.").small());
            ui.add_space(theme::SP[1]);
            if let Some(checks) = self.checks.get(ui.ctx(), vault::doctor::run) {
                for c in checks {
                    theme::status_row(ui, c.name, theme::Status::from(c.status));
                    ui.label(theme::muted(ui, &c.detail).small());
                    ui.add_space(theme::SP[0]);
                }
            } else {
                theme::working(ui, "Running protection checks…");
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
                ui.label(RichText::new("Session log").heading());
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
            ui.label(RichText::new("Notifications").heading());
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
                    self.lock_failed = false;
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
                            &if cfg!(target_os = "linux") {
                                format!("{e}. The desktop's GlobalShortcuts portal is needed (KDE Plasma, GNOME 48 or later); otherwise bind vault lock --all --emergency to a key in the desktop's settings.")
                            } else {
                                format!("{e}. Until it is free, vault lock --all --emergency in a terminal does the same.")
                            },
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

impl App {
    fn navigate(&mut self, page: Page) {
        if page == self.page {
            return;
        }
        self.pass.zeroize();
        self.extend_pass.zeroize();
        for p in &mut self.new_pass {
            p.zeroize();
        }
        self.data.clear_passphrase();
        self.data.cancel_confirmation();
        self.confirm_remove = None;
        self.focus_next = true;
        self.page = page;
        if page == Page::Activity {
            self.activity = vault::activity::tail(200);
        }
    }

    fn sidebar(&mut self, ui: &mut egui::Ui, width: f32, mounts: usize) {
        egui::Panel::left("vault-sidebar")
            .resizable(false)
            .exact_size(width)
            .frame(
                egui::Frame::new()
                    .fill(theme::SIDEBAR.get(ui.visuals()))
                    .inner_margin(egui::Margin::same(12)),
            )
            .show(ui, |ui| {
                ui.set_width(width - 24.0);
                theme::brand(ui);
                ui.add_space(18.0);
                egui::ScrollArea::vertical()
                    .id_salt("navigation")
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (group, pages) in NAVIGATION {
                            theme::section_label(ui, group);
                            for &page in pages {
                                let count = match page {
                                    Page::Sessions => mounts,
                                    Page::Operations => self.data.running(),
                                    _ => 0,
                                };
                                if theme::nav_item(ui, page, self.page == page, count).clicked() {
                                    self.navigate(page);
                                }
                            }
                            ui.add_space(12.0);
                        }
                    });
            });
    }

    fn toolbar(&mut self, ui: &mut egui::Ui, mounts: usize) {
        egui::Panel::top("vault-toolbar")
            .frame(
                egui::Frame::new()
                    .fill(theme::CARD.get(ui.visuals()))
                    .inner_margin(egui::Margin::symmetric(20, 9)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let (label, active) = if !self.mounts_observed {
                        ("Checking sessions…".into(), false)
                    } else {
                        (
                            match mounts {
                                0 => "No active mounts".into(),
                                1 => "1 active mount".into(),
                                n => format!("{n} active mounts"),
                            },
                            mounts > 0,
                        )
                    };
                    theme::indicator(ui, &label, active);
                    if self.task.is_some() || self.locking.is_some() {
                        ui.spinner().on_hover_text("Working…");
                    }
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if ui
                            .add_enabled(mounts > 0 || self.data.running() > 0, theme::danger(ui, "Lock all"))
                            .on_hover_text("Immediately cuts off access to mounted files and requests a stop for vault operations.")
                            .clicked()
                        {
                            self.data.clear();
                            self.extend_pass.zeroize();
                            self.run_lock(ui.ctx(), move || match lock_all_now() {
                                0 => Ok("Lock requested for all vaults.".into()),
                                n => Err(format!("{n} vaults could not be locked. See Sessions.")),
                            });
                        }
                    });
                });
            });
    }

    fn sessions_page(&mut self, ui: &mut egui::Ui, mounts: &[Row]) {
        if mounts.is_empty() {
            theme::card(ui, |ui| {
                if self.mounts_observed {
                    ui.label(RichText::new("No active mounts").strong());
                    ui.label(theme::muted(ui, "Mount a vault to see its countdown and protections here."));
                    if ui.add(theme::primary(ui, "Go to Vaults")).clicked() {
                        self.navigate(Page::Vaults);
                    }
                } else {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Checking sessions…");
                    });
                }
            });
        }
        for row in mounts {
            ui.push_id(&row.mountpoint, |ui| self.session_card(ui, row));
            ui.add_space(theme::SP[1]);
        }
    }
}

impl App {
    /// Everything quitting would end: the operations listed under
    /// Operations, and a mount, lock or other request in progress.
    fn running(&self) -> usize {
        self.data.running() + usize::from(self.task.is_some()) + usize::from(self.locking.is_some())
    }

    /// Whether to quit now. With operations running the first request only
    /// says so; asking again quits.
    fn may_quit(&mut self, running: usize, again: &str) -> bool {
        if running == 0 || self.quit_warned {
            return true;
        }
        self.quit_warned = true;
        self.message = Some(Err(quit_warning(running, again)));
        self.lock_failed = false;
        false
    }

    /// Closing the window keeps Vault running from its tray (menu-bar)
    /// icon, which can open it again or quit; without a tray, closing quits.
    /// Quitting while operations run is asked for twice.
    fn hide_or_show(&mut self, ctx: &egui::Context) {
        let running = self.running();
        if running == 0 {
            self.quit_warned = false;
        }
        if QUIT_ASKED.swap(false, Ordering::SeqCst) {
            if self.may_quit(running, "Choose Quit again") {
                QUITTING.store(true, Ordering::SeqCst);
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            } else {
                // The warning is in the window: bring it back.
                SHOW.store(true, Ordering::SeqCst);
            }
        }
        if SHOW.swap(false, Ordering::SeqCst) {
            #[cfg(target_os = "macos")]
            native::dock::set_visible(true);
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(true));
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(false));
            ctx.send_viewport_cmd(egui::ViewportCommand::Focus);
        }
        if !ctx.input(|i| i.viewport().close_requested()) || QUITTING.load(Ordering::SeqCst) {
            return;
        }
        if self.tray.is_err() {
            // Without a tray, closing the window quits.
            if !self.may_quit(running, "Close the window again") {
                ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            }
            return;
        }
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        // Nothing typed stays behind in a hidden window.
        self.pass.zeroize();
        self.extend_pass.zeroize();
        for p in &mut self.new_pass {
            p.zeroize();
        }
        self.data.clear_passphrase();
        // Wayland lets no client hide its own window: minimise there.
        if cfg!(target_os = "linux") && std::env::var_os("WAYLAND_DISPLAY").is_some() {
            ctx.send_viewport_cmd(egui::ViewportCommand::Minimized(true));
        } else {
            ctx.send_viewport_cmd(egui::ViewportCommand::Visible(false));
        }
        #[cfg(target_os = "macos")]
        native::dock::set_visible(false);
    }
}

impl eframe::App for App {
    /// Runs while the window is hidden too, so the tray keeps working.
    fn logic(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        self.poll();
        #[cfg(any(target_os = "linux", windows, target_os = "macos"))]
        if let Ok(t) = &self.tray {
            t.pump();
        }
        self.hide_or_show(ctx);
    }

    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let observed = self.mounts.lock().unwrap_or_else(|e| e.into_inner()).clone();
        self.mounts_observed = observed.is_some();
        let mounts = observed.unwrap_or_default();
        let mounted: Vec<_> = mounts
            .iter()
            .filter(|r| r.phase == "mounted")
            .map(|r| r.mountpoint.clone())
            .collect();
        if self.mounted_before.iter().any(|path| !mounted.contains(path)) {
            self.data.clear();
            self.extend_pass.zeroize();
        }
        self.mounted_before = mounted;

        let sidebar_width = if ui.available_width() < 740.0 { 168.0 } else { 204.0 };
        self.sidebar(ui, sidebar_width, mounts.len());
        self.toolbar(ui, mounts.len());
        let page = self.page;
        self.focus = std::mem::take(&mut self.focus_next);
        let pad = if ui.available_width() < 600.0 { 18 } else { 32 };
        egui::CentralPanel::default_margins()
            .frame(
                egui::Frame::new()
                    .fill(theme::BG.get(ui.visuals()))
                    .inner_margin(egui::Margin::symmetric(pad, 0)),
            )
            .show(ui, |ui| {
                egui::ScrollArea::vertical()
                    .id_salt(page.label())
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        ui.set_max_width(ui.available_width().min(880.0));
                        ui.add_space(25.0);
                        theme::page_header(ui, page);
                        ui.add_space(21.0);
                        if let Some(m) = &self.message {
                            if theme::banner(ui, m) {
                                self.message = None;
                                self.lock_failed = false;
                                self.quit_warned = false;
                            }
                            ui.add_space(theme::SP[1]);
                        }
                        match page {
                            Page::Vaults => self.vaults_page(ui, &mounts),
                            Page::Sessions => self.sessions_page(ui, &mounts),
                            Page::Operations => self.data.operations(ui),
                            Page::Devices => self.devices_page(ui),
                            Page::Diagnostics => self.diagnostics_page(ui),
                            Page::Activity => self.activity_page(ui),
                            Page::Settings => self.settings_page(ui),
                            _ => {
                                let (dir, key) = (self.settings.vault_dir.clone(), self.settings.key.clone());
                                if self.data.page(ui, page, &dir, &key, self.focus) {
                                    self.navigate(Page::Operations);
                                }
                            }
                        }
                        ui.add_space(25.0);
                    });
            });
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
    // The file manager has no use for the passphrase variables, and the
    // child is reaped so repeated clicks leave no zombies.
    if let Ok(mut child) = std::process::Command::new(tool)
        .arg(p)
        .env_remove("VAULT_PASSPHRASE")
        .env_remove("VAULT_DECOY_PASSPHRASE")
        .spawn()
    {
        std::thread::spawn(move || {
            let _ = child.wait();
        });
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
        assert!(matches!(vault::v3::detect(&dir).unwrap(), vault::v3::Format::V3 { .. }));
        let missing = d.join("missing");
        assert!(backend::check_mount_inputs(&missing, &key).unwrap_err().starts_with("Vault folder"));
        assert!(backend::check_mount_inputs(&dir, &missing).unwrap_err().starts_with("Key file"));
        backend::check_mount_inputs(&dir, &key).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mountpoint = d.join("mount");
            backend::prepare_mountpoint(&mountpoint, &dir, &key).unwrap();
            assert_eq!(std::fs::metadata(&mountpoint).unwrap().permissions().mode() & 0o077, 0);
            backend::prepare_mountpoint(&mountpoint, &dir, &key).unwrap();
            std::fs::write(mountpoint.join("existing"), b"").unwrap();
            assert!(backend::prepare_mountpoint(&mountpoint, &dir, &key).is_err());
            let overlap = dir.join("mount");
            assert!(backend::prepare_mountpoint(&overlap, &dir, &key).is_err());
            assert!(!overlap.exists());
        }
        assert!(vault::keyfile::unlock(&key, b"pw").is_ok());
        assert!(vault::keyfile::unlock(&key, b"decoy").is_ok());
        assert!(vault::keyfile::unlock(&key, b"wrong").is_err());
        assert!(create_vault(&dir, &key, z("pw"), z("")).unwrap_err().contains("already exists"));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn quit_names_how_many_operations_it_would_end() {
        let one = quit_warning(1, "Choose Quit again");
        assert_eq!(
            one,
            "1 operation is still running, and quitting ends it. Choose Quit again to quit anyway, or wait for it to finish."
        );
        let three = quit_warning(3, "Close the window again");
        assert_eq!(
            three,
            "3 operations are still running, and quitting ends them. Close the window again to quit anyway, or wait for them to finish."
        );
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
