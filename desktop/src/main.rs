// SPDX-License-Identifier: GPL-3.0-or-later

//! Vault Desktop: unlock a vault, mount it for a limited time, and watch or
//! end the session.
//!
//! The window enforces nothing. Each mount is served by its own helper
//! process (`vault::mount`), which owns the key and the session clock and
//! locks itself on time whether or not this window is open. This process
//! only collects the passphrase, hands the unlocked key to the helper over
//! a pipe, and sends control requests (extend, lock, emergency lock) to the
//! helper's private socket. The same helper serves `vault mount`.
//!
//! The passphrase is typed into a buffer reserved up front, so editing it
//! does not normally reallocate and leave copies behind; it is zeroed when
//! used. The windowing toolkit and the operating system's input path may
//! still hold copies of the keystrokes, which this process cannot clear.

#![cfg_attr(windows, windows_subsystem = "windows")]

use eframe::egui::{self, Color32, RichText};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;
use zeroize::Zeroizing;

/// Mounting is implemented for Linux only so far (docs/PLATFORM_SUPPORT.md).
const SUPPORTED: bool = cfg!(target_os = "linux");
const COUNTDOWNS: [(&str, u64); 9] = [
    ("5 minutes", 300),
    ("15 minutes", 900),
    ("30 minutes", 1800),
    ("1 hour", 3600),
    ("2 hours", 7200),
    ("4 hours", 14_400),
    ("8 hours", 28_800),
    ("24 hours", 86_400),
    ("No countdown", 0),
];
const IDLE: [(&str, u64); 5] = [
    ("Off", 0),
    ("5 minutes", 300),
    ("15 minutes", 900),
    ("30 minutes", 1800),
    ("1 hour", 3600),
];
const PASS_CAPACITY: usize = 1024;

fn main() -> eframe::Result {
    // The mount helper is this same executable, started with hidden arguments.
    #[cfg(target_os = "linux")]
    {
        let a: Vec<std::ffi::OsString> = std::env::args_os().collect();
        if a.len() == 6 && a[1] == vault::mount::MOUNT_CMD {
            let s = |i: usize| Path::new(&a[i]).to_path_buf();
            std::process::exit(vault::mount::run(&s(2), &s(3), &s(4), &a[5].to_string_lossy()));
        }
    }
    // The passphrase passes through this process: no core dumps, and on
    // Linux not debuggable by other processes of this user.
    #[cfg(unix)]
    let hardened = vault::platform::memory::harden_process().is_ok();
    #[cfg(not(unix))]
    let hardened = false;
    let icon = egui::IconData {
        rgba: include_bytes!("../../assets/icons/vault_64.rgba").to_vec(),
        width: 64,
        height: 64,
    };
    let options = eframe::NativeOptions {
        viewport: egui::ViewportBuilder::default()
            .with_title("Vault")
            .with_app_id("cx.dixon.vault")
            .with_inner_size([560.0, 760.0])
            .with_min_inner_size([440.0, 520.0])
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
    lock_on_sleep: bool,
    writable: bool,
}

/// What the unlock form asks for, besides paths and the passphrase.
#[derive(Clone, Copy)]
struct Opts {
    ttl: u64,
    idle: u64,
    sleep: bool,
    read_only: bool,
}

#[cfg(target_os = "linux")]
mod backend {
    use super::*;

    pub fn mounts() -> Vec<Row> {
        vault::mount::list()
            .unwrap_or_default()
            .into_iter()
            .map(|s| Row {
                mountpoint: s.mountpoint,
                left: s.left,
                idle: s.idle,
                lock_on_sleep: s.lock_on_sleep,
                writable: s.writable,
            })
            .collect()
    }

    pub fn mount(dir: &Path, key: &Path, mnt: &Path, pass: Zeroizing<String>, o: Opts) -> Result<String, String> {
        let s = |e: vault::error::Error| e.to_string();
        vault::mount::check_mountpoint(mnt, dir, key).map_err(s)?;
        let id = vault::keyfile::unlock(key, pass.as_bytes()).map_err(|e| e.to_string())?;
        drop(pass);
        let d = |n: u64| (n > 0).then(|| Duration::from_secs(n));
        let mut opts = vault::sentinel::Options::profile(vault::sentinel::Profile::Standard);
        opts.policy.ttl = d(o.ttl);
        opts.policy.idle = d(o.idle);
        opts.policy.lock_on_sleep = o.sleep;
        opts.writable = !o.read_only;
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
}

#[cfg(not(target_os = "linux"))]
mod backend {
    use super::*;
    const NO: &str = "Mounting is not available on this platform yet.";
    pub fn mounts() -> Vec<Row> {
        Vec::new()
    }
    pub fn mount(_: &Path, _: &Path, _: &Path, _: Zeroizing<String>, _: Opts) -> Result<String, String> {
        Err(NO.into())
    }
    pub fn control(_: &Path, _: &str) -> Result<String, String> {
        Err(NO.into())
    }
}

struct App {
    vault_dir: String,
    key: String,
    mountpoint: String,
    pass: Zeroizing<String>,
    countdown: usize,
    idle: usize,
    lock_on_sleep: bool,
    read_only: bool,
    mounts: Arc<Mutex<Vec<Row>>>,
    task: Option<mpsc::Receiver<Result<String, String>>>,
    message: Option<Result<String, String>>,
    hardened: bool,
}

fn home() -> PathBuf {
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or_default()
}

/// The CLI's defaults: $VAULT_DIR / $VAULT_KEY, else under ~/.vault.
fn default_path(env: &str, name: &str) -> String {
    std::env::var_os(env)
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".vault").join(name))
        .display()
        .to_string()
}

impl App {
    fn new(ctx: egui::Context, hardened: bool) -> App {
        let mounts = Arc::new(Mutex::new(Vec::new()));
        // Status comes from the helpers' sockets, off the UI thread; the
        // window repaints only when something changed.
        let shared = Arc::clone(&mounts);
        std::thread::spawn(move || {
            loop {
                let rows = backend::mounts();
                let mut cur = shared.lock().unwrap_or_else(|e| e.into_inner());
                if *cur != rows {
                    *cur = rows;
                    ctx.request_repaint();
                }
                drop(cur);
                std::thread::sleep(Duration::from_secs(1));
            }
        });
        App {
            vault_dir: default_path("VAULT_DIR", "store"),
            key: default_path("VAULT_KEY", "key"),
            mountpoint: home().join("Vault").display().to_string(),
            pass: Zeroizing::new(String::with_capacity(PASS_CAPACITY)),
            countdown: 3,
            idle: 0,
            lock_on_sleep: true,
            read_only: false,
            mounts,
            task: None,
            message: None,
            hardened,
        }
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
        }
    }

    fn unlock(&mut self, ctx: &egui::Context) {
        let pass = std::mem::replace(&mut self.pass, Zeroizing::new(String::with_capacity(PASS_CAPACITY)));
        let (dir, key, mnt) = (
            PathBuf::from(&self.vault_dir),
            PathBuf::from(&self.key),
            PathBuf::from(&self.mountpoint),
        );
        let o = Opts {
            ttl: COUNTDOWNS[self.countdown].1,
            idle: IDLE[self.idle].1,
            sleep: self.lock_on_sleep,
            read_only: self.read_only,
        };
        self.run(ctx, move || backend::mount(&dir, &key, &mnt, pass, o));
    }

    fn unlock_card(&mut self, ui: &mut egui::Ui) {
        theme::card(ui, |ui| {
            ui.label(RichText::new("Unlock a vault").heading());
            ui.add_space(theme::SP[0]);
            let busy = self.task.is_some();
            egui::Grid::new("unlock")
                .num_columns(2)
                .spacing([theme::SP[1], theme::SP[0] + 2.0])
                .show(ui, |ui| {
                    let field = |ui: &mut egui::Ui, label: &str, v: &mut String| {
                        ui.label(theme::muted(ui, label));
                        ui.add(egui::TextEdit::singleline(v).desired_width(f32::INFINITY));
                        ui.end_row();
                    };
                    field(ui, "Vault folder", &mut self.vault_dir);
                    field(ui, "Key file", &mut self.key);
                    field(ui, "Mount at", &mut self.mountpoint);
                    ui.label(theme::muted(ui, "Passphrase"));
                    let r = ui.add(
                        egui::TextEdit::singleline(&mut *self.pass)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    );
                    if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) && !self.pass.is_empty() && !busy && SUPPORTED {
                        self.unlock(ui.ctx());
                    }
                    ui.end_row();
                    ui.label(theme::muted(ui, "Lock after"));
                    egui::ComboBox::from_id_salt("countdown")
                        .selected_text(COUNTDOWNS[self.countdown].0)
                        .show_ui(ui, |ui| {
                            for (i, (name, _)) in COUNTDOWNS.iter().enumerate() {
                                ui.selectable_value(&mut self.countdown, i, *name);
                            }
                        });
                    ui.end_row();
                    ui.label(theme::muted(ui, "Idle timeout"));
                    egui::ComboBox::from_id_salt("idle")
                        .selected_text(IDLE[self.idle].0)
                        .show_ui(ui, |ui| {
                            for (i, (name, _)) in IDLE.iter().enumerate() {
                                ui.selectable_value(&mut self.idle, i, *name);
                            }
                        });
                    ui.end_row();
                    ui.label("");
                    ui.checkbox(&mut self.lock_on_sleep, "Lock when the computer sleeps");
                    ui.end_row();
                    ui.label("");
                    ui.checkbox(&mut self.read_only, "Read-only");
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
                    ui.label(theme::muted(ui, "Unlocking…"));
                }
            });
            ui.add_space(theme::SP[0]);
            let note = if SUPPORTED {
                "Files are saved into the vault when they are closed; while a vault is mounted writable, other vault commands wait. Closing this window does not end a mount: each locks itself on time, and unsaved changes are lost then."
            } else {
                "Mounting is available on Linux only in this version (see docs/PLATFORM_SUPPORT.md). The command-line vault works here."
            };
            ui.label(theme::muted(ui, note).small());
        });
    }

    fn session_card(&mut self, ui: &mut egui::Ui, row: &Row) {
        theme::card(ui, |ui| {
            let name = row
                .mountpoint
                .file_name()
                .map_or_else(|| row.mountpoint.display().to_string(), |n| n.to_string_lossy().into_owned());
            ui.label(RichText::new(name).heading());
            let how = if row.writable { "writable" } else { "read-only" };
            ui.label(theme::muted(ui, &format!("Mounted {how} · {}", row.mountpoint.display())));
            ui.add_space(theme::SP[2]);
            ui.vertical_centered(|ui| {
                ui.label(theme::muted(ui, "TIME UNTIL AUTOMATIC LOCK").small());
                let t = row.left.map_or_else(|| "No countdown".to_string(), clock);
                ui.label(RichText::new(t).monospace().strong().size(44.0));
                ui.horizontal(|ui| {
                    // Centre the two buttons under the countdown.
                    ui.add_space((ui.available_width() - 250.0).max(0.0) / 2.0);
                    for (label, secs) in [("+15 minutes", 900), ("+1 hour", 3600)] {
                        if ui
                            .add_enabled(
                                row.left.is_some() && self.task.is_none(),
                                egui::Button::new(label).min_size(egui::vec2(120.0, 30.0)),
                            )
                            .clicked()
                        {
                            let m = row.mountpoint.clone();
                            self.run(ui.ctx(), move || {
                                backend::control(&m, &format!("extend {secs}"))
                                    .map(|left| format!("Extended: {} left.", human(left.parse().unwrap_or(0))))
                            });
                        }
                    }
                });
            });
            ui.add_space(theme::SP[2]);
            ui.label(theme::muted(ui, "SESSION PROTECTION").small());
            let idle = row
                .idle
                .map_or(theme::Status::Off, |s| theme::Status::Active(format!("{} without use", human(s))));
            let sleep = if row.lock_on_sleep {
                theme::Status::Active("checked on wake".into())
            } else {
                theme::Status::Off
            };
            let rows = [
                (
                    "Countdown enforced by the mount helper",
                    if row.left.is_some() {
                        theme::Status::Active(String::new())
                    } else {
                        theme::Status::Off
                    },
                ),
                ("Helper: no core dumps, not debuggable", theme::Status::Active(String::new())),
                ("Lock on sleep", sleep),
                ("Idle timeout", idle),
                ("Key memory locked against swap", theme::Status::Unavailable),
                ("Lock on screen lock", theme::Status::Unavailable),
                ("Hardware tether", theme::Status::Unavailable),
            ];
            for (what, status) in rows {
                theme::status_row(ui, what, status);
            }
            ui.add_space(theme::SP[1]);
            ui.horizontal(|ui| {
                if ui.button("Open folder").clicked() {
                    open(&row.mountpoint);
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
}

impl eframe::App for App {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        self.poll();
        let mounts = self.mounts.lock().unwrap_or_else(|e| e.into_inner()).clone();
        egui::Panel::top("bar").show(ui, |ui| {
            ui.add_space(theme::SP[0]);
            ui.horizontal(|ui| {
                ui.label(RichText::new("VAULT").strong().size(15.0).extra_letter_spacing(3.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let n = mounts.len();
                    ui.label(theme::muted(
                        ui,
                        &match n {
                            0 => "Nothing mounted".to_string(),
                            1 => "1 vault mounted".to_string(),
                            n => format!("{n} vaults mounted"),
                        },
                    ));
                });
            });
            ui.add_space(theme::SP[0]);
        });
        egui::CentralPanel::default_margins().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| {
                if let Some(m) = &self.message {
                    theme::banner(ui, m);
                    ui.add_space(theme::SP[1]);
                }
                for row in &mounts {
                    self.session_card(ui, row);
                    ui.add_space(theme::SP[1]);
                }
                self.unlock_card(ui);
                if !self.hardened {
                    ui.add_space(theme::SP[0]);
                    ui.label(
                        theme::muted(
                            ui,
                            "This window could not disable core dumps for itself; the passphrase you type here is less protected.",
                        )
                        .small(),
                    );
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
                v.selection.bg_fill = g(MUTED);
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

    pub enum Status {
        Active(String),
        Off,
        Unavailable,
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
                Status::Unavailable => {
                    ui.label(RichText::new("Not available").color(WARN.get(&v)));
                }
            });
        });
    }

    pub fn banner(ui: &mut egui::Ui, m: &Result<String, String>) {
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
            });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
