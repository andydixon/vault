// SPDX-License-Identifier: GPL-3.0-or-later

//! Vault data views: VAULT 3 history, recycle bin, snapshots, storage,
//! integrity, backups, recovery and the upgrade wizard, with an operation
//! centre listing what runs and what finished. Every operation asks for
//! the passphrase, unlocks the key, works off the UI thread and drops the
//! key when done; the passphrase field is cleared at once. Results can
//! name files, so `clear` wipes them; the app calls it whenever a session
//! ends or is locked.

use crate::{PASS_CAPACITY, Page, theme};
use eframe::egui::{self, RichText};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use vault::crypto::kem::Identity;
use vault::util::human_size;
use vault::v3::{self, Format, Vault, ops, upgrade};
use zeroize::{Zeroize, Zeroizing};

type R = Result<String, String>;
type Work = Box<dyn FnOnce(&mut Job) -> R + Send>;

struct Action {
    name: &'static str,
    keyed: bool,
    stoppable: bool,
    work: Work,
}

impl Action {
    fn new(name: &'static str, work: impl FnOnce(&mut Job) -> R + Send + 'static) -> Self {
        Self {
            name,
            keyed: true,
            stoppable: false,
            work: Box::new(work),
        }
    }

    fn keyless(mut self) -> Self {
        self.keyed = false;
        self
    }

    fn stoppable(mut self) -> Self {
        self.stoppable = true;
        self
    }
}

struct Op {
    name: &'static str,
    cancel: Arc<AtomicBool>,
    stoppable: bool,
    /// Progress while running, then the result.
    state: Arc<Mutex<(String, Option<R>)>>,
}

#[derive(Default, PartialEq)]
enum HistoryTab {
    #[default]
    Versions,
    Deleted,
    Snapshots,
}

pub struct Data {
    pass: Zeroizing<String>,
    history_tab: HistoryTab,
    path: String,
    version: String,
    item: String,
    name: String,
    snapshot_path: String,
    backup_dir: String,
    recovery_dir: String,
    upgrade_dir: String,
    ops: Vec<Op>,
    /// Reclaim space was chosen and waits for Confirm or Cancel.
    confirm_gc: bool,
    /// This frame only: Enter was pressed in one of the page's fields, and
    /// the page was just opened (its first field takes the focus).
    enter: bool,
    focus: bool,
}

impl Default for Data {
    fn default() -> Self {
        Data {
            // At full capacity from the start: a passphrase buffer that
            // grows as it is typed leaves unwiped copies behind.
            pass: Zeroizing::new(String::with_capacity(PASS_CAPACITY)),
            history_tab: HistoryTab::default(),
            path: String::new(),
            version: String::new(),
            item: String::new(),
            name: String::new(),
            snapshot_path: String::new(),
            backup_dir: String::new(),
            recovery_dir: String::new(),
            upgrade_dir: String::new(),
            ops: Vec::new(),
            confirm_gc: false,
            enter: false,
            focus: false,
        }
    }
}

/// What an operation gets: the vault, the unlocked key (when it needs
/// one), a cancel flag and a progress line.
struct Job {
    dir: PathBuf,
    me: Option<Identity>,
    cancel: Arc<AtomicBool>,
    progress: Arc<Mutex<(String, Option<R>)>>,
}

impl Job {
    fn me(&mut self) -> Result<Identity, String> {
        self.me.take().ok_or_else(|| "This needs the passphrase.".to_string())
    }

    fn say(&self, s: String) {
        self.progress.lock().unwrap_or_else(|e| e.into_inner()).0 = s;
    }
}

fn s(e: impl std::fmt::Display) -> String {
    e.to_string()
}

fn again(me: &Identity) -> Identity {
    Identity::from_seed(vault::secret::SecretArray::from_slice(me.seed()).expect("a seed is a seed"))
}

fn pool() -> Arc<vault::pipeline::Pool> {
    Arc::new(vault::pipeline::Pool::new(vault::pipeline::Pool::default_workers()))
}

fn vault_id(dir: &Path) -> Result<[u8; 16], String> {
    match v3::detect(dir).map_err(s)? {
        Format::V3 { id } => Ok(id),
        Format::V2 => Err("This is a VAULT 2 vault. History, snapshots and the rest need VAULT 3: see Upgrade.".into()),
    }
}

/// The vault directories an operation of this process holds the lock of.
static HELD: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());

/// The vault lock, held by at most one operation of this process per
/// vault. POSIX record locks belong to the process: two operations on one
/// vault would not exclude each other, and the first to finish would
/// release the lock for both, letting another program change the vault
/// under the one still running.
struct Held {
    lock: Option<vault::platform::lock::Lock>,
    dir: PathBuf,
}

impl Drop for Held {
    fn drop(&mut self) {
        // The lock first: the directory is free for the next operation
        // only once its lock file is closed.
        self.lock.take();
        HELD.lock().unwrap_or_else(|e| e.into_inner()).retain(|d| d != &self.dir);
    }
}

const RUNNING: &str = "Another operation on this vault is still running. Wait for it to finish, then try again.";
const BUSY: &str = "The vault is in use: it is mounted for writing, or another vault program is changing it. Lock the mount (see Sessions) or wait, then try again.";

fn hold(dir: &Path, exclusive: bool) -> Result<Held, String> {
    let key = std::fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    {
        let mut held = HELD.lock().unwrap_or_else(|e| e.into_inner());
        if held.contains(&key) {
            return Err(RUNNING.into());
        }
        held.push(key.clone());
    }
    // From here `Held` gives the directory back, also when locking fails.
    let mut h = Held { lock: None, dir: key };
    // Never waited for: a writable mount holds the lock until it is locked,
    // and an operation that waited would sit at "Working…" with the key in
    // memory, could not be stopped, and would run whenever the mount ended.
    h.lock = Some(vault::platform::lock::try_lock_vault(dir, exclusive)?.ok_or(BUSY)?);
    Ok(h)
}

/// Opens with the vault lock (exclusive for changes), as the CLI does.
fn open(dir: &Path, me: &Identity, exclusive: bool) -> Result<(Vault, Held), String> {
    let id = vault_id(dir)?;
    let l = hold(dir, exclusive)?;
    let v = Vault::open(dir, id, me, None).map_err(s)?;
    if exclusive && upgrade::importing(&v).map_err(s)? {
        return Err("An upgrade import for this key is in progress; finish it first (see Upgrade).".into());
    }
    Ok((v, l))
}

fn when(ns: i64) -> String {
    vault::util::Instant {
        secs: ns.div_euclid(1_000_000_000),
        nanos: ns.rem_euclid(1_000_000_000) as u32,
    }
    .local_minute()
}

impl Data {
    pub fn clear_passphrase(&mut self) {
        self.pass.zeroize();
    }

    /// Forgets a confirmation that was asked for and not answered.
    pub fn cancel_confirmation(&mut self) {
        self.confirm_gc = false;
    }

    /// Remove running work from the view and request a stop where supported.
    pub fn clear(&mut self) {
        self.cancel_confirmation();
        for op in self.ops.drain(..) {
            op.cancel.store(true, Ordering::Relaxed);
        }
        self.clear_passphrase();
        self.path.zeroize();
        self.snapshot_path.zeroize();
        self.version.zeroize();
        self.item.zeroize();
        self.name.zeroize();
    }

    pub fn running(&self) -> usize {
        self.ops
            .iter()
            .filter(|op| op.state.lock().unwrap_or_else(|e| e.into_inner()).1.is_none())
            .count()
    }

    fn start(&mut self, ctx: &egui::Context, dir: &str, key: &str, action: Action) {
        let pass = std::mem::replace(&mut self.pass, Zeroizing::new(String::with_capacity(PASS_CAPACITY)));
        let (dir, key) = (PathBuf::from(dir), PathBuf::from(key));
        let op = Op {
            name: action.name,
            cancel: Arc::new(AtomicBool::new(false)),
            stoppable: action.stoppable,
            state: Arc::new(Mutex::new(("Starting…".into(), None))),
        };
        let mut job = Job {
            dir,
            me: None,
            cancel: Arc::clone(&op.cancel),
            progress: Arc::clone(&op.state),
        };
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            // A panic must still end the operation in the list, not leave
            // it "running" for the life of the window.
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                if action.keyed {
                    if pass.is_empty() {
                        return Err("Enter the passphrase first.".to_string());
                    }
                    job.say("Unlocking the key…".into());
                    job.me = Some(vault::keyfile::unlock(&key, pass.as_bytes()).map_err(s)?);
                }
                drop(pass);
                if job.cancel.load(Ordering::Relaxed) {
                    return Ok("Stopped before the operation began.".into());
                }
                job.say("Working…".into());
                (action.work)(&mut job)
            }))
            .unwrap_or_else(|_| Err("The operation stopped unexpectedly.".into()));
            if let Some(me) = job.me.take() {
                me.close();
            }
            job.progress.lock().unwrap_or_else(|e| e.into_inner()).1 = Some(r);
            ctx.request_repaint();
        });
        self.ops.insert(0, op);
    }

    /// One data page. `focus` gives its first field the keyboard focus;
    /// Enter in any of its fields starts the page's primary action. True
    /// when an operation was started.
    pub fn page(&mut self, ui: &mut egui::Ui, page: Page, dir: &str, key: &str, focus: bool) -> bool {
        theme::section_label(ui, "Vault folder");
        ui.label(theme::muted(ui, dir));
        ui.add_space(theme::SP[0]);
        (self.enter, self.focus) = (false, focus);
        if page != Page::Backups {
            let pass = theme::field(ui, "Passphrase", &mut self.pass, true, "");
            self.entered(ui, &pass);
            ui.label(theme::muted(ui, "Enter the passphrase for each operation.").small());
            ui.add_space(theme::SP[1]);
        }
        let action = match page {
            Page::History => self.history_view(ui),
            Page::Storage => self.storage_view(ui),
            Page::Backups => self.backups_view(ui),
            Page::Recovery => self.recovery_view(ui),
            Page::Upgrade => self.upgrade_view(ui),
            _ => unreachable!("data view"),
        };
        if let Some(action) = action {
            self.start(ui.ctx(), dir, key, action);
            true
        } else {
            false
        }
    }

    /// Notes Enter in a field of the page, and focuses the page's first.
    fn entered(&mut self, ui: &egui::Ui, field: &egui::Response) {
        self.enter |= theme::submitted(ui, field);
        if std::mem::take(&mut self.focus) {
            field.request_focus();
        }
    }

    fn history_view(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        theme::card(ui, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.selectable_value(&mut self.history_tab, HistoryTab::Versions, "File versions");
                ui.selectable_value(&mut self.history_tab, HistoryTab::Deleted, "Recycle bin");
                ui.selectable_value(&mut self.history_tab, HistoryTab::Snapshots, "Snapshots");
            });
            ui.separator();
            let keyed = !self.pass.is_empty();
            match self.history_tab {
                HistoryTab::Versions => {
                    let path = theme::field(ui, "File path", &mut self.path, false, "e.g. Documents/report.pdf");
                    self.entered(ui, &path);
                    let number = theme::field(ui, "Version number", &mut self.version, false, "Required when restoring");
                    self.entered(ui, &number);
                    let has_path = !self.path.trim().is_empty();
                    let version = self.version.trim().parse::<u64>().ok();
                    ui.horizontal_wrapped(|ui| {
                        let ready = keyed && has_path;
                        if (ui.add_enabled(ready, theme::primary(ui, "Show versions")).clicked() || self.enter) && ready {
                            let path = self.path.clone();
                            return Some(Action::new("File versions", move |j| history(j, &path)));
                        }
                        if ui
                            .add_enabled(keyed && has_path && version.is_some(), egui::Button::new("Restore version"))
                            .clicked()
                        {
                            let path = self.path.clone();
                            return Some(Action::new("Restore version", move |j| restore_version(j, &path, version)));
                        }
                        None
                    })
                    .inner
                }
                HistoryTab::Deleted => {
                    let item = theme::field(ui, "Item number", &mut self.item, false, "Required when restoring");
                    self.entered(ui, &item);
                    let number = self.item.trim().parse::<u64>().ok();
                    ui.horizontal_wrapped(|ui| {
                        if (ui.add_enabled(keyed, theme::primary(ui, "Show deleted files")).clicked() || self.enter) && keyed {
                            return Some(Action::new("Recycle bin", bin));
                        }
                        if ui
                            .add_enabled(keyed && number.is_some(), egui::Button::new("Restore item"))
                            .clicked()
                        {
                            return Some(Action::new("Restore deleted item", move |j| bin_restore(j, number)));
                        }
                        None
                    })
                    .inner
                }
                HistoryTab::Snapshots => {
                    let name = theme::field(ui, "Snapshot name", &mut self.name, false, "Required when creating or restoring");
                    self.entered(ui, &name);
                    let path = theme::field(
                        ui,
                        "Path to restore",
                        &mut self.snapshot_path,
                        false,
                        "Leave empty for the whole snapshot",
                    );
                    self.entered(ui, &path);
                    let named = !self.name.trim().is_empty();
                    ui.horizontal_wrapped(|ui| {
                        if (ui.add_enabled(keyed, theme::primary(ui, "List snapshots")).clicked() || self.enter) && keyed {
                            return Some(Action::new("Snapshots", snapshots));
                        }
                        if ui.add_enabled(keyed && named, egui::Button::new("Take snapshot")).clicked() {
                            let name = self.name.clone();
                            return Some(Action::new("Take snapshot", move |j| snapshot(j, &name)));
                        }
                        if ui.add_enabled(keyed && named, egui::Button::new("Restore snapshot")).clicked() {
                            let (name, path) = (self.name.clone(), self.snapshot_path.clone());
                            return Some(Action::new("Restore snapshot", move |j| snapshot_restore(j, &name, &path)));
                        }
                        None
                    })
                    .inner
                }
            }
        })
    }

    fn storage_view(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        let keyed = !self.pass.is_empty();
        let integrity = theme::card(ui, |ui| {
            ui.label(RichText::new("Integrity check").heading());
            ui.label(theme::muted(ui, "Check encrypted file contents and metadata for damage."));
            ui.horizontal_wrapped(|ui| {
                if (ui.add_enabled(keyed, theme::primary(ui, "Check integrity")).clicked() || self.enter) && keyed {
                    return Some(Action::new("Integrity check", |j| scrub(j, false)).stoppable());
                }
                if ui.add_enabled(keyed, egui::Button::new("Check metadata only")).clicked() {
                    return Some(Action::new("Metadata check", |j| scrub(j, true)).stoppable());
                }
                None
            })
            .inner
        });
        ui.add_space(theme::SP[1]);
        let space = theme::card(ui, |ui| {
            ui.label(RichText::new("Disk usage").heading());
            ui.label(theme::muted(
                ui,
                "Measure live data, retained history and space that can be reclaimed.",
            ));
            if ui.add_enabled(keyed, egui::Button::new("Measure storage")).clicked() {
                return Some(Action::new("Storage usage", storage));
            }
            egui::CollapsingHeader::new("Reclaim space…")
                .show(ui, |ui| {
                    ui.label(theme::muted(
                        ui,
                        "Removes this key’s unreferenced data and expires eligible recycle bin items and old versions.",
                    ));
                    if !self.confirm_gc {
                        // Asked about first: what it removes cannot be brought back.
                        self.confirm_gc = ui.add_enabled(keyed, theme::danger(ui, "Reclaim space")).clicked();
                        return None;
                    }
                    let question =
                        "Permanently remove unreferenced data, expired recycle bin items and expired old versions? This cannot be undone.";
                    let answer = theme::confirm(ui, question, keyed)?;
                    self.confirm_gc = false;
                    answer.then(|| Action::new("Reclaim space", gc).stoppable())
                })
                .body_returned
                .flatten()
        });
        integrity.or(space)
    }

    fn backups_view(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        theme::card(ui, |ui| {
            ui.label(RichText::new("Encrypted backups").heading());
            ui.label(theme::muted(
                ui,
                "Copy the encrypted vault to another folder. Works with VAULT 2 and VAULT 3 without a passphrase.",
            ));
            let folder = theme::field(ui, "Backup folder", &mut self.backup_dir, false, "");
            self.entered(ui, &folder);
            let ready = !self.backup_dir.trim().is_empty();
            ui.horizontal_wrapped(|ui| {
                if (ui.add_enabled(ready, theme::primary(ui, "Back up now")).clicked() || self.enter) && ready {
                    let dir = self.backup_dir.clone();
                    return Some(Action::new("Backup", move |j| backup(j, &dir)).keyless());
                }
                if ui.add_enabled(ready, egui::Button::new("List backups")).clicked() {
                    let dir = self.backup_dir.clone();
                    return Some(Action::new("Backup history", move |j| backups(j, &dir)).keyless());
                }
                if ui.add_enabled(ready, egui::Button::new("Verify latest backup")).clicked() {
                    let dir = self.backup_dir.clone();
                    return Some(Action::new("Verify backup", move |j| backup_verify(j, &dir)).keyless());
                }
                None
            })
            .inner
        })
    }

    fn recovery_view(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        theme::card(ui, |ui| {
            ui.label(RichText::new("Lifeboat").heading());
            ui.label(theme::muted(
                ui,
                "Scan the configured VAULT 3 folder in read-only mode. Recovered files go into a new encrypted vault.",
            ));
            let folder = theme::field(
                ui,
                "Recovery folder",
                &mut self.recovery_dir,
                false,
                "Required when recovering files",
            );
            self.entered(ui, &folder);
            let keyed = !self.pass.is_empty();
            ui.horizontal_wrapped(|ui| {
                if (ui.add_enabled(keyed, theme::primary(ui, "Scan vault")).clicked() || self.enter) && keyed {
                    return Some(Action::new("Recovery scan", |j| recover(j, None)));
                }
                if ui
                    .add_enabled(keyed && !self.recovery_dir.trim().is_empty(), egui::Button::new("Recover files"))
                    .clicked()
                {
                    let dir = self.recovery_dir.clone();
                    return Some(Action::new("Recover files", move |j| recover(j, Some(&dir))));
                }
                None
            })
            .inner
        })
    }

    fn upgrade_view(&mut self, ui: &mut egui::Ui) -> Option<Action> {
        theme::card(ui, |ui| {
            ui.label(RichText::new("Upgrade to VAULT 3").heading());
            ui.label(theme::muted(
                ui,
                "The original VAULT 2 folder is retained. If you use another passphrase, run step 2 with it as well.",
            ));
            let folder = theme::field(ui, "New vault folder", &mut self.upgrade_dir, false, "");
            self.entered(ui, &folder);
            ui.add_space(theme::SP[0]);
            let ready = !self.pass.is_empty() && !self.upgrade_dir.trim().is_empty();
            ui.horizontal_wrapped(|ui| {
                for (step, label) in ["Preview", "Copy and import", "Verify", "Activate", "Check status"]
                    .into_iter()
                    .enumerate()
                {
                    let caption = if step < 4 { format!("{}. {label}", step + 1) } else { label.into() };
                    let button = if step == 0 {
                        theme::primary(ui, &caption)
                    } else {
                        egui::Button::new(caption)
                    };
                    // Enter starts the first step only, which changes nothing.
                    if (ui.add_enabled(ready, button).clicked() || (step == 0 && self.enter)) && ready {
                        let dir = self.upgrade_dir.clone();
                        let action = Action::new(label, move |j| upgrade_step(j, &dir, step as u8));
                        return Some(if step == 1 { action.stoppable() } else { action });
                    }
                }
                None
            })
            .inner
        })
    }

    pub fn operations(&mut self, ui: &mut egui::Ui) {
        if self.ops.is_empty() {
            theme::card(ui, |ui| {
                ui.label(RichText::new("No operations to show").strong());
                ui.label(theme::muted(
                    ui,
                    "When you start a vault operation, its progress and result appear here.",
                ));
            });
            return;
        }
        let has_finished = self
            .ops
            .iter()
            .any(|op| op.state.lock().unwrap_or_else(|e| e.into_inner()).1.is_some());
        let clear_finished = ui.add_enabled(has_finished, egui::Button::new("Clear finished")).clicked();
        ui.add_space(theme::SP[0]);
        for op in &self.ops {
            let (phase, result) = op.state.lock().unwrap_or_else(|e| e.into_inner()).clone();
            theme::card(ui, |ui| {
                ui.label(RichText::new(op.name).heading());
                match result {
                    None => {
                        ui.horizontal_wrapped(|ui| {
                            ui.spinner();
                            let stopped = op.cancel.load(Ordering::Relaxed);
                            ui.label(theme::muted(ui, if stopped { "Stop requested" } else { &phase }));
                            if op.stoppable
                                && !stopped
                                && ui
                                    .button("Request stop")
                                    .on_hover_text("The operation stops at the next supported checkpoint.")
                                    .clicked()
                            {
                                op.cancel.store(true, Ordering::Relaxed);
                            }
                        });
                    }
                    Some(result) => {
                        let (label, colour, text) = match result {
                            Ok(text) if op.cancel.load(Ordering::Relaxed) => ("Finished after stop request", theme::WARN, text),
                            Ok(text) => ("Completed", theme::GOOD, text),
                            Err(text) => ("Failed", theme::DANGER, text),
                        };
                        ui.label(RichText::new(label).strong().color(colour.get(ui.visuals())));
                        ui.separator();
                        ui.label(RichText::new(text).monospace());
                    }
                }
            });
            ui.add_space(theme::SP[1]);
        }
        if clear_finished {
            self.ops.retain(|op| op.state.lock().unwrap_or_else(|e| e.into_inner()).1.is_none());
        }
    }
}

// ---------------------------------------------------------------- operations

fn history(j: &mut Job, path: &str) -> R {
    let me = j.me()?;
    let (v, _l) = open(&j.dir, &me, false)?;
    let ino = ops::resolve(&v, path).map_err(s)?;
    let list = ops::versions(&v, ino).map_err(s)?;
    if list.is_empty() {
        return Ok(format!("{path} has no earlier versions."));
    }
    Ok(list
        .iter()
        .map(|(n, ver)| {
            format!(
                "{n:>4}  {}  {:>10}  {}{}",
                when(ver.time),
                human_size(ver.size),
                ver.why,
                if ver.pinned { "  pinned" } else { "" }
            )
        })
        .collect::<Vec<_>>()
        .join("\n"))
}

fn restore_version(j: &mut Job, path: &str, n: Option<u64>) -> R {
    let n = n.ok_or("Enter the version's number.")?;
    let me = j.me()?;
    let (v, _l) = open(&j.dir, &me, true)?;
    let ino = ops::resolve(&v, path).map_err(s)?;
    ops::version_restore(&v, ino, n, None).map_err(s)?;
    v.commit().map_err(s)?;
    Ok(format!(
        "Version {n} of {path} is current again; what it replaced is now a version."
    ))
}

fn bin(j: &mut Job) -> R {
    let me = j.me()?;
    let (v, _l) = open(&j.dir, &me, false)?;
    let items = ops::trash(&v).map_err(s)?;
    if items.is_empty() {
        return Ok("The recycle bin is empty.".into());
    }
    Ok(items
        .iter()
        .map(|(n, t, size)| format!("{n:>4}  {}  {:>10}  {}", when(t.time), human_size(*size), t.path))
        .collect::<Vec<_>>()
        .join("\n"))
}

fn bin_restore(j: &mut Job, n: Option<u64>) -> R {
    let n = n.ok_or("Enter the item's number.")?;
    let me = j.me()?;
    let (v, _l) = open(&j.dir, &me, true)?;
    let to = ops::trash_restore(&v, n, None).map_err(s)?;
    v.commit().map_err(s)?;
    Ok(format!("Restored to {to}."))
}

fn snapshots(j: &mut Job) -> R {
    let me = j.me()?;
    let (v, _l) = open(&j.dir, &me, false)?;
    let list = ops::snapshots(&v).map_err(s)?;
    if list.is_empty() {
        return Ok("No snapshots.".into());
    }
    Ok(list
        .iter()
        .map(|(_, sn)| format!("{}  {}  {}", when(sn.time), sn.name, sn.desc))
        .collect::<Vec<_>>()
        .join("\n"))
}

fn snapshot(j: &mut Job, name: &str) -> R {
    if name.trim().is_empty() {
        return Err("Enter a name for the snapshot.".into());
    }
    let me = j.me()?;
    let (v, _l) = open(&j.dir, &me, true)?;
    ops::snapshot_create(&v, name.trim(), "").map_err(s)?;
    Ok(format!("Snapshot {} taken.", name.trim()))
}

fn snapshot_restore(j: &mut Job, name: &str, path: &str) -> R {
    let me = j.me()?;
    let (v, _l) = open(&j.dir, &me, true)?;
    let restored = ops::snapshot_restore(&v, name.trim(), path.trim(), None).map_err(s)?;
    Ok(format!(
        "Restored {} file(s) from {}; a protective snapshot was taken first, and files that were in the way are in the recycle bin.",
        restored.len(),
        name.trim()
    ))
}

fn storage(j: &mut Job) -> R {
    let me = j.me()?;
    let (v, _l) = open(&j.dir, &me, false)?;
    j.say("Measuring storage…".into());
    let st = ops::storage(&v).map_err(s)?;
    let mut out = format!("{} file(s), {} logical\n", st.files, human_size(st.logical));
    for (what, u) in [
        ("live data", &st.live),
        ("versions only", &st.versions),
        ("recycle bin only", &st.trash),
        ("snapshots only", &st.snapshots),
        ("metadata", &st.metadata),
        ("reclaimable", &st.unreferenced),
        ("not this key's", &st.other),
    ] {
        out += &format!("{what:<18}{:>10}  {} object(s)\n", human_size(u.bytes), u.objects);
    }
    out += &format!("saved by deduplication: {}", human_size(st.dedup_saved));
    Ok(out)
}

fn scrub(j: &mut Job, metadata: bool) -> R {
    let me = j.me()?;
    let (v, _l) = open(&j.dir, &me, false)?;
    let progress = Arc::clone(&j.progress);
    let r = ops::scrub(&v, metadata, None, 0, None, &j.cancel, &mut |r| {
        progress.lock().unwrap_or_else(|e| e.into_inner()).0 = format!("{} pages, {} chunks, {}", r.pages, r.chunks, human_size(r.bytes));
    })
    .map_err(s)?;
    let mut out = format!("Checked {} page(s), {} chunk(s), {}.", r.pages, r.chunks, human_size(r.bytes));
    if r.cancelled {
        out += " Cancelled before the end.";
    }
    if r.problems.is_empty() {
        return Ok(out + " No problems found.");
    }
    for p in &r.problems {
        out += &format!("\n{:?}: {} ({})", p.class, p.what, p.paths.join(", "));
    }
    Err(out + "\nUse Recovery to scan for recoverable data or restore from a backup.")
}

fn gc(j: &mut Job) -> R {
    let me = j.me()?;
    let (v, _l) = open(&j.dir, &me, true)?;
    let r = ops::gc(&v, false, 256, &j.cancel, &mut |r| {
        j.say(format!("Reclaimed {}", human_size(r.removed.bytes)));
    })
    .map_err(s)?;
    Ok(format!(
        "Removed {} object(s), {}; {} item(s) expired from the recycle bin, {} old version(s). {} object(s) that are not this key's were left untouched.{}",
        r.removed.objects,
        human_size(r.removed.bytes),
        r.expired_trash,
        r.expired_versions,
        r.other,
        if r.cancelled { " Stopped before the end." } else { "" },
    ))
}

fn dest(d: &str) -> Result<PathBuf, String> {
    if d.trim().is_empty() {
        return Err("Enter the folder outside the vault first.".into());
    }
    Ok(PathBuf::from(d.trim()))
}

fn backup(j: &mut Job, d: &str) -> R {
    let d = dest(d)?;
    let _l = hold(&j.dir, false)?;
    let progress = Arc::clone(&j.progress);
    let r = vault::backup::create(&j.dir, &d, None, false, &mut |p| {
        progress.lock().unwrap_or_else(|e| e.into_inner()).0 = p.to_string();
    })
    .map_err(s)?;
    Ok(format!(
        "Generation {}: {} file(s), {}; {} new, {}.",
        r.generation,
        r.files,
        human_size(r.bytes),
        r.new_blobs,
        human_size(r.new_bytes)
    ))
}

fn backups(_j: &mut Job, d: &str) -> R {
    let d = dest(d)?;
    let verified = vault::backup::verified(&d).map_err(s)?;
    let mut out = String::new();
    for g in vault::backup::generations(&d).map_err(s)? {
        let m = vault::backup::manifest(&d, g).map_err(s)?;
        out += &format!(
            "{g:>4}  {}  {} file(s){}\n",
            when(m.created),
            m.entries.len(),
            if verified.contains(&g) { "  verified" } else { "" }
        );
    }
    Ok(if out.is_empty() { "No backups there yet.".into() } else { out })
}

fn backup_verify(_j: &mut Job, d: &str) -> R {
    let d = dest(d)?;
    let g = *vault::backup::generations(&d).map_err(s)?.last().ok_or("No backups there yet.")?;
    let r = vault::backup::verify(&d, g).map_err(s)?;
    if r.ok() {
        Ok(format!("Generation {g}: all {} file(s) intact.", r.checked))
    } else {
        Err(format!("Generation {g}: {} missing, {} damaged.", r.missing.len(), r.damaged.len()))
    }
}

fn recover(j: &mut Job, out: Option<&str>) -> R {
    let me = j.me()?;
    let id = vault_id(&j.dir)?;
    // A shared lock where possible; media that cannot be locked have none.
    // A vault in use is still refused: nothing is read while it changes.
    let _l = match hold(&j.dir, false) {
        Ok(l) => Some(l),
        Err(e) if e == RUNNING || e == BUSY => return Err(e),
        Err(_) => None,
    };
    let progress = Arc::clone(&j.progress);
    let scan = v3::lifeboat::scan(&j.dir, id, &me, &mut |n| {
        progress.lock().unwrap_or_else(|e| e.into_inner()).0 = format!("{n} objects read");
    })
    .map_err(s)?;
    let summary = format!(
        "{} object(s): {} page(s), {} chunk(s), {} damaged, {} not this key's. Newest intact generation: {}.",
        scan.objects,
        scan.pages,
        scan.chunks,
        scan.damaged.len(),
        scan.other,
        scan.intact.map_or("none".into(), |g| g.to_string())
    );
    let Some(out) = out else { return Ok(summary) };
    let out = dest(out)?;
    let r = v3::lifeboat::recover(&j.dir, id, &me, &scan, &out, false, false).map_err(s)?;
    Ok(format!("{summary}\n{}", v3::lifeboat::report_text(&r)))
}

fn upgrade_step(j: &mut Job, d: &str, step: u8) -> R {
    let d = dest(d)?;
    let me = j.me()?;
    let src = j.dir.clone();
    if step == 0 {
        let sv = upgrade::survey(&src, again(&me), pool(), &d).map_err(s)?;
        return Ok(format!(
            "Would copy {} file(s), {}, into {}/legacy and import this key's {} file(s), {}.{}",
            sv.files,
            human_size(sv.bytes),
            d.display(),
            sv.own_files,
            human_size(sv.own_bytes),
            sv.free.map_or(String::new(), |f| format!(" Free space: {}.", human_size(f)))
        ));
    }
    if step == 1 && !d.join(upgrade::MANIFEST).exists() {
        if v3::detect(&src).map_err(s)? != Format::V2 {
            return Err(format!("{} is not a VAULT 2 vault.", src.display()));
        }
        let _l = hold(&src, false)?;
        let progress = Arc::clone(&j.progress);
        let mut copied = 0;
        upgrade::start(&src, &d, &mut |_| {
            copied += 1;
            progress.lock().unwrap_or_else(|e| e.into_inner()).0 = format!("{copied} encrypted files copied");
        })
        .map_err(s)?;
        let bad = upgrade::check_legacy(&d, Some(&src)).map_err(s)?;
        if !bad.is_empty() {
            return Err(format!("The legacy copy does not match the source: {}", bad.join(", ")));
        }
    }
    if step == 1 && j.cancel.load(Ordering::Relaxed) {
        return Ok("Stopped before import. Run step 2 again to continue.".into());
    }
    let Format::V3 { id } = v3::detect(&d).map_err(s)? else {
        return Err(format!("{} is not an upgraded vault; run step 2 first.", d.display()));
    };
    let _l = hold(&d, step != 4)?;
    let v = Vault::open(&d, id, &me, None).map_err(s)?;
    match step {
        1 => {
            let progress = Arc::clone(&j.progress);
            let r = upgrade::import(&v, &d, again(&me), pool(), &j.cancel, &mut |n| {
                progress.lock().unwrap_or_else(|e| e.into_inner()).0 = format!("imported {n}");
            })
            .map_err(s)?;
            Ok(format!(
                "Imported {} file(s), {}; {} remaining.{}",
                r.files,
                human_size(r.bytes),
                r.remaining,
                if r.remaining == 0 {
                    " Next: 3. Verify."
                } else {
                    " Run step 2 again to continue."
                }
            ))
        }
        2 => {
            let r = upgrade::verify(&v, &d, again(&me), pool()).map_err(s)?;
            if r.mismatched.is_empty() && r.missing.is_empty() {
                Ok(format!("All {} file(s) match the originals. Next: 4. Activate.", r.checked))
            } else {
                Err(format!(
                    "{} differ, {} missing; do not activate.",
                    r.mismatched.len(),
                    r.missing.len()
                ))
            }
        }
        3 => {
            upgrade::activate(&v).map_err(s)?;
            Ok(format!("Activated. Use {} as the vault folder from now on.", d.display()))
        }
        _ => {
            let st = upgrade::state(&v).map_err(s)?;
            let bad = upgrade::check_legacy(&d, None).map_err(s)?;
            Ok(format!(
                "{}\nLegacy copy: {}.",
                match st {
                    None => "This key has not imported anything yet.".to_string(),
                    Some(st) => format!(
                        "Imported {} of {} file(s){}{}{}.",
                        st.done.len(),
                        st.total,
                        if st.finished { "; finished" } else { "" },
                        if st.verified { "; verified" } else { "" },
                        if st.activated { "; activated" } else { "" }
                    ),
                },
                if bad.is_empty() {
                    "intact".to_string()
                } else {
                    format!("{} file(s) differ", bad.len())
                }
            ))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn job(dir: &Path, key: &Path) -> Job {
        Job {
            dir: dir.to_path_buf(),
            me: Some(vault::keyfile::unlock(key, b"pw").unwrap()),
            cancel: Arc::new(AtomicBool::new(false)),
            progress: Arc::new(Mutex::new((String::new(), None))),
        }
    }

    #[test]
    fn locking_discards_pending_operation_results() {
        let cancel = Arc::new(AtomicBool::new(false));
        let result = Arc::new(Mutex::new(("Working…".into(), None)));
        let mut data = Data {
            path: "private/report".into(),
            ops: vec![Op {
                name: "History",
                cancel: Arc::clone(&cancel),
                stoppable: false,
                state: Arc::clone(&result),
            }],
            ..Default::default()
        };
        assert_eq!(data.running(), 1);
        data.clear();
        result.lock().unwrap().1 = Some(Ok("private/report".into()));
        assert!(cancel.load(Ordering::Relaxed));
        assert!(data.path.is_empty());
        assert!(data.ops.is_empty());
    }

    /// One frame of a data page without a window; true when it started an
    /// operation.
    fn frame(ctx: &egui::Context, data: &mut Data, page: Page, focus: bool, events: Vec<egui::Event>) -> bool {
        let input = egui::RawInput {
            events,
            ..Default::default()
        };
        let mut started = false;
        ctx.run_ui(input, |ui| {
            started |= data.page(ui, page, "/nonexistent/vault", "/nonexistent/key", focus)
        })
        .drop_without_applying_deltas();
        started
    }

    fn enter() -> egui::Event {
        egui::Event::Key {
            key: egui::Key::Enter,
            physical_key: None,
            pressed: true,
            repeat: false,
            modifiers: egui::Modifiers::NONE,
        }
    }

    /// A page's first field has the keyboard when the page opens, and
    /// Enter in a field starts the primary action, but only once the form
    /// is complete.
    #[test]
    fn first_field_is_focused_and_enter_starts_the_primary_action() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        let mut data = Data::default();
        assert!(!frame(&ctx, &mut data, Page::History, true, vec![]));
        // Typed without clicking anywhere: it lands in the passphrase.
        assert!(!frame(&ctx, &mut data, Page::History, false, vec![egui::Event::Text("pw".into())]));
        assert_eq!(data.pass.as_str(), "pw");
        // File versions needs a path too: Enter does nothing yet.
        assert!(!frame(&ctx, &mut data, Page::History, false, vec![enter()]));
        assert!(data.ops.is_empty());
        assert_eq!(data.pass.as_str(), "pw");
        // The recycle bin's primary action needs the passphrase only.
        data.history_tab = HistoryTab::Deleted;
        assert!(!frame(&ctx, &mut data, Page::History, true, vec![]));
        assert!(frame(&ctx, &mut data, Page::History, false, vec![enter()]));
        assert_eq!(data.ops.len(), 1);
        assert_eq!(data.ops[0].name, "Recycle bin");
        assert!(data.pass.is_empty(), "the passphrase field is cleared at once");
        // Without a passphrase Enter starts nothing.
        assert!(!frame(&ctx, &mut data, Page::History, true, vec![]));
        assert!(!frame(&ctx, &mut data, Page::History, false, vec![enter()]));
        assert_eq!(data.ops.len(), 1);
        // Backups has no passphrase: its folder is the first field.
        assert!(!frame(&ctx, &mut data, Page::Backups, true, vec![]));
        assert!(!frame(&ctx, &mut data, Page::Backups, false, vec![egui::Event::Text("b".into())]));
        assert_eq!(data.backup_dir, "b");
    }

    /// Every data page lays out in both themes, with a confirmation open.
    #[test]
    fn pages_lay_out_without_a_window() {
        let ctx = egui::Context::default();
        theme::apply(&ctx);
        for mode in [egui::Theme::Light, egui::Theme::Dark] {
            ctx.set_theme(mode);
            let mut data = Data {
                confirm_gc: true,
                ..Default::default()
            };
            for tab in [HistoryTab::Versions, HistoryTab::Deleted, HistoryTab::Snapshots] {
                data.history_tab = tab;
                assert!(!frame(&ctx, &mut data, Page::History, true, vec![]));
            }
            for page in [Page::Storage, Page::Backups, Page::Recovery, Page::Upgrade] {
                for _ in 0..2 {
                    assert!(!frame(&ctx, &mut data, page, true, vec![]));
                }
            }
            ctx.run_ui(egui::RawInput::default(), |ui| data.operations(ui))
                .drop_without_applying_deltas();
            // Leaving the page or locking forgets an unanswered confirmation.
            assert!(data.confirm_gc);
            data.clear();
            assert!(!data.confirm_gc);
        }
    }

    /// Stands in for a mount worker: run as a child by the test below, it
    /// holds the vault lock until its standard input closes.
    #[test]
    fn lock_holder() {
        let Some(d) = std::env::var_os("VAULT_DESKTOP_TEST_HOLD") else {
            return;
        };
        let _l = vault::platform::lock::lock_vault(Path::new(&d), true).unwrap();
        println!("lock held");
        let _ = std::io::Read::read(&mut std::io::stdin(), &mut [0u8; 1]);
    }

    /// A vault locked by another process (a writable mount) is refused at
    /// once with an explanation, never waited for.
    #[test]
    fn a_vault_in_use_elsewhere_is_refused_at_once() {
        use std::io::BufRead;
        let d = std::env::temp_dir().join(format!("vault-desktop-busy-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", "data::tests::lock_holder", "--nocapture", "--test-threads=1"])
            .env("VAULT_DESKTOP_TEST_HOLD", &d)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut out = std::io::BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        while !line.contains("lock held") {
            line.clear();
            assert!(out.read_line(&mut line).unwrap() > 0, "the holder ended early");
        }
        let start = std::time::Instant::now();
        for exclusive in [false, true] {
            let e = hold(&d, exclusive).err().expect("refused");
            assert!(e.contains("in use"), "{e}");
        }
        assert!(start.elapsed() < std::time::Duration::from_secs(2));
        // Nothing was left claimed: once the holder ends, it works.
        drop(child.stdin.take());
        assert!(child.wait().unwrap().success());
        drop(hold(&d, true).unwrap());
        std::fs::remove_file(d.join(vault::platform::lock::LOCK_NAME)).ok();
        std::fs::remove_dir(&d).ok();
    }

    /// Two operations of this process never hold one vault's lock file
    /// at once, and a new passphrase buffer never has to grow.
    #[test]
    fn one_operation_per_vault_holds_the_lock() {
        let d = std::env::temp_dir().join(format!("vault-desktop-held-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let first = hold(&d, true).unwrap();
        let again = hold(&d, false).err().expect("refused while the first runs");
        assert!(again.contains("still running"), "{again}");
        // The refused attempt must not have released the first one's claim.
        assert!(hold(&d, true).is_err());
        drop(first);
        drop(hold(&d, true).unwrap());
        std::fs::remove_file(d.join(vault::platform::lock::LOCK_NAME)).ok();
        std::fs::remove_dir(&d).ok();
        assert!(Data::default().pass.capacity() >= PASS_CAPACITY);
    }

    /// The page's operations on a real VAULT 3 vault, end to end.
    #[test]
    fn operations_on_a_vault3_vault() {
        let d = std::env::temp_dir().join(format!("vault-desktop-data-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let (dir, key, out) = (d.join("store"), d.join("key"), d.join("backup"));
        vault::keyfile::write(&key, b"pw", b"decoy").unwrap();
        v3::init(&dir, 0).unwrap();
        {
            let mut j = job(&dir, &key);
            let me = j.me().unwrap();
            let (v, _l) = open(&dir, &me, true).unwrap();
            let f = v.create(v3::vault::ROOT_INO, "notes.txt", 0o600).unwrap();
            v.write(f, 0, b"one").unwrap();
            v.commit().unwrap();
            let mut st = v.settings().unwrap();
            st.history.coalesce = 0;
            v.set_settings(st).unwrap();
            v.truncate(f, 0).unwrap();
            v.write(f, 0, b"two").unwrap();
            v.commit().unwrap();
        }
        let h = history(&mut job(&dir, &key), "notes.txt").unwrap();
        let n: u64 = h.split_whitespace().next().unwrap().parse().unwrap();
        restore_version(&mut job(&dir, &key), "notes.txt", Some(n)).unwrap();
        assert!(snapshot(&mut job(&dir, &key), "s1").is_ok());
        assert!(snapshots(&mut job(&dir, &key)).unwrap().contains("s1"));
        assert!(storage(&mut job(&dir, &key)).unwrap().contains("1 file(s)"));
        assert!(scrub(&mut job(&dir, &key), false).unwrap().contains("No problems"));
        assert!(gc(&mut job(&dir, &key)).is_ok());
        assert_eq!(bin(&mut job(&dir, &key)).unwrap(), "The recycle bin is empty.");
        assert!(
            backup(&mut job(&dir, &key), out.to_str().unwrap())
                .unwrap()
                .starts_with("Generation 1")
        );
        assert!(
            backup_verify(&mut job(&dir, &key), out.to_str().unwrap())
                .unwrap()
                .contains("intact")
        );
        assert!(recover(&mut job(&dir, &key), None).unwrap().contains("Newest intact generation"));
        // A wrong passphrase is refused before anything happens.
        assert!(vault::keyfile::unlock(&key, b"wrong").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
