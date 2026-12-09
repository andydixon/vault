// SPDX-License-Identifier: GPL-3.0-or-later

//! The Data page: VAULT 3 history, recycle bin, snapshots, storage,
//! integrity, backups, recovery and the upgrade wizard, with an operation
//! centre listing what runs and what finished. Every operation asks for
//! the passphrase, unlocks the key, works off the UI thread and drops the
//! key when done; the passphrase field is cleared at once. Results can
//! name files, so `clear` wipes them; the app calls it whenever a session
//! ends or is locked.

use crate::theme;
use eframe::egui::{self, RichText};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use vault::crypto::kem::Identity;
use vault::util::human_size;
use vault::v3::{self, Format, Vault, ops, upgrade};
use zeroize::Zeroizing;

type R = Result<String, String>;
/// An operation queued by a button: its name, whether it needs the key, the work.
type Queued = (String, bool, Box<dyn FnOnce(&mut Job) -> R + Send>);

struct Op {
    name: String,
    cancel: Arc<AtomicBool>,
    /// Progress while running, then the result.
    state: Arc<Mutex<(String, Option<R>)>>,
}

#[derive(Default)]
pub struct Data {
    pass: Zeroizing<String>,
    path: String,
    number: String,
    name: String,
    dest: String,
    ops: Vec<Op>,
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
        Format::V2 => Err("This is a VAULT 2 vault. History, snapshots and the rest need VAULT 3: see Upgrade below.".into()),
    }
}

/// Opens with the vault lock (exclusive for changes), as the CLI does.
fn open(dir: &Path, me: &Identity, exclusive: bool) -> Result<(Vault, vault::platform::lock::Lock), String> {
    let id = vault_id(dir)?;
    let l = vault::platform::lock::lock_vault(dir, exclusive)?;
    let v = Vault::open(dir, id, me, None).map_err(s)?;
    if exclusive && upgrade::importing(&v).map_err(s)? {
        return Err("An upgrade import for this key is in progress; finish it first (Upgrade below).".into());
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
    /// Forgets every result (they can name files) and the passphrase.
    pub fn clear(&mut self) {
        self.ops.retain(|o| o.state.lock().unwrap_or_else(|e| e.into_inner()).1.is_none());
        for o in &self.ops {
            o.cancel.store(true, Ordering::Relaxed);
        }
        self.pass = Zeroizing::new(String::new());
        self.path.clear();
    }

    pub fn running(&self) -> usize {
        self.ops
            .iter()
            .filter(|o| o.state.lock().unwrap_or_else(|e| e.into_inner()).1.is_none())
            .count()
    }

    fn start(
        &mut self,
        ctx: &egui::Context,
        dir: &str,
        key: &str,
        name: String,
        keyed: bool,
        f: impl FnOnce(&mut Job) -> R + Send + 'static,
    ) {
        let pass = std::mem::take(&mut self.pass);
        let (dir, key) = (PathBuf::from(dir), PathBuf::from(key));
        let op = Op {
            name,
            cancel: Arc::new(AtomicBool::new(false)),
            state: Arc::new(Mutex::new(("starting".into(), None))),
        };
        let mut job = Job {
            dir,
            me: None,
            cancel: Arc::clone(&op.cancel),
            progress: Arc::clone(&op.state),
        };
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let r = (|| {
                if keyed {
                    if pass.is_empty() {
                        return Err("Enter the passphrase first.".to_string());
                    }
                    job.say("unlocking the key".into());
                    job.me = Some(vault::keyfile::unlock(&key, pass.as_bytes()).map_err(s)?);
                }
                drop(pass);
                f(&mut job)
            })();
            if let Some(me) = job.me.take() {
                me.close();
            }
            job.progress.lock().unwrap_or_else(|e| e.into_inner()).1 = Some(r);
            ctx.request_repaint();
        });
        self.ops.insert(0, op);
    }

    pub fn page(&mut self, ui: &mut egui::Ui, dir: &str, key: &str) {
        let ctx = ui.ctx().clone();
        theme::card(ui, |ui| {
            ui.label(RichText::new("Vault data").heading());
            ui.label(theme::muted(
                ui,
                &format!("{dir}. Operations that read this key's data ask for its passphrase each time."),
            ));
            ui.add_space(theme::SP[0]);
            egui::Grid::new("data-fields")
                .num_columns(2)
                .spacing([theme::SP[1], theme::SP[0]])
                .show(ui, |ui| {
                    let l = ui.label(theme::muted(ui, "Passphrase"));
                    ui.add(
                        egui::TextEdit::singleline(&mut *self.pass)
                            .password(true)
                            .desired_width(f32::INFINITY),
                    )
                    .labelled_by(l.id);
                    ui.end_row();
                    let l = ui.label(theme::muted(ui, "File or folder in the vault"));
                    ui.add(egui::TextEdit::singleline(&mut self.path).desired_width(f32::INFINITY))
                        .labelled_by(l.id);
                    ui.end_row();
                    let l = ui.label(theme::muted(ui, "Number (version, bin item)"));
                    ui.add(egui::TextEdit::singleline(&mut self.number).desired_width(120.0))
                        .labelled_by(l.id);
                    ui.end_row();
                    let l = ui.label(theme::muted(ui, "Snapshot name"));
                    ui.add(egui::TextEdit::singleline(&mut self.name).desired_width(f32::INFINITY))
                        .labelled_by(l.id);
                    ui.end_row();
                    let l = ui.label(theme::muted(ui, "Folder outside the vault"));
                    ui.add(egui::TextEdit::singleline(&mut self.dest).desired_width(f32::INFINITY))
                        .labelled_by(l.id)
                        .on_hover_text("Backup destination, recovery output or the new VAULT 3 vault of an upgrade.");
                    ui.end_row();
                });
        });
        ui.add_space(theme::SP[1]);
        let (path, number, name, dest) = (
            self.path.clone(),
            self.number.trim().parse::<u64>().ok(),
            self.name.clone(),
            self.dest.clone(),
        );
        let mut go: Vec<Queued> = Vec::new();
        theme::card(ui, |ui| {
            ui.label(RichText::new("History").strong());
            ui.horizontal_wrapped(|ui| {
                if ui.button("Versions of the file").clicked() {
                    let p = path.clone();
                    go.push(("History".into(), true, Box::new(move |j| history(j, &p))));
                }
                if ui.button("Restore that version").clicked() {
                    let p = path.clone();
                    go.push(("Restore version".into(), true, Box::new(move |j| restore_version(j, &p, number))));
                }
            });
            ui.add_space(theme::SP[0]);
            ui.label(RichText::new("Recycle bin").strong());
            ui.horizontal_wrapped(|ui| {
                if ui.button("Show the bin").clicked() {
                    go.push(("Recycle bin".into(), true, Box::new(bin)));
                }
                if ui.button("Restore that item").clicked() {
                    go.push(("Restore from the bin".into(), true, Box::new(move |j| bin_restore(j, number))));
                }
            });
            ui.add_space(theme::SP[0]);
            ui.label(RichText::new("Snapshots").strong());
            ui.horizontal_wrapped(|ui| {
                if ui.button("List").clicked() {
                    go.push(("Snapshots".into(), true, Box::new(snapshots)));
                }
                if ui.button("Take a snapshot").clicked() {
                    let n = name.clone();
                    go.push(("Take a snapshot".into(), true, Box::new(move |j| snapshot(j, &n))));
                }
                if ui.button("Restore the snapshot").clicked() {
                    let (n, p) = (name.clone(), path.clone());
                    go.push(("Restore a snapshot".into(), true, Box::new(move |j| snapshot_restore(j, &n, &p))));
                }
            });
        });
        ui.add_space(theme::SP[1]);
        theme::card(ui, |ui| {
            ui.label(RichText::new("Storage and integrity").strong());
            ui.horizontal_wrapped(|ui| {
                if ui.button("Measure storage").clicked() {
                    go.push(("Storage".into(), true, Box::new(storage)));
                }
                if ui.button("Check integrity").clicked() {
                    go.push(("Integrity check".into(), true, Box::new(|j| scrub(j, false))));
                }
                if ui.button("Check metadata only").clicked() {
                    go.push(("Metadata check".into(), true, Box::new(|j| scrub(j, true))));
                }
                if ui
                    .button("Reclaim space")
                    .on_hover_text("vault gc: removes only this key's unreferenced data")
                    .clicked()
                {
                    go.push(("Reclaim space".into(), true, Box::new(gc)));
                }
            });
        });
        ui.add_space(theme::SP[1]);
        theme::card(ui, |ui| {
            ui.label(RichText::new("Backups").strong());
            ui.label(theme::muted(
                ui,
                "Copies the vault's ciphertext; no passphrase needed. Works on VAULT 2 too.",
            ));
            ui.horizontal_wrapped(|ui| {
                let d = dest.clone();
                if ui.button("Back up now").clicked() {
                    go.push(("Backup".into(), false, Box::new(move |j| backup(j, &d))));
                }
                let d = dest.clone();
                if ui.button("List backups").clicked() {
                    go.push(("Backups".into(), false, Box::new(move |j| backups(j, &d))));
                }
                let d = dest.clone();
                if ui.button("Verify the newest").clicked() {
                    go.push(("Verify backup".into(), false, Box::new(move |j| backup_verify(j, &d))));
                }
            });
        });
        ui.add_space(theme::SP[1]);
        theme::card(ui, |ui| {
            ui.label(RichText::new("Recovery").strong());
            ui.label(theme::muted(
                ui,
                "Reads a damaged VAULT 3 vault without changing it; saves into a new encrypted vault.",
            ));
            ui.horizontal_wrapped(|ui| {
                if ui.button("Scan").clicked() {
                    go.push(("Recovery scan".into(), true, Box::new(|j| recover(j, None))));
                }
                let d = dest.clone();
                if ui.button("Recover into the folder").clicked() {
                    go.push(("Recovery".into(), true, Box::new(move |j| recover(j, Some(&d)))));
                }
            });
        });
        ui.add_space(theme::SP[1]);
        theme::card(ui, |ui| {
            ui.label(RichText::new("Upgrade to VAULT 3").strong());
            ui.label(theme::muted(
                ui,
                "The VAULT 2 vault is never changed. Steps, in order, with the new vault's folder above; each other key (a decoy) runs step 2 with its own passphrase.",
            ));
            ui.horizontal_wrapped(|ui| {
                for (step, label) in [
                    (0, "1. Preview"),
                    (1, "2. Copy and import"),
                    (2, "3. Verify"),
                    (3, "4. Activate"),
                    (4, "Status"),
                ] {
                    if ui.button(label).clicked() {
                        let d = dest.clone();
                        go.push((
                            format!("Upgrade: {}", label.trim_start_matches(char::is_numeric).trim_start_matches(". ")),
                            true,
                            Box::new(move |j| upgrade_step(j, &d, step)),
                        ));
                    }
                }
            });
        });
        for (name, keyed, f) in go {
            self.start(&ctx, dir, key, name, keyed, f);
        }
        ui.add_space(theme::SP[1]);
        theme::card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Operations").heading());
                if !self.ops.is_empty() && ui.button("Clear finished").clicked() {
                    self.ops.retain(|o| o.state.lock().unwrap_or_else(|e| e.into_inner()).1.is_none());
                }
            });
            if self.ops.is_empty() {
                ui.label(theme::muted(ui, "Nothing has run yet."));
            }
            for o in &self.ops {
                let st = o.state.lock().unwrap_or_else(|e| e.into_inner());
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&o.name).strong());
                    match &st.1 {
                        None => {
                            ui.spinner();
                            ui.label(theme::muted(ui, &st.0));
                            if !o.cancel.load(Ordering::Relaxed) && ui.button("Cancel").clicked() {
                                o.cancel.store(true, Ordering::Relaxed);
                            }
                        }
                        Some(Ok(_)) => {
                            ui.label(theme::muted(ui, "done"));
                        }
                        Some(Err(_)) => {
                            ui.label(RichText::new("failed").color(ui.visuals().error_fg_color));
                        }
                    }
                });
                if let Some(r) = &st.1 {
                    let t = match r {
                        Ok(t) | Err(t) => t,
                    };
                    ui.label(RichText::new(t).monospace());
                }
            }
        });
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
    j.say("measuring".into());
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
    Err(out + "\nRecovery below can save what remains; a backup can restore the rest.")
}

fn gc(j: &mut Job) -> R {
    let me = j.me()?;
    let (v, _l) = open(&j.dir, &me, true)?;
    let r = ops::gc(&v, false, 256, &j.cancel, &mut |_| {}).map_err(s)?;
    Ok(format!(
        "Removed {} object(s), {}; {} item(s) expired from the bin, {} old version(s). {} object(s) that are not this key's were left untouched.",
        r.removed.objects,
        human_size(r.removed.bytes),
        r.expired_trash,
        r.expired_versions,
        r.other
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
    let _l = vault::platform::lock::lock_vault(&j.dir, false)?;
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
    // A shared lock where possible; read-only media have none.
    let _l = vault::platform::lock::lock_vault(&j.dir, false).ok();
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
        let _l = vault::platform::lock::lock_vault(&src, false)?;
        let progress = Arc::clone(&j.progress);
        upgrade::start(&src, &d, &mut |rel| {
            progress.lock().unwrap_or_else(|e| e.into_inner()).0 = format!("copied {rel}");
        })
        .map_err(s)?;
        let bad = upgrade::check_legacy(&d, Some(&src)).map_err(s)?;
        if !bad.is_empty() {
            return Err(format!("The legacy copy does not match the source: {}", bad.join(", ")));
        }
    }
    let Format::V3 { id } = v3::detect(&d).map_err(s)? else {
        return Err(format!("{} is not an upgraded vault; run step 2 first.", d.display()));
    };
    let _l = vault::platform::lock::lock_vault(&d, step != 4)?;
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
