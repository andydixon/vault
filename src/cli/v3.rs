// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line for VAULT 3 vaults, and the commands that exist only
//! for VAULT 3 (or for both formats, without a key): `info`,
//! `capabilities`, `snapshot`, `history`, `trash`, `storage`, `gc`,
//! `scrub`, `settings`, `mkdir`, `backup`, `recover`, `upgrade`.
//! `cli::run` calls [`dispatch`] first; it returns `None` for anything
//! VAULT 2 handles as before.

use super::{Ctx, FileId, SourceStamp, confirm, confirm_overwrite, out, remove_source};
use crate::error::{Error, Kind, Result};
use crate::platform::{fs as pfs, lock};
use crate::util::{self, human_size};
use crate::v3::vault::{Attr, Compress, NodeKind, Settings, Vault};
use crate::v3::{self, Format, ops, upgrade};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use super::USAGE_HINT;

fn err(kind: Kind, msg: impl Into<String>) -> Error {
    Error::new(msg).with_kind(kind)
}

fn when(ns: i64) -> String {
    util::Instant {
        secs: ns.div_euclid(1_000_000_000),
        nanos: ns.rem_euclid(1_000_000_000) as u32,
    }
    .local_minute()
}

const V3_ONLY: &[&str] = &["snapshot", "history", "trash", "gc", "scrub", "settings", "mkdir"];

/// Handles `cmd` when it is VAULT 3's (or format-independent); `None`
/// leaves it to the VAULT 2 code.
pub(super) fn dispatch(cmd: &str, pos: &[String], ctx: &mut Ctx) -> Result<Option<i32>> {
    match cmd {
        "init" => return init(pos, ctx).map(Some),
        "info" => return info(ctx).map(Some),
        "capabilities" => return capabilities(ctx).map(Some),
        "backup" => return backup(pos, ctx).map(Some),
        "upgrade" => return upgrade_cmd(ctx).map(Some),
        _ => {}
    }
    let dir = ctx.vault_dir()?;
    let format = match v3::detect(&dir) {
        Ok(f) => f,
        // VAULT 2's own messages for a missing vault stay as they were.
        Err(_) if !V3_ONLY.contains(&cmd) && cmd != "recover" && cmd != "storage" => return Ok(None),
        Err(e) => return Err(e),
    };
    let Format::V3 { id } = format else {
        if V3_ONLY.contains(&cmd) || cmd == "storage" || cmd == "recover" {
            crate::bail!("{cmd} needs a VAULT 3 vault; this one is VAULT 2 (vault upgrade --dry-run shows what an upgrade involves)");
        }
        return Ok(None);
    };
    let code = match cmd {
        "add" | "migrate" => add(pos, ctx, id, cmd == "migrate")?,
        "mirror" => mirror(pos, ctx, id)?,
        "absorb" => absorb(pos, ctx, id)?,
        "list" | "ls" => list(pos, ctx, id, cmd == "list" || ctx.flags.r)?,
        "get" => get(pos, ctx, id)?,
        "mv" | "rename" | "cp" => transfer(pos, ctx, id, cmd == "cp")?,
        "rm" | "delete" => remove(pos, ctx, id)?,
        "mkdir" => {
            want(pos, 1, 1)?;
            let (v, _l) = open(ctx, id, true)?;
            v.mkdir_all(&pos[0])?;
            v.commit()?;
            0
        }
        "verify" => verify(pos, ctx, id)?,
        "scrub" => scrub(pos, ctx, id, false)?,
        "snapshot" => snapshot(pos, ctx, id)?,
        "history" => history(pos, ctx, id)?,
        "trash" => trash(pos, ctx, id)?,
        "storage" => storage(ctx, id)?,
        "gc" => gc(ctx, id)?,
        "settings" => settings(pos, ctx, id)?,
        "recover" => recover(ctx, id)?,
        _ => return Ok(None),
    };
    Ok(Some(code))
}

fn want(pos: &[String], min: usize, max: usize) -> Result<()> {
    if pos.len() < min || pos.len() > max {
        crate::bail!("wrong number of arguments\n{USAGE_HINT}");
    }
    Ok(())
}

/// Unlocks the key, takes the vault lock, opens this key's view.
fn open(ctx: &mut Ctx, id: [u8; 16], exclusive: bool) -> Result<(Vault, lock::Lock)> {
    let dir = ctx.vault_dir()?;
    let me = super::key_identity(&ctx.key()?)?;
    let l = lock::lock_vault(&dir, exclusive)?;
    let v = Vault::open(&dir, id, &me, None)?;
    if v.root_slot_damaged() {
        say!("warning: {}; {}", ops::ROOT_SLOT_DAMAGED, ops::ROOT_SLOT_ADVICE);
    }
    if exclusive && upgrade::importing(&v)? {
        crate::bail!(
            "an upgrade import for this key is in progress; finish it with vault upgrade --resume -o {}",
            dir.display()
        );
    }
    if !v.exists() && dir.join(v3::LEGACY).exists() {
        say!(
            "this key has no VAULT 3 data yet; if its files are in the upgraded VAULT 2 layer, run vault upgrade --resume -o {}",
            dir.display()
        );
    }
    Ok((v, l))
}

/// Commits, then warns when a quota is nearly full.
fn commit(v: &Vault) -> Result<()> {
    v.commit()?;
    let r = v.root()?;
    let q = &r.settings.quota;
    for (used, limit, what) in [(r.stats.logical, q.logical, "logical"), (r.stats.physical, q.physical, "physical")] {
        if limit > 0 && q.warn > 0 && used * 100 >= limit * q.warn as u64 {
            say!(
                "warning: {what} quota {}% used ({} of {})",
                used * 100 / limit,
                human_size(used),
                human_size(limit)
            );
        }
    }
    Ok(())
}

fn settings_from_flags(ctx: &Ctx, base: Settings) -> Result<Settings> {
    let mut s = base;
    if let Some(c) = &ctx.flags.chunk {
        s.chunk = match c.as_str() {
            "256K" | "256k" => 262_144,
            "1M" | "1m" => 1_048_576,
            "4M" | "4m" => 4_194_304,
            _ => crate::bail!("--chunk must be 256K, 1M or 4M"),
        };
    }
    if let Some(c) = &ctx.flags.compress {
        s.compress = Compress::parse(c).ok_or_else(|| err(Kind::Invalid, "--compress must be off, fast, balanced or maximum"))?;
    }
    Ok(s)
}

fn init(pos: &[String], ctx: &mut Ctx) -> Result<i32> {
    let dir = ctx.vault_dir()?;
    if !pos.is_empty() {
        crate::bail!("wrong number of arguments for init\n{}", super::USAGE_HINT);
    }
    // VAULT 3 unless asked otherwise; VAULT 2 is what the Go version reads.
    match ctx.flags.format.as_deref() {
        Some("2") => {
            for (given, flag) in [
                (ctx.flags.chunk.is_some(), "--chunk"),
                (ctx.flags.compress.is_some(), "--compress"),
                (ctx.flags.profile.is_some(), "--profile"),
            ] {
                if given {
                    crate::bail!("{flag} needs a VAULT 3 vault; leave out --format 2");
                }
            }
            let size = util::parse_size(ctx.flags.filler.as_deref().unwrap_or("0"), crate::store::FILE_LIMIT)?;
            crate::store::Store::init(&dir, size, ctx.pool()?)?;
            say!("vault created at {} (VAULT 2)", dir.display());
            return Ok(0);
        }
        Some("3") | None => {}
        _ => crate::bail!("--format must be 2 or 3"),
    }
    let size = util::parse_size(ctx.flags.filler.as_deref().unwrap_or("0"), crate::store::FILE_LIMIT)?;
    let base = match ctx.flags.profile.as_deref() {
        Some("hardened" | "maximum") => Settings::hardened(),
        Some("standard") | None => Settings::default(),
        Some(_) => crate::bail!("--profile must be standard, hardened or maximum"),
    };
    let s = settings_from_flags(ctx, base)?;
    let id = v3::init(&dir, size)?;
    say!("vault created at {} (VAULT 3)", dir.display());
    if s != Settings::default() {
        // Settings live with each key's data: record them for this key now.
        let me = super::key_identity(&ctx.key()?)?;
        let _l = lock::lock_vault(&dir, true)?;
        let v = Vault::open(&dir, id, &me, Some(s))?;
        v.set_settings(v.settings()?)?;
        v.commit()?;
        say!("settings recorded for this key");
    }
    Ok(0)
}

fn info(ctx: &mut Ctx) -> Result<i32> {
    let dir = ctx.vault_dir()?;
    let f = v3::detect(&dir)?;
    let (mut n, mut bytes) = (0u64, 0u64);
    for rel in crate::backup::vault_files(&dir)? {
        n += 1;
        bytes += std::fs::metadata(dir.join(&rel)).map(|m| m.len()).unwrap_or(0);
    }
    let mut lines = vec![format!("path: {}", dir.display()), format!("format: VAULT {}", f.number())];
    if let Format::V3 { id } = f {
        lines.push(format!("vault id: {}", crate::store::hex(&id)));
        lines.push(format!(
            "upgraded from VAULT 2: {}",
            if dir.join(v3::LEGACY).exists() {
                "yes (legacy/ kept)"
            } else {
                "no"
            }
        ));
    }
    lines.push(format!("files on disk: {n} ({})", human_size(bytes)));
    if ctx.flags.json {
        out(&format!(
            "{}\n",
            serde_json::json!({"path": dir, "format": f.number(), "files": n, "bytes": bytes, "vault_id": match f { Format::V3 { id } => crate::store::hex(&id), Format::V2 => String::new() }})
        ));
    } else {
        for l in lines {
            out(&format!("{l}\n"));
        }
    }
    Ok(0)
}

/// What each format supports; printed so scripts and people can check.
pub fn capability_table(format: u8) -> Vec<(&'static str, bool)> {
    let v3 = format == 3;
    vec![
        ("files", true),
        ("directories (persistent, empty ones kept)", v3),
        ("atomic rename", v3),
        ("partial writes without rewriting the file", v3),
        ("sparse files", v3),
        ("transactions (one commit point)", v3),
        ("snapshots", v3),
        ("version history", v3),
        ("recycle bin", v3),
        ("compression", v3),
        ("deduplication (per key)", v3),
        ("quotas", v3),
        ("storage statistics", v3),
        ("garbage collection", v3),
        ("scrubbing", true),
        ("backups (opaque)", true),
        ("backups (one key's data)", v3),
        ("recovery (vault recover)", v3),
        ("decoy key", true),
        ("mounts", true),
        ("add URL, mirror, absorb", true),
        ("readable by VAULT 2 programs and the Go version", !v3),
    ]
}

fn capabilities(ctx: &mut Ctx) -> Result<i32> {
    let dir = ctx.vault_dir()?;
    let f = v3::detect(&dir)?.number();
    let t = capability_table(f);
    if ctx.flags.json {
        let m: serde_json::Map<String, serde_json::Value> = t.iter().map(|(k, v)| (k.to_string(), (*v).into())).collect();
        out(&format!("{}\n", serde_json::json!({"format": f, "capabilities": m})));
    } else {
        out(&format!("VAULT {f}\n"));
        for (k, v) in t {
            out(&format!("  {}  {k}\n", if v { "yes" } else { "no " }));
        }
    }
    Ok(0)
}

// ---------------------------------------------------------------- files

fn add(pos: &[String], ctx: &mut Ctx, id: [u8; 16], migrate: bool) -> Result<i32> {
    want(pos, 1, 2)?;
    if crate::net::is_url(&pos[0]) {
        if migrate {
            crate::bail!("cannot migrate a URL; use add");
        }
        let dest = pos.get(1).map(|d| d.trim_matches('/').to_string()).unwrap_or_default();
        let limits = ctx.net_limits(false)?;
        let (v, _l) = open(ctx, id, true)?;
        // As for a file: an existing name is replaced only once confirmed.
        let yes = ctx.flags.yes;
        let mut proceed =
            |n: &crate::store::VaultName, _: bool| yes || v.resolve(n.as_str()).is_err() || confirm_overwrite(&[n.to_string()]);
        crate::net::add_url_into(
            &mut ops::VaultSink(&v),
            &pos[0],
            &dest,
            &limits,
            &mut proceed,
            &mut super::report("added"),
        )?;
        commit(&v)?;
        return Ok(0);
    }
    let dest = pos.get(1).map(|d| d.trim_matches('/').to_string()).unwrap_or_default();
    let vault_dir = ctx.vault_dir()?;
    if let (Ok(v), Ok(src)) = (std::fs::canonicalize(&vault_dir), std::fs::canonicalize(&pos[0]))
        && src.starts_with(&v)
    {
        crate::bail!("{} is inside the vault", pos[0]);
    }
    let skip: Vec<FileId> = [vault_dir, ctx.key()?].iter().filter_map(|p| FileId::of(p, true)).collect();
    let (v, _l) = open(ctx, id, true)?;
    let src = PathBuf::from(&pos[0]);
    let meta = std::fs::metadata(&src).map_err(|e| Error::io("stat", &src, &e))?;
    let base = src.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    // Under the folder DEST, keeping its own name, as the usage says and
    // as in a VAULT 2 vault: DEST is created if it is not there yet, and
    // is never taken as a new name for the file.
    let top = if dest.is_empty() { base.clone() } else { format!("{dest}/{base}") };
    if !meta.is_dir()
        && let Some(i) = v.resolve(&dest).ok().filter(|_| !dest.is_empty())
        && v.stat(i)?.kind != NodeKind::Dir
    {
        return Err(err(Kind::Invalid, format!("{dest}: is a file, not a folder")));
    }
    let mut todo: Vec<(PathBuf, String)> = Vec::new();
    let mut dirs: Vec<String> = Vec::new();
    if meta.is_dir() {
        super::walk(&src, &src, &mut |abs, rel, t| {
            if skip.iter().any(|s| FileId::of(abs, false).is_some_and(|f| f == *s)) {
                return Ok(false);
            }
            let r = super::utf8_rel(rel)?;
            let name = if r.is_empty() { top.clone() } else { format!("{top}/{r}") };
            if t.is_dir() {
                dirs.push(name);
            } else if t.is_file() {
                todo.push((abs.to_path_buf(), name));
            } else {
                say!("skipped {} (not a regular file)", abs.display());
            }
            Ok(true)
        })?;
    } else {
        todo.push((src.clone(), top.clone()));
    }
    let existing: Vec<String> = todo.iter().filter(|(_, n)| v.resolve(n).is_ok()).map(|(_, n)| n.clone()).collect();
    if !existing.is_empty() && !ctx.flags.yes && !confirm_overwrite(&existing) {
        crate::bail!("add cancelled; nothing changed (--yes skips the question)");
    }
    for d in &dirs {
        v.mkdir_all(d)?;
    }
    let mut stamps = Vec::new();
    for (abs, name) in &todo {
        let m = std::fs::metadata(abs).map_err(|e| Error::io("stat", abs, &e))?;
        let (dir, file) = name.rsplit_once('/').unwrap_or(("", name));
        let parent = v.mkdir_all(dir)?;
        let ino = match v.lookup(parent, file)? {
            Some(i) => {
                v.truncate(i, 0)?;
                i
            }
            None => v.create(parent, file, mode_of(&m))?,
        };
        let mut f = std::fs::File::open(abs).map_err(|e| Error::io("open", abs, &e))?;
        let mut buf = zeroize::Zeroizing::new(vec![0u8; 4 << 20]);
        let mut off = 0u64;
        loop {
            let n = f.read(&mut buf).map_err(|e| Error::io("read", abs, &e))?;
            if n == 0 {
                break;
            }
            v.write(ino, off, &buf[..n])?;
            off += n as u64;
        }
        let mtime = m
            .modified()
            .ok()
            .map(util::Instant::from_system)
            .map(|t| t.secs.saturating_mul(1_000_000_000).saturating_add(t.nanos as i64));
        v.set_attr(ino, Some(mode_of(&m)), mtime)?;
        stamps.push((abs.clone(), SourceStamp::of(&m)));
        say!("added {name}");
    }
    commit(&v)?;
    if migrate {
        for (p, s) in stamps {
            remove_source(&p, s)?;
        }
    }
    Ok(0)
}

fn mirror(pos: &[String], ctx: &mut Ctx, id: [u8; 16]) -> Result<i32> {
    want(pos, 1, 2)?;
    if !crate::net::is_url(&pos[0]) {
        crate::bail!("mirror needs an http:// or https:// URL");
    }
    let dest = pos.get(1).map(|d| d.trim_matches('/').to_string()).unwrap_or_default();
    let limits = ctx.net_limits(true)?;
    let (v, _l) = open(ctx, id, true)?;
    let outcome = crate::net::mirror_into(&mut ops::VaultSink(&v), &pos[0], &dest, &limits, &mut super::report("added"))?;
    commit(&v)?;
    match outcome {
        crate::net::MirrorOutcome::Complete { .. } => Ok(0),
        crate::net::MirrorOutcome::Partial { stored, skipped } => {
            say!("vault: mirror incomplete: stored {stored}, skipped {skipped}");
            Ok(super::EXIT_PARTIAL)
        }
    }
}

fn absorb(pos: &[String], ctx: &mut Ctx, id: [u8; 16]) -> Result<i32> {
    want(pos, 0, 1)?;
    let dest = pos.first().map(|d| d.trim_matches('/').to_string()).unwrap_or_default();
    let input = super::absorb_input()?;
    let (v, _l) = open(ctx, id, true)?;
    crate::absorb::absorb_into(&mut ops::VaultSink(&v), input, &dest, &mut super::report("added"))?;
    commit(&v)?;
    Ok(0)
}

fn mode_of(m: &std::fs::Metadata) -> u32 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        m.permissions().mode() & 0o777
    }
    #[cfg(not(unix))]
    {
        if m.permissions().readonly() { 0o444 } else { 0o644 }
    }
}

fn list(pos: &[String], ctx: &mut Ctx, id: [u8; 16], recursive: bool) -> Result<i32> {
    want(pos, 0, 1)?;
    let (v, _l) = open(ctx, id, false)?;
    let start = pos.first().map(String::as_str).unwrap_or("");
    let ino = v.resolve(start)?;
    if recursive {
        let base = format!("/{}", start.trim_matches('/'));
        let base = if base == "/" { String::new() } else { base };
        v.commit()?;
        for (p, (_, i)) in ops::files(&v, v.tree_root()?.as_deref())? {
            if !base.is_empty() && p != base && !p.starts_with(&format!("{base}/")) {
                continue;
            }
            let shown = util::printable(p.trim_start_matches('/'));
            match i.k {
                NodeKind::File => out(&format!("{:>10}  {}  {shown}\n", human_size(i.size), when(i.mtime))),
                NodeKind::Dir => out(&format!("{:>10}  {}  {shown}/\n", "-", when(i.mtime))),
            }
        }
        return Ok(0);
    }
    let a = v.stat(ino)?;
    if a.kind == NodeKind::File {
        out(&format!("{}\n", util::printable(start.trim_matches('/'))));
        return Ok(0);
    }
    for (name, c) in v.readdir(ino)? {
        let a: Attr = v.stat(c)?;
        out(&format!(
            "{}{}\n",
            util::printable(&name),
            if a.kind == NodeKind::Dir { "/" } else { "" }
        ));
    }
    Ok(0)
}

/// Writes a file's content to `dir/name` through a temporary file,
/// published (never replacing anything) only after every chunk has been
/// read and authenticated.
fn extract(v: &Vault, ino: u64, dir: &pfs::Dir, name: &std::ffi::OsStr) -> Result<()> {
    let a = v.stat(ino)?;
    let (mut f, tmp) = dir.create_temp(".vault-get-").map_err(|e| Error::io("open", dir.path(), &e))?;
    let r = (|| -> Result<()> {
        let mut off = 0;
        while off < a.size {
            let b = v.read(ino, off, 4 << 20)?;
            f.write_all(&b).map_err(|e| Error::io("write", dir.path(), &e))?;
            off += b.len() as u64;
        }
        pfs::set_mode(&f, a.mode).map_err(|e| Error::io("chmod", dir.path(), &e))?;
        f.sync_all().map_err(|e| Error::io("sync", dir.path(), &e))?;
        drop(f);
        dir.publish(&tmp, name).map_err(|e| {
            let to = dir.path().join(name);
            if e.kind() == std::io::ErrorKind::AlreadyExists {
                // Never replaced: say so plainly, as for a VAULT 2 vault.
                Error::new(format!("{} already exists", to.strip_prefix(".").unwrap_or(&to).display())).with_kind(Kind::Exists)
            } else {
                Error::io("publish", &to, &e)
            }
        })?;
        dir.sync().map_err(|e| Error::io("sync", dir.path(), &e))
    })();
    if r.is_err() {
        let _ = dir.remove(&tmp);
    }
    r
}

fn get(pos: &[String], ctx: &mut Ctx, id: [u8; 16]) -> Result<i32> {
    want(pos, 1, 1)?;
    let out_path = ctx.flags.output.clone().unwrap_or_else(|| util::base(pos[0].trim_end_matches('/')));
    let (v, _l) = open(ctx, id, false)?;
    let ino = v.resolve(&pos[0])?;
    let a = v.stat(ino)?;
    let p = PathBuf::from(&out_path);
    if a.kind == NodeKind::File {
        let Some(fname) = p.file_name() else {
            crate::bail!("{out_path} already exists")
        };
        let parent = p.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
        let dir = pfs::Dir::open(parent).map_err(|e| Error::io("open", parent, &e))?;
        extract(&v, ino, &dir, fname)?;
        return Ok(0);
    }
    if !ctx.flags.r {
        crate::bail!("{}: is a directory (get -r copies a directory)", pos[0]);
    }
    fn walk(v: &Vault, ino: u64, dir: &pfs::Dir, shown: &Path) -> Result<()> {
        for (name, c) in v.readdir(ino)? {
            let n = std::ffi::OsString::from(&name);
            match v.stat(c)?.kind {
                NodeKind::Dir => {
                    let sub = dir
                        .subdir(&n)
                        .map_err(|e| Error::new(format!("{}: {}", shown.join(&name).display(), util::io_reason(&e))))?;
                    walk(v, c, &sub, &shown.join(&name))?;
                }
                NodeKind::File => {
                    extract(v, c, dir, &n)?;
                    say!("extracted {}", util::printable(&shown.join(&name).to_string_lossy()));
                }
            }
        }
        Ok(())
    }
    pfs::create_private_dir_all(&p).map_err(|e| Error::io("mkdir", &p, &e))?;
    let top = pfs::Dir::open(&p).map_err(|e| Error::io("open", &p, &e))?;
    walk(&v, ino, &top, &p)?;
    Ok(0)
}

fn transfer(pos: &[String], ctx: &mut Ctx, id: [u8; 16], copy: bool) -> Result<i32> {
    want(pos, 2, 2)?;
    let (v, _l) = open(ctx, id, true)?;
    let src = v.resolve(&pos[0])?;
    let a = v.stat(src)?;
    let (sdir, sname) = pos[0].trim_matches('/').rsplit_once('/').unwrap_or(("", pos[0].trim_matches('/')));
    let sparent = v.resolve(sdir)?;
    // Into an existing directory, as mv(1) and cp(1) do, and into NEW/
    // when it ends in a slash, created if need be.
    let dst = pos[1].trim_matches('/').to_string();
    let into = pos[1].ends_with('/') && !dst.is_empty();
    let (dparent, dname) = match v.resolve(&dst).ok().map(|i| (i, v.stat(i))) {
        Some((i, Ok(t))) if t.kind == NodeKind::Dir => (i, sname.to_string()),
        Some((_, Ok(_))) if into => return Err(err(Kind::Invalid, format!("{dst}: is a file, not a folder"))),
        None if into => (v.mkdir_all(&dst)?, sname.to_string()),
        _ => {
            let (d, n) = dst.rsplit_once('/').unwrap_or(("", &dst));
            (v.mkdir_all(d)?, n.to_string())
        }
    };
    let replace = ctx.flags.f || ctx.flags.yes;
    if !copy {
        v.rename(sparent, sname, dparent, &dname, replace).map_err(|e| {
            if e.kind == Kind::Exists {
                Error::new(format!("{}: already exists (-f replaces it)", pos[1])).with_kind(Kind::Exists)
            } else {
                e
            }
        })?;
        say!(
            "moved {} -> {}",
            util::printable(&pos[0]),
            util::printable(v.path_of(src)?.trim_start_matches('/'))
        );
    } else {
        if a.kind == NodeKind::Dir && !ctx.flags.r {
            crate::bail!("{}: is a directory (cp -r copies a directory)", pos[0]);
        }
        if a.kind == NodeKind::Dir {
            // Not into itself or below it: the copy would list its own
            // output and never end.
            let mut p = dparent;
            for _ in 0..4096 {
                if p == src {
                    return Err(err(Kind::Invalid, "cannot copy a directory into itself"));
                }
                if p == v3::vault::ROOT_INO {
                    break;
                }
                p = v.inode_of(p)?.parent;
            }
        }
        copy_tree(&v, src, dparent, &dname)?;
        say!("copied {} -> {}", pos[0], pos[1]);
    }
    commit(&v)?;
    Ok(0)
}

/// Copies without copying data: the new files share the chunks.
fn copy_tree(v: &Vault, src: u64, parent: u64, name: &str) -> Result<()> {
    let i = v.inode_of(src)?;
    match i.k {
        NodeKind::File => {
            if v.lookup(parent, name)?.is_some() {
                return Err(err(Kind::Exists, format!("{name}: already exists")));
            }
            v.create_from(parent, name, i.mode, i.mtime, i.size, &i.map)?;
        }
        NodeKind::Dir => {
            let d = match v.lookup(parent, name)? {
                Some(d) => d,
                None => v.mkdir(parent, name, i.mode)?,
            };
            if d == src {
                return Err(err(Kind::Invalid, "cannot copy a directory into itself"));
            }
            for (n, c) in v.readdir(src)? {
                copy_tree(v, c, d, &n)?;
            }
        }
    }
    Ok(())
}

fn remove(pos: &[String], ctx: &mut Ctx, id: [u8; 16]) -> Result<i32> {
    want(pos, 1, 1)?;
    let f = &ctx.flags;
    let (recursive, forced, permanent) = (f.r || f.rf || f.fr, f.f || f.rf || f.fr, f.permanent);
    let name = pos[0].trim_matches('/').to_string();
    if name.is_empty() {
        crate::bail!("refusing to remove the whole vault");
    }
    let (v, _l) = open(ctx, id, true)?;
    let ino = match v.resolve(&name) {
        Ok(i) => i,
        Err(_) if forced => return Ok(0),
        Err(_) => crate::bail!("{name}: not in the vault"),
    };
    let bin = v.settings()?.trash.enabled && !permanent;
    let (dir, base) = name.rsplit_once('/').unwrap_or(("", &name));
    let parent = v.resolve(dir)?;
    if v.stat(ino)?.kind == NodeKind::File {
        v.unlink(parent, base, permanent)?;
        commit(&v)?;
        say!("{} {name}", if bin { "moved to the recycle bin:" } else { "removed" });
        return Ok(0);
    }
    if !recursive {
        crate::bail!("{name}: is a directory (rm -r removes a directory)");
    }
    v.commit()?;
    let under: Vec<(String, (u64, crate::v3::vault::Inode))> = ops::files(&v, v.tree_root()?.as_deref())?
        .into_iter()
        .filter(|(p, _)| p.starts_with(&format!("/{name}/")))
        .collect();
    let names: Vec<String> = under
        .iter()
        .filter(|(_, (_, i))| i.k == NodeKind::File)
        .map(|(p, _)| p.trim_start_matches('/').to_string())
        .collect();
    let size: u64 = under.iter().map(|(_, (_, i))| i.size).sum();
    let what = if bin {
        "these files will be moved to the recycle bin:"
    } else {
        "these files will be deleted, with no undo:"
    };
    if !forced
        && !confirm(
            what,
            &names,
            &format!("remove {} file(s), {}? [y/N]", names.len(), human_size(size)),
        )
    {
        crate::bail!("rm cancelled; nothing changed (-f skips the question)");
    }
    // Deepest first, so each directory is empty when its turn comes.
    for (p, (_, i)) in under.iter().rev() {
        let (d, b) = p.rsplit_once('/').expect("absolute");
        let par = v.resolve(d)?;
        match i.k {
            NodeKind::File => {
                v.unlink(par, b, permanent)?;
            }
            NodeKind::Dir => v.rmdir(par, b)?,
        }
    }
    v.rmdir(parent, base)?;
    commit(&v)?;
    say!(
        "{} {} file(s), {}",
        if bin { "moved to the recycle bin:" } else { "removed" },
        names.len(),
        human_size(size)
    );
    Ok(0)
}

// ---------------------------------------------------------------- time machine

fn snapshot(pos: &[String], ctx: &mut Ctx, id: [u8; 16]) -> Result<i32> {
    let sub = pos.first().map(String::as_str).unwrap_or("list");
    let rest = pos.get(1..).unwrap_or_default();
    let write = matches!(sub, "create" | "restore" | "delete");
    let (v, _l) = open(ctx, id, write)?;
    match sub {
        "create" => {
            want(rest, 1, 1)?;
            ops::snapshot_create(&v, &rest[0], ctx.flags.label.as_deref().unwrap_or(""))?;
            say!("snapshot {} created", rest[0]);
        }
        "list" => {
            for (seq, s) in ops::snapshots(&v)? {
                out(&format!(
                    "{seq:>5}  {}  {}{}\n",
                    when(s.time),
                    util::printable(&s.name),
                    if s.desc.is_empty() {
                        String::new()
                    } else {
                        format!("  ({})", util::printable(&s.desc))
                    }
                ));
            }
        }
        "show" => {
            want(rest, 1, 1)?;
            let (_, s) = ops::snapshot(&v, &rest[0])?;
            for (p, (_, i)) in ops::files(&v, s.tree.as_deref())? {
                let shown = util::printable(p.trim_start_matches('/'));
                if i.k == NodeKind::Dir {
                    out(&format!("{:>10}  {}  {shown}/\n", "-", when(i.mtime)));
                } else {
                    out(&format!("{:>10}  {}  {shown}\n", human_size(i.size), when(i.mtime)));
                }
            }
        }
        "diff" => {
            want(rest, 1, 2)?;
            let a = ops::snapshot(&v, &rest[0])?.1;
            let b = rest.get(1).map(|n| ops::snapshot(&v, n)).transpose()?.map(|x| x.1);
            for (c, p) in ops::diff(&v, Some(&a), b.as_ref())? {
                let mark = match c {
                    ops::Change::Added => '+',
                    ops::Change::Removed => '-',
                    ops::Change::Modified => 'M',
                };
                out(&format!("{mark} {}\n", util::printable(p.trim_start_matches('/'))));
            }
        }
        "restore" => {
            want(rest, 1, 2)?;
            let path = rest.get(1).map(String::as_str).unwrap_or("");
            let done = ops::snapshot_restore(&v, &rest[0], path, ctx.flags.output.as_deref())?;
            say!(
                "restored {} file(s) from {} (a protective snapshot was taken first)",
                done.len(),
                rest[0]
            );
        }
        "delete" => {
            want(rest, 1, 1)?;
            ops::snapshot_delete(&v, &rest[0])?;
            say!("snapshot {} deleted; vault gc reclaims its space", rest[0]);
        }
        _ => crate::bail!("unknown snapshot command {sub:?}\n{USAGE_HINT}"),
    }
    Ok(0)
}

fn history(pos: &[String], ctx: &mut Ctx, id: [u8; 16]) -> Result<i32> {
    let subs = ["show", "restore", "copy", "pin", "unpin", "remove", "export"];
    let (sub, rest) = match pos.first() {
        Some(s) if subs.contains(&s.as_str()) => (s.as_str(), &pos[1..]),
        _ => ("list", pos),
    };
    let write = !matches!(sub, "list" | "show" | "export");
    let (v, _l) = open(ctx, id, write)?;
    want(rest, 1, 3)?;
    let ino = v.resolve(&rest[0])?;
    let n = || -> Result<u64> {
        rest.get(1)
            .and_then(|n| n.parse().ok())
            .ok_or_else(|| err(Kind::Invalid, "give the version number (vault history PATH lists them)"))
    };
    match sub {
        "list" => {
            for (seq, ver) in ops::versions(&v, ino)? {
                out(&format!(
                    "{seq:>5}  {}  {:>10}  {}{}{}\n",
                    when(ver.time),
                    human_size(ver.size),
                    util::printable(&ver.why),
                    if ver.pinned { "  pinned" } else { "" },
                    if ver.label.is_empty() {
                        String::new()
                    } else {
                        format!("  {}", util::printable(&ver.label))
                    }
                ));
            }
        }
        "show" | "export" => {
            let wanted = n()?;
            let ver = ops::versions(&v, ino)?
                .into_iter()
                .find(|x| x.0 == wanted)
                .ok_or_else(|| err(Kind::NotFound, "no such version"))?
                .1;
            let i = ops::as_inode(&ver);
            match &ctx.flags.output {
                Some(o) => {
                    let p = PathBuf::from(o);
                    let parent = p.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
                    let dir = pfs::Dir::open(parent).map_err(|e| Error::io("open", parent, &e))?;
                    let name = p.file_name().ok_or_else(|| err(Kind::Invalid, format!("{o}: not a file name")))?;
                    let (mut f, tmp) = dir.create_temp(".vault-get-").map_err(|e| Error::io("open", parent, &e))?;
                    let r = (|| -> Result<()> {
                        let mut off = 0;
                        while off < i.size {
                            let b = v.read_inode(&i, off, 4 << 20)?;
                            f.write_all(&b).map_err(|e| Error::io("write", &p, &e))?;
                            off += b.len() as u64;
                        }
                        f.sync_all().map_err(|e| Error::io("sync", &p, &e))?;
                        dir.publish(&tmp, name).map_err(|e| Error::io("publish", &p, &e))
                    })();
                    // Never leave decrypted bytes behind under a temporary name.
                    if r.is_err() {
                        let _ = dir.remove(&tmp);
                    }
                    r?;
                    say!("version written to {o}");
                }
                None if sub == "show" => {
                    out(&format!(
                        "time: {}\nsize: {}\nmode: {:o}\nwhy: {}\npinned: {}\nlabel: {}\n",
                        when(ver.time),
                        ver.size,
                        ver.mode,
                        util::printable(&ver.why),
                        ver.pinned,
                        util::printable(&ver.label)
                    ));
                }
                None => crate::bail!("export needs -o FILE"),
            }
        }
        "restore" => {
            ops::version_restore(&v, ino, n()?, None)?;
            say!(
                "restored {} to version {} (the current content is kept as a version)",
                rest[0],
                n()?
            );
        }
        "copy" => {
            want(rest, 3, 3)?;
            ops::version_restore(&v, ino, n()?, Some(&rest[2]))?;
            say!("version {} of {} copied to {}", n()?, rest[0], rest[2]);
        }
        "pin" | "unpin" => {
            ops::version_pin(&v, ino, n()?, sub == "pin", ctx.flags.label.as_deref())?;
        }
        "remove" => {
            ops::version_remove(&v, ino, n()?)?;
            say!("version {} of {} removed; vault gc reclaims its space", n()?, rest[0]);
        }
        _ => unreachable!(),
    }
    Ok(0)
}

fn trash(pos: &[String], ctx: &mut Ctx, id: [u8; 16]) -> Result<i32> {
    let sub = pos.first().map(String::as_str).unwrap_or("list");
    let rest = pos.get(1..).unwrap_or_default();
    let (v, _l) = open(ctx, id, sub != "list")?;
    match sub {
        "list" => {
            for (seq, t, size) in ops::trash(&v)? {
                out(&format!(
                    "{seq:>5}  {}  {:>10}  {}\n",
                    when(t.time),
                    human_size(size),
                    util::printable(t.path.trim_start_matches('/'))
                ));
            }
        }
        "restore" => {
            want(rest, 1, 2)?;
            let seq = rest[0]
                .parse()
                .map_err(|_| err(Kind::Invalid, "give the item number (vault trash lists them)"))?;
            let p = ops::trash_restore(&v, seq, rest.get(1).map(String::as_str))?;
            say!("restored {}", util::printable(p.trim_start_matches('/')));
        }
        "remove" | "empty" => {
            let seqs: Vec<u64> = if sub == "empty" {
                ops::trash(&v)?.into_iter().map(|t| t.0).collect()
            } else {
                rest.iter()
                    .map(|s| s.parse().map_err(|_| err(Kind::Invalid, format!("{s}: not an item number"))))
                    .collect::<Result<_>>()?
            };
            if sub == "remove" && seqs.is_empty() {
                crate::bail!("vault trash remove needs at least one item number (vault trash list shows them)");
            }
            if seqs.is_empty() {
                say!("the recycle bin is empty");
                return Ok(0);
            }
            if sub == "empty"
                && !ctx.flags.f
                && !confirm(
                    "the recycle bin will be emptied, with no undo:",
                    &[format!("{} item(s)", seqs.len())],
                    "empty it? [y/N]",
                )
            {
                crate::bail!("cancelled; nothing changed (-f skips the question)");
            }
            let n = ops::trash_remove(&v, &seqs)?;
            say!("removed {n} item(s) for good; vault gc reclaims their space");
        }
        _ => crate::bail!("unknown trash command {sub:?}\n{USAGE_HINT}"),
    }
    Ok(0)
}

// ---------------------------------------------------------------- observatory

fn storage(ctx: &mut Ctx, id: [u8; 16]) -> Result<i32> {
    let (v, _l) = open(ctx, id, false)?;
    let s = ops::storage(&v)?;
    if ctx.flags.json {
        out(&format!("{}\n", serde_json::to_string_pretty(&s).expect("serialisable")));
        return Ok(0);
    }
    let r = v.root()?;
    out(&format!(
        "files: {} in {} directories, {} logical\n",
        s.files,
        s.dirs.saturating_sub(1),
        human_size(s.logical)
    ));
    for (what, u) in [
        ("live data", &s.live),
        ("versions only", &s.versions),
        ("recycle bin only", &s.trash),
        ("snapshots only", &s.snapshots),
        ("metadata", &s.metadata),
        ("unreferenced (vault gc)", &s.unreferenced),
        ("not this key's", &s.other),
    ] {
        out(&format!("{what:<26}{:>10}  {} object(s)\n", human_size(u.bytes), u.objects));
    }
    out(&format!("saved by deduplication: {}\n", human_size(s.dedup_saved)));
    out(&format!(
        "snapshots {}, versions {}, recycle bin {}\n",
        s.snapshot_count, s.version_count, s.trash_count
    ));
    let q = &r.settings.quota;
    if q.logical > 0 || q.physical > 0 {
        out(&format!(
            "quota: logical {} of {}, physical {} of {}\n",
            human_size(r.stats.logical),
            human_size(q.logical),
            human_size(r.stats.physical),
            human_size(q.physical)
        ));
    }
    Ok(0)
}

fn gc(ctx: &mut Ctx, id: [u8; 16]) -> Result<i32> {
    let dry = ctx.flags.dry_run;
    let (v, _l) = open(ctx, id, true)?;
    let cancel = AtomicBool::new(false);
    let r = ops::gc(&v, dry, 256, &cancel, &mut |_| {})?;
    let verb = if dry { "would remove" } else { "removed" };
    say!(
        "{verb} {} object(s), {}; {} expired from the recycle bin, {} old version(s)",
        r.removed.objects,
        human_size(r.removed.bytes),
        r.expired_trash,
        r.expired_versions
    );
    say!(
        "examined {}, kept {} of this key's, left {} that are not this key's untouched",
        r.examined,
        r.reachable,
        r.other
    );
    Ok(0)
}

/// `vault verify [--repair [-f]]`: a full scrub; with --repair, VAULT 3's
/// repair, which is garbage collection (unreferenced and orphaned data;
/// committed metadata is never rewritten in place), previewed first and
/// applied once confirmed. Damaged chunks cannot be rebuilt from nothing:
/// vault recover saves what remains, a backup restores the rest.
fn verify(pos: &[String], ctx: &mut Ctx, id: [u8; 16]) -> Result<i32> {
    want(pos, 0, 0)?;
    let (repair, forced) = (ctx.flags.repair, ctx.flags.f);
    if forced && !repair {
        crate::bail!("-f only applies with --repair");
    }
    let code = scrub(&[], ctx, id, true)?;
    if !repair {
        return Ok(code);
    }
    let plan = {
        let (v, _l) = open(ctx, id, false)?;
        if v.root_slot_damaged() {
            crate::bail!("nothing was repaired: {}; {}", ops::ROOT_SLOT_DAMAGED, ops::ROOT_SLOT_ADVICE);
        }
        let r = ops::gc(&v, true, 256, &AtomicBool::new(false), &mut |_| {})?;
        if r.removed.objects == 0 && r.expired_trash == 0 && r.expired_versions == 0 {
            say!("nothing to repair");
            return Ok(code);
        }
        format!(
            "repair would remove {} unreferenced object(s), {}; {} expired from the recycle bin, {} old version(s)",
            r.removed.objects,
            human_size(r.removed.bytes),
            r.expired_trash,
            r.expired_versions
        )
    };
    if !forced && !confirm(&plan, &[], "apply the repair?") {
        crate::bail!("repair cancelled; nothing changed (-f skips the question)");
    }
    ctx.flags.dry_run = false;
    gc(ctx, id)?;
    Ok(code)
}

fn scrub(pos: &[String], ctx: &mut Ctx, id: [u8; 16], verify: bool) -> Result<i32> {
    want(pos, 0, 0)?;
    let rate = ctx.flags.rate.as_deref().map(|r| util::parse_size(r, u64::MAX)).transpose()?;
    let budget = ctx.flags.budget.as_deref().map(|r| util::parse_size(r, u64::MAX)).transpose()?;
    let resume = ctx.flags.resume;
    let (v, _l) = open(ctx, id, resume || budget.is_some())?;
    let from = if resume { v.get_entry::<u64>(b"x")?.unwrap_or(0) } else { 0 };
    let cancel = AtomicBool::new(false);
    let r = ops::scrub(&v, ctx.flags.metadata, rate, from, budget, &cancel, &mut |_| {})?;
    // The cursor is not saved while a root slot is damaged: that commit
    // would overwrite the slot, and with it the evidence.
    if (budget.is_some() || resume) && !v.root_slot_damaged() {
        match r.cursor {
            Some(c) => v.put_entry(b"x", &c)?,
            None => {
                v.remove_entry(b"x")?;
            }
        }
        v.commit()?;
    }
    if ctx.flags.json {
        out(&format!("{}\n", serde_json::to_string_pretty(&r).expect("serialisable")));
    } else {
        out(&format!(
            "checked {} metadata page(s), {} chunk(s), {}\n",
            r.pages,
            r.chunks,
            human_size(r.bytes)
        ));
        for p in &r.problems {
            let paths: Vec<_> = p.paths.iter().map(|p| util::printable(p)).collect();
            out(&format!("{:?}: {} {} ({})\n", p.class, p.object, p.what, paths.join(", ")));
        }
        if let Some(c) = r.cursor {
            out(&format!("stopped at inode {c}; vault scrub --resume continues\n"));
        }
        if r.problems.is_empty() {
            out(if verify { "ok\n" } else { "no problems found\n" });
        } else {
            out("vault recover can save what remains; a backup can restore the rest\n");
        }
    }
    Ok(if r.problems.is_empty() { 0 } else { 1 })
}

fn settings(pos: &[String], ctx: &mut Ctx, id: [u8; 16]) -> Result<i32> {
    let sub = pos.first().map(String::as_str).unwrap_or("show");
    let (v, _l) = open(ctx, id, sub == "set")?;
    let mut s = v.settings()?;
    if sub == "show" {
        out(&format!("{}\n", serde_json::to_string_pretty(&s).expect("serialisable")));
        return Ok(0);
    }
    if sub != "set" || pos.len() != 3 {
        crate::bail!("vault settings set KEY VALUE\n{USAGE_HINT}");
    }
    let (k, val) = (pos[1].as_str(), pos[2].as_str());
    let num = || -> Result<u64> { val.parse().map_err(|_| err(Kind::Invalid, format!("{k} needs a number"))) };
    let size = || util::parse_size(val, u64::MAX);
    let yes = || -> Result<bool> {
        super::go_parse_bool(val)
            .or(match val {
                "on" | "yes" => Some(true),
                "off" | "no" => Some(false),
                _ => None,
            })
            .ok_or_else(|| err(Kind::Invalid, format!("{k} needs on or off")))
    };
    match k {
        "compress" => s.compress = Compress::parse(val).ok_or_else(|| err(Kind::Invalid, "compress: off, fast, balanced or maximum"))?,
        "dedup" => s.dedup = yes()?,
        "padding" => {
            s.padding = match val {
                "balanced" => v3::crypto::Padding::Balanced,
                "conservative" => v3::crypto::Padding::Conservative,
                _ => crate::bail!("padding: balanced or conservative"),
            }
        }
        "history.keep" => s.history.keep = u32::try_from(num()?).map_err(|_| err(Kind::Invalid, format!("{k}: too large")))?,
        "history.days" => s.history.days = u32::try_from(num()?).map_err(|_| err(Kind::Invalid, format!("{k}: too large")))?,
        "history.budget" => s.history.budget = size()?,
        "history.coalesce" => s.history.coalesce = num()?,
        "trash" => s.trash.enabled = yes()?,
        "trash.days" => s.trash.days = u32::try_from(num()?).map_err(|_| err(Kind::Invalid, format!("{k}: too large")))?,
        "quota.logical" => s.quota.logical = size()?,
        "quota.physical" => s.quota.physical = size()?,
        "quota.warn" => s.quota.warn = num()?.min(100) as u8,
        "portable-names" => s.portable_names = yes()?,
        _ => crate::bail!("unknown setting {k:?}"),
    }
    v.set_settings(s)?;
    commit(&v)?;
    Ok(0)
}

// ---------------------------------------------------------------- backup, recover, upgrade

fn backup(pos: &[String], ctx: &mut Ctx) -> Result<i32> {
    let sub = pos.first().map(String::as_str).unwrap_or("");
    let rest = pos.get(1..).unwrap_or_default();
    let dest = rest.first().map(PathBuf::from).ok_or_else(|| {
        err(
            Kind::Invalid,
            format!("vault backup {sub} needs the backup directory\n{USAGE_HINT}"),
        )
    })?;
    match sub {
        "create" => {
            want(rest, 1, 1)?;
            let dir = ctx.vault_dir()?;
            let format = v3::detect(&dir)?;
            let only = if ctx.flags.identity {
                let Format::V3 { id } = format else {
                    crate::bail!("--identity needs a VAULT 3 vault; VAULT 2 backups are always whole")
                };
                let (v, l) = open(ctx, id, false)?;
                v.commit()?;
                let set = v
                    .reachable()?
                    .iter()
                    .filter(|o| v.objs.exists(o))
                    .map(|o| format!("objects/{}/{}", o.shard(), o.hex()))
                    .collect();
                Some((set, l))
            } else {
                None
            };
            let _l = match &only {
                Some(_) => None,
                None => Some(lock::lock_vault(&dir, false)?),
            };
            let r = crate::backup::create(&dir, &dest, only.as_ref().map(|o| &o.0), ctx.flags.dry_run, &mut |_| {})?;
            say!(
                "{} generation {}: {} file(s), {}; {} new ({})",
                if r.dry_run { "would back up" } else { "backed up" },
                r.generation,
                r.files,
                human_size(r.bytes),
                r.new_blobs,
                human_size(r.new_bytes)
            );
        }
        "list" => {
            let verified = crate::backup::verified(&dest)?;
            for g in crate::backup::generations(&dest)? {
                let m = crate::backup::manifest(&dest, g)?;
                out(&format!(
                    "{g:>5}  {}  {:<8}  {:>10}  {} file(s){}\n",
                    when(m.created),
                    m.mode,
                    human_size(m.bytes()),
                    m.entries.len(),
                    if verified.contains(&g) { "  verified" } else { "" }
                ));
            }
        }
        "verify" => {
            want(rest, 1, 2)?;
            let gens = match rest.get(1) {
                Some(g) => vec![g.parse().map_err(|_| err(Kind::Invalid, "the generation is a number"))?],
                None => crate::backup::generations(&dest)?,
            };
            let mut bad = 0;
            for g in gens {
                let r = crate::backup::verify(&dest, g)?;
                if r.ok() {
                    say!("generation {g}: ok ({} blob(s))", r.checked);
                } else {
                    bad += 1;
                    say!("generation {g}: {} missing, {} damaged", r.missing.len(), r.damaged.len());
                }
            }
            return Ok(if bad > 0 { 1 } else { 0 });
        }
        "restore" => {
            want(rest, 3, 3)?;
            let g = rest[1].parse().map_err(|_| err(Kind::Invalid, "the generation is a number"))?;
            let n = crate::backup::restore(&dest, g, Path::new(&rest[2]))?;
            say!("restored generation {g} ({n} file(s)) to {}", rest[2]);
        }
        "prune" => {
            let keep = ctx
                .flags
                .keep
                .as_deref()
                .and_then(|k| k.parse().ok())
                .ok_or_else(|| err(Kind::Invalid, "prune needs --keep N"))?;
            let r = crate::backup::prune(&dest, keep, ctx.flags.dry_run)?;
            say!(
                "{} generation(s) {:?}, {} blob(s), {}",
                if r.dry_run { "would remove" } else { "removed" },
                r.generations,
                r.blobs,
                human_size(r.bytes)
            );
        }
        _ => crate::bail!("unknown backup command {sub:?}\n{USAGE_HINT}"),
    }
    Ok(0)
}

fn recover(ctx: &mut Ctx, id: [u8; 16]) -> Result<i32> {
    let dir = ctx.vault_dir()?;
    let me = super::key_identity(&ctx.key()?)?;
    // Read only: a shared lock where one can be had, none on read-only media.
    let _l = lock::lock_vault(&dir, false).ok();
    let s = v3::lifeboat::scan(&dir, id, &me, &mut |n| say!("scanned {n} object(s)"))?;
    out(&format!(
        "objects {} ({}), this key's: {} root(s), {} page(s), {} chunk(s), {} damaged; not this key's: {}\n",
        s.objects,
        human_size(s.bytes),
        s.roots.len(),
        s.pages,
        s.chunks,
        s.damaged.len(),
        s.other
    ));
    out(&format!(
        "newest intact generation: {}; newest with complete metadata: {}\n",
        s.intact.map_or("none".into(), |g| g.to_string()),
        s.metadata.map_or("none".into(), |g| g.to_string())
    ));
    if ctx.flags.scan && ctx.flags.output.is_none() {
        return Ok(if s.damaged.is_empty() && s.intact.is_some() { 0 } else { 1 });
    }
    let Some(o) = ctx.flags.output.clone() else {
        if ctx.flags.dry_run {
            let r = v3::lifeboat::recover(&dir, id, &me, &s, Path::new("/nonexistent-lifeboat"), false, true)?;
            out(&v3::lifeboat::report_text(&r));
            return Ok(0);
        }
        crate::bail!("vault recover needs -o OUT (a new directory) to write what it saves; --scan only looks");
    };
    let r = v3::lifeboat::recover(&dir, id, &me, &s, Path::new(&o), ctx.flags.plain, ctx.flags.dry_run)?;
    out(&v3::lifeboat::report_text(&r));
    if !ctx.flags.dry_run {
        say!(
            "{} written to {o}",
            if ctx.flags.plain {
                "files"
            } else {
                "a new VAULT 3 vault (same key)"
            }
        );
    }
    Ok(if r.partial.is_empty() { 0 } else { 1 })
}

fn upgrade_cmd(ctx: &mut Ctx) -> Result<i32> {
    let f = &ctx.flags;
    let dest = f
        .output
        .clone()
        .map(PathBuf::from)
        .ok_or_else(|| err(Kind::Invalid, "vault upgrade needs -o DEST, a new directory for the VAULT 3 vault"))?;
    let src = ctx.vault_dir()?;
    let cancel = AtomicBool::new(false);
    if f.to.as_deref() == Some("2") {
        let Format::V3 { id } = v3::detect(&src)? else {
            crate::bail!("--to 2 copies a VAULT 3 vault; this one is already VAULT 2")
        };
        let me = super::key_identity(&ctx.key()?)?;
        let me2 = crate::crypto::kem::Identity::from_seed(crate::secret::SecretArray::from_slice(me.seed()).expect("seed"));
        let _l = lock::lock_vault(&src, false)?;
        let v = Vault::open(&src, id, &me, None)?;
        let (n, skipped) = upgrade::export_v2(&v, &dest, me2, ctx.pool()?, 0, &mut |p| {
            say!("copied {}", p.trim_start_matches('/'))
        })?;
        say!(
            "{n} file(s) written to a new VAULT 2 vault at {}{}",
            dest.display(),
            if skipped > 0 {
                format!("; {skipped} empty director(ies), history and snapshots have no VAULT 2 form")
            } else {
                String::new()
            }
        );
        return Ok(0);
    }
    if f.dry_run {
        let me = super::key_identity(&ctx.key()?)?;
        let s = upgrade::survey(&src, me, ctx.pool()?, &dest)?;
        out(&format!(
            "would copy {} file(s), {}, byte for byte into {}/legacy\n",
            s.files,
            human_size(s.bytes),
            dest.display()
        ));
        out(&format!(
            "would import this key's {} file(s), {}\n",
            s.own_files,
            human_size(s.own_bytes)
        ));
        if let Some(free) = s.free {
            let need = s.bytes + s.own_bytes;
            out(&format!(
                "space needed about {}, free {}{}\n",
                human_size(need),
                human_size(free),
                if free < need { " — not enough" } else { "" }
            ));
        }
        out("other keys import later, each with its own passphrase (vault upgrade --resume -o DEST)\nthe VAULT 2 vault is never changed\n");
        return Ok(0);
    }
    let me_for = |ctx: &Ctx| super::key_identity(&ctx.key()?);
    let status_only = f.status;
    if (f.to.as_deref() == Some("3") || f.resume) && (f.to.as_deref() == Some("3") || !dest.join(upgrade::MANIFEST).exists()) {
        if v3::detect(&src)? != Format::V2 {
            crate::bail!("{} is not a VAULT 2 vault", src.display());
        }
        let _l = lock::lock_vault(&src, false)?;
        upgrade::start(&src, &dest, &mut |rel| say!("copied {rel}"))?;
        let bad = upgrade::check_legacy(&dest, Some(&src))?;
        if !bad.is_empty() {
            crate::bail!("the legacy copy does not match the source: {}", bad.join(", "));
        }
        say!("legacy copy verified");
    }
    let Format::V3 { id } = v3::detect(&dest)? else {
        crate::bail!("{} is not an upgraded vault", dest.display())
    };
    let me = me_for(ctx)?;
    let _l = lock::lock_vault(&dest, !status_only)?;
    let v = Vault::open(&dest, id, &me, None)?;
    let again = || crate::crypto::kem::Identity::from_seed(crate::secret::SecretArray::from_slice(me.seed()).expect("seed"));
    let f = &ctx.flags;
    if status_only {
        match upgrade::state(&v)? {
            None => out("this key has not imported anything yet\n"),
            Some(s) => out(&format!(
                "imported {} of {} file(s){}{}{}\n",
                s.done.len(),
                s.total,
                if s.finished { "; finished" } else { "" },
                if s.verified { "; verified" } else { "" },
                if s.activated { "; activated" } else { "" }
            )),
        }
        let bad = upgrade::check_legacy(&dest, None)?;
        out(&format!(
            "legacy copy: {}\n",
            if bad.is_empty() {
                "intact".to_string()
            } else {
                format!("{} file(s) differ from the manifest", bad.len())
            }
        ));
        return Ok(0);
    }
    if f.cancel {
        let n = upgrade::cancel(&v)?;
        say!("removed {n} imported file(s); the legacy copy and the VAULT 2 vault are unchanged");
        return Ok(0);
    }
    if f.verify {
        let r = upgrade::verify(&v, &dest, again(), ctx.pool()?)?;
        say!(
            "checked {} file(s): {} differ, {} missing",
            r.checked,
            r.mismatched.len(),
            r.missing.len()
        );
        return Ok(if r.mismatched.is_empty() && r.missing.is_empty() { 0 } else { 1 });
    }
    if f.activate {
        upgrade::activate(&v)?;
        say!(
            "activated; use the VAULT 3 vault at {} from now on (VAULT_DIR or --vault)",
            dest.display()
        );
        return Ok(0);
    }
    let r = upgrade::import(&v, &dest, again(), ctx.pool()?, &cancel, &mut |n| say!("imported {n}"))?;
    say!("imported {} file(s), {}; {} remaining", r.files, human_size(r.bytes), r.remaining);
    if r.remaining == 0 {
        say!(
            "next: vault upgrade --verify -o {0}, then vault upgrade --activate -o {0}",
            dest.display()
        );
    }
    Ok(0)
}
