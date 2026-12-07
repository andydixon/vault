// SPDX-License-Identifier: GPL-3.0-or-later

//! The command line, matching the Go version's commands, flags (Go `flag`
//! package syntax, flags before, between or after arguments), prompts,
//! messages and exit statuses.

use crate::agent;
use crate::error::{Error, Result};
use crate::keyfile;
use crate::pipeline::{MAX_WORKERS, Pool};
use crate::platform::{fs as pfs, lock, term};
use crate::secret::SecretVec;
use crate::store::{Catalogue, FILE_LIMIT, SourceStamp, Store, VaultName};
use crate::util::{self, human_size};
use std::ffi::OsString;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

pub const USAGE: &str = "Usage:
    vault genkey                    create a new passphrase-protected key
    vault init [--filler SIZE]      create a new, empty vault, with at least
                                    SIZE of filler (e.g. 500M, 2G)
    vault add FILE|DIR|URL [FOLDER] encrypt a file, a directory (recursively)
                                    or a downloaded URL into the vault,
                                    optionally under a folder inside the vault
    vault migrate FILE|DIR [FOLDER] like add, then delete each original once
    [--yes]                         it is stored; asks before overwriting
                                    anything already in the vault, unless
                                    --yes is given
    vault mirror URL [FOLDER]       crawl a website (same host only, one request
                                    at a time) into FOLDER/HOST, rewriting its
                                    links to relative paths
    vault absorb [FOLDER]           read a tar archive (optionally gzipped) from
                                    standard input and add every file in it,
                                    optionally under a folder inside the vault;
                                    for a gpg-encrypted archive:
                                    gpg --decrypt backup.tar.gz.gpg | vault absorb restored
    vault ls [FOLDER]               list one folder: its files, and its
                                    sub-folders (ending in /) with their
                                    total size; -r lists everything under it
    vault list [FOLDER]             list every stored file under FOLDER,
                                    with full names
    vault get NAME [-o OUTPUT]      decrypt a stored file (default: its base name)
    vault get -r FOLDER [-o DIR]    decrypt a folder and everything under it
                                    into DIR (default: the folder's base name)
    vault mv OLD NEW                rename or move a file or folder; NEW
                                    ending in / or naming an existing folder
                                    moves OLD into it
    vault cp [-r] OLD NEW           copy a file, or with -r a folder, like mv;
                                    copies share their encrypted data
    vault rm NAME                   delete a stored file
    vault rm -r FOLDER [-f]         delete a folder and everything under it;
                                    asks first unless -f (or -rf) is given
    vault verify [--json] [--names] check every record and object this key
    [--repair [-f] [--keep-older]]  opens; --repair finishes interrupted
                                    replaces after asking (-f: without)
    vault unlock [--for DURATION]   remember the passphrase for DURATION
    [--idle]                        (default 5m), so commands skip asking;
                                    with --idle, DURATION since last used
    vault lock [--all [--emergency]] forget it now; --all also unmounts
                                    every mounted vault
    vault mount DIR                 mount the vault at the empty directory
    [--profile standard|hardened|maximum]  DIR (Linux), writable unless
    [--for DURATION | --no-expiry]  --read-only (or --forensic: read-only
    [--idle-timeout DURATION]       and nothing written to the vault); it
    [--idle-source filesystem|system|desktop]  locks itself after DURATION
    [--max-life DURATION]           (default 1h), after --idle-timeout
    [--lock-on-sleep=false]         without activity, when the computer
    [--lock-on-screen-lock=false]   sleeps or its screen locks, at logout,
    [--require-device NAME]         or when the registered device is
    [--extend click|passphrase|never]  removed; --max-life caps extensions
    [--cache N|documents|photos|media] [--read-only] [--forensic] [--log=true|false]
    vault mounts [--json]           list mounted vaults and their time left
    vault status [--security] [--json]  mounts, the agent, and with
                                    --security each mount's protections
    vault extend DIR --for DURATION add time to a mount's countdown (asks
                                    for the passphrase if its policy says so)
    vault unmount DIR|--all         unmount; fails while files are open
    [--emergency]                   unless --emergency, which cuts off
                                    access at once
    vault devices list [--json]     USB devices attached now
    vault devices register NAME [PORT]  enrol an attached device for
                                    --require-device (presence only)
    vault devices register NAME --fido  enrol a FIDO2 security key
                                    (signature checked; Linux)
    vault devices remove NAME       forget an enrolled device
    vault doctor [--json] [--bundle FILE]  what this system protects, and
                                    a support bundle to inspect and save
    vault init --format 3 [--chunk 256K|1M|4M] [--compress off|fast|balanced|maximum]
                                    create a VAULT 3 vault (see below)

VAULT 3 (vault info shows a vault's format):
    vault info [--json]             format, vault ID and size (no key needed)
    vault capabilities [--json]     what this vault's format supports
    vault mkdir PATH                create a directory (and its parents)
    vault rm [-r] [-f] [--permanent] NAME
                                    into the recycle bin unless --permanent
                                    (or the bin is off); says which
    vault snapshot create NAME [--label TEXT] | list | show NAME | diff A [B]
    vault snapshot restore NAME [PATH] [-o DIR] | delete NAME
    vault history PATH | show PATH N [-o FILE] | restore PATH N
    vault history copy PATH N NEWPATH | pin PATH N [--label TEXT]
    vault history unpin PATH N | remove PATH N
    vault trash [list] | restore N [PATH] | remove N... | empty [-f]
    vault storage [--json]          space used, by kind, without double counting
    vault gc [--dry-run]            remove this key's unreferenced data
    vault scrub [--metadata] [--rate SIZE] [--budget SIZE] [--resume] [--json]
    vault settings [show] | set KEY VALUE   compress, dedup, padding,
                                    history.keep|days|budget|coalesce,
                                    trash, trash.days, quota.logical|physical|warn
    vault backup create DEST [--identity] [--dry-run] | list DEST
    vault backup verify DEST [GEN] | restore DEST GEN OUT
    vault backup prune DEST --keep N [--dry-run]   (backups: VAULT 2 too)
    vault recover [--scan] [--dry-run] [-o OUT] [--plain]
    vault upgrade --dry-run -o DEST | --to 3 -o DEST | --resume -o DEST
    vault upgrade --status|--verify|--activate|--cancel -o DEST
    vault upgrade --to 2 -o OUT     copy a VAULT 3 vault's files to VAULT 2

Options (any command):
    --key PATH     key file (default $VAULT_KEY, else ~/.vault/key)
    --vault DIR    vault directory (default $VAULT_DIR, else ~/.vault/store)
    --workers N    encryption and I/O threads, 1 to 256 (default: CPUs, at
                   most 8)

Options for add URL and mirror:
    --max-bytes SIZE    largest download (add) or total (mirror); defaults
                        16G and 4G, at most 1T
    --timeout DURATION  deadline for each request; defaults 2h and 5m
    --max-pages N       pages and assets mirror fetches (default 10000)

The passphrase is read from the terminal, or from $VAULT_PASSPHRASE. After
vault unlock, commands use the remembered key instead, unless
$VAULT_PASSPHRASE is set.

Decoy passphrase: genkey offers a second, optional passphrase
($VAULT_DECOY_PASSPHRASE when scripted). It unlocks a separate key, so
every command run with it sees and changes only the decoy files, and the
real files stay invisible. The key file does not reveal whether a decoy
exists, and init fills each vault with unreadable filler, so hidden
files look like filler to anyone holding only the decoy passphrase.";

/// Ends a usage error. The full usage runs to well over a hundred lines,
/// which would push the error itself off the screen.
pub const USAGE_HINT: &str = "run 'vault help' for usage";
const HELP_REQUESTED: &str = "flag: help requested";
/// The commands that implement `--dry-run`.
const DRY_RUN_COMMANDS: &[&str] = &["gc", "backup", "recover", "upgrade"];

const PASSPHRASE_ENV: &str = "VAULT_PASSPHRASE";
const DECOY_ENV: &str = "VAULT_DECOY_PASSPHRASE";
/// Exit status when `mirror` stored some resources but skipped others.
pub const EXIT_PARTIAL: i32 = 3;

/// Prints to standard error, ignoring failure (as Go's Fprintf does).
macro_rules! say {
    ($($t:tt)*) => {{ let _ = writeln!(std::io::stderr(), $($t)*); }};
}

mod v3;

/// Prints to standard output; a closed pipe ends the program quietly, as
/// Go's SIGPIPE on standard output does.
fn out(line: &str) {
    let mut o = std::io::stdout().lock();
    if let Err(e) = o.write_all(line.as_bytes()).and_then(|_| o.flush())
        && e.kind() == std::io::ErrorKind::BrokenPipe
    {
        std::process::exit(128 + 13);
    }
}

#[derive(Default)]
struct Flags {
    key: Option<String>,
    vault: Option<String>,
    output: Option<String>,
    filler: Option<String>,
    yes: bool,
    ttl: Option<i64>,
    idle: bool,
    r: bool,
    f: bool,
    rf: bool,
    fr: bool,
    workers: Option<String>,
    max_bytes: Option<String>,
    timeout: Option<i64>,
    max_pages: Option<String>,
    idle_timeout: Option<i64>,
    max_life: Option<i64>,
    no_expiry: bool,
    lock_on_sleep: Option<bool>,
    emergency: bool,
    all: bool,
    read_only: bool,
    profile: Option<String>,
    idle_source: Option<String>,
    require_device: Option<String>,
    extend: Option<String>,
    cache: Option<String>,
    bundle: Option<String>,
    forensic: bool,
    security: bool,
    json: bool,
    repair: bool,
    names: bool,
    keep_older: bool,
    lock_on_screen_lock: Option<bool>,
    log: Option<bool>,
    fido: bool,
    verify_every: Option<i64>,
    verify_deadline: Option<i64>,
    format: Option<String>,
    to: Option<String>,
    chunk: Option<String>,
    compress: Option<String>,
    label: Option<String>,
    rate: Option<String>,
    budget: Option<String>,
    keep: Option<String>,
    dry_run: bool,
    resume: bool,
    status: bool,
    cancel: bool,
    verify: bool,
    activate: bool,
    permanent: bool,
    plain: bool,
    scan: bool,
    identity: bool,
    metadata: bool,
}

enum FlagKind {
    Str,
    Bool,
    Dur,
}

fn flag_kind(name: &str) -> Option<FlagKind> {
    Some(match name {
        "key" | "vault" | "o" | "filler" | "workers" | "max-bytes" | "max-pages" | "profile" | "idle-source" | "require-device"
        | "extend" | "cache" | "bundle" | "format" | "to" | "chunk" | "compress" | "label" | "rate" | "budget" | "keep" => FlagKind::Str,
        "yes"
        | "idle"
        | "r"
        | "f"
        | "rf"
        | "fr"
        | "no-expiry"
        | "lock-on-sleep"
        | "emergency"
        | "all"
        | "read-only"
        | "forensic"
        | "security"
        | "json"
        | "lock-on-screen-lock"
        | "log"
        | "repair"
        | "names"
        | "keep-older"
        | "fido"
        | "dry-run"
        | "resume"
        | "status"
        | "cancel"
        | "verify"
        | "activate"
        | "permanent"
        | "plain"
        | "scan"
        | "identity"
        | "metadata" => FlagKind::Bool,
        "for" | "ttl" | "timeout" | "idle-timeout" | "max-life" | "verify-every" | "verify-deadline" => FlagKind::Dur,
        _ => return None,
    })
}

fn go_parse_bool(v: &str) -> Option<bool> {
    match v {
        "1" | "t" | "T" | "TRUE" | "true" | "True" => Some(true),
        "0" | "f" | "F" | "FALSE" | "false" | "False" => Some(false),
        _ => None,
    }
}

impl Flags {
    fn set(&mut self, name: &str, value: &str) -> std::result::Result<(), String> {
        match flag_kind(name).expect("known flag") {
            FlagKind::Bool => {
                let b = go_parse_bool(value).ok_or_else(|| format!("invalid boolean value {value:?} for -{name}: parse error"))?;
                match name {
                    "lock-on-sleep" => self.lock_on_sleep = Some(b),
                    "lock-on-screen-lock" => self.lock_on_screen_lock = Some(b),
                    "log" => self.log = Some(b),
                    _ => {}
                }
                if matches!(name, "lock-on-sleep" | "lock-on-screen-lock" | "log") {
                    return Ok(());
                }
                *match name {
                    "no-expiry" => &mut self.no_expiry,
                    "emergency" => &mut self.emergency,
                    "all" => &mut self.all,
                    "read-only" => &mut self.read_only,
                    "forensic" => &mut self.forensic,
                    "security" => &mut self.security,
                    "json" => &mut self.json,
                    "repair" => &mut self.repair,
                    "names" => &mut self.names,
                    "keep-older" => &mut self.keep_older,
                    "fido" => &mut self.fido,
                    "dry-run" => &mut self.dry_run,
                    "resume" => &mut self.resume,
                    "status" => &mut self.status,
                    "cancel" => &mut self.cancel,
                    "verify" => &mut self.verify,
                    "activate" => &mut self.activate,
                    "permanent" => &mut self.permanent,
                    "plain" => &mut self.plain,
                    "scan" => &mut self.scan,
                    "identity" => &mut self.identity,
                    "metadata" => &mut self.metadata,
                    "yes" => &mut self.yes,
                    "idle" => &mut self.idle,
                    "r" => &mut self.r,
                    "f" => &mut self.f,
                    "rf" => &mut self.rf,
                    _ => &mut self.fr,
                } = b;
            }
            FlagKind::Dur => {
                let d = util::parse_duration(value).map_err(|_| format!("invalid value {value:?} for flag -{name}: parse error"))?;
                *match name {
                    "for" | "ttl" => &mut self.ttl,
                    "idle-timeout" => &mut self.idle_timeout,
                    "max-life" => &mut self.max_life,
                    "verify-every" => &mut self.verify_every,
                    "verify-deadline" => &mut self.verify_deadline,
                    _ => &mut self.timeout,
                } = Some(d);
            }
            FlagKind::Str => {
                let v = Some(value.to_string());
                match name {
                    "key" => self.key = v,
                    "vault" => self.vault = v,
                    "o" => self.output = v,
                    "filler" => self.filler = v,
                    "workers" => self.workers = v,
                    "max-bytes" => self.max_bytes = v,
                    "profile" => self.profile = v,
                    "idle-source" => self.idle_source = v,
                    "require-device" => self.require_device = v,
                    "extend" => self.extend = v,
                    "cache" => self.cache = v,
                    "bundle" => self.bundle = v,
                    "format" => self.format = v,
                    "to" => self.to = v,
                    "chunk" => self.chunk = v,
                    "compress" => self.compress = v,
                    "label" => self.label = v,
                    "rate" => self.rate = v,
                    "budget" => self.budget = v,
                    "keep" => self.keep = v,
                    _ => self.max_pages = v,
                }
            }
        }
        Ok(())
    }
}

/// Go's `flag.FlagSet.Parse`: consumes flags from the front of `args`,
/// returning the remaining arguments.
///
/// The flag says whether a `--` ended the flags, so that everything after
/// it is positional.
fn parse_flags(fl: &mut Flags, mut args: &[String]) -> std::result::Result<(Vec<String>, bool), String> {
    loop {
        let Some(s) = args.first() else { return Ok((Vec::new(), false)) };
        let b = s.as_bytes();
        if b.len() < 2 || b[0] != b'-' {
            return Ok((args.to_vec(), false));
        }
        let mut minuses = 1;
        if b[1] == b'-' {
            minuses = 2;
            if b.len() == 2 {
                return Ok((args[1..].to_vec(), true));
            }
        }
        let mut name = &s[minuses..];
        if name.is_empty() || name.starts_with('-') || name.starts_with('=') {
            return Err(format!("bad flag syntax: {s}"));
        }
        args = &args[1..];
        let mut value = None;
        // A leading '=' was refused above, so this never leaves the name
        // empty; searching the whole name keeps to character boundaries.
        if let Some(i) = name.find('=') {
            value = Some(&name[i + 1..]);
            name = &name[..i];
        }
        let Some(kind) = flag_kind(name) else {
            if name == "help" || name == "h" {
                return Err(HELP_REQUESTED.into());
            }
            return Err(format!("flag provided but not defined: -{name}"));
        };
        match (kind, value) {
            (FlagKind::Bool, None) => fl.set(name, "true")?,
            (_, Some(v)) => fl.set(name, v)?,
            (_, None) => {
                let Some(v) = args.first() else {
                    return Err(format!("flag needs an argument: -{name}"));
                };
                fl.set(name, v)?;
                args = &args[1..];
            }
        }
    }
}

/// Flags may come before, between or after positional arguments.
fn parse_interleaved(fl: &mut Flags, args: &[String]) -> std::result::Result<Vec<String>, String> {
    let mut pos = Vec::new();
    let mut rest = args.to_vec();
    loop {
        let (left, terminated) = parse_flags(fl, &rest)?;
        if terminated {
            pos.extend(left);
            return Ok(pos);
        }
        let Some(first) = left.first() else { return Ok(pos) };
        pos.push(first.clone());
        rest = left[1..].to_vec();
    }
}

fn env_bytes(name: &str) -> Option<Vec<u8>> {
    let v = std::env::var_os(name)?;
    #[cfg(unix)]
    {
        Some(std::os::unix::ffi::OsStringExt::into_vec(v))
    }
    #[cfg(not(unix))]
    {
        Some(v.to_string_lossy().into_owned().into_bytes())
    }
}

fn read_passphrase(prompt: &str) -> Result<SecretVec> {
    match env_bytes(PASSPHRASE_ENV) {
        Some(v) if v.is_empty() => Err(Error::new(format!("{PASSPHRASE_ENV} is set but empty"))),
        Some(v) => Ok(SecretVec::from_vec(v)),
        None => term::read_secret(prompt).map_err(|e| {
            Error::new(format!(
                "could not read passphrase (set {PASSPHRASE_ENV} for non-interactive use): {}",
                util::io_reason(&e)
            ))
        }),
    }
}

fn new_passphrase(what: &str) -> Result<SecretVec> {
    if let Some(v) = env_bytes(PASSPHRASE_ENV).filter(|v| !v.is_empty()) {
        return Ok(SecretVec::from_vec(v));
    }
    let p = read_passphrase(&format!("Enter {what}:"))?;
    if p.is_empty() {
        crate::bail!("{what} must not be empty");
    }
    let again = read_passphrase(&format!("Confirm {what}:"))?;
    if !(p == *again.expose()) {
        crate::bail!("{what}s do not match");
    }
    Ok(p)
}

/// An optional second passphrase; empty means none.
fn decoy_passphrase() -> Result<SecretVec> {
    if let Some(v) = env_bytes(DECOY_ENV) {
        return Ok(SecretVec::from_vec(v));
    }
    if std::env::var_os(PASSPHRASE_ENV).is_some() {
        return Ok(SecretVec::from_vec(Vec::new())); // scripted, no decoy
    }
    let read = |p: &str| term::read_secret(p).map_err(|e| Error::new(util::io_reason(&e)));
    let p = read("Enter decoy passphrase (empty for none):")?;
    if p.is_empty() {
        return Ok(p);
    }
    let again = read("Confirm decoy passphrase:")?;
    if !(p == *again.expose()) {
        crate::bail!("decoy passphrases do not match");
    }
    Ok(p)
}

fn home() -> Option<PathBuf> {
    util::home_dir()
}

fn default_path(flag: &Option<String>, env: &str, name: &str) -> Result<PathBuf> {
    if let Some(f) = flag {
        return Ok(PathBuf::from(f));
    }
    if let Some(v) = std::env::var_os(env).filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(v));
    }
    home()
        .map(|h| h.join(".vault").join(name))
        .ok_or_else(|| Error::new(format!("cannot find home directory; set {env}")))
}

/// The key: from a running agent unless a passphrase is in the
/// environment, else from the key file with the passphrase.
fn key_identity(key: &Path) -> Result<crate::crypto::kem::Identity> {
    if std::env::var_os(PASSPHRASE_ENV).is_none()
        && let Ok(id) = agent::identity(key)
    {
        return Ok(id);
    }
    let pass = read_passphrase("Enter passphrase:")?;
    keyfile::unlock(key, pass.expose()).map_err(|e| Error::new(e.to_string()))
}

struct Ctx {
    flags: Flags,
    pool: Option<Arc<Pool>>,
}

impl Ctx {
    fn key(&self) -> Result<PathBuf> {
        default_path(&self.flags.key, "VAULT_KEY", "key")
    }

    fn vault_dir(&self) -> Result<PathBuf> {
        default_path(&self.flags.vault, "VAULT_DIR", "store")
    }

    fn pool(&mut self) -> Result<Arc<Pool>> {
        if self.pool.is_none() {
            let n = match &self.flags.workers {
                None => Pool::default_workers(),
                Some(w) => match w.parse::<usize>() {
                    Ok(n) if (1..=MAX_WORKERS).contains(&n) => n,
                    _ => crate::bail!("--workers needs a number from 1 to {MAX_WORKERS}"),
                },
            };
            self.pool = Some(Arc::new(Pool::new(n)));
        }
        Ok(Arc::clone(self.pool.as_ref().expect("set")))
    }

    /// Unlocks the key, opens the vault, then takes the vault lock:
    /// exclusive for writers, shared for readers.
    fn open(&mut self, exclusive: bool) -> Result<(Store, lock::Lock)> {
        let key = self.key()?;
        let dir = self.vault_dir()?;
        let id = key_identity(&key)?;
        let s = Store::open(&dir, id, self.pool()?)?;
        let l = lock::lock_vault(&dir, exclusive)?;
        Ok((s, l))
    }

    fn net_limits(&self, mirror: bool) -> Result<crate::net::Limits> {
        let mut l = if mirror {
            crate::net::Limits::mirror_defaults()
        } else {
            crate::net::Limits::add_defaults()
        };
        if let Some(b) = &self.flags.max_bytes {
            l.max_bytes = util::parse_size(b, FILE_LIMIT)?;
        }
        if let Some(t) = self.flags.timeout {
            if t <= 0 {
                crate::bail!("--timeout needs a positive duration, such as 30s or 1h");
            }
            l.request = Duration::from_nanos(t as u64);
        }
        if let Some(p) = &self.flags.max_pages {
            l.max_pages = p
                .parse()
                .ok()
                .filter(|&n| n > 0)
                .ok_or_else(|| Error::new("--max-pages needs a positive number"))?;
        }
        Ok(l)
    }
}

fn report(verb: &str) -> impl FnMut(&VaultName, bool) + '_ {
    move |n, replaced| say!("{} {n}", if replaced { "replaced" } else { verb })
}

/// Runs the command line; returns the exit status.
pub fn main() -> i32 {
    let args: Vec<OsString> = std::env::args_os().collect();
    if args.len() < 2 {
        say!("{USAGE}");
        return 2;
    }
    #[cfg(feature = "mount")]
    if args[1] == crate::sentinel::watchdog::CMD && args.len() == 6 {
        return crate::sentinel::watchdog::run(
            &args[2].to_string_lossy(),
            Path::new(&args[3]),
            Path::new(&args[4]),
            args[5] == "log",
        );
    }
    #[cfg(feature = "mount")]
    if args[1] == crate::mount::MOUNT_CMD && args.len() == 6 {
        return crate::mount::run(
            Path::new(&args[2]),
            Path::new(&args[3]),
            Path::new(&args[4]),
            &args[5].to_string_lossy(),
        );
    }
    if args[1] == agent::AGENT_CMD && args.len() == 5 {
        agent::run(Path::new(&args[2]), &args[3].to_string_lossy(), &args[4].to_string_lossy());
        return 0;
    }
    let mut strs = Vec::with_capacity(args.len());
    for a in &args[1..] {
        match a.to_str() {
            Some(s) => strs.push(s.to_string()),
            None => {
                say!("vault: arguments must be valid UTF-8: {}", a.to_string_lossy());
                return 1;
            }
        }
    }
    match run(&strs[0], &strs[1..]) {
        Ok(code) => code,
        Err(e) => {
            say!("vault: {e}");
            1
        }
    }
}

/// `vault-lifeboat`: `vault recover` as a separate program, for when the
/// main one is damaged or too new (docs/LIFEBOAT.md).
pub fn lifeboat_main() -> i32 {
    let mut strs = Vec::new();
    for a in std::env::args_os().skip(1) {
        match a.into_string() {
            Ok(s) => strs.push(s),
            Err(a) => {
                say!("vault-lifeboat: arguments must be valid UTF-8: {}", a.to_string_lossy());
                return 1;
            }
        }
    }
    if strs.iter().any(|a| a == "-h" || a == "--help" || a == "help") {
        say!(
            "Usage: vault-lifeboat [--scan] [--dry-run] [-o OUT] [--plain] [--key PATH] [--vault DIR]\n\nScans a VAULT 3 vault read-only and saves this key's files into a new\nvault (or, with --plain, a directory). See vault recover."
        );
        return 0;
    }
    match run("recover", &strs) {
        Ok(code) => code,
        Err(e) => {
            say!("vault-lifeboat: {e}");
            1
        }
    }
}

fn run(cmd: &str, args: &[String]) -> Result<i32> {
    let mut flags = Flags::default();
    let pos = match parse_interleaved(&mut flags, args) {
        Ok(pos) => pos,
        // Asked for, so it goes to standard output and is not a failure.
        Err(e) if e == HELP_REQUESTED => {
            out(&format!("{USAGE}\n"));
            return Ok(0);
        }
        Err(e) => crate::bail!("{e}\n{USAGE_HINT}"),
    };
    // A flag that a command would silently ignore must not make a
    // destructive command look like a rehearsal.
    if flags.dry_run && !DRY_RUN_COMMANDS.contains(&cmd) {
        crate::bail!("{cmd} has no --dry-run; nothing was done\n{USAGE_HINT}");
    }
    let want = |min: usize, max: usize| -> Result<()> {
        if pos.len() < min || pos.len() > max {
            crate::bail!("wrong number of arguments for {cmd}\n{USAGE_HINT}");
        }
        Ok(())
    };
    let mut ctx = Ctx { flags, pool: None };
    if let Some(code) = v3::dispatch(cmd, &pos, &mut ctx)? {
        return Ok(code);
    }
    match cmd {
        "genkey" => {
            want(0, 0)?;
            let key = ctx.key()?;
            if std::fs::metadata(&key).is_ok() {
                crate::bail!("{} already exists", key.display());
            }
            let pass = new_passphrase("passphrase")?;
            let decoy = decoy_passphrase()?;
            if pass == *decoy.expose() {
                crate::bail!("decoy passphrase must differ from the passphrase");
            }
            keyfile::write(&key, pass.expose(), decoy.expose()).map_err(|e| Error::new(e.to_string()))?;
            // One left from an old key at this path would serve it.
            agent::stop(&key);
            say!("key written to {}", key.display());
        }
        "init" => {
            want(0, 0)?;
            let size = util::parse_size(ctx.flags.filler.as_deref().unwrap_or("0"), FILE_LIMIT)?;
            let dir = ctx.vault_dir()?;
            Store::init(&dir, size, ctx.pool()?)?;
            say!("vault created at {}", dir.display());
        }
        "add" | "migrate" => {
            want(1, 2)?;
            let dest = pos.get(1).map(|d| d.trim_matches('/').to_string()).unwrap_or_default();
            let migrate = cmd == "migrate";
            if crate::net::is_url(&pos[0]) {
                if migrate {
                    crate::bail!("cannot migrate a URL; use add");
                }
                let limits = ctx.net_limits(false)?;
                let (s, _lock) = ctx.open(true)?;
                let mut cat = s.catalogue()?;
                // As for a file, a name already stored is replaced: unless
                // a redirect chose that name, which nobody asked for.
                let yes = ctx.flags.yes;
                let mut replace = |n: &VaultName, redirected: bool| !redirected || yes || confirm_overwrite(&[n.to_string()]);
                crate::net::add_url(&s, &mut cat, &pos[0], &dest, &limits, &mut replace, &mut report("added"))?;
                return Ok(0);
            }
            let (s, _lock) = ctx.open(true)?;
            let mut cat = s.catalogue()?;
            // Never ingest, or delete, the vault, anything inside it, or its key.
            let vault_dir = ctx.vault_dir()?;
            if let (Ok(v), Ok(src)) = (std::fs::canonicalize(&vault_dir), std::fs::canonicalize(&pos[0]))
                && src != v
                && src.starts_with(&v)
            {
                crate::bail!("{} is inside the vault", pos[0]);
            }
            let skip: Vec<FileId> = [vault_dir, ctx.key()?].iter().filter_map(|p| FileId::of(p, true)).collect();
            let yes = ctx.flags.yes;
            add_path(&s, &mut cat, Path::new(&pos[0]), &dest, migrate, &skip, &mut |names| {
                yes || confirm_overwrite(names)
            })?;
        }
        "mirror" => {
            want(1, 2)?;
            if !crate::net::is_url(&pos[0]) {
                crate::bail!("mirror needs an http:// or https:// URL");
            }
            let dest = pos.get(1).map(|d| d.trim_matches('/').to_string()).unwrap_or_default();
            let limits = ctx.net_limits(true)?;
            let (s, _lock) = ctx.open(true)?;
            let mut cat = s.catalogue()?;
            match crate::net::mirror(&s, &mut cat, &pos[0], &dest, &limits, &mut report("added"))? {
                crate::net::MirrorOutcome::Complete { .. } => {}
                crate::net::MirrorOutcome::Partial { stored, skipped } => {
                    say!("vault: mirror incomplete: stored {stored}, skipped {skipped}");
                    return Ok(EXIT_PARTIAL);
                }
            }
        }
        "absorb" => {
            want(0, 1)?;
            let dest = pos.first().map(|d| d.trim_matches('/').to_string()).unwrap_or_default();
            let input = absorb_input()?;
            let (s, _lock) = ctx.open(true)?;
            let mut cat = s.catalogue()?;
            crate::absorb::absorb(&s, &mut cat, input, &dest, &mut report("added"))?;
        }
        "list" | "ls" => {
            want(0, 1)?;
            let prefix = pos.first().map(|d| d.trim_matches('/').to_string()).unwrap_or_default();
            let (s, _lock) = ctx.open(false)?;
            let cat = s.catalogue()?;
            if cmd == "ls" && !ctx.flags.r {
                for line in ls(&cat, &prefix)? {
                    out(&line);
                }
            } else {
                let names: Vec<String> = if prefix.is_empty() {
                    cat.names().map(String::from).collect()
                } else {
                    cat.under(&prefix)
                };
                for n in names {
                    let r = cat.current(&n).expect("listed");
                    out(&format!("{:>10}  {}  {n}\n", human_size(r.size), r.modified.local_minute()));
                }
            }
        }
        "get" => {
            want(1, 1)?;
            let out_path = ctx.flags.output.clone().unwrap_or_else(|| util::base(pos[0].trim_end_matches('/')));
            let (s, _lock) = ctx.open(false)?;
            let cat = s.catalogue()?;
            if !ctx.flags.r {
                let r = cat
                    .current(&pos[0])
                    .ok_or_else(|| Error::new(format!("{}: not in the vault", pos[0])))?;
                let p = PathBuf::from(&out_path);
                let Some(fname) = p.file_name() else {
                    crate::bail!("{out_path} already exists");
                };
                let parent = p.parent().unwrap_or(Path::new(""));
                let dir = pfs::Dir::open(parent).map_err(|e| Error::io("open", parent, &e))?;
                s.extract(r, &dir, fname)?;
                return Ok(0);
            }
            let folder = pos[0].trim_matches('/');
            let names = cat.under(folder);
            if folder.is_empty() || names.is_empty() || cat.contains(folder) {
                crate::bail!("{}: not a folder in the vault", pos[0]);
            }
            let root = PathBuf::from(&out_path);
            pfs::create_private_dir_all(&root).map_err(|e| Error::io("mkdir", &root, &e))?;
            let top = pfs::Dir::open(&root).map_err(|e| Error::io("open", &root, &e))?;
            for n in names {
                let rel = &n[folder.len() + 1..];
                let parts: Vec<&str> = rel.split('/').collect();
                let mut dir = None::<pfs::Dir>;
                for p in &parts[..parts.len() - 1] {
                    let next = dir
                        .as_ref()
                        .unwrap_or(&top)
                        .subdir(p.as_ref())
                        .map_err(|e| Error::new(util::io_reason(&e)))?;
                    dir = Some(next);
                }
                let d = dir.as_ref().unwrap_or(&top);
                s.extract(cat.current(&n).expect("listed"), d, parts[parts.len() - 1].as_ref())?;
                say!("extracted {}", root.join(rel.replace('/', std::path::MAIN_SEPARATOR_STR)).display());
            }
        }
        "mv" | "rename" | "cp" => {
            want(2, 2)?;
            let (s, _lock) = ctx.open(true)?;
            let mut cat = s.catalogue()?;
            let pairs = transfers(&cat, &pos[0], &pos[1], cmd != "cp" || ctx.flags.r)?;
            let verb = if cmd == "cp" { "copied" } else { "moved" };
            s.copy_all(&mut cat, &pairs, cmd != "cp", &mut |from, to| say!("{verb} {from} -> {to}"))?;
        }
        "rm" | "delete" => {
            want(1, 1)?;
            let f = &ctx.flags;
            let (recursive, forced) = (f.r || f.rf || f.fr, f.f || f.rf || f.fr);
            let mut name = pos[0].clone();
            if recursive {
                name = name.trim_matches('/').to_string();
                if name.is_empty() {
                    crate::bail!("refusing to remove the whole vault");
                }
            }
            let (s, _lock) = ctx.open(true)?;
            let mut cat = s.catalogue()?;
            let names = if recursive {
                cat.under(&name)
            } else if cat.contains(&name) {
                vec![name.clone()]
            } else {
                Vec::new()
            };
            if names.is_empty() {
                if forced {
                    return Ok(0);
                }
                crate::bail!("{name}: not in the vault");
            }
            let size: u64 = names.iter().map(|n| cat.current(n).expect("listed").size).sum();
            if recursive
                && !forced
                && !confirm(
                    "these files will be deleted, with no undo:",
                    &names,
                    &format!("delete {} file(s), {}? [y/N]", names.len(), human_size(size)),
                )
            {
                crate::bail!("rm cancelled; nothing changed (-f skips the question)");
            }
            s.remove_all(&mut cat, &names, &mut |n| say!("removed {n}"))?;
            if recursive {
                say!("removed {} file(s), {}", names.len(), human_size(size));
            }
        }
        "verify" => {
            want(0, 0)?;
            return verify(&mut ctx);
        }
        "unlock" => {
            want(0, 0)?;
            let ttl = ctx.flags.ttl.unwrap_or(5 * 60 * 1_000_000_000);
            if ttl <= 0 {
                crate::bail!("--for needs a positive duration, such as 5m or 1h");
            }
            let ttl = Duration::from_nanos(ttl as u64);
            let key = ctx.key()?;
            let pass = read_passphrase("Enter passphrase:")?;
            let id = keyfile::unlock(&key, pass.expose()).map_err(|e| Error::new(e.to_string()))?;
            drop(pass);
            agent::start(&key, &id, ttl, ctx.flags.idle)?;
            id.close();
            if ctx.flags.idle {
                say!(
                    "unlocked until unused for {}; vault lock forgets the key sooner",
                    util::format_duration(ttl)
                );
            } else {
                let until = util::Instant::from_system(std::time::SystemTime::now() + ttl);
                say!("unlocked until {}; vault lock forgets the key sooner", until.local_clock());
            }
        }
        "lock" => {
            want(0, 0)?;
            if agent::stop(&ctx.key()?) {
                say!("locked");
            } else if !ctx.flags.all {
                say!("nothing was unlocked");
            }
            if ctx.flags.all {
                mounts::unmount(None, ctx.flags.emergency)?;
            }
        }
        "status" => {
            want(0, 0)?;
            mounts::status(&ctx)?;
        }
        "doctor" => {
            want(0, 0)?;
            doctor(&ctx)?;
        }
        "devices" => {
            want(1, 3)?;
            devices(&ctx, &pos)?;
        }
        "mount" => {
            want(1, 1)?;
            mounts::mount(&ctx, Path::new(&pos[0]))?;
        }
        "mounts" => {
            want(0, 0)?;
            if ctx.flags.json {
                out(&format!("{}\n", mounts::json(false)?));
            } else {
                for l in mounts::list()? {
                    out(&format!("{l}\n"));
                }
            }
        }
        "extend" => {
            want(1, 1)?;
            let by = match ctx.flags.ttl {
                Some(t) if t >= 1_000_000_000 => t / 1_000_000_000,
                _ => crate::bail!("extend needs --for DURATION of at least 1s, such as 30m"),
            };
            mounts::extend(&ctx, Path::new(&pos[0]), by as u64)?;
        }
        "unmount" | "umount" => {
            if ctx.flags.all {
                want(0, 0)?;
            } else {
                want(1, 1)?;
            }
            mounts::unmount(pos.first().map(Path::new), ctx.flags.emergency)?;
        }
        "help" | "-h" | "--help" => out(&format!("{USAGE}\n")),
        _ => crate::bail!("unknown command {cmd:?}\n{USAGE_HINT}"),
    }
    Ok(0)
}

/// `mount` and its companions; without the feature each says it is
/// unsupported.
#[cfg(feature = "mount")]
mod mounts {
    use super::*;
    use crate::mount;

    fn positive(ns: Option<i64>, flag: &str) -> Result<Option<Duration>> {
        match ns {
            None => Ok(None),
            Some(n) if n >= 1_000_000_000 => Ok(Some(Duration::from_nanos(n as u64))),
            Some(_) => crate::bail!("--{flag} needs a duration of at least 1s, such as 15m or 1h"),
        }
    }

    pub fn mount(ctx: &Ctx, mnt: &Path) -> Result<()> {
        use crate::sentinel::{Options, Profile, Want, parse_extend, parse_idle};
        let f = &ctx.flags;
        let profile = match &f.profile {
            None => Profile::Standard,
            Some(p) => Profile::parse(p).ok_or_else(|| Error::new(format!("unknown profile {p:?}: standard, hardened or maximum")))?,
        };
        let mut o = Options::profile(profile);
        if f.no_expiry && f.ttl.is_some() {
            crate::bail!("--for and --no-expiry cannot be used together");
        }
        if f.no_expiry {
            o.policy.ttl = None;
        }
        if let Some(t) = positive(f.ttl, "for")? {
            o.policy.ttl = Some(t);
        }
        if let Some(t) = positive(f.idle_timeout, "idle-timeout")? {
            o.policy.idle = Some(t);
        }
        if let Some(t) = positive(f.max_life, "max-life")? {
            o.policy.max_life = Some(t);
        }
        if let Some(b) = f.lock_on_sleep {
            o.policy.lock_on_sleep = b;
        }
        if let Some(b) = f.lock_on_screen_lock {
            o.screen_lock = if b { Want::Required } else { Want::Off };
            o.policy.lock_on_screen_lock = b;
        }
        if let Some(s) = &f.idle_source {
            o.policy.idle_source =
                parse_idle(s).ok_or_else(|| Error::new(format!("unknown idle source {s:?}: filesystem, system or desktop")))?;
        }
        if let Some(s) = &f.extend {
            o.policy.extend =
                parse_extend(s).ok_or_else(|| Error::new(format!("unknown extension rule {s:?}: click, passphrase or never")))?;
        }
        if let Some(c) = &f.cache {
            o.cache = crate::sentinel::parse_cache(c)
                .ok_or_else(|| Error::new("--cache needs documents, photos, media or a number of objects from 0 to 64"))?;
        }
        if let Some(b) = f.log {
            o.log = b;
        }
        o.writable = !f.read_only && !f.forensic;
        o.forensic = f.forensic;
        if let Some(t) = positive(f.verify_every, "verify-every")? {
            o.verify_every = t;
        }
        if let Some(t) = positive(f.verify_deadline, "verify-deadline")? {
            o.verify_deadline = t;
        }
        if let Some(d) = &f.require_device {
            use crate::sentinel::usb;
            let list = usb::load(&usb::registry_path()?)?;
            o.device = Some(usb::resolve(&list, d).ok_or_else(|| {
                Error::new(format!(
                    "no registered device {d:?}; see vault devices list and vault devices register"
                ))
            })?);
        }
        o.check().map_err(Error::new)?;
        let (key, dir) = (ctx.key()?, ctx.vault_dir()?);
        mount::check_mountpoint(mnt, &dir, &key)?;
        let id = key_identity(&key)?;
        if o.device.as_deref().is_some_and(|d| d.starts_with("fido:")) {
            say!("touch the security key when it flashes");
        }
        let hidden = mount::start(&dir, mnt, &id, &o)?;
        id.close();
        let how = if o.forensic {
            "forensic (read-only)"
        } else if o.writable {
            "writable"
        } else {
            "read-only"
        };
        match o.policy.ttl.or(o.policy.max_life) {
            Some(d) => say!("mounted {how} at {}; locks in {}", mnt.display(), util::format_duration(d)),
            None => say!("mounted {how} at {}; no countdown", mnt.display()),
        }
        if hidden > 0 {
            say!("warning: {hidden} files are not shown because a folder has the same name; vault get still reaches them");
        }
        // Say what was asked for but could not be had.
        if let Some(s) = mount::list()?
            .into_iter()
            .find(|s| s.mountpoint == std::fs::canonicalize(mnt).unwrap_or(mnt.to_path_buf()))
        {
            for (name, st) in &s.protections {
                if matches!(st, crate::sentinel::Status::Unsupported | crate::sentinel::Status::Failed) {
                    say!("note: {name}: {}", st.name());
                }
            }
        }
        Ok(())
    }

    pub fn list() -> Result<Vec<String>> {
        Ok(mount::list()?
            .into_iter()
            .map(|s| {
                let how = if s.forensic {
                    "forensic"
                } else if s.writable {
                    "writable"
                } else {
                    "read-only"
                };
                match s.left {
                    Some(n) => format!(
                        "{}\t{how}\t{} left",
                        s.mountpoint.display(),
                        util::format_duration(Duration::from_secs(n))
                    ),
                    None => format!("{}\t{how}\tno countdown", s.mountpoint.display()),
                }
            })
            .collect())
    }

    pub fn json(security: bool) -> Result<serde_json::Value> {
        Ok(serde_json::Value::Array(
            mount::list()?
                .into_iter()
                .map(|s| {
                    let mut v = serde_json::json!({
                        "mountpoint": s.mountpoint,
                        "seconds_left": s.left,
                        "idle_timeout": s.idle,
                        "writable": s.writable,
                        "forensic": s.forensic,
                        "profile": s.profile,
                        "phase": s.phase,
                        "extend": s.extend,
                        "lock_on_sleep": s.lock_on_sleep,
                    });
                    if security {
                        v["protections"] = s
                            .protections
                            .iter()
                            .map(|(k, p)| (k.clone(), serde_json::Value::from(p.name())))
                            .collect();
                    }
                    v
                })
                .collect(),
        ))
    }

    pub fn status(ctx: &Ctx) -> Result<()> {
        let f = &ctx.flags;
        let unlocked = ctx.key().ok().is_some_and(|k| agent::running(&k));
        if f.json {
            let mut v = serde_json::json!({ "agent_unlocked": unlocked, "mounts": json(f.security)? });
            if f.security {
                v["system"] = crate::doctor::json(&crate::doctor::run());
            }
            out(&format!("{v}\n"));
            return Ok(());
        }
        out(&format!("agent: {}\n", if unlocked { "unlocked" } else { "locked" }));
        let all = mount::list()?;
        if all.is_empty() {
            out("mounts: none\n");
        }
        for s in all {
            let left = s.left.map_or("no countdown".to_string(), |n| {
                format!("{} left", util::format_duration(Duration::from_secs(n)))
            });
            let how = if s.forensic {
                "forensic"
            } else if s.writable {
                "writable"
            } else {
                "read-only"
            };
            out(&format!(
                "{}\t{how}\t{}\t{left}\t{} profile\n",
                s.mountpoint.display(),
                s.phase,
                s.profile
            ));
            if f.security {
                for (k, p) in &s.protections {
                    out(&format!("    {k:<22} {}\n", p.name()));
                }
            }
        }
        if f.security {
            out("system:\n");
            for l in crate::doctor::text(&crate::doctor::run()).lines() {
                out(&format!("    {l}\n"));
            }
        }
        Ok(())
    }

    pub fn extend(ctx: &Ctx, mnt: &Path, secs: u64) -> Result<()> {
        let canon = std::fs::canonicalize(mnt).unwrap_or(mnt.to_path_buf());
        let rule = mount::list()?.into_iter().find(|s| s.mountpoint == canon).map(|s| s.extend);
        let left = if rule.as_deref() == Some("passphrase") {
            // Always the passphrase itself: an unlocked agent is not proof.
            let pass = read_passphrase("Enter passphrase to extend:")?;
            let id = keyfile::unlock(&ctx.key()?, pass.expose()).map_err(|_| Error::new("re-authentication failed"))?;
            drop(pass);
            let r = mount::extend(mnt, secs, Some(id.seed()));
            id.close();
            r?
        } else {
            mount::extend(mnt, secs, None)?
        };
        say!("{} locks in {}", mnt.display(), util::format_duration(Duration::from_secs(left)));
        Ok(())
    }

    fn answer(r: String) -> Result<String> {
        match r.strip_prefix("ok") {
            Some(rest) => Ok(rest.trim().to_string()),
            None => Err(Error::new(r.strip_prefix("error ").unwrap_or(&r).to_string())),
        }
    }

    pub fn unmount(mnt: Option<&Path>, emergency: bool) -> Result<()> {
        let req = if emergency { "emergency" } else { "lock" };
        if let Some(m) = mnt {
            answer(mount::control(m, req)?)?;
            say!("unmounted {}", m.display());
            return Ok(());
        }
        // Every live worker, including one that cannot describe itself.
        let mut ok = true;
        for (name, r) in mount::lock_all(emergency)? {
            match r {
                Ok(()) => say!("unmounted {name}"),
                Err(e) => {
                    say!("vault: {name}: {e}");
                    ok = false;
                }
            }
        }
        if ok {
            Ok(())
        } else {
            Err(Error::new("not every vault was unmounted"))
        }
    }
}

#[cfg(not(feature = "mount"))]
mod mounts {
    use super::*;
    const UNSUPPORTED: &str = "this build has no mount support (the mount feature); see docs/PLATFORM_SUPPORT.md";
    pub fn mount(_: &Ctx, _: &Path) -> Result<()> {
        Err(Error::new(UNSUPPORTED))
    }
    pub fn list() -> Result<Vec<String>> {
        Err(Error::new(UNSUPPORTED))
    }
    pub fn extend(_: &Ctx, _: &Path, _: u64) -> Result<()> {
        Err(Error::new(UNSUPPORTED))
    }
    pub fn json(_: bool) -> Result<serde_json::Value> {
        Err(Error::new(UNSUPPORTED))
    }
    pub fn status(ctx: &Ctx) -> Result<()> {
        let unlocked = ctx.key().ok().is_some_and(|k| agent::running(&k));
        out(&format!(
            "agent: {}\nmounts: unsupported on this platform\n",
            if unlocked { "unlocked" } else { "locked" }
        ));
        if ctx.flags.security {
            out(&crate::doctor::text(&crate::doctor::run()));
        }
        Ok(())
    }
    pub fn unmount(_: Option<&Path>, _: bool) -> Result<()> {
        Err(Error::new(UNSUPPORTED))
    }
}

/// `vault doctor`: the security diagnostics, and an optional support
/// bundle shown in full before it is written.
fn doctor(ctx: &Ctx) -> Result<()> {
    let checks = crate::doctor::run();
    let Some(file) = &ctx.flags.bundle else {
        if ctx.flags.json {
            out(&format!("{}\n", crate::doctor::json(&checks)));
        } else {
            out(&crate::doctor::text(&checks));
        }
        return Ok(());
    };
    // Versions, platform, checks and the activity log: no paths, names,
    // keys or vault contents.
    let bundle = serde_json::json!({
        "vault_version": env!("CARGO_PKG_VERSION"),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "kernel": std::fs::read_to_string("/proc/sys/kernel/osrelease").ok().map(|s| s.trim().to_string()),
        "checks": crate::doctor::json(&checks),
        "activity": crate::activity::tail(200),
    });
    let text = serde_json::to_string_pretty(&bundle).expect("serialisable");
    out(&format!("{text}\n"));
    if !ctx.flags.yes {
        if !stdin_is_terminal() {
            crate::bail!("review the bundle above, then run again with --yes to save it");
        }
        if !crate::platform::term::confirm(&format!("Save this to {file}?"))? {
            say!("not saved");
            return Ok(());
        }
    }
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    let p = Path::new(file);
    o.open(p)
        .and_then(|mut f| f.write_all(text.as_bytes()))
        .map_err(|e| Error::io("write", p, &e))?;
    say!("saved {file}; nothing was sent anywhere");
    Ok(())
}

/// `vault devices list|register|remove`: presence-only USB tethering.
fn devices(ctx: &Ctx, pos: &[String]) -> Result<()> {
    #[cfg(any(target_os = "linux", feature = "mount"))]
    {
        use crate::sentinel::usb;
        if !usb::supported() {
            crate::bail!("attached devices cannot be listed on this system; see docs/HARDWARE_TETHERING.md");
        }
        let reg = usb::registry_path()?;
        let mut list = usb::load(&reg)?;
        match pos.iter().map(String::as_str).collect::<Vec<_>>()[..] {
            ["list"] => {
                let attached = usb::list();
                if ctx.flags.json {
                    let v: Vec<_> = attached
                        .iter()
                        .map(|d| {
                            serde_json::json!({
                                "port": d.port, "name": d.name(), "manufacturer": d.manufacturer, "model": d.model,
                                "vendor_id": format!("{:04x}", d.vendor), "product_id": format!("{:04x}", d.product),
                                "id": d.id(), "authorized": d.authorized, "capabilities": d.capabilities,
                                "registered_as": list.iter().find(|e| Some(&e.id) == d.id().as_ref()).map(|e| &e.name),
                            })
                        })
                        .collect();
                    out(&format!("{}\n", serde_json::Value::Array(v)));
                    return Ok(());
                }
                for d in &attached {
                    let reg = list
                        .iter()
                        .find(|e| Some(&e.id) == d.id().as_ref())
                        .map_or(String::new(), |e| format!("  [registered as {}]", e.name));
                    let caps = if d.capabilities.is_empty() {
                        "-".to_string()
                    } else {
                        d.capabilities.join(",")
                    };
                    let id = d.id().unwrap_or_else(|| "(no serial number: cannot be registered)".into());
                    out(&format!("{:<8} {:<34} {:<10} {id}{reg}\n", d.port, d.name(), caps));
                }
                for e in &list {
                    if !attached.iter().any(|d| d.id().as_ref() == Some(&e.id)) {
                        out(&format!(
                            "{:<8} {:<34} {:<10} {}  [registered as {}, not attached]\n",
                            "-", e.description, "-", e.id, e.name
                        ));
                    }
                }
            }
            ["register", name] if ctx.flags.fido => {
                if list.iter().any(|e| e.name == name) {
                    crate::bail!("a device is already registered as {name:?}");
                }
                #[cfg(all(target_os = "linux", feature = "mount"))]
                {
                    use crate::sentinel::fido;
                    if !ctx.flags.yes {
                        say!("register the attached FIDO2 security key as {name:?}? this makes a new credential on it (one touch)");
                        if !stdin_is_terminal() || !crate::platform::term::confirm("Register it?")? {
                            crate::bail!("not registered (use --yes to skip this question)");
                        }
                    }
                    let (cred, description) = fido::enrol(&|| say!("touch the security key when it flashes"))?;
                    list.push(usb::Enrolled {
                        name: name.to_string(),
                        id: cred.encode(),
                        description,
                    });
                    usb::save(&reg, &list)?;
                    say!("registered {name} (authenticated: each check is a signature over a fresh challenge)");
                }
                #[cfg(not(all(target_os = "linux", feature = "mount")))]
                crate::bail!("security keys can be registered on Linux only; see docs/HARDWARE_TETHERING.md");
            }
            ["register", name] | ["register", name, _] => {
                let attached = usb::list();
                let candidates: Vec<_> = match pos.get(2) {
                    Some(p) => attached
                        .iter()
                        .filter(|d| &d.port == p || d.id().as_deref() == Some(p.as_str()))
                        .collect(),
                    None => attached.iter().filter(|d| d.id().is_some()).collect(),
                };
                let d = match candidates[..] {
                    [d] => d,
                    [] => crate::bail!("no matching attached device with a serial number; see vault devices list"),
                    _ => crate::bail!("several devices are attached; name one by its port from vault devices list"),
                };
                let id = d
                    .id()
                    .ok_or("this device has no serial number, so it cannot be told apart from another of its kind")?;
                if list.iter().any(|e| e.name == name) {
                    crate::bail!("a device is already registered as {name:?}");
                }
                if !ctx.flags.yes {
                    say!("register {} ({id}) as {name:?}?", d.name());
                    say!("presence only: anyone can make a device that reports the same identifiers");
                    if !stdin_is_terminal() || !crate::platform::term::confirm("Register it?")? {
                        crate::bail!("not registered (use --yes to skip this question)");
                    }
                }
                list.push(usb::Enrolled {
                    name: name.to_string(),
                    id,
                    description: d.name(),
                });
                usb::save(&reg, &list)?;
                say!("registered {name}");
            }
            ["remove", name] => {
                let n = list.len();
                list.retain(|e| e.name != name);
                if list.len() == n {
                    crate::bail!("no device is registered as {name:?}");
                }
                usb::save(&reg, &list)?;
                say!("removed {name}");
            }
            _ => crate::bail!("usage: vault devices list | register NAME [PORT] | register NAME --fido | remove NAME"),
        }
        Ok(())
    }
    #[cfg(not(any(target_os = "linux", feature = "mount")))]
    {
        let _ = (ctx, pos);
        crate::bail!("device tethering needs a build with the mount feature; see docs/HARDWARE_TETHERING.md")
    }
}

/// Standard input for `absorb`, once the archive has started arriving:
/// waiting before asking for the passphrase means a program feeding the
/// pipe (gpg, ssh) has finished with the terminal and cannot bury the
/// prompt.
fn absorb_input() -> Result<std::io::BufReader<std::io::StdinLock<'static>>> {
    if stdin_is_terminal() {
        crate::bail!("absorb reads a tar archive from standard input; pipe one in");
    }
    let mut input = std::io::BufReader::with_capacity(1 << 16, std::io::stdin().lock());
    if std::io::BufRead::fill_buf(&mut input).map_or(true, |b| b.is_empty()) {
        crate::bail!("nothing to absorb on standard input");
    }
    Ok(input)
}

fn stdin_is_terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdin().is_terminal()
}

/// Works out, like mv(1) and cp(1), what `src` and `dst` mean: each file
/// to copy or move, with its new name. `src` is a file, or with
/// `recursive` a folder; `dst` ending in / or naming an existing folder
/// means into it. No new name may already exist.
pub fn transfers(cat: &Catalogue, src: &str, dst: &str, recursive: bool) -> Result<Vec<(String, VaultName)>> {
    let mut into = dst.is_empty() || dst.ends_with('/');
    let (src, dst) = (src.trim_matches('/'), dst.trim_matches('/'));
    if src.is_empty() {
        crate::bail!("name a file or folder to copy or move");
    }
    if dst.is_empty() || (!cat.contains(dst) && !cat.under(dst).is_empty()) {
        into = true;
    }
    let dst = if into {
        util::join(&[dst, &util::base(src)])
    } else {
        dst.to_string()
    };
    let raw: Vec<(String, String)> = if cat.contains(src) {
        vec![(src.to_string(), dst)]
    } else {
        let names = cat.under(src);
        if names.is_empty() {
            crate::bail!("{src}: not in the vault");
        }
        if !recursive {
            crate::bail!("{src} is a folder; use -r");
        }
        if dst == src || dst.starts_with(&format!("{src}/")) {
            crate::bail!("cannot put {src} inside itself");
        }
        names
            .into_iter()
            .map(|n| (n.clone(), format!("{dst}{}", &n[src.len()..])))
            .collect()
    };
    let mut pairs = Vec::with_capacity(raw.len());
    for (from, to) in raw {
        let Some(name) = VaultName::new(&to) else {
            crate::bail!("invalid vault path {to:?}")
        };
        if cat.contains(&to) {
            crate::bail!("{to} already exists");
        }
        pairs.push((from, name));
    }
    Ok(pairs)
}

/// One level of the vault, like ls(1): the files directly in `folder`
/// and each sub-folder once, with a trailing slash, the total size and
/// the newest date beneath it. Folders first. A file's own name lists it.
pub fn ls(cat: &Catalogue, folder: &str) -> Result<Vec<String>> {
    let mut entries: std::collections::BTreeMap<String, (u64, Option<util::Instant>)> = Default::default();
    for (name, r) in cat.iter() {
        let rel = if folder.is_empty() {
            name.to_string()
        } else if name == folder {
            util::base(name)
        } else if let Some(rest) = name.strip_prefix(folder).and_then(|r| r.strip_prefix('/')) {
            rest.to_string()
        } else {
            continue;
        };
        let rel = match rel.find('/') {
            Some(i) => rel[..i + 1].to_string(),
            None => rel,
        };
        let e = entries.entry(rel).or_default();
        e.0 += r.size;
        if e.1.is_none_or(|m| r.modified > m) {
            e.1 = Some(r.modified);
        }
    }
    if entries.is_empty() && !folder.is_empty() {
        crate::bail!("{folder}: not in the vault");
    }
    let mut names: Vec<_> = entries.into_iter().collect();
    names.sort_by(|a, b| b.0.ends_with('/').cmp(&a.0.ends_with('/')).then(a.0.cmp(&b.0)));
    Ok(names
        .into_iter()
        .map(|(n, (size, m))| {
            format!(
                "{:>10}  {}  {n}\n",
                human_size(size),
                m.unwrap_or(util::Instant { secs: 0, nanos: 0 }).local_minute()
            )
        })
        .collect())
}

fn confirm_overwrite(names: &[String]) -> bool {
    confirm(
        "these files are already in the vault and would be overwritten:",
        names,
        &format!("overwrite {} file(s)? [y/N]", names.len()),
    )
}

/// `vault verify`: reports on standard output, as text or JSON; with
/// --repair, previews the repairs and applies them only once confirmed.
fn verify(ctx: &mut Ctx) -> Result<i32> {
    let f = &ctx.flags;
    let opt = crate::verify::Options {
        names: f.names,
        keep_older: f.keep_older,
    };
    let (repair, forced, json) = (f.repair, f.f, f.json);
    if forced && !repair {
        crate::bail!("-f only applies with --repair");
    }
    let (s, _lock) = ctx.open(repair)?;
    let (mut rep, mut cat) = crate::verify::verify(&s, &opt)?;
    let plan = rep.plan_lines();
    if repair {
        if plan.is_empty() {
            say!("nothing to repair");
        } else if forced
            || confirm(
                "these repairs will be made:",
                &plan,
                &format!("apply {} repair(s)? [y/N]", plan.len()),
            )
        {
            crate::verify::repair(&s, &mut cat, &mut rep)?;
        } else {
            say!("repair cancelled; nothing changed (-f skips the question)");
        }
    } else if !plan.is_empty() {
        say!("vault verify --repair would finish {} interrupted replace(s)", plan.len());
    }
    if json {
        out(&format!(
            "{}\n",
            serde_json::to_string_pretty(&rep).map_err(|e| Error::new(e.to_string()))?
        ));
    } else {
        for l in rep.text() {
            out(&format!("{l}\n"));
        }
    }
    Ok(if rep.failed() { 1 } else { 0 })
}

/// Shows `intro` and the first 20 names, then asks on the terminal. No
/// terminal means no.
fn confirm(intro: &str, names: &[String], question: &str) -> bool {
    say!("{intro}");
    for (i, n) in names.iter().enumerate() {
        if i == 20 {
            say!("    … and {} more", names.len() - i);
            break;
        }
        say!("    {n}");
    }
    match term::confirm(question) {
        Ok(b) => b,
        Err(e) => {
            say!("cannot ask for confirmation: {}", util::io_reason(&e));
            false
        }
    }
}

/// Identifies a file for Go's `os.SameFile`.
#[derive(PartialEq, Eq)]
struct FileId(u64, u64, PathBuf);

impl FileId {
    fn of(p: &Path, follow: bool) -> Option<FileId> {
        let m = if follow {
            std::fs::metadata(p)
        } else {
            std::fs::symlink_metadata(p)
        }
        .ok()?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let _ = &m;
            Some(FileId(m.dev(), m.ino(), PathBuf::new()))
        }
        #[cfg(not(unix))]
        {
            let _ = m;
            Some(FileId(0, 0, std::fs::canonicalize(p).ok()?))
        }
    }
}

fn utf8_rel(p: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for c in p.components() {
        let s = c
            .as_os_str()
            .to_str()
            .ok_or_else(|| Error::new(format!("invalid vault path {:?}", p.to_string_lossy())))?;
        parts.push(s.to_string());
    }
    Ok(parts.join("/"))
}

/// Adds a file, or every regular file under a directory, beneath `dest`,
/// keeping the structure. A directory named "." or ".." adds its contents
/// directly. With `migrate`, nothing is stored unless `overwrite` approves
/// the names it would replace, each original is deleted once stored and
/// checked unchanged, then emptied directories go.
fn add_path(
    s: &Store,
    cat: &mut Catalogue,
    src: &Path,
    dest: &str,
    migrate: bool,
    skip: &[FileId],
    overwrite: &mut dyn FnMut(&[String]) -> bool,
) -> Result<()> {
    let info = std::fs::metadata(src).map_err(|e| Error::io("stat", src, &e))?;
    let skipped = |p: &Path, follow: bool| FileId::of(p, follow).is_some_and(|id| skip.contains(&id));
    if skipped(src, true) {
        crate::bail!("{} is the vault or its key", src.display());
    }
    let mut items: Vec<(PathBuf, String)> = Vec::new();
    let mut dirs = Vec::new();
    if !info.is_dir() {
        let base = src.file_name().map(|b| utf8_rel(Path::new(b))).transpose()?.unwrap_or_default();
        items.push((src.to_path_buf(), util::join(&[dest, &base])));
    } else {
        let base = match src.components().next_back() {
            Some(std::path::Component::Normal(b)) => utf8_rel(Path::new(b))?,
            _ => String::new(),
        };
        walk(src, src, &mut |p, rel, ft| {
            if skipped(p, false) {
                say!("skipping {}: the vault or its key", p.display());
                return Ok(false);
            }
            if ft.is_dir() {
                dirs.push(p.to_path_buf());
                return Ok(true);
            }
            if !ft.is_file() {
                say!("skipping {}: not a regular file", p.display());
                return Ok(false);
            }
            items.push((p.to_path_buf(), util::join(&[dest, &base, &utf8_rel(rel)?])));
            Ok(false)
        })?;
    }
    if migrate {
        let existing: Vec<String> = items.iter().filter(|(_, n)| cat.contains(n)).map(|(_, n)| n.clone()).collect();
        if !existing.is_empty() && !overwrite(&existing) {
            crate::bail!("migrate cancelled; nothing changed");
        }
    }
    for (p, n) in &items {
        let name = VaultName::new(n).ok_or_else(|| Error::new(format!("invalid vault path {n:?}")))?;
        let (added, stamp) = s.add_file(cat, p, &name)?;
        let mut verb = if added.replaced { "replaced" } else { "added" };
        if migrate {
            remove_source(p, stamp)?;
            verb = "migrated";
        }
        say!("{verb} {n}");
    }
    if migrate {
        // Children come after their parents in walk order, so go backwards.
        // Directories still holding skipped files stay.
        for d in dirs.iter().rev() {
            let _ = std::fs::remove_dir(d);
        }
    }
    Ok(())
}

/// Deletes a migrated original, but only if it is still the very file
/// that was stored (same inode, size and modification time).
fn remove_source(p: &Path, stamp: SourceStamp) -> Result<()> {
    match std::fs::metadata(p) {
        Ok(m) if SourceStamp::of(&m) == stamp => std::fs::remove_file(p).map_err(|e| Error::io("remove", p, &e)),
        _ => crate::bail!("{} changed after it was stored; not deleting it", p.display()),
    }
}

/// Go's `filepath.WalkDir`: lexical order, the root first, symlinks not
/// followed. `visit` returns whether to descend into a directory.
fn walk(root: &Path, p: &Path, visit: &mut dyn FnMut(&Path, &Path, &std::fs::FileType) -> Result<bool>) -> Result<()> {
    let ft = std::fs::symlink_metadata(p).map_err(|e| Error::io("lstat", p, &e))?.file_type();
    let rel = p.strip_prefix(root).unwrap_or(Path::new(""));
    if !visit(p, rel, &ft)? || !ft.is_dir() {
        return Ok(());
    }
    let mut entries: Vec<_> = std::fs::read_dir(p)
        .map_err(|e| Error::io("open", p, &e))?
        .map(|e| e.map(|e| e.file_name()))
        .collect::<std::io::Result<_>>()
        .map_err(|e| Error::io("readdir", p, &e))?;
    entries.sort();
    for e in entries {
        walk(root, &p.join(e), visit)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| x.to_string()).collect()
    }

    #[test]
    fn go_flag_syntax() {
        let mut f = Flags::default();
        let pos = parse_interleaved(&mut f, &s(&["a", "-o", "out", "--yes", "b", "-for=1h", "-r=false"])).unwrap();
        assert_eq!(pos, ["a", "b"]);
        assert_eq!(f.output.as_deref(), Some("out"));
        assert!(f.yes && !f.r);
        assert_eq!(f.ttl, Some(3_600_000_000_000));
        let mut f = Flags::default();
        assert_eq!(parse_interleaved(&mut f, &s(&["--", "-x", "y"])).unwrap(), ["-x", "y"]);
        // Everything after "--" is positional, not just the next argument.
        assert_eq!(
            parse_interleaved(&mut f, &s(&["a", "--", "-x", "-f", "--"])).unwrap(),
            ["a", "-x", "-f", "--"]
        );
        assert!(!f.f);
        // A flag is cut at its first '=', on a character boundary.
        let mut f = Flags::default();
        assert_eq!(parse_interleaved(&mut f, &s(&["-o=a=b"])).unwrap(), Vec::<String>::new());
        assert_eq!(f.output.as_deref(), Some("a=b"));
        assert_eq!(parse_interleaved(&mut f, &s(&["-", "y"])).unwrap(), ["-", "y"]);
        for (args, err) in [
            (vec!["-x"], "flag provided but not defined: -x"),
            (vec!["-o"], "flag needs an argument: -o"),
            (vec!["---o"], "bad flag syntax: ---o"),
            (vec!["-=x"], "bad flag syntax: -=x"),
            (vec!["-for", "soon"], "invalid value \"soon\" for flag -for: parse error"),
            (vec!["-yes=maybe"], "invalid boolean value \"maybe\" for -yes: parse error"),
            (vec!["-h"], "flag: help requested"),
            (vec!["-é"], "flag provided but not defined: -é"),
            (vec!["-é=1"], "flag provided but not defined: -é"),
        ] {
            assert_eq!(parse_interleaved(&mut Flags::default(), &s(&args)).err().as_deref(), Some(err));
        }
    }
}
