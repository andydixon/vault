// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault mount`: the vault as a FUSE filesystem, guarded by a [`Session`]
//! and the monitors of `crate::sentinel`.
//!
//! Backends: on Linux the kernel protocol through `fuser` (default) or
//! libfuse 3 (`VAULT_MOUNT_BACKEND=libfuse3`); elsewhere the FUSE 3
//! high-level API loaded at run time (`platform::fuse3`): libfuse 3 on
//! FreeBSD, macFUSE or FUSE-T on macOS, WinFsp on Windows. Only Linux has
//! been tested; the others are written to their documentation and are
//! unverified.
//!
//! `vault mount DIR` asks for the passphrase, then starts a copy of this
//! binary as a hidden `__mount` worker, exactly as `unlock` starts the
//! agent: passphrase variables removed from its environment, nothing secret
//! in argv (only the [`Options`], which hold none), the 34-byte suite ID and
//! seed over a pipe. The worker, in its own session (no controlling
//! terminal; detached from the console on Windows):
//!
//! 1. takes the vault lock without waiting (exclusive when writable, shared
//!    when read-only, read-only and never created when forensic), and gives
//!    up if another command holds it;
//! 2. hardens itself (`harden_process`) and reads the seed into a locked
//!    page; any failure ends it before the key arrives;
//! 3. starts the session clock, derives the re-authentication key, opens
//!    the store and locks the key's memory (failure ends it);
//! 4. sets up the plaintext arena, reads the catalogue, starts the monitors
//!    the policy asks for (refusing if a required one cannot start);
//! 5. listens on its control endpoint (`mount-<hash>` in the agent's
//!    private directory, or a named pipe on Windows), mounts, starts its
//!    watchdog, says "ok" and serves until the session ends.
//!
//! Every request is admitted by the session, and a reply is admitted again
//! before plaintext is handed to the kernel. Files are opened with direct
//! I/O, so reads always reach the worker: no page cache can keep serving an
//! open file after the session ends.
//!
//! Control protocol (docs/IPC.md): one request line, one reply line, at
//! most [`LINE`] bytes, peer checked, deadlines both ways, every request
//! prefixed with the protocol version `v1`. No key material is ever sent;
//! re-authentication is a challenge and an HMAC over it.

use crate::error::{Error, Result};
use crate::platform::ipc;
use crate::sentinel::{Options, Status as Prot};
use crate::session::{Phase, Reason, Session};
use crate::store::Store;
use crate::vfs::{E, R, Vfs};
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

#[cfg(target_os = "linux")]
mod fuser;
#[cfg(target_os = "macos")]
mod macos;
mod pathfs;

pub const MOUNT_CMD: &str = "__mount";
pub const PROTOCOL: &str = "v1";
/// Longest request line, in bytes.
pub const LINE: usize = 512;
/// Longest reply line a client reads. A `status` reply carries the mount
/// point, which alone may be a whole path with every byte escaped.
pub const REPLY: usize = 16 << 10;
const TIMEOUT: Duration = Duration::from_secs(2);
/// A normal unmount that takes longer than this becomes an emergency one.
const GRACE: Duration = Duration::from_secs(20);
const SECRETS: [&str; 2] = ["VAULT_PASSPHRASE", "VAULT_DECOY_PASSPHRASE"];
const REAUTH_INFO: &[u8] = b"vault mount re-authentication v1";

fn mount_hash(mnt: &Path) -> Result<String> {
    use sha2::Digest;
    let abs = crate::agent::go_abs(mnt).map_err(|e| Error::io("abs", mnt, &e))?;
    let sum = sha2::Sha256::digest(abs.as_os_str().as_encoded_bytes());
    Ok(crate::store::hex(&sum[..8]))
}

/// The control endpoint for the mount at `mnt` (taken lexically, so asking
/// about a mount never touches the mounted filesystem).
#[cfg(unix)]
pub fn socket_path(mnt: &Path) -> Result<PathBuf> {
    Ok(crate::agent::runtime_dir()?.join(format!("mount-{}", mount_hash(mnt)?)))
}

/// Windows: `\\.\pipe\vault-<user>-mount-<hash>`, the user being a hash of
/// this user's SID.
#[cfg(windows)]
pub fn socket_path(mnt: &Path) -> Result<PathBuf> {
    Ok(PathBuf::from(format!(r"\\.\pipe\{}{}", pipe_prefix()?, mount_hash(mnt)?)))
}

#[cfg(windows)]
fn pipe_prefix() -> Result<String> {
    use sha2::Digest;
    let sid = ipc::user_sid().map_err(|e| Error::new(format!("cannot find this user's SID: {e}")))?;
    Ok(format!(
        "vault-{}-mount-",
        crate::store::hex(&sha2::Sha256::digest(sid.as_bytes())[..8])
    ))
}

/// Refuses a mount point that is not an empty directory of this user, or
/// that overlaps the vault or holds the key file.
#[cfg(unix)]
pub fn check_mountpoint(mnt: &Path, vault: &Path, key: &Path) -> Result<()> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(mnt).map_err(|e| Error::io("stat", mnt, &e))?;
    if !m.is_dir() || m.uid() != rustix::process::getuid().as_raw() {
        crate::bail!("{} is not a directory of yours", mnt.display());
    }
    if std::fs::read_dir(mnt).map_err(|e| Error::io("open", mnt, &e))?.next().is_some() {
        crate::bail!("{} is not empty", mnt.display());
    }
    let canon = |p: &Path| std::fs::canonicalize(p).map_err(|e| Error::io("resolve", p, &e));
    let (m, v, k) = (canon(mnt)?, canon(vault)?, canon(key)?);
    if m.starts_with(&v) || v.starts_with(&m) || k.starts_with(&m) {
        crate::bail!("{} overlaps the vault or its key file", mnt.display());
    }
    Ok(())
}

/// Windows: WinFsp makes the mount point itself, so it is a free drive
/// letter (`V:`) or a folder that does not exist yet in one that does.
#[cfg(windows)]
pub fn check_mountpoint(mnt: &Path, vault: &Path, key: &Path) -> Result<()> {
    let s = mnt.to_string_lossy();
    let b = s.as_bytes();
    if b.len() == 2 && b[1] == b':' && b[0].is_ascii_alphabetic() {
        if Path::new(&format!("{s}\\")).exists() {
            crate::bail!("drive {s} is already in use");
        }
        return Ok(());
    }
    if mnt.exists() {
        crate::bail!(
            "{} already exists; give a folder that does not exist yet, or a free drive letter such as V:",
            mnt.display()
        );
    }
    let (Some(parent), Some(name)) = (mnt.parent(), mnt.file_name()) else {
        crate::bail!("{} cannot be a mount point", mnt.display());
    };
    let canon = |p: &Path| std::fs::canonicalize(p).map_err(|e| Error::io("resolve", p, &e));
    let (m, v, k) = (canon(parent)?.join(name), canon(vault)?, canon(key)?);
    if m.starts_with(&v) || v.starts_with(&m) || k.starts_with(&m) {
        crate::bail!("{} overlaps the vault or its key file", mnt.display());
    }
    Ok(())
}

/// The key that proves knowledge of the identity for re-authenticated
/// extensions: HKDF-SHA256 of the identity seed. Each identity (real or
/// decoy) derives its own; neither reveals which it is.
pub fn reauth_key(seed: &[u8]) -> crate::secret::SecretArray<32> {
    let mut k = crate::secret::SecretArray::<32>::zero();
    hkdf::Hkdf::<sha2::Sha256>::new(None, seed)
        .expand(REAUTH_INFO, k.expose_mut())
        .expect("32 bytes is a valid length");
    k
}

/// The proof for extending by `secs` after challenge `nonce` (hex).
pub fn reauth_proof(key: &[u8; 32], nonce: &str, secs: u64) -> String {
    use hmac::{KeyInit, Mac};
    let mut m = <hmac::Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    m.update(b"extend\0");
    m.update(nonce.as_bytes());
    m.update(b"\0");
    m.update(&secs.to_be_bytes());
    crate::store::hex(&m.finalize().into_bytes())
}

/// Starts a worker serving `vault` at `mnt`; returns how many files are
/// hidden by a folder of the same name.
pub fn start(vault: &Path, mnt: &Path, id: &crate::crypto::kem::Identity, o: &Options) -> Result<usize> {
    o.check().map_err(Error::new)?;
    let sock = socket_path(mnt)?;
    if ping(&sock) {
        crate::bail!("{} is already mounted", mnt.display());
    }
    let exe = std::env::current_exe().map_err(|e| Error::new(format!("cannot find this executable: {}", crate::util::io_reason(&e))))?;
    let abs = |p: &Path| crate::agent::go_abs(p).map_err(|e| Error::io("abs", p, &e));
    let mut c = std::process::Command::new(exe);
    c.arg(MOUNT_CMD).arg(abs(vault)?).arg(abs(mnt)?).arg(&sock).arg(o.encode());
    for v in SECRETS {
        c.env_remove(v);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP: closing the console
        // that started it does not end the mount.
        c.creation_flags(0x0000_0008 | 0x0000_0200);
    }
    let mut child = c
        .current_dir(std::env::temp_dir())
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map_err(|e| Error::new(format!("cannot start the mount: {}", crate::util::io_reason(&e))))?;
    let mut secret = crate::secret::SecretArray::<{ 2 + crate::crypto::kem::SEED_SIZE }>::zero();
    secret.expose_mut()[..2].copy_from_slice(&id.suite_id().to_be_bytes());
    secret.expose_mut()[2..].copy_from_slice(id.seed());
    let mut stdin = child.stdin.take().expect("piped");
    // The worker may refuse before reading (vault busy): its message wins.
    let _ = stdin.write_all(secret.expose());
    drop(secret);
    drop(stdin);
    // Loading a large catalogue takes as long as it takes; the worker
    // writes one line on every outcome, or dies.
    let mut msg = String::new();
    let _ = std::io::BufReader::new(child.stdout.take().expect("piped").take(4096)).read_line(&mut msg);
    match msg.trim().strip_prefix("ok ").and_then(|n| n.trim().parse().ok()) {
        Some(n) => Ok(n),
        None => {
            let _ = child.kill();
            let _ = child.wait();
            let why = msg.trim();
            Err(Error::new(if why.is_empty() { "the mount did not start" } else { why }))
        }
    }
}

/// Sends one control request (without the version) to the mount at `mnt`;
/// returns its reply.
pub fn control(mnt: &Path, req: &str) -> Result<String> {
    control_socket(&socket_path(mnt)?, req).map_err(|e| {
        if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) {
            Error::new(format!("the mount at {} did not answer in time", mnt.display()))
        } else {
            Error::new(format!("{} is not mounted", mnt.display()))
        }
    })
}

fn control_socket(sock: &Path, req: &str) -> std::io::Result<String> {
    // A graceful lock includes the worker's full save and unmount budget.
    let deadline = if req == "lock" {
        GRACE + Duration::from_secs(5)
    } else {
        Duration::from_secs(10)
    };
    ipc::request(sock, &format!("{PROTOCOL} {req}"), deadline, REPLY)
}

/// Whether a worker answers on `sock` within a few seconds.
pub fn ping(sock: &Path) -> bool {
    ipc::request(sock, &format!("{PROTOCOL} ping"), Duration::from_secs(3), REPLY).is_ok_and(|r| r == "ok pong")
}

/// Extends the mount at `mnt` by `secs`, proving the key when `key` is
/// given (its seed); returns the seconds now left.
pub fn extend(mnt: &Path, secs: u64, seed: Option<&[u8]>) -> Result<u64> {
    let answer = |r: String| match r.strip_prefix("ok") {
        Some(rest) => Ok(rest.trim().to_string()),
        None => Err(Error::new(r.strip_prefix("error ").unwrap_or(&r).to_string())),
    };
    let req = match seed {
        None => format!("extend {secs}"),
        Some(seed) => {
            let nonce = answer(control(mnt, "challenge")?)?;
            let k = reauth_key(seed);
            format!("extend {secs} {}", reauth_proof(k.expose(), &nonce, secs))
        }
    };
    Ok(answer(control(mnt, &req)?)?.parse().unwrap_or(0))
}

/// Escapes a path for a tab-separated line: `\\`, `\t`, `\n`.
pub fn esc(s: &str) -> String {
    s.replace('\\', "\\\\").replace('\t', "\\t").replace('\n', "\\n")
}

pub fn unesc(s: &str) -> String {
    let mut out = String::new();
    let mut it = s.chars();
    while let Some(c) = it.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match it.next() {
            Some('t') => out.push('\t'),
            Some('n') => out.push('\n'),
            Some(o) => out.push(o),
            None => {}
        }
    }
    out
}

/// One mount as `status` reports it.
#[derive(Clone, Debug, PartialEq)]
pub struct Status {
    pub mountpoint: PathBuf,
    /// Seconds left, or `None` without a countdown.
    pub left: Option<u64>,
    pub idle: Option<u64>,
    pub lock_on_sleep: bool,
    pub writable: bool,
    pub forensic: bool,
    pub profile: String,
    /// `mounted`, `locking`, or `revoked:<reason>`.
    pub phase: String,
    /// `click`, `passphrase` or `never`.
    pub extend: String,
    /// Each protection and its status, in a fixed order.
    pub protections: Vec<(String, Prot)>,
}

impl Status {
    /// Parses the payload of a `status` reply (after `ok `).
    pub fn parse(s: &str) -> Option<Status> {
        let mut map = std::collections::BTreeMap::new();
        for f in s.split('\t') {
            let (k, v) = f.split_once('=')?;
            map.insert(k, v);
        }
        let n = |v: &str| if v == "-" { Some(None) } else { v.parse().ok().map(Some) };
        let flag = |k: &str| map.get(k).map(|v| *v == "1");
        let mut protections = Vec::new();
        for (k, v) in &map {
            if let Some(p) = k.strip_prefix("p.") {
                protections.push((p.to_string(), Prot::parse(v)?));
            }
        }
        Some(Status {
            mountpoint: PathBuf::from(unesc(map.get("mnt")?)),
            left: n(map.get("left")?)?,
            idle: n(map.get("idle")?)?,
            lock_on_sleep: flag("sleep")?,
            writable: flag("rw")?,
            forensic: flag("forensic")?,
            profile: map.get("profile")?.to_string(),
            phase: map.get("phase")?.to_string(),
            extend: map.get("extend")?.to_string(),
            protections,
        })
    }

    pub fn protection(&self, name: &str) -> Option<Prot> {
        self.protections.iter().find(|(n, _)| n == name).map(|p| p.1)
    }
}

/// Locks every mount of this user (`emergency` for at once), asking each
/// control endpoint itself rather than only the mounts `list` could
/// describe: a worker that is alive but does not answer, or answers with
/// something unreadable, is reported as a failure instead of being passed
/// over. One entry per live worker: its mount point (or its endpoint, if
/// it would not say) and the outcome.
pub fn lock_all(emergency: bool) -> Result<Vec<(String, Result<()>)>> {
    Ok(lock_endpoints(endpoints()?, emergency))
}

fn lock_endpoints(mut socks: Vec<PathBuf>, emergency: bool) -> Vec<(String, Result<()>)> {
    use std::io::ErrorKind::{ConnectionRefused, NotFound};
    socks.sort();
    let mut out = Vec::new();
    for sock in socks {
        // Only for the name, so briefly: the lock itself must not wait.
        let status = ipc::request(&sock, &format!("{PROTOCOL} status"), TIMEOUT, REPLY);
        if matches!(&status, Err(e) if matches!(e.kind(), ConnectionRefused | NotFound)) {
            // Nobody is listening: a socket left by a worker that is gone.
            continue;
        }
        let name = status.ok().and_then(|r| r.strip_prefix("ok ").and_then(Status::parse)).map_or_else(
            || format!("the mount worker at {}", sock.display()),
            |s| s.mountpoint.display().to_string(),
        );
        let result = match control_socket(&sock, if emergency { "emergency" } else { "lock" }) {
            Ok(r) if r == "ok" || r.starts_with("ok ") => Ok(()),
            Ok(r) if r.is_empty() => {
                // Closed without a reply: fine only if the worker has ended.
                match ipc::request(&sock, &format!("{PROTOCOL} ping"), TIMEOUT, REPLY) {
                    Err(e) if matches!(e.kind(), ConnectionRefused | NotFound) => Ok(()),
                    _ => Err(Error::new("the mount worker did not answer")),
                }
            }
            Ok(r) => Err(Error::new(r.strip_prefix("error ").unwrap_or(&r).to_string())),
            Err(e) if matches!(e.kind(), ConnectionRefused | NotFound) => Ok(()),
            Err(e) if matches!(e.kind(), std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock) => {
                Err(Error::new("the mount worker did not answer in time"))
            }
            Err(e) => Err(Error::new(format!("cannot reach the mount worker: {}", crate::util::io_reason(&e)))),
        };
        out.push((name, result));
    }
    out
}

/// Every live mount of this user, sorted by mount point.
pub fn list() -> Result<Vec<Status>> {
    let mut out = Vec::new();
    for sock in endpoints()? {
        if let Ok(r) = control_socket(&sock, "status")
            && let Some(s) = r.strip_prefix("ok ").and_then(Status::parse)
        {
            out.push(s);
        }
    }
    out.sort_by(|a, b| a.mountpoint.cmp(&b.mountpoint));
    Ok(out)
}

#[cfg(unix)]
fn endpoints() -> Result<Vec<PathBuf>> {
    let dir = crate::agent::runtime_dir()?;
    let entries = std::fs::read_dir(&dir).map_err(|e| Error::io("open", &dir, &e))?;
    Ok(entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with("mount-"))
        .map(|e| e.path())
        .collect())
}

#[cfg(windows)]
fn endpoints() -> Result<Vec<PathBuf>> {
    let prefix = pipe_prefix()?;
    let dir = Path::new(r"\\.\pipe\");
    let entries = std::fs::read_dir(dir).map_err(|e| Error::io("open", dir, &e))?;
    Ok(entries
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().starts_with(&prefix))
        .map(|e| dir.join(e.file_name()))
        .collect())
}

/// Unmounts `mnt` (forcibly or lazily with `lazy`); false if it is busy or
/// the system refuses. Linux: `fusermount3 -u` (or `fusermount`).
#[cfg(target_os = "linux")]
fn unmount(mnt: &Path, lazy: bool) -> bool {
    ["fusermount3", "fusermount"].iter().any(|bin| {
        let mut c = std::process::Command::new(bin);
        c.arg("-u").arg("-q");
        if lazy {
            c.arg("-z");
        }
        c.arg("--").arg(mnt);
        quiet(c)
    })
}

#[cfg(target_os = "macos")]
fn unmount(mnt: &Path, lazy: bool) -> bool {
    macos::unmount(mnt, lazy).is_ok()
}

/// The BSDs use `umount` (`-f` to force).
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
fn unmount(mnt: &Path, lazy: bool) -> bool {
    let mut c = std::process::Command::new("umount");
    if lazy {
        c.arg("-f");
    }
    c.arg(mnt);
    quiet(c)
}

/// Windows: WinFsp has no outside unmount; in the worker, stopping the
/// loop removes the mount, and a dead worker's mount goes with it.
#[cfg(windows)]
fn unmount(_: &Path, _: bool) -> bool {
    crate::platform::fuse3::exit()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn quiet(mut c: std::process::Command) -> bool {
    // System helpers have no use for the passphrase variables.
    for v in SECRETS {
        c.env_remove(v);
    }
    c.stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

/// Lazily detaches the mount at `mnt` (for the watchdog).
pub fn detach(mnt: &Path) -> bool {
    unmount(mnt, true)
}

/// Whether a vault FUSE filesystem is mounted at exactly `mnt`. The mount
/// table names the resolved path, so `mnt` is resolved the same way first.
#[cfg(target_os = "linux")]
pub fn is_vault_mount(mnt: &Path) -> bool {
    let Ok(info) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    mountinfo_has_vault(&info, &resolved(mnt))
}

/// Whether `info` (the text of `mountinfo`) lists a vault FUSE filesystem
/// mounted at exactly `mnt`, which must be a resolved path.
#[cfg(any(target_os = "linux", test))]
fn mountinfo_has_vault(info: &str, mnt: &Path) -> bool {
    let want = mnt.to_string_lossy();
    info.lines().any(|l| {
        let f: Vec<&str> = l.split(' ').collect();
        let sep = f.iter().position(|x| *x == "-");
        f.get(4).is_some_and(|m| unesc_octal(m) == want) && sep.and_then(|i| f.get(i + 1)).is_some_and(|t| *t == "fuse.vault")
    })
}

/// `mnt` with its symbolic links resolved, as the mount table names it. A
/// dead FUSE mount cannot be examined ("transport endpoint is not
/// connected"), so when the whole path does not resolve only its parent
/// is; failing that too, the path as given.
#[cfg(any(target_os = "linux", all(test, unix)))]
fn resolved(mnt: &Path) -> PathBuf {
    std::fs::canonicalize(mnt)
        .ok()
        .or_else(|| Some(std::fs::canonicalize(mnt.parent()?).ok()?.join(mnt.file_name()?)))
        .unwrap_or_else(|| mnt.to_path_buf())
}

#[cfg(target_os = "macos")]
pub fn is_vault_mount(mnt: &Path) -> bool {
    macos::is_vault_mount(mnt)
}

/// The BSDs use `statfs` to identify the mount and its source.
#[cfg(all(unix, not(any(target_os = "linux", target_os = "macos"))))]
pub fn is_vault_mount(mnt: &Path) -> bool {
    let Ok(s) = rustix::fs::statfs(mnt) else { return false };
    let text = |a: &[std::ffi::c_char]| {
        String::from_utf8_lossy(&a.iter().take_while(|&&c| c != 0).map(|&c| c as u8).collect::<Vec<u8>>()).into_owned()
    };
    text(&s.f_mntonname) == mnt.to_string_lossy() && text(&s.f_mntfromname).contains("vault")
}

/// Windows: a mount never outlives its worker.
#[cfg(windows)]
pub fn is_vault_mount(_: &Path) -> bool {
    false
}

#[cfg(any(target_os = "linux", test))]
/// Undoes mountinfo's octal escapes (`\040` for a space and so on).
fn unesc_octal(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c)) {
            out.push(((b[i + 1] - b'0') << 6) | ((b[i + 2] - b'0') << 3) | (b[i + 3] - b'0'));
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// What both adapters share: the filesystem behind the session.
struct Core {
    vfs: Arc<Mutex<Vfs>>,
    /// Signalled whenever a decryption outside the lock finishes.
    ready: Arc<std::sync::Condvar>,
    /// Objects to decrypt ahead of a sequential reader.
    ahead: std::sync::mpsc::SyncSender<crate::vfs::Fetch>,
    session: Arc<Session>,
    vault: PathBuf,
    uid: u32,
    gid: u32,
}

/// Why a request was not served.
enum Refused {
    /// The session has ended (or never admitted it).
    Revoked,
    Vfs(E),
}

impl Core {
    /// Runs `f` on the filesystem if the session admits the request.
    fn with<T>(&self, f: impl FnOnce(&mut Vfs) -> R<T>) -> std::result::Result<T, Refused> {
        self.session.admit().map_err(|_| Refused::Revoked)?;
        let mut v = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        let r = f(&mut v).map_err(Refused::Vfs)?;
        // Checked again: nothing is returned after the session ends.
        self.session.admit().map_err(|_| Refused::Revoked)?;
        Ok(r)
    }

    fn live(&self) -> impl Fn() -> bool + '_ {
        || self.session.check().is_none()
    }

    /// Reads from the file `ino` names, decrypting objects outside the
    /// lock (`Vfs::plan`): another request waits for an object already
    /// being decrypted rather than decrypting it again, and requests for
    /// other data are not held up meanwhile.
    fn read(&self, ino: impl Fn(&Vfs) -> R<u64>, offset: u64, size: u32) -> std::result::Result<zeroize::Zeroizing<Vec<u8>>, Refused> {
        use crate::vfs::Plan;
        let lock = || self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        let mut v = lock();
        loop {
            self.session.admit().map_err(|_| Refused::Revoked)?;
            let n = ino(&v).map_err(Refused::Vfs)?;
            match v.plan(n, offset, size).map_err(Refused::Vfs)? {
                Plan::Ready(data, ahead) => {
                    if let Some(f) = ahead
                        && let Err(e) = self.ahead.try_send(f)
                    {
                        // The read-ahead thread is busy: not this time.
                        let (std::sync::mpsc::TrySendError::Full(f) | std::sync::mpsc::TrySendError::Disconnected(f)) = e;
                        v.finish(f, false);
                    }
                    drop(v);
                    self.session.admit().map_err(|_| Refused::Revoked)?;
                    return Ok(data);
                }
                Plan::Wait => {
                    // Woken by the decryption it waits for; the timeout
                    // only bounds the time between session checks.
                    v = self
                        .ready
                        .wait_timeout(v, Duration::from_millis(100))
                        .unwrap_or_else(|e| e.into_inner())
                        .0;
                }
                Plan::Fetch(mut f) => {
                    let store = v.store();
                    drop(v);
                    let ok = f.run(&store).is_ok();
                    v = lock();
                    v.finish(f, ok);
                    self.ready.notify_all();
                    if !ok {
                        return Err(Refused::Vfs(E::Io));
                    }
                }
            }
        }
    }

    /// Not admitted: a handle must close even after the session ends, but
    /// nothing commits then (`live` says no).
    fn release(&self, fh: u64) -> std::result::Result<(), Refused> {
        let live = self.live();
        let r = self.vfs.lock().unwrap_or_else(|e| e.into_inner()).release(fh, &live);
        r.map_err(Refused::Vfs)
    }

    /// Unmounted normally: commit what is left, if the session still
    /// allows it. Whatever still failed (a full disk) can never be named
    /// by a record once this process ends: remove its own objects.
    fn destroy(&self) {
        let live = self.live();
        let mut v = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        let _ = v.commit_all(&live);
        v.discard_all();
    }

    /// Capacity is that of the storage holding the vault, in 4 KiB blocks.
    fn space(&self) -> std::result::Result<crate::platform::fuse3::Space, Refused> {
        let files = self.with(|v| Ok(v.file_count()))?;
        let (total, free, avail, ffree) = crate::platform::fs::space(&self.vault).unwrap_or_default();
        Ok(crate::platform::fuse3::Space {
            blocks: total / 4096,
            bfree: free / 4096,
            bavail: avail / 4096,
            files,
            ffree,
        })
    }
}

#[cfg(target_os = "macos")]
enum LockOutcome {
    Refused(FsThread, std::io::Error),
    Finished(std::thread::Result<std::io::Result<()>>),
}

#[cfg(target_os = "macos")]
struct PendingLock {
    conn: ipc::Conn,
    result: std::sync::mpsc::Receiver<LockOutcome>,
    deadline: std::time::Instant,
}

/// The worker. Its standard output gets one line, "ok N" or why not.
pub fn run(vault: &Path, mnt: &Path, sock: &Path, policy: &str) -> i32 {
    let report = |msg: &str| {
        let mut out = std::io::stdout();
        let _ = out.write_all(format!("{msg}\n").as_bytes());
        let _ = out.flush();
        ipc::close_stdout();
    };
    match serve(vault, mnt, sock, policy, &report) {
        Ok(()) => 0,
        Err(e) => {
            report(&e.to_string());
            1
        }
    }
}

/// Which FUSE implementation serves the mount.
fn use_libfuse() -> bool {
    !cfg!(target_os = "linux") || std::env::var_os("VAULT_MOUNT_BACKEND").is_some_and(|v| v == "libfuse3")
}

/// Mount options for the FUSE 3 library, per platform.
fn library_options(writable: bool) -> String {
    let rw = if writable { "rw" } else { "ro" };
    // Timeouts, hard_remove and direct I/O are set in `init` (fuse3.rs).
    if cfg!(windows) {
        // WinFsp: this user owns everything; no access for others.
        "uid=-1,gid=-1,umask=077,volname=Vault,FileSystemName=Vault".into()
    } else if cfg!(target_vendor = "apple") {
        // No ._ files or extended attributes written by Finder.
        format!("fsname=vault,volname=Vault,{rw},nosuid,nodev,noexec,noappledouble,noapplexattr,default_permissions")
    } else {
        format!("fsname=vault,subtype=vault,{rw},nosuid,nodev,noexec,noatime,default_permissions")
    }
}

/// The filesystem thread: `Ok` once it has been unmounted and has saved.
type FsThread = std::thread::JoinHandle<std::io::Result<()>>;

/// Whether the filesystem thread, now ended, finished its work: it neither
/// panicked nor failed. Otherwise what was pending may not have been
/// saved, and a lock must not be reported as clean.
fn saved(joined: &std::thread::Result<std::io::Result<()>>) -> bool {
    matches!(joined, Ok(Ok(())))
}

/// Mounts `core` at `mnt`; the returned thread ends when it is unmounted
/// (after saving, through `Core::destroy`).
fn mount_core(core: Core, mnt: &Path, writable: bool) -> std::io::Result<FsThread> {
    if use_libfuse() {
        let m = crate::platform::fuse3::mount(mnt, &library_options(writable), Box::new(pathfs::PathFs(core)))?;
        return std::thread::Builder::new().name("fuse".into()).spawn(move || {
            m.run();
            Ok(())
        });
    }
    #[cfg(target_os = "linux")]
    {
        let mut config = ::fuser::Config::default();
        config.mount_options = vec![
            ::fuser::MountOption::FSName("vault".into()),
            ::fuser::MountOption::Subtype("vault".into()),
            if writable {
                ::fuser::MountOption::RW
            } else {
                ::fuser::MountOption::RO
            },
            ::fuser::MountOption::NoSuid,
            ::fuser::MountOption::NoDev,
            ::fuser::MountOption::NoExec,
            ::fuser::MountOption::NoAtime,
            ::fuser::MountOption::DefaultPermissions,
        ];
        // Several requests in progress at once: each still takes the
        // filesystem lock, but a read decrypting releases it meanwhile.
        config.n_threads = Some(4);
        config.clone_fd = true;
        let bg = ::fuser::Session::new(fuser::Fs(core), mnt, &config).and_then(::fuser::Session::spawn)?;
        // An error here is a session thread that panicked or failed.
        std::thread::Builder::new().name("fuse".into()).spawn(move || bg.join())
    }
    #[cfg(not(target_os = "linux"))]
    unreachable!("the library backend is the only one here")
}

/// What reaches the control loop.
enum Msg {
    /// A monitor revoked the session.
    Wake,
    Request(String, ipc::Conn),
}

fn serve(vault: &Path, mnt: &Path, sock: &Path, opts: &str, report: &dyn Fn(&str)) -> Result<()> {
    use crate::platform::memory::{DEBUG_BLOCKED, DUMPS_BLOCKED, LockedBuf, harden_process};
    #[cfg(target_os = "linux")]
    use crate::sentinel::logind as desktop;
    #[cfg(not(target_os = "linux"))]
    use crate::sentinel::screen as desktop;
    use crate::sentinel::watchdog;
    let o = Options::decode(opts).ok_or("bad mount options")?;
    o.check().map_err(Error::new)?;
    // Out of the caller's session, so closing its terminal does not end us.
    #[cfg(unix)]
    let _ = rustix::process::setsid();
    if crate::v3::detect(vault).is_err() {
        crate::bail!("{} is not a vault; run vault init", vault.display());
    }
    // Before the key: a busy vault is refused, never waited for. Writable
    // mounts hold it exclusively, so no other vault command runs meanwhile;
    // a forensic mount neither creates nor writes the lock file.
    let lock_path = vault.join(crate::platform::lock::LOCK_NAME);
    let busy = "the vault is being changed by another vault command; try again when it finishes";
    let vault_lock = if o.forensic {
        crate::platform::lock::acquire_read_only(&lock_path).map_err(|_| Error::new(busy))?
    } else {
        Some(
            crate::platform::lock::acquire(&lock_path, o.writable, &mut || {
                report(busy);
                std::process::exit(1);
            })
            .map_err(|e| Error::io("lock", &lock_path, &e))?,
        )
    };
    // Before the key, too: a filesystem that cannot publish would fail
    // every change after showing it, and lose it at the lock.
    if o.writable {
        let objects = vault.join("objects");
        let probe = if objects.is_dir() { objects.as_path() } else { vault };
        if !crate::platform::fs::can_publish(probe).map_err(|e| Error::io("write", probe, &e))? {
            crate::bail!(
                "{}; mount with --read-only, or move the vault to another filesystem",
                crate::platform::fs::NO_PUBLISH
            );
        }
    }
    harden_process()?;
    let mut secret = LockedBuf::new(2 + crate::crypto::kem::SEED_SIZE)?;
    ipc::read_stdin_exact(secret.as_mut_slice()).map_err(|_| Error::new("no key received"))?;
    // The countdown runs from here, including the time spent mounting.
    let session = Arc::new(Session::new(o.policy, Box::new(crate::session::SystemClock)));
    let (id, reauth) = {
        let s = secret.as_slice();
        let id = crate::crypto::kem::Identity::from_suite_seed(u16::from_be_bytes([s[0], s[1]]), &s[2..]).map_err(Error::new)?;
        (id, reauth_key(&s[2..]))
    };
    secret.clear();
    drop(secret);
    let key_mem = |e: std::io::Error| {
        Error::new(format!(
            "cannot lock the key in memory ({e}); raise the locked-memory limit (ulimit -l, currently {})",
            limit_text()
        ))
    };
    crate::platform::memory::lock_region(reauth.expose()).map_err(key_mem)?;
    let vfs = match crate::v3::detect(vault)? {
        crate::v3::Format::V3 { id: vid } => {
            let mut v = crate::v3::Vault::open(vault, vid, &id, None)?;
            v.keys().lock_memory().map_err(key_mem)?;
            v.read_only = !o.writable;
            drop(id);
            Vfs::new_v3(v, o.writable)
        }
        crate::v3::Format::V2 => {
            let store = Store::open(
                vault,
                id,
                Arc::new(crate::pipeline::Pool::new(crate::pipeline::Pool::default_workers())),
            )?;
            store.lock_key_memory().map_err(key_mem)?;
            if o.forensic {
                store.set_no_atime();
            }
            let cat = store.catalogue()?;
            Vfs::new(store, cat, o.cache, o.dirty, o.writable)
        }
    }
    .map_err(|e| Error::new(format!("cannot set up plaintext memory: {e}")))?;
    let mem = vfs.memory();
    if o.locked_buffers && !mem.locked {
        crate::bail!(
            "the {} profile needs its plaintext buffers locked in memory, which the locked-memory limit ({}) does not allow; raise it (ulimit -l) or choose another profile",
            o.profile.name(),
            limit_text()
        );
    }
    let hidden = vfs.hidden;
    let gate = vfs.gate();
    let vfs = Arc::new(Mutex::new(vfs));
    // Drops decrypted data without waiting for a request in progress.
    let clear = |v: &Mutex<Vfs>| {
        if let Ok(mut v) = v.try_lock() {
            v.clear();
        }
    };

    // Monitors revoke and wake the loop below; requests arrive the same way.
    let (tx, rx) = std::sync::mpsc::channel::<Msg>();
    let revoke: Arc<dyn Fn(Reason) + Send + Sync> = {
        let session = Arc::clone(&session);
        let tx = tx.clone();
        Arc::new(move |r| {
            session.revoke(r);
            // VAULT 3: no commit is published from now on, without waiting.
            if let Some(g) = &gate {
                g.revoke();
            }
            let _ = tx.send(Msg::Wake);
        })
    };
    let os = desktop::start(&o, Arc::clone(&session), Arc::clone(&revoke))?;
    let device = match &o.device {
        Some(dev) if dev.starts_with("fido:") => {
            #[cfg(target_os = "linux")]
            {
                use crate::sentinel::fido;
                let cred = fido::Credential::decode(dev).ok_or("the registered security key is malformed")?;
                // Every challenge is bound to this vault and mount point.
                let binding = format!("{}\0{}", vault.display(), mnt.display());
                let tether = fido::Tether::start(cred, binding.as_bytes(), o.verify_deadline)
                    .map_err(|e| Error::new(format!("the required security key: {e}")))?;
                let revoke = Arc::clone(&revoke);
                tether.watch(o.verify_every, Box::new(move || revoke(Reason::DeviceRemoved)))?;
                Prot::Active
            }
            #[cfg(not(target_os = "linux"))]
            crate::bail!("security-key tethering is available on Linux only")
        }
        Some(dev) => {
            use crate::sentinel::usb;
            let revoke = Arc::clone(&revoke);
            // Removal, or a monitor that can no longer see the device.
            usb::watch(dev.clone(), Box::new(move |why| revoke(why))).map_err(|e| Error::new(format!("the required device: {e}")))?;
            Prot::Active
        }
        None => Prot::DisabledByUser,
    };

    if ping(sock) {
        crate::bail!("{} is already mounted", mnt.display());
    }
    let listener = ipc::Listener::bind(sock).map_err(|e| Error::io("listen", sock, &e))?;
    #[cfg(unix)]
    let (uid, gid) = (rustix::process::getuid().as_raw(), rustix::process::getgid().as_raw());
    #[cfg(windows)]
    let (uid, gid) = (0, 0);
    let ready = Arc::new(std::sync::Condvar::new());
    let (ahead, jobs) = std::sync::mpsc::sync_channel::<crate::vfs::Fetch>(1);
    // VAULT 3 reads under the lock and plans no fetches: no thread.
    let v2_store = {
        let v = vfs.lock().unwrap_or_else(|e| e.into_inner());
        v.is_v2().then(|| v.store())
    };
    if let Some(store) = v2_store {
        let (vfs, ready, session) = (Arc::clone(&vfs), Arc::clone(&ready), Arc::clone(&session));
        std::thread::Builder::new()
            .name("read-ahead".into())
            .spawn(move || {
                for mut f in jobs {
                    // Nothing is decrypted once the session has ended.
                    let ok = session.check().is_none() && f.run(&store).is_ok();
                    vfs.lock().unwrap_or_else(|e| e.into_inner()).finish(f, ok);
                    ready.notify_all();
                }
            })
            .map_err(|e| Error::new(format!("cannot start the read-ahead thread: {e}")))?;
    }
    let core = Core {
        vfs: Arc::clone(&vfs),
        ready,
        ahead,
        session: Arc::clone(&session),
        vault: vault.to_path_buf(),
        uid,
        gid,
    };
    // What the watchdog looks for in the mount table, which names the
    // resolved path. Resolved now: a dead mount could not be later.
    #[cfg(unix)]
    let watched = std::fs::canonicalize(mnt).map_err(|e| Error::io("resolve", mnt, &e))?;
    #[cfg(not(unix))]
    let watched = mnt.to_path_buf();
    #[cfg(target_os = "macos")]
    let canonical = watched.clone();
    #[cfg(target_os = "macos")]
    let mount_target = canonical.as_path();
    #[cfg(not(target_os = "macos"))]
    let mount_target = mnt;
    let bg = match mount_core(core, mount_target, o.writable) {
        Ok(bg) => bg,
        Err(e) => {
            let _ = std::fs::remove_file(sock);
            return Err(Error::io("mount", mnt, &e));
        }
    };
    {
        let tx = tx.clone();
        ipc::serve(listener, LINE, TIMEOUT, move |line, c| {
            let _ = tx.send(Msg::Request(line, c));
        })?;
    }
    let (mut dog, mut dog_pipe) = match watchdog::spawn(sock, &watched, o.log) {
        Ok(d) => d,
        Err(e) => {
            unmount(mount_target, true);
            let _ = std::fs::remove_file(sock);
            return Err(Error::new(format!("cannot start the watchdog: {e}")));
        }
    };
    #[cfg(target_os = "macos")]
    if let Err(e) = macos::wait_for_mount(mount_target, Duration::from_secs(5)) {
        let _ = std::fs::remove_file(sock);
        return Err(Error::io("mount", mnt, &e));
    }
    report(&format!("ok {hidden}"));
    let log = |e: &str| {
        if o.log {
            crate::activity::record(e);
        }
    };
    let mode = if o.forensic {
        "forensic"
    } else if o.writable {
        "writable"
    } else {
        "read-only"
    };
    log(&format!("mount started ({} profile, {mode})", o.profile.name()));
    if !mem.locked {
        log("protection unavailable: plaintext buffers are not locked in memory");
    }

    let on = |b: bool| if b { Prot::Active } else { Prot::DisabledByUser };
    let protections = [
        ("key-memory", Prot::Active),
        ("buffers-locked", if mem.locked { Prot::Active } else { Prot::Failed }),
        (
            "no-core-dumps",
            if mem.no_dump || DUMPS_BLOCKED {
                Prot::Active
            } else {
                Prot::Unsupported
            },
        ),
        ("not-debuggable", if DEBUG_BLOCKED { Prot::Active } else { Prot::Unsupported }),
        ("guard-pages", Prot::Active),
        (
            "sleep-on-resume",
            if o.policy.lock_on_sleep && !crate::platform::clock::SEES_SLEEP {
                Prot::Unsupported
            } else {
                on(o.policy.lock_on_sleep)
            },
        ),
        ("sleep-before-suspend", os.suspend),
        ("screen-lock", os.screen),
        ("logout", os.logout),
        ("system-idle", os.system_idle),
        ("device", device),
        ("watchdog", Prot::Active),
        ("direct-io", Prot::Active),
    ];

    let end = |reason: Reason| -> Result<()> {
        // Revoke first: from here every request is refused.
        let first = session.revoke(reason);
        clear(&vfs);
        log(&format!("mount ended: {first}"));
        unmount(mount_target, true);
        let _ = std::fs::remove_file(sock);
        // Exiting closes the FUSE connection even if files are still open,
        // and the watchdog's pipe, which it takes as the end.
        std::process::exit(0);
    };
    let mut bg = Some(bg);
    #[cfg(target_os = "macos")]
    let mut pending_lock: Option<PendingLock> = None;
    let mut challenge: Option<(String, std::time::Instant)> = None;
    loop {
        if let Some(r) = session.check() {
            #[cfg(target_os = "macos")]
            if let Some(mut pending) = pending_lock.take() {
                let _ = writeln!(pending.conn, "error the session ended before the volume finished locking");
            }
            return end(r);
        }
        if !matches!(dog.try_wait(), Ok(None)) {
            revoke(Reason::WatchdogFailed);
            continue;
        }
        // Unmounted from outside (fusermount3 -u, umount, an eject): the
        // filesystem thread has saved and ended, so nothing can be served
        // any more. End as a normal lock does, rather than keep the keys,
        // the cache and the vault lock until the countdown.
        if bg.as_ref().is_some_and(|b| b.is_finished()) {
            // Ended by failing instead: what was pending may not be saved
            // and the volume may still be attached.
            if !saved(&bg.take().expect("checked above").join()) {
                revoke(Reason::Emergency);
                return end(Reason::Emergency);
            }
            session.revoke(Reason::Locked);
            clear(&vfs);
            let _ = std::fs::remove_file(sock);
            watchdog::disarm(&mut dog_pipe);
            drop(vault_lock);
            log("mount ended: unmounted from outside");
            return Ok(());
        }
        #[cfg(target_os = "macos")]
        if let Some(pending) = &pending_lock {
            use std::sync::mpsc::TryRecvError;
            match pending.result.try_recv() {
                Ok(outcome) => {
                    let mut conn = pending_lock.take().expect("pending lock").conn;
                    match outcome {
                        LockOutcome::Refused(worker, e) => {
                            bg = Some(worker);
                            let message = if e.raw_os_error() == Some(libc::EBUSY) {
                                "files are open in the mount; close them, or use Emergency lock".to_string()
                            } else {
                                format!("macOS could not detach the volume: {e}")
                            };
                            let _ = writeln!(conn, "error {message}");
                        }
                        LockOutcome::Finished(joined) if saved(&joined) => {
                            session.revoke(Reason::Locked);
                            clear(&vfs);
                            let _ = std::fs::remove_file(sock);
                            watchdog::disarm(&mut dog_pipe);
                            drop(vault_lock);
                            log("mount ended: locked");
                            let _ = writeln!(conn, "ok");
                            return Ok(());
                        }
                        LockOutcome::Finished(_) => {
                            revoke(Reason::Emergency);
                            let _ = writeln!(conn, "error the filesystem worker stopped before completing the lock");
                            drop(conn);
                            return end(Reason::Emergency);
                        }
                    }
                }
                Err(TryRecvError::Empty) if std::time::Instant::now() < pending.deadline => {}
                Err(_) => {
                    let mut conn = pending_lock.take().expect("pending lock").conn;
                    let _ = writeln!(
                        conn,
                        "error macOS did not finish locking in time; access was revoked and unsaved changes may be lost"
                    );
                    drop(conn);
                    return end(Reason::Emergency);
                }
            }
        }
        let wait = session.remaining().unwrap_or(Duration::MAX).min(Duration::from_secs(1));
        #[cfg(target_os = "macos")]
        let wait = if pending_lock.is_some() {
            wait.min(Duration::from_millis(50))
        } else {
            wait
        };
        let Ok(Msg::Request(line, mut c)) = rx.recv_timeout(wait) else {
            continue;
        };
        let mut reply = |s: &str| {
            let _ = c.write_all(format!("{s}\n").as_bytes());
        };
        let Some(cmd) = line.strip_prefix(PROTOCOL).and_then(|l| l.strip_prefix(' ')) else {
            reply("error unsupported protocol version");
            continue;
        };
        let words: Vec<&str> = cmd.split(' ').collect();
        match words[..] {
            ["ping"] => reply("ok pong"),
            ["status"] => {
                let left = session.remaining().map_or("-".to_string(), |d| d.as_secs().to_string());
                let idle = o.policy.idle.map_or("-".to_string(), |d| d.as_secs().to_string());
                let phase = match session.phase() {
                    Phase::Mounted => "mounted".to_string(),
                    Phase::GracefulLocking => "locking".to_string(),
                    Phase::Revoked(_) => "revoked".to_string(),
                };
                #[cfg(target_os = "macos")]
                let phase = if pending_lock.is_some() { "locking".to_string() } else { phase };
                let mut line = format!(
                    "ok mnt={}\tleft={left}\tidle={idle}\tsleep={}\trw={}\tforensic={}\tprofile={}\tphase={phase}\textend={}",
                    esc(&mnt.to_string_lossy()),
                    o.policy.lock_on_sleep as u8,
                    o.writable as u8,
                    o.forensic as u8,
                    o.profile.name(),
                    crate::sentinel::extend_name(o.policy.extend),
                );
                for (k, v) in protections {
                    line.push_str(&format!("\tp.{k}={}", v.name()));
                }
                reply(&line);
            }
            ["touch"] => {
                if o.policy.idle_source == crate::session::IdleSource::Desktop {
                    session.touch();
                }
                reply("ok");
            }
            ["challenge"] => {
                let mut n = [0u8; 16];
                crate::rng::os().fill(&mut n);
                let nonce = crate::store::hex(&n);
                challenge = Some((nonce.clone(), std::time::Instant::now()));
                reply(&format!("ok {nonce}"));
            }
            ["extend", secs] | ["extend", secs, _] => {
                let Some(s) = secs.parse::<u64>().ok().filter(|&s| s > 0 && s <= 366 * 86_400) else {
                    reply("error bad duration");
                    continue;
                };
                // A challenge is used once, and only for a minute.
                let proven = match (words.get(2), challenge.take()) {
                    (None, _) => false,
                    (Some(p), Some((nonce, at))) if at.elapsed() < Duration::from_secs(60) => {
                        crate::secret::subtle_eq::ct_eq(p.as_bytes(), reauth_proof(reauth.expose(), &nonce, s).as_bytes())
                    }
                    (Some(_), _) => {
                        reply("error re-authentication failed");
                        continue;
                    }
                };
                if words.len() == 3 && !proven {
                    reply("error re-authentication failed");
                    continue;
                }
                match session.extend(Duration::from_secs(s), proven) {
                    Ok(left) => reply(&format!("ok {}", left.as_secs())),
                    Err(e) => reply(&format!("error {e}")),
                }
            }
            #[cfg(target_os = "macos")]
            ["lock"] => {
                if pending_lock.is_some() {
                    reply("error the volume is already locking");
                    continue;
                }
                let path = mount_target.to_path_buf();
                let session = Arc::clone(&session);
                let (tx, result) = std::sync::mpsc::channel();
                let worker = bg.take().expect("mounted");
                std::thread::spawn(move || {
                    let outcome = match macos::unmount(&path, false) {
                        Ok(()) => {
                            session.begin_graceful();
                            LockOutcome::Finished(worker.join())
                        }
                        Err(e) => LockOutcome::Refused(worker, e),
                    };
                    let _ = tx.send(outcome);
                });
                pending_lock = Some(PendingLock {
                    conn: c,
                    result,
                    deadline: std::time::Instant::now() + GRACE,
                });
            }
            #[cfg(not(target_os = "macos"))]
            ["lock"] => {
                if !unmount(mount_target, false) {
                    reply("error files are open in the mount; close them, or use vault unmount --emergency");
                    continue;
                }
                session.begin_graceful();
                // Unmounted: the session thread saves what is left
                // (destroy), then ends. Bounded: past GRACE, or past the
                // session's own end, it becomes an emergency lock.
                let (tx, rx) = std::sync::mpsc::channel();
                let b = bg.take().expect("mounted");
                std::thread::spawn(move || {
                    let _ = tx.send(saved(&b.join()));
                });
                let limit = session.remaining().unwrap_or(GRACE).min(GRACE);
                // Not `ok` unless the filesystem thread finished its work.
                let failed = match rx.recv_timeout(limit) {
                    Ok(true) => None,
                    Ok(false) => Some(
                        "error the filesystem worker stopped before completing the lock; access was ended at once and unsaved changes may be lost",
                    ),
                    Err(_) => Some("error saving took too long; access was ended at once and unsaved changes may be lost"),
                };
                if let Some(why) = failed {
                    reply(why);
                    drop(c);
                    return end(Reason::Emergency);
                }
                session.revoke(Reason::Locked);
                let _ = std::fs::remove_file(sock);
                watchdog::disarm(&mut dog_pipe);
                drop(vault_lock);
                log("mount ended: locked");
                reply("ok");
                return Ok(());
            }
            ["emergency"] => {
                // Revoked before the reply, so nothing is served after it.
                session.revoke(Reason::Emergency);
                clear(&vfs);
                reply("ok");
                drop(c);
                return end(Reason::Emergency);
            }
            _ => reply("error unknown request"),
        }
    }
}

fn limit_text() -> String {
    match crate::platform::memory::memlock_limit() {
        Some(b) => format!("{} KiB", b / 1024),
        None if cfg!(windows) => "the working-set quota".into(),
        None => "unlimited".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn status_parses() {
        let line = "mnt=/home/a/My\\tPrivate\tleft=125\tidle=-\tsleep=1\trw=1\tforensic=0\tprofile=standard\tphase=mounted\textend=click\tp.screen-lock=unsupported\tp.watchdog=active";
        let s = Status::parse(line).unwrap();
        assert_eq!(s.mountpoint, PathBuf::from("/home/a/My\tPrivate"));
        assert_eq!(
            (s.left, s.idle, s.lock_on_sleep, s.writable, s.forensic),
            (Some(125), None, true, true, false)
        );
        assert_eq!(s.protection("watchdog"), Some(Prot::Active));
        assert_eq!(s.protection("screen-lock"), Some(Prot::Unsupported));
        for bad in [
            "",
            "mnt=/m",
            "mnt=/m\tleft=x\tidle=-\tsleep=1\trw=1\tforensic=0\tprofile=s\tphase=m\textend=c",
            "nokey",
        ] {
            assert!(Status::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn escapes_round_trip() {
        for p in ["/plain", "/a\tb", "/a\nb", "/a\\b\\tc"] {
            assert_eq!(unesc(&esc(p)), p);
            assert!(!esc(p).contains('\t') && !esc(p).contains('\n'));
        }
        assert_eq!(unesc_octal("/home/a/My\\040Vault"), "/home/a/My Vault");
    }

    /// A stand-in worker: answers each request with what `on` returns.
    #[cfg(unix)]
    fn fake_worker(sock: &Path, on: impl Fn(&str) -> String + Send + Sync + 'static) {
        let l = ipc::Listener::bind(sock).unwrap();
        ipc::serve(l, LINE, TIMEOUT, move |req, mut c| {
            let _ = c.write_all(format!("{}\n", on(&req)).as_bytes());
        })
        .unwrap();
    }

    #[cfg(unix)]
    fn status_line(mnt: &str) -> String {
        let mut line = format!(
            "ok mnt={}\tleft=-\tidle=-\tsleep=1\trw=1\tforensic=0\tprofile=standard\tphase=mounted\textend=click",
            esc(mnt)
        );
        for k in [
            "key-memory",
            "buffers-locked",
            "no-core-dumps",
            "not-debuggable",
            "guard-pages",
            "sleep-on-resume",
        ] {
            line.push_str(&format!("\tp.{k}=active"));
        }
        line
    }

    #[cfg(unix)]
    #[test]
    fn a_long_mount_point_still_reports_its_status() {
        let dir = std::env::temp_dir().join(format!("vault-mnt-long-{}", std::process::id()));
        let _ = std::fs::create_dir(&dir);
        let sock = dir.join("mount-a");
        // As long as a path may be, and every byte needing an escape.
        let mnt = format!("/{}", "\t".repeat(4095));
        let line = status_line(&mnt);
        assert!(line.len() > LINE && line.len() < REPLY, "{}", line.len());
        fake_worker(&sock, move |_| line.clone());
        let r = control_socket(&sock, "status").unwrap();
        let s = r.strip_prefix("ok ").and_then(Status::parse).expect("parsed");
        assert_eq!(s.mountpoint, PathBuf::from(mnt));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn lock_all_asks_every_worker_and_reports_failures() {
        let dir = std::env::temp_dir().join(format!("vault-mnt-all-{}", std::process::id()));
        let _ = std::fs::create_dir(&dir);
        let seen = Arc::new(Mutex::new(Vec::new()));
        let record = |name: &'static str, seen: &Arc<Mutex<Vec<String>>>, req: &str| {
            seen.lock().unwrap().push(format!("{name} {req}"));
        };
        // Describes itself and locks.
        let (a, s) = (dir.join("mount-a"), Arc::clone(&seen));
        fake_worker(&a, move |req| {
            record("a", &s, req);
            if req == "v1 status" { status_line("/mnt/a") } else { "ok".into() }
        });
        // Cannot describe itself (as an old worker with a long mount
        // point): it must be locked all the same.
        let (b, s) = (dir.join("mount-b"), Arc::clone(&seen));
        fake_worker(&b, move |req| {
            record("b", &s, req);
            if req == "v1 status" { "ok mnt=/trunca".into() } else { "ok".into() }
        });
        // Refuses.
        let (c, s) = (dir.join("mount-c"), Arc::clone(&seen));
        fake_worker(&c, move |req| {
            record("c", &s, req);
            if req == "v1 status" {
                status_line("/mnt/c")
            } else {
                "error files are open in the mount".into()
            }
        });
        // Left behind by a worker that is gone: not a mount.
        let d = dir.join("mount-d");
        drop(std::os::unix::net::UnixListener::bind(&d).unwrap());
        assert!(d.exists());

        let got = lock_endpoints(vec![d, c, b.clone(), a], true);
        let text: Vec<(String, Option<String>)> = got.into_iter().map(|(n, r)| (n, r.err().map(|e| e.to_string()))).collect();
        assert_eq!(
            text,
            [
                ("/mnt/a".to_string(), None),
                (format!("the mount worker at {}", b.display()), None),
                ("/mnt/c".to_string(), Some("files are open in the mount".to_string())),
            ]
        );
        let seen = seen.lock().unwrap();
        for w in ["a", "b", "c"] {
            assert!(seen.contains(&format!("{w} v1 emergency")), "{w}: {seen:?}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn only_a_finished_filesystem_thread_counts_as_saved() {
        assert!(saved(&Ok(Ok(()))));
        assert!(!saved(&Ok(Err(std::io::Error::other("the session failed")))));
        let panicked = std::thread::spawn(|| -> std::io::Result<()> { std::panic::resume_unwind(Box::new("boom")) }).join();
        assert!(panicked.is_err() && !saved(&panicked));
    }

    #[test]
    fn mountinfo_names_vault_mounts_by_resolved_path() {
        let info = "\
36 25 0:31 / /home/a/My\\040Vault rw,nosuid,nodev,noexec,noatime shared:5 - fuse.vault vault rw,user_id=1000,group_id=1000\n\
37 25 0:32 / /home/a/other rw,nosuid,nodev shared:6 - fuse.sshfs host:/ rw\n\
38 25 8:1 / /home/a/disk rw - ext4 /dev/sda1 rw\n";
        assert!(mountinfo_has_vault(info, Path::new("/home/a/My Vault")));
        assert!(!mountinfo_has_vault(info, Path::new("/home/a/My")), "exactly, not a prefix");
        assert!(!mountinfo_has_vault(info, Path::new("/home/a/other")), "another FUSE filesystem");
        assert!(!mountinfo_has_vault(info, Path::new("/home/a/disk")));
        assert!(
            !mountinfo_has_vault(info, Path::new("/home/link/My Vault")),
            "the table has no lexical paths"
        );
    }

    /// The watchdog is given a path that may reach the mount through a
    /// symbolic link; the mount table has the resolved one.
    #[cfg(unix)]
    #[test]
    fn mount_paths_resolve_through_links_even_when_the_mount_is_dead() {
        let dir = std::env::temp_dir().join(format!("vault-mnt-resolve-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("real/m")).unwrap();
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        let real = std::fs::canonicalize(dir.join("real")).unwrap();
        assert_eq!(resolved(&dir.join("link/m")), real.join("m"));
        // The mount point cannot be examined (here: it is not there), as
        // with a dead mount: its parent still resolves.
        assert_eq!(resolved(&dir.join("link/dead")), real.join("dead"));
        let info = format!(
            "36 25 0:31 / {} rw - fuse.vault vault rw\n",
            real.join("dead").display().to_string().replace(' ', "\\040")
        );
        assert!(mountinfo_has_vault(&info, &resolved(&dir.join("link/dead"))));
        assert!(
            !mountinfo_has_vault(&info, &dir.join("link/dead")),
            "the lexical path is not in the table"
        );
        // Nothing resolves: the path as given.
        assert_eq!(
            resolved(Path::new("/nonexistent-vault-test/x/y")),
            Path::new("/nonexistent-vault-test/x/y")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reauth_proofs_bind_everything() {
        let a = reauth_key(&[1u8; 32]);
        let b = reauth_key(&[2u8; 32]);
        let p = reauth_proof(a.expose(), "00ff", 60);
        assert_eq!(p, reauth_proof(a.expose(), "00ff", 60));
        assert_ne!(p, reauth_proof(b.expose(), "00ff", 60), "another identity");
        assert_ne!(p, reauth_proof(a.expose(), "00fe", 60), "another challenge");
        assert_ne!(p, reauth_proof(a.expose(), "00ff", 61), "another duration");
    }
}
