// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault mount`: the vault as a Linux FUSE filesystem, guarded by a
//! [`Session`] and the monitors of `crate::sentinel`.
//!
//! `vault mount DIR` asks for the passphrase, then starts a copy of this
//! binary as a hidden `__mount` worker, exactly as `unlock` starts the
//! agent: passphrase variables removed from its environment, nothing secret
//! in argv (only the [`Options`], which hold none), the 34-byte suite ID and
//! seed over a pipe. The worker, in its own session (no controlling
//! terminal):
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
//! 5. listens on `mount-<hash>` in the agent's private directory, mounts,
//!    starts its watchdog, says "ok" and serves until the session ends.
//!
//! Every request is admitted by the session, and a reply is admitted again
//! before plaintext is handed to the kernel. Files are opened with
//! `FOPEN_DIRECT_IO`, so reads always reach the worker: no page cache can
//! keep serving an open file after the session ends.
//!
//! Control protocol (docs/IPC.md): one request line, one reply line, at
//! most [`LINE`] bytes, peer UID checked, deadlines both ways, every
//! request prefixed with the protocol version `v1`. No key material is ever
//! sent; re-authentication is a challenge and an HMAC over it.

use crate::error::{Error, Result};
use crate::sentinel::{Options, Status as Prot};
use crate::session::{Phase, Reason, Session};
use crate::store::{MARKER_CONTENT, MARKER_NAME, Store};
use crate::vfs::{Attr, E, R, Vfs};
use std::ffi::OsStr;
use std::io::{BufRead, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const MOUNT_CMD: &str = "__mount";
pub const PROTOCOL: &str = "v1";
/// Longest request or reply line, in bytes.
pub const LINE: usize = 512;
const TIMEOUT: Duration = Duration::from_secs(2);
/// A normal unmount that takes longer than this becomes an emergency one.
const GRACE: Duration = Duration::from_secs(20);
const SECRETS: [&str; 2] = ["VAULT_PASSPHRASE", "VAULT_DECOY_PASSPHRASE"];
const REAUTH_INFO: &[u8] = b"vault mount re-authentication v1";

/// The control socket for the mount at `mnt` (taken lexically, so asking
/// about a mount never touches the mounted filesystem).
pub fn socket_path(mnt: &Path) -> Result<PathBuf> {
    use sha2::Digest;
    let abs = crate::agent::go_abs(mnt).map_err(|e| Error::io("abs", mnt, &e))?;
    let sum = sha2::Sha256::digest(abs.as_os_str().as_encoded_bytes());
    Ok(crate::agent::runtime_dir()?.join(format!("mount-{}", crate::store::hex(&sum[..8]))))
}

/// Refuses a mount point that is not an empty directory of this user, or
/// that overlaps the vault or holds the key file.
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
    if UnixStream::connect(&sock).is_ok() {
        crate::bail!("{} is already mounted", mnt.display());
    }
    let exe = std::env::current_exe().map_err(|e| Error::new(format!("cannot find this executable: {}", crate::util::io_reason(&e))))?;
    let abs = |p: &Path| crate::agent::go_abs(p).map_err(|e| Error::io("abs", p, &e));
    let mut c = std::process::Command::new(exe);
    c.arg(MOUNT_CMD).arg(abs(vault)?).arg(abs(mnt)?).arg(&sock).arg(o.encode());
    for v in SECRETS {
        c.env_remove(v);
    }
    let mut child = c
        .current_dir("/")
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
    // closes its standard output on every outcome, or dies.
    let mut msg = Vec::new();
    let _ = child.stdout.take().expect("piped").take(4096).read_to_end(&mut msg);
    let msg = String::from_utf8_lossy(&msg);
    match msg.strip_prefix("ok ").and_then(|n| n.trim().parse().ok()) {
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
    control_socket(&socket_path(mnt)?, req).map_err(|_| Error::new(format!("{} is not mounted", mnt.display())))
}

fn control_socket(sock: &Path, req: &str) -> std::io::Result<String> {
    let mut c = UnixStream::connect(sock)?;
    c.set_read_timeout(Some(Duration::from_secs(10)))?;
    c.set_write_timeout(Some(TIMEOUT))?;
    c.write_all(format!("{PROTOCOL} {req}\n").as_bytes())?;
    let mut r = String::new();
    std::io::BufReader::new(c.take(LINE as u64)).read_line(&mut r)?;
    Ok(r.trim_end().to_string())
}

/// Whether a worker answers on `sock` within a few seconds.
pub fn ping(sock: &Path) -> bool {
    let Ok(mut c) = UnixStream::connect(sock) else { return false };
    let t = Some(Duration::from_secs(3));
    if c.set_read_timeout(t).is_err() || c.set_write_timeout(t).is_err() {
        return false;
    }
    if c.write_all(format!("{PROTOCOL} ping\n").as_bytes()).is_err() {
        return false;
    }
    let mut r = String::new();
    std::io::BufReader::new(c.take(LINE as u64)).read_line(&mut r).is_ok() && r.trim_end() == "ok pong"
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

/// Every live mount of this user, sorted by mount point.
pub fn list() -> Result<Vec<Status>> {
    let dir = crate::agent::runtime_dir()?;
    let mut out = Vec::new();
    for e in std::fs::read_dir(&dir).map_err(|e| Error::io("open", &dir, &e))?.flatten() {
        if e.file_name().to_string_lossy().starts_with("mount-")
            && let Ok(r) = control_socket(&e.path(), "status")
            && let Some(s) = r.strip_prefix("ok ").and_then(Status::parse)
        {
            out.push(s);
        }
    }
    out.sort_by(|a, b| a.mountpoint.cmp(&b.mountpoint));
    Ok(out)
}

/// Runs `fusermount3 -u` (or `fusermount`), lazily with `lazy`.
fn unmount(mnt: &Path, lazy: bool) -> bool {
    ["fusermount3", "fusermount"].iter().any(|bin| {
        let mut c = std::process::Command::new(bin);
        c.arg("-u").arg("-q");
        if lazy {
            c.arg("-z");
        }
        c.arg("--")
            .arg(mnt)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success())
    })
}

/// Lazily detaches the mount at `mnt` (for the watchdog).
pub fn detach(mnt: &Path) -> bool {
    unmount(mnt, true)
}

/// Whether a vault FUSE filesystem is mounted at exactly `mnt`.
pub fn is_vault_mount(mnt: &Path) -> bool {
    let Ok(info) = std::fs::read_to_string("/proc/self/mountinfo") else {
        return false;
    };
    let want = mnt.to_string_lossy();
    info.lines().any(|l| {
        let f: Vec<&str> = l.split(' ').collect();
        let sep = f.iter().position(|x| *x == "-");
        f.get(4).is_some_and(|m| unesc_octal(m) == want) && sep.and_then(|i| f.get(i + 1)).is_some_and(|t| *t == "fuse.vault")
    })
}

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

struct Fs {
    vfs: Arc<Mutex<Vfs>>,
    session: Arc<Session>,
    vault: PathBuf,
    uid: u32,
    gid: u32,
}

const TTL: Duration = Duration::from_secs(1);

fn errno(e: E) -> fuser::Errno {
    use fuser::Errno as N;
    match e {
        E::NotFound => N::ENOENT,
        E::Exists => N::EEXIST,
        E::NotDir => N::ENOTDIR,
        E::IsDir => N::EISDIR,
        E::NotEmpty => N::ENOTEMPTY,
        E::Invalid => N::EINVAL,
        E::NameTooLong => N::ENAMETOOLONG,
        E::ReadOnly => N::EROFS,
        E::NoSpace => N::ENOSPC,
        E::TooBig => N::EFBIG,
        E::Io => N::EIO,
    }
}

impl Fs {
    fn file_attr(&self, ino: u64, a: Attr) -> fuser::FileAttr {
        let kind = if a.dir {
            fuser::FileType::Directory
        } else {
            fuser::FileType::RegularFile
        };
        fuser::FileAttr {
            ino: fuser::INodeNo(ino),
            size: a.size,
            blocks: a.size.div_ceil(512),
            atime: a.mtime,
            mtime: a.mtime,
            ctime: a.mtime,
            crtime: a.mtime,
            kind,
            perm: a.mode as u16,
            nlink: if a.dir { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        }
    }

    /// Runs `f` on the filesystem if the session admits the request.
    fn with<T>(&self, f: impl FnOnce(&mut Vfs) -> R<T>) -> std::result::Result<T, fuser::Errno> {
        self.session.admit().map_err(|_| fuser::Errno::EACCES)?;
        let mut v = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        let r = f(&mut v).map_err(errno)?;
        // Checked again: nothing is returned after the session ends.
        self.session.admit().map_err(|_| fuser::Errno::EACCES)?;
        Ok(r)
    }

    fn live(&self) -> impl Fn() -> bool + '_ {
        || self.session.check().is_none()
    }

    fn name(n: &OsStr) -> std::result::Result<&str, fuser::Errno> {
        n.to_str().ok_or(fuser::Errno::EINVAL)
    }

    fn entry(&self, ino: u64, reply: fuser::ReplyEntry) {
        match self.with(|v| v.attr(ino)) {
            Ok(a) => reply.entry(&TTL, &self.file_attr(ino, a), fuser::Generation(0)),
            Err(e) => reply.error(e),
        }
    }
}

impl fuser::Filesystem for Fs {
    fn destroy(&mut self) {
        // Unmounted normally: commit what is left, if the session still allows it.
        let live = || self.session.check().is_none();
        let mut v = self.vfs.lock().unwrap_or_else(|e| e.into_inner());
        let _ = v.commit_all(&live);
        // Whatever still failed (a full disk) can never be named by a record
        // once this process ends: remove its own uncommitted objects.
        v.discard_all();
    }

    fn lookup(&self, _: &fuser::Request, parent: fuser::INodeNo, name: &OsStr, reply: fuser::ReplyEntry) {
        match Self::name(name).and_then(|n| self.with(|v| v.lookup(parent.0, n))) {
            Ok(ino) => self.entry(ino, reply),
            Err(e) => reply.error(e),
        }
    }

    fn getattr(&self, _: &fuser::Request, ino: fuser::INodeNo, _: Option<fuser::FileHandle>, reply: fuser::ReplyAttr) {
        match self.with(|v| v.attr(ino.0)) {
            Ok(a) => reply.attr(&TTL, &self.file_attr(ino.0, a)),
            Err(e) => reply.error(e),
        }
    }

    fn setattr(
        &self,
        _: &fuser::Request,
        ino: fuser::INodeNo,
        mode: Option<u32>,
        uid: Option<u32>,
        gid: Option<u32>,
        size: Option<u64>,
        _: Option<fuser::TimeOrNow>,
        mtime: Option<fuser::TimeOrNow>,
        _: Option<std::time::SystemTime>,
        _: Option<fuser::FileHandle>,
        _: Option<std::time::SystemTime>,
        _: Option<std::time::SystemTime>,
        _: Option<std::time::SystemTime>,
        _: Option<fuser::BsdFileFlags>,
        _: bool,
        reply: fuser::ReplyAttr,
    ) {
        if uid.is_some_and(|u| u != self.uid) || gid.is_some_and(|g| g != self.gid) {
            return reply.error(fuser::Errno::EPERM);
        }
        let mtime = mtime.map(|t| match t {
            fuser::TimeOrNow::SpecificTime(t) => t,
            fuser::TimeOrNow::Now => std::time::SystemTime::now(),
        });
        match self.with(|v| v.setattr(ino.0, size, mode, mtime)) {
            Ok(a) => reply.attr(&TTL, &self.file_attr(ino.0, a)),
            Err(e) => reply.error(e),
        }
    }

    fn open(&self, _: &fuser::Request, ino: fuser::INodeNo, flags: fuser::OpenFlags, _: bool, reply: fuser::ReplyOpen) {
        let write = !matches!(flags.acc_mode(), fuser::OpenAccMode::O_RDONLY);
        let trunc = flags.0 & rustix::fs::OFlags::TRUNC.bits() as i32 != 0;
        match self.with(|v| v.open(ino.0, write, trunc)) {
            Ok(fh) => reply.opened(fuser::FileHandle(fh), fuser::FopenFlags::FOPEN_DIRECT_IO),
            Err(e) => reply.error(e),
        }
    }

    fn create(
        &self,
        _: &fuser::Request,
        parent: fuser::INodeNo,
        name: &OsStr,
        mode: u32,
        umask: u32,
        _: i32,
        _: bool,
        _: fuser::Owner,
        reply: fuser::ReplyCreate,
    ) {
        let r = Self::name(name).and_then(|n| {
            self.with(|v| {
                let (ino, fh) = v.create(parent.0, n, mode & !umask)?;
                Ok((ino, fh, v.attr(ino)?))
            })
        });
        match r {
            Ok((ino, fh, a)) => reply.created(
                &TTL,
                &self.file_attr(ino, a),
                fuser::Generation(0),
                fuser::FileHandle(fh),
                fuser::FopenFlags::FOPEN_DIRECT_IO,
            ),
            Err(e) => reply.error(e),
        }
    }

    fn read(
        &self,
        _: &fuser::Request,
        ino: fuser::INodeNo,
        _: fuser::FileHandle,
        offset: u64,
        size: u32,
        _: fuser::OpenFlags,
        _: Option<fuser::LockOwner>,
        reply: fuser::ReplyData,
    ) {
        match self.with(|v| v.read(ino.0, offset, size)) {
            Ok(data) => reply.data(&data),
            Err(e) => reply.error(e),
        }
    }

    fn write(
        &self,
        _: &fuser::Request,
        ino: fuser::INodeNo,
        _: fuser::FileHandle,
        offset: u64,
        data: &[u8],
        _: fuser::WriteFlags,
        _: fuser::OpenFlags,
        _: Option<fuser::LockOwner>,
        reply: fuser::ReplyWrite,
    ) {
        match self.with(|v| v.write(ino.0, offset, data)) {
            Ok(n) => reply.written(n),
            Err(e) => reply.error(e),
        }
    }

    fn flush(&self, _: &fuser::Request, ino: fuser::INodeNo, _: fuser::FileHandle, _: fuser::LockOwner, reply: fuser::ReplyEmpty) {
        let live = self.live();
        match self.with(|v| v.commit(ino.0, &live)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn fsync(&self, _: &fuser::Request, ino: fuser::INodeNo, _: fuser::FileHandle, _: bool, reply: fuser::ReplyEmpty) {
        let live = self.live();
        match self.with(|v| v.commit(ino.0, &live)) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn release(
        &self,
        _: &fuser::Request,
        _: fuser::INodeNo,
        fh: fuser::FileHandle,
        _: fuser::OpenFlags,
        _: Option<fuser::LockOwner>,
        _: bool,
        reply: fuser::ReplyEmpty,
    ) {
        // Not admitted: a handle must close even after the session ends,
        // but nothing commits then (`live` says no).
        let live = self.live();
        let r = self.vfs.lock().unwrap_or_else(|e| e.into_inner()).release(fh.0, &live);
        match r {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(errno(e)),
        }
    }

    fn opendir(&self, _: &fuser::Request, ino: fuser::INodeNo, _: fuser::OpenFlags, reply: fuser::ReplyOpen) {
        match self.with(|v| v.entries(ino.0).map(|_| ())) {
            Ok(()) => reply.opened(fuser::FileHandle(0), fuser::FopenFlags::empty()),
            Err(e) => reply.error(e),
        }
    }

    fn readdir(&self, _: &fuser::Request, ino: fuser::INodeNo, _: fuser::FileHandle, offset: u64, mut reply: fuser::ReplyDirectory) {
        let entries = match self.with(|v| v.entries(ino.0)) {
            Ok(e) => e,
            Err(e) => return reply.error(e),
        };
        for (k, (i, name, dir)) in entries.into_iter().enumerate().skip(offset as usize) {
            let kind = if dir {
                fuser::FileType::Directory
            } else {
                fuser::FileType::RegularFile
            };
            if reply.add(fuser::INodeNo(i), k as u64 + 1, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn mkdir(&self, _: &fuser::Request, parent: fuser::INodeNo, name: &OsStr, _: u32, _: u32, _: fuser::Owner, reply: fuser::ReplyEntry) {
        match Self::name(name).and_then(|n| self.with(|v| v.mkdir(parent.0, n))) {
            Ok(ino) => self.entry(ino, reply),
            Err(e) => reply.error(e),
        }
    }

    fn unlink(&self, _: &fuser::Request, parent: fuser::INodeNo, name: &OsStr, reply: fuser::ReplyEmpty) {
        match Self::name(name).and_then(|n| self.with(|v| v.unlink(parent.0, n))) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn rmdir(&self, _: &fuser::Request, parent: fuser::INodeNo, name: &OsStr, reply: fuser::ReplyEmpty) {
        match Self::name(name).and_then(|n| self.with(|v| v.rmdir(parent.0, n))) {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn rename(
        &self,
        _: &fuser::Request,
        parent: fuser::INodeNo,
        name: &OsStr,
        newparent: fuser::INodeNo,
        newname: &OsStr,
        flags: fuser::RenameFlags,
        _: Option<fuser::Owner>,
        reply: fuser::ReplyEmpty,
    ) {
        // Exchanging two names cannot be done atomically in this format.
        if flags.intersects(fuser::RenameFlags::RENAME_EXCHANGE | fuser::RenameFlags::RENAME_WHITEOUT) {
            return reply.error(fuser::Errno::EINVAL);
        }
        let noreplace = flags.contains(fuser::RenameFlags::RENAME_NOREPLACE);
        let r = Self::name(name)
            .and_then(|a| Self::name(newname).map(|b| (a, b)))
            .and_then(|(a, b)| self.with(|v| v.rename(parent.0, a, newparent.0, b, noreplace)));
        match r {
            Ok(()) => reply.ok(),
            Err(e) => reply.error(e),
        }
    }

    fn symlink(&self, _: &fuser::Request, _: fuser::INodeNo, _: &OsStr, _: &Path, _: fuser::Owner, reply: fuser::ReplyEntry) {
        reply.error(fuser::Errno::EPERM);
    }

    fn link(&self, _: &fuser::Request, _: fuser::INodeNo, _: fuser::INodeNo, _: &OsStr, reply: fuser::ReplyEntry) {
        reply.error(fuser::Errno::EPERM);
    }

    fn statfs(&self, _: &fuser::Request, _: fuser::INodeNo, reply: fuser::ReplyStatfs) {
        let files = match self.with(|v| Ok(v.file_count())) {
            Ok(n) => n,
            Err(e) => return reply.error(e),
        };
        // Capacity is that of the storage holding the vault.
        match rustix::fs::statvfs(&self.vault) {
            Ok(s) => reply.statfs(
                s.f_blocks * s.f_frsize / 4096,
                s.f_bfree * s.f_frsize / 4096,
                s.f_bavail * s.f_frsize / 4096,
                files,
                s.f_ffree,
                4096,
                255,
                4096,
            ),
            Err(_) => reply.statfs(0, 0, 0, files, 0, 4096, 255, 4096),
        }
    }
}

/// The worker. Its standard output says "ok N" or why not, then closes.
pub fn run(vault: &Path, mnt: &Path, sock: &Path, policy: &str) -> i32 {
    let report = |msg: &str| {
        let mut out = std::io::stdout();
        let _ = out.write_all(msg.as_bytes());
        let _ = out.flush();
        if let Ok(null) = rustix::fs::open("/dev/null", rustix::fs::OFlags::WRONLY, rustix::fs::Mode::empty()) {
            let _ = rustix::stdio::dup2_stdout(&null);
        }
    };
    match serve(vault, mnt, sock, policy, &report) {
        Ok(()) => 0,
        Err(e) => {
            report(&e.to_string());
            1
        }
    }
}

fn serve(vault: &Path, mnt: &Path, sock: &Path, opts: &str, report: &dyn Fn(&str)) -> Result<()> {
    use crate::platform::memory::{LockedBuf, harden_process};
    use crate::sentinel::{logind, usb, watchdog};
    let o = Options::decode(opts).ok_or("bad mount options")?;
    o.check().map_err(Error::new)?;
    // Out of the caller's session, so closing its terminal does not end us.
    let _ = rustix::process::setsid();
    if std::fs::read(vault.join(MARKER_NAME)).ok().as_deref() != Some(MARKER_CONTENT) {
        crate::bail!("{} is not a vault; run vault init", vault.display());
    }
    // Before the key: a busy vault is refused, never waited for. Writable
    // mounts hold it exclusively, so no other vault command runs meanwhile;
    // a forensic mount neither creates nor writes the lock file.
    let lock_path = vault.join(crate::platform::lock::LOCK_NAME);
    let busy = "the vault is being changed by another vault command; try again when it finishes";
    let _lock = if o.forensic {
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
    harden_process()?;
    let mut secret = LockedBuf::new(2 + crate::crypto::kem::SEED_SIZE)?;
    crate::agent::read_fd0(secret.as_mut_slice()).map_err(|_| Error::new("no key received"))?;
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
    let vfs = Vfs::new(store, cat, o.cache, o.dirty, o.writable).map_err(|e| Error::new(format!("cannot set up plaintext memory: {e}")))?;
    let mem = vfs.memory();
    if o.locked_buffers && !mem.locked {
        crate::bail!(
            "the {} profile needs its plaintext buffers locked in memory, which the locked-memory limit ({}) does not allow; raise it (ulimit -l) or choose another profile",
            o.profile.name(),
            limit_text()
        );
    }
    let hidden = vfs.hidden;
    let vfs = Arc::new(Mutex::new(vfs));
    // Drops decrypted data without waiting for a request in progress.
    let clear = |v: &Mutex<Vfs>| {
        if let Ok(mut v) = v.try_lock() {
            v.clear();
        }
    };

    // Monitors revoke and wake the loop below.
    let (wake_r, wake_w) = UnixStream::pair()?;
    wake_r.set_nonblocking(true)?;
    let revoke: Arc<dyn Fn(Reason) + Send + Sync> = {
        let session = Arc::clone(&session);
        let wake_w = Arc::new(wake_w);
        Arc::new(move |r| {
            session.revoke(r);
            let _ = (&*wake_w).write(&[1]);
        })
    };
    let os = logind::start(&o, Arc::clone(&session), Arc::clone(&revoke))?;
    let device = match &o.device {
        Some(dev) => {
            let revoke = Arc::clone(&revoke);
            usb::watch(
                PathBuf::from(usb::SYSFS),
                dev.clone(),
                Box::new(move || revoke(Reason::DeviceRemoved)),
            )
            .map_err(|e| Error::new(format!("the required device: {e}")))?;
            Prot::Active
        }
        None => Prot::DisabledByUser,
    };

    if UnixStream::connect(sock).is_ok() {
        crate::bail!("{} is already mounted", mnt.display());
    }
    let _ = std::fs::remove_file(sock);
    let listener = UnixListener::bind(sock).map_err(|e| Error::io("listen unix", sock, &e))?;
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(sock, std::fs::Permissions::from_mode(0o600)).map_err(|e| Error::io("chmod", sock, &e))?;
    }
    let fs = Fs {
        vfs: Arc::clone(&vfs),
        session: Arc::clone(&session),
        vault: vault.to_path_buf(),
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
    };
    let mut config = fuser::Config::default();
    config.mount_options = vec![
        fuser::MountOption::FSName("vault".into()),
        fuser::MountOption::Subtype("vault".into()),
        if o.writable {
            fuser::MountOption::RW
        } else {
            fuser::MountOption::RO
        },
        fuser::MountOption::NoSuid,
        fuser::MountOption::NoDev,
        fuser::MountOption::NoExec,
        fuser::MountOption::NoAtime,
        fuser::MountOption::DefaultPermissions,
    ];
    let bg = match fuser::Session::new(fs, mnt, &config).and_then(fuser::Session::spawn) {
        Ok(bg) => bg,
        Err(e) => {
            let _ = std::fs::remove_file(sock);
            return Err(Error::io("mount", mnt, &e));
        }
    };
    let (mut dog, _dog_pipe) = match watchdog::spawn(sock, mnt, o.log) {
        Ok(d) => d,
        Err(e) => {
            unmount(mnt, true);
            let _ = std::fs::remove_file(sock);
            return Err(Error::new(format!("cannot start the watchdog: {e}")));
        }
    };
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
        ("no-core-dumps", if mem.no_dump { Prot::Active } else { Prot::Failed }),
        ("not-debuggable", Prot::Active),
        ("guard-pages", Prot::Active),
        ("sleep-on-resume", on(o.policy.lock_on_sleep)),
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
        unmount(mnt, true);
        let _ = std::fs::remove_file(sock);
        // Exiting closes the FUSE connection even if files are still open,
        // and the watchdog's pipe, which it takes as the end.
        std::process::exit(0);
    };
    let mut bg = Some(bg);
    let mut challenge: Option<(String, std::time::Instant)> = None;
    listener.set_nonblocking(true)?;
    loop {
        if let Some(r) = session.check() {
            return end(r);
        }
        if !matches!(dog.try_wait(), Ok(None)) {
            revoke(Reason::WatchdogFailed);
            continue;
        }
        let wait = session.remaining().unwrap_or(Duration::MAX).min(Duration::from_secs(1));
        let t = rustix::time::Timespec {
            tv_sec: wait.as_secs() as i64,
            tv_nsec: wait.subsec_nanos() as _,
        };
        let mut fds = [
            rustix::event::PollFd::new(&listener, rustix::event::PollFlags::IN),
            rustix::event::PollFd::new(&wake_r, rustix::event::PollFlags::IN),
        ];
        match rustix::event::poll(&mut fds, Some(&t)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Ok(_) => {}
            Err(e) => return Err(std::io::Error::from(e).into()),
        }
        let mut sink = [0u8; 64];
        while matches!((&wake_r).read(&mut sink), Ok(n) if n > 0) {}
        let Ok((c, _)) = listener.accept() else { continue };
        let Some(line) = request(&c) else { continue };
        let reply = |s: &str| {
            let _ = (&c).write_all(format!("{s}\n").as_bytes());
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
            ["lock"] => {
                if !unmount(mnt, false) {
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
                    let _ = b.join();
                    let _ = tx.send(());
                });
                let limit = session.remaining().unwrap_or(GRACE).min(GRACE);
                if rx.recv_timeout(limit).is_err() {
                    reply("error saving took too long; access was ended at once and unsaved changes may be lost");
                    drop(c);
                    return end(Reason::Emergency);
                }
                session.revoke(Reason::Locked);
                let _ = std::fs::remove_file(sock);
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
        None => "unlimited".into(),
    }
}

/// One control line from a client of this user, or None.
fn request(c: &UnixStream) -> Option<String> {
    let cred = rustix::net::sockopt::socket_peercred(c).ok()?;
    if cred.uid != rustix::process::getuid() {
        return None;
    }
    c.set_nonblocking(false).ok()?;
    c.set_read_timeout(Some(TIMEOUT)).ok()?;
    c.set_write_timeout(Some(TIMEOUT)).ok()?;
    let mut line = String::new();
    std::io::BufReader::new(c.take(LINE as u64)).read_line(&mut line).ok()?;
    line.ends_with('\n').then(|| line.trim_end().to_string())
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
