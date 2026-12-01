// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault mount`: the vault as a read-only Linux FUSE filesystem, guarded
//! by a [`Session`].
//!
//! `vault mount DIR` asks for the passphrase, then starts a copy of this
//! binary as a hidden `__mount` worker, exactly as `unlock` starts the
//! agent: passphrase variables removed from its environment, nothing secret
//! in argv, the 34-byte suite ID and seed over a pipe. The worker, in its
//! own session (no controlling terminal):
//!
//! 1. takes the vault lock shared, without waiting, so no writer (Rust or
//!    Go) can change the vault while it is mounted, and gives up if one is
//!    running;
//! 2. hardens itself (`harden_process`) and reads the seed into a locked
//!    page; any failure ends it before the key arrives;
//! 3. starts the session clock, reads the catalogue, builds the tree;
//! 4. listens on `mount-<hash>` in the agent's private directory, mounts,
//!    says "ok" and serves until the session ends.
//!
//! Every request is admitted by the session, and a read is admitted again
//! before its plaintext is handed to the kernel. Files are opened with
//! `FOPEN_DIRECT_IO`, so reads always reach the worker: no page cache can
//! keep serving an open file after the session ends.
//!
//! Control protocol on the socket, one line each way, at most 128 bytes,
//! two-second deadline, peer UID checked: `status` (mount point, seconds
//! left or `-`, idle timeout in seconds or `-`, lock-on-sleep 0/1, tab
//! separated), `extend SECONDS`,
//! `lock` (unmount; fails if busy), `emergency` (revoke at once, detach,
//! exit). No key material is ever sent.

use crate::error::{Error, Result};
use crate::session::{Policy, Reason, Session};
use crate::store::{MARKER_CONTENT, MARKER_NAME, Store};
use crate::vfs::{Attr, E, R, Vfs};
use std::ffi::OsStr;
use std::io::{BufRead, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub const MOUNT_CMD: &str = "__mount";
const LINE: usize = 128;
const TIMEOUT: Duration = Duration::from_secs(2);
/// Decrypted objects kept per mount (at most 4 MiB each).
const CACHE_OBJECTS: usize = 8;
const SECRETS: [&str; 2] = ["VAULT_PASSPHRASE", "VAULT_DECOY_PASSPHRASE"];

/// The control socket for the mount at `mnt` (taken lexically, so asking
/// about a mount never touches the mounted filesystem).
pub fn socket_path(mnt: &Path) -> Result<PathBuf> {
    use sha2::Digest;
    let abs = crate::agent::go_abs(mnt).map_err(|e| Error::io("abs", mnt, &e))?;
    let sum = sha2::Sha256::digest(abs.as_os_str().as_encoded_bytes());
    Ok(crate::agent::runtime_dir()?.join(format!("mount-{}", crate::store::hex(&sum[..8]))))
}

fn encode(p: &Policy, writable: bool) -> String {
    let n = |d: Option<Duration>| d.map_or(0, |d| d.as_nanos() as u64);
    format!(
        "{},{},{},{},{}",
        n(p.ttl),
        n(p.idle),
        n(p.max_life),
        p.lock_on_sleep as u8,
        writable as u8
    )
}

fn decode(s: &str) -> Option<(Policy, bool)> {
    let v: Vec<u64> = s.split(',').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    let d = |n: u64| (n > 0).then(|| Duration::from_nanos(n));
    match v[..] {
        [t, i, m, s @ 0..=1, w @ 0..=1] => Some((
            Policy {
                ttl: d(t),
                idle: d(i),
                max_life: d(m),
                lock_on_sleep: s == 1,
            },
            w == 1,
        )),
        _ => None,
    }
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

/// Starts a worker serving `vault` at `mnt`; returns how many files are
/// hidden by a folder of the same name.
pub fn start(vault: &Path, mnt: &Path, id: &crate::crypto::kem::Identity, policy: &Policy, writable: bool) -> Result<usize> {
    let sock = socket_path(mnt)?;
    if UnixStream::connect(&sock).is_ok() {
        crate::bail!("{} is already mounted", mnt.display());
    }
    let exe = std::env::current_exe().map_err(|e| Error::new(format!("cannot find this executable: {}", crate::util::io_reason(&e))))?;
    let abs = |p: &Path| crate::agent::go_abs(p).map_err(|e| Error::io("abs", p, &e));
    let mut c = std::process::Command::new(exe);
    c.arg(MOUNT_CMD)
        .arg(abs(vault)?)
        .arg(abs(mnt)?)
        .arg(&sock)
        .arg(encode(policy, writable));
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

/// Sends one control line to the mount at `mnt`; returns its reply.
pub fn control(mnt: &Path, line: &str) -> Result<String> {
    control_socket(&socket_path(mnt)?, line).map_err(|_| Error::new(format!("{} is not mounted", mnt.display())))
}

fn control_socket(sock: &Path, line: &str) -> std::io::Result<String> {
    let mut c = UnixStream::connect(sock)?;
    c.set_read_timeout(Some(Duration::from_secs(10)))?;
    c.set_write_timeout(Some(TIMEOUT))?;
    c.write_all(format!("{line}\n").as_bytes())?;
    let mut r = String::new();
    std::io::BufReader::new(c.take(LINE as u64)).read_line(&mut r)?;
    Ok(r.trim_end().to_string())
}

/// One mount as `status` reports it.
pub struct Status {
    pub mountpoint: PathBuf,
    /// Seconds left, or `None` without a countdown.
    pub left: Option<u64>,
    pub idle: Option<u64>,
    pub lock_on_sleep: bool,
    pub writable: bool,
}

impl Status {
    fn parse(s: &str) -> Option<Status> {
        let f: Vec<&str> = s.split('\t').collect();
        let [m, left, idle, sleep, rw] = f[..] else { return None };
        let n = |v: &str| if v == "-" { Some(None) } else { v.parse().ok().map(Some) };
        Some(Status {
            mountpoint: PathBuf::from(m),
            left: n(left)?,
            idle: n(idle)?,
            lock_on_sleep: sleep == "1",
            writable: rw == "1",
        })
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
        let _ = self.vfs.lock().unwrap_or_else(|e| e.into_inner()).commit_all(&live);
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

fn serve(vault: &Path, mnt: &Path, sock: &Path, policy: &str, report: &dyn Fn(&str)) -> Result<()> {
    use crate::platform::memory::{LockedBuf, harden_process};
    let (policy, writable) = decode(policy).ok_or("bad mount policy")?;
    // Out of the caller's session, so closing its terminal does not end us.
    let _ = rustix::process::setsid();
    if std::fs::read(vault.join(MARKER_NAME)).ok().as_deref() != Some(MARKER_CONTENT) {
        crate::bail!("{} is not a vault; run vault init", vault.display());
    }
    // Before the key: a busy vault is refused, never waited for. Writable
    // mounts hold it exclusively, so no other vault command runs meanwhile.
    let lock_path = vault.join(crate::platform::lock::LOCK_NAME);
    let _lock = crate::platform::lock::acquire(&lock_path, writable, &mut || {
        report("the vault is being changed by another vault command; try again when it finishes");
        std::process::exit(1);
    })
    .map_err(|e| Error::io("lock", &lock_path, &e))?;
    harden_process()?;
    let mut secret = LockedBuf::new(2 + crate::crypto::kem::SEED_SIZE)?;
    crate::agent::read_fd0(secret.as_mut_slice()).map_err(|_| Error::new("no key received"))?;
    let session = Arc::new(Session::new(policy, Box::new(crate::session::SystemClock)));
    let id = {
        let s = secret.as_slice();
        crate::crypto::kem::Identity::from_suite_seed(u16::from_be_bytes([s[0], s[1]]), &s[2..]).map_err(Error::new)?
    };
    secret.clear();
    drop(secret);
    let store = Store::open(
        vault,
        id,
        Arc::new(crate::pipeline::Pool::new(crate::pipeline::Pool::default_workers())),
    )?;
    let cat = store.catalogue()?;
    let vfs = Vfs::new(store, cat, CACHE_OBJECTS, writable);
    let hidden = vfs.hidden;
    let vfs = Arc::new(Mutex::new(vfs));
    // Drops decrypted data without waiting for a request in progress.
    let clear = |v: &Mutex<Vfs>| {
        if let Ok(mut v) = v.try_lock() {
            v.clear();
        }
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
        if writable { fuser::MountOption::RW } else { fuser::MountOption::RO },
        fuser::MountOption::NoSuid,
        fuser::MountOption::NoDev,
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
    report(&format!("ok {hidden}"));

    let end = |reason: Reason| -> Result<()> {
        // Revoke first: from here every request is refused.
        session.revoke(reason);
        clear(&vfs);
        unmount(mnt, true);
        let _ = std::fs::remove_file(sock);
        // Exiting closes the FUSE connection even if files are still open.
        std::process::exit(0);
    };
    listener.set_nonblocking(true)?;
    loop {
        if let Some(r) = session.check() {
            return end(r);
        }
        let wait = session.remaining().unwrap_or(Duration::MAX).min(Duration::from_secs(1));
        let t = rustix::time::Timespec {
            tv_sec: wait.as_secs() as i64,
            tv_nsec: wait.subsec_nanos() as _,
        };
        let mut fds = [rustix::event::PollFd::new(&listener, rustix::event::PollFlags::IN)];
        match rustix::event::poll(&mut fds, Some(&t)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => continue,
            Ok(_) => {}
            Err(e) => return Err(std::io::Error::from(e).into()),
        }
        let Ok((c, _)) = listener.accept() else { continue };
        let Some(cmd) = request(&c) else { continue };
        let reply = |s: &str| {
            let _ = (&c).write_all(format!("{s}\n").as_bytes());
        };
        let words: Vec<&str> = cmd.split(' ').collect();
        match words[..] {
            ["status"] => {
                let left = session.remaining().map_or("-".to_string(), |d| d.as_secs().to_string());
                let idle = policy.idle.map_or("-".to_string(), |d| d.as_secs().to_string());
                reply(&format!(
                    "ok {}\t{left}\t{idle}\t{}\t{}",
                    mnt.display(),
                    policy.lock_on_sleep as u8,
                    writable as u8
                ));
            }
            ["extend", secs] => match secs.parse::<u64>() {
                Ok(s) if s > 0 => match session.extend(Duration::from_secs(s)) {
                    Ok(left) => reply(&format!("ok {}", left.as_secs())),
                    Err(e) => reply(&format!("error {e}")),
                },
                _ => reply("error bad duration"),
            },
            ["lock"] => {
                if unmount(mnt, false) {
                    // Unmounted: the session thread commits what is left
                    // (destroy), then ends; the store and key are dropped
                    // (and cleared) with the filesystem. Then revoke.
                    let _ = bg.join();
                    session.revoke(Reason::Locked);
                    let _ = std::fs::remove_file(sock);
                    reply("ok");
                    drop(c);
                    return Ok(());
                }
                reply("error files are open in the mount; close them, or use vault unmount --emergency");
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
    line.strip_suffix('\n').map(str::to_string)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy_round_trips() {
        let p = Policy {
            ttl: Some(Duration::from_secs(3600)),
            idle: None,
            max_life: Some(Duration::from_millis(1500)),
            lock_on_sleep: true,
        };
        assert_eq!(decode(&encode(&p, true)), Some((p, true)));
        assert_eq!(decode(&encode(&Policy::default(), false)), Some((Policy::default(), false)));
        for bad in ["", "1,2,3", "1,2,3,1", "1,2,3,2,0", "a,0,0,0,0", "1,2,3,1,2", "1,2,3,1,0,6"] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn status_parses() {
        let s = Status::parse("/home/a/Private\t125\t-\t1\t1").unwrap();
        assert_eq!(
            (s.mountpoint, s.left, s.idle, s.lock_on_sleep, s.writable),
            (PathBuf::from("/home/a/Private"), Some(125), None, true, true)
        );
        let s = Status::parse("/m\t-\t900\t0\t0").unwrap();
        assert_eq!((s.left, s.idle, s.lock_on_sleep, s.writable), (None, Some(900), false, false));
        for bad in ["/m", "/m\t1\t2\t1", "/m\tx\t-\t1\t1", "/m\t1\t-\t1\t1\textra"] {
            assert!(Status::parse(bad).is_none(), "{bad:?}");
        }
    }
}
