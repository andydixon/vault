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
use crate::vfs::{Node, Reader, Tree};
use std::ffi::OsStr;
use std::io::{BufRead, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::sync::Arc;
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

fn encode(p: &Policy) -> String {
    let n = |d: Option<Duration>| d.map_or(0, |d| d.as_nanos() as u64);
    format!("{},{},{},{}", n(p.ttl), n(p.idle), n(p.max_life), p.lock_on_sleep as u8)
}

fn decode(s: &str) -> Option<Policy> {
    let v: Vec<u64> = s.split(',').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    let d = |n: u64| (n > 0).then(|| Duration::from_nanos(n));
    match v[..] {
        [t, i, m, s @ 0..=1] => Some(Policy {
            ttl: d(t),
            idle: d(i),
            max_life: d(m),
            lock_on_sleep: s == 1,
        }),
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
pub fn start(vault: &Path, mnt: &Path, id: &crate::crypto::kem::Identity, policy: &Policy) -> Result<usize> {
    let sock = socket_path(mnt)?;
    if UnixStream::connect(&sock).is_ok() {
        crate::bail!("{} is already mounted", mnt.display());
    }
    let exe = std::env::current_exe().map_err(|e| Error::new(format!("cannot find this executable: {}", crate::util::io_reason(&e))))?;
    let abs = |p: &Path| crate::agent::go_abs(p).map_err(|e| Error::io("abs", p, &e));
    let mut c = std::process::Command::new(exe);
    c.arg(MOUNT_CMD).arg(abs(vault)?).arg(abs(mnt)?).arg(&sock).arg(encode(policy));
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
}

impl Status {
    fn parse(s: &str) -> Option<Status> {
        let f: Vec<&str> = s.split('\t').collect();
        let [m, left, idle, sleep] = f[..] else { return None };
        let n = |v: &str| if v == "-" { Some(None) } else { v.parse().ok().map(Some) };
        Some(Status {
            mountpoint: PathBuf::from(m),
            left: n(left)?,
            idle: n(idle)?,
            lock_on_sleep: sleep == "1",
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
    tree: Tree,
    reader: Arc<Reader>,
    session: Arc<Session>,
    uid: u32,
    gid: u32,
}

const TTL: Duration = Duration::from_secs(1);

impl Fs {
    fn attr(&self, ino: u64) -> Option<fuser::FileAttr> {
        let (kind, size, perm, mtime) = match self.tree.node(ino)? {
            Node::Dir { .. } => (fuser::FileType::Directory, 0, 0o555, std::time::UNIX_EPOCH),
            Node::File { rec, .. } => (
                fuser::FileType::RegularFile,
                rec.size,
                (rec.mode & 0o555) as u16,
                rec.modified.to_system(),
            ),
        };
        Some(fuser::FileAttr {
            ino: fuser::INodeNo(ino),
            size,
            blocks: size.div_ceil(512),
            atime: mtime,
            mtime,
            ctime: mtime,
            crtime: mtime,
            kind,
            perm,
            nlink: if kind == fuser::FileType::Directory { 2 } else { 1 },
            uid: self.uid,
            gid: self.gid,
            rdev: 0,
            blksize: 4096,
            flags: 0,
        })
    }

    fn admit(&self) -> std::result::Result<(), fuser::Errno> {
        self.session.admit().map_err(|_| fuser::Errno::EACCES)
    }
}

impl fuser::Filesystem for Fs {
    fn lookup(&self, _: &fuser::Request, parent: fuser::INodeNo, name: &OsStr, reply: fuser::ReplyEntry) {
        if let Err(e) = self.admit() {
            return reply.error(e);
        }
        match name.to_str().and_then(|n| self.tree.lookup(parent.0, n)).and_then(|i| self.attr(i)) {
            Some(a) => reply.entry(&TTL, &a, fuser::Generation(0)),
            None => reply.error(fuser::Errno::ENOENT),
        }
    }

    fn getattr(&self, _: &fuser::Request, ino: fuser::INodeNo, _: Option<fuser::FileHandle>, reply: fuser::ReplyAttr) {
        if let Err(e) = self.admit() {
            return reply.error(e);
        }
        match self.attr(ino.0) {
            Some(a) => reply.attr(&TTL, &a),
            None => reply.error(fuser::Errno::ENOENT),
        }
    }

    fn open(&self, _: &fuser::Request, ino: fuser::INodeNo, _: fuser::OpenFlags, _: bool, reply: fuser::ReplyOpen) {
        if let Err(e) = self.admit() {
            return reply.error(e);
        }
        match self.tree.node(ino.0) {
            Some(Node::File { .. }) => reply.opened(fuser::FileHandle(0), fuser::FopenFlags::FOPEN_DIRECT_IO),
            Some(Node::Dir { .. }) => reply.error(fuser::Errno::EISDIR),
            None => reply.error(fuser::Errno::ENOENT),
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
        if let Err(e) = self.admit() {
            return reply.error(e);
        }
        let Some(Node::File { rec, .. }) = self.tree.node(ino.0) else {
            return reply.error(fuser::Errno::ENOENT);
        };
        match self.reader.read(rec, offset, size) {
            // Admitted again: nothing is published after the session ends.
            Ok(data) => match self.admit() {
                Ok(()) => reply.data(&data),
                Err(e) => reply.error(e),
            },
            Err(_) => reply.error(fuser::Errno::EIO),
        }
    }

    fn opendir(&self, _: &fuser::Request, ino: fuser::INodeNo, _: fuser::OpenFlags, reply: fuser::ReplyOpen) {
        if let Err(e) = self.admit() {
            return reply.error(e);
        }
        match self.tree.children(ino.0) {
            Some(_) => reply.opened(fuser::FileHandle(0), fuser::FopenFlags::empty()),
            None => reply.error(fuser::Errno::ENOTDIR),
        }
    }

    fn readdir(&self, _: &fuser::Request, ino: fuser::INodeNo, _: fuser::FileHandle, offset: u64, mut reply: fuser::ReplyDirectory) {
        if let Err(e) = self.admit() {
            return reply.error(e);
        }
        let (Some(children), Some(Node::Dir { parent, .. })) = (self.tree.children(ino.0), self.tree.node(ino.0)) else {
            return reply.error(fuser::Errno::ENOTDIR);
        };
        let dots = [(ino.0, "."), (*parent, "..")].into_iter();
        let entries = dots.chain(children.iter().map(|(n, &i)| (i, n.as_str())));
        for (k, (i, name)) in entries.enumerate().skip(offset as usize) {
            let kind = match self.tree.node(i) {
                Some(Node::File { .. }) => fuser::FileType::RegularFile,
                _ => fuser::FileType::Directory,
            };
            if reply.add(fuser::INodeNo(i), k as u64 + 1, kind, name) {
                break;
            }
        }
        reply.ok();
    }

    fn statfs(&self, _: &fuser::Request, _: fuser::INodeNo, reply: fuser::ReplyStatfs) {
        if let Err(e) = self.admit() {
            return reply.error(e);
        }
        reply.statfs(0, 0, 0, self.tree.len() as u64, 0, 4096, 255, 4096);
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
    let policy = decode(policy).ok_or("bad mount policy")?;
    // Out of the caller's session, so closing its terminal does not end us.
    let _ = rustix::process::setsid();
    if std::fs::read(vault.join(MARKER_NAME)).ok().as_deref() != Some(MARKER_CONTENT) {
        crate::bail!("{} is not a vault; run vault init", vault.display());
    }
    // Before the key: a busy vault is refused, never waited for.
    let lock_path = vault.join(crate::platform::lock::LOCK_NAME);
    let _lock = crate::platform::lock::acquire(&lock_path, false, &mut || {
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
    let tree = Tree::build(store.catalogue()?.into_current());
    let hidden = tree.hidden;
    let reader = Arc::new(Reader::new(store, CACHE_OBJECTS));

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
        tree,
        reader: Arc::clone(&reader),
        session: Arc::clone(&session),
        uid: rustix::process::getuid().as_raw(),
        gid: rustix::process::getgid().as_raw(),
    };
    let mut config = fuser::Config::default();
    config.mount_options = vec![
        fuser::MountOption::FSName("vault".into()),
        fuser::MountOption::Subtype("vault".into()),
        fuser::MountOption::RO,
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
        reader.clear();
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
                reply(&format!("ok {}\t{left}\t{idle}\t{}", mnt.display(), policy.lock_on_sleep as u8));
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
                    session.revoke(Reason::Locked);
                    reader.clear();
                    let _ = std::fs::remove_file(sock);
                    reply("ok");
                    drop(c);
                    // Unmounted: the session thread ends; the store and key
                    // are dropped (and cleared) with the filesystem.
                    let _ = bg.join();
                    return Ok(());
                }
                reply("error files are open in the mount; close them, or use vault unmount --emergency");
            }
            ["emergency"] => {
                // Revoked before the reply, so nothing is served after it.
                session.revoke(Reason::Emergency);
                reader.clear();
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
        assert_eq!(decode(&encode(&p)), Some(p));
        assert_eq!(decode(&encode(&Policy::default())), Some(Policy::default()));
        for bad in ["", "1,2,3", "1,2,3,2", "a,0,0,0", "1,2,3,4,5"] {
            assert_eq!(decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn status_parses() {
        let s = Status::parse("/home/a/Private\t125\t-\t1").unwrap();
        assert_eq!(
            (s.mountpoint, s.left, s.idle, s.lock_on_sleep),
            (PathBuf::from("/home/a/Private"), Some(125), None, true)
        );
        let s = Status::parse("/m\t-\t900\t0").unwrap();
        assert_eq!((s.left, s.idle, s.lock_on_sleep), (None, Some(900), false));
        for bad in ["/m", "/m\t1\t2", "/m\tx\t-\t1", "/m\t1\t-\t1\textra"] {
            assert!(Status::parse(bad).is_none(), "{bad:?}");
        }
    }
}
