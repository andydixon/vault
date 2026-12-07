// SPDX-License-Identifier: GPL-3.0-or-later

//! The real binaries, end to end: the Rust CLI on its own, and the Rust
//! and Go CLIs sharing one key, one vault, one lock and one agent.
// The lock and agent tests are Unix-only; their imports are unused elsewhere.
#![cfg_attr(not(unix), allow(unused_imports))]

mod common;

use std::io::Write;
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

const RUST: &str = env!("CARGO_BIN_EXE_vault");
const REAL: &str = "real passphrase for tests";
const DECOY: &str = "decoy passphrase for tests";

struct Env {
    dir: PathBuf,
}

impl Env {
    fn new(tag: &str) -> Env {
        // Not temp_dir(): macOS's long $TMPDIR pushes the agent socket path
        // past SUN_LEN.
        #[cfg(unix)]
        let base = PathBuf::from("/tmp");
        #[cfg(not(unix))]
        let base = std::env::temp_dir();
        let dir = base.join(format!(
            "vault-cli-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(dir.join("run")).unwrap();
        Env { dir }
    }

    fn cmd(&self, bin: &str, pass: Option<&str>) -> Command {
        let mut c = Command::new(bin);
        c.current_dir(&self.dir)
            .env_remove("VAULT_PASSPHRASE")
            .env_remove("VAULT_DECOY_PASSPHRASE")
            .env("VAULT_KEY", self.dir.join("key"))
            .env("VAULT_DIR", self.dir.join("store"))
            .env("XDG_RUNTIME_DIR", self.dir.join("run"))
            .stdin(Stdio::null());
        if let Some(p) = pass {
            c.env("VAULT_PASSPHRASE", p);
        }
        // No console, as Unix tests have no terminal: CI runners have a
        // hidden one, where a prompt would wait forever.
        #[cfg(windows)]
        std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0000_0008); // DETACHED_PROCESS
        c
    }

    fn run(&self, bin: &str, pass: Option<&str>, args: &[&str]) -> Output {
        self.cmd(bin, pass).args(args).output().unwrap()
    }

    /// Runs and insists on success, returning stdout.
    fn ok(&self, bin: &str, pass: Option<&str>, args: &[&str]) -> String {
        let o = self.run(bin, pass, args);
        assert!(o.status.success(), "{bin} {args:?} failed: {}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8(o.stdout).unwrap()
    }

    fn names(&self, bin: &str, pass: &str) -> Vec<String> {
        self.ok(bin, Some(pass), &["list"]).lines().map(|l| l[30..].to_string()).collect()
    }

    fn write(&self, rel: &str, body: &[u8]) -> PathBuf {
        let p = self.dir.join(rel);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(&p, body).unwrap();
        p
    }

    fn get(&self, bin: &str, pass: &str, name: &str) -> Vec<u8> {
        let out = format!("out-{}", self.dir.read_dir().unwrap().count());
        self.ok(bin, Some(pass), &["get", name, "-o", &out]);
        std::fs::read(self.dir.join(out)).unwrap()
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = Command::new(RUST)
            .arg("lock")
            .env("VAULT_KEY", self.dir.join("key"))
            .env("XDG_RUNTIME_DIR", self.dir.join("run"))
            .output();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn genkey(e: &Env, bin: &str, decoy: bool) {
    let mut c = e.cmd(bin, Some(REAL));
    if decoy {
        c.env("VAULT_DECOY_PASSPHRASE", DECOY);
    }
    let o = c.arg("genkey").output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

fn pattern(n: usize, salt: u8) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(31) ^ salt).collect()
}

/// One implementation creates the key and vault and adds files; the other
/// lists, reads, copies, moves and removes them, and the first checks the
/// result. Decoy files stay invisible to the real passphrase and back.
fn lifecycle(maker: &str, user: &str) {
    let e = Env::new("life");
    genkey(&e, maker, true);
    // VAULT 2, the format both read; the Go version has no --format.
    let init: &[&str] = if maker == RUST { &["init", "--format", "2"] } else { &["init"] };
    e.ok(maker, Some(REAL), init);
    let big = pattern(4 << 20, 1); // two objects
    e.write("in/big.bin", &big);
    e.write("in/sub/small.txt", b"small");
    e.write("in/sub/empty", b"");
    e.ok(maker, Some(REAL), &["add", "in", "docs"]);
    e.write("decoy.txt", b"shopping");
    e.ok(maker, Some(DECOY), &["add", "decoy.txt"]);

    assert_eq!(
        e.names(user, REAL),
        ["docs/in/big.bin", "docs/in/sub/empty", "docs/in/sub/small.txt"]
    );
    assert_eq!(e.names(user, DECOY), ["decoy.txt"]);
    assert_eq!(e.get(user, REAL, "docs/in/big.bin"), big);
    assert_eq!(e.get(user, REAL, "docs/in/sub/empty"), b"");
    e.ok(user, Some(REAL), &["cp", "-r", "docs/in", "copy"]);
    e.ok(user, Some(REAL), &["mv", "docs/in/sub/small.txt", "moved.txt"]);
    e.ok(user, Some(REAL), &["rm", "-rf", "docs"]);
    e.write("new.txt", b"from the other side");
    e.ok(user, Some(REAL), &["add", "new.txt", "/x/"]);

    // The copies still hold data whose originals were removed.
    assert_eq!(
        e.names(maker, REAL),
        ["copy/big.bin", "copy/sub/empty", "copy/sub/small.txt", "moved.txt", "x/new.txt"]
    );
    assert_eq!(e.get(maker, REAL, "copy/big.bin"), big);
    assert_eq!(e.get(maker, REAL, "moved.txt"), b"small");
    assert_eq!(e.get(maker, REAL, "x/new.txt"), b"from the other side");
    assert_eq!(e.names(maker, DECOY), ["decoy.txt"]);
    assert_eq!(e.get(maker, DECOY, "decoy.txt"), b"shopping");
}

#[test]
fn rust_lifecycle() {
    lifecycle(RUST, RUST);
}

#[test]
fn go_made_rust_used() {
    let Some(go) = common::go_oracle() else {
        return common::skip("no Go oracle");
    };
    lifecycle(go.to_str().unwrap(), RUST);
}

#[test]
fn rust_made_go_used() {
    let Some(go) = common::go_oracle() else {
        return common::skip("no Go oracle");
    };
    lifecycle(RUST, go.to_str().unwrap());
}

/// Boundary sizes written by one implementation read back by the other.
#[test]
fn boundary_sizes_interop() {
    let Some(go) = common::go_oracle() else {
        return common::skip("no Go oracle");
    };
    let go = go.to_str().unwrap();
    let e = Env::new("bounds");
    genkey(&e, RUST, false);
    e.ok(go, Some(REAL), &["init"]);
    let data = (4 << 20) - 16;
    let sizes = [0, 1, 65535, 65536 - 16, 65536, data - 1, data, data + 1];
    for (i, &n) in sizes.iter().enumerate() {
        let bin = if i % 2 == 0 { RUST } else { go };
        let p = e.write(&format!("f{i}"), &pattern(n, i as u8));
        e.ok(bin, Some(REAL), &["add", p.to_str().unwrap()]);
    }
    for (i, &n) in sizes.iter().enumerate() {
        let bin = if i % 2 == 0 { go } else { RUST };
        assert_eq!(e.get(bin, REAL, &format!("f{i}")), pattern(n, i as u8), "size {n}");
    }
}

#[test]
fn errors_and_messages() {
    let e = Env::new("errors");
    let o = e.run(RUST, Some(REAL), &["list"]);
    assert_eq!(o.status.code(), Some(1));
    let msg = String::from_utf8_lossy(&o.stderr);
    assert!(msg.starts_with("vault: open "), "{msg}");
    genkey(&e, RUST, false);
    let o = e.run(RUST, Some("wrong"), &["list"]);
    assert_eq!(String::from_utf8_lossy(&o.stderr), "vault: incorrect passphrase\n");
    let o = e.run(RUST, Some(REAL), &["list"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("is not a vault; run vault init"));
    e.ok(RUST, Some(REAL), &["init", "--format", "2"]);
    let o = e.run(RUST, Some(REAL), &["init"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("is already a vault"));
    let o = e.run(RUST, None, &[]);
    assert_eq!(o.status.code(), Some(2));
    let o = e.run(RUST, Some(REAL), &["get"]);
    // A usage error is the error and a pointer, not the whole usage text.
    assert_eq!(
        String::from_utf8_lossy(&o.stderr),
        "vault: wrong number of arguments for get\nrun 'vault help' for usage\n"
    );
    // Help that was asked for goes to standard output and succeeds.
    let o = e.run(RUST, Some(REAL), &["get", "--help"]);
    assert_eq!(o.status.code(), Some(0));
    assert!(String::from_utf8_lossy(&o.stdout).starts_with("Usage:") && o.stderr.is_empty());
    // A flag starting with a multi-byte character is refused, not a panic.
    let o = e.run(RUST, Some(REAL), &["list", "-\u{e9}"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).starts_with("vault: flag provided but not defined: -\u{e9}\n"));
    // --dry-run is refused where it would be ignored: rm must not delete.
    e.write("dry.txt", b"keep me");
    e.ok(RUST, Some(REAL), &["add", "dry.txt"]);
    let o = e.run(RUST, Some(REAL), &["rm", "--dry-run", "dry.txt"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).starts_with("vault: rm has no --dry-run; nothing was done\n"));
    assert!(e.ok(RUST, Some(REAL), &["list"]).contains("dry.txt"));
    // Everything after "--" is a name, however it looks.
    let o = e.run(RUST, Some(REAL), &["mv", "--", "-a", "-b"]);
    assert_eq!(String::from_utf8_lossy(&o.stderr), "vault: -a: not in the vault\n");
    let o = e.run(RUST, Some(REAL), &["frobnicate"]);
    assert!(String::from_utf8_lossy(&o.stderr).starts_with("vault: unknown command \"frobnicate\""));
    let o = e.run(RUST, Some(""), &["list"]);
    assert_eq!(String::from_utf8_lossy(&o.stderr), "vault: VAULT_PASSPHRASE is set but empty\n");
    let o = e.run(RUST, Some(REAL), &["get", "missing"]);
    assert_eq!(String::from_utf8_lossy(&o.stderr), "vault: missing: not in the vault\n");
    let p = e.write("f", b"data");
    e.ok(RUST, Some(REAL), &["add", p.to_str().unwrap()]);
    e.write("exists", b"keep");
    let o = e.run(RUST, Some(REAL), &["get", "f", "-o", "exists"]);
    assert_eq!(String::from_utf8_lossy(&o.stderr), "vault: exists already exists\n");
    assert_eq!(std::fs::read(e.dir.join("exists")).unwrap(), b"keep");
    // Diagnostics are lower-case and never end in a full stop.
    for args in [
        &["rm", "nope"][..],
        &["mv", "a", "b"],
        &["ls", "nope"],
        &["--workers", "0", "list"],
        &["init", "--filler", "2X"],
    ] {
        let o = e.run(RUST, Some(REAL), args);
        let m = String::from_utf8_lossy(&o.stderr).lines().next().unwrap_or_default().to_string();
        assert!(
            m.starts_with("vault: ") && !m.ends_with('.') && m.chars().nth(7).is_some_and(|c| !c.is_uppercase()),
            "{args:?}: {m}"
        );
    }
}

#[test]
fn migrate_deletes_only_stored_originals() {
    let e = Env::new("migrate");
    genkey(&e, RUST, false);
    e.ok(RUST, Some(REAL), &["init", "--format", "2"]);
    e.write("tree/a/x", b"x");
    e.write("tree/y", b"y");
    e.ok(RUST, Some(REAL), &["migrate", "tree", "m"]);
    assert!(!e.dir.join("tree").exists(), "emptied directories should go");
    assert_eq!(e.names(RUST, REAL), ["m/tree/a/x", "m/tree/y"]);
    // A second migrate over existing names, without a terminal, is refused.
    e.write("tree/y", b"y2");
    let o = e.run(RUST, Some(REAL), &["migrate", "tree", "m"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("migrate cancelled; nothing changed"));
    assert!(e.dir.join("tree/y").exists());
    e.ok(RUST, Some(REAL), &["migrate", "--yes", "tree", "m"]);
    assert_eq!(e.get(RUST, REAL, "m/tree/y"), b"y2");
    // Never the vault or the key.
    let o = e.run(RUST, Some(REAL), &["add", "store"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("is the vault or its key"));
    // Nor anything inside the vault: migrating its records would delete them.
    let before = e.names(RUST, REAL);
    let o = e.run(RUST, Some(REAL), &["migrate", "--yes", "store/records"]);
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("is inside the vault"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert_eq!(e.names(RUST, REAL), before);
}

#[cfg(unix)]
#[test]
fn absorb_from_stdin() {
    let e = Env::new("absorb");
    genkey(&e, RUST, false);
    e.ok(RUST, Some(REAL), &["init", "--format", "2"]);
    let mut tw = tar::Builder::new(Vec::new());
    let mut h = tar::Header::new_ustar();
    h.set_size(5);
    h.set_mode(0o640);
    h.set_mtime(1_600_000_000);
    tw.append_data(&mut h, "dir/a.txt", &b"hello"[..]).unwrap();
    let t = tw.into_inner().unwrap();
    let mut c = e
        .cmd(RUST, Some(REAL))
        .args(["absorb", "in"])
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.take().unwrap().write_all(&t).unwrap();
    let o = c.wait_with_output().unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(String::from_utf8_lossy(&o.stderr), "added in/dir/a.txt\n");
    assert_eq!(e.get(RUST, REAL, "in/dir/a.txt"), b"hello");
    let o = e.run(RUST, Some(REAL), &["absorb"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("nothing to absorb"));
}

/// `absorb` on a VAULT 3 vault: every file lands, a truncated archive
/// keeps the files before the break and none of the broken one, and
/// `verify --repair -f` runs.
#[cfg(unix)]
#[test]
fn v3_absorb_from_stdin() {
    let e = Env::new("v3-absorb");
    genkey(&e, RUST, false);
    e.ok(RUST, None, &["init", "--format", "3"]);
    let mut tw = tar::Builder::new(Vec::new());
    for (name, body) in [("dir/a.txt", &b"hello"[..]), ("dir/sub/b.bin", &[7u8; 70_000][..])] {
        let mut h = tar::Header::new_ustar();
        h.set_size(body.len() as u64);
        h.set_mode(0o640);
        h.set_mtime(1_600_000_000);
        tw.append_data(&mut h, name, body).unwrap();
    }
    let t = tw.into_inner().unwrap();
    let feed = |data: &[u8]| {
        let mut c = e
            .cmd(RUST, Some(REAL))
            .args(["absorb", "in"])
            .stdin(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        c.stdin.take().unwrap().write_all(data).unwrap();
        c.wait_with_output().unwrap()
    };
    let o = feed(&t);
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(stderr(&o), "added in/dir/a.txt\nadded in/dir/sub/b.bin\n");
    assert_eq!(e.get(RUST, REAL, "in/dir/a.txt"), b"hello");
    assert_eq!(e.get(RUST, REAL, "in/dir/sub/b.bin"), vec![7u8; 70_000]);
    // Cut inside the second file: the first is replaced, the second keeps
    // its old content.
    e.ok(RUST, Some(REAL), &["rm", "-f", "--permanent", "in/dir/sub/b.bin"]);
    let o = feed(&t[..512 * 3 + 30_000]);
    assert!(!o.status.success() && stderr(&o).contains("archive ends early"), "{}", stderr(&o));
    assert_eq!(e.ok(RUST, Some(REAL), &["ls", "in/dir"]), "a.txt\nsub/\n");
    assert_eq!(e.ok(RUST, Some(REAL), &["ls", "in/dir/sub"]), "");
    assert!(e.ok(RUST, Some(REAL), &["capabilities"]).contains("yes  add URL, mirror, absorb"));
    e.ok(RUST, Some(REAL), &["verify", "--repair", "-f"]);
}

/// Starts `absorb` and feeds it one byte: it takes the exclusive lock and
/// then holds it until its standard input closes or it is killed. The
/// caller kills and waits for it.
#[cfg(unix)]
#[allow(clippy::zombie_processes)]
fn hold_lock(e: &Env, bin: &str) -> Child {
    let mut c = e
        .cmd(bin, Some(REAL))
        .arg("absorb")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    c.stdin.as_mut().unwrap().write_all(b"\0").unwrap();
    // Wait until the lock file is held exclusively: probe with our own
    // fcntl lock attempt from this process.
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if locked_exclusively(&e.dir.join("store/.lock")) {
            return c;
        }
        assert!(Instant::now() < deadline, "holder never took the lock");
        std::thread::sleep(Duration::from_millis(50));
    }
}

#[cfg(unix)]
fn locked_exclusively(p: &Path) -> bool {
    use rustix::fs::{FlockOperation, fcntl_lock};
    let Ok(f) = std::fs::OpenOptions::new().read(true).write(true).open(p) else {
        return false;
    };
    match fcntl_lock(&f, FlockOperation::NonBlockingLockShared) {
        Ok(()) => false,
        Err(_) => true,
    }
}

/// A reader of one implementation waits for a writer of the other, and
/// proceeds once the writer dies.
#[cfg(unix)]
fn lock_contention(holder: &str, waiter: &str) {
    let e = Env::new("lock");
    genkey(&e, RUST, false);
    e.ok(RUST, Some(REAL), &["init", "--format", "2"]);
    let mut h = hold_lock(&e, holder);
    let mut w = e
        .cmd(waiter, Some(REAL))
        .arg("list")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Wait (however long unlocking takes on a busy machine) until the
    // reader says it is blocked on the lock, and is still running.
    let mut err = w.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::Read;
        let mut all = Vec::new();
        let mut buf = [0u8; 256];
        while let Ok(n) = err.read(&mut buf) {
            if n == 0 {
                break;
            }
            all.extend_from_slice(&buf[..n]);
            if String::from_utf8_lossy(&all).contains("waiting for another vault process to finish") {
                let _ = tx.send(());
            }
        }
    });
    rx.recv_timeout(Duration::from_secs(120))
        .expect("reader never reported waiting for the lock");
    std::thread::sleep(Duration::from_millis(300));
    assert!(w.try_wait().unwrap().is_none(), "reader did not wait for the writer");
    h.kill().unwrap(); // death releases the lock
    let _ = h.wait();
    let o = w.wait_with_output().unwrap();
    assert!(o.status.success(), "reader failed after the writer died");
}

#[cfg(unix)]
#[test]
fn lock_rust_waits_for_go() {
    let Some(go) = common::go_oracle() else {
        return common::skip("no Go oracle");
    };
    lock_contention(go.to_str().unwrap(), RUST);
}

#[cfg(unix)]
#[test]
fn lock_go_waits_for_rust() {
    let Some(go) = common::go_oracle() else {
        return common::skip("no Go oracle");
    };
    lock_contention(RUST, go.to_str().unwrap());
}

/// `backup create` and `backup prune` wait while another process holds
/// the backup directory's lock, change nothing meanwhile, and finish once
/// it is released.
#[cfg(unix)]
#[test]
fn backup_waits_for_destination_lock() {
    use rustix::fs::{FlockOperation, fcntl_lock};
    let e = Env::new("backup-lock");
    genkey(&e, RUST, false);
    e.ok(RUST, Some(REAL), &["init"]);
    e.ok(RUST, None, &["backup", "create", "bk"]);
    let generations = || {
        let mut g: Vec<_> = std::fs::read_dir(e.dir.join("bk/generations"))
            .unwrap()
            .map(|f| f.unwrap().file_name().into_string().unwrap())
            .collect();
        g.sort();
        g
    };
    // This process is the other writer: fcntl locks exclude per process.
    let lock = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(e.dir.join("bk/.lock"))
        .unwrap();
    let steps: [(&[&str], &[&str]); 2] = [
        (&["backup", "create", "bk"], &["1.json", "2.json"]),
        (&["backup", "prune", "bk", "--keep", "1"], &["2.json"]),
    ];
    for (args, after) in steps {
        let before = generations();
        fcntl_lock(&lock, FlockOperation::NonBlockingLockExclusive).unwrap();
        let mut w = e.cmd(RUST, None).args(args).stderr(Stdio::piped()).spawn().unwrap();
        let mut err = w.stderr.take().unwrap();
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            use std::io::Read;
            let mut all = Vec::new();
            let mut buf = [0u8; 256];
            while let Ok(n) = err.read(&mut buf) {
                if n == 0 {
                    break;
                }
                all.extend_from_slice(&buf[..n]);
                if String::from_utf8_lossy(&all).contains("waiting for another backup process to finish") {
                    let _ = tx.send(());
                }
            }
        });
        rx.recv_timeout(Duration::from_secs(120))
            .unwrap_or_else(|_| panic!("{args:?} never reported waiting for the lock"));
        std::thread::sleep(Duration::from_millis(300));
        assert!(w.try_wait().unwrap().is_none(), "{args:?} did not wait");
        assert_eq!(generations(), before, "{args:?} changed the backup while it was locked");
        fcntl_lock(&lock, FlockOperation::Unlock).unwrap();
        assert!(w.wait().unwrap().success(), "{args:?} failed after the lock was released");
        assert_eq!(generations(), after, "{args:?}");
    }
    e.ok(RUST, None, &["backup", "verify", "bk"]);
}

#[cfg(unix)]
#[test]
fn lock_rust_waits_for_rust() {
    lock_contention(RUST, RUST);
}

/// `unlock` re-executes the binary as an agent that serves the key
/// without the passphrase, to either implementation.
#[cfg(unix)]
fn agent_roundtrip(starter: &str, client: &str) {
    let e = Env::new("agent");
    genkey(&e, RUST, false);
    e.ok(RUST, Some(REAL), &["init", "--format", "2"]);
    e.ok(starter, Some(REAL), &["unlock", "--for", "1m"]);
    // No passphrase in the environment, no terminal: only the agent can help.
    let out = e.ok(client, None, &["list"]);
    assert_eq!(out, "");
    let o = e.run(client, None, &["lock"]);
    assert_eq!(String::from_utf8_lossy(&o.stderr), "locked\n");
    let o = e.run(client, None, &["list"]);
    assert!(!o.status.success(), "key still available after lock");
    let o = e.run(client, None, &["lock"]);
    assert_eq!(String::from_utf8_lossy(&o.stderr), "nothing was unlocked\n");
}

#[cfg(unix)]
#[test]
fn agent_rust() {
    agent_roundtrip(RUST, RUST);
}

#[cfg(unix)]
#[test]
fn agent_go_client_rust_agent() {
    let Some(go) = common::go_oracle() else {
        return common::skip("no Go oracle");
    };
    agent_roundtrip(RUST, go.to_str().unwrap());
}

#[cfg(unix)]
#[test]
fn agent_rust_client_go_agent() {
    let Some(go) = common::go_oracle() else {
        return common::skip("no Go oracle");
    };
    agent_roundtrip(go.to_str().unwrap(), RUST);
}

#[cfg(unix)]
fn agent_pids(sock_dir: &Path) -> Vec<u32> {
    // pgrep, not /proc: macOS has no /proc.
    let o = Command::new("pgrep")
        .args(["-f", &format!("__agent {}", sock_dir.display())])
        .output()
        .unwrap();
    String::from_utf8_lossy(&o.stdout).lines().filter_map(|l| l.parse().ok()).collect()
}

#[cfg(target_os = "linux")]
#[test]
fn agent_hardening_and_expiry() {
    let e = Env::new("agenthard");
    genkey(&e, RUST, false);
    e.ok(RUST, Some(REAL), &["unlock", "--for", "3s"]);
    let pids = agent_pids(&e.dir.join("run"));
    assert_eq!(pids.len(), 1, "exactly one agent process");
    let pid = pids[0];
    // Undumpable: its memory and environment are closed even to us.
    let environ = std::fs::read(format!("/proc/{pid}/environ"));
    assert!(environ.is_err(), "agent environment readable: it is still dumpable");
    assert!(std::fs::read(format!("/proc/{pid}/mem")).is_err());
    // Fixed expiry: gone after its time, with nobody connecting.
    let deadline = Instant::now() + Duration::from_secs(10);
    while std::path::Path::new(&format!("/proc/{pid}")).exists()
        && !std::fs::read_to_string(format!("/proc/{pid}/stat"))
            .unwrap_or_default()
            .contains(") Z")
    {
        assert!(Instant::now() < deadline, "agent outlived its fixed time");
        std::thread::sleep(Duration::from_millis(100));
    }
    let sock_dir = e.dir.join("run").join(format!("vault-{}", rustix::process::getuid().as_raw()));
    assert_eq!(std::fs::read_dir(&sock_dir).unwrap().count(), 0, "socket left behind");
}

#[cfg(unix)]
#[test]
fn agent_idle_extends_and_expires() {
    let e = Env::new("idle");
    genkey(&e, RUST, false);
    e.ok(RUST, Some(REAL), &["init", "--format", "2"]);
    e.ok(RUST, Some(REAL), &["unlock", "--for", "2s", "--idle"]);
    // Fetch the key and stop: with no vault there, a command that got the
    // key from the agent fails at once with "not a vault"; one that did not
    // fails asking for the passphrase. This keeps slow (debug) builds from
    // stretching the gaps between uses.
    let use_key = || {
        let o = e
            .cmd(RUST, None)
            .env("VAULT_DIR", e.dir.join("nowhere"))
            .arg("list")
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stderr).contains("is not a vault")
    };
    for i in 0..4 {
        std::thread::sleep(Duration::from_millis(900));
        assert!(use_key(), "idle agent expired while in use (use {i})"); // each use pushes expiry back
    }
    std::thread::sleep(Duration::from_millis(3500));
    assert!(!use_key(), "idle agent outlived its idle time");
}

/// `status` reports the agent without fetching the key, so polling it does
/// not keep an `--idle` agent alive.
#[cfg(unix)]
#[test]
fn status_does_not_extend_an_idle_agent() {
    let e = Env::new("idlestatus");
    genkey(&e, RUST, false);
    e.ok(RUST, Some(REAL), &["init", "--format", "2"]);
    e.ok(RUST, Some(REAL), &["unlock", "--for", "2s", "--idle"]);
    let status = || String::from_utf8_lossy(&e.cmd(RUST, None).arg("status").output().unwrap().stdout).into_owned();
    assert!(status().contains("agent: unlocked"), "{}", status());
    // Polled well inside the idle time, for well over the idle time.
    for _ in 0..8 {
        std::thread::sleep(Duration::from_millis(500));
        status();
    }
    assert!(status().contains("agent: locked"), "{}", status());
}

#[cfg(unix)]
#[test]
fn agent_start_failures() {
    let e = Env::new("agentfail");
    let sock = e.dir.join("run").join("s");
    // No key on standard input: refuses, says why, exits.
    let o = Command::new(RUST)
        .args(["__agent", sock.to_str().unwrap(), "1m", "fixed"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stdout), "no key received");
    let o = Command::new(RUST)
        .args(["__agent", sock.to_str().unwrap(), "soon", "fixed"])
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert_eq!(String::from_utf8_lossy(&o.stdout), "bad duration or mode");
    assert!(!sock.exists());
    // A stale socket from a dead agent does not stop a new one.
    genkey(&e, RUST, false);
    e.ok(RUST, Some(REAL), &["init", "--format", "2"]);
    e.ok(RUST, Some(REAL), &["unlock"]);
    let pids = agent_pids(&e.dir.join("run"));
    for p in &pids {
        Command::new("kill").args(["-9", &p.to_string()]).status().unwrap();
    }
    std::thread::sleep(Duration::from_millis(200));
    assert!(!e.run(RUST, None, &["list"]).status.success(), "dead agent still answered");
    e.ok(RUST, Some(REAL), &["unlock"]);
    e.ok(RUST, None, &["list"]);
    // A wrong passphrase starts nothing.
    e.ok(RUST, None, &["lock"]);
    assert!(!e.run(RUST, Some("wrong"), &["unlock"]).status.success());
    assert!(agent_pids(&e.dir.join("run")).is_empty());
    // A socket directory that is not private is refused.
    let run2 = e.dir.join("run2");
    std::fs::create_dir_all(run2.join(format!("vault-{}", rustix::process::getuid().as_raw()))).unwrap();
    std::fs::set_permissions(
        run2.join(format!("vault-{}", rustix::process::getuid().as_raw())),
        std::os::unix::fs::PermissionsExt::from_mode(0o755),
    )
    .unwrap();
    let o = e
        .cmd(RUST, Some(REAL))
        .env("XDG_RUNTIME_DIR", &run2)
        .arg("unlock")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&o.stderr).contains("is not a private directory of this user"));
}

#[test]
fn get_recursive_confined() {
    let e = Env::new("getr");
    genkey(&e, RUST, false);
    e.ok(RUST, Some(REAL), &["init", "--format", "2"]);
    e.write("t/a/b/c.txt", b"c");
    e.write("t/a/d.txt", b"d");
    e.ok(RUST, Some(REAL), &["add", "t", "f"]);
    e.ok(RUST, Some(REAL), &["get", "-r", "f/t/a", "-o", "out"]);
    assert_eq!(std::fs::read(e.dir.join("out/b/c.txt")).unwrap(), b"c");
    assert_eq!(std::fs::read(e.dir.join("out/d.txt")).unwrap(), b"d");
    #[cfg(unix)]
    {
        // A symlink planted inside the destination is not followed out.
        let outside = e.dir.join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(e.dir.join("out2")).unwrap();
        std::os::unix::fs::symlink(&outside, e.dir.join("out2/b")).unwrap();
        let o = e.run(RUST, Some(REAL), &["get", "-r", "f/t/a", "-o", "out2"]);
        assert!(!o.status.success());
        assert!(
            String::from_utf8_lossy(&o.stderr).contains("refusing to extract through it"),
            "{}",
            String::from_utf8_lossy(&o.stderr)
        );
        assert_eq!(std::fs::read_dir(&outside).unwrap().count(), 0, "wrote through the symlink");
    }
}

/// Piping `list` into a reader that stops early ends quietly.
#[cfg(unix)]
#[test]
fn broken_pipe_is_quiet() {
    let e = Env::new("pipe");
    genkey(&e, RUST, false);
    e.ok(RUST, Some(REAL), &["init", "--format", "2"]);
    for i in 0..30 {
        let p = e.write(&format!("f/{i:03}"), b"x");
        let _ = p;
    }
    e.ok(RUST, Some(REAL), &["add", "f"]);
    let mut c = e
        .cmd(RUST, Some(REAL))
        .arg("list")
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(c.stdout.take());
    let o = c.wait_with_output().unwrap();
    assert!(
        !String::from_utf8_lossy(&o.stderr).contains("panicked"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
}

/// A crash part-way through writing (the kernel kills vault with SIGXFSZ
/// once it passes a file-size limit) leaves the vault consistent: a file
/// being replaced keeps its old contents, nothing half-written appears, and
/// migrate deletes no original it had not finished storing.
#[cfg(target_os = "linux")]
#[test]
fn crash_mid_write_keeps_the_vault_consistent() {
    if Command::new("prlimit").arg("--version").output().is_err() {
        return common::skip("prlimit not installed");
    }
    let e = Env::new("crash");
    genkey(&e, RUST, false);
    e.ok(RUST, Some(REAL), &["init", "--format", "2"]);
    e.write("v1/f", b"version one");
    e.ok(RUST, Some(REAL), &["add", "v1/f"]);
    let big = pattern(6 << 20, 9);
    e.write("v2/f", &big);
    e.write("tree/a", b"a");
    e.write("tree/b", &big);
    for args in [vec!["add", "v2/f"], vec!["migrate", "--yes", "tree"]] {
        // Objects are about 4 MiB; a 2 MiB file-size limit kills vault while
        // it writes the first one.
        let o = Command::new("prlimit")
            .arg("--fsize=2000000")
            .arg(RUST)
            .args(&args)
            .current_dir(&e.dir)
            .env("VAULT_KEY", e.dir.join("key"))
            .env("VAULT_DIR", e.dir.join("store"))
            .env("VAULT_PASSPHRASE", REAL)
            .output()
            .unwrap();
        assert!(!o.status.success(), "{args:?} survived the size limit");
    }
    assert_eq!(e.get(RUST, REAL, "f"), b"version one", "replace interrupted, old version lost");
    let names = e.names(RUST, REAL);
    assert!(names.iter().all(|n| n == "f" || n == "tree/a"), "half-written entries: {names:?}");
    assert_eq!(
        std::fs::read(e.dir.join("tree/b")).unwrap(),
        big,
        "original deleted before it was stored"
    );
    if names.iter().any(|n| n == "tree/a") {
        assert_eq!(e.get(RUST, REAL, "tree/a"), b"a");
    } else {
        assert!(e.dir.join("tree/a").exists());
    }
    // The vault still works normally afterwards.
    e.ok(RUST, Some(REAL), &["add", "v2/f"]);
    assert_eq!(e.get(RUST, REAL, "f"), big);
}

/// `verify`: clean vault (filler and decoy files are not errors), then a
/// damaged object; JSON shape; no file names unless --names.
#[test]
fn verify_reports_and_exit_status() {
    let e = Env::new("verify");
    genkey(&e, RUST, true);
    e.ok(RUST, Some(REAL), &["init", "--format", "2"]);
    e.write("secret-name.txt", b"some contents");
    e.ok(RUST, Some(REAL), &["add", "secret-name.txt"]);
    e.write("decoy.txt", b"decoy contents");
    e.ok(RUST, Some(DECOY), &["add", "decoy.txt"]);

    let text = e.ok(RUST, Some(REAL), &["verify"]);
    assert!(text.contains("result: ok"), "{text}");
    assert!(!text.contains("secret-name"), "{text}");
    let j: serde_json::Value = serde_json::from_str(&e.ok(RUST, Some(REAL), &["verify", "--json"])).unwrap();
    assert_eq!(j["records"]["readable"], 1);
    assert!(j["records"]["not_readable_with_this_key"].as_u64().unwrap() >= 9);
    assert_eq!(j["objects"]["checked"], 1);
    assert!(j["objects"]["unreferenced"].as_u64().unwrap() >= 9);
    assert_eq!(j["problems"].as_array().unwrap().len(), 0);
    assert_eq!(j["interrupted_replaces"].as_array().unwrap().len(), 0);
    e.ok(RUST, Some(DECOY), &["verify"]);
    let o = e.run(RUST, Some(REAL), &["verify", "--repair", "-f"]);
    assert!(o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("nothing to repair"));
    assert!(!e.run(RUST, Some(REAL), &["verify", "-f"]).status.success(), "-f needs --repair");

    // Damage every object: ours is corrupt, the rest are not ours to judge.
    for p in walk_files(&e.dir.join("store").join("objects")) {
        let mut b = std::fs::read(&p).unwrap();
        let n = b.len() - 10;
        b[n] ^= 1;
        std::fs::write(&p, b).unwrap();
    }
    let o = e.run(RUST, Some(REAL), &["verify", "--json"]);
    assert_eq!(o.status.code(), Some(1));
    let j: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    let p = j["problems"].as_array().unwrap();
    assert_eq!(p.len(), 1);
    assert_eq!(p[0]["class"], "corrupt");
    assert_eq!(p[0]["object"], 0);
    assert!(p[0].get("name").is_none());
    let o = e.run(RUST, Some(REAL), &["verify", "--names"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stdout).contains("secret-name.txt"));
}

fn walk_files(p: &std::path::Path) -> Vec<PathBuf> {
    let mut v = Vec::new();
    for e in std::fs::read_dir(p).unwrap().flatten() {
        if e.file_type().unwrap().is_dir() {
            v.extend(walk_files(&e.path()));
        } else {
            v.push(e.path());
        }
    }
    v
}

// ---------------------------------------------------------------- VAULT 3

const LIFEBOAT: &str = env!("CARGO_BIN_EXE_vault-lifeboat");

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[test]
fn v3_files_directories_history_bin_and_snapshots() {
    let e = Env::new("v3");
    genkey(&e, RUST, true);
    e.ok(RUST, None, &["init", "--format", "3"]);
    assert!(e.ok(RUST, None, &["info"]).contains("format: VAULT 3"));
    assert!(e.ok(RUST, None, &["capabilities"]).contains("yes  snapshots"));
    let big = pattern(3 << 20, 4);
    e.write("in/big.bin", &big);
    e.write("in/sub/small.txt", b"small");
    std::fs::create_dir_all(e.dir.join("in/empty")).unwrap();
    e.ok(RUST, Some(REAL), &["add", "in", "docs"]);
    e.ok(RUST, Some(REAL), &["mkdir", "made/deep"]);
    let ls = e.ok(RUST, Some(REAL), &["ls", "docs/in"]);
    assert_eq!(ls, "big.bin\nempty/\nsub/\n", "empty directories persist");
    assert!(e.ok(RUST, Some(REAL), &["ls"]).contains("made/"));
    assert_eq!(e.get(RUST, REAL, "docs/in/big.bin"), big);
    // The decoy sees nothing of it, and has its own.
    e.write("decoy.txt", b"shopping");
    e.ok(RUST, Some(DECOY), &["add", "decoy.txt"]);
    assert_eq!(e.ok(RUST, Some(DECOY), &["ls"]), "decoy.txt\n");
    // Change a file: the old content is in its history.
    e.ok(RUST, Some(REAL), &["settings", "set", "history.coalesce", "0"]);
    e.write("in/sub/small.txt", b"changed");
    e.ok(RUST, Some(REAL), &["add", "--yes", "in/sub/small.txt", "docs/in/sub"]);
    assert_eq!(e.get(RUST, REAL, "docs/in/sub/small.txt"), b"changed");
    let h = e.ok(RUST, Some(REAL), &["history", "docs/in/sub/small.txt"]);
    let n = h.split_whitespace().next().unwrap().to_string();
    e.ok(RUST, Some(REAL), &["history", "restore", "docs/in/sub/small.txt", &n]);
    assert_eq!(e.get(RUST, REAL, "docs/in/sub/small.txt"), b"small");
    // Snapshot, then mv, cp and rm; diff and restore.
    e.ok(RUST, Some(REAL), &["snapshot", "create", "before"]);
    e.ok(RUST, Some(REAL), &["mv", "docs/in/big.bin", "made"]);
    e.ok(RUST, Some(REAL), &["cp", "-r", "docs/in/sub", "copy"]);
    let o = e.run(RUST, Some(REAL), &["rm", "docs/in/sub/small.txt"]);
    assert!(stderr(&o).contains("moved to the recycle bin"), "{}", stderr(&o));
    assert_eq!(e.get(RUST, REAL, "copy/small.txt"), b"small");
    let diff = e.ok(RUST, Some(REAL), &["snapshot", "diff", "before"]);
    assert!(
        diff.contains("- docs/in/big.bin") && diff.contains("+ made/big.bin") && diff.contains("- docs/in/sub/small.txt"),
        "{diff}"
    );
    let bin = e.ok(RUST, Some(REAL), &["trash"]);
    assert!(bin.contains("docs/in/sub/small.txt"), "{bin}");
    let item = bin.split_whitespace().next().unwrap().to_string();
    e.ok(RUST, Some(REAL), &["trash", "restore", &item]);
    assert_eq!(e.get(RUST, REAL, "docs/in/sub/small.txt"), b"small");
    e.ok(RUST, Some(REAL), &["snapshot", "restore", "before", "docs/in/big.bin"]);
    assert_eq!(e.get(RUST, REAL, "docs/in/big.bin"), big);
    // Permanent removal, collection, integrity.
    e.ok(RUST, Some(REAL), &["rm", "-rf", "--permanent", "copy"]);
    assert!(e.run(RUST, Some(REAL), &["get", "copy/small.txt", "-o", "x"]).status.code() == Some(1));
    let st = e.ok(RUST, Some(REAL), &["storage"]);
    assert!(st.contains("live data") && st.contains("not this key's"), "{st}");
    e.ok(RUST, Some(REAL), &["gc"]);
    assert!(e.ok(RUST, Some(REAL), &["verify"]).ends_with("ok\n"));
    assert_eq!(e.get(RUST, REAL, "made/big.bin"), big);
    assert_eq!(e.ok(RUST, Some(DECOY), &["ls"]), "decoy.txt\n", "gc left the decoy alone");
}

#[test]
fn v3_command_edges() {
    let e = Env::new("v3-edges");
    genkey(&e, RUST, false);
    e.ok(RUST, None, &["init", "--format", "3"]);
    e.write("d/x.txt", b"x");
    e.ok(RUST, Some(REAL), &["add", "d"]);
    // A directory copied into itself (or below itself) is refused; it used
    // to recurse until the stack ran out.
    for dst in ["d", "d/sub", "d/a/b/"] {
        let o = e.run(RUST, Some(REAL), &["cp", "-r", "d", dst]);
        assert_eq!(o.status.code(), Some(1), "{dst}");
        assert_eq!(
            String::from_utf8_lossy(&o.stderr),
            "vault: cannot copy a directory into itself\n",
            "{dst}"
        );
    }
    assert_eq!(e.ok(RUST, Some(REAL), &["ls", "d"]), "x.txt\n", "and nothing was left behind");
    e.ok(RUST, Some(REAL), &["cp", "-r", "d", "e"]);
    assert_eq!(e.ok(RUST, Some(REAL), &["ls", "e"]), "x.txt\n");
    // rm --dry-run must not move anything to the recycle bin.
    let o = e.run(RUST, Some(REAL), &["rm", "--dry-run", "d/x.txt"]);
    assert_eq!(o.status.code(), Some(1));
    assert_eq!(e.ok(RUST, Some(REAL), &["ls", "d"]), "x.txt\n");
    // trash remove without a number is a usage error, not "empty".
    e.ok(RUST, Some(REAL), &["rm", "e/x.txt"]);
    let o = e.run(RUST, Some(REAL), &["trash", "remove"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&o.stderr).contains("needs at least one item number"));
    // A number too large for a setting is refused instead of wrapping to 0.
    let o = e.run(RUST, Some(REAL), &["settings", "set", "trash.days", "4294967296"]);
    assert_eq!(String::from_utf8_lossy(&o.stderr), "vault: trash.days: too large\n");
    assert!(e.ok(RUST, Some(REAL), &["settings", "show"]).contains("\"days\": 30"));
    // history show needs its version number.
    let o = e.run(RUST, Some(REAL), &["history", "show", "d/x.txt"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("give the version number"));
}

#[test]
fn v3_is_refused_by_vault2_programs() {
    let e = Env::new("v3-old");
    genkey(&e, RUST, false);
    e.ok(RUST, None, &["init", "--format", "3"]);
    let marker = std::fs::read(e.dir.join("store/.vault")).unwrap();
    assert!(marker.starts_with(b"VAULT 3\n"));
    let Some(go) = common::go_oracle() else {
        return common::skip("no Go oracle");
    };
    let go = go.to_str().unwrap();
    for args in [&["list"][..], &["add", "x"], &["init"]] {
        e.write("x", b"x");
        let o = e.run(go, Some(REAL), args);
        assert!(!o.status.success(), "the Go version accepted a VAULT 3 vault: {args:?}");
    }
    assert_eq!(std::fs::read(e.dir.join("store/.vault")).unwrap(), marker, "and changed nothing");
}

#[test]
fn v3_upgrade_backup_and_recover() {
    let e = Env::new("v3-up");
    genkey(&e, RUST, true);
    e.ok(RUST, None, &["init", "--format", "2"]);
    let big = pattern(5 << 20, 9);
    e.write("in/big.bin", &big);
    e.write("in/note", b"note");
    e.ok(RUST, Some(REAL), &["add", "in"]);
    e.write("d.txt", b"decoy");
    e.ok(RUST, Some(DECOY), &["add", "d.txt"]);
    let dry = e.ok(RUST, Some(REAL), &["upgrade", "--dry-run", "-o", "new"]);
    assert!(dry.contains("import this key's 2 file(s)"), "{dry}");
    e.ok(RUST, Some(REAL), &["upgrade", "--to", "3", "-o", "new"]);
    assert_eq!(
        e.run(RUST, Some(REAL), &["upgrade", "--activate", "-o", "new"]).status.code(),
        Some(1),
        "verify first"
    );
    e.ok(RUST, Some(REAL), &["upgrade", "--verify", "-o", "new"]);
    e.ok(RUST, Some(REAL), &["upgrade", "--activate", "-o", "new"]);
    assert!(e.ok(RUST, Some(REAL), &["upgrade", "--status", "-o", "new"]).contains("activated"));
    // The decoy imports later with its own passphrase.
    e.ok(RUST, Some(DECOY), &["upgrade", "--resume", "-o", "new"]);
    let new = |pass: &str, args: &[&str]| {
        let o = e
            .cmd(RUST, Some(pass))
            .env("VAULT_DIR", e.dir.join("new"))
            .args(args)
            .output()
            .unwrap();
        assert!(o.status.success(), "{args:?}: {}", stderr(&o));
        o.stdout
    };
    assert_eq!(new(REAL, &["ls", "in"]), b"big.bin\nnote\n");
    assert_eq!(new(DECOY, &["ls"]), b"d.txt\n");
    new(REAL, &["get", "in/big.bin", "-o", "big.out"]);
    assert_eq!(std::fs::read(e.dir.join("big.out")).unwrap(), big);
    // The VAULT 2 vault still works as before.
    assert_eq!(e.get(RUST, REAL, "in/note"), b"note");

    // Backups of the new vault: whole, verified, restored elsewhere.
    new(REAL, &["backup", "create", "bk"]);
    new(REAL, &["backup", "verify", "bk"]);
    assert!(String::from_utf8(new(REAL, &["backup", "list", "bk"])).unwrap().contains("opaque"));
    new(REAL, &["backup", "restore", "bk", "1", "restored"]);
    let o = e
        .cmd(RUST, Some(DECOY))
        .env("VAULT_DIR", e.dir.join("restored"))
        .args(["ls"])
        .output()
        .unwrap();
    assert_eq!(o.stdout, b"d.txt\n", "{}", stderr(&o));

    // Recovery, through the separate program too.
    let scan = String::from_utf8(new(REAL, &["recover", "--scan"])).unwrap();
    assert!(scan.contains("newest intact generation"), "{scan}");
    let o = e
        .cmd(LIFEBOAT, Some(REAL))
        .env("VAULT_DIR", e.dir.join("new"))
        .args(["-o", "saved", "--plain"])
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", stderr(&o));
    assert_eq!(std::fs::read(e.dir.join("saved/in/big.bin")).unwrap(), big);
}

/// VAULT 3 crash consistency: `vault add` killed (SIGKILL) at varying
/// points while replacing a file leaves the old content or the new, never
/// a mix, and a vault that scrubs clean; `vault gc` then reclaims the
/// strays and the vault still scrubs clean.
#[test]
#[cfg(unix)]
fn v3_killed_writes_leave_old_or_new() {
    let e = Env::new("v3crash");
    genkey(&e, RUST, false);
    e.ok(RUST, None, &["init", "--format", "3"]);
    let mut current = pattern(1 << 20, 0);
    e.write("f", &current);
    e.ok(RUST, Some(REAL), &["add", "f"]);
    let (mut old, mut new) = (0, 0);
    for i in 1..=12u8 {
        let next = pattern(6 << 20, i);
        e.write("f", &next);
        let mut c = e
            .cmd(RUST, Some(REAL))
            .args(["add", "--yes", "f"])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(u64::from(i) * 12));
        let _ = c.kill();
        let _ = c.wait();
        let got = e.get(RUST, REAL, "f");
        if got == next {
            new += 1;
            current = next;
        } else {
            assert!(got == current, "round {i}: neither the old nor the new content");
            old += 1;
        }
        e.ok(RUST, Some(REAL), &["scrub"]);
    }
    eprintln!("killed runs: {old} kept the old content, {new} the new");
    e.ok(RUST, Some(REAL), &["gc"]);
    e.ok(RUST, Some(REAL), &["scrub"]);
    assert_eq!(e.get(RUST, REAL, "f"), current);
}

/// `init` creates VAULT 3 unless told otherwise, and refuses options it
/// would otherwise ignore.
#[test]
fn init_defaults_to_vault3() {
    let e = Env::new("init-default");
    genkey(&e, RUST, false);
    for (args, why) in [
        (&["init", "--format", "2", "--chunk", "1M"][..], "--chunk needs a VAULT 3 vault"),
        (&["init", "--format", "2", "--compress", "fast"], "--compress needs a VAULT 3 vault"),
        (&["init", "--profile", "bogus"], "--profile must be standard, hardened or maximum"),
        (&["init", "--format", "4"], "--format must be 2 or 3"),
        (&["init", "extra"], "wrong number of arguments for init"),
    ] {
        let o = e.run(RUST, Some(REAL), args);
        let err = String::from_utf8_lossy(&o.stderr).to_string();
        assert!(!o.status.success() && err.contains(why), "{args:?}: {err}");
        assert!(!e.dir.join("store").exists(), "{args:?} created a vault");
    }
    let err = e.ok(RUST, Some(REAL), &["init"]);
    let info = String::from_utf8(e.run(RUST, None, &["info"]).stdout).unwrap();
    assert!(info.contains("format: VAULT 3"), "{err} {info}");
    let o = e.run(RUST, Some(REAL), &["init"]);
    assert!(!o.status.success(), "a second init must refuse");
}

/// In a VAULT 3 vault `add FILE FOLDER` and `mv OLD NEW/` mean what the
/// usage says: into the folder, created if need be, never a new file name.
#[test]
fn v3_add_and_mv_into_folders() {
    let e = Env::new("v3-folders");
    genkey(&e, RUST, false);
    e.ok(RUST, Some(REAL), &["init"]);
    e.write("scan.jpg", b"scan");
    e.write("notes.md", b"notes");
    let o = e.run(RUST, Some(REAL), &["add", "scan.jpg", "id"]);
    assert!(String::from_utf8_lossy(&o.stderr).contains("added id/scan.jpg"), "{o:?}");
    e.ok(RUST, Some(REAL), &["add", "notes.md"]);
    // A file where the folder should be is refused, and nothing changes.
    let o = e.run(RUST, Some(REAL), &["add", "scan.jpg", "notes.md"]);
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("notes.md: is a file, not a folder"));
    let o = e.run(RUST, Some(REAL), &["mv", "notes.md", "ideas/"]);
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("moved notes.md -> ideas/notes.md"),
        "{o:?}"
    );
    let o = e.run(RUST, Some(REAL), &["mv", "ideas/notes.md", "id/scan.jpg/"]);
    assert!(!o.status.success() && String::from_utf8_lossy(&o.stderr).contains("is a file, not a folder"));
    // Without the slash a name that is free is a new name, as with mv(1).
    e.ok(RUST, Some(REAL), &["mv", "ideas/notes.md", "ideas/thoughts.md"]);
    assert_eq!(e.ok(RUST, Some(REAL), &["ls", "ideas"]), "thoughts.md\n");
    assert_eq!(e.ok(RUST, Some(REAL), &["ls"]), "id/\nideas/\n");
    // get never replaces, and says so plainly.
    e.ok(RUST, Some(REAL), &["get", "id/scan.jpg", "-o", "out.jpg"]);
    let o = e.run(RUST, Some(REAL), &["get", "id/scan.jpg", "-o", "out.jpg"]);
    assert_eq!(String::from_utf8_lossy(&o.stderr), "vault: out.jpg already exists\n");
}

/// Every object file of the vault with its content.
fn v3_objects(e: &Env) -> std::collections::BTreeMap<PathBuf, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    for shard in std::fs::read_dir(e.dir.join("store/objects")).unwrap().flatten() {
        for f in std::fs::read_dir(shard.path()).unwrap().flatten() {
            out.insert(f.path(), std::fs::read(f.path()).unwrap());
        }
    }
    out
}

/// A damaged newer root slot still falls back one commit, but not
/// silently: every command warns, `verify` fails and names it, and `gc`
/// and `verify --repair` refuse to delete what `vault recover` could
/// rebuild the lost commit from.
#[test]
fn v3_damaged_root_slot_is_reported_and_nothing_is_collected() {
    let e = Env::new("v3-slot");
    genkey(&e, RUST, false);
    e.ok(RUST, None, &["init", "--format", "3"]);
    for name in ["a.txt", "b.txt"] {
        e.write(name, name.as_bytes());
        e.ok(RUST, Some(REAL), &["add", name]);
    }
    let before = v3_objects(&e);
    e.write("c.txt", b"c.txt");
    e.ok(RUST, Some(REAL), &["add", "c.txt"]);
    assert!(e.ok(RUST, Some(REAL), &["verify"]).ends_with("ok\n"));
    // Root slots are the only objects ever replaced: the one this commit
    // rewrote is the newer slot.
    let after = v3_objects(&e);
    let rewritten: Vec<&PathBuf> = after
        .iter()
        .filter(|(p, b)| before.get(*p).is_some_and(|old| old != *b))
        .map(|(p, _)| p)
        .collect();
    assert_eq!(rewritten.len(), 1, "{rewritten:?}");
    let mut b = after[rewritten[0]].clone();
    b[200] ^= 1;
    std::fs::write(rewritten[0], &b).unwrap();
    let damaged = v3_objects(&e);

    let o = e.run(RUST, Some(REAL), &["ls"]);
    assert_eq!(String::from_utf8_lossy(&o.stdout), "a.txt\nb.txt\n", "one commit back, as before");
    assert!(
        stderr(&o).starts_with("warning: a root slot is damaged or missing"),
        "{}",
        stderr(&o)
    );
    let o = e.run(RUST, Some(REAL), &["verify"]);
    let out = String::from_utf8_lossy(&o.stdout).into_owned();
    assert_eq!(o.status.code(), Some(1), "{out}");
    assert!(
        out.contains("a root slot is damaged") && out.contains("vault recover") && !out.ends_with("ok\n"),
        "{out}"
    );
    for args in [&["gc"][..], &["gc", "--dry-run"], &["verify", "--repair", "-f"]] {
        let o = e.run(RUST, Some(REAL), args);
        assert_eq!(o.status.code(), Some(1), "{args:?}");
        let err = stderr(&o);
        assert!(err.lines().last().unwrap().starts_with("vault: "), "{err}");
        assert!(err.contains("vault recover") && err.contains("nothing was re"), "{args:?}: {err}");
    }
    assert!(v3_objects(&e) == damaged, "nothing was removed or rewritten");
    // The lost commit is still there for Lifeboat to see.
    let o = e.run(RUST, Some(REAL), &["recover", "--scan"]);
    let scan = String::from_utf8_lossy(&o.stdout).into_owned();
    assert!(scan.contains("1 damaged"), "{scan}");
    // The next change rewrites the slot; then collection works again.
    e.ok(RUST, Some(REAL), &["mkdir", "after"]);
    let o = e.run(RUST, Some(REAL), &["verify"]);
    assert!(o.status.success() && stderr(&o).is_empty(), "{}", stderr(&o));
    e.ok(RUST, Some(REAL), &["gc"]);
}

/// VAULT 3 names may hold control characters; listings, the recycle bin
/// and confirmation prompts show them escaped, so a name cannot drive the
/// terminal. The stored name is unchanged.
#[test]
#[cfg(unix)]
fn v3_names_with_control_characters_are_shown_escaped() {
    let e = Env::new("v3-names");
    genkey(&e, RUST, false);
    e.ok(RUST, None, &["init", "--format", "3"]);
    let bad = "bad\x1b[2Jname\u{202e}";
    let shown = "bad\\u{1b}[2Jname\\u{202e}";
    e.write(&format!("in/{bad}"), b"x");
    e.write("in/fine", b"y");
    e.ok(RUST, Some(REAL), &["add", "in"]);
    assert_eq!(e.ok(RUST, Some(REAL), &["ls", "in"]), format!("{shown}\nfine\n"));
    let clean = |s: &str| !s.contains('\x1b') && !s.contains('\u{202e}');
    let list = e.ok(RUST, Some(REAL), &["list"]);
    assert!(clean(&list) && list.contains(&format!("in/{shown}\n")), "{list}");
    assert_eq!(e.ok(RUST, Some(REAL), &["ls", &format!("in/{bad}")]), format!("in/{shown}\n"));
    e.ok(RUST, Some(REAL), &["snapshot", "create", "s"]);
    let snap = e.ok(RUST, Some(REAL), &["snapshot", "show", "s"]);
    assert!(clean(&snap) && snap.contains(shown), "{snap}");
    // No terminal: the question cannot be asked, but the names were shown.
    let o = e.run(RUST, Some(REAL), &["rm", "-r", "in"]);
    assert_eq!(o.status.code(), Some(1));
    assert!(
        clean(&stderr(&o)) && stderr(&o).contains(&format!("    in/{shown}\n")),
        "{}",
        stderr(&o)
    );
    e.ok(RUST, Some(REAL), &["rm", &format!("in/{bad}")]);
    let diff = e.ok(RUST, Some(REAL), &["snapshot", "diff", "s"]);
    assert_eq!(diff, format!("- in/{shown}\n"));
    let bin = e.ok(RUST, Some(REAL), &["trash", "list"]);
    assert!(clean(&bin) && bin.ends_with(&format!("in/{shown}\n")), "{bin}");
    // The name itself is as it was stored.
    let item = bin.split_whitespace().next().unwrap().to_string();
    let o = e.run(RUST, Some(REAL), &["trash", "restore", &item]);
    assert!(o.status.success() && clean(&stderr(&o)), "{}", stderr(&o));
    e.ok(RUST, Some(REAL), &["get", "-r", "in", "-o", "back"]);
    assert_eq!(std::fs::read(e.dir.join("back").join(bad)).unwrap(), b"x");
}
