// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault mount` against the real kernel FUSE driver. Skipped where FUSE
//! is unavailable (no /dev/fuse or fusermount3, as in most containers).
#![cfg(all(target_os = "linux", feature = "mount"))]

mod common;

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{Duration, Instant};

struct Env {
    dir: PathBuf,
}

impl Env {
    fn new(tag: &str) -> Env {
        Env::with(tag, &["init", "--format", "2", "--filler", "0"])
    }

    fn with(tag: &str, init: &[&str]) -> Env {
        let dir = std::env::temp_dir().join(format!("vault-mount-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("m")).unwrap();
        let e = Env { dir };
        assert!(e.vault(&["genkey"]).status.success());
        assert!(e.vault(init).status.success());
        e
    }

    fn vault(&self, args: &[&str]) -> Output {
        self.vault_env(args, &[])
    }

    fn vault_env(&self, args: &[&str], env: &[(&str, &str)]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vault"))
            .args(args)
            .envs(env.iter().copied())
            .env("XDG_STATE_HOME", self.dir.join("state"))
            .current_dir(&self.dir)
            .env("VAULT_PASSPHRASE", "test")
            .env("VAULT_DECOY_PASSPHRASE", "")
            .env("VAULT_KEY", self.dir.join("k"))
            .env("VAULT_DIR", self.dir.join("s"))
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap()
    }

    fn m(&self) -> PathBuf {
        self.dir.join("m")
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = self.vault(&["unmount", "m", "--emergency"]);
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn fuse_available() -> bool {
    Path::new("/dev/fuse").exists() && Command::new("fusermount3").arg("-V").output().is_ok_and(|o| o.status.success())
}

fn mounted(p: &Path) -> bool {
    std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap()
        .lines()
        .any(|l| l.split(' ').nth(4) == Some(p.to_str().unwrap()))
}

fn wait_unmounted(p: &Path, limit: Duration) -> bool {
    let start = Instant::now();
    while start.elapsed() < limit {
        if !mounted(p) {
            return true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    false
}

#[test]
fn mount_read_and_revoke() {
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let e = Env::new("rw");
    let body: Vec<u8> = (0..9_000_000u32).map(|i| (i * 7 % 253) as u8).collect();
    std::fs::create_dir_all(e.dir.join("src/d")).unwrap();
    std::fs::write(e.dir.join("src/big"), &body).unwrap();
    std::fs::write(e.dir.join("src/d/small"), b"hi\n").unwrap();
    assert!(e.vault(&["add", "src"]).status.success());

    let o = e.vault(&["mount", "m", "--for", "10m", "--read-only"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("read-only"));
    assert!(mounted(&e.m()));
    assert_eq!(std::fs::read(e.m().join("src/big")).unwrap(), body);
    assert_eq!(std::fs::read(e.m().join("src/d/small")).unwrap(), b"hi\n");
    // A range straddling the first object boundary.
    let mut f = std::fs::File::open(e.m().join("src/big")).unwrap();
    let mut buf = vec![0u8; 100];
    std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(4_194_250)).unwrap();
    f.read_exact(&mut buf).unwrap();
    assert_eq!(buf, body[4_194_250..4_194_350]);
    // Several readers at once, straight through and backwards in 64 KiB
    // steps: requests overlap in the worker, sharing decryptions.
    let big = e.m().join("src/big");
    std::thread::scope(|t| {
        for k in 0..4 {
            let (big, body) = (&big, &body);
            t.spawn(move || {
                if k % 2 == 0 {
                    assert!(std::fs::read(big).unwrap() == *body, "reader {k}");
                } else {
                    use std::os::unix::fs::FileExt;
                    let f = std::fs::File::open(big).unwrap();
                    let mut buf = vec![0u8; 65536];
                    for off in (0..body.len()).step_by(65536).rev() {
                        let n = f.read_at(&mut buf, off as u64).unwrap();
                        assert!(buf[..n] == body[off..off + n], "reader {k} at {off}");
                    }
                }
            });
        }
    });
    assert!(std::fs::write(e.m().join("x"), b"no").is_err(), "read-only");

    // A writer cannot take the vault while it is mounted.
    let o = Command::new("timeout")
        .args(["2", env!("CARGO_BIN_EXE_vault"), "rm", "-f", "src/d/small"])
        .current_dir(&e.dir)
        .env("VAULT_PASSPHRASE", "test")
        .env("VAULT_KEY", e.dir.join("k"))
        .env("VAULT_DIR", e.dir.join("s"))
        .output()
        .unwrap();
    assert!(!o.status.success());

    let list = String::from_utf8(e.vault(&["mounts"]).stdout).unwrap();
    assert!(
        list.contains(e.m().to_str().unwrap()) && list.contains("left") && list.contains("read-only"),
        "{list}"
    );
    assert!(e.vault(&["extend", "m", "--for", "5m"]).status.success());

    // Busy: a graceful unmount refuses; an emergency one cuts off the open file.
    let o = e.vault(&["unmount", "m"]);
    assert!(!o.status.success() && mounted(&e.m()));
    assert!(e.vault(&["unmount", "m", "--emergency"]).status.success());
    assert!(f.read(&mut buf).is_err(), "no reads after an emergency lock");
    drop(f);
    assert!(wait_unmounted(&e.m(), Duration::from_secs(5)));
}

/// Runs a vault command that must give up within 2 seconds (the vault busy).
fn blocked(e: &Env, args: &[&str]) -> bool {
    let o = Command::new("timeout")
        .arg("2")
        .arg(env!("CARGO_BIN_EXE_vault"))
        .args(args)
        .current_dir(&e.dir)
        .env("VAULT_PASSPHRASE", "test")
        .env("VAULT_KEY", e.dir.join("k"))
        .env("VAULT_DIR", e.dir.join("s"))
        .output()
        .unwrap();
    !o.status.success()
}

/// Every byte under `dir`, concatenated.
fn all_bytes(dir: &Path) -> Vec<u8> {
    let mut out = Vec::new();
    for e in std::fs::read_dir(dir).unwrap().flatten() {
        let p = e.path();
        if p.is_dir() {
            out.extend(all_bytes(&p));
        } else {
            out.extend(std::fs::read(&p).unwrap());
        }
    }
    out
}

fn get(e: &Env, name: &str) -> Vec<u8> {
    let out = e.dir.join("got");
    let _ = std::fs::remove_file(&out);
    let o = e.vault(&["get", name, "-o", "got"]);
    assert!(o.status.success(), "{name}: {}", String::from_utf8_lossy(&o.stderr));
    std::fs::read(&out).unwrap()
}

#[test]
fn writable_mount_commits_files() {
    use std::io::{Seek, SeekFrom, Write};
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let e = Env::new("write");
    std::fs::write(e.dir.join("doc.txt"), b"version one\n").unwrap();
    std::fs::write(e.dir.join("keep.txt"), b"keep me\n").unwrap();
    assert!(e.vault(&["add", "doc.txt"]).status.success());
    assert!(e.vault(&["add", "keep.txt"]).status.success());

    let o = e.vault(&["mount", "m", "--for", "10m"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("writable"));
    let m = e.m();
    // The mount holds the vault exclusively: even readers wait.
    assert!(blocked(&e, &["list"]));

    // New files, folders, appends and overwrites.
    let marker = b"PLAINTEXT-MARKER-6c1f";
    std::fs::create_dir(m.join("notes")).unwrap();
    std::fs::write(m.join("notes/a.txt"), marker).unwrap();
    let big: Vec<u8> = (0..9_000_000u32).map(|i| (i * 13 % 251) as u8).collect();
    std::fs::write(m.join("notes/big.bin"), &big).unwrap();
    {
        let mut f = std::fs::OpenOptions::new().append(true).open(m.join("notes/a.txt")).unwrap();
        f.write_all(b"+more").unwrap();
    }
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(m.join("notes/big.bin")).unwrap();
        f.seek(SeekFrom::Start(4_194_300)).unwrap();
        f.write_all(b"MIDDLE").unwrap();
        f.sync_all().unwrap();
    }
    let mut big2 = big.clone();
    big2[4_194_300..4_194_306].copy_from_slice(b"MIDDLE");
    assert_eq!(std::fs::read(m.join("notes/big.bin")).unwrap(), big2);

    // An editor's save: write a temporary file, then rename it over.
    std::fs::write(m.join(".doc.txt.swp"), b"version two\n").unwrap();
    std::fs::rename(m.join(".doc.txt.swp"), m.join("doc.txt")).unwrap();
    assert_eq!(std::fs::read(m.join("doc.txt")).unwrap(), b"version two\n");

    // Unlink while open: the open file still reads.
    let mut f = std::fs::File::open(m.join("keep.txt")).unwrap();
    std::fs::remove_file(m.join("keep.txt")).unwrap();
    assert!(!m.join("keep.txt").exists());
    let mut s = String::new();
    f.read_to_string(&mut s).unwrap();
    assert_eq!(s, "keep me\n");
    drop(f);

    // Truncate, chmod, empty folders, refusals.
    std::fs::write(m.join("t"), b"abcdef").unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .open(m.join("t"))
        .unwrap()
        .set_len(2)
        .unwrap();
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(m.join("t"), std::fs::Permissions::from_mode(0o600)).unwrap();
        assert_eq!(std::fs::metadata(m.join("t")).unwrap().permissions().mode() & 0o777, 0o600);
    }
    std::fs::create_dir(m.join("empty")).unwrap();
    std::fs::remove_dir(m.join("empty")).unwrap();
    assert!(std::fs::remove_dir(m.join("notes")).is_err(), "not empty");
    assert!(std::os::unix::fs::symlink("t", m.join("link")).is_err());
    assert!(std::fs::hard_link(m.join("t"), m.join("t2")).is_err());

    // Folder rename, file by file.
    std::fs::rename(m.join("notes"), m.join("journal")).unwrap();

    // Nothing in plaintext reached the vault directory.
    let raw = all_bytes(&e.dir.join("s"));
    assert!(!raw.windows(marker.len()).any(|w| w == marker), "plaintext in the vault");

    // A graceful unmount, then everything is there for the CLI.
    let o = e.vault(&["unmount", "m"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(wait_unmounted(&m, Duration::from_secs(5)));
    let list = String::from_utf8(e.vault(&["list"]).stdout).unwrap();
    let mut names: Vec<&str> = list.lines().filter_map(|l| l.split("  ").last()).collect();
    names.sort();
    assert_eq!(names, ["doc.txt", "journal/a.txt", "journal/big.bin", "t"], "{list}");
    assert_eq!(get(&e, "doc.txt"), b"version two\n");
    assert_eq!(get(&e, "journal/a.txt"), b"PLAINTEXT-MARKER-6c1f+more");
    assert_eq!(get(&e, "journal/big.bin"), big2);
    assert_eq!(get(&e, "t"), b"ab");

    // And again through a new mount.
    assert!(e.vault(&["mount", "m"]).status.success());
    assert_eq!(std::fs::read(m.join("journal/big.bin")).unwrap(), big2);
    assert!(e.vault(&["unmount", "m"]).status.success());
    assert!(wait_unmounted(&m, Duration::from_secs(5)));
}

#[test]
fn emergency_loses_only_uncommitted_writes() {
    use std::io::Write;
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let e = Env::new("lose");
    std::fs::write(e.dir.join("f"), b"committed").unwrap();
    assert!(e.vault(&["add", "f"]).status.success());
    assert!(e.vault(&["mount", "m"]).status.success());
    let mut f = std::fs::OpenOptions::new().write(true).open(e.m().join("f")).unwrap();
    f.write_all(b"half-written").unwrap();
    // No close, flush or fsync: the write is uncommitted when access ends.
    // Over the socket directly: a child process would inherit `f` and
    // close it at exec, and every close() commits (as POSIX close does).
    let reply = vault::mount::control(&std::fs::canonicalize(e.m()).unwrap(), "emergency").unwrap();
    assert_eq!(reply, "ok");
    drop(f);
    assert!(wait_unmounted(&e.m(), Duration::from_secs(5)));
    assert_eq!(get(&e, "f"), b"committed");
    // The vault is not left locked.
    assert!(e.vault(&["list"]).status.success());
}

#[test]
fn countdown_unmounts_by_itself() {
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let e = Env::new("ttl");
    let o = e.vault(&["mount", "m", "--for", "2s"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(mounted(&e.m()));
    assert!(wait_unmounted(&e.m(), Duration::from_secs(6)));
}

/// Unmounting from outside ends the worker as a lock does: it stops
/// answering, the changes are saved and the vault is free again.
#[test]
fn outside_unmount_ends_the_worker() {
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let e = Env::new("outside");
    let o = e.vault(&["mount", "m", "--for", "10m"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    std::fs::write(e.m().join("new.txt"), b"written in the mount\n").unwrap();
    assert!(Command::new("fusermount3").arg("-u").arg(e.m()).status().unwrap().success());
    assert!(wait_unmounted(&e.m(), Duration::from_secs(5)));
    let start = Instant::now();
    let gone = loop {
        let list = String::from_utf8(e.vault(&["mounts"]).stdout).unwrap();
        if !list.contains(e.m().to_str().unwrap()) {
            break true;
        }
        if start.elapsed() > Duration::from_secs(5) {
            break false;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(gone, "the worker still answers after the mount is gone");
    // The vault lock is released, and what was written is in the vault.
    assert!(!blocked(&e, &["list"]));
    assert_eq!(get(&e, "new.txt"), b"written in the mount\n");
}

#[test]
fn refuses_bad_mount_points() {
    let e = Env::new("bad");
    std::fs::create_dir_all(e.dir.join("s/inner")).unwrap();
    for (dir, why) in [("s/inner", "overlaps"), ("s", "not empty"), ("nope", "stat")] {
        let o = e.vault(&["mount", dir]);
        let err = String::from_utf8_lossy(&o.stderr);
        assert!(!o.status.success() && err.contains(why), "{dir}: {err}");
    }
    let o = e.vault(&["mount", "m", "--for", "1m", "--no-expiry"]);
    assert!(!o.status.success());
}

/// A private D-Bus with tests/fake_logind.py on it, standing in for
/// systemd-logind; killed when dropped.
struct FakeLogind {
    bus: std::process::Child,
    logind: std::process::Child,
    addr: String,
}

impl FakeLogind {
    fn start() -> Option<FakeLogind> {
        use std::io::BufRead;
        let ok = Command::new("python3")
            .args(["-c", "import dbus, gi"])
            .output()
            .is_ok_and(|o| o.status.success());
        if !ok {
            return None;
        }
        let mut bus = Command::new("dbus-daemon")
            .args(["--session", "--nofork", "--print-address"])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .ok()?;
        let mut addr = String::new();
        std::io::BufReader::new(bus.stdout.take()?).read_line(&mut addr).ok()?;
        let addr = addr.trim().to_string();
        let mut logind = Command::new("python3")
            .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fake_logind.py"))
            .env("DBUS_SYSTEM_BUS_ADDRESS", &addr)
            .stdout(std::process::Stdio::piped())
            .spawn()
            .ok()?;
        let mut ready = String::new();
        std::io::BufReader::new(logind.stdout.take()?).read_line(&mut ready).ok()?;
        // Installed but not working is a test failure, not a skip.
        assert_eq!(ready.trim(), "ready", "tests/fake_logind.py did not start");
        Some(FakeLogind { bus, logind, addr })
    }

    fn call(&self, method: &str, arg: Option<&str>) -> String {
        let mut c = Command::new("dbus-send");
        c.args([
            &format!("--bus={}", self.addr),
            "--print-reply",
            "--dest=org.freedesktop.login1",
            "/test",
            &format!("org.vault.Test.{method}"),
        ]);
        if let Some(a) = arg {
            c.arg(format!("string:{a}"));
        }
        let o = c.output().unwrap();
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        String::from_utf8_lossy(&o.stdout).into_owned()
    }
}

impl Drop for FakeLogind {
    fn drop(&mut self) {
        let _ = self.logind.kill();
        let _ = self.bus.kill();
        let _ = self.logind.wait();
        let _ = self.bus.wait();
    }
}

#[test]
fn logind_events_lock_the_mount() {
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let Some(fake) = FakeLogind::start() else {
        return common::skip("dbus-daemon or python3-dbus is not available");
    };
    let e = Env::new("logind");
    std::fs::write(e.dir.join("a.txt"), b"hello").unwrap();
    assert!(e.vault(&["add", "a.txt"]).status.success());
    let bus = [("DBUS_SYSTEM_BUS_ADDRESS", fake.addr.as_str())];
    for (event, reason) in [
        ("sleep", "system going to sleep"),
        ("lock", "screen locked"),
        ("lockedhint", "screen locked"),
        ("switch", "login session switched"),
        ("logout", "logged out"),
    ] {
        let o = e.vault_env(&["mount", "m", "--profile", "hardened", "--log"], &bus);
        assert!(o.status.success(), "{event}: {}", String::from_utf8_lossy(&o.stderr));
        let st = e.vault_env(&["status", "--security"], &bus);
        let st = String::from_utf8_lossy(&st.stdout);
        assert!(st.contains("screen-lock            active"), "{st}");
        assert!(st.contains("sleep-before-suspend   active"), "{st}");
        assert_eq!(std::fs::read(e.m().join("a.txt")).unwrap(), b"hello");
        assert!(
            fake.call("Inhibitors", None).contains("uint32 1"),
            "the worker holds a sleep delay inhibitor"
        );
        fake.call("Emit", Some(event));
        assert!(wait_unmounted(&e.m(), Duration::from_secs(5)), "{event} did not lock the mount");
        let log = std::fs::read_to_string(e.dir.join("state/vault/activity.log")).unwrap();
        assert!(
            log.lines().last().unwrap().ends_with(&format!("mount ended: {reason}")),
            "{event}: {log}"
        );
        assert!(
            !log.contains("a.txt") && !log.contains(e.m().to_str().unwrap()),
            "the log names no files or paths"
        );
        // The fake keeps the hint; a locked session refuses the next mount.
        fake.call("Emit", Some("unlock"));
    }
    // Every sleep inhibitor was released when its worker ended.
    std::thread::sleep(Duration::from_millis(200));
    assert!(fake.call("Inhibitors", None).contains("uint32 0"));
}

/// A session that is locked already would never report locking again.
#[test]
fn locked_screen_refuses_the_mount() {
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let Some(fake) = FakeLogind::start() else {
        return common::skip("dbus-daemon or python3-dbus is not available");
    };
    let e = Env::new("lockedstart");
    let bus = [("DBUS_SYSTEM_BUS_ADDRESS", fake.addr.as_str())];
    fake.call("Emit", Some("lockedhint"));
    let o = e.vault_env(&["mount", "m"], &bus);
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("the screen is locked"), "{err}");
    assert!(!mounted(&e.m()));
    // With the monitor turned off nobody asks.
    let o = e.vault_env(&["mount", "m", "--lock-on-screen-lock=false"], &bus);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(e.vault_env(&["unmount", "m"], &bus).status.success());
    fake.call("Emit", Some("unlock"));
    let o = e.vault_env(&["mount", "m"], &bus);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
}

/// Nothing sets the idle hint outside a graphical session: the protection
/// is reported unsupported, and the idle timeout ends the mount although
/// the hint says "not idle" throughout.
#[test]
fn system_idle_is_unsupported_without_a_desktop() {
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let Some(fake) = FakeLogind::start() else {
        return common::skip("dbus-daemon or python3-dbus is not available");
    };
    let e = Env::new("idletty");
    let bus = [("DBUS_SYSTEM_BUS_ADDRESS", fake.addr.as_str())];
    // A graphical session: active, and the hint keeps the mount alive.
    let o = e.vault_env(&["mount", "m", "--idle-timeout", "3s", "--idle-source", "system"], &bus);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let st = e.vault_env(&["status", "--security"], &bus);
    let st = String::from_utf8_lossy(&st.stdout);
    assert!(st.contains("system-idle            active"), "{st}");
    assert!(!wait_unmounted(&e.m(), Duration::from_secs(6)), "in use by the hint");
    assert!(e.vault_env(&["unmount", "m"], &bus).status.success());
    // A text console.
    fake.call("Emit", Some("tty"));
    let o = e.vault_env(&["mount", "m", "--idle-timeout", "3s", "--idle-source", "system"], &bus);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let st = e.vault_env(&["status", "--security"], &bus);
    let st = String::from_utf8_lossy(&st.stdout);
    assert!(st.contains("system-idle            unsupported"), "{st}");
    assert!(
        wait_unmounted(&e.m(), Duration::from_secs(8)),
        "the idle timeout did not end the mount"
    );
}

/// The watchdog finds a dead mount whose path was given through a
/// symbolic link: the mount table names the resolved path.
#[test]
fn watchdog_detaches_a_dead_mount_reached_through_a_link() {
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let e = Env::new("linked");
    std::fs::create_dir_all(e.dir.join("real/m")).unwrap();
    std::os::unix::fs::symlink(e.dir.join("real"), e.dir.join("link")).unwrap();
    let o = e.vault(&["mount", "link/m"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let real = std::fs::canonicalize(e.dir.join("real")).unwrap().join("m");
    assert!(mounted(&real));
    let pid = worker_pid(&e).expect("worker");
    let pid = rustix::process::Pid::from_raw(pid.parse().unwrap()).unwrap();
    rustix::process::kill_process(pid, rustix::process::Signal::KILL).unwrap();
    assert!(
        wait_unmounted(&real, Duration::from_secs(10)),
        "the watchdog did not detach the dead mount"
    );
}

#[test]
fn required_screen_lock_refuses_without_logind() {
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let e = Env::new("nologind");
    let bus = [("DBUS_SYSTEM_BUS_ADDRESS", "unix:path=/nonexistent/bus")];
    let o = e.vault_env(&["mount", "m", "--profile", "hardened"], &bus);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("screen-lock monitoring is required but unavailable"));
    assert!(!mounted(&e.m()));
    // The standard profile goes ahead and says what it lacks.
    let o = e.vault_env(&["mount", "m"], &bus);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(String::from_utf8_lossy(&o.stderr).contains("note: screen-lock: unsupported"));
}

#[test]
fn watchdog_ends_a_stalled_worker() {
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let e = Env::new("watchdog");
    assert!(e.vault(&["mount", "m"]).status.success());
    let pid = std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|d| d.ok())
        .find(|d| {
            std::fs::read(d.path().join("cmdline")).is_ok_and(|c| {
                c.split(|&b| b == 0).nth(1) == Some(b"__mount")
                    && c.windows(e.dir.as_os_str().len())
                        .any(|w| w == e.dir.as_os_str().as_encoded_bytes())
            })
        })
        .map(|d| d.file_name().into_string().unwrap())
        .expect("worker");
    // A stopped worker answers nothing; the watchdog (5 s pings, 4 misses)
    // kills it and detaches the mount.
    assert!(Command::new("kill").args(["-STOP", &pid]).status().unwrap().success());
    assert!(
        wait_unmounted(&e.m(), Duration::from_secs(35)),
        "the watchdog did not end the stalled mount"
    );
    assert!(!Path::new(&format!("/proc/{pid}")).exists() || std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap().contains(") Z"));
}

#[test]
fn maximum_profile_needs_a_device_and_locked_buffers() {
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let e = Env::new("maximum");
    let o = e.vault(&["mount", "m", "--profile", "maximum"]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("requires a device"));
    assert!(!mounted(&e.m()));
}

#[test]
fn forensic_mount_writes_nothing() {
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let e = Env::new("forensic");
    std::fs::write(e.dir.join("a.txt"), b"hello").unwrap();
    assert!(e.vault(&["add", "a.txt"]).status.success());
    let before = all_bytes(&e.dir.join("s"));
    let o = e.vault(&["mount", "m", "--forensic"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(std::fs::read(e.m().join("a.txt")).unwrap(), b"hello");
    assert!(std::fs::write(e.m().join("b.txt"), b"x").is_err(), "forensic mounts are read-only");
    assert!(e.vault(&["unmount", "m"]).status.success());
    assert_eq!(all_bytes(&e.dir.join("s")), before, "the vault directory is unchanged");
}

/// The PID of the mount worker serving `e`'s vault.
fn worker_pid(e: &Env) -> Option<String> {
    std::fs::read_dir("/proc")
        .unwrap()
        .filter_map(|d| d.ok())
        .find(|d| {
            std::fs::read(d.path().join("cmdline")).is_ok_and(|c| {
                c.split(|&b| b == 0).nth(1) == Some(b"__mount")
                    && c.windows(e.dir.as_os_str().len())
                        .any(|w| w == e.dir.as_os_str().as_encoded_bytes())
            })
        })
        .map(|d| d.file_name().into_string().unwrap())
}

/// Crash injection: the worker is killed (SIGKILL) at several points while
/// a file is being rewritten and saved. Afterwards the vault holds exactly
/// the old or the new version, `vault verify` finds nothing damaged, and
/// the watchdog has detached the dead mount.
#[test]
fn killed_worker_leaves_old_or_new_version() {
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let e = Env::new("crash");
    let old: Vec<u8> = (0..9u32 << 20).map(|i| (i % 251) as u8).collect();
    let new: Vec<u8> = (0..9u32 << 20).map(|i| (i % 241) as u8 ^ 0x5a).collect();
    std::fs::write(e.dir.join("f.bin"), &old).unwrap();
    std::fs::write(e.dir.join("new.bin"), &new).unwrap();
    assert!(e.vault(&["add", "f.bin"]).status.success());
    let mut saw = (0, 0);
    for delay_ms in [0u64, 20, 60, 120, 250, 500, 900] {
        assert!(e.vault(&["mount", "m"]).status.success(), "mount at {delay_ms} ms");
        let pid = worker_pid(&e).expect("worker");
        // A separate process: a descriptor opened in this one would be
        // inherited by any child another test forks meanwhile, whose close
        // at exec saves the partial file (docs/TRANSACTIONS.md, "Every
        // close saves"). Its failure is expected once the worker is gone.
        let mut writer = Command::new("cp")
            .arg(e.dir.join("new.bin"))
            .arg(e.m().join("f.bin"))
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(Duration::from_millis(delay_ms));
        // Signalled directly: a forked `kill` would inherit the writer's
        // descriptor and close it, which saves the partial file (see
        // docs/TRANSACTIONS.md, "Every close saves").
        let pid = rustix::process::Pid::from_raw(pid.parse().unwrap()).unwrap();
        rustix::process::kill_process(pid, rustix::process::Signal::KILL).unwrap();
        let _ = writer.wait();
        assert!(
            wait_unmounted(&e.m(), Duration::from_secs(10)),
            "the watchdog did not detach the dead mount"
        );
        let got = get(&e, "f.bin");
        if got == old {
            saw.0 += 1;
        } else if got == new {
            saw.1 += 1;
        } else {
            panic!("killed at {delay_ms} ms: neither the old nor the new version ({} bytes)", got.len());
        }
        let v = e.vault(&["verify"]);
        assert!(
            v.status.success(),
            "verify after a kill at {delay_ms} ms: {}",
            String::from_utf8_lossy(&v.stdout)
        );
        // Put the old version back for the next round.
        if got == new {
            std::fs::write(e.dir.join("f.bin"), &old).unwrap();
            assert!(e.vault(&["rm", "f.bin", "-f"]).status.success());
            assert!(e.vault(&["add", "f.bin"]).status.success());
        }
    }
    eprintln!("crash rounds: old version {} times, new version {} times", saw.0, saw.1);
}

/// VAULT 3 through a real mount: directories persist (empty ones too),
/// small writes into a large file, rename over, unlink while open, and an
/// emergency unmount that loses only what was not yet committed.
#[test]
fn vault3_mount() {
    use std::io::{Seek, SeekFrom, Write};
    if !fuse_available() {
        return common::skip("FUSE is not available");
    }
    let e = Env::with("v3", &["init", "--format", "3"]);
    std::fs::write(e.dir.join("keep.txt"), b"keep me\n").unwrap();
    assert!(e.vault(&["add", "keep.txt"]).status.success());
    let o = e.vault(&["mount", "m", "--for", "10m"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let m = e.m();
    std::fs::create_dir_all(m.join("a/empty")).unwrap();
    let big: Vec<u8> = (0..6_000_000u32).map(|i| (i * 7 % 253) as u8).collect();
    std::fs::write(m.join("a/big.bin"), &big).unwrap();
    {
        let mut f = std::fs::OpenOptions::new().write(true).open(m.join("a/big.bin")).unwrap();
        f.seek(SeekFrom::Start(3_000_000)).unwrap();
        f.write_all(b"HELLO").unwrap();
        f.sync_all().unwrap();
    }
    let mut big2 = big.clone();
    big2[3_000_000..3_000_005].copy_from_slice(b"HELLO");
    assert_eq!(std::fs::read(m.join("a/big.bin")).unwrap(), big2);
    std::fs::write(m.join("a/.x.swp"), b"two").unwrap();
    std::fs::write(m.join("a/x"), b"one").unwrap();
    std::fs::rename(m.join("a/.x.swp"), m.join("a/x")).unwrap();
    assert_eq!(std::fs::read(m.join("a/x")).unwrap(), b"two");
    let mut f = std::fs::File::open(m.join("keep.txt")).unwrap();
    std::fs::remove_file(m.join("keep.txt")).unwrap();
    let mut s = String::new();
    f.read_to_string(&mut s).unwrap();
    assert_eq!(s, "keep me\n");
    drop(f);
    std::fs::rename(m.join("a"), m.join("b")).unwrap();
    let marker = b"PLAINTEXT-MARKER-v3-91c4";
    std::fs::write(m.join("b/marker.txt"), marker).unwrap();
    let raw = all_bytes(&e.dir.join("s"));
    assert!(!raw.windows(marker.len()).any(|w| w == marker), "plaintext in the vault");
    std::fs::remove_file(m.join("b/marker.txt")).unwrap();
    assert!(e.vault(&["unmount", "m"]).status.success());
    assert!(wait_unmounted(&m, Duration::from_secs(5)));
    assert_eq!(String::from_utf8(e.vault(&["ls", "b"]).stdout).unwrap(), "big.bin\nempty/\nx\n");
    assert_eq!(get(&e, "b/big.bin"), big2);
    assert!(String::from_utf8(e.vault(&["trash"]).stdout).unwrap().contains("keep.txt"));

    // Committed survives an emergency unmount; an unclosed write does not.
    assert!(e.vault(&["mount", "m"]).status.success());
    std::fs::write(m.join("committed"), b"yes").unwrap();
    let mut open = std::fs::File::create(m.join("uncommitted")).unwrap();
    open.write_all(b"half").unwrap();
    // Over the socket: a child process would inherit `open` and close it.
    let reply = vault::mount::control(&std::fs::canonicalize(e.m()).unwrap(), "emergency").unwrap();
    assert_eq!(reply, "ok");
    drop(open);
    assert!(wait_unmounted(&m, Duration::from_secs(5)));
    assert_eq!(get(&e, "committed"), b"yes");
    assert_eq!(get(&e, "uncommitted"), b"", "created, but the data was never committed");
}
