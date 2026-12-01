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
        let dir = std::env::temp_dir().join(format!("vault-mount-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("m")).unwrap();
        let e = Env { dir };
        assert!(e.vault(&["genkey"]).status.success());
        assert!(e.vault(&["init", "--filler", "0"]).status.success());
        e
    }

    fn vault(&self, args: &[&str]) -> Output {
        Command::new(env!("CARGO_BIN_EXE_vault"))
            .args(args)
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

    let o = e.vault(&["mount", "m", "--for", "10m"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(mounted(&e.m()));
    assert_eq!(std::fs::read(e.m().join("src/big")).unwrap(), body);
    assert_eq!(std::fs::read(e.m().join("src/d/small")).unwrap(), b"hi\n");
    // A range straddling the first object boundary.
    let mut f = std::fs::File::open(e.m().join("src/big")).unwrap();
    let mut buf = vec![0u8; 100];
    std::io::Seek::seek(&mut f, std::io::SeekFrom::Start(4_194_250)).unwrap();
    f.read_exact(&mut buf).unwrap();
    assert_eq!(buf, body[4_194_250..4_194_350]);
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
    assert!(list.contains(e.m().to_str().unwrap()) && list.contains("left"), "{list}");
    assert!(e.vault(&["extend", "m", "--for", "5m"]).status.success());

    // Busy: a graceful unmount refuses; an emergency one cuts off the open file.
    let o = e.vault(&["unmount", "m"]);
    assert!(!o.status.success() && mounted(&e.m()));
    assert!(e.vault(&["unmount", "m", "--emergency"]).status.success());
    assert!(f.read(&mut buf).is_err(), "no reads after an emergency lock");
    drop(f);
    assert!(wait_unmounted(&e.m(), Duration::from_secs(5)));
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
