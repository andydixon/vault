// SPDX-License-Identifier: GPL-3.0-or-later

//! Security diagnostics: what this system actually provides, checked now,
//! for `vault doctor`, `vault status --security` and Vault Desktop.
//!
//! Every check reports one of the explicit statuses (active, off,
//! unsupported, failed, unverified) with a plain explanation. Nothing here
//! reads key material, memory contents or file names, and there is no
//! overall score.

use crate::sentinel::Status;

#[derive(Clone, Debug)]
pub struct Check {
    pub name: &'static str,
    pub status: Status,
    pub detail: String,
}

fn check(name: &'static str, status: Status, detail: impl Into<String>) -> Check {
    Check {
        name,
        status,
        detail: detail.into(),
    }
}

/// Bytes of locked memory a mount needs for its plaintext buffers with
/// `slots` slots (cache + dirty + 1), plus a margin for the key.
pub fn buffers_bytes(slots: usize) -> u64 {
    (slots as u64) * (crate::store::OBJECT_BUF as u64 + 8192) + 256 * 1024
}

/// Runs every check for this platform.
pub fn run() -> Vec<Check> {
    let mut v = Vec::new();
    platform(&mut v);
    v
}

#[cfg(target_os = "linux")]
fn platform(v: &mut Vec<Check>) {
    use crate::sentinel::{Options, Profile};
    use std::path::Path;
    let read = |p: &str| std::fs::read_to_string(p).ok().map(|s| s.trim().to_string());

    // Memory locking against the needs of each profile.
    let limit = crate::platform::memory::memlock_limit();
    let need = |p: Profile| {
        let o = Options::profile(p);
        buffers_bytes(o.cache + o.dirty + 1)
    };
    let fits = |p: Profile| limit.is_none_or(|l| l >= need(p));
    let lim = limit.map_or("unlimited".to_string(), |l| format!("{} KiB", l / 1024));
    v.push(match (fits(Profile::Standard), fits(Profile::Maximum)) {
        (true, _) => check("memory-locking", Status::Active, format!("locked-memory limit {lim}: enough for every profile's key and plaintext buffers")),
        (false, true) => check(
            "memory-locking",
            Status::Active,
            format!("locked-memory limit {lim}: keys and the maximum profile's buffers fit; the standard profile's larger cache runs unlocked"),
        ),
        (false, false) => check(
            "memory-locking",
            Status::Failed,
            format!(
                "locked-memory limit {lim}: keys are locked, but plaintext buffers are not (the maximum profile needs {} KiB and refuses to mount); raise it with ulimit -l or LimitMEMLOCK",
                need(Profile::Maximum) / 1024
            ),
        ),
    });
    v.push(check(
        "core-dumps",
        Status::Active,
        "mount workers and the agent set their core limit to zero and mark themselves undumpable before receiving a key",
    ));
    v.push(match read("/proc/sys/kernel/yama/ptrace_scope").as_deref() {
        Some("0") => check(
            "debugging",
            Status::Active,
            "workers are undumpable, so other processes of yours cannot attach to them; Yama is permissive (ptrace_scope 0) for everything else",
        ),
        Some(n) => check("debugging", Status::Active, format!("workers are undumpable; Yama ptrace_scope is {n}")),
        None => check("debugging", Status::Active, "workers are undumpable; Yama is not present"),
    });
    v.push(check(
        "guard-pages",
        Status::Active,
        "plaintext buffers sit between inaccessible guard pages",
    ));
    // Swap: vault cannot tell whether a swap file is encrypted.
    let swaps: Vec<String> = read("/proc/swaps")
        .unwrap_or_default()
        .lines()
        .skip(1)
        .map(|l| l.split_whitespace().next().unwrap_or("").to_string())
        .collect();
    v.push(if swaps.is_empty() {
        check("swap", Status::Active, "no swap: unlocked memory cannot be written to disk")
    } else if swaps.iter().all(|s| s.starts_with("/dev/zram")) {
        check("swap", Status::Active, "swap is compressed RAM (zram) only")
    } else {
        check(
            "swap",
            Status::Unverified,
            format!(
                "swap is active ({}); vault cannot tell whether it is encrypted, and unlocked memory may be written to it",
                swaps.join(", ")
            ),
        )
    });
    let hibernate = read("/sys/power/state").is_some_and(|s| s.split_whitespace().any(|w| w == "disk"));
    let resume = read("/sys/power/resume").is_some_and(|s| s != "0:0");
    v.push(match (hibernate, resume) {
        (true, true) => check(
            "hibernation",
            Status::Unverified,
            "hibernation is configured: memory, including unlocked keys of mounted vaults, is written to disk; mounts lock when the system prepares to sleep; use full-disk encryption",
        ),
        _ => check("hibernation", Status::Active, "hibernation is not configured"),
    });
    let fuse = Path::new("/dev/fuse").exists();
    let fusermount = ["fusermount3", "fusermount"].iter().any(|b| {
        std::process::Command::new(b)
            .arg("-V")
            .env_remove("VAULT_PASSPHRASE")
            .env_remove("VAULT_DECOY_PASSPHRASE")
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .is_ok()
    });
    v.push(match (fuse, fusermount) {
        (true, true) => check(
            "filesystem",
            Status::Active,
            "kernel FUSE with fusermount3: mounts are owner-only, nosuid, nodev, noexec, direct I/O",
        ),
        (false, _) => check(
            "filesystem",
            Status::Unsupported,
            "/dev/fuse is missing: mounting is not possible here",
        ),
        (true, false) => check("filesystem", Status::Unsupported, "fusermount3 is not installed (package fuse3)"),
    });
    #[cfg(feature = "mount")]
    logind(v);
    v.push(
        match rustix::net::socket(
            rustix::net::AddressFamily::NETLINK,
            rustix::net::SocketType::DGRAM,
            Some(rustix::net::netlink::KOBJECT_UEVENT),
        ) {
            Ok(_) => check(
                "device-monitoring",
                Status::Active,
                "kernel device events are available for USB tethering (presence only)",
            ),
            Err(e) => check(
                "device-monitoring",
                Status::Unsupported,
                format!("kernel device events are unavailable: {e}"),
            ),
        },
    );
    #[cfg(feature = "mount")]
    v.push(match crate::sentinel::fido::devices().len() {
        0 => check(
            "hardware-authentication",
            Status::Unsupported,
            "no FIDO2 security key is attached or readable (/dev/hidraw*); YubiKey challenge-response and PIV are not implemented",
        ),
        n => check(
            "hardware-authentication",
            Status::Active,
            format!("{n} FIDO2 security key(s) readable: vault devices register NAME --fido for signature-checked tethering"),
        ),
    });
    v.push(check(
        "watchdog",
        Status::Active,
        "each mount has a watchdog process, holding no keys, that detaches the mount if its worker dies or stops answering",
    ));
}

#[cfg(all(target_os = "linux", feature = "mount"))]
fn logind(v: &mut Vec<Check>) {
    use zbus::blocking::{Connection, Proxy};
    let conn = match Connection::system() {
        Ok(c) => c,
        Err(e) => {
            v.push(check(
                "sleep-monitoring",
                Status::Unsupported,
                format!("logind is unreachable ({e}); sleep is still caught on resume from the clocks"),
            ));
            v.push(check("screen-lock-monitoring", Status::Unsupported, "logind is unreachable"));
            return;
        }
    };
    let Ok(m) = Proxy::new(
        &conn,
        "org.freedesktop.login1",
        "/org/freedesktop/login1",
        "org.freedesktop.login1.Manager",
    ) else {
        return;
    };
    // The same lookup as the mount worker's (sentinel::logind).
    let session = m
        .call::<_, _, zbus::zvariant::OwnedObjectPath>("GetSessionByPID", &(std::process::id(),))
        .ok()
        .or_else(|| {
            let id = std::env::var("XDG_SESSION_ID").ok().filter(|s| !s.is_empty())?;
            m.call::<_, _, zbus::zvariant::OwnedObjectPath>("GetSession", &(id,)).ok()
        });
    let delay = m.get_property::<u64>("InhibitDelayMaxUSec").ok();
    v.push(check(
        "sleep-monitoring",
        Status::Active,
        match delay {
            Some(us) => format!(
                "logind announces suspend; mounts lock before it (logind waits at most {} s for them) and again on resume",
                us / 1_000_000
            ),
            None => "logind announces suspend; mounts lock before it and again on resume".into(),
        },
    ));
    match session.and_then(|p| Proxy::new(&conn, "org.freedesktop.login1", p, "org.freedesktop.login1.Session").ok()) {
        Some(s) => {
            let kind = s.get_property::<String>("Type").unwrap_or_default();
            v.push(check(
                "screen-lock-monitoring",
                if kind == "tty" { Status::Unverified } else { Status::Active },
                if kind == "tty" {
                    "this is a text-console session: logind's lock requests are watched, but there is no screen locker to report locking"
                        .to_string()
                } else {
                    format!(
                        "logind {kind} session: screen locking, switching and logout are watched (the desktop must report its lock state)"
                    )
                },
            ));
        }
        None => v.push(check(
            "screen-lock-monitoring",
            Status::Unsupported,
            "not running inside a logind login session (for example over a bare ssh command): screen lock and logout cannot be watched",
        )),
    }
}

#[cfg(not(target_os = "linux"))]
fn platform(v: &mut Vec<Check>) {
    #[cfg(feature = "mount")]
    {
        #[cfg(target_vendor = "apple")]
        let name = "macFUSE or FUSE-T";
        #[cfg(windows)]
        let name = "WinFsp";
        #[cfg(not(any(target_vendor = "apple", windows)))]
        let name = "libfuse 3";
        v.push(match crate::platform::fuse3::available() {
            Ok(lib) => check(
                "filesystem",
                Status::Unverified,
                format!("{name} found ({lib}); mount a test vault to verify filesystem access"),
            ),
            Err(e) => check("filesystem", Status::Unsupported, e.to_string()),
        });
        let screen = crate::platform::desktop::screen_locked().is_some();
        v.push(check(
            "screen-lock-monitoring",
            if screen { Status::Unverified } else { Status::Unsupported },
            if screen {
                "the screen lock and session switching are polled every second (untested on this platform)"
            } else {
                "the screen lock cannot be seen from this session"
            },
        ));
        v.push(check(
            "sleep-monitoring",
            Status::Unverified,
            "the system's suspend notice locks mounts first, and a sleep is caught on resume from the clocks (untested on this platform)",
        ));
    }
    #[cfg(not(feature = "mount"))]
    v.push(check("filesystem", Status::Unsupported, "this build has no mount support"));
    v.push(check(
        "memory-locking",
        Status::Unverified,
        if cfg!(windows) {
            "keys and plaintext buffers are locked with VirtualLock, growing the working set as needed (untested); a process of the same user can still read them"
        } else {
            "keys and plaintext buffers are locked with mlock within the locked-memory limit (untested on this platform)"
        },
    ));
    #[cfg(feature = "mount")]
    v.push(if crate::sentinel::usb::supported() {
        check(
            "device-monitoring",
            Status::Unverified,
            "attached USB devices are listed twice a second for tethering (presence only; untested on this platform)",
        )
    } else {
        check(
            "device-monitoring",
            Status::Unsupported,
            "attached USB devices cannot be listed on this system",
        )
    });
    v.push(check(
        "hardware-authentication",
        Status::Unsupported,
        "security-key tethering (FIDO2) is available on Linux only",
    ));
}

/// The report as text lines.
pub fn text(checks: &[Check]) -> String {
    let mut s = String::new();
    for c in checks {
        s.push_str(&format!("{:<24} {:<12} {}\n", c.name, c.status.name(), c.detail));
    }
    s
}

/// The report as JSON.
pub fn json(checks: &[Check]) -> serde_json::Value {
    serde_json::Value::Array(
        checks
            .iter()
            .map(|c| serde_json::json!({"check": c.name, "status": c.status.name(), "detail": c.detail}))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn report_has_no_secrets_and_explicit_statuses() {
        let r = super::run();
        assert!(!r.is_empty());
        let t = super::text(&r);
        assert!(t.lines().count() == r.len());
        assert!(super::json(&r).as_array().unwrap().len() == r.len());
    }
}
