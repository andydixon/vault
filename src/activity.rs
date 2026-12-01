// SPDX-License-Identifier: GPL-3.0-or-later

//! The local activity log: `$XDG_STATE_HOME/vault/activity.log` (or
//! `~/.local/state/vault/activity.log`), private to the user, kept under
//! [`LIMIT`] bytes. One line per event: mounts starting and ending, why a
//! session ended, protections that failed, watchdog actions.
//!
//! It never holds passphrases, keys, file names, contents, mount points or
//! anything that differs between the real and the decoy identity. It is on
//! by default for the standard profile and off for the hardened and
//! maximum profiles (`--log` overrides either way), because even times of
//! use are history someone may not want kept.

use std::io::Write;
use std::path::PathBuf;

pub const LIMIT: u64 = 256 * 1024;

pub fn path() -> Option<PathBuf> {
    let base = match std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        Some(v) => PathBuf::from(v),
        None => crate::util::home_dir()?.join(".local").join("state"),
    };
    Some(base.join("vault").join("activity.log"))
}

/// Appends one event. Failures are ignored: the log is a convenience and
/// must never stop a lock from happening.
pub fn record(event: &str) {
    let Some(p) = path() else { return };
    let Some(dir) = p.parent() else { return };
    if crate::platform::fs::create_private_dir_all(dir).is_err() {
        return;
    }
    // Over the limit: keep the newer half.
    if std::fs::metadata(&p).is_ok_and(|m| m.len() > LIMIT)
        && let Ok(old) = std::fs::read(&p)
    {
        let cut = old.len() / 2;
        let from = old[cut..].iter().position(|&b| b == b'\n').map_or(old.len(), |n| cut + n + 1);
        let _ = std::fs::write(&p, &old[from..]);
    }
    let mut o = std::fs::OpenOptions::new();
    o.create(true).append(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut o, 0o600);
    if let Ok(mut f) = o.open(&p) {
        let line = event.replace(['\n', '\r'], " ");
        let _ = writeln!(
            f,
            "{} {line}",
            jiff::Timestamp::now().round(jiff::Unit::Second).unwrap_or(jiff::Timestamp::now())
        );
    }
}

/// The last `n` lines, for `vault doctor --bundle` and Vault Desktop.
pub fn tail(n: usize) -> Vec<String> {
    let Some(p) = path() else { return Vec::new() };
    let s = std::fs::read_to_string(p).unwrap_or_default();
    let lines: Vec<String> = s.lines().map(str::to_string).collect();
    lines[lines.len().saturating_sub(n)..].to_vec()
}
