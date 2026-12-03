// SPDX-License-Identifier: GPL-3.0-or-later

//! The watchdog: one small process per mount, started by the worker,
//! holding no secrets (it is a fresh `exec` that never receives the key).
//!
//! - It watches a pipe from the worker. A clean lock disarms it after
//!   detaching the volume. If the worker dies, the pipe closes and the
//!   watchdog detaches the dead mount
//!   (otherwise left as "transport endpoint is not connected") and removes
//!   the stale control socket.
//! - Every [`PING`] it asks the worker's control loop, which is what
//!   enforces the session, for a reply. After [`FAILURES`] missed replies
//!   in a row the enforcement is presumed stalled: the watchdog kills the
//!   worker (through a pidfd on Linux, a process handle on Windows, and
//!   elsewhere only while it is still our parent, so never another process
//!   that reused the number) and detaches the mount. Killing the worker
//!   aborts the FUSE connection, so open files fail from then on.
//! - The worker in turn treats the watchdog's exit as a failure and
//!   revokes the session.
//!
//! Nothing here works while the whole machine is suspended or frozen; a
//! user-space watchdog cannot enforce anything when no code runs. The
//! session clocks catch up on resume.

use std::path::Path;
use std::time::Duration;

pub const CMD: &str = "__watchdog";
pub const PING: Duration = Duration::from_secs(5);
pub const FAILURES: u32 = 4;

/// Starts the watchdog for this worker. Keep the writer open while
/// the worker serves the mount.
pub fn spawn(sock: &Path, mnt: &Path, log: bool) -> std::io::Result<(std::process::Child, std::io::PipeWriter)> {
    let (r, w) = std::io::pipe()?;
    let exe = std::env::current_exe()?;
    let mut c = std::process::Command::new(exe);
    c.arg(CMD)
        .arg(std::process::id().to_string())
        .arg(sock)
        .arg(mnt)
        .arg(if log { "log" } else { "nolog" })
        .env_clear();
    // Only what the activity log needs to find its file.
    for v in ["HOME", "XDG_STATE_HOME", "PATH", "LOCALAPPDATA", "SystemRoot"] {
        if let Some(x) = std::env::var_os(v) {
            c.env(v, x);
        }
    }
    let child = c
        .current_dir(std::env::temp_dir())
        .stdin(r)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    Ok((child, w))
}

/// After a clean unmount, stop the watchdog without looking up the path,
/// which can be used by a new mount as soon as the worker replies.
pub(crate) fn disarm(pipe: &mut std::io::PipeWriter) {
    use std::io::Write;
    let _ = pipe.write_all(&[1]);
}

/// The watchdog's main loop; returns its exit status.
pub fn run(pid: &str, sock: &Path, mnt: &Path, log: bool) -> i32 {
    use std::sync::mpsc::RecvTimeoutError;
    // Only ever the worker that started us.
    let Some(parent) = pid.parse::<u32>().ok().and_then(|p| crate::platform::ipc::Parent::open(p).ok()) else {
        return 2;
    };
    // A byte signals a clean unmount. EOF or an error means the worker died.
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut b = [0u8; 1];
        let clean = std::io::Read::read(&mut std::io::stdin(), &mut b).is_ok_and(|n| n == 1 && b[0] == 1);
        let _ = tx.send(clean);
    });
    let mut misses = 0;
    loop {
        match rx.recv_timeout(PING) {
            Err(RecvTimeoutError::Timeout) => {}
            Ok(true) => return 0,
            _ => {
                cleanup(sock, mnt);
                return 0;
            }
        }
        match crate::mount::ping(sock) {
            true => misses = 0,
            false => misses += 1,
        }
        if misses >= FAILURES {
            parent.kill();
            if log {
                crate::activity::record("watchdog: the mount stopped answering; its worker was ended");
            }
            // Wait for the death to close the pipe, briefly.
            if rx.recv_timeout(Duration::from_secs(5)) != Ok(true) {
                cleanup(sock, mnt);
            }
            return 0;
        }
    }
}

/// Detaches `mnt` if a dead or abandoned vault mount is still there and
/// removes the socket if nothing answers on it.
fn cleanup(sock: &Path, mnt: &Path) {
    // A new worker may already serve this mount point: leave it alone.
    if crate::mount::ping(sock) {
        return;
    }
    if crate::mount::is_vault_mount(mnt) {
        crate::mount::detach(mnt);
    }
    // A named pipe goes with its process; a socket file stays behind.
    #[cfg(unix)]
    let _ = std::fs::remove_file(sock);
}
