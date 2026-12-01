// SPDX-License-Identifier: GPL-3.0-or-later

//! The watchdog: one small process per mount, started by the worker,
//! holding no secrets (it is a fresh `exec` that never receives the key).
//!
//! - It watches a pipe from the worker: when the worker dies, for any
//!   reason, the pipe closes and the watchdog detaches the dead mount
//!   (otherwise left as "transport endpoint is not connected") and removes
//!   the stale control socket.
//! - Every [`PING`] it asks the worker's control loop, which is what
//!   enforces the session, for a reply. After [`FAILURES`] missed replies
//!   in a row the enforcement is presumed stalled: the watchdog kills the
//!   worker (through a pidfd, so never another process that reused the
//!   number) and detaches the mount. Killing the worker aborts the FUSE
//!   connection, so open files fail from then on.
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

/// Starts the watchdog for this worker. The returned writer must be kept
/// open (and never written) for as long as the worker runs.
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
    for v in ["HOME", "XDG_STATE_HOME", "PATH"] {
        if let Some(x) = std::env::var_os(v) {
            c.env(v, x);
        }
    }
    let child = c
        .current_dir("/")
        .stdin(r)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()?;
    Ok((child, w))
}

/// The watchdog's main loop; returns its exit status.
pub fn run(pid: &str, sock: &Path, mnt: &Path, log: bool) -> i32 {
    use rustix::event::{PollFd, PollFlags, poll};
    let Some(pid) = pid.parse::<i32>().ok().and_then(rustix::process::Pid::from_raw) else {
        return 2;
    };
    // Only ever the worker that started us.
    if rustix::process::getppid() != Some(pid) {
        return 2;
    }
    let Ok(pidfd) = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty()) else {
        return 2;
    };
    let stdin = std::io::stdin();
    let mut misses = 0;
    let t = rustix::time::Timespec {
        tv_sec: PING.as_secs() as i64,
        tv_nsec: 0,
    };
    loop {
        let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
        match poll(&mut fds, Some(&t)) {
            Ok(0) | Err(rustix::io::Errno::INTR) => {}
            // Readable or hung up: the worker has gone (it never writes).
            Ok(_) => {
                cleanup(sock, mnt);
                return 0;
            }
            Err(_) => return 1,
        }
        match crate::mount::ping(sock) {
            true => misses = 0,
            false => misses += 1,
        }
        if misses >= FAILURES {
            let _ = rustix::process::pidfd_send_signal(&pidfd, rustix::process::Signal::KILL);
            if log {
                crate::activity::record("watchdog: the mount stopped answering; its worker was ended");
            }
            // Wait for the death to close the pipe, briefly.
            let mut fds = [PollFd::new(&stdin, PollFlags::IN)];
            let _ = poll(&mut fds, Some(&rustix::time::Timespec { tv_sec: 5, tv_nsec: 0 }));
            cleanup(sock, mnt);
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
    if std::os::unix::net::UnixStream::connect(sock).is_err() {
        let _ = std::fs::remove_file(sock);
    }
}
