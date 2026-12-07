// SPDX-License-Identifier: GPL-3.0-or-later

//! systemd-logind events for a mount worker (Linux).
//!
//! - **Suspend**: with lock-on-sleep, the worker takes a *delay* inhibitor
//!   (`Inhibit("sleep", …, "delay")`), so logind waits for it, at most
//!   `InhibitDelayMaxSec` (5 s by default), before suspending. On
//!   `PrepareForSleep(true)` the session is revoked and the worker ends,
//!   which closes the inhibitor. Vault never blocks suspend: it uses delay,
//!   not block, and logind enforces the limit. Resume detection from the
//!   clocks (see `crate::session`) stays on as the backstop.
//! - **Screen lock**: the session's `Lock` signal (sent when anything asks
//!   the session to lock) and its `LockedHint` property (set by the
//!   desktop's screen locker). Desktops that never set either cannot be
//!   watched; a terminal-only session has no screen locker.
//! - **Session switching**: `Active` becoming false.
//! - **Logout**: the session's `State` becoming `closing`, or
//!   `SessionRemoved` for it. Always on: a mount never outlives the login
//!   session it was started from.
//! - **System idle**: `IdleHint`, polled every two seconds, when the policy
//!   counts system activity rather than filesystem requests. Only a
//!   graphical session has anything that sets the hint; in any other (a
//!   text console, ssh) it would read "not idle" for ever, so there it is
//!   reported unsupported and nothing counts as activity: the idle timeout
//!   then runs from the mount.
//! - **Locked already**: a session whose `LockedHint` is set when the mount
//!   starts is refused, since no further lock event would come.
//!
//! Signals are accepted only from the current owner of the logind bus
//! name (zbus checks the sender against it). If the bus connection drops
//! while a protection depends on it, the session is revoked.

use super::{Options, Status, Want};
use crate::error::{Error, Result};
use crate::session::{IdleSource, Reason, Session};
use std::sync::Arc;
use std::time::Duration;
use zbus::blocking::{Connection, Proxy};
use zbus::zvariant::{OwnedObjectPath, OwnedValue};

const DEST: &str = "org.freedesktop.login1";
const MANAGER: &str = "org.freedesktop.login1.Manager";
const SESSION: &str = "org.freedesktop.login1.Session";

/// What the logind monitor established.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    /// Locking before suspend (the clocks catch it on resume regardless).
    pub suspend: Status,
    pub screen: Status,
    pub logout: Status,
    pub system_idle: Status,
}

impl Report {
    fn unavailable(o: &Options) -> Report {
        let off_or = |on: bool| if on { Status::Unsupported } else { Status::DisabledByUser };
        Report {
            suspend: off_or(o.policy.lock_on_sleep),
            screen: off_or(o.screen_lock != Want::Off),
            logout: Status::Unsupported,
            system_idle: off_or(o.policy.idle_source == IdleSource::System),
        }
    }
}

type Wake = Arc<dyn Fn(Reason) + Send + Sync>;

/// Starts the monitors `o` asks for. `revoke` is called (possibly from
/// several threads, possibly more than once) with the reason to end the
/// session. Fails when a required protection cannot be established.
pub fn start(o: &Options, session: Arc<Session>, revoke: Wake) -> Result<Report> {
    let conn = match Connection::system() {
        Ok(c) => c,
        Err(e) => return unavailable(o, &format!("cannot reach logind: {e}")),
    };
    let manager = Proxy::new(&conn, DEST, "/org/freedesktop/login1", MANAGER).map_err(err)?;
    let path = match find_session(&manager) {
        Some(p) => p,
        None => return unavailable(o, "not running in a logind login session"),
    };
    let sess = Proxy::new(&conn, DEST, path.clone(), SESSION).map_err(err)?;
    let props = Proxy::new(&conn, DEST, path.clone(), "org.freedesktop.DBus.Properties").map_err(err)?;
    let mut report = Report::unavailable(o);

    // Logout: always.
    {
        let revoke = Arc::clone(&revoke);
        let ours = path.clone();
        let mut removed = manager.receive_signal("SessionRemoved").map_err(err)?;
        spawn("logind-logout", move || {
            for m in removed.by_ref() {
                if let Ok((_, p)) = m.body().deserialize::<(String, OwnedObjectPath)>()
                    && p == ours
                {
                    revoke(Reason::LoggedOut);
                    return;
                }
            }
            // The bus went away: logout can no longer be seen.
            revoke(Reason::MonitorFailed);
        })?;
        report.logout = Status::Active;
    }

    // Property changes: logout (State), switching (Active), screen lock.
    {
        let revoke = Arc::clone(&revoke);
        let screen = o.screen_lock != Want::Off;
        let mut changes = props.receive_signal("PropertiesChanged").map_err(err)?;
        spawn("logind-session", move || {
            for m in changes.by_ref() {
                let Ok((iface, changed, _)) = m
                    .body()
                    .deserialize::<(String, std::collections::HashMap<String, OwnedValue>, Vec<String>)>()
                else {
                    continue;
                };
                if iface != SESSION {
                    continue;
                }
                let flag = |k: &str| changed.get(k).and_then(|v| bool::try_from(v).ok());
                if changed.get("State").and_then(|v| <&str>::try_from(v).ok()) == Some("closing") {
                    revoke(Reason::LoggedOut);
                }
                if screen && flag("LockedHint") == Some(true) {
                    revoke(Reason::ScreenLocked);
                }
                if screen && flag("Active") == Some(false) {
                    revoke(Reason::SessionSwitched);
                }
            }
            revoke(Reason::MonitorFailed);
        })?;
    }

    if o.screen_lock != Want::Off {
        let revoke = Arc::clone(&revoke);
        let mut lock = sess.receive_signal("Lock").map_err(err)?;
        spawn("logind-lock", move || {
            if lock.next().is_some() {
                revoke(Reason::ScreenLocked);
            } else {
                revoke(Reason::MonitorFailed);
            }
        })?;
        report.screen = Status::Active;
        // Subscribed first, so a lock between this read and the signals is
        // not missed. A logind too old to have the hint cannot be asked.
        if matches!(sess.get_property::<bool>("LockedHint"), Ok(true)) {
            crate::bail!("{}", super::LOCKED_AT_START);
        }
    }

    if o.policy.lock_on_sleep {
        let inhibit: std::result::Result<zbus::zvariant::OwnedFd, _> = manager.call(
            "Inhibit",
            &("sleep", "Vault", "Lock mounted vaults before the system sleeps", "delay"),
        );
        let signal = manager.receive_signal("PrepareForSleep");
        match (inhibit, signal) {
            (Ok(fd), Ok(mut sleep)) => {
                let revoke = Arc::clone(&revoke);
                spawn("logind-sleep", move || {
                    // Held until the worker exits, which releases logind.
                    let _fd = fd;
                    for m in sleep.by_ref() {
                        if m.body().deserialize::<bool>() == Ok(true) {
                            revoke(Reason::Suspending);
                            // Give the worker its chance to exit first.
                            std::thread::sleep(Duration::from_secs(60));
                            return;
                        }
                    }
                    // Without logind, resume detection still revokes.
                })?;
                report.suspend = Status::Active;
            }
            _ => report.suspend = Status::Unsupported,
        }
    }

    if o.policy.idle_source == IdleSource::System {
        if sess.get_property::<bool>("IdleHint").is_err() {
            crate::bail!("the system idle hint is not available");
        }
        // A session type that cannot be read is treated as one without a
        // desktop. Unsupported, not active: with no poller nothing touches
        // the session, so the idle timeout ends it (fail closed).
        let kind = sess.get_property::<String>("Type").unwrap_or_default();
        if super::idle_hint_possible(&kind) {
            let revoke = Arc::clone(&revoke);
            let sess = sess.clone();
            spawn("logind-idle", move || {
                loop {
                    match sess.get_property::<bool>("IdleHint") {
                        Ok(false) => session.touch(),
                        Ok(true) => {}
                        Err(_) => {
                            revoke(Reason::MonitorFailed);
                            return;
                        }
                    }
                    std::thread::sleep(Duration::from_secs(2));
                }
            })?;
            report.system_idle = Status::Active;
        } else {
            report.system_idle = Status::Unsupported;
        }
    }
    // Keep the connection (and its signal routing) for the process's life.
    std::mem::forget(conn);
    Ok(report)
}

fn find_session(manager: &Proxy<'_>) -> Option<OwnedObjectPath> {
    let pid = std::process::id();
    if let Ok(p) = manager.call::<_, _, OwnedObjectPath>("GetSessionByPID", &(pid,)) {
        return Some(p);
    }
    let id = std::env::var("XDG_SESSION_ID").ok().filter(|s| !s.is_empty())?;
    manager.call::<_, _, OwnedObjectPath>("GetSession", &(id,)).ok()
}

fn unavailable(o: &Options, why: &str) -> Result<Report> {
    if o.screen_lock == Want::Required {
        crate::bail!("screen-lock monitoring is required but unavailable: {why}");
    }
    if o.policy.idle_source == IdleSource::System {
        crate::bail!("system idle monitoring is required but unavailable: {why}");
    }
    Ok(Report::unavailable(o))
}

fn err(e: zbus::Error) -> Error {
    Error::new(format!("logind: {e}"))
}

fn spawn(name: &str, f: impl FnOnce() + Send + 'static) -> Result<()> {
    std::thread::Builder::new()
        .name(name.into())
        .spawn(f)
        .map(|_| ())
        .map_err(|e| Error::new(format!("cannot start a monitor: {e}")))
}
