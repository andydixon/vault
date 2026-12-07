// SPDX-License-Identifier: GPL-3.0-or-later

//! Screen lock, session switching and input idle time outside Linux, by
//! polling `platform::desktop` every second: macOS (the window server's
//! session dictionary and event source) and Windows (the terminal-services
//! session state and the last input time). Unverified on both.
//!
//! A screen that is already locked when the mount starts refuses it.
//!
//! Before suspend the system notifies `platform::power` (Windows' suspend
//! callback, macOS's system-power notifications; unverified), which
//! revokes first; a sleep it misses is still caught on resume by the
//! session clocks (`sleep-on-resume`). Logging out ends the worker with the
//! user's other processes.

use super::{Options, Status, Want};
use crate::error::Result;
use crate::platform::desktop;
use crate::session::{IdleSource, Reason, Session};
use std::sync::Arc;
use std::time::Duration;

/// What this monitor established (the same fields as on Linux).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Report {
    pub suspend: Status,
    pub screen: Status,
    pub logout: Status,
    pub system_idle: Status,
}

type Wake = Arc<dyn Fn(Reason) + Send + Sync>;

/// Input within this long counts as activity.
const RECENT: Duration = Duration::from_secs(2);

pub fn start(o: &Options, session: Arc<Session>, revoke: Wake) -> Result<Report> {
    let off_or = |on: bool| if on { Status::Unsupported } else { Status::DisabledByUser };
    let mut report = Report {
        suspend: off_or(o.policy.lock_on_sleep),
        screen: off_or(o.screen_lock != Want::Off),
        logout: Status::Unsupported,
        system_idle: off_or(o.policy.idle_source == IdleSource::System),
    };
    if o.policy.lock_on_sleep {
        let revoke = Arc::clone(&revoke);
        if crate::platform::power::on_suspend(Box::new(move || revoke(Reason::Suspending))).is_ok() {
            report.suspend = Status::Active;
        }
    }
    let locked = if o.screen_lock != Want::Off {
        desktop::screen_locked()
    } else {
        None
    };
    // Locked already: no further lock event would come.
    if locked == Some(true) {
        crate::bail!("{}", super::LOCKED_AT_START);
    }
    let screen = locked.is_some();
    if o.screen_lock == Want::Required && !screen {
        crate::bail!("screen-lock monitoring is required but unavailable: the screen lock cannot be seen from this session");
    }
    let idle = o.policy.idle_source == IdleSource::System;
    if idle && desktop::input_idle().is_none() {
        crate::bail!("system idle monitoring is required but unavailable: the last input time cannot be read");
    }
    if screen {
        report.screen = Status::Active;
    }
    if idle {
        report.system_idle = Status::Active;
    }
    if !screen && !idle {
        return Ok(report);
    }
    std::thread::Builder::new()
        .name("screen".into())
        .spawn(move || {
            loop {
                if screen {
                    match desktop::screen_locked() {
                        Some(false) => {}
                        Some(true) => return revoke(Reason::ScreenLocked),
                        None => return revoke(Reason::MonitorFailed),
                    }
                }
                if idle {
                    match desktop::input_idle() {
                        Some(d) if d < RECENT => session.touch(),
                        Some(_) => {}
                        None => return revoke(Reason::MonitorFailed),
                    }
                }
                std::thread::sleep(Duration::from_secs(1));
            }
        })
        .map_err(|e| crate::error::Error::new(format!("cannot start a monitor: {e}")))?;
    Ok(report)
}
