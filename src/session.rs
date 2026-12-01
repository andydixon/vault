// SPDX-License-Identifier: GPL-3.0-or-later

//! Sentinel's session engine: whether a mounted vault may still be read.
//!
//! A session starts when the key is unlocked and ends, once and for good,
//! at the first of: its countdown, its idle timeout, a system sleep (when
//! the policy asks), a manual lock, or an event reported by one of the
//! monitors (`crate::sentinel`: screen lock, logout, device removal, a
//! failed monitor or watchdog), which call [`Session::revoke`]. Time is the suspend-aware
//! `CLOCK_BOOTTIME`, never the wall clock, so changing the date neither
//! extends nor ends a session and time spent asleep counts.
//!
//! Sleep is detected without any desktop service: `CLOCK_MONOTONIC` stops
//! while the machine is suspended and `CLOCK_BOOTTIME` does not, so their
//! difference grows only across a suspend. That revokes on resume, before
//! any further request is served; it cannot act before the suspend.
//!
//! Every filesystem request calls [`Session::admit`], which evaluates the
//! policy against the clock itself. Enforcement therefore never depends on
//! a timer thread running on time: a request after the deadline is refused
//! even if nothing else has noticed yet.

use std::sync::Mutex;
use std::time::Duration;

/// How much the sleep gap may grow before it counts as a suspend.
const SLEEP_SLACK: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Times {
    /// Since boot, including time asleep.
    pub boot: Duration,
    /// Since boot, excluding time asleep.
    pub awake: Duration,
}

pub trait Clock: Send + Sync {
    fn now(&self) -> Times;
}

/// `CLOCK_BOOTTIME` and `CLOCK_MONOTONIC`.
#[cfg(any(target_os = "linux", target_os = "android"))]
pub struct SystemClock;

#[cfg(any(target_os = "linux", target_os = "android"))]
impl Clock for SystemClock {
    fn now(&self) -> Times {
        use rustix::time::{ClockId, clock_gettime};
        let d = |t: rustix::time::Timespec| Duration::new(t.tv_sec as u64, t.tv_nsec as u32);
        Times {
            boot: d(clock_gettime(ClockId::Boottime)),
            awake: d(clock_gettime(ClockId::Monotonic)),
        }
    }
}

/// What counts as activity for the idle timeout.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum IdleSource {
    /// Any request in the mount, including indexers and open handles.
    #[default]
    Filesystem,
    /// The operating system's idle hint for the login session (keyboard
    /// and mouse), as reported by the desktop to logind.
    System,
    /// Interaction with Vault Desktop, reported over the control socket.
    Desktop,
}

/// Whether and how a session may be extended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ExtendRule {
    #[default]
    OneClick,
    /// Proof of the key (passphrase) for each extension.
    Reauthenticate,
    Prohibited,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    /// Countdown from unlock; `None` disables only this trigger.
    pub ttl: Option<Duration>,
    /// Revoke after this long without activity (see `idle_source`).
    pub idle: Option<Duration>,
    /// No extension may take the session past this, from unlock.
    pub max_life: Option<Duration>,
    pub lock_on_sleep: bool,
    /// Revoke when the screen locks or the login session is switched away.
    pub lock_on_screen_lock: bool,
    pub idle_source: IdleSource,
    pub extend: ExtendRule,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    Expired,
    Idle,
    /// Detected on resume, from the clocks.
    Slept,
    /// Announced by the system before suspending.
    Suspending,
    ScreenLocked,
    SessionSwitched,
    LoggedOut,
    DeviceRemoved,
    /// A monitor the policy depends on stopped working.
    MonitorFailed,
    WatchdogFailed,
    Locked,
    Emergency,
}

impl std::fmt::Display for Reason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Reason::Expired => "session expired",
            Reason::Idle => "idle timeout",
            Reason::Slept => "system slept",
            Reason::Suspending => "system going to sleep",
            Reason::ScreenLocked => "screen locked",
            Reason::SessionSwitched => "login session switched",
            Reason::LoggedOut => "logged out",
            Reason::DeviceRemoved => "required device removed",
            Reason::MonitorFailed => "a required monitor failed",
            Reason::WatchdogFailed => "watchdog failed",
            Reason::Locked => "locked",
            Reason::Emergency => "emergency lock",
        })
    }
}

/// Where a session is in its life, as `status` reports it. The earlier
/// states (locked, authenticating, preparing the mount) belong to the
/// command that starts the worker; a worker exists only once mounted.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    Mounted,
    /// A normal unmount is saving and detaching; requests still served.
    GracefulLocking,
    Revoked(Reason),
}

struct State {
    start: Duration,
    deadline: Option<Duration>,
    last_use: Duration,
    /// `boot − awake` when the session began.
    gap: Duration,
    revoked: Option<Reason>,
    graceful: bool,
}

pub struct Session {
    policy: Policy,
    clock: Box<dyn Clock>,
    state: Mutex<State>,
}

impl Session {
    pub fn new(policy: Policy, clock: Box<dyn Clock>) -> Session {
        let t = clock.now();
        let deadline = match (policy.ttl, policy.max_life) {
            (Some(a), Some(b)) => Some(t.boot + a.min(b)),
            (a, b) => a.or(b).map(|d| t.boot + d),
        };
        let state = State {
            start: t.boot,
            deadline,
            last_use: t.boot,
            gap: t.boot.saturating_sub(t.awake),
            revoked: None,
            graceful: false,
        };
        Session {
            policy,
            clock,
            state: Mutex::new(state),
        }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        // A panic elsewhere must not unlock anything: keep the state.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Evaluates the policy at `t`, recording the first reason found.
    fn evaluate(&self, st: &mut State, t: Times) -> Option<Reason> {
        if st.revoked.is_some() {
            return st.revoked;
        }
        let p = &self.policy;
        let reason = if p.lock_on_sleep && t.boot.saturating_sub(t.awake) > st.gap + SLEEP_SLACK {
            Some(Reason::Slept)
        } else if st.deadline.is_some_and(|d| t.boot >= d) {
            Some(Reason::Expired)
        } else if p.idle.is_some_and(|i| t.boot.saturating_sub(st.last_use) >= i) {
            Some(Reason::Idle)
        } else {
            None
        };
        st.revoked = reason;
        reason
    }

    /// Admits one filesystem request, counting it as activity, or says why
    /// the session is over.
    pub fn admit(&self) -> Result<(), Reason> {
        let t = self.clock.now();
        let mut st = self.state();
        match self.evaluate(&mut st, t) {
            Some(r) => Err(r),
            None => {
                if self.policy.idle_source == IdleSource::Filesystem {
                    st.last_use = t.boot;
                }
                Ok(())
            }
        }
    }

    /// Activity from the configured non-filesystem source.
    pub fn touch(&self) {
        let t = self.clock.now();
        let mut st = self.state();
        if self.evaluate(&mut st, t).is_none() {
            st.last_use = t.boot;
        }
    }

    pub fn policy(&self) -> &Policy {
        &self.policy
    }

    pub fn begin_graceful(&self) {
        self.state().graceful = true;
    }

    pub fn phase(&self) -> Phase {
        let t = self.clock.now();
        let mut st = self.state();
        match self.evaluate(&mut st, t) {
            Some(r) => Phase::Revoked(r),
            None if st.graceful => Phase::GracefulLocking,
            None => Phase::Mounted,
        }
    }

    /// Whether the session is over, without counting as activity.
    pub fn check(&self) -> Option<Reason> {
        let t = self.clock.now();
        let mut st = self.state();
        self.evaluate(&mut st, t)
    }

    /// Ends the session; the first reason recorded stays.
    pub fn revoke(&self, r: Reason) -> Reason {
        *self.state().revoked.get_or_insert(r)
    }

    /// Time left on the countdown, or `None` if there is none. Zero once
    /// revoked.
    pub fn remaining(&self) -> Option<Duration> {
        let t = self.clock.now();
        let mut st = self.state();
        if self.evaluate(&mut st, t).is_some() {
            return Some(Duration::ZERO);
        }
        st.deadline.map(|d| d.saturating_sub(t.boot))
    }

    /// Adds `by` to the countdown, up to the maximum lifetime; returns the
    /// new time left. Checked under the same lock as expiry, so an
    /// extension can never revive a session that has already ended.
    /// `proven` says the caller proved knowledge of the key, which an
    /// [`ExtendRule::Reauthenticate`] policy requires.
    pub fn extend(&self, by: Duration, proven: bool) -> Result<Duration, String> {
        let t = self.clock.now();
        let mut st = self.state();
        if let Some(r) = self.evaluate(&mut st, t) {
            return Err(format!("the session has ended ({r})"));
        }
        match self.policy.extend {
            ExtendRule::Prohibited => return Err("this session's policy does not allow extensions".into()),
            ExtendRule::Reauthenticate if !proven => return Err("this session's policy requires the passphrase to extend".into()),
            _ => {}
        }
        let Some(d) = st.deadline else {
            return Err("the session has no countdown to extend".into());
        };
        let cap = self.policy.max_life.map(|m| st.start + m);
        if cap.is_some_and(|c| d >= c) {
            return Err("the session is already at its maximum lifetime".into());
        }
        let new = cap.map_or(d + by, |c| (d + by).min(c));
        st.deadline = Some(new);
        Ok(new - t.boot)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    /// A clock the test moves by hand: `awake` and `asleep` in seconds.
    #[derive(Clone, Default)]
    struct Fake(Arc<(AtomicU64, AtomicU64)>);

    impl Fake {
        fn run(&self, s: u64) {
            self.0.0.fetch_add(s, Ordering::SeqCst);
        }
        fn sleep(&self, s: u64) {
            self.0.1.fetch_add(s, Ordering::SeqCst);
        }
    }

    impl Clock for Fake {
        fn now(&self) -> Times {
            let awake = Duration::from_secs(100 + self.0.0.load(Ordering::SeqCst));
            Times {
                boot: awake + Duration::from_secs(self.0.1.load(Ordering::SeqCst)),
                awake,
            }
        }
    }

    fn session(p: Policy) -> (Fake, Session) {
        let c = Fake::default();
        (c.clone(), Session::new(p, Box::new(c)))
    }

    const M: u64 = 60;

    #[test]
    fn countdown_expires_and_stays_expired() {
        let (c, s) = session(Policy {
            ttl: Some(Duration::from_secs(5 * M)),
            ..Default::default()
        });
        c.run(5 * M - 1);
        assert_eq!(s.admit(), Ok(()));
        assert_eq!(s.remaining(), Some(Duration::from_secs(1)));
        c.run(1);
        assert_eq!(s.admit(), Err(Reason::Expired));
        assert_eq!(s.remaining(), Some(Duration::ZERO));
        // Nothing revives it: not an extension, not a later revoke reason.
        assert!(s.extend(Duration::from_secs(M), false).is_err());
        assert_eq!(s.revoke(Reason::Locked), Reason::Expired);
        assert_eq!(s.check(), Some(Reason::Expired));
    }

    #[test]
    fn no_expiry_disables_only_the_countdown() {
        let (c, s) = session(Policy {
            idle: Some(Duration::from_secs(M)),
            ..Default::default()
        });
        assert_eq!(s.remaining(), None);
        assert!(s.extend(Duration::from_secs(M), false).is_err());
        c.run(10_000);
        assert_eq!(s.admit(), Err(Reason::Idle));
    }

    #[test]
    fn activity_resets_idle_but_not_the_countdown() {
        let (c, s) = session(Policy {
            ttl: Some(Duration::from_secs(10 * M)),
            idle: Some(Duration::from_secs(2 * M)),
            ..Default::default()
        });
        for _ in 0..4 {
            // 119 s apart: never idle; 476 s in total.
            c.run(2 * M - 1);
            assert_eq!(s.admit(), Ok(()));
        }
        // check() is not activity.
        c.run(M);
        assert_eq!(s.check(), None);
        // 600 s: the countdown ends even though idle has not yet fired.
        c.run(64);
        assert_eq!(s.check(), Some(Reason::Expired));
    }

    #[test]
    fn idle_without_requests() {
        let (c, s) = session(Policy {
            idle: Some(Duration::from_secs(M)),
            ..Default::default()
        });
        c.run(M);
        assert_eq!(s.check(), Some(Reason::Idle));
    }

    #[test]
    fn time_asleep_counts_and_sleep_revokes() {
        let p = Policy {
            ttl: Some(Duration::from_secs(60 * M)),
            ..Default::default()
        };
        // Without lock-on-sleep, sleeping still uses up the countdown.
        let (c, s) = session(p);
        c.sleep(30 * M);
        assert_eq!(s.remaining(), Some(Duration::from_secs(30 * M)));
        c.sleep(30 * M);
        assert_eq!(s.admit(), Err(Reason::Expired));
        // With it, any real suspend ends the session on resume.
        let (c, s) = session(Policy { lock_on_sleep: true, ..p });
        c.sleep(1);
        assert_eq!(s.admit(), Ok(()), "within the slack");
        c.sleep(5);
        assert_eq!(s.admit(), Err(Reason::Slept));
    }

    #[test]
    fn extensions_are_capped_by_the_lifetime() {
        let (c, s) = session(Policy {
            ttl: Some(Duration::from_secs(15 * M)),
            max_life: Some(Duration::from_secs(60 * M)),
            ..Default::default()
        });
        c.run(10 * M);
        assert_eq!(s.extend(Duration::from_secs(15 * M), false), Ok(Duration::from_secs(20 * M)));
        assert_eq!(s.extend(Duration::from_secs(60 * M), false), Ok(Duration::from_secs(50 * M)));
        assert!(s.extend(Duration::from_secs(M), false).is_err());
        c.run(50 * M);
        assert_eq!(s.admit(), Err(Reason::Expired));
    }

    #[test]
    fn lifetime_alone_is_a_deadline() {
        let (c, s) = session(Policy {
            max_life: Some(Duration::from_secs(M)),
            ..Default::default()
        });
        c.run(M);
        assert_eq!(s.admit(), Err(Reason::Expired));
    }

    #[test]
    fn manual_revoke_is_final() {
        let (_, s) = session(Policy::default());
        assert_eq!(s.revoke(Reason::Emergency), Reason::Emergency);
        assert_eq!(s.revoke(Reason::Locked), Reason::Emergency);
        assert_eq!(s.admit(), Err(Reason::Emergency));
    }

    #[test]
    fn extension_rules() {
        let p = Policy {
            ttl: Some(Duration::from_secs(M)),
            ..Default::default()
        };
        let (_, s) = session(Policy {
            extend: ExtendRule::Prohibited,
            ..p
        });
        assert!(s.extend(Duration::from_secs(M), true).is_err());
        let (_, s) = session(Policy {
            extend: ExtendRule::Reauthenticate,
            ..p
        });
        assert!(s.extend(Duration::from_secs(M), false).is_err());
        assert_eq!(s.extend(Duration::from_secs(M), true), Ok(Duration::from_secs(2 * M)));
    }

    #[test]
    fn idle_sources() {
        let p = Policy {
            idle: Some(Duration::from_secs(M)),
            idle_source: IdleSource::System,
            ..Default::default()
        };
        let (c, s) = session(p);
        // Filesystem requests do not count; touches do.
        c.run(M - 1);
        assert_eq!(s.admit(), Ok(()));
        s.touch();
        c.run(M - 1);
        assert_eq!(s.check(), None);
        c.run(1);
        assert_eq!(s.admit(), Err(Reason::Idle));
        s.touch();
        assert_eq!(s.check(), Some(Reason::Idle), "a touch never revives");
    }

    #[test]
    fn phases() {
        let (_, s) = session(Policy::default());
        assert_eq!(s.phase(), Phase::Mounted);
        s.begin_graceful();
        assert_eq!(s.phase(), Phase::GracefulLocking);
        s.revoke(Reason::ScreenLocked);
        assert_eq!(s.phase(), Phase::Revoked(Reason::ScreenLocked));
    }

    #[test]
    fn extension_racing_expiry_never_revives() {
        let (c, s) = session(Policy {
            ttl: Some(Duration::from_secs(M)),
            ..Default::default()
        });
        let s = Arc::new(s);
        let t = {
            let s = Arc::clone(&s);
            std::thread::spawn(move || (0..1000).filter(|_| s.extend(Duration::from_secs(1), false).is_ok()).count())
        };
        c.run(100 * M);
        t.join().unwrap();
        assert_eq!(s.admit(), Err(Reason::Expired));
        assert!(s.extend(Duration::from_secs(M), false).is_err());
    }
}
