// SPDX-License-Identifier: GPL-3.0-or-later

//! Vault Sentinel: what a mount's session depends on besides the clock.
//!
//! The session engine (`crate::session`) owns the decision. The monitors
//! here only report events to it, each calling [`Session::revoke`] (or
//! `touch` for activity) and waking the worker's loop:
//!
//! - `logind` (Linux): suspend preparation, screen lock, session switching,
//!   logout and the system idle hint, from systemd-logind over D-Bus, with
//!   a bounded sleep-delay inhibitor so the lock happens before suspend.
//! - `usb` (Linux): presence of an enrolled USB device, from kernel uevents
//!   with a sysfs re-check every second.
//! - `screen` (macOS and Windows, unverified): screen lock, session
//!   switching and input idle time, polled every second.
//! - `watchdog`: a separate process, holding no secrets, that kills
//!   a stalled worker and detaches mounts left behind by a dead one.
//!
//! A monitor the policy requires that cannot start refuses the mount; one
//! that fails later revokes the session (fail closed).
//!
//! [`Session::revoke`]: crate::session::Session::revoke

use crate::session::{ExtendRule, IdleSource, Policy};
use std::time::Duration;

#[cfg(all(feature = "mount", target_os = "linux"))]
pub mod fido;
#[cfg(all(feature = "mount", target_os = "linux"))]
pub mod logind;
#[cfg(all(feature = "mount", not(target_os = "linux")))]
pub mod screen;
#[cfg(any(target_os = "linux", feature = "mount"))]
pub mod usb;
#[cfg(feature = "mount")]
pub mod watchdog;

/// Why a mount is refused when its session's screen is locked already:
/// the monitors report the screen locking, which would never happen again.
#[cfg(feature = "mount")]
pub(crate) const LOCKED_AT_START: &str = "the screen is locked; unlock it before mounting";

/// Whether a logind session of type `kind` can have its `IdleHint` set.
/// The hint is set by a desktop environment for its graphical session;
/// nothing sets it for a text console, an ssh login or a session without
/// a type, where it would read "not idle" for ever.
#[cfg_attr(not(all(feature = "mount", target_os = "linux")), allow(dead_code))]
pub(crate) fn idle_hint_possible(kind: &str) -> bool {
    matches!(kind, "x11" | "wayland" | "mir")
}

/// Named policy templates; every setting can still be overridden.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Profile {
    Standard,
    Hardened,
    Maximum,
}

impl Profile {
    pub fn parse(s: &str) -> Option<Profile> {
        Some(match s {
            "standard" => Profile::Standard,
            "hardened" => Profile::Hardened,
            "maximum" => Profile::Maximum,
            _ => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Profile::Standard => "standard",
            Profile::Hardened => "hardened",
            Profile::Maximum => "maximum",
        }
    }
}

/// Whether a protection is wanted, and whether the mount may go ahead
/// without it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Want {
    Off,
    /// Used when the system supports it; reported when it does not.
    IfAvailable,
    /// The mount is refused when it cannot be established.
    Required,
}

/// Everything a mount worker needs to know, besides the key.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Options {
    pub profile: Profile,
    pub policy: Policy,
    pub writable: bool,
    /// Read-only, and nothing at all written to the vault directory.
    pub forensic: bool,
    pub screen_lock: Want,
    /// An enrolled device (its `usb:` identifier) that must stay attached.
    pub device: Option<String>,
    /// Decrypted objects cached for reading (each up to 4 MiB).
    pub cache: usize,
    /// Changed objects held in memory across all files being written.
    pub dirty: usize,
    /// Plaintext buffers must be locked in memory, or the mount fails.
    pub locked_buffers: bool,
    /// Record events in the activity log (`crate::activity`).
    pub log: bool,
    /// A security-key tether: how often it is checked, and how long each
    /// answer may take.
    pub verify_every: Duration,
    pub verify_deadline: Duration,
}

/// `--cache` presets by use, in decrypted objects of up to 4 MiB.
pub const CACHE_PRESETS: [(&str, usize); 3] = [("documents", 2), ("photos", 16), ("media", 32)];

/// A `--cache` value: a preset's name or a number of objects up to 64.
pub fn parse_cache(s: &str) -> Option<usize> {
    CACHE_PRESETS
        .iter()
        .find(|(n, _)| *n == s)
        .map(|&(_, c)| c)
        .or_else(|| s.parse().ok().filter(|&n: &usize| n <= 64))
}

impl Options {
    /// The proposed defaults for `profile`. Standard keeps a one-hour
    /// countdown (the specification proposes eight): a longer default
    /// would weaken what existing users of `vault mount` already have.
    pub fn profile(profile: Profile) -> Options {
        let m = |n: u64| Some(Duration::from_secs(60 * n));
        let (ttl, idle, screen, extend, cache, dirty, locked) = match profile {
            Profile::Standard => (m(60), None, Want::IfAvailable, ExtendRule::OneClick, 8, 8, false),
            Profile::Hardened => (m(60), m(15), Want::Required, ExtendRule::Reauthenticate, 2, 2, false),
            Profile::Maximum => (m(15), m(5), Want::Required, ExtendRule::Reauthenticate, 1, 1, true),
        };
        Options {
            profile,
            policy: Policy {
                ttl,
                idle,
                max_life: None,
                lock_on_sleep: true,
                lock_on_screen_lock: screen != Want::Off,
                idle_source: IdleSource::Filesystem,
                extend,
            },
            writable: true,
            forensic: false,
            screen_lock: screen,
            device: None,
            cache,
            dirty,
            locked_buffers: locked,
            log: profile == Profile::Standard,
            verify_every: Duration::from_secs(if profile == Profile::Standard { 60 } else { 15 }),
            verify_deadline: Duration::from_secs(5),
        }
    }

    /// The maximum profile insists on a tether; refuse without one.
    pub fn check(&self) -> Result<(), String> {
        if self.profile == Profile::Maximum && self.device.is_none() {
            return Err(
                "the maximum profile requires a device: register one with vault devices register, then use --require-device".into(),
            );
        }
        if self.forensic && self.writable {
            return Err("a forensic mount is always read-only".into());
        }
        if self.cache == 0 && self.dirty == 0 {
            return Err("at least one plaintext buffer is needed".into());
        }
        Ok(())
    }

    /// `key=value` pairs separated by `;`, for the worker's command line.
    /// Nothing secret is in here.
    pub fn encode(&self) -> String {
        let d = |d: Option<Duration>| d.map_or(0, |d| d.as_nanos() as u64);
        let p = &self.policy;
        let mut v = vec![
            format!("profile={}", self.profile.name()),
            format!("ttl={}", d(p.ttl)),
            format!("idle={}", d(p.idle)),
            format!("max={}", d(p.max_life)),
            format!("sleep={}", p.lock_on_sleep as u8),
            format!("screen={}", want_name(self.screen_lock)),
            format!("idlesrc={}", idle_name(p.idle_source)),
            format!("extend={}", extend_name(p.extend)),
            format!("rw={}", self.writable as u8),
            format!("forensic={}", self.forensic as u8),
            format!("cache={}", self.cache),
            format!("dirty={}", self.dirty),
            format!("locked={}", self.locked_buffers as u8),
            format!("log={}", self.log as u8),
            format!("verify={}", self.verify_every.as_nanos() as u64),
            format!("vdeadline={}", self.verify_deadline.as_nanos() as u64),
        ];
        if let Some(dev) = &self.device {
            v.push(format!("device={}", crate::store::hex(dev.as_bytes())));
        }
        v.join(";")
    }

    pub fn decode(s: &str) -> Option<Options> {
        let mut o = Options::profile(Profile::Standard);
        let mut seen = std::collections::HashSet::new();
        for kv in s.split(';') {
            let (k, v) = kv.split_once('=')?;
            if !seen.insert(k) {
                return None;
            }
            let n = || v.parse::<u64>().ok();
            let dur = || n().map(|n| (n > 0).then(|| Duration::from_nanos(n)));
            let flag = || match v {
                "0" => Some(false),
                "1" => Some(true),
                _ => None,
            };
            match k {
                "profile" => o.profile = Profile::parse(v)?,
                "ttl" => o.policy.ttl = dur()?,
                "idle" => o.policy.idle = dur()?,
                "max" => o.policy.max_life = dur()?,
                "sleep" => o.policy.lock_on_sleep = flag()?,
                "screen" => o.screen_lock = parse_want(v)?,
                "idlesrc" => o.policy.idle_source = parse_idle(v)?,
                "extend" => o.policy.extend = parse_extend(v)?,
                "rw" => o.writable = flag()?,
                "forensic" => o.forensic = flag()?,
                "cache" => o.cache = n().filter(|&n| n <= 64)? as usize,
                "dirty" => o.dirty = n().filter(|&n| n <= 64)? as usize,
                "locked" => o.locked_buffers = flag()?,
                "log" => o.log = flag()?,
                "verify" => o.verify_every = Duration::from_nanos(n().filter(|&n| n > 0)?),
                "vdeadline" => o.verify_deadline = Duration::from_nanos(n().filter(|&n| n > 0)?),
                "device" => o.device = Some(String::from_utf8(unhex(v)?).ok()?),
                _ => return None,
            }
        }
        o.policy.lock_on_screen_lock = o.screen_lock != Want::Off;
        Some(o)
    }
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}

pub fn want_name(w: Want) -> &'static str {
    match w {
        Want::Off => "off",
        Want::IfAvailable => "auto",
        Want::Required => "required",
    }
}

pub fn parse_want(s: &str) -> Option<Want> {
    Some(match s {
        "off" | "false" | "0" => Want::Off,
        "auto" => Want::IfAvailable,
        "required" | "true" | "1" => Want::Required,
        _ => return None,
    })
}

pub fn idle_name(i: IdleSource) -> &'static str {
    match i {
        IdleSource::Filesystem => "filesystem",
        IdleSource::System => "system",
        IdleSource::Desktop => "desktop",
    }
}

pub fn parse_idle(s: &str) -> Option<IdleSource> {
    Some(match s {
        "filesystem" | "fs" => IdleSource::Filesystem,
        "system" => IdleSource::System,
        "desktop" => IdleSource::Desktop,
        _ => return None,
    })
}

pub fn extend_name(e: ExtendRule) -> &'static str {
    match e {
        ExtendRule::OneClick => "click",
        ExtendRule::Reauthenticate => "passphrase",
        ExtendRule::Prohibited => "never",
    }
}

pub fn parse_extend(s: &str) -> Option<ExtendRule> {
    Some(match s {
        "click" | "one-click" => ExtendRule::OneClick,
        "passphrase" | "reauthenticate" => ExtendRule::Reauthenticate,
        "never" | "prohibited" => ExtendRule::Prohibited,
        _ => return None,
    })
}

/// The status of one protection, as diagnostics report it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    Active,
    DisabledByUser,
    Unsupported,
    Failed,
    Unverified,
}

impl Status {
    pub fn name(self) -> &'static str {
        match self {
            Status::Active => "active",
            Status::DisabledByUser => "off",
            Status::Unsupported => "unsupported",
            Status::Failed => "failed",
            Status::Unverified => "unverified",
        }
    }

    pub fn parse(s: &str) -> Option<Status> {
        Some(match s {
            "active" => Status::Active,
            "off" => Status::DisabledByUser,
            "unsupported" => Status::Unsupported,
            "failed" => Status::Failed,
            "unverified" => Status::Unverified,
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_graphical_sessions_have_an_idle_hint() {
        for kind in ["x11", "wayland", "mir"] {
            assert!(super::idle_hint_possible(kind), "{kind}");
        }
        // A text console, ssh (also "tty"), no type, unreadable, unknown.
        for kind in ["tty", "unspecified", "web", "", "X11", "wayland "] {
            assert!(!super::idle_hint_possible(kind), "{kind:?}");
        }
    }

    use super::*;

    #[test]
    fn cache_presets_and_numbers() {
        assert_eq!(parse_cache("photos"), Some(16));
        assert_eq!(parse_cache("0"), Some(0));
        assert_eq!(parse_cache("64"), Some(64));
        assert_eq!(parse_cache("65"), None);
        assert_eq!(parse_cache("Media"), None);
    }

    #[test]
    fn options_round_trip() {
        for p in [Profile::Standard, Profile::Hardened, Profile::Maximum] {
            let mut o = Options::profile(p);
            assert_eq!(Options::decode(&o.encode()).as_ref(), Some(&o));
            o.device = Some("usb:1050:0407:12;=34".into());
            o.writable = false;
            o.policy.idle_source = IdleSource::Desktop;
            o.policy.max_life = Some(Duration::from_secs(7));
            assert_eq!(Options::decode(&o.encode()).as_ref(), Some(&o));
        }
        for bad in [
            "",
            "ttl=1;ttl=2",
            "nope=1",
            "rw=2",
            "cache=65",
            "device=zz",
            "device=abc",
            "screen=maybe",
            "ttl",
        ] {
            assert_eq!(Options::decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn profiles() {
        let s = Options::profile(Profile::Standard);
        assert_eq!(s.policy.ttl, Some(Duration::from_secs(3600)));
        assert!(s.check().is_ok());
        let m = Options::profile(Profile::Maximum);
        assert!(m.locked_buffers && m.policy.extend == ExtendRule::Reauthenticate);
        assert!(m.check().is_err(), "needs a device");
        let m = Options {
            device: Some("usb:1:2:3".into()),
            ..m
        };
        assert!(m.check().is_ok());
        let f = Options { forensic: true, ..s };
        assert!(f.check().is_err());
    }
}
