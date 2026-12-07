// SPDX-License-Identifier: GPL-3.0-or-later

//! Presence-only USB tethering: a registered device must stay attached
//! while a vault is mounted. (Proof of possession of a security key is
//! `fido.rs`.)
//!
//! Devices are identified by vendor ID, product ID and serial number: from
//! sysfs (`/sys/bus/usb/devices`) on Linux, IOKit on macOS and SetupAPI on
//! Windows (`platform::usbdev`; those two unverified). **These identifiers are not secret and
//! can be copied by a device built to imitate another**; presence of a
//! matching device proves nothing cryptographically. It protects against
//! the device (and so its owner) walking away, not against a forger.
//!
//! On Linux removal is noticed from kernel uevents (a netlink socket, no
//! udev daemon needed), confirmed against sysfs, and re-checked at least
//! once a second by the clock, however many events arrive, in case one is
//! missed; a device that is present but deauthorised (`authorized` 0)
//! counts as absent, and a netlink socket that fails ends the session as a
//! failed monitor. Elsewhere the device
//! list is read twice a second; failing to read it counts as removal.
//! Reinsertion never unlocks anything.

// The sysfs reader is Linux's; elsewhere only its tests use it.
#![cfg_attr(not(target_os = "linux"), allow(dead_code, unused_imports))]

use crate::error::{Error, Result};
use std::path::{Path, PathBuf};

/// One attached USB device, as sysfs describes it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Device {
    /// The sysfs name, such as `1-1.2`; changes with the port.
    pub port: String,
    pub vendor: u16,
    pub product: u16,
    pub serial: Option<String>,
    pub manufacturer: Option<String>,
    pub model: Option<String>,
    pub authorized: bool,
    /// What the device offers, from its interface classes and vendor.
    pub capabilities: Vec<&'static str>,
}

impl Device {
    /// The stable identifier enrolment records: `usb:VVVV:PPPP:SERIAL`.
    /// Without a serial number two identical devices cannot be told apart,
    /// and such a device cannot be enrolled.
    pub fn id(&self) -> Option<String> {
        let serial = self.serial.as_deref().filter(|s| !s.trim().is_empty())?;
        Some(format!("usb:{:04x}:{:04x}:{serial}", self.vendor, self.product))
    }

    pub fn name(&self) -> String {
        match (&self.manufacturer, &self.model) {
            (Some(m), Some(p)) if p.starts_with(m.as_str()) => p.clone(),
            (Some(m), Some(p)) => format!("{m} {p}"),
            (None, Some(p)) => p.clone(),
            (Some(m), None) => m.clone(),
            (None, None) => format!("USB device {:04x}:{:04x}", self.vendor, self.product),
        }
    }
}

fn read(dir: &Path, name: &str) -> Option<String> {
    let s = std::fs::read_to_string(dir.join(name)).ok()?;
    let s = s.trim_end_matches('\n').to_string();
    (!s.is_empty()).then_some(s)
}

fn hex16(dir: &Path, name: &str) -> Option<u16> {
    u16::from_str_radix(&read(dir, name)?, 16).ok()
}

/// What the interfaces of the device at `dir` offer.
fn capabilities(dir: &Path, port: &str, vendor: u16) -> Vec<&'static str> {
    let mut caps = Vec::new();
    let mut push = |c| {
        if !caps.contains(&c) {
            caps.push(c);
        }
    };
    if vendor == 0x1050 {
        push("yubikey");
    }
    let Ok(entries) = std::fs::read_dir(dir) else { return caps };
    for e in entries.flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        // Interfaces are named PORT:CONFIG.INTERFACE.
        if !n.starts_with(&format!("{port}:")) {
            continue;
        }
        let p = e.path();
        match read(&p, "bInterfaceClass").as_deref() {
            Some("08") => push("storage"),
            Some("0b") => push("smart-card"),
            Some("03") => {
                if hid_is_fido(&p) {
                    push("fido");
                } else {
                    push("hid");
                }
            }
            _ => {}
        }
    }
    caps
}

/// Whether a HID interface's report descriptor uses the FIDO usage page
/// (0xF1D0): `06 D0 F1` in the descriptor.
fn hid_is_fido(iface: &Path) -> bool {
    let Ok(entries) = std::fs::read_dir(iface) else { return false };
    for e in entries.flatten() {
        if let Ok(d) = std::fs::read(e.path().join("report_descriptor"))
            && d.windows(3).any(|w| w == [0x06, 0xd0, 0xf1])
        {
            return true;
        }
    }
    false
}

/// Every USB device under `root` (normally `/sys/bus/usb/devices`),
/// excluding root hubs and interfaces.
pub fn list_in(root: &Path) -> Vec<Device> {
    let Ok(entries) = std::fs::read_dir(root) else { return Vec::new() };
    let mut out = Vec::new();
    for e in entries.flatten() {
        let port = e.file_name().to_string_lossy().into_owned();
        if port.contains(':') || port.starts_with("usb") {
            continue;
        }
        let dir = e.path();
        let (Some(vendor), Some(product)) = (hex16(&dir, "idVendor"), hex16(&dir, "idProduct")) else {
            continue;
        };
        out.push(Device {
            capabilities: capabilities(&dir, &port, vendor),
            port,
            vendor,
            product,
            serial: read(&dir, "serial"),
            manufacturer: read(&dir, "manufacturer"),
            model: read(&dir, "product"),
            authorized: read(&dir, "authorized").as_deref() != Some("0"),
        });
    }
    out.sort_by(|a, b| a.port.cmp(&b.port));
    out
}

pub const SYSFS: &str = "/sys/bus/usb/devices";

#[cfg(target_os = "linux")]
pub fn list() -> Vec<Device> {
    list_in(Path::new(SYSFS))
}

/// Whether attached devices can be listed here at all.
pub fn supported() -> bool {
    cfg!(target_os = "linux") || from_platform().is_some()
}

#[cfg(not(target_os = "linux"))]
pub fn list() -> Vec<Device> {
    from_platform().unwrap_or_default()
}

#[cfg(target_os = "linux")]
fn from_platform() -> Option<Vec<Device>> {
    None
}

/// The platform's list (`platform::usbdev`), described as sysfs would.
#[cfg(not(target_os = "linux"))]
fn from_platform() -> Option<Vec<Device>> {
    let raw = crate::platform::usbdev::enumerate()?;
    let mut out: Vec<Device> = raw
        .into_iter()
        .map(|d| Device {
            capabilities: if d.vendor == YUBICO { vec!["yubikey"] } else { Vec::new() },
            port: d.port,
            vendor: d.vendor,
            product: d.product,
            serial: d.serial,
            manufacturer: d.manufacturer,
            model: d.model,
            authorized: true,
        })
        .collect();
    out.sort_by(|a, b| a.port.cmp(&b.port));
    Some(out)
}

#[cfg_attr(target_os = "linux", allow(dead_code))]
const YUBICO: u16 = 0x1050;

/// Whether `id` is attached (and, on Linux, authorised) now.
pub fn present(id: &str) -> bool {
    #[cfg(target_os = "linux")]
    return present_in(Path::new(SYSFS), id);
    #[cfg(not(target_os = "linux"))]
    return from_platform().is_some_and(|l| l.iter().any(|d| d.id().as_deref() == Some(id)));
}

/// Whether a device with identifier `id` is attached and authorised.
pub fn present_in(root: &Path, id: &str) -> bool {
    list_in(root).iter().any(|d| d.authorized && d.id().as_deref() == Some(id))
}

/// A registered device: a name the user chose and its identifier.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Enrolled {
    pub name: String,
    pub id: String,
    pub description: String,
}

/// `$XDG_CONFIG_HOME/vault/devices.json` (or `~/.config/...`). Holds no
/// secrets and nothing specific to either key, so it reveals nothing
/// about decoy identities.
pub fn registry_path() -> Result<PathBuf> {
    let base = match std::env::var_os("XDG_CONFIG_HOME").filter(|v| !v.is_empty()) {
        Some(v) => PathBuf::from(v),
        None => crate::util::home_dir().ok_or("cannot find the home directory")?.join(".config"),
    };
    Ok(base.join("vault").join("devices.json"))
}

pub fn load(path: &Path) -> Result<Vec<Enrolled>> {
    match std::fs::read(path) {
        Ok(b) => serde_json::from_slice(&b).map_err(|e| Error::new(format!("{}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(Error::io("open", path, &e)),
    }
}

pub fn save(path: &Path, list: &[Enrolled]) -> Result<()> {
    let dir = path.parent().expect("has a parent");
    crate::platform::fs::create_private_dir_all(dir).map_err(|e| Error::io("mkdir", dir, &e))?;
    let tmp = path.with_extension("json.tmp");
    let body = serde_json::to_vec_pretty(list).expect("serialisable");
    // Created anew with mode 0600 whatever the umask, so the registry is
    // private even where its directory is not; a leftover from an
    // interrupted save is replaced, never written through.
    let _ = std::fs::remove_file(&tmp);
    let mut f = crate::platform::fs::create_new_private(&tmp).map_err(|e| Error::io("create", &tmp, &e))?;
    std::io::Write::write_all(&mut f, &body).map_err(|e| Error::io("write", &tmp, &e))?;
    drop(f);
    std::fs::rename(&tmp, path).map_err(|e| Error::io("rename", path, &e))
}

/// Resolves a `--require-device` argument: a registered name or a
/// `usb:` identifier.
pub fn resolve(list: &[Enrolled], arg: &str) -> Option<String> {
    list.iter().find(|e| e.name == arg).map(|e| e.id.clone()).or_else(|| {
        let a = arg.strip_prefix("usb:")?;
        let mut parts = a.splitn(3, ':');
        let (v, p, s) = (parts.next()?, parts.next()?, parts.next()?);
        (u16::from_str_radix(v, 16).is_ok() && u16::from_str_radix(p, 16).is_ok() && !s.is_empty()).then(|| arg.to_string())
    })
}

/// Whether a kernel uevent (`ACTION@DEVPATH\0KEY=VALUE\0...`) concerns a
/// USB device being removed, unbound or changed: worth a sysfs re-check.
pub fn uevent_matters(msg: &[u8]) -> bool {
    let mut fields = msg.split(|&b| b == 0);
    let Some(head) = fields.next() else { return false };
    let Some(at) = head.iter().position(|&b| b == b'@') else {
        return false;
    };
    let action = &head[..at];
    if !matches!(action, b"remove" | b"unbind" | b"change" | b"offline") {
        return false;
    }
    fields.any(|f| f == b"SUBSYSTEM=usb") || head[at..].windows(4).any(|w| w == b"/usb")
}

/// How often the device is confirmed against the device list whatever
/// the events say.
const RECHECK: std::time::Duration = std::time::Duration::from_secs(1);

/// What the tether's event source reported.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Event {
    /// A kernel event; whether it calls for a re-check now.
    Uevent(bool),
    /// Nothing within the wait.
    Quiet,
    /// The source no longer works.
    Failed,
}

/// The tether's loop, apart from its sources: `next` waits at most the
/// given time for an event, `now` is a clock that only moves forward and
/// `present` reads the device list. Returns why the session must end.
///
/// The device is confirmed whenever an event asks for it and, by the
/// clock, at least every [`RECHECK`]: events that do not matter never put
/// the re-check off, however many arrive. An event source that fails ends
/// the watch: without it only the re-check would be left, and the
/// documented behaviour of a failed monitor is to revoke.
fn tether(
    mut next: impl FnMut(std::time::Duration) -> Event,
    now: impl Fn() -> std::time::Duration,
    present: impl Fn() -> bool,
) -> crate::session::Reason {
    use crate::session::Reason;
    let mut checked = now();
    loop {
        let wait = RECHECK.saturating_sub(now().saturating_sub(checked));
        let check = match next(wait) {
            Event::Failed => {
                return if present() { Reason::MonitorFailed } else { Reason::DeviceRemoved };
            }
            Event::Uevent(matters) => matters,
            Event::Quiet => false,
        };
        if check || now().saturating_sub(checked) >= RECHECK {
            if !present() {
                return Reason::DeviceRemoved;
            }
            checked = now();
        }
    }
}

/// Called once when the tether ends, with the reason to revoke for:
/// `DeviceRemoved`, or `MonitorFailed` when the device can no longer be
/// watched.
pub type Gone = Box<dyn Fn(crate::session::Reason) + Send>;

/// Watches for removal of `id` until it is gone, then calls `gone` once.
/// Returns an error if the device is absent now or cannot be watched;
/// then the protected mount must be refused.
#[cfg(not(target_os = "linux"))]
pub fn watch(id: String, gone: Gone) -> Result<()> {
    if !supported() {
        crate::bail!("attached devices cannot be listed on this system");
    }
    if !present(&id) {
        crate::bail!("the required device is not attached");
    }
    std::thread::Builder::new()
        .name("usb-tether".into())
        .spawn(move || {
            while present(&id) {
                std::thread::sleep(std::time::Duration::from_millis(500));
            }
            gone(crate::session::Reason::DeviceRemoved);
        })
        .map_err(|e| Error::new(format!("cannot watch devices: {e}")))?;
    Ok(())
}

/// As above, on Linux, against the sysfs tree at `root`.
#[cfg(target_os = "linux")]
pub fn watch(id: String, gone: Gone) -> Result<()> {
    watch_in(PathBuf::from(SYSFS), id, gone)
}

#[cfg(target_os = "linux")]
pub fn watch_in(root: PathBuf, id: String, gone: Gone) -> Result<()> {
    use rustix::io::Errno;
    use rustix::net::{AddressFamily, SocketType, netlink};
    if !present_in(&root, &id) {
        crate::bail!("the required device is not attached");
    }
    let sock = rustix::net::socket(AddressFamily::NETLINK, SocketType::DGRAM, Some(netlink::KOBJECT_UEVENT))
        .map_err(|e| Error::new(format!("cannot watch devices: {}", std::io::Error::from(e))))?;
    rustix::net::bind(&sock, &netlink::SocketAddrNetlink::new(0, 1))
        .map_err(|e| Error::new(format!("cannot watch devices: {}", std::io::Error::from(e))))?;
    std::thread::Builder::new()
        .name("usb-tether".into())
        .spawn(move || {
            let mut buf = vec![0u8; 8192];
            let start = std::time::Instant::now();
            let next = |wait: std::time::Duration| {
                let timeout = rustix::time::Timespec {
                    tv_sec: wait.as_secs() as _,
                    tv_nsec: wait.subsec_nanos() as _,
                };
                let mut fds = [rustix::event::PollFd::new(&sock, rustix::event::PollFlags::IN)];
                match rustix::event::poll(&mut fds, Some(&timeout)) {
                    Ok(0) | Err(Errno::INTR) => return Event::Quiet,
                    Ok(_) => {}
                    Err(_) => return Event::Failed,
                }
                match rustix::net::recv(&sock, &mut buf[..], rustix::net::RecvFlags::DONTWAIT) {
                    Ok((n, _)) => Event::Uevent(uevent_matters(&buf[..n.min(buf.len())])),
                    Err(Errno::INTR | Errno::AGAIN) => Event::Quiet,
                    // The kernel dropped events this socket was too slow
                    // for: one of them may have been the removal.
                    Err(Errno::NOBUFS) => Event::Uevent(true),
                    Err(_) => Event::Failed,
                }
            };
            gone(tether(next, || start.elapsed(), || present_in(&root, &id)));
        })
        .map_err(|e| Error::new(format!("cannot watch devices: {e}")))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    fn fake(root: &Path, port: &str, vid: &str, pid: &str, serial: Option<&str>, iface_class: &str) {
        let d = root.join(port);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("idVendor"), format!("{vid}\n")).unwrap();
        std::fs::write(d.join("idProduct"), format!("{pid}\n")).unwrap();
        std::fs::write(d.join("manufacturer"), "Yubico\n").unwrap();
        std::fs::write(d.join("product"), "YubiKey OTP+FIDO+CCID\n").unwrap();
        std::fs::write(d.join("authorized"), "1\n").unwrap();
        if let Some(s) = serial {
            std::fs::write(d.join("serial"), format!("{s}\n")).unwrap();
        }
        let i = d.join(format!("{port}:1.0"));
        std::fs::create_dir_all(i.join("0003:1050:0407.0001")).unwrap();
        std::fs::write(i.join("bInterfaceClass"), format!("{iface_class}\n")).unwrap();
        std::fs::write(i.join("0003:1050:0407.0001/report_descriptor"), [0x06, 0xd0, 0xf1, 0x09, 0x01]).unwrap();
    }

    // Interface directories are named `PORT:CONFIG.INTERFACE`, which is not
    // a file name Windows accepts; the sysfs reader is Linux's.
    #[cfg(not(windows))]
    #[test]
    fn enumerates_and_identifies() {
        let t = TempDir::new("usb");
        fake(&t.0, "1-1", "1050", "0407", Some("12345"), "03");
        fake(&t.0, "1-2", "0627", "0001", None, "0b");
        std::fs::create_dir_all(t.0.join("usb1")).unwrap();
        std::fs::create_dir_all(t.0.join("1-0:1.0")).unwrap();
        let l = list_in(&t.0);
        assert_eq!(l.len(), 2);
        assert_eq!(l[0].id().as_deref(), Some("usb:1050:0407:12345"));
        assert_eq!(l[0].capabilities, ["yubikey", "fido"]);
        assert_eq!(l[0].name(), "Yubico YubiKey OTP+FIDO+CCID");
        assert_eq!(l[1].id(), None, "no serial, not enrollable");
        assert_eq!(l[1].capabilities, ["smart-card"]);
        assert!(present_in(&t.0, "usb:1050:0407:12345"));
        std::fs::write(t.0.join("1-1/authorized"), "0\n").unwrap();
        assert!(!present_in(&t.0, "usb:1050:0407:12345"), "deauthorised counts as gone");
        assert!(!present_in(&t.0, "usb:1050:0407:99999"));
    }

    #[test]
    fn resolves_names_and_ids() {
        let l = vec![Enrolled {
            name: "key".into(),
            id: "usb:1050:0407:1".into(),
            description: String::new(),
        }];
        assert_eq!(resolve(&l, "key").as_deref(), Some("usb:1050:0407:1"));
        assert_eq!(resolve(&l, "usb:abcd:0001:x").as_deref(), Some("usb:abcd:0001:x"));
        for bad in ["other", "usb:zz:1:x", "usb:1:2:", "usb:1:2"] {
            assert_eq!(resolve(&l, bad), None, "{bad}");
        }
    }

    #[test]
    fn uevents() {
        assert!(uevent_matters(
            b"remove@/devices/pci0000:00/0000:00:01.2/usb1/1-1\0ACTION=remove\0SUBSYSTEM=usb\0"
        ));
        assert!(uevent_matters(b"unbind@/devices/x/usb1/1-1\0"));
        assert!(!uevent_matters(b"add@/devices/x/usb1/1-1\0SUBSYSTEM=usb\0"));
        assert!(!uevent_matters(b"remove@/devices/virtual/net/tap0\0SUBSYSTEM=net\0"));
        assert!(!uevent_matters(b"garbage"));
        assert!(!uevent_matters(b""));
    }

    /// A scripted event source and clock for [`tether`]: each event takes
    /// the time given with it, unless the wait asked for runs out first.
    fn run_tether(events: &[(u64, Event)], present_until_ms: u64) -> (crate::session::Reason, u64, Vec<u64>) {
        use std::cell::{Cell, RefCell};
        use std::time::Duration;
        let clock = Cell::new(0u64);
        let checks = RefCell::new(Vec::new());
        let mut script = events.iter().copied().peekable();
        let why = tether(
            |wait| {
                let wait = wait.as_millis() as u64;
                match script.peek().copied() {
                    Some((ms, e)) if ms <= wait => {
                        script.next();
                        clock.set(clock.get() + ms);
                        e
                    }
                    // The wait runs out first.
                    _ => {
                        clock.set(clock.get() + wait);
                        Event::Quiet
                    }
                }
            },
            || Duration::from_millis(clock.get()),
            || {
                checks.borrow_mut().push(clock.get());
                clock.get() < present_until_ms
            },
        );
        (why, clock.get(), checks.into_inner())
    }

    #[test]
    fn steady_events_do_not_starve_the_recheck() {
        use crate::session::Reason;
        // An unrelated event every 100 ms, for ever; the device goes at
        // 2.5 s without an event of its own.
        let noise = vec![(100, Event::Uevent(false)); 1000];
        let (why, at, checks) = run_tether(&noise, 2500);
        assert_eq!(why, Reason::DeviceRemoved);
        assert_eq!(checks, [1000, 2000, 3000], "confirmed every second by the clock");
        assert_eq!(at, 3000);
    }

    #[test]
    fn a_relevant_event_rechecks_at_once() {
        use crate::session::Reason;
        let (why, at, checks) = run_tether(&[(300, Event::Uevent(true))], 0);
        assert_eq!((why, at), (Reason::DeviceRemoved, 300));
        assert_eq!(checks, [300]);
        // Still there: the next re-check is a second after that one.
        let (why, _, checks) = run_tether(&[(300, Event::Uevent(true))], 1000);
        assert_eq!(why, Reason::DeviceRemoved);
        assert_eq!(checks, [300, 1300]);
    }

    #[test]
    fn quiet_waits_recheck_every_second() {
        let (why, _, checks) = run_tether(&[], 1500);
        assert_eq!(why, crate::session::Reason::DeviceRemoved);
        assert_eq!(checks, [1000, 2000]);
    }

    #[test]
    fn a_failing_source_revokes() {
        use crate::session::Reason;
        // The device is still attached: the monitor is what failed.
        let (why, at, _) = run_tether(&[(100, Event::Uevent(false)), (50, Event::Failed)], u64::MAX);
        assert_eq!((why, at), (Reason::MonitorFailed, 150));
        // Gone as well: say so.
        let (why, _, _) = run_tether(&[(50, Event::Failed)], 0);
        assert_eq!(why, Reason::DeviceRemoved);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn watch_reports_removal() {
        let t = TempDir::new("usb-watch");
        fake(&t.0, "1-1", "1050", "0407", Some("7"), "03");
        assert!(
            watch_in(t.0.clone(), "usb:1050:0407:8".into(), Box::new(|_| {})).is_err(),
            "absent at start"
        );
        let (tx, rx) = std::sync::mpsc::channel();
        watch_in(t.0.clone(), "usb:1050:0407:7".into(), Box::new(move |r| tx.send(r).unwrap())).unwrap();
        assert!(rx.recv_timeout(std::time::Duration::from_millis(1500)).is_err(), "still there");
        std::fs::remove_dir_all(t.0.join("1-1")).unwrap();
        let why = rx
            .recv_timeout(std::time::Duration::from_secs(3))
            .expect("noticed within the re-check interval");
        assert_eq!(why, crate::session::Reason::DeviceRemoved);
    }
}
