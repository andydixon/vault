// SPDX-License-Identifier: GPL-3.0-or-later
//! The mount's untrusted text inputs never panic: worker options from argv,
//! status replies from a control socket, kernel uevents; options and
//! escaped paths round-trip.
#![no_main]
use vault::sentinel::Options;

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    #[cfg(target_os = "linux")]
    let _ = vault::sentinel::usb::uevent_matters(data);
    let Ok(s) = std::str::from_utf8(data) else { return };
    if let Some(o) = Options::decode(s) {
        assert_eq!(Options::decode(&o.encode()).as_ref(), Some(&o), "options round-trip");
    }
    #[cfg(target_os = "linux")]
    {
        let _ = vault::mount::Status::parse(s);
        assert_eq!(vault::mount::unesc(&vault::mount::esc(s)), s, "escape round-trip");
        assert!(!vault::mount::esc(s).contains(['\t', '\n']));
    }
});
