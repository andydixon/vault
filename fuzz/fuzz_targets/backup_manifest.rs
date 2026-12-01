// SPDX-License-Identifier: GPL-3.0-or-later
//! Backup manifests never panic the parser, and nothing it accepts names
//! a path outside the backup.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Ok(m) = vault::backup::parse_manifest(data, 1) {
        for e in &m.entries {
            assert!(!e.path.starts_with('/') && !e.path.split('/').any(|c| c == ".." || c.is_empty()));
        }
    }
});
