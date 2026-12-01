// SPDX-License-Identifier: GPL-3.0-or-later
//! The VAULT 3 metadata page decoder never panics, and accepts only
//! canonical pages: what it accepts re-encodes to exactly the same bytes.
#![no_main]

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    if let Some(again) = vault::v3::tree::page_roundtrip(data) {
        assert_eq!(&again[..], data, "non-canonical page accepted");
    }
});
