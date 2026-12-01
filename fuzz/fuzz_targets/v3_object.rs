// SPDX-License-Identifier: GPL-3.0-or-later
//! Opening a VAULT 3 object never panics on any bytes, for every class;
//! the vault marker parser likewise.
#![no_main]
use vault::secret::{SecretArray, SecretVec};
use vault::store::Id;
use vault::v3::crypto::{Class, Keys};

libfuzzer_sys::fuzz_target!(|data: &[u8]| {
    let keys = Keys::derive([7; 16], &SecretArray::zero());
    let mut out = SecretVec::zeroed(0);
    for c in [Class::Root, Class::Page, Class::Chunk] {
        assert!(keys.open(c, &Id([1; 16]), data, &mut out).is_none(), "forged object accepted");
    }
    let _ = vault::v3::parse_marker(data);
});
