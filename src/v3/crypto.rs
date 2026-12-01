// SPDX-License-Identifier: GPL-3.0-or-later

//! VAULT 3 keys and object encryption (docs/VAULT3_FORMAT.md, sections 3
//! and 4): HKDF purpose keys, HMAC locators and ownership tags, and
//! XChaCha20-Poly1305 objects padded to buckets.

use crate::rng::Rng;
use crate::secret::{SecretArray, SecretVec};
use crate::store::Id;
use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::{Tag, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use hmac::Mac;
use sha2::Sha256;

pub const VERSION: u8 = 1;
pub const NONCE: usize = 24;
pub const OWNER: usize = 16;
pub const TAG: usize = 16;
pub const HEADER: usize = 8;
/// Bytes of an object file that are not body.
pub const OVERHEAD: usize = NONCE + OWNER + TAG + HEADER;
/// The largest object file.
pub const MAX_OBJECT: usize = 4 << 20;
pub const FLAG_ZSTD: u8 = 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Class {
    Root = 1,
    Page = 2,
    Chunk = 3,
}

/// How object sizes are rounded (INFORMATION_LEAKAGE.md).
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Padding {
    Conservative,
    Balanced,
}

/// Every bucket size of `p`, ascending.
pub fn buckets(p: Padding) -> Vec<usize> {
    let mut v = Vec::new();
    let mut size = 4096;
    while size <= MAX_OBJECT {
        if p == Padding::Balanced && (32768..MAX_OBJECT).contains(&size) {
            v.extend((0..8).map(|k| size + k * size / 8));
        } else {
            v.push(size);
        }
        size *= 2;
    }
    v
}

/// The smallest bucket that holds a body of `len` bytes.
pub fn bucket_for(len: usize, p: Padding) -> Option<usize> {
    buckets(p).into_iter().find(|&b| b >= len + OVERHEAD)
}

fn hkdf(salt: &[u8], ikm: &[u8], info: &str) -> SecretArray<32> {
    let mut out = SecretArray::<32>::zero();
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info.as_bytes(), out.expose_mut())
        .expect("32 bytes is a valid HKDF length");
    out
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut m = <hmac::Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("any key length");
    for p in parts {
        m.update(p);
    }
    m.finalize().into_bytes().into()
}

/// `K_loc` for an identity whose KEM seed is `seed`.
pub fn locator_key(vault_id: &[u8; 16], seed: &[u8]) -> SecretArray<32> {
    hkdf(vault_id, seed, "vault3 locator v1")
}

/// The object ID for a locator label.
pub fn locator(k_loc: &SecretArray<32>, label: &str) -> Id {
    Id(hmac(k_loc.expose(), &[label.as_bytes()])[..16].try_into().expect("16 bytes"))
}

/// An identity's purpose keys, derived from its root key.
pub struct Keys {
    pub vault_id: [u8; 16],
    root: SecretArray<32>,
    page: SecretArray<32>,
    chunk: SecretArray<32>,
    owner: SecretArray<32>,
    dedup: SecretArray<32>,
}

impl Keys {
    pub fn derive(vault_id: [u8; 16], k_id: &SecretArray<32>) -> Keys {
        let k = |x: &str| hkdf(&vault_id, k_id.expose(), &format!("vault3 {x} v1"));
        Keys {
            vault_id,
            root: k("root"),
            page: k("page"),
            chunk: k("chunk"),
            owner: k("owner"),
            dedup: k("dedup"),
        }
    }

    /// Keeps the purpose keys out of swap (mounts).
    pub fn lock_memory(&self) -> std::io::Result<()> {
        for k in [&self.root, &self.page, &self.chunk, &self.owner, &self.dedup] {
            crate::platform::memory::lock_region(k.expose())?;
        }
        Ok(())
    }

    fn key(&self, c: Class) -> &SecretArray<32> {
        match c {
            Class::Root => &self.root,
            Class::Page => &self.page,
            Class::Chunk => &self.chunk,
        }
    }

    pub fn owner_tag(&self, id: &Id) -> [u8; OWNER] {
        hmac(self.owner.expose(), &[&self.vault_id, &id.0])[..OWNER]
            .try_into()
            .expect("16 bytes")
    }

    /// Whether an object file starting with `prefix` (at least 40 bytes)
    /// carries this identity's ownership tag for `id`.
    pub fn owns(&self, id: &Id, prefix: &[u8]) -> bool {
        prefix.len() >= NONCE + OWNER && crate::secret::subtle_eq::ct_eq(&prefix[NONCE..NONCE + OWNER], &self.owner_tag(id))
    }

    /// The deduplication fingerprint of a chunk's data.
    pub fn fingerprint(&self, data: &[u8]) -> [u8; 32] {
        hmac(self.dedup.expose(), &[data])
    }

    fn aad(&self, id: &Id, class: Class, owner: &[u8]) -> Vec<u8> {
        let mut a = Vec::with_capacity(64);
        a.extend_from_slice(b"vault3 object\0");
        a.extend_from_slice(&self.vault_id);
        a.extend_from_slice(&id.0);
        a.push(class as u8);
        a.extend_from_slice(owner);
        a
    }

    /// The complete object file for `body`, padded to its bucket.
    pub fn seal(&self, class: Class, id: &Id, flags: u8, body: &[u8], padding: Padding, rng: &mut Rng) -> Option<Vec<u8>> {
        let size = bucket_for(body.len(), padding)?;
        let mut file = vec![0u8; size];
        rng.fill(&mut file[..NONCE]);
        let owner = self.owner_tag(id);
        file[NONCE..NONCE + OWNER].copy_from_slice(&owner);
        let (head, rest) = file.split_at_mut(NONCE + OWNER);
        let (plain, tag_out) = rest.split_at_mut(size - NONCE - OWNER - TAG);
        plain[0] = VERSION;
        plain[1] = class as u8;
        plain[2] = flags;
        plain[4..8].copy_from_slice(&(body.len() as u32).to_le_bytes());
        plain[HEADER..HEADER + body.len()].copy_from_slice(body);
        let aead = XChaCha20Poly1305::new(self.key(class).expose().into());
        let nonce = XNonce::try_from(&head[..NONCE]).expect("nonce size");
        let tag = aead
            .encrypt_inout_detached(&nonce, &self.aad(id, class, &owner), plain.into())
            .expect("object within AEAD limits");
        tag_out.copy_from_slice(&tag);
        Some(file)
    }

    /// Authenticates and decrypts an object file into `out` (cleared;
    /// capacity at least the file size), leaving only the body there.
    /// Returns the flags.
    pub fn open(&self, class: Class, id: &Id, file: &[u8], out: &mut SecretVec) -> Option<u8> {
        if file.len() < OVERHEAD || file.len() > MAX_OBJECT || out.capacity() < file.len() {
            return None;
        }
        let n = file.len() - NONCE - OWNER - TAG;
        out.clear();
        out.extend_within_capacity(&file[NONCE + OWNER..NONCE + OWNER + n]);
        let aead = XChaCha20Poly1305::new(self.key(class).expose().into());
        let nonce = XNonce::try_from(&file[..NONCE]).expect("nonce size");
        let tag = Tag::try_from(&file[file.len() - TAG..]).expect("tag size");
        let aad = self.aad(id, class, &file[NONCE..NONCE + OWNER]);
        if aead.decrypt_inout_detached(&nonce, &aad, out.expose_mut().into(), &tag).is_err() {
            out.clear();
            return None;
        }
        let p = out.expose();
        let len = u32::from_le_bytes(p[4..8].try_into().expect("four bytes")) as usize;
        let flags = p[2];
        if p[0] != VERSION || p[1] != class as u8 || p[3] != 0 || flags & !FLAG_ZSTD != 0 || len > n - HEADER {
            out.clear();
            return None;
        }
        // Move the body to the front; the rest is cleared.
        out.expose_mut().copy_within(HEADER..HEADER + len, 0);
        out.resize_within_capacity(len);
        Some(flags)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys() -> Keys {
        Keys::derive([1; 16], &SecretArray::from_slice(&[2; 32]).unwrap())
    }

    #[test]
    fn buckets_are_sorted_and_bounded() {
        for p in [Padding::Conservative, Padding::Balanced] {
            let b = buckets(p);
            assert!(b.windows(2).all(|w| w[0] < w[1]));
            assert_eq!((b[0], *b.last().unwrap()), (4096, MAX_OBJECT));
        }
        assert_eq!(bucket_for(1 << 20, Padding::Conservative), Some(2 << 20));
        assert_eq!(bucket_for((1 << 20) - OVERHEAD, Padding::Conservative), Some(1 << 20));
        assert_eq!(bucket_for(600_000, Padding::Balanced), Some(655_360));
        assert_eq!(bucket_for(MAX_OBJECT, Padding::Balanced), None);
    }

    #[test]
    fn seal_open_and_every_substitution_fails() {
        let k = keys();
        let mut rng = crate::rng::os();
        let id = Id([3; 16]);
        let f = k.seal(Class::Page, &id, 0, b"hello", Padding::Balanced, &mut rng).unwrap();
        assert_eq!(f.len(), 4096);
        assert!(k.owns(&id, &f));
        let mut out = SecretVec::with_capacity(MAX_OBJECT);
        assert_eq!(k.open(Class::Page, &id, &f, &mut out), Some(0));
        assert_eq!(out.expose(), b"hello");
        // Another class, another ID, another vault, another identity, a flipped bit.
        assert_eq!(k.open(Class::Chunk, &id, &f, &mut out), None);
        assert_eq!(k.open(Class::Page, &Id([4; 16]), &f, &mut out), None);
        let other_vault = Keys::derive([9; 16], &SecretArray::from_slice(&[2; 32]).unwrap());
        assert_eq!(other_vault.open(Class::Page, &id, &f, &mut out), None);
        let other_id = Keys::derive([1; 16], &SecretArray::from_slice(&[5; 32]).unwrap());
        assert_eq!(other_id.open(Class::Page, &id, &f, &mut out), None);
        assert!(!other_id.owns(&id, &f));
        let mut bad = f.clone();
        bad[100] ^= 1;
        assert_eq!(k.open(Class::Page, &id, &bad, &mut out), None);
        // Nonces differ between writes of the same body.
        let g = k.seal(Class::Page, &id, 0, b"hello", Padding::Balanced, &mut rng).unwrap();
        assert_ne!(f[..NONCE], g[..NONCE]);
    }

    #[test]
    fn locators_depend_on_vault_and_seed() {
        let a = locator_key(&[1; 16], &[7; 32]);
        let b = locator_key(&[2; 16], &[7; 32]);
        let c = locator_key(&[1; 16], &[8; 32]);
        assert_ne!(locator(&a, "root/0"), locator(&b, "root/0"));
        assert_ne!(locator(&a, "root/0"), locator(&c, "root/0"));
        assert_ne!(locator(&a, "root/0"), locator(&a, "root/1"));
    }
}
