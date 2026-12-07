// SPDX-License-Identifier: GPL-3.0-or-later

//! VAULT 3: copy-on-write, chunked, transactional storage
//! (docs/VAULT3_FORMAT.md). VAULT 2 (`crate::store`) is untouched; the
//! [`Format`] of a directory decides which one serves it.

pub mod crypto;
pub mod fs;
pub mod lifeboat;
pub mod objects;
pub mod ops;
pub mod tree;
pub mod upgrade;
pub mod vault;

use crate::error::{Error, Result};
use crate::platform::fs as pfs;
use crate::store::{MARKER_CONTENT, MARKER_NAME};
use std::io::Write;
use std::path::Path;

pub use vault::Vault;

pub const MARKER_HEAD: &[u8] = b"VAULT 3\n";
pub const MARKER_LEN: usize = 44;
/// The most of a marker file that is ever read (a future format's marker
/// is recognised by its first line).
const MARKER_LIMIT: usize = 4096;
/// Where an upgraded vault keeps the complete VAULT 2 tree.
pub const LEGACY: &str = "legacy";

/// The storage format of a vault directory.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Format {
    V2,
    V3 { id: [u8; 16] },
}

impl Format {
    pub fn number(self) -> u8 {
        match self {
            Format::V2 => 2,
            Format::V3 { .. } => 3,
        }
    }
}

/// The vault ID in a VAULT 3 marker.
pub fn parse_marker(m: &[u8]) -> Option<[u8; 16]> {
    if m.len() != MARKER_LEN || !m.starts_with(MARKER_HEAD) || &m[8..11] != b"id " || m[43] != b'\n' {
        return None;
    }
    let hex = std::str::from_utf8(&m[11..43]).ok()?;
    if hex.bytes().any(|c| c.is_ascii_uppercase()) {
        return None;
    }
    crate::store::parse_hex(hex)?.try_into().ok()
}

pub fn marker(id: &[u8; 16]) -> Vec<u8> {
    let mut m = MARKER_HEAD.to_vec();
    m.extend_from_slice(format!("id {}\n", crate::store::hex(id)).as_bytes());
    m
}

/// Which format `dir` holds; an error if it is not a vault.
pub fn detect(dir: &Path) -> Result<Format> {
    let p = dir.join(MARKER_NAME);
    // No valid marker is longer than a VAULT 3 one; a longer file (or a
    // planted FIFO, which is refused) must not be read to its end.
    let m = match pfs::read_limited(&p, MARKER_LIMIT) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            crate::bail!("{} is not a vault; run vault init", dir.display())
        }
        Err(e) => return Err(Error::io("read", &p, &e)),
    };
    if m == MARKER_CONTENT {
        return Ok(Format::V2);
    }
    match parse_marker(&m) {
        Some(id) => Ok(Format::V3 { id }),
        None if m.starts_with(b"VAULT ") => crate::bail!(
            "{} is a vault in a format this version does not know ({}); use a newer vault",
            dir.display(),
            String::from_utf8_lossy(m.split(|&b| b == b'\n').next().unwrap_or_default())
        ),
        None => crate::bail!("{} is not a vault; run vault init", dir.display()),
    }
}

/// Creates a VAULT 3 vault at `dir`, with at least `filler` bytes of
/// filler. The marker comes last, so a failed `init` is not a vault.
pub fn init(dir: &Path, filler: u64) -> Result<[u8; 16]> {
    if dir.join(MARKER_NAME).symlink_metadata().is_ok() {
        crate::bail!("{} is already a vault", dir.display());
    }
    pfs::create_private_dir_all(dir).map_err(|e| Error::io("mkdir", dir, &e))?;
    let mut rng = crate::rng::os();
    let id: [u8; 16] = rng.array();
    let objs = objects::Objects::new(dir);
    objs.create_dirs()?;
    write_filler(&objs, filler, &mut rng)?;
    objs.sync()?;
    let o = dir.join(objects::OBJECTS);
    pfs::set_epoch(&o).map_err(|e| Error::io("chtimes", &o, &e))?;
    let p = dir.join(MARKER_NAME);
    let mut f = pfs::create_new_private(&p).map_err(|e| Error::io("open", &p, &e))?;
    f.write_all(&marker(&id))
        .and_then(|_| f.sync_all())
        .map_err(|e| Error::io("write", &p, &e))?;
    pfs::sync_dir(dir).map_err(|e| Error::io("sync", dir, &e))?;
    Ok(id)
}

/// Random objects in the sizes real ones have: key records (16 KiB),
/// roots (4 KiB), pages and chunks, so neither the count nor the sizes of
/// an identity's own objects stand out at first.
fn write_filler(objs: &objects::Objects, target: u64, rng: &mut crate::rng::Rng) -> Result<()> {
    let sizes = crypto::buckets(crypto::Padding::Balanced);
    let put = |size: usize, rng: &mut crate::rng::Rng| -> Result<u64> {
        let mut b = vec![0u8; size];
        rng.fill(&mut b);
        objs.create(&crate::store::Id(rng.array()), &b)?;
        Ok(size as u64)
    };
    // As many key records and roots as one to four identities would have.
    let identities = 1 + rng.below(4);
    for _ in 0..identities {
        put(vault::KEY_RECORD, rng)?;
        put(vault::KEY_RECORD, rng)?;
        put(4096, rng)?;
        put(4096, rng)?;
    }
    let mut total = 0u64;
    let count = 8 + rng.below(33);
    let mut i = 0;
    while i < count || total < target {
        // Log-uniform over the buckets: many small, some large.
        let k = (rng.f64() * rng.f64() * sizes.len() as f64) as usize;
        total += put(sizes[k.min(sizes.len() - 1)], rng)?;
        i += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn markers() {
        let id = [0xab; 16];
        let m = marker(&id);
        assert_eq!(m.len(), MARKER_LEN);
        assert_eq!(parse_marker(&m), Some(id));
        assert_eq!(parse_marker(b"VAULT 2\n"), None);
        let mut upper = m.clone();
        upper[11] = b'A';
        assert_eq!(parse_marker(&upper), None);
    }

    #[test]
    fn init_and_detect() {
        let d = crate::testutil::TempDir::new("v3-init");
        let dir = d.0.join("v");
        let id = init(&dir, 0).unwrap();
        assert_eq!(detect(&dir).unwrap(), Format::V3 { id });
        assert!(init(&dir, 0).is_err());
        let n = objects::Objects::new(&dir).list().unwrap().len();
        assert!(n >= 8 + 4, "{n}");
        std::fs::write(dir.join(MARKER_NAME), b"VAULT 9\nx").unwrap();
        assert!(detect(&dir).unwrap_err().to_string().contains("newer"));
        // A huge marker is not read whole, and is not this format.
        let mut huge = marker(&id);
        huge.resize(1 << 20, b'x');
        std::fs::write(dir.join(MARKER_NAME), &huge).unwrap();
        assert!(detect(&dir).unwrap_err().to_string().contains("newer"));
        assert_eq!(
            pfs::read_limited(&dir.join(MARKER_NAME), MARKER_LIMIT).unwrap().len(),
            MARKER_LIMIT + 1
        );
    }

    /// A FIFO planted as the marker is refused at once instead of
    /// blocking the command that looks for the vault.
    #[cfg(unix)]
    #[test]
    fn a_planted_marker_cannot_hang_detection() {
        let d = crate::testutil::TempDir::new("v3-marker-fifo");
        let p = d.0.join(MARKER_NAME);
        crate::testutil::fifo(&p);
        assert!(detect(&d.0).unwrap_err().to_string().contains("not a regular file"));
        let me = crate::crypto::kem::Identity::generate(&mut crate::rng::os());
        let pool = std::sync::Arc::new(crate::pipeline::Pool::new(1));
        assert!(crate::store::Store::open(&d.0, me, pool).is_err());
    }
}
