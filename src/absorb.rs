// SPDX-License-Identifier: GPL-3.0-or-later

//! `vault absorb`: add every regular file of a tar archive (optionally
//! gzipped, possibly in several gzip members) read from a stream, each
//! streamed straight into the vault so no plaintext touches the disk.
//! Other entry types, and names that would escape the destination folder,
//! are reported and skipped, as in the Go version.

use crate::error::{Error, Kind, Result};
use crate::store::{Catalogue, Sink, Store, StoreSink, VaultName};
use crate::util::{Instant, clean, join};
use std::cell::Cell;
use std::io::{BufRead, Read};
use std::rc::Rc;

/// The most archive metadata accepted between two entries' data: headers,
/// GNU long names and PAX records. The tar reader buffers a long name or a
/// PAX record whole, whatever size its header declares, so without a limit
/// a small gzip stream could make it allocate gigabytes. Go's archive/tar
/// refuses any such record over 1 MiB; this allows one of each kind.
const MAX_METADATA: u64 = 4 << 20;

/// Passes the archive through unchanged, but fails once the reader goes
/// past `limit` (an offset in the archive). `absorb_into` moves the limit
/// to the end of each entry's data plus [`MAX_METADATA`], so only what is
/// read between entries is bounded.
struct Bounded<R> {
    inner: R,
    pos: Rc<Cell<u64>>,
    limit: Rc<Cell<u64>>,
}

impl<R: Read> Read for Bounded<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let room = self.limit.get().saturating_sub(self.pos.get());
        if room == 0 && !buf.is_empty() {
            return Err(std::io::Error::other("extension headers are too large"));
        }
        let n = buf.len().min(usize::try_from(room).unwrap_or(usize::MAX));
        let k = self.inner.read(&mut buf[..n])?;
        self.pos.set(self.pos.get().saturating_add(k as u64));
        Ok(k)
    }
}

/// The bytes an entry's data takes in the archive, before padding: its
/// size, except for an old-format GNU sparse entry, whose size is that of
/// the expanded file.
fn stored_size<R: Read>(entry: &mut tar::Entry<R>) -> u64 {
    if entry.header().entry_type() != tar::EntryType::GNUSparse {
        return entry.size();
    }
    // As the tar reader: the first PAX "size", else the header's field.
    let pax = match entry.pax_extensions() {
        Ok(Some(mut exts)) => exts
            .find_map(|e| e.ok().filter(|e| e.key_bytes() == b"size"))
            .and_then(|e| std::str::from_utf8(e.value_bytes()).ok()?.parse().ok()),
        _ => None,
    };
    pax.or_else(|| entry.header().entry_size().ok()).unwrap_or(0)
}

/// [`absorb_into`] a VAULT 2 store.
pub fn absorb(store: &Store, cat: &mut Catalogue, input: impl BufRead, dest: &str, report: &mut dyn FnMut(&VaultName, bool)) -> Result<()> {
    absorb_into(&mut StoreSink { store, cat }, input, dest, report)
}

/// Adds the archive's regular files to `sink` (either vault format).
pub fn absorb_into(sink: &mut dyn Sink, mut input: impl BufRead, dest: &str, report: &mut dyn FnMut(&VaultName, bool)) -> Result<()> {
    let gz = input
        .fill_buf()
        .map_err(|e| Error::new(format!("reading archive: {}", crate::util::io_reason(&e))))?
        .starts_with(&[0x1f, 0x8b]);
    let r: Box<dyn Read> = if gz {
        Box::new(flate2::bufread::MultiGzDecoder::new(input))
    } else {
        Box::new(input)
    };
    let pos = Rc::new(Cell::new(0u64));
    let limit = Rc::new(Cell::new(MAX_METADATA));
    let mut archive = tar::Archive::new(Bounded {
        inner: r,
        pos: pos.clone(),
        limit: limit.clone(),
    });
    let entries = archive
        .entries()
        .map_err(|e| Error::new(format!("reading archive: {}", crate::util::io_reason(&e))))?;
    let mut n = 0u64;
    for entry in entries {
        let mut entry = entry.map_err(|e| Error::new(format!("reading archive: {}", crate::util::io_reason(&e))))?;
        // The reader now stands at the start of this entry's data.
        let end = pos.get().saturating_add(stored_size(&mut entry).saturating_add(511) & !511);
        limit.set(end.saturating_add(MAX_METADATA));
        let raw = entry.path_bytes().into_owned();
        let shown = String::from_utf8_lossy(&raw).into_owned();
        let kind = entry.header().entry_type();
        if !kind.is_file() {
            if !kind.is_dir() {
                crate::util::warn(format_args!("skipping {}: not a regular file", crate::util::printable(&shown)));
            }
            continue;
        }
        let Ok(text) = std::str::from_utf8(&raw) else {
            crate::bail!("invalid vault path {shown:?}");
        };
        let Some(rel) = safe_name(text) else {
            crate::util::warn(format_args!("skipping {}: unsafe name", crate::util::printable(&shown)));
            continue;
        };
        let name = join(&[dest, &rel]);
        let name = VaultName::new(&name).ok_or_else(|| Error::new(format!("invalid vault path {name:?}")))?;
        // The entry's size, with a PAX "size" override applied, as Go's
        // hdr.Size; the fixed header field alone would truncate files that
        // Go's archive/tar writes for sizes past 8 GiB.
        let size = entry.size();
        if is_gnu_sparse(&mut entry) {
            crate::util::warn(format_args!(
                "skipping {}: sparse files are not supported",
                crate::util::printable(&shown)
            ));
            continue;
        }
        let mode = entry.header().mode().unwrap_or(0) & 0o777;
        let mtime = mtime(&mut entry)?;
        match sink.add_reader(&mut entry, size, mode, mtime, &name) {
            Ok(a) => report(&name, a.replaced),
            Err(e) if e.kind == Kind::SourceShort => crate::bail!("{}: archive ends early", crate::util::printable(&shown)),
            Err(e) => return Err(e),
        }
        n += 1;
    }
    if n == 0 {
        crate::bail!("no files in archive");
    }
    Ok(())
}

/// Go's check: the name, cleaned as if rooted, must equal the name with a
/// leading "./" or "/" removed and cleaned, and contain no backslash.
pub fn safe_name(name: &str) -> Option<String> {
    let rooted = clean(&format!("/{name}"));
    let n = rooted.strip_prefix('/').unwrap_or(&rooted).to_string();
    let plain = name.strip_prefix("./").unwrap_or(name);
    let plain = plain.strip_prefix('/').unwrap_or(plain);
    if name.contains('\\') || n.is_empty() || n != clean(plain) {
        return None;
    }
    Some(n)
}

/// A PAX-format GNU sparse file, whose data is an encoded map, not the
/// file's bytes.
fn is_gnu_sparse<R: Read>(entry: &mut tar::Entry<R>) -> bool {
    if entry.header().entry_type() == tar::EntryType::GNUSparse {
        return true;
    }
    match entry.pax_extensions() {
        Ok(Some(exts)) => exts.flatten().any(|e| e.key_bytes().starts_with(b"GNU.sparse.")),
        _ => false,
    }
}

/// The entry's modification time: the PAX `mtime` (with its fraction) if
/// present, else the header's whole seconds.
fn mtime<R: Read>(entry: &mut tar::Entry<R>) -> Result<Instant> {
    if let Ok(Some(exts)) = entry.pax_extensions() {
        for ext in exts.flatten() {
            if ext.key_bytes() == b"mtime"
                && let Some(t) = std::str::from_utf8(ext.value_bytes()).ok().and_then(parse_pax_time)
            {
                return Ok(t);
            }
        }
    }
    let secs = entry
        .header()
        .mtime()
        .map_err(|e| Error::new(format!("reading archive: {}", crate::util::io_reason(&e))))?;
    Ok(Instant {
        secs: secs.min(i64::MAX as u64) as i64,
        nanos: 0,
    })
}

/// A PAX time: optional sign, decimal seconds, optional fraction.
fn parse_pax_time(s: &str) -> Option<Instant> {
    let (neg, s) = match s.strip_prefix('-') {
        Some(r) => (true, r),
        None => (false, s),
    };
    let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
    if whole.is_empty() || !whole.bytes().all(|c| c.is_ascii_digit()) || !frac.bytes().all(|c| c.is_ascii_digit()) {
        return None;
    }
    let secs: i64 = whole.parse().ok()?;
    let mut nanos: u32 = format!("{:0<9}", &frac[..frac.len().min(9)]).parse().ok()?;
    let mut secs = if neg { -secs } else { secs };
    if neg && nanos > 0 {
        secs -= 1;
        nanos = 1_000_000_000 - nanos;
    }
    Some(Instant { secs, nanos })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::kem::{Identity, SUITE_ID};
    use crate::pipeline::Pool;
    use crate::testutil::TempDir;
    use std::sync::Arc;

    fn store(tag: &str) -> (TempDir, Store) {
        let d = TempDir::new(tag);
        let root = d.0.join("v");
        Store::init(&root, 0, Arc::new(Pool::new(2))).unwrap();
        let s = Store::open(
            &root,
            Identity::from_suite_seed(SUITE_ID, &[1; 32]).unwrap(),
            Arc::new(Pool::new(2)),
        )
        .unwrap();
        (d, s)
    }

    fn header(name: &str, kind: tar::EntryType, size: u64, mode: u32, mtime: u64) -> tar::Header {
        let mut h = tar::Header::new_gnu();
        h.set_entry_type(kind);
        h.set_size(size);
        h.set_mode(mode);
        h.set_mtime(mtime);
        // Raw bytes, so unsafe names reach the reader unaltered.
        let n = name.as_bytes();
        h.as_old_mut().name[..n.len()].copy_from_slice(n);
        h.set_cksum();
        h
    }

    #[test]
    fn absorbs_regular_files_only() {
        let (d, s) = store("absorb");
        let mut tw = tar::Builder::new(Vec::new());
        for (name, kind, body) in [
            ("./d/", tar::EntryType::Directory, &b""[..]),
            ("./d/a.txt", tar::EntryType::Regular, b"hello"),
            ("../escape", tar::EntryType::Regular, b"nope!"),
            ("/abs", tar::EntryType::Regular, b"abs"),
            ("a\\b", tar::EntryType::Regular, b"bs"),
            ("./d/link", tar::EntryType::Symlink, b""),
        ] {
            let h = header(name, kind, body.len() as u64, 0o600, 1577934245);
            tw.append(&h, body).unwrap();
        }
        let tarball = tw.into_inner().unwrap();
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &tarball).unwrap();
        let gz = gz.finish().unwrap();
        let mut cat = s.catalogue().unwrap();
        let mut added = Vec::new();
        absorb(&s, &mut cat, &gz[..], "in", &mut |n, _| added.push(n.to_string())).unwrap();
        assert_eq!(added, ["in/d/a.txt", "in/abs"]);
        let r = cat.current("in/d/a.txt").unwrap();
        assert_eq!(
            (r.mode, r.modified),
            (
                0o600,
                Instant {
                    secs: 1577934245,
                    nanos: 0
                }
            )
        );
        let dir = crate::platform::fs::Dir::open(&d.0).unwrap();
        s.extract(r, &dir, std::ffi::OsStr::new("out")).unwrap();
        assert_eq!(std::fs::read(d.0.join("out")).unwrap(), b"hello");
        // Plain tar works too, and an archive with nothing to add fails.
        absorb(&s, &mut cat, &tarball[..], "", &mut |_, _| {}).unwrap();
        let mut empty = tar::Builder::new(Vec::new());
        empty
            .append(&header("dir/", tar::EntryType::Directory, 0, 0o755, 0), &b""[..])
            .unwrap();
        let e = absorb(&s, &mut cat, &empty.into_inner().unwrap()[..], "", &mut |_, _| {}).unwrap_err();
        assert_eq!(e.msg, "no files in archive");
    }

    #[test]
    fn truncated_and_malicious_archives() {
        let (_d, s) = store("absorb-bad");
        let mut tw = tar::Builder::new(Vec::new());
        tw.append(&header("big", tar::EntryType::Regular, 100_000, 0o600, 0), &vec![7u8; 100_000][..])
            .unwrap();
        let t = tw.into_inner().unwrap();
        let before = s.catalogue().unwrap().len();
        let mut cat = s.catalogue().unwrap();
        let e = absorb(&s, &mut cat, &t[..60_000], "", &mut |_, _| {}).unwrap_err();
        assert!(e.msg.contains("archive ends early") || e.msg.starts_with("reading archive"), "{e}");
        assert_eq!(s.catalogue().unwrap().len(), before, "a truncated entry stored something");
        for junk in [
            &b"not a tar archive at all, but long enough to fill a header block"[..],
            &[0x1f, 0x8b, 0, 0][..],
            &[0u8; 1024][..],
        ] {
            assert!(absorb(&s, &mut cat, junk, "", &mut |_, _| {}).is_err());
        }
        // A corrupted gzip stream fails rather than storing a partial file.
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut gz, &t).unwrap();
        let mut g = gz.finish().unwrap();
        let mid = g.len() / 2;
        g[mid] ^= 0xff;
        assert!(absorb(&s, &mut cat, &g[..], "", &mut |_, _| {}).is_err());
        assert_eq!(s.catalogue().unwrap().len(), before);
    }

    /// A PAX "size" record overrides the header's size field, as Go writes
    /// for files over 8 GiB; the whole body must be stored.
    #[test]
    fn pax_size_override() {
        let (d, s) = store("absorb-pax");
        let mut t = Vec::new();
        let rec = |k: &str, v: &str| {
            let body = format!(" {k}={v}\n");
            let mut n = body.len() + 1;
            while format!("{n}{body}").len() != n {
                n += 1;
            }
            format!("{n}{body}")
        };
        let pax = rec("size", "11");
        let mut h = header("PaxHeaders/big", tar::EntryType::XHeader, pax.len() as u64, 0o644, 0);
        h.set_cksum();
        t.extend_from_slice(h.as_bytes());
        let mut p = pax.into_bytes();
        p.resize(p.len().div_ceil(512) * 512, 0);
        t.extend_from_slice(&p);
        let h = header("big.bin", tar::EntryType::Regular, 0, 0o644, 0);
        t.extend_from_slice(h.as_bytes());
        let mut body = b"hello world".to_vec();
        body.resize(512, 0);
        t.extend_from_slice(&body);
        t.extend_from_slice(&[0u8; 1024]);
        let mut cat = s.catalogue().unwrap();
        absorb(&s, &mut cat, &t[..], "", &mut |_, _| {}).unwrap();
        let r = cat.current("big.bin").unwrap();
        assert_eq!(r.size, 11);
        let dir = crate::platform::fs::Dir::open(&d.0).unwrap();
        s.extract(r, &dir, std::ffi::OsStr::new("o")).unwrap();
        assert_eq!(std::fs::read(d.0.join("o")).unwrap(), b"hello world");
    }

    /// A long-name or PAX entry that declares (and delivers) a huge body
    /// fails once the limit is reached instead of being buffered; a long
    /// name of ordinary size after a large file still works.
    #[test]
    fn oversized_extension_headers_are_refused() {
        /// Counts what the archive reader takes from the input.
        struct Counting<R>(R, Rc<Cell<u64>>);
        impl<R: Read> Read for Counting<R> {
            fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
                let n = self.0.read(buf)?;
                self.1.set(self.1.get() + n as u64);
                Ok(n)
            }
        }
        let (_d, s) = store("absorb-ext");
        let mut cat = s.catalogue().unwrap();
        let file = header("f", tar::EntryType::Regular, 3, 0o600, 0);
        for kind in [tar::EntryType::GNULongName, tar::EntryType::XHeader, tar::EntryType::GNULongLink] {
            // A real file first, then the hostile header: 64 MiB of zeros.
            let mut t = file.as_bytes().to_vec();
            t.extend_from_slice(b"abc");
            t.resize(1024, 0);
            t.extend_from_slice(header("x", kind, 64 << 20, 0o600, 0).as_bytes());
            let taken = Rc::new(Cell::new(0));
            let input = Counting(t.chain(std::io::repeat(0).take(64 << 20)), taken.clone());
            let e = absorb(&s, &mut cat, std::io::BufReader::new(input), "", &mut |_, _| {}).unwrap_err();
            assert_eq!(e.msg, "reading archive: extension headers are too large");
            assert!(taken.get() < 2 * MAX_METADATA, "read {} bytes of a refused header", taken.get());
        }
        // Base-256 sizes are bounded the same way.
        let mut h = header("x", tar::EntryType::GNULongName, 0, 0o600, 0);
        h.set_size(1 << 40);
        h.set_cksum();
        assert_eq!(h.as_old().size[0], 0x80, "not a base-256 size");
        let input = h.as_bytes().chain(std::io::repeat(0).take(64 << 20));
        let e = absorb(&s, &mut cat, std::io::BufReader::new(input), "", &mut |_, _| {}).unwrap_err();
        assert_eq!(e.msg, "reading archive: extension headers are too large");
        // Well-formed: a file larger than the limit, then a long name.
        let long = format!("{}/name", "d".repeat(300));
        let mut tw = tar::Builder::new(Vec::new());
        tw.append(
            &header("big", tar::EntryType::Regular, 5 << 20, 0o600, 0),
            std::io::repeat(7).take(5 << 20),
        )
        .unwrap();
        // A skipped entry's data does not count as metadata either.
        tw.append(
            &header("../skipped", tar::EntryType::Regular, 5 << 20, 0o600, 0),
            std::io::repeat(7).take(5 << 20),
        )
        .unwrap();
        let mut h = tar::Header::new_gnu();
        h.set_size(2);
        h.set_mode(0o600);
        tw.append_data(&mut h, &long, &b"hi"[..]).unwrap();
        let t = tw.into_inner().unwrap();
        let mut added = Vec::new();
        absorb(&s, &mut cat, &t[..], "", &mut |n, _| added.push(n.to_string())).unwrap();
        assert_eq!(added, ["big".to_string(), long]);
        assert_eq!(cat.current("big").unwrap().size, 5 << 20);
    }

    #[test]
    fn names_and_times() {
        // As in Go, only names that would climb out are refused; others are
        // cleaned.
        for (n, want) in [
            ("./a/b", Some("a/b")),
            ("a/../b", Some("b")),
            ("../x", None),
            ("a/../../x", None),
            ("/x", Some("x")),
            ("a//b", Some("a/b")),
            ("a\\b", None),
            ("", None),
            (".", None),
            ("a/", Some("a")),
        ] {
            assert_eq!(safe_name(n).as_deref(), want, "{n:?}");
        }
        assert_eq!(
            parse_pax_time("1577934245.5"),
            Some(Instant {
                secs: 1577934245,
                nanos: 500_000_000
            })
        );
        assert_eq!(
            parse_pax_time("-1.25"),
            Some(Instant {
                secs: -2,
                nanos: 750_000_000
            })
        );
        assert_eq!(parse_pax_time("x"), None);
    }
}
