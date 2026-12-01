// SPDX-License-Identifier: GPL-3.0-or-later

//! VAULT 2 against VAULT 3 through the mount's filesystem layer (`Vfs`):
//! sequential write and read of one file, and the bytes each 4 KiB random
//! write puts on disk (write amplification). Run with
//! `cargo bench --bench v3`; `BENCH_MB` sets the file size (default 64).

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use vault::crypto::kem::Identity;
use vault::pipeline::Pool;
use vault::vfs::{ROOT, Vfs};

/// Incompressible bytes (xorshift), so compression cannot flatter VAULT 3.
fn noise(n: usize, mut s: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(n + 8);
    while out.len() < n {
        s ^= s << 13;
        s ^= s >> 7;
        s ^= s << 17;
        out.extend_from_slice(&s.to_le_bytes());
    }
    out.truncate(n);
    out
}

fn files(p: &Path, out: &mut Vec<(PathBuf, u64)>) {
    for e in std::fs::read_dir(p).unwrap().flatten() {
        let m = e.metadata().unwrap();
        if m.is_dir() {
            files(&e.path(), out);
        } else {
            out.push((e.path(), m.len()));
        }
    }
}

/// Bytes in files that were not there before (old ones may be deleted).
fn written(dir: &Path, before: &HashSet<PathBuf>) -> u64 {
    let mut now = Vec::new();
    files(dir, &mut now);
    now.iter().filter(|(p, _)| !before.contains(p)).map(|(_, n)| n).sum()
}

fn snapshot(dir: &Path) -> HashSet<PathBuf> {
    let mut v = Vec::new();
    files(dir, &mut v);
    v.into_iter().map(|(p, _)| p).collect()
}

fn run(label: &str, dir: &Path, mut fs: Vfs, size: usize) {
    let live = || true;
    let data = noise(size, 0x9e37_79b9_7f4a_7c15);
    let t = Instant::now();
    let (ino, fh) = fs.create(ROOT, "f", 0o600).unwrap();
    for (i, c) in data.chunks(128 << 10).enumerate() {
        fs.write(ino, (i * (128 << 10)) as u64, c).unwrap();
    }
    fs.release(fh, &live).unwrap();
    let w = t.elapsed();
    let t = Instant::now();
    let mut off = 0;
    while off < size {
        off += fs.read(ino, off as u64, 128 << 10).unwrap().len();
    }
    let r = t.elapsed();
    let mb = size as f64 / 1e6;
    println!(
        "{label}  write {:>7.0} MB/s   read {:>7.0} MB/s",
        mb / w.as_secs_f64(),
        mb / r.as_secs_f64()
    );

    // Random 4 KiB writes, each committed on close.
    let n = 16;
    let mut x = 12345u64;
    let mut total = 0;
    let t = Instant::now();
    for _ in 0..n {
        x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        let at = (x >> 11) % (size as u64 - 4096);
        let before = snapshot(dir);
        let fh = fs.open(ino, true, false).unwrap();
        fs.write(ino, at, &noise(4096, x)).unwrap();
        fs.release(fh, &live).unwrap();
        total += written(dir, &before);
    }
    println!(
        "{label}  4 KiB random write: {:.1} ms each, {} bytes written each, amplification {:.0}x",
        t.elapsed().as_secs_f64() * 1e3 / n as f64,
        total / n,
        total as f64 / (n * 4096) as f64
    );
}

fn main() {
    let size = std::env::var("BENCH_MB").ok().and_then(|s| s.parse().ok()).unwrap_or(64usize) << 20;
    let base = std::env::temp_dir().join(format!("vault-bench-v3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(&base).unwrap();
    println!("file size {} MiB", size >> 20);

    let d2 = base.join("v2");
    let pool = Arc::new(Pool::new(2));
    vault::store::Store::init(&d2, 0, Arc::clone(&pool)).unwrap();
    let store = vault::store::Store::open(&d2, Identity::generate(&mut vault::rng::os()), pool).unwrap();
    let cat = store.catalogue().unwrap();
    run("VAULT 2", &d2, Vfs::new(store, cat, 8, 64, true).unwrap(), size);

    let d3 = base.join("v3");
    let vid = vault::v3::init(&d3, 0).unwrap();
    let v = vault::v3::Vault::open(&d3, vid, &Identity::generate(&mut vault::rng::os()), None).unwrap();
    run("VAULT 3", &d3, Vfs::new_v3(v, true).unwrap(), size);

    let _ = std::fs::remove_dir_all(&base);
}
