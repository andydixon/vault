# Performance

Measured numbers for the command line are in `BENCHMARKS.md` (from
`benches/micro.rs` and end-to-end runs). This page covers what governs
mount performance and what has not been measured yet.

## What governs a mount

- **Reads** decrypt whole 4 MiB objects; a small random read costs one
  object decryption unless that object is cached (`--cache N` or a preset,
  `documents` 2, `photos` 16, `media` 32; default 8 under standard, 2
  hardened, 1 maximum). Sequential reads decrypt each object once.
- **Read-ahead**: a read that starts where the last one on that file
  ended has the file's next object decrypted on a separate thread, so a
  reader going straight through does not wait at every 4 MiB boundary.
  It needs a cache of at least two (not the maximum profile's default).
- **Decryption outside the lock**: a read whose object is not cached
  decrypts it without holding the filesystem lock. Other requests go on
  meanwhile; one that needs the same object waits for that decryption
  instead of repeating it.
- **Direct I/O**: the kernel page cache is off so that revocation covers
  open files; repeated reads come from vault's own cache, not the kernel's.
- **Writes** are buffered per object in memory; over the budget, objects
  are encrypted out early and read back at commit.
- **Commit** re-encrypts the whole file (see the version 3 design in
  `STORAGE_FORMAT.md`), so the cost of saving is proportional to file
  size, not to the size of the change. Programs that `fsync` often on large
  files will be slow.
- **Worker threads**: encryption uses the shared pool (`--workers`, at
  most 8 by default). The Linux default backend takes up to four requests
  at once; the FUSE library backends use the library's multi-threaded
  loop (`fuse_loop_mt_31`, `fsp_fuse3_loop_mt_31` on WinFsp; tested with
  libfuse 3 on Linux), or one at a time where a library lacks it. Everything but decryption for reads holds the
  filesystem lock, so writes and metadata are still served one at a time.

## VAULT 2 against VAULT 3

`cargo bench --bench v3` (`benches/v3.rs`): one 64 MiB file of
incompressible data through the filesystem layer a mount uses (`Vfs`), in
process, no FUSE. Then 16 writes of 4 KiB at random offsets, each
committed (as on close), counting the bytes of every file that appeared
in the vault directory. One run, release build, 4 virtual CPUs (AMD Ryzen
9 9950X host), vault on tmpfs, so disk and `fsync` costs are not included;
default settings (VAULT 3: 1 MiB chunks, balanced padding, compression on
but ineffective on this data).

| | VAULT 2 | VAULT 3 |
|---|---|---|
| sequential write | 462 MB/s | 497 MB/s |
| sequential read (128 KiB requests) | 716 MB/s | 786 MB/s |
| 4 KiB random write, committed | 199 ms | 4.1 ms |
| bytes written per 4 KiB write | 67 457 568 | 1 066 496 |
| write amplification | 16 469× | 260× |

VAULT 2 re-encrypts the whole file (16 objects of 4 MiB, plus a record)
on every commit; VAULT 3 writes one chunk object (1 MiB, padded) and the
metadata pages on the path to it plus a root. With `--chunk 256K` the
chunk part drops to a quarter; metadata pages and the root are about
20 KiB per commit. Reads first measured 116 MB/s on VAULT 3: each 128 KiB
request decrypted the whole 1 MiB chunk. A cache of the last four
decrypted chunks (cleared on revocation) fixed it.

Not measured: real disks with `fsync`, FUSE overhead on either format,
many small files, deduplication and compression savings on real data,
memory under the three profiles, and other machines. No figures are
claimed for them.
