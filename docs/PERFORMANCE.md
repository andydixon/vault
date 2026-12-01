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

## Not yet measured

Mount throughput (sequential and random, read and write), commit latency
by file size, memory use under the three profiles, and the gain from
read-ahead and concurrent reads have not been benchmarked. Until they are, no figures are claimed.
