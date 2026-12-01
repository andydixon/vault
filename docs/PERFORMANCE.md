# Performance

Measured numbers for the command line are in `BENCHMARKS.md` (from
`benches/micro.rs` and end-to-end runs). This page covers what governs
mount performance and what has not been measured yet.

## What governs a mount

- **Reads** decrypt whole 4 MiB objects; a small random read costs one
  object decryption unless that object is cached (`--cache N`, default 8
  under standard, 2 hardened, 1 maximum). Sequential reads decrypt each
  object once.
- **Direct I/O**: the kernel page cache is off so that revocation covers
  open files; repeated reads come from vault's own cache, not the kernel's.
- **Writes** are buffered per object in memory; over the budget, objects
  are encrypted out early and read back at commit.
- **Commit** re-encrypts the whole file (see the version 3 design in
  `STORAGE_FORMAT.md`), so the cost of saving is proportional to file
  size, not to the size of the change. Programs that `fsync` often on large
  files will be slow.
- **Worker threads**: encryption uses the shared pool (`--workers`, at
  most 8 by default); requests are served one at a time per mount.

## Not yet measured

Mount throughput (sequential and random, read and write), commit latency
by file size, and memory use under the three profiles have not been
benchmarked. Until they are, no figures are claimed.
