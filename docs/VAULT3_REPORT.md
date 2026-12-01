# VAULT 3: final report

Status at the end of the staged work in `PLAN_VAULT3.md`. Everything
listed as tested was run on Linux (x86-64, kernel 7.0, ext4 and tmpfs);
nothing was run on Windows, macOS or FreeBSD.

## What exists

| Area | Where | Tested by |
|---|---|---|
| Format detection, `init --format 3`, `info`, `capabilities`; old programs refuse VAULT 3 | `src/v3/mod.rs`, `src/cli/v3.rs` | `tests/cli.rs` (`v3_is_refused_by_vault2_programs` runs the Go version) |
| Objects: one opaque namespace, padded, bound to vault/ID/class/owner | `src/v3/crypto.rs`, `src/v3/objects.rs` | unit tests |
| Copy-on-write B+tree metadata, persistent directories, stable inodes | `src/v3/tree.rs`, `src/v3/vault.rs` | unit tests, mutation test |
| Transactions: one rename per commit, two root slots, conflict detection | `src/v3/vault.rs` | unit tests; `v3_killed_writes_leave_old_or_new` (SIGKILL at 12 points) |
| Mounts (Sentinel gate, revocation without the filesystem lock) | `src/v3/fs.rs`, `src/vfs.rs`, `src/mount.rs` | `tests/mount.rs` `vault3_mount`, fuser and libfuse 3 |
| Compression, per-key deduplication, quotas | `src/v3/vault.rs` | unit tests |
| Snapshots, version history, recycle bin | `src/v3/ops.rs` | unit and CLI tests |
| Storage accounting, garbage collection, scrubbing | `src/v3/ops.rs` | unit and CLI tests |
| Backups (keyless, incremental, verify, restore, prune) | `src/backup.rs` | unit and CLI tests |
| Lifeboat recovery, `vault-lifeboat` | `src/v3/lifeboat.rs`, `src/bin/vault-lifeboat.rs` | unit and CLI tests |
| Upgrade from VAULT 2 (legacy copy, per-key import, verify, activate, cancel, export back) | `src/v3/upgrade.rs` | unit and CLI tests |
| Desktop: Data page and operation centre | `desktop/src/data.rs` | `operations_on_a_vault3_vault` (the operations; the UI itself is not exercised) |
| Leakage checks | `src/v3/vault/tests.rs` | `storage_host_sees_only_padded_epoch_ciphertext` |
| Benchmarks | `benches/v3.rs` | run once; see PERFORMANCE.md |
| Release: man pages, `build.sh --lifeboat`, packages ship `vault-lifeboat` | `docs/*.1`, `build.sh`, `packaging/package.sh` | man pages lint clean; `build.sh` and `package.sh` syntax-checked only, not run |

Test counts at the end: 177 library unit tests, 24 CLI tests, 12 mount
tests (both backends for VAULT 3), 6 desktop tests; clippy clean with
`-D warnings` over the workspace.

## Measured

On one machine (PERFORMANCE.md): a committed 4 KiB random write costs
4.1 ms and 1.07 MB written on VAULT 3, against 199 ms and 67 MB on VAULT 2
for a 64 MiB file; sequential throughput is level (about 0.5 GB/s write,
0.7 to 0.8 GB/s read).

## Not done, or not verified

- **Independent review** of the format and cryptography: none.
- **Fuzzing**: targets `v3_page`, `v3_object`, `backup_manifest` are
  written but were not built or run (no nightly toolchain or
  `libfuzzer-sys` offline). Mutation tests cover the page decoder and the
  manifest parser in the ordinary test run.
- **Platforms**: VAULT 3 code paths on Windows, macOS and FreeBSD
  (including mounts and directory sync) are untested.
- **Snapshot mounting** (read-only mount of a snapshot): not implemented.
- **Memory**: VAULT 3 dirty buffers, the page cache and the chunk cache
  are zeroed but not locked (SECURE_MEMORY.md); zstd's buffers are not
  zeroed.
- **Unlink while open** with the recycle bin off: later reads of the open
  file fail (POSIX keeps them working).
- **Rollback** of a whole vault to an older complete copy is not
  detectable.
- **Common engine trait**: the two formats share detection, the mount
  layer, backups and the CLI, not a single storage-engine interface
  (STORAGE_ARCHITECTURE.md).
- **Desktop on Windows and macOS**, and the Data page's UI, are not
  exercised by tests.
- **Release builds** for other targets (`build.sh --all`) and packages
  were not run.
- Nothing has been pushed.
