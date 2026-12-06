# Storage architecture (VAULT 3)

VAULT 2 and VAULT 3 live side by side. A directory's marker (`.vault`)
decides which code serves it (`crate::v3::detect`); nothing is ever
converted by opening it.

```
                 vault CLI / mount worker / desktop
                        |              |
           VAULT 2: crate::store    VAULT 3: crate::v3
           (records + objects,      vault.rs   namespace, chunks, commit
            frozen format, Go       tree.rs    copy-on-write B+tree
            compatible)             objects.rs opaque object directory
                                    crypto.rs  keys, AEAD, padding
                                    ops.rs     snapshots, history, bin,
                                               accounting, gc, scrub
                                    lifeboat.rs, upgrade.rs, fs.rs (mount)
           crate::backup (both formats, keyless)
```

## Common interface

The spec asked for one storage-engine interface for both formats. What
exists is narrower and honest about it:

- **Detection and capabilities** are common: `v3::detect` returns the
  format; `vault capabilities` prints `cli::v3::capability_table`, which
  says per format what is supported, so callers check instead of guessing.
- **The mount layer** is common: `Vfs` serves both, delegating every
  operation to `v3::fs::V3Fs` for VAULT 3 (stable inode numbers, real
  directories) and to its own drafts for VAULT 2.
- **The command line** dispatches by format (`cli::v3::dispatch`); VAULT 2
  commands are unchanged and still interoperate with the Go version.
- **Streamed imports** are common: `absorb`, `add URL` and `mirror`
  write through `store::Sink`, implemented by `store::StoreSink` (VAULT 2)
  and `v3::ops::VaultSink` (VAULT 3, one transaction per file).
- **Backups** work on either format without a key.

Operations VAULT 2 cannot do (snapshots, history, recycle bin, statistics,
collection, recovery) fail with a message naming the format, never
silently.

## One identity's data

Each key sees its own tree. Nothing is shared between keys: not keys,
not chunks (deduplication is per key), not metadata. A key that never
wrote leaves nothing but what `init` wrote (filler), so it is
indistinguishable from a key that does not exist.

## Concurrency and locking

The lock order is: the vault lock file (`fcntl` exclusive for any change,
shared for reads), then the in-process state mutex of one `Vault`. A
writable mount holds the exclusive lock for its lifetime, as in VAULT 2;
CLI commands wait or are refused while it is mounted. Within one process,
the state mutex serialises everything (reads included); a reader sees the
last committed state plus its own uncommitted changes.

Two writers of the same key in different processes cannot hold the lock
together on one host. Across hosts (a network share where locks do not
work) a second writer is *detected*: each commit re-reads the root slots
and refuses with "another process changed this vault" when the generation
moved, so nothing is overwritten; the losing side's changes are not saved.
Multi-host writers are not supported (FILESYSTEM_COMPATIBILITY.md).

## Memory

Purpose keys are `SecretArray`s, locked in memory in the mount worker.
Decrypted chunks, pages and dirty data are `SecretVec` or `Zeroizing`
buffers, cleared when dropped. Not locked: the page cache and dirty chunk
buffers of a VAULT 3 mount (up to 64 MiB of dirty data, 512 pages) — they
are zeroed but may be swapped; the mount's `--profile maximum` check for
locked buffers applies to VAULT 2's arena only. zstd's internal buffers
cannot be zeroed by us. These are recorded in SECURE_MEMORY.md as gaps.
