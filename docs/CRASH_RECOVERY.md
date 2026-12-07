# Crash recovery

What a crash, kill or power cut at each point leaves behind, and how to
deal with it. There is no journal: the commit order (`TRANSACTIONS.md`)
makes each state self-describing.

| Interrupted during | Left behind | Effect | Clean-up |
|---|---|---|---|
| writing objects of a draft or `vault add` | objects no record names | none; the old version is current | `vault verify` reports them; never deleted automatically |
| between new record and old record removal | two records of one name | the newest is shown | `vault verify --repair` removes the older |
| removing old objects | some old objects remain | none | as the first row |
| the worker dies (kill -9, crash) | a dead FUSE mount | access fails ("transport endpoint is not connected") | the watchdog detaches it; `vault unmount --emergency DIR` or `fusermount3 -uz DIR` otherwise |
| the worker and watchdog both die | dead mount and stale socket | as above | `vault mounts` skips sockets that do not answer; the next mount replaces the stale socket |

Unsaved changes in memory at the time are lost; nothing partial is ever
published.

## Why unreferenced objects are not deleted

An object vault cannot attribute might belong to the other identity (the
decoy or the real one), which this key cannot read. Deleting it would
destroy that identity's data and reveal its existence. `vault verify`
reports the count and size only.

## Tested

- `tests/mount.rs`: emergency lock mid-write keeps the previous version;
  stalled worker detached by the watchdog.
- `src/vfs/tests.rs`: a failed commit keeps the old version; drafts
  larger than memory spill encrypted; unlink while open; atomic rename.
- `src/verify.rs`: interrupted replaces repaired; damaged newest record
  needs `--keep-older`; unreferenced objects left alone.

- `tests/mount.rs` `killed_worker_leaves_old_or_new_version`: the worker is
  killed with SIGKILL at seven points while a 9 MiB file is rewritten;
  each time the vault holds exactly the old or the new version, `vault
  verify` passes and the watchdog detaches the dead mount.
- By hand: a vault on a 48 MiB tmpfs, a 64 MiB write through the mount:
  `ENOSPC` to the writer, the old version intact, and the failed draft's
  spilled objects removed at unmount (disk use back to where it was).

Not yet tested: power loss on real hardware (the order relies on `fsync`
and directory sync behaving as POSIX describes).

A save that fails (a full disk) keeps its draft for the rest of the
session, so a later close or `fsync` can retry once space is freed. At a
normal unmount, drafts that still cannot be saved are dropped and their
own objects deleted, since no record could ever name them. After an
emergency lock or a crash they stay, unreferenced, as in the table above.

## VAULT 3

| Interrupted during | Left behind | Effect | Clean-up |
|---|---|---|---|
| writing chunks or pages | unreachable objects with this key's tag | none; the last commit is current | `vault gc` |
| writing the root's temporary file | `.pending-*` in a shard | none | `vault gc` removes temporaries |
| the root rename itself | old or new slot, never a mix | that commit or the one before | none |
| a damaged or missing root slot | – | the other slot is used; every command warns, `vault verify` fails, `vault gc` and `verify --repair` refuse | `vault recover` if the newest commit matters; otherwise the next commit rewrites the slot |
| the first commit, between its two key records | one key record | none | the next commit writes the other copy |
| both slots or pages damaged | – | `vault` reports corruption | `vault recover` |
| `vault gc` | some unreachable objects remain | none | run it again |
| `vault upgrade` | see MIGRATION_RECOVERY.md | | |

Tested: `src/v3/vault/tests.rs` (damaged newer root falls back and is
reported, a lost key record copy is written again, conflicting writers,
revocation before commit), `tests/mount.rs`
(`vault3_mount`: emergency revoke keeps committed data only).
