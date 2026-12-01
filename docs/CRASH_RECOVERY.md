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

Not yet tested: power loss on real hardware (the order relies on `fsync`
and directory sync behaving as POSIX describes), and full-disk failure at
every step of a commit.
