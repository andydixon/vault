# Garbage collection

`vault gc [--dry-run]`, per key, holding the exclusive lock:

1. commit; apply the recycle-bin age limit and the version age and budget
   limits (pinned versions stay);
2. **mark**: walk every object the key's committed state references —
   key records, both root slots, every page of the live tree, every
   inode's and version's chunk map, and every snapshot's tree;
3. drop deduplication entries that name unmarked chunks;
4. **sweep**: list the object directory; an unmarked object is a
   candidate only if its ownership tag is this key's (HMAC under a key
   only this identity has); delete candidates in batches of 256, syncing
   each shard;
5. remove leftover `.pending-*` temporary files (safe: the lock is held).

Never touched: other keys' objects, filler, `legacy/` (an upgraded vault's
VAULT 2 copy), anything outside `objects/`. A dry run reports what would
go. Interrupting is safe at any point: only unreachable objects are
removed, and a later run finishes.

Mark-and-sweep holds the set of reachable IDs in memory (16 bytes each).
Not incremental: each run walks everything.

Tests: `src/v3/ops/tests.rs` (`gc_removes_only_this_identitys_unreferenced_objects`).
