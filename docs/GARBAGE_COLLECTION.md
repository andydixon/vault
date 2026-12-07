# Garbage collection

`vault gc [--dry-run]`, per key, holding the exclusive lock:

0. refuse if one of the key's root slots is damaged or missing: the vault
   is then running from the other slot, the newest commit's data looks
   unreferenced, and it is all `vault recover` could rebuild from;
1. commit; apply the recycle-bin age limit and the version age and budget
   limits (pinned versions stay);
2. **mark**: walk every object the key's committed state references —
   key records, both root slots, every page of the live tree, every
   inode's and version's chunk map, and the tree of every snapshot that
   still exists (a deleted snapshot is not kept alive by later snapshots,
   whose trees still list it);
3. drop deduplication entries that name unmarked chunks, then commit once
   more, so that both root slots name the tree just marked (the fallback
   slot never names a page the sweep deletes);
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

Tests: `src/v3/ops/tests.rs` (`gc_removes_only_this_identitys_unreferenced_objects`,
`a_damaged_root_slot_is_reported_and_stops_collection`,
`gc_never_leaves_the_fallback_root_naming_deleted_pages`,
`a_deleted_snapshot_is_reclaimed_despite_later_snapshots`).
