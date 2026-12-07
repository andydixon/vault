# Transactions

How a change made through a mount reaches the vault, and the order that
makes every step crash-safe. The on-disk format is unchanged: a version
of a file is one record plus its objects, exactly as `vault add` writes.

## A file's life while writable

1. **Open for writing / first change.** A draft starts under a fresh
   random object seed. The committed version is untouched.
2. **Writes.** Changed 4 MiB objects are held in the arena. Over the
   mount's budget, the oldest is encrypted to the store as an object of
   the draft's seed. No record names these objects yet.
3. **Commit** on `close` (release), `flush` or `fsync`, and on a graceful
   lock:
   1. every object of the new version is written and synced: changed
      ones from memory or the spilled copy, unchanged ones re-encrypted
      from the old version (the object ID binds its position, so objects
      cannot be shared between seeds);
   2. the session is checked: after revocation nothing is published;
   3. the new record is written and synced (`Store::replace`);
   4. older records of the name are removed and the directory synced;
   5. the old version's objects are deleted, unless another record (a `cp`
      copy) or an open handle still uses them (`Store::reclaim`).
4. **Rename** writes the record under the new name before removing the old
   record (`replace` then `detach`), sharing the objects.
5. **Unlink** removes the record (synced), then the objects no one uses.

All changes hold the vault's exclusive lock for the whole mount, so no
other vault command interleaves.

## Guarantees

- At every instant the vault holds a complete version of each file: the
  old one until step 3.3, the new one from then on. Both, briefly, between
  3.3 and 3.4; the catalogue picks the newest (`added`).
- A commit is atomic per file. Several files are not committed together.
- `fsync` returns after the new version is durable.
- Writes not yet committed when access is revoked are lost by design.

## Every close saves

A save happens at *every* `close` of a descriptor of the file (FUSE
`FLUSH`), not only the last, so that `close` can report a failed save
(for example a full disk) to the program. A descriptor inherited by a
child process counts: if a program forks while writing a file, the
child's exit or `exec` saves the file as written so far. Each save is a
complete, consistent version, and the writer's own close saves the final
one; but if the writer then crashes or the session is revoked before
that, the vault keeps the intermediate version rather than the old one.
Found by the crash-injection test, which now signals the worker without
forking.

## Not provided

Multi-file transactions, `O_DIRECT`-style partial durability, file locks
shared with other machines, and version history (see `STORAGE_FORMAT.md`).

## VAULT 3

One commit point per transaction: the durable rename of a root slot.

1. Dirty chunks are encrypted and written as new objects (never over an
   existing name); chunk maps and the metadata tree are written as new
   pages, bottom up.
2. Every shard directory that received an entry is synced.
3. On the first commit of a key, its two key records are written (a later
   commit writes a copy that is absent, from the one that exists).
4. The root (generation g+1, tree root, counters, settings) is written to
   a temporary file, synced, renamed over slot (g+1) mod 2, and the shard
   is synced. Before the rename, the slots are re-read: if the newest
   generation is no longer the one this view started from, the commit is
   refused ("another process changed this vault").
5. In a mount, the rename happens only after passing the session's
   publication gate (`Gate::enter`): revocation closes the gate without
   waiting, so a commit either was decided before revocation (and
   completes) or is refused.

A crash before step 4's rename leaves the previous root current and some
unreachable objects (reclaimed by `vault gc`); after it, the new root.
Recovery needs no replay: opening reads both slots and takes the valid
one with the higher generation, so a torn or damaged newer slot falls back
to the previous commit. The fallback is reported: commands warn, `vault
verify` fails, and `vault gc` refuses to run until the slot has been
rewritten, because the lost commit's data is what `vault recover` works
from.

**Why there is no separate write-ahead journal.** Everything a commit
needs is written before the one rename that makes it visible, so there is
nothing to redo or undo; unreachable objects are provably this key's
(owner tag) and harmless. Multi-step operations that span commits record
their progress in the tree (upgrade import state, the scrub cursor) or
are idempotent (restore takes a protective snapshot first; gc can stop
anywhere). The spec's journal requirements (bounded records, no replay
across vaults or keys, unambiguous commit point, idempotent recovery) are
met by this design rather than by a journal file, which would also be an
extra, identifiable object.

Filesystem assumptions: rename is atomic and durable after the directory
is synced; `fsync` reaches stable storage. See FILESYSTEM_COMPATIBILITY.md
for where that fails.
