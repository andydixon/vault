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
