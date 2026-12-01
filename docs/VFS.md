# The virtual filesystem

`src/vfs.rs` turns the store into a filesystem; native adapters
(`src/mount.rs` for FUSE) translate requests to it.

## Namespace

The format has files only; folders are the prefixes of names (`a/b/c`).
The tree is built from the authenticated catalogue at mount time and then
kept in memory, with inode numbers valid for the session.

- A name that is both a file and a folder (`a` and `a/b`) cannot be shown
  both ways: the folder wins, the file is counted and reported (never
  renamed or deleted), and `vault get` still reaches it.
- A folder created in the mount lasts for the session until a file is
  stored in it.
- Names the mount refuses: those the store's `VaultName` rejects, and
  vault's own reserved names.

## Reads

Only the 4 MiB objects a read touches are decrypted and authenticated,
through an LRU cache of decrypted objects (`--cache N` or a preset;
zeroed on eviction). A missing object is decrypted outside the filesystem
lock and marked in flight meanwhile, so concurrent requests for it share
one decryption; a sequential reader's next object is decrypted ahead on a
separate thread. A decryption still in flight when the session is revoked
is discarded on arrival, never cached. Each byte is proven to belong to this file at this offset; the
rest of the file is not checked (use `vault verify` or `vault get` for
that). The kernel page cache is off (direct I/O), so revocation also cuts
off open files.

## Writes

Copy-on-write per file under a fresh object seed; see `TRANSACTIONS.md`.
Plaintext is held only in the arena (`SECURE_MEMORY.md`), never written to
disk unencrypted. When memory runs out, cached objects are evicted, then
the oldest changed object is encrypted into the store as an object of the
draft, which no record names yet.

## Errors

| Situation | Error |
|---|---|
| session revoked | `EACCES` |
| name not representable, reserved, too long | `EINVAL`, `ENAMETOOLONG` |
| symbolic or hard link, `chown` | `EPERM` |
| `mknod` (devices, FIFOs) | `ENOSYS` |
| `RENAME_EXCHANGE` | `EINVAL` |
| vault directory full | `ENOSPC` (the previous version stays) |
| file larger than the format allows | `EFBIG` |
| authentication failure on read | `EIO` |
| read-only or forensic mount | `EROFS` |

## VAULT 3

For a VAULT 3 vault, `Vfs` delegates every operation to `v3::fs::V3Fs`,
which works directly on the vault's metadata tree: inode numbers are the
vault's own (stable), directories are real and persist, reads decrypt the
chunks they need (under the filesystem lock; no read-ahead thread), and
writes go to in-memory dirty chunks (up to 64 MiB before they are written
early as unreachable objects). Directory operations commit at once; file
data commits on the last close, `fsync`, and any directory operation.
Revocation closes the vault's publication gate from the monitor thread,
without taking the filesystem lock. Forensic and read-only mounts open the
vault read-only.
