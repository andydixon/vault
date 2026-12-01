# Filesystem compatibility

How the mounted filesystem behaves for applications, as tested on Linux
(both backends). The library backends on macOS, FreeBSD and Windows serve
the same operations; their differences are listed in
`PLATFORM_SUPPORT.md`.

| Operation | Behaviour |
|---|---|
| Read, random access | yes, per 4 MiB object |
| Write, create, truncate, `O_APPEND` | yes, copy-on-write; saved on close, `flush`, `fsync` |
| Rename, replacing the target | yes, atomic |
| `RENAME_NOREPLACE` | yes |
| `RENAME_EXCHANGE` | no (`EINVAL`) |
| `mkdir`, `rmdir` | yes; empty folders last for the session |
| `chmod`, `utimes` | yes (stored in the record) |
| `chown` | no (`EPERM`) |
| Symbolic links, hard links | no (`EPERM`) |
| Device files, FIFOs, sockets (`mknod`) | no (`ENOSYS`) |
| Unlink or replace while open | yes; open handles keep the old data |
| `mmap` | read-only mappings depend on the kernel's direct I/O handling; not tested |
| `flock`, `fcntl` locks | local to this machine, handled by the kernel |
| Extended attributes, ACLs | no |
| inotify, fanotify | changes made through the mount only |
| Executing programs | no (`noexec`) |
| Other users, root via `allow_other` | no; owner only |
| Free space (`statfs`) | that of the vault directory's filesystem |

## Applications

- **Editors that save by writing a temporary file and renaming it** (vim,
  many GUI editors) work: the temporary file is a draft in memory or
  spilled encrypted, and the rename is atomic.
- **Editor swap and backup files** written next to the file go into the
  vault, encrypted. Those written elsewhere (`~/.cache`) do not; see
  `PRIVACY_AND_HOST_ARTEFACTS.md`.
- **Databases** (SQLite and the like) rely on byte-range locks and
  `fsync` ordering of many small writes; each `fsync` commits a whole new
  version, which is correct but slow. Not tested; not recommended.
- **Large files**: memory use stays bounded (`SECURE_MEMORY.md`); a
  commit rewrites the whole file (`STORAGE_FORMAT.md`).
- **File managers** may generate thumbnails and index contents outside the
  mount. Exclude the mount point from indexers.

## Tested

`tests/mount.rs` (real kernel FUSE): create, write, read back, rename,
unlink, emergency lock during writes, countdown, forensic, logind events,
watchdog. `src/vfs/tests.rs`: the filesystem logic without a kernel.

## VAULT 3 mounts

As above, with these differences (tested on Linux with both backends):

| Operation | VAULT 3 |
|---|---|
| Write | rewrites only the chunks touched (256 KiB – 4 MiB), not the file |
| Saved | on the last close, `fsync`, and with any directory change (which may also commit data of files still open) |
| Empty directories | persistent |
| Inode numbers | stable across renames and remounts |
| Unlink while open | the file goes to the recycle bin, so handles keep reading; with the bin off, later reads of it fail |
| Names | any UTF-8 except `/` and NUL, up to 255 bytes; case-sensitive; no Unicode normalisation (`é` composed and decomposed are different names); `portable-names` setting refuses names Windows cannot hold |

## Storage the vault directory lives on

What VAULT 3 needs: atomic rename, `fsync` that reaches the disk, and
directory sync. What it gets:

| Filesystem | Notes |
|---|---|
| ext4, XFS, Btrfs | fine (tested on ext4 and tmpfs) |
| ZFS, APFS, UFS | expected fine (unverified); APFS: `fsync` is not `F_FULLFSYNC`, so a power cut can lose the last commits but not corrupt older ones |
| NTFS | atomic replace by `MoveFileEx` (unverified); directory sync is not available on Windows, so the last commits may be lost on power failure |
| FAT32, exFAT (removable) | no atomic replace guarantees; a removal mid-commit can damage the slot being written (the other slot survives); safely eject |
| Network (NFS, SMB) | locks may not work across hosts: run one writer only; conflicts are detected at commit, not prevented |
| Cloud-synced folders (Dropbox, OneDrive, iCloud) | sync clients may upload a slot rename before the objects it names, or create conflict copies: use the vault only on one computer at a time, and wait for sync before opening it elsewhere; `vault recover` handles a slot that names missing objects |

Never use two computers on one vault at the same time.
