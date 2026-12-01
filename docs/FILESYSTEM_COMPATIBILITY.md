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
