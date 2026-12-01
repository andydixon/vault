# Platform support for mounts

`vault mount` needs an operating-system filesystem driver. What exists today
and what has actually been run:

| Platform | Backend | Mounts | Tested |
|---|---|---|---|
| Linux | kernel FUSE through `fuser` 0.19 (pure Rust; needs `fusermount3`) | read/write (or `--read-only`, `--forensic`) | yes: `tests/mount.rs` on Linux 7.0 x86-64 |
| FreeBSD | `fusefs` | not built | no |
| macOS | FSKit or macFUSE | not built | no |
| Windows | WinFsp | not built | no |

On every other platform, and in builds without the `mount` feature
(`--no-default-features`), `mount`, `mounts`, `extend` and `unmount` say
they are unsupported. Every other command is unaffected.

FreeBSD is held back because the session clock relies on Linux's
`CLOCK_BOOTTIME` (which counts suspended time); FreeBSD's equivalent has
not been verified, and the design requires failing closed until it is.

## Linux backend capabilities

| Capability | Status |
|---|---|
| Read-only mount | yes (`--read-only`) |
| Read/write mount | yes: copy-on-write per file, saved on close, `fsync` or unmount; crash leaves the old or new version |
| Create, truncate, rename (replacing), unlink, mkdir, rmdir, chmod, utimes | yes |
| Rename with `RENAME_EXCHANGE` | no (`EINVAL`) |
| Symbolic links, hard links, device files, chown | no (`EPERM`) |
| Empty folders | for the session only (the format stores files, not folders) |
| Unlink or replace while open | yes: the open handle keeps reading the old data |
| Random access reads | yes, per 4 MiB object |
| Kernel page cache | off (`FOPEN_DIRECT_IO`), so revocation covers open files |
| Memory-mapped access | depends on the kernel allowing `mmap` with direct I/O; not tested |
| File locking | kernel-local only; not implemented by vault |
| Forced revocation | yes: requests refused, mount lazily detached, helper exits |
| Unmount while busy | refused normally; `--emergency` detaches |
| Extended attributes, notifications | no |
| Access | owner only (no `allow_other`), `nosuid`, `nodev` |
| Names | any vault name; a file shadowed by a folder of the same name is counted and reported, not shown |

## Sentinel and memory by platform

| Protection | Linux | macOS | Windows | FreeBSD |
|---|---|---|---|---|
| Countdown, idle, resume detection | tested | unverified (not built) | unverified (not built) | refused until `CLOCK_BOOTTIME` equivalent verified |
| Lock before suspend | logind delay inhibitor, tested with a fake logind | not implemented | not implemented | not implemented |
| Screen lock, switch, logout | logind, tested (fake and `loginctl lock-session`) | not implemented | not implemented | not implemented |
| USB presence tether | netlink + sysfs, tested by deauthorisation | not implemented | not implemented | not implemented |
| Watchdog | tested | – | – | – |
| Locked key memory, undumpable, guard pages | tested | – | – | – |

"Not implemented" protections are reported as `unsupported` by
`vault doctor`; a profile that requires one refuses to mount.
