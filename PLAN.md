# Vault Desktop, VFS and Sentinel: implementation plan

This plan tracks the "Vault Desktop, Virtual Filesystem & Sentinel"
specification against the real repository. Each stage lists what it
delivers, how it is accepted and its status. A stage is marked done only
when its acceptance tests pass on a platform where they actually ran.

Status keys: **done** (implemented and tested here), **partial**,
**not started**, **unverified** (built but not run on that platform).

## Stage 0 — assessment (done)

Findings that shape everything else:

- One crate, ~10 kLoC, 113 tests green on Linux (`cargo test --locked`),
  Go oracle interop included. The CLI is the product and stays buildable
  with no GUI or driver dependencies.
- The on-disk format is frozen and shared with Go. A file is one fixed-size
  record plus objects of at most `CHUNK_DATA` (4 MiB − 16) file bytes each,
  every object authenticated on its own and prefixed with its own ID. So
  **authenticated random-access reads need no format change**: read and
  authenticate only the objects a range touches.
- Objects are named by `HMAC(seed, index)`; `cp` shares objects between
  records. **In-place writes are impossible without breaking sharing**; any
  write must produce a new record with a new seed (a new generation), which
  is what `add` already does crash-safely. Random-access writes therefore
  cost a full re-encryption per commit until a new, versioned format exists.
- Directories are implied by names; empty directories cannot be stored in
  the current format.
- The vault lock is a POSIX `fcntl` lock, shared for readers and exclusive
  for writers, interoperable with Go. A mount that holds it shared for its
  lifetime keeps every writer (Rust or Go CLI) out for that time.
- The legacy agent (`unlock`) hands the raw seed to any same-user client.
  Mounting must not extend that: the mount process holds its own copy and
  exposes only session control, never key material.

Threat model for mounted vaults: `docs/THREAT_MODEL.md`.

## Stage 1 — core read API (done)

- `Store::object(rec, i)`: decrypt and fully authenticate one object into a
  fresh secret buffer, with the same ID-prefix and size checks as `get`.
- `Catalogue::into_current()`: owned current records for an index.
- Accepted by: unit tests reading arbitrary ranges across object
  boundaries; a tampered object fails the read, never returns bytes.

## Stage 2 — secure memory (done on Linux)

Done: `SecureArena` (`src/platform/memory.rs`): one mapping, a
`PROT_NONE` guard page around each slot, `MADV_DONTDUMP`,
`MADV_WIPEONFORK`, `mlock` when the limit allows (status reported), slots
zeroed on release. The VFS draws every plaintext buffer from it with one
global budget (cache + dirty + 1). The identity's seed and private keys
and the re-authentication key are `mlock`ed in the worker; failure refuses
the mount. The maximum profile requires locked buffers. Tested: bounds,
zeroing, guard-page fault (child process), `VmLck`, `/proc/PID/mem`
refused. Windows (`VirtualAlloc`, `VirtualProtect` guards, `VirtualLock`
with working-set growth), macOS (`PT_DENY_ATTACH`) and FreeBSD
(`PROC_TRACE_CTL`): written and type-checked, **unverified**.

## Stage 3 — Sentinel session engine (done on Linux)

Done (`src/session.rs`, `src/sentinel/`): countdown, idle (filesystem,
system or desktop source), maximum life, extension rules (click,
passphrase with challenge-response proof, never), phases, revoke-once
with the first reason kept; profiles standard, hardened and maximum;
logind monitor (sleep delay inhibitor and `PrepareForSleep`, `Lock`,
`LockedHint`, switching, logout, idle hint); USB presence tether;
keyless watchdog process; IPC v1; `status --security`, `doctor`,
`devices`, `lock --all`, activity log. Tested with a fake logind on a
private bus, real `loginctl lock-session`, USB deauthorisation, a
`SIGSTOP`ped worker. Windows named pipes (user-SID DACL, first instance,
spare instance), macOS/FreeBSD `getpeereid`, platform session clocks and the
macOS/Windows screen-lock and idle monitors: written and type-checked,
**unverified**.

## Stage 4 — VFS (partial)

Done (`src/vfs.rs`): platform-independent `Vfs` with its own error enum
for native adapters; in-memory namespace built once from the
authenticated catalogue, inode per node for the session, name/folder
collisions counted and reported (never silently hidden, never replaced),
range reads via a bounded LRU of decrypted objects (zeroed on eviction and
on revocation); writes (stage 6).

Done: read-ahead of the next object for sequential readers, decryption
outside the lock with shared in-flight objects (four request threads on
the default Linux backend; the library's multi-threaded loop on the
libfuse 3 backend, unverified on macFUSE, FUSE-T and WinFsp), `--cache` presets `documents`, `photos`,
`media` (also in Vault Desktop). Tested: unit tests and concurrent readers
on a real mount (both Linux backends); the speed-up is not measured.

Not started: persistent empty directories (needs format work).

## Stage 5 — native mounts

| Platform | Backend | Status |
|---|---|---|
| Linux | kernel FUSE via `fuser` 0.19 (pure Rust, `fusermount3`) | **done, read/write and `--read-only`**; tested here |
| Linux | libfuse 3 high-level API, loaded at run time (`VAULT_MOUNT_BACKEND=libfuse3`) | **done**; the whole `tests/mount.rs` passes on it |
| FreeBSD | libfuse 3 on `fusefs` (same loader) | written, type-checked, **unverified**; sleep detection reported unsupported |
| macOS | macFUSE 5 libfuse 3 or FUSE-T (same loader) | written, type-checked, **unverified** |
| Windows | WinFsp FUSE 3 (same loader, its `stat` layout and environment argument) | written, type-checked, **unverified** |

Linux mount: writable (exclusive vault lock) or `--read-only` (shared
lock), `nosuid,nodev`, owner-only (no `allow_other`),
`FOPEN_DIRECT_IO` so every read reaches the session check (no kernel page
cache to outlive revocation; `mmap` may be refused by older kernels).

## Stage 6 — transactional writes (done on Linux)

Done (`src/vfs.rs`, store primitives in `src/store/mod.rs`):

- First change to a file starts a draft under a fresh object seed; committed
  objects are never modified, so `cp` copies and open readers are isolated.
- Changed objects live in memory (at most 2 × 4 MiB per file), then are
  encrypted out as ordinary objects of the draft's seed: no plaintext
  staging, files larger than RAM work.
- Commit on every close (FUSE flush), `fsync`, and retried at a normal
  unmount: all objects of the new version are written, the session is
  checked, the new record is written, old records removed (synced), old
  objects deleted only if no record and no open handle uses them.
- Truncate (including into spilled objects), extend with zeros, O_TRUNC,
  append, chmod and utimes (metadata-only changes share the objects),
  create, unlink (open handles keep reading), rename with replace and
  `RENAME_NOREPLACE`, folder rename (per file), mkdir/rmdir (session-only
  empty folders); symlink, link, chown and `RENAME_EXCHANGE` refused.
- Writable mounts hold the exclusive lock; `--read-only` keeps the shared.
- Revocation (expiry, idle, sleep, emergency) discards unsaved drafts; no
  commit is published after the session ends.

Accepted by: `src/vfs/tests.rs` (create/commit/reopen, copy-on-write across
objects with a shared `cp` copy, truncate then extend, spilled drafts,
failed commit keeps the old version, unlink while open with reclaim,
rename/replace/folder moves, hidden-name protection, metadata-only
updates) and `tests/mount.rs` on real FUSE (appends, mid-file overwrite
across an object boundary, editor temp-file-and-rename save, unlink while
open, truncate, chmod, folder rename, symlink/link refused, no plaintext
marker anywhere in the vault directory, persistence via `vault list`/`get`
and a remount, emergency loses only uncommitted writes). Also checked by
hand: `cp -r`, `sed -i`, `touch -d`, `truncate`, `rsync -a`, epoch mtimes.

Crash recovery rests on the same ordering as `vault add`; it is covered by
the failed-commit test, not by killing the helper at each boundary. Not
done: tidying unreferenced objects left by an interrupted save (none are
ever deleted automatically, by design), shared `mmap` writes (untested).

## Stages 8 and 9 — Vault Desktop, tray and notifications (done on Linux, partly verified)

Done (`desktop/`): pages Mounts, Devices, Diagnostics, Activity and
Settings; unlock with profile, custom countdown, idle timeout, required
device, screen-lock, read-only and forensic choices; per-mount dashboard
with every protection's real status (active, off, not available, failed,
unverified), extensions of 5, 15, 30 and 60 minutes with the passphrase
when the policy demands it, lock, emergency lock and lock all; device
registration; settings persisted without secrets; notifications
(org.freedesktop.Notifications, neutral wording, discreet by default);
tray icon (StatusNotifierItem over zbus; click opens the window).

Verified: build, unit tests, the tray against a stand-in
StatusNotifierWatcher on a private bus, the window under Xvfb (unlock form,
hardened dashboard), the tray menu (dbusmenu) and the GlobalShortcuts
portal binding against stand-ins on a private bus, creating a vault from
the window (unit test). Windows (`Shell_NotifyIconW`, `RegisterHotKey`,
balloon notifications) and macOS (`NSStatusItem`, Carbon hot key,
`osascript` notifications): written and type-checked, **unverified**. Not
verified anywhere: notifications, tray and shortcut in a real desktop.

## Stage 12 — distribution (partial)

Done: `scripts/build-all.sh` (+ `build-all.ps1` for Windows hosts) builds
CLI and desktop into `dist/<platform>/`; `Vault.app` with Info.plist and
icon on macOS, ad-hoc or Developer ID signed; icon and version resources
embedded into `vault-desktop.exe`; Linux desktop entry and icon; SHA256SUMS
per platform. Icons from one SVG (`scripts/make-icons.sh`).

Verified here: linux-x86_64 build and contents; `.app` layout and
Info.plist (assembled on Linux with the Linux binary). **Not run**: any
macOS or Windows build (no Mac or Windows host here), notarisation,
installers (MSI/DMG/pkg), linux-aarch64 (needs zig).

## Stage 7 — OS events and tethering (done on Linux)

See stage 3: logind events and USB tethering on Linux. On macOS and
Windows: polled screen lock, session switching and input idle
(`sentinel/screen.rs`), a notice before suspend (`platform/power.rs`:
`IORegisterForSystemPower`, `PowerRegisterSuspendResumeNotification`) and
USB presence tethering from IOKit or SetupAPI (`platform/usbdev.rs`); all
**unverified**. FreeBSD: no tethering, no suspend notice.

Authenticated tethering with a FIDO2 security key on Linux
(`sentinel/fido.rs`): enrolment by `makeCredential`, a touch at mount,
then silent assertions over fresh mount-bound challenges, verified with
P-256, with interval and deadline options. Unit-tested against a software
authenticator; **never run against a physical key**. Not done: keys with a
PIN, YubiKey OTP challenge-response, PIV, HID access on macOS and Windows,
and hardware-bound key unlocking (`hmac-secret`), which would change the
frozen key file format and needs its own design review.

## Stage 10 — storage optimisation (design only)

`docs/STORAGE_FORMAT.md`: a version 3 design with per-object generations
so saves rewrite only changed objects, with its leakage trade-off.
Nothing implemented: the format is frozen.

## Stage 11 — hardening (partial)

Done: fuzz target `control` (options, status replies, uevents, escaping)
alongside the existing seven; `vault verify` with explicit repair;
watchdog and logind failure paths tested. Crash injection (SIGKILL at seven
points during a save, `tests/mount.rs`); full disk checked by hand on a
tmpfs, which led to removing a failed draft's own objects at unmount. Not
done: mount benchmarks (`docs/PERFORMANCE.md`), power-loss tests.

## CLI added in this pass

```
vault mount DIR [--for 1h | --no-expiry] [--idle-timeout 15m]
                [--max-life 8h] [--lock-on-sleep=false] [--read-only]
vault mounts
vault extend DIR --for 30m
vault unmount DIR|--all [--emergency]
```

## Acceptance criteria tracker

| Criterion | Status |
|---|---|
| Existing vaults and CLI keep working | done (full suite green) |
| Native mount functional | Linux (two backends), read/write and read-only; macOS, Windows, FreeBSD written, type-checked, not run |
| Read without full extraction | done |
| Writes transactional | done (Linux): copy-on-write, record-then-remove commit |
| No plaintext staging files | done: drafts spill encrypted; tested with a marker |
| Independent sessions per vault | done (one worker per mount) |
| Countdown set before mounting, extendable | done (CLI) |
| Expiry without GUI | done |
| Sleep revokes | done (Linux): before suspend via logind, and on resume |
| Hardware removal revokes | done (Linux): USB presence, tested by deauthorisation |
| Mandatory key memory protection verified | done (mount aborts if hardening fails) |
| Emergency lock does not wait for open handles | done |
| Desktop application | Linux: unit-tested and checked under Xvfb; tray and notifications not seen in a real desktop |
| Distribution artefacts | `build.sh --all`: Linux CLI, desktop and packages verified; macOS and Windows installers written, never run |
