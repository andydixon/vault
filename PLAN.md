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

## Stage 2 — secure memory (partial)

Done: the mount worker reuses `harden_process` (core limit 0,
`PR_SET_DUMPABLE` 0) and receives the seed into a `LockedBuf` over a pipe,
exactly as the agent does; failure aborts the mount.

Not started: `SecureArena`, guard pages, Windows `VirtualLock`, protecting
the decrypted object cache (up to 4 MiB per object, far beyond default
`RLIMIT_MEMLOCK`, so it is zeroed on eviction but not locked — documented).

## Stage 3 — Sentinel session engine (partial)

Done (`src/session.rs`):

- Session with absolute countdown, idle timeout, maximum lifetime,
  extensions bounded by the lifetime cap, revoke-once state.
- Time from `CLOCK_BOOTTIME` (counts suspend); wall clock is never used.
- Suspend detection without D-Bus: `BOOTTIME − MONOTONIC` grows only while
  the machine sleeps, so a jump revokes the session on resume (fail-closed).
- Every filesystem request is admitted against the clock itself, so a
  stalled timer thread cannot extend access past the deadline.
- Extension is atomic with expiry: after revocation or deadline, refused.
- Local control over a Unix socket in the per-user 0700 directory, peer UID
  checked, bounded line protocol; no key material ever crosses it.
- Deterministic tests with a fake clock.

Not started: pre-suspend revocation (logind `PrepareForSleep` inhibitor),
screen lock, logout, hardware tethering, watchdog process separate from the
worker, Windows named pipes.

## Stage 4 — VFS (partial)

Done (`src/vfs.rs`): platform-independent `Vfs` with its own error enum
for native adapters; in-memory namespace built once from the
authenticated catalogue, inode per node for the session, name/folder
collisions counted and reported (never silently hidden, never replaced),
range reads via a bounded LRU of decrypted objects (zeroed on eviction and
on revocation); writes (stage 6).

Not started: persistent empty directories (needs format work), read-ahead
tuning, request coalescing, cache profiles.

## Stage 5 — native mounts

| Platform | Backend | Status |
|---|---|---|
| Linux | kernel FUSE via `fuser` 0.19 (pure Rust, `fusermount3`) | **done, read/write and `--read-only`**; tested here |
| FreeBSD | `fusefs` | not started (suspend-aware clock unverified) |
| macOS | FSKit / macFUSE | not started |
| Windows | WinFsp | not started |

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

## Stage 8 — Vault Desktop (partial)

Done (`desktop/`, eframe 0.37, Salvage's design tokens): unlock card
(vault, key, mount point, passphrase, countdown presets, idle timeout,
lock on sleep), one Sentinel dashboard per mount (live countdown, +15 min,
+1 h, open folder, lock, emergency lock, every protection with its real
status: Active, Off or Not available). The window enforces nothing; closing
it leaves each mount's helper enforcing its session. Screenshot-checked
under Xvfb on Linux.

Not started: vault registration persisted across launches, navigation
sections (Security, Hardware, Integrity, Activity, Settings), custom
durations, maximum lifetime, notifications, tray/menu bar, global shortcut.
On macOS and Windows the app builds but mounting reports "not available".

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

## Stages 7, 9–11 (not started)

OS event integration beyond suspend, tray and notifications, storage
format v3 design, hardening. Each will be planned in detail when started;
nothing here is claimed.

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
| Native mount functional | Linux, read/write and read-only |
| Read without full extraction | done |
| Writes transactional | done (Linux): copy-on-write, record-then-remove commit |
| No plaintext staging files | done: drafts spill encrypted; tested with a marker |
| Independent sessions per vault | done (one worker per mount) |
| Countdown set before mounting, extendable | done (CLI) |
| Expiry without GUI | done |
| Sleep revokes | done on resume (Linux); pre-suspend not yet |
| Hardware removal revokes | not started |
| Mandatory key memory protection verified | done (mount aborts if hardening fails) |
| Emergency lock does not wait for open handles | done |
| Desktop application | partial: Linux-verified dashboard and mount flow |
| Distribution artefacts | `dist/<platform>/` via `scripts/build-all.sh`; Linux verified, macOS/Windows unverified |
