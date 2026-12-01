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

## Stage 4 — VFS (partial: read-only)

Done (`src/vfs.rs`): in-memory directory tree built once from the
authenticated catalogue, inode per node for the session, name/folder
collisions counted and reported (never silently hidden), range reads via a
bounded LRU of decrypted objects (zeroed on eviction and on revocation).

Not started: writes, persistent empty directories (needs format work),
read-ahead tuning, request coalescing, cache profiles.

## Stage 5 — native mounts

| Platform | Backend | Status |
|---|---|---|
| Linux | kernel FUSE via `fuser` 0.19 (pure Rust, `fusermount3`) | **done, read-only**; tested here |
| FreeBSD | `fusefs` | not started (suspend-aware clock unverified) |
| macOS | FSKit / macFUSE | not started |
| Windows | WinFsp | not started |

Linux mount: read-only, `nosuid,nodev`, owner-only (no `allow_other`),
`FOPEN_DIRECT_IO` so every read reaches the session check (no kernel page
cache to outlive revocation; `mmap` may be refused by older kernels).

## Stage 6 — transactional writes (not started)

Plan: per-file encrypted staging (objects written under a fresh seed),
commit by the existing record-then-remove order. Requires a writable mount
to hold the exclusive lock; crash tests at each boundary before release.

## Stages 7–12 (not started)

OS event integration beyond suspend, Vault Desktop (egui/eframe, separate
workspace crate so the CLI keeps no GUI dependencies), tray, notifications,
storage format v3 design, hardening, installers. Each will be planned in
detail when started; nothing here is claimed.

## CLI added in this pass

```
vault mount DIR [--for 1h | --no-expiry] [--idle-timeout 15m]
                [--max-life 8h] [--lock-on-sleep=false]
vault mounts
vault extend DIR --for 30m
vault unmount DIR|--all [--emergency]
```

## Acceptance criteria tracker

| Criterion | Status |
|---|---|
| Existing vaults and CLI keep working | done (full suite green) |
| Native mount functional | Linux read-only only |
| Read without full extraction | done |
| Writes transactional | not started |
| No plaintext staging files | done (read-only mount writes nothing) |
| Independent sessions per vault | done (one worker per mount) |
| Countdown set before mounting, extendable | done (CLI) |
| Expiry without GUI | done |
| Sleep revokes | done on resume (Linux); pre-suspend not yet |
| Hardware removal revokes | not started |
| Mandatory key memory protection verified | done (mount aborts if hardening fails) |
| Emergency lock does not wait for open handles | done |
| Desktop application | not started |
| Distribution artefacts | existing CLI build only |
