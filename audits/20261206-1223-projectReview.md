# Project review: security, reliability, UX and performance

Report time 2026-12-06 12:23 GMT (+0000). Mode: `REVIEW_AND_FIX`.

## 1. Summary

The cryptographic core, key file, secret handling, on-disk formats, extraction paths and control-socket
authentication were reviewed and no break of confidentiality or authentication was found. The defects
found sit around that core: in the mount write path, the command line, the desktop app's locking, the
network importer's bounds, and platform glue.

Most important issues found and fixed:

- **Silent data loss in mounts (F-01).** A failed object write (a full disk) dropped the only copy of the
  changed data; the next save succeeded and published the file with the old content. Reproduced with a
  failing test, fixed.
- **`--dry-run` ignored by destructive commands (F-02).** `vault rm --dry-run` and `vault migrate
  --dry-run` really deleted. Reproduced, fixed.
- **Desktop operations defeated the vault lock (F-03).** Two operations in the app shared one
  process-wide lock; the first to finish released it for both.
- **FUSE 2 library loadable through the FUSE 3 interface on macOS (F-04).** Undefined behaviour in the
  process holding the key, on Macs without `libfuse3`.

Twenty-five findings were fixed in nine commits on branch `review/20261206-hardening`; all checks pass.
In a follow-up on 2026-12-07 three of the open findings were addressed in two further commits: the
mount worker not noticing an external unmount (O-01), and `lock --all` and the desktop's "Lock all"
able to skip a mount and still report success (O-02, O-04). O-01 has a test that only runs on Linux
and has not been run. Desktop operations hanging invisibly on a mounted vault (O-03) were fixed the same
day. Seventeen findings remain open (section 6). The most important is CI never building the desktop
crate (O-12).

Residual risk is concentrated in code that could not be exercised here: real FUSE mounts (the macOS
mount test fails in this environment before and after the changes; Linux was not available), all
Windows paths, and the desktop GUI, which was reviewed from source only.

## 2. Scope and evidence

**Reviewed state.** Commit `eddecc6` on `master`, working tree clean apart from an untracked `.DS_Store`.
Fixes are on `review/20261206-hardening` (nothing pushed).

**Environment.** macOS (Darwin 27.2.0), Apple M6, 12 cores; Rust 1.99.0; Go 1.27.3 for the interop
oracle. No Linux, Windows, container runtime, `cargo-deny` or `cargo-audit` available.

**Architecture and trust boundaries.** One `vault` binary (CLI, hidden agent/mount/watchdog helpers)
plus Vault Desktop linking the same library.

| Boundary | Untrusted side | Protected by |
|---|---|---|
| Vault directory | storage host: can read, change, add, remove, roll back files | AEAD per object and record, IDs bound into plaintext, epoch mtimes, padding, fixed-size records |
| Key file | anyone holding the file | Argon2id (fixed parameters) + XChaCha20-Poly1305, two equal slots always both tried |
| Agent and mount control sockets | other local users; same-user processes are out of scope per `THREAT_MODEL.md` | 0700 directory checked with `lstat`, 0600 socket, peer UID check on the mount socket |
| `absorb` (tar on stdin), `add URL`, `mirror` | archive author, web server | name validation, size, redirect, page and byte limits, TLS always verified |
| Backup destination | whoever holds the backup | hash-named blobs, manifest path checks |
| FUSE mount | other local users | no `allow_other`, `default_permissions`, `nosuid`, `nodev`, `noexec` |

**Principal journeys traced.** genkey → init → add → ls/list → get → rm (run on VAULT 2 and VAULT 3);
mkdir, mv, cp, trash, snapshot, history, settings, verify, storage (VAULT 3, run); unlock/status/lock
(run); mount → extend → lock (read only); mirror and add URL (unit tests against a local server);
desktop unlock, data pages and tray (read only).

**Methods.** Full read of every first-party source file by area (five parallel reviewers, each finding
then re-read by me, and reproduced where the platform allowed); the project's test suites; local
reproduction with a throwaway key and vault; `nm` on the installed FUSE-T libraries; timing runs.

**Coverage.**

| Area | Status | What was checked; limits |
|---|---|---|
| Authentication, sessions (agent, mount sessions) | reviewed | socket permissions, peer checks, deadlines, extension caps, revoke-once. Agent TTL across suspend: O-08 |
| Authorisation, tenancy | not applicable | single-user tool; decoy/real key separation reviewed and clean |
| Untrusted input (tar, URL, HTML, CLI, on-disk) | reviewed | parsers, traversal, size arithmetic, panics. Found F-05, F-06, F-10, O-05 |
| Browser security | not applicable | no web UI |
| API and business logic (crash order, locking, replace/remove) | reviewed | found F-01, F-03, F-15; open O-07, O-09 |
| Data protection (host artefacts, logs, temp files) | reviewed | found F-12, F-16, F-25 |
| Cryptography and key management | reviewed, clean | STREAM nonces and truncation, header MAC, hybrid KEM wrap, Argon2 parameters not attacker-chosen, constant-time comparisons. Compiled constant-time behaviour and RustCrypto internals not examined |
| Secrets lifecycle and memory | reviewed | found F-08, F-09, F-19, F-22 |
| Dependencies and advisories | partially reviewed | all 701 lockfile entries are crates.io, lockfiles committed, `--locked` everywhere. **Advisory data not checked**: no `cargo-deny`/`cargo-audit` locally; CI has a `cargo deny` job whose status was not seen |
| Build chain, CI, packaging | reviewed (static) | found F-23; open O-12. Scripts not executed |
| Deployment | not applicable | no service; installers read only |
| Memory safety (`unsafe`, FFI) | reviewed (static) | found F-04; open O-13, O-16. Windows and macOS FFI cannot be validated here |
| Denial of service, resilience | reviewed | found F-06, F-11; open O-05, O-17 |
| Correctness, maintainability | reviewed | section 3 |
| CLI UX | reviewed, run | found F-02, F-13, F-14 |
| Desktop UX, accessibility, visual | **static only** | GUI not launched; contrast computed from theme constants. No visual, focus-order or screen-reader outcome was verified |
| Performance | measured (CLI) | section 4. Desktop and mount performance not measured |
| Mounts at run time | **blocked** | `tests/mount.rs` needs Linux `/dev/fuse`; `tests/mount_macos.rs` fails here with "macOS did not attach the volume" at baseline and after the changes |

## 3. Findings

**Rating.** Security severity (security findings only): High = loss of confidentiality or integrity of
vault contents reachable by an in-model attacker; Medium = needs an unusual precondition or affects one
platform; Low = defence in depth, local nuisance or limited disclosure. Product priority: P1 = data
loss or a broken core journey; P2 = wrong or misleading behaviour; P3 = polish. Confidence: confirmed =
reproduced or proved by a test; high = full path read; medium = plausible, not exercised.

### Summary table

| ID | Category | Severity | Priority | Confidence | Component | Status |
|---|---|---|---|---|---|---|
| F-01 | data loss | n/a | P1 | confirmed | `src/vfs.rs` | fixed `f4dc120` |
| F-02 | data loss / CLI | n/a | P1 | confirmed | `src/cli.rs` | fixed `83e9c1c` |
| F-03 | locking | Medium | P1 | high | `desktop/src/data.rs` | fixed `3420631` |
| F-04 | memory safety | Medium | P2 | high | `src/platform/fuse3.rs` | fixed `ed4c7fe` |
| F-05 | output injection | Low | P2 | high | `src/absorb.rs`, `src/net/mod.rs` | fixed `dd117b2` |
| F-06 | denial of service | Low | P2 | high | `src/net/mod.rs` | fixed `dd117b2` |
| F-07 | path traversal (Windows) | Medium | P2 | high | `src/backup.rs` | fixed `dd117b2` |
| F-08 | secrets lifecycle | Low | P2 | confirmed | `src/cli.rs`, `src/agent.rs` | fixed `83e9c1c` |
| F-09 | secrets lifecycle | Low | P3 | high | `src/mount.rs`, `src/doctor.rs` | fixed `83e9c1c` |
| F-10 | parser panic, `--` | n/a | P2 | confirmed | `src/cli.rs` | fixed `83e9c1c` |
| F-11 | crash (stack overflow) | n/a | P2 | confirmed | `src/cli/v3.rs` | fixed `83e9c1c` |
| F-12 | plaintext left on disk | Low | P2 | high | `src/cli/v3.rs` | fixed `83e9c1c` |
| F-13 | CLI correctness | n/a | P3 | confirmed | `src/cli/v3.rs` | fixed `83e9c1c` |
| F-14 | CLI UX | n/a | P2 | confirmed | `src/cli.rs` | fixed `83e9c1c` |
| F-15 | crash-safe order | n/a | P2 | high | `src/store/mod.rs` | fixed `f4dc120` |
| F-16 | metadata invariant | Low | P3 | high | `src/v3/objects.rs` | fixed `f4dc120` |
| F-17 | performance | n/a | P3 | high | `src/store/mod.rs` | fixed `f4dc120` |
| F-18 | arithmetic | n/a | P3 | high | `src/v3/upgrade.rs`, `src/cli/v3.rs` | fixed `f4dc120` |
| F-19 | secrets in memory | Low | P2 | high | `desktop/src` | fixed `3420631` |
| F-20 | UI recovery | n/a | P2 | high | `desktop/src` | fixed `3420631` |
| F-21 | accessibility, UX | n/a | P3 | high | `desktop/src/main.rs` | fixed `3420631` |
| F-22 | tests; memory locking | Low | P2 | confirmed / medium | `src/platform/memory.rs` | fixed `2868954` |
| F-23 | build script | Low | P3 | confirmed | `build.sh`, `.gitignore` | fixed `9b1369f` |
| F-24 | hardening | Low | P3 | measured | `Cargo.toml` | fixed `81d9fca` |
| F-25 | documentation | n/a | P3 | high | `docs/` | fixed `ba6730e` |
| O-01 | mount lifecycle | Medium | P1 | high | `src/mount.rs` | changed `9183d22`, not verified (needs Linux) |
| O-02 | lock reliability | Medium | P1 | high | `src/mount.rs`, `src/cli.rs` | fixed `9183d22` |
| O-03 | desktop UX | n/a | P1 | high | `desktop/src/data.rs`, `src/platform/lock.rs` | fixed `317dd81` |
| O-04 | desktop lock feedback | Medium | P1 | high | `desktop/src/main.rs` | fixed `ffd0466` (one part kept, see text) |
| O-05 | denial of service | Low | P2 | high | `src/absorb.rs` | open |
| O-06 | monitors fail open | Low–Medium | P2 | high / medium | `src/sentinel/` | open |
| O-07 | backup concurrency | n/a | P2 | high | `src/backup.rs` | open |
| O-08 | agent hardening | Low | P2 | high | `src/agent.rs` | open |
| O-09 | VAULT 3 resilience | Low | P2 | high / medium | `src/v3/`, `src/store/`, `src/vfs.rs` | open |
| O-10 | network importer | Low | P3 | high | `src/net/` | open |
| O-11 | output injection | Low | P3 | high | `src/cli/v3.rs` | open |
| O-12 | CI and release chain | Low | P2 | high | `.github/`, `packaging/`, `scripts/` | open |
| O-13 | invariant drift | n/a | P3 | confirmed | `src/mount/macos.rs`, `desktop/src/native.rs` | open |
| O-14 | desktop accessibility, UX | n/a | P2 | computed / static | `desktop/src/theme.rs`, `main.rs` | open |
| O-15 | documentation | n/a | P3 | high | `docs/*.1`, `USAGE` | open |
| O-16 | Windows paths | Medium | P2 | medium | `src/platform/ipc.rs`, `fuse3.rs` | open, unverified |
| O-17 | CPU amplification | Low | P3 | high | `src/crypto/header.rs` | open, matches Go |
| O-18 | advisories | unknown | P2 | — | `Cargo.lock` | not checked |
| O-19 | extraction hardening | Low | P3 | high | `src/v3/lifeboat.rs` | open |
| O-20 | packaging text | n/a | P3 | high | `packaging/` | open |
| O-21 | settings file mode | Low | P3 | medium | `desktop/src/shell.rs`, `src/sentinel/usb.rs` | open |

### Fixed findings

**F-01 Mount drops changed data when an object write fails.**
`Vfs::commit` and `Vfs::spill_one` removed a changed block from memory, then wrote its object; on a
write error the block was gone and `staged` was not updated. The draft survived, so the next commit
(another close, or `commit_all` at lock) succeeded and published the file with the base version's
bytes in that range. `spill_one` evicts the oldest block of any file, so a failure while writing file A
could corrupt file B without B seeing an error. Trigger: ENOSPC or EIO on the vault directory during a
VAULT 2 mount. Fix: the block stays in `dirty` until `put_object_buf` returns. Verification: new test
`vfs::tests::failed_object_write_keeps_the_changes` makes shard directories read-only for one commit;
it read back `old!` before the fix and `new!` after. Not verified on a real mount.

**F-02 `--dry-run` accepted and ignored.** One global flag table, no per-command check:
`vault rm --dry-run small/f9` moved the file to the recycle bin and exited 0 (reproduced); on VAULT 2 it
deletes with no undo, and `migrate --dry-run` deletes the originals. Fix: commands other than `gc`,
`backup`, `recover`, `upgrade` refuse the flag with `rm has no --dry-run; nothing was done`. Tests in
`tests/cli.rs` for both formats. The same class (other flags silently ignored by commands that do not
read them, e.g. `--chunk` with `--format 2`) remains: see O-15.

**F-03 Desktop operations share and release the process-wide vault lock.** POSIX record locks belong
to the process (`src/platform/lock.rs:6-10` says the file must be open once). `Data::start` spawned a
thread per click, each calling `lock_vault`: two operations on one vault never excluded each other, and
closing the first one's descriptor released the lock for both, so a CLI command or writable mount
could change the vault under a running gc or import. Fix: a per-vault guard (`hold`) refuses a second
operation while one runs, and releases the lock file before freeing the directory. Test
`one_operation_per_vault_holds_the_lock`. Trade-off: read-only operations on one vault no longer run
concurrently. Severity Medium: needs the user to start two operations plus a concurrent writer.

**F-04 FUSE-T's libfuse 2 library accepted as FUSE 3.** `candidates()` listed `libfuse-t.dylib`;
`nm -gU /usr/local/lib/libfuse-t.dylib` shows `_fuse_new`, `_fuse_new_compat25`, `_fuse_mount` (the 2.9
API) and no `_fuse_new_31`, while `bind` accepted plain `fuse_new`. On a Mac where `libfuse3*.dylib` is
missing, the mount helper would call `fuse_new` with the wrong signature while holding the key. Fix:
candidates removed; a library exporting `fuse_new_compat25` must provide `fuse_new_31`. Also guards a
null buffer on an empty write. Verification: symbol tables and compile only (CWE-686).

**F-05 Terminal escape sequences from archives and web pages.** `absorb` printed tar entry names raw
(`skipping {shown}: …`), and the mirror's collision message printed a percent-decoded local name raw and
the owning URL including any credentials. A hostile archive or site could move the cursor or rewrite
the terminal. Fix: `util::printable` escapes C0/C1 controls and bidi overrides; the owner is no longer
printed. Unit test for `printable`. (CWE-150)

**F-06 Unbounded memory from one mirrored page.** Every resolved link was cloned into a per-page list
before the page limit applied; a long `<base href>` times hundreds of thousands of short links
multiplies. Fix: references and bases over 8 KiB are ignored and a page queues at most what the crawl
may still fetch. Test `mirror_bounds_what_a_page_can_queue`. Quadratic `join` CPU within the 16 MiB
page cap remains bounded but not eliminated.

**F-07 Backup restore accepts `C:/…` manifest paths.** The manifest is unauthenticated JSON in the
backup directory; path checks refused `..`, leading `/` and `\` but not a drive prefix, which
`Path::join` treats as absolute on Windows. Fix: `:` refused in manifest paths (vault file names never
contain it). Unit test extended; not run on Windows. (CWE-22)

**F-08 `vault status` fetched the key and reset the idle timer.** `status` called `agent::identity`,
which copies the seed into the process and counts as use, so anything polling `status` kept an
`--idle` agent alive indefinitely. Fix: `agent::running` only connects. Test
`status_does_not_extend_an_idle_agent` failed before (`agent: unlocked` after 4 s of polling a 2 s idle
agent) and passes after. Wire protocol unchanged.

**F-09 Passphrase variables inherited by system helpers.** `fusermount3`, `fusermount`, `umount` and
`fusermount -V` ran with `VAULT_PASSPHRASE` in their environment. Now removed, as for the agent and
mount helpers.

**F-10 Parser panic and partial `--`.** `vault ls -é` panicked (`byte index 1 is not a char boundary`,
exit 101); `vault mv -- -a -b` treated `-b` as a flag. Fixed with unit and CLI tests.

**F-11 `cp -r DIR` into itself (VAULT 3)** recursed until the stack overflowed (exit 134, reproduced).
Now refused with an ancestor walk, as `rename` does; nothing is committed. Test `v3_command_edges`.

**F-12 `history show|export -o` left decrypted bytes** in `.vault-get-XXXX` when a read, write or sync
failed. Now removed on every error; `-o ..` is refused. Verified by reading; no failure-injection test.

**F-13 Small VAULT 3 command defects.** `trash remove` with no number said the bin was empty and
exited 0; `settings set trash.days 4294967296` stored 0 (also `history.keep`, `history.days`);
`history show PATH` without a number said "no such version". Fixed, tested.

**F-14 Usage errors buried the error.** Every usage error printed one line followed by the 122-line
usage, and `vault CMD --help` exited 1 on standard error. Now: the error plus `run 'vault help' for
usage`; `--help` prints usage on standard output, exit 0. Deliberate departure from the Go version's
text (exit codes for errors unchanged); `docs/vault.1` updated. The LaTeX guide's screenshots were not
re-shot.

**F-15 `rm -r` removed objects before sibling records.** With two names sharing objects (a `cp` copy
and its original), a crash after the first name left a listed file without objects. Records now all go
first. Existing tests pass; no crash-injection test.

**F-16 VAULT 3 shard mtimes pinned only at commit.** A run that failed or was interrupted after
creating objects left wall-clock mtimes on shard directories, against the metadata invariant. Now
pinned on every create and remove. One extra `utimensat` per object; no dedicated test.

**F-17 Quadratic add.** `Store::remove` derived an HMAC object ID for every record on each add, even
for new names. Now skipped when the name has no records. No measurable change at 200 files (section 4);
the saving grows with vault size and was not measured at scale.

**F-18 Time arithmetic** for dates past 2262 wrapped in release and panicked in debug
(`upgrade.rs`, `cli/v3.rs`); `remaining` could underflow. Now saturating.

**F-19 Desktop passphrase residency.** Hiding to the tray wiped three passphrase fields but not the
data pages'; that buffer also started with zero capacity, so typing reallocated and left unwiped
copies. Fixed (wipe on hide; full capacity from `Default`, asserted in a test). Toolkit-internal copies
remain, as the module documentation already concedes.

**F-20 Desktop stuck after a failed task.** A panicking background task left all actions disabled, or
an operation "running", until restart. Both now end with "The operation stopped unexpectedly."
Verified by reading only.

**F-21 Desktop accessibility and wording.** The tether "Registration name" field is now labelled for
assistive technology; the custom-minutes control has a description; shortcut advice no longer sends
Windows and macOS users to a Linux portal; "Open folder" reaps its child and strips passphrase
variables. Verified by compile and reading only.

**F-22 Memory tests fail on macOS; arena locking.** Three `platform::memory` tests failed at baseline
(they assumed `MADV_DONTDUMP`, SIGSEGV and `/proc`); CI's macOS jobs run the same tests. They are now
portable and pass. Separately, the arena locked its whole mapping including `PROT_NONE` guard pages; on
Linux `mlock` is expected to fail for such a range, which would report every arena as unlocked and make
the maximum profile always refuse. **This was not reproduced**: on macOS the whole-mapping lock
succeeds, and Linux was unavailable. Slots are now locked individually, which is correct on both, and
the test asserts slots are locked wherever an ordinary mapping can be. Needs one run of
`cargo test --lib platform::memory` on Linux to confirm.

**F-23 `TARGETS` executed as shell text** in `build.sh` (`bash -c 'build_one cli {}'`); now passed as
an argument. `.gitignore` covers `.DS_Store` and the `/k`, `/s` test artefacts of the documented
end-to-end check.

**F-24 Release builds wrapped on integer overflow** while tests ran with checks. `overflow-checks =
true` added to the release profile; no measurable cost (section 4). An undiscovered overflow now stops
the program instead of wrapping: revert this one line if that trade-off is unwanted.

**F-25 Documentation contradicted itself on plaintext.** `THREAT_MODEL.md` and
`PRIVACY_AND_HOST_ARTEFACTS.md` said vault never writes plaintext to disk; `add URL` and `mirror` stage
downloads in a temporary file (documented in their man pages). Both pages now say so.

### Open findings

**O-01 Mount worker does not notice an external unmount.** `src/mount.rs:959-1030`: the session loop
never checks whether the FUSE thread has finished. After `fusermount3 -u DIR`, `umount` or a Finder
eject, the worker keeps the root key and plaintext cache in memory, holds the vault lock and answers
`phase=mounted` until the countdown fires, or indefinitely with `--no-expiry`. On Linux `vault unmount`
then fails with "files are open in the mount". Fix: at the top of the loop, if the thread is finished,
run the clean-lock tail. Not fixed because it cannot be tested here.

*Follow-up, 2026-12-07 (`9183d22`): changed, not verified.* The loop now checks the filesystem thread
each pass (at most a second apart) and, if it has ended, revokes the session, clears the cache, removes
the endpoint, disarms the watchdog, releases the vault lock and logs "mount ended: unmounted from
outside". A new test, `outside_unmount_ends_the_worker` in `tests/mount.rs`, covers it through
`fusermount3 -u`, but that file is Linux-only: it was neither compiled nor run here. The change itself
compiles and the rest of the suite passes on macOS. Treat as open until the Linux run.

**O-02 `status` reply truncated at 512 bytes.** `mount.rs:1051-1063`, `platform/ipc.rs:178`. Fixed
fields come to about 370 bytes, so a mount path over roughly 130 bytes makes the reply unparsable;
`mount::list()` then drops the mount and `vault lock --all [--emergency]` skips it while exiting 0.
Fix: a larger limit for status replies on both sides, and have `lock --all` treat an unparsable live
endpoint as an error. Protocol change: needs the Linux mount tests.

*Follow-up, 2026-12-07 (`9183d22`): fixed.* Clients now read up to 16 KiB of reply (`mount::REPLY`);
requests stay at 512 bytes and the worker's side is unchanged, so no wire format changed. A new worker
with an old client still truncates as before. `vault unmount --all` goes through the new
`mount::lock_all`, which asks every control endpoint itself: a stale socket is skipped, a worker that
cannot describe itself is still locked and named by its endpoint, and one that refuses or does not
answer makes the command fail. Verified with two unit tests against stand-in workers on real sockets
(`a_long_mount_point_still_reports_its_status`, `lock_all_asks_every_worker_and_reports_failures`); not
run against a real mount. A stuck worker now costs up to 12 seconds before the next one is locked
(2 for its name, 10 for the lock), where before it cost 10 and was then ignored.

**O-03 Desktop operations on a mounted vault hang without explanation.** `data.rs` uses the blocking
lock; a writable mount holds it exclusively. The operation shows "Working…" with the unlocked identity
in memory, cannot be stopped, and runs after the mount ends, when the list has been cleared. Fix: try
the lock without blocking and say "the vault is mounted read/write; lock it first".

*Follow-up, 2026-12-07 (`317dd81`): fixed.* New `platform::lock::try_lock_vault` never waits; the desktop
uses it at every lock site and reports "The vault is in use: it is mounted for writing, or another
vault program is changing it…". The command line still waits, as before. Recovery in the desktop used
to carry on without a lock when it could not get one; it now refuses a vault in use and goes without a
lock only where none can be taken. Verified by `a_vault_in_use_elsewhere_is_refused_at_once`, which
holds the lock from a second process; not checked against a real mount or in the GUI. Consequence: a
desktop operation started while a command-line `vault` command runs is refused rather than queued.

**O-04 Desktop "Lock all" can skip mounts and report success; task handling.** `main.rs:488-493`
iterates `mount::list()`, which drops unresponsive helpers and swallows errors; the banner still says
"Lock requested for all vaults." Emergency lock and Lock all also replace an in-flight task
(`main.rs:754-762`), losing its result, and clicking Lock clears the operations list before the lock
is known to have worked (`main.rs:1142-1147`). Fix: iterate control endpoints directly, count
failures, and give these two actions their own channel.

*Follow-up, 2026-12-07 (`ffd0466`): fixed, except one part kept on purpose.* "Lock all" and the
shortcut and tray locks use `mount::lock_all` (see O-02), and failing to enumerate workers counts as a
failure. Emergency lock and Lock all report on their own channel, so they do not replace a running
task, and a failed lock stays on screen until the next action. Not changed: Lock still clears the
operations list and typed fields before the lock is known to have worked. That stops work and wipes
typed secrets even if the lock then fails, which is the safer order; the cost is a lost list when the
lock is refused. Compiled, linted and reviewed from source only: the GUI was not run.

**O-05 `absorb` buffers tar extension headers without limit.** tar 0.4.46 reads GNU long-name and PAX
bodies with `read_to_end` bounded only by the declared size; a small gzip can make the process
allocate gigabytes before `absorb` sees an entry. Fix: iterate raw entries and cap extension bodies
(about 1 MiB), which means re-implementing long-name and PAX size, path and mtime handling to stay
Go-compatible; deferred as too large to do safely in this pass.

**O-06 Monitors that fail open.** (a) `sentinel/usb.rs:316-327`: the once-a-second re-check runs only
on poll timeout, so steady uevent traffic starves it, and a failing `recv` neither re-checks nor
revokes, although `SENTINEL.md` says a failing socket revokes. (b) `sentinel/logind.rs:172-191`:
`--idle-source system` is reported active where nothing sets `IdleHint` (tty, ssh), so the idle
timeout never fires. (c) `mount.rs:440-445`: the watchdog's cleanup compares a lexical mount path with
the resolved one in `mountinfo` and skips the detach when the path contains a symlink. (d)
`mount.rs:1141-1157`: a graceful lock replies `ok` even if the FUSE thread panicked. (e) The screen
already being locked at mount time is not detected.

**O-07 Backup destination has no lock.** Concurrent `backup create` runs pick the same generation and
one manifest replaces the other; `prune` during `create` deletes blobs the new manifest will name. Fix:
an exclusive lock file in the destination and a no-replace manifest publish. An existing blob is also
trusted by name alone.

**O-08 Agent hardening.** The TTL uses a clock that stops during suspend, so a 5-minute agent still
serves the key after an 8-hour sleep (the Go agent behaves the same; mounts already use boot time). No
peer-credential check on the agent socket (it relies on directory and socket modes); the accept loop
can spin on a persistent error; the seed is validated by deriving a full identity outside locked
memory.

**O-09 VAULT 3 and store resilience.** (a) `v3/vault.rs:1819`: a damaged newer root slot silently
falls back one commit; `verify` says ok and `gc` or `verify --repair` then deletes the lost commit's
data that `vault recover` would rebuild from. (b) `gc` leaves the fallback slot pointing at deleted
pages until its final commit. (c) A deleted snapshot is still reachable through later snapshots, so
its space is never reclaimed although the message says it will be. (d) Upgrade import fails forever on
a VAULT 2 name with a component over 255 bytes. (e) The first-commit key record can be left with one
copy. (f) The rename loop guard allows the move after 4096 levels. (g) Planted symlinks and FIFOs for
`.lock`, objects and records are followed (a FIFO hangs the command). (h) The `.vault` marker is read
without a size limit. (i) Mount reclaim ignores open-unlinked files sharing objects.

**O-10 Network importer.** An https mirror follows `http://` links and redirects on the same host;
`add URL` names the file from the post-redirect URL and replaces an existing entry without asking;
rewritten links carry a decoded fragment and the `<base>` replacement is not escaped (broken offline
links for names with `:`, `%`, `#`). Redirects to loopback or private addresses are followed; for a
user-run tool the response only reaches the user's own vault, so this is noted, not rated higher.

**O-11 VAULT 3 names may contain control characters** (unless `portable-names` is on) and `ls`, `list`,
`trash list` and confirmations print them raw. Only the key holder can create such names.

**O-12 CI and release chain.** CI never compiles, lints or tests `vault-desktop` (root package only,
no `--workspace`), so its `unsafe` Win32/AppKit code is unchecked on every runner; not changed here
because a CI edit cannot be validated locally. Actions are pinned by tag, not SHA. `release-meta.py
verify` checks that artefacts exist, not their hashes. `packaging/package.sh` and
`scripts/build-all.sh` do not remap the cargo home path. `packaging/repo.sh` exports the signing key
to a work directory for the whole build, uses unpinned container images, and does not verify the tag.
`SHA256SUMS` is unsigned. `cargo fuzz run` in CI lacks `--locked`.

**O-13 `unsafe` outside `src/platform`.** `src/mount/macos.rs` (six blocks, one without its own SAFETY
comment) and `desktop/src/native.rs` (about fifteen) contradict the stated invariant. Move them or
amend the invariant.

**O-14 Desktop accessibility and UX (static).** Computed contrast below WCAG thresholds: field,
card and secondary-button outlines 1.33:1 light and 1.54:1 dark (3:1 needed); checkbox box 1.25/1.38;
selected navigation fill 1.11/1.76; selected-item count badge 4.29:1 dark (4.5 needed); placeholder
instructions about 4.07:1 light. Enter submits only the unlock form; no field receives initial focus;
no destructive action has a confirmation dialog ("Remove device" is one click); tray Quit wording
differs by platform and quitting ends running operations silently; terminology varies ("VAULT 3" and
"Vault 3", "Recycle bin" and "the bin", "Lock all" and "Lock all now"). These change the look, so they
are proposals.

**O-15 Documentation and usage drift.** For VAULT 3, the man pages for `list`, `get`, `add`, `migrate`,
`mv` and `rm` describe VAULT 2 behaviour (sizes in `ls`, mtime restored, replace without asking,
directories removed, immediate space reclaim); `history export`, `portable-names`, `--verify-every`,
`--verify-deadline` and `init --profile` are missing from usage or man pages; `init --format 3
--profile bogus` and `--chunk` with `--format 2` are silently ignored. The end-to-end check in
`CLAUDE.md` (`vault add README.md docs`) stores README.md in a folder named `docs`; it does not add the
`docs` directory.

**O-16 Windows (unverified).** A named-pipe client that does not read its reply can stall the session
loop in `FlushFileBuffers`; `fuse3::exit()` may use the handle after `fuse_destroy`; server pipe reads
have no deadline.

**O-17 Header stanza count** is bounded only by the 16 MiB header limit; each well-formed foreign
stanza costs two decapsulations. CPU only, identical to the Go version; a cap would change acceptance.

**O-18 Dependency advisories were not checked.** Run `cargo deny --locked check` (CI has the job).

**O-19 `recover --plain`** joins authenticated names onto the output path without the component check
used elsewhere; names are validated at creation, so hardening only.

**O-20 Installer text** for macOS and Windows still says mounting is unavailable.

**O-21 Settings files** (`desktop.json`, `devices.json`) are written with the default umask; they
are private only if their directory is.

## 4. UX and performance results

**CLI journeys (run).** Core journeys work and fail cleanly: wrong passphrase, missing vault, missing
name and existing output all give one clear lower-case line and exit 1; destructive commands default to
"no" without a terminal; a repeated `get` refuses to overwrite. Problems seen: F-02, F-10, F-11, F-13,
F-14. Not changed: `vault get ../x` says "no such file or directory" on VAULT 3 and "not in the vault"
on VAULT 2; `vault storage` starts with a blank line.

**Desktop.** Static only: see F-03, F-19 to F-21 and O-03, O-04, O-14.

**Measurements.** Release builds, Apple M6, APFS, warm cache, VAULT 2 unless noted, key unlock
included in every figure. Three runs each; times in seconds.

| Step | Baseline (`eddecc6`) | After |
|---|---|---|
| add one 256 MiB file | 0.51 (one run) | 0.51 – 0.53 |
| add 200 small files (1–11 KiB) | 5.06 – 6.22 (five runs) | 4.63 – 5.22 |
| same, VAULT 3 | 2.03 (one run) | not re-measured |
| list (about 200 records) | 0.06 – 0.07 | 0.07 – 0.10 |
| get one small file | 0.08 | not re-measured |
| get 256 MiB | 0.23 – 0.39 | 0.27 – 0.30 |
| peak RSS, add 256 MiB | 208 MiB | not re-measured |

Differences are within run-to-run noise; no step is claimed faster. Small-file adds are dominated by
waiting on durable writes (real 5.7 s against 1.7 s of CPU), which the crash-safety rules require, so
no optimisation was attempted there. Overflow checks (F-24): four alternating runs with and without
gave add 0.44 – 0.51 s both ways and get 0.19 – 0.29 s both ways.

## 5. Changes and verification

| Commit | Change |
|---|---|
| `2868954` | arena slots locked individually; memory tests portable (F-22) |
| `83e9c1c` | CLI parser, `--dry-run`, usage errors, VAULT 3 command fixes, keyless `status`, helper environment (F-02, F-08 to F-14) |
| `f4dc120` | mount data kept until stored; removal order; shard mtimes; quadratic add; time arithmetic (F-01, F-15 to F-18) |
| `dd117b2` | escaped names, mirror bounds, backup path check (F-05 to F-07) |
| `ed4c7fe` | FUSE loader (F-04) |
| `3420631` | desktop lock guard, passphrase wiping, task recovery, labels (F-03, F-19 to F-21) |
| `9b1369f` | `build.sh` argument passing, `.gitignore` (F-23) |
| `81d9fca` | release overflow checks (F-24) |
| `ba6730e` | documentation (F-14, F-25) |

26 files changed, 602 insertions, 108 deletions. Nothing pushed; `master` untouched.

**Commands and outcomes (final state).**

- `cargo fmt --all --check`: clean.
- `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings`: clean.
- `cargo test --locked --workspace --no-fail-fast`: 210 passed, 0 failed, 2 ignored (library 177,
  CLI 25 including Go-oracle interop, interop crypto 1, desktop 6, one doc test). Baseline: library 171 passed and
  3 failed (F-22), CLI 23, desktop 5.
- Follow-up, 2026-12-07 (`9183d22`, `ffd0466`; O-01, O-02, O-04): format and lint clean; the same test
  command gives 212 passed, 0 failed, 2 ignored (library 179). `tests/mount.rs` is Linux-only and was
  not compiled here. No release build or measurement was repeated.
- Follow-up, 2026-12-07 (`317dd81`; O-03): format and lint clean; 214 passed, 0 failed, 2 ignored
  (desktop 8).
- `cargo build --release --locked`: ok. The earlier reproductions re-run against it all give the new
  behaviour; a 256 MiB add/get round trip compares equal; `vault verify` reports ok.
- `cargo test --locked --test mount_macos -- --ignored`: **fails** with "macOS did not attach the
  volume", identically at baseline and after the changes. Cause not investigated.

**New tests.** `failed_object_write_keeps_the_changes`, `status_does_not_extend_an_idle_agent`,
`v3_command_edges`, `mirror_bounds_what_a_page_can_queue`,
`printable_escapes_only_what_a_terminal_would_act_on`, `one_operation_per_vault_holds_the_lock`, and
extensions to `go_flag_syntax`, the CLI error test, the manifest test and the arena test. Three were
shown to fail without their fix (F-01, F-08, and the baseline memory tests).

**Regression gaps.** No test covers F-04, F-12, F-15, F-16, F-20 or F-21. Nothing was run on Linux or
Windows, on a real mount, or in the GUI. Fuzz targets, `cargo deny`, `build.sh` and the packaging
scripts were not run.

## 6. Remaining work and residual risk

In priority order:

1. **Run the Linux suites on this branch** (`cargo test --locked`, `--test mount`, and the libfuse3
   backend). They are the only check on F-01 through a real mount, F-04, F-09 and F-22's Linux claim.
2. **O-01**: changed on 2026-12-07 but unverified; `cargo test --locked --test mount` on Linux decides
   it. O-02 and O-04 are fixed (see their follow-up notes), short of a run against a real mount and
   the GUI.
3. **O-03**: fixed on 2026-12-07 (see its follow-up note).
4. **O-12**: add `--workspace` to CI so the desktop crate is built and tested on every platform, then
   the release-chain items.
5. **O-18**: run `cargo deny --locked check`.
6. **O-05, O-06, O-07, O-08, O-09**: in that order; O-09(a) deserves a decision first.
7. **O-14, O-15, O-20**: visual, wording and documentation changes.

**Questions needing a decision.**

- F-14 changes usage-error text away from the Go version's, and F-24 changes how release builds fail on
  overflow. Both are one-line reverts if unwanted.
- F-03 stops concurrent operations on one vault in the desktop app, including read-only ones. A shared
  in-process lock handle would allow them again.
- O-09(a): should `gc` and `verify --repair` refuse when a root slot is damaged? That changes repair
  behaviour.
- O-13: move the `unsafe` code under `src/platform`, or amend the invariant for the desktop crate?
- O-10: should a mirror started on https ever follow http, and should `add URL` ask before replacing
  an existing name?
- O-14: which contrast and keyboard changes fit the intended look.

**Compatibility.** No on-disk format, suite ID, record size, lock protocol or agent wire format was
changed. Visible changes: usage-error text, `--help` exit status, `--dry-run` refusal, the mirror
collision and budget messages, one desktop error message, and one operation per vault in the desktop
app.

## 7. Follow-up, 2026-12-07 (branch `review/20261207-followup`)

Verification on this branch, macOS arm64, after merging every change below: `cargo fmt --all --check`
and `cargo clippy --locked --workspace --all-targets --all-features -- -D warnings` clean;
`cargo test --locked --workspace --no-fail-fast` passed with no failure (213 library, 30 CLI, 16
desktop, interoperability and doc tests; `tests/mount.rs` runs only on Linux). `cargo deny --locked
--workspace check` passed on the supply-chain branch before the merge. Nothing here has run on Linux or
Windows yet; CI on the pull request is that check. "Unverified" below means exactly that.

| Finding | Status | Evidence |
|---|---|---|
| O-01 | Verified on Linux | CI on the earlier pull request (ubuntu-24.04-arm): `outside_unmount_ends_the_worker` passed |
| O-05 | Fixed | `absorb::tests::oversized_extension_headers_are_refused`; 4 MiB of archive metadata between entries |
| O-06 (a)–(e) | Changed; Linux wiring unverified | unit tests for the tether loop, idle-source predicate, mount-path resolution; new Linux mount tests not yet run |
| O-07 | Fixed for `create` and `prune` | `backup_waits_for_destination_lock`, `manifests_are_not_replaced_and_short_blobs_are_rewritten`; `verify`/`restore` take no lock |
| O-08 | Fixed | agent tests with an injected clock; Go agent interoperability tests pass; a real suspend was not exercised |
| O-09 (a)–(i) | Fixed, (a) partly | named tests per item; (a): a damaged root slot is reported and stops `gc`/`verify --repair`, but any later commit overwrites the slot (decision open: refuse writes?) |
| O-10 | Fixed | `https_mirror_stays_on_https`, `add_url_asks_before_replacing`, `mirror_escapes_fragments_and_base`; the CLI prompt wiring for `add URL` has no test |
| O-11 | Fixed | `v3_names_with_control_characters_are_shown_escaped` |
| O-12 | Changed; unverified until CI | `--workspace` everywhere, actions pinned by commit, `release-meta.py verify` recomputes hashes (`selftest` passes), cargo home remapped, signing key lifetime narrowed, images pinned by digest |
| O-13 | Fixed | macOS `unsafe` moved to `src/platform/mnttab.rs`; desktop `native.rs` blocks carry SAFETY comments |
| O-14 | Fixed in code; look not reviewed by eye | `colours_meet_wcag_aa` (24 pairs), Enter/focus and confirmation tests; Linux tray and Windows code not compiled here |
| O-15 | Mostly fixed | guide rewritten for VAULT 3 and the desktop; VAULT 3 sections in the `add`, `mv`, `rm`, `list`, `get`, `migrate`, `mount` man pages; `CLAUDE.md` commands corrected. Still missing from usage/man: `history export`, `portable-names`, `--verify-every`, `--verify-deadline` |
| O-16 | Changed; unverified | Windows pipe code not compiled here |
| O-17 | Not changed | deliberately left |
| O-18 | Fixed | five advisories updated in both lockfiles; `deny.toml` allows BSD-2-Clause and ignores the three zbus 5 companion-crate notices with reasons |
| O-19 | Fixed | `plain_recovery_stays_inside_the_output` |
| O-20, O-21 | Fixed | installer texts; `settings_files_are_private` |

**New since the report.**

- `vault init` creates VAULT 3 by default; `--format 2` gives a Go-compatible vault (tests
  `init_defaults_to_vault3`). VAULT 3 `add FILE FOLDER` and `mv OLD NEW/` put the file in the folder
  (`v3_add_and_mv_into_folders`).
- **N-01 (High, reliability, fixed for the mount; decision open).** On a filesystem with neither an
  atomic no-replace rename nor hard links (exFAT and FAT on macOS), every commit in a writable mount
  failed after the change was already visible: a folder rename reported an I/O error yet showed the
  new name, and the change was gone after the lock. Reproduced on a scratch exFAT disk image (rename
  and `mkdir` both returned EIO and both showed; `vault list` after unmount showed neither). Fix: a
  writable mount probes the filesystem first and refuses with the reason; `--read-only` works
  (verified on the same image; `the_publish_probe_leaves_nothing_behind`). Not changed: a commit that
  fails for another reason (a full disk) still leaves the change visible in the mount, and a vault on
  such a filesystem cannot be written at all on macOS. Allowing it would need a fallback to
  check-then-rename under the vault lock for the vault's own objects, which the invariants rule out
  today; that is a decision for the owner.
- Windows CI: `sentinel::usb::tests::enumerates_and_identifies` is gated off Windows; the upgrade
  manifest is synced through its writing handle. Both unverified until CI.
- `vault storage` reports "snapshots only" space in a vault with no snapshots; not investigated.

**Proposals, not implemented.** Signed release tags and a signed `SHA256SUMS`; signing RPMs in a
separate step so the key is not on disk during compilation; the zbus 6 migration (removes the three
advisory ignores); refusing writes while a root slot is damaged.
