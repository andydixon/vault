# VAULT 3: plan and status

Status words: **done** (implemented and tested here), **unverified**
(implemented, not run on that platform or hardware), **partial**,
**not started**, **design only**. Nothing is marked done without a test.

## Stage 0 — assessment (done)

What exists after the mount phase (branch `mount`, fast-forwarded into
`master` at 2a41eb0):

- VAULT 2 store (`src/store`): fixed-size Fury records, objects of up to
  4 MiB, each sealed with a fresh hybrid-KEM file key (FrodoKEM-640 +
  ML-KEM-768), padded to power-of-two buckets, mtimes pinned to the epoch,
  filler at `init`, decoy slots in the key file. Frozen; shared with the Go
  oracle (`oracle/go`), pinned by `tests/vectors`.
- Marker: `DIR/.vault` = `VAULT 2\n`. Both the Go oracle (`store.go`) and
  the Rust code refuse to open a directory whose marker differs, and
  `init` refuses an existing marker. A VAULT 3 marker therefore locks
  older executables out without them touching anything (to be tested
  against the Go binary).
- Mounts (`src/mount.rs`, `src/vfs.rs`): FUSE through `fuser` or the
  FUSE 3 library; copy-on-write drafts per file; commit re-encrypts the
  whole file (the cost VAULT 3 removes). Tested on Linux only.
- Sentinel: session engine, monitors, watchdog, tethering (USB, FIDO2 on
  Linux), secure memory arena. Tested on Linux; other platforms
  type-checked only.
- Desktop (`desktop/`, egui): mounts, devices, diagnostics, activity,
  settings, tray. Tested on Linux under Xvfb.
- Baseline (Linux x86-64, before VAULT 3): 145 unit, 20 CLI, 11 real-mount
  tests and the Go interoperability tests pass; clippy clean on Linux,
  macOS, Windows, FreeBSD targets.

Gaps relevant to VAULT 3: no storage-engine abstraction (the CLI and VFS
call `Store` directly); no persistent directories; whole-file rewrites;
no history, snapshots, backups, recovery tool or upgrade path.

## Key decisions (see docs/CRYPTOGRAPHIC_DESIGN.md, docs/VAULT3_FORMAT.md)

1. **One opaque object namespace.** Every VAULT 3 object (content
   chunks, metadata pages, roots, key records, filler) lives in
   `objects/xx/<32 hex>`; names are random or keyed locators, sizes are
   padded buckets. No per-identity, snapshot or index directories.
2. **Key hierarchy.** Each identity gets a random 32-byte root key, sealed
   to its existing hybrid-KEM public key (Fury) in a *key record* at a
   keyed locator. Purpose keys (content, metadata, root, ownership,
   deduplication, allocation) are HKDF-SHA256 expansions with distinct
   labels. Objects are XChaCha20-Poly1305 with random 192-bit nonces and
   AAD binding format, vault ID, object ID and class. This replaces
   VAULT 2's per-object KEM: the changed compromise scope (one root key
   per identity instead of one file key per object) is documented.
3. **Discovery.** Locator names are HMAC(locator key, label), the locator
   key derived from the identity's KEM seed and the vault ID, so finding
   one's own root needs no scan and reveals nothing to others.
4. **Commit point.** A copy-on-write B+tree of encrypted pages per
   identity; a commit writes new pages and publishes a new *root* by
   atomic replace of the older of two root slots (generation numbers).
   The durable rename of a root slot is the only commit point.
5. **No separate write-ahead journal for allocation.** Uncommitted objects
   are unreachable and provably ours (a keyed ownership tag at the start of
   every object), so garbage collection reclaims them; multi-step
   operations (import, restore, collection) record resumable intent in the
   root itself. Justification in TRANSACTIONS.md.
6. **Revocation ordering.** Publication passes a single compare-and-swap
   gate in the session (`begin_publish`): revocation never waits for
   storage, and a publish either decided before revocation (and completes)
   or is refused.
7. **Deduplication** is identity-scoped (keyed HMAC fingerprints in the
   encrypted index), byte-compared before sharing, off in hardened
   profiles. **Compression** is per chunk (zstd), never across files,
   authenticated before decompression, off in hardened profiles.
8. **Upgrade** never modifies the VAULT 2 source: it copies the complete
   legacy tree byte for byte into `DEST/legacy/`, verifies it, and imports
   each identity's records separately when that identity authorises it.

## Stages

| Stage | Scope | Status |
|---|---|---|
| 0 | assessment, this plan | done |
| 1 | format and cryptographic design, leakage analysis (vectors with stage 3) | done (design; review outstanding) |
| 2 | storage engine API, format detection, VAULT 2 adapter | done (detection, dispatch, capability table; no single engine trait, see docs/STORAGE_ARCHITECTURE.md) |
| 3 | object engine: chunks, manifests, sparse files, range reads | done |
| 4 | metadata B+tree, persistent directories, transactions, recovery | done |
| 5 | Sentinel publish gate, VFS adapter, mounts | done (mount on Linux, both backends, tested; snapshot mount not implemented; other platforms unverified) |
| 6 | compression, deduplication, accounting, quotas | done (quotas, compression, per-key dedup; evaluation numbers outstanding, stage 13) |
| 7 | Time Machine: snapshots, versions, recycle bin | done |
| 8 | Observatory: statistics, metrics, scrub, garbage collection | done |
| 9 | backups | done |
| 10 | Lifeboat | done |
| 11 | upgrade from VAULT 2 | done |
| 12 | CLI parity and desktop | done (CLI; desktop Data page: history, bin, snapshots, storage, integrity, gc, backups, recovery, upgrade wizard, operation centre, cleared when a session ends; its operations tested on Linux; the UI itself not exercised by tests) |
| 13 | hardening: fuzzing, crash tests, leakage review, benchmarks | done (mutation tests, kill test, leakage test, benchmarks; fuzz targets written but not run) |
| 14 | release: builds, docs, report | done (docs, man pages, build.sh --lifeboat, packaging, docs/VAULT3_REPORT.md); independent review outstanding |

## Acceptance tracker

Filled in as stages land; see the final report section at the end.

## Unresolved

- Freshness: an attacker who restores an older complete vault defeats
  internal generation numbers. Only an optional local receipt is planned.
- Physical-key testing of FIDO2 and all non-Linux runtime behaviour.
