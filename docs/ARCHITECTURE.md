# Architecture

One Rust package builds the `vault` binary; `desktop/` builds Vault
Desktop. Every long-lived role is the same binary re-executed with a
hidden command, so there is one thing to audit and install.

## Processes

| Process | Started by | Holds | Lives |
|---|---|---|---|
| `vault <command>` | the user | the key for the length of one command | one command |
| `vault __agent` | `vault unlock` | the identity, in locked memory | until its deadline or `vault lock` |
| `vault __mount` (the mount worker) | `vault mount`, Vault Desktop | the identity, the re-authentication key, plaintext buffers | until the session ends |
| `vault __watchdog` | each mount worker | nothing secret (a fresh `exec`, never sent the key) | as long as its worker |
| Vault Desktop | the user | no keys; it asks for the passphrase and hands the key to a worker | while open |

Keys move only over pipes from parent to child (`fd 0`), never through
argv, the environment or files. The worker hardens itself (no core dumps,
undumpable, locked key memory) before it reads the key.

## Layers

```
 cli.rs / desktop ──► mount.rs (worker loop, control endpoint)
                       mount/fuser.rs (Linux) or mount/pathfs.rs (FUSE 3 library)
                         │            │
                         ▼            ▼
                      vfs.rs      sentinel/ (logind or screen, usb, watchdog) ─► session.rs
                         │
                         ▼
                      store/  (records, objects, catalogue, commit primitives)
                         │
                         ▼
                      crypto/ (Fury files, STREAM, hybrid FrodoKEM + ML-KEM)
                         │
                      platform/ (all unsafe: fs, locks, memory, terminal,
                                 clocks, IPC, the FUSE 3 library, desktop session)
```

- `session.rs` decides: every filesystem request is admitted by it, and
  monitors only report events (`revoke`, `touch`). See `SENTINEL.md`.
- `vfs.rs` is platform-independent; a native adapter maps its errors. See
  `VFS.md` and `TRANSACTIONS.md`.
- `store/` is the frozen on-disk format shared with the Go version. See
  `STORAGE_FORMAT.md` and `COMPATIBILITY.md`.
- `platform/` holds every `unsafe` block, each with a SAFETY comment.

## Mount start-up

1. `vault mount` checks the mount point, unlocks the identity, creates a
   control socket directory (0700, per user) and starts `__mount` with
   the options (`sentinel::Options::encode`, nothing secret) in argv.
2. The worker takes the vault lock (exclusive when writable, shared when
   read-only, read-only and never created when forensic), hardens itself,
   reads the key from its pipe, locks it in memory, builds the catalogue
   and the plaintext arena.
3. It starts the monitors the policy asks for; a required one that cannot
   start refuses the mount.
4. It binds the control socket (0600), mounts FUSE, starts the watchdog
   and reports `ok` to its parent, which then exits.
5. The worker loop enforces the session and answers the control protocol
   (`IPC.md`) until the session ends, then clears plaintext, detaches the
   mount and exits.
