# Secure memory

What vault does with secrets in memory, per process, and what it cannot
promise. Code: `src/secret.rs`, `src/platform/memory.rs`.

## Types

`SecretArray`, `SecretVec` and `LockedBuf` own every passphrase, seed,
private key, key-encryption key and plaintext buffer. They are not
`Clone`, `Copy`, `Debug` or serialisable, never reallocate and are zeroed
on drop (including during unwinding).

## Mount workers

| Protection | Mechanism | Verified |
|---|---|---|
| No core dumps | `RLIMIT_CORE` 0, `PR_SET_DUMPABLE` 0 before the key is read | yes |
| No reads by other processes of the user | undumpable: `/proc/PID/mem` and ptrace are refused | yes (manual check on Linux 7.0) |
| Key not swapped | the identity's seed, the FrodoKEM secret matrix, the ML-KEM key and the re-authentication key are `mlock`ed; failure refuses the mount | yes (`VmLck`) |
| Plaintext buffers | one `SecureArena`: an `mmap` with a `PROT_NONE` guard page around each slot, `MADV_DONTDUMP`, `MADV_WIPEONFORK`, `mlock` when the limit allows | guard faults: `guard_pages_fault` test |
| Bounded plaintext | slots fixed at start: cache + changed + 1 working slot, each 4 MiB | `arena_slots_are_bounded_zeroed_and_guarded` |
| Zeroing | a slot is zeroed whenever it is released, and the arena when dropped | unit tests |

If the locked-memory limit is too small for the buffers, the mount
continues with them unlocked and reports `buffers-locked: failed` — except
under the maximum profile, which refuses. `vault doctor` shows the limit
and what each profile needs.

## What is not claimed

Copies in registers, on the stack, inside third-party crates' internal
states (see `SECURITY.md`), in the kernel (FUSE request buffers, pipe
buffers, the terminal), and in the applications that read the mount.
Locked memory stays in RAM: it is not protected from cold-boot or DMA
attacks, or from hibernation (`vault doctor` warns when hibernation is
configured). None of this is erasure from physical memory.

## Other platforms

The same types run everywhere through a small per-OS layer
(`platform/memory.rs`, module `os`):

- macOS and FreeBSD: `mmap`, `mprotect` guards and `mlock` as on Linux,
  but no `MADV_DONTDUMP` or `MADV_WIPEONFORK` (reported as such);
  `RLIMIT_CORE` 0, and `PT_DENY_ATTACH` (macOS) or
  `PROC_TRACE_CTL_DISABLE` (FreeBSD) against debuggers. Unverified.
- Windows: `VirtualAlloc`, `VirtualProtect(PAGE_NOACCESS)` guards and
  `VirtualLock`, raising the working-set minimum when locking needs it.
  There is no dump exclusion and no way to stop a process of the same
  user reading memory: `not-debuggable` is reported unsupported.
  Unverified.

## VAULT 3 gaps

In a VAULT 3 mount the purpose keys are locked in memory. Dirty chunk
buffers, the decrypted page cache and zstd's working memory are ordinary
heap memory: cleared on drop (zstd's excepted) but not locked, so they may
reach swap. The maximum profile's locked-buffer check covers VAULT 2's
arena only. Encrypted swap removes the risk; otherwise use VAULT 2 for the
maximum profile until this is closed.
