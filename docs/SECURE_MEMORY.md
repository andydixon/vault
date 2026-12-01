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

The arena's non-Unix fallback is plain heap memory with the same API and
all protections reported as unavailable; no other platform mounts yet.
