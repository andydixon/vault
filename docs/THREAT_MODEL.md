# Threat model

What vault defends against, and what it does not. Claims here are limited
to what is implemented and tested; see `PLATFORM_SUPPORT.md` for where.

## Assets

The contents, names, sizes and times of stored files; the passphrase and
the key file's secrets; the fact that a second (decoy) identity exists.

## Adversaries and outcomes

| Adversary | Protected? | How, or why not |
|---|---|---|
| The storage host (cloud sync, backup, NAS) | yes, for contents, names, per-file sizes and times | fixed-size records, padded objects, epoch timestamps, filler; the number and total size of ciphertexts and when they change stay visible |
| Someone who takes the powered-off device or the vault copy | yes | everything sealed to a hybrid FrodoKEM-640 + ML-KEM-768 key under an Argon2id-wrapped key file |
| A future quantum adversary recording ciphertexts now | yes, as far as either KEM holds | both KEMs must be broken |
| Someone who demands the passphrase | partly | the decoy passphrase opens a second identity that cannot be told apart from filler; this is deniability of content, not of using vault |
| Someone with the unlocked, unattended computer | partly | mounts lock on countdown, idle, sleep, screen lock, session switch, logout, device removal and emergency; within the remaining time they can read everything mounted |
| Other local users | yes | mounts are owner-only (no `allow_other`), sockets 0600 in a 0700 directory, peer credentials checked on every control request |
| Malware running as you | **no** | it can read mounted files, watch the passphrase being typed or replace the binary; undumpable workers stop casual memory reads (`/proc/PID/mem`, ptrace) only |
| Root, the kernel, the hypervisor | **no** | |
| Cold boot / DMA on a running machine | **no** | locked memory is kept out of swap, not out of RAM |
| Forensic examination of a host after use | partly | see `PRIVACY_AND_HOST_ARTEFACTS.md`: vault itself writes no plaintext to disk, but applications and the desktop can |

## Assumptions

- The operating system, the `vault` binary and its update channel are
  trustworthy.
- The passphrase has real entropy; Argon2id slows guessing only.
- The clock: countdowns use `CLOCK_BOOTTIME`, so time asleep counts, and
  sleep is detected on resume even if no suspend signal was seen.

## Fail-closed rules

- A required protection that cannot start refuses the mount; a monitor
  that fails later ends the session (`SENTINEL.md`).
- A request after revocation is refused, even mid-operation; data not yet
  saved by then is lost rather than written after the deadline.
- Where the clocks are not known to count suspended time (FreeBSD), a
  sleep is not detected on resume: `sleep-on-resume` is reported
  `unsupported` and only the countdown and other monitors apply.
- Mounting outside Linux is implemented but untested (`PLATFORM_SUPPORT.md`);
  every protection there reports what it could establish, never more.
