# Vault Sentinel

The policy engine that decides when a mount's access ends. Code:
`src/session.rs` (the decision), `src/sentinel/` (the monitors),
`src/mount.rs` (the worker loop that enforces it).

## The session

A session starts when the worker receives the key and has these limits
(see `SESSION_POLICIES.md` for how to set them):

- **countdown** (`--for`, or none with `--no-expiry`), extendable;
- **maximum life** (`--max-life`), never extendable;
- **idle timeout** (`--idle-timeout`) from the chosen idle source;
- **events**: sleep, screen lock, session switch, logout, device removal,
  monitor or watchdog failure, `lock`, `emergency`.

Every filesystem request calls `Session::admit`, which checks the clocks
first, so access ends at the deadline even if the worker loop is late.
Revocation happens once; the first reason is kept and logged.

Time is `CLOCK_BOOTTIME` (counts suspended time) compared with
`CLOCK_MONOTONIC` (does not): a gap between them means the machine slept,
which revokes when lock-on-sleep is on, even if no suspend signal arrived.
macOS uses `CLOCK_MONOTONIC_RAW` and `CLOCK_UPTIME_RAW`, Windows the
interrupt time and the unbiased interrupt time (both unverified); on
FreeBSD neither is known to count suspended time, so the protection is
reported `unsupported` there (`platform/clock.rs`).

## Monitors

| Monitor | Source | Event | Status when unavailable |
|---|---|---|---|
| Sleep (before) | logind `PrepareForSleep`, with a *delay* inhibitor so the lock happens first | `system going to sleep` | `unsupported`; resume detection still applies |
| Sleep (after) | the two clocks | `system slept` | always on (Linux; macOS and Windows unverified; `unsupported` on FreeBSD) |
| Screen lock | logind session `Lock` signal and `LockedHint` | `screen locked` | refused if required, else `unsupported` |
| Session switch | logind `Active` false | `login session switched` | as screen lock |
| Logout | logind `SessionRemoved`, `State` closing | `logged out` | `unsupported` |
| System idle | logind `IdleHint`, every 2 s | idle timeout | refused (it was asked for) |
| Device | kernel uevents plus a sysfs re-check every second (macOS, Windows: the device list twice a second); a FIDO2 key: a signed fresh challenge every `--verify-every` | `required device removed` | refused (it was asked for) |
| Watchdog | separate process, ping every 5 s | `watchdog failed` | refused |

On macOS and Windows (`sentinel/screen.rs`, unverified) the screen lock,
session switching and input idle time are polled every second from the
window server or the terminal-services session state; there is no notice
before suspend (caught on resume), logout ends the worker with the session,
and device tethering is not available.

A monitor whose source disappears later (the bus closes, the netlink
socket fails) revokes with `a required monitor failed`.

## Graceful and emergency locks

- **Lock** (`vault unmount DIR`, countdown, Desktop): refuses while files
  are open; otherwise unmounts, lets the filesystem save what is pending
  (at most 20 seconds, or the session's remaining time if less), then
  revokes. Past that bound it becomes an emergency lock.
- **Emergency** (`--emergency`, `lock --all --emergency`, every event
  above): revokes first, so no further request is served, drops decrypted
  data without waiting for requests in progress, detaches the mount and
  exits. Unsaved changes are lost; saved versions are intact
  (`CRASH_RECOVERY.md`).

## The watchdog

Each worker starts `vault __watchdog`, a fresh process that never receives
the key. It watches a pipe from the worker and pings its control socket
every 5 seconds. If the worker dies, it detaches the dead mount and
removes the socket. After 4 missed pings it kills the worker through a
pidfd (never a reused PID) and does the same. The worker in turn revokes
if the watchdog exits. Tested by stopping a worker with `SIGSTOP`
(`tests/mount.rs`, `watchdog_ends_a_stalled_worker`).

Nothing in user space enforces anything while the machine is suspended or
frozen; the clocks catch up on resume.

## What is reported

`vault status --security` lists each protection of each mount as
`active`, `off` (disabled by the user), `unsupported`, `failed` or
`unverified`, and `vault doctor` reports the system's capabilities. There
is no overall score.
