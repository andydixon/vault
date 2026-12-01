# Testing

```sh
cargo test --locked --workspace          # everything below that can run here
cargo test --locked --test mount         # real FUSE mounts
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo fmt --check
(cd fuzz && cargo +nightly fuzz run header)
```

Tests that need something missing print `SKIPPED: why` and pass; run with
`-- --nocapture` to see them. A dependency that is installed but broken
(for example the fake logind failing to start) fails the test instead.

## Suites

| Suite | Needs | Covers |
|---|---|---|
| unit tests (`cargo test --lib`) | – | crypto against vectors, store, VFS logic, session engine (with a fake clock), options and IPC parsing, USB enumeration over a fake sysfs, secure arena (bounds, zeroing, guard-page fault in a child process), verify |
| `tests/cli.rs` | – | every command end to end, decoy identity, verify exit codes |
| `tests/interop_crypto.rs` | `go` on `PATH` | the Go oracle reads what Rust writes and the reverse |
| `tests/mount.rs` | `/dev/fuse`, `fusermount3` | real mounts: reading, writing, commit, emergency lock, countdown, forensic (vault directory byte-identical), maximum profile refusal, watchdog against a `SIGSTOP`ped worker, crash injection (SIGKILL at seven points during a save) |
| `tests/mount.rs` logind tests | also `dbus-daemon`, `python3-dbus`, `python3-gi` | a private bus with `tests/fake_logind.py` sending real D-Bus signals: sleep (with inhibitor held and released), Lock, LockedHint, session switch, logout; required screen lock refused without logind |
| `fuzz/` | nightly, cargo-fuzz | headers, STREAM, records, key files, names, HTML, tar |

## Checked by hand (not automated)

| Check | How | Result |
|---|---|---|
| Real logind screen lock | `loginctl lock-session` on the mounting session | locked within 0.5 s, logged `screen locked` |
| USB tether | `vault mount --require-device`, then `echo 0 \| sudo tee /sys/bus/usb/devices/1-1/authorized` | locked in 33 ms; a simulated removal, not a physical unplug |
| Key memory locked | `VmLck` in `/proc/PID/status` of the worker | 28 kB locked |
| Worker memory unreadable | `cat /proc/PID/mem` as the same user | refused |
| Full disk | vault on a 48 MiB tmpfs, 64 MiB written through the mount | `ENOSPC`, old version intact, draft objects removed at unmount |
| Vault Desktop window | Xvfb, screenshots of the unlock form and a hardened mount's dashboard | renders; real protection statuses shown |

## Not tested here

- A real suspend and resume (the VM cannot sleep); covered by the fake
  logind and by the clock tests.
- Desktop screen lockers setting `LockedHint` (GNOME, KDE): the fake
  logind sends the same signal.
- A physical USB unplug and security keys.
- Power loss during a commit.
- The tray icon and notifications in a real desktop (the tray is tested
  against a stand-in StatusNotifierWatcher on a private bus).
- macOS, Windows and FreeBSD: nothing mounts there (`PLATFORM_SUPPORT.md`).

## Writing tests

Tests use temporary directories, the `VAULT_*` environment variables
and `XDG_STATE_HOME` pointing inside them; never the user's own vault,
key, activity log or device registry.
