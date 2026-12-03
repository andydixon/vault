# Platform support for mounts

`vault mount` needs an operating-system filesystem driver. What exists today
and what has actually been run:

| Platform | Backend | Needs at run time | Tested |
|---|---|---|---|
| Linux | kernel FUSE through `fuser` 0.19 (pure Rust), the default | `fusermount3` | yes: `tests/mount.rs` on Linux 7.0 x86-64 |
| Linux | libfuse 3 high-level API (`VAULT_MOUNT_BACKEND=libfuse3`) | `libfuse3.so.4` or `.so.3` | yes: the same `tests/mount.rs` with libfuse 3.18 |
| FreeBSD | libfuse 3 on `fusefs` | `fusefs-libs3`, `kldload fusefs`, `vfs.usermount=1` | no: type-checked only |
| macOS | macFUSE 5 (libfuse 3) or FUSE-T | macFUSE or FUSE-T installed | FUSE-T 1.2.9 on Apple silicon macOS 27.2.1: Desktop mount and file persistence confirmed; see below for a Lock timeout. macFUSE is unverified. |
| Windows | WinFsp's FUSE 3 layer | WinFsp installed | no: type-checked only |

All library backends load the FUSE library when a mount starts
(`platform/fuse3.rs`), so building needs no FUSE headers or SDK and every
other command runs without FUSE installed. `VAULT_LIBFUSE` names a library
file to load instead of the usual ones. The static musl Linux binaries
cannot load libraries; they use the `fuser` backend, which needs none.

Builds without the `mount` feature (`--no-default-features`) say `mount`,
`mounts`, `extend` and `unmount` are unsupported. Every other command is
unaffected.

"Type-checked only" means the code compiles and passes clippy for that
target (`cargo clippy --target …` with stand-in C tools; see TESTING.md),
and the C structure layouts follow the library headers, but it has never
run there. Treat it as unverified until it has.

## Mounting a vault in Vault Desktop on macOS

1. Install FUSE-T with `brew install --cask fuse-t` or open the signed
   macOS installer from the official releases. Approve the installation
   in macOS with an administrator account.
   [Homebrew cask](https://formulae.brew.sh/cask/fuse-t) ·
   [FUSE-T releases](https://github.com/macos-fuse-t/fuse-t/releases)
2. Open Vault Desktop. Select **Diagnostics** and confirm that the
   **filesystem** check reports a FUSE library was found or loaded. Use
   **Check again** if the app was open during installation. The
   command-line equivalent is `vault doctor`. This check loads the library;
   the following steps test the mount itself.
3. Open **Vaults → Create vault**. Choose a location for the encrypted
   vault folder and a separate location for its key file. Enter and
   confirm a passphrase, then select **Create vault**. The overview
   should show **VAULT 3** after creation.
4. Open **Mount vault → Edit locations**. Keep the encrypted folder and
   key file you just created. Under **Mount at**, choose an empty folder
   you own, or a new folder whose parent exists. For a new folder, Vault
   creates it after authenticating. Keep the mount folder separate from
   the encrypted folder and the key file.
5. Enter the vault passphrase and select **Unlock and mount**. Open
   **Sessions → Open folder** to view the mounted filesystem. To check
   persistence, save and close a small test file there, select **Lock**
   in **Sessions**, wait for macOS to detach the volume, then mount
   again and reopen the file.

If **filesystem** reports that no FUSE library was found, check the
FUSE-T installation first. A missing **Vault folder** or **Key file**
points to the corresponding location under **Edit locations**. A
**Mount at** error refers to the folder where the unlocked filesystem
will appear.

The FUSE-T 1.2.9 test created a fresh Vault 3 vault in Vault Desktop,
mounted it using the default local NFS backend, and read back a test file
after remounting. The ordinary **Lock** request timed out during that
test, and macOS retained the mount point briefly after the session
disappeared. If this happens, use `mount` to check whether the old volume
is still attached and wait for it to disappear before retrying the same
**Mount at** path. The test covered file persistence across the remount.

## Backend capabilities

| Capability | Linux (`fuser`) | libfuse 3 (Linux, FreeBSD), macFUSE/FUSE-T | WinFsp |
|---|---|---|---|
| Read-only mount | yes (`--read-only`) | yes (`ro`) | refused by the filesystem (no `ro` option) |
| Read/write mount | copy-on-write per file, saved on close, `fsync` or unmount; crash leaves the old or new version | the same | the same |
| Create, truncate, rename (replacing), unlink, mkdir, rmdir, chmod, utimes | yes | yes | yes |
| Rename exchanging two names | no (`EINVAL`) | no (`EINVAL`; macOS `RENAME_SWAP` too) | no |
| Symbolic links, hard links, device files, chown | no (`EPERM`) | no (`ENOSYS`, `EPERM`) | no |
| Empty folders | for the session only (the format stores files, not folders) | the same | the same |
| Unlink or replace while open | yes | yes (`hard_remove`: no `.fuse_hidden` files) | yes |
| Kernel page cache | off (`FOPEN_DIRECT_IO`) | off (`direct_io`) | `direct_io` requested; unverified |
| Forced revocation | requests refused, mount lazily detached, helper exits | the same (`fusermount3 -u -z`, `umount -f`, `diskutil unmount force`) | requests refused, WinFsp loop stopped, helper exits |
| Unmount while busy | refused normally; `--emergency` detaches | the same (macOS and FreeBSD: unverified) | never refused: open files fail |
| Mount point | an empty directory of yours | the same | a free drive letter (`V:`) or a folder that does not exist yet |
| Access | owner only, `nosuid`, `nodev`, `noexec` | requests the same; macOS adds `noappledouble`, `noapplexattr`. The FUSE-T NFS mount reported `nosuid` and `nodev`; `noexec` remains unverified. | `uid=-1,gid=-1,umask=077` |
| Control channel | Unix socket, 0600, peer UID checked | the same (`getpeereid` on macOS and FreeBSD) | named pipe, DACL for this user's SID only, remote clients rejected |

## Sentinel and memory by platform

| Protection | Linux | macOS | Windows | FreeBSD |
|---|---|---|---|---|
| Countdown, idle, resume detection | tested (`CLOCK_BOOTTIME` vs `CLOCK_MONOTONIC`) | unverified (`CLOCK_MONOTONIC_RAW` vs `CLOCK_UPTIME_RAW`) | unverified (interrupt time vs unbiased interrupt time) | unverified: whether its clocks count suspended time is undocumented, so a sleep may go unnoticed (the countdown still holds) |
| Lock before suspend | logind delay inhibitor, tested with a fake logind | `IORegisterForSystemPower`, unverified | suspend/resume notification callback, unverified | no (caught on resume where the clocks allow) |
| Screen lock, switch | logind, tested (fake and `loginctl lock-session`) | polled from the window server session, unverified | polled from the terminal-services session state, unverified | no |
| Logout | logind | the worker ends with the session | the worker ends with the session | – |
| System idle | logind `IdleHint` | last input time, unverified | `GetLastInputInfo`, unverified | no |
| USB presence tether | netlink + sysfs, tested by deauthorisation | IOKit, polled, unverified | SetupAPI, polled, unverified | no (`--require-device` refused) |
| Security-key tether (FIDO2 signatures) | hidraw, unit-tested against a software authenticator; no physical key tried | no | no | no |
| Watchdog | tested (pidfd) | unverified (kill while still the parent) | unverified (process handle) | unverified |
| Locked key and buffer memory, guard pages | tested (`mlock`, `mprotect`) | unverified (`mlock`) | unverified (`VirtualLock`, `VirtualProtect`) | unverified |
| Not debuggable, no core dumps | tested (`PR_SET_DUMPABLE`, `RLIMIT_CORE`) | unverified (`PT_DENY_ATTACH`, `RLIMIT_CORE`) | no: a process of the same user can read memory; only the crash dialogue is off | unverified (`PROC_TRACE_CTL`) |

A protection that is not available is reported as `unsupported` by
`vault doctor` and `vault status --security`; a profile that requires one
refuses to mount. The maximum profile requires a device, so it mounts
only where tethering exists (tested on Linux only).

## Vault Desktop by platform

| Feature | Linux | macOS | Windows |
|---|---|---|---|
| Window, mounting, status | tested under Xvfb | Vault 3 creation, FUSE-T mount and remount tested; ordinary Lock timed out | unverified |
| Tray icon and menu | StatusNotifierItem and `com.canonical.dbusmenu`, tested against a stand-in watcher | `NSStatusItem`, unverified | `Shell_NotifyIconW`, unverified |
| Emergency-lock shortcut | XDG GlobalShortcuts portal, tested against a stand-in portal | Carbon hot key Ctrl+Option+Shift+L, unverified | `RegisterHotKey` Ctrl+Alt+Shift+L, unverified |
| Notifications | `org.freedesktop.Notifications` | `osascript`, unverified | tray balloon, unverified |
| Device tethering page | yes (USB and security keys) | USB, unverified | USB, unverified |
