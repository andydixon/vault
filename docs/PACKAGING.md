# Packaging and installers

`./build.sh --installers` (or `--all`) builds what the host can, into
`dist/installers/`, and reports the rest as `SKIPPED` with the reason.
Every installer keeps to these rules:

- no privileged service, daemon, driver or scheduled task is installed;
- nothing listens on a network port (the unlock agent and the mount helper
  use Unix sockets in a 0700 per-user directory, as before);
- nothing unlocks automatically: no key, passphrase or keychain entry is
  installed or stored, and nothing is started at log-in;
- no operating-system security setting is changed (no Gatekeeper or
  SmartScreen bypass, no FUSE `user_allow_other`, no setuid bits);
- the routine application runs as the user, never elevated.

What has and has not been run is listed at the end.

## Linux: dixon-vault and dixon-vault-desktop

`packaging/package.sh` builds the `.deb`, `.rpm` and Arch `.pkg.tar.zst`
packages with nfpm (run with `go run`, pinned); `packaging/repo.sh [TAG]`
signs and publishes them to repo.dixon.cx, using the same build step.
`build.sh --installers` runs `package.sh` once per Linux architecture in
`TARGETS` (amd64, arm64, armv7 as `arm`, 386, riscv64; the desktop package
for amd64 and arm64) and collects the packages in `dist/installers/`.
Both remap the source tree's and cargo home's paths in the binaries, as
`build.sh` does.

`repo.sh` builds the commit the tag names (it prints it) from a clean
export; it does not check who made the tag, and release tags are not
signed. nfpm reads the RPM signing key from a file, so the private key is
exported, readable by the user only, for the build and removed when the
build ends. The Fedora and Arch container images that index the dnf and
pacman repositories are pinned by digest in the script; the packages
installed into the Fedora image (`createrepo_c`) are whatever Fedora
serves that day.

| Package | Contents | Depends | Recommends |
|---|---|---|---|
| `dixon-vault` | `/usr/bin/vault` (static musl), man pages, README, LICENSE, SECURITY.md, THIRD_PARTY_NOTICES | nothing | `fuse3` (only `vault mount` uses it) |
| `dixon-vault-desktop` (amd64, arm64) | `/usr/bin/vault-desktop` (glibc 2.31), `/usr/share/applications/cx.dixon.vault.desktop`, hicolor icons 16 to 512 px and scalable, LICENSE, THIRD_PARTY_NOTICES | `dixon-vault` of the same version, `fuse3`, glibc, EGL or GL, xkbcommon | the X11 and Wayland client libraries |

The CLI package never depends on anything graphical. Vault Desktop loads
its graphics and windowing libraries at run time (`dlopen`), so no
packager can find them; `package.sh` declares them per format: Debian
package names, RPM sonames (`libEGL.so.1()(64bit)`, which Fedora and
openSUSE both provide) and Arch package names. Either X11 or Wayland is
enough, so those are recommendations. nfpm writes no optional
dependencies into Arch packages, so there the recommendations (including
`fuse3` for the CLI) are absent: Arch users install `fuse3` and their
display server's client libraries themselves (any desktop system has
them). The desktop entry's `StartupWMClass`
and the window's app ID are both `cx.dixon.vault`.

```sh
packaging/package.sh                          # all architectures, into dist/packages
ARCHS=amd64 DESKTOP_ARCHS=amd64 packaging/package.sh
DESKTOP_ARCHS= packaging/package.sh           # CLI packages only
```

Needs zig, cargo-zigbuild, go and python3; dpkg-deb, rpm and zstd are used
to show the result when present.

## macOS: Vault.app, .dmg and .pkg

`build.sh --desktop` makes `dist/desktop/darwin-<arch>/Vault.app`
(Info.plist from `scripts/build-all.sh`, bundle ID `cx.dixon.vault`,
minimum macOS 11). Apple silicon (`darwin/arm64`) and Intel
(`darwin/amd64`) are built separately; there is no universal binary yet.

`packaging/macos/package.sh DIST darwin-arm64` (run by
`build.sh --installers` on a Mac) writes:

- `Vault-VERSION-darwin-ARCH.dmg`: Vault.app, a link to Applications, the
  `vault` command line binary and a READ ME;
- `Vault-VERSION-darwin-ARCH.pkg`: Vault.app into `/Applications`, `vault`
  into `/usr/local/bin`. It has no install scripts, so nothing of ours runs
  as root; macOS's installer asks for an administrator only to copy files.

Signing and notarisation are driven by the environment:

| Variable | Effect |
|---|---|
| none | ad-hoc signatures (`codesign -s -`), enough for Apple silicon to run it locally; not distributable |
| `SIGN_IDENTITY` | "Developer ID Application: ..." signs `vault` and Vault.app with the hardened runtime (`--options runtime --timestamp`) and `packaging/macos/vault.entitlements`, and signs the `.dmg` |
| `INSTALLER_IDENTITY` | "Developer ID Installer: ..." signs the `.pkg` |
| `NOTARY_PROFILE` | a `xcrun notarytool store-credentials` profile: the `.dmg` and `.pkg` are submitted, waited for, stapled and validated. Needs both identities. Without it nothing is notarised, and Gatekeeper will warn |

`vault.entitlements` is an empty dictionary: the programs need no
exception to the hardened runtime (no JIT, no unsigned memory, no library
validation exception, no DYLD variables) and are not sandboxed, because
the vault and key live wherever the user keeps them. Add an entitlement
only with its reason recorded here.

`scripts/build-all.sh` signs the same way (`SIGN_IDENTITY`, now with the
entitlements file).

macFUSE is not bundled and must not be: it is a third-party kernel
extension (or FSKit module) under its own licence, and installing it needs
the user's approval in System Settings. Mounting loads macFUSE's libfuse 3
or FUSE-T at run time (untested, `docs/PLATFORM_SUPPORT.md`): users obtain
macFUSE from https://macfuse.github.io/ or FUSE-T from https://www.fuse-t.org/,
and the READ ME in the disk image says so.

## Windows: per-user installer

`packaging/windows/vault.iss` is an Inno Setup 6 script. `build.sh
--installers` compiles it with `iscc` when it is on `PATH` (Inno Setup on
Windows, from Git for Windows' bash) for each built `windows/amd64` and
`windows/arm64` pair of `dist/cli` and `dist/desktop`, writing
`Vault-VERSION-windows-ARCH-setup.exe`. Building by hand:

```bat
iscc /DAppVersion=0.6.1 /DArch=amd64 /DSrcCli=dist\cli\windows-amd64 ^
     /DSrcDesktop=dist\desktop\windows-amd64 /Odist\installers packaging\windows\vault.iss
```

- `PrivilegesRequired=lowest`: it installs for the current user into
  `%LOCALAPPDATA%\Programs\Vault`, with a Start menu entry, and never asks
  for elevation. Both programs' manifests say `asInvoker`
  (`desktop/build.rs` for Vault Desktop).
- WinFsp is detected, never installed: the installer reads
  `HKLM\SOFTWARE\WOW6432Node\WinFsp` `InstallDir` (the 32-bit view where
  WinFsp records it), checks that `bin\winfsp-x64.dll` (or `winfsp-a64.dll`
  on Arm) exists and reads its version (2.0 or later expected). A page then
  says whether WinFsp is present and compatible and, if not, where to get
  it: https://winfsp.dev/rel/. Mounting loads WinFsp at run time
  (untested); the page also says that every other command, and Vault
  Desktop's other pages, work without it.
- It does not change `PATH` (it says where `vault.exe` is); it installs
  `LICENSE.txt` and the third-party notices beside the programs.
- The executables are not Authenticode-signed by this script; sign them
  (and the setup) with `signtool` in a release pipeline that holds the
  certificate.

## FreeBSD

The command line only: `dist/cli/freebsd-amd64/vault` and
`dist/vault-freebsd-amd64` (and 386). No package or installer is built.

## Verification status

| Item | Status |
|---|---|
| `build.sh` CLI, desktop, sentinel, manifests, SBOMs, checksums, `--test` | run on Linux x86-64: CLI and Sentinel for linux/amd64, Vault Desktop for linux/amd64 and linux/arm64 (the arm64 binary not run); other targets reported as skipped for lack of tools or Rust targets |
| `packaging/package.sh` with `dixon-vault-desktop` | run on Linux x86-64 for amd64 only (zig 0.16.0, cargo-zigbuild 0.23.4, nfpm 2.41.1): `.deb` and Arch packages inspected (contents, dependencies; the desktop binary needs glibc 2.30 at most); the `.rpm`s were built but not inspected (no `rpm` here); no package has been installed on a distribution, and the desktop entry has not been checked with `desktop-file-validate` |
| `packaging/macos/package.sh`, the `.dmg` and `.pkg`, signing, notarisation | **unverified**: written on Linux, checked only with `bash -n`; never run on a Mac |
| `packaging/macos/vault.entitlements` | parsed with Python's `plistlib`; not used by `codesign` yet |
| `packaging/windows/vault.iss` | **unverified**: never compiled with `iscc` nor run on Windows |
| Vault.app on a Mac, Vault Desktop on Windows | build rules from `scripts/build-all.sh`; not run from this script |
