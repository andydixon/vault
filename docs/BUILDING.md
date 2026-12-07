# Building vault and Vault Desktop

`build.sh` at the root builds every released component, for every target
the host can build, into `dist/`. `docs/PACKAGING.md` covers the installers
and packages; `docs/PLATFORMS.md` records how each CLI target is built and
how far it has been verified.

## Choosing what to build

```sh
./build.sh                    # the CLI for every target, as before
./build.sh --cli              # the same
./build.sh --desktop          # Vault Desktop for Linux, Windows and macOS
./build.sh --sentinel         # the session-enforcing build (see below)
./build.sh --adapters         # the filesystem adapters (the same build)
./build.sh --installers       # packages and installers
./build.sh --all              # all of the above
./build.sh --test             # cargo test, then check what is in dist/
./build.sh --cli --desktop --test
TARGETS="linux/amd64 darwin/arm64" ./build.sh --all
OUT=/tmp/release JOBS=4 ./build.sh --cli
```

`TARGETS` names Go-style `os/arch` targets as before (`linux/amd64`,
`windows/arm64`, `darwin/arm64`, `freebsd/amd64`, ...; `./build.sh --help`
prints the table). Each component builds the targets it exists for: with
`TARGETS="linux/386" ./build.sh --all` the CLI and Sentinel are built and
Vault Desktop is reported as not applicable. A target that none of the
chosen components exists for is an error.

| Component | What it is | Targets |
|---|---|---|
| `--cli` | the `vault` binary (default features: system trust store, `mount`) | all 16 in `docs/PLATFORMS.md` |
| `--desktop` | Vault Desktop (`desktop/`, egui) | linux, windows, darwin on amd64 and arm64 |
| `--sentinel`, `--adapters` | the `vault` binary with the `mount` feature named explicitly | Linux targets |
| `--lifeboat` | `vault-lifeboat`, the stand-alone VAULT 3 recovery program (`docs/LIFEBOAT.md`), in `dist/lifeboat/` | every CLI target |
| `--installers` | `.deb`, `.rpm`, Arch packages; `.dmg` and `.pkg`; Windows setup | see `docs/PACKAGING.md` |

Sentinel is not a separate program. The session engine (`src/session.rs`)
and the mount helper (`src/mount.rs`, the hidden `__mount` subcommand) are
compiled into `vault` with the `mount` feature, and Vault Desktop runs the
same helper by re-executing itself. "Filesystem adapters" are that same
feature: the Linux FUSE backend through the pure-Rust `fuser` crate is the
only one that exists (`docs/PLATFORM_SUPPORT.md`). So `--sentinel` and
`--adapters` produce the same binary as `--cli` for Linux (cargo reuses the
build when both are asked for), in `dist/sentinel/` so that a deployment
needing only the enforcing components can take that folder. Vault Desktop
needs nothing else of ours at run time; on Linux it needs `fusermount3`
(the `fuse3` package) to mount.

## Output

```
dist/
  vault-linux-amd64, vault-windows-amd64.exe, ...   flat release names, as before
  SHA256SUMS                                        over the flat names, as before
  cli/<os-arch>/        vault[.exe], LICENSE, THIRD_PARTY_NOTICES.txt
  desktop/<os-arch>/    vault-desktop[.exe] or Vault.app, LICENSE, THIRD_PARTY_NOTICES.txt
                        (Linux also cx.dixon.vault.desktop and vault.png)
  sentinel/<os-arch>/   vault, LICENSE, THIRD_PARTY_NOTICES.txt
  installers/           packages and installers
  manifests/
    <component>-<os-arch>.json      one build manifest per artefact
    sbom/<component>-<os-arch>.cdx.json   CycloneDX 1.5 SBOM per artefact
    THIRD_PARTY_NOTICES-cli.txt, THIRD_PARTY_NOTICES-desktop.txt
    version.json                    version, git commit, rustc, build date
    platform-matrix.md              what was built, skipped or failed, and why
    status-<component>.tsv          the matrix's data
  checksums/SHA256SUMS  every file under cli, desktop, sentinel, installers, manifests
```

`<os-arch>` is the `TARGETS` name with a dash (`linux-amd64`). The flat
`vault-OS-ARCH` files and `dist/SHA256SUMS` are kept because the download
site and CI use them (CI's smoke tests run `dist/vault-linux-arm64` and so
on). Asking for one component replaces only that component's output; the
checksums and matrix cover everything present.

Verify a release directory with

```sh
(cd dist && sha256sum -c SHA256SUMS && sha256sum -c checksums/SHA256SUMS)
```

A manifest records the artefact's path, component, version, git commit
(and whether the tree was dirty), Rust target, Cargo features, `rustc -V`,
how it was built, SHA-256 and size, the build date and its SBOM. For
`Vault.app` the hash covers every file's relative path and contents.
`SOURCE_DATE_EPOCH` sets every date (manifests, SBOMs, the matrix) so the
metadata is reproducible; unset, it is the time of the build.
`python3 scripts/release-meta.py verify dist` (run by `./build.sh --test`)
recomputes each artefact's SHA-256 and size and fails when they differ from
its manifest. `SHA256SUMS` and the manifests are not signed: they detect
damage, not replacement by someone who can rewrite them too.

The SBOMs and notices are generated by `scripts/release-meta.py` from
`cargo metadata --locked` (Python's standard library only; no other
tools). Each SBOM lists the crates the component links on its target
(normal dependencies, resolved for that platform, with the crates.io
SHA-256 from `Cargo.lock`, licence expression and repository). Features are
resolved for the whole workspace, so the CLI's list can include a crate
only the desktop's feature choices pull in: it errs towards listing more.
The notices list the crates for the targets built for each component.

## What "built" means

Every manifest says `"validation": "build only"`, and the matrix says
"built", because compiling and linking for a target proves nothing about
running there. Runtime verification is recorded by hand in
`docs/PLATFORMS.md` (CLI) and `docs/PLATFORM_SUPPORT.md` (mounts).
`./build.sh --test` runs the one runtime check a host can make: the smoke
test (`scripts/smoke.sh`) of the CLI binary built for the host itself.

## What the host needs

| Builds | Needs |
|---|---|
| CLI for Linux, Windows | `zig` and `cargo-zigbuild` on `PATH` |
| CLI for macOS | a Mac with Xcode, or zig (then the bundled Mozilla roots, not the keychain) |
| CLI for FreeBSD | `cross` and Docker |
| Desktop for the host's Linux architecture | cargo only (links the host's glibc) |
| Desktop for the other Linux architecture | zig and `cargo-zigbuild` (glibc 2.31) |
| Desktop for Windows | Windows with MSVC, or MinGW-w64 on Linux (x86-64 only) |
| Desktop for macOS | a Mac with the Xcode command line tools |
| Manifests, SBOMs, notices | `python3` (3.8 or later, including Apple's system Python) |
| Installers | see `docs/PACKAGING.md` |

CLI and Desktop targets built with `cargo` or `cargo-zigbuild` need their
Rust standard libraries (`rustup target add <triple>`).

A target the host cannot build is reported as `SKIPPED` with what is
missing and recorded in the matrix. `./build.sh --all` without `TARGETS`
succeeds when it produces artefacts and all attempted builds succeed.
With `TARGETS` set, skipped targets cause a non-zero exit. Logs are in
`target/build-sh-logs/`.

A desktop binary built natively on a Linux host links that host's glibc,
so it may not run on older distributions; the packages
(`packaging/package.sh`) always cross-build against glibc 2.31.

## scripts/build-all.sh

`scripts/build-all.sh` (`scripts\build-all.ps1` on Windows) is unchanged:
it builds the CLI and Vault Desktop together, glibc-linked, into
`dist/<platform>/` (`linux-x86_64`, `macos-aarch64`, ...) for developers
who want one folder per platform. `build.sh --desktop` uses its
per-platform rules (it sources the script). Release artefacts come from
`build.sh`. Like `build.sh` it remaps the source tree's and cargo home's
paths in the binaries (a path containing white space is left alone, with a
warning; on Windows this is untested).
