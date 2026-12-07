#!/usr/bin/env bash
# Build vault (command line) and Vault Desktop for each platform into dist/<platform>/.
#
#   scripts/build-all.sh [--platforms p1,p2,...] [--debug] [--keep-going]
#   powershell -ExecutionPolicy Bypass -File scripts\build-all.ps1 [same options]   (Windows)
#
# Platforms: linux-x86_64 linux-aarch64 windows-x86_64 windows-aarch64 macos-aarch64 macos-x86_64
# (default: all; those this host cannot build are SKIPPED with the reason).
#
#   linux-*        on Linux: the host's architecture with cargo; the other with zig and
#                  cargo-zigbuild (glibc $GLIBC)
#   windows-*      on Windows (Git for Windows' bash, via build-all.ps1) with rustup's MSVC
#                  toolchain and Visual Studio's C++ build tools (rc.exe embeds the icon); or
#                  windows-x86_64 on Linux with MinGW-w64 (x86_64-w64-mingw32-gcc and -windres)
#   macos-*        on a Mac with the Xcode command line tools (Apple's SDK cannot be used
#                  elsewhere)
#
# Output, per platform, in dist/<platform>/:
#   Linux:    vault, vault-desktop, vault.desktop, vault.png, man/, LICENSE, SHA256SUMS
#   Windows:  vault.exe, vault-desktop.exe (icon embedded by desktop/build.rs), LICENSE, SHA256SUMS
#   macOS:    Vault.app (Vault Desktop, with vault.icns; ad-hoc signed, or with SIGN_IDENTITY a
#             Developer ID and the hardened runtime), vault, man/, LICENSE, SHA256SUMS
#
# Mounting needs a FUSE library at run time: libfuse 3 or nothing extra on Linux, macFUSE or
# FUSE-T on macOS, WinFsp on Windows; it is tested on Linux only (docs/PLATFORM_SUPPORT.md). The static release binaries vault-OS-ARCH come from
# ./build.sh, unchanged. Same interface as every Uncomplex repo's scripts/build-all.sh.
# Bash 3.2 compatible (macOS): no associative arrays, no ${x,,}, no readarray.
set -u

ALL="linux-x86_64 linux-aarch64 windows-x86_64 windows-aarch64 macos-aarch64 macos-x86_64"
GLIBC=2.31
BUNDLE_ID=cx.dixon.vault

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)

have() { command -v "$1" >/dev/null 2>&1; }
host_os=$(uname -s)
case "$host_os" in MINGW* | MSYS* | CYGWIN*) host_os=Windows ;; esac
host_arch=$(uname -m)
case "$host_arch" in arm64) host_arch=aarch64 ;; amd64 | x64) host_arch=x86_64 ;; esac

triple() {
    case "$1" in
        linux-x86_64) echo x86_64-unknown-linux-gnu ;;
        linux-aarch64) echo aarch64-unknown-linux-gnu ;;
        windows-x86_64) if [ "$host_os" = Windows ]; then echo x86_64-pc-windows-msvc; else echo x86_64-pc-windows-gnu; fi ;;
        windows-aarch64) echo aarch64-pc-windows-msvc ;;
        macos-aarch64) echo aarch64-apple-darwin ;;
        macos-x86_64) echo x86_64-apple-darwin ;;
    esac
}

# Prints why platform $1 cannot be built on this host; prints nothing if it can.
missing() {
    case "$1" in
        linux-*)
            [ "$host_os" = Linux ] || { echo "build the Linux targets on a Linux host"; return; }
            if [ "$1" != "linux-$host_arch" ]; then
                have zig || echo "needs zig on PATH to cross-build (https://ziglang.org/download/)"
                have cargo-zigbuild || echo "needs cargo-zigbuild to cross-build (cargo install --locked cargo-zigbuild)"
            fi ;;
        windows-x86_64)
            if [ "$host_os" = Linux ]; then
                have x86_64-w64-mingw32-gcc && have x86_64-w64-mingw32-windres ||
                    echo "needs MinGW-w64 (apt install gcc-mingw-w64-x86-64 binutils-mingw-w64-x86-64)"
            elif [ "$host_os" != Windows ]; then
                echo "build on Windows or Linux"
            fi ;;
        windows-aarch64) [ "$host_os" = Windows ] || echo "build on Windows (MSVC)" ;;
        macos-*)
            if [ "$host_os" != Darwin ]; then
                echo "needs a Mac: Apple's SDK may not be used on $host_os"
            else
                have xcrun || echo "needs the Xcode command line tools (xcode-select --install)"
            fi ;;
    esac
}

sha256() { if have sha256sum; then sha256sum "$@"; else shasum -a 256 "$@"; fi; }

# Prints the rustc flag that replaces the build path $1 with $2 in the binaries, as build.sh
# does, so they neither depend on nor reveal where they were built. rustc needs the path in
# the host's own form (cygpath on Windows). RUSTFLAGS is split at white space, so a path
# containing any is left as it is, with a warning.
remap() {
    from=$1
    if [ "$host_os" = Windows ] && have cygpath; then from=$(cygpath -w "$from"); fi
    case "$from" in
        *[[:space:]]*) echo "warning: build path not remapped (it contains white space): $from" >&2 ;;
        *) printf ' --remap-path-prefix=%s=%s' "$from" "$2" ;;
    esac
}

# Writes the macOS application bundle for the desktop binary $1 into $2/Vault.app.
bundle_app() {
    app="$2/Vault.app"
    rm -rf "$app" && mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources" || return 1
    cp "$1" "$app/Contents/MacOS/vault-desktop" && chmod 755 "$app/Contents/MacOS/vault-desktop" || return 1
    cp "$root/assets/icons/vault.icns" "$app/Contents/Resources/vault.icns" || return 1
    cat >"$app/Contents/Info.plist" <<EOF || return 1
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key><string>en-GB</string>
    <key>CFBundleDisplayName</key><string>Vault</string>
    <key>CFBundleExecutable</key><string>vault-desktop</string>
    <key>CFBundleIconFile</key><string>vault</string>
    <key>CFBundleIdentifier</key><string>$BUNDLE_ID</string>
    <key>CFBundleInfoDictionaryVersion</key><string>6.0</string>
    <key>CFBundleName</key><string>Vault</string>
    <key>CFBundlePackageType</key><string>APPL</string>
    <key>CFBundleShortVersionString</key><string>$version</string>
    <key>CFBundleVersion</key><string>$version</string>
    <key>LSApplicationCategoryType</key><string>public.app-category.utilities</string>
    <key>LSMinimumSystemVersion</key><string>11.0</string>
    <key>NSHighResolutionCapable</key><true/>
    <key>NSHumanReadableCopyright</key><string>GPL-3.0-or-later</string>
</dict>
</plist>
EOF
    printf 'APPL????' >"$app/Contents/PkgInfo"
}

# Signs the macOS binary or bundle $1 when codesign exists: ad-hoc so Apple silicon runs it, or
# with SIGN_IDENTITY a Developer ID, the hardened runtime and packaging/macos/vault.entitlements
# (which grants nothing: no exceptions to the hardened runtime are needed).
sign_mac() {
    have codesign || return 0
    if [ -n "${SIGN_IDENTITY:-}" ]; then
        codesign --force --options runtime --timestamp \
            --entitlements "$root/packaging/macos/vault.entitlements" -s "$SIGN_IDENTITY" "$1"
    else
        codesign --force -s - "$1"
    fi
}

# Copies the man pages into $1/man.
man_pages() { mkdir -p "$1/man" && cp "$root"/docs/*.1 "$1/man/"; }

build() {
    p=$1 t=$(triple "$1")
    rel=--release dir=release
    [ "$profile" = debug ] && rel= dir=debug
    rustup target add "$t" >/dev/null 2>&1 || true
    case "$p" in
        linux-*)
            if [ "$p" = "linux-$host_arch" ]; then
                cargo build --locked $rel --workspace --target "$t"
            else
                cargo zigbuild --locked $rel --workspace --target "$t.$GLIBC"
            fi ;;
        macos-*) MACOSX_DEPLOYMENT_TARGET=11.0 cargo build --locked $rel --workspace --target "$t" ;;
        *) cargo build --locked $rel --workspace --target "$t" ;;
    esac || return 1
    bin="${CARGO_TARGET_DIR:-$root/target}/$t/$dir"
    out="$root/dist/$p"
    rm -rf "$out" && mkdir -p "$out" || return 1
    cp "$root/LICENSE" "$out/" || return 1
    case "$p" in
        linux-*)
            cp "$bin/vault" "$bin/vault-desktop" "$out/" || return 1
            cp "$root/assets/icons/vault_256.png" "$out/vault.png" || return 1
            cp "$root/packaging/vault.desktop" "$out/" || return 1
            man_pages "$out" || return 1
            files="vault vault-desktop" ;;
        windows-*)
            cp "$bin/vault.exe" "$bin/vault-desktop.exe" "$out/" || return 1
            files="vault.exe vault-desktop.exe" ;;
        macos-*)
            cp "$bin/vault" "$out/" || return 1
            bundle_app "$bin/vault-desktop" "$out" || return 1
            man_pages "$out" || return 1
            sign_mac "$out/vault" && sign_mac "$out/Vault.app" || return 1
            files="vault Vault.app/Contents/MacOS/vault-desktop" ;;
    esac
    (cd "$out" && sha256 $files >SHA256SUMS) || return 1
}

main() {
    platforms=$ALL profile=release keep_going=0
    while [ $# -gt 0 ]; do
        case "$1" in
            --platforms) platforms=$(echo "${2:-}" | tr ',' ' '); shift ;;
            --platforms=*) platforms=$(echo "${1#*=}" | tr ',' ' ') ;;
            --debug) profile=debug ;;
            --keep-going) keep_going=1 ;;
            -h | --help) sed -n '2,/^set -u/p' "$0" | sed -e '/^set -u/d' -e 's/^# \{0,1\}//'; exit 0 ;;
            *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
        esac
        shift
    done
    for p in $platforms; do
        case " $ALL " in *" $p "*) ;; *) echo "unknown platform: $p (one of: $ALL)" >&2; exit 2 ;; esac
    done
    cd "$root" || exit 1
    RUSTFLAGS="${RUSTFLAGS:-}$(remap "$root" vault)$(remap "${CARGO_HOME:-$HOME/.cargo}" cargo)"
    export RUSTFLAGS
    summary="" failed=0
    for p in $ALL; do
        case " $platforms " in *" $p "*) ;; *) continue ;; esac
        why=$(missing "$p" | paste -s -d ";" - | sed "s/;/; /g")
        if [ -n "$why" ]; then
            summary="$summary$p|SKIPPED|$why
"
            echo "=== $p: SKIPPED: $why"
            continue
        fi
        echo "=== $p: building ($(triple "$p"), $profile)"
        if build "$p"; then
            summary="$summary$p|OK|dist/$p/
"
        else
            summary="$summary$p|FAILED|see the log above
"
            failed=1
            [ $keep_going = 1 ] || { echo "=== $p failed; stopping (pass --keep-going to continue)"; break; }
        fi
    done
    echo
    printf '%-16s %-8s %s\n' PLATFORM RESULT 'OUTPUT / REASON'
    printf '%s' "$summary" | while IFS='|' read -r p r o; do printf '%-16s %-8s %s\n' "$p" "$r" "$o"; done
    exit $failed
}

# Sourcing the script (for tests) defines the functions without building.
if [ "${BASH_SOURCE[0]}" = "$0" ]; then main "$@"; fi
