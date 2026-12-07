#!/usr/bin/env bash
# Build the dixon-vault (command line) and dixon-vault-desktop (Vault
# Desktop) .deb, .rpm and Arch packages locally and show what is in them. Nothing is signed or published: packaging/repo.sh does that,
# reusing this script's build step.
#
#   packaging/package.sh                  # from the working tree, into dist/packages
#   packaging/package.sh v0.6             # from a tag (a clean export of it)
#   OUT=/tmp/pkgs ARCHS="amd64 arm64" packaging/package.sh
#
# Needs: the pinned Rust toolchain with cargo-zigbuild and zig (the static
# Linux binaries are cross-built), and go, only to run the pinned nfpm
# packager. dpkg-deb, rpm and zstd are used for inspection when present.
# None of these is needed to run vault itself.
#
#   ARCHS            package architectures (default below)
#   DESKTOP_ARCHS    architectures that also get dixon-vault-desktop
#                    (default "amd64 arm64"; empty for none)
#   RPM_SIGNING_KEY  armoured private key file to sign the .rpm with
#                    (repo.sh sets it; unset here means unsigned)
set -euo pipefail

# ---- project ---------------------------------------------------------------
NAME=vault           # the command
# The package: plain "vault" is HashiCorp Vault in Arch's [extra] and in
# HashiCorp's own apt and dnf repositories, which would win upgrades. Both
# install /usr/bin/vault, so they conflict.
PACKAGE=dixon-vault
CONFLICTS=vault
SUMMARY="Post-quantum encrypted file vault with a decoy passphrase"
HOMEPAGE=https://dixon.cx/vault
LICENSE=GPL-3.0-or-later
MANPAGES=docs/*.1
DOCS="README.md LICENSE SECURITY.md"
# Vault Desktop: its own package, so the command line never pulls in GUI
# libraries. Its mount helper is the desktop binary itself; it depends on
# the CLI package so `vault unmount` and the man pages are there too.
DESKTOP_PACKAGE=dixon-vault-desktop
DESKTOP_SUMMARY="Vault Desktop: mount an encrypted vault for a limited time"
GLIBC=2.31 # the oldest glibc the desktop binary links against
# Package architecture -> Rust target for the desktop (glibc, dynamic).
desktop_triple() {
	case $1 in
	amd64) echo x86_64-unknown-linux-gnu ;;
	arm64) echo aarch64-unknown-linux-gnu ;;
	*) return 1 ;;
	esac
}
# Package architecture -> Rust target (all static musl binaries).
triple() {
	case $1 in
	amd64) echo x86_64-unknown-linux-musl ;;
	arm64) echo aarch64-unknown-linux-musl ;;
	arm) echo armv7-unknown-linux-musleabihf ;;
	386) echo i686-unknown-linux-musl ;;
	riscv64) echo riscv64gc-unknown-linux-musl ;;
	*) return 1 ;;
	esac
}
# ----------------------------------------------------------------------------

ARCHS=${ARCHS:-"amd64 arm64 arm 386 riscv64"}
DESKTOP_ARCHS=${DESKTOP_ARCHS-"amd64 arm64"}
NFPM="go run github.com/goreleaser/nfpm/v2/cmd/nfpm@v2.41.1"

say() { echo "package: $*" >&2; }
die() { say "$*"; exit 1; }

# remap_flags SRC: rustc flags that replace the source tree's and cargo
# home's paths in the binaries (as build.sh does), so a package neither
# depends on nor reveals where it was built.
remap_flags() {
	echo "--remap-path-prefix=$1=vault --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo"
}

# build_packages SRC OUTDIR VERSION: binaries, then one .deb, .rpm and
# .pkg.tar.zst per architecture, into OUTDIR.
build_packages() {
	local src=$1 outdir=$2 version=$3 arch nfarch t work
	for tool in cargo cargo-zigbuild zig go python3; do
		command -v $tool >/dev/null || die "needs $tool"
	done
	work=$(mktemp -d)
	mkdir -p "$outdir"
	python3 "$src/scripts/release-meta.py" notices vault "$work/THIRD_PARTY_NOTICES"
	if [[ -n $DESKTOP_ARCHS ]]; then
		python3 "$src/scripts/release-meta.py" notices vault-desktop "$work/THIRD_PARTY_NOTICES-desktop"
	fi
	for arch in $ARCHS; do
		t=$(triple "$arch") || die "no Rust target for $arch"
		nfarch=$arch
		[[ $arch == arm ]] && nfarch=arm7
		say "building $NAME for $arch ($t)"
		flags=$(remap_flags "$src")
		# zig's musl getrandom() never reaches the kernel on riscv64; have
		# the getrandom crate issue the system call itself.
		[[ $t == riscv64*-musl ]] && flags+=' --cfg getrandom_backend="linux_raw"'
		(cd "$src" && RUSTFLAGS=$flags cargo zigbuild --quiet --release --locked --target "$t") || die "build for $arch failed"
		install -D -m 0755 "$src/target/$t/release/$NAME" "$work/bin-$arch/$NAME"
		install -D -m 0755 "$src/target/$t/release/vault-lifeboat" "$work/bin-$arch/vault-lifeboat"
		{
			cat <<-EOF
			name: $PACKAGE
			arch: $nfarch
			platform: linux
			version: $version
			release: 1
			maintainer: Andy Dixon <andy@dixon.cx>
			description: $SUMMARY
			homepage: $HOMEPAGE
			license: $LICENSE
			conflicts: [${CONFLICTS:-}]
			# vault mount runs fusermount3; nothing else needs FUSE.
			recommends: [fuse3]
			contents:
			  - src: $work/bin-$arch/$NAME
			    dst: /usr/bin/$NAME
			    file_info: {mode: 0755}
			  - src: $work/bin-$arch/vault-lifeboat
			    dst: /usr/bin/vault-lifeboat
			    file_info: {mode: 0755}
			EOF
			for m in $(cd "$src" && ls $MANPAGES); do
				printf '  - src: %s\n    dst: /usr/share/man/man1/%s\n    file_info: {mode: 0644}\n' \
					"$src/$m" "$(basename "$m")"
			done
			for d in $DOCS; do
				printf '  - src: %s\n    dst: /usr/share/doc/%s/%s\n    file_info: {mode: 0644}\n' \
					"$src/$d" "$PACKAGE" "$d"
			done
			printf '  - src: %s\n    dst: /usr/share/doc/%s/THIRD_PARTY_NOTICES\n    file_info: {mode: 0644}\n' \
				"$work/THIRD_PARTY_NOTICES" "$PACKAGE"
			rpm_signing
		} >"$work/nfpm-$arch.yaml"
		for fmt in deb rpm archlinux; do
			$NFPM pkg -f "$work/nfpm-$arch.yaml" -p $fmt -t "$outdir/" >/dev/null
		done
		if [[ " $DESKTOP_ARCHS " == *" $arch "* ]]; then
			desktop_package "$src" "$outdir" "$version" "$arch" "$nfarch" "$work"
		fi
	done
	rm -rf -- "$work"
}

rpm_signing() {
	if [[ -n ${RPM_SIGNING_KEY:-} ]]; then
		printf 'rpm:\n  signature:\n    key_file: %s\n' "$RPM_SIGNING_KEY"
	fi
}

# desktop_package SRC OUTDIR VERSION ARCH NFPM_ARCH WORK: dixon-vault-desktop.
# The graphics and windowing libraries are loaded at run time (dlopen), so
# no packager can see them: they are declared here. EGL or GL and
# xkbcommon are required; the X11 and Wayland libraries are recommended
# (either one is enough). RPM names them by soname, which Fedora and
# openSUSE both provide.
desktop_package() {
	local src=$1 outdir=$2 version=$3 arch=$4 nfarch=$5 work=$6 t lib64="" n
	t=$(desktop_triple "$arch") || die "no desktop target for $arch"
	[[ $arch == amd64 || $arch == arm64 ]] && lib64="(64bit)"
	say "building $DESKTOP_PACKAGE for $arch ($t, glibc $GLIBC)"
	(cd "$src" && RUSTFLAGS=$(remap_flags "$src") cargo zigbuild --quiet --release --locked \
		-p vault-desktop --target "$t.$GLIBC") || die "desktop build for $arch failed"
	install -D -m 0755 "$src/target/$t/release/vault-desktop" "$work/desktop-$arch/vault-desktop"
	{
		cat <<-EOF
		name: $DESKTOP_PACKAGE
		arch: $nfarch
		platform: linux
		version: $version
		release: 1
		maintainer: Andy Dixon <andy@dixon.cx>
		description: "$DESKTOP_SUMMARY"
		homepage: $HOMEPAGE
		license: $LICENSE
		depends: [$PACKAGE (= $version-1), fuse3]
		overrides:
		  deb:
		    depends: [$PACKAGE (= $version-1), fuse3, "libc6 (>= $GLIBC)", libgcc-s1, libegl1 | libgl1, libxkbcommon0]
		    recommends: [libwayland-client0, libwayland-egl1, libx11-6, libx11-xcb1, libxcursor1, libxi6, libxrender1, libxkbcommon-x11-0]
		  rpm:
		    depends: [$PACKAGE = $version-1, fuse3, "libEGL.so.1()$lib64", "libxkbcommon.so.0()$lib64"]
		    recommends: ["libwayland-client.so.0()$lib64", "libwayland-egl.so.1()$lib64", "libX11.so.6()$lib64", "libX11-xcb.so.1()$lib64", "libXcursor.so.1()$lib64", "libXi.so.6()$lib64", "libXrender.so.1()$lib64", "libxkbcommon-x11.so.0()$lib64"]
		  archlinux:
		    depends: [$PACKAGE=$version-1, fuse3, glibc, gcc-libs, libglvnd, libxkbcommon]
		contents:
		  - src: $work/desktop-$arch/vault-desktop
		    dst: /usr/bin/vault-desktop
		    file_info: {mode: 0755}
		  - src: $src/packaging/vault.desktop
		    dst: /usr/share/applications/cx.dixon.vault.desktop
		    file_info: {mode: 0644}
		  - src: $src/assets/icons/src/vault.svg
		    dst: /usr/share/icons/hicolor/scalable/apps/vault.svg
		    file_info: {mode: 0644}
		  - src: $src/LICENSE
		    dst: /usr/share/doc/$DESKTOP_PACKAGE/LICENSE
		    file_info: {mode: 0644}
		  - src: $work/THIRD_PARTY_NOTICES-desktop
		    dst: /usr/share/doc/$DESKTOP_PACKAGE/THIRD_PARTY_NOTICES
		    file_info: {mode: 0644}
		EOF
		for n in 16 24 32 48 64 128 256 512; do
			printf '  - src: %s\n    dst: /usr/share/icons/hicolor/%sx%s/apps/vault.png\n    file_info: {mode: 0644}\n' \
				"$src/assets/icons/vault_$n.png" "$n" "$n"
		done
		rpm_signing
	} >"$work/nfpm-desktop-$arch.yaml"
	for fmt in deb rpm archlinux; do
		$NFPM pkg -f "$work/nfpm-desktop-$arch.yaml" -p $fmt -t "$outdir/" >/dev/null
	done
}

# inspect_packages DIR: list each package's metadata and files.
inspect_packages() {
	local p
	for p in "$1"/*; do
		echo "== $(basename "$p")"
		case $p in
		*.deb) if command -v dpkg-deb >/dev/null; then dpkg-deb -f "$p" Package Version Architecture Depends Recommends Conflicts; dpkg-deb -c "$p"; fi ;;
		*.rpm) if command -v rpm >/dev/null; then rpm -qpi "$p" 2>/dev/null | head -12; rpm -qplv "$p"; fi ;;
		*.pkg.tar.zst) if command -v zstd >/dev/null; then zstd -dcq "$p" | tar -xOf - .PKGINFO | grep -E "^(pkgname|pkgver|depend|optdepend|conflict) "; zstd -dcq "$p" | tar -tvf -; fi ;;
		esac
	done
}

# When run (not sourced by repo.sh): build from the tree or a tag, inspect.
if [[ ${BASH_SOURCE[0]} == "$0" ]]; then
	cd "$(git rev-parse --show-toplevel)"
	out=${OUT:-dist/packages}
	mkdir -p -- "$out"
	out=$(cd -- "$out" && pwd -P)
	rm -f -- "$out"/*.deb "$out"/*.rpm "$out"/*.pkg.tar.zst
	if [[ $# -gt 0 ]]; then
		git rev-parse -q --verify "refs/tags/$1" >/dev/null || die "no tag $1"
		src=$(mktemp -d)
		trap 'rm -rf -- "$src"' EXIT
		git archive "$1" | tar -x -C "$src"
		version=${1#v}
	else
		src=$PWD
		version=$(cargo metadata --no-deps --format-version 1 | python3 -c 'import sys,json; print(json.load(sys.stdin)["packages"][0]["version"])')
	fi
	build_packages "$src" "$out" "$version"
	inspect_packages "$out"
	say "$(ls "$out" | wc -l) packages in $out (unsigned, not published)"
fi
