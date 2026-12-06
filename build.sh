#!/usr/bin/env bash
# Build vault and Vault Desktop for the supported operating systems and CPU
# architectures, with checksums, manifests, SBOMs and installers.
#
#   ./build.sh                                   # the CLI, every target this host can build (as before)
#   ./build.sh --cli | --desktop | --sentinel | --adapters | --lifeboat | --installers | --all | --test
#   TARGETS="linux/amd64 darwin/arm64" ./build.sh --all
#   OUT=/tmp/release JOBS=4 ./build.sh
#
# Components (several may be given; none means --cli):
#   --cli         the `vault` command line, every target in the table below
#   --desktop     Vault Desktop (Linux, Windows, macOS). It needs no other
#                 program of ours at run time: its mount helper is itself.
#   --sentinel    the components that enforce sessions. Sentinel (the session
#                 engine) and the mount helper run inside the `vault` binary
#                 (hidden `__mount`) built with the `mount` feature, so this
#                 builds that binary for every target. There is no separate
#                 Sentinel binary.
#   --adapters    the filesystem adapters: the same `mount` feature (Linux FUSE
#                 through the pure-Rust fuser crate, or libfuse 3; macFUSE or
#                 FUSE-T on macOS, WinFsp on Windows, libfuse 3 on FreeBSD, all
#                 loaded at run time, so nothing extra is linked), so the same
#                 output as --sentinel
#   --lifeboat    vault-lifeboat, the stand-alone VAULT 3 recovery program
#                 (docs/LIFEBOAT.md), for every CLI target, into lifeboat/
#   --installers  Linux .deb/.rpm/Arch packages (packaging/package.sh), the
#                 macOS .dmg and .pkg (on a Mac), the Windows installer (with
#                 Inno Setup's iscc)
#   --all         all of the above; without TARGETS, skip unavailable targets
#   --test        run `cargo test`, then check whatever is in OUT: checksums,
#                 manifests and SBOMs, and a smoke test of the CLI binary the
#                 host can run. On its own it builds nothing.
#
# Output in OUT (default dist):
#   vault-OS-ARCH[.exe], SHA256SUMS   the release binaries under their Go-era
#                                     names, as before (packaging/repo.sh, the
#                                     download site and CI rely on them)
#   cli/<os-arch>/                    vault, LICENSE, THIRD_PARTY_NOTICES.txt
#   desktop/<os-arch>/                Vault Desktop (Vault.app on macOS)
#   sentinel/<os-arch>/               vault with the mount feature
#   installers/                       packages and installers
#   manifests/                        <component>-<os-arch>.json per artefact,
#                                     sbom/*.cdx.json (CycloneDX 1.5),
#                                     THIRD_PARTY_NOTICES-*.txt, version.json,
#                                     platform-matrix.md, status-*.tsv
#   checksums/SHA256SUMS              every file above but the flat binaries
# Dates in manifests and SBOMs come from SOURCE_DATE_EPOCH when it is set.
# "Built" means compiled and linked: a cross-built binary has not been run.
#
# CLI binaries are stripped release builds from the pinned toolchain
# (rust-toolchain.toml) and the locked dependencies (Cargo.lock), with build
# paths remapped so the output does not depend on where the tree lives. Linux
# binaries are static (musl) except s390x, which links glibc dynamically;
# static linking is checked. Vault Desktop links the system's glibc (2.31 when
# cross-built) and loads its graphics libraries at run time.
#
# How each target is built, and what the host needs:
#   zig    cargo-zigbuild and zig on PATH  (Linux, Windows GNU ABI)
#   mac    a Mac with Xcode, or zig        (macOS; zig builds trust the
#                                            bundled Mozilla roots, not the
#                                            keychain)
#   cross  `cross` and Docker               (FreeBSD)
# Vault Desktop is built as scripts/build-all.sh builds it (cargo for the
# host's own Linux architecture, zig for the other, MinGW-w64 for Windows on
# Linux, a Mac for macOS).
# A requested target the host cannot build is reported (SKIPPED, with what is
# missing), and the others are still built. Skips cause a non-zero exit
# except with --all and no explicit TARGETS. See
# docs/PLATFORMS.md for the Go targets with no Rust equivalent; asking for one
# is an error. docs/BUILDING.md and docs/PACKAGING.md say more.
#
# JOBS builds several CLI targets at once, each in its own target directory
# under target/build-sh (default 1: one at a time, cargo using every CPU).
set -euo pipefail
cd "$(dirname "$0")"
root=$PWD

table() {
	# os/arch         Rust target                       method
	cat <<-'EOF'
	linux/amd64       x86_64-unknown-linux-musl         zig
	linux/arm64       aarch64-unknown-linux-musl        zig
	linux/386         i686-unknown-linux-musl           zig
	linux/armv6       arm-unknown-linux-musleabihf      zig
	linux/armv7       armv7-unknown-linux-musleabihf    zig
	linux/riscv64     riscv64gc-unknown-linux-musl      zig
	linux/loong64     loongarch64-unknown-linux-musl    zig
	linux/ppc64le     powerpc64le-unknown-linux-musl    zig
	linux/s390x       s390x-unknown-linux-gnu           zig
	windows/amd64     x86_64-pc-windows-gnu             zig
	windows/386       i686-pc-windows-gnu               zig
	windows/arm64     aarch64-pc-windows-gnullvm        zig
	darwin/amd64      x86_64-apple-darwin               mac
	darwin/arm64      aarch64-apple-darwin              mac
	freebsd/amd64     x86_64-unknown-freebsd            cross
	freebsd/386       i686-unknown-freebsd              cross
	EOF
}

# Vault Desktop: os/arch -> scripts/build-all.sh's platform name.
desktop_table() {
	cat <<-'EOF'
	linux/amd64       linux-x86_64
	linux/arm64       linux-aarch64
	windows/amd64     windows-x86_64
	windows/arm64     windows-aarch64
	darwin/amd64      macos-x86_64
	darwin/arm64      macos-aarch64
	EOF
}

# Go-era targets no longer released (the release covers Linux, Windows,
# macOS and FreeBSD). See docs/PLATFORMS.md for why each was dropped.
unsupported="aix/ppc64 android/arm64 dragonfly/amd64 freebsd/arm freebsd/arm64 freebsd/riscv64
illumos/amd64 js/wasm linux/mips linux/mipsle linux/mips64 linux/mips64le linux/ppc64
netbsd/386 netbsd/amd64 netbsd/arm netbsd/arm64 openbsd/386 openbsd/amd64 openbsd/arm
openbsd/arm64 openbsd/ppc64 openbsd/riscv64 plan9/386 plan9/amd64 plan9/arm solaris/amd64 wasip1/wasm"

usage() { sed -n '2,/^set -euo/p' "$0" | sed -e '/^set -euo/d' -e 's/^# \{0,1\}//'; }

want_cli=0 want_desktop=0 want_sentinel=0 want_lifeboat=0 want_installers=0 want_test=0 want_all=0 any=0
for a in "$@"; do
	case $a in
	--cli) want_cli=1 any=1 ;;
	--desktop) want_desktop=1 any=1 ;;
	--sentinel | --adapters) want_sentinel=1 any=1 ;;
	--lifeboat) want_lifeboat=1 any=1 ;;
	--installers) want_installers=1 any=1 ;;
	--all) want_cli=1 want_desktop=1 want_sentinel=1 want_lifeboat=1 want_installers=1 want_all=1 any=1 ;;
	--test) want_test=1 ;;
	-h | --help) usage; exit 0 ;;
	*) echo "unknown option: $a (see --help)" >&2; exit 2 ;;
	esac
done
# No component and no --test: the CLI, as build.sh always did.
[[ $any == 0 && $want_test == 0 ]] && want_cli=1

out=${OUT:-dist}
jobs=${JOBS:-1}
explicit_targets=${TARGETS:+1}
targets=${TARGETS:-$(table | awk '{print $1}')}
skip_status=1
[[ $want_all == 1 && -z $explicit_targets ]] && skip_status=0
export skip_status

# Never clean anything but our own output, and never in a directory that
# matters: OUT must be a dedicated directory, not /, $HOME or the tree.
mkdir -p -- "$out"
out=$(cd -- "$out" && pwd -P)
case $out in
/ | "$(cd ~ && pwd -P)" | "$root") echo "refusing OUT=$out: use a dedicated directory" >&2; exit 2 ;;
esac

export CARGO_TARGET_DIR_BASE=$root/target/build-sh
export RUSTFLAGS="${RUSTFLAGS:-} --remap-path-prefix=$root=vault --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=cargo"
export OUT_DIR=$out JOBS_N=$jobs HOST_OS=$(uname -s) root
logs=$root/target/build-sh-logs
mkdir -p -- "$logs" "$out/manifests/sbom" "$out/checksums"
: >"$logs/built.tsv"
export logs

# record COMPONENT OS/ARCH RESULT [REASON]: one line of the platform matrix.
record() { printf '%s\t%s\t%s\t%s\n' "$1" "$2" "$3" "${4:-}" >>"$OUT_DIR/manifests/status-$1.tsv"; }

skip() {
	echo "SKIPPED $1 $2: $3" >&2
	record "$1" "$2" skipped "$3"
	return "$skip_status"
}

rust_target_missing() {
	command -v rustup >/dev/null && ! rustup target list --installed | grep -qx -- "$1"
}

# build_one COMPONENT OS/ARCH: the vault binary. COMPONENT cli also writes the
# flat vault-OS-ARCH name; sentinel builds with the mount feature named.
build_one() {
	local comp=$1 want=$2 row os triple method name ext="" tdir bin dir feats="" why prog=vault
	row=$(table | awk -v t="$want" '$1 == t')
	if [[ -z $row ]]; then
		if grep -qw -- "$want" <<<"$unsupported"; then
			echo "UNSUPPORTED $want: not released; see docs/PLATFORMS.md" >&2
		else
			echo "UNKNOWN $want" >&2
		fi
		return 1
	fi
	read -r _ triple method <<<"$row"
	os=${want%/*}
	[[ $os == windows ]] && ext=.exe
	name=vault-${want/\//-}$ext
	dir=$OUT_DIR/$comp/${want/\//-}
	tdir=$root/target
	[[ $JOBS_N != 1 ]] && tdir=$CARGO_TARGET_DIR_BASE/$triple
	case $method in
	zig)
		command -v cargo-zigbuild >/dev/null && command -v zig >/dev/null ||
			{ skip "$comp" "$want" "needs cargo-zigbuild and zig"; return $?; }
		cmd=(cargo zigbuild) ;;
	mac)
		if [[ $HOST_OS == Darwin ]]; then
			cmd=(cargo build)
		elif command -v cargo-zigbuild >/dev/null && command -v zig >/dev/null; then
			# Without Apple's SDK there is no Security framework to link, so
			# the cross-built binary trusts the bundled Mozilla roots rather
			# than the macOS keychain.
			cmd=(cargo zigbuild --no-default-features --features mount)
		else
			skip "$comp" "$want" "needs a Mac, or cargo-zigbuild and zig"; return $?
		fi ;;
	cross)
		command -v cross >/dev/null && command -v docker >/dev/null ||
			{ skip "$comp" "$want" "needs cross and docker"; return $?; }
		cmd=(cross build) ;;
	esac
	# cross brings its own standard library; the others need rustup's.
	if [[ $method != cross ]] && rust_target_missing "$triple"; then
		why="needs the Rust standard library for $triple (rustup target add $triple)"
		skip "$comp" "$want" "$why"; return $?
	fi
	# The default features (system-roots, mount); the zig-built macOS binary
	# has mount without system-roots; sentinel names mount explicitly (the
	# same build).
	[[ $comp == sentinel ]] && cmd+=(--features mount)
	[[ $comp == lifeboat ]] && prog=vault-lifeboat && cmd+=(--bin vault-lifeboat)
	local flags=$RUSTFLAGS
	# zig's musl getrandom() never reaches the kernel on riscv64 (it spins);
	# make the getrandom crate issue the system call itself.
	[[ $triple == riscv64*-musl ]] && flags+=' --cfg getrandom_backend="linux_raw"'
	if ! RUSTFLAGS=$flags CARGO_TARGET_DIR=$tdir "${cmd[@]}" --release --locked --target "$triple" >"$logs/$comp-$name.log" 2>&1; then
		echo "FAILED $comp $want ($triple)" >&2
		tail -20 "$logs/$comp-$name.log" >&2
		record "$comp" "$want" failed "see target/build-sh-logs/$comp-$name.log"
		return 1
	fi
	bin=$tdir/$triple/release/$prog$ext
	mkdir -p -- "$dir"
	cp -- "$bin" "$dir/$prog$ext"
	if [[ $triple == *-musl* ]] && command -v file >/dev/null; then
		file -L "$dir/$prog$ext" | grep -q 'static' || {
			echo "FAILED $comp $want: not statically linked" >&2
			record "$comp" "$want" failed "not statically linked"; rm -rf -- "$dir"; return 1
		}
	fi
	[[ $comp == cli ]] && cp -- "$bin" "$OUT_DIR/$name"
	# Cargo features as built.
	[[ " ${cmd[*]} " == *" --no-default-features "* ]] && feats=mount || feats=system-roots,mount
	printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$comp" "$want" "$triple" "${cmd[*]}" "$comp/${want/\//-}/$prog$ext" "$feats" >>"$logs/built.tsv"
	record "$comp" "$want" built
	echo "built  $comp $want ($triple)"
}
export -f build_one table record skip rust_target_missing
export unsupported

# Release metadata needs python3 (standard library only).
command -v python3 >/dev/null || { echo "build.sh needs python3 for manifests and SBOMs" >&2; exit 1; }
meta() { python3 "$root/scripts/release-meta.py" "$@"; }

status=0
in_table() { "$1" | awk '{print $1}' | grep -qx -- "$2"; }

# Every explicitly requested target must exist for at least one component.
if [[ -n $explicit_targets ]]; then
	for t in $targets; do
		ok=0
		[[ $want_cli == 1 || $want_lifeboat == 1 || $want_installers == 1 ]] && ok=1
		[[ $want_desktop == 1 ]] && in_table desktop_table "$t" && ok=1
		[[ $want_sentinel == 1 && $t == linux/* ]] && in_table table "$t" && ok=1
		[[ $want_test == 1 && $any == 0 ]] && ok=1
		[[ $ok == 1 ]] || { echo "NOT APPLICABLE $t: none of the chosen components is built for it" >&2; status=1; }
	done
fi

# ---- the command line ------------------------------------------------------
if [[ $want_cli == 1 ]]; then
	rm -f -- "$out"/vault-* "$out"/SHA256SUMS "$out"/manifests/cli-* "$out"/manifests/sbom/cli-* "$out"/manifests/status-cli.tsv
	rm -rf -- "$out/cli"
	printf '%s\n' $targets | xargs -P "$jobs" -I{} bash -c 'build_one cli "$1"' _ {} || status=1
fi

# ---- Lifeboat (VAULT 3 recovery) ---------------------------------------------
if [[ $want_lifeboat == 1 ]]; then
	rm -rf -- "$out/lifeboat" "$out"/manifests/lifeboat-* "$out"/manifests/sbom/lifeboat-* "$out"/manifests/status-lifeboat.tsv
	printf '%s\n' $targets | xargs -P "$jobs" -I{} bash -c 'build_one lifeboat "$1"' _ {} || status=1
fi

# ---- Sentinel and the filesystem adapters (the mount feature) --------------
if [[ $want_sentinel == 1 ]]; then
	rm -rf -- "$out/sentinel" "$out"/manifests/sentinel-* "$out"/manifests/sbom/sentinel-* "$out"/manifests/status-sentinel.tsv
	echo "sentinel: the session engine and mount helper are part of the vault binary (feature mount); mounting is tested on Linux only (docs/PLATFORM_SUPPORT.md)"
	for t in $targets; do
		in_table table "$t" || continue
		build_one sentinel "$t" || status=1
	done
fi

# ---- Vault Desktop ---------------------------------------------------------
# scripts/build-all.sh, sourced, gives the per-platform rules (triple,
# missing, bundle_app); it builds nothing when sourced.
desktop_one() {
	local want=$1 p t why dir bin log rel
	p=$(desktop_table | awk -v t="$want" '$1 == t {print $2}')
	why=$(missing "$p" | paste -s -d ';' - | sed 's/;/; /g')
	if [[ -n $why ]]; then
		skip desktop "$want" "$why"; return $?
	fi
	t=$(triple "$p")
	if rust_target_missing "$t"; then
		skip desktop "$want" "needs the Rust standard library for $t (rustup target add $t)"; return $?
	fi
	log=$logs/desktop-${want/\//-}.log
	local cmd=(cargo build) tt=$t
	if [[ $p == linux-* && $p != "linux-$host_arch" ]]; then cmd=(cargo zigbuild) tt=$t.$GLIBC; fi
	if ! MACOSX_DEPLOYMENT_TARGET=11.0 "${cmd[@]}" --release --locked -p vault-desktop --target "$tt" >"$log" 2>&1; then
		echo "FAILED desktop $want ($t)" >&2; tail -20 "$log" >&2
		record desktop "$want" failed "see target/build-sh-logs/${log##*/}"; return 1
	fi
	bin=${CARGO_TARGET_DIR:-$root/target}/$t/release
	dir=$out/desktop/${want/\//-}
	mkdir -p -- "$dir" || return 1
	case $p in
	linux-*)
		cp -- "$bin/vault-desktop" "$dir/" &&
			cp -- "$root/packaging/vault.desktop" "$dir/cx.dixon.vault.desktop" &&
			cp -- "$root/assets/icons/vault_256.png" "$dir/vault.png" || return 1
		rel=vault-desktop ;;
	windows-*)
		cp -- "$bin/vault-desktop.exe" "$dir/" || return 1
		rel=vault-desktop.exe ;;
	macos-*)
		bundle_app "$bin/vault-desktop" "$dir" && sign_mac "$dir/Vault.app" || return 1
		rel=Vault.app ;;
	esac
	printf '%s\t%s\t%s\t%s\t%s\n' desktop "$want" "$t" "${cmd[*]}" "desktop/${want/\//-}/$rel" >>"$logs/built.tsv"
	record desktop "$want" built
	echo "built  desktop $want ($t): $dir/$rel"
}

if [[ $want_desktop == 1 ]]; then
	rm -rf -- "$out/desktop" "$out"/manifests/desktop-* "$out"/manifests/sbom/desktop-* "$out"/manifests/status-desktop.tsv
	. "$root/scripts/build-all.sh"
	set -euo pipefail # build-all.sh sets only -u
	dts=$targets
	[[ -z $explicit_targets ]] && dts=$(desktop_table | awk '{print $1}')
	for t in $dts; do
		if ! in_table desktop_table "$t"; then
			[[ -n $explicit_targets ]] && echo "n/a    desktop $t: Vault Desktop is built for Linux, Windows and macOS on amd64 and arm64"
			continue
		fi
		desktop_one "$t" || status=1
	done
fi

# ---- metadata for everything built in this run -----------------------------
if [[ -s $logs/built.tsv ]]; then
	meta version "$out/manifests/version.json"
	cli_triples=$(awk -F '\t' '$1 != "desktop" {print $3}' "$logs/built.tsv" | sort -u)
	desktop_triples=$(awk -F '\t' '$1 == "desktop" {print $3}' "$logs/built.tsv" | sort -u)
	[[ -z $cli_triples ]] || meta notices vault "$out/manifests/THIRD_PARTY_NOTICES-cli.txt" $cli_triples
	[[ -z $desktop_triples ]] || meta notices vault-desktop "$out/manifests/THIRD_PARTY_NOTICES-desktop.txt" $desktop_triples
	while IFS=$'\t' read -r comp want triple method path feats; do
		plat=${want/\//-}
		pkg=vault
		notice=cli
		if [[ $comp == desktop ]]; then
			pkg=vault-desktop
			notice=desktop
		fi
		cp -- "$root/LICENSE" "$out/$comp/$plat/"
		cp -- "$out/manifests/THIRD_PARTY_NOTICES-$notice.txt" "$out/$comp/$plat/THIRD_PARTY_NOTICES.txt"
		meta sbom "$pkg" "$triple" "$out/manifests/sbom/$comp-$plat.cdx.json"
		extra=()
		[[ $comp == cli ]] && extra=("compat_name=$(basename "$(ls "$out"/vault-"$plat"* | head -1)")")
		# Run in OUT: paths in manifests are relative to it.
		(cd -- "$out" && meta manifest "manifests/$comp-$plat.json" "path=$path" "name=${path##*/}" component="$comp" \
			target="$triple" platform="$want" features="$feats" method="$method" sbom="manifests/sbom/$comp-$plat.cdx.json" \
			${extra[@]+"${extra[@]}"})
	done <"$logs/built.tsv"
elif [[ $want_all == 1 ]]; then
	status=1
fi

# ---- installers --------------------------------------------------------------
if [[ $want_installers == 1 ]]; then
	rm -f -- "$out"/manifests/status-installers.tsv
	mkdir -p -- "$out/installers"
	# Linux packages: packaging/package.sh builds its own binaries. One
	# architecture at a time (it empties its OUT), so each gets a status.
	for t in $targets; do
		case $t in
		linux/amd64) a=amd64 da=amd64 mt=x86_64-unknown-linux-musl ;;
		linux/arm64) a=arm64 da=arm64 mt=aarch64-unknown-linux-musl ;;
		linux/armv7) a=arm da="" mt=armv7-unknown-linux-musleabihf ;;
		linux/386) a=386 da="" mt=i686-unknown-linux-musl ;;
		linux/riscv64) a=riscv64 da="" mt=riscv64gc-unknown-linux-musl ;;
		*) continue ;;
		esac
		why=""
		[[ $HOST_OS == Linux ]] || why="build Linux packages on Linux"
		for tool in go cargo-zigbuild zig python3; do command -v $tool >/dev/null || why+="${why:+; }needs $tool"; done
		if rust_target_missing "$mt"; then
			why+="${why:+; }needs the Rust standard library for $mt (rustup target add $mt)"
		fi
		if [[ -n $why ]]; then
			skip installers "$t" "$why" || status=1
			continue
		fi
		rm -rf -- "$logs/pkg-$a"
		if OUT=$logs/pkg-$a ARCHS=$a DESKTOP_ARCHS=$da "$root/packaging/package.sh" >"$logs/installers-linux-$a.log" 2>&1; then
			mv -f -- "$logs/pkg-$a"/* "$out/installers/"
			record installers "$t" built "deb, rpm, pkg.tar.zst${da:+ (CLI and desktop)}"
			echo "built  installers $t"
		else
			echo "FAILED installers $t (see target/build-sh-logs/installers-linux-$a.log)" >&2
			tail -20 "$logs/installers-linux-$a.log" >&2
			record installers "$t" failed "see target/build-sh-logs/installers-linux-$a.log"; status=1
		fi
	done
	# iscc takes Windows paths (Git for Windows' bash has cygpath).
	winpath() { if command -v cygpath >/dev/null; then cygpath -w "$1"; else echo "$1"; fi; }
	for t in $targets; do
		plat=${t/\//-}
		case $t in
		darwin/*)
			if [[ $HOST_OS != Darwin ]]; then
				why="needs a Mac (hdiutil, pkgbuild, productbuild)"
			elif [[ ! -d $out/desktop/$plat/Vault.app || ! -x $out/cli/$plat/vault ]]; then
				why="build --cli and --desktop for $t first"
			else
				why=""
			fi
			if [[ -n $why ]]; then
				skip installers "$t" "$why" || status=1
			elif "$root/packaging/macos/package.sh" "$out" "$plat" >"$logs/installers-$plat.log" 2>&1; then
				record installers "$t" built "dmg, pkg"; echo "built  installers $t"
			else
				echo "FAILED installers $t" >&2; tail -20 "$logs/installers-$plat.log" >&2
				record installers "$t" failed "see target/build-sh-logs/installers-$plat.log"; status=1
			fi ;;
		windows/amd64 | windows/arm64)
			iscc=$(command -v iscc || command -v ISCC.exe || true)
			if [[ -z $iscc ]]; then
				why="needs Inno Setup 6 (iscc on PATH)"
			elif [[ ! -f $out/desktop/$plat/vault-desktop.exe || ! -f $out/cli/$plat/vault.exe ]]; then
				why="build --cli and --desktop for $t first"
			else
				why=""
			fi
			if [[ -n $why ]]; then
				skip installers "$t" "$why" || status=1
			elif "$iscc" /Qp "/DAppVersion=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)" \
				"/DArch=${t#*/}" "/DSrcCli=$(winpath "$out/cli/$plat")" "/DSrcDesktop=$(winpath "$out/desktop/$plat")" \
				"/O$(winpath "$out/installers")" "$(winpath "$root/packaging/windows/vault.iss")" >"$logs/installers-$plat.log" 2>&1; then
				record installers "$t" built "Inno Setup installer"; echo "built  installers $t"
			else
				echo "FAILED installers $t" >&2; tail -20 "$logs/installers-$plat.log" >&2
				record installers "$t" failed "see target/build-sh-logs/installers-$plat.log"; status=1
			fi ;;
		esac
	done
fi

# ---- checksums and the platform matrix -------------------------------------
cd -- "$out"
if ls vault-* >/dev/null 2>&1; then
	if command -v sha256sum >/dev/null; then sha256sum vault-* >SHA256SUMS; else shasum -a 256 vault-* >SHA256SUMS; fi
fi
if ls manifests/status-*.tsv >/dev/null 2>&1; then
	meta matrix "$out"
fi
dirs=""
for d in cli desktop sentinel installers manifests; do [[ -d $d ]] && dirs+=" $d"; done
files=""
[[ -n $dirs ]] && files=$(find $dirs -type f | LC_ALL=C sort)
if [[ -n $files ]]; then
	# shellcheck disable=SC2086
	if command -v sha256sum >/dev/null; then sha256sum $files; else shasum -a 256 $files; fi >checksums/SHA256SUMS
fi
[[ $any == 1 || $want_test == 0 ]] && echo "$(ls vault-* 2>/dev/null | wc -l | tr -d ' ') binaries in $out (flat); $(grep -c . <<<"$files") files under checksums/SHA256SUMS"

# ---- tests -------------------------------------------------------------------
if [[ $want_test == 1 ]]; then
	cd -- "$root"
	echo "test: cargo test --locked --workspace"
	cargo test --locked --workspace || status=1
	cd -- "$out"
	if [[ -s SHA256SUMS ]]; then
		echo "test: SHA256SUMS"; sha256sum -c --quiet SHA256SUMS && echo "ok  SHA256SUMS" || status=1
	fi
	if [[ -s checksums/SHA256SUMS ]]; then
		echo "test: checksums/SHA256SUMS"; sha256sum -c --quiet checksums/SHA256SUMS && echo "ok  checksums/SHA256SUMS" || status=1
	fi
	echo "test: manifests and SBOMs"
	meta verify "$out" || status=1
	# A runtime check of the CLI binary this host can execute (others are build only).
	case $(uname -s)/$(uname -m) in
	Linux/x86_64) host=linux-amd64 ;;
	Linux/aarch64) host=linux-arm64 ;;
	Darwin/arm64) host=darwin-arm64 ;;
	Darwin/x86_64) host=darwin-amd64 ;;
	*) host="" ;;
	esac
	if [[ -n $host && -x cli/$host/vault ]]; then
		echo "test: smoke test of cli/$host/vault"
		"$root/scripts/smoke.sh" "cli/$host/vault" && echo "ok  cli/$host/vault runs" || status=1
	fi
fi
exit $status
