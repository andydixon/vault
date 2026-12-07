#!/usr/bin/env bash
# Build the macOS disk image and installer package from build.sh's output:
#
#   packaging/macos/package.sh DIST darwin-arm64     # or darwin-amd64
#
# Reads DIST/desktop/PLATFORM/Vault.app and DIST/cli/PLATFORM/vault and
# writes DIST/installers/Vault-VERSION-PLATFORM.dmg (drag Vault.app to
# Applications; the command line binary beside it) and .pkg (Vault.app into
# /Applications, vault into /usr/local/bin; no install scripts, so nothing
# of ours runs as root). build.sh --installers calls this on a Mac.
#
#   SIGN_IDENTITY       "Developer ID Application: ..." signs both programs
#                       with the hardened runtime and vault.entitlements
#                       (otherwise ad-hoc signatures, for local use only)
#   INSTALLER_IDENTITY  "Developer ID Installer: ..." signs the .pkg
#   NOTARY_PROFILE      a `xcrun notarytool store-credentials` profile: the
#                       .dmg and .pkg are notarised and stapled (needs both
#                       identities)
#
# Neither macFUSE nor FUSE-T is bundled (the licence, and macFUSE's kernel
# extension, are the user's choice; see docs/PACKAGING.md). Mounting needs
# one of them; it is built for macOS but untested there.
#
# UNVERIFIED: written and syntax-checked on Linux; it has not been run on a
# Mac. See docs/PACKAGING.md.
set -euo pipefail

[[ $# == 2 ]] || { echo "usage: $0 DIST darwin-arm64|darwin-amd64" >&2; exit 2; }
dist=$(cd -- "$1" && pwd -P) plat=$2
here=$(cd -- "$(dirname "$0")" && pwd -P)
root=$(cd -- "$here/../.." && pwd -P)
version=$(sed -n 's/^version = "\(.*\)"/\1/p' "$root/Cargo.toml" | head -1)
app=$dist/desktop/$plat/Vault.app
cli=$dist/cli/$plat/vault
out=$dist/installers
name=Vault-$version-$plat

say() { echo "macos: $*" >&2; }
die() { say "$*"; exit 1; }
[[ $(uname -s) == Darwin ]] || die "needs macOS (hdiutil, pkgbuild, productbuild)"
[[ -d $app ]] || die "no $app: run ./build.sh --desktop first"
[[ -x $cli ]] || die "no $cli: run ./build.sh --cli first"
if [[ -n ${NOTARY_PROFILE:-} ]]; then
	[[ -n ${SIGN_IDENTITY:-} && -n ${INSTALLER_IDENTITY:-} ]] ||
		die "notarisation needs SIGN_IDENTITY and INSTALLER_IDENTITY"
fi

work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$out" "$work/dmg" "$work/root/Applications" "$work/root/usr/local/bin"

sign() {
	if [[ -n ${SIGN_IDENTITY:-} ]]; then
		codesign --force --options runtime --timestamp --entitlements "$here/vault.entitlements" -s "$SIGN_IDENTITY" "$1"
	else
		codesign --force -s - "$1"
	fi
	codesign --verify --strict --verbose=2 "$1"
}

cp -R "$app" "$work/dmg/Vault.app"
cp "$cli" "$work/dmg/vault"
sign "$work/dmg/vault"
sign "$work/dmg/Vault.app"
ln -s /Applications "$work/dmg/Applications"
cat >"$work/dmg/READ ME.txt" <<EOF
Vault $version

Drag Vault.app to Applications. The command line program, vault, can be
copied to a folder on your PATH (for example /usr/local/bin).

Mounting a vault needs macFUSE (https://macfuse.github.io/) or FUSE-T
(https://www.fuse-t.org/), which you install yourself; Vault does not
bundle either. Everything else works without them. Mounting on macOS has
not been tested.
EOF

notarise() {
	[[ -n ${NOTARY_PROFILE:-} ]] || return 0
	say "notarising $(basename "$1")"
	xcrun notarytool submit "$1" --keychain-profile "$NOTARY_PROFILE" --wait
	xcrun stapler staple "$1"
	xcrun stapler validate "$1"
}

# ---- disk image ------------------------------------------------------------
rm -f "$out/$name.dmg"
hdiutil create -volname "Vault $version" -srcfolder "$work/dmg" -fs HFS+ -format UDZO -ov "$out/$name.dmg"
[[ -n ${SIGN_IDENTITY:-} ]] && codesign --force --timestamp -s "$SIGN_IDENTITY" "$out/$name.dmg"
notarise "$out/$name.dmg"

# ---- installer package -----------------------------------------------------
cp -R "$work/dmg/Vault.app" "$work/root/Applications/"
cp "$work/dmg/vault" "$work/root/usr/local/bin/vault"
# Install where it says, not wherever another copy of the bundle happens to be.
pkgbuild --analyze --root "$work/root" "$work/component.plist"
plutil -replace 0.BundleIsRelocatable -bool NO "$work/component.plist"
pkgbuild --root "$work/root" --component-plist "$work/component.plist" --identifier cx.dixon.vault.pkg \
	--version "$version" --install-location / "$work/component.pkg"
sign_pkg=()
[[ -n ${INSTALLER_IDENTITY:-} ]] && sign_pkg=(--sign "$INSTALLER_IDENTITY" --timestamp)
rm -f "$out/$name.pkg"
productbuild --package "$work/component.pkg" ${sign_pkg[@]+"${sign_pkg[@]}"} "$out/$name.pkg"
notarise "$out/$name.pkg"

say "wrote $out/$name.dmg and $out/$name.pkg"
