#!/usr/bin/env bash
# Renders assets/icons/src/vault.svg into every icon the builds use:
#   assets/icons/vault_<N>.png   16 to 1024 px (Linux desktop entry, egui window icon)
#   assets/icons/vault.ico       Windows, embedded into vault-desktop.exe by desktop/build.rs
#   assets/icons/vault.icns      macOS, copied into Vault.app by scripts/build-all.sh
#   assets/icons/vault_64.rgba   raw 64x64 RGBA, the desktop window icon
# Needs ImageMagick 7 (magick) and python3. The outputs are committed, so builds do not need
# either; run this only after editing the SVG.
set -euo pipefail
cd "$(dirname "$0")/../assets/icons"
for n in 16 24 32 48 64 128 256 512 1024; do
    magick -background none -density $((n * 3 / 2 > 96 ? n * 3 / 2 : 96)) src/vault.svg -resize ${n}x${n} \
        -depth 8 -strip "PNG32:vault_$n.png"
done
magick vault_16.png vault_24.png vault_32.png vault_48.png vault_64.png vault_128.png vault_256.png vault.ico
# ICNS with PNG entries (macOS 10.7+): 'icns', total length, then type, length, PNG per entry.
python3 - <<'PY'
import struct
entries = [("icp4", 16), ("icp5", 32), ("icp6", 64), ("ic07", 128), ("ic08", 256), ("ic09", 512),
           ("ic10", 1024), ("ic11", 32), ("ic12", 64), ("ic13", 512), ("ic14", 1024)]
body = b""
for kind, n in entries:
    png = open(f"vault_{n}.png", "rb").read()
    body += kind.encode() + struct.pack(">I", len(png) + 8) + png
open("vault.icns", "wb").write(b"icns" + struct.pack(">I", len(body) + 8) + body)
PY
magick vault_64.png -depth 8 RGBA:vault_64.rgba  # raw pixels for the window icon (no PNG decoder needed)
echo "icons written to $(pwd)"
