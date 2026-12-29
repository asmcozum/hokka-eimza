#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Hokka.app paketini oluşturur: sh scripts/macos-uygulama.sh <hokka programı> <hedef klasör> <sürüm>
set -eu
P="$2/Hokka.app/Contents"; T=$(mktemp -d); I="$T/hokka.iconset"
mkdir -p "$P/MacOS" "$P/Resources" "$I"
install -m 755 "$1" "$P/MacOS/hokka"
sed "s/@SURUM@/$3/" packaging/macos/Info.plist > "$P/Info.plist"
for b in 16 32 128; do
  sips -z $b $b packaging/hokka.png --out "$I/icon_${b}x$b.png" > /dev/null
  sips -z $((b * 2)) $((b * 2)) packaging/hokka.png --out "$I/icon_${b}x$b@2x.png" > /dev/null
done
cp packaging/hokka.png "$I/icon_256x256.png"
iconutil -c icns "$I" -o "$P/Resources/hokka.icns"
rm -r "$T"
codesign --force --sign - "$2/Hokka.app"
codesign --verify --strict "$2/Hokka.app"
