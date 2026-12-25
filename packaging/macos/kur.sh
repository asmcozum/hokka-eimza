#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Hokka'yı kurar: uygulama /Applications'a, `hokka` komutu /usr/local/bin'e, otomatik başlatma kullanıcının LaunchAgents klasörüne.
set -eu
cd "$(dirname "$0")"
AD=com.github.asmcozum.hokka
PLIST="$HOME/Library/LaunchAgents/$AD.plist"
UYGULAMA=/Applications/Hokka.app
launchctl bootout "gui/$(id -u)/$AD" 2>/dev/null || true
pkill -x -u "$(id -u)" hokka || true
sudo rm -rf "$UYGULAMA"
(cd Hokka.app && find . -type d) | while read -r K; do sudo install -d -o root -g wheel -m 755 "$UYGULAMA/$K"; done
(cd Hokka.app && find . -type f) | while read -r D; do sudo install -o root -g wheel -m 644 "Hokka.app/$D" "$UYGULAMA/$D"; done
sudo chmod 755 "$UYGULAMA/Contents/MacOS/hokka"
sudo install -d -o root -g wheel -m 755 /usr/local/bin
sudo ln -sf "$UYGULAMA/Contents/MacOS/hokka" /usr/local/bin/hokka
"$UYGULAMA/Contents/MacOS/hokka" --kur
mkdir -p "$HOME/Library/LaunchAgents"
cat > "$PLIST" <<PLISTSON
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$AD</string>
  <key>ProgramArguments</key><array><string>$UYGULAMA/Contents/MacOS/hokka</string></array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>AssociatedBundleIdentifiers</key><string>$AD</string>
</dict></plist>
PLISTSON
launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo "Hokka kuruldu ve başlatıldı. Simge menü çubuğundadır."
