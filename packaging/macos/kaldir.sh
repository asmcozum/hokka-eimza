#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
set -eu
AD=com.github.asmcozum.hokka
launchctl bootout "gui/$(id -u)/$AD" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/$AD.plist"
pkill -x -u "$(id -u)" hokka || true
/usr/local/bin/hokka --kaldir || true
sudo rm -f /usr/local/bin/hokka
sudo rm -rf /Applications/Hokka.app
rm -rf "$HOME/Library/Application Support/Hokka/surucu"
echo "Hokka kaldırıldı."
