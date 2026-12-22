#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Installs or removes Nettle. Run from the unpacked download: sudo ./install.sh [uninstall]
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }

if [ "${1:-}" = uninstall ]; then
    systemctl disable --now nettled 2>/dev/null || true
    rm -f /usr/bin/nettled /usr/bin/nettle /etc/systemd/system/nettled.service
    systemctl daemon-reload
    echo "Nettle is removed. Your history is still in /var/lib/nettle; delete that folder to erase it."
    exit 0
fi

./nettled check || { echo "This system does not support Nettle. Nothing was installed."; exit 1; }
systemctl stop nettled 2>/dev/null || true
install -m755 nettled nettle /usr/bin/
install -m644 nettled.service /etc/systemd/system/nettled.service
systemctl daemon-reload
systemctl enable --now nettled
sleep 2
nettle status
