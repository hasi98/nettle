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
# Members of this group can use Nettle without sudo, and from the Nettle app on another computer.
getent group nettle > /dev/null || groupadd --system nettle
systemctl daemon-reload
systemctl enable --now nettled
sleep 2
nettle status

user=${SUDO_USER:-USER}
if ! id -nG "$user" 2> /dev/null | tr ' ' '\n' | grep -qx nettle; then
    echo
    echo "To use Nettle without sudo, or from the Nettle app on your own computer, run this and log in again:"
    echo "  sudo usermod -aG nettle $user"
    echo "Members of this group can see every user's traffic and block any app."
fi
