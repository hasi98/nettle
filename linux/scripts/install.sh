#!/bin/sh
# SPDX-License-Identifier: GPL-3.0-or-later
# Installs or removes Nettle. Run from the unpacked download: sudo ./install.sh [uninstall]
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "Run this with sudo."; exit 1; }

case $(dpkg-query -W -f='${db:Status-Status}' nettle-monitor 2> /dev/null || true) in
    "" | not-installed | config-files) ;;
    *)
        echo "Nettle is already installed as the package nettle-monitor. Nothing was changed."
        echo "To update it, download the new .deb file and run: sudo apt install ./nettle-monitor_*.deb"
        echo "To remove it: sudo apt remove nettle-monitor"
        exit 1
        ;;
esac

units=/usr/lib/systemd
# What the desktop asks before the Nettle app may change the lock.
actions=/usr/share/polkit-1/actions
policy=io.github.hasi98.nettle.policy
if [ "${1:-}" = uninstall ]; then
    systemctl disable --now nettled 2>/dev/null || true
    rm -f /usr/bin/nettled /usr/bin/nettle /etc/systemd/system/nettled.service \
        $units/system/nettled.service $units/user/nettle-notify.service $actions/$policy
    systemctl daemon-reload
    echo "Nettle is removed. Your history is still in /var/lib/nettle, with the lock if it is on, and your settings in /etc/nettle; delete those folders to erase them."
    exit 0
fi

./nettled check || { echo "This system does not support Nettle. Nothing was installed."; exit 1; }
systemctl stop nettled 2>/dev/null || true
# Version 0.1 put its unit in /etc, where it would hide the new one.
if [ -f /etc/systemd/system/nettled.service ]; then
    systemctl disable nettled 2>/dev/null || true
    rm -f /etc/systemd/system/nettled.service
fi
install -m755 nettled nettle /usr/bin/
mkdir -p $units/system $units/user $actions
install -m644 nettled.service $units/system/nettled.service
install -m644 nettle-notify.service $units/user/nettle-notify.service
install -m644 $policy $actions/$policy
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
