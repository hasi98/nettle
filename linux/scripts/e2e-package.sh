# shellcheck shell=bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of e2e.sh: the files that people download. Run build-tar.sh and build-deb.sh first.
export DEBIAN_FRONTEND=noninteractive
work=$(mktemp -d); chmod 755 "$work"
deb=$(ls target/package/nettle-monitor_*.deb) tar=$(ls target/package/nettle-linux-*.tar.gz)
version=$(dpkg-deb -f "$deb" Version)
cp "$deb" "$work/nettle.deb"; tar -C "$work" -xzf "$tar"; unpacked=$(echo "$work"/nettle-linux-*)
apt-get update -q > /dev/null
install_deb() { apt-get install -y -q --allow-downgrades "$1" > "$work/apt" 2>&1; local code=$?; grep -E "^(nettle-monitor:|Nettle|To use|Members|  )" "$work/apt"; [ $code = 0 ] || tail -5 "$work/apt" | sed 's/^/FAIL apt: /'; return $code; }
state() { echo "$(systemctl is-enabled nettled 2> /dev/null) $(systemctl is-active nettled)"; }
unit_file() { systemctl show -P FragmentPath nettled; }
main_pid() { systemctl show -P MainPID nettled; }
running_program() { readlink "/proc/$(main_pid)/exe"; }
trap 'systemctl stop nettled 2>/dev/null' EXIT

echo "--- $deb"; dpkg-deb -f "$deb"; dpkg-deb -c "$deb"
wrong=$(dpkg-deb -c "$deb" | awk '$2 != "root/root" || $1 !~ /^(drwxr-xr-x|-rwxr-xr-x|-rw-r--r--)$/')
check "Files in the package belong to root" "$([ -z "$wrong" ]; echo $?)" "${wrong:-all}"

# --- The tar.gz, on top of what version 0.1 left behind ---
install -m644 packaging/old/nettled-0.1.0.service /etc/systemd/system/nettled.service
out=$("$unpacked/install.sh" 2>&1); code=$?; echo "$out"
check "tar.gz installs" "$([ $code = 0 ] && [ "$(state)" = "enabled active" ]; echo $?)" "$(state)"
check "tar.gz replaces the unit of version 0.1" "$([ ! -e /etc/systemd/system/nettled.service ] && [[ $(unit_file) == */lib/systemd/system/nettled.service ]]; echo $?)" "$(unit_file)"
mkdir -p /etc/nettle; echo '{"geoip_auto_download": false}' > /etc/nettle/config.json
curl -s -o /dev/null --max-time 10 https://example.com/; sleep 7
has_history() { [ "$(ask "sum(a['today_bytes_down'] for a in v['apps'] if a['name'].startswith('curl')) > 0" apps)" = True ]; }

# --- The .deb over it. The unit of version 0.1 is put back, because it would hide the packaged one ---
install -m644 packaging/old/nettled-0.1.0.service /etc/systemd/system/nettled.service; systemctl daemon-reload
before=$(main_pid)
install_deb "$work/nettle.deb"; code=$?; wait_ready
check ".deb installs over the tar.gz" "$([ $code = 0 ] && [ "$(state)" = "enabled active" ]; echo $?)" "$(state), needs $(dpkg-query -W -f='${Depends}' nettle-monitor)"
check "The old unit is gone" "$([ ! -e /etc/systemd/system/nettled.service ] && [[ $(unit_file) == */lib/systemd/system/nettled.service ]]; echo $?)" "$(unit_file)"
check "The new program is running" "$([ "$before" != "$(main_pid)" ] && [ "$(running_program)" = /usr/bin/nettled ]; echo $?)" "process $before, then $(main_pid): $(running_program)"
out=$(nettle --version); check "Version" "$([ "$out" = "nettle $version" ] && [ "$(ask "v['version']" status)" = "$version" ]; echo $?)" "$out"
has_history; check "History is kept" $? "$(ask "len(v['apps'])" apps) apps"
check "The group exists" "$(getent group nettle > /dev/null; echo $?)" "$(getent group nettle)"
out=$(systemd-analyze verify --man=no /usr/lib/systemd/system/nettled.service 2>&1 | grep -i nettle; systemd-analyze verify --user --man=no /usr/lib/systemd/user/nettle-notify.service 2>&1 | grep -i nettle)
check "systemd accepts both units" "$([ -z "$out" ]; echo $?)" "${out:-no complaints}"
policy=/usr/share/polkit-1/actions/io.github.hasi98.nettle.policy
check "The question for the lock is installed" "$(cmp -s packaging/io.github.hasi98.nettle.policy $policy; echo $?)" "$(ls $policy)"
wrong=$(dpkg-deb -c "$deb" | grep -E 'manager|example'); check "Nothing for tests is in the package" "$([ -z "$wrong" ]; echo $?)" "${wrong:-nothing}"
out=$(ls /usr/share/doc/nettle-monitor | xargs)
check "Documentation" "$([ "$out" = "README.md changelog.gz copyright" ] && grep -q "CC BY 4.0" /usr/share/doc/nettle-monitor/copyright; echo $?)" "$out"
out=$(dpkg -V nettle-monitor); check "Installed files are complete" "$([ -z "$out" ]; echo $?)" "${out:-all}"
for action in "" uninstall; do
    out=$("$unpacked/install.sh" $action 2>&1); code=$?
    check "install.sh $action leaves the package alone" "$([ $code = 1 ] && [[ $out == *"apt remove nettle-monitor"* ]] && [ "$(state)" = "enabled active" ]; echo $?)" "$(head -1 <<< "$out")"
done

# --- Upgrades: a running service restarts, a service that was switched off stays off, own changes stay ---
dpkg-deb -R "$deb" "$work/next"; sed -i "s/^Version: .*/Version: $version+test/" "$work/next/DEBIAN/control"
dpkg-deb --root-owner-group -Zgzip -b "$work/next" "$work/next.deb" > /dev/null
before=$(main_pid); install_deb "$work/next.deb"; code=$?; wait_ready
check "Upgrade restarts the service" "$([ $code = 0 ] && [ "$(state)" = "enabled active" ] && [ "$before" != "$(main_pid)" ]; echo $?)" "$(state), process $before, then $(main_pid)"
systemctl disable -q --now nettled; install_deb "$work/nettle.deb"; code=$?
check "A service that was switched off stays off" "$([ $code = 0 ] && [ "$(state)" = "disabled inactive" ]; echo $?)" "$(state)"
{ cat /usr/lib/systemd/system/nettled.service; echo "# My own change"; } > /etc/systemd/system/nettled.service
install_deb "$work/next.deb"; code=$?
check "A changed unit in /etc is kept" "$([ $code = 0 ] && grep -q "My own change" /etc/systemd/system/nettled.service && grep -q "keeping your own" "$work/apt"; echo $?)" "$(grep -m1 'keeping your own' "$work/apt")"
rm /etc/systemd/system/nettled.service; systemctl daemon-reload; systemctl enable -q --now nettled; wait_ready

# --- Remove, install again, purge ---
apt-get remove -y -q nettle-monitor > "$work/apt" 2>&1; code=$?
check "Remove stops the service and keeps the history" "$([ $code = 0 ] && [ ! -e /usr/bin/nettled ] && ! pgrep -x nettled > /dev/null && [ -s /var/lib/nettle/nettle.db ] && [ -e /etc/nettle/config.json ]; echo $?)" "$(grep nettle-monitor: "$work/apt" | tail -1)"
install_deb "$work/nettle.deb"; code=$?; wait_ready; has_history; found=$?
check "Install again finds the history" "$([ $code = 0 ] && [ $found = 0 ] && [ "$(state)" = "enabled active" ]; echo $?)" "$(state)"
apt-get purge -y -q nettle-monitor > "$work/apt" 2>&1; code=$?
left=$(ls -d /usr/bin/nettle* /var/lib/nettle /etc/nettle /run/nettle $policy /etc/systemd/system/multi-user.target.wants/nettled.service /usr/share/doc/nettle-monitor 2> /dev/null | xargs)
check "Purge leaves nothing" "$([ $code = 0 ] && [ -z "$left" ]; echo $?)" "left: ${left:-nothing}"

"$unpacked/install.sh" > /dev/null 2>&1; first=$(state); out=$("$unpacked/install.sh" uninstall 2>&1)
left=$(ls /usr/bin/nettle* /usr/lib/systemd/system/nettled.service /usr/lib/systemd/user/nettle-notify.service $policy 2> /dev/null | xargs)
check "tar.gz installs and uninstalls" "$([ "$first" = "enabled active" ] && [ -z "$left" ] && [[ $out == *"Nettle is removed"* ]]; echo $?)" "$first, left: ${left:-nothing}"

# --- Other releases, in containers without systemd: the libraries must exist under their names there ---
for release in ubuntu:24.04 debian:12 debian:13; do
    if ! docker pull -q $release > /dev/null 2>&1; then skip "Installs in $release" "the image cannot be downloaded"; continue; fi
    out=$(docker run --rm -v "$work/nettle.deb:/nettle.deb:ro" $release sh -c \
        "{ apt-get update && apt-get install -y /nettle.deb; } > /tmp/log 2>&1 || { tail -5 /tmp/log; exit 1; }
         grep nettle-monitor: /tmp/log; nettle --version; nettled --version; nettle status" 2>&1)
    check "Installs in $release" "$([[ $out == *"systemd is not running here"*"nettle $version"*"nettled $version"*"service is not running"* ]]; echo $?)" "$(xargs -d '\n' <<< "$out")"
done
