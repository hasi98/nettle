# shellcheck shell=bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of e2e.sh: alerts, the data plan, devices, countries and the report. The service looks for
# alerts every 30 seconds, so each round checks several things at once.
far=http://10.99.0.2:8124
work=$(mktemp -d); chmod 755 "$work"
echo '{}' > /etc/nettle/config.json # Everything as after a new installation.
cp "$(command -v curl)" /usr/local/bin/nettle-test-late
write_server "$work/server.py"
sql() { python3 -c "
import sqlite3, sys
db = sqlite3.connect('/var/lib/nettle/nettle.db')
for statement in sys.argv[1:]: db.execute(statement)
db.commit(); db.close()" "$@"; }
# Waits until a Python expression about the alerts `v` is true. Prints the seconds it took.
wait_alert() { # expression
    local start=$SECONDS
    while [ $((SECONDS - start)) -lt 45 ]; do
        [ "$(ask "bool($1)" alerts --limit 500)" != True ] || { echo "after $((SECONDS - start)) s"; return 0; }
        sleep 1
    done
    echo "not within 45 s"; return 1
}
# Kinds and apps of all alerts.
all_alerts() { ask "sorted((a['kind'], a['app'] or '') for a in v['alerts'])" alerts --limit 500; }
about() { ask "sum(a['app'] == '$1' for a in v['alerts'])" alerts --limit 500; }
get() { "$1" -s -o /dev/null --max-time 10 "$far/$2"; }

# --- A network with four devices. Each has its own namespace, so its own MAC address ---
make_network bridge
ip -n nettle-test link add br0 address 02:00:00:00:00:02 type bridge # Otherwise it changes with the devices.
ip -n nettle-test link set nt1 master br0; ip -n nettle-test addr add 10.99.0.2/24 dev br0; ip -n nettle-test link set br0 up
add_device() { # last number of the address and the MAC address
    ip netns add "nettle-dev$1"
    ip -n nettle-test link add "dev$1" type veth peer name eth0 netns "nettle-dev$1"
    ip -n nettle-test link set "dev$1" master br0 up
    ip -n "nettle-dev$1" link set eth0 address "b8:27:eb:00:00:0$1"
    ip -n "nettle-dev$1" addr add "10.99.0.$1/24" dev eth0; ip -n "nettle-dev$1" link set eth0 up
}
for number in 3 4; do add_device $number; done
ip netns exec nettle-test python3 "$work/server.py" 10.99.0.2 8124 & remote=$!
# Answers mDNS questions about 10.99.0.3 with the name printer.local.
ip netns exec nettle-dev3 python3 - > /dev/null 2>&1 <<'PY' & printer=$!
import socket, struct
name = b"".join(bytes([len(p)]) + p for p in b"3.0.99.10.in-addr.arpa".split(b".")) + b"\0"
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(("", 5353))
s.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton("224.0.0.251") + socket.inet_aton("10.99.0.3"))
answer = b"\x07printer\x05local\0"
while True:
    question, sender = s.recvfrom(1500)
    if name in question:
        s.sendto(struct.pack(">6H", 0, 0x8400, 0, 1, 0, 0) + name + struct.pack(">HHIH", 12, 1, 120, len(answer)) + answer, sender)
PY
trap 'kill $server $remote $printer $followers 2>/dev/null; systemctl stop nettled; for n in $(ip netns list | grep -o "^nettle-[a-z0-9]*"); do ip netns del $n; done' EXIT
followers=""

# --- Round 1: right after the installation, nothing is new ---
systemctl daemon-reload; systemctl start nettled; wait_ready
check "Service starts under systemd" "$(systemctl is-active -q nettled; echo $?)" "$(systemctl is-active nettled)"
out=$(nettle alerts); check "No alerts at the start" "$([[ $out == "No alerts."* ]]; echo $?)" "$(head -1 <<< "$out")"
out=$(nettle plan); check "No data plan at the start" "$([[ $out == "There is no data plan"* ]]; echo $?)" "$out"
systemctl stop nettled
sql "INSERT OR REPLACE INTO alert_settings(key, value, updated_at) VALUES('first_app_debounce_secs', '10', 0)" # Normally 60.
systemctl start nettled; wait_ready
get nettle-test-old 20; sleep 11
out=$(nettle plan set 100G --used 80G --every month --starts 1); check "Set a data plan" $? "$(sed -n 3,4p <<< "$out" | xargs)"
out=$(wait_alert "any('75%' in a['title'] for a in v['alerts'])"); check "Alert at 75% of the data plan" $? "$out"
out=$(all_alerts); check "No alerts about apps after a new installation" "$([ "$out" = "[('data-plan', '')]" ]; echo $?)" "$out"
plan=$(ask "(v['enabled'], v['limit_bytes'], v['cycle'], v['reset_day'], round(v['used_bytes'] / 1e9, 1), round(v['remaining_bytes'] / 1e9, 1), v['overage_bytes'], round(v['used_pct']))" plan)
check "Data plan numbers" "$([ "$plan" = "(True, 100000000000, 'monthly', 1, 80.0, 20.0, 0, 80)" ]; echo $?)" "$plan"
without=$(ask "v['bytes_down']" plan); nettle plan set --lan include > /dev/null; with=$(ask "v['bytes_down']" plan)
check "Local traffic only counts when asked for" "$(within $((with - without)) $((20 * MB)) $((40 * MB)))" "$without without, $with with 20 MB from the local network"
nettle plan set --lan exclude > /dev/null

# --- Round 2: as if installed 8 days ago ---
systemctl stop nettled
sql "UPDATE meta SET value = CAST(value AS INTEGER) - 8 * 86400 WHERE key = 'baseline_started_at'"
systemctl start nettled; wait_ready
mkdir "$work/bin"
# Notifications end up in a file. One line for each start, with the arguments between brackets.
printf '#!/bin/sh\nfor a; do printf "[%%s]" "$a"; done >> %s\necho >> %s\n' "$work/notified" "$work/notified" > "$work/bin/notify-send"
chmod 755 "$work/bin/notify-send"
nettle alerts --follow > "$work/follow.txt" & followers=$!
nettle alerts --follow --json > "$work/follow.json" & followers+=" $!"
PATH="$work/bin:$PATH" nettle alerts --follow --notify > "$work/notify.txt" 2>&1 & followers+=" $!"
sleep 0.5
get nettle-test-idle 1; get nettle-test-new 1
for _ in $(seq 16); do out=$(nettle alerts --mute nettle-test-idle 2>&1) && break; sleep 0.5; done
check "Mute an app" "$([ "$(ask "[m['name'] for m in v['muted']]" alerts)" = "['nettle-test-idle']" ]; echo $?)" "$out"
nettle plan set --used 92G > /dev/null

out=$(nettle devices); check "No devices before the first scan" "$([[ $out == *"No devices known"* ]]; echo $?)" "$out"
nettle devices --scan --interface nt0; code=$?
shown="sorted((d['address'], d['mac'], d['online'], d['name']) for d in v['devices'] if d['address'] != '10.99.0.2')"
out=$(ask "$shown" devices)
want="[('10.99.0.3', 'B8:27:EB:00:00:03', True, 'printer.local'), ('10.99.0.4', 'B8:27:EB:00:00:04', True, None)]"
check "Devices on the network, with a name from mDNS" "$([ $code = 0 ] && [ "$out" = "$want" ]; echo $?)" "$out"
out=$(ask "(v['network']['interface'], v['network']['range'], [d['manufacturer'] for d in v['devices'] if d['address'] == '10.99.0.3'])" devices)
check "Network and manufacturer" "$([[ $out == "('nt0', '10.99.0.0/24', "*Raspberry* ]]; echo $?)" "$out"

out=$(wait_alert "any(a['app'] == 'nettle-test-new' for a in v['alerts'])"); check "Alert about a new app" $? "$out"
out=$(ask "[(a['kind'], a['severity'], a['exe_path'], a['read'], a['notify']) for a in v['alerts'] if a['app'] == 'nettle-test-new']" alerts)
check "What the alert says" "$([ "$out" = "[('new-app', 'warning', '/usr/local/bin/nettle-test-new', False, True)]" ]; echo $?)" "$out"
out="$(about nettle-test-idle) $(about nettle-test-old)"
check "No alert about a muted or an older app" "$([ "$out" = "0 0" ]; echo $?)" "$out alerts"
out=$(wait_alert "any('90%' in a['title'] for a in v['alerts'])"); check "Alert at 90% of the data plan" $? "$out"
sleep 3
check "alerts --follow" "$([ "$(grep -c nettle-test-new "$work/follow.txt")" = 1 ]; echo $?)" "$(grep nettle-test-new "$work/follow.txt" | cut -c1-90)"
out=$(python3 -c "import json, sys; print([(a['kind'], a['app']) for a in map(json.loads, open(sys.argv[1])) if a['app'] == 'nettle-test-new'])" "$work/follow.json")
check "alerts --follow --json" "$([ "$out" = "[('new-app', 'nettle-test-new')]" ]; echo $?)" "$out"
out=$(grep nettle-test-new "$work/notified")
check "Desktop notification" "$([ "$(wc -l <<< "$out")" = 1 ] && [[ $out == "[--app-name=Nettle]"*"[--]["*nettle-test-new* ]] && ! grep -q nettle-test-new "$work/notify.txt"; echo $?)" "$(cut -c1-110 <<< "$out")"
before=$(ask "v['unread']" alerts); out=$(nettle alerts --read)
check "Mark as read" "$([ "$before" -ge 3 ] && [ "$(ask "(v['unread'], v['alerts'])" alerts --unread)" = "(0, [])" ]; echo $?)" "$before unread. $out"

# --- Round 3: a kind that is switched off, a new device, one that left ---
nettle alerts --disable new-app > /dev/null
get nettle-test-late 1
ip -n nettle-dev4 link set eth0 down; add_device 5
# The kernel trusts an answer for up to 45 seconds. Do not wait for that.
ip neigh change 10.99.0.4 lladdr b8:27:eb:00:00:04 dev nt0 nud stale
out=$(nettle devices --scan --interface nt0 2>&1); code=$?; echo "$out"
out=$(ask "[(d['address'], d['online']) for d in v['devices'] if d['address'] != '10.99.0.2']" devices)
check "A device that left is offline, a new one is online" "$([ $code = 0 ] && [ "$out" = "[('10.99.0.3', True), ('10.99.0.5', True), ('10.99.0.4', False)]" ]; echo $?)" "$out"
out=$(ask "[(a['kind'], '10.99.0.5' in a['body']) for a in v['alerts'] if a['kind'] == 'new-device']" alerts)
check "Alert about the new device only" "$([ "$out" = "[('new-device', True)]" ]; echo $?)" "$out"
nettle plan set --used 101G > /dev/null
out=$(wait_alert "any('limit reached' in a['title'] and a['severity'] == 'high' for a in v['alerts'])"); check "Alert at 100% of the data plan" $? "$out"
out="$(about nettle-test-late) $(ask "v['kinds']['new-app']" alerts)"
check "No alert of a kind that is off" "$([ "$out" = "0 False" ]; echo $?)" "$out"
nettle alerts --enable new-app > /dev/null; nettle alerts --unmute nettle-test-idle > /dev/null
out=$(ask "(v['kinds']['new-app'], v['muted'])" alerts); check "Switch both on again" "$([ "$out" = "(True, [])" ]; echo $?)" "$out"
nettle plan off > /dev/null; out=$(ask "(v['enabled'], v['limit_bytes'])" plan)
check "Data plan off" "$([ "$out" = "(False, 100000000000)" ]; echo $?)" "$out"

name() { ask "next(d['name'] for d in v['devices'] if d['address'] == '10.99.0.3')" devices; }
nettle devices rename 10.99.0.3 "Front desk" > /dev/null; first=$(name)
nettle devices rename "front desk" > /dev/null; second=$(name)
check "Rename a device and back" "$([ "$first, $second" = "Front desk, printer.local" ]; echo $?)" "$first, $second"
nettle devices watch on --every 10m > /dev/null; first=$(ask "(v['auto_scan'], v['every_minutes'])" devices)
nettle devices watch off > /dev/null; second=$(ask "v['auto_scan']" devices)
check "Watch the network" "$([ "$first $second" = "(True, 10) False" ]; echo $?)" "$first, then $second"
out=$(nettle devices --scan --interface nothing 2>&1); code=$?
check "A wrong interface is refused" "$([ $code = 1 ] && [[ $out == *'"nothing"'* ]]; echo $?)" "$out"

# --- Countries, if DB-IP can be reached from here at all ---
reachable=no
for month in "$(date +%Y-%m)" "$(date -d "$(date +%Y-%m-15) -1 month" +%Y-%m)"; do
    ! curl -sfI -o /dev/null --max-time 10 "https://download.db-ip.com/free/dbip-country-lite-$month.mmdb.gz" || reachable=yes
done
if [ $reachable = yes ]; then
    for _ in $(seq 60); do [ "$(ask "v['geoip_date']" status)" = None ] || break; sleep 1; done
    made=$(ask "v['geoip_date']" status)
    check "Country lists are downloaded" "$([ "$made" != None ]; echo $?)" "made $(date -d "@$made" +%F 2> /dev/null || echo "$made"), $(du -sh /var/lib/nettle/geo 2> /dev/null | cut -f1)"
    nettle-test-new -s -o /dev/null --max-time 10 https://example.com/; sleep 7
    out=$(ask "sorted({(c['domain'], c['country'], c['organization']) for c in v['connections'] if c['remote_port'] == 443})" connections nettle-test-new)
    check "Country and network of a host" "$([[ $out == *"'example.com', '"??"', '"* ]]; echo $?)" "$out"
else skip "Country lists are downloaded" "download.db-ip.com cannot be reached"; fi

# --- The report says nothing about who or where ---
{ nettle report; nettle --json report; } > "$work/report"; cat "$work/report"
private=""
for word in "$(hostname)" nettle-test printer example 10.99. /usr/ /var/ /home "${SUDO_USER:-nobody}"; do
    ! grep -qiF -- "$word" "$work/report" || private+="$word "
done
check "Report without names, paths and addresses" "$([ -z "$private" ] && ! grep -qE '\b[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+\b|([0-9A-Fa-f]{2}:){5}' "$work/report"; echo $?)" "found: ${private:-nothing}"
check "Report with versions" "$(grep -qF "$(uname -r)" "$work/report" && grep -qF "$(nettle --version | cut -d' ' -f2)" "$work/report"; echo $?)" "$(grep -m1 -i kernel "$work/report")"

# --- A view-only connection ---
state() { ask "(v['kinds'], v['muted'])" alerts; ask "v['enabled']" plan; ask "[(d['name'], v['auto_scan']) for d in v['devices']]" devices; }
before=$(state)
out=$(bridge "[r[i].get('error') for i in sorted(r)]" --read-only '{"cmd":"alerts_read"}' '{"cmd":"alerts_mute","app":"nettle-test-new","muted":true}' \
    '{"cmd":"alerts_kind","kind":"spike","on":false}' '{"cmd":"plan_set","limit_bytes":1,"cycle":null,"reset_day":null,"used_bytes":null,"include_lan":null}' \
    '{"cmd":"plan_off"}' '{"cmd":"device_scan","interface":"nt0"}' '{"cmd":"device_rename","device":"10.99.0.3","name":"x"}' '{"cmd":"device_watch","on":true,"every_minutes":null}')
refused=$(grep -o "'This connection is view only.'" <<< "$out" | wc -l)
check "View only refuses the new changes" "$([ "$refused" = 8 ] && [ "$(state)" = "$before" ]; echo $?)" "$refused of 8 refused"
out=$(bridge "[i for i in sorted(r) if 'ok' not in r[i]]" --read-only '{"cmd":"flows"}' '{"cmd":"feed","after":null}' '{"cmd":"ports"}' '{"cmd":"metrics"}' \
    '{"cmd":"breakdown","by":"host","app":null,"days":7}' '{"cmd":"alerts","after":null,"unread":false,"limit":50}' '{"cmd":"plan"}' '{"cmd":"devices"}' '{"cmd":"log","limit":50}')
check "View only answers the new questions" "$([ "$out" = "[]" ]; echo $?)" "unanswered: $out"
