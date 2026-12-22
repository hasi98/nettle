#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Installs Nettle on a throwaway machine and checks it against real traffic. For CI only: it
# replaces the service, its settings, and its data.
set -u
[ "${CI:-}" = true ] && [ "$(id -u)" = 0 ] || { echo "Run only as root on a throwaway CI machine"; exit 2; }
cd "$(dirname "$0")/.." || exit 2

failed=0 summary=""
check() { # name, exit status, detail
    if [ "$2" = 0 ]; then echo "[ ok ] $1: $3"; summary+="$1: $3%0A"
    else echo "[FAIL] $1: $3"; failed=1; fi
}
# Evaluates a Python expression on the JSON answer `v` of a nettle command.
ask() { local expr=$1; shift; nettle --json "$@" | python3 -c "import json,sys; v=json.load(sys.stdin); print($expr)"; }
app() { ask "next((a['today_bytes_$2'] for a in v['apps'] if a['exe_path']=='/usr/local/bin/$1'), 0)" apps; }
MB=1048576

install -m755 target/release/nettled target/release/nettle /usr/bin/
install -m644 packaging/nettled.service /etc/systemd/system/
mkdir -p /etc/nettle && echo '{"include_loopback": true}' > /etc/nettle/config.json
for name in old new idle; do cp "$(command -v curl)" "/usr/local/bin/nettle-test-$name"; done
web=$(mktemp -d); head -c $((20 * MB)) /dev/zero > "$web/file"; chmod 755 "$web"
python3 -m http.server 8123 --bind 127.0.0.1 --directory "$web" > /dev/null 2>&1 &
server=$!
trap 'kill $server 2>/dev/null; systemctl stop nettled' EXIT
sleep 1

out=$(nettle status 2>&1); check "Clear message when stopped" "$([[ $out == *"not running"* ]]; echo $?)" "$out"

# Still downloading when the service starts.
nettle-test-old -s --limit-rate 1M -o /dev/null http://127.0.0.1:8123/file & old=$!
sleep 2
systemctl daemon-reload; systemctl start nettled
for _ in $(seq 50); do nettle status > /dev/null 2>&1 && break; sleep 0.2; done
nettle status; check "Service starts under systemd" $? "$(systemctl is-active nettled)"
[ "$(systemctl is-active nettled)" = active ] || { journalctl -u nettled -n 20 --no-pager | sed 's/^/FAIL log: /'; exit 1; }

nettle-test-new -s -o /dev/null http://127.0.0.1:8123/file
nettle-test-new -s -o /dev/null --max-time 10 https://example.com/
sleep 1
echo "--- top"; nettle top
rate=$(ask "next((a['down_bps'] for a in v['apps'] if a['name'].startswith('nettle-test-old')), 0)" top)
check "Live speed of a connection opened before Nettle" "$([ "$rate" -gt 500000 ] && [ "$rate" -lt 2000000 ]; echo $?)" "$rate B/s, really about 1048576"
(sleep 2; printf q) | timeout 10 script -qec "nettle top" /dev/null > /tmp/top.txt
check "Interactive top draws and quits with q" "$([ "${PIPESTATUS[1]}" = 0 ] && grep -q 'press q' /tmp/top.txt; echo $?)" "$(wc -c < /tmp/top.txt) bytes drawn"
wait $old
sleep 7

echo "--- apps"; nettle apps
down=$(app nettle-test-new down)
check "Download total" "$([ "$down" -ge $((20 * MB)) ] && [ "$down" -le $((22 * MB)) ]; echo $?)" "counted $down of $((20 * MB)) plus headers"
check "App without traffic is absent" "$([ "$(app nettle-test-idle down)" = 0 ]; echo $?)" "0 bytes"
echo "--- connections"; nettle connections nettle-test-new
names=$(ask "sorted({(c['domain'], c['domain_source']) for c in v['connections'] if c['remote_port']==443})" connections nettle-test-new)
check "Host name from DNS" "$([[ $names == *"'example.com', 'dns-query'"* ]]; echo $?)" "$names"
nettle connections > /dev/null; check "Connections of all apps" $? "ok"
echo "--- usage"; nettle usage --days 7
used=$(ask "v['apps'][0]['bytes_down']" usage nettle-test-new --days 7)
check "Usage agrees with apps" "$([ "$used" = "$down" ]; echo $?)" "$used"
unknown=$(ask "[a['exe_path'] for a in v['apps'] if not a['exe_path'].startswith('/')]" apps)
check "Every app identified" "$([ "$unknown" = "[]" ]; echo $?)" "unidentified: $unknown"

out=$(sudo -u nobody nettle status 2>&1); check "Other users are refused" "$([[ $out == *"not allowed"* ]]; echo $?)" "$out"
sudo -u nobody ls /var/lib/nettle > /dev/null 2>&1; check "Other users cannot read the data" "$([ $? != 0 ]; echo $?)" "refused"
out=$(nettled run 2>&1); check "Second copy refuses to start" "$([[ $out == *"already running"* ]]; echo $?)" "$out"

systemctl kill -s KILL nettled
sleep 7
check "Restarts after a crash with its data" "$([ "$(app nettle-test-new down)" -ge "$down" ]; echo $?)" "$(systemctl is-active nettled)"
groupadd nettle; nettle-test-new -s -o /dev/null http://127.0.0.1:8123/file; sleep 1.5
start=$(date +%s%N); systemctl restart nettled; took=$((($(date +%s%N) - start) / 1000000))
sleep 1
after=$(app nettle-test-new down)
check "Clean stop saves the latest traffic" "$([ "$after" -ge $((down + 20 * MB)) ]; echo $?)" "$down then $after, restart took $took ms"
sudo -u nobody -g nettle nettle status > /dev/null; check "Members of the nettle group are allowed" $? "ok"

echo '{"reverse_dsn": false}' > /etc/nettle/config.json
systemctl restart nettled; sleep 1
log=$(journalctl -u nettled -n 8 --no-pager)
check "Broken settings are refused" "$([[ $log == *"Invalid settings"* ]]; echo $?)" "$(grep -m1 -o 'Invalid settings.*' <<< "$log")"
echo '{"reverse_dns": false}' > /etc/nettle/config.json
systemctl reset-failed nettled; systemctl restart nettled; sleep 3
check "Reverse DNS can be turned off" "$([ "$(ask "v['reverse_dns']" status)" = False ]; echo $?)" "off"
summary+="Memory: $(($(systemctl show -P MemoryCurrent nettled) / 1024)) KiB"; echo "::notice::$summary"
[ $failed = 0 ] || journalctl -u nettled -n 30 --no-pager
exit $failed
