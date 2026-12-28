#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Usage: e2e.sh PART. The parts are independent and run on separate machines:
#   monitor   counting, names, history, permissions, restarts
#   insight   who is behind traffic: service, user, container, port; metrics and CSV
#   control   blocking and speed limits
#   auto      the limit of the whole computer, and rules by time and by amount of data
#   protect   blocked countries, asking before a new program connects, the VPN guard
#   sites     blocked websites, with a DNS server of its own
#   alerts    alerts, data plan, devices, countries, report
#   lock      who may change things, the passcode, and the PC that manages the lock
#   remote    the Windows app over SSH
#   package   the .deb and .tar.gz files in target/package
# Installs Nettle on a throwaway machine and checks it against real traffic. For CI only: it
# replaces the service, its settings, and its data.
set -u
[ "${CI:-}" = true ] && [ "$(id -u)" = 0 ] || { echo "Run only as root on a throwaway CI machine"; exit 2; }
cd "$(dirname "$0")/.." || exit 2

part=${1:-}
case $part in
    monitor | insight | control | auto | protect | sites | alerts | lock | remote | package) ;;
    *) echo "Usage: e2e.sh monitor|insight|control|auto|protect|sites|alerts|lock|remote|package"; exit 2 ;;
esac

failed=0 failures=0 notices=0 summary=""
# Annotations of GitHub, which everybody can read. There are 10 of each kind in a step, each about
# 4000 characters long, and the workflow needs some for itself.
annotate() { # kind, text
    local text=${2//'%'/%25}; text=${text//$'\r'/}; echo "::$1::${text//$'\n'/%0A}"
}
short() { local text=${1//$'\n'/ | }; [ ${#text} -le "$2" ] || text="${text:0:$2}..."; echo "$text"; }
# Results that are fine wait here until they fill an annotation.
note() { # text
    if [ $((${#summary} + ${#1})) -gt 3000 ] && [ $notices -lt 8 ]; then annotate notice "$summary"; notices=$((notices + 1)) summary=""; fi
    summary+="$1"$'\n'
}
check() { # name, exit status, detail
    if [ "$2" = 0 ]; then echo "[ ok ] $1: $3"; note "$1: $(short "$3" 200)"; return; fi
    echo "[FAIL] $1: $3"; failed=1 failures=$((failures + 1))
    # At once, because the time can run out before the end.
    if [ $failures -le 7 ]; then annotate error "Failed: $1: $(short "$3" 1000)"; fi
}
skip() { echo "[skip] $1: $2"; annotate warning "$1: skipped, $2"; note "$1: skipped, $2"; }
# Prints 0 if the number is in the range, otherwise 1.
within() { [ "$1" -ge "$2" ] 2> /dev/null && [ "$1" -le "$3" ]; echo $?; } # number, least, most
# Evaluates a Python expression on the JSON answer `v` of a nettle command.
ask() { local expr=$1; shift; nettle --json "$@" | python3 -c "import json,sys; v=json.load(sys.stdin); print($expr)"; }
app() { ask "next((a['today_bytes_$2'] for a in v['apps'] if a['exe_path']=='/usr/local/bin/$1'), 0)" apps; }
MB=1048576
# Waits until the service answers. A command like `nettle status` fails until then.
wait_ready() { for _ in $(seq 50); do nettle status > /dev/null 2>&1 && return; sleep 0.2; done; return 1; }
# Sends requests from docs/SOCKET.md and prints a Python expression about `r`, the answers by number.
bridge() { # expression, options of `nettle bridge`, requests...
    local expr=$1 options=$2 id=0 lines=""; shift 2
    for request in "$@"; do id=$((id + 1)); lines+="{\"id\":$id,\"request\":$request}"$'\n'; done
    # shellcheck disable=SC2086 # Options are separate words.
    printf %s "$lines" | nettle bridge $options | python3 -c "
import json, sys
r = {m['id']: m for m in map(json.loads, sys.stdin.read().splitlines()[1:])}
print($expr)"
}
# A server that sends as many megabytes as the path says, and accepts uploads.
write_server() { # file
cat > "$1" <<'PY'
import socket, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
if ":" in sys.argv[1]: ThreadingHTTPServer.address_family = socket.AF_INET6
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_GET(self):
        self.send_response(200); self.end_headers()
        try:
            for _ in range(int(self.path[1:] or 1)): self.wfile.write(bytes(1 << 20))
        except OSError: pass
    def do_POST(self):
        while self.rfile.read1(1 << 16): pass
ThreadingHTTPServer((sys.argv[1], int(sys.argv[2])), Handler).serve_forever()
PY
}
# A second computer, 10.99.0.2, reached through nt0 on this one, 10.99.0.1.
make_network() {
    ip netns add nettle-test
    ip link add nt0 type veth peer name nt1 netns nettle-test
    ip addr add 10.99.0.1/24 dev nt0; ip link set nt0 up
    ip -n nettle-test link set nt1 up; ip -n nettle-test link set lo up
    [ "${1:-}" = bridge ] || ip -n nettle-test addr add 10.99.0.2/24 dev nt1
}
finish() {
    memory=$(systemctl show -P MemoryCurrent nettled 2> /dev/null)
    [[ ! $memory =~ ^[0-9]+$ ]] || note "Memory: $((memory / 1024)) KiB"
    [ $failures -le 7 ] || annotate error "$failures checks failed. The first 7 have their own message."
    annotate notice "$summary"
    [ $failed = 0 ] || journalctl -u nettled -n 30 --no-pager
    exit $failed
}

if [ "$part" = package ]; then . scripts/e2e-package.sh; finish; fi

install -m755 target/release/nettled target/release/nettle /usr/bin/
install -m644 packaging/nettled.service /etc/systemd/system/
mkdir -p /etc/nettle && echo '{"include_loopback": true, "geoip_auto_download": false}' > /etc/nettle/config.json
for name in old new idle; do cp "$(command -v curl)" "/usr/local/bin/nettle-test-$name"; done
web=$(mktemp -d); head -c $((20 * MB)) /dev/zero > "$web/file"; chmod 755 "$web"
python3 -m http.server 8123 --bind 127.0.0.1 --directory "$web" > /dev/null 2>&1 &
server=$!
trap 'kill $server 2>/dev/null; systemctl stop nettled' EXIT
sleep 1

if [ "$part" = monitor ]; then
out=$(nettle status 2>&1); check "Clear message when stopped" "$([[ $out == *"not running"* ]]; echo $?)" "$out"

# Still downloading when the service starts.
nettle-test-old -s --limit-rate 1M -o /dev/null http://127.0.0.1:8123/file & old=$!
sleep 2
systemctl daemon-reload; systemctl start nettled
for _ in $(seq 50); do nettle status > /dev/null 2>&1 && break; sleep 0.2; done
nettle status; check "Service starts under systemd" $? "$(systemctl is-active nettled)"
[ "$(systemctl is-active nettled)" = active ] || { journalctl -u nettled -n 60 --no-pager -o cat | grep -vE "^[0-9]+: \(| R[0-9]+(_w)?=|^;" | tail -8 | sed 's/^/FAIL log: /'; exit 1; }

# Like SSH on newer Ubuntu: one program opens the port, another accepts the connection.
cp "$(readlink -f "$(command -v python3)")" /usr/local/bin/nettle-test-door
systemd-socket-activate -l 127.0.0.1:8130 -E PYTHONHOME=/usr /usr/local/bin/nettle-test-door -c "
import socket
c, _ = socket.socket(fileno=3).accept()
c.recv(16); c.sendall(bytes(5 << 20)); c.close()" 2> /dev/null &
sleep 0.5
got=$(timeout 10 bash -c "exec 5<>/dev/tcp/127.0.0.1/8130; echo x >&5; cat <&5" | wc -c)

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
door=$(app nettle-test-door up)
check "Handed-over port is credited to the app that accepts" "$([ "$got" = $((5 * MB)) ] && [ "$door" -ge "$got" ]; echo $?)" "client got $got, app credited $door"
check "App without traffic is absent" "$([ "$(app nettle-test-idle down)" = 0 ]; echo $?)" "0 bytes"
echo "--- connections"; nettle connections nettle-test-new
names=$(ask "sorted({(c['domain'], c['domain_source']) for c in v['connections'] if c['remote_port']==443})" connections nettle-test-new)
check "Host name from DNS" "$([[ $names == *"'example.com', 'dns-query'"* ]]; echo $?)" "$names"
nettle connections > /dev/null; check "Connections of all apps" $? "ok"
echo "--- usage"; nettle usage --days 7
used=$(ask "v['apps'][0]['bytes_down']" usage nettle-test-new --days 7)
check "Usage agrees with apps" "$([ "$used" = "$down" ]; echo $?)" "$used"

# For the graphs of the desktop app, also over a connection that may only look.
history() { # app, resolution
    echo "{\"cmd\":\"history\",\"from\":$(($(date +%s) - 3600)),\"to\":$(($(date +%s) + 5)),\"resolution\":\"$2\",\"app\":\"$1\"}"
}
total="sum(p[1] for s in r[1]['ok']['series'] for p in s['points'])"
out=$(bridge "r[1]['ok']['resolution'], $total" --read-only "$(history nettle-test-new auto)")
check "History agrees with apps" "$([ "$out" = "1m $down" ]; echo $?)" "$out"
/usr/local/bin/nettle-test-idle -s -o /dev/null http://127.0.0.1:8123/file; sleep 1.5
out=$(bridge "$total" --read-only "$(history nettle-test-idle 1h)")
check "History includes the last seconds" "$(within "$out" $((20 * MB)) $((22 * MB)))" "$out after 1.5 seconds"
out=$(bridge "r[1].get('error')" --read-only "$(history nettle-test-new 1s)")
check "History refuses an unknown resolution" "$([[ $out == *"no resolution"* ]]; echo $?)" "$out"
out=$(bridge "*(lambda t, old: (0 if len(t) >= 20 and len(t) >= t[-1]['ts'] - t[0]['ts'] - 2 and old >= 10 else 1,
    len(t), 'seconds,', old, 'of them with a download at about 1 MB/s'))(r[1]['ok']['ticks'],
    sum(500000 < a['down_bps'] < 2000000 for t in r[1]['ok']['ticks'] for a in t['apps'] if a['name'] == 'nettle-test-old'))" \
    --read-only '{"cmd":"recent"}')
check "Speeds of the last minutes" "${out%% *}" "${out#* }"

# Programs that share a name.
/usr/lib/apt/apt-helper download-file http://127.0.0.1:8123/file /tmp/nettle-apt > /dev/null 2>&1
mkdir -p /opt/nettle-test; cp "$(command -v curl)" /opt/nettle-test/nettle-test-old
/opt/nettle-test/nettle-test-old -s -o /dev/null http://127.0.0.1:8123/file; sleep 6
names=$(ask "[(a['name'], a['exe_path']) for a in v['apps'] if a['exe_path'].startswith('/usr/lib/apt/')]" apps)
check "Helpers of apt are called apt" "$([[ $names == *"('apt', '/usr/lib/apt/methods/http')"* ]]; echo $?)" "$names"
out=$(nettle block nettle-test-old 2>&1); code=$?
check "A name of two programs is refused with their paths" "$([ $code = 1 ] && [[ $out == *"/opt/nettle-test/nettle-test-old"* && $out == *"/usr/local/bin/nettle-test-old"* && $(nettle rules) == Nothing* ]]; echo $?)" "$out"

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
echo '{"reverse_dns": false, "geoip_auto_download": false}' > /etc/nettle/config.json
systemctl reset-failed nettled; systemctl restart nettled; sleep 3
check "Reverse DNS can be turned off" "$([ "$(ask "v['reverse_dns']" status)" = False ]; echo $?)" "off"

fi
if [ "$part" = control ]; then
# --- Blocking and limits, over a separate network with 20 ms round trips ---
echo '{"geoip_auto_download": false}' > /etc/nettle/config.json; systemctl daemon-reload; systemctl start nettled; sleep 2
check "Service starts under systemd" "$(systemctl is-active -q nettled; echo $?)" "$(systemctl is-active nettled)"
old=/usr/local/bin/nettle-test-old new=/usr/local/bin/nettle-test-new
cp "$(readlink -f "$(command -v python3)")" /usr/local/bin/nettle-test-py; export PYTHONHOME=/usr
write_server "$web/server.py"
make_network
delay="20 ms"
modprobe sch_netem 2>/dev/null
{ tc qdisc add dev nt0 root netem delay 10ms limit 10000 && tc -n nettle-test qdisc add dev nt1 root netem delay 10ms limit 10000; } || delay="none (netem missing)"
ip netns exec nettle-test python3 "$web/server.py" 10.99.0.2 8124 & remote=$!
/usr/local/bin/nettle-test-py "$web/server.py" 0.0.0.0 8124 & host=$!
trap 'kill $server $remote $host 2>/dev/null; systemctl stop nettled; ip netns del nettle-test' EXIT
sleep 1
far=http://10.99.0.2:8124
get() { "$1" -s -o /dev/null --max-time 3 "${2:-$far/1}"; }

get $new && get $old; check "Test network works" $? "delay $delay"
sleep 6

$new -s -N --limit-rate 1M --max-time 12 -o "$web/open" "$far/50" & open=$!
sleep 2
nettle block nettle-test-new; check "Block command" $? "$(nettle rules | tail -1)"
# What the kernel accepted for this connection. The file is no measure: curl reads slowly, so data
# that came before the block is still written afterwards.
received() { ss -tinpHO | grep "pid=$open," | grep -o 'bytes_received:[0-9]*' | cut -d: -f2; }
sleep 0.5; size=$(received)
start=$(date +%s%N); get $new; code=$?; took=$((($(date +%s%N) - start) / 1000000))
check "Blocked app fails at once" "$([ $code != 0 ] && [ $took -lt 1000 ]; echo $?)" "curl error $code after $took ms"
get $old; check "Identical app still works" $? "ok"
get $new http://127.0.0.1:8123/file; check "Traffic inside the computer still works" $? "ok"
sleep 2
check "Open connection stops" "$([ "${size:-0}" -gt 500000 ] && [ "$(received)" = "$size" ]; echo $?)" "$size bytes received when blocked, $(received) later"
kill $open 2>/dev/null

cp "$(command -v curl)" "$web/newer"; mv "$web/newer" $new
get $new; check "Still blocked after the program is updated" "$([ $? != 0 ]; echo $?)" "ok"
systemctl kill -s KILL nettled; sleep 1
get $new; check "Nothing is blocked while Nettle is down" $? "ok"
sleep 7
get $new; check "Block returns after a crash" "$([ $? != 0 ]; echo $?)" "$(systemctl is-active nettled)"
nettle unblock nettle-test-new && get $new; check "Unblock" $? "ok"

nettle block $new --for 3s; get $new; first=$?; sleep 6; get $new; second=$?
check "Timed block ends by itself" "$([ $first != 0 ] && [ $second = 0 ]; echo $?)" "curl error $first, then $second"

inbound() { ip netns exec nettle-test curl -s -o /dev/null --max-time 2 http://10.99.0.1:8124/1; }
outbound() { /usr/local/bin/nettle-test-py -c "import urllib.request as u; u.urlopen('$far/1', timeout=2).read()" 2>/dev/null; }
nettle block /usr/local/bin/nettle-test-py --direction in
inbound; in=$?; outbound; out=$?
check "Block incoming only" "$([ $in != 0 ] && [ $out = 0 ]; echo $?)" "incoming error $in, outgoing error $out"
nettle unblock nettle-test-py; nettle block nettle-test-py --direction out
inbound; in=$?; outbound; out=$?
check "Block outgoing only" "$([ $in = 0 ] && [ $out != 0 ]; echo $?)" "incoming error $in, outgoing error $out"
nettle unblock nettle-test-py

out=$(nettle block /usr/sbin/sshd 2>&1); check "SSH cannot be blocked" "$([[ $out == *protected* ]]; echo $?)" "$out"
out=$(nettle limit /usr/sbin/sshd --down 100K 2>&1); check "SSH cannot be limited" "$([[ $out == *protected* ]]; echo $?)" "$out"
sudo -u nobody nettle block nettle-test-new 2>/dev/null; check "Other users cannot block" "$([ $? != 0 ]; echo $?)" "refused"

# Moves data for 10 seconds over several connections, and prints the percentage of the limit used.
measure() { # direction, connections, limit in bytes per second
    for _ in $(seq "$2"); do
        if [ "$1" = down ]; then $new -s -o /dev/null --max-time 10 -w '%{size_download}\n' "$far/9999" &
        else head -c 2G /dev/zero | $new -s -X POST -T - -o /dev/null --max-time 10 -w '%{size_upload}\n' "$far/" & fi
    done | python3 -c "import sys; print(round(sum(map(int, sys.stdin)) / 10 / $3 * 100))"
}
nettle limit nettle-test-new --down 2M; nettle limit nettle-test-new --up 1M
check "Limits are kept together" "$([ "$(ask "[(l['download_bps'], l['upload_bps']) for l in v['limits']]" limits)" = "[(2097152, 1048576)]" ]; echo $?)" "$(nettle limits | tail -1)"
for test in "down 1 2097152" "down 4 2097152" "up 1 1048576" "up 4 1048576"; do
    read -r way count rate <<< "$test"
    percent=$(measure "$way" "$count" "$rate")
    # Uploads include data that is still waiting inside the sender.
    most=115; [ "$way" = up ] && most=$((115 + 35 * count))
    check "Limit $way, $count connections" "$([ "$percent" -ge 75 ] && [ "$percent" -le $most ]; echo $?)" "$percent% of the limit"
done
speed=$($old -s -o /dev/null --max-time 5 -w '%{speed_download}' "$far/200")
check "Other app stays fast" "$([ "${speed%.*}" -gt $((10 * MB)) ]; echo $?)" "$((${speed%.*} / MB)) MB/s"
systemctl restart nettled; sleep 2
percent=$(measure down 1 2097152); check "Limit survives a restart" "$([ "$percent" -le 115 ]; echo $?)" "$percent% of the limit"
nettle limit nettle-test-new --off; nettle limit nettle-test-new --down 100K; nettle block nettle-test-new
nettle status
out=$(nettle panic); speed=$($new -s -o /dev/null --max-time 5 -w '%{speed_download}' "$far/100")
check "Panic removes everything" "$([ "${speed%.*}" -gt $((5 * MB)) ] && [[ $(nettle rules) == Nothing* ]] && [[ $(nettle limits) == *"no speed limits"* ]]; echo $?)" "$out"
actions=$(ask "sorted({l['action'] for l in v['log']})" log --limit 500)
check "Changes are logged" "$([[ $actions == *"'create'"* && $actions == *"'delete'"* && $actions == *"'panic'"* ]]; echo $?)" "$actions"
fi

if [ "$part" = insight ]; then . scripts/e2e-insight.sh; fi
if [ "$part" = auto ]; then . scripts/e2e-auto.sh; fi
if [ "$part" = protect ]; then . scripts/e2e-protect.sh; fi
if [ "$part" = sites ]; then . scripts/e2e-sites.sh; fi
if [ "$part" = alerts ]; then . scripts/e2e-alerts.sh; fi
if [ "$part" = lock ]; then . scripts/e2e-lock.sh; fi

if [ "$part" = remote ]; then
# --- The Windows app's way in: `nettle bridge` through a real SSH server ---
pack=$(mktemp -d); cp target/release/{nettled,nettle} packaging/*.service packaging/*.policy scripts/install.sh "$pack/"
useradd -m -s /bin/bash nettle-member; useradd -m -s /bin/bash nettle-other
out=$(SUDO_USER=nettle-member "$pack/install.sh" 2>&1)
check "Installer creates the group and explains it" "$([ $? = 0 ] && getent group nettle > /dev/null && [[ $out == *"usermod -aG nettle nettle-member"* ]]; echo $?)" "$(tail -2 <<< "$out" | head -1)"
usermod -aG nettle nettle-member

command -v sshd > /dev/null || apt-get install -y -q openssh-server > /dev/null 2>&1
mkdir -p /run/sshd; keys=$(mktemp -d)
for key in host full view; do ssh-keygen -q -t ed25519 -N '' -f "$keys/$key"; done
for user in nettle-member nettle-other; do
    usermod -p '*' $user # No password, but not locked, which would refuse keys too.
    install -d -m700 -o $user "/home/$user/.ssh"
    { cat "$keys/full.pub"; echo "command=\"nettle bridge --read-only\",restrict $(cat "$keys/view.pub")"; } > "/home/$user/.ssh/authorized_keys"
    # Login scripts that print something must not confuse the app.
    sed -i '1i echo Welcome' "/home/$user/.bashrc"
done
"$(command -v sshd)" -f /dev/null -h "$keys/host" -p 2222 -o ListenAddress=127.0.0.1 -o UsePAM=yes -o PidFile="$keys/pid" \
    -o StrictModes=no -o LogLevel=VERBOSE -E "$keys/log"
sleep 0.5
remote() { # user, key, command
    timeout 20 ssh -T -F none -i "$keys/$2" -p 2222 -o BatchMode=yes -o IdentitiesOnly=yes -o StrictHostKeyChecking=accept-new \
        -o UserKnownHostsFile="$keys/known" -o LogLevel=ERROR "$1@127.0.0.1" "$3"
}
# Prints a Python expression about `hello`, the greeting, and `r`, the answers by number.
talk() { # expression, user, key, command, requests...
    local expr=$1 user=$2 key=$3 command=$4 id=0 lines=""; shift 4
    for request in "$@"; do id=$((id + 1)); lines+="{\"id\":$id,\"request\":$request}"$'\n'; done
    printf %s "$lines" | remote "$user" "$key" "$command" 2>&1 | python3 -c "
import json, sys
lines = sys.stdin.read().splitlines()
start = next((i for i, l in enumerate(lines) if l.startswith('{\"') and 'nettle_bridge' in l), None)
if start is None: print('no greeting:', lines[-3:]); sys.exit()
hello = json.loads(lines[start]); r = {m['id']: m for m in map(json.loads, lines[start + 1:])}
print($expr)"
}
nettle-test-new -s -o /dev/null http://127.0.0.1:8123/file; nettle-test-new -s -o /dev/null --max-time 10 https://example.com/; sleep 6
status='{"cmd":"status"}' live='{"cmd":"live"}' apps='{"cmd":"apps"}' rules='{"cmd":"rules"}' recent='{"cmd":"recent"}' panic='{"cmd":"panic"}'
usage='{"cmd":"usage","app":null,"days":7}' connections='{"cmd":"connections","app":null,"limit":200}' limits='{"cmd":"limits"}'
history="{\"cmd\":\"history\",\"from\":$(($(date +%s) - 3600)),\"to\":$(date +%s),\"resolution\":\"auto\",\"app\":null}"
block='{"cmd":"block","app":"/usr/local/bin/nettle-test-new","directions":["in","out"],"seconds":60}'
unblock='{"cmd":"unblock","app":"/usr/local/bin/nettle-test-new"}'
limit='{"cmd":"limit","app":"/usr/local/bin/nettle-test-new","down":65536,"up":null,"off":false}'

out=$(talk "hello, all('ok' in r[i] for i in range(1, 10)), any(a['name'] == 'nettle-test-new' for a in r[3]['ok']['apps'])" \
    nettle-member full "nettle bridge" "$status" "$live" "$apps" "$usage" "$connections" "$rules" "$limits" "$recent" "$history")
check "Every question is answered over SSH" "$([[ $out == *"'can_control': True"*"True True" ]] && [[ $out == *"'name': '$(hostname)'"* ]]; echo $?)" "$out"
out=$(talk "r" nettle-member full "nettle bridge" "$block"); nettle-test-new -s -o /dev/null --max-time 5 https://example.com/; code=$?
check "Block over SSH" "$([ $code != 0 ] && [[ $out == *"'ok'"* ]]; echo $?)" "curl error $code"
out=$(talk "r" nettle-member full "nettle bridge" "$unblock"); nettle-test-new -s -o /dev/null --max-time 10 https://example.com/
check "Unblock over SSH" $? "$out"
talk "r" nettle-member full "nettle bridge" "$limit" "$block" > /dev/null; out=$(talk "r[1]['ok']" nettle-member full "nettle bridge" "$panic")
check "Remove everything over SSH" "$([[ $(nettle rules) == Nothing* ]] && [[ $(nettle limits) == *"no speed limits"* ]]; echo $?)" "$out"

refused="'error': 'This connection is view only.'"
out=$(talk "hello['can_control'], r" nettle-member full "nettle bridge --read-only" "$block")
check "View only refuses changes" "$([[ $out == False* ]] && [[ $out == *"$refused"* ]]; echo $?)" "$out"
out=$(talk "hello['can_control'], r[1], 'ok' in r[2]" nettle-member view "nettle bridge" "$block" "$status")
check "A view-only key cannot ask for more" "$([[ $out == False*"$refused"*True ]] && [[ $(nettle rules) == Nothing* ]]; echo $?)" "$out"
out=$(remote nettle-member view "id" < /dev/null 2>&1); check "A view-only key runs nothing else" "$([[ $out == *nettle_bridge* ]] && [[ $out != *uid=* ]]; echo $?)" "ok"
out=$(remote nettle-other full "nettle bridge" < /dev/null 2>&1); code=$?
check "Users outside the group are refused" "$([ $code = 1 ] && [[ $out == *"not allowed to see traffic data"* ]]; echo $?)" "exit $code: $(tail -1 <<< "$out")"

(sleep 9 | remote nettle-member full "nettle bridge" > "$keys/idle") & sleep 2
greeted=$(grep -c nettle_bridge "$keys/idle"); running=$(pgrep -fc "^nettle bridge"); pkill -f "ssh -T -F none.*2222"; sleep 1
check "Nothing is left running after a disconnect" "$([ "$greeted" = 1 ] && [ "$running" -ge 1 ] && ! pgrep -f "^nettle bridge" > /dev/null; echo $?)" "$running running before"
systemctl stop nettled; out=$(remote nettle-member full "nettle bridge" < /dev/null 2>&1); code=$?
check "Clear message when the service is stopped" "$([ $code = 1 ] && [[ $out == *"service is not running"* ]]; echo $?)" "exit $code: $(tail -1 <<< "$out")"
systemctl start nettled; sleep 1
kill "$(cat "$keys/pid")"
if [ $failed = 1 ]; then
    grep -vE 'Accepted|Starting session|Close session|Disconnect|Connection from|Server listening|pam_unix' "$keys/log" | sort | uniq -c | tail -6 | sed 's/^/FAIL log: /'
    ls -ld /home/nettle-member /home/nettle-member/.ssh /home/nettle-member/.ssh/authorized_keys
fi
fi

finish
