# shellcheck shell=bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of e2e.sh: blocked countries, asking before a new program connects, and the VPN guard. The
# other computer has a private address, one in a country, and one behind an interface that stands in
# for a VPN.
echo '{"geoip_auto_download": false}' > /etc/nettle/config.json; systemctl daemon-reload; systemctl start nettled; wait_ready
check "Service starts under systemd" $? "$(systemctl is-active nettled)"
old=/usr/local/bin/nettle-test-old new=/usr/local/bin/nettle-test-new
# Nettle must not see this one before asking is on.
fresh=/usr/local/bin/nettle-test-idle
data=/var/lib/nettle
write_server "$web/server.py"
make_network
ip addr add 198.51.100.1/24 dev nt0; ip -n nettle-test addr add 198.51.100.2/24 dev nt1
ip addr add 2001:db8:1::1/64 dev nt0 nodad 2> /dev/null; ip -n nettle-test addr add 2001:db8:1::2/64 dev nt1 nodad 2> /dev/null
make_vpn() {
    ip link add nettle-vpn type veth peer name vpn1 netns nettle-test
    ip addr add 203.0.113.1/24 dev nettle-vpn; ip link set nettle-vpn up
    ip -n nettle-test addr add 203.0.113.2/24 dev vpn1; ip -n nettle-test link set vpn1 up
}
make_vpn
ip netns exec nettle-test python3 "$web/server.py" :: 8124 & remote=$!
trap 'kill $server $remote 2> /dev/null; systemctl stop nettled; ip netns del nettle-test; ip link del nettle-wg 2> /dev/null' EXIT
sleep 1
far=http://198.51.100.2:8124 lan=http://10.99.0.2:8124 far6="http://[2001:db8:1::2]:8124" vpn=http://203.0.113.2:8124
get() { "$1" -s -o /dev/null --max-time "${3:-3}" "${2:-$far/1}"; }
# Prints how curl ended, and how long it took in milliseconds.
try() { local start code; start=$(date +%s%N); get "$@"; code=$?; echo "$code $((($(date +%s%N) - start) / 1000000))"; }
# Forgets earlier starts, because systemd gives up after five in ten seconds.
start() { systemctl reset-failed nettled 2> /dev/null; systemctl start nettled; wait_ready; }
restart() { systemctl stop nettled; start; }
# Tries for some seconds, for what the service notices by itself.
soon() { local end=$((SECONDS + $1)); shift; until "$@"; do [ $SECONDS -lt $end ] || return 1; sleep 0.3; done; }
fails() { ! "$@"; }
get $new && get $old && get $new "$lan/1" && get $new "$vpn/1"; check "Test network works" $? "ok"
get $new "$far6/1" && six=yes || six=""

# --- Countries ---
out=$(nettle countries block CN 2>&1); code=$?
check "Without country data nothing is blocked" "$([ $code = 1 ] && [[ $out == *geoip_auto_download* ]] && get $new; echo $?)" "$out"
# A country list with two networks, in the format of the real one. As in nettle-core/src/geoip.rs.
mkdir -p $data/geo
python3 - $data/geo/dbip-country-lite.mmdb <<'PY'
import ipaddress, sys
nodes, records = [[None, None]], b""
for network, code in (("198.51.100.0/24", b"CN"), ("2001:db8:1::/48", b"CN")):
    network = ipaddress.ip_network(network)
    bits, depth = int(network.network_address), network.prefixlen + (96 if network.version == 4 else 0)
    node = 0
    for level in range(depth):
        side = bits >> (127 - level) & 1
        if level + 1 == depth:
            nodes[node][side] = ("record", len(records))
        else:
            if nodes[node][side] is None:
                nodes.append([None, None]); nodes[node][side] = ("node", len(nodes) - 1)
            node = nodes[node][side][1]
    records += b"\xe1\x47country\xe1\x48iso_code\x42" + code
count, out = len(nodes), b""
for slot in (slot for node in nodes for slot in node):
    kind, at = slot or ("node", count)
    out += (at if kind == "node" else count + 16 + at).to_bytes(4, "big")
out += bytes(16) + records + b"\xab\xcd\xefMaxMind.com\xe9\x4anode_count\xc4" + count.to_bytes(4, "big")
out += b"\x4brecord_size\xa1\x20\x4aip_version\xa1\x06\x4ddatabase_type\x44Test\x49languages\x01\x04\x42en"
out += b"\x5bbinary_format_major_version\xa1\x02\x5bbinary_format_minor_version\xa0"
out += b"\x4bbuild_epoch\x01\x02\x07\x4bdescription\xe1\x42en\x44Test"
open(sys.argv[1], "wb").write(out)
PY
restart
$new -s -N --limit-rate 1M --max-time 15 -o "$web/open" "$far/50" & open=$!
received() { ss -tinpHO | grep "pid=$open," | grep -o 'bytes_received:[0-9]*' | cut -d: -f2; }
sleep 2; out=$(nettle countries block cn 2>&1); check "Block a country" $? "$(head -2 <<< "$out")"
sleep 0.5; size=$(received)
read -r code took <<< "$(try $new)"
check "It fails at once" "$([ "$code" != 0 ] && [ "$took" -lt 1000 ]; echo $?)" "curl error $code after $took ms"
get $new "$lan/1" && get $new "$vpn/1" && get $new http://127.0.0.1:8123/file
check "Other addresses, the local network, and this computer work" $? "ok"
if [ -n "$six" ]; then fails get $new "$far6/1"; check "Also over IPv6" $? "refused"; else skip "Also over IPv6" "it does not work here"; fi
sleep 2; later=$(received)
check "Open connection stops" "$([ "${size:-0}" -gt 500000 ] && [ "$later" = "$size" ]; echo $?)" "$size bytes received when blocked, $later later"
kill $open 2> /dev/null; wait $open 2> /dev/null
out=$(ask "[(b['code'], b['count'] > 0) for b in v['blocked_today']]" countries)
check "Counted by country" "$([ "$out" = "[('CN', True)]" ]; echo $?)" "$out"
nettle countries except $old > /dev/null; get $old; first=$?; get $new; second=$?
check "An exception counts for one program" "$([ $first = 0 ] && [ $second != 0 ]; echo $?)" "curl error $first and $second"
nettle countries except nettle-test-old --remove > /dev/null; fails get $old; check "Exception removed" $? "ok"
# The list is made anew each time, and there is no moment without it.
touch "$web/changing"
(while [ -e "$web/changing" ]; do get $new "$far/1" 1 && echo through || echo refused; done) > "$web/tries" & tries=$!
for _ in $(seq 10); do nettle countries block RU > /dev/null; nettle countries unblock RU > /dev/null; done
rm "$web/changing"; wait $tries; leaks=$(grep -c through "$web/tries")
check "No gap while the list changes" "$([ "$leaks" = 0 ] && [ -s "$web/tries" ]; echo $?)" "$leaks of $(wc -l < "$web/tries") tries got through"
restart; fails get $new; check "Still blocked after a restart" $? "$(nettle countries | head -1)"
nettle countries off > /dev/null; get $new; check "Off" $? "$(nettle countries | head -1)"

# --- Ask ---
out=$(nettle ask on 2>&1); check "Turn on asking" $? "$(head -1 <<< "$out")"
get $old && get $new; check "Known programs go on working" $? "ok"
read -r code took <<< "$(try $fresh)"
check "A new program is refused at once" "$([ "$code" != 0 ] && [ "$took" -lt 1000 ]; echo $?)" "curl error $code after $took ms"
get $fresh "$lan/1" && get $fresh http://127.0.0.1:8123/file; check "It can use the local network" $? "ok"
question="next(((q['remote_ip'], q['port'], q['protocol'], q['country']) for q in v['waiting'] if q['path'] == '$fresh'), None)"
waits() { [ "$(ask "$question" ask)" != None ]; }
soon 3 waits; out=$(ask "$question" ask)
check "It waits for an answer" "$([ "$out" = "('198.51.100.2', 8124, 'tcp', 'CN')" ]; echo $?)" "$out"
nettle ask; nettle status
out=$(bridge "[q['name'] for q in r[1]['ok']['questions']], r[2].get('error'), r[3].get('error'), 'ok' in r[4]" --read-only \
    '{"cmd":"alerts","limit":50}' '{"cmd":"ask_set","mode":"off"}' "{\"cmd\":\"ask_answer\",\"path\":\"$fresh\",\"allow\":true,\"for\":\"always\"}" '{"cmd":"ask"}')
view="This connection is view only."
check "View only sees the question and cannot answer" "$([[ $out == *"nettle-test-idle"*"] $view $view True" ]]; echo $?)" "$out"

cp "$(readlink -f "$(command -v python3)")" /usr/local/bin/nettle-test-udp; export PYTHONHOME=/usr
send() { # address, "connect" or nothing
    /usr/local/bin/nettle-test-udp -c "
import socket, sys
s = socket.socket(socket.AF_INET6 if ':' in sys.argv[1] else socket.AF_INET, socket.SOCK_DGRAM)
to = (sys.argv[1], 9999)
if len(sys.argv) > 2: s.connect(to); s.send(b'x')
else: s.sendto(b'x', to)" "$@" 2> /dev/null
}
fails send 198.51.100.2; first=$?; fails send 198.51.100.2 connect; second=$?; fails send ::ffff:198.51.100.2; third=$?; send 10.99.0.2; local=$?
check "UDP is refused too" "$([ "$first$second$third$local" = 0000 ]; echo $?)" "without connecting $first, connected $second, IPv4 in IPv6 $third, local network $local"

nettle ask allow nettle-test-idle > /dev/null; get $fresh; check "Allowed" $? "$(nettle ask | grep nettle-test-idle)"
cp "$(command -v curl)" "$web/newer"; mv "$web/newer" $fresh
soon 5 get $fresh; check "Still allowed after an update of the program" $? "ok"
nettle ask block $fresh > /dev/null; sleep 0.5; fails get $fresh; check "Blocked" $? "$(nettle ask | grep nettle-test-idle)"
restart; fails get $fresh; first=$?; get $old; second=$?
check "The answers survive a restart" "$([ $first = 0 ] && [ $second = 0 ]; echo $?)" "$(nettle ask | grep nettle-test-idle)"
nettle ask forget $fresh > /dev/null; fails get $fresh && soon 3 waits
check "Forgotten, so it is asked again" $? "$(ask "$question" ask)"
systemctl kill -s KILL nettled; sleep 1; get $fresh; check "Nothing is refused while Nettle is down" $? "ok"
sleep 7; wait_ready; fails get $fresh; check "It returns after a crash" $? "$(systemctl is-active nettled)"

# --- Locked ---
getent group nettle > /dev/null || groupadd --system nettle
useradd -m -G nettle child; restart; nettle lock on > /dev/null 2>&1
bad=""
for command in "ask off" "ask allow $fresh" "countries block RU" "countries off" "vpn-guard on --adapter nettle-vpn"; do
    # shellcheck disable=SC2086 # The words are separate arguments.
    out=$(sudo -u child nettle $command 2>&1); [[ $out == *"Nettle is locked on this PC."* ]] || bad+="$command: $out "
done
out=$(sudo -u child nettle ask); check "Locked: it can be seen and not changed" "$([ -z "$bad" ] && [[ $out == "New programs cannot"* ]]; echo $?)" "${bad:-ok}"
nettle lock off > /dev/null
nettle ask off > /dev/null; get $fresh; check "Asking is off" $? "$(nettle ask | head -1)"

# --- VPN guard ---
# The machine must not lose its connection to GitHub meanwhile.
free=()
while read -r pid; do
    program=$(readlink "/proc/$pid/exe") && [ -f "$program" ] && free+=(--program "$program")
done < <(pgrep -f 'Runner\.(Listener|Worker)|hosted-compute-agent|provjobd|waagent')
lookup() { resolvectl flush-caches 2> /dev/null; timeout 6 getent ahostsv4 example.com > /dev/null; }
lookup && names=yes || names=""
is_down() { [ "$(ask "v['blocking']" vpn-guard)" = True ]; }
command -v wg > /dev/null || timeout 60 apt-get install -y -q wireguard-tools > /dev/null 2>&1
guard() { nettle vpn-guard on "$@" "${free[@]}" 2>&1; }
out=$(guard --adapter nettle-vpn); check "Turn on the VPN guard" $? "$(head -1 <<< "$out")"
get $new "$vpn/1"; first=$?; get $new; second=$?; get $new "$lan/1"; third=$?
check "Only through the VPN" "$([ $first = 0 ] && [ $second != 0 ] && [ $third = 0 ]; echo $?)" "VPN $first, outside $second, local network $third"
if [ -n "$six" ]; then fails get $new "$far6/1"; check "No leak over IPv6" $? "refused"; else skip "No leak over IPv6" "it does not work here"; fi
if [ -n "$names" ]; then fails lookup; check "No names outside the VPN" $? "refused"; else skip "No names outside the VPN" "no names here"; fi
ip link set nettle-vpn down; soon 3 is_down
read -r code took <<< "$(try $new)"
check "Blocked when the VPN is down" "$([ "$code" != 0 ] && [ "$took" -lt 1000 ]; echo $?)" "curl error $code after $took ms, $(nettle status | grep -i vpn)"
[ -z "$names" ] || { soon 15 lookup; check "Names work while the VPN is down" $? "ok"; }
ip link del nettle-vpn; sleep 0.5; fails get $new; first=$?; make_vpn
soon 5 get $new "$vpn/1"; second=$?; fails get $new; third=$?
check "The interface is made again" "$([ "$first$second$third" = 000 ]; echo $?)" "gone $first, back $second, outside $third"
restart; get $new "$vpn/1"; first=$?; fails get $new; second=$?
check "Also after a restart" "$([ "$first$second" = 00 ]; echo $?)" "VPN $first, outside $second"
guard --adapter nettle-vpn --program $old --no-lan > /dev/null
get $old; first=$?; fails get $new; second=$?; fails get $new "$lan/1"; third=$?
check "A program of the VPN, and no local network" "$([ "$first$second$third" = 000 ]; echo $?)" "program $first, others $second, local network $third"
systemctl kill -s KILL nettled; sleep 1; get $new; check "The computer is online after a crash" $? "ok"
sleep 7; wait_ready; fails get $new; check "The guard returns" $? "$(systemctl is-active nettled)"

# WireGuard sends its packets from the kernel, without a program.
modprobe wireguard 2> /dev/null
if command -v wg > /dev/null && ip link add nettle-wg type wireguard 2> /dev/null; then
    # WireGuard keeps its UDP socket in the namespace where the interface was created.
    ip -n nettle-test link add wg1 type wireguard
    (umask 077; wg genkey > "$web/a"; wg genkey > "$web/b")
    wg set nettle-wg private-key "$web/a" peer "$(wg pubkey < "$web/b")" allowed-ips 192.0.2.0/24 endpoint 198.51.100.2:51820
    ip netns exec nettle-test wg set wg1 listen-port 51820 private-key "$web/b" peer "$(wg pubkey < "$web/a")" allowed-ips 192.0.2.0/24
    ip addr add 192.0.2.1/24 dev nettle-wg; ip link set nettle-wg up
    ip -n nettle-test addr add 192.0.2.2/24 dev wg1; ip -n nettle-test link set wg1 up
    # Without the program from before: a new interface starts with none.
    nettle vpn-guard off > /dev/null; guard --adapter nettle-wg > /dev/null
    soon 10 get $new http://192.0.2.2:8124/1; first=$?; fails get $new; second=$?
    check "WireGuard" "$([ "$first$second" = 00 ]; echo $?)" "tunnel $first, outside $second"
else skip "WireGuard" "not available here"; fi

# --- Panic, stop, and a damaged file ---
nettle countries on > /dev/null; nettle ask on > /dev/null 2>&1; nettle status; nettle vpn-guard
out=$(nettle panic); get $new; code=$?
state=$(ask "(v['blocked_countries'], v['ask'], v['vpn_guard'])" status) kept=$(ask "v['codes']" countries)
check "Panic turns all of it off and keeps the settings" "$([ $code = 0 ] && [ "$state" = "(0, False, False)" ] && [ "$kept" = "['CN']" ]; echo $?)" "$out"
restart; get $new; check "Also after a restart" $? "ok"
nettle countries on > /dev/null; guard --adapter nettle-none > /dev/null
fails get $new; first=$?; systemctl stop nettled; get $new; second=$?
check "Stopping the service unblocks" "$([ "$first$second" = 00 ]; echo $?)" "blocked $first, stopped $second"
echo '{"enabled": tr' > $data/vpn-guard.json; echo '{"on": tr' > $data/ask.json; start; get $new "$vpn/1"; first=$?
out=$(nettle ask; nettle vpn-guard)
check "Damaged files are reported and block nothing" "$([ $first = 0 ] && [ "$(grep -c 'cannot be read' <<< "$out")" = 2 ]; echo $?)" "$(grep 'cannot be read' <<< "$out")"
nettle panic > /dev/null
