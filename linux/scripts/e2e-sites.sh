# shellcheck shell=bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of e2e.sh: blocked websites. The other computer is a DNS server with a private address, one on
# the internet, and one behind an interface that stands in for a VPN. No question goes to the real one.
echo '{"geoip_auto_download": false}' > /etc/nettle/config.json; systemctl daemon-reload; systemctl start nettled; wait_ready
check "Service starts under systemd" $? "$(systemctl is-active nettled)"
data=/var/lib/nettle
for name in py other fresh; do cp "$(readlink -f "$(command -v python3)")" "/usr/local/bin/nettle-test-$name"; done
py=/usr/local/bin/nettle-test-py other=/usr/local/bin/nettle-test-other
# Nettle must not see this one before asking is on.
fresh=/usr/local/bin/nettle-test-fresh
export PYTHONHOME=/usr
write_server "$web/server.py"
make_network
ip addr add 198.51.100.1/24 dev nt0; ip -n nettle-test addr add 198.51.100.2/24 dev nt1
ip addr add 2001:db8:1::1/64 dev nt0 nodad 2> /dev/null; ip -n nettle-test addr add 2001:db8:1::2/64 dev nt1 nodad 2> /dev/null
ip link add nettle-vpn type veth peer name vpn1 netns nettle-test
ip addr add 203.0.113.1/24 dev nettle-vpn; ip link set nettle-vpn up
ip -n nettle-test addr add 203.0.113.2/24 dev vpn1; ip -n nettle-test link set vpn1 up
lan=10.99.0.2 far=198.51.100.2 far6=2001:db8:1::2 vpn=203.0.113.2

# Every name exists. The first part says how the server answers: big, slow, odd or web.
cat > "$web/dns.py" <<'PY'
import socket, struct, sys, threading, time
log = open(sys.argv[1], "a", buffering=1)
def answer(q, tcp, port):
    at, labels = 12, []
    while q[at]: labels.append(q[at + 1:at + 1 + q[at]].decode()); at += 1 + q[at]
    kind = struct.unpack(">H", q[at + 1:at + 3])[0]; end = at + 5
    room = 65535 if tcp else 512
    if q[10:12] != b"\0\0": room = max(room, struct.unpack(">H", q[end + 3:end + 5])[0])
    log.write("%s %s %d %d\n" % (".".join(labels), "tcp" if tcp else "udp", port, q[0] << 8 | q[1]))
    if labels[0] == "slow": time.sleep(2)
    data = b""
    if labels[0] == "big" and kind == 16: data = (b"\xff" + b"x" * 255) * 12
    elif kind == 1: data = socket.inet_aton("10.99.0.2" if labels[0] == "web" else "192.0.2.7")
    record = b"\xc0\x0c" + struct.pack(">HHIH", kind, 1, 1, len(data)) + data if data else b""
    def message(id, flags, record):
        return id + flags + struct.pack(">HHHH", 1, 1 if record else 0, 0, 0) + q[12:end] + record
    full = message(q[:2], b"\x81\x80", record)
    if len(full) > room: full = message(q[:2], b"\x83\x80", b"")
    wrong = message(bytes([q[0] ^ 1, q[1]]), b"\x81\x80", record.replace(b"\xc0\x00\x02\x07", b"\x0a\x42\x42\x42"))
    return ([wrong] if labels[0] == "odd" else []) + [full]
def udp(s):
    while True:
        q, who = s.recvfrom(65535)
        def reply(q=q, who=who):
            for a in answer(q, False, who[1]): s.sendto(a, who)
        threading.Thread(target=reply, daemon=True).start()
def exact(c, n):
    data = b""
    while len(data) < n:
        more = c.recv(n - len(data))
        if not more: raise EOFError
        data += more
    return data
def stream(c, who):
    try:
        while True:
            a = answer(exact(c, struct.unpack(">H", exact(c, 2))[0]), True, who[1])[-1]
            c.sendall(struct.pack(">H", len(a)) + a)
    except (EOFError, OSError): c.close()
def tcp(s):
    while True: threading.Thread(target=stream, args=s.accept(), daemon=True).start()
for address in sys.argv[2:]:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    for kind, serve in ((socket.SOCK_DGRAM, udp), (socket.SOCK_STREAM, tcp)):
        s = socket.socket(family, kind); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((address, 53))
        if kind == socket.SOCK_STREAM: s.listen(16)
        threading.Thread(target=serve, args=(s,), daemon=True).start()
threading.Event().wait()
PY
# Prints the address or the size of the answer, or what went wrong.
cat > "$web/lookup.py" <<'PY'
import socket, struct, sys
server, name, how = (sys.argv[1:] + ["send"])[:3]
kind, edns = (16 if name.startswith("big.") else 1), how == "edns"
q = struct.pack(">HHHHHH", 4242, 0x100, 1, 0, 0, int(edns))
q += b"".join(bytes([len(p)]) + p.encode() for p in name.split(".")) + b"\0" + struct.pack(">HH", kind, 1)
if edns: q += b"\0" + struct.pack(">HHIH", 41, 4096, 0, 0)
family = socket.AF_INET6 if ":" in server else socket.AF_INET
s = socket.socket(family, socket.SOCK_STREAM if how == "tcp" else socket.SOCK_DGRAM); s.settimeout(4)
try:
    if how == "tcp":
        s.connect((server, 53)); s.sendall(struct.pack(">H", len(q)) + q)
        f = s.makefile("rb"); a = f.read(struct.unpack(">H", f.read(2))[0])
    elif how == "connect":
        s.connect((server, 53)); s.send(q); a = s.recv(65535)
    else:
        s.sendto(q, (server, 53)); a, who = s.recvfrom(65535)
        if who[:2] != (server, 53): sys.exit(print("answer from", *who[:2]))
except socket.timeout: sys.exit(print("timeout"))
except OSError as e: sys.exit(print("refused", e.errno))
if a[:2] != q[:2]: print("wrong id")
elif a[2] & 2: print("truncated")
elif kind == 16: print(len(a))
elif a[6:8] == b"\0\0": print("nothing", a[3] & 15)
else: print(socket.inet_ntoa(a[len(q) - 11 * edns:][12:16]))
PY
ip netns exec nettle-test python3 "$web/dns.py" "$web/questions" $lan $far $vpn $far6 & remote=$!
ip netns exec nettle-test python3 "$web/server.py" $lan 8124 & pages=$!
trap 'systemctl kill -s CONT nettled 2> /dev/null; kill $server $remote $pages 2> /dev/null; systemctl stop nettled; ip netns del nettle-test' EXIT
sleep 1
real=192.0.2.7 none=0.0.0.0
look() { "$py" "$web/lookup.py" "$@"; }
soon() { local end=$((SECONDS + $1)); shift; until "$@"; do [ $SECONDS -lt $end ] || return 1; sleep 0.3; done; }
gets() { local want=$1; shift; [ "$(look "$@")" = "$want" ]; }
start() { systemctl reset-failed nettled 2> /dev/null; systemctl start nettled; wait_ready; }
asked() { grep -c "^$1 " "$web/questions"; } # name
same() { [ "$1" = "$2" ]; echo $?; }
out="$(look $lan a.blocked-site.com) $(look $far a.blocked-site.com tcp)"
check "Test network works" "$(same "$out" "$real $real")" "$out"
gets $real $far6 a.blocked-site.com && six=yes || six=""

# --- Your own list ---
out=$(nettle sites block https://www.blocked-site.com/page 2>&1); check "Block a website" $? "$out"
out=$(ask "(v['available'], v['error'], v['blocked'])" sites)
check "This kernel can do it" "$(same "$out" "(True, None, ['blocked-site.com'])")" "$out"
# Nettle finds the server when a program asks it.
soon 5 gets $none $lan blocked-site.com; check "It has no address any more" $? "$(look $lan blocked-site.com)"
before=$(asked m.blocked-site.com)
out="$(look $lan m.blocked-site.com) $(look $lan m.blocked-site.com connect) $(look $lan m.blocked-site.com tcp) $(look $lan m.blocked-site.com edns)"
check "Names below it, also connected, over TCP and with EDNS" "$(same "$out $(asked m.blocked-site.com)" "$none $none $none $none $before")" "$out"
out="$(look $lan notblocked-site.com) $(look $lan free-site.com connect) $(look $lan free-site.com tcp) $(look $lan free-site.com edns)"
check "Other names are answered, from the right address" "$(same "$out" "$real $real $real $real")" "$out"
if [ -n "$six" ]; then
    soon 5 gets $none $far6 blocked-site.com; out="$(look $far6 blocked-site.com tcp) $(look $far6 free-site.com) $(look $far6 free-site.com connect) $(look $far6 free-site.com tcp)"
    check "Also over IPv6" "$(same "$out" "$none $real $real $real")" "$out"
else skip "Also over IPv6" "it does not work here"; fi

out="$(look $lan big.free-site.com) $(look $lan big.free-site.com edns) $(look $lan big.free-site.com tcp)"
check "Large answers" "$([[ $out =~ ^truncated\ 3[0-9]{3}\ 3[0-9]{3}$ ]]; echo $?)" "$out"
start_time=$(date +%s%N); look $lan slow.free-site.com > "$web/slow" & slow=$!
sleep 0.3; out=$(look $lan free-site.com); took=$((($(date +%s%N) - start_time) / 1000000)); wait $slow
check "A slow answer holds up nobody" "$([ "$out $(cat "$web/slow")" = "$real $real" ] && [ $took -lt 1900 ]; echo $?)" "slow $(cat "$web/slow"), other $out after $took ms"
out=$(look $lan odd.free-site.com); check "An answer with a wrong id is ignored" "$(same "$out" $real)" "$out"
for _ in 1 2 3 4 5; do look $lan ids.free-site.com connect > /dev/null; done
out="$(grep '^ids\.' "$web/questions" | cut -d' ' -f3 | sort -u | wc -l) $(grep '^ids\.' "$web/questions" | cut -d' ' -f4 | sort -u | wc -l)"
check "Each question has its own port and id" "$([ "${out% *}" -ge 3 ] && [ "${out#* }" -ge 4 ]; echo $?)" "of 5 questions: $out"

# As programs do it. Only this one sees the other settings.
echo "nameserver $lan" > "$web/resolv.conf"
page() { unshare -m bash -c 'mount --bind "$1" "$(readlink -f /etc/resolv.conf)" && exec /usr/local/bin/nettle-test-old -s -o /dev/null --max-time 5 "http://$2:8124/1"' - "$web/resolv.conf" "$1"; }
page web.free-site.com; first=$?; page web.blocked-site.com; second=$?
check "A program that looks up names" "$([ $first = 0 ] && [ $second != 0 ]; echo $?)" "curl error $first, blocked $second"
sleep 2; out=$(ask "sorted({(c['domain'], c['domain_source']) for c in v['connections'] if c['remote_port'] == 8124})" connections nettle-test-old)
check "Nettle still learns names from the answers" "$([[ $out == *"'web.free-site.com', 'dns-query'"* ]]; echo $?)" "$out"
out=$(ask "sorted({c['app'] for c in v['connections'] if c['remote_port'] == 53 and c['remote_addr'] == '$lan'})" connections)
check "Questions count for the program that asks" "$([[ $out == *nettle-test-py* && $out != *nettled* ]]; echo $?)" "$out"

nettle sites; nettle status
out=$(ask "(next(((r['count'] > 0, r['reason'], r['entry']) for r in v['recent'] if r['name'] == 'm.blocked-site.com'), None), v['blocked_today'] > 2)" sites)
check "Blocked names are listed" "$(same "$out" "((True, 'user', 'blocked-site.com'), True)")" "$out"
nettle sites allow m.blocked-site.com > /dev/null; out="$(look $lan m.blocked-site.com) $(look $lan x.blocked-site.com)"
check "Allow a part of it" "$(same "$out" "$real $none")" "$out"
nettle sites remove blocked-site.com > /dev/null; out=$(look $lan x.blocked-site.com); check "Remove it" "$(same "$out" $real)" "$out"
out=$(nettle sites block co.uk 2>&1); check "Something that is not a website is refused" "$([ $? = 1 ] && [[ $out == *co.uk* ]]; echo $?)" "$out"

# --- Block lists, encrypted DNS, schedule ---
# A copy from today, so nothing is downloaded.
mkdir -p $data/lists; printf 'ads-site.com\ntracker-site.com\n' > $data/lists/ads.txt
echo "{\"etag\": null, \"checked\": $(date +%s), \"domains\": 2}" > $data/lists/ads.json
nettle sites list on ads > /dev/null
ready() { [ "$(ask "next((l['state'], l['domains'], l['error']) for l in v['lists'] if l['id'] == 'ads')" sites)" = "('ready', 2, None)" ]; }
soon 5 ready; out="$(look $lan x.ads-site.com) $(nettle sites check x.ads-site.com)"
check "A block list" "$(same "$out" "$none x.ads-site.com is blocked: block list ads")" "$out"
nettle sites allow ads-site.com > /dev/null; out="$(look $lan x.ads-site.com) $(look $lan tracker-site.com)"
check "An exception from the list" "$(same "$out" "$real $none")" "$out"
before=$(look $lan dns.google); nettle sites encrypted-dns on > /dev/null
out="$before, then $(look $lan dns.google) $(look $lan use-application-dns.net)"
check "Encrypted DNS" "$(same "$out" "$real, then $none nothing 3")" "$out"
nettle sites off > /dev/null; out="$(look $lan tracker-site.com) $(look $lan dns.google)"
check "Off" "$(same "$out" "$real $real")" "$out"
out=$(nettle auto add block --site timed-site.com --days mon-sun 2>&1); check "Add a rule by time" $? "$out"
id=$(ask "v['rules'][-1]['id']" auto)
soon 5 gets $none $lan timed-site.com; out="$(look $lan timed-site.com) $(look $lan tracker-site.com) $(nettle sites check timed-site.com)"
check "It works while the rest is off" "$(same "$out" "$none $real timed-site.com is blocked: automatic rule, timed-site.com")" "$out"
nettle auto rm "$id" > /dev/null; soon 5 gets $real $lan timed-site.com; check "The rule is gone" $? "$(look $lan timed-site.com)"

# --- Together with the rest ---
nettle sites block blocked-site.com > /dev/null; soon 5 gets $none $far blocked-site.com; check "On again, for a server on the internet" $? "ok"
# This copy has never run, so Nettle needs its full path to register it.
nettle block "$other" > /dev/null
check "Block the DNS client before its first lookup" $? "$other"
out="$("$other" "$web/lookup.py" $far one.free-site.com) $("$other" "$web/lookup.py" $far one.free-site.com tcp) $("$other" "$web/lookup.py" $far one.free-site.com connect)"
check "A blocked program asks nothing through Nettle" "$([[ $out != *192.* ]] && [ "$(asked one.free-site.com)" = 0 ]; echo $?)" "$out"
nettle unblock "$other" > /dev/null
nettle ask on > /dev/null 2>&1
out="$("$fresh" "$web/lookup.py" $far two.free-site.com) $("$fresh" "$web/lookup.py" $far two.free-site.com tcp)"
check "Neither does a program that waits for an answer" "$([[ $out != *192.* ]] && [ "$(asked two.free-site.com)" = 0 ]; echo $?)" "$out"
out=$(ask "[(q['remote_ip'], q['port']) for q in v['waiting'] if q['path'] == '$fresh']" ask)
check "The question names the real server" "$(same "$out" "[('$far', 53)]")" "$out"
gets $real $far free-site.com; check "Known programs go on working" $? "ok"
nettle ask off > /dev/null
# The machine must not lose its connection to GitHub meanwhile.
free=()
while read -r pid; do
    program=$(readlink "/proc/$pid/exe") && [ -f "$program" ] && free+=(--program "$program")
done < <(pgrep -f 'Runner\.(Listener|Worker)|hosted-compute-agent|provjobd|waagent')
soon 5 gets $none $vpn blocked-site.com
nettle vpn-guard on --adapter nettle-vpn "${free[@]}" > /dev/null; check "Turn on the VPN guard" $? "ok"
out=""
for server_ip in $far $lan; do for how in send connect tcp; do out+="$(look $server_ip three.free-site.com $how) "; done; done
check "No question leaves outside the VPN" "$([[ $out != *192.* ]] && [ "$(asked three.free-site.com)" = 0 ]; echo $?)" "$out"
out="$(look $vpn free-site.com) $(look $vpn free-site.com tcp) $(look $vpn blocked-site.com)"
check "Through the VPN they do" "$(same "$out" "$real $real $none")" "$out"
nettle vpn-guard off > /dev/null

# --- Lock, view only ---
getent group nettle > /dev/null || groupadd --system nettle
useradd -m -G nettle child; systemctl stop nettled; start; nettle lock on > /dev/null 2>&1
out=$(sudo -u child nettle sites off 2>&1; sudo -u child nettle sites allow blocked-site.com 2>&1)
check "Locked: it cannot be changed" "$([ "$(grep -c 'Nettle is locked on this PC.' <<< "$out")" = 2 ]; echo $?)" "$out"
out=$(sudo -u child nettle sites check blocked-site.com); check "Locked: it can be seen" "$([[ $out == *"is blocked"* ]]; echo $?)" "$out"
nettle lock off > /dev/null
out=$(bridge "r[1]['ok']['blocked'], r[2]['ok']['blocked'], r[3].get('error')" --read-only '{"cmd":"sites"}' \
    '{"cmd":"sites_check","name":"blocked-site.com"}' '{"cmd":"sites_set","enabled":false,"blocked":[],"allowed":[],"lists":[],"block_encrypted_dns":false}')
check "View only" "$(same "$out" "['blocked-site.com'] True This connection is view only.")" "$out"

# --- Names always work when Nettle does not ---
soon 5 gets $none $lan blocked-site.com; check "Blocked after a restart" $? "$(look $lan blocked-site.com)"
systemctl kill -s STOP nettled; sleep 4
out="$(look $lan free-site.com) $(look $lan blocked-site.com tcp)"; systemctl kill -s CONT nettled
check "Nothing is blocked while Nettle hangs" "$(same "$out" "$real $real")" "$out"
wait_ready; soon 10 gets $none $lan blocked-site.com; check "It works again after that" $? "$(systemctl is-active nettled)"
systemctl kill -s KILL nettled; sleep 0.5; out="$(look $lan free-site.com) $(look $lan blocked-site.com)"
check "Names work after a crash" "$(same "$out" "$real $real")" "$out"
sleep 7; wait_ready; soon 5 gets $none $lan blocked-site.com; check "Blocking returns" $? "$(systemctl is-active nettled)"
systemctl stop nettled; out="$(look $lan free-site.com) $(look $lan blocked-site.com)"
check "Stopping the service unblocks" "$(same "$out" "$real $real")" "$out"
start; soon 5 gets $none $lan blocked-site.com; out=$(nettle panic); code=$(look $lan blocked-site.com)
check "Panic unblocks and keeps the list" "$(same "$code $(ask "(v['enabled'], v['blocked'])" sites)" "$real (False, ['blocked-site.com'])")" "$out"
out=$(journalctl -u nettled --no-pager | grep -c -E '(blocked|free|ads|tracker|timed)-site\.com'); log=$(nettle log --json | grep -c -E '(blocked|ads|timed)-site\.com')
check "No website is in the log" "$(same "$out $log" "0 0")" "lines: $out, changes: $log"
systemctl stop nettled; echo '{"enabled": tr' > $data/sites.json; start; out=$(nettle sites)
check "A damaged file is reported and blocks nothing" "$([[ $out == *"cannot be read"* ]] && gets $real $lan blocked-site.com; echo $?)" "$(grep 'cannot be read' <<< "$out")"
nettle panic > /dev/null
