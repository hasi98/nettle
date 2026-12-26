# shellcheck shell=bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of e2e.sh: who is behind the traffic, and the ways to get the numbers out.
far=http://10.99.0.2:8124 user=nettle-user box=nettle-test-box
work=$(mktemp -d)
echo '{"geoip_auto_download": false, "metrics_listen": "127.0.0.1:9477"}' > /etc/nettle/config.json
cp "$(readlink -f "$(command -v python3)")" /usr/local/bin/nettle-test-py; export PYTHONHOME=/usr
cp "$(command -v curl)" /usr/local/bin/$box; cp "$(command -v curl)" "/usr/local/bin/=nettle-test"
useradd -m $user
write_server "$work/server.py"; chmod 755 "$work"

# --- A database made by version 0.1, whose schema is number 6 ---
python3 - crates/nettle-core/src/storage.rs crates/nettle-core/src/device_storage.rs <<'PY'
import os, re, sqlite3, sys, time
code = "".join(open(path).read() for path in sys.argv[1:])
os.umask(0o077); os.makedirs("/var/lib/nettle", exist_ok=True)
db = sqlite3.connect("/var/lib/nettle/nettle.db")
now = int(time.time()); today = now // 86400 * 86400; old, older = today - 4 * 86400 + 43200, today - 20 * 86400
for version in range(1, 7):
    sql = re.search(r'MIGRATION_V%d_SQL: &str = r#"(.*?)"#' % version, code, re.S)[1]
    db.executescript(sql.replace("unixepoch('now')", str(older))) # Unknown to the sqlite of Ubuntu 22.04.
path = "/usr/local/bin/nettle-test-history"
db.execute("INSERT INTO apps(id, exe_path, name, first_seen, last_seen, known_since) VALUES(1, ?, 'nettle-test-history', ?, ?, ?)", (path, older, old, older))
db.execute("INSERT INTO usage_1d VALUES(1, ?, 5000000, 50000)", (older,))
db.execute("INSERT INTO usage_1m VALUES(1, ?, 3000000, 30000)", (old,))
for direction, down, up in ("in", 3000000, 0), ("out", 0, 30000):
    db.execute("INSERT INTO connections(app_id, day_ts, direction, proto, remote_addr, remote_port, first_seen, last_seen, bytes_down, bytes_up)"
               " VALUES(1, ?, ?, 'tcp', '203.0.113.9', 443, ?, ?, ?, ?)", (old - 43200, direction, old, old, down, up))
db.execute("PRAGMA user_version = 6"); db.commit()
PY
systemctl daemon-reload; systemctl start nettled; wait_ready
check "Service starts with a database of version 0.1" "$(systemctl is-active -q nettled; echo $?)" "$(systemctl is-active nettled)"
old="next(((a['bytes_down'], a['bytes_up']) for a in v['apps'] if a['name'] == 'nettle-test-history'), None)"
week=$(ask "$old" usage --days 7) month=$(ask "$old" usage --days 30)
check "Old history is kept" "$([ "$week $month" = "(3000000, 30000) (8000000, 80000)" ]; echo $?)" "7 days $week, 30 days $month"
host=$(ask "[(r['bytes_down'], r['bytes_up']) for r in v['rows'] if r['key'] == '203.0.113.9']" usage --by host --days 7)
port=$(ask "[r['key'] for r in v['rows'] if r['bytes_down'] == 3000000]" usage --by port --days 7)
check "Old connections are kept as outgoing" "$([ "$host $port" = "[(3000000, 30000)] ['443']" ]; echo $?)" "host $host, port $port"

# --- Traffic of a service, a user, a server and a container at the same time ---
make_network
ip netns exec nettle-test python3 "$work/server.py" 10.99.0.2 8124 & remote=$!
systemd-run -q --unit=nettle-test-api --setenv=PYTHONHOME=/usr /usr/local/bin/nettle-test-py "$work/server.py" 0.0.0.0 8125
sleep 1
nettle connections --follow > "$work/follow.txt" 2> "$work/follow.err" & follow=$!
nettle connections --follow --json > "$work/follow.json" 2> /dev/null & follow_json=$!
mptcp=""
trap 'kill $server $remote $follow $follow_json $mptcp 2>/dev/null; docker rm -f $box > /dev/null 2>&1; systemctl stop nettle-test-web nettle-test-api nettle-test-door.{socket,service} nettled 2>/dev/null; ip netns del nettle-test' EXIT
sleep 1

container=no
if docker info > /dev/null 2>&1; then
    # An image without files of its own, so nothing has to be downloaded.
    image=$(mktemp -d); for name in bin lib lib64; do ln -s usr/$name "$image/$name"; done
    tar -C "$image" -c . | docker import - nettle-test-image > /dev/null &&
        docker run -d --name $box -v /usr:/usr:ro nettle-test-image /usr/local/bin/$box -s --limit-rate 1M -o /dev/null http://10.99.0.1:8125/60 > /dev/null &&
        container=yes
fi
systemd-run -q --unit=nettle-test-web /usr/local/bin/nettle-test-new -s --limit-rate 1M -o /dev/null $far/60
runuser -u $user -- /usr/local/bin/nettle-test-old -s --limit-rate 512K -o /dev/null $far/60 & as_user=$!
ip netns exec nettle-test curl -s --limit-rate 2M -o /dev/null http://10.99.0.1:8125/60 & visitor=$!
pid=$(systemctl show -P MainPID nettle-test-web)
sleep 4 # The first megabytes fill the buffers at full speed.
nettle --csv top --by connection > "$work/top.csv"
python3 - > "$work/top.json" <<'PY'
import json, subprocess, time
views = {}
for _ in range(6):
    for view in ("service", "user", "process", "port", "host", "connection"):
        answer = json.loads(subprocess.check_output(["nettle", "--json", "top", "--by", view]))
        views.setdefault(view, []).append(answer["rows"])
    time.sleep(1)
print(json.dumps(views))
PY
for view in service user process port connection; do echo "--- top --by $view"; nettle top --by $view --once | head -12; done
# Average speed of the rows `r` for which the expression is true.
speed() { # view, down or up, expression
    python3 -c "
import json, sys
rounds = json.load(open(sys.argv[1]))['$1']
print(round(sum(r['$2_bps'] for rows in rounds for r in rows if $3) / len(rounds)))" "$work/top.json"
}
k=1024
rate=$(speed service down "r['key'] == 'nettle-test-web.service'")
check "top by service" "$(within "$rate" $((600 * k)) $((1700 * k)))" "$rate B/s, really about $MB"
rate=$(speed user down "r['key'] == '$user'")
check "top by user" "$(within "$rate" $((300 * k)) $((850 * k)))" "$rate B/s, really about $((512 * k))"
rate=$(speed process down "r['pid'] == $pid")
check "top by process" "$(within "$rate" $((600 * k)) $((1700 * k)))" "process $pid, $rate B/s, really about $MB"
rate=$(speed port down "r['key'] == '8124'")
check "top by port, outgoing" "$(within "$rate" $((900 * k)) $((2500 * k)))" "$rate B/s, really about $((1536 * k))"
served=2048; [ $container = no ] || served=3072
rate=$(speed port up "r['key'] == 'in:8125'")
check "top by port, incoming" "$(within "$rate" $((served * k * 6 / 10)) $((served * k * 17 / 10)))" "$rate B/s, really about $((served * k))"
rate=$(speed connection up "r['incoming'] and r['port'] == 8125 and r['remote_addr'] == '10.99.0.2' and r['service'] == 'nettle-test-api.service'")
check "top by connection on the server side" "$(within "$rate" $((1200 * k)) $((3500 * k)))" "$rate B/s, really about $((2 * MB))"
if [ $container = yes ]; then
    rate=$(speed service down "r['key'] == 'container $box'")
    check "top names a Docker container" "$(within "$rate" $((600 * k)) $((1700 * k)))" "$rate B/s, really about $MB"
else skip "top names a Docker container" "Docker is not on this machine"; fi
docker rm -f $box > /dev/null 2>&1
systemctl stop nettle-test-web; kill $as_user $visitor; wait $as_user $visitor 2> /dev/null
pkill -f "nettle-test-old -s --limit-rate"

# --- Connections as they appear ---
start=$(date +%s%N)
nettle-test-idle -s -o /dev/null --max-time 5 $far/0
took=$((($(date +%s%N) - start) / 1000000))
for _ in $(seq 40); do grep -q nettle-test-idle "$work/follow.txt" && break; sleep 0.1; done
shown=$((($(date +%s%N) - start) / 1000000))
check "A very short connection appears in --follow" "$(grep -q nettle-test-idle "$work/follow.txt"; echo $?)" "open for $took ms, shown after $shown ms: $(grep -m1 nettle-test-idle "$work/follow.txt")"
python3 - "$work/follow.json" > "$work/out" <<'PY'
import json, sys
rows = [json.loads(line) for line in open(sys.argv[1])]
print(sorted({(r["app"], r["incoming"], r["port"], r["user"] == "nettle-user") for r in rows if r["app"] in ("nettle-test-idle", "nettle-test-old", "nettle-test-py")}))
PY
seen=$(cat "$work/out")
want="[('nettle-test-idle', False, 8124, False), ('nettle-test-old', False, 8124, True), ('nettle-test-py', True, 8125, False)]"
check "--follow --json tells direction, port and user" "$([ "$seen" = "$want" ]; echo $?)" "$seen"
systemctl restart nettled; wait_ready; sleep 1
nettle-test-new -s -o /dev/null $far/0
for _ in $(seq 60); do grep nettle-test-new "$work/follow.txt" | grep -vq nettle-test-web && break; sleep 0.1; done
line=$(grep nettle-test-new "$work/follow.txt" | grep -v nettle-test-web | head -1)
check "--follow continues after the service restarts" "$([ -n "$line" ] && kill -0 $follow; echo $?)" "${line:-nothing}. Notice: $(head -1 "$work/follow.err")"
timeout 8 bash -c "nettle connections --follow | true"; code=$?
check "--follow ends when nobody reads it" "$([ $code != 124 ]; echo $?)" "exit $code"

# --- Open ports ---
echo "--- ports"; nettle ports
row() { ask "next(((p['reach'], p['app'], p['pid'], p['service'], p['user']) for p in v['ports'] if p['port'] == $1 and p['proto'] == 'tcp'), None)" ports "${@:2}"; }
api=$(systemctl show -P MainPID nettle-test-api)
out=$(row 8125); check "Port open to all networks" "$([ "$out" = "('all', 'nettle-test-py', $api, 'nettle-test-api.service', 'root')" ]; echo $?)" "$out"
out=$(row 8123); check "Port for this computer only" "$([[ $out == "('local', 'python3"*", $server, "* ]]; echo $?)" "$out"
out=$(row 8124); check "Port in another network namespace" "$([[ $out == "('address', 'python3"*", $remote, "* ]]; echo $?)" "$out"
out="$(row 8125 --public | cut -c1-6) $(row 8123 --public)"
check "ports --public leaves out local ones" "$([ "$out" = "('all' None" ]; echo $?)" "$out"

# --- A port that systemd opens and hands to a service, and Multipath TCP ---
missing() { journalctl -u nettled --no-pager -o cat | grep -F "This kernel cannot $1"; }
out=$(missing "tell which program accepts a connection")
check "The kernel tells which program accepts a connection" "$([ -z "$out" ]; echo $?)" "${out:-yes}"
cp /usr/local/bin/nettle-test-py /usr/local/bin/nettle-test-door
cat > "$work/door.py" <<'PY'
import socket
door = socket.socket(fileno=3)
while True:
    client, _ = door.accept()
    left = 1 << 20
    while left and (data := client.recv(min(left, 65536))): left -= len(data)
    client.sendall(bytes(5 << 20)); client.close()
PY
systemd-run -q --unit=nettle-test-door --socket-property=ListenStream=0.0.0.0:8127 --setenv=PYTHONHOME=/usr /usr/local/bin/nettle-test-door "$work/door.py"
# Sends 1 MB at once, before the service has even started the first time, and gets 5 MB back.
visit() { ip netns exec nettle-test python3 -c "
import socket
c = socket.create_connection(('10.99.0.1', 8127), 10); c.sendall(bytes(1 << 20)); got = 0
while data := c.recv(65536): got += len(data)
print(got)"; }
# Received and sent on this port by the service's program, and by any other program.
credited() { ask "[sum(c[k] for c in v['connections'] if c['incoming'] and c['remote_port'] == 8127 and (c['app'] == 'nettle-test-door') == own) for own in (True, False) for k in ('bytes_down', 'bytes_up')]" connections --limit 500; }
got=$(visit)

cat > "$work/mptcp.py" <<'PY'
import socket, sys, threading, time
role, address, file = sys.argv[1:4]
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM, 262) # IPPROTO_MPTCP
def send(client):
    try:
        for _ in range(int(client.recv(16))): client.sendall(bytes(1 << 20)); time.sleep(0.05)
    except OSError: pass
    client.close()
if role == "server":
    s.bind((address, 8126)); s.listen()
    while True: threading.Thread(target=send, args=(s.accept()[0],), daemon=True).start()
s.settimeout(4); s.connect((address, 8126)); s.sendall(sys.argv[4].encode())
with open(file, "wb", 0) as out:
    while data := s.recv(65536): out.write(data)
PY
why=""
if [ "$(cat /proc/sys/net/mptcp/enabled 2> /dev/null)" != 1 ]; then why="this kernel has no Multipath TCP, or it is off"
else why=$(missing "show Multipath TCP connections" | head -1); fi
mp=/usr/local/bin/nettle-test-mptcp
receive() { $mp-client "$work/mptcp.py" client 10.99.0.2 "$work/$1" "$2" 2> /dev/null; } # file, megabytes
if [ -z "$why" ]; then
    cp /usr/local/bin/nettle-test-py $mp-client; cp /usr/local/bin/nettle-test-py $mp-server
    ip netns exec nettle-test $mp-server "$work/mptcp.py" server 10.99.0.2 - & mptcp=$!
    sleep 0.5
    # Connections where the other side also answered with Multipath TCP.
    real() { python3 -c "
rows = [l.split() for l in open('/proc/net/netstat') if l.startswith('MPTcpExt:')]
print(dict(zip(*rows)).get('MPCapableSYNACKRX', 0) if rows else 0)"; }
    before=$(real); receive first 5; real=$(($(real) - before))
fi
sleep 7

read -r own_down own_up other_down other_up <<< "$(credited | tr -d '[],')"
check "A port opened by systemd is credited to the service" "$([ "$got" = $((5 * MB)) ] && [ "$own_up" -ge $((5 * MB)) ]; echo $?)" "client got $got, service credited $own_up"
[ $((other_down + other_up)) = 0 ] || echo "::warning::First connection of a port opened by systemd: $((other_down + other_up)) bytes were credited to systemd, because they arrived before the service accepted it"
if [ -z "$why" ]; then
    in=$(app nettle-test-mptcp-client down) out=$(app nettle-test-mptcp-server up)
    check "Multipath TCP is counted on both sides" "$([ "$real" -ge 1 ] && [ "$(within "$in" $((5 * MB)) $((6 * MB)))" = 0 ] && [ "$(within "$out" $((5 * MB)) $((6 * MB)))" = 0 ]; echo $?)" "client $in, server $out of $((5 * MB)) plus headers, $real real Multipath TCP connections"
    receive open 400 & open=$!
    sleep 1.5; nettle block $mp-client > /dev/null; sleep 0.5; size=$(stat -c %s "$work/open")
    receive blocked 1; code=$?; got=$(stat -c %s "$work/blocked" 2> /dev/null || echo 0); after=$(stat -c %s "$work/open")
    check "A block stops Multipath TCP" "$([ $code != 0 ] && [ "$got" = 0 ] && [ "$size" -gt $MB ] && [ "$after" -le $((size + 300000)) ]; echo $?)" "new connection exit $code with $got bytes, open one $size bytes when blocked, $after later"
    wait $open 2> /dev/null
    nettle unblock $mp-client > /dev/null; receive unblocked 1
    check "Multipath TCP works again without the block" "$([ $? = 0 ] && [ "$(stat -c %s "$work/unblocked")" = $MB ]; echo $?)" "$(stat -c %s "$work/unblocked") bytes"
else skip "Multipath TCP is counted and blocked" "$why"; fi
got=$(visit); sleep 7
read -r own_again _ other_again other_up_again <<< "$(credited | tr -d '[],')"
others=$((other_again + other_up_again - other_down - other_up))
check "Later connections are credited to the service from the first byte" "$([ "$got" = $((5 * MB)) ] && [ $((own_again - own_down)) -ge $MB ] && [ $others = 0 ]; echo $?)" "service received $((own_again - own_down)) of $MB plus headers, others $others"
out=$(ask "next((r['bytes_up'] for r in v['rows'] if r['key'] == 'nettle-test-door.service'), 0)" usage --by service)
check "usage names the service behind that port" "$([ "$out" -ge $((10 * MB)) ]; echo $?)" "$out bytes"

# --- History adds up, whatever it is grouped by. Two days, in case midnight is near ---
"/usr/local/bin/=nettle-test" -s -o /dev/null $far/1
sleep 7
python3 - > "$work/out" <<'PY'
import json, subprocess
def total(*args):
    answer = json.loads(subprocess.check_output(["nettle", "--json", "usage", "--days", "2", *args]))
    return sum(r["bytes_down"] + r["bytes_up"] for r in answer.get("rows", answer.get("apps")))
all_apps = total()
off = {by: round(100 * total("--by", by) / all_apps - 100, 2) for by in ("app", "hour", "day", "host", "country", "network", "port", "service", "user")}
wrong = [by for by, percent in off.items() if abs(percent) > 1]
print("WRONG" if wrong or all_apps < 20 << 20 else "right", f"total {all_apps}, difference in percent: {off}")
PY
sums=$(cat "$work/out")
check "usage --by adds up to the total" "$([[ $sums == right* ]]; echo $?)" "$sums"
echo "--- usage --by service"; nettle usage --by service | head
amount() { ask "next((r['bytes_$3'] for r in v['rows'] if r['key'] == '$2'), 0)" usage --by "$1"; }
web=$(amount service nettle-test-web.service down) mine=$(amount user $user down) served=$(amount port in:8125 up)
check "usage by service, user and served port" "$([ "$web" -gt $((8 * MB)) ] && [ "$mine" -gt $((4 * MB)) ] && [ "$served" -gt $((16 * MB)) ]; echo $?)" "service $web, user $mine, port 8125 $served"
if [ $container = yes ]; then
    out=$(amount service "container $box" down)
    check "usage keeps the name of a removed container" "$([ "$out" -gt $((4 * MB)) ]; echo $?)" "$out bytes"
fi
sides=$(ask "sorted({(c['app'], c['incoming'], c['remote_port']) for c in v['connections'] if c['app'] in ('nettle-test-new', 'nettle-test-py')})" connections --limit 500)
check "connections tells who contacted whom" "$([ "$sides" = "[('nettle-test-new', False, 8124), ('nettle-test-py', True, 8125)]" ]; echo $?)" "$sides"

# --- CSV ---
csv() { nettle --csv "$@" > "$work/$1.csv" || echo "exit $?" > "$work/$1.csv"; }
csv apps; csv connections; csv ports; nettle --csv usage --by hour > "$work/hours.csv"; nettle --csv usage --by host > "$work/hosts.csv"
(cd "$work" && python3 - top apps connections ports hours hosts) > "$work/out" <<'PY'
import csv, re, sys
problems, counts = [], {}
for name in sys.argv[1:]:
    rows = list(csv.reader(open(name + ".csv", newline=""), strict=True))
    counts[name] = len(rows) - 1
    if len(rows) < 2 or len({len(r) for r in rows}) != 1: problems.append(f"{name}: uneven or empty")
    if any(cell[:1] in tuple("=+-@") for r in rows for cell in r): problems.append(f"{name}: formula")
    for column in [i for i, title in enumerate(rows[0]) if "bytes" in title or title.endswith("bps")]:
        if not all(r[column].isdigit() for r in rows[1:]): problems.append(f"{name}: {rows[0][column]} is not a number")
    for column in [i for i, title in enumerate(rows[0]) if title in ("last_seen", "hour")]:
        if not all(re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d", r[column]) for r in rows[1:]): problems.append(f"{name}: time")
if not any("'=nettle-test" in line for line in open("apps.csv")): problems.append("apps: =nettle-test is missing")
print(problems or f"right, rows: {counts}")
PY
out=$(cat "$work/out")
check "CSV can be read and holds no formulas" "$([[ $out == right* ]]; echo $?)" "$out"
nettle --csv status > /dev/null 2> "$work/err"; code=$?
check "CSV of something without a table is refused" "$([ $code = 2 ]; echo $?)" "exit $code"

# --- Metrics ---
nettle metrics > "$work/before"
nettle-test-new -s -o /dev/null $far/20; sleep 2.5
nettle metrics > "$work/after"
curl -s -i --max-time 5 http://127.0.0.1:9477/metrics | tr -d '\r' > "$work/http"
python3 - "$work/before" "$work/after" "$work/http" > "$work/out" <<'PY'
import re, sys
label = r'[a-zA-Z_]\w*="(?:[^"\\]|\\[\\"n])*"'
def parse(text):
    types, samples = {}, {}
    assert text.endswith("\n"), "no line end at the end"
    for line in text.splitlines():
        if line.startswith("# TYPE "):
            _, _, name, kind = line.split()
            assert name not in types, f"two types for {name}"
            types[name] = kind
        elif not line.startswith("# HELP "):
            m = re.fullmatch(r"([a-zA-Z_:][\w:]*)(\{%s(?:,%s)*\})? (\d+(?:\.\d+)?)" % (label, label), line)
            assert m, f"cannot read {line!r}"
            assert m[1] in types, f"no type for {m[1]}"
            assert (types[m[1]] == "counter") == m[1].endswith("_total"), f"wrong name or type: {m[1]}"
            assert (m[1], m[2]) not in samples, f"twice: {line}"
            samples[m[1], m[2]] = float(m[3])
    return types, samples
try:
    texts = [open(path).read() for path in sys.argv[1:]]
    head, body = texts[2].split("\n\n", 1)
    assert head.startswith("HTTP/1.1 200") and "text/plain; version=0.0.4" in head, head
    (types, before), (_, after), (http_types, http) = parse(texts[0]), parse(texts[1]), parse(body)
    assert types == http_types, "the command and the listener have different metrics"
    assert set(after) <= set(http), f"missing over HTTP: {set(after) - set(http)}"
    counters = [k for k in before if types[k[0]] == "counter"]
    down = [k for k in counters if not before[k] <= after.get(k, -1) <= http.get(k, -1)]
    assert not down, f"went down: {down}"
    app = [k for k in after if k[0] == "nettle_app_receive_bytes_total" and 'path="/usr/local/bin/nettle-test-new"' in k[1]]
    assert len(app) == 1, f"nettle-test-new: {app}"
    grown = after[app[0]] - before.get(app[0], 0)
    assert 20 << 20 <= grown <= 22 << 20, f"counted {grown} instead of {20 << 20}"
    print(f"right, {len(http)} values, counted {grown:.0f} of {20 << 20} plus headers")
except AssertionError as problem:
    print("WRONG:", problem)
PY
out=$(cat "$work/out")
check "Metrics from the command and over HTTP agree" "$([[ $out == right* ]]; echo $?)" "$out"
code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 5 http://127.0.0.1:9477/other)
ip netns exec nettle-test curl -s -o /dev/null --max-time 2 http://10.99.0.1:9477/metrics; outside=$?
check "The listener gives nothing else and stays local" "$([ "$code" = 404 ] && [ $outside != 0 ]; echo $?)" "other path $code, other computer curl error $outside"
