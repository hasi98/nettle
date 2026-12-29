# shellcheck shell=bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of e2e.sh: the limit of the whole computer, and automatic rules. The other computer has a
# private address, and two that count as the internet. Both of them run on this machine, and what one
# downloads the other uploads. So only one direction is limited at a time.
echo '{"geoip_auto_download": false}' > /etc/nettle/config.json; systemctl daemon-reload; systemctl start nettled; wait_ready
check "Service starts under systemd" $? "$(systemctl is-active nettled)"
old=/usr/local/bin/nettle-test-old new=/usr/local/bin/nettle-test-new data=/usr/local/bin/nettle-test-idle
file=/var/lib/nettle/auto-rules.json
write_server "$web/server.py"
make_network
ip addr add 198.51.100.1/24 dev nt0; ip -n nettle-test addr add 198.51.100.2/24 dev nt1
ip addr add 2001:db8:1::1/64 dev nt0 nodad 2> /dev/null; ip -n nettle-test addr add 2001:db8:1::2/64 dev nt1 nodad 2> /dev/null
delay="20 ms"
modprobe sch_netem 2> /dev/null
{ tc qdisc add dev nt0 root netem delay 10ms limit 10000 && tc -n nettle-test qdisc add dev nt1 root netem delay 10ms limit 10000; } || delay="none (netem missing)"
export PYTHONHOME=/usr
mkdir -p /opt/nettle-test; cp "$(readlink -f "$(command -v python3)")" /opt/nettle-test/sshd; cp /opt/nettle-test/sshd /usr/local/bin/nettle-test-py
ip netns exec nettle-test python3 "$web/server.py" :: 8124 & remote=$!
# Both send to the other computer. One of them has the name and the owner of the SSH server.
/opt/nettle-test/sshd "$web/server.py" 0.0.0.0 8125 & ssh=$!
/usr/local/bin/nettle-test-py "$web/server.py" 0.0.0.0 8126 & host=$!
trap 'kill $server $remote $ssh $host 2> /dev/null; systemctl stop nettled; ip netns del nettle-test' EXIT
sleep 1
far=http://198.51.100.2:8124 lan=http://10.99.0.2:8124 far6="http://[2001:db8:1::2]:8124"
get() { "$1" -s -o /dev/null --max-time "${3:-3}" "${2:-$far/1}"; }
# Forgets earlier starts, because systemd gives up after five in ten seconds.
start() { systemctl reset-failed nettled 2> /dev/null; systemctl start nettled; wait_ready; }
MBps() { python3 -c "import sys; print(int(float(sys.argv[1]) / 1048576))" "$1"; }
# Moves data for 10 seconds with each of these programs at once, and prints the percentage of a
# limit that each one reached, and the sum.
measure() { # direction, limit in bytes per second, server, programs...
    local way=$1 rate=$2 at=$3; shift 3
    for program in "$@"; do
        if [ "$way" = down ]; then "$program" -s -o /dev/null --max-time 10 -w "$program %{size_download}\n" "$at/9999" &
        else head -c 2G /dev/zero | "$program" -s -X POST -T - -o /dev/null --max-time 10 -w "$program %{size_upload}\n" "$at/" & fi
    done | python3 -c "
import sys
sizes = {l.split()[0]: round(int(l.split()[1]) / 10 / $rate * 100) for l in sys.stdin}
print(*[sizes.get(p, 0) for p in sys.argv[1:]], sum(sizes.values()))" "$@"
}
rule() { ask "next((r['$2'] for r in v['rules'] if r['id'] == $1), None)" auto; } # id, field
# Waits until a field of a rule has a value. Prints the seconds it took.
wait_rule() { # id, field, value, seconds
    local start=$SECONDS
    while [ $((SECONDS - start)) -le "$4" ]; do
        [ "$(rule "$1" "$2")" != "$3" ] || { echo "after $((SECONDS - start)) s"; return 0; }
        sleep 1
    done
    echo "still $(rule "$1" "$2") after $4 s"; return 1
}
get $new && get $old && get $new "$lan/1"; check "Test network works" $? "delay $delay"
get $new "$far6/1" && six=yes || six=""

# --- The whole computer ---
nettle limit --computer --down 2M; check "Limit command" $? "$(nettle status | grep -i 'whole computer')"
read -r _ _ sum <<< "$(measure down 2097152 $far $old $new)"
check "Two apps share the download limit" "$(within "$sum" 65 120)" "$sum% of the limit"
if [ -n "$six" ]; then
    read -r _ sum <<< "$(measure down 2097152 "$far6" $new)"; check "Also over IPv6" "$(within "$sum" 60 120)" "$sum% of the limit"
else skip "Also over IPv6" "it does not work here"; fi
speed=$($new -s -o /dev/null --max-time 5 -w '%{speed_download}' "$lan/200")
check "The local network is not slowed" "$([ "$(MBps "$speed")" -ge 8 ]; echo $?)" "$(MBps "$speed") MB/s"
get $new http://127.0.0.1:8123/file; check "Traffic inside the computer is not slowed" $? "20 MB in less than 3 seconds"

nettle limit $new --down 1M > /dev/null
read -r _ mine sum <<< "$(measure down 1048576 $far $old $new)"
check "A limit of an app works inside it" "$([ "$(within "$mine" 30 120)" = 0 ] && [ "$(within "$sum" 130 240)" = 0 ]; echo $?)" "app $mine%, both together $sum% of 1 MB/s"
nettle limit $new --down 2M > /dev/null
read -r _ sum <<< "$(measure down 2097152 $far $new)"
check "Two equal limits do not add up" "$(within "$sum" 60 120)" "$sum% of the limit"
nettle limit $new --off > /dev/null

# Open since before the service: the limit applies to it too. The interface counts everything.
$new -s -o /dev/null --max-time 20 "$far/9999" & open=$!
sleep 1; systemctl stop nettled; start; sleep 4
before=$(cat /sys/class/net/nt0/statistics/rx_bytes); sleep 6
percent=$((($(cat /sys/class/net/nt0/statistics/rx_bytes) - before) * 100 / 6 / 2097152))
check "After a restart, also for an open connection" "$(within $percent 30 160)" "$percent% of the limit"
kill $open 2> /dev/null; wait $open 2> /dev/null

nettle limit --computer --off > /dev/null; nettle limit --computer --up 1M > /dev/null
check "Only one direction" "$([ "$(ask "(v['computer_limit_down'], v['computer_limit_up'])" status)" = "(None, 1048576)" ]; echo $?)" "$(nettle limits | tail -1)"
read -r _ _ sum <<< "$(measure up 1048576 $far $old $new)"
# Includes data that is still waiting inside the senders.
check "Two apps share the upload limit" "$(within "$sum" 60 185)" "$sum% of the limit"
fetch() { ip netns exec nettle-test curl -s -o /dev/null --max-time 6 -w '%{speed_download}' "http://198.51.100.1:$1/100"; }
other=$(MBps "$(fetch 8126)") exempt=$(MBps "$(fetch 8125)")
check "The SSH server is not slowed" "$([ "$other" -le 2 ] && [ "$exempt" -ge 5 ]; echo $?)" "$exempt MB/s, another server $other MB/s"
out=$(nettle limit --computer --up 1K 2>&1); check "Refuses a speed that is too low" "$([[ $out == *"64 KiB/s"* ]]; echo $?)" "$out"
nettle limit --computer --off; speed=$($new -s -o /dev/null --max-time 5 -w '%{speed_download}' "$far/200")
check "Fast again without a limit" "$([ "$(MBps "$speed")" -ge 8 ]; echo $?)" "$(MBps "$speed") MB/s"

# --- By time ---
out=$(nettle auto add block $new --days mon-sun --name "All day"); get $new; code=$?
check "A schedule that is active now blocks" "$([ $code != 0 ] && [[ $out == *"active now"* ]]; echo $?)" "$out"
get $old; check "Other apps still work" $? "ok"
out=$(nettle unblock $new 2>&1); check "Unblock names the rule" "$([[ $out == *'rule 1 "All day"'*"nettle auto off 1"* ]]; echo $?)" "$out"
nettle block $new > /dev/null; out=$(nettle unblock $new); get $new; code=$?
check "Both blocks at once" "$([[ $out == *"still blocks it"* ]] && [ $code != 0 ]; echo $?)" "$(tail -1 <<< "$out")"
systemctl kill -s KILL nettled; sleep 7; wait_ready; get $new; code=$?
check "It returns after a crash" "$([ $code != 0 ]; echo $?)" "curl error $code"
nettle auto off 1 > /dev/null; get $new; first=$?; nettle auto on 1 > /dev/null; get $new; second=$?
check "Off and on" "$([ $first = 0 ] && [ $second != 0 ]; echo $?)" "curl error $first, then $second"
nettle auto rm 1; get $new; check "Removed" $? "$(nettle auto)"

nettle auto add limit --computer --down 1M --from "$(date -d '-2 minutes' +%H:%M)" --to "$(date -d '+70 seconds' +%H:%M)" > /dev/null
out=$(ask "(v['active_auto_rules'], v['computer_limit_down'])" status)
check "A limit of the computer by time" "$([ "$out" = "(1, 1048576)" ]; echo $?)" "$(nettle auto | tail -1)"
took=$(wait_rule 2 active False 85); check "It ends by itself" "$([ "$(ask "v['computer_limit_down']" status)" = None ]; echo $?)" "$took"
nettle auto rm 2 > /dev/null

nettle auto add block $new --from "$(date -d '-1 hour' +%H:%M)" --to "$(date -d '+1 hour' +%H:%M)" > /dev/null
if [ "$(rule 3 active)" = True ] && [ -e /usr/share/zoneinfo/Etc/GMT-9 ]; then
    cp -P /etc/localtime /root/localtime.keep; zone=Etc/GMT-9; [ "$(date +%z)" != +0900 ] || zone=Etc/GMT
    ln -sfn /usr/share/zoneinfo/$zone /etc/localtime; took=$(wait_rule 3 active False 20); code=$?
    cp -P --remove-destination /root/localtime.keep /etc/localtime; back=$(wait_rule 3 active True 20) || code=1
    check "Notices a new time zone while it runs" $code "$took, and back $back"
else skip "Notices a new time zone while it runs" "no time zones here"; fi
nettle auto rm 3 > /dev/null

# --- By amount of data ---
nettle auto add block $data --after 20M --per month --name Data; get $data "$lan/30"; get $data "$far/10" 20; sleep 7
used=$(rule 4 used_bytes)
check "Counts without the local network" "$([ "$(within "$used" 10000000 13000000)" = 0 ] && [ "$(rule 4 active)" = False ]; echo $?)" "$used bytes"
get $data "$far/15" 20; took=$(wait_rule 4 active True 15); code=$?; get $data; second=$?
check "Blocks when it is used up" "$([ $code = 0 ] && [ $second != 0 ]; echo $?)" "$took, curl error $second"
sleep 7; systemctl stop nettled; start; get $data; code=$?
check "Still used up after a restart" "$([ $code != 0 ] && [ "$(rule 4 active)" = True ]; echo $?)" "$(rule 4 used_bytes) bytes, curl error $code"
sleep 6; count=$(ask "len([a for a in v['alerts'] if a['kind'] == 'data-plan' and 'Data' in a['title']])" alerts --limit 500)
check "One alert" "$([ "$count" = 1 ]; echo $?)" "$(nettle alerts | grep -m1 Data)"
more="{\"id\":4,\"name\":\"Data\",\"target\":{\"kind\":\"apps\",\"apps\":[\"$data\"]},\"when\":{\"kind\":\"allowance\",\"bytes\":1000000000,\"period\":\"month\"},\"then\":{\"kind\":\"block\"}}"
out=$(bridge "r[1]['ok']['active'], r[2]['error'], len(r[3]['ok']['rules'])" "" "{\"cmd\":\"auto_rule_save\",\"rule\":$more}" '{"cmd":"auto_rule_delete","id":99}' '{"cmd":"auto_rules"}'); get $data; code=$?
check "A larger amount ends it" "$([ $code = 0 ] && [ "$out" = "False There is no automatic rule 99. 1" ]; echo $?)" "$out"
out=$(bridge "r[1].get('error'), r[2].get('error'), r[3].get('error'), 'ok' in r[4], 'ok' in r[5]" --read-only "{\"cmd\":\"auto_rule_save\",\"rule\":$more}" \
    '{"cmd":"auto_rule_delete","id":4}' '{"cmd":"computer_limit_set","down":null,"up":null}' '{"cmd":"auto_rules"}' '{"cmd":"computer_limit"}')
view="This connection is view only."
check "View only can look and not change" "$([ "$out" = "$view $view $view True True" ]; echo $?)" "$out"

# --- Locked ---
getent group nettle > /dev/null || groupadd --system nettle
useradd -m -G nettle child; systemctl stop nettled; start
nettle auto add block $new --days mon-sun > /dev/null; nettle lock on > /dev/null 2>&1
bad=""
for command in "auto off 5" "auto rm 5" "auto add block $old --days mon" "limit --computer --down 1M"; do
    # shellcheck disable=SC2086 # The words are separate arguments.
    out=$(sudo -u child nettle $command 2>&1); [[ $out == *"Nettle is locked on this PC."* ]] || bad+="$command: $out "
done
out=$(sudo -u child nettle auto); get $new; code=$?
check "Locked: rules work, can be seen, and stay" "$([ -z "$bad" ] && [[ $out == *"nettle-test-new"*active* ]] && [ $code != 0 ]; echo $?)" "${bad:-curl error $code}"
nettle lock off > /dev/null

# --- Panic, and a damaged file ---
nettle limit --computer --down 1M > /dev/null; nettle status; nettle auto; nettle auto --csv
out=$(nettle panic); get $new; code=$?
state=$(ask "(v['computer_limit_down'], v['active_auto_rules'])" status) kept=$(ask "[r['enabled'] for r in v['rules']]" auto)
check "Panic turns everything off and keeps the rules" "$([ $code = 0 ] && [ "$state" = "(None, 0)" ] && [ "$kept" = "[False, False]" ]; echo $?)" "$out"
systemctl stop nettled; start; check "Also after a restart" "$([ "$(ask "[r['enabled'] for r in v['rules']]" auto)" = "[False, False]" ]; echo $?)" "ok"
systemctl stop nettled; echo '{"rules": [' > $file; start; out=$(nettle auto 2>&1)
check "A damaged file is reported and left alone" "$([[ $out == *"cannot be read"* ]] && [ "$(cat $file)" = '{"rules": [' ]; echo $?)" "$(tail -1 <<< "$out")"
nettle auto add block $new --days mon > /dev/null; out=$(stat -c '%a %U' $file)
check "Saving replaces it" "$([ "$out" = "600 root" ] && [[ $(nettle auto) != *"cannot be read"* ]]; echo $?)" "$out"
out=$(nettle log --limit 500 | grep -c "Automatic rule .* \(started\|ended\)")
actions=$(nettle log --limit 500); check "Changes are logged" "$([[ $actions == *"Speed limit of the whole computer"* && $actions == *'Automatic rule 1 "All day" turned off'* && $out -ge 4 ]]; echo $?)" "$out starts and ends"
nettle panic > /dev/null
