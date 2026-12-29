# shellcheck shell=bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Part of e2e.sh: the lock. Two people use this computer: `child` may only use Nettle, `parent` may
# also use sudo. `manager` stands in for the PC that manages the lock.
manager=target/release/examples/manager
LOCKED="Nettle is locked on this PC."
file=/var/lib/nettle/lock.json
getent group nettle > /dev/null || groupadd --system nettle
getent group sudo > /dev/null || groupadd --system sudo
useradd -m -G nettle child; useradd -m -G nettle,sudo parent
systemctl daemon-reload; systemctl start nettled; wait_ready
check "Service starts under systemd" $? "$(systemctl is-active nettled)"
nettle-test-new -s -o /dev/null http://127.0.0.1:8123/file; nettle-test-old -s -o /dev/null http://127.0.0.1:8123/file; sleep 7

# Forgets earlier starts, because systemd gives up after five in ten seconds.
start() { systemctl reset-failed nettled 2> /dev/null; systemctl start nettled; wait_ready; }
restart() { systemctl stop nettled; start; }
as() { local user=$1; shift; sudo -u "$user" "$@" 2>&1; }
# The exact words of a refusal, or what happened instead.
refused() { [[ $1 == *"$2"* ]]; echo $?; } # output, words
state() { ask "'on' if v['locked'] and not v['open_until'] else 'open' if v['locked'] else 'off'" lock; }
# Sends a request as `child`, without the `nettle` command: anybody can write to the socket.
raw() { # request, user
    sudo -u "${2:-child}" python3 -c "
import socket, sys
s = socket.socket(socket.AF_UNIX); s.settimeout(30); s.connect('/run/nettle/nettled.sock')
s.sendall(sys.argv[1].encode() + b'\n')
print(s.makefile().readline().strip())" "$1"
}
new=/usr/local/bin/nettle-test-new
block="{\"cmd\":\"block\",\"app\":\"$new\",\"directions\":[\"in\",\"out\"],\"seconds\":600}"
unblock="{\"cmd\":\"unblock\",\"app\":\"$new\"}"

# --- Off, and who can turn it on ---
out=$(as child nettle lock); check "Off at first" "$([ "$(state)" = off ] && [[ $out == *"lock is off"* ]] && [ ! -e $file ]; echo $?)" "$(head -1 <<< "$out")"
as child nettle block $new > /dev/null; as child nettle unblock $new > /dev/null
check "Without a lock, members change things" $? "ok"
out=$(as child nettle lock on); check "Turning it on needs sudo" "$(refused "$out" "sudo nettle lock on")" "$out"
out=$(raw '{"cmd":"lock_on","owner":null}'); check "Also on the socket" "$([[ $out == *"Only an administrator"* ]] && [ "$(state)" = off ]; echo $?)" "$out"
out=$(sudo -u child unshare -r python3 -c "
import os, socket
s = socket.socket(socket.AF_UNIX); s.connect('/run/nettle/nettled.sock'); s.sendall(b'{\"cmd\":\"lock_on\",\"owner\":null}\n')
print(os.getuid(), s.makefile().readline().strip())" 2>&1)
check "Root of an own namespace is not root" "$([[ $out != *'"ok"'* ]] && [ "$(state)" = off ]; echo $?)" "$out"

out=$(printf 'short\n' | nettle lock on --passcode 2>&1); check "A short passcode changes nothing" "$([[ $out == *"6 to 128"* ]] && [ "$(state)" = off ]; echo $?)" "$out"
out=$(printf 'secret1\n' | nettle lock on --passcode 2>&1); code=$?
check "Turned on with a passcode" "$([ $code = 0 ] && [ "$(state)" = on ] && [ "$(ask "v['has_passcode']" lock)" = True ]; echo $?)" "$(head -1 <<< "$out")"
check "Warns about members who can use sudo" "$([[ $out == *"remove the lock: parent" ]] || [[ $out == *"remove the lock: parent"$'\n'* ]]; echo $?)" "$(grep parent <<< "$out")"
out=$(stat -c '%a %U %F' $file); check "Only root can read the file" "$([ "$out" = "600 root regular file" ] && ! grep -q secret1 $file; echo $?)" "$out"
out=$(as child cat $file; as child ls /var/lib/nettle); check "Others cannot open it" "$([[ $out == *denied*denied* ]]; echo $?)" "$(head -1 <<< "$out")"
out="$(ask "v['admin_account']" lock) $(as child nettle lock --json | grep -c '"admin_account": false') $(as parent nettle lock --json | grep -c '"admin_account": true')"
check "Knows who could become root" "$([ "$out" = "True 1 1" ]; echo $?)" "$out"

# --- Closed ---
for command in "block $new" "unblock $new" "limit $new --down 1M" "limit --computer --off" "auto add block $new --days mon" "auto rm 1" panic "plan set 1G" "plan off" "alerts --mute curl" "alerts --disable spike" "devices rename 10.0.0.9 tv" "devices watch off"; do
    # shellcheck disable=SC2086 # The words are separate arguments.
    out=$(as child nettle $command); code=$?
    [ $code = 1 ] && [ "$out" = "nettle: $LOCKED"$'\n'"Run nettle lock open, or use sudo." ] || { check "Closed: $command" 1 "exit $code: $out"; }
done
check "A member cannot change anything" "$([[ $(nettle rules) == Nothing* && $(nettle limits) == *"no speed limits"* ]]; echo $?)" "$(as child nettle panic | head -1)"
bad=""
for command in status live recent apps rules limits computer_limit auto_rules flows ports plan devices metrics lock alerts_read; do
    out=$(raw "{\"cmd\":\"$command\"}"); [[ $out == '{"ok":'* ]] || bad+="$command: $out "
done
check "A member can look at everything" "$([ -z "$bad" ]; echo $?)" "${bad:-ok}"
nettle block $new > /dev/null && nettle unblock $new > /dev/null; check "Root changes things without opening it" $? "ok"
out=$(raw '{"cmd":"lock_set_passcode","new":"mine123","old":null}'); check "A new passcode needs the old one" "$(refused "$out" "Enter the old passcode")" "$out"
out=$(raw '{"cmd":"lock_grant"}'); check "Only root allows a new passcode" "$(refused "$out" "Only an administrator")" "$out"
out=$(raw '{"cmd":"lock_open","passcode":null}'); check "Opening needs the passcode" "$(refused "$out" "Enter the passcode")" "$out"

# --- Over the bridge, which is also how SSH and the desktop app come in ---
sent=$(printf '%s\n' "{\"id\":1,\"request\":$block}" '{"id":2,"request":{"cmd":"lock"}}' '{"id":3,"request":{"cmd":"lock_on","owner":null}}' '{"id":4,"request":{"cmd":"lock_grant"}}')
talk() { sudo -u "$1" nettle bridge $2 <<< "$sent" | python3 -c "
import json, sys
r = {m['id']: m for m in map(json.loads, sys.stdin.read().splitlines()[1:])}
print(r[1].get('error'), '|', r[2].get('ok', {}).get('locked'), '|', r[3].get('error'), '|', r[4].get('error'))"; }
out=$(talk child ""); check "Closed over the bridge too" "$([[ $out == "$LOCKED | True | Only an administrator"*"| Only an administrator"* ]]; echo $?)" "$out"
view="This connection is view only."
out=$(talk child --read-only); check "View only shows the lock and nothing more" "$([ "$out" = "$view | True | $view | $view" ]; echo $?)" "$out"

# --- Open ---
out=$(as child nettle lock open <<< secret1); check "The passcode opens it" "$([ "$(state)" = open ]; echo $?)" "$(head -1 <<< "$out")"
as child nettle block $new --for 10m > /dev/null && as child nettle unblock $new > /dev/null; check "Open, members change things" $? "ok"
left=$(ask "v['open_until'] - __import__('time').time()" lock); check "For 10 minutes" "$(within "${left%.*}" 560 600)" "$left seconds left"
out=$(raw '{"cmd":"lock_remove","passcode":null}'); check "Being open is not enough to remove it" "$([[ $out == *'"error"'* ]] && [ "$(state)" = open ]; echo $?)" "$out"
as child nettle lock close > /dev/null; out=$(as child nettle panic); check "Closed again" "$(refused "$out" "$LOCKED")" "$(state)"
nettle lock open > /dev/null; first=$(state); restart
check "Root opens it, and a restart closes it" "$([ "$first $(state)" = "open on" ]; echo $?)" "$first, then $(state)"

# --- Guessing ---
for _ in 1 2 3; do as child nettle lock open <<< wrong12 > /dev/null; done
systemctl kill -s KILL nettled; sleep 7; wait_ready
out=$(as child nettle lock open <<< wrong12; as child nettle lock open <<< wrong12)
check "Wrong tries survive a crash" "$([[ $out == *"Wrong passcode."*"Wait 1 minute before the next try."* ]]; echo $?)" "$(xargs -d '\n' <<< "$out")"
restart
out=$(as child nettle lock open <<< secret1; as child nettle lock off <<< secret1)
check "Then not even the right one counts" "$([[ $out == *"Too many wrong tries"*"Too many wrong tries"* ]] && [ "$(state)" = on ]; echo $?)" "$(head -1 <<< "$out")"
nettle lock open > /dev/null && [ "$(state)" = open ]; check "Root does not have to wait" $? "$(state)"; nettle lock close > /dev/null

# --- A new passcode, and what is written down ---
nettle lock grant > /dev/null; out=$(raw '{"cmd":"lock_set_passcode","new":"second2","old":null}')
again=$(raw '{"cmd":"lock_set_passcode","new":"third33","old":null}')
check "Root allows one new passcode" "$([[ $out == '{"ok"'* && $again == *"Enter the old passcode"* ]]; echo $?)" "$again"
as child nettle lock passcode <<< $'second2\nthird33' > /dev/null; as child nettle lock open <<< third33 > /dev/null
check "The old passcode changes it" "$([ "$(state)" = open ]; echo $?)" "$(state)"
out=$(nettle log --limit 100); saved=$(cat $file; journalctl -u nettled --no-pager; nettle --json log --limit 500; nettle report; nettle --json lock)
check "The log tells who" "$([[ $out == *"Lock turned on by an administrator"* && $out == *"opened for 10 minutes by child with the passcode"* && $out == *"Lock closed by child"* ]]; echo $?)" "$(grep -c -i lock <<< "$out") lines"
check "No passcode is written anywhere" "$(! grep -qE 'secret1|second2|third33|wrong12|mine123' <<< "$saved"; echo $?)" "ok"

# --- A damaged file, a link and strange permissions all count as locked ---
damage() { # name, command
    systemctl stop nettled; cp -p $file /root/lock.keep; bash -c "$2"; start
    out=$(as child nettle panic); open=$(as child nettle lock open <<< third33)
    check "$1" "$([[ $out == *"$LOCKED"* && $open == *"could not be read"* ]] && nettle block $new > /dev/null && nettle unblock $new > /dev/null; echo $?)" "$(head -1 <<< "$open")"
    systemctl stop nettled; rm -f $file; cp -p /root/lock.keep $file; start
}
damage "Cut off file" "head -c 40 /root/lock.keep > $file"
damage "Empty file" ": > $file"
damage "Link to nothing" "ln -sf /nothing $file"
damage "File that others can write to" "chmod 666 $file"
systemctl stop nettled; echo '{' > $file; start; nettle lock off > /dev/null
check "Root removes a damaged lock" "$([ "$(state)" = off ] && [ ! -e $file ]; echo $?)" "$(state)"

# --- Many connections that say nothing. Root still gets through, and nothing stops ---
pid=$(systemctl show -P MainPID nettled)
sudo -u child python3 -c "
import socket, time
s = []
for _ in range(900):
    c = socket.socket(socket.AF_UNIX); c.settimeout(2)
    try: c.connect('/run/nettle/nettled.sock'); s.append(c)
    except OSError: break
time.sleep(4)" & flood=$!
sleep 2; out=$(nettle status 2>&1); code=$?
threads=$(ls "/proc/$pid/task" | wc -l); wait $flood; sleep 5
check "A flood of connections does not stop it" "$([ $code = 0 ] && [ "$threads" -lt 150 ] && [ "$pid" = "$(systemctl show -P MainPID nettled)" ] && as child nettle status > /dev/null; echo $?)" "$threads threads"

# --- Managed by another PC ---
id=$($manager 1 id)
for wrong in "--owner $id --owner-name=-x" "--owner abc --owner-name PC" "--owner $id" "--owner $id --owner-name PC --grant" "--grant --passcode"; do
    # shellcheck disable=SC2086 # The words are separate arguments.
    nettle lock on $wrong > /dev/null 2>&1; code=$?; [ $code = 2 ] && [ "$(state)" = off ] || check "Refuses $wrong" 1 "exit $code, $(state)"
done
out=$(raw "{\"cmd\":\"lock_on\",\"owner\":{\"id\":\"$id\",\"name\":\"a\\nb\"}}" root); check "The service checks the name too" "$(refused "$out" "name of the other PC is not valid")" "$out"
nettle lock on --owner "$id" --owner-name "Main PC" > /dev/null 2>&1; out=$(as child nettle lock)
check "Managed by another PC" "$([ "$(state)" = on ] && [[ $out == *"Managed by  Main PC"* ]]; echo $?)" "$(xargs -d '\n' <<< "$out")"
out=$(raw '{"cmd":"lock_set_passcode","new":"mine123","old":null}'); check "Nobody here chooses its passcode" "$(refused "$out" "Enter the old passcode")" "$out"
challenge() { raw '{"cmd":"lock_challenge"}' | python3 -c "import json,sys; print(json.dumps(json.load(sys.stdin)['ok']))"; }
signed() { raw "$($manager "$1" sign "$(challenge)" "$2")"; } # number of the PC, command
out=$(signed 1 "$block"); rules=$(nettle rules); check "Its signed block works" "$([[ $out == '{"ok"'* && $rules == *$new* ]] && [ "$(state)" = on ]; echo $?)" "$out"
out=$(signed 2 "$unblock"); check "Another PC is refused" "$([[ $out == *"Only Main PC can change it"* ]] && [[ $(nettle rules) == *$new* ]]; echo $?)" "$out"
request=$($manager 1 sign "$(challenge)" "$unblock"); changed=${request/unblock/panic}
out=$(raw "$changed"); check "A changed command is refused" "$([[ $out == *'"error"'* ]] && [[ $(nettle rules) == *$new* ]]; echo $?)" "$out"
request=$($manager 1 sign "$(challenge)" "$unblock"); raw "$request" > /dev/null; first=$(nettle rules)
nettle block $new > /dev/null; out=$(raw "$request")
check "A signed command works once" "$([[ $first == Nothing* && $out == *"too long"* ]] && [[ $(nettle rules) == *$new* ]]; echo $?)" "$out"
request=$($manager 1 sign "$(challenge)" "$unblock"); restart; out=$(raw "$request")
check "A restart ends what was not used" "$([[ $out == *"too long"* ]]; echo $?)" "$out"
for command in '{"cmd":"unblock","app":"nettle-test-new"}' '{"cmd":"block","app":"/usr/bin/never-seen","directions":["in"],"seconds":null}' '{"cmd":"plan_off"}'; do
    out=$(signed 1 "$command"); [[ $out == *"does not know the app"* || $out == *"Unknown request"* ]] || check "Refuses $command" 1 "$out"
done
rule="{\"cmd\":\"auto_rule_save\",\"rule\":{\"target\":{\"kind\":\"apps\",\"apps\":[\"$new\"]},\"when\":{\"kind\":\"schedule\",\"days\":[1],\"from\":\"22:00\",\"to\":\"07:00\"},\"then\":{\"kind\":\"block\"}}}"
out=$(signed 1 "$rule"); count=$(ask "len(v['rules'])" auto); wrong=$(signed 1 "${rule/$new/nettle-test-new}")
gone=$(signed 1 '{"cmd":"auto_rule_delete","id":1}')
check "Its signed automatic rule works" "$([[ $out == '{"ok"'* && $count = 1 ]]; echo $?)" "$count rule: $out"
check "Not for an app that is not named by its path" "$(refused "$wrong" "does not know the app")" "$wrong"
check "It removes the rule" "$([[ $gone == '{"ok"'* ]] && [ "$(ask "len(v['rules'])" auto)" = 0 ]; echo $?)" "$gone"
out=$(signed 1 '{"cmd":"computer_limit_set","down":1048576,"up":null}'); down=$(ask "v['computer_limit_down']" status)
signed 1 '{"cmd":"computer_limit_set","down":null,"up":null}' > /dev/null
check "Its signed limit of the computer works" "$([ "$down" = 1048576 ] && [ "$(ask "v['computer_limit_down']" status)" = None ]; echo $?)" "$out"
raw "$($manager 1 passcode "$(challenge)" remote1)" > /dev/null; as child nettle lock open <<< remote1 > /dev/null
check "It sets the passcode" "$([ "$(state)" = open ]; echo $?)" "$(state)"
out=$(nettle log --limit 200); check "The log names it" "$([[ $out == *"Sent by Main PC, which manages the lock: block $new"* && $out == *"Passcode of the lock set by Main PC"* ]]; echo $?)" "$(grep -c "Main PC" <<< "$out") lines"
old=$($manager 1 sign "$(challenge)" '{"cmd":"lock_off"}'); nettle lock on --owner "$id" --owner-name "Main PC" > /dev/null 2>&1; out=$(raw "$old")
check "A command for an earlier lock does nothing" "$([[ $out == *"too long"* ]] && [ "$(state)" = on ]; echo $?)" "$out"
out=$(signed 1 '{"cmd":"lock_off"}'); check "It removes the lock" "$([ "$(state)" = off ] && [ ! -e $file ]; echo $?)" "$out"
check "Blocks stay when the lock goes" "$([[ $(nettle rules) == *$new* ]]; echo $?)" "$(nettle rules | tail -1)"

# --- Asking on a terminal, and a lock without a passcode ---
printf 'secret1\n' | nettle lock on --passcode > /dev/null 2>&1
# Typed only when it is asked for, because the terminal shows what comes earlier.
typed=$(mktemp)
(for _ in $(seq 100); do grep -q "Passcode: " "$typed" && break; sleep 0.1; done
 printf 'secret1\n'
 for _ in $(seq 100); do [ "$(state)" = on ] || break; sleep 0.1; done) | sudo -u child script -qec "nettle lock open" /dev/null > "$typed" 2>&1
out=$(cat "$typed")
check "A typed passcode is not shown" "$([ "$(state)" = open ] && [[ $out == *"Passcode: "* && $out != *secret1* ]]; echo $?)" "$(tr -d '\r' <<< "$out" | head -1)"
nettle lock off > /dev/null; nettle lock on > /dev/null 2>&1
out=$(raw '{"cmd":"lock_set_passcode","new":"mine123","old":null}'); check "Without --passcode nobody else can choose one" "$(refused "$out" "Enter the old passcode")" "$out"
out=$(as child nettle lock open < /dev/null); check "Then it needs sudo" "$(refused "$out" "sudo nettle lock open")" "$out"
for request in '{"cmd":"lock_on","owner":null}' '{"cmd":"lock_on","owner":null,"grant":false}'; do # Each replaces the lock.
    raw "$request" root > /dev/null; out=$(raw '{"cmd":"lock_set_passcode","new":"mine123","old":null}')
    [ "$(refused "$out" "Enter the old passcode")" = 0 ] && [ "$(ask "v['has_passcode']" lock)" = False ] || check "After $request" 1 "$out"
done
nettle lock off > /dev/null; nettle lock on --grant > /dev/null 2>&1
out=$(raw '{"cmd":"lock_set_passcode","new":"second2","old":null}'); again=$(raw '{"cmd":"lock_set_passcode","new":"mine123","old":null}')
as child nettle lock open <<< second2 > /dev/null
check "With --grant a member chooses one, once" "$([[ $out == '{"ok"'* && $again == *"Enter the old passcode"* ]] && [ "$(state)" = open ]; echo $?)" "$again"
out=$(raw "{\"cmd\":\"lock_on\",\"owner\":{\"id\":\"$id\",\"name\":\"PC\"},\"grant\":true}" root)
check "Not for a lock that another PC manages" "$([[ $out == *'"error"'* ]] && [ "$(ask "v['owner']" lock)" = None ]; echo $?)" "$out"

# --- The question of the desktop ---
install -D -m644 packaging/io.github.hasi98.nettle.policy /usr/share/polkit-1/actions/io.github.hasi98.nettle.policy
if command -v pkaction > /dev/null; then
    # polkit may need a moment to notice the new file.
    for _ in $(seq 20); do out=$(pkaction --verbose --action-id io.github.hasi98.nettle.lock 2>&1) && break; sleep 0.5; done
    check "polkit accepts the policy" "$([ "$(grep -cE 'implicit (any|inactive|active): +auth_admin$' <<< "$out")" = 3 ] && [[ $out == *"/usr/bin/nettle"* ]]; echo $?)" "$(grep message: <<< "$out" | xargs)"
else skip "polkit accepts the policy" "pkaction is missing"; fi
nettle lock off > /dev/null; nettle panic > /dev/null
