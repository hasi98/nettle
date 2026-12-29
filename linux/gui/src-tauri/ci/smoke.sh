#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Starts the installed app on an empty X display against a made-up service.
# Run by the workflow as the normal user: smoke.sh FOLDER_FOR_SCREENSHOTS
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)

if [ -z "${NETTLE_SMOKE:-}" ]; then
    exec env NETTLE_SMOKE=1 LIBGL_ALWAYS_SOFTWARE=1 xvfb-run -a -s "-screen 0 1280x800x24" dbus-run-session -- bash "$0" "$@"
fi

shots=$(mkdir -p "$1" && cd "$1" && pwd)
work=$(mktemp -d)
export NETTLE_SOCKET=$work/nettled.sock XDG_RUNTIME_DIR=$work/run XDG_CONFIG_HOME=$work/config XDG_DATA_HOME=$work/data
export XDG_CACHE_HOME=$work/cache
mkdir -m700 "$XDG_RUNTIME_DIR"
asked=$work/asked.txt
notified=$shots/notifications.txt
service= app=

finish() {
    kill $service $app $(jobs -p) 2> /dev/null || true
}
trap finish EXIT

fail() {
    echo "FAIL: $1"
    import -window root "$shots/failed.png" || true
    tail -5 "$work/app.txt" 2> /dev/null | sed 's/^/error output of the app: /' || true
    exit 1
}
# Tries a command again until it works: wait_for SECONDS WHAT COMMAND...
wait_for() {
    local end=$((SECONDS + $1)) what=$2
    shift 2
    until "$@"; do
        [ $SECONDS -lt $end ] || fail "$what"
        sleep 0.5
    done
    echo "ok: $what"
}
window_open() { wmctrl -l | grep -q ' Nettle$'; }
app_ended() { ! kill -0 "$app" 2> /dev/null; }
listens() { ss -Huln "sport = :$port" | grep -q .; }
listens_no_more() { ! listens; }
mode() { stat -c %a "$1"; }
was_asked() { grep -qx "$1" "$asked"; }
start_service() {
    python3 "$here/fake_service.py" "$NETTLE_SOCKET" "$asked" "$1" &
    service=$!
}

if sudo -n nettle-gui 2> /dev/null; then fail "refuses to run as root"; fi

openbox &
stdbuf -oL dbus-monitor "interface='org.freedesktop.Notifications'" > "$notified" &
touch "$asked"
start_service 15

# One saved server, and remote control of this computer turned on, as if from an earlier start.
port=24680
remote=$XDG_CONFIG_HOME/io.github.hasi98.Nettle/remote.json
mkdir -p "$(dirname "$remote")"
(umask 077 && cat > "$remote") << END
{"host_enabled": true, "port": $port, "controllers": [], "devices": [{"id": "1", "kind": "server", "name": "web-1", "added_at": 1766600000,
 "server": {"name": "web-1", "host": "web-1.invalid", "user": "demo", "port": null, "identity_file": null, "view_only": true}}]}
END
nettle-gui > "$work/app.txt" 2>&1 &
app=$!

wait_for 60 "the window opens" window_open
wait_for 60 "asks for the status" was_asked status
wait_for 60 "asks for live speeds" was_asked live
wait_for 30 "asks for alerts" was_asked alerts
wait_for 30 "asks for the last minutes" was_asked recent
wait_for 30 "shows a notification for a new program" grep -q "backup-tool wants to connect" "$notified"
wait_for 30 "listens for paired computers" listens
grep -q '"secret_key": "' "$remote" || fail "saves the key of this computer"
[ "$(mode "$remote") $(mode "$(dirname "$remote")")" = "600 700" ] || fail "nobody else can read the key"
sleep 5
import -window root "$shots/window.png"
[ "$(identify -format %k "$shots/window.png")" -gt 200 ] || fail "the window shows something"

echo "The pages"
wmctrl -a Nettle
sleep 1
# Only shows that the keys arrive. The Remote page itself asks the service nothing.
xdotool key ctrl+4
wait_for 20 "opens the Ports page with the keyboard" was_asked ports
# window.png is Traffic, with one mark for 12 alerts and marks with "!", a dot and "New".
page() {
    xdotool key "$2"
    sleep 4
    import -window root "$shots/$1.png"
    [ "$(identify -format %k "$shots/$1.png")" -gt 200 ] || fail "the page $1 shows something"
}
page firewall ctrl+2
wait_for 20 "asks which new programs wait" was_asked ask
# From the search field back to the tabs of the page. Left goes from the first tab to the last one, Protection.
xdotool key ctrl+f shift+Tab shift+Tab
page protection Left
wait_for 20 "asks for blocked websites" was_asked sites
page connections ctrl+3
page remote ctrl+6
page settings ctrl+comma
xdotool key ctrl+1
sleep 1

echo "The service goes away"
kill "$service"
wait "$service" || true
sleep 5
app_ended && fail "survives a stopped service"
import -window root "$shots/no-service.png"

echo "The service is back, locked, and with one new alert"
: > "$asked"
FAKE_LOCKED=1 start_service 16
wait_for 30 "asks again after the service is back" was_asked live
wait_for 30 "shows a notification for the new alert" grep -q "Smoke alert 16" "$notified"
sleep 11
[ "$(grep -c "Smoke alert" "$notified")" = 1 ] || fail "one notification for one alert, none for old alerts"

wait_for 40 "asks whether this computer is locked" was_asked lock
page locked ctrl+2

timeout 10 nettle-gui || fail "a second start ends by itself"
[ "$(wmctrl -l | grep -c ' Nettle$')" = 1 ] || fail "a second start opens no second window"

# There is no tray on this display, so closing must quit.
wmctrl -c Nettle
wait_for 20 "closing the window quits without a tray" app_ended
listens_no_more || fail "the port closes with the app"
if grep -i "panicked" "$work/app.txt"; then fail "no panic"; fi
echo "All good"
