#!/bin/sh
# Launch the installed desktop app on a virtual X display and check that its
# window appears, the WebKit renderer starts, and the app keeps running.
# Needs xvfb, x11-utils, x11-apps, dbus-x11 and imagemagick.
# Usage: desktop-smoke.sh [SCREENSHOT.png] [SECONDS]
set -u
shot=${1:-/tmp/desktop-smoke.png}
hold=${2:-10}

if [ -z "${BSV_SMOKE_INNER:-}" ]; then
    export BSV_SMOKE_INNER=1
    exec xvfb-run -a -s "-screen 0 1280x800x24" dbus-launch --exit-with-session sh "$0" "$shot" "$hold"
fi

log=$(mktemp)
fail() {
    echo "FAIL $1"
    cat "$log"
    kill "$pid" 2>/dev/null
    echo "RESULT desktop-smoke FAIL"
    exit 1
}

export NO_AT_BRIDGE=1 WEBKIT_DISABLE_COMPOSITING_MODE=1 LIBGL_ALWAYS_SOFTWARE=1
echo "launching /usr/bin/buttersauce-vault-desktop as $(id -un) on DISPLAY=$DISPLAY"
/usr/bin/buttersauce-vault-desktop >"$log" 2>&1 &
pid=$!

i=0
until xwininfo -root -tree | grep -q '"Buttersauce Vault"'; do
    kill -0 "$pid" 2>/dev/null || fail "app exited before showing a window"
    i=$((i + 1))
    [ "$i" -le 60 ] || fail "no window after 30s"
    sleep 0.5
done
echo "PASS window mapped"
sleep "$hold"
kill -0 "$pid" 2>/dev/null || fail "app exited within ${hold}s"
echo "PASS app still running after ${hold}s"
xwininfo -name "Buttersauce Vault" | grep -E 'Width|Height|Map State'
ps -o pid,ppid,comm --ppid "$pid"
pgrep -u "$(id -u)" -f WebKitWebProcess >/dev/null || fail "WebKit renderer not running"
echo "PASS WebKit renderer running"
xwd -root -silent | convert xwd:- "$shot" || fail "screenshot failed"
colors=$(identify -format %k "$shot")
[ "$colors" -gt 16 ] || fail "window content is blank ($colors colors)"
echo "PASS window content rendered ($colors colors) -> $shot"
if grep -Eiq 'panicked|fatal runtime|segmentation fault' "$log"; then fail "crash in app output"; fi
echo "PASS no panic in app output"
kill -TERM "$pid"
wait "$pid" 2>/dev/null
echo "stopped with SIGTERM (status $?)"
echo "--- app output ---"
cat "$log"
echo "--- end ---"
echo "RESULT desktop-smoke PASS"
