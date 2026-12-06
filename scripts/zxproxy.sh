#!/bin/sh
# ZXProxy self-healing service script for ZTE routers (SR7410 default, SR6211 compatible)
# - Zero persistent logs (stdout/stderr -> /dev/null; recent conns kept in RAM only)
# - Self-healing: if zxproxy crashes, immediately clears ZXPROXY iptables (<0.1s) then restarts
# - Boot default: global transparent proxy is always OFF until manually enabled in Web UI
# - One-command clean uninstall: <install-dir>/zxproxy.sh uninstall

case "$0" in
    */*)
        _dir=${0%/*}
        _base=${0##*/}
        [ -z "$_dir" ] && _dir="/"
        ;;
    *)
        _dir="."
        _base="$0"
        ;;
esac
SCRIPT_DIR=$(cd "$_dir" 2>/dev/null && pwd)
if [ -n "$SCRIPT_DIR" ]; then
    SELF="$SCRIPT_DIR/$_base"
else
    SELF="$0"
fi

if [ -n "$ZXPROXY_DIR" ]; then
    DIR="$ZXPROXY_DIR"
    if [ "$DIR" = "/status/zxproxy" ]; then
        MODEL="sr6211"
        HOOK_FILE="/owdptsplugin/bin/owdpts/start.sh"
    else
        MODEL="default"
        HOOK_FILE="/Plugin/dlspeed_rt/dlspeed_monitor.sh"
    fi
elif [ "$SCRIPT_DIR" = "/status/zxproxy" ] || { [ ! -d /Plugin ] && [ -d /status ]; }; then
    MODEL="sr6211"
    DIR="/status/zxproxy"
    HOOK_FILE="/owdptsplugin/bin/owdpts/start.sh"
else
    MODEL="default"
    DIR="/Plugin/zxproxy"
    HOOK_FILE="/Plugin/dlspeed_rt/dlspeed_monitor.sh"
fi

[ -n "$ZXPROXY_HOOK_FILE" ] && HOOK_FILE="$ZXPROXY_HOOK_FILE"

BIN="$DIR/zxproxy"
CFG="$DIR/sing-box-config.json"
STATE="$DIR/state.json"
WD_PID="/var/zxproxy-wd.pid"
STOP_FLAG="/var/zxproxy.stop"

cleanup_tproxy() {
    for bin in iptables ip6tables; do
        while $bin -t nat -D PREROUTING -i br0 -j ZXPROXY 2>/dev/null; do :; done
        $bin -t nat -F ZXPROXY 2>/dev/null
        $bin -t nat -X ZXPROXY 2>/dev/null
        while $bin -D FORWARD -i br0 -j ZXPROXY_FWD 2>/dev/null; do :; done
        $bin -F ZXPROXY_FWD 2>/dev/null
        $bin -X ZXPROXY_FWD 2>/dev/null
    done
    while iptables -D FORWARD -i br0 -p udp -d 198.19.240.0/20 --dport 443 -j REJECT 2>/dev/null; do :; done
}

is_wd_running() {
    if [ -f "$WD_PID" ]; then
        P=$(cat "$WD_PID" 2>/dev/null)
        if [ -n "$P" ] && kill -0 "$P" 2>/dev/null; then
            return 0
        fi
    fi
    return 1
}

watchdog_loop() {
    echo $$ > "$WD_PID"
    rm -f "$STOP_FLAG"
    while [ ! -f "$STOP_FLAG" ]; do
        if [ -f "$CFG" ]; then
            "$BIN" --config "$CFG" --state "$STATE" --lan-if br0 \
                --web-listen 0.0.0.0:9090 \
                --mixed-listen 0.0.0.0:2334 \
                --dns-listen 0.0.0.0:15353 \
                --tcp-listen 0.0.0.0:12345 \
                >/dev/null 2>&1
        else
            "$BIN" --state "$STATE" --lan-if br0 \
                --web-listen 0.0.0.0:9090 \
                --mixed-listen 0.0.0.0:2334 \
                --dns-listen 0.0.0.0:15353 \
                --tcp-listen 0.0.0.0:12345 \
                >/dev/null 2>&1
        fi
        # Immediately restore stock DNS/FFE if zxproxy exited for any reason
        cleanup_tproxy
        [ -f "$STOP_FLAG" ] && break
        sleep 2
    done
    rm -f "$WD_PID" "$STOP_FLAG"
}

case "$1" in
    _watchdog)
        watchdog_loop
        ;;
    start)
        if [ ! -x "$BIN" ]; then
            echo "zxproxy binary not found or not executable: $BIN" >&2
            exit 1
        fi
        if is_wd_running; then
            echo "zxproxy already running (watchdog pid $(cat "$WD_PID"))"
            exit 0
        fi
        rm -f "$STOP_FLAG"
        if (which setsid >/dev/null 2>&1) || (command -v setsid >/dev/null 2>&1); then
            setsid /bin/sh "$SELF" _watchdog >/dev/null 2>&1 </dev/null &
        else
            (/bin/sh "$SELF" _watchdog >/dev/null 2>&1 </dev/null &)
        fi
        sleep 1
        echo "zxproxy started (self-healing enabled, zero disk log)"
        ;;
    stop)
        touch "$STOP_FLAG"
        if [ -f "$WD_PID" ]; then
            P=$(cat "$WD_PID" 2>/dev/null)
            [ -n "$P" ] && kill "$P" 2>/dev/null
        fi
        killall zxproxy 2>/dev/null || true
        cleanup_tproxy
        rm -f "$WD_PID"
        echo "zxproxy stopped and iptables cleaned"
        ;;
    restart)
        /bin/sh "$SELF" stop
        sleep 1
        /bin/sh "$SELF" start
        ;;
    status)
        if is_wd_running; then
            echo "watchdog: running (pid $(cat "$WD_PID"))"
        else
            echo "watchdog: stopped"
        fi
        ps | grep "zxproxy" | grep -v grep | grep -v "zxproxy.sh" || echo "zxproxy: stopped"
        if iptables -t nat -C PREROUTING -i br0 -j ZXPROXY 2>/dev/null; then
            echo "tproxy: ENABLED"
        else
            echo "tproxy: disabled"
        fi
        ;;
    autostart)
        if [ ! -f "$HOOK_FILE" ]; then
            echo "hook file not found: $HOOK_FILE" >&2
            exit 1
        fi
        if grep -q "zxproxy-autostart" "$HOOK_FILE" 2>/dev/null; then
            echo "zxproxy autostart already configured"
            exit 0
        fi
        AUTOSTART_LINE="[ -x $DIR/zxproxy.sh ] && $DIR/zxproxy.sh start & # zxproxy-autostart"
        if [ "$MODEL" = "sr6211" ]; then
            if ! grep -q "^exit 0" "$HOOK_FILE" 2>/dev/null; then
                echo "cannot find 'exit 0' in $HOOK_FILE; please add autostart manually" >&2
                exit 1
            fi
            awk -v line="$AUTOSTART_LINE" '!done && /^exit 0/ { print line; done=1 } { print }' "$HOOK_FILE" > "${HOOK_FILE}.tmp" \
                && grep -q "zxproxy-autostart" "${HOOK_FILE}.tmp" \
                && mv "${HOOK_FILE}.tmp" "$HOOK_FILE" \
                && chmod +x "$HOOK_FILE" \
                || { rm -f "${HOOK_FILE}.tmp"; echo "failed to update $HOOK_FILE" >&2; exit 1; }
        else
            if ! grep -q "while true" "$HOOK_FILE" 2>/dev/null; then
                echo "cannot find 'while true' in $HOOK_FILE; please add autostart manually" >&2
                exit 1
            fi
            awk -v line="$AUTOSTART_LINE" '!done && /while true/ { print line; done=1 } { print }' "$HOOK_FILE" > "${HOOK_FILE}.tmp" \
                && grep -q "zxproxy-autostart" "${HOOK_FILE}.tmp" \
                && mv "${HOOK_FILE}.tmp" "$HOOK_FILE" \
                && chmod +x "$HOOK_FILE" \
                || { rm -f "${HOOK_FILE}.tmp"; echo "failed to update $HOOK_FILE" >&2; exit 1; }
        fi
        echo "zxproxy autostart configured in $HOOK_FILE"
        ;;
    reset-password)
        "$BIN" --reset-password --state "$STATE" || exit 1
        if is_wd_running; then
            /bin/sh "$SELF" restart
        fi
        echo "admin password has been reset to default: admin"
        ;;
    uninstall)
        /bin/sh "$SELF" stop
        if [ -f "$HOOK_FILE" ]; then
            grep -v "zxproxy-autostart" "$HOOK_FILE" > "${HOOK_FILE}.tmp" || true
            mv "${HOOK_FILE}.tmp" "$HOOK_FILE" && chmod +x "$HOOK_FILE" || rm -f "${HOOK_FILE}.tmp"
        fi
        rm -rf "$DIR" "$STOP_FLAG" "$WD_PID"
        echo "zxproxy completely uninstalled (stock router state restored)"
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status|autostart|reset-password|uninstall}"
        exit 1
        ;;
esac
