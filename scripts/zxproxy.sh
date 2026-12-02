#!/bin/sh
# ZXProxy self-healing service script for ZTE BE7200 Pro+ (SR7410)
# - Zero persistent logs (stdout/stderr -> /dev/null; recent 30 conns kept in RAM only)
# - Self-healing: if zxproxy crashes, immediately clears ZXPROXY iptables (<0.1s) then restarts
# - Boot default: global transparent proxy is always OFF until manually enabled in Web UI
# - One-command clean uninstall: /Plugin/zxproxy/zxproxy.sh uninstall

DIR="/Plugin/zxproxy"
BIN="$DIR/zxproxy"
CFG="$DIR/sing-box-config.json"
STATE="$DIR/state.json"
WD_PID="/var/zxproxy-wd.pid"
STOP_FLAG="/var/zxproxy.stop"
HOOK_FILE="/Plugin/dlspeed_rt/dlspeed_monitor.sh"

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
        "$BIN" --config "$CFG" --state "$STATE" --lan-if br0 \
            --web-listen 0.0.0.0:9090 \
            --mixed-listen 0.0.0.0:2334 \
            --dns-listen 0.0.0.0:15353 \
            --tcp-listen 0.0.0.0:12345 \
            >/dev/null 2>&1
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
        if is_wd_running; then
            echo "zxproxy already running (watchdog pid $(cat "$WD_PID"))"
            exit 0
        fi
        rm -f "$STOP_FLAG"
        ("$0" _watchdog >/dev/null 2>&1 </dev/null &)
        sleep 1
        echo "zxproxy started (self-healing enabled, zero disk log)"
        ;;
    stop)
        touch "$STOP_FLAG"
        if [ -f "$WD_PID" ]; then
            P=$(cat "$WD_PID" 2>/dev/null)
            [ -n "$P" ] && kill "$P" 2>/dev/null
        fi
        killall zxproxy 2>/dev/null
        cleanup_tproxy
        rm -f "$WD_PID"
        echo "zxproxy stopped and iptables cleaned"
        ;;
    restart)
        "$0" stop
        sleep 1
        "$0" start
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
        if ! grep -q "while true" "$HOOK_FILE" 2>/dev/null; then
            echo "cannot find 'while true' in $HOOK_FILE; please add autostart manually" >&2
            exit 1
        fi
        awk '!done && /while true/ { print "[ -x /Plugin/zxproxy/zxproxy.sh ] && /Plugin/zxproxy/zxproxy.sh start & # zxproxy-autostart"; done=1 } { print }' "$HOOK_FILE" > "${HOOK_FILE}.tmp" \
            && grep -q "zxproxy-autostart" "${HOOK_FILE}.tmp" \
            && mv "${HOOK_FILE}.tmp" "$HOOK_FILE" \
            && chmod +x "$HOOK_FILE" \
            || { rm -f "${HOOK_FILE}.tmp"; echo "failed to update $HOOK_FILE" >&2; exit 1; }
        echo "zxproxy autostart configured in $HOOK_FILE"
        ;;
    reset-password)
        "$BIN" --reset-password --state "$STATE" || exit 1
        if is_wd_running; then
            "$0" restart
        fi
        echo "admin password has been reset to default: admin"
        ;;
    uninstall)
        "$0" stop
        if [ -f "$HOOK_FILE" ]; then
            grep -v "zxproxy-autostart" "$HOOK_FILE" > "${HOOK_FILE}.tmp" && mv "${HOOK_FILE}.tmp" "$HOOK_FILE" && chmod +x "$HOOK_FILE"
        fi
        rm -rf "$DIR" "$STOP_FLAG" "$WD_PID"
        echo "zxproxy completely uninstalled (stock router state restored)"
        ;;
    *)
        echo "Usage: $0 {start|stop|restart|status|autostart|reset-password|uninstall}"
        exit 1
        ;;
esac
