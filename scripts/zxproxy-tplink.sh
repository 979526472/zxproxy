#!/bin/sh
# ZXProxy service script for TP-LINK routers (br-lan / /Plugin)
# - LAN interface: br-lan
# - Install dir: /Plugin/zxproxy
# - Transparent proxy defaults to OFF; mixed proxy must be enabled in Web UI
PATH=/usr/sbin:/usr/bin:/sbin:/bin
export PATH

DIR="/Plugin/zxproxy"
BIN="$DIR/zxproxy"
CFG="$DIR/sing-box-config.json"
STATE="$DIR/state.json"
SELF="$DIR/zxproxy.sh"
LAN_IF="br-lan"

WD_PID="/var/run/zxproxy-wd.pid"
STOP_FLAG="/var/run/zxproxy.stop"
INIT="/etc/init.d/zxproxy"
RC_LINK="/etc/rc.d/S99zxproxy"

cleanup_tproxy() {
    # Prefer the binary's own cleanup (handles all interfaces and new chains)
    if [ -x "$BIN" ]; then
        "$BIN" --cleanup --lan-if "$LAN_IF" >/dev/null 2>&1 || \
        "$BIN" --cleanup >/dev/null 2>&1 || true
    fi
    if command -v nft >/dev/null 2>&1; then
        nft delete table inet zxproxy >/dev/null 2>&1 || true
    fi
    if command -v iptables >/dev/null 2>&1; then
        for bin in iptables ip6tables; do
            command -v "$bin" >/dev/null 2>&1 || continue
            if $bin -t nat -L ZXPROXY -n >/dev/null 2>&1 || \
               $bin -L ZXPROXY_FWD -n >/dev/null 2>&1 || \
               $bin -L ZXPROXY_IN -n >/dev/null 2>&1; then
                for iface_path in /sys/class/net/*; do
                    iface=${iface_path##*/}
                    [ "$iface" = "lo" ] && continue
                    while $bin -t nat -D PREROUTING -i "$iface" -j ZXPROXY 2>/dev/null; do :; done
                    while $bin -D FORWARD -i "$iface" -j ZXPROXY_FWD 2>/dev/null; do :; done
                    while $bin -D INPUT -i "$iface" -j ZXPROXY_IN 2>/dev/null; do :; done
                done
                $bin -t nat -F ZXPROXY 2>/dev/null
                $bin -t nat -X ZXPROXY 2>/dev/null
                $bin -F ZXPROXY_FWD 2>/dev/null
                $bin -X ZXPROXY_FWD 2>/dev/null
                $bin -F ZXPROXY_IN 2>/dev/null
                $bin -X ZXPROXY_IN 2>/dev/null
            fi
            if $bin -t nat -L ZXPROXY_OUT -n >/dev/null 2>&1; then
                while $bin -t nat -D OUTPUT -j ZXPROXY_OUT 2>/dev/null; do :; done
                $bin -t nat -F ZXPROXY_OUT 2>/dev/null
                $bin -t nat -X ZXPROXY_OUT 2>/dev/null
            fi
            if $bin -L ZXPROXY_OUT_FWD -n >/dev/null 2>&1; then
                while $bin -D OUTPUT -j ZXPROXY_OUT_FWD 2>/dev/null; do :; done
                $bin -F ZXPROXY_OUT_FWD 2>/dev/null
                $bin -X ZXPROXY_OUT_FWD 2>/dev/null
            fi
        done
    fi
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

kill_zxproxy_procs() {
    if command -v pkill >/dev/null 2>&1; then
        pkill -x zxproxy 2>/dev/null || true
    elif command -v killall >/dev/null 2>&1; then
        killall zxproxy 2>/dev/null || true
    fi
}

watchdog_loop() {
    echo $$ > "$WD_PID"
    rm -f "$STOP_FLAG"
    while [ ! -f "$STOP_FLAG" ]; do
        if [ -f "$CFG" ]; then
            "$BIN" --config "$CFG" --state "$STATE" --lan-if "$LAN_IF" \
                --web-listen 0.0.0.0:9090 \
                --mixed-listen 0.0.0.0:2334 \
                --dns-listen 0.0.0.0:15353 \
                --tcp-listen 0.0.0.0:12345 \
                >/dev/null 2>&1
        else
            "$BIN" --state "$STATE" --lan-if "$LAN_IF" \
                --web-listen 0.0.0.0:9090 \
                --mixed-listen 0.0.0.0:2334 \
                --dns-listen 0.0.0.0:15353 \
                --tcp-listen 0.0.0.0:12345 \
                >/dev/null 2>&1
        fi
        cleanup_tproxy
        [ -f "$STOP_FLAG" ] && break
        sleep 2
    done
    rm -f "$WD_PID" "$STOP_FLAG"
}

write_autostart() {
    cat > "$INIT" <<'INITEOF'
#!/bin/sh /etc/rc.common
START=99
STOP=10

start() {
    (
        for i in $(seq 1 90); do
            ip -4 addr show dev br-lan 2>/dev/null | grep -q "inet " && break
            sleep 1
        done
        sleep 20
        [ -f /var/run/zxproxy.stop ] && exit 0
        [ -x /Plugin/zxproxy/zxproxy.sh ] && /Plugin/zxproxy/zxproxy.sh start
    ) &
}

stop() {
    [ -x /Plugin/zxproxy/zxproxy.sh ] && /Plugin/zxproxy/zxproxy.sh stop
}
INITEOF
    chmod +x "$INIT"
    ln -sf ../init.d/zxproxy "$RC_LINK"
}

install_service() {
    mkdir -p "$DIR"
    [ -x "$BIN" ] || { echo "missing $BIN; upload the binary first" >&2; exit 1; }
    if [ ! -f "$CFG" ]; then
        cat > "$CFG" <<'CFGEOF'
{
  "dns": { "servers": [ { "type": "udp", "tag": "dnspod-dns", "server": "119.29.29.29" } ] },
  "outbounds": []
}
CFGEOF
    fi
    chmod +x "$BIN" "$SELF"
    write_autostart
    echo "installed: $DIR"
    echo "start with: $SELF start"
}

start_service() {
    [ -x "$BIN" ] || { echo "zxproxy binary not found: $BIN" >&2; exit 1; }
    if is_wd_running; then
        echo "zxproxy already running (watchdog pid $(cat "$WD_PID"))"
        exit 0
    fi
    rm -f "$STOP_FLAG"
    if command -v setsid >/dev/null 2>&1; then
        setsid /bin/sh "$SELF" _watchdog >/dev/null 2>&1 </dev/null &
    else
        (/bin/sh "$SELF" _watchdog >/dev/null 2>&1 </dev/null &)
    fi
    sleep 1
    echo "zxproxy started (self-healing enabled, zero disk log)"
}

stop_service() {
    touch "$STOP_FLAG"
    if [ -f "$WD_PID" ]; then
        P=$(cat "$WD_PID" 2>/dev/null)
        [ -n "$P" ] && kill "$P" 2>/dev/null
    fi
    kill_zxproxy_procs
    cleanup_tproxy
    rm -f "$WD_PID"
    echo "zxproxy stopped and firewall rules cleaned"
}

status_service() {
    if is_wd_running; then
        echo "watchdog: running (pid $(cat "$WD_PID"))"
    else
        echo "watchdog: stopped"
    fi
    PIDS=$(pidof zxproxy 2>/dev/null)
    if [ -n "$PIDS" ]; then
        P=$(echo "$PIDS" | awk '{print $1}')
        RSS=$(awk '/VmRSS/{print $2}' "/proc/$P/status" 2>/dev/null)
        echo "zxproxy: running (pid $PIDS, RSS ${RSS:-?} kB)"
    else
        echo "zxproxy: stopped"
    fi
    if iptables -t nat -L ZXPROXY -n >/dev/null 2>&1 || \
       iptables -t nat -L ZXPROXY_OUT -n >/dev/null 2>&1; then
        echo "tproxy: ENABLED"
    else
        echo "tproxy: disabled"
    fi
}

upgrade_service() {
    SRC="${2:-/tmp/zxproxy.new}"
    [ -x "$SRC" ] || { echo "missing new binary: $SRC" >&2; exit 1; }
    /bin/sh "$SELF" stop
    cp "$SRC" "$DIR/zxproxy.new" || exit 1
    chmod +x "$DIR/zxproxy.new"
    mv "$DIR/zxproxy.new" "$BIN" || exit 1
    /bin/sh "$SELF" start
    /bin/sh "$SELF" status
}

case "$1" in
    _watchdog)
        watchdog_loop
        ;;
    install)
        install_service
        ;;
    start)
        start_service
        ;;
    stop)
        stop_service
        ;;
    restart)
        /bin/sh "$SELF" stop
        sleep 1
        /bin/sh "$SELF" start
        ;;
    status)
        status_service
        ;;
    autostart)
        write_autostart
        echo "autostart configured: $INIT -> $RC_LINK"
        ;;
    upgrade)
        upgrade_service "$@"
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
        rm -f "$RC_LINK" "$INIT"
        rm -rf "$DIR" "$STOP_FLAG" "$WD_PID"
        echo "zxproxy completely uninstalled"
        ;;
    *)
        echo "Usage: $0 {install|start|stop|restart|status|autostart|upgrade|reset-password|uninstall}"
        exit 1
        ;;
esac
