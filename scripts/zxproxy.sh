#!/bin/sh
# ZXProxy unified self-healing service & installer script (ZTE routers + generic Linux)
# - Zero persistent logs (stdout/stderr -> /dev/null; recent conns kept in RAM only)
# - Self-healing: if zxproxy exits unexpectedly, immediately cleans firewall rules (<0.1s) then restarts
# - Boot default: transparent proxy is OFF until enabled in Web UI; :2334 mixed proxy is OFF by default
# - Usage (ZTE): /Plugin/zxproxy/zxproxy.sh {start|stop|restart|status|autostart|reset-password|uninstall}
# - Usage (Linux): sudo ./scripts/zxproxy.sh {install|upgrade|start|stop|restart|status|autostart|reset-password|uninstall}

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
    elif [ -d /Plugin ]; then
        MODEL="default"
        HOOK_FILE="/Plugin/dlspeed_rt/dlspeed_monitor.sh"
    else
        MODEL="linux"
        HOOK_FILE=""
    fi
elif [ "$SCRIPT_DIR" = "/status/zxproxy" ] || { [ ! -d /Plugin ] && [ -d /status ]; }; then
    MODEL="sr6211"
    DIR="/status/zxproxy"
    HOOK_FILE="/owdptsplugin/bin/owdpts/start.sh"
elif [ -d /Plugin ]; then
    MODEL="default"
    DIR="/Plugin/zxproxy"
    HOOK_FILE="/Plugin/dlspeed_rt/dlspeed_monitor.sh"
else
    MODEL="linux"
    case "${1:-}" in
        install|upgrade)
            DIR="/opt/zxproxy"
            ;;
        *)
            if [ -x "$SCRIPT_DIR/zxproxy" ]; then
                DIR="$SCRIPT_DIR"
            else
                DIR="/opt/zxproxy"
            fi
            ;;
    esac
    HOOK_FILE=""
fi

[ -n "$ZXPROXY_HOOK_FILE" ] && HOOK_FILE="$ZXPROXY_HOOK_FILE"

BIN="$DIR/zxproxy"
CFG="$DIR/sing-box-config.json"
STATE="$DIR/state.json"

if [ "$MODEL" = "linux" ]; then
    if [ -d /var/run ]; then
        WD_PID="/var/run/zxproxy-wd.pid"
        STOP_FLAG="/var/run/zxproxy.stop"
    else
        WD_PID="/tmp/zxproxy-wd.pid"
        STOP_FLAG="/tmp/zxproxy.stop"
    fi
else
    WD_PID="/var/zxproxy-wd.pid"
    STOP_FLAG="/var/zxproxy.stop"
fi

cleanup_tproxy() {
    if [ -x "$BIN" ]; then
        "$BIN" --cleanup >/dev/null 2>&1 || true
    fi
    if command -v nft >/dev/null 2>&1; then
        nft delete table inet zxproxy >/dev/null 2>&1 || true
    fi
    if command -v iptables >/dev/null 2>&1; then
        for bin in iptables ip6tables; do
            command -v "$bin" >/dev/null 2>&1 || continue
            # Fast-path: only scan interfaces if ZXPROXY/ZXPROXY_FWD/ZXPROXY_IN chains actually exist
            if $bin -t nat -L ZXPROXY -n >/dev/null 2>&1 || $bin -L ZXPROXY_FWD -n >/dev/null 2>&1 || $bin -L ZXPROXY_IN -n >/dev/null 2>&1; then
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

check_linux_env() {
    OS=$(uname -s)
    if [ "$OS" != "Linux" ]; then
        echo "[error] Linux only (current: $OS)" >&2
        exit 1
    fi
    if [ "$(id -u)" -ne 0 ]; then
        echo "[error] root privileges required (please run with sudo)" >&2
        exit 1
    fi
    if ! command -v iptables >/dev/null 2>&1 && ! command -v nft >/dev/null 2>&1; then
        echo "[error] neither iptables nor nftables (nft) found; please install one first" >&2
        exit 1
    fi
}

detect_musl_target() {
    case "$(uname -m)" in
        x86_64|amd64)
            echo "x86_64-unknown-linux-musl"
            ;;
        aarch64|arm64)
            echo "aarch64-unknown-linux-musl"
            ;;
        armv7l|armhf)
            echo "armv7-unknown-linux-musleabihf"
            ;;
        *)
            echo ""
            ;;
    esac
}

find_source_bin() {
    if [ -n "${ZXPROXY_BIN:-}" ]; then
        if [ -x "$ZXPROXY_BIN" ]; then
            echo "$ZXPROXY_BIN"
            return 0
        fi
        return 1
    fi

    if [ "$SCRIPT_DIR" != "$DIR" ] && [ -x "$SCRIPT_DIR/zxproxy" ]; then
        echo "$SCRIPT_DIR/zxproxy"
        return 0
    fi

    if [ -x "./zxproxy" ]; then
        echo "./zxproxy"
        return 0
    fi

    TARGET_TRIPLE=$(detect_musl_target)
    BEST=""
    for target_root in "$SCRIPT_DIR/../target" "./target"; do
        for rel in \
            "release/zxproxy" \
            ${TARGET_TRIPLE:+"$TARGET_TRIPLE/release/zxproxy"}; do
            candidate="$target_root/$rel"
            if [ -x "$candidate" ]; then
                if [ -z "$BEST" ] || [ "$candidate" -nt "$BEST" ]; then
                    BEST="$candidate"
                fi
            fi
        done
    done

    if [ -n "$BEST" ]; then
        echo "$BEST"
        return 0
    fi
    return 1
}

watchdog_loop() {
    echo $$ > "$WD_PID"
    rm -f "$STOP_FLAG"
    while [ ! -f "$STOP_FLAG" ]; do
        if [ -f "$CFG" ]; then
            "$BIN" --config "$CFG" --state "$STATE" \
                --web-listen 0.0.0.0:9090 \
                --mixed-listen 0.0.0.0:2334 \
                --tcp-listen 0.0.0.0:12345 \
                >/dev/null 2>&1
        else
            "$BIN" --state "$STATE" \
                --web-listen 0.0.0.0:9090 \
                --mixed-listen 0.0.0.0:2334 \
                --tcp-listen 0.0.0.0:12345 \
                >/dev/null 2>&1
        fi
        # Immediately restore stock DNS/FFE or clean host rules if zxproxy exited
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
    install|upgrade)
        check_linux_env
        SRC_BIN=$(find_source_bin) || {
            echo "[error] zxproxy binary not found (build with 'cargo build --release --locked' or place zxproxy in the same directory)" >&2
            exit 1
        }
        echo "Using binary: $SRC_BIN"
        mkdir -p "$DIR"
        if [ "$1" = "upgrade" ] && [ -x "$DIR/zxproxy.sh" ]; then
            /bin/sh "$DIR/zxproxy.sh" stop || true
        fi
        cp "$SRC_BIN" "$DIR/zxproxy.new"
        chmod +x "$DIR/zxproxy.new"
        mv "$DIR/zxproxy.new" "$DIR/zxproxy"
        if [ "$SELF" != "$DIR/zxproxy.sh" ]; then
            cp "$SELF" "$DIR/zxproxy.sh"
            chmod +x "$DIR/zxproxy.sh"
        fi
        /bin/sh "$DIR/zxproxy.sh" start
        /bin/sh "$DIR/zxproxy.sh" status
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
            setsid /bin/sh "$DIR/zxproxy.sh" _watchdog >/dev/null 2>&1 </dev/null &
        else
            (/bin/sh "$DIR/zxproxy.sh" _watchdog >/dev/null 2>&1 </dev/null &)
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
        kill_zxproxy_procs
        cleanup_tproxy
        rm -f "$WD_PID"
        echo "zxproxy stopped and firewall rules cleaned"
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
        if [ "$MODEL" = "linux" ] && command -v pgrep >/dev/null 2>&1; then
            PIDS=$(pgrep -x zxproxy 2>/dev/null || true)
            if [ -n "$PIDS" ]; then
                echo "zxproxy: running (pid $PIDS)"
            else
                echo "zxproxy: stopped"
            fi
        else
            ps | grep "zxproxy" | grep -v grep | grep -v "zxproxy.sh" || echo "zxproxy: stopped"
        fi
        if (command -v nft >/dev/null 2>&1 && nft list table inet zxproxy >/dev/null 2>&1) \
            || (command -v iptables >/dev/null 2>&1 && { iptables -t nat -L ZXPROXY_OUT -n >/dev/null 2>&1 || iptables -t nat -L ZXPROXY -n >/dev/null 2>&1; }); then
            echo "tproxy: ENABLED"
        else
            echo "tproxy: disabled"
        fi
        ;;
    autostart)
        if [ "$MODEL" = "linux" ]; then
            HOOK_LINE="$DIR/zxproxy.sh start # zxproxy-autostart"
            if [ -f /etc/rc.local ]; then
                if grep -q "zxproxy-autostart" /etc/rc.local 2>/dev/null; then
                    echo "zxproxy autostart already configured in /etc/rc.local"
                    exit 0
                fi
                if grep -q "^exit 0" /etc/rc.local 2>/dev/null; then
                    awk -v line="$HOOK_LINE" '!done && /^exit 0/ { print line; done=1 } { print }' /etc/rc.local > /etc/rc.local.tmp \
                        && mv /etc/rc.local.tmp /etc/rc.local
                else
                    printf '%s\n' "$HOOK_LINE" >> /etc/rc.local
                fi
                chmod +x /etc/rc.local
                echo "zxproxy autostart configured in /etc/rc.local"
            elif command -v crontab >/dev/null 2>&1; then
                if crontab -l 2>/dev/null | grep -q "zxproxy-autostart"; then
                    echo "zxproxy autostart already configured in crontab"
                    exit 0
                fi
                (crontab -l 2>/dev/null; echo "@reboot $HOOK_LINE") | crontab -
                echo "zxproxy autostart configured in crontab (@reboot)"
            else
                echo "no /etc/rc.local or crontab found; please run '$DIR/zxproxy.sh start' on boot" >&2
                exit 1
            fi
            exit 0
        fi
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
        if [ "$MODEL" = "linux" ]; then
            if [ -f /etc/rc.local ] && grep -q "zxproxy-autostart" /etc/rc.local 2>/dev/null; then
                grep -v "zxproxy-autostart" /etc/rc.local > /etc/rc.local.tmp && mv /etc/rc.local.tmp /etc/rc.local
                chmod +x /etc/rc.local
            fi
            if command -v crontab >/dev/null 2>&1 && crontab -l 2>/dev/null | grep -q "zxproxy-autostart"; then
                crontab -l 2>/dev/null | grep -v "zxproxy-autostart" | crontab -
            fi
        elif [ -f "$HOOK_FILE" ]; then
            grep -v "zxproxy-autostart" "$HOOK_FILE" > "${HOOK_FILE}.tmp" || true
            mv "${HOOK_FILE}.tmp" "$HOOK_FILE" && chmod +x "$HOOK_FILE" || rm -f "${HOOK_FILE}.tmp"
        fi
        rm -rf "$DIR" "$STOP_FLAG" "$WD_PID"
        echo "zxproxy completely uninstalled"
        ;;
    *)
        echo "Usage: $0 {install|upgrade|start|stop|restart|status|autostart|reset-password|uninstall}"
        exit 1
        ;;
esac
