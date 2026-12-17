#!/bin/sh
# Independent watchdog loop for AutoRoute (§7)
# Checks every 2s: daemon PID, heartbeat freshness, MemAvailable >= safe threshold.
# 2 consecutive failures -> invokes rollback.sh and enters cooldown (no auto-flap).
set -u

PIDFILE=/var/run/autoroute/autoroute.pid
HEARTBEAT=/tmp/autoroute/heartbeat
COOLDOWN_FLAG=/tmp/autoroute/watchdog.tripped
ROLLBACK=/usr/share/autoroute/rollback.sh
MEM_SAFE_MIB=24
FAIL_COUNT=0

while true; do
    sleep 2

    # Once tripped, stay in safe cooldown until user explicitly clears/re-enables
    if [ -f "$COOLDOWN_FLAG" ]; then
        continue
    fi

    failed=0

    # 1. Check MemAvailable
    mem_avail="$(awk '/^MemAvailable:/ {print int($2/1024)}' /proc/meminfo 2>/dev/null || echo 999)"
    if [ "$mem_avail" -lt "$MEM_SAFE_MIB" ]; then
        logger -t autoroute-watchdog -p daemon.err "MemAvailable=${mem_avail}MiB < ${MEM_SAFE_MIB}MiB"
        failed=1
    fi

    # 2. Check daemon process alive
    if [ "$failed" -eq 0 ] && [ -f "$PIDFILE" ]; then
        pid="$(cat "$PIDFILE" 2>/dev/null || true)"
        if [ -z "$pid" ] || ! kill -0 "$pid" 2>/dev/null; then
            logger -t autoroute-watchdog -p daemon.err "autoroute daemon PID $pid not running"
            failed=1
        fi
    fi

    # 3. Check heartbeat age (<= 20s)
    if [ "$failed" -eq 0 ] && [ -f "$HEARTBEAT" ]; then
        hb="$(cat "$HEARTBEAT" 2>/dev/null || echo 0)"
        now="$(date +%s)"
        diff=$((now - hb))
        if [ "$diff" -gt 20 ]; then
            logger -t autoroute-watchdog -p daemon.err "heartbeat stale (${diff}s)"
            failed=1
        fi
    fi

    if [ "$failed" -eq 1 ]; then
        FAIL_COUNT=$((FAIL_COUNT + 1))
        if [ "$FAIL_COUNT" -ge 2 ]; then
            logger -t autoroute-watchdog -p daemon.crit "2 consecutive failures; triggering safe rollback and entering cooldown"
            touch "$COOLDOWN_FLAG"
            if [ -x "$ROLLBACK" ]; then
                /bin/sh "$ROLLBACK" --reason watchdog || true
            fi
            FAIL_COUNT=0
        fi
    else
        FAIL_COUNT=0
    fi
done
