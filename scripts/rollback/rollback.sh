#!/bin/sh
# AutoRoute Precision Rollback Script (§7)
# - Clears dynamic provider files (valid empty YAML, never leaves broken references)
# - Sets autoroute UCI mode to OFF (preserving user's unrelated configs)
# - If optional DNS Gateway state backup exists, restores ONLY AutoRoute-owned UCI keys
#   individually without ever overwriting /etc/config/dhcp wholesale!
set -eu

REASON="${2:-manual}"
PROV_DIR="/tmp/autoroute/providers"
BACKUP_STATE="/etc/autoroute/dns-backup.state"

logger -t autoroute-rollback "Starting precision rollback (reason=$REASON)" 2>/dev/null || true

# 1. Replace dynamic provider files atomically with valid empty YAML
if [ -d "$PROV_DIR" ]; then
    for f in autoroute_direct.yaml autoroute_proxy.yaml; do
        tmp="$PROV_DIR/.${f}.rollback.$$"
        printf 'payload: []\n' > "$tmp"
        chmod 0640 "$tmp" 2>/dev/null || true
        mv -f "$tmp" "$PROV_DIR/$f"
    done
fi

# 2. Attempt graceful Controller PUT refresh (non-fatal if Mihomo API unreachable)
if [ -x /usr/bin/autoroute ]; then
    /usr/bin/autoroute rollback >/dev/null 2>&1 || true
fi

# 3. Disable active AutoRoute mode in UCI (does not erase user's list preferences)
if command -v uci >/dev/null 2>&1; then
    if uci -q get autoroute.main >/dev/null 2>&1; then
        uci set autoroute.main.enabled='0'
        uci set autoroute.main.mode='OFF'
        uci commit autoroute
    fi

    # 4. Precision per-key DNS rollback ONLY if a backup record exists (Batch C / optional Gateway)
    # Format per line: SECTION|OPTION|EXISTED(0/1)|ORIG_VALUE
    if [ -f "$BACKUP_STATE" ]; then
        while IFS='|' read -r sec opt existed orig_val; do
            [ -n "$sec" ] || continue
            [ -n "$opt" ] || continue
            if [ "$existed" = "0" ]; then
                uci -q delete "dhcp.${sec}.${opt}" || true
            else
                uci set "dhcp.${sec}.${opt}=${orig_val}" || true
            fi
        done < "$BACKUP_STATE"
        uci commit dhcp || true
        if [ -x /etc/init.d/dnsmasq ]; then
            /etc/init.d/dnsmasq reload >/dev/null 2>&1 || true
        fi
        rm -f "$BACKUP_STATE"
    fi
fi

logger -t autoroute-rollback "Precision rollback completed (reason=$REASON)" 2>/dev/null || true
printf 'AutoRoute rollback completed (reason=%s)\n' "$REASON"
