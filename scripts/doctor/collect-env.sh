#!/bin/sh
# AutoRoute for OpenClash - Phase 0 只读环境采集脚本
# 严格只读：不修改任何配置、不打印 secret / 完整订阅 / 公网凭据 / 完整环境
set -eu

OUT_FILE="${1:-}"

emit() {
    if [ -n "$OUT_FILE" ]; then
        printf '%s\n' "$*" >> "$OUT_FILE"
    else
        printf '%s\n' "$*"
    fi
}

section() {
    emit ""
    emit "=== $1 ==="
}

run_ro() {
    label="$1"
    shift
    emit "--- $label ---"
    if out="$("$@" 2>&1)"; then
        emit "$out"
    else
        emit "[unavailable or non-zero exit: $?]"
    fi
}

if [ -n "$OUT_FILE" ]; then
    : > "$OUT_FILE"
fi

emit "# AutoRoute Phase 0 Read-Only Environment Snapshot"
emit "# Generated: $(date -u +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)"
emit "# Policy: READ-ONLY, NO SECRETS, NO SUBSCRIPTIONS, NO FULL ENV"

section "1. Hardware & OS"
run_ro "ubus system board" ubus call system board
run_ro "openwrt_release" cat /etc/openwrt_release
run_ro "uname -a" uname -a
run_ro "uname -m" uname -m
run_ro "uname -r" uname -r
if command -v apk >/dev/null 2>&1; then
    run_ro "apk --version" apk --version
    run_ro "apk --print-arch" apk --print-arch
elif command -v opkg >/dev/null 2>&1; then
    run_ro "opkg --version" opkg --version
    run_ro "opkg print-architecture" opkg print-architecture
else
    emit "package manager: unknown"
fi

section "2. Memory & Storage"
run_ro "free -m" free -m
run_ro "MemAvailable" grep -E '^(MemTotal|MemFree|MemAvailable|Buffers|Cached):' /proc/meminfo
run_ro "df -h /overlay /tmp" df -h /overlay /tmp

section "3. OpenClash & Mihomo (Sanitized)"
for bin in /etc/openclash/core/clash_meta /usr/bin/mihomo /usr/bin/clash; do
    if [ -x "$bin" ]; then
        run_ro "binary $bin -v" "$bin" -v
        run_ro "binary $bin -h (first 40 lines)" sh -c "\"$bin\" -h 2>&1 | head -n 40"
    fi
done
if command -v uci >/dev/null 2>&1; then
    emit "--- OpenClash UCI summary (redacted) ---"
    uci show openclash 2>/dev/null \
        | grep -Ev '(secret|password|token|subscribe|url|key|auth|cookie)' \
        | head -n 120 \
        | while IFS= read -r line; do emit "$line"; done || true
fi

# 仅读取进程有效 UID/GID、补充组、HomeDir(-d) 和 SAFE_PATHS（不导出进程环境）
MIHOMO_PID="$(pidof clash_meta 2>/dev/null | awk '{print $1}' || true)"
if [ -z "${MIHOMO_PID:-}" ]; then
    MIHOMO_PID="$(pidof mihomo 2>/dev/null | awk '{print $1}' || true)"
fi
if [ -z "${MIHOMO_PID:-}" ]; then
    MIHOMO_PID="$(pidof clash 2>/dev/null | awk '{print $1}' || true)"
fi
if [ -n "${MIHOMO_PID:-}" ] && [ -r "/proc/$MIHOMO_PID/status" ]; then
    emit "--- Mihomo PID $MIHOMO_PID process credentials ---"
    grep -E '^(Name|Uid|Gid|Groups|VmRSS):' "/proc/$MIHOMO_PID/status" 2>/dev/null | while IFS= read -r l; do emit "$l"; done || true
    if [ -r "/proc/$MIHOMO_PID/cmdline" ]; then
        emit "--- Mihomo cmdline (sanitized) ---"
        tr '\0' ' ' < "/proc/$MIHOMO_PID/cmdline" 2>/dev/null | sed -E 's/(-secret|--secret)[[:space:]]+[^[:space:]]+/\1 [REDACTED]/g' | while IFS= read -r l; do emit "$l"; done || true
    fi
    if [ -r "/proc/$MIHOMO_PID/environ" ]; then
        emit "--- Mihomo SAFE_PATHS only ---"
        tr '\0' '\n' < "/proc/$MIHOMO_PID/environ" 2>/dev/null | grep -E '^SAFE_PATHS=' || emit "SAFE_PATHS=(not set)"
    fi
else
    emit "Mihomo process: not running or unreadable"
fi

section "4. DNS & dnsmasq (Sanitized)"
if command -v dnsmasq >/dev/null 2>&1; then
    run_ro "dnsmasq --version" dnsmasq --version
fi
if command -v uci >/dev/null 2>&1; then
    emit "--- UCI dhcp.dnsmasq sections ---"
    uci show dhcp 2>/dev/null | grep -E '^dhcp\.@?dnsmasq' | head -n 120 | while IFS= read -r l; do emit "$l"; done || true
fi
run_ro "listening UDP/TCP 53 & local DNS ports" sh -c "ss -tulnp 2>/dev/null | grep -E ':(53|5353|7874|1053)[[:space:]]' || netstat -tulnp 2>/dev/null | grep -E ':(53|5353|7874|1053)[[:space:]]' || true"

section "5. Routing & Firewall Bypass Inspection (Summary)"
run_ro "ip -4 rule show" ip -4 rule show
run_ro "ip -6 rule show" ip -6 rule show
run_ro "ip -4 route show table all (first 60)" sh -c "ip -4 route show table all 2>/dev/null | head -n 60"
run_ro "ip -6 route show table all (first 60)" sh -c "ip -6 route show table all 2>/dev/null | head -n 60"
if command -v nft >/dev/null 2>&1; then
    emit "--- nftables openclash/fw4 tables ---"
    nft list tables 2>/dev/null | while IFS= read -r l; do emit "$l"; done || true
    nft list table inet openclash 2>/dev/null | head -n 120 | while IFS= read -r l; do emit "$l"; done || true
    nft list table ip openclash 2>/dev/null | head -n 120 | while IFS= read -r l; do emit "$l"; done || true
fi

section "6. Init Order & LuCI / rpcd Capabilities"
run_ro "rc.d openclash/dnsmasq order" sh -c "ls -la /etc/rc.d/*openclash* /etc/rc.d/*dnsmasq* /etc/rc.d/*autoroute* 2>/dev/null || true"
run_ro "ucode version" sh -c "command -v ucode && ucode -v || echo missing"
run_ro "rpcd ucode dir" sh -c "ls -la /usr/share/rpcd/ucode 2>/dev/null | head -n 20 || true"
run_ro "luci view dir" sh -c "ls -la /www/luci-static/resources/view 2>/dev/null | head -n 20 || true"

emit ""
emit "# End of Read-Only Snapshot"
