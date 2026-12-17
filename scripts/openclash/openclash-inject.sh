#!/bin/sh
# AutoRoute for OpenClash - Safe Official Overwrite Hook (§6.1.2, §10)
# - Invoked at the end of /etc/openclash/custom/openclash_custom_overwrite.sh
# - Only injects when autoroute is enabled and mode is AUTO_ASYNC
# - Uses structured Ruby YAML serialization (never blind string concat)
# - Validates candidate config with `clash_meta -t -d /etc/openclash -f <candidate>`
# - Automatically restores original config if validation fails!
set -u

CONFIG_FILE="${1:-}"
LOG_FILE="${2:-/tmp/openclash.log}"
LOGTIME="${3:-$(date '+%Y-%m-%d %H:%M:%S')}"

[ -n "$CONFIG_FILE" ] && [ -f "$CONFIG_FILE" ] || exit 0

ENABLED="$(uci -q get autoroute.main.enabled || echo 0)"
MODE="$(uci -q get autoroute.main.mode || echo OFF)"
PROXY_GROUP="$(uci -q get autoroute.main.proxy_group || echo '')"
PROV_DIR="$(uci -q get autoroute.main.provider_dir || echo '/etc/openclash/autoroute-providers')"
DIRECT_PORT="$(uci -q get autoroute.main.direct_listener_port || echo 16081)"
PROXY_PORT="$(uci -q get autoroute.main.proxy_listener_port || echo 16080)"

if [ "$ENABLED" != "1" ] || [ "$MODE" != "AUTO_ASYNC" ] || [ -z "$PROXY_GROUP" ]; then
    exit 0
fi

# Ensure HomeDir-local tmpfs provider dir & minimal valid empty providers exist
mkdir -p "$PROV_DIR"
chmod 0750 "$PROV_DIR" 2>/dev/null || true
if ! grep -qs " $PROV_DIR " /proc/mounts 2>/dev/null; then
    mount -t tmpfs -o size=2m,mode=0750 tmpfs "$PROV_DIR" 2>/dev/null || true
fi
for f in autoroute_direct.yaml autoroute_proxy.yaml; do
    if [ ! -f "$PROV_DIR/$f" ]; then
        printf 'payload: []\n' > "$PROV_DIR/$f"
        chmod 0640 "$PROV_DIR/$f" 2>/dev/null || true
    fi
done

BACKUP="${CONFIG_FILE}.autoroute.bak"
cp -f "$CONFIG_FILE" "$BACKUP" || exit 0

ruby -ryaml -E UTF-8 -e '
  cfg_path, proxy_group, prov_dir, direct_port, proxy_port = ARGV
  val = YAML.load_file(cfg_path)
  abort("empty yaml") unless val.is_a?(Hash)

  groups = (val["proxy-groups"] || []).map { |g| g["name"].to_s }
  unless groups.include?(proxy_group)
    abort("proxy_group #{proxy_group} not found in proxy-groups")
  end

  val["listeners"] ||= []
  val["listeners"].reject! { |l| ["autoroute-proxy-probe", "autoroute-direct-probe"].include?(l["name"].to_s) }
  val["listeners"] << {
    "name" => "autoroute-proxy-probe",
    "type" => "socks",
    "listen" => "127.0.0.1",
    "port" => proxy_port.to_i,
    "proxy" => proxy_group
  }
  val["listeners"] << {
    "name" => "autoroute-direct-probe",
    "type" => "socks",
    "listen" => "127.0.0.1",
    "port" => direct_port.to_i,
    "proxy" => "DIRECT"
  }

  val["rule-providers"] ||= {}
  val["rule-providers"]["autoroute_proxy"] = {
    "type" => "file",
    "behavior" => "domain",
    "format" => "yaml",
    "path" => File.join(prov_dir, "autoroute_proxy.yaml")
  }
  val["rule-providers"]["autoroute_direct"] = {
    "type" => "file",
    "behavior" => "domain",
    "format" => "yaml",
    "path" => File.join(prov_dir, "autoroute_direct.yaml")
  }

  rules = val["rules"] || []
  rules.reject! { |r| r.to_s.include?("RULE-SET,autoroute_proxy") || r.to_s.include?("RULE-SET,autoroute_direct") }
  match_idx = rules.index { |r| r.to_s.strip.upcase.start_with?("MATCH,") || r.to_s.strip.upcase == "MATCH" }
  abort("no MATCH rule found; refusing blind rule insertion") if match_idx.nil?

  injected = [
    "AND,((NETWORK,TCP),(DST-PORT,443),(RULE-SET,autoroute_proxy)),#{proxy_group}",
    "AND,((NETWORK,TCP),(DST-PORT,443),(RULE-SET,autoroute_direct)),DIRECT"
  ]
  rules.insert(match_idx, *injected)
  val["rules"] = rules

  File.write(cfg_path, YAML.dump(val))
' "$CONFIG_FILE" "$PROXY_GROUP" "$PROV_DIR" "$DIRECT_PORT" "$PROXY_PORT" 2>/tmp/autoroute-inject.err

INJECT_RC=$?
if [ "$INJECT_RC" -ne 0 ]; then
    cp -f "$BACKUP" "$CONFIG_FILE"
    rm -f "$BACKUP"
    printf '%s [Warn] AutoRoute overwrite skipped (Ruby error): %s\n' "$LOGTIME" "$(cat /tmp/autoroute-inject.err 2>/dev/null)" >> "$LOG_FILE"
    exit 0
fi

# Validate candidate with real Mihomo binary BEFORE OpenClash starts (matching OpenClash SAFE_PATHS)
if [ -x /etc/openclash/core/clash_meta ]; then
    if ! SAFE_PATHS="/usr/share/openclash:/etc/ssl" /etc/openclash/core/clash_meta -t -d /etc/openclash -f "$CONFIG_FILE" >/tmp/autoroute-validate.out 2>&1; then
        cp -f "$BACKUP" "$CONFIG_FILE"
        rm -f "$BACKUP"
        printf '%s [Warn] AutoRoute candidate failed clash_meta -t; reverted to original config.\n' "$LOGTIME" >> "$LOG_FILE"
        exit 0
    fi
fi

rm -f "$BACKUP"
printf '%s [Tip] AutoRoute overwrite verified and applied (group=%s, providers=%s).\n' "$LOGTIME" "$PROXY_GROUP" "$PROV_DIR" >> "$LOG_FILE"
exit 0
