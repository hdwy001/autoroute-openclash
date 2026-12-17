#!/bin/sh
# Reproducible static linux/arm64 build + offline staging bundle (NOT disguised as APK) (§8, §10)
set -eu

VERSION="0.1.0-alpha"
OUT_DIR="dist/staging-arm64"
rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/autoroute/usr/bin" \
         "$OUT_DIR/autoroute/etc/config" \
         "$OUT_DIR/autoroute/etc/init.d" \
         "$OUT_DIR/autoroute/usr/share/autoroute" \
         "$OUT_DIR/luci-app-autoroute"

CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags='-s -w' \
    -o "$OUT_DIR/autoroute/usr/bin/autoroute" ./cmd/autoroute

cp files/etc/config/autoroute "$OUT_DIR/autoroute/etc/config/autoroute"
cp files/etc/init.d/autoroute "$OUT_DIR/autoroute/etc/init.d/autoroute"
cp files/etc/init.d/autoroute-watchdog "$OUT_DIR/autoroute/etc/init.d/autoroute-watchdog"
cp scripts/rollback/rollback.sh "$OUT_DIR/autoroute/usr/share/autoroute/rollback.sh"
cp scripts/rollback/watchdog-loop.sh "$OUT_DIR/autoroute/usr/share/autoroute/watchdog-loop.sh"
cp scripts/doctor/collect-env.sh "$OUT_DIR/autoroute/usr/share/autoroute/collect-env.sh"

cp -r packages/luci-app-autoroute/htdocs "$OUT_DIR/luci-app-autoroute/"
cp -r packages/luci-app-autoroute/root "$OUT_DIR/luci-app-autoroute/"

sha256sum "$OUT_DIR/autoroute/usr/bin/autoroute" > "$OUT_DIR/SHA256SUMS.txt"
echo "Built staging bundle in $OUT_DIR (version=$VERSION). Use OpenWrt/Kwrt APK SDK with packages/*/Makefile for real .apk output."
