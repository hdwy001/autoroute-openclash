# Changelog

## v0.1.0-alpha (2026-12-18)

### Added (Batch A — MVP & Safety Gates)
- Phase 0 只读环境采集脚本 `scripts/doctor/collect-env.sh` 与 `docs/environment-report.md`（脱敏、不导出 secret/订阅/完整环境）。
- Phase 1 核心：严格配置校验（`internal/config`）、IDNA + PSL 域名归一化与 6 级策略/规则语义分类（`internal/policy`）、带 TTL 抖动/SWR/LRU 同步撤销/原子 SHA256 快照与时钟保护的状态机（`internal/cache`）、网络指纹追踪（`internal/network`）、资源与脱敏 RingLog 监控（`internal/health`）。
- Phase 2 核心：零第三方 DNS 依赖的独立真实地址 Resolver（DoH/UDP/TCP）与 SSRF/私网/Fake-IP/CNAME 拦截（`internal/resolver`）、TCP/443 + TLS 握手探测器与专用 Listener/嵌套代理组出口证明（`internal/probe`）、有界队列 + singleflight + 每 eTLD+1 配额。
- Phase 3 核心：Mihomo Controller 客户端（`internal/mihomo`）、多信号观察器（`internal/observe`）、单写者防抖/限流/先撤旧再加新/部分失败回滚的动态 Provider 发布器（`internal/provider`，支持 RAM file 与 loopback HTTP 后端）、结构化 YAML OpenClash 适配器与 `mihomo -t` 候选校验（`internal/openclash`）。
- 守护进程、root-only Unix socket 控制面与 CLI（`cmd/autoroute`）、OpenWrt UCI/procd 脚本、独立轻量 watchdog 与精确回滚脚本。
- 真实本地 Mihomo 核心（v1.19.34）集成 PoC 测试套件（`tests/mihomo_poc_test.go`）。

### Added (Batch B — Modern LuCI & Packaging)
- 现代 LuCI 客户端 JSAPI 6 视图（`overview`, `cache`, `lists`, `settings`, `logs`, `diagnostics`）+ 读写分离 ACL + 固定方法 `rpcd/ucode` 后端（无 Lua/luasrc）。
- OpenWrt `packages/autoroute/Makefile` 与 `packages/luci-app-autoroute/Makefile` 构建配方及静态 ARM64 staging 脚本。

### Deferred (Batch C)
- 前置 DNS Gateway / `AUTO_FAST`（标记 `DEFERRED`，默认关闭且受配置校验强制拦截）。
