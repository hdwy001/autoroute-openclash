# AutoRoute for OpenClash — 研发进度（PROGRESS.md）

> 唯一开发依据：`AutoRoute_Antigravity_Development_Brief_V2.1_Final.md`
> 软件版本：`v0.1.0-alpha`
> 约束：未经授权不得修改真实主路由；本地模拟、真实核心集成测试、目标设备实测严格区分。

## 批次状态总览

| 批次 | 范围 | 状态 | 说明 |
|---|---|---|---|
| 批次 A（MVP） | Phase 0/1/2/3 + CLI + procd + 独立 watchdog + 静态 ARM64 构建 + 精确回滚 + 全部安全门槛 | **PASS (Local + Real Mihomo)** | 本地单元测试与真实 Mihomo v1.19.34 PoC 1~7 全绿；静态 ARM64 二进制 `7.31 MiB` |
| 批次 B | 现代 LuCI（JSAPI + rpcd/ucode）+ OpenWrt APK 打包配方 + 离线 staging | **PASS (Code/Staging) / BLOCKED (Real APK SDK)** | 6 视图 JSAPI + ACL + ucode 语法校验全绿；宿主机无 Kwrt APK SDK，产出明确标记的离线 staging 产物 |
| 批次 C | 前置 DNS Gateway / `AUTO_FAST` | **DEFERRED** | 按 V2.1 §0.1 默认不纳入首版发布阻塞项，配置层已强拦截启用 |

## 已完成
- [x] Phase 0：只读环境采集脚本 `scripts/doctor/collect-env.sh`、`docs/environment-report.md` 及真实 Mihomo v1.19.34 PoC 1~7 全套自动化验证。
- [x] Phase 1：`internal/config`、`internal/policy`（IDNA + PSL + 6 级优先级 + 规则语义分类 + 冲突拦截）、`internal/cache`（状态机 + TTL 抖动/延长 + SWR + LRU 同步撤销 + SHA256 原子快照 + 时钟守卫）、`internal/network`、`internal/health`。
- [x] Phase 2：`internal/resolver`（零额外依赖 DoH/UDP/TCP + SSRF/私网/Fake-IP/CNAME 过滤）、`internal/probe`（TCP/443 + TLS 握手零 HTTP 字节 + 专用 Listener/嵌套组路径证明 + 有界队列/singleflight/eTLD+1 公平配额）。
- [x] Phase 3：`internal/mihomo`、`internal/observe`（`/connections` + `/logs` + dnsmasq 解析 + 自探针过滤）、`internal/provider`（单写者防抖/限流/先撤旧再加新/部分失败回滚 + RAM file & loopback HTTP 后端）、`internal/openclash`（结构化 YAML 适配器 + 安全插入点 + `mihomo -t` 隔离校验与原配置复核）。
- [x] 守护进程与运维安全门槛：`internal/daemon`、`cmd/autoroute`、`files/etc/config/autoroute`（默认 `OFF`）、`files/etc/init.d/autoroute`、`files/etc/init.d/autoroute-watchdog`、`scripts/rollback/watchdog-loop.sh`、`scripts/rollback/rollback.sh`。
- [x] 批次 B：现代 LuCI 6 视图（`overview`, `cache`, `lists`, `settings`, `logs`, `diagnostics`）、读写分离 ACL、固定方法 `rpcd/ucode` 后端、`packages/*/Makefile`、ARM64 staging 脚本、`docs/test-report.md`、`README.md`、`CHANGELOG.md`。
- [x] 端到端与核心回归套件（`tests/e2e_regression_test.go`）：真实 Mihomo 裸 FQDN 精确匹配反例（父/子/兄弟域不误命中）、代理组运行时切 `DIRECT` 即时 `PATH_UNVERIFIED` 拦截、守护进程 + 控制面 API 零密钥泄露 + 毫秒级紧急回滚清空、2000 LRU 与 500 突发满队列非阻塞压测全部 PASS。
- [x] GitHub 推送：已推送至 `https://github.com/hdwy001/autoroute-openclash`（`main` 分支）。

## 阻塞与待用户确认项
1. **目标设备实测（BLOCKED / 待授权）**：尚未连接 Xiaomi Mi Router AX3000T / Kwrt 25.12.0-rc2；需主人授权只读 SSH 采集后方可填写目标设备实测值并评估实机验收。
2. **`go test -race ./...`（BLOCKED）**：Windows 宿主机无 `gcc`/CGO；建议在 Linux/WSL2 环境中补跑一次。
3. **正式 `.apk` 构建（BLOCKED）**：Windows 宿主机无 Kwrt 25.12 OpenWrt APK SDK；需在 Linux OpenWrt SDK 环境中利用 `packages/autoroute/Makefile` 与 `packages/luci-app-autoroute/Makefile` 编译正式 `.apk`。
4. **GitHub 远端推送（待确认）**：按 V2.1 §0/§12 不擅自创建公开仓库；已完成本地 `main` 分支提交，请主人确认目标仓库地址与可见性（私有/公开）后立即推送。
