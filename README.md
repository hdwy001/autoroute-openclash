# AutoRoute for OpenClash (`v0.1.0-alpha`)

基于 `AutoRoute_Antigravity_Development_Brief_V2.1_Final.md` 开发的 OpenClash / Mihomo 轻量级异步自动分流学习插件（面向 Xiaomi Mi Router AX3000T / Kwrt 25.12.0-rc2 主路由）。

## 核心设计原则
- **保留 Fake-IP，异步优先**：默认不将 Go 进程放在主 DNS 必经路径上；新安装默认为 `OFF` 模式与 `ORIGINAL` 兜底，绝不在安装时自动劫持 DNS 或修改 OpenClash 配置。
- **不改核心与订阅**：通过结构化 YAML 覆写片段（专用 loopback Listener + `autoroute_direct` / `autoroute_proxy` 动态 rule-provider + 限定 `TCP/443` 的 `AND` 规则）接入，变更前经 `mihomo -t` 隔离验证，失败自动撤回。
- **真路径证明与保守判定**：仅做 TCP/443 + TLS 握手（零 HTTP 请求重放），严格校验服务端证书与 SSRF/私网/Fake-IP 过滤；仅当直连失败、代理成功且出口链路已证实（非 DIRECT/REJECT/循环）才生成短期 `PROXY_OK`；双失败/证书错/DNS 错绝不误判为被墙。
- **主路由高可用**：独立于 Go 主进程的 `procd` 轻量 watchdog、精确按 UCI 项还原的回滚脚本（绝不整份覆盖 `/etc/config/dhcp`）、低内存自动降级（`<32 MiB` 暂停探测、`<24 MiB` 退回安全模式）。

## 批次交付状态
- **批次 A（MVP + 全部安全门槛）**：已完成并全部通过本地单元测试与真实 Mihomo 核心（v1.19.34）集成 PoC，已产出 7.31 MiB 静态 `linux/arm64` ELF 二进制。
- **批次 B（现代 LuCI + OpenWrt APK 配方）**：已完成纯客户端 JSAPI + `rpcd/ucode` 界面与 `packages/*/Makefile`；因宿主机无 Kwrt 25.12 APK SDK，已产出离线 staging 产物并标明 APK 阻塞原因（未将 tar/zip 冒充 APK）。
- **批次 C（前置 DNS Gateway / `AUTO_FAST`）**：**DEFERRED**（按 V2.1 §0.1 不阻塞首版发布）。

## 已知限制
1. 主动探测仅覆盖 HTTPS TCP/443 握手，不能代表 UDP/QUIC、其他端口或业务 API/地区限制可用性。
2. 应用内 DoH/DoT、DNS 缓存、硬编码 IP、ECH 可能导致被动观察漏学；仅连接快照时界面会标记 `LIMITED_COVERAGE` 并阻止盲目开启 `DIRECT_FIRST`。
3. 目标路由器（AX3000T / Kwrt 25.12.0-rc2）尚未执行实机只读采集与实机验收，开启自动模式前须先获得授权并执行 `scripts/doctor/collect-env.sh`。

## 本地构建与测试
```bash
go vet ./...
go test -v ./...
# Windows 构建静态 ARM64 + staging 清单
powershell -ExecutionPolicy Bypass -File scripts/build/build-staging.ps1
```

## 卸载与回滚
在路由器执行（精确清理动态规则与插件自建项，不覆盖用户原配置）：
```sh
sh /usr/share/autoroute/rollback.sh --reason manual
```
