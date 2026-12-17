# 测试与验证报告（docs/test-report.md）

> 严格区分：**本地单元测试**、**本地真实 Mihomo 核心集成测试**、**宿主机工具链限制** 与 **目标设备实测（待授权）**。不伪造任何未执行的通过结果。

## 1. 测试结果总览

| 类别 | 命令 | 结果 | 说明 |
|---|---|---|---|
| 静态检查 | `go vet ./...` | **PASS** | 零警告 |
| 本地单元测试 | `go test -count=1 -v ./internal/...` | **PASS** | `config`, `policy`, `cache`, `resolver`, `probe`, `provider` 全绿 |
| 真实 Mihomo 核心集成 PoC | `go test -count=1 -v ./tests` | **PASS** | 本地真实 `Mihomo Meta v1.19.34 windows/amd64` 隔离目录实测 |
| Race Detector | `go test -race ./...` | **BLOCKED** | Windows 宿主机未安装 `gcc`（CGO 不可用）；需在 Linux/WSL2 或安装 MinGW 后补跑 |
| LuCI JSON/JS 语法校验 | `node` 解析校验 2 个 JSON + 6 个 JS 视图 | **PASS** | `menu.d`、`acl.d` 与 6 个 JSAPI 视图全部合法 |
| 静态 ARM64 构建 & ELF 校验 | `scripts/build/build-staging.ps1` | **PASS** | `7.31 MiB`（`<= 10 MiB` 预算），ELF64 AArch64 头部验证通过 |
| OpenWrt APK 正式打包 | OpenWrt/Kwrt 25.12 APK SDK | **BLOCKED** | Windows 宿主机无 Kwrt APK SDK；已提供 `packages/*/Makefile` 与离线 staging 包（未冒充 APK） |
| 目标设备实测（AX3000T） | 需用户授权 SSH 后执行 | **PENDING_DEVICE** | 未触碰真实主路由，未宣称实机通过 |

## 2. 真实 Mihomo 核心（v1.19.34）PoC 实测记录

1. **PoC-1 Fake-IP 时序**：`poc-fakeip.example.com -> 198.18.0.4`，上游计数 `fastHits=0 slowHits=0`（证实 Fake-IP 命中时不触发上游 DNS）。
2. **PoC-2 并列 nameserver 行为**：`filtered.example.com -> 93.184.216.34`，上游计数 `fastHits=1 slowHits=1`（证实 Mihomo 并列 nameserver 并发请求，不可当作严格主备）。
3. **PoC-3 专用 Listener 与嵌套代理组**：`NestedParent -> 🚀 节点选择 -> dummy-socks` 递归解析通过；`127.0.0.1` 专用 DIRECT/PROXY SOCKS5 Listener 正常监听。
4. **PoC-4 动态 Provider（RAM file & loopback HTTP）与 SAFE_PATHS**：
   - `SAFE_PATHS` 反例实测：位于 `HomeDir` 外且未加入 `SAFE_PATHS` 的 provider 被真实 Mihomo 拒绝加载。
   - 空集 `payload: []` 在 v1.19.34 中通过 `mihomo -t` 与运行时加载。
   - `PUT /providers/rules/autoroute_direct` 与 `autoroute_proxy` 在 file 后端与 loopback HTTP 后端均实现零重启热更新（`ruleCount: 0 -> 1`）。
5. **PoC-5 Unicode/Emoji 策略组与安全插入点**：`🚀 节点选择` 配合结构化 YAML 序列化及 `AND,((NETWORK,TCP),(DST-PORT,443),(RULE-SET,autoroute_proxy)),🚀 节点选择` 通过 `mihomo -t`；规则插入点位于 `MATCH` 前并保留高优先级规则（如 `ai.openai.com`）；逗号/引号危险组名在 `config.Validate` 被拒绝。
6. **PoC-6 信号观察覆盖率**：100/100 受控唯一 FQDN 事件全部捕获（100%），10/10 自探针 Listener 事件全部过滤。
7. **PoC-7 候选配置生命周期校验**：缺失策略组由 `Adapter.GeneratePreview` 提前阻断；损坏的 `RULE-SET` 候选配置被 `mihomo -t` 拒绝，同时自动验证原 `base.yaml` 仍有效。

## 3. 构建产物校验

- 产物路径：`dist/staging-arm64/autoroute/usr/bin/autoroute`
- 类型：离线 staging 产物（**非 `.apk`**）
- 架构：`linux/arm64`（ELF64 AArch64 静态链接，`CGO_ENABLED=0`，无 UPX）
- 大小：`7,667,872` bytes（`7.31 MiB`）
- SHA256：`c86f0977e93f980a95600b3b78cd90dfe9294149d195cbe96cf9d2973baff5d4`
