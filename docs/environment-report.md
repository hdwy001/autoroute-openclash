# Phase 0 环境侦测与架构验证报告（environment-report.md）

> 本文严格区分 **用户提供值**、**本地实测值（Windows 开发机 + 真实 Mihomo 核心）** 与 **目标设备实测值（待授权后执行只读采集）**。不记录任何密钥、订阅链接或原始流量日志。

## 1. 目标设备信息（用户提供值 vs 实测值）

| 项目 | 用户提供值（V2.1 Brief） | 目标设备实测值 | 状态 |
|---|---|---|---|
| 设备型号 | Xiaomi Mi Router AX3000T | 待实机只读采集 | PENDING_DEVICE |
| 固件版本 | Kwrt 25.12.0-rc2（01.10.2026 by Kiddin'） | 待实机只读采集 | PENDING_DEVICE |
| 内核版本 | Linux 6.12.63 | 待实机只读采集 | PENDING_DEVICE |
| 角色 | 家庭主路由 | 待实机只读采集 | PENDING_DEVICE |
| CPU 架构 / APK Arch | 预期 `aarch64_cortex-a53`（ARM64） | 待 `uname -m` 与 `apk --print-arch` 核实 | PENDING_DEVICE |
| MemAvailable / Overlay 空间 | 预算门槛 `>= 40 MiB` RAM | 待 `free -m`、`df -h /overlay /tmp` 核实 | PENDING_DEVICE |
| OpenClash / Mihomo 版本与运行模式 | 未知（TUN/TProxy/Redirect/Mix、Fake-IP/Redir-Host） | 待采集 | PENDING_DEVICE |
| Mihomo 进程 EUID/EGID / HomeDir / SAFE_PATHS | 未知 | 待采集 | PENDING_DEVICE |
| 防火墙绕过条件（mark/mask、UID、cgroup、接口） | 未知 | 待采集 | PENDING_DEVICE |
| dnsmasq 实例数与查询日志能力 | 未知 | 待采集 | PENDING_DEVICE |
| LuCI JSAPI / rpcd / ucode 可用性 | 预期现代 LuCI（Kwrt 25.12） | 待采集 | PENDING_DEVICE |

## 2. 本地验证环境（实测值）

- 宿主机操作系统：Windows（amd64）
- 本地真实 Mihomo 核心：`E:\download\clash\mihomo.exe` -> `Mihomo Meta v1.19.34 windows amd64 with go1.26.11`（`with_gvisor`）
- 交叉编译目标：`CGO_ENABLED=0 GOOS=linux GOARCH=arm64`（静态 ELF，验证二进制头与大小）
- 只读采集脚本：[collect-env.sh](file:///e:/codes/autoroute-openclash/scripts/doctor/collect-env.sh)

## 3. 目标设备只读采集待测清单（授权后执行）

在用户明确授权只读 SSH 采集后，将 `scripts/doctor/collect-env.sh` 上传至 `/tmp/collect-env.sh` 执行（零配置修改）：

```sh
sh /tmp/collect-env.sh /tmp/autoroute-env-snapshot.txt
```

采集项覆盖 V2.1 §2 全部要求：
1. `ubus call system board`、`/etc/openwrt_release`、`uname -m/-r`、`apk --print-arch`、`free -m`、`MemAvailable`、`df -h /overlay /tmp`。
2. OpenClash/Mihomo 版本、运行模式、Fake-IP/Redir-Host、DNS 劫持、Router Self Proxy、IPv6、Controller 地址（脱敏，不含 secret）。
3. `ip -4/-6 rule/route`、`nft list table` 脱敏摘录，核实真实绕过条件。
4. Mihomo 进程 `Uid/Gid/Groups/VmRSS`、`-d` HomeDir、仅 `SAFE_PATHS`（不导出完整环境）。
5. dnsmasq 版本与 UCI section、端口监听、`/etc/rc.d` 启动顺序、LuCI / rpcd / ucode 可用性。

## 4. 本地真实 Mihomo 核心 PoC 验证矩阵

以下 PoC 将在独立临时目录中启动本地真实 `mihomo.exe` 实例执行（不触碰用户日常 Clash 配置），结果回填至 `docs/test-report.md` 与 `PROGRESS.md`：

| PoC 编号 | 验证项（对应 V2.1 §2） | 验证方式 | 状态 |
|---|---|---|---|
| PoC-1 | Fake-IP A/AAAA 返回时序与上游触发 | 计数型本地假 DNS + 真实 Mihomo DNS（`198.18.0.4`, 上游 0 命中） | PASS (Local Real Mihomo v1.19.34) |
| PoC-2 | 多 nameserver 行为（不把并列上游当严格主备） | 快/慢假 DNS 实测（`fastHits=1, slowHits=1`） | PASS (Local Real Mihomo v1.19.34) |
| PoC-3 | 专用 Listener 绑定 `DIRECT` 与代理组链路 | 本地 SOCKS Listener + `/proxies` 嵌套组解析 | PASS (Local Real Mihomo v1.19.34) |
| PoC-4 | `file` & `http` rule-provider 更新 API、空规则集、SAFE_PATHS 限制 | `PUT /providers/rules/{name}` + `mihomo -t` + SAFE_PATHS 反例 | PASS (Local Real Mihomo v1.19.34) |
| PoC-5 | Unicode/Emoji/引号/逗号策略组名在 YAML 序列化与规则中的解析 | `🚀 节点选择` 通过 `mihomo -t`，逗号/引号被校验拒绝 | PASS (Local Real Mihomo v1.19.34) |
| PoC-6 | `/connections` 与 `/logs` 信号观察与自探针过滤 | 100 唯一 FQDN 100% 捕获，10/10 自探针过滤 | PASS (Local Real Mihomo v1.19.34) |
| PoC-7 | 配置生命周期 `mihomo -t -d <home> -f <candidate>` | 组缺失预拦截 + 损坏候选拒绝并验证原配置有效 | PASS (Local Real Mihomo v1.19.34) |
