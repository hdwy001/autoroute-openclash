# Phase 0 环境侦测与架构验证报告（environment-report.md）

> 本文严格区分 **用户提供值**、**本地实测值（Windows 开发机 + 真实 Mihomo 核心）** 与 **目标设备实测值（待授权后执行只读采集）**。不记录任何密钥、订阅链接或原始流量日志。

## 1. 目标设备信息（用户提供值 vs 实测值）

| 项目 | 用户提供值（V2.1 Brief） | 目标设备实测值（2026-12-18 只读采集 `10.0.0.1`） | 状态 |
|---|---|---|---|
| 设备型号 | Xiaomi Mi Router AX3000T | `Xiaomi Mi Router AX3000T` (`xiaomi,mi-router-ax3000t`) | VERIFIED |
| 固件版本 | Kwrt 25.12.0-rc2（01.10.2026 by Kiddin'） | `Kwrt 25.12.0-rc2 01.10.2026 by Kiddin'` | VERIFIED |
| 内核版本 | Linux 6.12.63 | `6.12.63` (`aarch64 GNU/Linux`) | VERIFIED |
| 角色 | 家庭主路由 | LAN `10.0.0.1/24` (`br-lan`), WAN `192.168.1.2/24` | VERIFIED |
| CPU 架构 / 包管理器 | 预期 `aarch64_cortex-a53` / APK | `aarch64_cortex-a53`；实际包管理器为 **`opkg`**（非 `apk`） | VERIFIED |
| MemAvailable / Overlay 空间 | 预算门槛 `>= 40 MiB` RAM | `MemAvailable = 221 MiB`，`/tmp = 238.4 MiB` 可用；**`/overlay` 仅剩 `10.1 MiB`（76% 已用，空间偏紧）** | VERIFIED (WARN_OVERLAY) |
| OpenClash / Mihomo 版本与运行模式 | 未知 | `Mihomo Meta alpha-gbc76c13 linux/arm64 (go1.26.9)`；`fake-ip`、`dns_port=7874`、`cn_port=9090`、`ipv6_enable=0`、`router_self_proxy=1` | VERIFIED |
| Mihomo 进程 EUID/EGID / SAFE_PATHS | 未知 | PID `1958` (`clash`)、`Uid=0`、`Gid=65534`、`VmRSS=100.5 MiB`；**`SAFE_PATHS=/usr/share/openclash:/etc/ssl`**（`/tmp` 不在 `SAFE_PATHS` 内） | VERIFIED (NEED_TMPFS_IN_HOMEDIR) |
| 防火墙与路由绕过 | 未知 | `fwmark 0x162 lookup 354` (`table 354`)，`nft` 含 `inet fw4` / `inet dnsmasq` | VERIFIED |
| dnsmasq 实例与监听 | 未知 | 单实例 `dnsmasq 2.91`，监听 `:53`，`server='127.0.0.1#7874'`、`noresolv='1'`、`cachesize='0'` | VERIFIED |
| 启动顺序 & LuCI / ucode | 预期现代 LuCI | `S19dnsmasq`、`S99openclash` / `K15openclash`；`/usr/bin/ucode`、`/usr/share/rpcd/ucode`、现代 JSAPI 视图目录均就绪 | VERIFIED |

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
