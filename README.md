# ZXProxy

## 一、概述

### 1.1 简介

适配 **中兴路由器原厂固件** 的轻量级分流代理：**仅命中规则的域名与 IP 经 CPU 加密代理，其余直连流量 100% 走硬件高速转发。**

理论兼容可进 Linux 后台的 `aarch64` 中兴系列路由器，已实测验证如下：

- 中兴问天 BE7200 Pro+（`ZXSLC SR7410`）
- 中兴 AX5400 Pro+（`ZXSLC SR6211`）[关联issue](https://github.com/geekdex/zxproxy/issues/5)

> ⚠️ 注意： 已验证型号仅代表成功运行过，不保证适用于你的设备或固件版本。其他型号请自行验证，操作存在一定风险，请谨慎尝试并自行承担风险。不了解 Linux/路由器系统的用户不建议尝试。

当前已支持的出站协议类型：

- VLESS
- Trojan
- Hysteria2
- SOCKS5
- HTTP
- OpenVPN

> **免责声明**：这是一个业余项目，风险自负，不提供任何担保。修改设备网络行为或使用代理/VPN 可能违反运营商条款或当地法律法规。本项目不是商业产品，没有客服，也不提供任何形式的担保或技术支持；与中兴（ZTE）及任何运营商均无关联。

### 1.2 背景

我的需求很简单，最开始期望如下：

- 使用路由器本身实现分流功能
- 保持原系统高性能的 NAT 能力
- 不破坏原系统的功能（最小入侵）

在上述原则的基础上，实现了该项目。

### 1.3 前置条件

使用本项目前，需先为路由器开启 SSH 持久化权限，可以使用如下项目实现离线部署 Dropbear SSH 与开机自启

[ZTE-WenTian-SR7410-telnet-ssh](https://github.com/geekdex/ZTE-WenTian-SR7410-telnet-ssh)

> **SR6211（AX5400 Pro+）提示**：该机型无 `/Plugin` 分区，且重启会重置 `/dlspeedPlugin`、桥接模式下禁用 `uuplugind`，开启 SSH 与自启需改用 `/UUPlugin` 与 `owdplugind`（`/owdptsplugin/bin/owdpts/start.sh`）。

## 二、实现原理

### 2.1 原理概述

原理很简单，总结来说就两句话：

1. 劫持局域网 DNS 请求，命中代理域名返回 fakeip，没命中的透传原 DNS 返回真实 IP
2. 针对发往 fakeip 的 TCP 请求劫持给自建程序，其余全部继续走原厂高速硬件通道

### 2.2 流量处理流程图

```mermaid
flowchart TD
    LAN["局域网设备 (br0)"]

    subgraph M["手动代理链路（常驻开启，不依赖透明代理开关）"]
        MIXED["Mixed 端口 (:2334)\nSOCKS5 / HTTP CONNECT"]
        MIXED_RULE{"域名后缀规则判断\n(从上到下匹配)"}
        MIXED_DIRECT["zxproxy 用户态直连\n(CPU 中转，不走 FFE 硬件)"]

        MIXED --> MIXED_RULE
        MIXED_RULE -->|"未命中 / 直连分组"| MIXED_DIRECT
    end

    subgraph D["DNS 解析链路（UDP 53）"]
        DNS_SW{"透明代理开关"}
        STOCK_DNS["原厂 dnsmasq\n返回真实 IP"]
        IPT_DNS["iptables ZXPROXY 链\nREDIRECT 至 :15353"]
        ZX_DNS["zxproxy DNS (:15353)"]
        DNS_HIT["返回 Fake-IP (198.19.240.x)\nAAAA 返回空记录"]
        DNS_MISS["透传上游 DNS\n返回真实 IP"]

        DNS_SW -->|"未开启 (默认)"| STOCK_DNS
        DNS_SW -->|"已开启"| IPT_DNS --> ZX_DNS
        ZX_DNS -->|"命中代理域名"| DNS_HIT
        ZX_DNS -->|"未命中 / 直连域名"| DNS_MISS
    end

    subgraph T["实际网络请求链路（仅劫持 Fake-IP，其余不拦截）"]
        CONN{"目标 IP 是否为 Fake-IP\n(198.19.240.0/20)"}
        FFE["原厂内核转发 / FFE 硬件加速\n(0% CPU 损耗直连)"]
        IPT_TCP["iptables ZXPROXY 链\nREDIRECT 至 :12345"]
        TPROXY["zxproxy 透明代理 (:12345)\nSO_ORIGINAL_DST 还原域名"]
        QUIC["FORWARD 链 REJECT\n迫使浏览器回落 TCP/443"]

        CONN -->|"否：真实 IP\n(或透明代理未开启，不拦截)"| FFE
        CONN -->|"是：Fake-IP TCP 流量"| IPT_TCP --> TPROXY
        CONN -->|"是：Fake-IP UDP/443 (QUIC)"| QUIC
    end

    OUT["代理出站\n(VLESS / Hysteria2 / SOCKS5 / HTTP)"]

    LAN -->|"手动配置代理"| MIXED
    MIXED_RULE -->|"命中代理域名"| OUT
    LAN -->|"发起 DNS 查询"| DNS_SW
    LAN -->|"发起实际连接"| CONN
    TPROXY --> OUT
```

## 三、功能说明

### 3.1 透明代理（推荐）

- 仅劫持 DNS（`:15353`）和 Fake-IP（`:12345`）
- 规则按分组从上到下以域名后缀匹配（如把 `dl.google.com` 放直连分组、`google.com` 放代理分组即可实现下载直连）

### 3.2 手动代理

默认运行在 `:2334` 端口：常驻开启的 SOCKS5 / HTTP 入口，不走防火墙劫持，按同样域名规则分流，但命中与直连流量均经 CPU 用户态转发。

> 使用建议：日常使用建议在面板开启全局透明代理，未命中规则的直连流量可直接走路由器 NPU / FFE 硬件加速。若手动指向 `:2334` 端口，所有流量（含直连）均需由路由器 CPU 中转。

### 3.3 核心特点

- **不影响 NPU 加速**：未命中代理规则的流量及直连域名，100% 走原厂 NPU 硬件转发，CPU 占用近乎为 0，国内上网与满速下载不受影响。
- **轻量高效**：纯 Rust 静态单文件约 2.7 MB，运行内存约 2 MB RSS；充分利用双核 Cortex-A53，并优先使用 `ChaCha20-Poly1305` + NEON 硬件加速。
- **原厂系统无侵入**：无需刷机，不修改只读根分区，所有文件均位于 `/Plugin/zxproxy/`（SR6211 为 `/status/zxproxy/`）；支持局域网 Web 管理、密码认证、CPU/内存监控及一键卸载。
- **安全可靠**：开机默认关闭透明代理；配置与加密后的管理密码原子持久化，异常退出时自动清理防火墙规则并恢复直连。

### 3.4 自愈与安全机制

- **零磁盘日志**：标准输出定向至 `/dev/null`，仅在内存中保留最近 30 条连接记录。
- **自动故障恢复**：`zxproxy` 异常退出后，守护进程会在 0.1 秒内清理 `ZXPROXY` 防火墙链并恢复原厂直连，2 秒后自动重新拉起。
- **安全启动**：每次重启均保持透明代理关闭状态，避免程序异常或配置问题影响正常上网。

## 四、安装与使用

### 4.1 交叉编译

```bash
rustup target add aarch64-unknown-linux-musl
sudo apt-get install -y gcc-aarch64-linux-gnu

CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc \
AR_aarch64_unknown_linux_musl=aarch64-linux-gnu-ar \
cargo build --release --target aarch64-unknown-linux-musl
```

产物位于 `target/aarch64-unknown-linux-musl/release/zxproxy`。

### 4.2 首次持久化安装

> **通用说明**：
> - 示例中的 `sr7410` 请替换为实际配置的 SSH 主机名称（如 `sr6211` 等）。
> - 默认目录为 `/Plugin/zxproxy`（SR7410 等）；**SR6211（AX5400 Pro+）请将命令中的 `/Plugin/zxproxy` 替换为 `/status/zxproxy`**。`zxproxy.sh` 会自动识别 SR6211（使用 `/status/zxproxy`、`setsid` 与 `owdplugind` 钩子），其余机型走默认逻辑。
> - AP/桥接模式下不建议开启全局透明代理（网桥流量可能触发 `br0` 防火墙拦截），此类场景建议使用 `:2334` 手动代理端口。

```bash
# 创建目录并上传 zxproxy 二进制文件
ssh sr7410 'mkdir -p /Plugin/zxproxy && cat > /Plugin/zxproxy/zxproxy && chmod +x /Plugin/zxproxy/zxproxy' < target/aarch64-unknown-linux-musl/release/zxproxy

# 上传守护脚本并赋予执行权限
ssh sr7410 'cat > /Plugin/zxproxy/zxproxy.sh && chmod +x /Plugin/zxproxy/zxproxy.sh' < scripts/zxproxy.sh

# 启动服务并配置开机自启
ssh sr7410 '/Plugin/zxproxy/zxproxy.sh start && /Plugin/zxproxy/zxproxy.sh autostart'
```

打开 `http://192.168.0.1:9090`（手机或电脑浏览器均可，默认密码 `admin`，登录后建议修改）：

- 局域网代理入口：`192.168.0.1:2334`（HTTP / SOCKS5 混合端口）；
- 全局透明代理：默认关闭，在面板顶部按需一键开关，仅命中代理域名分组的流量进入代理。

### 4.3 后续升级更新（保留已有配置）

开发新功能或拉取更新后，先按 **4.1** 重新交叉编译，再执行以下命令替换二进制与脚本（无需重新配置开机自启，也不会覆盖 `/Plugin/zxproxy/state.json`，已配置的节点、订阅、分组与后台密码均会保留）：

```bash
# 1. 停止当前服务（自动清理 iptables 规则）
ssh sr7410 '/Plugin/zxproxy/zxproxy.sh stop'

# 2. 原子替换二进制文件（避免 Text file busy）
ssh sr7410 'cat > /Plugin/zxproxy/zxproxy.new && chmod +x /Plugin/zxproxy/zxproxy.new && mv /Plugin/zxproxy/zxproxy.new /Plugin/zxproxy/zxproxy' < target/aarch64-unknown-linux-musl/release/zxproxy

# 3. 如有改动守护脚本，同步更新（未改动也可安全覆盖）
ssh sr7410 'cat > /Plugin/zxproxy/zxproxy.sh && chmod +x /Plugin/zxproxy/zxproxy.sh' < scripts/zxproxy.sh

# 4. 重新启动并确认运行状态
ssh sr7410 '/Plugin/zxproxy/zxproxy.sh start && /Plugin/zxproxy/zxproxy.sh status'
```

### 4.4 开机自启（仅首次安装执行）

守护脚本内置了幂等的 `autostart` 命令（已配置过会自动跳过，**升级更新时无需再次执行**）：

```bash
# 自动检测并写入开机自启（已配置则自动跳过）
ssh sr7410 '/Plugin/zxproxy/zxproxy.sh autostart'
```

> 默认机型会在 `/Plugin/dlspeed_rt/dlspeed_monitor.sh` 的 `while true` 前插入自启钩子；SR6211 会在 `/owdptsplugin/bin/owdpts/start.sh` 的 `exit 0` 前插入自启钩子（执行 `uninstall` 时自动清理）：
>
> ```sh
> [ -x /Plugin/zxproxy/zxproxy.sh ] && /Plugin/zxproxy/zxproxy.sh start & # zxproxy-autostart
> ```

### 4.5 常用运维命令

```bash
# 查看运行状态
/Plugin/zxproxy/zxproxy.sh status

# 启动 / 停止 / 重启
/Plugin/zxproxy/zxproxy.sh start
/Plugin/zxproxy/zxproxy.sh stop
/Plugin/zxproxy/zxproxy.sh restart

# 配置开机自启（幂等，已配置会自动跳过）
/Plugin/zxproxy/zxproxy.sh autostart

# 忘记后台密码时重置为默认密码 admin
/Plugin/zxproxy/zxproxy.sh reset-password

# 一键彻底卸载（停止进程、清理 iptables、移除自启并删除目录）
/Plugin/zxproxy/zxproxy.sh uninstall
```

## 五、开源协议

本项目基于 **[MIT License](https://opensource.org/licenses/MIT)** 开源：免费使用、修改与分发，按“现状（AS IS）”提供，不附带任何明示或暗示的担保。
