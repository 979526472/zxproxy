# ZXProxy

适配 **中兴问天 BE7200 Pro+（ZXSLC SR7410）原厂固件** 的轻量级纯 Rust 代理插件。

> 理论上兼容其他可进入 Linux 后台的中兴系列路由器，目前仅验证过 **问天 BE7200 Pro+（ZXSLC SR7410）**。

## 核心特点

- **不伤原厂硬件加速（NPU / FFE 零损耗）**：不刷机、不改只读根分区；未命中代理规则的流量与直连域名 **100% 走路由器原厂 FFE / NPU 硬件高速转发（0% CPU）**，日常国内上网与满速下载不受任何影响。
- **极致轻量与双核优化**：纯 Rust 静态单文件（约 **2.7 MB**，运行内存仅 **~2 MB RSS**），自动解锁双核 Cortex-A53 调度，TLS 优先 `ChaCha20-Poly1305`（NEON 硬件加速）。
- **多协议与智能选优**：原生支持 **VLESS**（`TLS+WS` / `REALITY` / `xtls-rprx-vision`）、**HTTP/HTTPS**、**SOCKS5**、**Hysteria2**；支持**出口分组（URLTest 自动测速选优，支持间隔/每日定时）**、域名分组独立路由、重复后缀检测与一键域名检测。
- **安全与自愈稳健**：Web 面板仅限局域网 IPv4 + 密码登录（默认 `admin`，支持手机/PC 自适应与按需 CPU/内存监控）；内置防崩溃自愈守护、**零持久磁盘日志**、开机默认关闭透明代理，支持**一行命令彻底卸载**。

> **免责声明**：这是一个业余项目，风险自负，不提供任何担保。修改设备网络行为或使用代理/VPN 可能违反运营商条款或当地法律法规。本项目不是商业产品，没有客服，也不提供任何形式的担保或技术支持；与中兴（ZTE）及任何运营商均无关联。

## 前置条件

使用本项目前，需先为路由器开启 SSH 持久化权限：
- **[ZTE-WenTian-SR7410-telnet-ssh](https://github.com/geekdex/ZTE-WenTian-SR7410-telnet-ssh)**（离线部署 Dropbear SSH 与开机自启）

## 交叉编译

```bash
rustup target add aarch64-unknown-linux-musl
sudo apt-get install -y gcc-aarch64-linux-gnu

CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc \
AR_aarch64_unknown_linux_musl=aarch64-linux-gnu-ar \
cargo build --release --target aarch64-unknown-linux-musl
```

产物位于 `target/aarch64-unknown-linux-musl/release/zxproxy`。

## 安装与使用

### 1. 持久化安装到 `/Plugin/zxproxy/`

```bash
ssh sr7410 'mkdir -p /Plugin/zxproxy && cat > /Plugin/zxproxy/zxproxy && chmod +x /Plugin/zxproxy/zxproxy' < target/aarch64-unknown-linux-musl/release/zxproxy
ssh sr7410 'cat > /Plugin/zxproxy/sing-box-config.json' < sing-box-config.json
ssh sr7410 'cat > /Plugin/zxproxy/zxproxy.sh && chmod +x /Plugin/zxproxy/zxproxy.sh' < scripts/zxproxy.sh
ssh sr7410 '/Plugin/zxproxy/zxproxy.sh start'
```

打开 **`http://192.168.0.1:9090`**（手机或电脑浏览器均可，默认密码 **`admin`**，登录后建议修改）：
- 局域网代理入口：`192.168.0.1:2334`（HTTP / SOCKS5 混合端口）；
- 全局透明代理：默认关闭，在面板顶部按需一键开关，仅命中代理域名分组的流量进入代理。

### 2. 开机自启

在 `/Plugin/dlspeed_rt/dlspeed_monitor.sh` 的 `while true` 之前插入一行：

```sh
[ -x /Plugin/zxproxy/zxproxy.sh ] && /Plugin/zxproxy/zxproxy.sh start & # zxproxy-autostart
```

### 3. 常用运维命令

```bash
# 查看运行状态
/Plugin/zxproxy/zxproxy.sh status

# 启动 / 停止 / 重启
/Plugin/zxproxy/zxproxy.sh start
/Plugin/zxproxy/zxproxy.sh stop
/Plugin/zxproxy/zxproxy.sh restart

# 忘记后台密码时重置为默认密码 admin
/Plugin/zxproxy/zxproxy.sh reset-password

# 一键彻底卸载（停止进程、清理 iptables、移除自启并删除目录）
/Plugin/zxproxy/zxproxy.sh uninstall
```

### 自愈与安全机制

- **零磁盘日志**：标准输出定向 `/dev/null`，仅在内存保留最近 30 条连接记录；
- **防崩溃自愈**：若 `zxproxy` 意外退出，守护进程 0.1 秒内自动清理 `ZXPROXY` 防火墙链恢复原厂直连，2 秒后自动拉起；
- **开机安全默认**：每次重启默认关闭全局透明代理，节点、出口分组、域名规则与加密后的管理密码原子持久化到 `/Plugin/zxproxy/state.json`。

## 开源协议

本项目基于 **[MIT License](https://opensource.org/licenses/MIT)** 开源：免费使用、修改与分发，按“现状（AS IS）”提供，不附带任何明示或暗示的担保。
