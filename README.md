# ZXProxy

**面向通用路由器与 Linux 的极致轻量透明分流代理。**

> 名字源于作者最早自用的中兴路由器 **ZTE BE7200 Pro+（`ZXSLC SR7410`）**。如今已全面通用化：一份纯 Rust 静态单文件（~2.9 MB，内存 ~2–3 MB，零 `systemd` 依赖），专注**通用、轻量、高效**，既可跑在**任意 Linux 路由器**（中兴原厂固件、OpenWrt、双网口软路由），也可直接跑在 **Debian / Ubuntu 等普通 Linux** 上。

---

## 后台预览

![ZXProxy 控制台首页](homepage.png)

---

## 核心特性

- **不伤硬件加速**：路由器上自动识别 LAN 网桥/网卡（`br0`、`br-lan` 等），仅劫持 DNS 与规则命中的 Fake-IP / CIDR 流量；**直连流量 100% 走原厂 NPU / FFE 硬件转发**。
- **通用 Linux 即装即用**：单机桌面或服务器无需 `br0`，自动走 `OUTPUT` + `SO_MARK` 本机出口劫持，原生兼容 `nftables`（Debian 13 等）与 `iptables`。
- **安全与高可用**：零磁盘日志；守护脚本在进程异常退出后 `<0.1s` 清理防火墙规则并自动拉起，绝不断网；重启默认关闭透明代理。
- **精简端口暴露**：默认专注全局透明代理，`:2334`（HTTP/SOCKS5 混合代理）**默认关闭**，可在 Web 后台顶部按需一键启停。
- **全协议 & 现代化面板**：支持 **VLESS**（Reality / Vision / WS / TLS）、**Trojan**、**Shadowsocks**（`aes-128-gcm` / `aes-256-gcm` / `chacha20-ietf-poly1305` + `simple-obfs` HTTP）、**Hysteria2**、**OpenVPN**、**SOCKS5**、**HTTP**；内置 Web 控制台（`:9090`，默认密码 `admin`），支持资源曲线、浏览器本地 5 分钟日志缓存、订阅与延迟测速。

---

## 分流原理

```mermaid
flowchart LR
    APP["本机应用 / 局域网设备"] -->|"UDP 53"| DNS["zxproxy DNS (:15353)"]
    DNS -->|"直连域名 → 上游真实 IP"| DIRECT["内核直连 / 路由器 NPU 硬件转发 (0% CPU)"]
    DNS -->|"代理域名 → Fake-IP (198.19.240.x)"| TPROXY["zxproxy 透明代理 (:12345)"]
    APP -->|"直连 IP"| DIRECT
    APP -->|"Fake-IP / 代理 CIDR (TCP)"| TPROXY --> OUT["VLESS / Trojan / SS / Hy2 / OVPN / SOCKS5 / HTTP"]
    APP -.->|"手动代理 (后台按需开启 :2334)"| TPROXY
```

- **路由器 / 网关**：通过 `PREROUTING -i <lan_if>` 拦截转发流量，未命中规则的流量不进用户态。
- **普通 Linux 主机**：通过 `OUTPUT` 链拦截本机出站流量，出站拨号自动打 `SO_MARK` 放行，无回环。

---

## 快速开始

### 一、通用 Linux（Debian / Ubuntu 等，无需 systemd）

#### 1. 编译

```bash
cargo build --release --locked
```

#### 2. 安装 / 升级 / 卸载（统一脚本 [scripts/zxproxy.sh](scripts/zxproxy.sh)）

脚本会自动检测 `root` 权限与 `iptables` / `nft` 工具链，默认部署到 `/opt/zxproxy`：

```bash
# 安装并启动
sudo ./scripts/zxproxy.sh install

# 升级（原子替换二进制，完整保留 state.json 配置）
sudo ./scripts/zxproxy.sh upgrade

# 常用运维
sudo /opt/zxproxy/zxproxy.sh status          # 查看状态
sudo /opt/zxproxy/zxproxy.sh autostart       # 配置开机自启（rc.local / crontab）
sudo /opt/zxproxy/zxproxy.sh reset-password  # 重置后台密码为 admin
sudo /opt/zxproxy/zxproxy.sh uninstall       # 停止、清规则并彻底卸载
```

> 二进制查找顺序：脚本同目录 `zxproxy` → `../target/release/zxproxy` → `./zxproxy` → `./target/release/zxproxy`。升级时请在新解压目录或源码根目录执行，勿在 `/opt/zxproxy` 内直接 `upgrade`。

打开 `http://127.0.0.1:9090`（默认密码 `admin`）即可配置节点并开启透明代理。

---

### 二、中兴路由器（特殊目录与离线部署说明）

> 因中兴原厂固件自带 `wget` 残缺，无法直接走 HTTPS 下载，需在本机交叉编译后通过 SSH 离线推送。使用前请先开启路由器持久化 SSH（参考 [ZTE-WenTian-SR7410-telnet-ssh](https://github.com/geekdex/ZTE-WenTian-SR7410-telnet-ssh)）。

#### 已验证型号与特殊目录差异

| 型号                                | 安装目录          | 自启钩子 / 备注                                                 |
| :---------------------------------- | :---------------- | :-------------------------------------------------------------- |
| **中兴问天 BE7200 Pro+ (`SR7410`)** | `/Plugin/zxproxy` | 自动写入 `/Plugin/dlspeed_rt/dlspeed_monitor.sh`                |
| **中兴 AX5400 Pro+ (`SR6211`)**     | `/status/zxproxy` | 无 `/Plugin` 分区，自动写入 `/owdptsplugin/bin/owdpts/start.sh` |

> AP/桥接模式下不建议开启全局透明代理，建议使用后台开启 `:2334` 手动代理。

#### 1. 交叉编译（`aarch64-unknown-linux-musl`）

```bash
rustup target add aarch64-unknown-linux-musl
sudo apt-get install -y gcc-aarch64-linux-gnu

CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc \
AR_aarch64_unknown_linux_musl=aarch64-linux-gnu-ar \
cargo build --release --locked --target aarch64-unknown-linux-musl
```

#### 2. 首次安装（`SR6211` 请将 `/Plugin/zxproxy` 替换为 `/status/zxproxy`）

```bash
ssh sr7410 'mkdir -p /Plugin/zxproxy && cat > /Plugin/zxproxy/zxproxy && chmod +x /Plugin/zxproxy/zxproxy' < target/aarch64-unknown-linux-musl/release/zxproxy
ssh sr7410 'cat > /Plugin/zxproxy/zxproxy.sh && chmod +x /Plugin/zxproxy/zxproxy.sh' < scripts/zxproxy.sh
ssh sr7410 '/Plugin/zxproxy/zxproxy.sh start && /Plugin/zxproxy/zxproxy.sh autostart'
```

#### 3. 升级更新（保留 `state.json`）

```bash
ssh sr7410 '/Plugin/zxproxy/zxproxy.sh stop'
ssh sr7410 'cat > /Plugin/zxproxy/zxproxy.new && chmod +x /Plugin/zxproxy/zxproxy.new && mv /Plugin/zxproxy/zxproxy.new /Plugin/zxproxy/zxproxy' < target/aarch64-unknown-linux-musl/release/zxproxy
ssh sr7410 'cat > /Plugin/zxproxy/zxproxy.sh && chmod +x /Plugin/zxproxy/zxproxy.sh' < scripts/zxproxy.sh
ssh sr7410 '/Plugin/zxproxy/zxproxy.sh start && /Plugin/zxproxy/zxproxy.sh status'
```

浏览器打开 `http://192.168.0.1:9090`（默认密码 `admin`）即可管理。

---

## 免责声明与协议

> [!WARNING]
> **免责声明**：这是一个业余项目，风险自负，不提供任何担保。修改设备配置或开启底层权限可能违反厂商条款、运营商条款或当地法律法规。本项目不是商业产品，没有客服，也不提供任何担保；与中兴（ZTE）及任何运营商均无关联。操作前请自行备份原厂配置。

- 基于 **[MIT License](https://opensource.org/licenses/MIT)** 开源。
