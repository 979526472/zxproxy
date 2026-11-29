# ZXProxy — 轻量级 Rust 路由器分流代理（适配中兴问天 BE7200 Pro+ / SR7410）

`zxproxy` 是专为 **中兴问天 BE7200 Pro+（ZXSLC SR7410 / ZX279133 双核 Cortex-A53）原厂固件** 打造的纯 Rust 静态代理核心。

**无需刷机、无需 OpenWrt、不修改只读根文件系统 `/`**，完整保留原厂 Wi-Fi 7 与 NPU/FFE 硬件高速转发能力。

---

## 核心特性

- **极简轻量**：单文件 AArch64 静态二进制约 **2.0 MB**，运行时内存仅 **~2 MB RSS**，无任何外部依赖。
- **双核 NEON 榨干性能**：启动自动通过 `sched_setaffinity` 解锁 SR7410 默认单核限制（`Cpus_allowed_list: 0-1`），TLS 1.3 优先协商 `ChaCha20-Poly1305`（`ring` AArch64 NEON 汇编加速，无 AES-NI 也能高吞吐运行）。
- **零侵入增量分流（原厂 FFE 硬件快转 0% CPU）**：
  - 局域网代理入口 `:2334`（HTTP / SOCKS5）默认开启，随时可用；
  - 后台一键开关 **全局透明代理**（仅在 `br0` 上挂载独立 `iptables` 链 `ZXPROXY`，仅拦截匹配域名分组返回的 `198.19.240.0/20` Fake-IP）；
  - **所有未匹配任意分组的域名直接返回真实 IP，100% 走路由器原厂路由与 FFE 硬件加速（0% CPU）**；
  - 进程退出（`SIGINT` / `SIGTERM`）自动清理 `ZXPROXY` 防火墙链，绝不残留断网规则。
- **完整 VLESS 协议栈**：
  - `VLESS + TLS 1.3 + WebSocket`（支持 `?ed=2560` Early Data）
  - `VLESS + TLS 1.3 + XTLS REALITY`（原生 X25519 + HKDF-SHA256 + AES-256-GCM + Ed25519 HMAC-SHA512 鉴权）
  - `VLESS + REALITY + xtls-rprx-vision`
  - 直接兼容解析 `sing-box` 配置文件（`sing-box-config.json`）。
- **内置 Web 管理面板（`:9090`，仅限内网 IPv4 访问）**：
  - 强制校验来源 IP，仅放行私网/回环 IPv4（`192.168.0.0/16`、`10.0.0.0/8`、`172.16.0.0/12`、`127.0.0.0/8`），拒绝公网与 IPv6 访问；
  - 支持 **亮色 / 暗色** 主题切换；
  - 支持 **VLESS 节点粘贴导入**（单个 JSON、JSON 数组、完整 `sing-box` 配置或 `vless://` 链接，自动检测重名并提示覆盖/跳过）；
  - 支持 **全部 204 端到端测速** 与 **按延迟升序/降序排序**；
  - 支持 **域名分组路由**（默认规则为空，支持一键添加 `AI 服务`、`Google & YouTube`、`GitHub & 开发`、`常用海外` 预设或自定义分组，每个分组可独立指定 VLESS 出口或直连）。

---

## 本地交叉编译（Linux x86_64 → AArch64 musl）

### 1. 安装依赖
```bash
rustup target add aarch64-unknown-linux-musl
sudo apt-get install -y gcc-aarch64-linux-gnu
```

### 2. 编译静态二进制
```bash
CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc \
AR_aarch64_unknown_linux_musl=aarch64-linux-gnu-ar \
cargo build --release --target aarch64-unknown-linux-musl
```
产物位于 `target/aarch64-unknown-linux-musl/release/zxproxy`（约 2.0 MB，静态链接无 glibc 依赖）。

---

## 安装与运行（中兴 BE7200 Pro+ / SR7410）

> 路由器需已开启 SSH。以下所有文件均放在可写分区 `/Plugin/zxproxy/`（或临时内存目录 `/DPITMP/` 测试），**不触碰原厂只读系统分区**。

### 1. 临时内存试运行（重启自动消失，推荐先测）
```bash
ssh root@192.168.0.1 'mkdir -p /DPITMP && cat > /DPITMP/zxproxy && chmod +x /DPITMP/zxproxy' < target/aarch64-unknown-linux-musl/release/zxproxy
ssh root@192.168.0.1 'cat > /DPITMP/sing-box-config.json' < sing-box-config.json

ssh root@192.168.0.1 '(/DPITMP/zxproxy \
  --config /DPITMP/sing-box-config.json \
  --lan-if br0 \
  --web-listen 0.0.0.0:9090 \
  --mixed-listen 0.0.0.0:2334 \
  --dns-listen 0.0.0.0:15353 \
  --tcp-listen 0.0.0.0:12345 \
  > /DPITMP/zxproxy.log 2>&1 < /dev/null &)'
```
浏览器打开 **`http://192.168.0.1:9090`** 即可管理，局域网设备可直接配置 HTTP/SOCKS5 代理 `192.168.0.1:2334`，或在面板右上角按需一键开启/关闭「全局透明代理」。

### 2. 持久化安装到 `/Plugin/zxproxy/`
```bash
ssh root@192.168.0.1 'mkdir -p /Plugin/zxproxy && cat > /Plugin/zxproxy/zxproxy && chmod +x /Plugin/zxproxy/zxproxy' < target/aarch64-unknown-linux-musl/release/zxproxy
ssh root@192.168.0.1 'cat > /Plugin/zxproxy/sing-box-config.json' < sing-box-config.json
```

创建启停脚本 `/Plugin/zxproxy/zxproxy.sh`：
```sh
#!/bin/sh
DIR="/Plugin/zxproxy"
BIN="$DIR/zxproxy"
CFG="$DIR/sing-box-config.json"
LOG="/DPITMP/zxproxy.log"

case "$1" in
  start)
    killall zxproxy 2>/dev/null
    sleep 1
    ($BIN --config "$CFG" --lan-if br0 --web-listen 0.0.0.0:9090 --mixed-listen 0.0.0.0:2334 --dns-listen 0.0.0.0:15353 --tcp-listen 0.0.0.0:12345 > "$LOG" 2>&1 < /dev/null &)
    echo "zxproxy started"
    ;;
  stop)
    killall zxproxy 2>/dev/null
    # 兜底清理可能残留的透明代理链
    iptables -t nat -D PREROUTING -i br0 -j ZXPROXY 2>/dev/null
    iptables -t nat -F ZXPROXY 2>/dev/null
    iptables -t nat -X ZXPROXY 2>/dev/null
    iptables -D FORWARD -i br0 -p udp -d 198.19.240.0/20 --dport 443 -j REJECT 2>/dev/null
    echo "zxproxy stopped"
    ;;
  restart)
    "$0" stop
    sleep 1
    "$0" start
    ;;
  *)
    echo "Usage: $0 {start|stop|restart}"
    ;;
esac
```
赋予执行权限：`chmod +x /Plugin/zxproxy/zxproxy.sh`。

---

## 开机自启配置（SR7410 原厂固件）

SR7410 原厂固件开机时会自动执行 `/Plugin/dlspeed_rt/`（或已有自启脚本，如 SSH 自启钩子）。可在路由器已有的开机脚本末尾追加一行（**后台异步执行，绝不阻塞原厂启动流程**）：

```sh
[ -x /Plugin/zxproxy/zxproxy.sh ] && /Plugin/zxproxy/zxproxy.sh start &
```

> **安全原则**：开机自启后默认**仅启动 `:2334` 代理与 `:9090` 管理面板，不会自动开启全局透明代理**；即便发生任何异常，也不会影响路由器原本的拨号、Wi-Fi 与上网功能。

---

## 紧急回滚 / 卸载

如遇任何异常，执行以下命令即可瞬间 100% 恢复原厂状态（或直接重启路由器）：

```sh
/Plugin/zxproxy/zxproxy.sh stop
rm -rf /Plugin/zxproxy
```

---

## 命令行参数

| 参数 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `--config` | `sing-box-config.json` | `sing-box` JSON 配置文件路径 |
| `--lan-if` | `br0` | 局域网网桥接口名（用于透明代理规则） |
| `--web-listen` | `0.0.0.0:9090` | Web 管理面板监听地址（代码层强制仅放行内网 IPv4） |
| `--mixed-listen` | `0.0.0.0:2334` | HTTP / SOCKS5 混合代理监听地址 |
| `--dns-listen` | `0.0.0.0:15353` | Fake-IP 分流 DNS 监听地址 |
| `--dns-upstream` | 读取配置中 `dnspod-dns` | 直连上游 DNS（默认 `119.29.29.29:53`） |
| `--tcp-listen` | `0.0.0.0:12345` | 透明代理 `REDIRECT` 监听地址 |
