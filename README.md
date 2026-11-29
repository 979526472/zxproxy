# ZXProxy

适配 **中兴问天 BE7200 Pro+（ZXSLC SR7410）原厂固件** 的轻量级纯 Rust 代理核心（约 2 MB 静态二进制，~2 MB 内存占用，不刷机、不改只读根分区）。

> **免责声明**：这是一个业余项目，风险自负，不提供任何担保。修改设备网络行为或使用代理/VPN 可能违反运营商条款或当地法律法规。本项目不是商业产品，没有客服，也不提供任何形式的担保或技术支持；与中兴（ZTE）及任何运营商均无关联。

## 前置条件

使用本项目前，需先为路由器开启 SSH 持久化权限，请先完成：
- **[ZTE-WenTian-SR7410-V1.0.0.8B1-ssh](https://github.com/geekdex/ZTE-WenTian-SR7410-V1.0.0.8B1-ssh)**（离线部署 Dropbear SSH 与开机自启）

## 核心能力

- **协议支持**：`VLESS + TLS 1.3 + WS`（含 `?ed=2560`）、`VLESS + REALITY`、`VLESS + REALITY + xtls-rprx-vision`，直接读取 `sing-box` JSON 配置。
- **性能与分流**：自动解锁双核 CPU，TLS 优先 `ChaCha20-Poly1305`（NEON 加速）；默认开启局域网 `:2334`（HTTP/SOCKS5），支持后台一键开关全局透明代理——**仅命中域名分组的流量走代理，未匹配域名 100% 走路由器原厂 FFE 硬件高速转发**。
- **内置 Web 面板（`http://192.168.0.1:9090`）**：强制仅限内网 IPv4 访问；支持亮/暗主题、VLESS 节点粘贴导入（重名覆盖/跳过）、204 测速与延迟排序、多域名分组独立指定出口。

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

### 1. 临时内存试运行（重启自动清除）

```bash
ssh sr7410 'cat > /DPITMP/zxproxy && chmod +x /DPITMP/zxproxy' < target/aarch64-unknown-linux-musl/release/zxproxy
ssh sr7410 'cat > /DPITMP/sing-box-config.json' < sing-box-config.json
ssh sr7410 '(/DPITMP/zxproxy --config /DPITMP/sing-box-config.json > /DPITMP/zxproxy.log 2>&1 < /dev/null &)'
```

打开 **`http://192.168.0.1:9090`** 管理，局域网设备可直接连接 `192.168.0.1:2334`，或在面板右上角按需开关「全局透明代理」。

### 2. 持久化安装到 `/Plugin/zxproxy/`

```bash
ssh sr7410 'mkdir -p /Plugin/zxproxy && cat > /Plugin/zxproxy/zxproxy && chmod +x /Plugin/zxproxy/zxproxy' < target/aarch64-unknown-linux-musl/release/zxproxy
ssh sr7410 'cat > /Plugin/zxproxy/sing-box-config.json' < sing-box-config.json
```

在路由器上创建启停脚本 `/Plugin/zxproxy/zxproxy.sh` 并 `chmod +x`：

```sh
#!/bin/sh
DIR="/Plugin/zxproxy"
case "$1" in
  start)
    killall zxproxy 2>/dev/null
    sleep 1
    ($DIR/zxproxy --config "$DIR/sing-box-config.json" > /DPITMP/zxproxy.log 2>&1 < /dev/null &)
    ;;
  stop)
    killall zxproxy 2>/dev/null
    iptables -t nat -D PREROUTING -i br0 -j ZXPROXY 2>/dev/null
    iptables -t nat -F ZXPROXY 2>/dev/null
    iptables -t nat -X ZXPROXY 2>/dev/null
    iptables -D FORWARD -i br0 -p udp -d 198.19.240.0/20 --dport 443 -j REJECT 2>/dev/null
    ;;
  restart) "$0" stop; sleep 1; "$0" start ;;
  *) echo "Usage: $0 {start|stop|restart}" ;;
esac
```

### 3. 开机自启

在 [ZTE-WenTian-SR7410-V1.0.0.8B1-ssh](https://github.com/geekdex/ZTE-WenTian-SR7410-V1.0.0.8B1-ssh) 已注入的 `/Plugin/dlspeed_rt/dlspeed_monitor.sh` 末尾追加一行（后台异步拉起，默认仅开 `:2334` 和 `:9090`，不自动接管全局流量）：

```sh
[ -x /Plugin/zxproxy/zxproxy.sh ] && /Plugin/zxproxy/zxproxy.sh start &
```

### 4. 卸载与回滚

```sh
/Plugin/zxproxy/zxproxy.sh stop
rm -rf /Plugin/zxproxy
```

## 开源协议

本项目基于 **[MIT License](https://opensource.org/licenses/MIT)** 开源：免费使用、修改与分发，按“现状（AS IS）”提供，不附带任何明示或暗示的担保。
