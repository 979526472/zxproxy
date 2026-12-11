# ZXProxy 仓库说明

## 工作背景

ZXProxy 是面向通用 Linux（普通主机、企业级高并发网关）及家庭路由器（如算力受限的中兴 BE7200 Pro+ / SR7410 等 ARM64 嵌入式设备）的 Rust 高性能透明代理与分流网关，提供四个网络入口：

- 端口 `2334`：TCP/SOCKS5/HTTP 混合代理（默认关闭，可在控制台按需启停）；
- 端口 `12345`：透明 TCP 代理；
- 端口 `15353`：DNS 服务；
- 端口 `9090`：仅允许局域网 IPv4 访问的 Web 管理控制台。

在路由器上通常部署于 `/Plugin/zxproxy/` 并由 `scripts/zxproxy.sh` 守护；在通用 Linux / 企业网关上通过 `OUTPUT` + `SO_MARK` 或 `PREROUTING` 自动适配 `nftables` 与 `iptables`。项目不引入外部重型 Web 框架，而是通过 Tokio listener、内置轻量 HTTP 解析器与 Askama 编译期模板提供管理界面。

## 核心工程原则（必须严格遵守）

1. **轻量高效**：
   - 兼顾低算力家庭路由器（小内存、无或弱硬件加速）与企业级高并发网关场景。
   - 优先复用现有 crate（如 `ring`、`md-5`、`tokio`、`rustls`），严禁无必要地引入重型第三方依赖。
   - 热路径避免冗余内存分配与阻塞操作；大响应/大载荷分片处理，及时释放临时缓冲。
2. **机制安全稳健**：
   - 严禁磁盘持久化连接日志或明文敏感凭据；状态写入必须使用原子替换（`save_state_atomic`）。
   - 所有网络读写、协议头扫描、订阅拉取、重定向均须设置严格的长度上限与超时控制，防止 OOM、无限重试或连接泄漏。
   - 透明代理与防火墙规则（`iptables` / `ip6tables` / `nftables`）必须保证启停干净、异常退出可恢复，绝不破坏直连硬件转发或导致断网。
3. **单元测试覆盖全面（脱敏）**：
   - 新增或修改核心协议、解析器、路由、API 逻辑时，必须补充覆盖正常路径、边界条件与异常分支的单元测试（离线确定性测试或基于本地 `127.0.0.1` 模拟服务）。
   - **严禁**在源码或单元测试中包含任何真实节点地址、真实订阅 Token、真实密码或敏感信息，统一使用 RFC 5737 测试网段（如 `198.51.100.x`）、`example.com` 与合成占位凭据。
4. **严格代码规范**：
   - 提交或交付前必须全部通过：`cargo fmt --all -- --check`、`cargo clippy --locked --all-targets -- -D warnings` 与 `cargo test --locked`。

## 构建与验证

在仓库根目录执行原生开发检查：

- `cargo test --locked`：运行全部单元测试和进程内测试；
- `cargo test --locked test_name`：按测试名称片段运行单个测试，例如 `cargo test --locked test_parse_cidr_and_canonicalize`；
- `cargo fmt --all -- --check`：检查 Rust 格式；
- `cargo fmt --all`：应用 Rust 格式；
- `cargo clippy --locked --all-targets -- -D warnings`：运行全部目标的 Clippy 检查；
- `cargo build --locked`：构建原生调试版本。

交叉编译路由器版本：

```bash
rustup target add aarch64-unknown-linux-musl
sudo apt-get install -y gcc-aarch64-linux-gnu libc6-dev-arm64-cross binutils-aarch64-linux-gnu
CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc \
AR_aarch64_unknown_linux_musl=aarch64-linux-gnu-ar \
cargo build --release --locked --target aarch64-unknown-linux-musl
```

发布产物位于 `target/aarch64-unknown-linux-musl/release/zxproxy`。`.cargo/config.toml` 使用 `rust-lld`；交叉编译时只通过 `aarch64-linux-gnu-gcc/ar` 编译 `ring` 等原生 C 依赖，不设置目标链接器覆盖。

名称包含 `live` 或 `test_live` 的网络测试默认被忽略，可能需要外部服务器及环境变量；日常本地验证不应启用这些测试。CI 发布流程只在 release、`v*` 标签或手动触发时交叉编译，不会运行测试套件。

## 总体架构

二进制入口在 `src/main.rs`，启动流程如下：

1. `config::load_singbox_config` 从 `sing-box-config.json` 加载初始节点和 DNS 设置。
2. `config::load_saved_state` 从 `state.json`恢复节点、订阅、分组、IP 分组、活动节点和管理密码。
3. `src/proxy/mod.rs` 中的 `AppState` 保存路由选择、节点/订阅状态、登录会话、流量统计和最近连接记录。
4. Tokio 并发运行 DNS、透明代理、混合代理、订阅调度、URL 测试和 Web 管理服务。
5. 收到 SIGINT/SIGTERM 或进程退出时，清除透明代理的 iptables/ip6tables 规则。

主要模块：

- `src/config/`：持久化模型、配置规范化、sing-box JSON 加载、密码哈希和原子状态写入；
- `src/parser/`：URI、sing-box JSON、Clash JSON/YAML、Base64 与多 UA 自适应回退订阅拉取解析；
- `src/protocol/`：VLESS（含 Reality / VLESS Encryption）、Trojan、Shadowsocks（AEAD + `simple-obfs` HTTP）、Hysteria2、OpenVPN、HTTP、SOCKS5 及共享拨号/延迟测试代码；
- `src/routing/`：Fake-IP 分配、有序域名后缀路由、CIDR 路由和 DNS 响应构造；
- `src/proxy/`：混合代理和透明代理流处理、路由解析、节点选择、调度器和共享运行状态；
- `src/sys.rs`：Linux CPU affinity/RLIMIT、局域网检查、`SO_ORIGINAL_DST` 和 iptables/ip6tables 生命周期；
- `src/web/`：简易 HTTP 路由、认证、JSON API、Askama 模板和内嵌静态资源。

`src/web/templates.rs` 使用 `include_bytes!` 内嵌资源；模板位于 `src/web/templates/`。

## 路由行为与约定

- 域名分组按配置顺序匹配小写后的域名后缀；直接分组不会生成 Fake-IP DNS 应答，代理分组会生成。
- Fake-IP 地址池为 `198.19.240.0/20`，只为命中代理规则的域名分配。
- 透明 TCP 通过 `SO_ORIGINAL_DST` 或 `IP6T_SO_ORIGINAL_DST` 还原目标地址；未命中规则的流量必须继续走原厂硬件转发。
- IP/CIDR 分组在更新时预编译，并使用与域名分组相同的有序优先级。修改 CIDR 状态时可能同时需要更新 `iptables`/`ip6tables`规则。
- `__default__` 表示默认节点/分组，`__direct__` 表示直连，`group:<名称>`表示命名出站分组。
- 修改域名或 IP 路由时保留“从上到下首个匹配”语义以及 `direct`/`default` 回退策略。

## 状态、模板和 API

- 运行数据通过 `config::save_state_atomic`持久化到 `state.json`：先写 `*.json.tmp`，再重命名替换，不要在其他位置使用普通截断后写入的方式。
- 未保存密码哈希时，管理密码默认为 `admin`。密码哈希格式为随机盐加 SHA-256，并保留 `v1:salt:digest` 格式。
- Web 服务只接受局域网 IPv4 访问。除公开页面和登录端点外，JSON API 修改操作必须验证登录会话。
- 自定义 HTTP 解析器位于 `src/web/mod.rs`。新增页面或资源时，同步更新 `src/web/templates.rs` 和 `src/web/mod.rs` 中的页面/API 分发。
- Askama 模板根目录由 `askama.toml` 配置为 `src/web/templates`。
- 静态资源会编译进二进制；新增资源或页面时需要同时更新模板和资源查找表。
- 最近连接记录仅保存在内存中，并限制为固定长度的双端队列，不要引入持久化日志或磁盘连接记录。

## 路由器与网关安全约定

- 透明代理启动时必须保持干净状态：`main` 会在监听前禁用已有透明代理规则；重启和开机时默认关闭透明代理。
- 增加或修改 iptables 链时，确保 `sys::disable_tproxy` 与 `scripts/zxproxy.sh` 的清理逻辑保持一致；进程异常退出或 watchdog 退出时必须恢复原厂 DNS/FFE/直连状态。
- 普通开发机不要直接执行路由器生命周期脚本。部署脚本 `scripts/zxproxy.sh`依赖固定的 `/Plugin/zxproxy`、`/var`、`br0` 和中兴专有路径。
- 修改透明代理配置或 CIDR 路由时，同时核对 IPv4 和 IPv6 两套行为。
