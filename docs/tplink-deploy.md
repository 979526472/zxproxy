# ZXProxy TPLink 部署文档

适用包：`zxproxy-tplink-aarch64.tar.gz`  
安装目录：`/Plugin/zxproxy`  
LAN 接口：`br-lan`

---

## 1. 初次部署

### 1.1 前置检查

在电脑上确认能 SSH 登录路由器：

```bash
ssh -p 22 root@192.168.120.1
```

在路由器上检查空间和依赖：

```bash
ssh -p 22 root@192.168.120.1 '
  df -h /;
  command -v iptables ip6tables tar gzip md5sum pidof killall'
```

确认：

- overlay 至少还有 5MB 空闲；
- `/Plugin` 目录可写；
- 路由器上已有 `iptables`、`ip6tables`、`tar`、`gzip`、`md5sum`、`pidof`、`killall`；
- 当前没有旧版 ZXProxy 在运行。如果之前装过，先按第 3 节完整卸载。

### 1.2 上传安装包

推荐从 Linux / MobaXterm 本地终端上传，避免 Windows PowerShell 给二进制加 BOM。

```bash
ssh -T -p 22 root@192.168.120.1 'mkdir -p /Plugin/zxproxy'

ssh -T -p 22 root@192.168.120.1 \
  'cat > /tmp/zxproxy-tplink-aarch64.tar.gz' \
  < zxproxy-tplink-aarch64.tar.gz
```

如果在 MobaXterm 本地终端执行，安装包路径通常类似：

```bash
cd /drives/D/Github/TP_7299_Proxy/zxproxy-tplink-build
ssh -T -p 22 root@192.168.120.1 \
  'cat > /tmp/zxproxy-tplink-aarch64.tar.gz' \
  < zxproxy-tplink-aarch64.tar.gz
```

注意：

- 不要用 MobaXterm 左侧 SFTP 拖拽到路由器，路由器没有 SFTP 子系统；
- 不要在 Windows PowerShell 里用 `<` 或 `Get-Content | ssh` 上传二进制，可能加 BOM；
- Windows 下可用 `cmd /c` 重定向，或直接从 Linux 上传。

### 1.3 解压与校验

```bash
ssh -T -p 22 root@192.168.120.1 '
  cd /Plugin/zxproxy &&
  tar -xzf /tmp/zxproxy-tplink-aarch64.tar.gz &&
  rm -f /tmp/zxproxy-tplink-aarch64.tar.gz &&
  chmod +x zxproxy zxproxy.sh &&
  ls -l'
```

预期文件：

```text
SHA256SUMS
sing-box-config.json
zxproxy
zxproxy.sh
```

校验文件：

```bash
ssh -p 22 root@192.168.120.1 '
  md5sum /Plugin/zxproxy/zxproxy \
         /Plugin/zxproxy/zxproxy.sh \
         /Plugin/zxproxy/sing-box-config.json'
```

应输出：

```text
81c079be8a1c86b5bfefc0e8f276e866  /Plugin/zxproxy/zxproxy
6b10e24c1d74e3b6d458f52ca33f9219  /Plugin/zxproxy/zxproxy.sh
7bc4a190a7dcafdf798e86ce00e54b78  /Plugin/zxproxy/sing-box-config.json
```

安装包本身的校验值：

```text
MD5    1b9054d666ed32e3e8752941b382166c
SHA256 3b40bf6c187b5b45bbd651429efaf17223ba6b85297a91a7f05c8c8fab74227f
```

如果 MD5 不一致，停止操作，重新上传。

### 1.4 安装与启动

```bash
ssh -p 22 root@192.168.120.1 '/Plugin/zxproxy/zxproxy.sh install'
ssh -p 22 root@192.168.120.1 '/Plugin/zxproxy/zxproxy.sh start'
ssh -p 22 root@192.168.120.1 '/Plugin/zxproxy/zxproxy.sh status'
```

预期：

```text
installed: /Plugin/zxproxy
start with: /Plugin/zxproxy/zxproxy.sh start
zxproxy started (self-healing enabled, zero disk log)
watchdog: running (pid xxxx)
zxproxy: running (pid xxxx, RSS xxxx kB)
tproxy: disabled
```

`install` 会做：

- 创建 `/etc/init.d/zxproxy`；
- 创建 `/etc/rc.d/S99zxproxy` 软链；
- 如果 `sing-box-config.json` 不存在则生成一份最小配置；
- 设置二进制和脚本可执行权限。

### 1.5 登录面板

浏览器打开：

```text
http://192.168.120.1:9090
```

默认账号：

```text
admin / admin
```

首次登录后立即修改后台密码。

### 1.6 导入订阅

在面板“订阅”页面：

1. 添加订阅地址；
2. 点击更新；
3. 应看到 13 个 `SS+obfs` 节点；
4. 选择需要使用的节点或出口分组。

订阅地址在列表中会做 token 脱敏显示，编辑框仍保留完整地址用于更新。完整地址只保存在路由器本地 `state.json`，不要把它写到文档、脚本或公开位置。

### 1.7 开启混合代理并验证

v0.1.13 之后的版本混合代理默认关闭，需要在面板顶部手动开启。

开启后：

```text
HTTP 代理：192.168.120.1:2334
SOCKS5 代理：192.168.120.1:2334
```

Windows 测试：

```powershell
curl.exe -x http://192.168.120.1:2334 https://www.gstatic.com/generate_204 -w "%{http_code}"
```

Linux 测试：

```bash
curl -x http://192.168.120.1:2334 \
  -s -o /dev/null -w "%{http_code}\n" \
  https://www.gstatic.com/generate_204
```

有可用节点时应返回：

```text
204
```

### 1.8 可选：开启透明代理

确认混合代理正常后，再在低峰期开启透明代理。

开启后验证规则：

```bash
ssh -p 22 root@192.168.120.1 '
  iptables -t nat -S PREROUTING | grep ZXPROXY;
  iptables -S FORWARD | grep ZXPROXY_FWD;
  iptables -S INPUT | grep ZXPROXY_IN'
```

应看到类似：

```text
-A PREROUTING -i br-lan -j ZXPROXY
-A FORWARD -i br-lan -j ZXPROXY_FWD
-A INPUT -i br-lan -j ZXPROXY_IN
```

局域网 DNS 验证：

```text
nslookup 代理域名 192.168.120.1   -> 198.19.240.x
nslookup 直连域名 192.168.120.1   -> 真实 IP
```

异常时立即执行：

```bash
ssh -p 22 root@192.168.120.1 '/Plugin/zxproxy/zxproxy.sh stop'
```

### 1.9 开机自启与重启验证

确认自启文件：

```bash
ssh -p 22 root@192.168.120.1 '
  ls -l /etc/init.d/zxproxy /etc/rc.d/S99zxproxy'
```

重启由你手动执行。重启后检查：

```bash
ssh -p 22 root@192.168.120.1 '/Plugin/zxproxy/zxproxy.sh status'
```

预期：watchdog 和主进程自动启动，`tproxy: disabled`，局域网 DNS 正常。

### 1.10 初次部署检查清单

- [ ] 安装包 MD5 正确
- [ ] `zxproxy`、`zxproxy.sh`、`sing-box-config.json` 校验通过
- [ ] `install` 成功
- [ ] `status` 显示 watchdog 和主进程运行
- [ ] 面板可以登录，默认密码已修改
- [ ] 订阅导入 13 个 `SS+obfs` 节点
- [ ] 混合代理已开启，测试返回 204
- [ ] 透明代理按需开启，规则和 DNS 正常
- [ ] 重启后服务能自动启动

---

## 2. 升级流程

适用于：路由器上已经安装旧版本，想保留节点、订阅、分组和面板密码，只替换新版本。

### 2.1 升级前检查

```bash
ssh -p 22 root@192.168.120.1 '
  df -h /;
  ls -l /Plugin/zxproxy;
  /Plugin/zxproxy/zxproxy.sh status'
```

确认：

- 空间足够；
- 当前服务可以正常停止；
- 记录当前版本和状态。

### 2.2 备份配置和旧二进制

```bash
ssh -p 22 root@192.168.120.1 '
  mkdir -p /tmp/zxproxy-backup;
  cp /Plugin/zxproxy/state.json /tmp/zxproxy-backup/state.json 2>/dev/null || true;
  cp /Plugin/zxproxy/sing-box-config.json /tmp/zxproxy-backup/sing-box-config.json 2>/dev/null || true;
  cp /Plugin/zxproxy/zxproxy /tmp/zxproxy-backup/zxproxy.old 2>/dev/null || true;
  cp /Plugin/zxproxy/zxproxy.sh /tmp/zxproxy-backup/zxproxy.sh.old 2>/dev/null || true;
  chmod 600 /tmp/zxproxy-backup/* 2>/dev/null || true;
  ls -l /tmp/zxproxy-backup'
```

说明：

- `state.json` 包含节点、订阅、分组和密码哈希，属于敏感文件；
- `/tmp` 是内存盘，重启会丢失；重要配置请另外复制到电脑；
- `zxproxy.old` 用于升级失败回滚。

### 2.3 上传新二进制

从 Linux 上传：

```bash
ssh -T -p 22 root@192.168.120.1 'cat > /tmp/zxproxy.new' \
  < zxproxy
```

如果拿到的是新安装包，先在路由器上解压：

```bash
ssh -T -p 22 root@192.168.120.1 '
  mkdir -p /tmp/zxss &&
  tar -xzf /tmp/zxproxy-tplink-aarch64.tar.gz -C /tmp/zxss &&
  cp /tmp/zxss/zxproxy /tmp/zxproxy.new &&
  chmod +x /tmp/zxproxy.new'
```

校验新二进制：

```bash
ssh -p 22 root@192.168.120.1 'md5sum /tmp/zxproxy.new'
```

如果是本文档对应的包，应输出：

```text
81c079be8a1c86b5bfefc0e8f276e866  /tmp/zxproxy.new
```

如果构建了更新版本，以新包里的 `SHA256SUMS` 和实际 MD5 为准。

### 2.4 停止旧服务

```bash
ssh -p 22 root@192.168.120.1 '/Plugin/zxproxy/zxproxy.sh stop'
```

预期：

```text
zxproxy stopped and firewall rules cleaned
```

确认没有残留进程和规则：

```bash
ssh -p 22 root@192.168.120.1 '
  ps | grep zxproxy | grep -v grep || echo no_process;
  iptables -t nat -S | grep ZXPROXY || echo no_nat_rules'
```

如果 `stop` 失败，按第 3.4 节手工停止和清理，再继续。

### 2.5 替换二进制

推荐使用脚本自带升级：

```bash
ssh -p 22 root@192.168.120.1 '
  /Plugin/zxproxy/zxproxy.sh upgrade /tmp/zxproxy.new'
```

也可以手工原子替换：

```bash
ssh -p 22 root@192.168.120.1 '
  chmod +x /tmp/zxproxy.new &&
  mv /tmp/zxproxy.new /Plugin/zxproxy/zxproxy'
```

注意：

- 必须先停止服务，否则可能出现 `Text file busy`；
- 使用 `mv` 而不是直接 `cp` 覆盖运行中的二进制；
- 不要删除 `state.json` 和 `sing-box-config.json`。

如果本次同时更新了 `zxproxy.sh`：

```bash
# 先把新脚本上传到 /tmp/zxproxy.sh.new
ssh -p 22 root@192.168.120.1 '
  chmod +x /tmp/zxproxy.sh.new &&
  mv /tmp/zxproxy.sh.new /Plugin/zxproxy/zxproxy.sh &&
  /Plugin/zxproxy/zxproxy.sh autostart'
```

### 2.6 启动并检查

```bash
ssh -p 22 root@192.168.120.1 '/Plugin/zxproxy/zxproxy.sh start'
ssh -p 22 root@192.168.120.1 '/Plugin/zxproxy/zxproxy.sh status'
```

预期：

```text
zxproxy started (self-healing enabled, zero disk log)
watchdog: running (pid xxxx)
zxproxy: running (pid xxxx, RSS xxxx kB)
tproxy: disabled
```

升级后：

1. 打开面板确认能登录；
2. 订阅页面点击一次“更新”；
3. 确认 13 个 `SS+obfs` 节点；
4. 开启混合代理；
5. 用 2334 端口测试返回 204；
6. 透明代理默认关闭，需要时再低峰期开启。

### 2.7 升级失败回滚

```bash
ssh -p 22 root@192.168.120.1 '
  /Plugin/zxproxy/zxproxy.sh stop;
  cp /tmp/zxproxy-backup/zxproxy.old /Plugin/zxproxy/zxproxy;
  chmod +x /Plugin/zxproxy/zxproxy;
  /Plugin/zxproxy/zxproxy.sh start;
  /Plugin/zxproxy/zxproxy.sh status'
```

如果配置也异常：

```bash
ssh -p 22 root@192.168.120.1 '
  /Plugin/zxproxy/zxproxy.sh stop;
  cp /tmp/zxproxy-backup/state.json /Plugin/zxproxy/state.json;
  chmod 600 /Plugin/zxproxy/state.json;
  /Plugin/zxproxy/zxproxy.sh start'
```

### 2.8 升级检查清单

- [ ] 新二进制 MD5 正确
- [ ] 旧服务已停止
- [ ] 二进制已原子替换
- [ ] 新服务启动成功
- [ ] 面板可登录
- [ ] 订阅更新后节点正常
- [ ] 混合代理测试返回 204
- [ ] 透明代理按需开启且规则正常
- [ ] 旧二进制和 state 备份保留到验证完成

---

## 3. 完整卸载

适用于：想彻底删除 ZXProxy、清空节点/订阅/密码，或旧安装脚本不完整需要手工清理。

### 3.1 卸载前备份

```bash
ssh -p 22 root@192.168.120.1 '
  mkdir -p /tmp/zxproxy-backup;
  cp /Plugin/zxproxy/state.json /tmp/zxproxy-backup/state.json 2>/dev/null || true;
  cp /Plugin/zxproxy/sing-box-config.json /tmp/zxproxy-backup/sing-box-config.json 2>/dev/null || true;
  chmod 600 /tmp/zxproxy-backup/* 2>/dev/null || true;
  ls -l /tmp/zxproxy-backup'
```

不备份的话，卸载会删除 `state.json`，节点、订阅和面板密码都会丢失。

### 3.2 停止服务

```bash
ssh -p 22 root@192.168.120.1 '/Plugin/zxproxy/zxproxy.sh stop'
```

如果脚本不存在或执行失败：

```bash
ssh -p 22 root@192.168.120.1 '
  touch /var/run/zxproxy.stop /var/zxproxy.stop;
  killall zxproxy 2>/dev/null || true;
  rm -f /var/run/zxproxy-wd.pid /var/zxproxy-wd.pid'
```

### 3.3 执行卸载

```bash
ssh -p 22 root@192.168.120.1 '/Plugin/zxproxy/zxproxy.sh uninstall'
```

预期：

```text
zxproxy stopped and firewall rules cleaned
zxproxy completely uninstalled
```

`uninstall` 会：

- 停止 watchdog 和主进程；
- 清理 ZXPROXY 相关 iptables/ip6tables 链；
- 删除 `/etc/init.d/zxproxy`；
- 删除 `/etc/rc.d/S99zxproxy`；
- 删除 `/Plugin/zxproxy`（包括 `state.json`）。

### 3.4 手工卸载（脚本丢失时）

#### 3.4.1 停止进程

```bash
killall zxproxy 2>/dev/null || true
rm -f /var/run/zxproxy-wd.pid /var/zxproxy-wd.pid
rm -f /var/run/zxproxy.stop /var/zxproxy.stop
```

#### 3.4.2 清理 iptables / ip6tables

```bash
for bin in iptables ip6tables; do
  while $bin -t nat -D PREROUTING -i br-lan -j ZXPROXY 2>/dev/null; do :; done
  $bin -t nat -F ZXPROXY 2>/dev/null || true
  $bin -t nat -X ZXPROXY 2>/dev/null || true

  while $bin -D FORWARD -i br-lan -j ZXPROXY_FWD 2>/dev/null; do :; done
  $bin -F ZXPROXY_FWD 2>/dev/null || true
  $bin -X ZXPROXY_FWD 2>/dev/null || true

  while $bin -D INPUT -i br-lan -j ZXPROXY_IN 2>/dev/null; do :; done
  $bin -F ZXPROXY_IN 2>/dev/null || true
  $bin -X ZXPROXY_IN 2>/dev/null || true

  while $bin -t nat -D OUTPUT -j ZXPROXY_OUT 2>/dev/null; do :; done
  $bin -t nat -F ZXPROXY_OUT 2>/dev/null || true
  $bin -t nat -X ZXPROXY_OUT 2>/dev/null || true

  while $bin -D OUTPUT -j ZXPROXY_OUT_FWD 2>/dev/null; do :; done
  $bin -F ZXPROXY_OUT_FWD 2>/dev/null || true
  $bin -X ZXPROXY_OUT_FWD 2>/dev/null || true
done

while iptables -D FORWARD -i br-lan -p udp -d 198.19.240.0/20 --dport 443 -j REJECT 2>/dev/null; do :; done
```

部分命令报“链不存在”是正常的，可以忽略。

#### 3.4.3 删除程序和自启

```bash
rm -f /etc/rc.d/S99zxproxy
rm -f /etc/init.d/zxproxy
rm -rf /Plugin/zxproxy
```

如果旧版作者脚本曾写入 `dlspeed` 钩子：

```bash
if [ -f /Plugin/dlspeed_rt/dlspeed_monitor.sh ]; then
  grep -v 'zxproxy-autostart' /Plugin/dlspeed_rt/dlspeed_monitor.sh > /tmp/dlspeed.tmp 2>/dev/null || true
  mv /tmp/dlspeed.tmp /Plugin/dlspeed_rt/dlspeed_monitor.sh 2>/dev/null || true
  chmod +x /Plugin/dlspeed_rt/dlspeed_monitor.sh 2>/dev/null || true
fi
```

如果 `/etc/rc.local` 里有 `zxproxy-autostart`：

```bash
if [ -f /etc/rc.local ]; then
  grep -v 'zxproxy-autostart' /etc/rc.local > /tmp/rc.local.tmp 2>/dev/null || true
  mv /tmp/rc.local.tmp /etc/rc.local 2>/dev/null || true
  chmod +x /etc/rc.local 2>/dev/null || true
fi
```

### 3.5 验证是否卸载干净

```bash
ssh -p 22 root@192.168.120.1 '
  ps | grep zxproxy | grep -v grep || echo no_process;
  iptables -t nat -S | grep ZXPROXY || echo no_nat;
  iptables -S | grep ZXPROXY || echo no_filter;
  ip6tables -t nat -S | grep ZXPROXY || echo no_ip6nat;
  ls -ld /Plugin/zxproxy /etc/init.d/zxproxy /etc/rc.d/S99zxproxy 2>/dev/null || echo no_files;
  ls /Plugin 2>/dev/null || true'
```

预期：

```text
no_process
no_nat
no_filter
no_ip6nat
no_files
```

如果还有规则：

- 再执行一次 3.4.2；
- 检查是否有其他 ZXPROXY 链被引用；
- 必要时由你手动重启路由器后再检查。

### 3.6 卸载后网络检查

在局域网设备上确认：

- 路由器管理页面正常；
- 局域网 DNS 正常；
- SMB/FTP 等原有服务正常；
- 终端设备可以正常上网。

如果透明代理开启过，卸载后应不再有 ZXPROXY 规则；如果 DNS 异常，先检查 iptables/ip6tables 是否还有残留。

### 3.7 卸载检查清单

- [ ] 已备份需要保留的 `state.json`
- [ ] 服务已停止
- [ ] `uninstall` 成功，或手工清理完成
- [ ] 没有 zxproxy 进程
- [ ] 没有 ZXPROXY 相关 iptables/ip6tables 规则
- [ ] `/Plugin/zxproxy` 已删除
- [ ] `/etc/init.d/zxproxy`、`/etc/rc.d/S99zxproxy` 已删除
- [ ] 局域网 DNS 和上网正常
