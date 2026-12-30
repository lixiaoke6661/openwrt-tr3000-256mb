# owrt-ctrl 阶段 3 修复版 0.3.1（阶段1事务回滚 + 阶段2面板 + 受控写 + 审查整改）

方向：官方 OpenWrt 基线不碰（内核/驱动/procd/netifd/hostapd/fw4/dnsmasq/ubus/sysupgrade），
Rust 只做旁挂控制层。阶段1事务化配置引擎、阶段2状态面板全部保留；阶段3新增
受控写操作：面板设置表单 + `POST /api/apply`，只允许白名单字段，所有写操作
必须走阶段1事务（快照 → 健康探测 → 60 秒确认 → 超时/健康失败自动回滚），
没有绕过护栏的直写路径。JSON 的 stage 字段为 3。
真机未验收（无硬件；阶段1/2 仅 CI 编译成功 + 服务器模拟通过）。

## 白名单（服务端校验，非法值拒绝且不产生 pending）

| 表单键 | UCI 键 | 校验 |
|---|---|---|
| `hostname` | `system.@system[0].hostname` | 字母/数字/连字符，1-63，不以连字符开头/结尾 |
| `lan_ip` | `network.lan.ipaddr` | 合法 IPv4，非 0.0.0.0、非 255.255.255.255 |
| `ssid` | `wireless.@wifi-iface[0].ssid` | 1-32 字节，无控制字符 |

`POST /api/apply` 接受 `application/x-www-form-urlencoded`（如
`hostname=myrouter&ssid=My+WiFi`），只接受上表三个键；未知键、重复键、
非法值一律 400 拒绝，不建快照、不产生 pending。已有 pending 时新 apply
返回 409（沿用阶段1防重复）。应用成功返回
`{"applied":true,"confirm_within_seconds":60,"snapshot":"..."}`，
60 秒内 `POST /api/confirm` 确认保留，`POST /api/rollback` 立即回滚，
超时或健康变坏 watchdog 自动回滚。面板显示 pending 倒计时与确认/回滚按钮。

## 令牌（0.3.1 起默认开，见文末修复版说明）

写接口（`/api/apply`、`/api/confirm`、`/api/rollback`）始终要求请求头
`X-Owrt-Token` 匹配（缺失/错误 401，Origin 不匹配 403）；令牌来自
`OWRT_CTRL_TOKEN`/UCI 或自动生成的 `/etc/owrt-ctrl/token`。只读接口
（`GET /`、`/api/system`、`/api/status`、`/healthz`）不要求令牌。
真机上在 `/etc/config/owrt-ctrl` 设 `option token '...'`（不要含空格），
init 脚本会传入环境变量。面板令牌输入框存浏览器 localStorage。
切勿把 8081 端口暴露到公网（明文 HTTP，令牌可被同网段嗅探）。

注意：阶段2 的 `GET /api/confirm` 在阶段3 已取消，confirm/rollback 只接受
POST（避免图片/链接误触发写操作）；CLI `owrt-ctrl confirm` 不受影响。

## 功能（阶段1/2 保留）

- 快照：复制 `/etc/config/{network,wireless,firewall,dhcp,system}` 到
  `/etc/owrt-ctrl/snapshots/<时间戳>-apply/`，含 MANIFEST（记录当时不存在的配置，回滚时删除）。
- 应用：`owrt-ctrl apply network.lan.ipaddr=192.168.2.1` → 快照 → `uci set` → `uci commit`
  → 重载服务（默认 `/etc/init.d/network reload`）→ 健康探测。CLI apply 是本机
  root 操作，不走白名单；HTTP 写操作只走白名单。
- 健康探测：网关 ping（`OWRT_CTRL_GATEWAY`）、DNS 解析、关键服务存活（默认 netifd，
  扫 `/proc/*/comm`）；或用 `OWRT_CTRL_HEALTH_CMD` 自定义命令，退出码 0 为健康。
  探测失败立即回滚。
- 60 秒确认：应用成功后进入待确认状态并拉起 watchdog 子进程；
  超时未确认或期间健康变坏，watchdog 自动恢复快照并重载服务。
- 面板：`GET /` 内嵌中文面板（3 秒自动刷新状态 + 设置表单 + pending 倒计时
  与确认/回滚按钮），`GET /api/system` JSON（读 /proc 与 `df -k /`，
  读不到的字段为 null），CLI `owrt-ctrl system`。
- CLI：`snapshot | apply k=v... | confirm | rollback | status | system | serve`
- HTTP（默认 :8081）：`GET /` 面板、`GET /api/system`、`GET /api/status`、
  `POST /api/apply`、`POST /api/confirm`、`POST /api/rollback`、`GET /healthz`
- 开机护栏：procd 脚本启动时若发现未确认事务（断电/重启），先回滚再起服务。
- 路径/命令全部可由环境变量覆盖（见 `src/main.rs` 头注释），便于测试与干跑。

## 体积控制

零外部 crate（std-only）、`opt-level="z"`、`lto=true`、`strip=true`、`panic="abort"`、
`codegen-units=1`，musl 静态链接。预期 aarch64 二进制几百 KB 级、常驻内存几 MB，
远低于 6MB 预算。实际大小以云端交叉编译产物为准。

## 交叉编译（aarch64-unknown-linux-musl，MT7981）

本机（需 rustup + musl 交叉工具链，或用容器）：

```sh
rustup target add aarch64-unknown-linux-musl
cargo build --release --target aarch64-unknown-linux-musl
# 产物 target/aarch64-unknown-linux-musl/release/owrt-ctrl
```

GitHub 云端（与现有 CI 同款容器）：

```yaml
container: messense/rust-musl-cross:aarch64-musl
steps:
  - uses: actions/checkout@v4
  - run: cargo build --release --locked --target aarch64-unknown-linux-musl
```

## 真机验收（待硬件）

1. 刷机前备份 Factory/校准分区，确认 profile 为 `cudy_tr3000-256mb-v1`。
2. 面板改 hostname 不确认 → 60 秒自动恢复；改 LAN IP 后确认 → 保留。
3. 非法 IP/未知字段被拒绝且无 pending；无令牌写请求 401，跨站 Origin 403。
4. 故意改错配置 → 60 秒自动回滚恢复网络（阶段1验收项）。

## 阶段3修复版 0.3.1（2026-12-28 审查整改）

小王审查阶段1+2 并写修复补丁，奶龙合并测试打包。详见 README-stage3fix.md。要点：

- 写鉴权默认开：UCI `option token` 优先，否则自动生成随机令牌存
  `/etc/owrt-ctrl/token`（0600，sysupgrade 保留），路由器上
  `cat /etc/owrt-ctrl/token` 查看后填入面板。写接口先查 Origin/Host
  （不一致 403），再查 `X-Owrt-Token`（缺失/错误 401）。
- 60 秒确认窗口改单调时钟（uptime + boot_id），不用墙钟；重启
  （boot_id 变化）/旧格式 pending/已过期，开机立即回滚
  （`owrt-ctrl boot-recover`）；同 boot 内服务重启继续计时。
- 回滚：原子恢复文件并还原权限、absent 删除、逐个 `uci revert`
  清 delta、重载+健康检查，失败保留 pending。
- 状态锁防 confirm 与超时回滚竞态；HTTP 限流：头 16KiB/体 16KiB、
  chunked 501、非 GET/POST 405、并发上限 32（503）、读写超时 5 秒。
- 健康探测多信号全失败才算不健康，只触发提前回滚、绝不自动确认。
- CI：tarball 解压前 sha256 校验；image-verify 用 rootfs-check
  真查 NEEDED/manifest/init 可执行位。feeds 固定未做（离线无法核实
  各 feed commit，不臆造），已记 TODO。
