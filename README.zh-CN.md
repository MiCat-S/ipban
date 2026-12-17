# ipban

[English](README.md) | 简体中文

在 Linux 服务器上封 IP 的小程序。可以手动封，也会自动封 SSH 爆破和端口扫描的来源，还能拦截 Spamhaus DROP 名单上的恶意网段。

适用于使用 systemd 和 nftables 的系统，也支持 Alpine Linux，amd64 和 arm64 都能用。已在 Debian 11、12、13（amd64）和 Alpine 3.23（amd64、arm64）上测试过。它只管理自己的两张防火墙表，不改 ufw、Docker 或其他程序的规则。

## 安装

一键安装，界面用中文：

```sh
curl -fsSL https://raw.githubusercontent.com/MiCat-S/ipban/main/install.sh | sudo bash -s -- --lang zh
```

不加 `-s -- --lang zh` 就是默认的英文界面。装好后会开机自动运行。如果缺少 nftables 或 iproute2，安装脚本会用 apt 或 dnf 补上。

升级时再运行一次同样的命令，配置和名单都会保留。

### Alpine Linux

用 root 运行下面的命令，缺少的软件包会用 apk 补上：

```sh
wget -qO- https://raw.githubusercontent.com/MiCat-S/ipban/main/install.sh | sh -s -- --lang zh
```

Alpine 没有 `systemctl` 和 `journalctl`，本页提到它们的地方请换成：

| 要做的事 | 命令 |
|---|---|
| 重启 ipban | `rc-service ipban restart` |
| 看运行状态 | `rc-service ipban status` |
| 看日志 | `grep ipban /var/log/messages` |

### 服务器连不上 GitHub 时

从 [Releases](https://github.com/MiCat-S/ipban/releases) 下载 `install.sh`、`uninstall.sh` 和对应的 `ipban-linux-*`，放到服务器的同一个目录里，然后运行：

```sh
sudo bash install.sh --lang zh
```

Alpine 上用 root 运行 `sh install.sh --lang zh`。

## 常用命令

都需要 root 权限。

```sh
ipban ban 1.2.3.4                    # 永久封
ipban ban 1.2.3.4 24h                # 封 24 小时，到期自动解封
ipban ban 1.2.3.4 7d 恶意扫描         # 封 7 天，并写上原因
ipban ban 1.2.3.4 permanent 恶意扫描  # 永久封，并写上原因
ipban unban 1.2.3.4                  # 解封
ipban list                           # 看名单，以及每个 IP 被拦了多少包
ipban status                         # 看开了哪些功能，各拦了多少
ipban top                            # 看 Spamhaus 名单上哪些网段被拦得最多

ipban allow 5.6.7.8                  # 加入白名单，已经被封的会同时解封
ipban allow 5.6.7.0/24               # 白名单可以写网段
ipban disallow 5.6.7.8               # 移出白名单
ipban allowlist                      # 看白名单
```

- 时长单位：`s` 秒、`m` 分钟、`h` 小时、`d` 天。要写原因，必须先写时长或 `permanent`。
- 封禁一次只能写一个 IP，不支持网段。IPv6 用法相同。
- 封禁立即生效，进出两个方向都拦，已经建立的连接也会断。
- 重启后封禁仍然有效，但拦截包数会从零重新计。

**不能封的 IP：** 内网和保留地址、服务器自己的地址和内部网络（例如 Docker 容器）、白名单里的 IP，以及正在登录 SSH 的 IP。

## 自动封禁

| 类型 | 默认条件 | 封多久 | 默认状态 |
|---|---|---|---|
| SSH 爆破 | 10 分钟内失败 5 次 | 24 小时 | 开启 |
| 端口扫描 | 10 分钟内试探 10 个没开放的端口 | 24 小时 | 只记录，不封 |
| 陷阱端口 | 碰一次你指定的端口 | 24 小时 | 关闭 |

访客连接正常开放的端口不算扫描，连多少次都不会因此被封。扫描检测只看 TCP，并且只看默认路由所在的网卡。

以下 IP 不会被自动封：白名单里的、正在登录或最近 30 天成功登录过 SSH 的、服务器正在主动连接的，以及服务器使用的 DNS。在 Alpine 上，过去的登录记录只能查到 `/var/log/messages` 和 `/var/log/messages.0` 里还留着的部分。另外，Alpine 的日志不记录每行是谁写的，所以能写日志的本机用户可以伪造 SSH 失败记录，让某个 IP 被封。

### 开启扫描自动封

先看一段时间记录，确认里面没有正常用户：

```sh
journalctl -u ipban
```

再把 `/etc/ipban.conf` 里的 `SCAN_MODE` 改成 `enforce`，然后重启程序：

```sh
systemctl restart ipban
```

### 陷阱端口

很多扫描者只试一两个端口，达不到端口扫描的标准。陷阱端口碰一次就封。请选自己没在用的端口，例如 SSH 已经换到别的端口时，可以把 `22` 设成陷阱：

```ini
TRAP_PORTS=22,23
```

如果陷阱端口正被你自己的服务使用，ipban 会忽略它，并在日志里说明。

## Spamhaus DROP 名单

[Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) 收录了由垃圾邮件发送者和其他犯罪团伙控制的网段。要拦截来自这些网段的新连接，在 `/etc/ipban.conf` 里设置：

```ini
SPAMHAUS=true
```

每台服务器每天直接从 Spamhaus 下载一次名单，下载失败时继续用上一份。服务器自己主动发起的连接不受影响，白名单优先于这份名单。

`ipban top` 按最近一周左右的拦截次数给网段排行，`ipban top 20` 可以多看一些。服务器重启后会重新统计。为了显示网段登记在谁家，这个命令会用被拦的 IP 向 [Team Cymru](https://www.team-cymru.com/ip-asn-mapping) 的 DNS 服务查询。只有运行命令时才会查，查不到就显示 `-`。

显示的是网段的运营者，不一定就是攻击者。名单里也有普通云服务商的网段，如果认识的人连不上，可以看看 `ipban top`，再用 `ipban allow` 放行对方的 IP。

## 配置

配置文件是 `/etc/ipban.conf`，改完要运行 `systemctl restart ipban` 才生效。

| 配置项 | 默认值 | 作用 |
|---|---|---|
| `IPBAN_LANG` | `en` | 界面语言，`en` 英文，`zh` 中文 |
| `SSH_ENABLED` | `true` | 是否自动封 SSH 爆破 |
| `SSH_FAILURES` | `5` | 失败几次就封 |
| `SSH_WINDOW` | `10m` | 在多长时间内累计 |
| `SSH_BAN` | `24h` | 封多久 |
| `SCAN_MODE` | `observe` | `observe` 只记录，`enforce` 真正封，`off` 关闭 |
| `SCAN_PORTS` | `10` | 试探几个没开放的端口算扫描 |
| `SCAN_WINDOW` | `10m` | 在多长时间内累计 |
| `SCAN_BAN` | `24h` | 封多久 |
| `TRAP_PORTS` | 空 | 陷阱端口，多个用逗号分开 |
| `TRAP_BAN` | `24h` | 封多久 |
| `SPAMHAUS` | `false` | 是否拦截 Spamhaus DROP 名单上的网段 |

## 出问题时

- **误封了别人：** `ipban unban IP`。不想再被封就用 `ipban allow IP`。
- **把自己封在外面：** 换个网络，或用服务商网页上的控制台登录，再运行 `ipban allow 你的IP`。
- **看运行状态：** `systemctl status ipban`
- **看封禁记录：** `journalctl -u ipban`

## 挡不住的情况

- **很多 IP 分头攻击：** 每个 IP 都达不到条件时不会被封。
- **网站前面有 CDN：** 服务器看到的是 CDN 的 IP，封访客的真实 IP 没有效果，封 CDN 的 IP 会影响所有访客。
- **伪造来源的扫描：** 攻击者扫描或碰陷阱端口时，可能冒充别人的 IP。重要的 IP 请加入白名单，包括容器长期连接的外部服务器。

## 卸载

```sh
# 保留配置和名单
curl -fsSL https://raw.githubusercontent.com/MiCat-S/ipban/main/uninstall.sh | sudo bash

# 全部删除
curl -fsSL https://raw.githubusercontent.com/MiCat-S/ipban/main/uninstall.sh | sudo bash -s -- --purge
```

在 Alpine 上，用 root 运行 `wget -qO- https://raw.githubusercontent.com/MiCat-S/ipban/main/uninstall.sh | sh`，要全部删除就在末尾加上 `-s -- --purge`。

服务器连不上 GitHub 时，用下载好的文件运行 `sudo bash uninstall.sh`（Alpine 上是 `sh uninstall.sh`）。

封禁名单和白名单保存在 `/var/lib/ipban/state.json`，请用命令修改，不要手动编辑。

## 来源

封禁方式参考了 [luci-app-wan-tracker](https://github.com/wan-tracker/luci-app-wan-tracker)（MIT 许可证）。可选的恶意网段名单由 [Spamhaus Project](https://www.spamhaus.org/) 提供，适用其[自己的条款](https://www.spamhaus.org/drop/terms/)，本仓库不包含名单内容。
