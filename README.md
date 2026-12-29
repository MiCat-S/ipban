# ipban

English | [简体中文](README.zh-CN.md)

A small tool for banning IPs on Linux servers. Ban addresses by hand, or let it ban SSH brute-force and port-scan sources automatically. It can also block the known-bad networks on the Spamhaus DROP list.

It works on systems with systemd and nftables, and on Alpine Linux, on amd64 and arm64. It has been tested on Debian 11, 12 and 13 (amd64) and Alpine 3.23 (amd64 and arm64). It manages only its own firewall tables. The development version queries `ipban`, `ipban_scan` and `ipban_drop` by name so older versions of nft avoid loading large blocklists from other tables on every poll.

## Install

```sh
curl -fsSL https://raw.githubusercontent.com/MiCat-S/ipban/main/install.sh | sudo bash
```

ipban starts right away and on every boot. If nftables or iproute2 is missing, the installer adds it with apt or dnf.

To upgrade, run the same command again. Your settings and ban list are kept.

### Alpine Linux

Run this as root. The installer adds any missing packages with apk:

```sh
wget -qO- https://raw.githubusercontent.com/MiCat-S/ipban/main/install.sh | sh
```

Alpine has no `systemctl` or `journalctl`. Use these instead wherever this page mentions them:

| To do this | Run |
|---|---|
| Restart ipban | `rc-service ipban restart` |
| Check that it's running | `rc-service ipban status` |
| Read its log | `grep ipban /var/log/messages` |

### Servers that can't reach GitHub

Download `install.sh`, `uninstall.sh` and the matching `ipban-linux-*` file from [Releases](https://github.com/MiCat-S/ipban/releases), put them in one directory on the server, then run:

```sh
sudo bash install.sh
```

On Alpine, run `sh install.sh` as root.

## Commands

All commands need root.

```sh
ipban ban 1.2.3.4                     # ban permanently
ipban ban 1.2.3.4 24h                 # ban for 24 hours, then unban automatically
ipban ban 1.2.3.4 7d port scan        # ban for 7 days and record a reason
ipban ban 1.2.3.4 permanent abuse     # ban permanently and record a reason
ipban unban 1.2.3.4                   # remove a ban
ipban list                            # show bans and how many packets each one dropped
ipban status                          # show which features are on and what they have blocked
ipban top                             # show which Spamhaus-listed networks were blocked most

ipban allow 5.6.7.8                   # add to the allowlist and lift any existing ban
ipban allow 5.6.7.0/24                # the allowlist also accepts networks
ipban disallow 5.6.7.8                # remove from the allowlist
ipban allowlist                       # show the allowlist
```

- Duration units are `s`, `m`, `h` and `d`. To record a reason, give a duration or `permanent` first.
- Each ban covers one address, not a network. IPv6 works the same way.
- Bans take effect immediately in both directions and cut existing connections.
- Bans survive a reboot. The dropped-packet counters start again from zero.

**Addresses you can't ban:** private and reserved ranges, the server's own addresses and internal networks (such as Docker containers), anything on the allowlist, and any IP currently logged in over SSH.

## Automatic bans

| Type | Default trigger | Ban length | Default state |
|---|---|---|---|
| SSH brute force | 5 failures in 10 minutes | 24 hours | On |
| Port scan | 10 closed ports probed in 10 minutes | 24 hours | Log only |
| Trap port | 1 connection attempt to a port you choose | 24 hours | Off |

Connections to ports you actually serve never count as scanning, however many there are. Scans are detected for TCP only, on the network interface that has the default route.

These are never banned automatically: allowlisted IPs, IPs logged in over SSH now or in the last 30 days, hosts the server is connecting out to, and the server's DNS resolvers. On Alpine, past logins are known only as far back as `/var/log/messages` and `/var/log/messages.0` go. Alpine's log also doesn't record which user wrote a line, so any local user who can write to it could fake SSH failures and get an IP banned.

### Check probe ports and counts

Starting with v0.4.1-dev, run `sudo tail -n 30 /var/lib/ipban/scan.log` to see recent probes. The v0.4.0 release does not include this feature. In this example, the source probed TCP port 8080 and reached four distinct closed ports in the current window.

```text
2026-12-29T14:00:00Z    192.0.2.7    8080    4
```

The four tab-separated fields are UTC time, source IP, local TCP port and the source's distinct port count at that sample. Every five seconds ipban estimates the last probe time to the nearest second from the firewall's remaining timeout. Repeat probes refresh the time for a port but count only once. Multiple rows from a sample can share the same total. Check `ipban list` for actual bans.

After a restart, ipban recovers unexpired probes from the logs and firewall. The original `SCAN_WINDOW` clock keeps running. A completed scan or a trap hit alone cannot trigger a second ban on restart. The root-only log rotates on the first write after reaching 8 MiB. One previous file, `scan.log.1`, is retained. Probes that have aged out of both files and the firewall cannot be recovered.

### Turn on port-scan bans

Watch the log for a while and check that no real users show up:

```sh
journalctl -u ipban
```

Then set `SCAN_MODE` to `enforce` in `/etc/ipban.conf` and restart:

```sh
systemctl restart ipban
```

### Trap ports

Many scanners try only one or two ports, so they never reach the port-scan limit. A trap port bans them on the first attempt. Pick ports you don't use, for example `22` if your SSH server runs on another port:

```ini
TRAP_PORTS=22,23
```

ipban ignores a trap port that one of your own services is listening on and notes it in the log.

## Spamhaus DROP list

[Spamhaus DROP](https://www.spamhaus.org/blocklists/do-not-route-or-peer/) lists networks run by spammers and other criminals. To block new connections from them, set this in `/etc/ipban.conf`:

```ini
SPAMHAUS=true
```

Each server downloads the list directly from Spamhaus once a day and keeps the last good copy in case a download fails. Connections your server opens itself still work, and the allowlist takes priority over the list.

`ipban top` ranks the networks blocked most over roughly the last week, and `ipban top 20` shows more of them. The ranking starts again after a reboot. To name each network's operator, the command looks up a blocked address through the [Team Cymru](https://www.team-cymru.com/ip-asn-mapping) DNS service. ipban makes these lookups only when you run the command, and shows `-` if one fails.

The operator is whoever announces the network, not necessarily the attacker. Some listed networks belong to ordinary cloud providers, so if someone you know can't connect, check `ipban top` and run `ipban allow` for their IP.

## Configuration

Settings are in `/etc/ipban.conf`. Run `systemctl restart ipban` after changing them.

| Setting | Default | Meaning |
|---|---|---|
| `IPBAN_LANG` | `en` | Language: `en` for English, `zh` for Chinese |
| `SSH_ENABLED` | `true` | Ban SSH brute-force sources |
| `SSH_FAILURES` | `5` | Failures before a ban |
| `SSH_WINDOW` | `10m` | Period in which failures are counted |
| `SSH_BAN` | `24h` | Ban length |
| `SCAN_MODE` | `observe` | `observe` logs only, `enforce` bans, `off` disables detection |
| `SCAN_PORTS` | `10` | Closed ports probed before it counts as a scan |
| `SCAN_WINDOW` | `10m` | Period in which probed ports are counted |
| `SCAN_BAN` | `24h` | Ban length |
| `TRAP_PORTS` | empty | Trap ports, separated by commas |
| `TRAP_BAN` | `24h` | Ban length |
| `SPAMHAUS` | `false` | Block networks on the Spamhaus DROP list |

## Troubleshooting

- **Banned the wrong IP:** run `ipban unban IP`, or `ipban allow IP` to keep it from being banned again.
- **Locked yourself out:** log in from another network or your provider's web console, then run `ipban allow YOUR_IP`.
- **Check that it's running:** `systemctl status ipban`
- **See what was banned:** `journalctl -u ipban`

## Limits

- **Distributed attacks:** if many IPs share the work and each stays under the limit, none of them is banned.
- **Sites behind a CDN:** the server sees the CDN's addresses. Banning a visitor's real IP does nothing, and banning a CDN address affects everyone behind it.
- **Spoofed scans:** an attacker can fake the source of a scan or a trap-port hit. Put important IPs on the allowlist, including hosts that your containers stay connected to for a long time.

## Uninstall

```sh
# keep settings and ban list
curl -fsSL https://raw.githubusercontent.com/MiCat-S/ipban/main/uninstall.sh | sudo bash

# remove everything
curl -fsSL https://raw.githubusercontent.com/MiCat-S/ipban/main/uninstall.sh | sudo bash -s -- --purge
```

On Alpine, run `wget -qO- https://raw.githubusercontent.com/MiCat-S/ipban/main/uninstall.sh | sh` as root, and add `-s -- --purge` at the end to remove everything.

If the server can't reach GitHub, run `sudo bash uninstall.sh` (on Alpine, `sh uninstall.sh`) from the downloaded files instead.

Bans and the allowlist are stored in `/var/lib/ipban/state.json`. Change them with the commands above rather than editing the file.

## Credits

The ban mechanism is based on [luci-app-wan-tracker](https://github.com/wan-tracker/luci-app-wan-tracker) (MIT License). The optional blocklist is provided by [The Spamhaus Project](https://www.spamhaus.org/) under its [own terms](https://www.spamhaus.org/drop/terms/) and is not included in this repository.
