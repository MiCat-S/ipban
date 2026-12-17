#!/bin/sh
# Download with curl or place this script beside a local release binary.
set -eu

download() {
    curl -fsSL --connect-timeout 10 --max-time 300 \
        --speed-limit 1024 --speed-time 15 --retry 2 "$1" -o "$2"
}

main() {
    version=v0.4.0 conf=/etc/ipban.conf bin=/usr/local/sbin/ipban
    unit=/etc/systemd/system/ipban.service lang=en src=""
    if [ -r "$conf" ]; then
        lang=$(awk -F= '$1=="IPBAN_LANG" {print $2}' "$conf")
    fi
    lang=${IPBAN_LANG:-${lang:-en}}
    if [ "$#" -eq 2 ] && [ "$1" = --lang ]; then
        lang=$2
    elif [ "$#" -ne 0 ]; then
        echo 'install.sh [--lang en|zh]' >&2
        exit 1
    fi
    case "$lang" in
        en)
            root="Run as root or use sudo."
            unsupported="Supported systems are Linux amd64 and arm64 with systemd or Alpine OpenRC."
            dependencies="Install nftables and iproute2 before running this script."
            conflict="An unrelated ipban installation already exists."
            downloading="Downloading and verifying"
            installed="ipban is running. Use ipban --help for commands."
            failed="ipban did not start. Check /var/log/messages."
            ;;
        zh)
            root="请用 root 或 sudo 运行。"
            unsupported="需要使用 systemd 的 Linux 或使用 OpenRC 的 Alpine，支持 amd64 和 arm64。"
            dependencies="请先安装 nftables 和 iproute2。"
            conflict="已有其他程序占用了 ipban 的安装路径。"
            downloading="正在下载并校验"
            installed="ipban 已启动。运行 ipban --help 查看命令。"
            failed="ipban 启动失败，请查看 /var/log/messages。"
            ;;
        *) echo 'IPBAN_LANG: en | zh' >&2; exit 1 ;;
    esac
    if [ "$(id -u)" -ne 0 ]; then echo "$root" >&2; exit 1; fi
    case "$(uname -sm)" in
        "Linux x86_64") arch=amd64 ;;
        "Linux aarch64"|"Linux arm64") arch=arm64 ;;
        *) echo "$unsupported" >&2; exit 1 ;;
    esac
    if [ -d /run/systemd/system ]; then
        service=systemd
        marker="ExecStart=$bin run"
    elif [ -f /etc/alpine-release ] && [ -d /run/openrc ]; then
        service=openrc
        unit=/etc/init.d/ipban
        marker="command=$bin"
    else
        echo "$unsupported" >&2
        exit 1
    fi
    if [ -e "$bin" ] || [ -e "$unit" ]; then
        if ! grep -qxF "$marker" "$unit"; then echo "$conflict" >&2; exit 1; fi
    fi
    file="ipban-linux-$arch"
    # Piped installs must never run a binary from the current directory.
    case "$0" in
        *.sh) src=$(dirname "$0") ;;
    esac
    if [ -z "$src" ] || [ ! -f "$src/$file" ]; then
        if [ "$service" = openrc ] && ! command -v curl >/dev/null; then
            apk add curl
        fi
        tmp=$(mktemp -d)
        trap 'rm -rf -- "$tmp"' EXIT
        src=$tmp
        url="https://github.com/MiCat-S/ipban/releases/download/$version"
        echo "$downloading $file $version"
        download "$url/SHA256SUMS" "$src/SHA256SUMS"
        download "$url/$file" "$src/$file"
    fi
    if [ -f "$src/SHA256SUMS" ]; then
        (cd "$src" && awk -v file="$file" '$2==file {print $1, " " file}' SHA256SUMS | sha256sum -c -)
    fi
    if ! (command -v nft && command -v ss && ip -j addr show) >/dev/null 2>&1; then
        if [ "$service" = openrc ]; then
            apk add nftables iproute2 iproute2-ss
        elif command -v apt-get >/dev/null; then
            apt-get update
            apt-get install -y --no-install-recommends nftables iproute2
        elif command -v dnf >/dev/null; then
            dnf install -y nftables iproute
        else
            echo "$dependencies" >&2
            exit 1
        fi
    fi
    install -d -m 700 /var/lib/ipban
    install -D -m 755 "$src/$file" "$bin.new"
    IPBAN_LANG="$lang" "$bin.new" --version
    mv -f "$bin.new" "$bin"
    if [ ! -e "$conf" ]; then
        cat >"$conf" <<EOF
IPBAN_LANG=$lang
SSH_ENABLED=true
SSH_FAILURES=5
SSH_WINDOW=10m
SSH_BAN=24h
SCAN_MODE=observe
SCAN_PORTS=10
SCAN_WINDOW=10m
SCAN_BAN=24h
SPAMHAUS=false
TRAP_PORTS=
TRAP_BAN=24h
EOF
    elif [ "$#" -eq 2 ]; then
        if grep -q '^IPBAN_LANG=' "$conf"; then
            sed -i "s/^IPBAN_LANG=.*/IPBAN_LANG=$lang/" "$conf"
        else
            printf '\nIPBAN_LANG=%s\n' "$lang" >>"$conf"
        fi
    fi
    if [ "$service" = openrc ]; then
        cat >"$unit" <<EOF
#!/sbin/openrc-run
command=$bin
command_args=run
supervisor=supervise-daemon
respawn_delay=5
error_logger="logger -t ipban"
umask=0077

depend() {
    need syslog
    use net
    after nftables ufw docker
}

start_pre() {
    "\$command" status >/dev/null
}
EOF
        chmod 755 "$unit"
        rc-update add ipban default
        rc-service ipban restart
        # OpenRC can report the supervisor running even if its child exited.
        sleep 1
        if ! pgrep -xf "$bin run" >/dev/null; then
            echo "$failed" >&2
            exit 1
        fi
    else
        cat >"$unit" <<EOF
[Unit]
Description=ipban
After=network-online.target nftables.service ufw.service docker.service
Wants=network-online.target

[Service]
Type=notify
TimeoutStartSec=5min
ExecStart=$bin run
Restart=on-failure
RestartSec=5s
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        systemctl enable ipban.service
        systemctl restart ipban.service
    fi
    echo "$installed"
}

main "$@"
