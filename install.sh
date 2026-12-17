#!/usr/bin/env bash
# Download with curl or place this script beside a local release binary.
set -euo pipefail
script_path=${BASH_SOURCE[0]:-}

download() {
    curl -fsSL --connect-timeout 10 --max-time 300 \
        --speed-limit 1024 --speed-time 15 --retry 2 "$1" -o "$2"
}

main() {
    local version=v0.3.0 conf=/etc/ipban.conf bin=/usr/local/sbin/ipban
    local unit=/etc/systemd/system/ipban.service lang=en arch file src="" url
    if [[ -r $conf ]]; then
        lang=$(awk -F= '$1=="IPBAN_LANG" {print $2}' "$conf")
    fi
    lang=${IPBAN_LANG:-${lang:-en}}
    if [[ $# == 2 && $1 == --lang ]]; then
        lang=$2
    elif [[ $# != 0 ]]; then
        echo 'install.sh [--lang en|zh]' >&2
        exit 1
    fi
    case "$lang" in
        en)
            root="Run as root or use sudo."
            unsupported="Supported systems are Linux amd64 and arm64 with systemd."
            dependencies="Install nftables and iproute2 before running this script."
            conflict="An unrelated ipban installation already exists."
            downloading="Downloading and verifying"
            installed="ipban is running. Use ipban --help for commands."
            ;;
        zh)
            root="请用 root 或 sudo 运行。"
            unsupported="需要使用 systemd 的 Linux，支持 amd64 和 arm64。"
            dependencies="请先安装 nftables 和 iproute2。"
            conflict="已有其他程序占用了 ipban 的安装路径。"
            downloading="正在下载并校验"
            installed="ipban 已启动。运行 ipban --help 查看命令。"
            ;;
        *) echo 'IPBAN_LANG: en | zh' >&2; exit 1 ;;
    esac
    if ((EUID != 0)); then echo "$root" >&2; exit 1; fi
    case "$(uname -sm)" in
        "Linux x86_64") arch=amd64 ;;
        "Linux aarch64"|"Linux arm64") arch=arm64 ;;
        *) echo "$unsupported" >&2; exit 1 ;;
    esac
    if [[ ! -d /run/systemd/system ]]; then echo "$unsupported" >&2; exit 1; fi
    if [[ -e $bin || -e $unit ]] && ! grep -qxF "ExecStart=$bin run" "$unit"; then
        echo "$conflict" >&2
        exit 1
    fi
    file="ipban-linux-$arch"
    if [[ -n $script_path ]]; then
        src=$(cd -- "$(dirname -- "$script_path")" && pwd)
    fi
    if [[ -z $src || ! -f $src/$file ]]; then
        tmp=$(mktemp -d)
        trap 'rm -rf -- "$tmp"' EXIT
        src=$tmp
        url="https://github.com/MiCat-S/ipban/releases/download/$version"
        echo "$downloading $file $version"
        download "$url/SHA256SUMS" "$src/SHA256SUMS"
        download "$url/$file" "$src/$file"
    fi
    if [[ -f $src/SHA256SUMS ]]; then
        (cd "$src" && awk -v file="$file" '$2==file {print $1, " " file}' SHA256SUMS | sha256sum -c -)
    fi
    if ! (command -v nft && command -v ip && command -v ss) >/dev/null; then
        if command -v apt-get >/dev/null; then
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
    if [[ ! -e $conf ]]; then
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
    elif [[ $# == 2 ]]; then
        if grep -q '^IPBAN_LANG=' "$conf"; then
            sed -i "s/^IPBAN_LANG=.*/IPBAN_LANG=$lang/" "$conf"
        else
            printf '\nIPBAN_LANG=%s\n' "$lang" >>"$conf"
        fi
    fi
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
    echo "$installed"
}

main "$@"
