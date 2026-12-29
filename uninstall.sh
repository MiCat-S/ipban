#!/bin/sh
set -eu

main() {
    conf=/etc/ipban.conf bin=/usr/local/sbin/ipban unit=/etc/systemd/system/ipban.service lang=en
    if [ -r "$conf" ]; then
        lang=$(awk -F= '$1=="IPBAN_LANG" {print $2}' "$conf")
    fi
    case "${IPBAN_LANG:-${lang:-en}}" in
        en)
            root="Run as root or use sudo."
            conflict="The ipban service does not match this installer."
            kept="ipban removed. Settings and lists kept."
            removed="ipban, settings and lists removed."
            ;;
        zh)
            root="请用 root 或 sudo 运行。"
            conflict="已有的 ipban 服务与本安装脚本不匹配。"
            kept="ipban 已卸载，配置和名单已保留。"
            removed="ipban、配置和名单已删除。"
            ;;
        *) echo 'IPBAN_LANG: en | zh' >&2; exit 1 ;;
    esac
    if [ "$(id -u)" -ne 0 ]; then echo "$root" >&2; exit 1; fi
    if [ "$#" -gt 1 ] || { [ "$#" -eq 1 ] && [ "$1" != --purge ]; }; then
        echo 'uninstall.sh [--purge]' >&2
        exit 1
    fi
    service=systemd
    marker="ExecStart=$bin run"
    if [ -f /etc/alpine-release ] && [ -d /run/openrc ]; then
        service=openrc
        unit=/etc/init.d/ipban
        marker="command=$bin"
    fi
    if [ -e "$unit" ] || [ -e "$bin" ]; then
        if ! grep -qxF "$marker" "$unit"; then echo "$conflict" >&2; exit 1; fi
        if [ "$service" = openrc ]; then
            rc-service ipban stop
            "$bin" cleanup
            rc-update del ipban default
            rm -f "$unit" "$bin"
        else
            systemctl stop ipban.service
            "$bin" cleanup
            systemctl disable ipban.service
            rm -f "$unit" "$bin"
            systemctl daemon-reload
        fi
    fi
    if [ "$#" -eq 1 ]; then
        rm -f "$conf" /var/lib/ipban/state.json /var/lib/ipban/state.json.new \
            /var/lib/ipban/scan.log /var/lib/ipban/scan.log.1 \
            /var/lib/ipban/drop.json /var/lib/ipban/drop.json.new /var/lib/ipban/drop.attempt
        if [ -d /var/lib/ipban ]; then rmdir /var/lib/ipban; fi
        echo "$removed"
    else
        echo "$kept"
    fi
}

main "$@"
