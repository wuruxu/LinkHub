#!/bin/bash
# One DNS snapshot per hostname. nft commits each update as a single batch.
set -euo pipefail
export LC_ALL=C

remove=false
if [[ ${1:-} == --remove ]]; then
    remove=true
    shift
fi
if (( $# != 1 )); then
    echo "用法: sudo $0 [--remove] my.wuruxu.cn" >&2
    exit 2
fi
domain=${1%.}
domain=${domain,,}
label='[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?'
if (( ${#domain} > 253 )) || ! [[ $domain =~ ^$label(\.$label)*$ ]]; then
    echo "请输入具体域名，例如 my.wuruxu.cn" >&2
    exit 2
fi
if (( EUID != 0 )); then
    echo "请用 sudo 运行此脚本" >&2
    exit 1
fi

digest=$(printf '%s' "$domain" | sha256sum)
table="inet nmctl_splitdomain_${digest:0:24}"
# 'add' also succeeds for an existing object. This makes removal idempotent.
reset_table="add table $table
delete table $table"
if "$remove"; then
    /usr/sbin/nft -f - <<< "$reset_table"
    echo "已移除 $domain 的直连规则"
    exit
fi

if ! records=$(getent ahosts "$1"); then
    echo "$domain 解析失败，保留原有规则" >&2
    exit 1
fi
mapfile -t addresses < <(awk '$2 == "STREAM" && !seen[$1]++ {print $1}' <<< "$records")
if (( ${#addresses[@]} == 0 )); then
    echo "$domain 没有可用地址，保留原有规则" >&2
    exit 1
fi

# Permit rerouted packets only on the host's physical interfaces.
uplinks=()
for link in /sys/class/net/*; do
    name=${link##*/}
    if [[ -e $link/device && $name =~ ^[[:alnum:]_.:-]+$ ]]; then
        uplinks+=("\"$name\"")
    fi
done
if (( ${#uplinks[@]} == 0 )); then
    echo "找不到物理网卡，保留原有规则" >&2
    exit 1
fi
devices=$(IFS=,; echo "${uplinks[*]}")

{
    echo "$reset_table"
    echo "create table $table"
    echo "add chain $table output { type route hook output priority -151; policy accept; }"
    echo "add chain $table guard { type filter hook postrouting priority 96; policy accept; }"
    echo "add chain $table source_nat { type nat hook postrouting priority 97; policy accept; }"
    for addr in "${addresses[@]}"; do
        family=ip
        [[ $addr != *:* ]] || family=ip6
        match="$family daddr $addr ct direction original"
        echo "add rule $table output oifname != \"lo\" $match ct mark set 0xf41 meta mark set 0x6d6f6c65 counter"
        local_match="meta iif 0 oifname != \"lo\" $match"
        echo "add rule $table guard $local_match oifname != { $devices } counter drop"
        echo "add rule $table source_nat $local_match oifname { $devices } ct mark 0xf41 counter masquerade"
    done
} | /usr/sbin/nft -f -
printf '%s 已设为本机直连，当前地址：%s\n' "$domain" "${addresses[*]}"
