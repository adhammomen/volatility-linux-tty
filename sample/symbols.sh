#!/usr/bin/env bash
# Build a Volatility 3 symbol table for the kernel that runs in the lab machine.
#   symbols.sh <port> <btf2json binary> <output.json.xz> <key> <sudo password>
# The types come from the kernel's own BTF data and the addresses from System.map,
# so no 1.7 GB debug package is needed. btf2json runs inside the throwaway guest.
set -euo pipefail
port=$1 tool=$2 out=$3 key=$4 password=$5
opts=(-q -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -i "$key")
guest() { ssh "${opts[@]}" -p "$port" mira@127.0.0.1 "$@"; }
scp "${opts[@]}" -P "$port" "$tool" mira@127.0.0.1:/tmp/btf2json </dev/null
echo "$password" | guest 'sudo -S -p "" sh -c "cat /boot/System.map-\$(uname -r)" > /tmp/map'
guest -n 'chmod +x /tmp/btf2json; cat /sys/kernel/btf/vmlinux > /tmp/btf
  /tmp/btf2json --btf /tmp/btf --map /tmp/map --banner "$(cat /proc/version)" 2>/dev/null | xz -T2 -c
  rm /tmp/btf2json /tmp/btf /tmp/map' > "$out"
ls -l "$out"
