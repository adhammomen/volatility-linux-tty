#!/usr/bin/env bash
# Throwaway virtual machine for the test images.
#   vm.sh start <name> <base-image> [port]   boot a fresh copy of a cloud image
#   vm.sh dump  <name> <file>                write guest memory as an ELF core
#   vm.sh stop  <name>                       power off and delete the disk copy
# The guest has no route to the outside: "restrict=on" blocks everything except
# the forwarded SSH port, which listens on 127.0.0.1 only.
set -euo pipefail
WORK=${WORK:-$PWD/work}
MEM=${MEM:-1024}
cmd=$1 name=$2 dir=$WORK/$2
monitor() { python3 - "$dir/monitor" "$@" <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_UNIX); s.connect(sys.argv[1]); s.settimeout(300)
def until():
    data = b""
    while not data.rstrip().endswith(b"(qemu)"):
        data += s.recv(65536)
    return data
until()
for line in sys.argv[2:]:
    s.sendall(line.encode() + b"\n"); until(); time.sleep(0.03)
PY
}
case $cmd in
start)
  base=$(realpath "$3") port=${4:-22501}
  load=$(cut -d. -f1 /proc/loadavg); free=$(awk '/MemAvailable/{print int($2/1048576)}' /proc/meminfo)
  if (( load >= ${MAX_LOAD:-30} || free < ${MIN_FREE_GB:-4} )); then echo "host busy: load $load, $free GB free" >&2; exit 1; fi
  mkdir -p "$dir"
  [[ -f $WORK/key ]] || ssh-keygen -q -t ed25519 -N '' -C lab -f "$WORK/key"
  sed "s|@KEY@|$(cat "$WORK/key.pub")|" "$(dirname "$0")/user-data" > "$dir/user-data"
  printf 'instance-id: %s\nlocal-hostname: ledger01\n' "$name" > "$dir/meta-data"
  cloud-localds "$dir/seed.img" "$dir/user-data" "$dir/meta-data"
  qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$dir/disk.qcow2" 12G
  # la57=off: Volatility 3 does not translate five-level page tables.
  qemu-system-x86_64 -name "lab-$name" -enable-kvm -cpu host,la57=off -smp 2 -m "$MEM" \
    -drive file="$dir/disk.qcow2",if=virtio,cache=unsafe -drive file="$dir/seed.img",if=virtio,format=raw \
    -nic user,model=virtio,restrict=on,hostfwd=tcp:127.0.0.1:"$port"-:22 \
    -bios "${FIRMWARE:-/usr/share/ovmf/OVMF.fd}" -display none -vga std -serial file:"$dir/serial.log" \
    -monitor unix:"$dir/monitor",server=on,wait=off -pidfile "$dir/pid" -daemonize
  echo "$port" > "$dir/port"
  ;;
key)  shift 2; monitor "$@" ;;
dump)
  out=$(realpath -m "$3")
  monitor stop "dump-guest-memory $out" cont
  ls -l "$out" ;;
stop)
  kill "$(cat "$dir/pid")" || true; sleep 2; rm -r "${dir:?}" ;;
*) echo "unknown command $cmd" >&2; exit 2 ;;
esac
