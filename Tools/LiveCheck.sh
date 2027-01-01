#!/bin/sh
# Connects two virtual network interfaces, sends generated traffic over them, and checks what SwiftFlow reports.
# Needs root. Usage: sudo Tools/LiveCheck.sh path/to/flow-check [flows]
set -eu
check=$1
count=${2:-4000}
here=$(cd "$(dirname "$0")/.." && pwd)
case $(uname) in
Linux)
  send=bench0 receive=bench1 kinds="pcap afpacket"
  ip link add $send type veth peer name $receive
  trap 'ip link delete $send' EXIT
  for name in $send $receive; do
    # The computer must not add packets of its own.
    sysctl -qw net.ipv6.conf.$name.disable_ipv6=1 2>/dev/null || true
    ip link set $name up
  done
  ;;
Darwin)
  send=feth7100 receive=feth7101 kinds="pcap"
  ifconfig $send create
  trap 'ifconfig $send destroy; ifconfig $receive destroy' EXIT
  ifconfig $receive create
  ifconfig $send peer $receive
  ifconfig $send up
  ifconfig $receive up
  ;;
*) echo "No support for $(uname)" >&2; exit 2 ;;
esac
sleep 1
for kind in $kinds; do
  # In real time, every record must be right.
  for profile in office coverage; do
    echo "== $kind, $profile, real time"
    "$check" --live $send,$receive --capture $kind --profile "$here/Examples/flows-$profile.json" \
      --count "$count" --secrets --workers 0,2
  done
  # Faster and faster, to see when packets get lost.
  for speed in 10 30 0; do
    echo "== $kind, speed $speed"
    "$check" --live $send,$receive --capture $kind --profile "$here/Examples/flows-office.json" \
      --count "$count" --speed $speed --workers 0,2
  done
done
