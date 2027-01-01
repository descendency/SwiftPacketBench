#!/bin/sh
# Connects virtual network interfaces in pairs, sends generated traffic over them, and checks what SwiftFlow reports.
# Needs root. Usage: sudo Tools/LiveCheck.sh path/to/flow-check [flows]
set -eu
check=$1
count=${2:-4000}
here=$(cd "$(dirname "$0")/.." && pwd)
logs=$(mktemp -d)
pairs="0 1 2 3"
case $(uname) in
Linux) system=Linux prefix=bench kinds="pcap afpacket" ;;
Darwin) system=Darwin prefix=feth710 kinds="pcap" ;;
*) echo "No support for $(uname)" >&2; exit 2 ;;
esac

# Each pair has an even and an odd number.
send() { echo "$prefix$(($1 * 2))"; }
receive() { echo "$prefix$(($1 * 2 + 1))"; }

made=""
clean() {
  for name in $made; do
    if [ $system = Linux ]; then ip link delete "$name"; else ifconfig "$name" destroy; fi
  done
  rm -r "$logs"
}
trap clean EXIT
trap 'exit 130' INT TERM

for pair in $pairs; do
  a=$(send "$pair") b=$(receive "$pair")
  if [ $system = Linux ]; then
    # Deleting one end deletes both.
    ip link add "$a" type veth peer name "$b"
    made="$made $a"
    for name in "$a" "$b"; do
      # The computer must not add packets of its own.
      sysctl -qw "net.ipv6.conf.$name.disable_ipv6=1" 2>/dev/null || true
      ip link set "$name" up
    done
  else
    ifconfig "$a" create
    made="$made $a"
    ifconfig "$b" create
    made="$made $b"
    ifconfig "$a" peer "$b"
    ifconfig "$a" up
    ifconfig "$b" up
  fi
done
sleep 1

failed=0
for kind in $kinds; do
  # In real time, every record must be right. These runs mostly wait, so they share the computer.
  pair=0 jobs=""
  for profile in office coverage; do
    for workers in 0 2; do
      "$check" --live "$(send $pair),$(receive $pair)" --capture "$kind" \
        --profile "$here/Examples/flows-$profile.json" --count "$count" --secrets --workers $workers \
        >"$logs/$pair" 2>&1 &
      jobs="$jobs $!:$pair:$profile:$workers"
      pair=$((pair + 1))
    done
  done
  for job in $jobs; do
    IFS=: read -r process pair profile workers <<END
$job
END
    status=0
    wait "$process" || status=$?
    echo "== $kind, $profile, real time, $workers workers: exit $status"
    cat "$logs/$pair"
    [ $status = 0 ] || failed=1
  done
  # Faster and faster, to see when packets get lost. Each of these has the computer to itself.
  for speed in 10 30 0; do
    echo "== $kind, speed $speed"
    "$check" --live "$(send 0),$(receive 0)" --capture "$kind" --profile "$here/Examples/flows-office.json" \
      --count "$count" --speed $speed --workers 0,2 || failed=1
  done
done
exit $failed
