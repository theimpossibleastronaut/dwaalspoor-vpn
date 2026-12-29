#!/usr/bin/env bash
# A complete test network on this computer: one seed, some relays, a server and
# a client. Everything runs without root and stays on 127.0.0.1.
#
#   scripts/lab.sh start [relays]    default 6
#   scripts/lab.sh cli client status run a command for one of the nodes
#   scripts/lab.sh stop
set -euo pipefail
LAB=${LAB:-/tmp/dwaalspoor-lab}
BIN=${BIN:-$(dirname "$0")/../dist/dwaalspoor-vpn}
export DWAALSPOOR_LANG=${DWAALSPOOR_LANG:-}

node() { # name, control port, socks port, extra settings...
  local d=$LAB/$1 c=$2 s=$3; shift 3
  mkdir -p "$d"
  [ -f "$d/config.toml" ] || "$BIN" --dir "$d" init --no-tun >/dev/null
  for kv in "network.id=lab" "network.identity_pow_bits=4" "dev.allow_private_networks=true" "listen.upnp=false" "listen.bind=127.0.0.1" \
    "control.listen=127.0.0.1:$c" "socks.listen=127.0.0.1:$s" "tunnels.inbound_hops=2" "tunnels.outbound_hops=2" "participate.bandwidth_mbit=500" "node.log_level=debug" "$@"; do
    "$BIN" --dir "$d" config set "${kv%%=*}" "${kv#*=}" >/dev/null
  done
}
up() { # name, command
  "$BIN" --dir "$LAB/$1" "$2" >>"$LAB/$1.log" 2>&1 &
  echo $! >"$LAB/$1.pid"
}

case ${1:-} in
start)
  relays=${2:-6}
  node seed 17600 17500
  up seed seed
  for _ in $(seq 60); do grep -q '#' "$LAB/seed.log" 2>/dev/null && break; sleep .25; done
  hash=$(grep -o '#.*' "$LAB/seed.log" | tail -1)
  port=$(grep -o '<ip>:[0-9]*' "$LAB/seed.log" | tail -1 | cut -d: -f2)
  seed="network.seeds=127.0.0.1:$port$hash"
  for i in $(seq "$relays"); do node "relay$i" $((17600 + i)) $((17500 + i)) "$seed"; up "relay$i" run; done
  node server 17650 17550 "$seed" "node.hostname=marty"
  node client 17651 17551 "$seed" "participate.enabled=false"
  up server run
  up client run
  echo "Lab is starting in $LAB"
  echo "  $0 cli client status"
  echo "  $0 cli server service add web 80 127.0.0.1:8080"
  echo "  curl --socks5-hostname 127.0.0.1:17551 http://marty.dwaalspoor/"
  ;;
cli) d=$2; shift 2; exec "$BIN" --dir "$LAB/$d" "$@" ;;
stop) for p in "$LAB"/*.pid; do kill "$(cat "$p")" 2>/dev/null || true; rm -f "$p"; done ;;
*) sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//' ;;
esac
