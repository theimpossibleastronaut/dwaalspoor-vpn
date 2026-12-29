#!/usr/bin/env bash
# Start a dwaalspoor network: several isolated bootstrap nodes on one Linux
# server, each with its own IPv6 address, and the reseed file for newcomers.
#
#   sudo ./bootstrap.sh add 4                       4 nodes, new random addresses in the /64 of this server
#   sudo ./bootstrap.sh add 2a01:db8::5 203.0.113.5  nodes on addresses you choose, IPv4 is fine too
#   sudo ./bootstrap.sh list                        state and seed lines
#   sudo ./bootstrap.sh publish /srv/dwaalspoor     write the website with the reseed file
#   sudo ./bootstrap.sh cli 1 status                run a command for node 1
#   sudo ./bootstrap.sh remove 3                    stop node 3 and delete its identity, or: remove all
#
# Settings, as variables in front of the command:
#   PORT=4567  INTERFACE=eth0  NET=2a01:db8:1:2::/64  NETWORK_ID=...  MBIT=100
#   DOWNLOAD=https://...   link on the website
#   SET='key=value key=value'   other settings for the new nodes, see config.toml
set -euo pipefail
BIN=/usr/bin/dwaalspoor-vpn ETC=/etc/dwaalspoor-seeds VAR=/var/lib/dwaalspoor-seeds
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PORT=${PORT:-4567} MBIT=${MBIT:-100}

die() { echo "bootstrap: $*" >&2; exit 1; }
nodes() { local f; for f in "$ETC"/*.env; do [ -e "$f" ] && basename "$f" .env; done | sort -n; }
get() { sed -n "s/^$2=//p" "$ETC/$1.env"; } # node, variable
as() { local n=$1; shift; runuser -u "dwaalseed$n" -- "$BIN" --dir "$VAR/$n" "$@"; }

# line waits for a node and prints what newcomers need: address:port#hash
line() {
  local a h
  a=$(get "$1" ADDRESS)
  for _ in $(seq 240); do
    h=$(as "$1" status --json 2>/dev/null | sed -n 's/^ *"router": "\(.*\)",$/\1/p' || true)
    [ -n "$h" ] && break
    sleep 1
  done
  [ -n "$h" ] || die "node $1 does not start, look at: journalctl -u dwaalspoor-seed@$1"
  case $a in *:*) a="[$a]" ;; esac
  echo "$a:$(get "$1" PORT)#$h"
}

# introduce tells every node about the others. The first contact goes both ways.
introduce() {
  local n m all
  declare -A l
  for n in $(nodes); do l[$n]=$(line "$n"); done
  for n in $(nodes); do
    all=
    for m in $(nodes); do [ "$m" = "$n" ] || all+="${all:+,}${l[$m]}"; done
    [ "$(as "$n" config get network.seeds | tr -d '[]" ')" = "$all" ] && continue
    as "$n" config set network.seeds "$all" >/dev/null
    systemctl restart "dwaalspoor-seed@$n"
  done
}

add() {
  [ -x "$BIN" ] || die "install the dwaalspoor-vpn package first"
  local iface=${INTERFACE:-$(ip -6 route show default | sed -n 's/.* dev \([^ ]*\).*/\1/p' | head -1)}
  local list=() a n bits own kv
  if [[ $1 =~ ^[0-9]+$ ]]; then
    [ -n "$iface" ] || die "this server has no IPv6 route, set INTERFACE and NET"
    local net=${NET:-$(ip -6 -o address show dev "$iface" scope global | awk '$4 ~ /\// && !/deprecated|temporary/ {print $4; exit}' | sed 's|/.*||')}
    [ -n "$net" ] || die "no public IPv6 address on $iface, set NET"
    case $net in */*) ;; *) net=$net/64 ;; esac
    for _ in $(seq "$1"); do list+=("$("$BIN" reseed address "$net")"); done
  else
    list=("$@")
  fi
  install -d -m 0755 "$ETC"
  install -m 0644 "$HERE/dwaalspoor-seed@.service" /etc/systemd/system/
  systemctl daemon-reload
  for a in "${list[@]}"; do
    grep -qsx "ADDRESS=$a" "$ETC"/*.env && { echo "$a has a node already"; continue; }
    n=1; while [ -e "$ETC/$n.env" ]; do n=$((n + 1)); done
    own=yes bits=128
    case $a in *:*) ;; *) bits=32 ;; esac
    # It exists: never add or remove it. No "grep -q": that can stop before ip is
    # done, and then pipefail says that the address is new.
    [[ $(ip -o address show) == *" $a/"* ]] && own=no
    id "dwaalseed$n" >/dev/null 2>&1 || useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin "dwaalseed$n"
    printf 'ADDRESS=%s\nBITS=%s\nPORT=%s\nINTERFACE=%s\nADD=%s\nNODAD=%s\n' "$a" "$bits" "$PORT" "$iface" "$own" "$([ "$bits" = 128 ] && echo nodad)" >"$ETC/$n.env"
    install -d -m 0755 "$VAR"
    install -d -m 0700 -o "dwaalseed$n" -g "dwaalseed$n" "$VAR/$n"
    as "$n" init --no-tun --bind "$a" --port "$PORT" --bandwidth "$MBIT" >/dev/null
    as "$n" config set control.listen "127.0.0.1:$((7700 + n))" >/dev/null
    as "$n" config set listen.upnp false >/dev/null
    [ -z "${NETWORK_ID:-}" ] || as "$n" config set network.id "$NETWORK_ID" >/dev/null
    for kv in ${SET:-}; do as "$n" config set "${kv%%=*}" "${kv#*=}" >/dev/null; done
    systemctl enable --now --quiet "dwaalspoor-seed@$n"
    echo "node $n on $a"
  done
  echo "Waiting until every node has its identity…"
  introduce
  list
  echo
  echo "Open the firewall for incoming UDP on port $PORT, here and at your provider. With ufw:"
  for n in $(nodes); do echo "  ufw allow proto udp to $(get "$n" ADDRESS) port $(get "$n" PORT)"; done
}

list() {
  local n
  for n in $(nodes); do printf '%-3s %-9s %s\n' "$n" "$(systemctl is-active "dwaalspoor-seed@$n" || true)" "$(line "$n")"; done
}

publish() {
  local www=$1 n lines=() id link page
  [ -n "$(nodes)" ] || die "add nodes first"
  for n in $(nodes); do lines+=("$(line "$n")"); done
  n=$(nodes | head -1)
  install -d -m 0755 "$www/.well-known"
  # Made by the program itself, so it is checked before anyone sees it.
  as "$n" reseed make "${lines[@]}" >"$www/.well-known/dwaalspoor.json.tmp"
  chmod 0644 "$www/.well-known/dwaalspoor.json.tmp"
  mv "$www/.well-known/dwaalspoor.json.tmp" "$www/.well-known/dwaalspoor.json"
  id=$(as "$n" config get network.id | tr -d '"')
  [[ $id =~ ^[A-Za-z0-9._-]+$ ]] || id='(see the file)'
  link='Download dwaalspoor-vpn'
  if [[ ${DOWNLOAD:-} =~ ^https://[A-Za-z0-9./_~%?=+-]+$ ]]; then link="<a href=\"$DOWNLOAD\">$link</a>"; fi
  page=$(<"$HERE/site/index.html")
  page=${page//@NETWORK@/"$id"}
  page=${page//@DOWNLOAD@/"$link"}
  page=${page//@SEEDS@/"$(printf '%s\n' "${lines[@]}")"}
  printf '%s\n' "$page" >"$www/index.html"
  chmod 0644 "$www/index.html"
  echo "Written to $www. Let your web server serve it over HTTPS, then check it from another computer:"
  echo "  dwaalspoor-vpn reseed check <host name>"
}

remove() {
  local n
  for n in $([ "$1" = all ] && nodes || echo "$1"); do
    [ -e "$ETC/$n.env" ] || die "there is no node $n"
    systemctl disable --now --quiet "dwaalspoor-seed@$n"
    rm -rf "${VAR:?}/$n" "$ETC/$n.env"
    userdel "dwaalseed$n" 2>/dev/null || true
    echo "node $n removed"
  done
  if [ -n "$(nodes)" ]; then introduce; echo "Run publish again: the list has changed."; fi
}

[ $# -ge 1 ] || { sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 1; }
[ "$(id -u)" = 0 ] || die "run this as root"
c=$1; shift
case $c in
add) [ $# -ge 1 ] || die "how many nodes, or which addresses?"; add "$@" ;;
list) list ;;
publish) publish "${1:?which directory?}" ;;
cli) as "$@" ;;
remove) remove "${1:?which node?}" ;;
*) die "unknown command $c" ;;
esac
