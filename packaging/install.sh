#!/bin/sh
# Installs dwaalspoor-vpn from this directory on Linux with systemd, FreeBSD or
# OpenBSD, and starts it now and at every boot. Run it again from a newer directory to
# update.
#
#   sudo ./install.sh
#   sudo ./install.sh remove     your keys and settings stay
set -eu
cd "$(dirname "$0")"
bin=/usr/local/bin/dwaalspoor-vpn
menu=/usr/local/share/applications/dwaalspoor-vpn.desktop
icon=/usr/local/share/icons/hicolor/scalable/apps/dwaalspoor-vpn.svg
if [ "$(id -u)" != 0 ]; then
  echo "This needs root: sudo $0 $*" >&2
  exit 1
fi

if [ "${1:-}" = remove ]; then
  "$bin" uninstall # also stops it
  "$bin" cleanup
  rm -f "$bin" "$menu" "$icon"
  exit
fi

# A new file next to it, and then the switch: that also works while it is running.
mkdir -p /usr/local/bin "$(dirname "$menu")" "$(dirname "$icon")"
install -m 755 dwaalspoor-vpn "$bin.new"
mv -f "$bin.new" "$bin"
install -m 644 desktop/dwaalspoor-vpn.desktop "$menu"
install -m 644 desktop/dwaalspoor-vpn.svg "$icon"
"$bin" install > /dev/null

case $(uname) in
Linux)
  grep -q '^dwaalspoor:' /etc/group || groupadd --system dwaalspoor
  systemctl enable --quiet dwaalspoor-vpn
  systemctl restart dwaalspoor-vpn
  ;;
FreeBSD)
  grep -q '^dwaalspoor:' /etc/group || pw groupadd dwaalspoor
  sysrc dwaalspoor_vpn_enable=YES > /dev/null
  service dwaalspoor_vpn restart
  ;;
OpenBSD)
  grep -q '^dwaalspoor:' /etc/group || groupadd dwaalspoor
  [ -e /dev/tun7 ] || (cd /dev && sh MAKEDEV tun7)
  rcctl enable dwaalspoor_vpn
  rcctl restart dwaalspoor_vpn
  ;;
esac

cat << END
dwaalspoor-vpn is running, and starts by itself from now on.

  sudo dwaalspoor-vpn setup && sudo dwaalspoor-vpn restart    choose your network and name
  sudo dwaalspoor-vpn status
  sudo dwaalspoor-vpn gui                                     or from the menu of your desktop

Who is in the group "dwaalspoor" can do that without sudo.
END
