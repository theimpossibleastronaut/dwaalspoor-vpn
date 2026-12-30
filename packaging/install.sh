#!/bin/sh
# Installs dwaalspoor-vpn from this directory on Linux with systemd, macOS, FreeBSD or
# OpenBSD, and starts it now and at every boot. Run it again from a newer directory to
# update.
#
#   sudo ./install.sh
#   sudo ./install.sh remove     your keys and settings stay
set -eu
umask 022
cd "$(dirname "$0")"
bin=/usr/local/bin/dwaalspoor-vpn
menu=/usr/local/share/applications/dwaalspoor-vpn.desktop
icon=/usr/local/share/icons/hicolor/scalable/apps/dwaalspoor-vpn.svg
os=$(uname)
if [ "$os" = Darwin ]; then
  bin=/Library/dwaalspoor-vpn/dwaalspoor-vpn # /usr/local/bin can belong to the user of Homebrew
  data=/var/db/dwaalspoor-vpn
  firewall=/usr/libexec/ApplicationFirewall/socketfilterfw
fi
if [ "$(id -u)" != 0 ]; then
  echo "This needs root: sudo $0 $*" >&2
  exit 1
fi

if [ "${1:-}" = remove ]; then
  "$bin" uninstall # also stops it
  "$bin" cleanup
  if [ "$os" = Darwin ]; then
    "$firewall" --remove "$bin" > /dev/null || true
    rm -rf /Applications/Dwaalspoor.app /Library/dwaalspoor-vpn /etc/paths.d/dwaalspoor-vpn
    exit
  fi
  rm -f "$bin" "$menu" "$icon"
  exit
fi

# A new file next to it, and then the switch: that also works while it is running.
mkdir -p "$(dirname "$bin")"
install -m 755 dwaalspoor-vpn "$bin.new"
mv -f "$bin.new" "$bin"
if [ "$os" = Darwin ]; then
  # The program once more: with a link or a script here, macOS asks for Rosetta.
  # It is made in our own directory: in /Applications every administrator can put links,
  # and root would write to wherever they point.
  app=/Library/dwaalspoor-vpn/Dwaalspoor.app
  rm -rf "$app"
  mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
  install -m 755 dwaalspoor-vpn "$app/Contents/MacOS/Dwaalspoor"
  install -m 644 macos/Info.plist "$app/Contents/Info.plist"
  install -m 644 macos/dwaalspoor.icns "$app/Contents/Resources/dwaalspoor.icns"
  rm -rf /Applications/Dwaalspoor.app
  mv -h "$app" /Applications/Dwaalspoor.app
  install -m 755 install.sh "$(dirname "$bin")/install.sh" # to remove it later
  dirname "$bin" > /etc/paths.d/dwaalspoor-vpn
  first=
  [ -e "$data/config.toml" ] || first=yes
else
  mkdir -p "$(dirname "$menu")" "$(dirname "$icon")"
  install -m 644 desktop/dwaalspoor-vpn.desktop "$menu"
  install -m 644 desktop/dwaalspoor-vpn.svg "$icon"
fi
"$bin" install > /dev/null

case $os in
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
Darwin)
  dseditgroup -o read dwaalspoor > /dev/null 2>&1 || dseditgroup -o create -q dwaalspoor
  if [ -n "$first" ]; then
    "$bin" config set node.language auto > /dev/null # a browser knows the language of its user, a service does not
    # This group can do everything with the node. So only somebody who is an administrator
    # already, and not again with an update: the owner may have taken them out.
    who=${SUDO_USER:-$(stat -f %Su /dev/console)}
    if [ "$who" != root ] && dseditgroup -o checkmember -m "$who" admin > /dev/null; then
      dseditgroup -o edit -a "$who" -t user dwaalspoor
    fi
  fi
  "$firewall" --add "$bin" > /dev/null && "$firewall" --unblockapp "$bin" > /dev/null || true
  launchctl bootout system/dwaalspoor-vpn 2> /dev/null || true
  launchctl enable system/dwaalspoor-vpn
  n=0
  until launchctl bootstrap system /Library/LaunchDaemons/dwaalspoor-vpn.plist 2> /dev/null; do # the old one can still be stopping
    n=$((n + 1))
    [ $n -lt 40 ] || { echo "The service does not start, look at $data/service.log" >&2; exit 1; }
    sleep 1
  done
  echo 'dwaalspoor-vpn is running, and starts by itself from now on. Open Dwaalspoor in Applications.'
  exit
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
