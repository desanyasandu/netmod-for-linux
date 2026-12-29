#!/bin/sh
# Installs NetMod for Linux on distributions without .deb packages.
set -e
[ "$(id -u)" = 0 ] || { echo "Run this with sudo." >&2; exit 1; }
cd "$(dirname "$0")"
missing=
for t in python3 ip nft setcap; do command -v "$t" >/dev/null 2>&1 || missing="$missing $t"; done
python3 -c 'import PyQt6.QtSvg, PyQt6.QtNetwork, PyQt6.QtDBus' 2>/dev/null || missing="$missing PyQt6"
if [ -n "$missing" ]; then
    echo "Missing:$missing" >&2
    echo "Fedora:  dnf install python3-pyqt6 iproute nftables libcap" >&2
    echo "Arch:    pacman -S python-pyqt6 qt6-svg iproute2 nftables libcap" >&2
    echo "Optional: NetworkManager and iw for the hotspot, openvpn for OpenVPN profiles" >&2
    exit 1
fi
# -o: the files must belong to root, or their owner could replace the core.
(cd root && tar cf - --owner=0 --group=0 .) | (cd / && tar xf - -o --no-overwrite-dir)
ln -sf ../lib/netmod/netmod-core /usr/bin/netmod-core
setcap cap_net_admin,cap_net_raw,cap_net_bind_service+ep /usr/lib/netmod/netmod-core
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database -q || true
command -v update-mime-database >/dev/null 2>&1 && update-mime-database /usr/share/mime >/dev/null 2>&1 || true
command -v gtk-update-icon-cache >/dev/null 2>&1 && gtk-update-icon-cache -q /usr/share/icons/hicolor || true
echo "Installed. Start it from the menu or with: netmod"
