#!/bin/sh
# Removes what install.sh installed. Profiles in ~/.config/netmod are kept.
set -e
[ "$(id -u)" = 0 ] || { echo "Run this with sudo." >&2; exit 1; }
pkill -TERM -f '^/usr/lib/netmod/netmod-core' 2>/dev/null && sleep 1 || true
[ -x /usr/lib/netmod/netmod-core ] && /usr/lib/netmod/netmod-core cleanup || true
rm -rf /usr/lib/netmod /usr/share/netmod /usr/share/doc/netmod-linux
rm -f /usr/bin/netmod /usr/bin/netmod-core /usr/share/applications/netmod-linux.desktop /usr/share/mime/packages/netmod-linux.xml \
    /usr/share/icons/hicolor/scalable/apps/netmod-linux.svg
echo "Removed."
