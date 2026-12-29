"""Starts the app with the desktop session (XDG autostart)."""

import os

PATH = os.path.join(os.environ.get("XDG_CONFIG_HOME") or os.path.expanduser("~/.config"), "autostart", "netmod-linux.desktop")


def enabled():
    return os.path.exists(PATH)


def set_enabled(on):
    if on:
        os.makedirs(os.path.dirname(PATH), exist_ok=True)
        with open(PATH, "w", encoding="utf-8") as f:
            f.write("[Desktop Entry]\nType=Application\nName=NetMod for Linux\nExec=netmod --minimized\nIcon=netmod-linux\nX-GNOME-Autostart-enabled=true\n")
    elif enabled():
        os.remove(PATH)
