"""Profiles and settings on disk. They hold passwords, so only the user may read them."""

import json
import os
import tempfile
import time
import uuid

GUI_DEFAULTS = {
    "theme": "system",
    "attach_log": False,
    "auto_clear_log": True,
    "auto_scroll": True,
    "tray": True,
    "notifications": True,
    "start_minimized": False,
    "connect_on_start": False,
    "ping_on_start": False,
    "nav_expanded": False,
    "hotspot": {"ssid": "NetMod", "password": "", "share_proxy": False},
    "last_payload": {},
}


def config_dir():
    base = os.environ.get("XDG_CONFIG_HOME") or os.path.join(os.path.expanduser("~"), ".config")
    return os.environ.get("NETMOD_CONFIG_DIR") or os.path.join(base, "netmod")


def write_private(path, text):
    """Replaces path in one step, so a crash never leaves half a file."""
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=d)  # created with mode 0600
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise


class Store:
    def __init__(self):
        self.dir = config_dir()
        self.problem = ""
        d = self._load("profiles.json", {"profiles": [], "selected": ""})
        self.profiles = [p for p in d.get("profiles", []) if isinstance(p, dict)]
        for p in self.profiles:
            p.setdefault("id", uuid.uuid4().hex)
        self.selected = d.get("selected", "")
        s = self._load("settings.json", {})
        self.core = s.get("core", {})  # only what differs from the core's defaults
        self.gui = {**GUI_DEFAULTS, **s.get("gui", {})}
        self.core_defaults = {}

    def _load(self, name, default):
        path = os.path.join(self.dir, name)
        try:
            with open(path, encoding="utf-8") as f:
                d = json.load(f)
            if isinstance(d, dict):
                return d
            raise ValueError("not an object")
        except FileNotFoundError:
            return default
        except (OSError, ValueError) as e:
            # Keep the damaged file instead of overwriting it at the next save.
            keep = "%s.broken-%d" % (path, time.time())
            try:
                os.replace(path, keep)
                self.problem = "%s could not be read (%s). It was kept as %s." % (name, e, keep)
            except OSError:
                self.problem = "%s could not be read: %s" % (name, e)
            return default

    def save_profiles(self):
        write_private(os.path.join(self.dir, "profiles.json"),
                      json.dumps({"profiles": self.profiles, "selected": self.selected}, indent=1, ensure_ascii=False))

    def save_settings(self):
        write_private(os.path.join(self.dir, "settings.json"),
                      json.dumps({"core": self.core, "gui": self.gui}, indent=1, ensure_ascii=False))

    def core_get(self, key):
        return self.core.get(key, self.core_defaults.get(key))

    def core_set(self, key, value):
        if value == self.core_defaults.get(key):
            self.core.pop(key, None)
        else:
            self.core[key] = value
        self.save_settings()

    def find(self, pid):
        return next((p for p in self.profiles if p["id"] == pid), None)

    def add(self, profiles):
        """Adds imported profiles on top and returns their ids."""
        new = []
        for p in profiles:
            p = {k: v for k, v in p.items() if k != "label"}
            p["id"] = uuid.uuid4().hex
            new.append(p)
        self.profiles[:0] = new
        if new and not self.find(self.selected):
            self.selected = new[0]["id"]
        self.save_profiles()
        return [p["id"] for p in new]
