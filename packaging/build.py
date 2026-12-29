#!/usr/bin/env python3
"""Builds the .deb and .tar.gz packages. Works on Linux, macOS and Windows; needs Go.

    python3 packaging/build.py [--arch amd64,arm64] [--geo DIR]

DIR holds geoip.dat (github.com/v2fly/geoip) and geosite.dat or dlc.dat
(github.com/v2fly/domain-list-community). Without it they are left out; only
Xray JSON configs that name geoip: or geosite: lists need them.
"""

import argparse
import gzip
import hashlib
import io
import json
import os
import re
import subprocess
import tarfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
VERSION = re.search(r'__version__ = "(.+)"', open(os.path.join(ROOT, "gui", "netmod_gui", "__init__.py"), encoding="utf-8").read()).group(1)
MTIME = int(os.environ.get("SOURCE_DATE_EPOCH", time.time()))


def read(*p):
    with open(os.path.join(*p), "rb") as f:
        return f.read()


def text(*p):
    return read(*p).replace(b"\r\n", b"\n")


def go(*args, **env):
    return subprocess.run(["go", *args], cwd=os.path.join(ROOT, "core"), env={**os.environ, **env}, check=True, stdout=subprocess.PIPE).stdout


def licenses(arch):
    """The licence texts of everything linked into the core."""
    fmt = "{{with .Module}}{{if .Dir}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}"
    out = go("list", "-deps", "-f", fmt, "./cmd/netmod-core", GOOS="linux", GOARCH=arch, CGO_ENABLED="0").decode()
    b, missing = io.StringIO(), []
    b.write("NetMod for Linux is licensed under the GNU GPL, version 3 (see LICENSE).\nIts core includes the following software.\n")
    for line in sorted(set(out.split("\n")) - {""}):
        path, version, d = line.split("\t")
        if path == "netmod/core":
            continue
        files = sorted(f for f in os.listdir(d) if re.match(r"(licen[cs]e|copying|notice|unlicense)", f, re.I) and os.path.isfile(os.path.join(d, f)))
        if not files:
            missing.append(path)
        b.write("\n\n%s\n%s %s\n%s\n" % ("=" * 78, path, version, "=" * 78))
        for f in files:
            b.write(text(d, f).decode("utf-8", "replace").strip() + "\n")
    b.write("\n\ngeoip.dat: github.com/v2fly/geoip, CC BY-SA 4.0. Includes GeoLite2 Data created by MaxMind, available from https://www.maxmind.com\n"
            "geosite.dat: github.com/v2fly/domain-list-community, MIT, Copyright (c) 2018-2019 V2Ray\n")
    if missing:
        print("no licence file found for:", ", ".join(missing))
    return b.getvalue().encode()


def tree(arch, geo):
    """The installed files: path -> (content, mode)."""
    out = os.path.join(ROOT, "dist", "netmod-core-" + arch)
    go("build", "-trimpath", "-ldflags", "-s -w", "-o", out, "./cmd/netmod-core", GOOS="linux", GOARCH=arch, CGO_ENABLED="0")
    f = {
        "usr/lib/netmod/netmod-core": (read(out), 0o755),
        "usr/bin/netmod": (text(HERE, "netmod.sh"), 0o755),
        "usr/share/applications/netmod-linux.desktop": (text(HERE, "netmod-linux.desktop"), 0o644),
        "usr/share/mime/packages/netmod-linux.xml": (text(HERE, "netmod-linux.xml"), 0o644),
        "usr/share/icons/hicolor/scalable/apps/netmod-linux.svg": (text(HERE, "netmod-linux.svg"), 0o644),
        "usr/share/doc/netmod-linux/README.md": (text(ROOT, "README.md"), 0o644),
        "usr/share/doc/netmod-linux/copyright": (text(ROOT, "LICENSE"), 0o644),
        "usr/share/doc/netmod-linux/third-party.txt.gz": (gzip.compress(licenses(arch), mtime=MTIME), 0o644),
    }
    os.remove(out)
    gui = os.path.join(ROOT, "gui", "netmod_gui")
    for d, dirs, names in os.walk(gui):
        dirs[:] = [x for x in dirs if x != "__pycache__"]
        for n in names:
            rel = os.path.relpath(os.path.join(d, n), gui).replace(os.sep, "/")
            f["usr/lib/netmod/netmod_gui/" + rel] = (text(d, n), 0o644)
    if geo:
        f["usr/share/netmod/geoip.dat"] = (read(geo, "geoip.dat"), 0o644)
        site = "geosite.dat" if os.path.exists(os.path.join(geo, "geosite.dat")) else "dlc.dat"
        f["usr/share/netmod/geosite.dat"] = (read(geo, site), 0o644)
    return f


def tar(files, links=(), prefix="./"):
    b = io.BytesIO()
    with tarfile.open(fileobj=b, mode="w", format=tarfile.GNU_FORMAT) as t:
        def info(name, mode, kind=tarfile.REGTYPE, size=0):
            i = tarfile.TarInfo(prefix + name)
            i.mode, i.type, i.size, i.mtime, i.uname, i.gname = mode, kind, size, MTIME, "root", "root"
            return i
        dirs = set()
        for name in [*files, *dict(links)]:
            parts = name.split("/")[:-1]
            dirs |= {"/".join(parts[:n]) for n in range(1, len(parts) + 1)}
        for d in sorted(dirs):
            t.addfile(info(d, 0o755, tarfile.DIRTYPE))
        for name, (data, mode) in sorted(files.items()):
            t.addfile(info(name, mode, size=len(data)), io.BytesIO(data))
        for name, target in links:
            i = info(name, 0o777, tarfile.SYMTYPE)
            i.linkname = target
            t.addfile(i)
    return gzip.compress(b.getvalue(), 9, mtime=MTIME)


def deb(path, files, links, arch):
    control = text(HERE, "control").decode().format(version=VERSION, arch=arch, size=sum(len(d) for d, _ in files.values()) // 1024)
    meta = {"control": (control.encode(), 0o644), "md5sums": ("".join("%s  %s\n" % (hashlib.md5(d).hexdigest(), n) for n, (d, _) in sorted(files.items())).encode(), 0o644)}
    for s in ("postinst", "prerm"):
        meta[s] = (text(HERE, s), 0o755)
    with open(path, "wb") as f:
        f.write(b"!<arch>\n")
        for name, data in (("debian-binary", b"2.0\n"), ("control.tar.gz", tar(meta)), ("data.tar.gz", tar(files, links))):
            f.write(("%-16s%-12d%-6d%-6d%-8s%-10d`\n" % (name, MTIME, 0, 0, "100644", len(data))).encode() + data + b"\n" * (len(data) % 2))


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--arch", default="amd64")
    a.add_argument("--geo")
    a = a.parse_args()
    os.makedirs(os.path.join(ROOT, "dist"), exist_ok=True)
    links = [("usr/bin/netmod-core", "../lib/netmod/netmod-core")]
    for arch in a.arch.split(","):
        files = tree(arch, a.geo)
        out = os.path.join(ROOT, "dist", "netmod-linux_%s_%s.deb" % (VERSION, arch))
        deb(out, files, links, arch)
        print(out, os.path.getsize(out) >> 20, "MB")
        top = "netmod-linux-%s-%s" % (VERSION, arch)
        extra = {n: (text(HERE, n), 0o755) for n in ("install.sh", "uninstall.sh")}
        out = os.path.join(ROOT, "dist", top + ".tar.gz")
        with open(out, "wb") as f:
            f.write(tar({**{"root/" + k: v for k, v in files.items()}, **extra}, prefix=top + "/"))
        print(out, os.path.getsize(out) >> 20, "MB")


main()
