"""Main window, tray icon and start-up."""

import base64
import getpass
import os
import signal
import sys
import time

from PyQt6.QtCore import QSize, Qt, QTimer, QUrl
from PyQt6.QtGui import QImage, QKeySequence, QShortcut, QTextDocument
from PyQt6.QtNetwork import QLocalServer, QLocalSocket
from PyQt6.QtWidgets import (QApplication, QFileDialog, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QMainWindow, QMenu, QMessageBox,
                             QPlainTextDocumentLayout, QPushButton, QSizePolicy, QStackedWidget, QSystemTrayIcon, QToolButton, QVBoxLayout, QWidget)

from . import APP_ID, APP_NAME, __version__, home, theme
from .core import Core
from .editor import TYPES, Editor
from .home import HomePage
from .jsoneditor import JSONEditor
from .pages import (AboutPage, HostCheckerPage, HostToIPPage, HTTPPingPage, LogPage, LogView, MyIPPage, SettingsPage, TetheringDialog, append_log)
from .share import EXT, ExportDialog, ScreenGrab, ShareDialog, image_b64
from .store import Store

NAV = [("home", "home", "Home"), ("log", "log", "Log"), ("my_ip", "map", "What's My IP"), ("host_to_ip", "dns", "Host to IP"), ("host_checker", "check", "Host Checker"),
       ("http_ping", "terminal", "HTTP Ping"), ("donate", "heart", "Donate"), ("tethering", "wifi", "Tethering Manager"), ("settings", "settings", "Settings"),
       ("about", "info", "About")]
STATES = {"stopped": "Disconnected", "connecting": "Connecting", "connected": "Connected", "reconnecting": "Reconnecting", "stopping": "Disconnecting"}
IMAGES = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp")


def sentence(s):
    return s[:1].upper() + s[1:]


class Window(QMainWindow):
    def __init__(self, app, store):
        super().__init__()
        self.app, self.store = app, store
        self.labels, self.pings, self.state = {}, {}, {"state": "stopped"}
        self.pending = []
        self.first = True
        self.quitting = False
        self.setWindowTitle(APP_NAME)
        self.resize(620, 660)
        self.setMinimumSize(460, 480)
        self.setAcceptDrops(True)
        self.core = Core(self)
        self.core.notified.connect(self.on_event)
        self.core.ready.connect(self.on_ready)
        self.core.crashed.connect(self.on_crash)

        self.log = QTextDocument(self)
        self.log.setDocumentLayout(QPlainTextDocumentLayout(self.log))
        small, big = LogView(store), LogView(store)
        for v in (small, big):
            v.setDocument(self.log)
        self.log_views = [small, big]
        small.setMinimumHeight(110)
        self.attached = small
        small.setVisible(store.gui["attach_log"])

        self.home = HomePage(small)
        self.settings = SettingsPage(self.core, store)
        self.about = AboutPage(self.core)
        self.pages = {"home": self.home, "log": LogPage(store, big), "my_ip": MyIPPage(self.core), "host_to_ip": HostToIPPage(self.core, store),
                      "host_checker": HostCheckerPage(self.core), "http_ping": HTTPPingPage(self.core), "donate": AboutPage(self.core, donate=True),
                      "settings": self.settings, "about": self.about}
        self.pages["log"].attach.toggled.connect(lambda on: (small.setVisible(on), self.home._place()))
        self.stack = QStackedWidget()
        for p in self.pages.values():
            self.stack.addWidget(p)

        self.nav = QWidget()
        self.nav.setObjectName("nav")
        self.nav.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        nl = QVBoxLayout(self.nav)
        nl.setContentsMargins(0, 8, 0, 8)
        nl.setSpacing(1)
        self.nav_buttons = {}
        for key, icon, title in NAV:
            b = self.nav_buttons[key] = QToolButton()
            b.setText("  " + title)
            b.setProperty("icon_name", icon)
            b.setToolTip(title)
            b.setAccessibleName(title)
            b.setIconSize(QSize(22, 22))
            b.setFocusPolicy(Qt.FocusPolicy.TabFocus)
            b.setCheckable(key != "tethering")
            b.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
            b.clicked.connect(lambda _=False, k=key: self.go(k))
            nl.addWidget(b)
        nl.addStretch()
        self.expand = QToolButton()
        self.expand.setText("  Collapse")
        self.expand.setProperty("icon_name", "menu")
        self.expand.setToolTip("Show or hide the names")
        self.expand.setAccessibleName("Show or hide the names")
        self.expand.setIconSize(QSize(22, 22))
        self.expand.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.expand.clicked.connect(self.toggle_nav)
        nl.addWidget(self.expand)

        bar = QWidget()
        bar.setObjectName("bar")
        bar.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        bar.setFixedHeight(56)
        bl = QHBoxLayout(bar)
        bl.setContentsMargins(18, 0, 10, 0)
        col = QVBoxLayout()
        col.setSpacing(0)
        self.title = QLabel()
        self.title.setObjectName("title")
        self.status = QLabel("")
        self.status.setObjectName("sub")
        col.addStretch()
        col.addWidget(self.title)
        col.addWidget(self.status)
        col.addStretch()
        bl.addLayout(col, 1)
        self.tools = []
        for icon, tip, menu in (("add", "Add profile", self.add_menu()), ("qr", "Scan QR code", self.qr_menu()), ("more", "More", self.more_menu())):
            b = QToolButton()
            b.setProperty("icon_name", icon)
            b.setToolTip(tip)
            b.setAccessibleName(tip)
            b.setIconSize(QSize(24, 24))
            b.setMenu(menu)
            b.setPopupMode(QToolButton.ToolButtonPopupMode.InstantPopup)
            bl.addWidget(b)
            self.tools.append(b)

        self.banner = QWidget()
        self.banner.setObjectName("banner")
        self.banner.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        ban = QHBoxLayout(self.banner)
        ban.setContentsMargins(12, 8, 8, 8)
        self.banner_text = QLabel()
        self.banner_text.setWordWrap(True)
        self.banner_text.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        close = QPushButton("Dismiss")
        close.clicked.connect(self.banner.hide)
        ban.addWidget(self.banner_text, 1)
        ban.addWidget(close)
        self.banner.hide()
        holder = QVBoxLayout()
        holder.setContentsMargins(14, 8, 14, 0)
        holder.addWidget(self.banner)

        right = QVBoxLayout()
        right.setSpacing(0)
        right.addWidget(bar)
        right.addLayout(holder)
        right.addWidget(self.stack, 1)
        w = QWidget()
        lay = QHBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addWidget(self.nav)
        lay.addLayout(right, 1)
        self.setCentralWidget(w)

        self.home.list.action.connect(self.on_action)
        self.home.list.chosen.connect(self.on_chosen)
        self.home.list.reordered.connect(self.on_reorder)
        self.home.start.connect(self.toggle)
        self.home.quick_ping.connect(self.quick_ping)
        self.settings.changed.connect(self.on_setting)
        QShortcut(QKeySequence.StandardKey.Paste, self.home, self.paste, context=Qt.ShortcutContext.WidgetWithChildrenShortcut)
        QShortcut(QKeySequence("Ctrl+Q"), self, self.quit)
        QShortcut(QKeySequence("F5"), self.home, self.ping_all, context=Qt.ShortcutContext.WidgetWithChildrenShortcut)

        self.tray = QSystemTrayIcon(self)
        m = QMenu()
        self.tray_state = m.addAction("Disconnected")
        self.tray_state.setEnabled(False)
        self.tray_toggle = m.addAction("Connect", self.toggle)
        m.addAction("Show window", self.present)
        m.addSeparator()
        m.addAction("Quit", self.quit)
        self.tray_menu = m
        self.tray.setContextMenu(m)
        self.tray.activated.connect(lambda r: self.present() if r == QSystemTrayIcon.ActivationReason.Trigger else None)
        self.tray.messageClicked.connect(self.present)

        self.poll = QTimer(self)
        self.poll.setInterval(1000)
        self.poll.timeout.connect(lambda: self.core.call("status", {}, self.on_traffic))
        self.last = (0, 0, 0.0)
        hints = QApplication.styleHints()
        if hasattr(hints, "colorSchemeChanged"):
            hints.colorSchemeChanged.connect(lambda _: self.restyle())
        self.restyle()
        self.set_nav()
        self.go("home")
        self.refresh()
        if store.problem:
            self.warn(store.problem)
        self.core.start()

    # -- appearance

    def restyle(self):
        theme.apply(self.app, self.store.gui["theme"])
        for b in [*self.nav_buttons.values(), self.expand, *self.tools, *self.findChildren(QToolButton, "flat")]:
            name = b.property("icon_name")
            if name:
                active = b.isCheckable() and b.isChecked()
                b.setIcon(theme.icon(name, theme.colors["accent" if active else "sub"], 24))
        self.home.set_state(self.state)
        self.home.list.viewport().update()
        self.update_tray()

    def set_nav(self):
        on = self.store.gui["nav_expanded"]
        for b in [*self.nav_buttons.values(), self.expand]:
            b.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonTextBesideIcon if on else Qt.ToolButtonStyle.ToolButtonIconOnly)
        self.nav.setFixedWidth(200 if on else 52)

    def toggle_nav(self):
        self.store.gui["nav_expanded"] = not self.store.gui["nav_expanded"]
        self.store.save_settings()
        self.set_nav()

    def go(self, key):
        if key == "tethering":
            return TetheringDialog(self, self.core, self.store, lambda on: self.store.core_set("share_proxy", on)).exec()
        page = self.pages[key]
        for k, b in self.nav_buttons.items():
            b.setChecked(k == key)
            b.setIcon(theme.icon(b.property("icon_name"), theme.colors["accent" if k == key else "sub"], 24))
        self.title.setText("Profiles" if key == "home" else dict((k, t) for k, _, t in NAV)[key])
        for b in self.tools:
            b.setVisible(key == "home")
        self.stack.setCurrentWidget(page)
        if hasattr(page, "shown"):
            page.shown()
        elif key == "home":
            self.home.list.setFocus()

    def warn(self, text):
        self.banner_text.setText(sentence(text))
        self.banner.show()

    def error(self, msg, _code=""):
        self.add_log("Error: " + msg)
        self.warn(msg)

    def add_log(self, text):
        append_log(self.log, self.store, self.log_views, text)

    # -- menus

    def add_menu(self):
        m = QMenu(self)
        new = m.addMenu("New profile")
        for t, name in TYPES:
            new.addAction(name, lambda t=t: self.edit({"type": t}))
        m.addAction("Paste from clipboard", self.paste)
        m.addAction("Import file…", self.import_file)
        return m

    def qr_menu(self):
        m = QMenu(self)
        m.addAction("From the screen", self.scan_screen)
        m.addAction("From an image file…", self.scan_file)
        m.addAction("From the clipboard", self.scan_clipboard)
        return m

    def more_menu(self):
        m = QMenu(self)
        m.addAction("Ping all", self.ping_all)
        m.addAction("Sort by ping", self.sort_ping)
        m.addAction("UDP check", self.udp_check)
        m.addSeparator()
        m.addAction("Export all…", self.export_all)
        m.addAction("Delete all…", self.delete_all)
        return m

    def profile_menu(self, p):
        m = QMenu(self)
        m.addAction("Connect", lambda: self.connect(p))
        m.addAction("Ping", lambda: self.ping([p]))
        m.addSeparator()
        a = m.addAction("Edit…", lambda: self.edit(p))
        d = m.addAction("Duplicate", lambda: (self.store.add([{**p, "name": p.get("name", "") + " (copy)"}]), self.refresh()))
        s = m.addAction("Share…", lambda: self.share(p))
        for x in (a, d, s):
            x.setEnabled(not p.get("locked"))
        m.addAction("Delete…", lambda: self.delete(p))
        from PyQt6.QtGui import QCursor
        m.exec(QCursor.pos())

    # -- profiles

    def full_settings(self):
        return {**self.core.info.get("defaults", {}), **self.store.core}

    def refresh(self):
        self.home.fill(self.store.profiles, self.store.selected, self.labels, self.pings)
        for p in self.store.profiles:
            if p["id"] not in self.labels and self.core.info:
                self.core.call("validate", {"profile": p}, lambda r, i=p["id"]: self.set_label(i, r["label"]), lambda m, _, i=p["id"]: self.set_label(i, "needs attention: " + m))

    def set_label(self, pid, text):
        self.labels[pid] = text
        self.home.update_item(pid, home.LABEL, text)

    def on_chosen(self, pid):
        self.store.selected = pid
        self.store.save_profiles()

    def on_reorder(self):
        order = {i: n for n, i in enumerate(self.home.order())}
        self.store.profiles.sort(key=lambda p: order.get(p["id"], 0))
        self.store.save_profiles()

    def on_action(self, act, pid):
        p = self.store.find(pid)
        if p:
            {"share": self.share, "edit": self.edit, "delete": self.delete, "connect": self.connect, "menu": self.profile_menu}[act](p)

    def edit(self, p):
        if p.get("locked"):
            lines = ["This config is locked by the person who made it."]
            if p.get("note"):
                lines.append("Note: " + p["note"])
            if p.get("expires"):
                lines.append("Valid until " + p["expires"])
            return QMessageBox.information(self, p.get("name", ""), "\n\n".join(lines))
        if p["type"] == "xray_json":
            d = JSONEditor(self, self.core, self.full_settings, p)
            d.saved.connect(self.save_profile)
            return d.show()
        d = Editor(self, self.core, self.store, p)
        d.saved.connect(self.save_profile)
        d.open()

    def save_profile(self, p):
        p = {k: v for k, v in p.items() if k != "label"}
        old = self.store.find(p.get("id", ""))
        if old:
            self.store.profiles[self.store.profiles.index(old)] = p
            self.labels.pop(p["id"], None)
            self.pings.pop(p["id"], None)
            self.store.save_profiles()
            if self.state.get("profile_id") == p["id"] and self.state["state"] != "stopped":
                self.warn("Saved. The changes apply at the next connection.")
        else:
            p.pop("id", None)
            self.store.selected = self.store.add([p])[0]
            self.store.save_profiles()
        self.refresh()

    def share(self, p):
        if p.get("locked"):
            return QMessageBox.information(self, p.get("name", ""), "This config is locked and cannot be shared.")
        ShareDialog(self, self.core, p).exec()

    def delete(self, p):
        if QMessageBox.question(self, "Delete profile", "Delete “%s”?" % (p.get("name") or "Unnamed")) == QMessageBox.StandardButton.Yes:
            self.remove([p])

    def remove(self, ps):
        self.store.profiles = [q for q in self.store.profiles if q not in ps]
        if not self.store.find(self.store.selected):
            self.store.selected = self.store.profiles[0]["id"] if self.store.profiles else ""
        self.store.save_profiles()
        self.refresh()

    def delete_all(self):
        n = len(self.store.profiles)
        if n and QMessageBox.warning(self, "Delete all", "Delete all %d profiles? This cannot be undone." % n,
                                     QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.Cancel) == QMessageBox.StandardButton.Yes:
            self.remove(list(self.store.profiles))

    def export_all(self):
        ps = [p for p in self.store.profiles if not p.get("locked")]
        if not ps:
            return self.warn("There is nothing to export.")
        if len(ps) < len(self.store.profiles):
            self.warn("Locked configs are left out of the export.")
        ExportDialog(self, self.core, ps).exec()

    # -- importing

    def do_import(self, params, password=""):
        def ok(ps):
            ids = self.store.add(ps)
            self.store.selected = ids[0]
            self.store.save_profiles()
            self.refresh()
            self.go("home")
            notes = [p["note"] for p in ps if p.get("note")]
            self.add_log("Imported %d profile%s" % (len(ps), "" if len(ps) == 1 else "s"))
            if notes:
                QMessageBox.information(self, "Imported", notes[0])

        def fail(msg, code):
            if code != "password":
                return self.error(msg)
            pw, go = QInputDialog.getText(self, "Password", "Wrong password. Try again:" if password else "This file needs a password:", QLineEdit.EchoMode.Password)
            if go and pw:
                self.do_import(params, pw)
        if not self.core.info:
            self.pending.append(params)
            return
        self.core.call("import", {**params, "password": password}, ok, fail)

    def paste(self):
        cb = QApplication.clipboard()
        text = cb.text().strip()
        if text:
            self.do_import({"text": text})
        elif not cb.image().isNull():
            self.scan([cb.image()])
        else:
            self.warn("The clipboard is empty.")

    def import_file(self):
        paths, _ = QFileDialog.getOpenFileNames(self, "Import", "", "Configs (*%s *.nm *.json *.conf *.ovpn *.txt);;All files (*)" % EXT)
        for p in paths:
            self.open_path(p)

    def open_path(self, path):
        if "://" in path and not path.startswith("file:"):
            return self.do_import({"text": path})
        if path.startswith("file:"):
            path = QUrl(path).toLocalFile()
        if path.lower().endswith(IMAGES):
            return self.scan([QImage(path)])
        try:
            if os.path.getsize(path) > 16 << 20:
                raise OSError("the file is too large for a config")
            with open(path, "rb") as f:
                data = f.read()
        except OSError as e:
            return self.error("%s: %s" % (os.path.basename(path), e.strerror or e))
        self.do_import({"data": base64.b64encode(data).decode(), "filename": os.path.basename(path)})

    def dragEnterEvent(self, e):
        m = e.mimeData()
        if e.source() is None and (m.hasUrls() or m.hasText() or m.hasImage()):
            e.acceptProposedAction()

    def dropEvent(self, e):
        m = e.mimeData()
        if m.hasUrls() and any(u.isLocalFile() for u in m.urls()):
            for u in m.urls():
                self.open_path(u.toLocalFile())
        elif m.hasText():
            self.do_import({"text": m.text()})
        elif m.hasImage():
            self.scan([QImage(m.imageData())])
        e.acceptProposedAction()

    def scan(self, images):
        images = [i for i in images if not i.isNull()]
        if not images:
            return self.warn("The image could not be read.")

        def fail(msg, _):
            if len(images) > 1:
                self.scan(images[1:])
            else:
                self.warn(msg)
        self.core.call("qr_decode", {"image": image_b64(images[0])}, lambda t: self.do_import({"text": t}), fail)

    def scan_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "QR image", "", "Images (%s)" % " ".join("*" + x for x in IMAGES))
        if path:
            self.scan([QImage(path)])

    def scan_clipboard(self):
        img = QApplication.clipboard().image()
        self.scan([img]) if not img.isNull() else self.warn("There is no image in the clipboard.")

    def scan_screen(self):
        self.hide()  # so that the window does not cover the code

        def back(f):
            def g(x):
                self.present()
                f(x)
            return g
        QTimer.singleShot(400, ScreenGrab(self, back(self.scan), back(self.warn)).start)

    # -- connection

    def toggle(self):
        if self.state["state"] != "stopped":
            return self.core.call("disconnect")
        p = self.store.find(self.store.selected)
        if not p:
            return self.warn("Add a profile first.")
        self.connect(p)

    def connect(self, p):
        self.banner.hide()
        self.store.selected = p["id"]
        self.store.save_profiles()
        self.refresh()
        self.core.call("connect", {"profile": p, "settings": self.full_settings()}, None, self.error)

    def on_event(self, name, d):
        if name == "log":
            self.add_log(d)
        elif name == "state":
            self.on_state(d)
        elif name == "ping":
            self.set_ping(d["profile_id"], ("%d ms" % d["ms"], home.ping_color(d["ms"])) if "ms" in d else ("no reply", "bad"), d.get("ms"))
            if "error" in d:
                p = self.store.find(d["profile_id"])
                self.add_log("Ping %s: %s" % (p.get("name", "") if p else "", d["error"]))
        elif name == "host_key":
            p = self.store.find(d["profile_id"])
            if p:
                p.setdefault("ssh", {})["host_key"] = d["fingerprint"]
                self.store.save_profiles()

    def on_state(self, st):
        old, self.state = self.state, st
        s = st["state"]
        self.home.set_state(st)
        self.status.setText(STATES[s] if s != "stopped" else "")
        if s == "connected":
            self.last = (0, 0, 0.0)
            self.poll.start()
        else:
            self.poll.stop()
        self.update_tray()
        if s == old["state"]:
            return
        err = st.get("error")
        if s == "stopped" and err:
            self.warn(err)
        if s in ("connected", "reconnecting") or s == "stopped" and (err or old["state"] == "stopping"):
            if self.store.gui["notifications"] and self.tray.isVisible():
                self.tray.showMessage(STATES[s], sentence(err) if err else st.get("name", ""), theme.logo(s), 5000)

    def on_traffic(self, st):
        if st["state"] != "connected":
            return
        now, (up, down, t) = time.monotonic(), self.last
        self.last = (st["up"], st["down"], now)
        dt = now - t
        rate = "" if not t else "  ↓ %s/s  ↑ %s/s" % (home.size(max(0, st["down"] - down) / dt), home.size(max(0, st["up"] - up) / dt))
        self.status.setText("Connected%s  (%s)" % (rate, home.size(st["up"] + st["down"])))

    def on_ready(self, info):
        self.store.core_defaults = info["defaults"]
        self.about.set_info(info)
        self.on_state({"state": "stopped"})
        self.refresh()
        if info.get("vpn_problem") and self.store.core_get("mode") == "vpn":
            self.warn(info["vpn_problem"])
        pending, self.pending = self.pending, []
        for p in pending:
            self.do_import(p)
        if self.first:
            self.first = False
            if self.store.gui["ping_on_start"]:
                self.ping_all()
            if self.store.gui["connect_on_start"] and self.store.find(self.store.selected):
                self.toggle()

    def on_crash(self, msg):
        self.core.info = {}
        self.on_state({"state": "stopped"})
        self.error(msg)

    # -- pings and checks

    def set_ping(self, pid, shown, ms=None):
        self.pings[pid] = shown
        p = self.store.find(pid)
        if p is not None and shown:
            self.pings[pid] = (*shown, ms)
        self.home.update_item(pid, home.PING, shown)

    def ping(self, ps):
        for p in ps:
            self.set_ping(p["id"], ("…", "sub"))

        def done(_=None, __=None):
            for p in ps:  # replaced by a newer run
                if (self.pings.get(p["id"]) or ("",))[0] == "…":
                    self.set_ping(p["id"], None)
        self.core.call("ping", {"profiles": ps, "settings": self.full_settings()}, done, lambda m, c: (done(), self.error(m)))

    def ping_all(self):
        if self.store.profiles:
            self.ping(list(self.store.profiles))

    def sort_ping(self):
        def key(p):
            v = self.pings.get(p["id"])
            return v[2] if v and len(v) > 2 and v[2] else 1 << 30
        if not any(key(p) < 1 << 30 for p in self.store.profiles):
            return self.warn("Ping the profiles first.")
        self.store.profiles.sort(key=key)
        self.store.save_profiles()
        self.refresh()

    def quick_ping(self):
        b = self.home.ping
        b.setEnabled(False)

        def show(t):
            b.setEnabled(True)
            b.setText(t)
            self.home._place()
        self.core.call("quick_ping", {}, lambda ms: show("%d ms" % ms), lambda m, _: (show("No reply"), self.add_log("Ping: " + m)))

    def udp_check(self):
        self.add_log("Checking UDP")
        via = "through the tunnel" if self.state["state"] == "connected" else "without a tunnel"
        self.core.call("udp_check", {}, lambda r: QMessageBox.information(self, "UDP check", "UDP works %s.\n\nPublic address: %s\nDelay: %d ms" % (via, r["address"], r["ms"])),
                       lambda m, _: QMessageBox.warning(self, "UDP check", "UDP does not work %s.\n\n%s" % (via, sentence(m))))

    # -- window and tray

    def on_setting(self, key):
        if key == "theme":
            self.restyle()
        elif key == "tray":
            self.update_tray()

    def update_tray(self):
        if not hasattr(self, "tray"):
            return
        s = self.state["state"]
        ic = theme.logo(s)
        self.setWindowIcon(theme.logo())
        self.tray.setIcon(ic)
        text = STATES[s] + (": " + self.state["name"] if self.state.get("name") and s != "stopped" else "")
        self.tray.setToolTip("%s\n%s" % (APP_NAME, text))
        self.tray_state.setText(text)
        self.tray_toggle.setText("Connect" if s == "stopped" else "Disconnect")
        self.tray.setVisible(self.store.gui["tray"] and QSystemTrayIcon.isSystemTrayAvailable())

    def present(self):
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def closeEvent(self, e):
        if not self.quitting and self.tray.isVisible():
            e.ignore()
            self.hide()
            return
        e.accept()
        self.quit()

    def quit(self):
        if self.quitting:
            return
        self.quitting = True
        self.hide()
        self.tray.hide()
        self.core.stop()
        self.app.quit()


def socket_name():
    return "%s-%s" % (APP_ID, getpass.getuser())


def hand_over(args):
    """Passes the arguments to an instance that already runs."""
    s = QLocalSocket()
    s.connectToServer(socket_name())
    if not s.waitForConnected(300):
        return False
    s.write("\n".join(["show", *args]).encode())
    s.waitForBytesWritten(1000)
    s.disconnectFromServer()
    return True


def main():
    args = sys.argv[1:]
    if "--version" in args:
        return print(__version__)
    minimized = "--minimized" in args
    files = [a if "://" in a else os.path.abspath(a) for a in args if not a.startswith("--")]
    app = QApplication(sys.argv[:1])
    app.setApplicationName(APP_ID)
    app.setApplicationDisplayName(APP_NAME)
    app.setDesktopFileName(APP_ID)
    app.setStyle("Fusion")
    app.setQuitOnLastWindowClosed(False)
    if hand_over(files):
        return
    server = QLocalServer()
    server.setSocketOptions(QLocalServer.SocketOption.UserAccessOption)
    QLocalServer.removeServer(socket_name())
    server.listen(socket_name())

    w = Window(app, Store())

    def incoming():
        c = server.nextPendingConnection()

        def read():
            cmd, *paths = bytes(c.readAll()).decode("utf-8", "replace").split("\n")
            if cmd == "show":
                w.present()
                for p in paths:
                    w.open_path(p)
            c.deleteLater()
        c.disconnected.connect(read)
    server.newConnection.connect(incoming)
    for f in files:
        w.open_path(f)
    if not ((minimized or w.store.gui["start_minimized"]) and w.tray.isVisible()):
        w.show()

    # Let Python see signals, so that logging out restores the network.
    for s in (signal.SIGINT, signal.SIGTERM):
        signal.signal(s, lambda *_: w.quit())
    beat = QTimer()
    beat.timeout.connect(lambda: None)
    beat.start(500)
    sys.exit(app.exec())
