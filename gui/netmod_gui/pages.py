"""The other pages: log, tools, settings and about."""

import base64
import time

from PyQt6.QtCore import QPointF, QRectF, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFontDatabase, QPainter, QPainterPath, QPen, QPixmap, QTextCursor
from PyQt6.QtWidgets import (QApplication, QCheckBox, QComboBox, QDialog, QFileDialog, QFormLayout, QGridLayout, QHBoxLayout, QLabel, QLineEdit,
                             QListWidget, QMessageBox, QPlainTextEdit, QPushButton, QRadioButton, QScrollArea, QSpinBox, QToolButton, QVBoxLayout, QWidget)

from . import __version__, APP_NAME, ORIGINAL_URL, theme
from .editor import opts

LOG_LIMIT = 25 * 1024


def sub(text):
    w = QLabel(text)
    w.setObjectName("sub")
    w.setWordWrap(True)
    return w


def heading(text):
    w = QLabel(text)
    w.setObjectName("h2")
    return w


def primary(text, act):
    b = QPushButton(text)
    b.setObjectName("primary")
    b.clicked.connect(act)
    return b


def tool(icon, tip, act):
    b = QToolButton()
    b.setObjectName("flat")
    b.setIcon(theme.icon(icon, theme.colors["sub"], 20))
    b.setProperty("icon_name", icon)
    b.setToolTip(tip)
    b.setAccessibleName(tip)
    b.clicked.connect(act)
    return b


def flag(code):
    """The country's flag, as the two letters fonts turn into one."""
    return "".join(chr(0x1F1E6 + ord(c) - 65) for c in code.upper()) if len(code) == 2 and code.isalpha() else ""


class LogView(QPlainTextEdit):
    def __init__(self, store):
        super().__init__()
        self.store = store
        self.setReadOnly(True)
        self.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        self.setAccessibleName("Log")


class LogPage(QWidget):
    def __init__(self, store, doc_view):
        super().__init__()
        self.view = doc_view
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 16)
        row = QHBoxLayout()
        self.scroll = QCheckBox("Auto scroll")
        self.scroll.setChecked(store.gui["auto_scroll"])
        self.clear = QCheckBox("Clear at 25 KB")
        self.clear.setChecked(store.gui["auto_clear_log"])
        self.attach = QCheckBox("Show below profiles")
        self.attach.setChecked(store.gui["attach_log"])
        for key, w in (("auto_scroll", self.scroll), ("auto_clear_log", self.clear), ("attach_log", self.attach)):
            w.toggled.connect(lambda on, k=key: (store.gui.__setitem__(k, on), store.save_settings()))
            row.addWidget(w)
        row.addStretch()
        row.addWidget(tool("copy", "Copy", lambda: QApplication.clipboard().setText(self.view.toPlainText())))
        row.addWidget(tool("delete", "Clear", lambda: self.view.document().clear()))
        lay.addLayout(row)
        lay.addWidget(doc_view, 1)


def append_log(doc, store, views, text):
    if store.gui["auto_clear_log"] and doc.characterCount() > LOG_LIMIT:
        doc.clear()
    c = QTextCursor(doc)
    c.movePosition(QTextCursor.MoveOperation.End)
    c.insertText(("\n" if doc.characterCount() > 1 else "") + time.strftime("%H:%M:%S  ") + text)
    if store.gui["auto_scroll"]:
        for v in views:
            v.verticalScrollBar().setValue(v.verticalScrollBar().maximum())


class MapView(QWidget):
    """The map image with the circle around the address."""

    def __init__(self):
        super().__init__()
        self.setMinimumHeight(210)
        self.pix, self.text = None, "Locating…"

    def paintEvent(self, _):
        c = theme.colors
        p = QPainter(self)
        p.setRenderHints(QPainter.RenderHint.Antialiasing | QPainter.RenderHint.SmoothPixmapTransform)
        path = QPainterPath()
        path.addRoundedRect(QRectF(self.rect()), 8, 8)
        p.setClipPath(path)
        p.fillRect(self.rect(), QColor(c["hover"]))
        if not self.pix:
            p.setPen(QColor(c["sub"]))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, self.text)
            return
        s = max(self.width() / self.pix.width(), self.height() / self.pix.height())
        w, h = self.pix.width() * s, self.pix.height() * s
        p.drawPixmap(QRectF((self.width() - w) / 2, (self.height() - h) / 2, w, h), self.pix, QRectF(self.pix.rect()))
        mid = QPointF(self.width() / 2, self.height() / 2)
        p.setPen(QPen(QColor("#D64A25"), 2))
        p.setBrush(QColor(214, 74, 37, 60))
        p.drawEllipse(mid, 38, 38)
        p.setBrush(QColor("#D64A25"))
        p.drawEllipse(mid, 4, 4)
        credit = "© OpenStreetMap contributors"
        fm = p.fontMetrics()
        r = QRectF(self.width() - fm.horizontalAdvance(credit) - 14, self.height() - fm.height() - 6, fm.horizontalAdvance(credit) + 14, fm.height() + 6)
        p.fillRect(r, QColor(255, 255, 255, 220))
        p.setPen(QColor("#333"))
        p.drawText(r, Qt.AlignmentFlag.AlignCenter, credit)


class MyIPPage(QWidget):
    ROWS = [("ipv6", "IPv6"), ("asn", "ASN"), ("continent", "Continent"), ("country", "Country"), ("region", "Region"), ("city", "City"), ("postal", "Postal code"),
            ("lon", "Longitude"), ("lat", "Latitude")]

    def __init__(self, core):
        super().__init__()
        self.core, self.loaded = core, False
        inner = QWidget()
        lay = QVBoxLayout(inner)
        lay.setContentsMargins(16, 14, 16, 16)
        lay.setSpacing(12)
        self.map = MapView()
        lay.addWidget(self.map)
        head = QHBoxLayout()
        self.org = QLabel("—")
        self.org.setObjectName("title")
        self.org.setWordWrap(True)
        self.ip = QLabel("")
        self.ip.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        col = QVBoxLayout()
        col.addWidget(self.org)
        col.addWidget(self.ip)
        head.addLayout(col, 1)
        head.addWidget(tool("copy", "Copy address", lambda: QApplication.clipboard().setText(self.address)))
        head.addWidget(tool("refresh", "Refresh", self.load))
        lay.addLayout(head)
        self.address = ""
        panel = QWidget()
        panel.setObjectName("panel")
        form = QGridLayout(panel)
        form.setContentsMargins(16, 12, 16, 12)
        form.setVerticalSpacing(8)
        form.setColumnStretch(1, 1)
        self.fields = {}
        for i, (k, t) in enumerate(self.ROWS):
            v = self.fields[k] = QLabel("—")
            v.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            v.setWordWrap(True)
            form.addWidget(sub(t), i, 0)
            form.addWidget(v, i, 1)
        lay.addWidget(panel)
        lay.addWidget(sub("Asks ipwho.is, ip-api.com, ipify.org and OpenStreetMap, through the tunnel while connected."))
        lay.addStretch()
        sc = QScrollArea()
        sc.setWidgetResizable(True)
        sc.setWidget(inner)
        out = QVBoxLayout(self)
        out.setContentsMargins(0, 0, 0, 0)
        out.addWidget(sc)

    def shown(self):
        if not self.loaded:
            self.load()

    def load(self):
        self.loaded = True
        self.map.pix, self.map.text = None, "Locating…"
        self.map.update()
        self.core.call("my_ip", {}, self.show_info, self.failed)

    def failed(self, msg, _):
        self.loaded = False
        self.map.text = msg
        self.map.update()

    def show_info(self, d):
        self.address = d["ip"]
        self.org.setText((flag(d["country_code"]) + "  " + (d["org"] or "Unknown network")).strip())
        self.ip.setText(d["ip"])
        for k, w in self.fields.items():
            w.setText(str(d.get(k) or "—"))
        self.map.text = "Loading the map…"
        self.map.update()

        def got(b64):
            pm = QPixmap()
            pm.loadFromData(base64.b64decode(b64))
            self.map.pix = None if pm.isNull() else pm
            self.map.update()
        self.core.call("map", {"lat": d["lat"], "lon": d["lon"], "zoom": 9, "w": 900, "h": 420}, got,
                       lambda m, _: (setattr(self.map, "text", "The map is not available"), self.map.update()))


class HostToIPPage(QWidget):
    def __init__(self, core, store):
        super().__init__()
        self.core, self.store = core, store
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 16)
        lay.setSpacing(10)
        row = QHBoxLayout()
        self.host = QLineEdit()
        self.host.setPlaceholderText("Host name or IP address")
        self.host.returnPressed.connect(self.run)
        self.button = primary("Look up", self.run)
        row.addWidget(self.host, 1)
        row.addWidget(self.button)
        lay.addLayout(row)
        self.out = QListWidget()
        self.out.setSelectionMode(QListWidget.SelectionMode.ExtendedSelection)
        self.out.itemDoubleClicked.connect(lambda it: QApplication.clipboard().setText(it.text()))
        self.note = sub("Double-click an address to copy it.")
        lay.addWidget(self.out, 1)
        lay.addWidget(self.note)

    def shown(self):
        self.host.setFocus()

    def run(self):
        if not self.host.text().strip():
            return
        self.button.setEnabled(False)
        self.out.clear()
        self.note.setText("Looking up…")

        def ok(r):
            self.button.setEnabled(True)
            found = (r["ipv4"] or []) + (r["ipv6"] or []) + (r["names"] or [])
            self.out.addItems(found)
            self.note.setText("Double-click an address to copy it." if found else "Nothing found")

        def fail(m, _):
            self.button.setEnabled(True)
            self.note.setText(m)
        dns = self.store.core_get("dns") or ["1.1.1.1"]
        self.core.call("host_to_ip", {"host": self.host.text(), "dns": dns[0]}, ok, fail)


class HostCheckerPage(QWidget):
    def __init__(self, core):
        super().__init__()
        self.core = core
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 16)
        lay.setSpacing(10)
        f = QFormLayout()
        self.url = QLineEdit()
        self.url.setPlaceholderText("example.com or https://example.com/path")
        self.method = QComboBox()
        self.method.addItems(["GET", "HEAD", "CONNECT", "POST", "PUT", "OPTIONS", "TRACE", "PATCH", "DELETE"])
        row = QHBoxLayout()
        row.addWidget(self.url, 1)
        row.addWidget(self.method)
        f.addRow("URL", row)
        self.direct, self.proxy = QRadioButton("Direct"), QRadioButton("HTTP proxy")
        self.direct.setChecked(True)
        self.host = QLineEdit()
        self.host.setPlaceholderText("Proxy host")
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(8080)
        for w in (self.host, self.port):
            w.setEnabled(False)
            self.proxy.toggled.connect(w.setEnabled)
        row = QHBoxLayout()
        for w in (self.direct, self.proxy):
            row.addWidget(w)
        row.addWidget(self.host, 1)
        row.addWidget(self.port)
        f.addRow("Connect", row)
        self.sni = QLineEdit()
        self.sni.setPlaceholderText("Optional: another SNI for https, to test SNI spoofing")
        f.addRow("SNI", self.sni)
        lay.addLayout(f)
        self.button = primary("Check", self.run)
        row = QHBoxLayout()
        row.addWidget(self.button)
        row.addStretch()
        self.out = QPlainTextEdit()
        self.out.setReadOnly(True)
        self.out.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        row.addWidget(tool("copy", "Copy", lambda: QApplication.clipboard().setText(self.out.toPlainText())))
        row.addWidget(tool("delete", "Clear", self.out.clear))
        lay.addLayout(row)
        lay.addWidget(self.out, 1)
        self.url.returnPressed.connect(self.run)

    def run(self):
        if not self.url.text().strip() or not self.button.isEnabled():
            return
        self.button.setEnabled(False)
        p = {"url": self.url.text(), "method": self.method.currentText(), "sni": self.sni.text().strip()}
        if self.proxy.isChecked():
            if not self.host.text().strip():
                self.button.setEnabled(True)
                return self.host.setFocus()
            p.update(proxy_host=self.host.text().strip(), proxy_port=self.port.value())

        def done(lines):
            self.button.setEnabled(True)
            now = time.strftime("%H:%M:%S  ")
            self.out.appendPlainText("\n".join(now + x for x in lines) + "\n")
        self.core.call("host_check", p, done, lambda m, _: done(["Error: " + m]))


class HTTPPingPage(QWidget):
    def __init__(self, core):
        super().__init__()
        self.core, self.running, self.left, self.times, self.n = core, 0, 0, [], 0
        lay = QVBoxLayout(self)
        lay.setContentsMargins(16, 14, 16, 16)
        lay.setSpacing(10)
        row = QHBoxLayout()
        self.url = QLineEdit("http://www.gstatic.com/generate_204")
        self.count = QSpinBox()
        self.count.setRange(0, 9999)
        self.count.setValue(10)
        self.count.setSpecialValueText("Endless")
        self.count.setSuffix(" times")
        self.button = primary("Start", self.toggle)
        row.addWidget(self.url, 1)
        row.addWidget(self.count)
        row.addWidget(self.button)
        lay.addLayout(row)
        self.out = QPlainTextEdit()
        self.out.setReadOnly(True)
        self.out.setMaximumBlockCount(2000)
        self.out.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        lay.addWidget(self.out, 1)
        self.sum = sub("Times a HEAD request, including the connection setup.")
        row = QHBoxLayout()
        row.addWidget(self.sum, 1)
        row.addWidget(tool("copy", "Copy", lambda: QApplication.clipboard().setText(self.out.toPlainText())))
        row.addWidget(tool("delete", "Clear", self.out.clear))
        lay.addLayout(row)
        self.url.returnPressed.connect(self.toggle)

    def toggle(self):
        if self.left:
            self.left = 0
            self.button.setText("Start")
            return
        self.running += 1
        self.left, self.times, self.n = self.count.value() or -1, [], 0
        self.button.setText("Stop")
        self.next(self.running)

    def next(self, run):
        if not self.left or run != self.running:
            return

        def done(text, ms=None):
            if run != self.running:
                return
            self.n += 1
            if ms is not None:
                self.times.append(ms)
            self.out.appendPlainText("%s  #%d  %s" % (time.strftime("%H:%M:%S"), self.n, text))
            t = self.times
            self.sum.setText("%d sent, %d answered" % (self.n, len(t)) + (", min %d / avg %d / max %d ms" % (min(t), sum(t) / len(t), max(t)) if t else ""))
            if self.left > 0:
                self.left -= 1
            if not self.left:
                self.button.setText("Start")
                return
            from PyQt6.QtCore import QTimer
            QTimer.singleShot(1000, lambda: self.next(run))
        self.core.call("http_ping", {"url": self.url.text()}, lambda r: done("%s  time=%d ms" % (r["status"], r["ms"]), r["ms"]), lambda m, _: done(m))


class TetheringDialog(QDialog):
    def __init__(self, parent, core, store, apply_share):
        super().__init__(parent)
        self.setWindowTitle("Tethering manager")
        self.setMinimumWidth(440)
        self.core, self.store = core, store
        h = store.gui["hotspot"]
        f = QFormLayout()
        self.ssid = QLineEdit(h.get("ssid", ""))
        self.ssid.setMaxLength(32)
        self.pw = QLineEdit(h.get("password", ""))
        self.pw.setMaxLength(63)
        self.pw.setPlaceholderText("At least 8 characters")
        self.dev = QComboBox()
        self.band = QComboBox()
        for v, t in (("", "Automatic"), ("bg", "2.4 GHz"), ("a", "5 GHz")):
            self.band.addItem(t, v)
        f.addRow("SSID", self.ssid)
        f.addRow("Password", self.pw)
        f.addRow("Wi-Fi adapter", self.dev)
        f.addRow("Band", self.band)
        self.share = QCheckBox("Share the VPN as a proxy on networks this computer is in")
        self.share.setChecked(bool(store.core_get("share_proxy")))
        self.share.toggled.connect(lambda on: (apply_share(on), self.addresses()))
        self.addr = sub("")
        self.state = sub("Checking…")
        self.button = primary("Enable", self.toggle)
        lay = QVBoxLayout(self)
        lay.setSpacing(10)
        lay.addLayout(f)
        lay.addWidget(self.state)
        lay.addWidget(self.button)
        lay.addWidget(self.share)
        lay.addWidget(self.addr)
        self.active = False
        core.call("hotspot_status", {}, self.show_status, self.failed)
        self.addresses()

    def addresses(self):
        if not self.share.isChecked():
            return self.addr.setText("Other devices can then use this computer as their SOCKS or HTTP proxy.")
        port = self.store.core_get("proxy_port")
        self.core.call("local_addresses", {}, lambda ips: self.addr.setText(
            "While connected, set the proxy on the other device to " + (" or ".join("%s:%d" % (i, port) for i in ips) or "this computer's address, port %d" % port) +
            ". Anyone in the same network can use it. Changes apply at the next connection."))

    def show_status(self, s):
        self.active = s["active"]
        cur = self.dev.currentData()
        self.dev.clear()
        for d in s["devices"]:
            self.dev.addItem(d["name"] + (" (connected to Wi-Fi)" if d["in_use"] else ""), d["name"])
        self.dev.setCurrentIndex(max(0, self.dev.findData(cur or s.get("device"))))
        self.button.setText("Disable" if self.active else "Enable")
        self.button.setEnabled(s["available"] or self.active)
        for w in (self.ssid, self.pw, self.dev, self.band):
            w.setEnabled(not self.active)
        self.state.setText("The hotspot is on. Its traffic goes through the VPN while connected." if self.active else s.get("problem") or "The hotspot is off.")

    def failed(self, m, _):
        self.button.setEnabled(True)
        self.button.setText("Disable" if self.active else "Enable")
        self.state.setText(m[:1].upper() + m[1:])

    def toggle(self):
        self.button.setEnabled(False)
        if self.active:
            self.state.setText("Stopping…")
            return self.core.call("hotspot_stop", {}, self.show_status, self.failed)
        self.store.gui["hotspot"] = {"ssid": self.ssid.text(), "password": self.pw.text()}
        self.store.save_settings()
        self.state.setText("Starting…")
        self.core.call("hotspot_start", {"SSID": self.ssid.text(), "Password": self.pw.text(), "Device": self.dev.currentData() or "", "Band": self.band.currentData()},
                       self.show_status, self.failed)


class SettingsPage(QScrollArea):
    changed = pyqtSignal(str)
    IN_NOTE = "Connection settings apply at the next connection."

    def __init__(self, core, store):
        super().__init__()
        self.core, self.store = core, store
        self.setWidgetResizable(True)
        self.built = False

    def build(self):
        old = self.verticalScrollBar().value()
        w = QWidget()
        self.lay = QVBoxLayout(w)
        self.lay.setContentsMargins(20, 12, 20, 20)
        self.lay.setSpacing(8)
        g, c = self.gui, self.core_opt
        from . import autostart
        self.head("Application")
        g("theme", "Theme", "combo", [("system", "Follow the system"), ("light", "Light"), ("dark", "Dark")])
        g("tray", "Keep running in the tray when closed", "check")
        g("notifications", "Notify about connection changes", "check")
        g("start_minimized", "Start in the tray", "check")
        g("connect_on_start", "Connect when the app starts", "check")
        g("ping_on_start", "Ping all profiles when the app starts", "check")
        b = QCheckBox("Start with the computer")
        b.setChecked(autostart.enabled())
        b.toggled.connect(autostart.set_enabled)
        self.lay.addWidget(b)
        self.head("Connection")
        self.lay.addWidget(sub(self.IN_NOTE))
        c("mode", "Mode", "combo", [("vpn", "VPN: all apps"), ("proxy", "Local proxy only")])
        c("proxy_port", "Local SOCKS/HTTP port", "int", (1, 65535))
        c("share_proxy", "Let other devices use the local proxy", "check")
        c("mtu", "MTU", "int", (1280, 9000))
        c("reconnect", "Reconnect automatically", "check")
        c("reconnect_delay", "Reconnect after", "int", (1, 300), " s")
        c("connect_timeout", "Connection timeout", "int", (5, 120), " s")
        self.head("DNS")
        c("dns", "DNS servers", "list")
        c("prevent_dns_leak", "Prevent DNS leaks", "check")
        c("fakedns", "FakeDNS (Xray protocols)", "check")
        c("ipv6", "Allow IPv6 through the tunnel", "check")
        self.lay.addWidget(sub("While IPv6 is off it is blocked in VPN mode, so that it cannot go around the tunnel."))
        self.head("SSH")
        c("ssh_keepalive", "Keepalive", "int", (0, 600), " s")
        c("udpgw", "UDPGW address", "text")
        c("udpgw_buffer", "UDPGW buffer", "int", (1, 4096), " packets")
        self.head("Xray")
        c("mux", "Mux", "check")
        c("mux_concurrency", "Mux connections", "int", (-1, 1024))
        c("xudp_concurrency", "XUDP connections", "int", (-1, 1024))
        c("xudp_proxy_udp443", "UDP port 443 in Mux", "combo", opts("reject", "allow", "skip"))
        c("fragment", "Fragment the TLS hello", "check")
        c("fragment_packets", "Fragment packets", "text")
        c("fragment_length", "Fragment length", "text")
        c("fragment_interval", "Fragment interval (ms)", "text")
        c("sniffing", "Sniff destinations", "check")
        c("tls_fingerprint", "Default TLS fingerprint", "combo", opts("none", "chrome", "firefox", "safari", "ios", "android", "edge", "random", "randomized"))
        c("allow_insecure", "Accept any TLS certificate", "check")
        self.lay.addWidget(sub("With this on, whoever controls the network can read and change traffic to TLS servers. Prefer the switch in a single profile."))
        row = QHBoxLayout()
        b = QPushButton("Restore connection defaults")
        b.clicked.connect(self.reset)
        row.addWidget(b)
        row.addStretch()
        self.lay.addSpacing(8)
        self.lay.addLayout(row)
        self.lay.addStretch()
        self.setWidget(w)
        self.verticalScrollBar().setValue(old)
        self.built = True

    def head(self, t):
        self.lay.addWidget(heading(t))

    def gui(self, key, label, kind, extra=None):
        def save(v):
            self.store.gui[key] = v
            self.store.save_settings()
            self.changed.emit(key)
        self.row(label, kind, extra, "", self.store.gui[key], save)

    def core_opt(self, key, label, kind, extra=None, suffix=""):
        def save(v):
            self.store.core_set(key, v)
            self.changed.emit(key)
        self.row(label, kind, extra, suffix, self.store.core_get(key), save)

    def row(self, label, kind, extra, suffix, value, save):
        if kind == "check":
            w = QCheckBox(label)
            w.setChecked(bool(value))
            w.toggled.connect(save)
            return self.lay.addWidget(w)
        if kind == "combo":
            w = QComboBox()
            for v, t in extra:
                w.addItem(t, v)
            w.setCurrentIndex(max(0, w.findData(value)))
            w.currentIndexChanged.connect(lambda _: save(w.currentData()))
        elif kind == "int":
            w = QSpinBox()
            w.setRange(*extra)
            w.setSuffix(suffix)
            w.setValue(int(value or 0))
            w.valueChanged.connect(save)
        elif kind == "list":
            w = QLineEdit(", ".join(value or []))
            w.editingFinished.connect(lambda: save([x.strip() for x in w.text().replace(";", ",").split(",") if x.strip()] or self.store.core_defaults.get("dns", [])))
        else:
            w = QLineEdit(value or "")
            w.editingFinished.connect(lambda: save(w.text().strip()))
        w.setMinimumWidth(220)
        w.wheelEvent = lambda e: e.ignore()  # scrolling the page must not change values
        row = QHBoxLayout()
        lab = QLabel(label)
        lab.setBuddy(w)
        row.addWidget(lab, 1)
        row.addWidget(w)
        self.lay.addLayout(row)

    def reset(self):
        if QMessageBox.question(self, "Settings", "Restore all connection settings to their defaults?") == QMessageBox.StandardButton.Yes:
            self.store.core = {}
            self.store.save_settings()
            self.build()

    def shown(self):
        self.build()


class AboutPage(QScrollArea):
    def __init__(self, core, donate=False):
        super().__init__()
        self.setWidgetResizable(True)
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(24, 24, 24, 24)
        lay.setSpacing(12)
        lay.setAlignment(Qt.AlignmentFlag.AlignTop)

        def text(t):
            q = QLabel(t)
            q.setWordWrap(True)
            q.setOpenExternalLinks(True)
            q.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)
            lay.addWidget(q)
            return q

        def link(t):  # the desktop's own link colour can be unreadable; this one fits both themes
            return "<a href='%s' style='color: #D64A25'>%s</a>" % (ORIGINAL_URL, t)
        pic = QLabel()
        pic.setPixmap(theme.pixmap("heart", theme.colors["accent"], 48) if donate else theme.render(theme.LOGO.format(bg="#D64A25"), 64))
        lay.addWidget(pic)
        t = QLabel("Donate" if donate else APP_NAME)
        t.setObjectName("title")
        lay.addWidget(t)
        if donate:
            text("The idea and design of this app come from NetMod Syna for Windows. If it helps you, support its author through "
                 "%s." % link("the original project's page"))
            text("This Linux version takes no donations.")
        else:
            self.version = text("")
            text("An unofficial, independent rewrite of %s for Linux. It is not made or supported by the original author." % link("NetMod Syna"))
            text("Built on Xray-core, mihomo, tun2socks, dnstt and Qt. Free software under the GNU General Public License, version 3.")
        lay.addStretch()
        self.setWidget(w)

    def set_info(self, info):
        self.version.setText("Version %s, core %s, Xray %s" % (__version__, info.get("version"), info.get("xray")))
