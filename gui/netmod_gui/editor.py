"""Profile editor. Each type is a list of fields, shown or hidden by condition."""

import uuid

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFontDatabase
from PyQt6.QtWidgets import (QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit,
                             QPlainTextEdit, QPushButton, QScrollArea, QSpinBox, QVBoxLayout, QWidget)

TYPES = [("ssh", "SSH"), ("vmess", "VMess"), ("vless", "VLESS"), ("trojan", "Trojan"), ("shadowsocks", "Shadowsocks"), ("ssr", "ShadowsocksR"),
         ("socks", "SOCKS"), ("http", "HTTP"), ("wireguard", "WireGuard"), ("dnstt", "DNSTT"), ("hysteria2", "Hysteria2"), ("openvpn", "OpenVPN"),
         ("xray_json", "Xray JSON")]
TYPE_NAMES = dict(TYPES)
FPS = [("", "Default"), ("chrome", "Chrome"), ("firefox", "Firefox"), ("safari", "Safari"), ("ios", "iOS"), ("android", "Android"), ("edge", "Edge")]
XRAY_FPS = FPS + [("360", "360"), ("qq", "QQ"), ("random", "Random"), ("randomized", "Randomized"), ("none", "None (Go TLS)")]


def opts(*v):
    return [(x, x) for x in v]


SS_METHODS = opts("aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305", "xchacha20-ietf-poly1305", "2022-blake3-aes-128-gcm",
                  "2022-blake3-aes-256-gcm", "2022-blake3-chacha20-poly1305", "none")
SSR_METHODS = opts("aes-128-cfb", "aes-192-cfb", "aes-256-cfb", "aes-128-ctr", "aes-192-ctr", "aes-256-ctr", "chacha20", "chacha20-ietf", "xchacha20",
                   "rc4-md5", "dummy")
SSR_PROTOCOLS = opts("origin", "auth_sha1_v4", "auth_aes128_md5", "auth_aes128_sha1", "auth_chain_a", "auth_chain_b")
SSR_OBFS = opts("plain", "http_simple", "http_post", "random_head", "tls1.2_ticket_auth", "tls1.2_ticket_fastauth")


class F:
    """One field: a dotted path into the profile, a label and a kind."""

    def __init__(self, path, label, kind="text", options=None, when=None, hint="", tip=""):
        self.path, self.label, self.kind, self.options, self.when, self.hint, self.tip = path, label, kind, options, when, hint, tip


def H(label, when=None):
    return F(None, label, "head", when=when)


def is_(path, *values):
    return lambda g: (g(path) or "") in values


SERVER = [F("server", "Server"), F("port", "Port", "port")]


def tunnel_fields(on):
    """Proxy, TLS and payload in front of SSH or OpenVPN."""
    proxied = lambda g: on(g) and bool(g("ssh.proxy_type"))
    tls = lambda g: on(g) and bool(g("ssh.tls"))
    pay = lambda g: on(g) and bool(g("ssh.payload"))
    return [
        H("Proxy", on),
        F("ssh.proxy_type", "Connect through", "combo", [("", "Directly"), ("http", "HTTP proxy"), ("socks5", "SOCKS5 proxy")], on),
        F("ssh.proxy_host", "Proxy host", when=proxied), F("ssh.proxy_port", "Proxy port", "port", when=proxied),
        F("ssh.proxy_user", "Proxy user", when=proxied, hint="Optional"), F("ssh.proxy_pass", "Proxy password", "pass", when=proxied),
        H("TLS", on),
        F("ssh.tls", "Use TLS (SNI)", "check", when=on), F("ssh.sni", "SNI host", when=tls),
        F("ssh.tls_version", "TLS version", "combo", [("", "Automatic")] + opts("1.0", "1.1", "1.2", "1.3"), tls),
        F("ssh.fingerprint", "TLS fingerprint", "combo", FPS, tls),
        H("Payload", on),
        F("ssh.payload", "Payload", "payload", when=on, hint="Leave empty to send none"),
        F("ssh.user_agent", "User agent", when=pay, hint="Value of [ua]"),
        F("ssh.response_replacer", "Response replacer", when=pay, hint="e.g. HTTP/1.1 200 OK",
          tip="Treat an error response as this one and go on instead of giving up"),
        F("ssh.response_position", "Response position", "int", (0, 20), pay, tip="0 finds the server's banner by itself. A number expects it right after that many responses."),
    ]


SLOW = is_("ssh.slowdns", True)
DIRECT = lambda g: not g("ssh.slowdns")
DNSTT = [F("dnstt.resolver", "DNS resolver", hint="1.1.1.1:53, 1.1.1.1:853 or https://…", tip="Port 853 uses DNS over TLS, an https:// address DNS over HTTPS, anything else UDP"),
         F("dnstt.nameserver", "Name server", hint="t.example.com"), F("dnstt.public_key", "Public key")]


def with_when(fields, when):
    return [F(f.path, f.label, f.kind, f.options, when, f.hint, f.tip) for f in fields]


def stream(reality=False):
    net = lambda *v: lambda g: (g("stream.network") or "tcp") in v
    tls, sec = is_("stream.security", "tls"), is_("stream.security", "tls", "reality")
    http = lambda g: net("ws", "httpupgrade", "xhttp")(g) or net("tcp")(g) and g("stream.header_type") == "http"
    r = is_("stream.security", "reality")
    return [
        H("Transport"),
        F("stream.network", "Network", "combo", [("tcp", "TCP"), ("ws", "WebSocket"), ("grpc", "gRPC"), ("httpupgrade", "HTTPUpgrade"), ("xhttp", "XHTTP"), ("kcp", "mKCP")]),
        F("stream.header_type", "Header", "combo", [("", "None"), ("http", "HTTP")], net("tcp")),
        F("stream.header_type", "Header", "combo", [("", "None")] + opts("srtp", "utp", "wechat-video", "dtls", "wireguard"), net("kcp")),
        F("stream.host", "Host", when=http), F("stream.path", "Path", when=http, hint="/", tip="For WebSocket, a full request line such as GET wss://host/ is also possible"),
        F("stream.mode", "Mode", "combo", [("", "auto")] + opts("packet-up", "stream-up", "stream-one"), net("xhttp")),
        F("stream.extra", "Extra (JSON)", "multi", when=net("xhttp")),
        F("stream.service_name", "Service name", when=net("grpc")), F("stream.authority", "Authority", when=net("grpc")),
        F("stream.mode", "Mode", "combo", [("", "gun"), ("multi", "multi")], net("grpc")),
        F("stream.seed", "Seed", when=net("kcp")),
        H("Security"),
        F("stream.security", "Security", "combo", [("", "None"), ("tls", "TLS")] + ([("reality", "REALITY")] if reality else [])),
        F("stream.sni", "SNI", when=sec), F("stream.fingerprint", "Fingerprint", "combo", XRAY_FPS, sec),
        F("stream.alpn", "ALPN", when=tls, hint="h2,http/1.1"),
        F("stream.allow_insecure", "Accept any certificate", "check", when=tls, tip="Whoever controls the network can then read and change the traffic"),
        F("stream.pinned_cert", "Certificate SHA-256", when=tls, hint="Optional"), F("stream.ech", "ECH config", when=tls, hint="Optional"),
        F("stream.public_key", "Public key", when=r), F("stream.short_id", "Short ID", when=r), F("stream.spider_x", "SpiderX", when=r),
    ]


FORMS = {
    "ssh": [F("ssh.slowdns", "SlowDNS", "check", tip="Reach the SSH server through a DNS tunnel (dnstt)")] + with_when(SERVER, DIRECT) + with_when(DNSTT, SLOW) + [
        H("Login"), F("username", "Username"), F("password", "Password", "pass"),
        F("ssh.private_key", "Private key", "file", hint="Optional, OpenSSH or PEM"), F("ssh.passphrase", "Key passphrase", "pass", when=lambda g: bool(g("ssh.private_key")))]
        + tunnel_fields(DIRECT) + [
        H("Advanced"), F("ssh.udpgw", "UDPGW address", hint="From Settings", tip="badvpn-udpgw as seen from the SSH server"),
        F("ssh.host_key", "Host key", hint="Saved at the first connection", tip="Clear it only if the server was reinstalled")],
    "vmess": SERVER + [F("uuid", "UUID", "uuid"), F("alter_id", "Alter ID", "int", (0, 65535)),
                       F("method", "Encryption", "combo", opts("auto", "aes-128-gcm", "chacha20-poly1305", "none", "zero"))] + stream(),
    "vless": SERVER + [F("uuid", "UUID", "uuid"), F("flow", "Flow", "combo", [("", "None"), ("xtls-rprx-vision", "xtls-rprx-vision"), ("xtls-rprx-vision-udp443", "xtls-rprx-vision-udp443")]),
                       F("encryption", "Encryption", hint="none")] + stream(True),
    "trojan": SERVER + [F("password", "Password", "pass")] + stream(True),
    "shadowsocks": SERVER + [F("method", "Method", "combo", SS_METHODS), F("password", "Password", "pass")] + stream(),
    "ssr": SERVER + [F("method", "Method", "combo", SSR_METHODS), F("password", "Password", "pass"), F("ssr.protocol", "Protocol", "combo", SSR_PROTOCOLS),
                     F("ssr.protocol_param", "Protocol parameter"), F("ssr.obfs", "Obfs", "combo", SSR_OBFS), F("ssr.obfs_param", "Obfs parameter")],
    "socks": SERVER + [F("username", "Username", hint="Optional"), F("password", "Password", "pass")] + stream(),
    "http": SERVER + [F("username", "Username", hint="Optional"), F("password", "Password", "pass")] + stream(),
    "wireguard": SERVER + [F("wg.private_key", "Private key", "pass"), F("wg.public_key", "Peer public key"), F("wg.preshared_key", "Preshared key", "pass"),
                           F("wg.address", "Address", hint="10.0.0.2/32"), F("wg.allowed_ips", "Allowed IPs", hint="0.0.0.0/0,::/0"),
                           F("wg.reserved", "Reserved", hint="1,2,3"), F("wg.mtu", "MTU", "int", (0, 9000)), F("wg.keepalive", "Keepalive (s)", "int", (0, 3600))],
    "dnstt": DNSTT + [F("dnstt.utls", "TLS fingerprints", hint="Automatic", tip="For DoT and DoH, e.g. Chrome_120 or none"),
                      H("SOCKS5 login behind the tunnel"), F("username", "Username", hint="Optional"), F("password", "Password", "pass")],
    "hysteria2": SERVER + [F("password", "Password", "pass"), F("stream.sni", "SNI"), F("stream.allow_insecure", "Accept any certificate", "check"),
                           F("stream.pinned_cert", "Certificate SHA-256", hint="Optional"), F("hysteria.obfs_password", "Obfs password", "pass", tip="Salamander, at least 4 characters"),
                           F("hysteria.ports", "Port hopping", hint="20000-30000"), F("hysteria.up", "Upload", hint="50 mbps"), F("hysteria.down", "Download", hint="100 mbps")],
    "openvpn": [F("openvpn.config", "Configuration", "file", hint="Paste or open an .ovpn file"), F("username", "Username", hint="If the server asks for one"), F("password", "Password", "pass"),
                F("openvpn.use_tunnel", "Proxy, TLS or payload", "check", tip="Needs an OpenVPN server on TCP")] + tunnel_fields(is_("openvpn.use_tunnel", True)),
}


PER_TRANSPORT = ("stream.mode", "stream.header_type")  # mean something else on another transport


def get_path(d, path):
    for k in path.split("."):
        d = d.get(k) if isinstance(d, dict) else None
    return d


def set_path(d, path, value):
    *head, last = path.split(".")
    if value in ("", 0, False, None) and get_path(d, path) is None:
        return  # do not leave an empty section behind
    for k in head:
        if not isinstance(d.get(k), dict):
            d[k] = {}
        d = d[k]
    if value in ("", 0, False, None):
        d.pop(last, None)
    else:
        d[last] = value


class PayloadDialog(QDialog):
    """Builds a payload from options."""

    CHECKS = [("online_host", "Online host"), ("forward_host", "Forward host"), ("forward_for", "Forwarded for"), ("reverse_proxy", "Reverse proxy"),
              ("keep_alive", "Keep-alive"), ("user_agent", "User agent"), ("referer", "Referer"), ("websocket", "WebSocket"), ("dual_connect", "Dual connect"),
              ("enhanced", "Enhanced headers"), ("rotate", "Rotate hosts (a;b;c)")]

    def __init__(self, parent, core, last):
        super().__init__(parent)
        self.setWindowTitle("Payload generator")
        self.setMinimumWidth(480)
        self.core = core
        f = QFormLayout()
        self.host = QLineEdit(last.get("url_host", ""))
        self.host.setPlaceholderText("Host name; empty uses the SSH server")
        self.combos = {}
        f.addRow("URL / host", self.host)
        for key, label, values in (("method", "Method", opts("CONNECT", "GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH", "TRACE")),
                                   ("injection", "Injection", [("normal", "Normal"), ("front", "Front inject"), ("back", "Back inject")]),
                                   ("split", "Split", [("", "None"), ("split", "Split"), ("instant_split", "Instant split"), ("delay_split", "Delay split")]),
                                   ("version", "HTTP version", opts("HTTP/1.1", "HTTP/1.0"))):
            c = self.combos[key] = QComboBox()
            for v, t in values:
                c.addItem(t, v)
            c.setCurrentIndex(max(0, c.findData(last.get(key, values[0][0]))))
            c.currentIndexChanged.connect(self.update_preview)
            f.addRow(label, c)
        self.checks = {}
        box = QWidget()
        cols = QHBoxLayout(box)
        cols.setContentsMargins(0, 0, 0, 0)
        sides = [QVBoxLayout(), QVBoxLayout()]
        for i, (k, t) in enumerate(self.CHECKS):
            c = self.checks[k] = QCheckBox(t)
            c.setChecked(bool(last.get(k)))
            c.toggled.connect(self.update_preview)
            sides[i % 2].addWidget(c)
        for s in sides:
            s.addStretch()
            cols.addLayout(s)
        f.addRow("Options", box)
        self.extra = QPlainTextEdit(last.get("extra", ""))
        self.extra.setPlaceholderText("More headers, one per line")
        self.extra.setFixedHeight(56)
        f.addRow("Extra", self.extra)
        self.preview = QPlainTextEdit()
        self.preview.setReadOnly(True)
        self.preview.setFixedHeight(96)
        f.addRow("Payload", self.preview)
        self.host.textChanged.connect(self.update_preview)
        self.extra.textChanged.connect(self.update_preview)
        b = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        b.button(QDialogButtonBox.StandardButton.Ok).setText("Use payload")
        b.accepted.connect(self.accept)
        b.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.addLayout(f)
        lay.addWidget(b)
        self.update_preview()

    def options(self):
        return {"url_host": self.host.text().strip(), "extra": self.extra.toPlainText(), **{k: c.currentData() for k, c in self.combos.items()},
                **{k: c.isChecked() for k, c in self.checks.items()}}

    def update_preview(self, *_):
        self.n = n = getattr(self, "n", 0) + 1  # answers may overtake each other
        self.core.call("payload", self.options(), lambda t: self.preview.setPlainText(t) if n == self.n else None)


class Editor(QDialog):
    saved = pyqtSignal(dict)

    def __init__(self, parent, core, store, profile):
        super().__init__(parent)
        self.core, self.store = core, store
        self.profile = profile
        self.type = profile["type"]
        self.values = {}  # survives hidden fields sharing a path
        self.rows = []
        self.setWindowTitle(("Edit " if profile.get("id") else "New ") + TYPE_NAMES[self.type] + " profile")
        self.resize(540, 640)
        body = QWidget()
        self.form = QFormLayout(body)
        self.form.setContentsMargins(20, 16, 20, 16)
        self.form.setVerticalSpacing(10)
        self.form.setHorizontalSpacing(14)
        self.form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft)
        self.form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        for f in [F("name", "Name", hint="Shown on the card")] + FORMS[self.type]:
            self.add(f)
        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        scroll.setWidget(body)
        self.error = QLabel()
        self.error.setObjectName("bad")
        self.error.setWordWrap(True)
        self.error.setContentsMargins(20, 0, 20, 0)
        self.error.hide()
        b = QDialogButtonBox(QDialogButtonBox.StandardButton.Save | QDialogButtonBox.StandardButton.Cancel)
        b.setContentsMargins(20, 4, 20, 14)
        b.accepted.connect(self.save)
        b.rejected.connect(self.reject)
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(scroll, 1)
        lay.addWidget(self.error)
        lay.addWidget(b)
        self.refresh()

    def get(self, path):
        return self.values.get(path, get_path(self.profile, path))

    def changed(self, f, value):
        self.values[f.path] = value
        if f.kind in ("combo", "check", "payload", "file"):
            self.refresh()

    def add(self, f):
        if f.kind == "head":
            w = QLabel(f.label)
            w.setObjectName("h2")
            self.form.addRow(w)
            self.rows.append((f, w, w, None))
            return
        v = get_path(self.profile, f.path)
        if f.path in PER_TRANSPORT and not f.when(self.get):
            v = None
        wrap = None
        if f.kind in ("text", "pass", "uuid"):
            e = QLineEdit(str(v or ""))
            e.textChanged.connect(lambda t: self.changed(f, t.strip() if f.kind != "pass" else t))
            if f.kind == "pass":
                e.setEchoMode(QLineEdit.EchoMode.Password)
                wrap = self.side(e, "Show", lambda b: (e.setEchoMode(QLineEdit.EchoMode.Normal if b.text() == "Show" else QLineEdit.EchoMode.Password),
                                                      b.setText("Hide" if b.text() == "Show" else "Show")))
            elif f.kind == "uuid":
                wrap = self.side(e, "New", lambda b: e.setText(str(uuid.uuid4())))
        elif f.kind in ("port", "int"):
            e = QSpinBox()
            e.setRange(*(f.options or (0, 65535)))
            if f.kind == "port":
                e.setSpecialValueText(" ")
            e.setValue(int(v or 0))
            e.setMaximumWidth(140)
            e.valueChanged.connect(lambda n: self.changed(f, n))
        elif f.kind == "combo":
            e = QComboBox()
            for val, text in f.options:
                e.addItem(text, val)
            i = e.findData(v or f.options[0][0])
            if i < 0:  # keep a value this list does not know
                e.addItem(str(v), v)
                i = e.count() - 1
            e.setCurrentIndex(i)
            if not v and f.options[0][0]:
                self.values.setdefault(f.path, f.options[0][0])
            e.currentIndexChanged.connect(lambda _: self.changed(f, e.currentData()))
        elif f.kind == "check":
            e = QCheckBox()
            e.setChecked(bool(v))
            e.toggled.connect(lambda b: self.changed(f, b))
        else:
            e = QPlainTextEdit(str(v or ""))
            e.setTabChangesFocus(True)
            e.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
            e.setFixedHeight(150 if f.path == "openvpn.config" else 84)
            e.textChanged.connect(lambda: self.changed(f, e.toPlainText()))
            if f.kind == "payload":
                wrap = self.below(e, ("Generate…", lambda: self.generate(e)), ("Keywords…", self.keywords))
            elif f.kind == "file":
                wrap = self.below(e, ("Open file…", lambda: self.load(e)))
        if hasattr(e, "setPlaceholderText") and f.hint:
            e.setPlaceholderText(f.hint)
        label = QLabel(f.label)
        label.setBuddy(e)
        for w in (e, label):
            w.setToolTip(f.tip)
        e.setAccessibleName(f.label)
        self.form.addRow(label, wrap or e)
        self.rows.append((f, wrap or e, label, e))

    def side(self, e, text, act):
        w = QWidget()
        lay = QHBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        b = QPushButton(text)
        b.setAutoDefault(False)
        b.clicked.connect(lambda: act(b))
        lay.addWidget(e, 1)
        lay.addWidget(b)
        return w

    def below(self, e, *buttons):
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.addWidget(e)
        row = QHBoxLayout()
        for text, act in buttons:
            b = QPushButton(text)
            b.setAutoDefault(False)
            b.clicked.connect(act)
            row.addWidget(b)
        row.addStretch()
        lay.addLayout(row)
        return w

    def keywords(self):
        """The payload reference."""
        d = QDialog(self)
        d.setWindowTitle("Payload keywords")
        d.resize(560, 520)
        t = QPlainTextEdit("\n".join("%-18s %s" % tuple(k) for k in self.core.info.get("keywords", [])))
        t.setReadOnly(True)
        t.setLineWrapMode(QPlainTextEdit.LineWrapMode.NoWrap)
        t.setFont(QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont))
        QVBoxLayout(d).addWidget(t)
        d.exec()

    def generate(self, e):
        d = PayloadDialog(self, self.core, self.store.gui.get("last_payload") or {})
        if d.exec():
            self.store.gui["last_payload"] = d.options()
            self.store.save_settings()
            e.setPlainText(d.preview.toPlainText())

    def load(self, e):
        path, _ = QFileDialog.getOpenFileName(self, "Open file")
        if path:
            try:
                with open(path, encoding="utf-8-sig") as f:
                    e.setPlainText(f.read(4 << 20))
            except (OSError, UnicodeDecodeError) as err:
                self.fail("Cannot read the file: %s" % err)

    def refresh(self):
        for f, w, label, _ in self.rows:
            on = f.when is None or bool(f.when(self.get))
            w.setVisible(on)
            label.setVisible(on)

    def result_profile(self):
        p = {k: (dict(v) if isinstance(v, dict) else v) for k, v in self.profile.items()}
        for f, w, _label, e in self.rows:
            if e is None:
                continue
            shown = f.when is None or bool(f.when(self.get))
            if not shown and any(o[0].path == f.path and o[0] is not f and o[0].when(self.get) for o in self.rows if o[0].when):
                continue  # another visible field owns this path
            v = self.values.get(f.path, get_path(self.profile, f.path))
            if shown and f.kind == "combo":
                v = e.currentData()
            if not shown and f.path in PER_TRANSPORT:
                v = None
            set_path(p, f.path, v)
        if self.type == "ssh":
            p.setdefault("ssh", {})
        if not p.get("name"):
            p["name"] = p.get("server") or (p.get("dnstt") or {}).get("nameserver") or TYPE_NAMES[self.type]
        return p

    def fail(self, msg, _code=""):
        self.error.setText(msg[:1].upper() + msg[1:])
        self.error.show()

    def save(self):
        def ok(p):
            self.saved.emit(p)
            self.accept()
        self.core.call("validate", {"profile": self.result_profile()}, ok, self.fail)
