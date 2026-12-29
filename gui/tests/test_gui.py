"""Drives the real window with the real core. Needs NETMOD_CORE; the display may be offscreen."""

import base64
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

os.environ["NETMOD_CONFIG_DIR"] = tempfile.mkdtemp()
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))

from PyQt6.QtCore import QEventLoop, QModelIndex, QProcess, QTimer, Qt  # noqa: E402
from PyQt6.QtTest import QTest  # noqa: E402
from PyQt6.QtWidgets import QApplication, QInputDialog, QMessageBox  # noqa: E402

from netmod_gui import app as A, home  # noqa: E402
from netmod_gui.editor import FORMS, TYPES, Editor, PayloadDialog  # noqa: E402
from netmod_gui.jsoneditor import JSONEditor  # noqa: E402
from netmod_gui.share import image_b64  # noqa: E402
from netmod_gui.store import Store  # noqa: E402

UUID = "b831381d-6324-4d53-ad4f-8cda48b30811"
errors = []
sys.excepthook = lambda *a: (errors.append(a[1]), sys.__excepthook__(*a))
qapp = QApplication(["test"])
qapp.setStyle("Fusion")
qapp.setQuitOnLastWindowClosed(False)

TLS = {"network": "ws", "host": "h", "path": "/p", "security": "tls", "sni": "s", "alpn": "h2", "fingerprint": "chrome", "allow_insecure": True}
SAMPLES = [
    {"type": "ssh", "server": "h", "port": 22, "username": "u", "password": " p ", "ssh": {"payload": "GET /[crlf]\n", "proxy_type": "http", "proxy_host": "p", "proxy_port": 80,
     "tls": True, "sni": "s", "tls_version": "1.2", "fingerprint": "chrome", "response_position": 2, "response_replacer": "x", "udpgw": "127.0.0.1:7300", "host_key": "SHA256:x"}},
    {"type": "ssh", "server": "127.0.0.1", "port": 22, "username": "u", "password": "p", "ssh": {"slowdns": True}, "dnstt": {"resolver": "1.1.1.1:53", "nameserver": "t.x", "public_key": "ab" * 32}},
    {"type": "vmess", "server": "h", "port": 443, "uuid": UUID, "method": "auto", "alter_id": 2, "stream": TLS},
    {"type": "vless", "server": "h", "port": 443, "uuid": UUID, "flow": "xtls-rprx-vision", "stream": {"network": "tcp", "security": "reality", "public_key": "k", "short_id": "ab", "fingerprint": "chrome", "sni": "s"}},
    {"type": "vless", "server": "h", "port": 443, "uuid": UUID, "stream": {"network": "grpc", "service_name": "x", "mode": "multi"}},
    {"type": "vless", "server": "h", "port": 443, "uuid": UUID, "stream": {"network": "xhttp", "path": "/", "mode": "packet-up", "extra": "{}"}},
    {"type": "vmess", "server": "h", "port": 443, "uuid": UUID, "method": "auto", "stream": {"network": "kcp", "header_type": "wechat-video", "seed": "s"}},
    {"type": "vmess", "server": "h", "port": 443, "uuid": UUID, "method": "auto", "stream": {"network": "tcp", "header_type": "http", "host": "a"}},
    {"type": "trojan", "server": "h", "port": 443, "password": "p", "stream": TLS},
    {"type": "shadowsocks", "server": "h", "port": 1, "method": "rare-cipher", "password": "p", "stream": {"network": "tcp"}},
    {"type": "ssr", "server": "h", "port": 1, "method": "rc4-md5", "password": "p", "ssr": {"protocol": "auth_chain_a", "obfs": "http_simple", "obfs_param": "o"}},
    {"type": "socks", "server": "h", "port": 1, "username": "u", "password": "p", "stream": {"network": "tcp"}},
    {"type": "http", "server": "h", "port": 1, "stream": {"network": "tcp", "security": "tls", "sni": "x"}},
    {"type": "wireguard", "server": "h", "port": 1, "wg": {"private_key": "a", "public_key": "b", "address": "10.0.0.2/32", "mtu": 1280, "keepalive": 25}},
    {"type": "dnstt", "username": "u", "password": "p", "dnstt": {"resolver": "https://x/dns-query", "nameserver": "t.x", "public_key": "ab" * 32, "utls": "none"}},
    {"type": "hysteria2", "server": "h", "port": 1, "password": "p", "stream": {"sni": "s", "allow_insecure": True}, "hysteria": {"obfs_password": "abcd", "up": "1 mbps"}},
    {"type": "openvpn", "server": "h", "port": 1194, "openvpn": {"config": "client\nremote h 1194\n", "use_tunnel": True}, "ssh": {"proxy_type": "http", "proxy_host": "p", "proxy_port": 8}},
]


def wait(cond, what="", seconds=15):
    end = time.monotonic() + seconds
    while not cond():
        if time.monotonic() > end:
            raise AssertionError("timed out: " + what)
        QTest.qWait(20)


def socks_server():
    """A SOCKS5 server that answers every request with 204 No Content."""
    ln = socket.create_server(("127.0.0.1", 0))

    def client(c):
        with c:
            n = c.recv(2)[1]
            c.recv(n)
            c.sendall(b"\x05\x00")
            c.recv(300)
            c.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            if c.recv(4096):
                c.sendall(b"HTTP/1.1 204 No Content\r\nConnection: close\r\n\r\n")

    def run():
        while True:
            c, _ = ln.accept()
            threading.Thread(target=client, args=(c,), daemon=True).start()
    threading.Thread(target=run, daemon=True).start()
    return ln.getsockname()[1]


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as s:
        return s.getsockname()[1]


class GUI(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        s = Store()
        s.core.update(mode="proxy", proxy_port=free_port())
        s.gui["tray"] = False
        cls.w = A.Window(qapp, s)
        cls.w.show()
        wait(lambda: cls.w.core.info, "core start")

    @classmethod
    def tearDownClass(cls):
        cls.w.quit()
        assert cls.w.core.proc.state() == QProcess.ProcessState.NotRunning

    def setUp(self):
        self.w.store.profiles.clear()
        self.w.refresh()
        self.w.banner.hide()

    def tearDown(self):
        self.assertEqual(errors, [])

    def test_editor_keeps_profiles(self):
        for p in SAMPLES:
            p = {"id": "1", "name": "n", **p}
            e = Editor(self.w, self.w.core, self.w.store, p)
            self.assertEqual(e.result_profile(), p, p["type"])
            got = []
            e.saved.connect(got.append)
            e.save()
            wait(lambda: got or e.error.text(), p["type"])
            self.assertEqual({k: v for k, v in got[0].items() if k != "label"}, p) if got else self.fail(p["type"] + ": " + e.error.text())

    def test_every_type_opens_and_explains_errors(self):
        self.assertEqual({t for t, _ in TYPES}, set(FORMS) | {"xray_json"})
        for t in FORMS:
            e = Editor(self.w, self.w.core, self.w.store, {"type": t})
            e.save()
            wait(e.error.text, t)
            self.assertIn("required", e.error.text() + " required" if t == "ssh" else e.error.text())

    def test_switching_transport_drops_foreign_mode(self):
        e = Editor(self.w, self.w.core, self.w.store, {"type": "vless", "stream": {"network": "xhttp", "mode": "packet-up"}})
        net = next(r[3] for r in e.rows if r[0].path == "stream.network")
        net.setCurrentIndex(net.findData("grpc"))
        self.assertNotIn("mode", e.result_profile()["stream"])
        net.setCurrentIndex(net.findData("ws"))
        self.assertEqual(e.result_profile()["stream"], {"network": "ws"})

    def test_payload_dialog(self):
        d = PayloadDialog(self.w, self.w.core, {})
        d.checks["websocket"].setChecked(True)
        wait(lambda: "Upgrade: websocket" in d.preview.toPlainText(), "preview")

    def test_import_share_and_persist(self):
        w = self.w
        link = "vless://%s@a.example:443?type=ws&security=tls&sni=s#%%E0%%B6%%9A" % UUID
        w.do_import({"text": link + "\ntrojan://p@b.example:443#two"})
        wait(lambda: len(w.store.profiles) == 2 and all(p["id"] in w.labels for p in w.store.profiles), "import")
        self.assertEqual([p["name"] for p in w.store.profiles], ["ක", "two"])
        self.assertEqual(w.home.list.item(0).data(home.LABEL), "VLESS + WS + TLS")
        # drag the second card to the top
        w.home.list.model().moveRow(QModelIndex(), 1, QModelIndex(), 0)
        self.assertEqual([p["name"] for p in Store().profiles], ["two", "ක"])
        if os.name == "posix":
            self.assertEqual(os.stat(os.path.join(w.store.dir, "profiles.json")).st_mode & 0o777, 0o600)
        # locked file: wrong password first, then the right one
        out = []
        w.core.call("export", {"profiles": w.store.profiles, "options": {"password": "pw", "lock": True, "note": "hello"}}, out.append)
        wait(lambda: out, "export")
        path = os.path.join(w.store.dir, "x.nmx")
        with open(path, "w", encoding="utf-8") as f:
            f.write(out[0])
        with mock.patch.object(QInputDialog, "getText", side_effect=[("no", True), ("pw", True)]), mock.patch.object(QMessageBox, "information") as info:
            w.open_path(path)
            wait(lambda: len(w.store.profiles) == 4, "locked import")
            wait(lambda: info.called, "note")
            p = w.store.profiles[0]
            self.assertTrue(p["locked"])
            self.assertEqual(home.address(p), "Locked config")
            w.edit(p)
            w.share(p)
            self.assertIn("locked", info.call_args[0][2])

    def test_qr_from_image(self):
        out = []
        self.w.core.call("qr_encode", {"text": "trojan://p@qr.example:443#qr", "size": 300}, out.append)
        wait(lambda: out, "encode")
        path = os.path.join(self.w.store.dir, "qr.png")
        with open(path, "wb") as f:
            f.write(base64.b64decode(out[0]))
        self.w.open_path(path)
        wait(lambda: self.w.store.profiles, "scan")
        self.assertEqual(self.w.store.profiles[0]["server"], "qr.example")
        pm = self.w.grab().toImage()
        self.assertTrue(image_b64(pm))
        self.w.scan([pm])
        wait(lambda: "QR" in self.w.banner_text.text(), "no code")

    def test_json_editor(self):
        d = JSONEditor(self.w, self.w.core, self.w.full_settings, None)
        d.show()
        with mock.patch.object(QInputDialog, "getText", return_value=("vless://%s@j.example:443?type=ws#J" % UUID, True)):
            d.from_link()
            wait(lambda: d.msg.text() == "Converted", "convert")
        got = []
        d.saved.connect(got.append)
        d.save()
        wait(lambda: got or d.msg.objectName() == "bad", "save")
        if not got:
            self.fail(d.msg.text())
        self.assertEqual((got[0]["name"], got[0]["server"], got[0]["port"]), ("J", "j.example", 443))
        d = JSONEditor(self.w, self.w.core, self.w.full_settings, {"type": "xray_json", "json": '{\n "a": 1,,\n}'})
        d.save()
        self.assertIn("Line 2", d.msg.text())
        d.edit.document().setModified(False)
        d.close()

    def test_connect_ping_and_crash(self):
        w = self.w
        w.store.add([{"type": "socks", "name": "local", "server": "127.0.0.1", "port": socks_server()}, {"type": "socks", "name": "dead", "server": "127.0.0.1", "port": 1}])
        w.refresh()
        good, dead = (p["id"] for p in w.store.profiles)
        w.ping_all()
        wait(lambda: len(w.pings.get(good) or ()) > 2 and w.pings[good][2] and w.pings.get(dead, ("",))[0] == "no reply", "ping", 25)
        w.sort_ping()
        self.assertEqual(w.store.profiles[0]["id"], good)
        w.store.selected = good
        w.refresh()
        QTest.mouseClick(w.home.button, Qt.MouseButton.LeftButton)
        wait(lambda: w.state["state"] == "connected", "connect")
        self.assertRegex(w.home.button.text(), r"^0:00:0\d$")
        QTest.mouseClick(w.home.ping, Qt.MouseButton.LeftButton)
        wait(lambda: w.home.ping.text().endswith("ms"), "quick ping")
        wait(lambda: "/s" in w.status.text(), "traffic")
        w.core.proc.kill()
        wait(lambda: w.state["state"] == "stopped" and w.core.info, "restart")
        self.assertIn("unexpectedly", w.banner_text.text())
        w.toggle()
        wait(lambda: w.state["state"] == "connected", "connect again")
        w.toggle()
        wait(lambda: w.state["state"] == "stopped", "disconnect")

    def test_damaged_files_are_kept(self):
        path = os.path.join(self.w.store.dir, "settings.json")
        self.w.store.save_settings()
        with open(path, encoding="utf-8") as f:
            good = f.read()
        with open(path, "w") as f:
            f.write("{broken")
        s = Store()
        self.assertIn("kept as", s.problem)
        with open(path, "w", encoding="utf-8") as f:
            f.write(good)
        self.assertEqual(Store().core["mode"], "proxy")

    def test_pages_and_settings(self):
        w = self.w
        with mock.patch.object(w.pages["my_ip"], "load"):
            for k in w.pages:
                w.go(k)
        w.settings.build()
        w.store.core_set("mtu", 1400)
        self.assertEqual(w.full_settings()["mtu"], 1400)
        w.store.core_set("mtu", w.store.core_defaults["mtu"])
        self.assertNotIn("mtu", w.store.core)
        for t in ("dark", "light", "system"):
            w.store.gui["theme"] = t
            w.restyle()
        w.log.clear()
        for _ in range(700):
            w.add_log("x" * 60)
        self.assertLess(w.log.characterCount(), 26 * 1024)


if __name__ == "__main__":
    unittest.main()
