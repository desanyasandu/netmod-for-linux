"""Sharing a profile and scanning QR codes."""

import base64
import os
import re
import secrets

from PyQt6.QtCore import QBuffer, QDate, QIODevice, QObject, Qt, QUrl, pyqtSlot
from PyQt6.QtDBus import QDBusConnection, QDBusInterface, QDBusMessage
from PyQt6.QtGui import QGuiApplication, QImage, QPixmap
from PyQt6.QtWidgets import QApplication, QCheckBox, QDateEdit, QDialog, QFileDialog, QFormLayout, QHBoxLayout, QLabel, QLineEdit, QPushButton, QVBoxLayout

from .pages import sub

EXT = ".nmx"


def safe_name(s):
    return re.sub(r'[\\/:*?"<>|\x00-\x1f]+', "_", s).strip(" .") or "config"


class ShareDialog(QDialog):
    def __init__(self, parent, core, profile):
        super().__init__(parent)
        self.setWindowTitle("Share " + (profile.get("name") or "profile"))
        self.core, self.profile = core, profile
        self.link = ""
        lay = QVBoxLayout(self)
        lay.setSpacing(10)
        self.qr = QLabel("…")
        self.qr.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.qr.setMinimumSize(300, 60)
        self.qr.setWordWrap(True)
        lay.addWidget(self.qr)
        row = QHBoxLayout()
        self.copy = QPushButton("Copy link")
        self.copy.setEnabled(False)
        self.copy.clicked.connect(lambda: (QApplication.clipboard().setText(self.link), self.copy.setText("Copied")))
        self.image = QPushButton("Save QR image…")
        self.image.setEnabled(False)
        self.image.clicked.connect(self.save_image)
        self.file = QPushButton("Export file…")
        self.file.clicked.connect(lambda: ExportDialog(self, core, [profile]).exec())
        self.native = QPushButton("Original format…")
        self.native.clicked.connect(self.save_native)
        self.native.setVisible(profile["type"] in ("wireguard", "openvpn", "xray_json"))
        for b in (self.copy, self.image, self.file, self.native):
            b.setAutoDefault(False)
            row.addWidget(b)
        lay.addLayout(row)
        self.note = sub("The link contains the login data. Share it only with people who may use the server.")
        lay.addWidget(self.note)
        core.call("link", {"profile": profile}, self.got_link, lambda m, _: self.qr.setText(m[:1].upper() + m[1:]))

    def got_link(self, link):
        self.link = link
        self.copy.setEnabled(True)
        self.core.call("qr_encode", {"text": link, "size": 900}, self.got_qr, lambda m, _: self.qr.setText(m[:1].upper() + m[1:]))

    def got_qr(self, b64):
        self.png = base64.b64decode(b64)
        pm = QPixmap()
        pm.loadFromData(self.png)
        r = self.devicePixelRatioF()
        pm = pm.scaled(int(320 * r), int(320 * r), Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
        pm.setDevicePixelRatio(r)
        self.qr.setPixmap(pm)
        self.qr.setMinimumSize(320, 320)
        self.image.setEnabled(True)
        self.adjustSize()

    def save_image(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save QR image", safe_name(self.profile.get("name", "")) + ".png", "PNG (*.png)")
        if path:
            self.write(path, self.png)

    def save_native(self):
        def got(r):
            path, _ = QFileDialog.getSaveFileName(self, "Save", safe_name(self.profile.get("name", "")) + r["ext"])
            if path:
                self.write(path, r["text"].encode())
        self.core.call("native_config", {"profile": self.profile}, got, lambda m, _: self.note.setText(m))

    def write(self, path, data):
        try:
            with open(path, "wb") as f:
                f.write(data)
            self.note.setText("Saved to " + path)
        except OSError as e:
            self.note.setText(str(e))


class ExportDialog(QDialog):
    def __init__(self, parent, core, profiles):
        super().__init__(parent)
        self.setWindowTitle("Export %d profile%s" % (len(profiles), "" if len(profiles) == 1 else "s"))
        self.setMinimumWidth(440)
        self.core, self.profiles = core, profiles
        self.pw, self.memo = QLineEdit(), QLineEdit()
        self.pw.setPlaceholderText("Optional; encrypts the file")
        self.memo.setPlaceholderText("Optional; shown when importing")
        self.lock = QCheckBox("Hide the details from whoever imports it")
        self.until = QCheckBox("Valid until")
        self.date = QDateEdit(QDate.currentDate().addMonths(1))
        self.date.setDisplayFormat("yyyy-MM-dd")
        self.date.setCalendarPopup(True)
        self.date.setMinimumDate(QDate.currentDate())
        self.date.setEnabled(False)
        self.until.toggled.connect(self.date.setEnabled)
        f = QFormLayout()
        f.addRow("Password", self.pw)
        f.addRow("Note", self.memo)
        f.addRow(self.until, self.date)
        f.addRow(self.lock)
        lay = QVBoxLayout(self)
        lay.addLayout(f)
        lay.addWidget(sub("Hiding keeps honest people from looking, but someone with technical skills can still read a config that works on their computer."))
        self.error = QLabel()
        self.error.setObjectName("bad")
        self.error.setWordWrap(True)
        lay.addWidget(self.error)
        b = QPushButton("Export…")
        b.setDefault(True)
        b.clicked.connect(self.export)
        row = QHBoxLayout()
        row.addStretch()
        row.addWidget(b)
        lay.addLayout(row)

    def export(self):
        o = {"password": self.pw.text(), "lock": self.lock.isChecked(), "note": self.memo.text().strip(),
             "expires": self.date.date().toString("yyyy-MM-dd") if self.until.isChecked() else ""}

        def fail(m, _=""):
            self.error.setText(m[:1].upper() + m[1:])

        def got(text):
            name = self.profiles[0].get("name", "") if len(self.profiles) == 1 else "profiles"
            path, _ = QFileDialog.getSaveFileName(self, "Export", safe_name(name) + EXT, "NetMod for Linux config (*%s)" % EXT)
            if not path:
                return
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                self.accept()
            except OSError as e:
                fail(str(e))
        self.core.call("export", {"profiles": self.profiles, "options": o}, got, fail)


def image_b64(img):
    buf = QBuffer()
    buf.open(QIODevice.OpenModeFlag.WriteOnly)
    img.save(buf, "PNG")
    return base64.b64encode(bytes(buf.data())).decode()


class ScreenGrab(QObject):
    """Takes a picture of the screen: directly on X11, by asking the desktop on Wayland."""

    def __init__(self, parent, done, fail):
        super().__init__(parent)
        self.done, self.fail = done, fail

    def start(self):
        if QGuiApplication.platformName().startswith("wayland"):
            return self.portal()
        imgs = [s.grabWindow(0).toImage() for s in QGuiApplication.screens()]
        self.done([i for i in imgs if not i.isNull()])

    def portal(self):
        bus = QDBusConnection.sessionBus()
        svc = "org.freedesktop.portal.Desktop"
        token = "netmod" + secrets.token_hex(6)
        path = "/org/freedesktop/portal/desktop/request/%s/%s" % (bus.baseService()[1:].replace(".", "_"), token)
        bus.connect(svc, path, "org.freedesktop.portal.Request", "Response", self.response)
        r = QDBusInterface(svc, "/org/freedesktop/portal/desktop", "org.freedesktop.portal.Screenshot", bus).call(
            "Screenshot", "", {"handle_token": token, "interactive": True})
        if r.type() == QDBusMessage.MessageType.ErrorMessage:
            self.fail("This desktop does not allow screenshots; use an image file instead (%s)" % r.errorMessage())

    @pyqtSlot(QDBusMessage)
    def response(self, msg):
        code, res = msg.arguments()
        path = QUrl(str(res.get("uri", ""))).toLocalFile() if code == 0 else ""
        img = QImage(path) if path else QImage()
        if path:
            try:
                os.remove(path)  # the desktop leaves the picture in the user's folder
            except OSError:
                pass
        if img.isNull():
            self.fail("No screenshot was taken")
        else:
            self.done([img])
