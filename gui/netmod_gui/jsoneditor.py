"""The Xray JSON editor."""

import json
import re

from PyQt6.QtCore import QRect, QRegularExpression, QSize, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QFont, QFontDatabase, QKeySequence, QPainter, QSyntaxHighlighter, QTextCharFormat
from PyQt6.QtWidgets import (QApplication, QFileDialog, QHBoxLayout, QInputDialog, QLabel, QLineEdit, QMainWindow, QMessageBox, QPlainTextEdit,
                             QVBoxLayout, QWidget)

BG, TEXT, GUTTER = "#1E1F22", "#D8DADF", "#7C8088"
TEMPLATE = """{
  "outbounds": [
    {
      "tag": "proxy",
      "protocol": "vless",
      "settings": {
        "vnext": [
          {
            "address": "example.com",
            "port": 443,
            "users": [{ "id": "", "encryption": "none" }]
          }
        ]
      },
      "streamSettings": { "network": "ws", "security": "tls" }
    }
  ]
}
"""


class Highlighter(QSyntaxHighlighter):
    RULES = [(r"-?\b\d+(\.\d+)?([eE][+-]?\d+)?\b", "#7FB8FF"), (r"\b(true|false|null)\b", "#E0A25F"), (r'"(\\.|[^"\\])*"', "#9CCB86"),
             (r'"(\\.|[^"\\])*"(?=\s*:)', "#FF9C80"), (r"[{}\[\],:]", "#A9ADB5")]

    def __init__(self, doc):
        super().__init__(doc)
        self.rules = []
        for rx, color in self.RULES:
            f = QTextCharFormat()
            f.setForeground(QColor(color))
            self.rules.append((QRegularExpression(rx), f))

    def highlightBlock(self, text):
        strings = []
        for i, (rx, f) in enumerate(self.rules):
            it = rx.globalMatch(text)
            while it.hasNext():
                m = it.next()
                if i == 2:
                    strings.append((m.capturedStart(), m.capturedEnd()))
                if i == 4 and any(a <= m.capturedStart() < b for a, b in strings):
                    continue
                self.setFormat(m.capturedStart(), m.capturedLength(), f)


class Gutter(QWidget):
    def __init__(self, edit):
        super().__init__(edit)
        self.edit = edit

    def sizeHint(self):
        return QSize(self.edit.gutter_width(), 0)

    def paintEvent(self, e):
        self.edit.paint_gutter(e)


class CodeEdit(QPlainTextEdit):
    def __init__(self):
        super().__init__()
        f = QFontDatabase.systemFont(QFontDatabase.SystemFont.FixedFont)
        f.setStyleHint(QFont.StyleHint.Monospace)
        self.setFont(f)
        self.setLineWrapMode(self.LineWrapMode.NoWrap)
        self.setStyleSheet("QPlainTextEdit { background: %s; color: %s; border: none; border-radius: 0; }" % (BG, TEXT))
        self.setTabStopDistance(self.fontMetrics().horizontalAdvance(" ") * 2)
        self.gutter = Gutter(self)
        self.marks = Highlighter(self.document())
        self.blockCountChanged.connect(lambda _: self._margins())
        self.updateRequest.connect(self._scrolled)
        self._margins()

    def gutter_width(self):
        return self.fontMetrics().horizontalAdvance("9") * max(2, len(str(self.blockCount()))) + 18

    def _margins(self):
        self.setViewportMargins(self.gutter_width(), 0, 0, 0)

    def _scrolled(self, rect, dy):
        if dy:
            self.gutter.scroll(0, dy)
        else:
            self.gutter.update(0, rect.y(), self.gutter.width(), rect.height())

    def resizeEvent(self, e):
        super().resizeEvent(e)
        r = self.contentsRect()
        self.gutter.setGeometry(QRect(r.left(), r.top(), self.gutter_width(), r.height()))

    def paint_gutter(self, e):
        p = QPainter(self.gutter)
        p.fillRect(e.rect(), QColor("#26272B"))
        p.setPen(QColor(GUTTER))
        p.setFont(self.font())
        b = self.firstVisibleBlock()
        top = self.blockBoundingGeometry(b).translated(self.contentOffset()).top()
        while b.isValid() and top <= e.rect().bottom():
            h = self.blockBoundingRect(b).height()
            if b.isVisible() and top + h >= e.rect().top():
                p.drawText(0, int(top), self.gutter.width() - 8, int(h), Qt.AlignmentFlag.AlignRight, str(b.blockNumber() + 1))
            top += h
            b = b.next()

    def keyPressEvent(self, e):
        if e.key() == Qt.Key.Key_Tab:
            self.insertPlainText("  ")
        elif e.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and not e.modifiers():
            before = self.textCursor().block().text()[:self.textCursor().positionInBlock()]
            indent = re.match(r"\s*", before).group()
            self.insertPlainText("\n" + indent + ("  " if before.rstrip().endswith(("{", "[")) else ""))
        else:
            super().keyPressEvent(e)


class JSONEditor(QMainWindow):
    saved = pyqtSignal(dict)

    def __init__(self, parent, core, settings, profile=None):
        super().__init__(parent)
        self.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        self.setWindowModality(Qt.WindowModality.WindowModal)
        self.setWindowTitle("Xray JSON editor")
        self.resize(720, 620)
        self.core, self.settings = core, settings
        self.profile = dict(profile or {"type": "xray_json"})
        self.name = QLineEdit(self.profile.get("name", ""))
        self.name.setPlaceholderText("Profile name")
        self.edit = CodeEdit()
        self.edit.setPlainText(self.profile.get("json") or TEMPLATE)
        self.edit.document().setModified(False)
        self.msg = QLabel("Ctrl+S checks and saves")
        self.msg.setWordWrap(True)
        self.msg.setContentsMargins(12, 8, 12, 8)
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        row = QHBoxLayout()
        row.setContentsMargins(12, 10, 12, 10)
        row.addWidget(self.name)
        lay.addLayout(row)
        lay.addWidget(self.edit, 1)
        lay.addWidget(self.msg)
        self.setCentralWidget(w)
        m = self.menuBar().addMenu("&Save")
        m.addAction("Save", QKeySequence.StandardKey.Save, self.save)
        m.addAction("Save to file…", self.to_file)
        m = self.menuBar().addMenu("&Config")
        m.addAction("Check", QKeySequence("F5"), lambda: self.check(lambda _: self.say("This configuration is valid", True)))
        m.addAction("Format", QKeySequence("Ctrl+Shift+F"), self.format)
        m.addAction("From share link…", self.from_link)
        m.addAction("Open file…", QKeySequence.StandardKey.Open, self.from_file)

    def say(self, text, good=False):
        self.msg.setObjectName("good" if good else "bad")
        self.msg.style().polish(self.msg)
        self.msg.setText(text)

    def parsed(self):
        try:
            return json.loads(self.edit.toPlainText())
        except ValueError as e:
            self.say("Line %d: %s" % (getattr(e, "lineno", 0), getattr(e, "msg", e)))
            if hasattr(e, "pos"):
                c = self.edit.textCursor()
                c.setPosition(min(e.pos, len(self.edit.toPlainText())))
                self.edit.setTextCursor(c)
            return None

    def format(self):
        d = self.parsed()
        if d is not None:
            self.replace(json.dumps(d, indent=2, ensure_ascii=False) + "\n")

    def replace(self, text):
        c = self.edit.textCursor()  # keeps undo working
        c.select(c.SelectionType.Document)
        c.insertText(text)

    def check(self, then):
        if self.parsed() is None:
            return
        # Import reads the server's address out of the JSON for the card.
        text = self.edit.toPlainText()

        def imported(ps):
            p = {**self.profile, "type": "xray_json", "json": text, "server": ps[0].get("server", ""), "port": ps[0].get("port", 0),
                 "name": self.name.text().strip() or ps[0].get("name", "Xray JSON")}
            self.core.call("validate", {"profile": p}, then, lambda m, _: self.say(m))
        self.core.call("import", {"text": text}, imported, lambda m, _: self.say(m))

    def save(self):
        def ok(p):
            self.edit.document().setModified(False)
            self.saved.emit(p)
            self.close()
        self.check(ok)

    def from_link(self):
        clip = QApplication.clipboard().text().strip()
        link, ok = QInputDialog.getText(self, "From share link", "Link:", text=clip if "://" in clip[:20] else "")
        if not ok or not link.strip():
            return

        def imported(ps):
            if not self.name.text():
                self.name.setText(ps[0].get("name", ""))
            self.core.call("xray_config", {"profile": ps[0], "settings": self.settings()}, lambda t: (self.replace(t), self.say("Converted", True)),
                           lambda m, _: self.say(m))
        self.core.call("import", {"text": link.strip()}, imported, lambda m, _: self.say(m))

    def from_file(self):
        path, _ = QFileDialog.getOpenFileName(self, "Open JSON", "", "JSON (*.json);;All files (*)")
        if path:
            try:
                with open(path, encoding="utf-8-sig") as f:
                    self.replace(f.read())
            except (OSError, UnicodeDecodeError) as e:
                self.say(str(e))

    def to_file(self):
        path, _ = QFileDialog.getSaveFileName(self, "Save JSON", (self.name.text() or "config") + ".json", "JSON (*.json)")
        if path:
            try:
                with open(path, "w", encoding="utf-8") as f:
                    f.write(self.edit.toPlainText())
                self.say("Saved to " + path, True)
            except OSError as e:
                self.say(str(e))

    def closeEvent(self, e):
        if self.edit.document().isModified():
            b = QMessageBox.question(self, "Xray JSON editor", "Discard your changes?",
                                     QMessageBox.StandardButton.Discard | QMessageBox.StandardButton.Cancel)
            if b != QMessageBox.StandardButton.Discard:
                return e.ignore()
        e.accept()
