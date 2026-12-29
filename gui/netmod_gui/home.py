"""The profile cards and the start button."""

import time

from PyQt6.QtCore import QEvent, QPoint, QRect, QSize, Qt, QTimer, pyqtSignal
from PyQt6.QtGui import QColor, QFontMetrics, QPainter, QPainterPath, QPen
from PyQt6.QtWidgets import (QAbstractItemView, QHBoxLayout, QLabel, QListWidget, QListWidgetItem, QPushButton, QStyle,
                             QStyledItemDelegate, QToolTip, QVBoxLayout, QWidget)

from . import theme

PROFILE = Qt.ItemDataRole.UserRole
LABEL = PROFILE + 1
PING = PROFILE + 2
ACTIONS = ("share", "edit", "delete")
TIPS = {"share": "Share", "edit": "Edit", "delete": "Delete"}


def address(p):
    if p.get("locked"):
        return "Locked config"
    if p["type"] == "dnstt" or p["type"] == "ssh" and (p.get("ssh") or {}).get("slowdns"):
        return (p.get("dnstt") or {}).get("nameserver", "")
    host = p.get("server", "")
    if not host:
        return ""
    return "%s:%s" % ("[%s]" % host if ":" in host else host, p.get("port", ""))


def ping_color(ms):
    return "good" if ms < 400 else "warn" if ms < 1200 else "bad"


class CardDelegate(QStyledItemDelegate):
    def __init__(self, view):
        super().__init__(view)
        self.view = view
        self.hot = (None, None)

    def sizeHint(self, option, index):
        fm = QFontMetrics(self.view.font())
        return QSize(100, fm.height() * 3 + 34)

    def card(self, rect):
        return rect.adjusted(14, 4, -14, -4)

    def buttons(self, rect):
        r = self.card(rect)
        return {a: QRect(r.right() - 12 - 34 * (len(ACTIONS) - i), r.top() + 8, 32, 32) for i, a in enumerate(ACTIONS)}

    def paint(self, p, option, index):
        c = theme.colors
        prof = index.data(PROFILE)
        if not prof:
            return
        r = self.card(option.rect)
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        hover = bool(option.state & QStyle.StateFlag.State_MouseOver)
        text, sub, mark = (c["on_fill"],) * 3 if selected else (c["text"], c["sub"], c["accent"])
        p.save()
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        path = QPainterPath()
        path.addRoundedRect(r.x() + .5, r.y() + .5, r.width() - 1, r.height() - 1, 8, 8)
        p.fillPath(path, QColor(c["fill"] if selected else c["hover"] if hover else c["surface"]))
        if not selected:
            p.setPen(QPen(QColor(c["line"])))
            p.drawPath(path)
            p.setClipPath(path)
            p.fillRect(QRect(r.left(), r.top(), 5, r.height()), QColor(c["accent"]))
            p.setClipping(False)
        if option.state & QStyle.StateFlag.State_HasFocus and self.view.hasFocus():
            p.setPen(QPen(QColor(c["text"]), 2))
            p.drawPath(path)

        fm = QFontMetrics(option.font)
        x, w = r.left() + 18, r.width() - 36
        y = r.top() + 11
        line = fm.height() + 3
        bold = option.font
        bold.setBold(True)
        p.setFont(bold)
        p.setPen(QColor(text))
        name_w = w - 34 * len(ACTIONS) - 4
        name = prof.get("name") or "Unnamed"
        p.drawText(QRect(x, y, name_w, line), Qt.AlignmentFlag.AlignVCenter, QFontMetrics(bold).elidedText(name, Qt.TextElideMode.ElideRight, name_w))
        bold.setBold(False)
        p.setFont(bold)
        p.setPen(QColor(sub))
        p.drawText(QRect(x, y + line, name_w, line), Qt.AlignmentFlag.AlignVCenter, fm.elidedText(address(prof), Qt.TextElideMode.ElideMiddle, name_w))
        ping = index.data(PING)
        ping_w = 0
        if ping:
            s, key = ping[:2]
            ping_w = fm.horizontalAdvance(s) + 8
            p.setPen(QColor(text if selected else c[key]))
            p.drawText(QRect(x, y + 2 * line, w, line), Qt.AlignmentFlag.AlignVCenter | Qt.AlignmentFlag.AlignRight, s)
        p.setPen(QColor(mark))
        p.drawText(QRect(x, y + 2 * line, w - ping_w, line), Qt.AlignmentFlag.AlignVCenter,
                   fm.elidedText("(%s)" % index.data(LABEL), Qt.TextElideMode.ElideRight, w - ping_w))
        for a, b in self.buttons(option.rect).items():
            if self.hot == (index.row(), a):
                p.setPen(Qt.PenStyle.NoPen)
                p.setBrush(QColor(255, 255, 255, 50) if selected else QColor(c["line"]))
                p.drawRoundedRect(b, 6, 6)
            name = "lock" if a == "edit" and prof.get("locked") else a
            p.drawPixmap(b.topLeft() + QPoint(6, 6), theme.pixmap(name, text if selected else c["sub"], 20))
        p.restore()


class ProfileList(QListWidget):
    action = pyqtSignal(str, str)  # action, profile id
    chosen = pyqtSignal(str)
    reordered = pyqtSignal()

    def __init__(self):
        super().__init__()
        self.cards = CardDelegate(self)
        self.setItemDelegate(self.cards)
        self.setMouseTracking(True)
        self.setDragDropMode(QAbstractItemView.DragDropMode.InternalMove)
        self.setDefaultDropAction(Qt.DropAction.MoveAction)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setViewportMargins(0, 6, 0, 84)  # keep the last card clear of the start button
        self.setAccessibleName("Profiles")
        self.model().rowsMoved.connect(lambda *_: self.reordered.emit())
        self.currentItemChanged.connect(lambda it, _: it and self.chosen.emit(it.data(PROFILE)["id"]))
        self.itemDoubleClicked.connect(lambda it: self.action.emit("connect", it.data(PROFILE)["id"]))

    def _button_at(self, pos):
        it = self.itemAt(pos)
        if it:
            for a, r in self.cards.buttons(self.visualItemRect(it)).items():
                if r.contains(pos):
                    return it, a
        return it, None

    def mousePressEvent(self, e):
        it, a = self._button_at(e.position().toPoint())
        if a and e.button() == Qt.MouseButton.LeftButton:
            return  # a button is not a drag handle
        super().mousePressEvent(e)

    def mouseReleaseEvent(self, e):
        it, a = self._button_at(e.position().toPoint())
        if a and e.button() == Qt.MouseButton.LeftButton and self.state() != QAbstractItemView.State.DraggingState:
            self.action.emit(a, it.data(PROFILE)["id"])
            return
        super().mouseReleaseEvent(e)

    def mouseDoubleClickEvent(self, e):
        if not self._button_at(e.position().toPoint())[1]:
            super().mouseDoubleClickEvent(e)

    def mouseMoveEvent(self, e):
        it, a = self._button_at(e.position().toPoint())
        hot = (self.row(it), a) if a else (None, None)
        if hot != self.cards.hot:
            self.cards.hot = hot
            self.viewport().update()
        super().mouseMoveEvent(e)

    def viewportEvent(self, e):
        if e.type() == QEvent.Type.ToolTip:
            _, a = self._button_at(e.pos())
            QToolTip.showText(e.globalPos(), TIPS.get(a, ""), self)
            return True
        return super().viewportEvent(e)

    def contextMenuEvent(self, e):
        it = self.itemAt(e.pos()) if e.reason() == e.Reason.Mouse else self.currentItem()
        if it:
            self.setCurrentItem(it)
            self.action.emit("menu", it.data(PROFILE)["id"])

    def keyPressEvent(self, e):
        it = self.currentItem()
        act = {Qt.Key.Key_Return: "connect", Qt.Key.Key_Enter: "connect", Qt.Key.Key_F2: "edit", Qt.Key.Key_Delete: "delete"}.get(e.key())
        if it and act:
            self.action.emit(act, it.data(PROFILE)["id"])
        else:
            super().keyPressEvent(e)


def uptime(seconds):
    s = max(0, int(seconds))
    return "%d:%02d:%02d" % (s // 3600, s // 60 % 60, s % 60)


def size(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB"):
        if n < 1000:
            return ("%.0f %s" if u == "B" or n >= 100 else "%.1f %s") % (n, u)
        n /= 1000
    return "%.2f TB" % n


class HomePage(QWidget):
    start = pyqtSignal()
    quick_ping = pyqtSignal()

    def __init__(self, log_panel):
        super().__init__()
        self.list = ProfileList()
        self.log_panel = log_panel
        self.empty = QLabel("No profiles yet.\nAdd one with the + button, paste a link with Ctrl+V,\nor drop a config file here.")
        self.empty.setObjectName("sub")
        self.empty.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.traffic = QLabel()
        self.traffic.setObjectName("sub")
        lay = QVBoxLayout(self)
        lay.setContentsMargins(0, 0, 0, 0)
        lay.setSpacing(0)
        lay.addWidget(self.list, 3)
        lay.addWidget(self.empty, 3)
        lay.addWidget(log_panel, 1)

        self.controls = QWidget(self)
        row = QHBoxLayout(self.controls)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(10)
        self.ping = QPushButton("Ping")
        self.ping.setObjectName("round")
        self.ping.setFixedHeight(40)
        self.ping.setToolTip("Measure the delay of this connection")
        self.ping.clicked.connect(self.quick_ping)
        self.button = QPushButton()
        self.button.setObjectName("start")
        self.button.setFixedHeight(56)
        self.button.setMinimumWidth(56)
        self.button.setIconSize(QSize(26, 26))
        self.button.clicked.connect(self.start)
        row.addWidget(self.ping, 0, Qt.AlignmentFlag.AlignVCenter)
        row.addWidget(self.button)
        self.since = 0
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.set_state({"state": "stopped"})

    def set_state(self, st):
        s = st.get("state")
        self.since = st.get("since", 0) if s == "connected" else 0
        idle = s == "stopped"
        self.button.setIcon(theme.icon("play" if idle else "stop", theme.colors["on_fill"], 26))
        self.button.setText({"connecting": "Connecting", "reconnecting": "Reconnecting", "stopping": "Stopping"}.get(s, ""))
        self.button.setEnabled(s != "stopping")
        self.button.setToolTip("Connect" if idle else "Disconnect")
        self.button.setAccessibleName("Connect" if idle else "Disconnect")
        self.ping.setVisible(s == "connected")
        self.ping.setText("Ping")
        if self.since:
            self.timer.start(1000)
        else:
            self.timer.stop()
        self._tick()

    def _tick(self):
        if self.since:
            self.button.setText(uptime(time.time() - self.since))
        self._place()

    def _place(self):
        self.controls.adjustSize()
        bottom = self.height() - (self.log_panel.height() if self.log_panel.isVisible() else 0)
        self.controls.move(self.width() - self.controls.width() - 24, bottom - self.controls.height() - 16)
        self.controls.raise_()

    def resizeEvent(self, e):
        super().resizeEvent(e)
        QTimer.singleShot(0, self._place)

    def fill(self, profiles, selected, labels, pings):
        self.list.blockSignals(True)
        top = self.list.verticalScrollBar().value()
        self.list.clear()
        for p in profiles:
            it = QListWidgetItem()
            it.setData(PROFILE, p)
            it.setData(LABEL, labels.get(p["id"], p["type"].upper()))
            it.setData(PING, pings.get(p["id"]))
            it.setData(Qt.ItemDataRole.AccessibleTextRole, "%s, %s" % (p.get("name", ""), address(p)))
            self.list.addItem(it)
            if p["id"] == selected:
                self.list.setCurrentItem(it)
        self.list.verticalScrollBar().setValue(top)
        self.list.blockSignals(False)
        self.list.setVisible(bool(profiles))
        self.empty.setVisible(not profiles)
        self._place()

    def update_item(self, pid, role, value):
        for i in range(self.list.count()):
            it = self.list.item(i)
            if it.data(PROFILE)["id"] == pid:
                it.setData(role, value)

    def order(self):
        return [self.list.item(i).data(PROFILE)["id"] for i in range(self.list.count())]
