"""Colours, style sheet and icons."""

import os

from PyQt6.QtCore import QByteArray, QRectF, Qt
from PyQt6.QtGui import QColor, QIcon, QPainter, QPalette, QPixmap
from PyQt6.QtSvg import QSvgRenderer
from PyQt6.QtWidgets import QApplication

LIGHT = dict(bg="#F4F4F5", surface="#FFFFFF", raised="#FFFFFF", text="#25272A", sub="#64686D", line="#DDDEE1", hover="#ECECEE",
             accent="#C8431D", fill="#D64A25", on_fill="#FFFFFF", good="#1E7F43", warn="#9A6200", bad="#C22F2F")
DARK = dict(bg="#1F2022", surface="#292A2D", raised="#323437", text="#ECEDEE", sub="#A6A9AE", line="#3D3F43", hover="#36383C",
            accent="#FF8567", fill="#D64A25", on_fill="#FFFFFF", good="#6CCB8B", warn="#E8B04C", bad="#FF8A80")

colors = dict(LIGHT)
ASSETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "assets").replace("\\", "/")

# 24x24 line icons.
_ICONS = {
    "home": '<path d="M3.5 11 12 4l8.5 7M6 9.5V20h4.5v-5.5h3V20H18V9.5"/>',
    "log": '<path d="M6 3.5h8.5L19 8v12.5H6zM14 3.5V8.500h5M9 12.500h7M9 16h7"/>',
    "map": '<path d="M12 21s6.500-6.100 6.500-11A6.500 6.500 0 0 0 5.500 10c0 4.900 6.500 11 6.500 11z"/><circle cx="12" cy="10" r="2.300"/>',
    "dns": '<rect x="4" y="4.500" width="16" height="6" rx="1.500"/><rect x="4" y="13.500" width="16" height="6" rx="1.500"/><path d="M7.500 7.500h.01M7.500 16.500h.01M11 7.500h5.500M11 16.500h5.500"/>',
    "check": '<circle cx="11" cy="11" r="6.500"/><path d="m20 20-4.200-4.200M8.300 11l2 2 3.500-3.800"/>',
    "terminal": '<rect x="3.500" y="5" width="17" height="14" rx="2"/><path d="m7 9.500 3 2.500-3 2.500M12.500 15H17"/>',
    "heart": '<path d="M12 20s-7.500-4.600-7.500-10A4.200 4.200 0 0 1 12 7.300 4.200 4.200 0 0 1 19.500 10C19.500 15.400 12 20 12 20z"/>',
    "wifi": '<path d="M4 10a12 12 0 0 1 16 0M7 13.300a7.500 7.500 0 0 1 10 0M10 16.500a3.200 3.200 0 0 1 4 0M12 19.500h.01"/>',
    "settings": '<circle cx="12" cy="12" r="3"/><path d="M12 3.500v2.700M12 17.800v2.700M3.500 12h2.700M17.800 12h2.700M6 6l1.900 1.900M16.100 16.100 18 18M18 6l-1.900 1.900M7.900 16.100 6 18"/>',
    "info": '<circle cx="12" cy="12" r="8.500"/><path d="M12 11v5.500M12 7.800h.01"/>',
    "add": '<circle cx="12" cy="12" r="8.500"/><path d="M12 8v8M8 12h8"/>',
    "qr": '<path d="M4 8.500V4h4.500M15.500 4H20v4.500M20 15.500V20h-4.500M8.500 20H4v-4.500"/><rect x="8" y="8" width="8" height="8"/>',
    "more": '<path d="M12 5.500h.01M12 12h.01M12 18.500h.01" stroke-width="2.800"/>',
    "share": '<circle cx="17.500" cy="5.500" r="2.500"/><circle cx="6.500" cy="12" r="2.500"/><circle cx="17.500" cy="18.500" r="2.500"/><path d="m8.700 10.700 6.600-3.900M8.700 13.300l6.600 3.900"/>',
    "edit": '<path d="M4.500 19.500 5.500 15 16 4.500l3.500 3.500L9 18.500z"/>',
    "delete": '<path d="M5 7h14M9.500 7V4.500h5V7M7 7l.8 12.500h8.400L17 7M10.300 10.500v5.500M13.700 10.500v5.500"/>',
    "play": '<path d="M8 5.500v13l11-6.500z" fill="{c}"/>',
    "stop": '<rect x="7" y="7" width="10" height="10" rx="1" fill="{c}"/>',
    "timer": '<circle cx="12" cy="13.500" r="7"/><path d="M12 9.500v4l2.500 1.500M9.500 3.500h5"/>',
    "copy": '<rect x="8.500" y="8.500" width="11" height="11" rx="1.500"/><path d="M15.500 8.500v-4h-11v11h4"/>',
    "menu": '<path d="M4 7h16M4 12h16M4 17h16"/>',
    "refresh": '<path d="M19 12a7 7 0 1 1-2.200-5.100M19.500 4v4h-4"/>',
    "lock": '<rect x="6" y="11" width="12" height="8.500" rx="1.500"/><path d="M8.500 11V8a3.500 3.500 0 0 1 7 0v3"/>',
    "folder": '<path d="M3.500 6.500h6l2 2.500h9v10h-17z"/>',
}

# The app's own mark: a tunnel with a signal passing through.
LOGO = ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="15" fill="{bg}"/>'
        '<g fill="none" stroke="#fff" stroke-width="5" stroke-linecap="round"><path d="M15 47V32a17 17 0 0 1 34 0v15"/>'
        '<path d="M25 47V33a7 7 0 0 1 14 0v14"/></g></svg>')


def render(svg, size):
    ratio = QApplication.instance().devicePixelRatio() if QApplication.instance() else 1
    pm = QPixmap(int(size * ratio), int(size * ratio))
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    QSvgRenderer(QByteArray(svg.encode())).render(p, QRectF(pm.rect()))
    p.end()
    pm.setDevicePixelRatio(ratio)
    return pm


def pixmap(name, color=None, size=22):
    c = color or colors["text"]
    body = _ICONS[name].replace("{c}", c)
    return render('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><g fill="none" stroke="%s" stroke-width="1.700" '
                  'stroke-linecap="round" stroke-linejoin="round">%s</g></svg>' % (c, body), size)


def icon(name, color=None, size=22):
    return QIcon(pixmap(name, color, size))


def logo(state="stopped"):
    bg = {"connected": "#1E8E4E", "stopped": "#D64A25"}.get(state, "#B57A12")
    ic = QIcon()
    for s in (16, 22, 32, 48, 64, 128):
        ic.addPixmap(render(LOGO.format(bg=bg), s))
    return ic


def is_dark(choice):
    if choice in ("light", "dark"):
        return choice == "dark"
    hints = QApplication.styleHints()
    if hasattr(hints, "colorScheme"):  # Qt 6.5
        return hints.colorScheme() == Qt.ColorScheme.Dark
    return False


def apply(app, choice):
    colors.update(DARK if is_dark(choice) else LIGHT)
    c = colors
    pal = QPalette()
    for role, key in ((QPalette.ColorRole.Window, "bg"), (QPalette.ColorRole.WindowText, "text"), (QPalette.ColorRole.Base, "surface"),
                      (QPalette.ColorRole.AlternateBase, "raised"), (QPalette.ColorRole.Text, "text"), (QPalette.ColorRole.Button, "surface"),
                      (QPalette.ColorRole.ButtonText, "text"), (QPalette.ColorRole.Highlight, "fill"), (QPalette.ColorRole.HighlightedText, "on_fill"),
                      (QPalette.ColorRole.ToolTipBase, "raised"), (QPalette.ColorRole.ToolTipText, "text"), (QPalette.ColorRole.PlaceholderText, "sub"),
                      (QPalette.ColorRole.Link, "accent")):
        pal.setColor(role, QColor(c[key]))
    for role in (QPalette.ColorRole.WindowText, QPalette.ColorRole.Text, QPalette.ColorRole.ButtonText):
        pal.setColor(QPalette.ColorGroup.Disabled, role, QColor(c["sub"]))
    app.setPalette(pal)
    app.setStyleSheet(QSS % {**c, "assets": ASSETS, "kind": "dark" if is_dark(choice) else "light"})


QSS = """
QToolTip { background: %(raised)s; color: %(text)s; border: 1px solid %(line)s; padding: 4px; }
#nav { background: %(surface)s; border-right: 1px solid %(line)s; }
#nav QToolButton { border: none; border-left: 3px solid transparent; padding: 9px 10px 9px 11px; text-align: left; }
#nav QToolButton:hover { background: %(hover)s; }
#nav QToolButton:checked { border-left-color: %(accent)s; color: %(accent)s; font-weight: 600; }
#nav QToolButton:focus { background: %(hover)s; }
#bar { background: %(surface)s; border-bottom: 1px solid %(line)s; }
#title { font-size: 17px; font-weight: 600; }
#h2 { font-size: 14px; font-weight: 600; color: %(accent)s; padding-top: 8px; }
#sub { color: %(sub)s; }
#bad { color: %(bad)s; }
#good { color: %(good)s; }
#panel { background: %(surface)s; border: 1px solid %(line)s; border-radius: 8px; }
#banner { background: %(raised)s; border: 1px solid %(line)s; border-left: 4px solid %(warn)s; border-radius: 6px; }
#bar QToolButton, #flat { border: none; border-radius: 6px; padding: 6px; background: transparent; }
#bar QToolButton:hover, #flat:hover { background: %(hover)s; }
#bar QToolButton:focus, #flat:focus { background: %(hover)s; }
QToolButton::menu-indicator { image: none; }
QPushButton { background: %(surface)s; border: 1px solid %(line)s; border-radius: 6px; padding: 7px 16px; min-height: 18px; }
QPushButton:hover { background: %(hover)s; }
QPushButton:focus { border-color: %(accent)s; }
QPushButton:disabled { color: %(sub)s; }
QPushButton#primary, QPushButton:default { background: %(fill)s; border-color: %(fill)s; color: %(on_fill)s; font-weight: 600; }
QPushButton#primary:hover, QPushButton:default:hover { background: %(accent)s; color: %(surface)s; }
QPushButton#primary:disabled { background: %(line)s; border-color: %(line)s; color: %(sub)s; }
#start { background: %(fill)s; border: 2px solid %(fill)s; border-radius: 28px; padding: 0 13px; min-height: 52px; min-width: 26px; color: %(on_fill)s; font-weight: 600; font-size: 15px; }
#start:hover { border-color: %(accent)s; }
#start:focus { border-color: %(text)s; }
#round { background: %(surface)s; border: 1px solid %(line)s; border-radius: 20px; padding: 0 14px; min-height: 38px; }
#round:hover { background: %(hover)s; }
#round:focus { border-color: %(accent)s; }
QLineEdit, QPlainTextEdit, QTextEdit, QSpinBox, QComboBox, QDateEdit { background: %(surface)s; border: 1px solid %(line)s; border-radius: 6px; padding: 6px 8px;
  selection-background-color: %(fill)s; selection-color: %(on_fill)s; }
QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus, QSpinBox:focus, QComboBox:focus, QDateEdit:focus { border-color: %(accent)s; }
QLineEdit:disabled, QSpinBox:disabled, QComboBox:disabled { color: %(sub)s; }
QComboBox::drop-down { border: none; width: 26px; }
QComboBox::down-arrow { image: url(%(assets)s/down-%(kind)s.svg); width: 16px; height: 16px; }
QSpinBox { padding-right: 24px; }
QSpinBox::up-button, QSpinBox::down-button { border: none; width: 22px; background: transparent; }
QSpinBox::up-button:hover, QSpinBox::down-button:hover { background: %(hover)s; }
QSpinBox::up-arrow { image: url(%(assets)s/up-%(kind)s.svg); width: 12px; height: 12px; }
QSpinBox::down-arrow { image: url(%(assets)s/down-%(kind)s.svg); width: 12px; height: 12px; }
QDateEdit::drop-down { border: none; width: 26px; image: url(%(assets)s/down-%(kind)s.svg); }
QCheckBox, QRadioButton { spacing: 8px; padding: 3px 0; }
QCheckBox::indicator, QRadioButton::indicator { width: 16px; height: 16px; border: 1px solid %(sub)s; background: %(surface)s; }
QCheckBox::indicator { border-radius: 4px; } QRadioButton::indicator { border-radius: 9px; }
QCheckBox::indicator:checked { background: %(fill)s; border-color: %(fill)s; image: url(%(assets)s/check.svg); }
QRadioButton::indicator:checked { border: 5px solid %(fill)s; width: 8px; height: 8px; background: #fff; }
QCheckBox::indicator:focus, QRadioButton::indicator:focus { border-color: %(accent)s; }
QCheckBox::indicator:disabled { border-color: %(line)s; }
QComboBox QAbstractItemView { background: %(raised)s; border: 1px solid %(line)s; outline: none; }
QListWidget { background: transparent; border: none; outline: none; }
QScrollArea { border: none; background: transparent; }
QScrollArea > QWidget > QWidget { background: transparent; }
QMenu { background: %(raised)s; border: 1px solid %(line)s; padding: 5px; }
QMenu::item { padding: 7px 26px 7px 12px; border-radius: 4px; }
QMenu::item:selected { background: %(hover)s; }
QMenu::item:disabled { color: %(sub)s; }
QMenu::separator { height: 1px; background: %(line)s; margin: 5px 6px; }
QMenuBar { background: %(surface)s; } QMenuBar::item:selected { background: %(hover)s; }
QDialogButtonBox { dialogbuttonbox-buttons-have-icons: 0; }
QAbstractScrollArea::corner { background: transparent; border: none; }
QScrollBar:horizontal { background: transparent; height: 10px; margin: 0; }
QScrollBar::handle:horizontal { background: %(line)s; border-radius: 4px; min-width: 28px; margin: 1px; }
QScrollBar:vertical { background: transparent; width: 10px; margin: 0; }
QScrollBar::handle:vertical { background: %(line)s; border-radius: 4px; min-height: 28px; margin: 1px; }
QScrollBar::handle:vertical:hover { background: %(sub)s; }
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page { background: none; border: none; height: 0; width: 0; }
"""
