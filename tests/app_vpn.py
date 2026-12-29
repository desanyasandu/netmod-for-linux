"""Uses the app itself in VPN mode; started by vpn_test.sh."""

import os
import subprocess
import sys
import time

from PyQt6.QtCore import Qt
from PyQt6.QtTest import QTest
from PyQt6.QtWidgets import QApplication

from netmod_gui import app as A
from netmod_gui.store import Store

link, url, direct, proxy = sys.argv[1:]
qapp = QApplication(["netmod"])
qapp.setQuitOnLastWindowClosed(False)


def wait(what, cond, seconds=20):
    end = time.monotonic() + seconds
    while not cond():
        if time.monotonic() > end:
            print("FAIL  timed out:", what, "| state", w.state, "|", w.banner_text.text())
            w.quit()
            sys.exit(1)
        QTest.qWait(20)
    print("ok   ", what)


def seen():
    return subprocess.run(["curl", "-4sS", "--max-time", "5", url], capture_output=True, text=True).stdout


store = Store()
store.core.update(mode="vpn")
store.gui["tray"] = False
w = A.Window(qapp, store)
w.show()
wait("the app starts", lambda: w.core.info)
wait("VPN mode is available", lambda: not w.core.info.get("vpn_problem"))
w.do_import({"text": link})
wait("the link is imported", lambda: len(store.profiles) == 1)
store.selected = store.profiles[0]["id"]
w.refresh()
for n in range(2):
    QTest.mouseClick(w.home.button, Qt.MouseButton.LeftButton)
    wait("connected", lambda: w.state["state"] == "connected")
    wait("web goes through the tunnel", lambda: seen() == proxy)
    if os.environ.get("SHOT"):
        QTest.qWait(1500)
        w.grab().save(os.environ["SHOT"])
    if n == 0:
        QTest.mouseClick(w.home.button, Qt.MouseButton.LeftButton)
        wait("disconnected", lambda: w.state["state"] == "stopped")
        wait("direct web again", lambda: seen() == direct)
w.quit()  # while connected
wait("quitting disconnects", lambda: seen() == direct)
print("done")
