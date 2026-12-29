"""Runs netmod-core and talks to it, one JSON object per line."""

import json
import os
import shutil
import sys

from PyQt6.QtCore import QObject, QProcess, QTimer, pyqtSignal


def core_path():
    name = "netmod-core.exe" if sys.platform == "win32" else "netmod-core"
    here = os.path.dirname(os.path.abspath(__file__))
    for p in (os.environ.get("NETMOD_CORE"), "/usr/lib/netmod/" + name, os.path.join(here, "..", name)):
        if p and os.path.isfile(p):
            return os.path.abspath(p)
    return shutil.which(name) or name


class Core(QObject):
    notified = pyqtSignal(str, object)
    ready = pyqtSignal(dict)
    crashed = pyqtSignal(str)

    def __init__(self, parent=None):
        super().__init__(parent)
        self._next = 0
        self._waiting = {}
        self._buf = b""
        self._closing = False
        self._starts = 0
        self.info = {}
        self.proc = QProcess(self)
        self.proc.readyReadStandardOutput.connect(self._read)
        self.proc.readyReadStandardError.connect(
            lambda: sys.stderr.write(bytes(self.proc.readAllStandardError()).decode("utf-8", "replace")))
        self.proc.finished.connect(self._finished)
        self.proc.errorOccurred.connect(self._error)

    def start(self):
        self._buf = b""
        self.proc.start(core_path(), ["serve"])
        self.call("info", {}, self._got_info)

    def _got_info(self, info):
        self.info = info
        self._starts = 0
        self.ready.emit(info)

    def call(self, method, params=None, ok=None, fail=None):
        """Calls ok(result) or fail(message, code) later."""
        if self.proc.state() == QProcess.ProcessState.NotRunning:
            if fail:
                QTimer.singleShot(0, lambda: fail("the core is not running", ""))
            return
        self._next += 1
        self._waiting[self._next] = (ok, fail)
        self.proc.write(json.dumps({"id": self._next, "method": method, "params": params or {}}).encode() + b"\n")

    def _read(self):
        self._buf += bytes(self.proc.readAllStandardOutput())
        *lines, self._buf = self._buf.split(b"\n")
        for line in lines:
            try:
                m = json.loads(line)
            except ValueError:
                continue
            if "event" in m:
                self.notified.emit(m["event"], m.get("data"))
                continue
            ok, fail = self._waiting.pop(m.get("id"), (None, None))
            if m.get("error"):
                if fail:
                    fail(m["error"].get("message", "failed"), m["error"].get("code", ""))
            elif ok:
                ok(m.get("result"))

    def _error(self, err):
        if err == QProcess.ProcessError.FailedToStart:
            self._fail_all("cannot start netmod-core")
            self.crashed.emit("Cannot start netmod-core (%s)" % core_path())

    def _finished(self, code, _status):
        self._fail_all("the core stopped")
        if self._closing:
            return
        self._starts += 1
        self.crashed.emit("The core stopped unexpectedly (code %d)" % code)
        # A killed core cannot undo its routes and firewall rules itself.
        clean = QProcess(self)
        clean.finished.connect(lambda *_: self.start() if self._starts < 4 and not self._closing else None)
        clean.start(core_path(), ["cleanup"])

    def _fail_all(self, msg):
        waiting, self._waiting = self._waiting, {}
        for _ok, fail in waiting.values():
            if fail:
                fail(msg, "")

    def stop(self):
        """Closing its input makes the core disconnect and restore the network."""
        self._closing = True
        if self.proc.state() != QProcess.ProcessState.NotRunning:
            self.proc.closeWriteChannel()
            if not self.proc.waitForFinished(8000):
                self.proc.terminate()
                self.proc.waitForFinished(2000)
