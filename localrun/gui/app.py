"""Application start-up: Administrator check, platform gate, main window."""

from __future__ import annotations

import logging
import sys

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QApplication, QDialog, QLabel, QMessageBox, QProgressBar,
                               QVBoxLayout)

from localrun import APP_NAME, __version__, paths
from localrun.checks import platform
from localrun.checks.models import Status
from localrun.config import load_config
from localrun.gui.workers import Worker, WorkerHost

log = logging.getLogger(__name__)


def setup_logging() -> None:
    paths.LOG_DIR.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        handlers=[logging.FileHandler(paths.LOG_DIR / "localrun.log", encoding="utf-8"),
                  logging.StreamHandler(sys.stderr)],
    )


class GateDialog(QDialog):
    """Runs the platform checks (Windows, Administrator, VM, FLARE-VM)
    before anything else is shown."""

    def __init__(self, cfg):
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} - checking platform")
        self.setWindowFlag(Qt.WindowContextHelpButtonHint, False)
        self.results = []
        lay = QVBoxLayout(self)
        lay.addWidget(QLabel("Checking Windows, Administrator rights, virtual machine and FLARE-VM..."))
        bar = QProgressBar()
        bar.setRange(0, 0)
        lay.addWidget(bar)
        self.resize(460, 90)
        self.host = WorkerHost()
        self.host.start(Worker(platform.run_platform_gate, cfg), on_done=self._done, on_fail=self._fail)

    def _done(self, results):
        self.results = results
        failed = [r for r in results if r.status != Status.READY]
        if not failed:
            self.accept()
            return
        text = "\n\n".join(f"{r.name}: {r.status.value}\n{r.detail}" for r in failed)
        QMessageBox.critical(self, APP_NAME,
                             f"{APP_NAME} runs only as Administrator inside a FLARE-VM virtual machine.\n\n{text}")
        self.reject()

    def _fail(self, tb: str):
        QMessageBox.critical(self, APP_NAME, f"The platform check crashed:\n\n{tb[-2000:]}")
        self.reject()


def main() -> int:
    setup_logging()
    log.info("%s %s starting", APP_NAME, __version__)
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)

    try:
        cfg = load_config()
    except Exception as exc:  # noqa: BLE001
        QMessageBox.critical(None, APP_NAME, f"Cannot read the config files in {paths.CONFIG_DIR}:\n\n{exc}")
        return 1

    if not platform.is_admin():
        answer = QMessageBox.question(
            None, APP_NAME,
            f"{APP_NAME} must run as Administrator.\n\nRestart it as Administrator now?",
            QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes)
        if answer == QMessageBox.Yes and platform.relaunch_as_admin():
            return 0
        QMessageBox.critical(None, APP_NAME, f"{APP_NAME} was not started as Administrator. Exiting.")
        return 1

    gate = GateDialog(cfg)
    if gate.exec() != QDialog.Accepted:
        return 1

    from localrun.gui.main_window import MainWindow

    window = MainWindow(cfg, platform_results=gate.results)
    window.show()
    window.run_checks()
    return app.exec()
