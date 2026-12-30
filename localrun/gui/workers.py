"""Run slow work in a thread pool so the window stays responsive."""

from __future__ import annotations

import logging
import traceback

from PySide6.QtCore import QObject, QRunnable, QThreadPool, Signal

log = logging.getLogger(__name__)


class WorkerSignals(QObject):
    progress = Signal(int, int, str)
    finished = Signal(object)
    failed = Signal(str)


class Worker(QRunnable):
    """Runs fn(*args, **kwargs) in a pool thread. If with_progress is True,
    fn receives progress=callable(done, total, label)."""

    def __init__(self, fn, *args, with_progress: bool = False, **kwargs):
        super().__init__()
        self.setAutoDelete(False)
        self.fn, self.args, self.kwargs = fn, args, kwargs
        self.with_progress = with_progress
        self.signals = WorkerSignals()

    def run(self) -> None:
        try:
            if self.with_progress:
                self.kwargs["progress"] = self.signals.progress.emit
            result = self.fn(*self.args, **self.kwargs)
        except Exception:  # noqa: BLE001
            tb = traceback.format_exc()
            log.error("worker failed:\n%s", tb)
            self.signals.failed.emit(tb)
            return
        self.signals.finished.emit(result)


class WorkerHost:
    """Keeps Python references to running workers until they finish."""

    def __init__(self):
        self._running: set[Worker] = set()
        self.pool = QThreadPool.globalInstance()

    def start(self, worker: Worker, on_done=None, on_fail=None, on_progress=None) -> Worker:
        self._running.add(worker)

        def _cleanup(*_):
            self._running.discard(worker)

        if on_progress:
            worker.signals.progress.connect(on_progress)
        if on_done:
            worker.signals.finished.connect(on_done)
        if on_fail:
            worker.signals.failed.connect(on_fail)
        worker.signals.finished.connect(_cleanup)
        worker.signals.failed.connect(_cleanup)
        self.pool.start(worker)
        return worker
