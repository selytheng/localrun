"""Main window: startup checks (STEP 1), file picker (STEP 2), static
scan and evasion check (STEP 3 / 3B) with the Run now and Exit buttons, the
STEP 4 warning, the live run (STEP 5 / 6), the results (STEP 7) and the
report (STEP 8)."""

from __future__ import annotations

import html
import logging
import os
import re
import shutil
import sys
import time
import uuid
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QBrush, QColor, QFont, QGuiApplication
from PySide6.QtWidgets import (QApplication, QCheckBox, QDoubleSpinBox, QFileDialog, QFormLayout, QFrame, QHBoxLayout,
                               QHeaderView, QInputDialog, QLabel, QLineEdit, QMainWindow, QMessageBox,
                               QPlainTextEdit, QProgressBar, QPushButton, QSplitter, QTabWidget, QTextBrowser, QTreeWidget,
                               QTreeWidgetItem, QVBoxLayout, QWidget)

from localrun import APP_NAME, __version__
from localrun.checks import documents, fixes
from localrun.checks.models import CheckReport, CheckResult, Group, Status
from localrun.checks.runner import run_all_checks
from localrun.run import plan as launch_plan
from localrun.run.prechecks import msix_trust_note
from localrun.run.session import RUNNING, RunSession
from localrun.util import proc
from localrun.static_scan import container, intake, render
from localrun.static_scan.analysis import lnk_fields
from localrun.static_scan.scanner import StaticScanner, tool_paths_from
from localrun.static_scan.filetype import OFFICE_APPS, SCAN_ONLY_KINDS, SCRIPT_EXTENSIONS, SUPPORTED_EXTENSIONS
from localrun.gui.container_dialog import ContainerDialog, shown_name
from localrun.gui.run_dialog import RunDialog
from localrun.gui.results_tab import ResultsTab
from localrun.gui.run_tab import RunTab
from localrun.gui.workers import Worker, WorkerHost

log = logging.getLogger(__name__)

STATUS_COLORS = {
    Status.READY: "#1b7f3b",
    Status.MISSING: "#c26a00",
    Status.BROKEN: "#b00020",
    Status.INFO: "#555555",
    Status.SKIPPED: "#808080",
}
NETWORK_COLORS = {"Isolated": "#1b7f3b", "Simulated": "#1f5fbf", "Real internet": "#b00020"}
DOC_APP_FOR_TYPE = {kind: f"office_{app.lower()}" for app, kinds in OFFICE_APPS.items() for kind in kinds}
DOC_APP_FOR_TYPE["pdf"] = "pdf_reader"


class MainWindow(QMainWindow):
    def __init__(self, cfg, platform_results=None):
        super().__init__()
        self.cfg = cfg
        self.report: CheckReport | None = None
        self.sample: intake.Intake | None = None
        self.scanner: StaticScanner | None = None
        self.scanning = False
        self.host = WorkerHost()
        self.busy = False
        self.session: RunSession | None = None
        self.run_used = False          # a sample already ran in this VM session
        self.run_warned = False
        self.stopping = False
        self.setWindowTitle(f"{APP_NAME} {__version__} - FLARE-VM malware analysis sandbox")
        self.resize(1200, 800)
        self._build()
        if platform_results:
            self._show_report(CheckReport(list(platform_results)), partial=True)

    # ------------------------------------------------------------------ UI
    def _build(self):
        central = QWidget()
        root = QVBoxLayout(central)

        top = QHBoxLayout()
        title = QLabel(f"<b>{APP_NAME}</b> &nbsp; startup checks, static scan, evasion check, run, "
                       "detections and report")
        title.setTextFormat(Qt.RichText)
        top.addWidget(title)
        top.addStretch(1)
        self.network_label = QLabel("Network: checking...")
        self.network_label.setTextFormat(Qt.RichText)
        top.addWidget(self.network_label)
        self.btn_check = QPushButton("Check again")
        self.btn_check.clicked.connect(self.run_checks)
        top.addWidget(self.btn_check)
        self.btn_select = QPushButton("Select file...")
        self.btn_select.setEnabled(False)
        self.btn_select.clicked.connect(self.select_file)
        top.addWidget(self.btn_select)
        root.addLayout(top)

        prog = QHBoxLayout()
        self.progress = QProgressBar()
        self.progress.setVisible(False)
        self.progress_label = QLabel("")
        prog.addWidget(self.progress, 1)
        prog.addWidget(self.progress_label, 2)
        root.addLayout(prog)

        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_checks_tab(), "1. Startup checks")
        self.tabs.addTab(self._build_sample_tab(), "2. Sample")
        self.tabs.addTab(self._build_scan_tab(), "3. Static scan")
        self.run_tab = RunTab(self.stop_run)
        self.tabs.addTab(self.run_tab, "4. Run")
        self.results_tab = ResultsTab()
        self.tabs.addTab(self.results_tab, "5. Results")
        self.run_timer = QTimer(self)
        self.run_timer.setInterval(1000)
        self.run_timer.timeout.connect(self._run_tick)
        root.addWidget(self.tabs, 1)

        self.gate_label = QLabel("")
        self.gate_label.setTextFormat(Qt.RichText)
        self.gate_label.setWordWrap(True)
        self.gate_label.setFrameShape(QFrame.StyledPanel)
        root.addWidget(self.gate_label)
        self.setCentralWidget(central)

    def _build_checks_tab(self) -> QWidget:
        splitter = QSplitter(Qt.Vertical)
        self.tree = QTreeWidget()
        self.tree.setColumnCount(5)
        self.tree.setHeaderLabels(["Status", "Item", "Source", "Version", "Path"])
        for col in range(4):
            self.tree.header().setSectionResizeMode(col, QHeaderView.ResizeToContents)
        self.tree.header().setStretchLastSection(True)
        self.tree.currentItemChanged.connect(self._on_select_item)
        splitter.addWidget(self.tree)

        box = QWidget()
        lay = QVBoxLayout(box)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        mono = QFont("Consolas")
        mono.setStyleHint(QFont.Monospace)
        self.details.setFont(mono)
        lay.addWidget(self.details, 1)
        btns = QHBoxLayout()
        self.btn_copy = QPushButton("Copy install command")
        self.btn_copy.clicked.connect(self._copy_install)
        self.btn_browse = QPushButton("Browse...")
        self.btn_browse.setToolTip("Set this tool's path by hand if it was not found")
        self.btn_browse.clicked.connect(self._browse)
        self.btn_reset = QPushButton("Clear Browse path")
        self.btn_reset.clicked.connect(self._reset_path)
        self.btn_fix = QPushButton("Fix...")
        self.btn_fix.clicked.connect(self._fix)
        self.btn_skip = QPushButton("Skip (not needed)")
        self.btn_skip.setToolTip("Optional document apps only: mark as not needed on this VM")
        self.btn_skip.clicked.connect(self._toggle_skip)
        for b in (self.btn_copy, self.btn_browse, self.btn_reset, self.btn_fix, self.btn_skip):
            b.setEnabled(False)
            btns.addWidget(b)
        btns.addStretch(1)
        lay.addLayout(btns)
        splitter.addWidget(box)
        splitter.setSizes([520, 220])
        return splitter

    def _build_sample_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        self.sample_hint = QLabel("No file selected. \"Select file\" is enabled when every Platform, System "
                                  "and Static tool check is Ready.")
        self.sample_hint.setWordWrap(True)
        lay.addWidget(self.sample_hint)
        form = QFormLayout()
        self.fields = {}
        for key, label in (("original", "Selected file"), ("working", "Working copy"), ("size", "Size"),
                           ("sha256", "SHA256"), ("ext", "Extension"), ("detected", "Detected type"),
                           ("effective", "Treated as"), ("runnow", "Run tools for this file")):
            val = QLabel("-")
            val.setTextInteractionFlags(Qt.TextSelectableByMouse)
            val.setWordWrap(True)
            val.setTextFormat(Qt.PlainText)
            form.addRow(f"{label}:", val)
            self.fields[key] = val
        lay.addLayout(form)
        self.warn_box = QLabel("")
        self.warn_box.setWordWrap(True)
        self.warn_box.setTextFormat(Qt.PlainText)
        self.warn_box.setStyleSheet("background:#fff4ce; border:1px solid #d8b500; padding:6px;")
        self.warn_box.setVisible(False)
        lay.addWidget(self.warn_box)
        nxt = QHBoxLayout()
        self.btn_scan = QPushButton("Scan again")
        self.btn_scan.setEnabled(False)
        self.btn_scan.setToolTip("Run the whole static scan and evasion check again. The file is not executed.")
        self.btn_scan.clicked.connect(lambda: self.start_scan())
        nxt.addWidget(self.btn_scan)
        nxt.addWidget(QLabel("The static scan starts by itself after a file is selected (tab 3)."))
        nxt.addStretch(1)
        lay.addLayout(nxt)
        lay.addStretch(1)
        return w

    def _build_scan_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        self.scan_banner = QLabel("No scan yet. Select a file first.")
        self.scan_banner.setTextFormat(Qt.RichText)
        self.scan_banner.setWordWrap(True)
        lay.addWidget(self.scan_banner)

        self.results = QTextBrowser()
        self.results.setOpenLinks(False)
        self.results.setOpenExternalLinks(False)

        # Live view: every step with its status and time, plus the scan log.
        live = QSplitter(Qt.Horizontal)
        self.step_table = QTreeWidget()
        self.step_table.setRootIsDecorated(False)
        self.step_table.setHeaderLabels(["Step", "Status", "Time", "Timeout"])
        for col in range(4):
            self.step_table.header().setSectionResizeMode(col, QHeaderView.ResizeToContents)
        live.addWidget(self.step_table)
        self.scan_log = QPlainTextEdit()
        self.scan_log.setReadOnly(True)
        mono = QFont("Consolas")
        mono.setStyleHint(QFont.Monospace)
        self.scan_log.setFont(mono)
        self.scan_log.setPlaceholderText("Scan log")
        live.addWidget(self.scan_log)
        live.setSizes([420, 900])

        self.scan_split = QSplitter(Qt.Vertical)
        self.scan_split.addWidget(self.results)
        self.scan_split.addWidget(live)
        self.scan_split.setSizes([520, 200])
        lay.addWidget(self.scan_split, 1)

        self.live_timer = QTimer(self)
        self.live_timer.setInterval(1000)
        self.live_timer.timeout.connect(self._refresh_live)

        # Failure box: shown when a tool failed or timed out.
        self.fail_box = QFrame()
        self.fail_box.setObjectName("failBox")
        self.fail_box.setStyleSheet("#failBox { background:#fde7e9; border:1px solid #b00020; }")
        fl = QHBoxLayout(self.fail_box)
        self.fail_label = QLabel("")
        self.fail_label.setWordWrap(True)
        self.fail_label.setTextFormat(Qt.PlainText)
        fl.addWidget(self.fail_label, 1)
        fl.addWidget(QLabel("Timeout x"))
        self.timeout_factor = QDoubleSpinBox()
        self.timeout_factor.setRange(1.0, 10.0)
        self.timeout_factor.setSingleStep(0.5)
        self.timeout_factor.setValue(2.0)
        self.timeout_factor.setToolTip("Multiply the timeouts from config.yaml for the retried steps")
        fl.addWidget(self.timeout_factor)
        self.btn_retry = QPushButton("Retry failed steps")
        self.btn_retry.clicked.connect(self.retry_scan)
        fl.addWidget(self.btn_retry)
        self.btn_retry_quick = QPushButton("Retry in quick mode")
        self.btn_retry_quick.setToolTip("capa is skipped and FLOSS extracts static strings only. Fast, but the "
                                        "evasion check is then limited and the verdict is never \"No threats found\".")
        self.btn_retry_quick.clicked.connect(lambda: self.retry_scan(quick=True))
        fl.addWidget(self.btn_retry_quick)
        self.fail_box.setVisible(False)
        lay.addWidget(self.fail_box)

        self.chk_evasion = QCheckBox("This file may hide its behavior in a VM")
        self.chk_limited = QCheckBox("I understand the evasion check could not see inside this file")
        for c in (self.chk_evasion, self.chk_limited):
            c.setVisible(False)
            c.toggled.connect(lambda _=False: self._update_run_now())
            lay.addWidget(c)

        bottom = QHBoxLayout()
        self.run_reason = QLabel("")
        self.run_reason.setWordWrap(True)
        self.run_reason.setTextFormat(Qt.RichText)
        bottom.addWidget(self.run_reason, 1)
        self.btn_run_now = QPushButton("Run now")
        self.btn_run_now.setEnabled(False)
        self.btn_run_now.clicked.connect(self.run_now)
        self.btn_exit = QPushButton("Exit")
        self.btn_exit.clicked.connect(self.exit_app)
        bottom.addWidget(self.btn_run_now)
        bottom.addWidget(self.btn_exit)
        lay.addLayout(bottom)
        return w

    # ------------------------------------------------------------- checks
    def _set_busy(self, busy: bool, text: str = ""):
        self.busy = busy
        run_active = self.session is not None and self.session.active
        self.btn_check.setEnabled(not busy and not run_active)
        self.progress.setVisible(busy)
        self.progress_label.setText(text)
        self._update_gates()
        self._update_run_now()

    def run_checks(self):
        if self.busy:
            return
        self._set_busy(True, "Checking tools (each one is started for real; this can take a minute)...")
        self.progress.setRange(0, 0)
        self.host.start(Worker(run_all_checks, self.cfg, with_progress=True),
                        on_done=self._checks_done, on_fail=self._worker_failed,
                        on_progress=self._checks_progress)

    def _checks_progress(self, done: int, total: int, label: str):
        self.progress.setRange(0, total)
        self.progress.setValue(done)
        self.progress_label.setText(f"Checked: {label} ({done}/{total})")

    def _checks_done(self, report: CheckReport):
        self._set_busy(False)
        self._show_report(report)
        if not report.platform_ok:
            QMessageBox.critical(self, APP_NAME, "A platform check failed. LocalRun runs only as Administrator "
                                                 "inside FLARE-VM. Everything is disabled.")

    def _worker_failed(self, tb: str):
        self._set_busy(False)
        QMessageBox.critical(self, APP_NAME, f"Internal error:\n\n{tb[-3000:]}")

    def _show_report(self, report: CheckReport, partial: bool = False):
        self.report = None if partial else report
        self.tree.clear()
        for group in Group:
            items = report.in_group(group)
            if not items:
                continue
            ready = sum(1 for r in items if r.status in (Status.READY, Status.INFO))
            skipped = sum(1 for r in items if r.status == Status.SKIPPED)
            count = f"{ready}/{len(items) - skipped} ready" + (f", {skipped} skipped" if skipped else "")
            parent = QTreeWidgetItem(["", f"{group.value}   ({count})", "", "", ""])
            f = parent.font(1)
            f.setBold(True)
            parent.setFont(1, f)
            self.tree.addTopLevelItem(parent)
            for r in items:
                status_text = r.status.value if r.id != "network" else r.version
                child = QTreeWidgetItem([status_text, r.name, r.extra.get("source", ""),
                                         r.version if r.id != "network" else "", r.path])
                color = NETWORK_COLORS.get(r.version) if r.id == "network" else STATUS_COLORS[r.status]
                child.setForeground(0, QBrush(QColor(color or "#555555")))
                bold = child.font(0)
                bold.setBold(True)
                child.setFont(0, bold)
                child.setData(0, Qt.UserRole, r)
                parent.addChild(child)
        self.tree.expandAll()
        state = report.network_state
        color = NETWORK_COLORS.get(state, "#555555")
        self.network_label.setText(f"Network: <b style='color:{color}'>{html.escape(state)}</b>")
        if self.sample is not None and self.report is not None:
            self.fields["runnow"].setText(self._run_now_text(self.sample.type_check.effective_type))
        self._update_gates()
        self._update_run_now()

    def _update_gates(self):
        r = self.report
        if r is None:
            self.btn_select.setEnabled(False)
            self.gate_label.setText("Checks running...")
            return
        select_ok = r.select_file_allowed and not self.busy and not self.run_used
        self.btn_select.setEnabled(select_ok)
        blockers = r.not_ready(Group.PLATFORM, Group.SYSTEM, Group.STATIC)
        run_blockers = r.not_ready(Group.RUN)

        def names(items):
            return ", ".join(html.escape(i.name) for i in items)

        lines = []
        if blockers:
            lines.append(f"<b style='color:#b00020'>Select file is disabled.</b> Install or fix first: "
                         f"{names(blockers)}. Then press <b>Check again</b>.")
            self.btn_select.setToolTip("Not ready: " + ", ".join(i.name for i in blockers))
        elif self.run_used:
            lines.append("<b>Select file is disabled:</b> a sample already ran in this VM. Revert the VM to the "
                         "clean snapshot and start LocalRun again.")
        else:
            lines.append("<b style='color:#1b7f3b'>Select file is enabled.</b>")
            self.btn_select.setToolTip("")
        if run_blockers:
            lines.append(f"<b style='color:#b00020'>Run now will be blocked</b> until these are Ready: "
                         f"{names(run_blockers)}.")
        else:
            lines.append("<b style='color:#1b7f3b'>All run tools are Ready.</b>")
        skipped_docs = [x for x in r.in_group(Group.DOCUMENT) if x.status == Status.SKIPPED]
        if skipped_docs:
            lines.append(f"<span style='color:#808080'>Skipped (not needed): {names(skipped_docs)}. Their file "
                         "types can be selected and scanned, but not run.</span>")
        missing_docs = [x for x in r.in_group(Group.DOCUMENT) if x.status not in (Status.READY, Status.SKIPPED)]
        if missing_docs:
            lines.append(f"Document apps missing ({names(missing_docs)}): Run now is blocked only for those "
                         "file types.")
        self.gate_label.setText("<br>".join(lines))

    # --------------------------------------------------- details & actions
    def _current_result(self) -> CheckResult | None:
        item = self.tree.currentItem()
        return item.data(0, Qt.UserRole) if item else None

    def _on_select_item(self, *_):
        r = self._current_result()
        if r is None:
            self.details.setPlainText("")
            for b in (self.btn_copy, self.btn_browse, self.btn_reset, self.btn_fix, self.btn_skip):
                b.setEnabled(False)
            return
        text = [f"{r.name}", f"Status:  {r.status.value}"]
        if r.path:
            text.append(f"Path:    {r.path}")
        if r.extra.get("source"):
            text.append(f"Source:  {r.extra['source']}")
        if r.version:
            text.append(f"Version: {r.version}")
        if r.install:
            text.append(f"Install: {r.install}")
        if r.fix:
            text.append(f"Fix available: {r.fix.label}")
        text += ["", r.detail]
        self.details.setPlainText("\n".join(text))
        self.btn_copy.setEnabled(bool(r.install))
        self.btn_browse.setEnabled(r.browsable and not self.busy)
        self.btn_reset.setEnabled(r.browsable and bool(self.cfg.tool_path(r.id)) and not self.busy)
        self.btn_fix.setEnabled(r.fix is not None and not self.busy)
        is_doc = r.group == Group.DOCUMENT
        self.btn_skip.setText("Don't skip" if r.status == Status.SKIPPED else "Skip (not needed)")
        self.btn_skip.setEnabled(is_doc and not self.busy)
        if r.status == Status.SKIPPED:
            self.btn_browse.setEnabled(False)

    def _copy_install(self):
        r = self._current_result()
        if r and r.install:
            QGuiApplication.clipboard().setText(r.install)
            self.progress_label.setText("Install command copied to the clipboard.")

    def _browse(self):
        r = self._current_result()
        if not r:
            return
        path, _ = QFileDialog.getOpenFileName(self, f"Select {r.name}", "",
                                              "Programs (*.exe *.py);;All files (*)")
        if path:
            self.cfg.save_tool_path(r.id, path.replace("/", "\\"))
            self.run_checks()

    def _reset_path(self):
        r = self._current_result()
        if r:
            self.cfg.save_tool_path(r.id, None)
            self.run_checks()

    def _fix(self):
        r = self._current_result()
        if not r or not r.fix:
            return
        answer = QMessageBox.question(self, r.fix.label, f"{r.fix.explanation}\n\nDo this now?",
                                      QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if answer != QMessageBox.Yes:
            return
        self._set_busy(True, f"Applying: {r.fix.label}...")
        self.progress.setRange(0, 0)

        def done(result):
            ok, msg = result
            self._set_busy(False)
            (QMessageBox.information if ok else QMessageBox.warning)(self, r.fix.label, msg)
            self.run_checks()

        self.host.start(Worker(fixes.apply_fix, self.cfg, r), on_done=done, on_fail=self._worker_failed)

    def _toggle_skip(self):
        r = self._current_result()
        if not r or r.group != Group.DOCUMENT or self.report is None:
            return
        if r.status == Status.SKIPPED:
            ids = [r.id]
            suite = r.extra.get("suite")
            same = [x for x in self.report.in_group(Group.DOCUMENT)
                    if suite and x.extra.get("suite") == suite and x.status == Status.SKIPPED and x.id != r.id]
            if same:
                box = QMessageBox(self)
                box.setWindowTitle("Don't skip")
                box.setText(f"Check for {suite} again?")
                all_btn = box.addButton(f"All of {suite}", QMessageBox.AcceptRole)
                box.addButton(f"Only {r.name}", QMessageBox.AcceptRole)
                cancel = box.addButton(QMessageBox.Cancel)
                box.exec()
                if box.clickedButton() == cancel:
                    return
                if box.clickedButton() == all_btn:
                    ids += [x.id for x in same]
            self.cfg.set_skipped(ids, False)
        else:
            types = ", ".join(f".{t}" for t in r.extra.get("file_types", []))
            suite = r.extra.get("suite")
            same = [x for x in self.report.in_group(Group.DOCUMENT)
                    if suite and x.extra.get("suite") == suite and x.id != r.id and x.status != Status.SKIPPED]
            box = QMessageBox(self)
            box.setWindowTitle("Skip (not needed)")
            box.setText(f"Mark {suite or r.name} as not needed on this VM?\n\n"
                        "It will not be checked. Its files can still be selected and scanned (static scan), "
                        f"but \"Run now\" stays blocked for them{(' (' + types + ')') if types and not same else ''}.\n\n"
                        "You can undo this any time with \"Don't skip\".")
            ids = [r.id]
            all_btn = None
            if same:
                all_btn = box.addButton(f"Skip all of {suite}", QMessageBox.AcceptRole)
                box.addButton(f"Skip only {r.name}", QMessageBox.AcceptRole)
            else:
                box.addButton("Skip", QMessageBox.AcceptRole)
            cancel = box.addButton(QMessageBox.Cancel)
            box.exec()
            if box.clickedButton() == cancel:
                return
            if all_btn is not None and box.clickedButton() == all_btn:
                ids += [x.id for x in same]
            self.cfg.set_skipped(ids, True)
        self._refresh_documents()

    def _refresh_documents(self):
        """Re-check only the document apps (fast) after Skip / Don't skip."""
        from localrun.util.registry import default_registry

        self._set_busy(True, "Re-checking document apps...")
        self.progress.setRange(0, 0)

        def done(results):
            self._set_busy(False)
            if self.report is not None:
                self._show_report(self.report.replace_group(Group.DOCUMENT, results))

        self.host.start(Worker(lambda: documents.check_document_apps(self.cfg, default_registry())),
                        on_done=done, on_fail=self._worker_failed)

    # ------------------------------------------------------------ STEP 2
    def select_file(self):
        if not (self.report and self.report.select_file_allowed) or self.busy:
            return
        patterns = " ".join(f"*.{e}" for e in SUPPORTED_EXTENSIONS)
        path, _ = QFileDialog.getOpenFileName(self, "Select a file to analyze", "",
                                              f"Supported files ({patterns});;All files (*)")
        if not path:
            return
        self._clear_unpacked()
        self._inspect(path)

    def _inspect(self, path: str, label: str = ""):
        """label: where the file came from, for a file taken out of an archive."""
        max_mb = int(self.cfg.get("max_sample_size_mb", default=512))
        self._set_busy(True, "Detecting the file type from its content...")
        self.progress.setRange(0, 0)
        self.host.start(Worker(intake.inspect, path, max_mb),
                        on_done=lambda tc: self._inspected(path, tc, label),
                        on_fail=self._intake_failed)

    # A file inside a zip, 7z or iso: list -> the user picks one -> it is taken out and checked like any file.
    def _unpack_dir(self) -> Path:
        root = self.cfg.get("work_dir", default="%USERPROFILE%\\Downloads\\LocalRun")
        return Path(proc.expand_env(str(root))) / "_unpacked"

    def _clear_unpacked(self):
        self.passwords = [str(p) for p in self.cfg.get("static_scan", "archive_passwords", default=[]) or []]
        shutil.rmtree(self._unpack_dir(), ignore_errors=True)

    def _with_password(self, text: str, fn, done):
        """Run fn(passwords) in the background; ask for a password for as long as none fits."""
        def work():
            try:
                return fn(list(self.passwords)), ""
            except container.WrongPassword as exc:
                return None, str(exc)

        def finished(result):
            self._set_busy(False)
            value, needed = result
            if not needed:
                done(value)
                return
            pw, ok = QInputDialog.getText(self, "Password needed", f"{needed}\n\nPassword:", QLineEdit.Normal)
            if ok and pw:
                self.passwords.insert(0, pw)
                self._with_password(text, fn, done)

        self._set_busy(True, text)
        self.progress.setRange(0, 0)
        self.host.start(Worker(work), on_done=finished, on_fail=self._intake_failed)

    def _open_container(self, path: str, label: str):
        tool = self.report.get("7zip")
        exe, timeout = tool.path, int(self.cfg.get("timeouts", "7zip_extract", default=300))
        max_mb = int(self.cfg.get("max_sample_size_mb", default=512))

        def picked(listing):
            if not listing.entries:
                QMessageBox.information(self, APP_NAME, "The archive holds no files.")
                return
            dialog = ContainerDialog(listing, label, self)
            if not dialog.exec() or dialog.entry is None:
                return
            entry, dest = dialog.entry, self._unpack_dir() / uuid.uuid4().hex[:8]
            self._with_password(
                "Taking the file out of the archive...",
                lambda pws: container.extract_file(exe, listing, entry, pws, dest, max_mb, timeout),
                lambda out: self._inspect(str(out), f"{label} > {entry['path']}"))

        self._with_password("Reading the file list of the archive...",
                            lambda pws: container.list_files(exe, path, pws, timeout), picked)

    def _intake_failed(self, tb: str):
        self._set_busy(False)
        # LocalRun's own messages, which can have more than one line
        own = re.search(r"^(?:[\w.]+\.)?(?:Intake|Container)Error: (.*)", tb.strip(), re.MULTILINE | re.DOTALL)
        last = own.group(1) if own else (tb.strip().splitlines() or [tb])[-1]
        QMessageBox.warning(self, APP_NAME, f"The file cannot be used:\n\n{last}")

    def _inspected(self, path: str, tc, label: str = ""):
        self._set_busy(False)
        if tc.is_container:
            self._open_container(path, label or path)
            return
        if not tc.accepted:
            msg = tc.rejected_reason or "Unsupported file."
            if tc.warnings:
                msg += "\n\n" + "\n".join(tc.warnings)
            QMessageBox.warning(self, "Unsupported file", msg)
            return
        chosen = None
        if tc.needs_script_choice:
            chosen, ok = QInputDialog.getItem(
                self, "Choose script type",
                "The content is a text script, but the extension is not a script type.\n"
                "Content cannot reliably tell bat from cmd or js from vbs.\nWhich script type is it? (sh: scan only)",
                list(SCRIPT_EXTENSIONS), 0, False)
            if not ok:
                return
        mismatch = [w for w in tc.warnings if "does not match" in w]
        if mismatch:
            answer = QMessageBox.warning(self, "Extension does not match the content",
                                         "\n\n".join(mismatch) + "\n\nContinue with this file?",
                                         QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if answer != QMessageBox.Yes:
                return
        work_root = self.cfg.get("work_dir", default="%USERPROFILE%\\Downloads\\LocalRun")
        self._set_busy(True, "Copying the file to the working folder...")
        self.progress.setRange(0, 0)
        self.host.start(Worker(intake.prepare_sample, path, work_root, tc, chosen, container=label),
                        on_done=self._sample_ready, on_fail=self._intake_failed)

    def _sample_ready(self, s: intake.Intake):
        self._set_busy(False)
        self.sample = s
        self._clear_unpacked()          # the working folder has its own copy now
        tc = s.type_check
        f = self.fields
        f["original"].setText(shown_name(s.shown_path))
        f["working"].setText(str(s.working_path))
        f["size"].setText(f"{s.size:,} bytes")
        f["sha256"].setText(s.sha256)
        f["ext"].setText(f".{tc.extension}" if tc.extension else "(none)")
        info = tc.type_info
        f["detected"].setText(info.description + ("" if info.confirmed else "  [not confirmed by content]"))
        f["effective"].setText(f".{tc.effective_type}")
        f["runnow"].setText(self._run_now_text(tc.effective_type))
        if tc.warnings:
            self.warn_box.setText("Warnings:\n- " + "\n- ".join(tc.warnings))
            self.warn_box.setVisible(True)
        else:
            self.warn_box.setVisible(False)
        self.sample_hint.setText("File copied to the working folder. It has NOT been opened or executed.")
        self.scanner = None
        self.start_scan()

    def _run_now_text(self, effective_type: str | None) -> str:
        r = self.report
        if r is None:
            return "unknown"
        if effective_type in SCAN_ONLY_KINDS:
            return f"Not available: .{effective_type} files are only scanned. Windows does not run them by itself."
        problems = [x.name for x in r.not_ready(Group.RUN)]
        app_id = DOC_APP_FOR_TYPE.get(effective_type or "")
        if app_id and not r.document_app_ready(app_id):
            app = r.get(app_id)
            name = app.name if app else app_id
            if app and app.status == Status.SKIPPED:
                problems.append(f"{name} - skipped by you (needed to run .{effective_type})")
            else:
                problems.append(f"{name} (needed for .{effective_type})")
        if problems:
            return "Will be blocked until Ready: " + ", ".join(problems)
        return "Ready."

    # ------------------------------------------------------- STEP 3 / 3B
    def start_scan(self):
        if self.sample is None or self.busy:
            return
        self.scanner = None
        self.results.setHtml("")
        self.fail_box.setVisible(False)
        for c in (self.chk_evasion, self.chk_limited):
            c.setChecked(False)
            c.setVisible(False)
        self.scan_banner.setText("<b>Static scan running...</b> The file is read only; it is never executed.")
        self.tabs.setCurrentIndex(2)
        try:
            # Loads the rule files: a mistake in them is reported here.
            sc = StaticScanner(self.cfg, self.sample, self.report)
        except Exception as exc:  # noqa: BLE001
            log.exception("cannot start the static scan")
            self.scan_banner.setText("<b style='color:#b00020'>The static scan could not start.</b> "
                                     "Verdict: Inconclusive. Run now stays disabled.")
            QMessageBox.critical(self, APP_NAME, f"The static scan could not start:\n\n{exc}\n\n"
                                                 "If you edited a file in rules\\, check it for mistakes.")
            return
        if sc.should_ask_quick():
            minutes = sc.estimate_seconds() / 60
            box = QMessageBox(self)
            box.setIcon(QMessageBox.Question)
            box.setWindowTitle("Large program")
            box.setText(
                f"This program contains {sc.code_mb:.1f} MB of code. capa and FLOSS disassemble all of it, "
                f"which takes roughly {minutes:.0f} minutes (a rough estimate; a slow VM can take longer).\n\n"
                "Full analysis: complete results. The timeouts are raised to fit.\n\n"
                "Quick scan: about a minute. capa is skipped and FLOSS reads static strings only, so capabilities "
                "and hidden strings can be missed. The evasion check is then marked limited and the verdict is "
                "never \"No threats found\".")
            full = box.addButton("Full analysis", QMessageBox.AcceptRole)
            quick = box.addButton("Quick scan", QMessageBox.AcceptRole)
            box.addButton(QMessageBox.Cancel)
            box.setDefaultButton(full)
            box.exec()
            if box.clickedButton() not in (full, quick):
                self.scan_banner.setText("Scan cancelled. Press <b>Scan again</b> on tab 2 to start it.")
                return
            sc.quick = box.clickedButton() == quick
        self.scanner = sc
        self.scan_log.clear()

        def work(progress):
            sc.run(progress=progress)
            return sc

        self._launch_scan(work)

    def retry_scan(self, quick: bool = False):
        if self.scanner is None or self.busy:
            return
        factor = self.timeout_factor.value()
        sc = self.scanner
        if quick:
            sc.quick = True

        def work(progress):
            sc.run(progress=progress, only_failed=True, timeout_factor=factor)
            return sc

        self.scan_banner.setText("<b>Retrying failed steps in quick mode...</b>" if quick else
                                 f"<b>Retrying failed steps</b> with timeouts x{factor:g}...")
        self._launch_scan(work)

    def _launch_scan(self, work):
        self.scanning = True
        self.results.setHtml("<p><i>Scan running. Each step's status and time are shown below; results appear "
                             "here when every step has finished.</i></p>")
        self.scan_split.setSizes([60, 660])  # give the live view the room while scanning
        self._set_busy(True, "Static scan...")
        self.progress.setRange(0, 0)
        self.live_timer.start()
        self.host.start(Worker(work, with_progress=True), on_done=self._scan_done, on_fail=self._scan_failed,
                        on_progress=self._scan_progress)

    def _scan_progress(self, done: int, total: int, label: str):
        self.progress.setRange(0, total)
        self.progress.setValue(done)
        self.progress_label.setText(f"Static scan: {label} ({done}/{total})")

    def _refresh_live(self):
        """Step table and log, while the scan runs (and once at the end)."""
        sc = self.scanner
        if sc is None:
            return
        now = time.monotonic()
        colors = {"ok": "#1b7f3b", "failed": "#b00020", "running": "#1f5fbf", "waiting": "#808080",
                  "skipped": "#c26a00"}
        self.step_table.clear()
        for st in sc.steps.values():
            status = "TIMED OUT" if st.failed and st.timed_out else st.status.upper() if st.failed else st.status
            elapsed = st.elapsed(now)
            shown = f"{elapsed:.0f} s" if st.status == "running" else (f"{elapsed:.1f} s" if st.status in ("ok", "failed") else "")
            item = QTreeWidgetItem([st.name, status, shown, f"{st.timeout} s" if st.timeout else ""])
            item.setForeground(1, QBrush(QColor(colors.get(st.status, "#555555"))))
            if st.status == "running" and st.timeout and elapsed > 0.8 * st.timeout:
                item.setForeground(2, QBrush(QColor("#c26a00")))  # close to its timeout
            self.step_table.addTopLevelItem(item)
        text = sc.log_text()
        if sc.running and sc.run_started is not None:
            text += f"\n... running for {now - sc.run_started:.0f} s"
        if text != self.scan_log.toPlainText():
            self.scan_log.setPlainText(text)
            self.scan_log.verticalScrollBar().setValue(self.scan_log.verticalScrollBar().maximum())

    def _scan_failed(self, tb: str):
        self.scanning = False
        self.live_timer.stop()
        self._refresh_live()
        self._set_busy(False)
        last = tb.strip().splitlines()[-1] if tb.strip() else tb
        self.scan_banner.setText("<b style='color:#b00020'>The static scan could not run.</b> "
                                 "Verdict: Inconclusive. Run now stays disabled.")
        self.results.setPlainText(tb[-4000:])
        QMessageBox.critical(self, APP_NAME, f"The static scan could not run:\n\n{last}\n\n"
                                             "If you edited a file in rules\\, check it for mistakes.")

    def _scan_done(self, sc: StaticScanner):
        self.scanning = False
        self.scanner = sc
        self.live_timer.stop()
        self._refresh_live()
        self.scan_split.setSizes([520, 200])
        self._set_busy(False)
        a = sc.analysis
        self.results.setHtml(render.render(sc))
        color = render.VERDICT_COLORS.get(a.score.verdict, "#555555")
        self.scan_banner.setText(
            f"Static verdict: <b style='color:{color}'>{html.escape(a.score.verdict)}</b> "
            f"(score {a.score.score}/100) &nbsp; | &nbsp; Evasion check: <b>{html.escape(a.evasion.status)}</b>"
            f" &nbsp; | &nbsp; Scan took {sc.run_seconds:.0f} s")
        failed = sc.failed
        if failed:
            lines = []
            for st in failed:
                if st.timed_out:
                    lines.append(f"{st.name}: timed out - stopped after {st.seconds:.0f} s (limit {st.timeout} s)")
                else:
                    lines.append(f"{st.name}: {st.error.splitlines()[0] if st.error else 'failed'}")
            text = ("These steps failed, so the verdict cannot be trusted and Run now is disabled:\n- "
                    + "\n- ".join(lines))
            if any(st.timed_out and st.id in ("capa", "floss") for st in failed):
                text += (f"\n\nWhy: capa and FLOSS disassemble every function of the program. This one has "
                         f"{sc.code_mb:.1f} MB of code. Raise \"Timeout x\" and retry, or retry in quick mode. "
                         "The scan log below shows each step's time.")
            self.fail_label.setText(text)
            self.fail_box.setVisible(True)
            self.btn_retry_quick.setVisible(not sc.quick and any(x.id in ("capa", "floss") for x in failed))
        else:
            self.fail_box.setVisible(False)
        self.chk_evasion.setVisible(a.needs_evasion_checkbox)
        self.chk_limited.setVisible(a.needs_limited_checkbox)
        self._update_run_now()

    def run_now_blockers(self) -> list[str]:
        """Everything that keeps Run now disabled (empty = allowed)."""
        out = []
        if self.run_used:
            return ["A sample already ran in this VM. Revert the VM to the clean snapshot and start LocalRun "
                    "again before the next run."]
        if self.scanning:
            return ["The static scan is still running."]
        if self.scanner is None or self.scanner.analysis is None:
            return ["Select a file and wait for the static scan."]
        if self.sample and self.sample.type_check.effective_type in SCAN_ONLY_KINDS:
            return [f".{self.sample.type_check.effective_type} files are only scanned: Windows does not run them by "
                    "itself."]
        if self.scanner.failed:
            out.append("A static scan step failed: use Retry.")
        r = self.report
        if r is None:
            out.append("Startup checks are running.")
        else:
            if r.not_ready(Group.RUN):
                out.append("Run tools not Ready: " + ", ".join(x.name for x in r.not_ready(Group.RUN)) + ".")
            kind = self.sample.type_check.effective_type if self.sample else ""
            app_id = DOC_APP_FOR_TYPE.get(kind or "")
            if app_id and not r.document_app_ready(app_id):
                app = r.get(app_id)
                out.append(f"{app.name if app else app_id} is needed to run .{kind} files.")
        a = self.scanner.analysis
        if a.needs_evasion_checkbox and not self.chk_evasion.isChecked():
            out.append("Tick: \"This file may hide its behavior in a VM\".")
        if a.needs_limited_checkbox and not self.chk_limited.isChecked():
            out.append("Tick: \"I understand the evasion check could not see inside this file\".")
        return out

    def _update_run_now(self):
        if not hasattr(self, "btn_run_now"):
            return
        blockers = self.run_now_blockers()
        self.btn_run_now.setEnabled(not blockers and not self.busy)
        self.btn_retry.setEnabled(not self.busy)
        self.btn_retry_quick.setEnabled(not self.busy)
        self.btn_scan.setEnabled(self.sample is not None and not self.busy)
        if blockers:
            self.run_reason.setText("<b>Run now is disabled:</b> " + " ".join(html.escape(b) for b in blockers))
        else:
            self.run_reason.setText("<b style='color:#1b7f3b'>Run now is allowed.</b>")

    # ------------------------------------------------------ STEP 4 / 5 / 6
    def _doc_apps(self) -> dict[str, str]:
        out = {}
        r = self.report
        if r is None:
            return out
        for kind, app_id in DOC_APP_FOR_TYPE.items():
            res = r.get(app_id)
            if res is not None and r.document_app_ready(app_id) and res.path:
                out[kind] = res.path
        return out

    def _plan_builder(self):
        s = self.sample
        kind = s.type_check.effective_type
        steps = self.scanner.steps
        pe_step = steps.get("pe")
        pe = pe_step.data if pe_step is not None and pe_step.status == "ok" else None
        bits = getattr(pe, "bits", 0) if pe is not None else 0
        exports = []
        for e in (getattr(pe, "exports", []) if pe is not None else []):
            if not e.get("forwarder"):
                exports.append(e["name"] or f"#{e['ordinal']}")
        lnk = lnk_fields(steps) if kind == "lnk" else None
        msix = launch_plan.msix_identity(s.working_path) if kind == "msix" else None
        run_dir = str(Path(s.working_dir) / "run")
        system_root = os.environ.get("SystemRoot", "C:\\Windows")
        doc_apps = self._doc_apps()

        def build(export: str):
            return launch_plan.build_plan(kind, str(s.working_path), system_root=system_root, export=export,
                                          bits=bits, lnk=lnk, doc_apps=doc_apps, run_dir=run_dir, msix=msix)
        return build, exports, bits

    def run_now(self):
        if self.run_now_blockers() or self.session is not None:
            return
        try:
            builder, exports, bits = self._plan_builder()
        except (launch_plan.PlanError, OSError, ValueError) as exc:
            QMessageBox.critical(self, APP_NAME, f"LocalRun cannot launch this file:\n\n{exc}")
            return
        a = self.scanner.analysis
        net = self.report.network_state if self.report else "Unknown"

        def msix_note(callback):
            self.host.start(Worker(msix_trust_note, str(self.sample.working_path), self.cfg.timeout("signature")),
                            on_done=callback, on_fail=lambda tb: callback("Could not check the signature."))

        dlg = RunDialog(self, sample=self.sample, verdict=a.score.verdict, score=a.score.score,
                        evasion=a.evasion.status, current_network=net,
                        max_minutes=float(self.cfg.get("max_run_minutes", default=10)), plan_builder=builder,
                        exports=exports, dll_bits=bits, msix_note_fn=msix_note)
        self._run_dialog = dlg
        if dlg.exec() != RunDialog.Accepted or dlg.plan is None:
            return
        plan, options = dlg.plan, dlg.options()
        if plan.doc_app_exe and not self._doc_app_closed(plan.doc_app_exe):
            return
        sysmon = self.report.get("sysmon") if self.report else None
        session = RunSession(self.cfg, self.sample, plan, options, tool_paths_from(self.report),
                             sysmon_service=(sysmon.extra or {}).get("service", "") if sysmon else "")
        self._start_session(session)

    def _doc_app_closed(self, exe: str) -> bool:
        """The document program must not run already (the file would open in
        the old process and could not be tracked)."""
        if sys.platform != "win32":
            return True
        from localrun.run import winproc

        name = exe.replace("/", "\\").rsplit("\\", 1)[-1]
        while True:
            pids = winproc.running_by_name(name)
            if not pids:
                return True
            answer = QMessageBox.warning(
                self, APP_NAME, f"{name} is already running (PID {', '.join(map(str, pids))}).\n\nClose it "
                "(save your work first), then press Retry. Otherwise the file opens in the old process and "
                "LocalRun cannot track it.", QMessageBox.Retry | QMessageBox.Cancel, QMessageBox.Retry)
            if answer != QMessageBox.Retry:
                return False

    def _start_session(self, session: RunSession):
        self.session = session
        self.run_used = True
        self.run_warned = False
        self.stopping = False
        self._update_gates()
        self.run_tab.attach(session)
        self.tabs.setCurrentWidget(self.run_tab)
        self._set_busy(True, "Starting monitoring and launching the sample...")
        self.progress.setRange(0, 0)
        self.btn_select.setEnabled(False)
        self.run_timer.start()
        self.host.start(Worker(session.start), on_done=self._session_started, on_fail=self._session_failed)

    def _session_started(self, _session):
        self._set_busy(False)
        self.btn_select.setEnabled(False)
        self.run_tab.btn_stop.setEnabled(True)
        self._run_tick()

    def _session_failed(self, tb: str):
        self._set_busy(False)
        self.btn_select.setEnabled(False)
        self.run_timer.stop()
        s = self.session
        self.run_tab.refresh(s.options.max_minutes * 60, s.options.network_mode)
        error = s.start_error or (tb.strip().splitlines()[-1] if tb.strip() else "unknown error")
        self.run_tab.show_summary(s.summary())
        box = QMessageBox(QMessageBox.Critical, APP_NAME, "The run could not start. Nothing of the sample ran "
                          "unless the run log says \"ROOT resumed\".\n\n" + error[:1500]
                          + "\n\nThe run log on tab 4 shows each step. What LocalRun changed for the run was put "
                          "back.", QMessageBox.Ok, self)
        box.setDetailedText(error)
        box.exec()

    def _run_tick(self):
        s = self.session
        if s is None:
            return
        max_s = s.options.max_minutes * 60
        self.run_tab.refresh(max_s, s.options.network_mode)
        if self.stopping and s.stage:
            self.progress_label.setText("Stopping: " + s.stage + "...")
        if s.state != RUNNING or self.stopping:
            return
        if s.failure:
            self.stop_run(reason=f"monitoring failed: {s.failure}", ask=False, kill=True)
            QMessageBox.critical(self, APP_NAME, f"A monitoring tool failed:\n\n{s.failure}\n\nLocalRun stopped the "
                                                 "sample's processes, saves what was collected and marks the run "
                                                 "INCOMPLETE.")
            return
        warn_at = max_s - float(self.cfg.get("run", "warn_before_end_seconds", default=60))
        if s.elapsed >= warn_at and not self.run_warned:
            self.run_warned = True
            QApplication.beep()
            box = QMessageBox(QMessageBox.Warning, APP_NAME, "1 minute left: the run stops automatically when "
                              "the maximum run time is reached.", QMessageBox.Ok, self)
            box.setModal(False)
            box.show()
            self._time_box = box
        if s.elapsed >= max_s:
            self.stop_run(reason="maximum run time reached")

    def stop_run(self, reason: str = "Stop pressed", ask: bool = True, kill: bool = True):
        s = self.session
        if s is None or s.state != RUNNING or self.stopping:
            return
        self.stopping = True
        self.run_tab.btn_stop.setEnabled(False)
        if ask:
            left = s.remaining()
            if left:
                names = "\n".join(f"- {p.name} (PID {p.pid}){'' if p.origin == 'Sample' else ' ' + p.label}"
                                  for p in left[:25])
                answer = QMessageBox.question(
                    self, "Stop", f"Stopping the run ({reason}).\n\nKill the sample's remaining processes?\n{names}"
                    + ("\n..." if len(left) > 25 else ""), QMessageBox.Yes | QMessageBox.No, QMessageBox.Yes)
                kill = answer == QMessageBox.Yes
        self._set_busy(True, "Stopping: memory scans, then the sample's processes, monitoring tools, logs, "
                             "detections and the report...")
        self.progress.setRange(0, 0)
        self.host.start(Worker(self._stop_and_report, s, kill, reason), on_done=self._run_stopped,
                        on_fail=self._run_stop_failed)

    def _stop_and_report(self, s: RunSession, kill: bool, reason: str):
        """Worker thread: stop the run, then detections, score and report.
        A failure after Stop never hides that the run itself was stopped."""
        summary = s.stop(kill, reason)
        try:
            from localrun.report.final import finalize
            s.stage = "Detections, score and report"
            final = finalize(self.cfg, s, self.scanner, log_fn=s._log)
            return summary, final, ""
        except Exception:  # noqa: BLE001
            import traceback
            tb = traceback.format_exc()
            log.error("finalize failed:\n%s", tb)
            return summary, None, tb

    def _run_stopped(self, result):
        summary, final, error = result
        self._set_busy(False)
        self.run_timer.stop()
        s = self.session
        self.run_tab.refresh(s.options.max_minutes * 60, s.options.network_mode)
        self.run_tab.show_summary(summary, final.results.score.verdict if final else "",
                                  final.results.score.score if final else None)
        self.btn_select.setEnabled(False)
        self._update_run_now()
        if final is None:
            QMessageBox.critical(self, APP_NAME, "The run was stopped and its files are saved in\n"
                                 f"{summary.get('run_dir')}\n\nbut the detections / report failed:\n\n"
                                 f"{error[-2000:]}")
            return
        meta = {"file_name": self.sample.original_path.name if self.sample else s.sample.safe_name,
                "sha256": s.sample.sha256, "type": s.plan.kind, "network_mode": s.options.network_mode}
        self.results_tab.show_final(final, s, meta)
        self.tabs.setCurrentWidget(self.results_tab)
        if final.report_dir is not None:
            text = (f"Verdict: {final.results.score.verdict} (score {final.results.score.score}/100)\n\n"
                    f"The report is saved in:\n{final.report_dir}\n\n"
                    "Now:\n1. Copy the whole report folder out of the VM (report.html, report.json, iocs.csv, the "
                    "captures, the raw logs and dropped_files.zip - its password is \"infected\").\n"
                    "2. Then restore the clean snapshot of this VM before you analyse another file.")
            QMessageBox.information(self, "Copy the report out, then restore the snapshot", text)
        else:
            QMessageBox.warning(self, APP_NAME, f"{final.report_error}\n\nThe run files are in "
                                f"{summary.get('run_dir')}. Copy them out, then restore the snapshot.")

    def _run_stop_failed(self, tb: str):
        self._set_busy(False)
        self.run_timer.stop()
        QMessageBox.critical(self, APP_NAME, f"Stop failed:\n\n{tb[-2500:]}\n\nCheck the Office macro setting and "
                                             "the network settings by hand, and revert the VM.")

    def exit_app(self):
        self.close()  # closeEvent asks for confirmation

    def closeEvent(self, event):  # noqa: N802 (Qt name)
        if self.session is not None and self.session.active:
            QMessageBox.warning(self, APP_NAME, "A run is active. Press Stop on tab 4 first, so monitoring is "
                                                "stopped and the settings LocalRun changed are put back.")
            event.ignore()
            return
        where = f"\n\nThe working copy stays in:\n{self.sample.working_dir}" if self.sample else ""
        running = "\n\nA scan or check is still running: its tools will be stopped." if self.busy else ""
        answer = QMessageBox.question(self, "Exit", f"Exit {APP_NAME}?{running}{where}",
                                      QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if answer != QMessageBox.Yes:
            event.ignore()
            return
        if self.busy:
            from localrun.util import proc

            stopped = proc.stop_all()
            log.info("exit while busy: stopped %d tool process(es)", stopped)
        event.accept()
