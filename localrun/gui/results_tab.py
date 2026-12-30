"""Tab 5 - results of the run (STEP 7): Summary, ATT&CK, Timeline, Screenshots,
Process tree, Files, Registry & persistence, Network, Detections (severity
filter), IOCs and Events (Background hidden by default). Every value is escaped (HTML views
never open links or load resources)."""

from __future__ import annotations

import html

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QBrush, QColor, QDesktopServices, QFont
from PySide6.QtWidgets import (QCheckBox, QComboBox, QHBoxLayout, QHeaderView, QLabel, QPushButton, QTableView,
                               QTabWidget, QTextBrowser, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from localrun.detection.scoring import SEVERITY_ORDER
from localrun.gui.run_tab import ORIGIN_COLORS, EventModel
from localrun.report import html as rhtml


def browser() -> QTextBrowser:
    b = QTextBrowser()
    b.setOpenLinks(False)
    b.setOpenExternalLinks(False)
    return b


def page(body: str) -> str:
    return "<html><body>" + body + "</body></html>"


class ResultsTab(QWidget):
    def __init__(self):
        super().__init__()
        lay = QVBoxLayout(self)
        top = QHBoxLayout()
        self.header = QLabel("No results yet. They appear here after a run is stopped.")
        self.header.setTextFormat(Qt.RichText)
        self.header.setWordWrap(True)
        top.addWidget(self.header, 1)
        self.btn_folder = QPushButton("Open report folder")
        self.btn_folder.setEnabled(False)
        self.btn_folder.clicked.connect(self._open_folder)
        top.addWidget(self.btn_folder)
        lay.addLayout(top)

        self.tabs = QTabWidget()
        self.summary = browser()
        self.tabs.addTab(self.summary, "Summary")
        self.attack = browser()
        self.tabs.addTab(self.attack, "ATT&&CK")
        self.timeline = browser()
        self.tabs.addTab(self.timeline, "Timeline")
        self.shots = browser()
        self.tabs.addTab(self.shots, "Screenshots")
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Process", "PID", "Severity", "How it is linked", "User", "Integrity",
                                   "Started (UTC)", "Ended", "Path", "Command line"])
        self.tree.header().setSectionResizeMode(QHeaderView.Interactive)
        self.tree.setColumnWidth(0, 220)
        self.tree.setColumnWidth(3, 220)
        self.tabs.addTab(self.tree, "Process tree")
        self.files = browser()
        self.tabs.addTab(self.files, "Files")
        self.registry = browser()
        self.tabs.addTab(self.registry, "Registry && persistence")
        self.network = browser()
        self.tabs.addTab(self.network, "Network")

        det = QWidget()
        dl = QVBoxLayout(det)
        dl.setContentsMargins(0, 0, 0, 0)
        row = QHBoxLayout()
        row.addWidget(QLabel("Show severity:"))
        self.sev_filter = QComboBox()
        self.sev_filter.addItem("All (Info and up)", "info")
        for key, label in (("low", "Low and up"), ("medium", "Medium and up"), ("high", "High and up"),
                           ("critical", "Critical only")):
            self.sev_filter.addItem(label, key)
        self.sev_filter.currentIndexChanged.connect(self._render_detections)
        row.addWidget(self.sev_filter)
        row.addStretch(1)
        dl.addLayout(row)
        self.detections = browser()
        dl.addWidget(self.detections)
        self.tabs.addTab(det, "Detections")

        self.iocs = browser()
        self.tabs.addTab(self.iocs, "IOCs")
        self.extras = browser()
        self.tabs.addTab(self.extras, "Scripts && memory")

        ev = QWidget()
        el = QVBoxLayout(ev)
        el.setContentsMargins(0, 0, 0, 0)
        erow = QHBoxLayout()
        self.chk_background = QCheckBox("Show Background events (most recent only)")
        self.chk_background.toggled.connect(self._render_events)
        erow.addWidget(self.chk_background)
        erow.addStretch(1)
        self.event_count = QLabel("")
        erow.addWidget(self.event_count)
        el.addLayout(erow)
        self.event_model = EventModel()
        self.events = QTableView()
        self.events.setModel(self.event_model)
        self.events.verticalHeader().setVisible(False)
        self.events.verticalHeader().setDefaultSectionSize(20)
        self.events.setSelectionBehavior(QTableView.SelectRows)
        self.events.horizontalHeader().setStretchLastSection(True)
        self.events.setColumnWidth(0, 95)
        self.events.setColumnWidth(1, 170)
        self.events.setColumnWidth(2, 170)
        self.events.setColumnWidth(3, 150)
        el.addWidget(self.events)
        self.tabs.addTab(ev, "Events")
        lay.addWidget(self.tabs, 1)

        self.final = None
        self.session = None

    # ------------------------------------------------------------------
    def show_final(self, final, session, meta: dict) -> None:
        self.final, self.session = final, session
        res, sc = final.results, final.scoring
        color = rhtml.VERDICT_COLORS.get(res.score.verdict, "#555555")
        where = (f"Report: {html.escape(str(final.report_dir))}" if final.report_dir else
                 f"<font color='#b00020'>{html.escape(final.report_error or 'No report was written.')}</font>")
        self.header.setText(f"<span style='font-size:15pt; color:{color}'><b>{html.escape(res.score.verdict)}"
                            f"</b></span> &nbsp; score <b>{res.score.score}</b>/100 &nbsp;|&nbsp; "
                            f"Run {html.escape(res.run.get('status', ''))} &nbsp;|&nbsp; {where}")
        self.btn_folder.setEnabled(final.report_dir is not None)
        notes = ""
        if final.rules_error:
            notes = f"<p><font color='#b00020'><b>{html.escape(final.rules_error)}</b></font></p>"
        self.summary.setHtml(page(notes + rhtml.summary(res, sc, meta)))
        self.attack.setHtml(page(rhtml.attack(res, sc)))
        self.timeline.setHtml(page(rhtml.timeline(res, sc)))
        self.shots.setHtml(page(rhtml.screenshots(res, session.run_dir / "screenshots", "900")
                                or "<p>No screenshots were taken.</p>"))
        self._fill_tree(res, sc)
        self.files.setHtml(page(rhtml.files(res, sc)))
        self.registry.setHtml(page(rhtml.registry(res, sc)))
        self.network.setHtml(page(rhtml.network(res, sc)))
        self.iocs.setHtml(page(rhtml.iocs(res, sc)))
        self.extras.setHtml(page(rhtml.extras(res, sc)))
        self._render_detections()
        self.chk_background.setChecked(False)
        self._render_events()
        self.tabs.setCurrentIndex(0)

    def _fill_tree(self, res, sc) -> None:
        self.tree.clear()
        stack: list[QTreeWidgetItem] = []
        for p in res.processes:
            sev = sc.severities.get(p["severity"]) if p["severity"] else None
            item = QTreeWidgetItem([p["name"], str(p["pid"]), sev.label if sev else "", p["how"], p["user"],
                                    p["integrity"], p["start"][11:], p["end"][11:] or "running", p["path"],
                                    p["command_line"]])
            if sev:
                item.setForeground(2, QBrush(QColor(sev.color)))
            item.setForeground(3, QBrush(QColor(ORIGIN_COLORS.get(p["origin"], "#000000"))))
            item.setToolTip(9, p["command_line"])
            if p["depth"] == 0 and p["how"].startswith("ROOT"):
                f = QFont(item.font(0))
                f.setBold(True)
                item.setFont(0, f)
            del stack[p["depth"]:]
            if p["depth"] and stack:
                stack[-1].addChild(item)
            else:
                self.tree.addTopLevelItem(item)
            stack.append(item)
        self.tree.expandAll()

    def _render_detections(self, *_):
        if self.final is None:
            return
        key = self.sev_filter.currentData() or "info"
        self.detections.setHtml(page(rhtml.detections(self.final.results, self.final.scoring,
                                                      key if key in SEVERITY_ORDER else "info")))

    def _render_events(self, *_):
        s = self.session
        if s is None:
            return
        sample = s.events_since(0)
        if self.chk_background.isChecked():
            items = sorted(sample + s.background_snapshot(), key=lambda c: c.event.record_id)
        else:
            items = sample
        self.event_model.reset(items)
        self.event_count.setText(f"{len(items)} event(s) shown"
                                 + ("" if self.chk_background.isChecked() else " (Background hidden)"))

    def _open_folder(self):
        if self.final is not None and self.final.report_dir is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.final.report_dir)))
