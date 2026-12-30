"""Tab 4 - live run view: process tree (ROOT at the top), event list, timer,
run log and the Stop button."""

from __future__ import annotations

import html

from PySide6.QtCore import QAbstractTableModel, QModelIndex, Qt
from PySide6.QtGui import QBrush, QColor, QFont
from PySide6.QtWidgets import (QCheckBox, QHBoxLayout, QHeaderView, QLabel, QPlainTextEdit, QPushButton,
                               QSplitter, QTableView, QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from localrun.run.events import describe, format_time
from localrun.run.tracker import BACKGROUND, INJECTED, LINKED, OWN, POSSIBLY, SAMPLE

ORIGIN_COLORS = {SAMPLE: "#b00020", LINKED: "#c26a00", INJECTED: "#8e24aa", POSSIBLY: "#1f5fbf",
                 BACKGROUND: "#606060", OWN: "#606060"}
COLUMNS = ["Time (UTC)", "Origin", "Process", "Event", "Details"]


def fmt_seconds(s: float) -> str:
    s = int(max(0, s))
    return f"{s // 60:02d}:{s % 60:02d}"


class EventModel(QAbstractTableModel):
    def __init__(self, max_rows: int = 50000):
        super().__init__()
        self.rows: list[tuple] = []
        self.max_rows = max_rows

    def rowCount(self, parent=QModelIndex()):  # noqa: N802
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()):  # noqa: N802
        return len(COLUMNS)

    def headerData(self, section, orientation, role=Qt.DisplayRole):  # noqa: N802
        if role == Qt.DisplayRole and orientation == Qt.Horizontal:
            return COLUMNS[section]
        return None

    def data(self, index, role=Qt.DisplayRole):
        row = self.rows[index.row()]
        if role == Qt.DisplayRole:
            return row[index.column()]
        if role == Qt.ToolTipRole and index.column() in (1, 4):
            return row[index.column()]
        if role == Qt.ForegroundRole and index.column() == 1:
            return QBrush(QColor(row[5]))
        return None

    @staticmethod
    def row_for(c) -> tuple:
        origin = c.label or c.origin
        return (format_time(c.event.time)[11:], origin, c.process, c.event.name, describe(c.event),
                ORIGIN_COLORS.get(c.origin, "#000000"))

    def append(self, items) -> None:
        if not items:
            return
        room = self.max_rows - len(self.rows)
        items = items[:max(0, room)]
        if not items:
            return
        first = len(self.rows)
        self.beginInsertRows(QModelIndex(), first, first + len(items) - 1)
        self.rows.extend(self.row_for(c) for c in items)
        self.endInsertRows()

    def reset(self, items) -> None:
        self.beginResetModel()
        self.rows = [self.row_for(c) for c in items[-self.max_rows:]]
        self.endResetModel()


class RunTab(QWidget):
    def __init__(self, on_stop):
        super().__init__()
        lay = QVBoxLayout(self)
        top = QHBoxLayout()
        self.header = QLabel("No run yet. Select a file, wait for the static scan, then press Run now.")
        self.header.setTextFormat(Qt.RichText)
        self.header.setWordWrap(True)
        top.addWidget(self.header, 1)
        self.timer_label = QLabel("")
        f = QFont()
        f.setPointSize(f.pointSize() + 6)
        f.setBold(True)
        self.timer_label.setFont(f)
        top.addWidget(self.timer_label)
        self.btn_stop = QPushButton("Stop")
        self.btn_stop.setEnabled(False)
        self.btn_stop.setMinimumWidth(110)
        self.btn_stop.setStyleSheet("QPushButton:enabled { background:#b00020; color:white; font-weight:bold; "
                                    "padding:6px; }")
        self.btn_stop.clicked.connect(on_stop)
        top.addWidget(self.btn_stop)
        lay.addLayout(top)

        self.banner = QLabel("")
        self.banner.setObjectName("runBanner")
        self.banner.setWordWrap(True)
        self.banner.setTextFormat(Qt.RichText)
        self.banner.setStyleSheet("#runBanner { background:#fdecea; border:1px solid #b00020; padding:6px; }")
        self.banner.setVisible(False)
        lay.addWidget(self.banner)

        split = QSplitter(Qt.Horizontal)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Process", "PID", "Origin", "Integrity", "Started (UTC)", "Ended", "Command line"])
        self.tree.header().setSectionResizeMode(QHeaderView.Interactive)
        self.tree.setColumnWidth(0, 230)
        self.tree.setColumnWidth(2, 200)
        split.addWidget(self.tree)

        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(0, 0, 0, 0)
        filt = QHBoxLayout()
        self.chk_background = QCheckBox("Show Background events (most recent only)")
        self.chk_background.toggled.connect(self._toggle_background)
        filt.addWidget(self.chk_background)
        filt.addStretch(1)
        self.count_label = QLabel("")
        filt.addWidget(self.count_label)
        rl.addLayout(filt)
        self.model = EventModel()
        self.table = QTableView()
        self.table.setModel(self.model)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(20)
        self.table.setWordWrap(False)
        self.table.setSelectionBehavior(QTableView.SelectRows)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.setColumnWidth(0, 95)
        self.table.setColumnWidth(1, 160)
        self.table.setColumnWidth(2, 170)
        self.table.setColumnWidth(3, 150)
        rl.addWidget(self.table)
        split.addWidget(right)
        split.setSizes([520, 760])

        vsplit = QSplitter(Qt.Vertical)
        vsplit.addWidget(split)
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setFont(QFont("Consolas"))
        vsplit.addWidget(self.log)
        vsplit.setSizes([560, 170])
        lay.addWidget(vsplit, 1)

        self.session = None
        self._shown = 0
        self._tree_sig = None
        self._log_len = 0

    # ------------------------------------------------------------------
    def attach(self, session) -> None:
        self.session = session
        self._shown = 0
        self._tree_sig = None
        self._log_len = 0
        self.model.reset([])
        self.tree.clear()
        self.log.clear()
        self.banner.setVisible(False)
        self.chk_background.setChecked(False)

    def _toggle_background(self, on: bool) -> None:
        if self.session is None:
            return
        if on:
            items = sorted(self.session.events_since(0) + self.session.background_snapshot(),
                           key=lambda c: c.event.record_id)
            self.model.reset(items)
        else:
            self.model.reset(self.session.events_since(0))
        self._shown = len(self.session.events_since(0))

    def refresh(self, max_seconds: float, network_mode: str) -> None:
        s = self.session
        if s is None:
            return
        st = s.status()
        new = s.events_since(self._shown)
        if new:
            self._shown += len(new)
            if not self.chk_background.isChecked():
                at_bottom = self.table.verticalScrollBar().value() >= self.table.verticalScrollBar().maximum() - 2
                self.model.append(new)
                if at_bottom:
                    self.table.scrollToBottom()
        counts = st["counts"]
        self.count_label.setText(f"Sample-side events: {sum(v for k, v in counts.items() if k not in (BACKGROUND, OWN))}"
                                 f" | Background: {counts.get(BACKGROUND, 0) + counts.get(OWN, 0)}")
        self._refresh_tree()
        text = s.log_text()
        if len(text) != self._log_len:
            self._log_len = len(text)
            self.log.setPlainText(text)
            self.log.verticalScrollBar().setValue(self.log.verticalScrollBar().maximum())
        root = st["root"]
        root_txt = (f"ROOT: {html.escape(root['image'].rsplit(chr(92), 1)[-1])} PID {root['pid']} "
                    f"({html.escape(root['integrity'] or '?')} integrity)") if root else (
            f"ROOT: PID {s.created.pid} (waiting for its Sysmon event)" if s.created else "ROOT: not started")
        self.header.setText(f"<b>{html.escape(st['state'])}</b> &nbsp;|&nbsp; Network: <b>{html.escape(network_mode)}"
                            f"</b> &nbsp;|&nbsp; {root_txt} &nbsp;|&nbsp; Processes shown: {st['processes']}")
        self.timer_label.setText(f"{fmt_seconds(st['elapsed'])} / {fmt_seconds(max_seconds)}")
        if st["incomplete"]:
            self.banner.setText("<b>INCOMPLETE</b> - " + "<br>".join(html.escape(x) for x in st["incomplete"]))
            self.banner.setVisible(True)

    def _refresh_tree(self) -> None:
        rows = self.session.tree_rows()
        sig = [(r["guid"], r["label"], r["end"], r["depth"]) for r in rows]
        if sig == self._tree_sig:
            return
        self._tree_sig = sig
        self.tree.clear()
        stack: list[QTreeWidgetItem] = []
        for r in rows:
            item = QTreeWidgetItem([r["name"], str(r["pid"]), r["label"], r["integrity"], r["start"][11:],
                                    r["end"][11:] if r["end"] else "running", r["command_line"]])
            item.setForeground(2, QBrush(QColor(ORIGIN_COLORS.get(r["origin"], "#000000"))))
            item.setToolTip(6, r["command_line"])
            item.setToolTip(2, r["label"])
            if r["is_root"]:
                f = item.font(0)
                f.setBold(True)
                item.setFont(0, f)
            depth = r["depth"]
            del stack[depth:]
            if depth and stack:
                stack[-1].addChild(item)
            else:
                self.tree.addTopLevelItem(item)
            stack.append(item)
        self.tree.expandAll()

    def show_summary(self, summary: dict, verdict: str = "", score: int | None = None) -> None:
        lines = [f"<b>Run {html.escape(summary['status'])}</b>"]
        if verdict:
            lines[0] += f" &nbsp;|&nbsp; Final verdict: <b>{html.escape(verdict)}</b> (score {score}/100, see tab 5)"
        if summary.get("start_error"):
            lines.append("The run could not start:<br><pre>" + html.escape(summary["start_error"][:3000]) + "</pre>")
        if summary["incomplete_reasons"]:
            lines.append("INCOMPLETE because:<br>- " + "<br>- ".join(html.escape(x)
                                                                      for x in summary["incomplete_reasons"]))
        if summary["warnings"]:
            lines.append("<b>Warnings:</b><br>- " + "<br>- ".join(html.escape(x) for x in summary["warnings"]))
        if summary.get("monitor_notes"):
            lines.append("<b>Monitoring notes:</b><br>- " + "<br>- ".join(html.escape(x)
                                                                         for x in summary["monitor_notes"]))
        if summary["status"] == "NOT STARTED":
            lines.append(f"Run log: {html.escape(summary['run_dir'])}\\run_log.txt")
        else:
            lines.append(f"Run files: {html.escape(summary['run_dir'])}")
        self.banner.setText("<br>".join(lines))
        bad = summary["status"] != "COMPLETE" or summary["warnings"]
        color, border = ("#fdecea", "#b00020") if bad else ("#e8f5e9", "#1b7f3b")
        self.banner.setStyleSheet(f"#runBanner {{ background:{color}; border:1px solid {border}; padding:6px; }}")
        self.banner.setVisible(True)
