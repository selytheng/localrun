"""STEP 4 - warning before the sample runs."""

from __future__ import annotations

import html

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QButtonGroup, QCheckBox, QComboBox, QDialog, QDialogButtonBox, QFormLayout,
                               QFrame, QLabel, QRadioButton, QSpinBox, QVBoxLayout)

from localrun.run.plan import OFFICE_KINDS, PlanError
from localrun.run.session import REAL, SIMULATED, RunOptions


class RunDialog(QDialog):
    """plan_builder(export) returns a LaunchPlan or raises PlanError."""

    def __init__(self, parent, *, sample, verdict: str, score: int, evasion: str, current_network: str,
                 max_minutes: float, plan_builder, exports: list[str] | None = None, dll_bits: int = 0,
                 msix_note_fn=None):
        super().__init__(parent)
        self.setWindowTitle("Run the sample? (STEP 4)")
        self.setWindowFlag(Qt.WindowContextHelpButtonHint, False)
        self.sample = sample
        self.kind = sample.type_check.effective_type
        self.plan_builder = plan_builder
        self.plan = None
        lay = QVBoxLayout(self)

        warn = QLabel("<b style='color:#b00020'>The sample will be EXECUTED in this VM.</b> Revert to the clean "
                      "snapshot afterwards.")
        warn.setTextFormat(Qt.RichText)
        lay.addWidget(warn)

        form = QFormLayout()
        form.addRow("File:", self._sel(sample.safe_name))
        form.addRow("SHA256:", self._sel(sample.sha256))
        form.addRow("Static verdict:", self._sel(f"{verdict} (score {score}/100)"))
        form.addRow("Evasion check:", self._sel(evasion))
        self.export_box = None
        if self.kind == "dll":
            self.export_box = QComboBox()
            self.export_box.setEditable(True)
            self.export_box.addItems(exports or [])
            self.export_box.setToolTip("An export name from the list, or an ordinal such as #1")
            if not exports:
                self.export_box.setEditText("#1")
            self.export_box.currentTextChanged.connect(self._refresh)
            form.addRow(f"Export to call ({dll_bits}-bit DLL):", self.export_box)
        self.minutes = QSpinBox()
        self.minutes.setRange(1, 240)
        self.minutes.setValue(int(max_minutes))
        self.minutes.setSuffix(" min")
        form.addRow("Maximum run time:", self.minutes)
        lay.addLayout(form)

        self.cmd_label = QLabel("")
        self.cmd_label.setWordWrap(True)
        self.cmd_label.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.cmd_label.setFrameShape(QFrame.StyledPanel)
        lay.addWidget(self.cmd_label)

        # network mode
        net = QLabel(f"<b>Network mode</b> (network detected now: {html.escape(current_network)})")
        net.setTextFormat(Qt.RichText)
        lay.addWidget(net)
        self.rb_sim = QRadioButton("Simulated (default): FakeNet-NG answers all network traffic inside this VM")
        self.rb_real = QRadioButton("Real internet: FakeNet-NG is not started")
        self.rb_sim.setChecked(True)
        group = QButtonGroup(self)
        group.addButton(self.rb_sim)
        group.addButton(self.rb_real)
        lay.addWidget(self.rb_sim)
        lay.addWidget(self.rb_real)
        self.real_warn = QLabel("<b style='color:#b00020'>WARNING: the sample can reach the internet: it can "
                                "download more malware, leak data and attack other machines.</b>")
        self.real_warn.setTextFormat(Qt.RichText)
        self.real_warn.setWordWrap(True)
        self.chk_internet = QCheckBox("I accept that this sample can reach the internet")
        lay.addWidget(self.real_warn)
        lay.addWidget(self.chk_internet)
        self.rb_real.toggled.connect(self._refresh)

        self.msix_label = QLabel("")
        self.msix_label.setWordWrap(True)
        self.msix_label.setVisible(self.kind == "msix")
        lay.addWidget(self.msix_label)
        if self.kind == "msix" and msix_note_fn is not None:
            self.msix_label.setText("Checking the package signature and developer mode...")
            msix_note_fn(self._msix_note)

        self.confirm_box = QCheckBox("")
        self.confirm_box.setVisible(False)
        self.confirm_label = QLabel("")
        self.confirm_label.setWordWrap(True)
        self.confirm_label.setVisible(False)
        lay.addWidget(self.confirm_label)
        lay.addWidget(self.confirm_box)

        self.chk_macros = QCheckBox("Enable macros for this run (the old Office setting is saved and restored "
                                    "at Stop)")
        self.chk_macros.setVisible(self.kind in OFFICE_KINDS)
        lay.addWidget(self.chk_macros)
        self.chk_elevated = QCheckBox("Run elevated (as Administrator)")
        self.chk_elevated.setToolTip("Off by default: the sample runs as the normal logged-in user "
                                     "(medium integrity) even though LocalRun runs as Administrator.")
        lay.addWidget(self.chk_elevated)
        self.chk_snapshot = QCheckBox("I took a clean VM snapshot")
        self.chk_malware = QCheckBox("I understand this file may be malware")
        lay.addWidget(self.chk_snapshot)
        lay.addWidget(self.chk_malware)
        self.reason = QLabel("")
        self.reason.setWordWrap(True)
        lay.addWidget(self.reason)

        self.buttons = QDialogButtonBox()
        self.btn_run = self.buttons.addButton("Run", QDialogButtonBox.AcceptRole)
        self.buttons.addButton(QDialogButtonBox.Cancel)
        self.buttons.accepted.connect(self.accept)
        self.buttons.rejected.connect(self.reject)
        lay.addWidget(self.buttons)
        for c in (self.chk_internet, self.chk_snapshot, self.chk_malware, self.confirm_box):
            c.toggled.connect(self._refresh)
        self.resize(760, 560)
        self._refresh()

    @staticmethod
    def _sel(text: str) -> QLabel:
        lab = QLabel(text)
        lab.setTextInteractionFlags(Qt.TextSelectableByMouse)
        lab.setWordWrap(True)
        return lab

    def _msix_note(self, text: str):
        self.msix_label.setText(text or "Package signature is trusted, or developer mode is on.")
        self.msix_label.setStyleSheet("color:#b00020" if text else "")

    def _refresh(self, *_):
        real = self.rb_real.isChecked()
        self.real_warn.setVisible(real)
        self.chk_internet.setVisible(real)
        blockers = []
        try:
            self.plan = self.plan_builder(self.export_box.currentText() if self.export_box else "")
            self.cmd_label.setText(f"<b>LocalRun will start (ROOT process):</b><br>{html.escape(self.plan.description)}"
                                   f"<br><code>{html.escape(self.plan.command_line)}</code>"
                                   + "".join(f"<br><i>{html.escape(n)}</i>" for n in self.plan.notes))
            self.cmd_label.setTextFormat(Qt.RichText)
        except PlanError as exc:
            self.plan = None
            self.cmd_label.setText(f"<b style='color:#b00020'>Cannot launch:</b> {html.escape(str(exc))}")
            self.cmd_label.setTextFormat(Qt.RichText)
            blockers.append(str(exc))
        confirm = self.plan.confirm if self.plan else ""
        self.confirm_label.setText(confirm)
        self.confirm_label.setVisible(bool(confirm))
        self.confirm_box.setText("Open this shortcut target")
        self.confirm_box.setVisible(bool(confirm))
        if confirm and not self.confirm_box.isChecked():
            blockers.append("Confirm the shortcut target.")
        if real and not self.chk_internet.isChecked():
            blockers.append("Tick: \"I accept that this sample can reach the internet\".")
        if not self.chk_snapshot.isChecked():
            blockers.append("Tick: \"I took a clean VM snapshot\".")
        if not self.chk_malware.isChecked():
            blockers.append("Tick: \"I understand this file may be malware\".")
        self.btn_run.setEnabled(not blockers)
        self.reason.setText(("Run is disabled: " + " ".join(blockers)) if blockers else "")

    def options(self) -> RunOptions:
        return RunOptions(network_mode=REAL if self.rb_real.isChecked() else SIMULATED,
                          elevated=self.chk_elevated.isChecked(),
                          enable_macros=self.kind in OFFICE_KINDS and self.chk_macros.isChecked(),
                          max_minutes=float(self.minutes.value()))
