"""Pick ONE file inside a zip, 7z or iso. Shows names and sizes only; nothing
is opened. Names come from the archive, so odd characters are made visible."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QBrush, QColor
from PySide6.QtWidgets import (QDialog, QDialogButtonBox, QHeaderView, QLabel, QLineEdit, QTreeWidget, QTreeWidgetItem,
                               QVBoxLayout)

from localrun.static_scan.container import Listing, usable

MAX_SHOWN = 5000


def shown_name(name: str) -> str:
    """Control characters and "right-to-left" tricks (annexe[RLO]fdp.exe) become a visible mark."""
    return "".join(c if c.isprintable() else "\N{WHITE SQUARE}" for c in name)


class ContainerDialog(QDialog):
    def __init__(self, listing: Listing, title: str, parent=None):
        super().__init__(parent)
        self.setWindowTitle("Choose a file from the archive")
        self.resize(760, 460)
        self.entry: dict | None = None
        box = QVBoxLayout(self)
        text = QLabel(f"{len(listing.entries):,} files in {shown_name(title)}\nLocalRun analyzes one file at a time. Files "
                      "in grey have an extension it does not know; their type is checked by content.")
        text.setTextFormat(Qt.PlainText)
        text.setWordWrap(True)
        box.addWidget(text)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("Filter by name")
        self.filter.textChanged.connect(self._apply_filter)
        box.addWidget(self.filter)
        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Name", "Size (bytes)", ""])
        self.tree.setRootIsDecorated(False)
        self.tree.setUniformRowHeights(True)
        self.tree.header().setSectionResizeMode(0, QHeaderView.Stretch)
        for e in listing.entries[:MAX_SHOWN]:
            item = QTreeWidgetItem([shown_name(e["path"]), f"{e['size']:,}", "password" if e["encrypted"] else ""])
            item.setTextAlignment(1, Qt.AlignRight | Qt.AlignVCenter)
            item.setData(0, Qt.UserRole, e)
            if not usable(e):
                for col in range(3):
                    item.setForeground(col, QBrush(QColor("#808080")))
            self.tree.addTopLevelItem(item)
        self.tree.itemDoubleClicked.connect(lambda *_: self.accept())
        box.addWidget(self.tree)
        if len(listing.entries) > MAX_SHOWN:
            box.addWidget(QLabel(f"Only the first {MAX_SHOWN:,} files are shown, files LocalRun knows first."))
        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.button(QDialogButtonBox.Ok).setText("Analyze this file")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        box.addWidget(buttons)
        if self.tree.topLevelItemCount():
            self.tree.setCurrentItem(self.tree.topLevelItem(0))

    def _apply_filter(self, text: str) -> None:
        text = text.strip().lower()
        first = None
        for i in range(self.tree.topLevelItemCount()):
            item = self.tree.topLevelItem(i)
            item.setHidden(text not in item.text(0).lower())
            if first is None and not item.isHidden():
                first = item
        self.tree.setCurrentItem(first)

    def accept(self) -> None:
        item = self.tree.currentItem()
        if item is None or item.isHidden():
            return
        self.entry = item.data(0, Qt.UserRole)
        super().accept()
