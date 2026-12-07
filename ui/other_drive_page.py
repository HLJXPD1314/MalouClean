"""Other Drives (D:/E:/F: or custom folder) Full Directory & Residual Analyzer Page."""

from __future__ import annotations

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QButtonGroup,
    QFileDialog,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.models import format_size
from core.scanner import get_drives
from ui.tree_explorer import TreeAnalyzerWidget


class OtherDrivePage(QWidget):
    back_home = Signal()
    cleanup_completed = Signal()

    def __init__(self, settings: dict, parent=None) -> None:
        super().__init__(parent)
        self.settings = settings
        self._selected_root: str = ""
        self._drive_group = QButtonGroup(self)
        self._drive_group.setExclusive(True)
        self._build_ui()
        self.refresh_drives()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 18, 24, 16)
        root.setSpacing(12)

        top = QHBoxLayout()
        back_btn = QPushButton("← 返回首页")
        back_btn.clicked.connect(self.back_home.emit)
        top.addWidget(back_btn)

        title = QLabel("其他硬盘分析（卸载残留检测 · 完整目录树 · 疑似用途分析）")
        title.setObjectName("PageTitle")
        top.addSpacing(8)
        top.addWidget(title)
        top.addStretch()

        self._scan_btn = QPushButton("开始扫描")
        self._scan_btn.setObjectName("PrimaryBtn")
        self._scan_btn.clicked.connect(self._toggle_scan)
        top.addWidget(self._scan_btn)
        root.addLayout(top)

        # Drive selector bar
        sel_row = QHBoxLayout()
        sel_row.setSpacing(8)
        lbl = QLabel("选择目标磁盘或目录：")
        lbl.setObjectName("MutedText")
        sel_row.addWidget(lbl)

        self._drives_container = QHBoxLayout()
        self._drives_container.setSpacing(6)
        sel_row.addLayout(self._drives_container)

        pick_dir_btn = QPushButton("选择任意文件夹...")
        pick_dir_btn.clicked.connect(self._pick_custom_folder)
        sel_row.addWidget(pick_dir_btn)

        sel_row.addStretch()
        self._target_lbl = QLabel("未选择目标")
        self._target_lbl.setObjectName("MonoBadge")
        sel_row.addWidget(self._target_lbl)
        root.addLayout(sel_row)

        filters = [
            ("all", "完整目录"),
            ("residual", "◐ 疑似残留"),
            ("safe", "○ 安全可清"),
            ("large500", ">500MB"),
            ("large1g", ">1GB"),
            ("large2g", ">2GB"),
            ("unknown", "疑似用途"),
        ]
        self._explorer = TreeAnalyzerWidget("other_drive", filters, self.settings, self)
        self._explorer.cleanup_completed.connect(self.cleanup_completed.emit)
        root.addWidget(self._explorer, 1)

    def refresh_drives(self) -> None:
        while self._drives_container.count():
            item = self._drives_container.takeAt(0)
            if item.widget():
                self._drive_group.removeButton(item.widget())
                item.widget().deleteLater()

        others = [d for d in get_drives() if not d["is_system"]]
        if not others:
            hint = QLabel("未检测到其他本地盘符（可使用右侧「选择任意文件夹」）")
            hint.setObjectName("SmallMuted")
            self._drives_container.addWidget(hint)
            self._scan_btn.setEnabled(bool(self._selected_root))
            return

        for idx, d in enumerate(others):
            btn = QPushButton(f"{d['letter']} (可用 {format_size(d['free'])})")
            btn.setObjectName("PillBtn")
            btn.setCheckable(True)
            mount = d["mount"]
            btn.clicked.connect(lambda _=False, m=mount: self._select_root(m))
            self._drive_group.addButton(btn)
            self._drives_container.addWidget(btn)
            if idx == 0 and not self._selected_root:
                btn.setChecked(True)
                self._select_root(mount)

    def _select_root(self, path: str) -> None:
        self._selected_root = path
        self._target_lbl.setText(f"目标：{path}")
        self._scan_btn.setEnabled(True)

    def _pick_custom_folder(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "选择要分析的文件夹")
        if folder:
            for b in self._drive_group.buttons():
                b.setChecked(False)
            self._select_root(folder)

    def _toggle_scan(self) -> None:
        if self._explorer.is_scanning():
            self._explorer.stop_scan()
            self._scan_btn.setText("正在停止...")
            self._scan_btn.setEnabled(False)
        elif self._selected_root:
            self._scan_btn.setText("停止扫描")
            self._explorer.start_scan(self._selected_root, on_state_changed=self._on_scan_state)

    def _on_scan_state(self, running: bool) -> None:
        self._scan_btn.setEnabled(True)
        self._scan_btn.setText("停止扫描" if running else "重新扫描")

    def on_activated(self) -> None:
        self._explorer.refresh_snapshot_list()
        self._explorer.try_auto_load_latest(self._selected_root or None)

    def load_snapshot(self, db_path: str) -> None:
        self._explorer.load_snapshot(db_path)

    def shutdown(self) -> None:
        self._explorer.shutdown()
