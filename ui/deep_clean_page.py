"""Deep C: Drive Scan & Safe Cleanup Page."""

from __future__ import annotations

import os

from PySide6.QtCore import Signal
from PySide6.QtWidgets import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from core.privileges import is_admin, relaunch_as_admin
from ui.tree_explorer import TreeAnalyzerWidget


class DeepCleanPage(QWidget):
    back_to_hub = Signal()
    cleanup_completed = Signal()

    def __init__(self, settings: dict, parent=None) -> None:
        super().__init__(parent)
        self.settings = settings
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 18, 24, 16)
        root.setSpacing(12)

        top = QHBoxLayout()
        back_btn = QPushButton("← 返回 C 盘选项")
        back_btn.clicked.connect(self.back_to_hub.emit)
        top.addWidget(back_btn)

        title = QLabel("C 盘深度清理（全盘扫描 · 安全分级 · 联网标注）")
        title.setObjectName("PageTitle")
        top.addSpacing(8)
        top.addWidget(title)
        top.addStretch()

        self._scan_btn = QPushButton("开始全盘扫描 C:\\")
        self._scan_btn.setObjectName("PrimaryBtn")
        self._scan_btn.clicked.connect(self._toggle_scan)
        top.addWidget(self._scan_btn)
        root.addLayout(top)

        # Elevation banner if not admin
        if not is_admin():
            banner = QFrame()
            banner.setObjectName("NoticeBanner")
            bl = QHBoxLayout(banner)
            bl.setContentsMargins(14, 9, 14, 9)
            msg = QLabel(
                "当前为普通权限运行，部分 C 盘系统或受限目录将显示「受限访问」。"
                "建议点击右侧按钮以管理员最高权限重启，以实现全盘无遗漏扫描。"
            )
            msg.setObjectName("MutedText")
            msg.setWordWrap(True)
            elev_btn = QPushButton("以管理员最高权限重启")
            elev_btn.setObjectName("PrimaryBtn")
            elev_btn.clicked.connect(self._elevate_self)
            bl.addWidget(msg, 1)
            bl.addWidget(elev_btn)
            root.addWidget(banner)

        filters = [
            ("all", "全部"),
            ("safe", "○ 安全可清"),
            ("caution", "◑ 谨慎确认"),
            ("protected", "● 不可清理"),
            ("large500", ">500MB"),
            ("large1g", ">1GB"),
            ("large2g", ">2GB"),
        ]
        self._explorer = TreeAnalyzerWidget("deep_c", filters, self.settings, self)
        self._explorer.cleanup_completed.connect(self.cleanup_completed.emit)
        root.addWidget(self._explorer, 1)

    def _toggle_scan(self) -> None:
        if self._explorer.is_scanning():
            self._explorer.stop_scan()
            self._scan_btn.setText("正在停止...")
            self._scan_btn.setEnabled(False)
        else:
            sys_drive = os.environ.get("SystemDrive", "C:") + "\\"
            self._scan_btn.setText("停止扫描")
            self._explorer.start_scan(sys_drive, on_state_changed=self._on_scan_state)

    def _on_scan_state(self, running: bool) -> None:
        self._scan_btn.setEnabled(True)
        self._scan_btn.setText("停止扫描" if running else "重新全盘扫描 C:\\")

    def _elevate_self(self) -> None:
        if relaunch_as_admin(["--page", "deep_c"]):
            QApplication.quit()
        else:
            QMessageBox.warning(self, "提权取消", "未获得管理员授权，将继续以当前权限运行。")

    def on_activated(self) -> None:
        self._explorer.refresh_snapshot_list()
        self._explorer.try_auto_load_latest()

    def load_snapshot(self, db_path: str) -> None:
        self._explorer.load_snapshot(db_path)

    def shutdown(self) -> None:
        self._explorer.shutdown()
