"""Main application window for 马喽净盘 · MalouClean with Apple-style animations."""

from __future__ import annotations

import os
import sys

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from core.memory_guard import get_process_memory_mb, trim_memory_if_needed
from core.privileges import is_admin, relaunch_as_admin
from ui.animations import animate_widget_fade_in, animate_window_fade_in, animate_window_fade_out
from ui.c_hub_page import CHubPage
from ui.deep_clean_page import DeepCleanPage
from ui.dialogs import HistoryDialog, SettingsDialog
from ui.home_page import HomePage
from ui.light_clean_page import LightCleanPage
from ui.other_drive_page import OtherDrivePage
from ui.settings import load_settings
from ui.theme import apply_app_theme
from ui.toolkit_page import ToolkitPage


def resource_path(relative: str) -> str:
    if hasattr(sys, "_MEIPASS"):
        return os.path.join(sys._MEIPASS, relative)  # type: ignore[attr-defined]
    return os.path.abspath(os.path.join(os.path.dirname(__file__), "..", relative))


class MainWindow(QMainWindow):
    """Main window hosting the 6 Apple-minimalist monochrome pages."""

    PAGE_KEYS = ("home", "c_hub", "light_c", "deep_c", "other", "toolkit")

    def __init__(self, initial_page: str = "home", smoke_mode: bool = False) -> None:
        super().__init__()
        self.settings = load_settings()
        self._smoke_mode = smoke_mode
        self._closing_confirmed = False
        self.setWindowTitle("马喽净盘 · MalouClean")
        self.resize(1240, 790)
        self.setMinimumSize(1040, 680)

        icon_fp = resource_path(os.path.join("assets", "app_icon.ico"))
        if os.path.isfile(icon_fp):
            self.setWindowIcon(QIcon(icon_fp))

        self._build_ui()
        self.apply_theme()
        self.navigate(initial_page if initial_page in self.PAGE_KEYS else "home", animate=False)

        self._mem_timer = QTimer(self)
        self._mem_timer.setInterval(3000)
        self._mem_timer.timeout.connect(self._update_memory_badge)
        self._mem_timer.start()
        self._update_memory_badge()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if not self._smoke_mode and not getattr(self, "_shown_once", False):
            self._shown_once = True
            animate_window_fade_in(
                self, enabled=bool(self.settings.get("anim_startup_fade", True))
            )

    def closeEvent(self, event) -> None:
        if self._smoke_mode or self._closing_confirmed or not bool(self.settings.get("anim_close_fade", True)):
            self._shutdown_pages()
            super().closeEvent(event)
            return

        event.ignore()
        self._closing_confirmed = True
        self._shutdown_pages()
        animate_window_fade_out(
            self,
            enabled=True,
            on_finished=self.close,
        )

    def _shutdown_pages(self) -> None:
        self._mem_timer.stop()
        self._deep_page.shutdown()
        self._other_page.shutdown()

    def _build_ui(self) -> None:
        central = QWidget()
        central.setObjectName("RootCanvas")
        self.setCentralWidget(central)

        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Persistent monochrome header bar
        header = QFrame()
        header.setObjectName("HeaderBar")
        header.setFixedHeight(54)
        hl = QHBoxLayout(header)
        hl.setContentsMargins(24, 0, 24, 0)
        hl.setSpacing(12)

        brand = QLabel("■ 马喽净盘 MalouClean")
        brand.setStyleSheet("font-size: 15px; font-weight: 800; letter-spacing: 0.4px;")
        hl.addWidget(brand)

        self._breadcrumb = QLabel("/ 首页")
        self._breadcrumb.setObjectName("MutedText")
        hl.addWidget(self._breadcrumb)
        hl.addStretch()

        self._mem_badge = QLabel("内存 -- MB")
        self._mem_badge.setObjectName("MonoBadge")
        hl.addWidget(self._mem_badge)

        if is_admin():
            priv_lbl = QLabel("● 管理员最高权限")
            priv_lbl.setObjectName("AdminBadge")
            hl.addWidget(priv_lbl)
        else:
            priv_btn = QPushButton("○ 普通权限 · 点击提权")
            priv_btn.setObjectName("PillBtn")
            priv_btn.clicked.connect(self._elevate_current_page)
            hl.addWidget(priv_btn)

        log_btn = QPushButton("清理日志")
        log_btn.setObjectName("LinkBtn")
        log_btn.clicked.connect(self._open_history)
        hl.addWidget(log_btn)

        set_btn = QPushButton("设置")
        set_btn.setObjectName("LinkBtn")
        set_btn.clicked.connect(self._open_settings)
        hl.addWidget(set_btn)

        root.addWidget(header)

        # Page stack
        self._stack = QStackedWidget()
        self._home_page = HomePage(self.settings, self)
        self._c_hub_page = CHubPage(self.settings, self)
        self._light_page = LightCleanPage(self.settings, self)
        self._deep_page = DeepCleanPage(self.settings, self)
        self._other_page = OtherDrivePage(self.settings, self)
        self._toolkit_page = ToolkitPage(self.settings, self)

        self._pages = {
            "home": self._home_page,
            "c_hub": self._c_hub_page,
            "light_c": self._light_page,
            "deep_c": self._deep_page,
            "other": self._other_page,
            "toolkit": self._toolkit_page,
        }
        for k in self.PAGE_KEYS:
            self._stack.addWidget(self._pages[k])

        root.addWidget(self._stack, 1)

        # Wire navigation
        self._home_page.open_c_hub.connect(lambda: self.navigate("c_hub"))
        self._home_page.open_other_drives.connect(lambda: self.navigate("other"))
        self._home_page.open_toolkit.connect(lambda: self.navigate("toolkit"))

        self._c_hub_page.back_home.connect(lambda: self.navigate("home"))
        self._c_hub_page.open_deep_c.connect(lambda: self.navigate("deep_c"))
        self._c_hub_page.open_light_c.connect(lambda: self.navigate("light_c"))

        self._light_page.back_to_hub.connect(lambda: self.navigate("c_hub"))
        self._deep_page.back_to_hub.connect(lambda: self.navigate("c_hub"))
        self._other_page.back_home.connect(lambda: self.navigate("home"))
        self._toolkit_page.back_home.connect(lambda: self.navigate("home"))
        self._toolkit_page.open_snapshot_requested.connect(self._open_snapshot_from_toolkit)

        # Refresh disk bars after any cleanup
        self._light_page.cleanup_completed.connect(self._refresh_all_disk_views)
        self._deep_page.cleanup_completed.connect(self._refresh_all_disk_views)
        self._other_page.cleanup_completed.connect(self._refresh_all_disk_views)
        self._toolkit_page.cleanup_completed.connect(self._refresh_all_disk_views)

    def navigate(self, key: str, animate: bool = True) -> None:
        if key not in self._pages:
            key = "home"
        self._current_page_key = key
        page = self._pages[key]
        self._stack.setCurrentWidget(page)
        if animate and not self._smoke_mode:
            animate_widget_fade_in(
                page, enabled=bool(self.settings.get("anim_page_transition", True))
            )

        crumbs = {
            "home": "/ 首页",
            "c_hub": "/ 首页 / 清理 C 盘",
            "light_c": "/ 首页 / 清理 C 盘 / 轻度清理",
            "deep_c": "/ 首页 / 清理 C 盘 / 深度清理",
            "other": "/ 首页 / 清理其他硬盘",
            "toolkit": "/ 首页 / 更多工具",
        }
        self._breadcrumb.setText(crumbs.get(key, "/ 首页"))
        if key == "home":
            self._home_page.refresh_drives()
        elif key == "c_hub":
            self._c_hub_page.refresh_c_status()
        elif key == "deep_c":
            self._deep_page.on_activated()
        elif key == "other":
            self._other_page.on_activated()
        elif key == "toolkit":
            self._toolkit_page.on_activated()

    def _open_snapshot_from_toolkit(self, mode: str, db_path: str) -> None:
        if mode == "deep_c":
            self.navigate("deep_c")
            self._deep_page.load_snapshot(db_path)
        else:
            self.navigate("other")
            self._other_page.load_snapshot(db_path)

    def _update_memory_badge(self) -> None:
        cap = int(self.settings.get("max_memory_mb", 512))
        trim_memory_if_needed(cap)
        cur = get_process_memory_mb()
        cap_txt = f"{cap} MB" if cap > 0 else "无限制"
        self._mem_badge.setText(f"内存 {cur:.0f} MB / {cap_txt}")

    def _refresh_all_disk_views(self) -> None:
        self._home_page.refresh_drives()
        self._c_hub_page.refresh_c_status()

    def _elevate_current_page(self) -> None:
        if relaunch_as_admin(["--page", getattr(self, "_current_page_key", "home")]):
            QApplication.quit()
        else:
            QMessageBox.information(self, "提示", "已取消管理员授权，软件将继续以当前权限运行。")

    def _open_history(self) -> None:
        HistoryDialog(self).exec()

    def _open_settings(self) -> None:
        dlg = SettingsDialog(self.settings, self)
        if dlg.exec() == QDialog.Accepted:
            self.settings.update(dlg.updated_settings)
            self.apply_theme()
            self._update_memory_badge()

    def apply_theme(self) -> None:
        apply_app_theme(QApplication.instance(), self.settings.get("theme", "light"))
