"""Entry point for 马喽净盘 · MalouClean desktop application."""

from __future__ import annotations

import argparse
import os
import sys

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QMessageBox

from core.crash_guard import install_crash_guard
from ui.main_window import MainWindow
from ui.settings import load_settings
from ui.theme import apply_app_theme


def main() -> int:
    install_crash_guard("马喽净盘 MalouClean")

    parser = argparse.ArgumentParser(description="马喽净盘 MalouClean - 极简安全清理与系统瘦身")
    parser.add_argument("--page", default="home", choices=["home", "c_hub", "light_c", "deep_c", "other", "toolkit"])
    parser.add_argument("--test-smoke", action="store_true", help="Instantiate UI, cycle pages, and exit cleanly")
    args = parser.parse_args()

    app = QApplication(sys.argv)
    app.setApplicationName("MalouClean")
    app.setApplicationDisplayName("马喽净盘 MalouClean")
    app.setOrganizationName("MalouClean")
    apply_app_theme(app, load_settings().get("theme", "light"))

    # Require proper installation when running frozen (unless smoke test)
    if getattr(sys, "frozen", False) and not args.test_smoke:
        exe_dir = os.path.dirname(os.path.abspath(sys.executable))
        manifest = os.path.join(exe_dir, "install_manifest.json")
        if not os.path.isfile(manifest):
            QMessageBox.warning(
                None,
                "马喽净盘 · 未安装提示",
                "检测到当前程序尚未通过安装向导完成安装。\n\n"
                "请先运行安装包内的「马喽净盘_安装向导.exe」完成安装后再使用。",
            )
            return 1

    win = MainWindow(initial_page=args.page, smoke_mode=args.test_smoke)

    if args.test_smoke:
        win.show()
        for key in ("home", "c_hub", "light_c", "deep_c", "other", "toolkit", "home"):
            win.navigate(key, animate=False)
            app.processEvents()
        QTimer.singleShot(50, app.quit)
        return app.exec()

    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
