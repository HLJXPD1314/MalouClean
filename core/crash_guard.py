"""Global exception handler, crash logger, and safe timestamp formatter."""

from __future__ import annotations

import os
import sys
import threading
import traceback
from datetime import datetime

from core.paths import get_data_dir


def safe_format_mtime(ts: float) -> str:
    """Safely format a POSIX timestamp into YYYY-MM-DD HH:MM without ever raising."""
    if not ts or ts <= 0:
        return "未知"
    try:
        return datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M")
    except (OSError, OverflowError, ValueError, TypeError):
        return "未知"


def _write_crash_log(app_name: str, exc_type, exc_value, exc_tb) -> str:
    logs_dir = os.path.join(get_data_dir(), "logs")
    os.makedirs(logs_dir, exist_ok=True)
    log_fp = os.path.join(logs_dir, "crash.log")
    tb_text = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with open(log_fp, "a", encoding="utf-8") as f:
            f.write(f"\n[{stamp}] {app_name} 未捕获异常:\n{tb_text}\n")
    except OSError:
        pass
    return log_fp


def install_crash_guard(app_name: str = "马喽净盘 MalouClean") -> None:
    """Install sys.excepthook and threading.excepthook to prevent silent crashes."""

    def _handle_sys_exc(exc_type, exc_value, exc_tb) -> None:
        if issubclass(exc_type, KeyboardInterrupt):
            sys.__excepthook__(exc_type, exc_value, exc_tb)
            return
        log_fp = _write_crash_log(app_name, exc_type, exc_value, exc_tb)
        try:
            from PySide6.QtWidgets import QApplication, QMessageBox

            if QApplication.instance() is not None:
                QMessageBox.critical(
                    None,
                    f"{app_name} - 异常保护提示",
                    f"程序拦截到一个异常并已安全保护，详情已写入日志：\n{log_fp}\n\n"
                    f"错误信息：{exc_type.__name__}: {exc_value}",
                )
        except Exception:
            pass

    def _handle_thread_exc(args) -> None:
        _write_crash_log(app_name, args.exc_type, args.exc_value, args.exc_traceback)

    sys.excepthook = _handle_sys_exc
    threading.excepthook = _handle_thread_exc
