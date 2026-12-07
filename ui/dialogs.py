"""Dialogs: Cleanup confirmation, Cleanup progress/summary, Audit history, and Settings."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

from core.cleaner import load_clean_history
from core.models import CleanResult, format_size
from core.paths import get_data_dir, set_data_dir
from core.snapshot_store import clear_all_snapshots
from core.web_lookup import clear_web_cache
from ui.settings import save_settings
from ui.workers import CleanWorker


class CleanConfirmDialog(QDialog):
    """Explicit confirmation listing items to clean and deletion mode."""

    def __init__(self, items: list[dict], use_recycle_bin: bool, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("确认清理清单")
        self.resize(620, 440)
        total_size = sum(int(i.get("size", 0)) for i in items)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(12)

        title = QLabel(f"即将清理 {len(items)} 项（预计释放 {format_size(total_size)}）")
        title.setObjectName("SectionTitle")
        lay.addWidget(title)

        mode_txt = (
            "删除方式：移入回收站（安全可恢复，如发现误删可随时在回收站还原）"
            if use_recycle_bin
            else "删除方式：彻底永久删除（直接释放硬盘空间，无法通过回收站恢复！）"
        )
        mode_lbl = QLabel(mode_txt)
        mode_lbl.setObjectName("MutedText")
        mode_lbl.setWordWrap(True)
        lay.addWidget(mode_lbl)

        preview = QTextEdit()
        preview.setReadOnly(True)
        lines = []
        for idx, it in enumerate(items[:200], start=1):
            lines.append(f"{idx}. [{format_size(it.get('size', 0))}]  {it.get('path', '')}")
        if len(items) > 200:
            lines.append(f"... 其余 {len(items) - 200} 项已省略")
        preview.setPlainText("\n".join(lines))
        lay.addWidget(preview, 1)

        note = QLabel("安全校验：系统核心、已保护路径及当前运行中程序目录将在执行前再次自动拦截跳过。")
        note.setObjectName("SmallMuted")
        lay.addWidget(note)

        btns = QHBoxLayout()
        btns.addStretch()
        cancel_btn = QPushButton("取消")
        cancel_btn.clicked.connect(self.reject)
        ok_btn = QPushButton("确认执行清理")
        ok_btn.setObjectName("PrimaryBtn")
        ok_btn.clicked.connect(self.accept)
        btns.addWidget(cancel_btn)
        btns.addWidget(ok_btn)
        lay.addLayout(btns)


class CleanProgressDialog(QDialog):
    """Runs CleanWorker in background and shows live progress + final report."""

    def __init__(self, items: list[dict], use_recycle_bin: bool, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("正在执行安全清理")
        self.resize(560, 340)
        self.result_obj: CleanResult | None = None

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(12)

        self._status = QLabel("正在准备安全清理...")
        self._status.setObjectName("SectionTitle")
        lay.addWidget(self._status)

        self._bar = QProgressBar()
        self._bar.setRange(0, 100)
        lay.addWidget(self._bar)

        self._path_lbl = QLabel("")
        self._path_lbl.setObjectName("SmallMuted")
        self._path_lbl.setWordWrap(True)
        lay.addWidget(self._path_lbl)

        self._report = QTextEdit()
        self._report.setReadOnly(True)
        self._report.hide()
        lay.addWidget(self._report, 1)

        btns = QHBoxLayout()
        btns.addStretch()
        self._stop_btn = QPushButton("停止")
        self._stop_btn.clicked.connect(self._on_stop)
        self._close_btn = QPushButton("完成")
        self._close_btn.setObjectName("PrimaryBtn")
        self._close_btn.setEnabled(False)
        self._close_btn.clicked.connect(self.accept)
        btns.addWidget(self._stop_btn)
        btns.addWidget(self._close_btn)
        lay.addLayout(btns)

        self._worker = CleanWorker(items, use_recycle_bin=use_recycle_bin, parent=self)
        self._worker.progress.connect(self._on_progress)
        self._worker.finished_clean.connect(self._on_finished)
        self._worker.failed.connect(self._on_failed)
        self._worker.start()

    def _on_progress(self, info: dict) -> None:
        self._bar.setValue(info.get("percent", 0))
        self._status.setText(f"正在清理 ({info.get('current', 0)}/{info.get('total', 0)})...")
        self._path_lbl.setText(info.get("path", ""))

    def _on_stop(self) -> None:
        self._worker.stop()
        self._stop_btn.setEnabled(False)
        self._status.setText("正在安全停止...")

    def _on_finished(self, res: CleanResult) -> None:
        self.result_obj = res
        self._bar.setValue(100)
        self._stop_btn.setEnabled(False)
        self._close_btn.setEnabled(True)
        self._status.setText(f"清理完成：已释放约 {format_size(res.freed_bytes)}")
        self._path_lbl.setText("详细记录已写入本地审计日志")

        lines = [
            f"· 成功清理项目：{res.deleted_count} 项",
            f"· 释放空间总计：{format_size(res.freed_bytes)}",
            f"· 安全拦截保护：{len(res.skipped_protected)} 项",
            f"· 占用中自动跳过：{len(res.skipped_in_use)} 项",
        ]
        if res.skipped_protected:
            lines.append("\n[受系统保护未清理]")
            lines.extend(res.skipped_protected[:20])
        if res.skipped_in_use:
            lines.append("\n[正在被系统/软件占用而跳过]")
            lines.extend(res.skipped_in_use[:20])
        if res.errors:
            lines.append("\n[其他提示]")
            lines.extend(res.errors[:10])

        self._report.setPlainText("\n".join(lines))
        self._report.show()

    def _on_failed(self, msg: str) -> None:
        self._stop_btn.setEnabled(False)
        self._close_btn.setEnabled(True)
        self._status.setText("清理过程中发生异常")
        self._report.setPlainText(msg)
        self._report.show()


class HistoryDialog(QDialog):
    """Displays audit log of all past cleanups."""

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("清理操作日志")
        self.resize(780, 460)

        lay = QVBoxLayout(self)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(10)

        title = QLabel("历史清理审计记录（仅记录本软件执行的操作）")
        title.setObjectName("SectionTitle")
        lay.addWidget(title)

        table = QTableWidget(0, 5)
        table.setHorizontalHeaderLabels(["时间", "方式", "状态", "释放空间", "路径"])
        table.horizontalHeader().setSectionResizeMode(4, QHeaderView.Stretch)
        table.setEditTriggers(QTableWidget.NoEditTriggers)
        table.setSelectionBehavior(QTableWidget.SelectRows)

        rows = load_clean_history()
        table.setRowCount(len(rows))
        for r_idx, row in enumerate(rows):
            table.setItem(r_idx, 0, QTableWidgetItem(row.get("timestamp", "")))
            mode_map = {"recycle_bin": "回收站", "permanent": "彻底删除", "empty_recycle_bin": "清空回收站"}
            table.setItem(r_idx, 1, QTableWidgetItem(mode_map.get(row.get("mode", ""), row.get("mode", ""))))
            table.setItem(r_idx, 2, QTableWidgetItem(row.get("note", row.get("status", ""))))
            table.setItem(r_idx, 3, QTableWidgetItem(format_size(row.get("freed_bytes", 0))))
            table.setItem(r_idx, 4, QTableWidgetItem(row.get("path", "")))
        lay.addWidget(table, 1)

        btns = QHBoxLayout()
        btns.addStretch()
        close_btn = QPushButton("关闭")
        close_btn.setObjectName("PrimaryBtn")
        close_btn.clicked.connect(self.accept)
        btns.addWidget(close_btn)
        lay.addLayout(btns)


class SettingsDialog(QDialog):
    """Settings dialog for theme, data dir, animations, memory limit, threads, and AI API."""

    def __init__(self, current_settings: dict, parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("马喽净盘 · 软件设置")
        self.resize(580, 620)
        self.updated_settings = dict(current_settings)
        self._initial_data_dir = get_data_dir()

        outer = QVBoxLayout(self)
        outer.setContentsMargins(20, 16, 20, 16)
        outer.setSpacing(12)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        content = QWidget()
        lay = QVBoxLayout(content)
        lay.setContentsMargins(4, 4, 8, 4)
        lay.setSpacing(12)

        form = QFormLayout()
        form.setSpacing(10)

        self._theme_combo = QComboBox()
        self._theme_combo.addItem("Apple 极简浅色（白 / 灰 / 黑）", "light")
        self._theme_combo.addItem("Apple 极简深色（黑 / 炭灰 / 白）", "dark")
        idx = 1 if current_settings.get("theme") == "dark" else 0
        self._theme_combo.setCurrentIndex(idx)
        form.addRow("界面风格：", self._theme_combo)

        self._mem_combo = QComboBox()
        for mb, label in (
            (256, "256 MB（轻量省内存）"),
            (512, "512 MB（默认推荐）"),
            (1024, "1024 MB（1 GB · 大盘流畅）"),
            (2048, "2048 MB（2 GB · 高速缓存）"),
            (0, "不限制（由系统自动调度）"),
        ):
            self._mem_combo.addItem(label, mb)
        cur_mem = int(current_settings.get("max_memory_mb", 512))
        mem_idx = self._mem_combo.findData(cur_mem)
        self._mem_combo.setCurrentIndex(mem_idx if mem_idx >= 0 else 1)
        form.addRow("最大内存占用：", self._mem_combo)

        self._thread_combo = QComboBox()
        for th, label in (
            (0, "自动（按 CPU 核心数并发）"),
            (2, "2 线程（低硬盘负载）"),
            (4, "4 线程（均衡推荐）"),
            (6, "6 线程（高速并发）"),
            (8, "8 线程（固态硬盘极限并发）"),
        ):
            self._thread_combo.addItem(label, th)
        cur_th = int(current_settings.get("scan_threads", 0))
        th_idx = self._thread_combo.findData(cur_th)
        self._thread_combo.setCurrentIndex(th_idx if th_idx >= 0 else 0)
        form.addRow("扫描并发线程：", self._thread_combo)

        self._auto_snap_chk = QCheckBox("进入深度清理/其他硬盘页时自动加载上次扫描记录")
        self._auto_snap_chk.setChecked(bool(current_settings.get("auto_load_snapshot", True)))
        form.addRow("扫描记录：", self._auto_snap_chk)

        self._recycle_chk = QCheckBox("默认先移入系统回收站（推荐，误删可恢复）")
        self._recycle_chk.setChecked(bool(current_settings.get("use_recycle_bin", True)))
        form.addRow("清理方式：", self._recycle_chk)

        # Data storage directory row (zero-registry)
        data_row = QHBoxLayout()
        self._data_dir_edit = QLineEdit(self._initial_data_dir)
        browse_data_btn = QPushButton("浏览...")
        browse_data_btn.clicked.connect(self._browse_data_dir)
        data_row.addWidget(self._data_dir_edit, 1)
        data_row.addWidget(browse_data_btn)
        form.addRow("数据存储目录：", data_row)

        self._migrate_chk = QCheckBox("更换数据目录时自动迁移原有的扫描记录、日志与设置")
        self._migrate_chk.setChecked(True)
        form.addRow("", self._migrate_chk)
        lay.addLayout(form)

        # Granular animation toggles
        anim_title = QLabel("动画效果开关（可逐项单独关闭或开启）")
        anim_title.setObjectName("SectionTitle")
        lay.addWidget(anim_title)

        self._anim_startup = QCheckBox("启动软件时平滑渐入动画")
        self._anim_startup.setChecked(bool(current_settings.get("anim_startup_fade", True)))
        self._anim_close = QCheckBox("关闭软件时优雅渐出动画")
        self._anim_close.setChecked(bool(current_settings.get("anim_close_fade", True)))
        self._anim_page = QCheckBox("切换页面时渐入过渡动画")
        self._anim_page.setChecked(bool(current_settings.get("anim_page_transition", True)))
        self._anim_click = QCheckBox("点击卡片与选项时微动效反馈")
        self._anim_click.setChecked(bool(current_settings.get("anim_button_feedback", True)))
        for chk in (self._anim_startup, self._anim_close, self._anim_page, self._anim_click):
            lay.addWidget(chk)

        sep = QLabel("可选：联网用途标注增强（不填也可直接使用内置免费联网检索）")
        sep.setObjectName("SmallMuted")
        sep.setWordWrap(True)
        lay.addWidget(sep)

        api_form = QFormLayout()
        api_form.setSpacing(10)
        self._base_url = QLineEdit(current_settings.get("api_base_url", ""))
        self._base_url.setPlaceholderText("例如：https://api.openai.com/v1（留空则免配置网页检索）")
        self._api_key = QLineEdit(current_settings.get("api_key", ""))
        self._api_key.setEchoMode(QLineEdit.Password)
        self._api_key.setPlaceholderText("可选 API Key")
        self._api_model = QLineEdit(current_settings.get("api_model", ""))
        self._api_model.setPlaceholderText("例如：gpt-4o-mini / deepseek-chat")

        api_form.addRow("API Base URL：", self._base_url)
        api_form.addRow("API Key：", self._api_key)
        api_form.addRow("模型名称：", self._api_model)
        lay.addLayout(api_form)

        cache_row = QHBoxLayout()
        clear_cache_btn = QPushButton("清除联网查询缓存")
        clear_cache_btn.clicked.connect(self._on_clear_cache)
        clear_snap_btn = QPushButton("清空已保存扫描记录")
        clear_snap_btn.clicked.connect(self._on_clear_snapshots)
        cache_row.addWidget(clear_cache_btn)
        cache_row.addWidget(clear_snap_btn)
        cache_row.addStretch()
        lay.addLayout(cache_row)
        lay.addStretch()

        scroll.setWidget(content)
        outer.addWidget(scroll, 1)

        btns = QHBoxLayout()
        btns.addStretch()
        cancel_btn = QPushButton("取消")
        cancel_btn.clicked.connect(self.reject)
        save_btn = QPushButton("保存设置")
        save_btn.setObjectName("PrimaryBtn")
        save_btn.clicked.connect(self._on_save)
        btns.addWidget(cancel_btn)
        btns.addWidget(save_btn)
        outer.addLayout(btns)

    def _browse_data_dir(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, "选择数据存储目录", self._data_dir_edit.text())
        if folder:
            self._data_dir_edit.setText(folder)

    def _on_clear_cache(self) -> None:
        clear_web_cache()
        QMessageBox.information(self, "提示", "本地联网标注缓存已清除。")

    def _on_clear_snapshots(self) -> None:
        removed = clear_all_snapshots()
        QMessageBox.information(self, "提示", f"已清除 {removed} 份已保存的扫描快照记录。")

    def _on_save(self) -> None:
        new_dir = self._data_dir_edit.text().strip()
        if new_dir and new_dir != self._initial_data_dir:
            ok, msg = set_data_dir(new_dir, migrate_existing=self._migrate_chk.isChecked())
            if not ok:
                QMessageBox.warning(self, "目录不可用", msg)
                return

        self.updated_settings = {
            "theme": self._theme_combo.currentData(),
            "max_memory_mb": int(self._mem_combo.currentData()),
            "scan_threads": int(self._thread_combo.currentData()),
            "auto_load_snapshot": self._auto_snap_chk.isChecked(),
            "use_recycle_bin": self._recycle_chk.isChecked(),
            "anim_startup_fade": self._anim_startup.isChecked(),
            "anim_close_fade": self._anim_close.isChecked(),
            "anim_page_transition": self._anim_page.isChecked(),
            "anim_button_feedback": self._anim_click.isChecked(),
            "api_base_url": self._base_url.text().strip(),
            "api_key": self._api_key.text().strip(),
            "api_model": self._api_model.text().strip(),
        }
        save_settings(self.updated_settings)
        self.accept()
