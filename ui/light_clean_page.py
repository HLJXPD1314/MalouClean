"""Light C: Clean page for fast, zero-impact cache and temporary file cleanup."""

from __future__ import annotations

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.models import LightCleanCategory, LightCleanItem, format_size
from ui.dialogs import CleanConfirmDialog, CleanProgressDialog
from ui.workers import LightScanWorker


class LightCleanPage(QWidget):
    back_to_hub = Signal()
    cleanup_completed = Signal()

    def __init__(self, settings: dict, parent=None) -> None:
        super().__init__(parent)
        self.settings = settings
        self._categories: list[LightCleanCategory] = []
        self._worker: LightScanWorker | None = None
        self._updating_tree = False
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 18, 24, 16)
        root.setSpacing(12)

        # Header & controls
        top = QHBoxLayout()
        back_btn = QPushButton("← 返回 C 盘选项")
        back_btn.clicked.connect(self.back_to_hub.emit)
        top.addWidget(back_btn)

        title = QLabel("C 盘轻度清理（零风险纯缓存）")
        title.setObjectName("PageTitle")
        top.addSpacing(8)
        top.addWidget(title)
        top.addStretch()

        self._sel_all_btn = QPushButton("全选安全项")
        self._sel_all_btn.clicked.connect(self._select_all_safe)
        self._clear_sel_btn = QPushButton("取消全选")
        self._clear_sel_btn.clicked.connect(self._unselect_all)
        self._scan_btn = QPushButton("开始扫描")
        self._scan_btn.setObjectName("PrimaryBtn")
        self._scan_btn.clicked.connect(self.start_scan)

        top.addWidget(self._sel_all_btn)
        top.addWidget(self._clear_sel_btn)
        top.addWidget(self._scan_btn)
        root.addLayout(top)

        # Safety guarantee banner
        banner = QFrame()
        banner.setObjectName("NoticeBanner")
        bl = QHBoxLayout(banner)
        bl.setContentsMargins(14, 10, 14, 10)
        b_lbl = QLabel(
            "轻度清理仅针对系统临时文件、浏览器网页缓存、更新缓存、显卡着色器与开发包下载缓存。"
            "清与不清都完全不影响任何软件正常运行，绝不触碰聊天记录与个人文档。"
        )
        b_lbl.setObjectName("MutedText")
        b_lbl.setWordWrap(True)
        bl.addWidget(b_lbl)
        root.addWidget(banner)

        # Progress bar
        prog_row = QHBoxLayout()
        self._prog_lbl = QLabel("点击「开始扫描」即可快速检测 C 盘可安全清理缓存")
        self._prog_lbl.setObjectName("MutedText")
        self._prog_bar = QProgressBar()
        self._prog_bar.setRange(0, 100)
        self._prog_bar.setFixedWidth(220)
        prog_row.addWidget(self._prog_lbl, 1)
        prog_row.addWidget(self._prog_bar)
        root.addLayout(prog_row)

        # Category tree
        self._tree = QTreeWidget()
        self._tree.setColumnCount(4)
        self._tree.setHeaderLabels(["清理类别 / 详细路径", "占用大小", "文件数", "安全性与影响说明"])
        self._tree.setAlternatingRowColors(True)
        self._tree.setColumnWidth(0, 340)
        self._tree.setColumnWidth(1, 100)
        self._tree.setColumnWidth(2, 80)
        self._tree.itemChanged.connect(self._on_item_changed)
        root.addWidget(self._tree, 1)

        # Bottom action bar
        bar = QFrame()
        bar.setObjectName("ActionBar")
        abl = QHBoxLayout(bar)
        abl.setContentsMargins(16, 12, 16, 12)
        self._summary_lbl = QLabel("已选 0 项 · 可释放 0 B")
        self._summary_lbl.setObjectName("SectionTitle")

        self._perm_chk = QCheckBox("彻底删除（不经过回收站直接释放空间）")
        self._perm_chk.setChecked(not bool(self.settings.get("use_recycle_bin", True)))

        self._clean_btn = QPushButton("一键安全清理")
        self._clean_btn.setObjectName("PrimaryBtn")
        self._clean_btn.setEnabled(False)
        self._clean_btn.clicked.connect(self._run_clean)

        abl.addWidget(self._summary_lbl)
        abl.addStretch()
        abl.addWidget(self._perm_chk)
        abl.addSpacing(12)
        abl.addWidget(self._clean_btn)
        root.addWidget(bar)

    def start_scan(self) -> None:
        if self._worker and self._worker.isRunning():
            return
        self._tree.clear()
        self._categories = []
        self._scan_btn.setEnabled(False)
        self._clean_btn.setEnabled(False)
        self._prog_bar.setValue(0)
        self._prog_lbl.setText("正在快速扫描 C 盘安全缓存...")

        self._worker = LightScanWorker(self)
        self._worker.progress.connect(self._on_scan_progress)
        self._worker.finished_scan.connect(self._on_scan_finished)
        self._worker.failed.connect(self._on_scan_failed)
        self._worker.start()

    def _on_scan_progress(self, info: dict) -> None:
        self._prog_bar.setValue(info.get("percent", 0))
        self._prog_lbl.setText(info.get("message", ""))

    def _on_scan_finished(self, categories: list[LightCleanCategory]) -> None:
        self._categories = categories
        self._scan_btn.setEnabled(True)
        self._populate_tree()
        total = sum(c.total_size for c in categories)
        self._prog_bar.setValue(100)
        self._prog_lbl.setText(f"扫描完成：共发现 {len(categories)} 类无害缓存，合计 {format_size(total)}")

    def _on_scan_failed(self, err: str) -> None:
        self._scan_btn.setEnabled(True)
        self._prog_lbl.setText(f"扫描失败：{err}")

    def _populate_tree(self) -> None:
        self._updating_tree = True
        self._tree.clear()
        for cat in self._categories:
            cat_item = QTreeWidgetItem(self._tree)
            cat_item.setFlags(cat_item.flags() | Qt.ItemIsUserCheckable | Qt.ItemIsAutoTristate)
            cat_item.setText(0, cat.title)
            cat_item.setText(1, format_size(cat.total_size))
            cat_item.setText(2, str(cat.total_files))
            cat_item.setText(3, cat.impact_note)
            cat_item.setTextAlignment(1, Qt.AlignRight | Qt.AlignVCenter)
            cat_item.setTextAlignment(2, Qt.AlignRight | Qt.AlignVCenter)
            cat_item.setCheckState(0, Qt.Checked if cat.checked else Qt.Unchecked)
            cat_item.setData(0, Qt.UserRole, cat.id)

            for sub in cat.items:
                ch = QTreeWidgetItem(cat_item)
                ch.setFlags(ch.flags() | Qt.ItemIsUserCheckable)
                ch.setText(0, f"{sub.name}  ({sub.path})")
                ch.setText(1, format_size(sub.size))
                ch.setText(2, str(sub.file_count))
                ch.setText(3, sub.annotation)
                ch.setTextAlignment(1, Qt.AlignRight | Qt.AlignVCenter)
                ch.setTextAlignment(2, Qt.AlignRight | Qt.AlignVCenter)
                ch.setCheckState(0, Qt.Checked if sub.checked else Qt.Unchecked)
                ch.setData(0, Qt.UserRole, sub)

            cat_item.setExpanded(True)
        self._updating_tree = False
        self._update_summary()

    def _on_item_changed(self, item: QTreeWidgetItem, col: int) -> None:
        if self._updating_tree or col != 0:
            return
        data = item.data(0, Qt.UserRole)
        if isinstance(data, LightCleanItem):
            data.checked = item.checkState(0) == Qt.Checked
        self._update_summary()

    def _select_all_safe(self) -> None:
        self._updating_tree = True
        for i in range(self._tree.topLevelItemCount()):
            cat_item = self._tree.topLevelItem(i)
            is_rb = cat_item.data(0, Qt.UserRole) == "recycle_bin"
            state = Qt.Unchecked if is_rb else Qt.Checked
            for j in range(cat_item.childCount()):
                ch = cat_item.child(j)
                ch.setCheckState(0, state)
                obj = ch.data(0, Qt.UserRole)
                if isinstance(obj, LightCleanItem):
                    obj.checked = state == Qt.Checked
        self._updating_tree = False
        self._update_summary()

    def _unselect_all(self) -> None:
        self._updating_tree = True
        for i in range(self._tree.topLevelItemCount()):
            cat_item = self._tree.topLevelItem(i)
            for j in range(cat_item.childCount()):
                ch = cat_item.child(j)
                ch.setCheckState(0, Qt.Unchecked)
                obj = ch.data(0, Qt.UserRole)
                if isinstance(obj, LightCleanItem):
                    obj.checked = False
        self._updating_tree = False
        self._update_summary()

    def _checked_items(self) -> list[dict]:
        items: list[dict] = []
        for cat in self._categories:
            for it in cat.items:
                if it.checked:
                    items.append({
                        "path": it.path,
                        "size": it.size,
                        "is_recycle_bin": it.is_recycle_bin,
                    })
        return items

    def _update_summary(self) -> None:
        items = self._checked_items()
        total = sum(i["size"] for i in items)
        self._summary_lbl.setText(f"已选 {len(items)} 项 · 预计释放 {format_size(total)}")
        self._clean_btn.setEnabled(len(items) > 0)

    def _run_clean(self) -> None:
        items = self._checked_items()
        if not items:
            return
        use_rb = not self._perm_chk.isChecked()
        dlg = CleanConfirmDialog(items, use_rb, self)
        if dlg.exec() != QDialog.Accepted:
            return
        prog = CleanProgressDialog(items, use_rb, self)
        prog.exec()
        self.cleanup_completed.emit()
        self.start_scan()
