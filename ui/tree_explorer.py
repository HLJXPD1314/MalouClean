"""Zero-freeze SQLite snapshot tree explorer + inspector panel + saved-record manager."""

from __future__ import annotations

import os
import subprocess
from typing import Optional

from PySide6.QtCore import QModelIndex, Qt, QTimer, Signal
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMenu,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTextEdit,
    QTreeView,
    QVBoxLayout,
    QWidget,
)

from core.crash_guard import safe_format_mtime
from core.models import format_size
from core.pe_info import read_pe_version_info
from core.snapshot_store import (
    NodeRow,
    SnapshotReader,
    delete_snapshot,
    get_latest_snapshot,
    list_snapshots,
)
from ui.dialogs import CleanConfirmDialog, CleanProgressDialog
from ui.tree_model import LazySnapshotTreeModel
from ui.workers import (
    BatchWebLookupWorker,
    FullScanWorker,
    SnapshotFilterWorker,
    WebLookupWorker,
)


class TreeAnalyzerWidget(QWidget):
    """High-speed lazy tree explorer backed by persistent SQLite snapshots."""

    cleanup_completed = Signal()

    def __init__(
        self,
        mode: str,
        filter_specs: list[tuple[str, str]],
        settings: dict,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.mode = mode
        self.settings = settings
        self._filter_specs = filter_specs
        self._scan_worker: Optional[FullScanWorker] = None
        self._active_workers: set = set()
        self._web_worker: Optional[WebLookupWorker] = None
        self._batch_worker: Optional[BatchWebLookupWorker] = None
        self._reader: Optional[SnapshotReader] = None
        self._selected_node: Optional[NodeRow] = None
        self._selected_index: QModelIndex = QModelIndex()
        self._last_root_path: str = ""
        self._active_filter_mode: str = "all"
        self._filter_seq: int = 0

        self._model = LazySnapshotTreeModel(self)
        self._model.selection_changed.connect(self._on_selection_stats)

        self._search_timer = QTimer(self)
        self._search_timer.setSingleShot(True)
        self._search_timer.setInterval(260)
        self._search_timer.timeout.connect(self._apply_query)

        self._build_ui()
        self.refresh_snapshot_list()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(8)

        # Saved snapshot record bar
        snap_bar = QFrame()
        snap_bar.setObjectName("NoticeBanner")
        sbl = QHBoxLayout(snap_bar)
        sbl.setContentsMargins(12, 6, 12, 6)
        sbl.setSpacing(8)
        s_lbl = QLabel("已保存扫描记录：")
        s_lbl.setObjectName("SmallMuted")
        self._snap_combo = QComboBox()
        self._snap_combo.setMinimumWidth(340)
        self._load_snap_btn = QPushButton("加载记录")
        self._load_snap_btn.clicked.connect(self._on_load_selected_snapshot)
        self._del_snap_btn = QPushButton("删除记录")
        self._del_snap_btn.clicked.connect(self._on_delete_selected_snapshot)
        sbl.addWidget(s_lbl)
        sbl.addWidget(self._snap_combo, 1)
        sbl.addWidget(self._load_snap_btn)
        sbl.addWidget(self._del_snap_btn)
        root.addWidget(snap_bar)

        # Filter pills + search + batch lookup
        filter_row = QHBoxLayout()
        filter_row.setSpacing(6)
        self._filter_group = QButtonGroup(self)
        self._filter_group.setExclusive(True)
        for idx, (key, label) in enumerate(self._filter_specs):
            btn = QPushButton(label)
            btn.setObjectName("PillBtn")
            btn.setCheckable(True)
            if idx == 0:
                btn.setChecked(True)
            btn.clicked.connect(lambda _=False, k=key: self._on_filter_pill(k))
            self._filter_group.addButton(btn)
            filter_row.addWidget(btn)

        filter_row.addSpacing(8)
        self._search_edit = QLineEdit()
        self._search_edit.setPlaceholderText("搜索名称、路径或用途关键词（毫秒级索引检索）...")
        self._search_edit.textChanged.connect(lambda _t: self._search_timer.start())
        filter_row.addWidget(self._search_edit, 1)

        self._select_safe_btn = QPushButton("全选安全项")
        safe_menu = QMenu(self._select_safe_btn)
        for label, min_mb in (
            ("勾选全部安全项", 0),
            ("仅勾选安全项 (> 100 MB)", 100),
            ("仅勾选安全项 (> 500 MB)", 500),
            ("仅勾选安全项 (> 1 GB)", 1024),
            ("仅勾选安全项 (> 2 GB)", 2048),
        ):
            act = safe_menu.addAction(label)
            act.triggered.connect(
                lambda _=False, mb=min_mb: self._model.select_safe_with_min_bytes(mb * 1024 * 1024)
            )
        self._select_safe_btn.setMenu(safe_menu)
        self._clear_sel_btn = QPushButton("取消全选")
        self._clear_sel_btn.clicked.connect(self._model.clear_all_checks)
        self._batch_web_btn = QPushButton("批量联网标注未知目录")
        self._batch_web_btn.setEnabled(False)
        self._batch_web_btn.clicked.connect(self._start_batch_web_lookup)

        filter_row.addWidget(self._select_safe_btn)
        filter_row.addWidget(self._clear_sel_btn)
        filter_row.addWidget(self._batch_web_btn)
        root.addLayout(filter_row)

        # Progress & stats line
        prog_row = QHBoxLayout()
        self._prog_lbl = QLabel("就绪 · 可直接加载历史扫描记录或点击「开始扫描」")
        self._prog_lbl.setObjectName("MutedText")
        self._prog_bar = QProgressBar()
        self._prog_bar.setRange(0, 100)
        self._prog_bar.setValue(0)
        self._prog_bar.setFixedWidth(200)
        prog_row.addWidget(self._prog_lbl, 1)
        prog_row.addWidget(self._prog_bar)
        root.addLayout(prog_row)

        # Splitter: Left TreeView + Right Inspector
        splitter = QSplitter(Qt.Horizontal)
        splitter.setHandleWidth(4)

        self._tree = QTreeView()
        self._tree.setModel(self._model)
        self._tree.setAlternatingRowColors(True)
        self._tree.setUniformRowHeights(True)
        self._tree.setSelectionBehavior(QTreeView.SelectRows)
        header = self._tree.header()
        header.setSectionResizeMode(0, QHeaderView.Interactive)
        header.setSectionResizeMode(1, QHeaderView.Fixed)
        header.setSectionResizeMode(2, QHeaderView.Fixed)
        header.setSectionResizeMode(3, QHeaderView.Fixed)
        header.setSectionResizeMode(4, QHeaderView.Stretch)
        self._tree.setColumnWidth(0, 290)
        self._tree.setColumnWidth(1, 90)
        self._tree.setColumnWidth(2, 62)
        self._tree.setColumnWidth(3, 100)
        self._tree.selectionModel().currentChanged.connect(self._on_current_changed)
        splitter.addWidget(self._tree)

        # Inspector Panel
        inspector = QFrame()
        inspector.setObjectName("InspectorPanel")
        inspector.setMinimumWidth(300)
        inspector.setMaximumWidth(400)
        il = QVBoxLayout(inspector)
        il.setContentsMargins(16, 16, 16, 16)
        il.setSpacing(10)

        ititle = QLabel("项目详情与用途分析")
        ititle.setObjectName("SectionTitle")
        il.addWidget(ititle)

        self._insp_name = QLabel("请在左侧点击任意文件或文件夹")
        self._insp_name.setStyleSheet("font-size: 14px; font-weight: 700;")
        self._insp_name.setWordWrap(True)
        il.addWidget(self._insp_name)

        self._insp_badge = QLabel("未选择")
        self._insp_badge.setObjectName("MonoBadge")
        self._insp_badge.setFixedHeight(24)
        il.addWidget(self._insp_badge, 0, Qt.AlignLeft)

        self._insp_meta = QLabel("")
        self._insp_meta.setObjectName("SmallMuted")
        self._insp_meta.setWordWrap(True)
        il.addWidget(self._insp_meta)

        path_lbl = QLabel("完整路径")
        path_lbl.setObjectName("SmallMuted")
        il.addWidget(path_lbl)
        self._insp_path = QLineEdit()
        self._insp_path.setReadOnly(True)
        il.addWidget(self._insp_path)

        ann_lbl = QLabel("用途识别 / 疑似用途分析")
        ann_lbl.setObjectName("SmallMuted")
        il.addWidget(ann_lbl)
        self._insp_detail = QTextEdit()
        self._insp_detail.setReadOnly(True)
        self._insp_detail.setPlainText("扫描或加载记录后，点击左侧目录即可在此查看它的详细用途、是否属于已卸载软件残留，或一键联网搜索说明。")
        il.addWidget(self._insp_detail, 1)

        insp_btns = QVBoxLayout()
        insp_btns.setSpacing(8)
        self._web_btn = QPushButton("联网搜索此项用途")
        self._web_btn.setObjectName("PrimaryBtn")
        self._web_btn.setEnabled(False)
        self._web_btn.clicked.connect(self._on_lookup_selected)

        self._open_loc_btn = QPushButton("在资源管理器中打开")
        self._open_loc_btn.setEnabled(False)
        self._open_loc_btn.clicked.connect(self._on_open_in_explorer)

        insp_btns.addWidget(self._web_btn)
        insp_btns.addWidget(self._open_loc_btn)
        il.addLayout(insp_btns)

        splitter.addWidget(inspector)
        splitter.setStretchFactor(0, 3)
        splitter.setStretchFactor(1, 1)
        root.addWidget(splitter, 1)

        # Bottom action bar
        bar = QFrame()
        bar.setObjectName("ActionBar")
        abl = QHBoxLayout(bar)
        abl.setContentsMargins(16, 12, 16, 12)
        self._sel_summary = QLabel("已勾选 0 项 · 预计释放 0 B")
        self._sel_summary.setObjectName("SectionTitle")

        self._perm_chk = QCheckBox("彻底删除（不进回收站）")
        self._perm_chk.setChecked(not bool(self.settings.get("use_recycle_bin", True)))

        self._clean_btn = QPushButton("安全清理选中项")
        self._clean_btn.setObjectName("PrimaryBtn")
        self._clean_btn.setEnabled(False)
        self._clean_btn.clicked.connect(self._on_clean_clicked)

        abl.addWidget(self._sel_summary)
        abl.addStretch()
        abl.addWidget(self._perm_chk)
        abl.addSpacing(12)
        abl.addWidget(self._clean_btn)
        root.addWidget(bar)

    def refresh_snapshot_list(self) -> None:
        snaps = list_snapshots(mode=self.mode)
        self._snap_combo.clear()
        if not snaps:
            self._snap_combo.addItem("暂无已保存的扫描记录", "")
            self._load_snap_btn.setEnabled(False)
            self._del_snap_btn.setEnabled(False)
            return
        for s in snaps:
            total_str = format_size(int(s.get("total_bytes", 0)))
            label = f"{s.get('root_path', '')} · {s.get('created_at', '')} · {total_str} ({int(s.get('files', 0)):,} 文件)"
            self._snap_combo.addItem(label, s["db_path"])
        self._load_snap_btn.setEnabled(True)
        self._del_snap_btn.setEnabled(True)

    def try_auto_load_latest(self, root_path: Optional[str] = None) -> bool:
        if not bool(self.settings.get("auto_load_snapshot", True)):
            return False
        if self._reader is not None:
            return True
        snap = get_latest_snapshot(self.mode, root_path=root_path)
        if snap:
            self.load_snapshot(snap["db_path"])
            return True
        return False

    def load_snapshot(self, db_path: str) -> None:
        if not db_path or not os.path.isfile(db_path):
            return
        self._close_reader()
        max_mem = int(self.settings.get("max_memory_mb", 512))
        self._reader = SnapshotReader(db_path, max_memory_mb=max_mem)
        meta = self._reader.get_meta()
        self._last_root_path = meta.get("root_path", "")
        self._model.set_reader(self._reader)
        self._batch_web_btn.setEnabled(True)
        self._selected_node = None
        self._selected_index = QModelIndex()
        self._web_btn.setEnabled(False)
        self._open_loc_btn.setEnabled(False)

        # Reset filter pills & search to tree mode
        self._active_filter_mode = "all"
        btns = self._filter_group.buttons()
        if btns:
            btns[0].setChecked(True)
        self._search_edit.blockSignals(True)
        self._search_edit.clear()
        self._search_edit.blockSignals(False)

        self._prog_bar.setRange(0, 100)
        self._prog_bar.setValue(100)
        self._prog_lbl.setText(
            f"已加载记录（{meta.get('created_at', '')} · 扫描耗时 {meta.get('elapsed', '0')}s）："
            f"共 {int(meta.get('dirs', 0)):,} 目录 · {int(meta.get('files', 0)):,} 文件 · "
            f"总计 {format_size(int(meta.get('total_bytes', 0)))} · 受限/保护 {int(meta.get('protected_count', 0)):,} 处"
        )
        self.refresh_snapshot_list()
        idx = self._snap_combo.findData(db_path)
        if idx >= 0:
            self._snap_combo.setCurrentIndex(idx)

    def _close_reader(self) -> None:
        self._model.set_reader(None)
        if self._reader is not None:
            self._reader.close()
            self._reader = None

    def _on_load_selected_snapshot(self) -> None:
        db_path = self._snap_combo.currentData()
        if db_path:
            self.load_snapshot(db_path)

    def _on_delete_selected_snapshot(self) -> None:
        db_path = self._snap_combo.currentData()
        if not db_path:
            return
        if self._reader and os.path.normpath(self._reader.db_path) == os.path.normpath(db_path):
            self._close_reader()
            self._prog_lbl.setText("已删除当前记录")
        delete_snapshot(db_path)
        self.refresh_snapshot_list()

    def start_scan(self, root_path: str, on_state_changed=None) -> None:
        if self._scan_worker and self._scan_worker.isRunning():
            return
        self._last_root_path = root_path
        self._close_reader()
        self._selected_node = None
        self._web_btn.setEnabled(False)
        self._open_loc_btn.setEnabled(False)
        self._batch_web_btn.setEnabled(False)
        self._prog_bar.setRange(0, 0)
        self._prog_lbl.setText(f"正在并发高速扫描 {root_path} ...")

        max_mem = int(self.settings.get("max_memory_mb", 512))
        threads = int(self.settings.get("scan_threads", 0))
        self._scan_worker = FullScanWorker(
            root_path,
            self.mode,
            max_memory_mb=max_mem,
            max_workers=threads,
            parent=self,
        )
        self._scan_worker.progress.connect(self._on_scan_progress)
        self._scan_worker.finished_scan.connect(
            lambda db_p, m: self._on_scan_finished(db_p, m, on_state_changed)
        )
        self._scan_worker.failed.connect(lambda err: self._on_scan_failed(err, on_state_changed))
        self._scan_worker.start()

    def stop_scan(self) -> None:
        if self._scan_worker and self._scan_worker.isRunning():
            self._scan_worker.stop()
            self._prog_lbl.setText("正在安全停止扫描并保存已采集数据...")

    def is_scanning(self) -> bool:
        return bool(self._scan_worker and self._scan_worker.isRunning())

    def _on_scan_progress(self, info: dict) -> None:
        phase = info.get("phase", "scanning")
        if phase == "indexing":
            self._prog_lbl.setText(info.get("current_path", "正在建立高速查询索引..."))
        else:
            files = info.get("files", 0)
            dirs = info.get("dirs", 0)
            bts = format_size(info.get("bytes", 0))
            cur = info.get("current_path", "")
            if len(cur) > 62:
                cur = "..." + cur[-59:]
            self._prog_lbl.setText(f"并发扫描中：{dirs:,} 目录 / {files:,} 文件 ({bts}) · {cur}")

    def _on_scan_finished(self, db_path: str, meta: dict, on_state_changed) -> None:
        self.load_snapshot(db_path)
        prefix = "扫描已提前停止并保存" if meta.get("cancelled") == "1" else "并发全盘扫描完成（记录已保存）"
        self._prog_lbl.setText(
            f"{prefix} · 耗时 {meta.get('elapsed', '0')}s · "
            f"{int(meta.get('dirs', 0)):,} 目录 · {int(meta.get('files', 0)):,} 文件 · "
            f"总计 {format_size(int(meta.get('total_bytes', 0)))}"
        )
        if on_state_changed:
            on_state_changed(False)

    def _on_scan_failed(self, err: str, on_state_changed) -> None:
        self._prog_bar.setRange(0, 100)
        self._prog_bar.setValue(0)
        self._prog_lbl.setText(f"扫描出错：{err}")
        if on_state_changed:
            on_state_changed(False)

    def _on_filter_pill(self, mode_key: str) -> None:
        self._active_filter_mode = mode_key
        self._selected_index = QModelIndex()
        self._apply_query()

    def _apply_query(self) -> None:
        if self._reader is None:
            return
        kw = self._search_edit.text().strip()
        if self._active_filter_mode == "all" and not kw:
            self._selected_index = QModelIndex()
            self._model.restore_tree_mode()
            return

        self._filter_seq += 1
        seq = self._filter_seq
        worker = SnapshotFilterWorker(
            self._reader, self._active_filter_mode, kw, seq, self
        )
        self._active_workers.add(worker)
        worker.finished_query.connect(self._on_filter_result)
        worker.finished.connect(lambda w=worker: (self._active_workers.discard(w), w.deleteLater()))
        worker.start()

    def _on_filter_result(self, req_seq: int, rows: list[NodeRow]) -> None:
        if req_seq != self._filter_seq:
            return
        self._selected_index = QModelIndex()
        self._model.set_flat_rows(rows)

    def _on_current_changed(self, current: QModelIndex, _previous: QModelIndex) -> None:
        if not current.isValid():
            return
        node = self._model.row_from_index(current)
        if node is None:
            return
        self._selected_node = node
        self._selected_index = current
        self._insp_name.setText(node.name)
        self._insp_badge.setText(f"{node.safety.value} · {node.category or '未分类'}")
        mtime_str = safe_format_mtime(node.mtime)
        kind = f"文件夹（含 {node.file_count:,} 个文件，{node.dir_count:,} 个子目录）" if node.is_dir else "单个文件"
        self._insp_meta.setText(f"类型：{kind}\n占用：{format_size(node.size)}\n修改时间：{mtime_str}")
        self._insp_path.setText(node.path)

        detail_text = node.detail or node.annotation or "暂无补充说明"
        # Lazy on-demand PE inspection for individual executable/DLL clicked by user
        if not node.is_dir and not node.detail and node.name.lower().endswith((".exe", ".dll", ".sys")):
            pe = read_pe_version_info(node.path)
            if pe:
                comp = pe.get("CompanyName", "")
                prod = pe.get("ProductName") or pe.get("FileDescription") or ""
                if comp or prod:
                    detail_text = f"{detail_text}\n\n文件签名信息：{' - '.join(x for x in (comp, prod) if x)}"

        self._insp_detail.setPlainText(detail_text)
        self._web_btn.setEnabled(node.parent_id is not None)
        self._open_loc_btn.setEnabled(os.path.exists(node.path))

    def _api_config(self) -> dict:
        return {
            "base_url": self.settings.get("api_base_url", ""),
            "api_key": self.settings.get("api_key", ""),
            "model": self.settings.get("api_model", ""),
        }

    def _on_lookup_selected(self) -> None:
        node = self._selected_node
        if node is None or (self._web_worker and self._web_worker.isRunning()):
            return
        self._web_btn.setEnabled(False)
        self._web_btn.setText("正在联网检索...")
        self._web_worker = WebLookupWorker(node, self._api_config(), self)
        self._web_worker.finished_lookup.connect(self._on_lookup_finished)
        self._web_worker.start()

    def _on_lookup_finished(self, node: NodeRow, res: dict) -> None:
        self._web_btn.setEnabled(True)
        self._web_btn.setText("联网搜索此项用途")
        summary = res.get("summary", "")
        hint = res.get("safety_hint", "")
        urls = res.get("urls", [])
        node.web_searched = True
        if summary:
            node.annotation = summary
            detail_lines = [summary, f"\n参考安全建议：{hint}"]
            if urls:
                detail_lines.append("\n参考来源：\n" + "\n".join(urls[:2]))
            node.detail = "\n".join(detail_lines)
            if self._reader is not None:
                self._reader.update_annotation(node.id, node.annotation, node.detail, True)
        if self._selected_node and self._selected_node.id == node.id:
            if self._selected_index.isValid():
                self._model.refresh_row(self._selected_index, node)
            self._insp_detail.setPlainText(node.detail or node.annotation)

    def _start_batch_web_lookup(self) -> None:
        if self._reader is None or (self._batch_worker and self._batch_worker.isRunning()):
            return
        targets = self._reader.get_web_lookup_candidates(limit=20)
        if not targets:
            self._prog_lbl.setText("当前没有需要补充联网标注的未知目录。")
            return

        self._batch_web_btn.setEnabled(False)
        self._prog_bar.setRange(0, len(targets))
        self._prog_bar.setValue(0)
        self._batch_worker = BatchWebLookupWorker(targets, self._api_config(), self)
        self._batch_worker.progress.connect(
            lambda cur, tot, nm: (
                self._prog_bar.setValue(cur),
                self._prog_lbl.setText(f"正在批量联网标注 ({cur}/{tot})：{nm}"),
            )
        )
        self._batch_worker.item_updated.connect(self._on_batch_item_updated)
        self._batch_worker.finished_batch.connect(self._on_batch_finished)
        self._batch_worker.start()

    def _on_batch_item_updated(self, node: NodeRow, res: dict) -> None:
        summary = res.get("summary", "")
        hint = res.get("safety_hint", "")
        if summary and res.get("source") not in ("offline_or_blocked", "none"):
            detail = f"{summary}\n\n参考安全建议：{hint}"
            if self._reader is not None:
                self._reader.update_annotation(node.id, summary, detail, True)

    def _on_batch_finished(self, count: int) -> None:
        self._batch_web_btn.setEnabled(True)
        if self._reader is not None:
            self._model.set_reader(self._reader)
        self._prog_lbl.setText(f"批量联网标注完成，已持久化更新 {count} 个目录的用途说明。")

    def _on_open_in_explorer(self) -> None:
        if not self._selected_node:
            return
        path = os.path.normpath(self._selected_node.path)
        if os.path.exists(path):
            subprocess.Popen(["explorer", f"/select,{path}"])

    def _on_selection_stats(self, count: int, total_bytes: int) -> None:
        self._sel_summary.setText(f"已勾选 {count} 项 · 预计释放 {format_size(total_bytes)}")
        self._clean_btn.setEnabled(count > 0)

    def _on_clean_clicked(self) -> None:
        items = self._model.get_checked_items()
        if not items:
            return
        use_rb = not self._perm_chk.isChecked()
        dlg = CleanConfirmDialog(items, use_rb, self)
        if dlg.exec() != QDialog.Accepted:
            return
        prog = CleanProgressDialog(items, use_rb, self)
        prog.exec()
        self.cleanup_completed.emit()
        # Update snapshot DB directly instead of forcing a slow re-scan!
        if self._reader is not None:
            self._reader.delete_paths([i["path"] for i in items])
            self.load_snapshot(self._reader.db_path)

    def shutdown(self) -> None:
        """Stop active workers and close SQLite connection cleanly before exit."""
        if self._scan_worker and self._scan_worker.isRunning():
            self._scan_worker.stop()
            self._scan_worker.wait(1500)
        if self._batch_worker and self._batch_worker.isRunning():
            self._batch_worker.stop()
            self._batch_worker.wait(1000)
        for w in list(self._active_workers):
            if w.isRunning():
                w.wait(800)
        self._close_reader()
