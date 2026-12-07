"""More Tools Page: System Slimmer, Windows Update Blocker, Large/Dup/Empty, Snapshots."""

from __future__ import annotations

import os
import subprocess

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QMessageBox,
    QPushButton,
    QTabWidget,
    QTableWidget,
    QTableWidgetItem,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from core.crash_guard import safe_format_mtime
from core.models import format_size
from core.privileges import is_admin, relaunch_as_admin
from core.scanner import get_drives
from core.snapshot_store import clear_all_snapshots, delete_snapshot, list_snapshots
from core.win_update import (
    apply_mild_block,
    apply_strict_block,
    get_windows_update_status,
    restore_windows_update,
)
from ui.dialogs import CleanConfirmDialog, CleanProgressDialog
from ui.workers import (
    DuplicateScanWorker,
    EmptyFoldersWorker,
    FeatureDisableWorker,
    LargeFilesWorker,
    SystemSlimmerWorker,
    UwpRemoveWorker,
)


def _populate_drive_combo(combo: QComboBox, include_all_drives: bool = True) -> None:
    combo.clear()
    for d in get_drives():
        if not include_all_drives and d["is_system"]:
            continue
        combo.addItem(
            f"{d['letter']} ({'系统盘' if d['is_system'] else '数据盘'} · 可用 {format_size(d['free'])})",
            d["mount"],
        )


class ToolkitPage(QWidget):
    """「更多工具」page with System Slimmer, Windows Update Blocker, and cleanup tools."""

    back_home = Signal()
    cleanup_completed = Signal()
    open_snapshot_requested = Signal(str, str)  # (mode, db_path)

    def __init__(self, settings: dict, parent=None) -> None:
        super().__init__(parent)
        self.settings = settings
        self._sys_worker = None
        self._uwp_worker = None
        self._feat_worker = None
        self._large_worker = None
        self._dup_worker = None
        self._empty_worker = None
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(24, 18, 24, 16)
        root.setSpacing(12)

        top = QHBoxLayout()
        back_btn = QPushButton("← 返回首页")
        back_btn.clicked.connect(self.back_home.emit)
        top.addWidget(back_btn)

        title = QLabel("更多工具 · 系统瘦身与专项维护")
        title.setObjectName("PageTitle")
        top.addSpacing(8)
        top.addWidget(title)
        top.addStretch()
        root.addLayout(top)

        self._tabs = QTabWidget()
        self._tabs.addTab(self._build_system_slimmer_tab(), "系统瘦身")
        self._tabs.addTab(self._build_win_update_tab(), "屏蔽 Windows 更新")
        self._tabs.addTab(self._build_large_files_tab(), "超大文件专清")
        self._tabs.addTab(self._build_duplicates_tab(), "重复文件去重")
        self._tabs.addTab(self._build_empty_folders_tab(), "空文件夹清理")
        self._tabs.addTab(self._build_snapshots_tab(), "扫描记录管理")
        self._tabs.currentChanged.connect(self._on_tab_changed)
        root.addWidget(self._tabs, 1)

    def on_activated(self) -> None:
        self._refresh_win_update_status()
        self.refresh_snapshots_tab()

    def _on_tab_changed(self, idx: int) -> None:
        if idx == 1:
            self._refresh_win_update_status()
        elif idx == 5:
            self.refresh_snapshots_tab()

    # ---------- Shared helpers ----------
    def _pick_folder_into(self, combo: QComboBox) -> None:
        folder = QFileDialog.getExistingDirectory(self, "选择要扫描的文件夹")
        if folder:
            idx = combo.findData(folder)
            if idx < 0:
                combo.addItem(f"自定义目录: {folder}", folder)
                idx = combo.count() - 1
            combo.setCurrentIndex(idx)

    def _execute_clean(self, items: list[dict], use_recycle_bin: bool, on_done) -> None:
        if not items:
            return
        dlg = CleanConfirmDialog(items, use_recycle_bin, self)
        if dlg.exec() != QDialog.Accepted:
            return
        prog = CleanProgressDialog(items, use_recycle_bin, self)
        prog.exec()
        self.cleanup_completed.emit()
        on_done()

    # ---------- Tab 1: System Slimmer (系统瘦身 - 全手动操作) ----------
    def _build_system_slimmer_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(10)

        ctrl = QHBoxLayout()
        self._ss_scan_btn = QPushButton("一键分析系统版本与瘦身项")
        self._ss_scan_btn.setObjectName("PrimaryBtn")
        self._ss_scan_btn.clicked.connect(self._start_system_slimmer)

        win_clean_btn = QPushButton("打开 Windows 官方磁盘清理")
        win_clean_btn.clicked.connect(lambda: subprocess.Popen(["cleanmgr.exe"]))
        storage_btn = QPushButton("打开系统存储感知")
        storage_btn.clicked.connect(lambda: os.startfile("ms-settings:storagesense"))

        ctrl.addWidget(self._ss_scan_btn)
        ctrl.addStretch()
        ctrl.addWidget(win_clean_btn)
        ctrl.addWidget(storage_btn)
        lay.addLayout(ctrl)

        # System overview card
        info_card = QFrame()
        info_card.setObjectName("NoticeBanner")
        il = QVBoxLayout(info_card)
        il.setContentsMargins(14, 10, 14, 10)
        il.setSpacing(4)
        self._ss_os_lbl = QLabel("点击「一键分析系统版本与瘦身项」，全面检测当前 Windows 版本、更新缓存、系统核心占用、内置应用与可选功能（全部手动确认操作）")
        self._ss_os_lbl.setObjectName("MutedText")
        self._ss_os_lbl.setWordWrap(True)
        il.addWidget(self._ss_os_lbl)
        lay.addWidget(info_card)

        sub_tabs = QTabWidget()

        # Sub-tab 1: Windows Update & System Junk (manual select + clean)
        junk_w = QWidget()
        jl = QVBoxLayout(junk_w)
        jl.setContentsMargins(10, 10, 10, 10)
        self._ss_junk_table = QTableWidget(0, 4)
        self._ss_junk_table.setHorizontalHeaderLabels(["冗余项目名称", "占用大小", "文件数", "路径与安全说明"])
        self._ss_junk_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self._ss_junk_table.setColumnWidth(0, 260)
        self._ss_junk_table.setColumnWidth(1, 100)
        self._ss_junk_table.setColumnWidth(2, 70)
        self._ss_junk_table.setEditTriggers(QTableWidget.NoEditTriggers)
        jl.addWidget(self._ss_junk_table, 1)

        jbot = QHBoxLayout()
        self._ss_perm_chk = QCheckBox("彻底删除（不进回收站）")
        self._ss_perm_chk.setChecked(not bool(self.settings.get("use_recycle_bin", True)))
        jclean_btn = QPushButton("手动清理勾选项")
        jclean_btn.setObjectName("PrimaryBtn")
        jclean_btn.clicked.connect(self._clean_ss_junk)
        jbot.addStretch()
        jbot.addWidget(self._ss_perm_chk)
        jbot.addWidget(jclean_btn)
        jl.addLayout(jbot)
        sub_tabs.addTab(junk_w, "更新包与系统冗余扫描")

        # Sub-tab 2: Preinstalled UWP apps (manual removal)
        uwp_w = QWidget()
        ul = QVBoxLayout(uwp_w)
        ul.setContentsMargins(10, 10, 10, 10)
        self._ss_uwp_table = QTableWidget(0, 4)
        self._ss_uwp_table.setHorizontalHeaderLabels(["应用名称", "精简建议", "版本", "包标识"])
        self._ss_uwp_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self._ss_uwp_table.setColumnWidth(0, 220)
        self._ss_uwp_table.setColumnWidth(1, 120)
        self._ss_uwp_table.setColumnWidth(2, 130)
        self._ss_uwp_table.setSelectionBehavior(QTableWidget.SelectRows)
        self._ss_uwp_table.setEditTriggers(QTableWidget.NoEditTriggers)
        ul.addWidget(self._ss_uwp_table, 1)

        ubot = QHBoxLayout()
        uhint = QLabel("提示：系统核心组件默认锁定禁止删除，仅对「可手动精简 / 第三方应用」开放手动卸载。")
        uhint.setObjectName("SmallMuted")
        self._ss_uwp_rm_btn = QPushButton("手动卸载选中内置软件")
        self._ss_uwp_rm_btn.setObjectName("PrimaryBtn")
        self._ss_uwp_rm_btn.clicked.connect(self._remove_selected_uwp)
        ubot.addWidget(uhint, 1)
        ubot.addWidget(self._ss_uwp_rm_btn)
        ul.addLayout(ubot)
        sub_tabs.addTab(uwp_w, "系统内置软件手动精简")

        # Sub-tab 3: Windows Optional Features + Core file breakdown
        feat_w = QWidget()
        fl = QVBoxLayout(feat_w)
        fl.setContentsMargins(10, 10, 10, 10)
        self._ss_feat_table = QTableWidget(0, 3)
        self._ss_feat_table.setHorizontalHeaderLabels(["功能说明 / 空间参考", "精简级别", "系统标识 / 路径"])
        self._ss_feat_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self._ss_feat_table.setColumnWidth(0, 280)
        self._ss_feat_table.setColumnWidth(1, 130)
        self._ss_feat_table.setSelectionBehavior(QTableWidget.SelectRows)
        self._ss_feat_table.setEditTriggers(QTableWidget.NoEditTriggers)
        fl.addWidget(self._ss_feat_table, 1)

        fbot = QHBoxLayout()
        fhint = QLabel("提示：查看已启用的 Windows 可选功能需要管理员权限；核心文件（休眠/分页文件）仅作占用参考。")
        fhint.setObjectName("SmallMuted")
        self._ss_feat_dis_btn = QPushButton("手动禁用选中可选功能")
        self._ss_feat_dis_btn.clicked.connect(self._disable_selected_feature)
        fbot.addWidget(fhint, 1)
        fbot.addWidget(self._ss_feat_dis_btn)
        fl.addLayout(fbot)
        sub_tabs.addTab(feat_w, "系统功能与核心文件")

        lay.addWidget(sub_tabs, 1)
        return w

    def _start_system_slimmer(self) -> None:
        if self._sys_worker and self._sys_worker.isRunning():
            return
        self._ss_scan_btn.setEnabled(False)
        self._ss_os_lbl.setText("正在分析当前 Windows 系统与功能...")
        self._sys_worker = SystemSlimmerWorker(scan_apps_and_features=True, parent=self)
        self._sys_worker.progress.connect(self._ss_os_lbl.setText)
        self._sys_worker.finished_scan.connect(self._on_system_slimmer_done)
        self._sys_worker.failed.connect(lambda e: (self._ss_scan_btn.setEnabled(True), self._ss_os_lbl.setText(f"分析失败：{e}")))
        self._sys_worker.start()

    def _on_system_slimmer_done(self, data: dict) -> None:
        self._ss_scan_btn.setEnabled(True)
        info = data.get("sys_info", {})
        junk = data.get("junk", [])
        uwp = data.get("uwp_apps", [])
        feats = data.get("features", [])

        total_junk = sum(j["size"] for j in junk)
        self._ss_os_lbl.setText(
            f"当前系统：{info.get('product_name', 'Windows')} ({info.get('display_version', '')} · Build {info.get('build', '')} · {info.get('arch', '')})  |  "
            f"C 盘已用 {format_size(info.get('c_used', 0))} / {format_size(info.get('c_total', 0))}（剩余 {format_size(info.get('c_free', 0))}）\n"
            f"已扫描到 {len(junk)} 项可手动清理的更新与系统冗余（合计 {format_size(total_junk)}）、{len(uwp)} 个内置应用、{len(feats)} 项已启用可选功能。"
        )

        # Populate junk table (unchecked by default so user manually decides!)
        self._ss_junk_table.setRowCount(len(junk))
        for idx, it in enumerate(junk):
            chk = QTableWidgetItem(it["name"])
            chk.setFlags(chk.flags() | Qt.ItemIsUserCheckable)
            chk.setCheckState(Qt.Unchecked)
            chk.setData(Qt.UserRole, it)
            sz_item = QTableWidgetItem(format_size(it["size"]))
            sz_item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self._ss_junk_table.setItem(idx, 0, chk)
            self._ss_junk_table.setItem(idx, 1, sz_item)
            self._ss_junk_table.setItem(idx, 2, QTableWidgetItem(str(it["file_count"])))
            self._ss_junk_table.setItem(idx, 3, QTableWidgetItem(f"{it['annotation']} · {it['path']}"))

        # Populate UWP table
        self._ss_uwp_table.setRowCount(len(uwp))
        for idx, app in enumerate(uwp):
            it0 = QTableWidgetItem(app["cn_name"])
            it0.setData(Qt.UserRole, app)
            self._ss_uwp_table.setItem(idx, 0, it0)
            self._ss_uwp_table.setItem(idx, 1, QTableWidgetItem(app["tier"]))
            self._ss_uwp_table.setItem(idx, 2, QTableWidgetItem(app["version"]))
            self._ss_uwp_table.setItem(idx, 3, QTableWidgetItem(app["full_name"]))

        # Populate Features + Core files reference
        core_files = info.get("core_files", [])
        total_rows = len(core_files) + len(feats)
        self._ss_feat_table.setRowCount(total_rows)
        row_idx = 0
        for cf in core_files:
            it0 = QTableWidgetItem(f"{cf['name']} ({format_size(cf['size'])})")
            it0.setData(Qt.UserRole, {"type": "core_file", **cf})
            self._ss_feat_table.setItem(row_idx, 0, it0)
            self._ss_feat_table.setItem(row_idx, 1, QTableWidgetItem("核心空间参考"))
            self._ss_feat_table.setItem(row_idx, 2, QTableWidgetItem(f"{cf['path']} · {cf['note']}"))
            row_idx += 1
        for ft in feats:
            it0 = QTableWidgetItem(ft["cn_name"])
            it0.setData(Qt.UserRole, {"type": "feature", **ft})
            self._ss_feat_table.setItem(row_idx, 0, it0)
            self._ss_feat_table.setItem(row_idx, 1, QTableWidgetItem(ft["tier"]))
            self._ss_feat_table.setItem(row_idx, 2, QTableWidgetItem(ft["feature_name"]))
            row_idx += 1

    def _clean_ss_junk(self) -> None:
        items = []
        for r in range(self._ss_junk_table.rowCount()):
            cell = self._ss_junk_table.item(r, 0)
            if cell and cell.checkState() == Qt.Checked:
                data = cell.data(Qt.UserRole)
                items.append({"path": data["path"], "size": data["size"]})
        self._execute_clean(items, not self._ss_perm_chk.isChecked(), self._start_system_slimmer)

    def _remove_selected_uwp(self) -> None:
        row = self._ss_uwp_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "提示", "请先在列表中点击选中一个要精简的内置应用。")
            return
        app = self._ss_uwp_table.item(row, 0).data(Qt.UserRole)
        if app.get("is_core"):
            QMessageBox.warning(self, "受保护", "该应用为 Windows 系统核心组件，已锁定禁止卸载。")
            return
        if QMessageBox.question(
            self,
            "确认手动卸载",
            f"确定手动卸载系统应用【{app['cn_name']}】吗？\n包名：{app['full_name']}",
        ) != QMessageBox.Yes:
            return
        self._ss_uwp_rm_btn.setEnabled(False)
        self._uwp_worker = UwpRemoveWorker(app["full_name"], app["is_core"], self)
        self._uwp_worker.finished_remove.connect(self._on_uwp_removed)
        self._uwp_worker.start()

    def _on_uwp_removed(self, ok: bool, msg: str) -> None:
        self._ss_uwp_rm_btn.setEnabled(True)
        if ok:
            QMessageBox.information(self, "精简完成", msg)
            self._start_system_slimmer()
        else:
            QMessageBox.warning(self, "未能卸载", msg)

    def _disable_selected_feature(self) -> None:
        row = self._ss_feat_table.currentRow()
        if row < 0:
            QMessageBox.information(self, "提示", "请先在列表中选中一个可选系统功能。")
            return
        item = self._ss_feat_table.item(row, 0).data(Qt.UserRole)
        if item.get("type") != "feature":
            QMessageBox.information(self, "提示", "该项为系统空间参考文件，不可直接禁用。")
            return
        if item.get("is_core"):
            QMessageBox.warning(self, "受保护", "该功能属于系统基础运行库，禁止禁用。")
            return
        if QMessageBox.question(
            self,
            "确认禁用系统功能",
            f"确定禁用 Windows 可选功能【{item['cn_name']}】吗？\n标识：{item['feature_name']}",
        ) != QMessageBox.Yes:
            return
        self._ss_feat_dis_btn.setEnabled(False)
        self._feat_worker = FeatureDisableWorker(item["feature_name"], item["is_core"], self)
        self._feat_worker.finished_disable.connect(self._on_feature_disabled)
        self._feat_worker.start()

    def _on_feature_disabled(self, ok: bool, msg: str) -> None:
        self._ss_feat_dis_btn.setEnabled(True)
        if ok:
            QMessageBox.information(self, "操作成功", msg)
            self._start_system_slimmer()
        else:
            QMessageBox.warning(self, "操作未完成", msg)

    # ---------- Tab 2: Windows Update Blocker (屏蔽 Windows 更新) ----------
    def _build_win_update_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(20, 18, 20, 18)
        lay.setSpacing(14)

        status_card = QFrame()
        status_card.setObjectName("Card")
        sl = QVBoxLayout(status_card)
        sl.setContentsMargins(18, 16, 18, 16)
        sl.setSpacing(8)
        s_title = QLabel("当前 Windows 更新状态")
        s_title.setObjectName("SectionTitle")
        self._wu_status_lbl = QLabel("检测中...")
        self._wu_status_lbl.setWordWrap(True)
        self._wu_detail_lbl = QLabel("")
        self._wu_detail_lbl.setObjectName("MutedText")
        self._wu_detail_lbl.setWordWrap(True)
        sl.addWidget(s_title)
        sl.addWidget(self._wu_status_lbl)
        sl.addWidget(self._wu_detail_lbl)
        lay.addWidget(status_card)

        if not is_admin():
            adm_bar = QFrame()
            adm_bar.setObjectName("NoticeBanner")
            al = QHBoxLayout(adm_bar)
            al.setContentsMargins(14, 10, 14, 10)
            al.addWidget(QLabel("修改 Windows 更新策略或更新服务需要管理员权限。"), 1)
            elev_btn = QPushButton("立即以管理员权限重启")
            elev_btn.setObjectName("PrimaryBtn")
            elev_btn.clicked.connect(lambda: relaunch_as_admin(["--page", "toolkit"]) and QApplication.quit())
            al.addWidget(elev_btn)
            lay.addWidget(adm_bar)

        btn_row = QHBoxLayout()
        btn_row.setSpacing(12)

        mild_btn = QPushButton("开启温和屏蔽（推荐 · 不影响应用商店）")
        mild_btn.setObjectName("PrimaryBtn")
        mild_btn.clicked.connect(self._on_wu_mild)

        strict_btn = QPushButton("开启彻底屏蔽（同时禁用更新服务）")
        strict_btn.clicked.connect(self._on_wu_strict)

        restore_btn = QPushButton("一键恢复系统默认更新")
        restore_btn.clicked.connect(self._on_wu_restore)

        refresh_btn = QPushButton("刷新状态")
        refresh_btn.clicked.connect(self._refresh_win_update_status)

        btn_row.addWidget(mild_btn)
        btn_row.addWidget(strict_btn)
        btn_row.addWidget(restore_btn)
        btn_row.addStretch()
        btn_row.addWidget(refresh_btn)
        lay.addLayout(btn_row)

        explain = QFrame()
        explain.setObjectName("NoticeBanner")
        el = QVBoxLayout(explain)
        el.setContentsMargins(16, 14, 16, 14)
        el.setSpacing(6)
        for line in (
            "· 温和屏蔽：通过 Windows 官方组策略禁止后台自动更新并延长暂停周期，阻止 C 盘被更新包偷偷占满，且 Microsoft Store 应用商店可正常使用。",
            "· 彻底屏蔽：在温和屏蔽的基础上进一步停止并禁用 wuauserv 更新服务，彻底杜绝更新；禁用期间应用商店可能无法下载新应用。",
            "· 所有操作均完全可逆，随时点击「一键恢复系统默认更新」即可恢复原状。",
        ):
            lbl = QLabel(line)
            lbl.setObjectName("MutedText")
            lbl.setWordWrap(True)
            el.addWidget(lbl)
        lay.addWidget(explain)
        lay.addStretch()
        return w

    def _refresh_win_update_status(self) -> None:
        st = get_windows_update_status()
        self._wu_status_lbl.setText(st["mode_summary"])
        self._wu_detail_lbl.setText(
            f"策略 NoAutoUpdate: {1 if st['no_auto_update'] else 0}  ·  "
            f"更新服务 (wuauserv) 启动类型: {st['service_start_type']}  ·  "
            f"服务运行状态: {st['service_state']}"
        )

    def _on_wu_mild(self) -> None:
        ok, msg = apply_mild_block()
        (QMessageBox.information if ok else QMessageBox.warning)(self, "Windows 更新控制", msg)
        self._refresh_win_update_status()

    def _on_wu_strict(self) -> None:
        if QMessageBox.question(
            self,
            "确认彻底屏蔽",
            "彻底屏蔽会禁用 wuauserv 更新服务，期间 Microsoft Store 商店下载功能可能受影响，可随时恢复。\n确定继续吗？",
        ) != QMessageBox.Yes:
            return
        ok, msg = apply_strict_block()
        (QMessageBox.information if ok else QMessageBox.warning)(self, "Windows 更新控制", msg)
        self._refresh_win_update_status()

    def _on_wu_restore(self) -> None:
        ok, msg = restore_windows_update()
        (QMessageBox.information if ok else QMessageBox.warning)(self, "Windows 更新控制", msg)
        self._refresh_win_update_status()

    # ---------- Tab 3: Large Files ----------
    def _build_large_files_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(10)

        ctrl = QHBoxLayout()
        self._lf_drive = QComboBox()
        _populate_drive_combo(self._lf_drive)
        pick_btn = QPushButton("选择目录...")
        pick_btn.clicked.connect(lambda: self._pick_folder_into(self._lf_drive))

        self._lf_thresh = QComboBox()
        self._lf_thresh.addItem("大于 100 MB", 100 * 1024 * 1024)
        self._lf_thresh.addItem("大于 500 MB", 500 * 1024 * 1024)
        self._lf_thresh.addItem("大于 1 GB", 1024 * 1024 * 1024)
        self._lf_thresh.addItem("大于 2 GB", 2 * 1024 * 1024 * 1024)

        self._lf_snap_chk = QCheckBox("优先秒读已保存扫描记录")
        self._lf_snap_chk.setChecked(True)

        self._lf_scan_btn = QPushButton("查找超大文件")
        self._lf_scan_btn.setObjectName("PrimaryBtn")
        self._lf_scan_btn.clicked.connect(self._start_large_files)

        ctrl.addWidget(QLabel("范围："))
        ctrl.addWidget(self._lf_drive)
        ctrl.addWidget(pick_btn)
        ctrl.addWidget(self._lf_thresh)
        ctrl.addWidget(self._lf_snap_chk)
        ctrl.addStretch()
        ctrl.addWidget(self._lf_scan_btn)
        lay.addLayout(ctrl)

        self._lf_status = QLabel("快速定位占用空间最大的安装包、镜像、视频或日志，避免磁盘被单个大文件撑爆。")
        self._lf_status.setObjectName("MutedText")
        lay.addWidget(self._lf_status)

        self._lf_table = QTableWidget(0, 4)
        self._lf_table.setHorizontalHeaderLabels(["文件名称", "大小", "安全分级", "路径与用途分析"])
        self._lf_table.horizontalHeader().setSectionResizeMode(3, QHeaderView.Stretch)
        self._lf_table.setColumnWidth(0, 240)
        self._lf_table.setColumnWidth(1, 100)
        self._lf_table.setColumnWidth(2, 100)
        self._lf_table.setEditTriggers(QTableWidget.NoEditTriggers)
        lay.addWidget(self._lf_table, 1)

        bot = QHBoxLayout()
        self._lf_perm = QCheckBox("彻底删除（不进回收站）")
        self._lf_perm.setChecked(not bool(self.settings.get("use_recycle_bin", True)))
        clean_btn = QPushButton("清理勾选大文件")
        clean_btn.setObjectName("PrimaryBtn")
        clean_btn.clicked.connect(self._clean_large_files)
        bot.addStretch()
        bot.addWidget(self._lf_perm)
        bot.addWidget(clean_btn)
        lay.addLayout(bot)
        return w

    def _start_large_files(self) -> None:
        if self._large_worker and self._large_worker.isRunning():
            self._large_worker.stop()
            return
        root_path = self._lf_drive.currentData()
        min_bytes = int(self._lf_thresh.currentData())
        prefer_snap = self._lf_snap_chk.isChecked()
        self._lf_table.setRowCount(0)
        self._lf_scan_btn.setText("停止")
        self._lf_status.setText("正在扫描大文件...")

        self._large_worker = LargeFilesWorker(root_path, min_bytes, prefer_snap, self)
        self._large_worker.progress.connect(lambda d: self._lf_status.setText(d.get("message", "")))
        self._large_worker.finished_scan.connect(self._on_large_files_done)
        self._large_worker.failed.connect(lambda e: (self._lf_scan_btn.setText("查找超大文件"), self._lf_status.setText(f"出错：{e}")))
        self._large_worker.start()

    def _on_large_files_done(self, res: dict) -> None:
        self._lf_scan_btn.setText("查找超大文件")
        items = res.get("items", [])
        src_txt = "来自本地扫描记录（秒读）" if res.get("source") == "snapshot" else "实时扫描结果"
        total = sum(i["size"] for i in items)
        self._lf_status.setText(f"{src_txt}：共找到 {len(items)} 个大文件，总计 {format_size(total)}")
        self._lf_table.setRowCount(len(items))
        for idx, it in enumerate(items):
            chk_item = QTableWidgetItem(it["name"])
            chk_item.setFlags(chk_item.flags() | Qt.ItemIsUserCheckable)
            chk_item.setCheckState(Qt.Unchecked)
            chk_item.setData(Qt.UserRole, it)
            sz_item = QTableWidgetItem(format_size(it["size"]))
            sz_item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
            self._lf_table.setItem(idx, 0, chk_item)
            self._lf_table.setItem(idx, 1, sz_item)
            self._lf_table.setItem(idx, 2, QTableWidgetItem(it["safety"]))
            self._lf_table.setItem(idx, 3, QTableWidgetItem(f"{it['annotation']} · {it['path']}"))

    def _clean_large_files(self) -> None:
        items = []
        for r in range(self._lf_table.rowCount()):
            cell = self._lf_table.item(r, 0)
            if cell and cell.checkState() == Qt.Checked:
                data = cell.data(Qt.UserRole)
                items.append({"path": data["path"], "size": data["size"]})
        self._execute_clean(items, not self._lf_perm.isChecked(), self._start_large_files)

    # ---------- Tab 4: Duplicate Files ----------
    def _build_duplicates_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(10)

        ctrl = QHBoxLayout()
        self._dup_drive = QComboBox()
        _populate_drive_combo(self._dup_drive)
        pick_btn = QPushButton("选择目录...")
        pick_btn.clicked.connect(lambda: self._pick_folder_into(self._dup_drive))

        self._dup_min = QComboBox()
        self._dup_min.addItem("最小 1 MB", 1024 * 1024)
        self._dup_min.addItem("最小 10 MB", 10 * 1024 * 1024)
        self._dup_min.addItem("最小 50 MB", 50 * 1024 * 1024)

        self._dup_smart_btn = QPushButton("智能勾选多余副本（保留最旧一份）")
        self._dup_smart_btn.clicked.connect(self._smart_select_duplicates)
        self._dup_scan_btn = QPushButton("开始去重扫描")
        self._dup_scan_btn.setObjectName("PrimaryBtn")
        self._dup_scan_btn.clicked.connect(self._start_duplicates)

        ctrl.addWidget(QLabel("范围："))
        ctrl.addWidget(self._dup_drive)
        ctrl.addWidget(pick_btn)
        ctrl.addWidget(self._dup_min)
        ctrl.addStretch()
        ctrl.addWidget(self._dup_smart_btn)
        ctrl.addWidget(self._dup_scan_btn)
        lay.addLayout(ctrl)

        self._dup_status = QLabel("三段式精准校验（文件大小 → 首尾指纹 → 完整 SHA-256），确保内容 100% 一致，默认建议保留最旧原件。")
        self._dup_status.setObjectName("MutedText")
        lay.addWidget(self._dup_status)

        self._dup_tree = QTreeWidget()
        self._dup_tree.setColumnCount(4)
        self._dup_tree.setHeaderLabels(["重复组 / 文件路径", "单文件大小", "修改时间", "建议"])
        self._dup_tree.setColumnWidth(0, 560)
        self._dup_tree.setColumnWidth(1, 100)
        self._dup_tree.setColumnWidth(2, 140)
        lay.addWidget(self._dup_tree, 1)

        bot = QHBoxLayout()
        self._dup_perm = QCheckBox("彻底删除（不进回收站）")
        self._dup_perm.setChecked(not bool(self.settings.get("use_recycle_bin", True)))
        clean_btn = QPushButton("清理勾选副本")
        clean_btn.setObjectName("PrimaryBtn")
        clean_btn.clicked.connect(self._clean_duplicates)
        bot.addStretch()
        bot.addWidget(self._dup_perm)
        bot.addWidget(clean_btn)
        lay.addLayout(bot)
        return w

    def _start_duplicates(self) -> None:
        if self._dup_worker and self._dup_worker.isRunning():
            self._dup_worker.stop()
            return
        root_path = self._dup_drive.currentData()
        min_bytes = int(self._dup_min.currentData())
        self._dup_tree.clear()
        self._dup_scan_btn.setText("停止")
        self._dup_status.setText("正在执行三段式重复文件扫描...")

        self._dup_worker = DuplicateScanWorker(root_path, min_bytes, self)
        self._dup_worker.progress.connect(lambda d: self._dup_status.setText(d.get("message", "")))
        self._dup_worker.finished_scan.connect(self._on_duplicates_done)
        self._dup_worker.failed.connect(lambda e: (self._dup_scan_btn.setText("开始去重扫描"), self._dup_status.setText(f"出错：{e}")))
        self._dup_worker.start()

    def _on_duplicates_done(self, groups: list[dict]) -> None:
        self._dup_scan_btn.setText("开始去重扫描")
        total_waste = sum(g["wasted_bytes"] for g in groups)
        self._dup_status.setText(f"扫描完成：共发现 {len(groups)} 组重复文件，预计可节省 {format_size(total_waste)}")
        for idx, g in enumerate(groups, start=1):
            grp_item = QTreeWidgetItem(self._dup_tree)
            grp_item.setText(0, f"重复组 #{idx}（{len(g['files'])} 份相同文件 · 可释放 {format_size(g['wasted_bytes'])}）")
            grp_item.setText(1, format_size(g["size"]))
            grp_item.setText(3, f"指纹 {g['hash']}")
            for f in g["files"]:
                ch = QTreeWidgetItem(grp_item)
                ch.setFlags(ch.flags() | Qt.ItemIsUserCheckable)
                ch.setCheckState(0, Qt.Unchecked)
                ch.setText(0, f["path"])
                ch.setText(1, format_size(f["size"]))
                ch.setText(2, safe_format_mtime(f.get("mtime", 0)))
                ch.setText(3, "建议保留（最早）" if f["keep_recommended"] else "可清理副本")
                ch.setData(0, Qt.UserRole, f)
            grp_item.setExpanded(True)

    def _smart_select_duplicates(self) -> None:
        for i in range(self._dup_tree.topLevelItemCount()):
            grp = self._dup_tree.topLevelItem(i)
            for j in range(grp.childCount()):
                ch = grp.child(j)
                data = ch.data(0, Qt.UserRole) or {}
                ch.setCheckState(0, Qt.Unchecked if data.get("keep_recommended") else Qt.Checked)

    def _clean_duplicates(self) -> None:
        items = []
        for i in range(self._dup_tree.topLevelItemCount()):
            grp = self._dup_tree.topLevelItem(i)
            for j in range(grp.childCount()):
                ch = grp.child(j)
                if ch.checkState(0) == Qt.Checked:
                    data = ch.data(0, Qt.UserRole)
                    items.append({"path": data["path"], "size": data["size"]})
        self._execute_clean(items, not self._dup_perm.isChecked(), self._start_duplicates)

    # ---------- Tab 5: Empty Folders ----------
    def _build_empty_folders_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(10)

        ctrl = QHBoxLayout()
        self._ef_drive = QComboBox()
        _populate_drive_combo(self._ef_drive)
        pick_btn = QPushButton("选择目录...")
        pick_btn.clicked.connect(lambda: self._pick_folder_into(self._ef_drive))

        self._ef_sel_all = QPushButton("全选")
        self._ef_sel_all.clicked.connect(lambda: self._toggle_ef_checks(True))
        self._ef_scan_btn = QPushButton("扫描空文件夹")
        self._ef_scan_btn.setObjectName("PrimaryBtn")
        self._ef_scan_btn.clicked.connect(self._start_empty_folders)

        ctrl.addWidget(QLabel("范围："))
        ctrl.addWidget(self._ef_drive)
        ctrl.addWidget(pick_btn)
        ctrl.addStretch()
        ctrl.addWidget(self._ef_sel_all)
        ctrl.addWidget(self._ef_scan_btn)
        lay.addLayout(ctrl)

        self._ef_status = QLabel("自动排除系统核心、已安装软件和正在运行的目录，专清卸载后遗留的空文件夹。")
        self._ef_status.setObjectName("MutedText")
        lay.addWidget(self._ef_status)

        self._ef_table = QTableWidget(0, 3)
        self._ef_table.setHorizontalHeaderLabels(["文件夹名称", "完整路径", "说明"])
        self._ef_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self._ef_table.setColumnWidth(0, 220)
        self._ef_table.setColumnWidth(2, 320)
        self._ef_table.setEditTriggers(QTableWidget.NoEditTriggers)
        lay.addWidget(self._ef_table, 1)

        bot = QHBoxLayout()
        clean_btn = QPushButton("清理勾选空目录")
        clean_btn.setObjectName("PrimaryBtn")
        clean_btn.clicked.connect(self._clean_empty_folders)
        bot.addStretch()
        bot.addWidget(clean_btn)
        lay.addLayout(bot)
        return w

    def _start_empty_folders(self) -> None:
        if self._empty_worker and self._empty_worker.isRunning():
            self._empty_worker.stop()
            return
        root_path = self._ef_drive.currentData()
        self._ef_table.setRowCount(0)
        self._ef_scan_btn.setText("停止")
        self._ef_status.setText("正在扫描空文件夹...")

        self._empty_worker = EmptyFoldersWorker(root_path, self)
        self._empty_worker.progress.connect(lambda d: self._ef_status.setText(d.get("message", "")))
        self._empty_worker.finished_scan.connect(self._on_empty_done)
        self._empty_worker.failed.connect(lambda e: (self._ef_scan_btn.setText("扫描空文件夹"), self._ef_status.setText(f"出错：{e}")))
        self._empty_worker.start()

    def _on_empty_done(self, rows: list[dict]) -> None:
        self._ef_scan_btn.setText("扫描空文件夹")
        self._ef_status.setText(f"扫描完成：共找到 {len(rows)} 个可安全清理的空文件夹")
        self._ef_table.setRowCount(len(rows))
        for idx, r in enumerate(rows):
            chk = QTableWidgetItem(r["name"])
            chk.setFlags(chk.flags() | Qt.ItemIsUserCheckable)
            chk.setCheckState(Qt.Checked)
            chk.setData(Qt.UserRole, r)
            self._ef_table.setItem(idx, 0, chk)
            self._ef_table.setItem(idx, 1, QTableWidgetItem(r["path"]))
            self._ef_table.setItem(idx, 2, QTableWidgetItem(r["annotation"]))

    def _toggle_ef_checks(self, checked: bool) -> None:
        state = Qt.Checked if checked else Qt.Unchecked
        for r in range(self._ef_table.rowCount()):
            cell = self._ef_table.item(r, 0)
            if cell:
                cell.setCheckState(state)

    def _clean_empty_folders(self) -> None:
        items = []
        for r in range(self._ef_table.rowCount()):
            cell = self._ef_table.item(r, 0)
            if cell and cell.checkState() == Qt.Checked:
                data = cell.data(Qt.UserRole)
                items.append({"path": data["path"], "size": 0})
        self._execute_clean(items, True, self._start_empty_folders)

    # ---------- Tab 6: Saved Scan Records ----------
    def _build_snapshots_tab(self) -> QWidget:
        w = QWidget()
        lay = QVBoxLayout(w)
        lay.setContentsMargins(16, 14, 16, 14)
        lay.setSpacing(10)

        ctrl = QHBoxLayout()
        refresh_btn = QPushButton("刷新记录列表")
        refresh_btn.clicked.connect(self.refresh_snapshots_tab)
        open_btn = QPushButton("打开查看选中记录")
        open_btn.setObjectName("PrimaryBtn")
        open_btn.clicked.connect(self._open_selected_snapshot)
        del_btn = QPushButton("删除选中记录")
        del_btn.clicked.connect(self._delete_selected_snapshot)
        clear_btn = QPushButton("清空全部记录")
        clear_btn.clicked.connect(self._clear_all_snapshots)

        ctrl.addWidget(refresh_btn)
        ctrl.addStretch()
        ctrl.addWidget(open_btn)
        ctrl.addWidget(del_btn)
        ctrl.addWidget(clear_btn)
        lay.addLayout(ctrl)

        self._snap_table = QTableWidget(0, 6)
        self._snap_table.setHorizontalHeaderLabels(["扫描模式", "扫描路径", "扫描时间", "总大小", "文件数", "索引文件体积"])
        self._snap_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.Stretch)
        self._snap_table.setSelectionBehavior(QTableWidget.SelectRows)
        self._snap_table.setEditTriggers(QTableWidget.NoEditTriggers)
        lay.addWidget(self._snap_table, 1)
        return w

    def refresh_snapshots_tab(self) -> None:
        snaps = list_snapshots()
        self._snap_table.setRowCount(len(snaps))
        mode_map = {"deep_c": "C 盘深度扫描", "other_drive": "其他硬盘分析"}
        for idx, s in enumerate(snaps):
            m_item = QTableWidgetItem(mode_map.get(s.get("mode", ""), s.get("mode", "")))
            m_item.setData(Qt.UserRole, s)
            self._snap_table.setItem(idx, 0, m_item)
            self._snap_table.setItem(idx, 1, QTableWidgetItem(s.get("root_path", "")))
            self._snap_table.setItem(idx, 2, QTableWidgetItem(s.get("created_at", "")))
            self._snap_table.setItem(idx, 3, QTableWidgetItem(format_size(int(s.get("total_bytes", 0)))))
            self._snap_table.setItem(idx, 4, QTableWidgetItem(f"{int(s.get('files', 0)):,}"))
            self._snap_table.setItem(idx, 5, QTableWidgetItem(format_size(int(s.get("db_size", 0)))))

    def _selected_snapshot_meta(self) -> dict | None:
        row = self._snap_table.currentRow()
        if row < 0:
            return None
        item = self._snap_table.item(row, 0)
        return item.data(Qt.UserRole) if item else None

    def _open_selected_snapshot(self) -> None:
        meta = self._selected_snapshot_meta()
        if meta:
            self.open_snapshot_requested.emit(meta.get("mode", "deep_c"), meta["db_path"])

    def _delete_selected_snapshot(self) -> None:
        meta = self._selected_snapshot_meta()
        if meta:
            delete_snapshot(meta["db_path"])
            self.refresh_snapshots_tab()

    def _clear_all_snapshots(self) -> None:
        if QMessageBox.question(self, "确认", "确定清空所有已保存的扫描记录吗？") == QMessageBox.Yes:
            clear_all_snapshots()
            self.refresh_snapshots_tab()
