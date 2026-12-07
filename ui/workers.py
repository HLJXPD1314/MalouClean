"""Background QThread workers for scanning, SQLite querying, toolkit tools, cleaning, and web lookup."""

from __future__ import annotations

import threading
from typing import Optional

from PySide6.QtCore import QThread, Signal

from core.cleaner import clean_items
from core.extra_tools import (
    scan_app_slimmer_targets,
    scan_duplicate_files,
    scan_empty_folders,
    scan_large_files,
)
from core.scanner import scan_light_c, scan_to_snapshot
from core.snapshot_store import NodeRow, SnapshotReader
from core.system_slimmer import (
    disable_optional_feature,
    get_windows_system_info,
    remove_uwp_package,
    scan_installed_uwp_apps,
    scan_optional_features,
    scan_windows_junk,
)
from core.web_lookup import lookup_online


class LightScanWorker(QThread):
    progress = Signal(dict)
    finished_scan = Signal(list)
    failed = Signal(str)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        try:
            cats = scan_light_c(progress_cb=self.progress.emit, stop_event=self._stop_event)
            self.finished_scan.emit(cats)
        except Exception as exc:
            self.failed.emit(str(exc))


class FullScanWorker(QThread):
    progress = Signal(dict)
    finished_scan = Signal(str, dict)  # (db_path, meta)
    failed = Signal(str)

    def __init__(
        self,
        root_path: str,
        mode: str,
        max_memory_mb: int = 512,
        max_workers: int = 0,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.root_path = root_path
        self.mode = mode
        self.max_memory_mb = max_memory_mb
        self.max_workers = max_workers
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        try:
            db_path, meta = scan_to_snapshot(
                self.root_path,
                self.mode,
                max_memory_mb=self.max_memory_mb,
                max_workers=self.max_workers,
                progress_cb=self.progress.emit,
                stop_event=self._stop_event,
            )
            self.finished_scan.emit(db_path, meta)
        except Exception as exc:
            self.failed.emit(str(exc))


class SnapshotFilterWorker(QThread):
    """Runs indexed SQLite search/filter off the GUI thread."""

    finished_query = Signal(int, list)  # (req_seq, list[NodeRow])

    def __init__(
        self,
        reader: SnapshotReader,
        filter_mode: str,
        keyword: str,
        req_seq: int,
        parent=None,
    ) -> None:
        super().__init__(parent)
        self.reader = reader
        self.filter_mode = filter_mode
        self.keyword = keyword
        self.req_seq = req_seq

    def run(self) -> None:
        try:
            rows = self.reader.query_filtered(self.filter_mode, self.keyword, limit=2000)
            self.finished_query.emit(self.req_seq, rows)
        except Exception:
            self.finished_query.emit(self.req_seq, [])


class CleanWorker(QThread):
    progress = Signal(dict)
    finished_clean = Signal(object)
    failed = Signal(str)

    def __init__(self, items: list[dict], use_recycle_bin: bool = True, parent=None) -> None:
        super().__init__(parent)
        self.items = items
        self.use_recycle_bin = use_recycle_bin
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        try:
            res = clean_items(
                self.items,
                use_recycle_bin=self.use_recycle_bin,
                progress_cb=self.progress.emit,
                stop_event=self._stop_event,
            )
            self.finished_clean.emit(res)
        except Exception as exc:
            self.failed.emit(str(exc))


class WebLookupWorker(QThread):
    finished_lookup = Signal(object, dict)

    def __init__(self, node: NodeRow, api_config: Optional[dict] = None, parent=None) -> None:
        super().__init__(parent)
        self.node = node
        self.api_config = api_config

    def run(self) -> None:
        res = lookup_online(
            name=self.node.name,
            is_dir=self.node.is_dir,
            hint=self.node.annotation,
            api_config=self.api_config,
        )
        self.finished_lookup.emit(self.node, res)


class BatchWebLookupWorker(QThread):
    progress = Signal(int, int, str)
    item_updated = Signal(object, dict)
    finished_batch = Signal(int)

    def __init__(self, nodes: list[NodeRow], api_config: Optional[dict] = None, parent=None) -> None:
        super().__init__(parent)
        self.nodes = nodes
        self.api_config = api_config
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        total = len(self.nodes)
        done = 0
        for idx, node in enumerate(self.nodes, start=1):
            if self._stop_event.is_set():
                break
            self.progress.emit(idx, total, node.name)
            res = lookup_online(
                name=node.name,
                is_dir=node.is_dir,
                hint=node.annotation,
                api_config=self.api_config,
            )
            self.item_updated.emit(node, res)
            done += 1
        self.finished_batch.emit(done)


class LargeFilesWorker(QThread):
    progress = Signal(dict)
    finished_scan = Signal(dict)
    failed = Signal(str)

    def __init__(self, root_path: str, min_bytes: int, prefer_snapshot: bool = True, parent=None) -> None:
        super().__init__(parent)
        self.root_path = root_path
        self.min_bytes = min_bytes
        self.prefer_snapshot = prefer_snapshot
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        try:
            res = scan_large_files(
                self.root_path,
                min_bytes=self.min_bytes,
                prefer_snapshot=self.prefer_snapshot,
                progress_cb=self.progress.emit,
                stop_event=self._stop_event,
            )
            self.finished_scan.emit(res)
        except Exception as exc:
            self.failed.emit(str(exc))


class DuplicateScanWorker(QThread):
    progress = Signal(dict)
    finished_scan = Signal(list)
    failed = Signal(str)

    def __init__(self, root_path: str, min_bytes: int = 1024 * 1024, parent=None) -> None:
        super().__init__(parent)
        self.root_path = root_path
        self.min_bytes = min_bytes
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        try:
            groups = scan_duplicate_files(
                self.root_path,
                min_bytes=self.min_bytes,
                progress_cb=self.progress.emit,
                stop_event=self._stop_event,
            )
            self.finished_scan.emit(groups)
        except Exception as exc:
            self.failed.emit(str(exc))


class EmptyFoldersWorker(QThread):
    progress = Signal(dict)
    finished_scan = Signal(list)
    failed = Signal(str)

    def __init__(self, root_path: str, parent=None) -> None:
        super().__init__(parent)
        self.root_path = root_path
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        try:
            rows = scan_empty_folders(
                self.root_path,
                progress_cb=self.progress.emit,
                stop_event=self._stop_event,
            )
            self.finished_scan.emit(rows)
        except Exception as exc:
            self.failed.emit(str(exc))


class AppSlimmerWorker(QThread):
    progress = Signal(dict)
    finished_scan = Signal(dict)
    failed = Signal(str)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def run(self) -> None:
        try:
            data = scan_app_slimmer_targets(
                progress_cb=self.progress.emit,
                stop_event=self._stop_event,
            )
            self.finished_scan.emit(data)
        except Exception as exc:
            self.failed.emit(str(exc))


class SystemSlimmerWorker(QThread):
    progress = Signal(str)
    finished_scan = Signal(dict)
    failed = Signal(str)

    def __init__(self, scan_apps_and_features: bool = True, parent=None) -> None:
        super().__init__(parent)
        self.scan_apps_and_features = scan_apps_and_features

    def run(self) -> None:
        try:
            self.progress.emit("正在读取当前 Windows 版本与系统核心文件占用...")
            sys_info = get_windows_system_info()
            self.progress.emit("正在扫描 Windows 更新缓存、升级残留与系统日志...")
            junk = scan_windows_junk()
            uwp_apps = []
            features = []
            if self.scan_apps_and_features:
                self.progress.emit("正在分析当前系统内置应用 (UWP)...")
                uwp_apps = scan_installed_uwp_apps()
                self.progress.emit("正在检查 Windows 可选功能状态...")
                features = scan_optional_features()
            self.finished_scan.emit({
                "sys_info": sys_info,
                "junk": junk,
                "uwp_apps": uwp_apps,
                "features": features,
            })
        except Exception as exc:
            self.failed.emit(str(exc))


class UwpRemoveWorker(QThread):
    finished_remove = Signal(bool, str)

    def __init__(self, full_name: str, is_core: bool, parent=None) -> None:
        super().__init__(parent)
        self.full_name = full_name
        self.is_core = is_core

    def run(self) -> None:
        ok, msg = remove_uwp_package(self.full_name, is_core=self.is_core)
        self.finished_remove.emit(ok, msg)


class FeatureDisableWorker(QThread):
    finished_disable = Signal(bool, str)

    def __init__(self, feature_name: str, is_core: bool, parent=None) -> None:
        super().__init__(parent)
        self.feature_name = feature_name
        self.is_core = is_core

    def run(self) -> None:
        ok, msg = disable_optional_feature(self.feature_name, is_core=self.is_core)
        self.finished_disable.emit(ok, msg)
