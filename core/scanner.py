"""Disk enumeration, Light C: Clean scanner, and full recursive directory tree scanner."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
import ctypes
import glob
import os
import threading
import time
from ctypes import wintypes
from datetime import datetime
from typing import Callable, Optional

import psutil

from core.analyzer import annotate_tree, classify_deep_c_node, classify_other_drive_node
from core.installed_apps import InstalledAppInventory
from core.memory_guard import compute_memory_policy, trim_memory_if_needed
from core.models import LightCleanCategory, LightCleanItem, SafetyLevel, ScanNode
from core.privileges import enable_backup_privilege
from core.safety import build_running_process_index, get_running_process_dirs, is_hard_protected
from core.snapshot_store import create_snapshot_indexes, init_snapshot_db, make_snapshot_path


def get_drives() -> list[dict]:
    """Return fixed and removable Windows drive info dictionaries."""
    drives: list[dict] = []
    seen: set[str] = set()
    for part in psutil.disk_partitions(all=False):
        mount = part.mountpoint
        if not mount or mount in seen:
            continue
        if "cdrom" in (part.opts or "").lower():
            continue
        try:
            usage = psutil.disk_usage(mount)
        except OSError:
            continue
        seen.add(mount)
        letter = mount.rstrip("\\")
        drives.append({
            "mount": mount,
            "letter": letter,
            "is_system": letter.upper() == os.environ.get("SystemDrive", "C:").upper(),
            "fstype": part.fstype,
            "total": usage.total,
            "used": usage.used,
            "free": usage.free,
            "percent": usage.percent,
        })
    drives.sort(key=lambda d: (0 if d["is_system"] else 1, d["letter"]))
    return drives


def _dir_stats(path: str, stop_event: Optional[threading.Event] = None) -> tuple[int, int]:
    """Compute (total_bytes, file_count) safely skipping symlinks and junctions."""
    total = 0
    files = 0
    stack = [path]
    while stack:
        if stop_event and stop_event.is_set():
            break
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction()):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                            files += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return total, files


def _query_recycle_bin_size(drive_root: str = "C:\\") -> tuple[int, int]:
    """Query Windows Recycle Bin size and item count for a drive via SHQueryRecycleBinW."""
    try:
        class SHQUERYRBINFO(ctypes.Structure):
            _fields_ = [
                ("cbSize", wintypes.DWORD),
                ("i64Size", ctypes.c_int64),
                ("i64NumItems", ctypes.c_int64),
            ]

        info = SHQUERYRBINFO()
        info.cbSize = ctypes.sizeof(SHQUERYRBINFO)
        hr = ctypes.windll.shell32.SHQueryRecycleBinW(drive_root, ctypes.byref(info))
        if hr == 0:
            return max(0, int(info.i64Size)), max(0, int(info.i64NumItems))
    except Exception:
        pass
    return 0, 0


def scan_light_c(
    progress_cb: Optional[Callable[[dict], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> list[LightCleanCategory]:
    """Scan strictly harmless C: caches and temporary files for Light Clean."""
    sys_drive = os.environ.get("SystemDrive", "C:")
    win_dir = os.environ.get("SystemRoot", f"{sys_drive}\\Windows")
    local = os.environ.get("LOCALAPPDATA", "")
    roaming = os.environ.get("APPDATA", "")
    progdata = os.environ.get("ProgramData", f"{sys_drive}\\ProgramData")
    user_temp = os.environ.get("TEMP", "")

    specs: list[dict] = [
        {
            "id": "win_temp",
            "title": "系统与用户临时文件",
            "description": "Windows 及各类程序运行时产生的临时中转文件",
            "impact_note": "绝对安全：仅清理临时缓存文件，正在被占用的文件会自动跳过，不影响任何软件运行。",
            "targets": [
                ("Windows 系统临时目录", os.path.join(win_dir, "Temp"), "系统临时文件"),
                ("当前用户临时目录", user_temp, "用户应用临时文件"),
            ],
        },
        {
            "id": "browser_cache",
            "title": "浏览器网页与脚本缓存",
            "description": "Edge / Chrome / Brave / 360 / QQ 浏览器的网页静态缓存（不含密码、书签、历史记录）",
            "impact_note": "绝对安全：只清 Cache / Code Cache / GPUCache，完整保留收藏夹、账号密码、Cookie 和浏览历史。",
            "targets": _build_browser_cache_targets(local),
        },
        {
            "id": "win_update",
            "title": "Windows 更新下载缓存",
            "description": "已下载的系统更新安装包与传递优化缓存",
            "impact_note": "绝对安全：清理已完成安装或待下载的更新包缓存，后续检查更新时系统按需重新获取。",
            "targets": [
                ("Windows Update 下载缓存", os.path.join(win_dir, "SoftwareDistribution", "Download"), "系统更新安装包缓存"),
                ("传递优化分发缓存", os.path.join(win_dir, "SoftwareDistribution", "DeliveryOptimization"), "更新 P2P 分发缓存"),
            ],
        },
        {
            "id": "shader_cache",
            "title": "显卡与 DirectX 着色器缓存",
            "description": "NVIDIA / AMD / Intel / Direct3D 编译的图形着色器缓存",
            "impact_note": "绝对安全：删除后游戏或图形软件下次启动会自动重新生成，不影响画质与功能。",
            "targets": [
                ("Direct3D 着色器缓存", os.path.join(local, "D3DSCache"), "系统 D3D 着色器缓存"),
                ("NVIDIA DXCache", os.path.join(local, "NVIDIA", "DXCache"), "N 卡 DirectX 缓存"),
                ("NVIDIA GLCache", os.path.join(local, "NVIDIA", "GLCache"), "N 卡 OpenGL 缓存"),
                ("AMD DxCache", os.path.join(local, "AMD", "DxCache"), "A 卡 DirectX 缓存"),
                ("Intel ShaderCache", os.path.join(local, "Intel", "ShaderCache"), "Intel 核显着色器缓存"),
            ],
        },
        {
            "id": "logs_dumps",
            "title": "系统错误报告与崩溃转储",
            "description": "程序崩溃转储（.dmp）和 Windows 错误报告队列",
            "impact_note": "绝对安全：仅用于开发者事后排错的历史崩溃报告，删除对电脑运行零影响。",
            "targets": [
                ("Windows 错误报告缓存", os.path.join(progdata, "Microsoft", "Windows", "WER"), "WER 错误报告队列"),
                ("用户程序崩溃转储", os.path.join(local, "CrashDumps"), "应用崩溃 .dmp 文件"),
                ("系统蓝屏 Minidump", os.path.join(win_dir, "Minidump"), "小型内核转储文件"),
                ("内核实时错误报告", os.path.join(win_dir, "LiveKernelReports"), "内核硬件错误转储"),
            ],
        },
        {
            "id": "app_pure_cache",
            "title": "常用软件纯缓存（不含聊天记录）",
            "description": "VS Code、Cursor、Steam、Discord 等软件的纯界面/网页缓存",
            "impact_note": "绝对安全：仅扫描已知纯缓存子目录，绝不触碰微信/QQ聊天记录、账号设置和个人数据。",
            "targets": [
                ("VS Code 运行缓存", os.path.join(roaming, "Code", "Cache"), "VS Code 网页资源缓存"),
                ("VS Code 缓存数据", os.path.join(roaming, "Code", "CachedData"), "VS Code 编译缓存"),
                ("VS Code GPU 缓存", os.path.join(roaming, "Code", "GPUCache"), "VS Code 渲染缓存"),
                ("Cursor 运行缓存", os.path.join(roaming, "Cursor", "Cache"), "Cursor 界面缓存"),
                ("Cursor 缓存数据", os.path.join(roaming, "Cursor", "CachedData"), "Cursor 编译缓存"),
                ("Steam 网页缓存", os.path.join(local, "Steam", "htmlcache"), "Steam 客户端内置浏览器缓存"),
                ("Discord 缓存", os.path.join(roaming, "discord", "Cache"), "Discord 媒体缓存"),
                ("Discord 代码缓存", os.path.join(roaming, "discord", "Code Cache"), "Discord 脚本缓存"),
            ],
        },
        {
            "id": "dev_pkg_cache",
            "title": "开发工具下载包缓存",
            "description": "pip / uv / npm / yarn 下载安装包的本地缓存",
            "impact_note": "绝对安全：仅清除下载压缩包缓存，不会影响任何已安装好的 Python/Node 环境或虚拟环境。",
            "targets": [
                ("Python pip 缓存", os.path.join(local, "pip", "Cache"), "pip 下载轮子缓存"),
                ("Python uv 缓存", os.path.join(local, "uv", "cache"), "uv 包管理缓存"),
                ("Node npm 缓存", os.path.join(local, "npm-cache"), "npm 下载缓存"),
                ("Node npm 缓存 (Roaming)", os.path.join(roaming, "npm-cache"), "npm 旧版缓存"),
                ("Yarn 缓存", os.path.join(local, "Yarn", "Cache"), "Yarn 下载缓存"),
            ],
        },
    ]

    categories: list[LightCleanCategory] = []
    total_steps = len(specs) + 2

    for idx, spec in enumerate(specs, start=1):
        if stop_event and stop_event.is_set():
            break
        if progress_cb:
            progress_cb({"percent": int(idx * 100 / total_steps), "message": f"正在扫描：{spec['title']}"})

        cat = LightCleanCategory(
            id=spec["id"],
            title=spec["title"],
            description=spec["description"],
            impact_note=spec["impact_note"],
        )
        seen_paths: set[str] = set()
        for label, target_path, note in spec["targets"]:
            if not target_path or not os.path.isdir(target_path):
                continue
            norm = os.path.normpath(target_path).lower()
            if norm in seen_paths:
                continue
            seen_paths.add(norm)
            size, count = _dir_stats(target_path, stop_event)
            if size > 0 or count > 0:
                cat.items.append(
                    LightCleanItem(
                        name=label,
                        path=target_path,
                        size=size,
                        file_count=count,
                        category=spec["title"],
                        annotation=note,
                        checked=True,
                    )
                )
        if cat.items:
            categories.append(cat)

    # Thumbnail cache files (thumbcache_*.db)
    explorer_dir = os.path.join(local, "Microsoft", "Windows", "Explorer")
    if local and os.path.isdir(explorer_dir):
        thumb_items: list[LightCleanItem] = []
        for fpath in glob.glob(os.path.join(explorer_dir, "thumbcache_*.db")):
            try:
                sz = os.path.getsize(fpath)
                if sz > 0:
                    thumb_items.append(
                        LightCleanItem(
                            name=os.path.basename(fpath),
                            path=fpath,
                            size=sz,
                            file_count=1,
                            category="缩略图缓存",
                            annotation="资源管理器图片/视频缩略图缓存，清理后按需重建",
                            checked=True,
                        )
                    )
            except OSError:
                continue
        if thumb_items:
            categories.append(
                LightCleanCategory(
                    id="thumbcache",
                    title="系统缩略图缓存",
                    description="Windows 资源管理器图片和视频缩略图数据库",
                    impact_note="绝对安全：删除后系统在浏览文件夹时会自动重新生成缩略图。",
                    items=thumb_items,
                )
            )

    # Recycle bin on C:
    if progress_cb:
        progress_cb({"percent": 95, "message": "正在检查 C 盘回收站..."})
    rb_size, rb_count = _query_recycle_bin_size(f"{sys_drive}\\")
    if rb_size > 0 or rb_count > 0:
        categories.append(
            LightCleanCategory(
                id="recycle_bin",
                title="C 盘回收站",
                description="已放入回收站但仍占用 C 盘空间的旧文件",
                impact_note="提示：清空回收站后这些已删除文件将彻底释放空间（建议先确认回收站内无误删文件）。",
                items=[
                    LightCleanItem(
                        name=f"C 盘回收站（共 {rb_count} 项）",
                        path=f"{sys_drive}\\$Recycle.Bin",
                        size=rb_size,
                        file_count=rb_count,
                        category="回收站",
                        annotation="已删除等待彻底释放的文件",
                        is_recycle_bin=True,
                        checked=False,  # Default unchecked for extra caution
                    )
                ],
                checked=False,
            )
        )

    if progress_cb:
        progress_cb({"percent": 100, "message": "轻度扫描完成"})
    return categories


def _build_browser_cache_targets(local: str) -> list[tuple[str, str, str]]:
    if not local:
        return []
    targets: list[tuple[str, str, str]] = []
    chromium_roots = [
        ("Edge", os.path.join(local, "Microsoft", "Edge", "User Data")),
        ("Chrome", os.path.join(local, "Google", "Chrome", "User Data")),
        ("Brave", os.path.join(local, "BraveSoftware", "Brave-Browser", "User Data")),
        ("QQ浏览器", os.path.join(local, "Tencent", "QQBrowser", "User Data")),
        ("360极速浏览器", os.path.join(local, "360ChromeX", "Chrome", "User Data")),
    ]
    subcaches = [
        ("Cache", "网页缓存"),
        ("Code Cache", "JS 脚本编译缓存"),
        ("GPUCache", "GPU 渲染缓存"),
        ("GrShaderCache", "图形着色器缓存"),
        (os.path.join("Service Worker", "CacheStorage"), "离线网页缓存"),
    ]
    for browser_name, ud_root in chromium_roots:
        if not os.path.isdir(ud_root):
            continue
        try:
            profiles = [
                e.name
                for e in os.scandir(ud_root)
                if e.is_dir(follow_symlinks=False)
                and (e.name == "Default" or e.name.startswith("Profile "))
            ]
        except OSError:
            profiles = ["Default"]
        for prof in profiles:
            for sub, desc in subcaches:
                p = os.path.join(ud_root, prof, sub)
                if os.path.isdir(p):
                    targets.append((f"{browser_name} ({prof}) - {sub}", p, desc))
    return targets


def scan_full_tree(
    root_path: str,
    mode: str,
    progress_cb: Optional[Callable[[dict], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> tuple[ScanNode, dict]:
    """Recursively scan every accessible folder & file under root_path.

    Skips symlinks and NTFS junctions to prevent infinite loops and double-counting.
    """
    enable_backup_privilege()

    root_norm = os.path.normpath(root_path)
    if len(root_norm) == 2 and root_norm[1] == ":":
        root_norm += "\\"

    root_node = ScanNode(name=root_norm, path=root_norm, is_dir=True, parent=None)
    stats = {
        "files": 0,
        "dirs": 1,
        "bytes": 0,
        "access_denied_count": 0,
        "cancelled": False,
        "elapsed": 0.0,
    }
    start_ts = time.perf_counter()
    last_emit = start_ts

    # Iterative post-order traversal using stack of (ScanNode, visited_bool)
    stack: list[tuple[ScanNode, bool]] = [(root_node, False)]

    while stack:
        if stop_event and stop_event.is_set():
            stats["cancelled"] = True
            break

        node, expanded = stack.pop()
        if expanded:
            # Post-order rollup
            total_size = 0
            total_files = 0
            total_dirs = 0
            for ch in node.children:
                total_size += ch.size
                if ch.is_dir:
                    total_dirs += 1 + ch.dir_count
                    total_files += ch.file_count
                else:
                    total_files += 1
            node.size = total_size
            node.file_count = total_files
            node.dir_count = total_dirs
            node.children.sort(key=lambda c: c.size, reverse=True)
            continue

        # Re-push for post-order rollup after children finish
        stack.append((node, True))

        try:
            with os.scandir(node.path) as it:
                for entry in it:
                    if stop_event and stop_event.is_set():
                        stats["cancelled"] = True
                        break
                    try:
                        if entry.is_symlink():
                            continue
                        if hasattr(entry, "is_junction") and entry.is_junction():
                            continue

                        if entry.is_dir(follow_symlinks=False):
                            try:
                                st = entry.stat(follow_symlinks=False)
                                mtime = st.st_mtime
                            except OSError:
                                mtime = 0.0
                            child = ScanNode(
                                name=entry.name,
                                path=entry.path,
                                is_dir=True,
                                mtime=mtime,
                                parent=node,
                            )
                            node.children.append(child)
                            stats["dirs"] += 1
                            stack.append((child, False))
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            fsize = int(st.st_size)
                            child = ScanNode(
                                name=entry.name,
                                path=entry.path,
                                is_dir=False,
                                size=fsize,
                                file_count=1,
                                mtime=st.st_mtime,
                                parent=node,
                            )
                            node.children.append(child)
                            stats["files"] += 1
                            stats["bytes"] += fsize
                    except PermissionError:
                        stats["access_denied_count"] += 1
                    except OSError:
                        continue
        except PermissionError:
            node.access_denied = True
            stats["access_denied_count"] += 1
        except OSError:
            node.access_denied = True

        now = time.perf_counter()
        if progress_cb and (now - last_emit) >= 0.15:
            last_emit = now
            progress_cb({
                "phase": "scanning",
                "files": stats["files"],
                "dirs": stats["dirs"],
                "bytes": stats["bytes"],
                "access_denied": stats["access_denied_count"],
                "current_path": node.path,
            })

    # If cancelled mid-way, perform safe bottom-up rollup on already built subtree
    if stats["cancelled"]:
        _rollup_partial(root_node)

    if progress_cb:
        progress_cb({
            "phase": "analyzing",
            "files": stats["files"],
            "dirs": stats["dirs"],
            "bytes": root_node.size,
            "current_path": "正在识别系统软件与用途标注...",
        })

    inventory = InstalledAppInventory()
    running_dirs = get_running_process_dirs()
    annotate_tree(root_node, mode, inventory, running_dirs, progress_cb=progress_cb)

    stats["bytes"] = root_node.size
    stats["elapsed"] = round(time.perf_counter() - start_ts, 2)
    return root_node, stats


def _rollup_partial(root: ScanNode) -> None:
    """Compute partial sizes bottom-up if a scan was cancelled early."""
    order: list[ScanNode] = []
    stack = [root]
    while stack:
        n = stack.pop()
        order.append(n)
        for ch in n.children:
            if ch.is_dir:
                stack.append(ch)
    for n in reversed(order):
        total_size = 0
        total_files = 0
        total_dirs = 0
        for ch in n.children:
            total_size += ch.size
            if ch.is_dir:
                total_dirs += 1 + ch.dir_count
                total_files += ch.file_count
            else:
                total_files += 1
        n.size = total_size
        n.file_count = total_files
        n.dir_count = total_dirs
        n.children.sort(key=lambda c: c.size, reverse=True)


def collect_protected_summary(root: ScanNode) -> int:
    """Count number of access-denied or hard-protected nodes for summary display."""
    count = 0
    stack = [root]
    while stack:
        n = stack.pop()
        if n.access_denied or is_hard_protected(n.path)[0]:
            count += 1
        for ch in n.children:
            if ch.is_dir:
                stack.append(ch)
    return count


def _scan_subtree_worker(
    sub_path: str,
    sub_name: str,
    sub_mtime: float,
    mode: str,
    inventory: InstalledAppInventory,
    running_dirs: set[str],
    running_index: tuple[set[str], set[str]],
    stop_event: Optional[threading.Event],
    shared_counter: dict,
    counter_lock: threading.Lock,
    progress_cb: Optional[Callable[[dict], None]],
) -> tuple[ScanNode, dict]:
    """Scan and classify a single directory subtree in a worker thread."""
    sub_root = ScanNode(name=sub_name, path=sub_path, is_dir=True, mtime=sub_mtime, parent=None)
    sub_root.category = "__subroot__"
    local_stats = {"files": 0, "dirs": 1, "bytes": 0, "access_denied": 0, "protected": 0}
    stack: list[tuple[ScanNode, bool]] = [(sub_root, False)]

    while stack:
        if stop_event and stop_event.is_set():
            break
        node, expanded = stack.pop()
        if expanded:
            total_size = 0
            total_files = 0
            total_dirs = 0
            for ch in node.children:
                total_size += ch.size
                if ch.is_dir:
                    total_dirs += 1 + ch.dir_count
                    total_files += ch.file_count
                else:
                    total_files += 1
            node.size = total_size
            node.file_count = total_files
            node.dir_count = total_dirs
            node.children.sort(key=lambda c: c.size, reverse=True)
            continue

        stack.append((node, True))
        delta_files = 0
        delta_dirs = 0
        delta_bytes = 0
        delta_denied = 0

        try:
            with os.scandir(node.path) as it:
                for entry in it:
                    if stop_event and stop_event.is_set():
                        break
                    try:
                        if entry.is_symlink():
                            continue
                        if hasattr(entry, "is_junction") and entry.is_junction():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            try:
                                mtime = entry.stat(follow_symlinks=False).st_mtime
                            except OSError:
                                mtime = 0.0
                            ch = ScanNode(
                                name=entry.name,
                                path=entry.path,
                                is_dir=True,
                                mtime=mtime,
                                parent=node,
                            )
                            node.children.append(ch)
                            delta_dirs += 1
                            stack.append((ch, False))
                        elif entry.is_file(follow_symlinks=False):
                            st = entry.stat(follow_symlinks=False)
                            fsize = int(st.st_size)
                            ch = ScanNode(
                                name=entry.name,
                                path=entry.path,
                                is_dir=False,
                                size=fsize,
                                file_count=1,
                                mtime=st.st_mtime,
                                parent=node,
                            )
                            node.children.append(ch)
                            delta_files += 1
                            delta_bytes += fsize
                    except PermissionError:
                        delta_denied += 1
                    except OSError:
                        continue
        except PermissionError:
            node.access_denied = True
            delta_denied += 1
        except OSError:
            node.access_denied = True

        local_stats["files"] += delta_files
        local_stats["dirs"] += delta_dirs
        local_stats["bytes"] += delta_bytes
        local_stats["access_denied"] += delta_denied

        if delta_files or delta_dirs or delta_denied:
            now = time.perf_counter()
            emit_payload = None
            with counter_lock:
                shared_counter["files"] += delta_files
                shared_counter["dirs"] += delta_dirs
                shared_counter["bytes"] += delta_bytes
                shared_counter["access_denied"] += delta_denied
                if progress_cb and (now - shared_counter["last_emit"]) >= 0.18:
                    shared_counter["last_emit"] = now
                    emit_payload = {
                        "phase": "scanning",
                        "files": shared_counter["files"],
                        "dirs": shared_counter["dirs"],
                        "bytes": shared_counter["bytes"],
                        "access_denied": shared_counter["access_denied"],
                        "current_path": node.path,
                    }
            if emit_payload:
                progress_cb(emit_payload)

    if stop_event and stop_event.is_set():
        _rollup_partial(sub_root)

    annotate_tree(
        sub_root,
        mode,
        inventory,
        running_dirs,
        running_index=running_index,
        fast_bulk=True,
    )

    # Count protected dirs inside subtree
    prot = 0
    s = [sub_root]
    while s:
        n = s.pop()
        if n.access_denied or n.safety == SafetyLevel.PROTECTED:
            prot += 1
        for c in n.children:
            if c.is_dir:
                s.append(c)
    local_stats["protected"] = prot
    return sub_root, local_stats


def scan_to_snapshot(
    root_path: str,
    mode: str,
    max_memory_mb: int = 512,
    max_workers: int = 0,
    progress_cb: Optional[Callable[[dict], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> tuple[str, dict]:
    """Multi-threaded scan streaming batches directly into a persistent SQLite snapshot DB."""
    enable_backup_privilege()
    policy = compute_memory_policy(max_memory_mb)
    if max_workers <= 0:
        cpu = os.cpu_count() or 4
        worker_count = min(8, max(2, cpu))
    else:
        worker_count = max(1, min(16, max_workers))

    root_norm = os.path.normpath(root_path)
    if len(root_norm) == 2 and root_norm[1] == ":":
        root_norm += "\\"

    start_ts = time.perf_counter()
    db_path = make_snapshot_path(mode, root_norm)
    conn = init_snapshot_db(db_path, max_memory_mb=max_memory_mb)

    inventory = InstalledAppInventory()
    running_dirs = get_running_process_dirs()
    running_index = build_running_process_index(running_dirs)
    classify_fn = classify_deep_c_node if mode == "deep_c" else classify_other_drive_node

    root_id = 1
    next_id = 2
    batch_rows: list[tuple] = []

    def queue_row(node_id: int, parent_id: Optional[int], n: ScanNode) -> None:
        batch_rows.append((
            node_id,
            parent_id,
            n.name,
            n.path,
            1 if n.is_dir else 0,
            n.size,
            n.file_count,
            n.dir_count,
            n.mtime,
            n.safety.value,
            n.category,
            n.annotation,
            n.detail,
            1 if n.access_denied else 0,
            1 if n.web_searched else 0,
            1 if n.is_residual else 0,
            1 if n.children else 0,
        ))
        if len(batch_rows) >= policy.scan_batch_size:
            flush_rows()

    def flush_rows() -> None:
        if not batch_rows:
            return
        conn.executemany(
            "INSERT INTO nodes VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            batch_rows,
        )
        conn.commit()
        batch_rows.clear()

    # Placeholder root row (updated at end)
    root_stub = ScanNode(name=root_norm, path=root_norm, is_dir=True, parent=None)
    classify_fn(root_stub, inventory, running_dirs, running_index=running_index, fast_bulk=True)
    batch_rows.append((
        root_id, None, root_stub.name, root_stub.path, 1, 0, 0, 0, 0.0,
        root_stub.safety.value, root_stub.category, root_stub.annotation, "",
        0, 0, 0, 1,
    ))

    # Enumerate top-level entries & split big top-level folders by 1 more level for better parallelism
    tasks: list[tuple[int, int, str, str, float]] = []  # (assigned_id, parent_id, path, name, mtime)
    split_d1: dict[int, dict] = {}
    root_immediate_bytes = 0
    root_immediate_files = 0
    root_immediate_dirs = 0
    access_denied_total = 0
    protected_total = 0

    top_dirs: list[tuple[str, str, float]] = []
    try:
        with os.scandir(root_norm) as it:
            for entry in it:
                try:
                    if entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction()):
                        continue
                    if entry.is_dir(follow_symlinks=False):
                        try:
                            mt = entry.stat(follow_symlinks=False).st_mtime
                        except OSError:
                            mt = 0.0
                        top_dirs.append((entry.path, entry.name, mt))
                    elif entry.is_file(follow_symlinks=False):
                        st = entry.stat(follow_symlinks=False)
                        fsize = int(st.st_size)
                        fnode = ScanNode(entry.name, entry.path, False, size=fsize, file_count=1, mtime=st.st_mtime, parent=root_stub)
                        classify_fn(fnode, inventory, running_dirs, running_index=running_index, fast_bulk=True)
                        fid = next_id
                        next_id += 1
                        queue_row(fid, root_id, fnode)
                        root_immediate_bytes += fsize
                        root_immediate_files += 1
                except PermissionError:
                    access_denied_total += 1
                except OSError:
                    continue
    except PermissionError:
        access_denied_total += 1
    except OSError:
        pass

    big_containers = {"windows", "users", "program files", "program files (x86)", "programdata"}
    should_split = len(top_dirs) < 10

    for d1_path, d1_name, d1_mtime in top_dirs:
        d1_id = next_id
        next_id += 1
        root_immediate_dirs += 1

        if should_split or d1_name.lower() in big_containers:
            # Scan immediate entries of D1 so each D2 runs in parallel
            d1_node = ScanNode(d1_name, d1_path, True, mtime=d1_mtime, parent=root_stub)
            d1_files_bytes = 0
            d1_files_cnt = 0
            d1_d2_cnt = 0
            d1_denied = False
            try:
                with os.scandir(d1_path) as it2:
                    for e2 in it2:
                        try:
                            if e2.is_symlink() or (hasattr(e2, "is_junction") and e2.is_junction()):
                                continue
                            if e2.is_dir(follow_symlinks=False):
                                try:
                                    mt2 = e2.stat(follow_symlinks=False).st_mtime
                                except OSError:
                                    mt2 = 0.0
                                d2_id = next_id
                                next_id += 1
                                d1_d2_cnt += 1
                                tasks.append((d2_id, d1_id, e2.path, e2.name, mt2))
                            elif e2.is_file(follow_symlinks=False):
                                st2 = e2.stat(follow_symlinks=False)
                                fsz2 = int(st2.st_size)
                                fn2 = ScanNode(e2.name, e2.path, False, size=fsz2, file_count=1, mtime=st2.st_mtime, parent=d1_node)
                                classify_fn(fn2, inventory, running_dirs, running_index=running_index, fast_bulk=True)
                                fid2 = next_id
                                next_id += 1
                                queue_row(fid2, d1_id, fn2)
                                d1_files_bytes += fsz2
                                d1_files_cnt += 1
                        except PermissionError:
                            access_denied_total += 1
                        except OSError:
                            continue
            except PermissionError:
                d1_denied = True
                access_denied_total += 1
            except OSError:
                d1_denied = True

            d1_node.access_denied = d1_denied
            split_d1[d1_id] = {
                "node": d1_node,
                "bytes": d1_files_bytes,
                "files": d1_files_cnt,
                "dirs": d1_d2_cnt,
                "has_children": (d1_files_cnt + d1_d2_cnt) > 0,
            }
            # Insert placeholder for d1_id (will be updated with exact rolled-up totals & classification)
            batch_rows.append((
                d1_id, root_id, d1_name, d1_path, 1, d1_files_bytes, d1_files_cnt, d1_d2_cnt, d1_mtime,
                SafetyLevel.CAUTION.value, "", "", "", 1 if d1_denied else 0, 0, 0,
                1 if (d1_files_cnt + d1_d2_cnt) > 0 else 0,
            ))
        else:
            tasks.append((d1_id, root_id, d1_path, d1_name, d1_mtime))

    shared_counter = {
        "files": root_immediate_files,
        "dirs": 1 + root_immediate_dirs,
        "bytes": root_immediate_bytes,
        "access_denied": access_denied_total,
        "last_emit": start_ts,
    }
    counter_lock = threading.Lock()

    with ThreadPoolExecutor(max_workers=worker_count) as pool:
        future_map = {
            pool.submit(
                _scan_subtree_worker,
                t_path,
                t_name,
                t_mtime,
                mode,
                inventory,
                running_dirs,
                running_index,
                stop_event,
                shared_counter,
                counter_lock,
                progress_cb,
            ): (t_id, t_parent)
            for (t_id, t_parent, t_path, t_name, t_mtime) in tasks
        }

        for fut in as_completed(future_map):
            t_id, t_parent = future_map[fut]
            try:
                sub_root, lstats = fut.result()
            except Exception:
                continue

            protected_total += lstats["protected"]
            if t_parent in split_d1:
                agg = split_d1[t_parent]
                agg["bytes"] += sub_root.size
                agg["files"] += sub_root.file_count
                agg["dirs"] += sub_root.dir_count

            # Stream subtree into SQLite with iterative BFS/DFS and drop Python nodes immediately
            stream_stack: list[tuple[ScanNode, int, int]] = [(sub_root, t_id, t_parent)]
            while stream_stack:
                cur_n, cur_id, cur_parent = stream_stack.pop()
                queue_row(cur_id, cur_parent, cur_n)
                for ch in cur_n.children:
                    cid = next_id
                    next_id += 1
                    stream_stack.append((ch, cid, cur_id))

            del sub_root
            trim_memory_if_needed(max_memory_mb)

    flush_rows()

    # Roll up split D1 folders and classify them accurately
    total_bytes = root_immediate_bytes
    total_files = root_immediate_files
    total_dirs = root_immediate_dirs

    for d1_id, agg in split_d1.items():
        d1_node: ScanNode = agg["node"]
        d1_node.size = agg["bytes"]
        d1_node.file_count = agg["files"]
        d1_node.dir_count = agg["dirs"]
        classify_fn(d1_node, inventory, running_dirs, running_index=running_index, fast_bulk=True)
        if d1_node.access_denied or d1_node.safety == SafetyLevel.PROTECTED:
            protected_total += 1
        conn.execute(
            """
            UPDATE nodes
            SET size=?, file_count=?, dir_count=?, safety=?, category=?, annotation=?, is_residual=?, has_children=?
            WHERE id=?
            """,
            (
                d1_node.size,
                d1_node.file_count,
                d1_node.dir_count,
                d1_node.safety.value,
                d1_node.category,
                d1_node.annotation,
                1 if d1_node.is_residual else 0,
                1 if agg["has_children"] else 0,
                d1_id,
            ),
        )
        total_bytes += d1_node.size
        total_files += d1_node.file_count
        total_dirs += d1_node.dir_count

    # Add un-split D1 task totals directly from DB for root
    row_root_agg = conn.execute(
        "SELECT COALESCE(SUM(size),0), COALESCE(SUM(file_count),0), COALESCE(SUM(dir_count),0), COUNT(*) FROM nodes WHERE parent_id = ?",
        (root_id,),
    ).fetchone()
    if row_root_agg:
        total_bytes = int(row_root_agg[0])
        total_files = int(row_root_agg[1])
        total_dirs = int(row_root_agg[2]) + len(top_dirs)
        has_root_ch = 1 if int(row_root_agg[3]) > 0 else 0
    else:
        has_root_ch = 0

    conn.execute(
        "UPDATE nodes SET size=?, file_count=?, dir_count=?, has_children=? WHERE id=?",
        (total_bytes, total_files, total_dirs, has_root_ch, root_id),
    )

    elapsed = round(time.perf_counter() - start_ts, 2)
    cancelled = bool(stop_event and stop_event.is_set())
    now_ts = time.time()
    meta = {
        "root_path": root_norm,
        "mode": mode,
        "created_ts": str(now_ts),
        "created_at": datetime.fromtimestamp(now_ts).strftime("%Y-%m-%d %H:%M:%S"),
        "total_bytes": str(total_bytes),
        "files": str(shared_counter["files"]),
        "dirs": str(shared_counter["dirs"]),
        "access_denied": str(shared_counter["access_denied"]),
        "protected_count": str(protected_total),
        "elapsed": str(elapsed),
        "cancelled": "1" if cancelled else "0",
    }
    conn.executemany("INSERT OR REPLACE INTO meta(k, v) VALUES (?, ?)", list(meta.items()))
    conn.commit()

    if progress_cb:
        progress_cb({"phase": "indexing", "current_path": "正在建立高速查询索引并保存扫描记录..."})
    create_snapshot_indexes(conn)
    conn.close()

    trim_memory_if_needed(max_memory_mb, force=True)
    meta["db_path"] = db_path
    return db_path, meta
