"""Extra cleanup scanners: Large files, 3-stage Duplicate files, Empty folders, and App/System slimmer."""

from __future__ import annotations

import hashlib
import os
import threading
import time
from collections import defaultdict
from typing import Callable, Optional

from core.installed_apps import InstalledAppInventory
from core.models import SafetyLevel
from core.privileges import enable_backup_privilege
from core.safety import (
    build_running_process_index,
    get_running_process_dirs,
    is_hard_protected,
    is_path_in_use_by_process,
)
from core.snapshot_store import SnapshotReader, get_latest_snapshot

_LARGE_TYPE_NOTES: dict[str, tuple[SafetyLevel, str]] = {
    ".iso": (SafetyLevel.CAUTION, "系统或软件光盘镜像文件（.iso），安装完后通常可清理"),
    ".img": (SafetyLevel.CAUTION, "磁盘镜像文件（.img），请确认非备份镜像后清理"),
    ".vhdx": (SafetyLevel.CAUTION, "虚拟机或 Docker 虚拟磁盘文件（.vhdx），删除将丢失对应虚拟机/容器数据"),
    ".vhd": (SafetyLevel.CAUTION, "虚拟硬盘镜像文件（.vhd），请确认是否仍在使用"),
    ".zip": (SafetyLevel.CAUTION, "压缩归档包（.zip），解压后若不再需要原压缩包可清理"),
    ".rar": (SafetyLevel.CAUTION, "压缩归档包（.rar），请确认内容已解压或无需保留"),
    ".7z": (SafetyLevel.CAUTION, "高压缩归档包（.7z），请确认无需保留后清理"),
    ".exe": (SafetyLevel.CAUTION, "大型安装包或可执行程序（.exe），若为旧安装程序可清理"),
    ".msi": (SafetyLevel.CAUTION, "Windows 安装包（.msi），可确认后清理"),
    ".dmp": (SafetyLevel.SAFE, "大型崩溃内存转储文件（.dmp），仅用于调试排错，可安全清理"),
    ".log": (SafetyLevel.SAFE, "超大日志文件（.log），清理不影响程序运行"),
    ".tmp": (SafetyLevel.SAFE, "大型临时文件（.tmp），可安全清理"),
    ".mp4": (SafetyLevel.CAUTION, "视频媒体文件（.mp4），请确认非重要个人录像或素材"),
    ".mkv": (SafetyLevel.CAUTION, "高清视频文件（.mkv），请确认后再清理"),
    ".mov": (SafetyLevel.CAUTION, "视频文件（.mov），请确认非个人素材"),
}


def _describe_large_file(name: str, path: str) -> tuple[SafetyLevel, str]:
    prot, reason = is_hard_protected(path)
    if prot:
        return SafetyLevel.PROTECTED, reason
    _, ext = os.path.splitext(name.lower())
    if ext in _LARGE_TYPE_NOTES:
        return _LARGE_TYPE_NOTES[ext]
    return SafetyLevel.CAUTION, f"大型文件（类型: {ext or '无后缀'}），请核对用途后再清理"


def scan_large_files(
    root_path: str,
    min_bytes: int = 100 * 1024 * 1024,
    limit: int = 500,
    prefer_snapshot: bool = True,
    progress_cb: Optional[Callable[[dict], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> dict:
    """Find largest non-protected files under root_path (from snapshot if available, or live scan)."""
    enable_backup_privilege()
    root_norm = os.path.normpath(root_path)
    if len(root_norm) == 2 and root_norm[1] == ":":
        root_norm += "\\"

    # Try matching latest snapshot for instant query
    if prefer_snapshot:
        for m in ("deep_c", "other_drive"):
            snap = get_latest_snapshot(m, root_norm)
            if snap:
                reader = SnapshotReader(snap["db_path"])
                try:
                    rows = reader.get_top_large_files(min_bytes=min_bytes, limit=limit)
                    items = []
                    for r in rows:
                        if r.safety == SafetyLevel.PROTECTED or r.access_denied:
                            continue
                        items.append({
                            "name": r.name,
                            "path": r.path,
                            "size": r.size,
                            "mtime": r.mtime,
                            "safety": r.safety.value,
                            "annotation": r.annotation or _describe_large_file(r.name, r.path)[1],
                        })
                    return {"source": "snapshot", "items": items}
                finally:
                    reader.close()

    # Live scandir scan
    results: list[dict] = []
    scanned_files = 0
    last_emit = time.perf_counter()
    stack = [root_norm]

    while stack:
        if stop_event and stop_event.is_set():
            break
        cur = stack.pop()
        if is_hard_protected(cur)[0]:
            # Still enter root C:\ and C:\Users, only skip protected leaf subtrees like WinSxS/System32
            norm_cur = os.path.normpath(cur).lower()
            if "system32" in norm_cur or "winsxs" in norm_cur or "syswow64" in norm_cur:
                continue
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if stop_event and stop_event.is_set():
                        break
                    try:
                        if entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction()):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            scanned_files += 1
                            st = entry.stat(follow_symlinks=False)
                            if st.st_size >= min_bytes:
                                safety, note = _describe_large_file(entry.name, entry.path)
                                if safety != SafetyLevel.PROTECTED:
                                    results.append({
                                        "name": entry.name,
                                        "path": entry.path,
                                        "size": int(st.st_size),
                                        "mtime": st.st_mtime,
                                        "safety": safety.value,
                                        "annotation": note,
                                    })
                    except OSError:
                        continue
        except OSError:
            continue

        now = time.perf_counter()
        if progress_cb and (now - last_emit) >= 0.15:
            last_emit = now
            progress_cb({"message": f"正在扫描大文件（已检查 {scanned_files:,} 个文件，命中 {len(results)} 个）..."})

    results.sort(key=lambda x: x["size"], reverse=True)
    return {"source": "live", "items": results[:limit]}


def _partial_sha256(path: str, file_size: int) -> str:
    """Hash first 64KB + last 64KB + size for fast duplicate pre-filtering."""
    chunk = 65536
    h = hashlib.sha256()
    h.update(str(file_size).encode("ascii"))
    with open(path, "rb") as f:
        h.update(f.read(chunk))
        if file_size > chunk * 2:
            f.seek(file_size - chunk)
            h.update(f.read(chunk))
    return h.hexdigest()


def _full_sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            buf = f.read(1024 * 1024)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


def scan_duplicate_files(
    root_path: str,
    min_bytes: int = 1024 * 1024,
    progress_cb: Optional[Callable[[dict], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> list[dict]:
    """3-stage duplicate file finder: size -> partial SHA-256 -> full SHA-256."""
    enable_backup_privilege()
    root_norm = os.path.normpath(root_path)
    if len(root_norm) == 2 and root_norm[1] == ":":
        root_norm += "\\"

    by_size: dict[int, list[tuple[str, float]]] = defaultdict(list)
    stack = [root_norm]
    scanned = 0
    last_emit = time.perf_counter()

    # Stage 1: Group non-protected files by size
    while stack:
        if stop_event and stop_event.is_set():
            break
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    if stop_event and stop_event.is_set():
                        break
                    try:
                        if entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction()):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            low = entry.name.lower()
                            if low in ("windows", "program files", "program files (x86)", "system volume information", "$recycle.bin"):
                                continue
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            scanned += 1
                            st = entry.stat(follow_symlinks=False)
                            if st.st_size >= min_bytes and not is_hard_protected(entry.path)[0]:
                                by_size[int(st.st_size)].append((entry.path, st.st_mtime))
                    except OSError:
                        continue
        except OSError:
            continue

        now = time.perf_counter()
        if progress_cb and (now - last_emit) >= 0.15:
            last_emit = now
            progress_cb({"message": f"阶段 1/3：按大小索引文件（已扫描 {scanned:,} 个）..."})

    # Stage 2: Partial hash on size collisions
    size_candidates = [(sz, paths) for sz, paths in by_size.items() if len(paths) >= 2]
    by_partial: dict[tuple[int, str], list[tuple[str, float]]] = defaultdict(list)
    for idx, (sz, items) in enumerate(size_candidates, start=1):
        if stop_event and stop_event.is_set():
            break
        if progress_cb and idx % 20 == 0:
            progress_cb({"message": f"阶段 2/3：比对局部特征指纹 ({idx}/{len(size_candidates)})..."})
        for fp, mt in items:
            try:
                ph = _partial_sha256(fp, sz)
                by_partial[(sz, ph)].append((fp, mt))
            except OSError:
                continue

    # Stage 3: Full SHA-256 on partial hash collisions
    partial_candidates = [(sz, ph, items) for (sz, ph), items in by_partial.items() if len(items) >= 2]
    by_full: dict[str, list[tuple[str, int, float]]] = defaultdict(list)
    for idx, (sz, _ph, items) in enumerate(partial_candidates, start=1):
        if stop_event and stop_event.is_set():
            break
        if progress_cb:
            progress_cb({"message": f"阶段 3/3：精确校验完整 SHA-256 ({idx}/{len(partial_candidates)})..."})
        for fp, mt in items:
            try:
                fh = _full_sha256(fp)
                by_full[fh].append((fp, sz, mt))
            except OSError:
                continue

    groups: list[dict] = []
    for fh, entries in by_full.items():
        if len(entries) < 2:
            continue
        # Recommend keeping the oldest copy
        entries.sort(key=lambda x: x[2])
        sz = entries[0][1]
        wasted = sz * (len(entries) - 1)
        files = []
        for idx, (fp, fsz, mt) in enumerate(entries):
            files.append({
                "path": fp,
                "size": fsz,
                "mtime": mt,
                "keep_recommended": idx == 0,
            })
        groups.append({
            "hash": fh[:12],
            "size": sz,
            "wasted_bytes": wasted,
            "files": files,
        })

    groups.sort(key=lambda g: g["wasted_bytes"], reverse=True)
    return groups


def scan_empty_folders(
    root_path: str,
    progress_cb: Optional[Callable[[dict], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> list[dict]:
    """Find empty directories safely excluding system-protected, installed-app, and running dirs."""
    enable_backup_privilege()
    root_norm = os.path.normpath(root_path)
    if len(root_norm) == 2 and root_norm[1] == ":":
        root_norm += "\\"

    inventory = InstalledAppInventory()
    running_dirs = get_running_process_dirs()
    running_index = build_running_process_index(running_dirs)

    empties: list[dict] = []
    checked = 0
    last_emit = time.perf_counter()
    stack = [root_norm]

    while stack:
        if stop_event and stop_event.is_set():
            break
        cur = stack.pop()
        if cur != root_norm and is_hard_protected(cur)[0]:
            continue
        checked += 1
        try:
            with os.scandir(cur) as it:
                entries = list(it)
            if not entries and cur != root_norm:
                if (
                    not is_hard_protected(cur)[0]
                    and not is_path_in_use_by_process(cur, running_dirs, running_index)
                    and inventory.match_path(cur) is None
                ):
                    empties.append({
                        "name": os.path.basename(cur) or cur,
                        "path": cur,
                        "size": 0,
                        "annotation": "空目录（无任何文件或子文件夹，且不属于系统或运行中软件）",
                    })
            else:
                for entry in entries:
                    try:
                        if entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction()):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                    except OSError:
                        continue
        except OSError:
            continue

        now = time.perf_counter()
        if progress_cb and (now - last_emit) >= 0.15:
            last_emit = now
            progress_cb({"message": f"正在检查空目录（已遍历 {checked:,} 个目录，发现 {len(empties)} 个空文件夹）..."})

    return empties


def _dir_size_fast(path: str) -> tuple[int, int]:
    total = 0
    cnt = 0
    stack = [path]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for e in it:
                    try:
                        if e.is_symlink() or (hasattr(e, "is_junction") and e.is_junction()):
                            continue
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            total += e.stat(follow_symlinks=False).st_size
                            cnt += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return total, cnt


def scan_app_slimmer_targets(
    progress_cb: Optional[Callable[[dict], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> dict:
    """Scan old installers, safe chat/editor pure temp caches, and Windows space insights."""
    user = os.environ.get("USERPROFILE", "")
    local = os.environ.get("LOCALAPPDATA", "")
    roaming = os.environ.get("APPDATA", "")
    sys_drive = os.environ.get("SystemDrive", "C:")

    installers: list[dict] = []
    if user:
        for folder_name in ("Downloads", "Desktop"):
            folder = os.path.join(user, folder_name)
            if not os.path.isdir(folder):
                continue
            try:
                with os.scandir(folder) as it:
                    for e in it:
                        if stop_event and stop_event.is_set():
                            break
                        if e.is_file(follow_symlinks=False):
                            _, ext = os.path.splitext(e.name.lower())
                            if ext in (".exe", ".msi", ".msix", ".appx"):
                                st = e.stat(follow_symlinks=False)
                                if st.st_size >= 5 * 1024 * 1024:
                                    installers.append({
                                        "name": e.name,
                                        "path": e.path,
                                        "size": int(st.st_size),
                                        "annotation": f"位于 {folder_name} 的软件安装包（{ext}），若已安装完成可清理",
                                    })
            except OSError:
                continue
    installers.sort(key=lambda x: x["size"], reverse=True)

    if progress_cb:
        progress_cb({"message": "正在检查常用软件纯临时缓存目录..."})

    pure_caches: list[dict] = []
    cache_candidates = [
        ("剪映专业版工程代理与临时缓存", os.path.join(local, "JianyingPro", "User Data", "Cache")),
        ("飞书客户端纯缓存", os.path.join(roaming, "Feishu", "Cache")),
        ("钉钉客户端纯缓存", os.path.join(roaming, "DingTalk", "Cache")),
        ("网易云音乐网页与界面缓存", os.path.join(local, "NetEase", "CloudMusic", "Cache")),
        ("Bilibili 客户端缓存", os.path.join(roaming, "bilibili", "Cache")),
        ("微信 PC 版纯网页缓存", os.path.join(roaming, "Tencent", "WeChat", "XPlugin")),
    ]
    for label, cpath in cache_candidates:
        if cpath and os.path.isdir(cpath):
            sz, cnt = _dir_size_fast(cpath)
            if sz > 0:
                pure_caches.append({
                    "name": label,
                    "path": cpath,
                    "size": sz,
                    "file_count": cnt,
                    "annotation": "纯临时界面缓存，清理不影响聊天记录与个人文件",
                })

    # Read-only Windows core space insights (NEVER deleted directly by app)
    insights: list[dict] = []
    for label, p, tip in [
        ("休眠文件 (hiberfil.sys)", f"{sys_drive}\\hiberfil.sys", "Windows 快速启动与休眠镜像；如不需要休眠可在管理员终端运行 powercfg /h off 释放"),
        ("虚拟内存分页文件 (pagefile.sys)", f"{sys_drive}\\pagefile.sys", "系统虚拟内存交换文件，不建议关闭，仅供空间占比参考"),
        ("旧版系统备份 (Windows.old)", f"{sys_drive}\\Windows.old", "Windows 升级保留的旧系统备份，建议通过下方「打开系统磁盘清理」安全清除"),
    ]:
        if os.path.isfile(p):
            try:
                sz = os.path.getsize(p)
                insights.append({"name": label, "path": p, "size": sz, "tip": tip})
            except OSError:
                pass
        elif os.path.isdir(p):
            sz, _ = _dir_size_fast(p)
            if sz > 0:
                insights.append({"name": label, "path": p, "size": sz, "tip": tip})

    return {
        "installers": installers,
        "pure_caches": pure_caches,
        "insights": insights,
    }
