"""Safe file/directory cleaner with mandatory guardrail re-validation and JSONL audit log."""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import threading
from datetime import datetime
from typing import Callable, Optional

from send2trash import send2trash

from core.models import CleanRecord, CleanResult
from core.safety import get_running_process_dirs, is_hard_protected, is_path_in_use_by_process
from core.web_lookup import get_app_data_dir


def get_history_log_path() -> str:
    logs_dir = os.path.join(get_app_data_dir(), "logs")
    os.makedirs(logs_dir, exist_ok=True)
    return os.path.join(logs_dir, "clean_history.jsonl")


def _append_audit_records(records: list[CleanRecord]) -> None:
    if not records:
        return
    fp = get_history_log_path()
    try:
        with open(fp, "a", encoding="utf-8") as f:
            for r in records:
                f.write(
                    json.dumps(
                        {
                            "timestamp": r.timestamp,
                            "path": r.path,
                            "freed_bytes": r.freed_bytes,
                            "mode": r.mode,
                            "status": r.status,
                            "note": r.note,
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
    except OSError:
        pass


def load_clean_history(limit: int = 300) -> list[dict]:
    """Read recent cleanup audit records (newest first)."""
    fp = get_history_log_path()
    if not os.path.isfile(fp):
        return []
    rows: list[dict] = []
    try:
        with open(fp, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                try:
                    rows.append(json.loads(line))
                except json.JSONDecodeError:
                    continue
    except OSError:
        return []
    rows.reverse()
    return rows[:limit]


def _measure_existing_size(path: str) -> int:
    if os.path.isfile(path) or os.path.islink(path):
        try:
            return os.path.getsize(path)
        except OSError:
            return 0
    total = 0
    stack = [path]
    while stack:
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
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def _empty_recycle_bin(drive_root: str = "C:\\") -> bool:
    """Empty the Windows Recycle Bin silently for the specified drive."""
    SHERB_NOCONFIRMATION = 0x00000001
    SHERB_NOPROGRESSUI = 0x00000002
    SHERB_NOSOUND = 0x00000004
    try:
        hr = ctypes.windll.shell32.SHEmptyRecycleBinW(
            None,
            drive_root,
            SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
        )
        return hr == 0
    except Exception:
        return False


def _permanent_delete(path: str, skipped_in_use: list[str]) -> tuple[int, int]:
    """Delete path permanently without following symlinks; return (deleted_files, freed_bytes_est)."""
    if os.path.islink(path):
        return 0, 0
    if os.path.isfile(path):
        sz = 0
        try:
            sz = os.path.getsize(path)
            os.unlink(path)
            return 1, sz
        except PermissionError:
            skipped_in_use.append(path)
            return 0, 0
        except OSError:
            skipped_in_use.append(path)
            return 0, 0

    freed = 0
    deleted = 0
    # Walk bottom-up manually avoiding symlinks/junctions
    dirs_to_remove: list[str] = []
    stack: list[str] = [path]
    while stack:
        cur = stack.pop()
        dirs_to_remove.append(cur)
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        if entry.is_symlink() or (hasattr(entry, "is_junction") and entry.is_junction()):
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(entry.path)
                        elif entry.is_file(follow_symlinks=False):
                            sz = entry.stat(follow_symlinks=False).st_size
                            try:
                                os.unlink(entry.path)
                                deleted += 1
                                freed += sz
                            except OSError:
                                skipped_in_use.append(entry.path)
                    except OSError:
                        continue
        except OSError:
            continue

    for d in reversed(dirs_to_remove):
        try:
            os.rmdir(d)
        except OSError:
            # Directory still has in-use file(s); intentionally keep it
            pass
    return deleted, freed


def clean_items(
    items: list[dict],
    use_recycle_bin: bool = True,
    progress_cb: Optional[Callable[[dict], None]] = None,
    stop_event: Optional[threading.Event] = None,
) -> CleanResult:
    """Safely clean selected items after re-verifying all hard safety guardrails.

    Each item dict expects: {"path": str, "size": int (optional), "is_recycle_bin": bool (optional)}.
    """
    result = CleanResult()
    running_dirs = get_running_process_dirs()
    total = max(1, len(items))
    mode_label = "recycle_bin" if use_recycle_bin else "permanent"

    for idx, item in enumerate(items, start=1):
        if stop_event and stop_event.is_set():
            break

        path = item.get("path", "")
        is_rb = bool(item.get("is_recycle_bin", False))
        expected_size = int(item.get("size", 0))
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        if progress_cb:
            progress_cb({
                "current": idx,
                "total": total,
                "percent": int(idx * 100 / total),
                "path": path,
            })

        if is_rb:
            drive_root = os.path.splitdrive(path)[0] + "\\" if path else "C:\\"
            if _empty_recycle_bin(drive_root):
                result.freed_bytes += expected_size
                result.deleted_count += 1
                result.records.append(CleanRecord(ts, path, expected_size, "empty_recycle_bin", "success", "清空回收站"))
            else:
                result.errors.append(f"无法清空回收站: {drive_root}")
                result.records.append(CleanRecord(ts, path, 0, "empty_recycle_bin", "error", "清空失败"))
            continue

        if not path or not os.path.exists(path):
            continue

        # 1. Non-bypassable system/personal guardrail check
        protected, reason = is_hard_protected(path)
        if protected:
            result.skipped_protected.append(f"{path} ({reason})")
            result.records.append(CleanRecord(ts, path, 0, mode_label, "skipped_protected", reason))
            continue

        # 2. Running executable directory protection
        if is_path_in_use_by_process(path, running_dirs):
            result.skipped_in_use.append(f"{path} (运行中程序)")
            result.records.append(CleanRecord(ts, path, 0, mode_label, "skipped_in_use", "进程占用中"))
            continue

        actual_size = expected_size if expected_size > 0 else _measure_existing_size(path)

        if use_recycle_bin:
            try:
                send2trash(os.path.normpath(path))
                result.freed_bytes += actual_size
                result.deleted_count += 1
                result.records.append(CleanRecord(ts, path, actual_size, mode_label, "success", "已移入回收站"))
            except Exception as exc:
                msg = str(exc)
                result.skipped_in_use.append(f"{path} ({msg})")
                result.records.append(CleanRecord(ts, path, 0, mode_label, "skipped_in_use", msg))
        else:
            in_use_files: list[str] = []
            deleted_files, freed_bytes = _permanent_delete(path, in_use_files)
            if deleted_files > 0 or not os.path.exists(path):
                result.freed_bytes += freed_bytes
                result.deleted_count += max(1, deleted_files)
                result.records.append(CleanRecord(ts, path, freed_bytes, mode_label, "success", "已彻底删除"))
            if in_use_files:
                result.skipped_in_use.extend(in_use_files[:10])
                if deleted_files == 0:
                    result.records.append(CleanRecord(ts, path, 0, mode_label, "skipped_in_use", "文件正在被系统或软件占用"))

    _append_audit_records(result.records)
    return result
