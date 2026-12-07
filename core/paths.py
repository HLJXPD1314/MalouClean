"""Zero-registry portable data directory resolver and migration helper."""

from __future__ import annotations

import configparser
import os
import shutil
import sys

_FALLBACK_DIR_NAME = "MalouClean"


def get_app_base_dir() -> str:
    """Return directory containing the running executable or project root."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def _local_pointer_path() -> str:
    return os.path.join(get_app_base_dir(), "data_path.ini")


def _fallback_pointer_path() -> str:
    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    d = os.path.join(base, _FALLBACK_DIR_NAME)
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, "data_path.ini")


def _is_dir_writable(path: str) -> bool:
    try:
        os.makedirs(path, exist_ok=True)
        probe = os.path.join(path, ".write_test.tmp")
        with open(probe, "w", encoding="utf-8") as f:
            f.write("ok")
        os.remove(probe)
        return True
    except OSError:
        return False


def _read_ini_data_dir(ini_path: str) -> str:
    if not os.path.isfile(ini_path):
        return ""
    cp = configparser.ConfigParser()
    try:
        cp.read(ini_path, encoding="utf-8")
        val = cp.get("storage", "data_dir", fallback="").strip()
        return os.path.abspath(val) if val else ""
    except Exception:
        return ""


def _write_ini_data_dir(ini_path: str, data_dir: str) -> bool:
    cp = configparser.ConfigParser()
    cp["storage"] = {"data_dir": os.path.abspath(data_dir)}
    try:
        os.makedirs(os.path.dirname(ini_path), exist_ok=True)
        with open(ini_path, "w", encoding="utf-8") as f:
            cp.write(f)
        return True
    except OSError:
        return False


def get_data_dir() -> str:
    """Resolve user data directory without touching the Windows Registry."""
    for ini in (_local_pointer_path(), _fallback_pointer_path()):
        configured = _read_ini_data_dir(ini)
        if configured:
            try:
                os.makedirs(configured, exist_ok=True)
                return configured
            except OSError:
                continue

    # Default: <app_dir>\Data if writable (portable), else %LOCALAPPDATA%\MalouClean
    app_data = os.path.join(get_app_base_dir(), "Data")
    if _is_dir_writable(app_data):
        return app_data

    base = os.environ.get("LOCALAPPDATA") or os.path.expanduser("~")
    fallback = os.path.join(base, _FALLBACK_DIR_NAME)
    os.makedirs(fallback, exist_ok=True)
    return fallback


def set_data_dir(new_dir: str, migrate_existing: bool = False) -> tuple[bool, str]:
    """Update data_path.ini (zero registry) and optionally migrate existing files."""
    target = os.path.abspath(new_dir.strip())
    if not target:
        return False, "数据目录不能为空"
    if not _is_dir_writable(target):
        return False, f"目标目录不可写或无权限：{target}"

    old_dir = get_data_dir()
    if migrate_existing and os.path.normpath(old_dir).lower() != os.path.normpath(target).lower():
        for name in ("settings.json", "web_cache.json"):
            src = os.path.join(old_dir, name)
            dst = os.path.join(target, name)
            if os.path.isfile(src) and not os.path.exists(dst):
                try:
                    shutil.copy2(src, dst)
                except OSError:
                    pass
        for folder in ("logs", "snapshots"):
            src_d = os.path.join(old_dir, folder)
            dst_d = os.path.join(target, folder)
            if os.path.isdir(src_d):
                try:
                    shutil.copytree(src_d, dst_d, dirs_exist_ok=True)
                except OSError:
                    pass

    wrote_local = _write_ini_data_dir(_local_pointer_path(), target)
    if not wrote_local:
        wrote_fb = _write_ini_data_dir(_fallback_pointer_path(), target)
        if not wrote_fb:
            return False, "无法保存数据目录配置（data_path.ini 写入失败）"
    else:
        # Also remove stale fallback pointer if present so local pointer stays authoritative
        fb = _fallback_pointer_path()
        if os.path.isfile(fb):
            try:
                os.remove(fb)
            except OSError:
                pass
    return True, f"数据存储目录已切换为：{target}"
