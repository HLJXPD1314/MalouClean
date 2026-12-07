"""Read-only Windows installed software, services, and process inventory (O(depth) lookups)."""

from __future__ import annotations

import os
import re
import winreg
from dataclasses import dataclass
from typing import Optional

import psutil

from core.safety import is_generic_shared_dir, normalize_path


@dataclass
class InstalledApp:
    """Represents an active software installation registered on Windows."""

    name: str
    publisher: str
    install_location: str
    uninstall_string: str
    source: str


_GENERIC_FOLDER_NAMES = {
    "bin",
    "lib",
    "app",
    "apps",
    "data",
    "cache",
    "temp",
    "tmp",
    "logs",
    "log",
    "config",
    "common",
    "shared",
    "program files",
    "program files (x86)",
    "programdata",
    "software",
    "games",
    "tools",
    "users",
    "local",
    "roaming",
    "locallow",
    "microsoft",
    "windows",
    "default",
    "public",
    "desktop",
    "documents",
    "downloads",
}


def _extract_dir_from_command(cmd: str) -> str:
    """Extract executable directory from an uninstall or service command string."""
    if not cmd:
        return ""
    s = cmd.strip()
    if s.startswith('"'):
        end = s.find('"', 1)
        if end > 1:
            exe = s[1:end]
            if os.path.splitext(exe)[1].lower() in (".exe", ".msi", ".bat", ".cmd"):
                return normalize_path(os.path.dirname(exe))
    m = re.search(r'([a-zA-Z]:\\[^"\r\n]+?\.(?:exe|msi|sys))', s, re.IGNORECASE)
    if m:
        return normalize_path(os.path.dirname(m.group(1)))
    return ""


def _tokenize_name(text: str) -> str:
    return re.sub(r"[^a-z0-9\u4e00-\u9fff]+", "", text.lower())


def _iter_ancestors(norm_path: str):
    """Yield norm_path and each parent directory above drive root."""
    cur = norm_path
    while cur and len(cur) > 3:
        yield cur
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent


class InstalledAppInventory:
    """Builds and queries a read-only inventory of installed Windows software in O(depth)."""

    def __init__(self) -> None:
        self.apps: list[InstalledApp] = []
        self.install_dirs: dict[str, InstalledApp] = {}
        self.ancestor_to_app: dict[str, InstalledApp] = {}
        self.token_to_app: dict[str, InstalledApp] = {}
        self.service_dirs: set[str] = set()
        self.running_dirs: set[str] = set()
        self.active_exact: set[str] = set()
        self.active_ancestors: set[str] = set()
        self._load()

    def _register_dir(self, path: str, app: InstalledApp) -> None:
        if not path:
            return
        norm = normalize_path(path)
        if len(norm) <= 3:
            return
        parts = norm.split("\\")
        if len(parts) <= 2 and parts[-1] in _GENERIC_FOLDER_NAMES:
            return
        if parts[-1] in ("system32", "syswow64", "windows"):
            return
        if norm not in self.install_dirs:
            self.install_dirs[norm] = app
            # Populate strict proper ancestors for O(1) contains_installed_app()
            parent = os.path.dirname(norm)
            while parent and len(parent) > 3:
                self.ancestor_to_app.setdefault(parent, app)
                nxt = os.path.dirname(parent)
                if nxt == parent:
                    break
                parent = nxt

    def _register_active_dir(self, d: str, target_set: set[str]) -> None:
        if is_generic_shared_dir(d):
            return
        target_set.add(d)
        if len(d.split("\\")) >= 4 or (len(d.split("\\")) >= 3 and "windows" not in d):
            self.active_exact.add(d)
            for anc in _iter_ancestors(d):
                if not is_generic_shared_dir(anc):
                    self.active_ancestors.add(anc)

    def _load(self) -> None:
        reg_paths = [
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
            (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ]
        for hive, subkey in reg_paths:
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    count = winreg.QueryInfoKey(key)[0]
                    for i in range(count):
                        try:
                            name = winreg.EnumKey(key, i)
                            with winreg.OpenKey(key, name) as app_key:
                                display_name = self._read_reg_str(app_key, "DisplayName")
                                if not display_name:
                                    continue
                                publisher = self._read_reg_str(app_key, "Publisher")
                                install_loc = self._read_reg_str(app_key, "InstallLocation")
                                uninstall_str = self._read_reg_str(app_key, "UninstallString")
                                display_icon = self._read_reg_str(app_key, "DisplayIcon")

                                app = InstalledApp(
                                    name=display_name.strip(),
                                    publisher=publisher.strip(),
                                    install_location=normalize_path(install_loc) if install_loc else "",
                                    uninstall_string=uninstall_str.strip(),
                                    source="registry_uninstall",
                                )
                                self.apps.append(app)
                                tok = _tokenize_name(app.name)
                                if len(tok) >= 3:
                                    self.token_to_app.setdefault(tok, app)

                                if app.install_location:
                                    self._register_dir(app.install_location, app)
                                cmd_dir = _extract_dir_from_command(uninstall_str)
                                if cmd_dir:
                                    self._register_dir(cmd_dir, app)
                                icon_dir = _extract_dir_from_command(display_icon)
                                if icon_dir:
                                    self._register_dir(icon_dir, app)
                        except OSError:
                            continue
            except OSError:
                continue

        # Scan Windows Services ImagePath
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Services") as svc_root:
                count = winreg.QueryInfoKey(svc_root)[0]
                for i in range(count):
                    try:
                        svc_name = winreg.EnumKey(svc_root, i)
                        with winreg.OpenKey(svc_root, svc_name) as svc_key:
                            img = self._read_reg_str(svc_key, "ImagePath")
                            d = _extract_dir_from_command(img)
                            if d and "system32" not in d and "syswow64" not in d:
                                self._register_active_dir(d, self.service_dirs)
                    except OSError:
                        continue
        except OSError:
            pass

        # Running processes
        for proc in psutil.process_iter(["exe"]):
            try:
                exe = proc.info.get("exe")
                if exe:
                    d = normalize_path(os.path.dirname(exe))
                    if len(d) > 3:
                        self._register_active_dir(d, self.running_dirs)
            except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
                continue

    @staticmethod
    def _read_reg_str(key: winreg.HKEYType, value_name: str) -> str:
        try:
            val, _ = winreg.QueryValueEx(key, value_name)
            return str(val) if val else ""
        except OSError:
            return ""

    def match_path(self, path: str) -> Optional[InstalledApp]:
        """O(depth) check if path equals or is inside a registered install directory."""
        norm = normalize_path(path)
        for anc in _iter_ancestors(norm):
            app = self.install_dirs.get(anc)
            if app is not None:
                return app
        return None

    def contains_installed_app(self, path: str) -> Optional[InstalledApp]:
        """O(1) check if a registered install dir is nested under path."""
        norm = normalize_path(path)
        return self.ancestor_to_app.get(norm)

    def match_name(self, folder_name: str) -> Optional[InstalledApp]:
        """Fuzzy-match a folder name against registered installed software names."""
        low = folder_name.strip().lower()
        if not low or low in _GENERIC_FOLDER_NAMES:
            return None
        tok = _tokenize_name(folder_name)
        if len(tok) < 3:
            return None
        if tok in self.token_to_app:
            return self.token_to_app[tok]
        for app_tok, app in self.token_to_app.items():
            if len(tok) >= 4 and (tok in app_tok or app_tok in tok):
                return app
        return None

    def is_running_or_service(self, path: str) -> bool:
        """O(depth) check if path hosts or sits inside an active running process or service."""
        norm = normalize_path(path)
        if norm in self.active_ancestors:
            return True
        for anc in _iter_ancestors(norm):
            if anc in self.active_exact:
                return True
        return False
