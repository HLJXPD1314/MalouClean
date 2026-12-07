"""Hard-coded system safety guardrails and running-process protection."""

from __future__ import annotations

import os
from functools import lru_cache

import psutil


def normalize_path(path: str) -> str:
    """Normalize a Windows path to lowercase without trailing slash (except drive root)."""
    p = os.path.normpath(os.path.abspath(path)).lower()
    if len(p) == 2 and p[1] == ":":
        p += "\\"
    return p


@lru_cache(maxsize=1)
def _protected_roots_and_prefixes() -> dict[str, set[str]]:
    sys_drive = os.environ.get("SystemDrive", "C:").lower()
    win_dir = normalize_path(os.environ.get("SystemRoot", f"{sys_drive}\\Windows"))
    pf = normalize_path(os.environ.get("ProgramFiles", f"{sys_drive}\\Program Files"))
    pf86 = normalize_path(os.environ.get("ProgramFiles(x86)", f"{sys_drive}\\Program Files (x86)"))
    progdata = normalize_path(os.environ.get("ProgramData", f"{sys_drive}\\ProgramData"))
    users_dir = normalize_path(f"{sys_drive}\\Users")
    user_profile = normalize_path(os.environ.get("USERPROFILE", ""))

    exact_protected = {
        f"{sys_drive}\\",
        win_dir,
        pf,
        pf86,
        progdata,
        users_dir,
        normalize_path(f"{sys_drive}\\Recovery"),
        normalize_path(f"{sys_drive}\\System Volume Information"),
        normalize_path(f"{sys_drive}\\$Recycle.Bin"),
        normalize_path(f"{sys_drive}\\Boot"),
        normalize_path(f"{sys_drive}\\EFI"),
    }
    if user_profile:
        exact_protected.add(user_profile)
        for folder in (
            "Desktop",
            "Documents",
            "Pictures",
            "Videos",
            "Music",
            "Favorites",
            "Saved Games",
            "Contacts",
            "Links",
            "Searches",
            "OneDrive",
            ".ssh",
            ".gnupg",
            "AppData",
            "AppData\\Local",
            "AppData\\Roaming",
            "AppData\\LocalLow",
        ):
            exact_protected.add(normalize_path(os.path.join(user_profile, folder)))

    # Directories inside C:\Windows that are strictly protected as prefixes
    windows_core_prefixes = {
        normalize_path(os.path.join(win_dir, sub))
        for sub in (
            "System32",
            "SysWOW64",
            "WinSxS",
            "Boot",
            "EFI",
            "Fonts",
            "Inf",
            "SystemApps",
            "servicing",
            "Registration",
            "Assembly",
            "Microsoft.NET",
            "SystemResources",
            "PolicyDefinitions",
            "Globalization",
            "Security",
            "System",
            "SysArm32",
            "bcastdvr",
            "diagnostics",
            "ImmersiveControlPanel",
            "L2Schemas",
            "Provisioning",
            "ShellExperiences",
            "Speech",
            "SystemTemp",
            "Tasks",
            "tracing",
        )
    }

    # Whitelisted safe subtrees inside C:\Windows
    windows_safe_subtrees = {
        normalize_path(os.path.join(win_dir, "Temp")),
        normalize_path(os.path.join(win_dir, "SoftwareDistribution", "Download")),
        normalize_path(os.path.join(win_dir, "SoftwareDistribution", "DeliveryOptimization")),
        normalize_path(os.path.join(win_dir, "Minidump")),
        normalize_path(os.path.join(win_dir, "LiveKernelReports")),
    }

    # Strictly protected user-data prefixes (personal & security folders)
    personal_prefixes: set[str] = set()
    if user_profile:
        for folder in (
            "Desktop",
            "Documents",
            "Pictures",
            "Videos",
            "Music",
            "Favorites",
            "Saved Games",
            ".ssh",
            ".gnupg",
            "OneDrive",
        ):
            personal_prefixes.add(normalize_path(os.path.join(user_profile, folder)))

    # Critical root / system files
    critical_filenames = {
        "pagefile.sys",
        "hiberfil.sys",
        "swapfile.sys",
        "bootmgr",
        "bootnxt",
        "bootstat.dat",
        "ntuser.dat",
        "ntuser.dat.log1",
        "ntuser.dat.log2",
        "usrclass.dat",
        "usrclass.dat.log1",
        "usrclass.dat.log2",
        "desktop.ini",
    }

    return {
        "win_dir": {win_dir},
        "exact": exact_protected,
        "win_prefixes": windows_core_prefixes,
        "win_safe": windows_safe_subtrees,
        "personal_prefixes": personal_prefixes,
        "critical_names": critical_filenames,
    }


def is_under_prefix(norm_path: str, prefix: str) -> bool:
    """Return True if norm_path equals prefix or is inside it."""
    if norm_path == prefix:
        return True
    p = prefix if prefix.endswith("\\") else prefix + "\\"
    return norm_path.startswith(p)


def is_hard_protected(path: str) -> tuple[bool, str]:
    """Check whether a path is protected by non-bypassable system/personal guardrails."""
    if not path:
        return True, "空路径受保护"

    norm = normalize_path(path)

    # Any drive root (C:\, D:\, ...)
    if len(norm) == 3 and norm[1:] == ":\\":
        return True, "磁盘根目录不可删除"

    # Special NTFS system directories on any drive
    base = os.path.basename(norm)
    parts_lower = norm.split("\\")
    if any(p in ("system volume information", "$recycle.bin", "$winreagent", "recovery") for p in parts_lower[1:2]):
        return True, "系统卷保护目录不可清理"

    cfg = _protected_roots_and_prefixes()
    win_dir = next(iter(cfg["win_dir"]))

    # Critical filenames anywhere or system-root level
    if base in cfg["critical_names"]:
        if base in ("pagefile.sys", "hiberfil.sys", "swapfile.sys", "bootmgr", "bootnxt"):
            return True, "Windows 核心引导或虚拟内存文件"
        if base.startswith(("ntuser.dat", "usrclass.dat")):
            return True, "用户注册表配置单元文件"

    # Check exact protected paths
    if norm in cfg["exact"]:
        return True, "系统或用户关键根目录不可清理"

    # Check personal prefixes (Desktop, Documents, .ssh, etc.)
    for pref in cfg["personal_prefixes"]:
        if is_under_prefix(norm, pref):
            return True, "个人数据/密钥目录默认受保护，防止误删重要个人文件"

    # Check C:\Windows protection while allowing explicitly whitelisted safe cache subtrees
    if is_under_prefix(norm, win_dir):
        for safe_sub in cfg["win_safe"]:
            if is_under_prefix(norm, safe_sub):
                return False, ""
        for core_pref in cfg["win_prefixes"]:
            if is_under_prefix(norm, core_pref):
                return True, "Windows 系统核心组件目录，严禁清理"
        if base.endswith((".sys", ".dll", ".exe", ".mui", ".cat")):
            return True, "Windows 目录下的系统可执行/驱动文件"
        # Direct children of C:\Windows not in safe whitelist
        if os.path.dirname(norm) == win_dir:
            return True, "Windows 系统根目录受保护"

    # Protect direct Program Files / ProgramData roots and Microsoft core folders inside them
    pf = normalize_path(os.environ.get("ProgramFiles", "C:\\Program Files"))
    pf86 = normalize_path(os.environ.get("ProgramFiles(x86)", "C:\\Program Files (x86)"))
    for pf_root in (pf, pf86):
        if is_under_prefix(norm, pf_root):
            for sys_vendor in ("windows defender", "windows nt", "windowsapps", "common files", "internet explorer", "windows mail", "windows media player"):
                if is_under_prefix(norm, os.path.join(pf_root, sys_vendor)):
                    return True, "系统自带核心组件目录"

    return False, ""


_GENERIC_SHARED_DIRS = {
    "temp",
    "tmp",
    "downloads",
    "desktop",
    "local",
    "roaming",
    "locallow",
    "appdata",
    "program files",
    "program files (x86)",
    "programdata",
    "system32",
    "syswow64",
    "windows",
}


def is_generic_shared_dir(norm_dir: str) -> bool:
    """Return True if norm_dir is a shared container (e.g. Temp/Downloads) rather than an app's own dir."""
    if len(norm_dir) <= 3:
        return True
    base = os.path.basename(norm_dir.rstrip("\\"))
    return base in _GENERIC_SHARED_DIRS


def get_running_process_dirs() -> set[str]:
    """Collect normalized directories containing currently running executables."""
    dirs: set[str] = set()
    for proc in psutil.process_iter(["exe"]):
        try:
            exe = proc.info.get("exe")
            if exe:
                d = normalize_path(os.path.dirname(exe))
                if len(d) > 3 and not is_generic_shared_dir(d):
                    dirs.add(d)
        except (psutil.NoSuchProcess, psutil.AccessDenied, OSError):
            continue
    return dirs


def build_running_process_index(running_dirs: set[str]) -> tuple[set[str], set[str]]:
    """Precompute exact and ancestor lookup sets for O(depth) process-in-use checks."""
    exact: set[str] = set()
    ancestors: set[str] = set()
    for rdir in running_dirs:
        if len(rdir.split("\\")) >= 4 and not is_generic_shared_dir(rdir):
            exact.add(rdir)
            cur = rdir
            while cur and len(cur) > 3:
                if not is_generic_shared_dir(cur):
                    ancestors.add(cur)
                p = os.path.dirname(cur)
                if p == cur:
                    break
                cur = p
    return exact, ancestors


def is_path_in_use_by_process(
    path: str,
    running_dirs: set[str],
    precomputed: tuple[set[str], set[str]] | None = None,
) -> bool:
    """Return True if path contains or is inside an active running process directory."""
    norm = normalize_path(path)
    if precomputed is not None:
        exact, ancestors = precomputed
        if norm in ancestors:
            return True
        cur = norm
        while cur and len(cur) > 3:
            if cur in exact:
                return True
            p = os.path.dirname(cur)
            if p == cur:
                break
            cur = p
        return False

    for rdir in running_dirs:
        if is_under_prefix(rdir, norm) or is_under_prefix(norm, rdir):
            # Ignore generic roots like System32 or Windows or Users\...\AppData\Local
            if len(rdir.split("\\")) >= 4:
                return True
    return False
