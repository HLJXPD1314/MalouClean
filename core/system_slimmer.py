"""Windows system version inspector, junk scanner, UWP app & optional-feature slimmer."""

from __future__ import annotations

import json
import os
import platform
import subprocess
import winreg
from typing import Optional

import psutil

from core.privileges import is_admin

_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)

# Curated Chinese metadata for common UWP preinstalled apps
_UWP_CATALOG: dict[str, tuple[str, str, bool]] = {
    "Microsoft.BingNews": ("微软资讯", "可手动精简", False),
    "Microsoft.BingWeather": ("微软天气", "可手动精简", False),
    "Microsoft.GetHelp": ("获取帮助", "可手动精简", False),
    "Microsoft.Getstarted": ("入门提示", "可手动精简", False),
    "Microsoft.Microsoft3DViewer": ("3D 查看器", "可手动精简", False),
    "Microsoft.MicrosoftOfficeHub": ("Office 中心引导", "可手动精简", False),
    "Microsoft.MicrosoftSolitaireCollection": ("微软纸牌合集", "可手动精简", False),
    "Microsoft.MixedReality.Portal": ("混合现实门户", "可手动精简", False),
    "Microsoft.People": ("人脉", "可手动精简", False),
    "Microsoft.SkypeApp": ("Skype", "可手动精简", False),
    "Microsoft.WindowsFeedbackHub": ("反馈中心", "可手动精简", False),
    "Microsoft.WindowsMaps": ("Windows 地图", "可手动精简", False),
    "Microsoft.YourPhone": ("手机连接", "可手动精简", False),
    "Microsoft.ZuneMusic": ("媒体播放器 / Groove", "可手动精简", False),
    "Microsoft.ZuneVideo": ("电影和电视", "可手动精简", False),
    "MicrosoftCorporationII.QuickAssist": ("快速助手", "可手动精简", False),
    "Clipchamp.Clipchamp": ("Clipchamp 视频剪辑", "可手动精简", False),
    "Microsoft.Copilot": ("Copilot 助手", "可手动精简", False),
    "Microsoft.Todos": ("Microsoft To Do", "可手动精简", False),
    "Microsoft.XboxApp": ("Xbox 控制台", "可手动精简", False),
    "Microsoft.GamingApp": ("Xbox 游戏中心", "可手动精简", False),
    "Microsoft.XboxGamingOverlay": ("Xbox Game Bar 录屏覆盖", "可手动精简", False),
    "Microsoft.WindowsStore": ("Microsoft 应用商店", "建议保留", False),
    "Microsoft.WindowsCalculator": ("计算器", "建议保留", False),
    "Microsoft.Windows.Photos": ("系统照片查看器", "建议保留", False),
    "Microsoft.ScreenSketch": ("截图工具", "建议保留", False),
    "Microsoft.WindowsTerminal": ("Windows 终端", "建议保留", False),
    "Microsoft.WindowsNotepad": ("记事本", "建议保留", False),
    "Microsoft.Paint": ("画图", "建议保留", False),
    "Microsoft.DesktopAppInstaller": ("应用安装程序 (winget)", "建议保留", False),
}

_CORE_UWP_KEYWORDS = (
    "vclibs",
    "net.native",
    "ui.xaml",
    "windows.shell",
    "shellexperience",
    "startmenuexperience",
    "immersivecontrolpanel",
    "sec-health",
    "sechealthui",
    "lockapp",
    "aad.brokerplugin",
    "cloudexperiencehost",
    "assignedaccess",
    "contentdeliverymanager",
    "windowscommunicationsapps",
    "microsoftedge",
    "webview2",
    "heifimageextension",
    "vp9videoextensions",
    "webpimageextension",
)


def _read_reg_str(hive, subkey: str, name: str, default: str = "") -> str:
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, name)
            return str(val) if val is not None else default
    except OSError:
        return default


def _dir_stats_safe(path: str) -> tuple[int, int]:
    total = 0
    files = 0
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
                            files += 1
                    except OSError:
                        continue
        except OSError:
            continue
    return total, files


def get_windows_system_info() -> dict:
    """Inspect current Windows edition, version, build, architecture, and core space files."""
    cv_key = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion"
    product = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, cv_key, "ProductName", "Windows")
    disp_ver = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, cv_key, "DisplayVersion", "")
    build = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, cv_key, "CurrentBuild", "")
    ubr = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, cv_key, "UBR", "")
    edition = _read_reg_str(winreg.HKEY_LOCAL_MACHINE, cv_key, "EditionID", "")

    sys_drive = os.environ.get("SystemDrive", "C:")
    c_root = sys_drive + "\\"
    try:
        usage = psutil.disk_usage(c_root)
        c_total, c_used, c_free, c_pct = usage.total, usage.used, usage.free, usage.percent
    except OSError:
        c_total = c_used = c_free = 0
        c_pct = 0.0

    core_files: list[dict] = []
    for label, p, note in [
        ("休眠镜像 (hiberfil.sys)", os.path.join(c_root, "hiberfil.sys"), "若不用休眠可在管理员命令行执行 powercfg /h off 释放"),
        ("虚拟内存 (pagefile.sys)", os.path.join(c_root, "pagefile.sys"), "系统虚拟内存交换文件，不建议关闭"),
        ("交换文件 (swapfile.sys)", os.path.join(c_root, "swapfile.sys"), "现代应用休眠交换文件"),
        ("旧版系统备份 (Windows.old)", os.path.join(c_root, "Windows.old"), "升级后保留的旧系统备份，可在下方一键扫描后手动清理"),
    ]:
        if os.path.isfile(p):
            try:
                core_files.append({"name": label, "path": p, "size": os.path.getsize(p), "note": note})
            except OSError:
                pass
        elif os.path.isdir(p):
            sz, _ = _dir_stats_safe(p)
            if sz > 0:
                core_files.append({"name": label, "path": p, "size": sz, "note": note})

    return {
        "product_name": product,
        "display_version": disp_ver or platform.release(),
        "build": f"{build}.{ubr}".strip("."),
        "edition": edition,
        "arch": platform.machine(),
        "c_total": c_total,
        "c_used": c_used,
        "c_free": c_free,
        "c_percent": c_pct,
        "core_files": core_files,
        "is_admin": is_admin(),
    }


def scan_windows_junk() -> list[dict]:
    """Scan Windows Update downloads, upgrade leftovers, logs, and driver unpack caches."""
    sys_drive = os.environ.get("SystemDrive", "C:")
    win_dir = os.environ.get("SystemRoot", os.path.join(sys_drive + "\\", "Windows"))
    progdata = os.environ.get("ProgramData", os.path.join(sys_drive + "\\", "ProgramData"))
    local = os.environ.get("LOCALAPPDATA", "")

    targets = [
        ("Windows 更新下载安装包缓存", os.path.join(win_dir, "SoftwareDistribution", "Download"), "已下载的补丁安装包，清理后不影响当前系统运行"),
        ("Windows 更新传递优化缓存", os.path.join(win_dir, "SoftwareDistribution", "DeliveryOptimization"), "P2P 更新分发缓存"),
        ("升级旧系统备份 (Windows.old)", os.path.join(sys_drive + "\\", "Windows.old"), "系统大版本升级留下的旧版本系统备份（无需回退即可清理）"),
        ("系统升级临时安装目录 ($WINDOWS.~BT)", os.path.join(sys_drive + "\\", "$WINDOWS.~BT"), "Windows 升级向导临时文件"),
        ("系统升级临时目录 ($Windows.~WS)", os.path.join(sys_drive + "\\", "$Windows.~WS"), "Windows 安装介质准备缓存"),
        ("Windows 错误报告队列 (WER)", os.path.join(progdata, "Microsoft", "Windows", "WER"), "系统与应用崩溃错误报告缓存"),
        ("系统蓝屏转储 (Minidump)", os.path.join(win_dir, "Minidump"), "历史蓝屏小型转储文件"),
        ("内核实时报告 (LiveKernelReports)", os.path.join(win_dir, "LiveKernelReports"), "内核硬件错误报告"),
        ("Windows 安装与升级日志 (Panther)", os.path.join(win_dir, "Panther"), "系统安装与版本升级过程日志"),
        ("NVIDIA 驱动解压安装包残留", os.path.join(sys_drive + "\\", "NVIDIA"), "显卡驱动安装时解压的临时安装文件（安装完即可删）"),
        ("AMD 驱动解压安装包残留", os.path.join(sys_drive + "\\", "AMD"), "AMD 显卡驱动解压缓存（非安装目录）"),
        ("Intel 驱动解压临时目录", os.path.join(sys_drive + "\\", "Intel"), "Intel 驱动安装过程遗留日志与解压缓存"),
        ("Windows 系统临时目录", os.path.join(win_dir, "Temp"), "系统运行时临时文件"),
    ]
    if local:
        targets.append(("系统升级/应用崩溃转储 (CrashDumps)", os.path.join(local, "CrashDumps"), "本地应用崩溃 .dmp 文件"))

    found: list[dict] = []
    for label, path, note in targets:
        if not path or not os.path.isdir(path):
            continue
        sz, cnt = _dir_stats_safe(path)
        if sz > 0 or cnt > 0:
            found.append({
                "name": label,
                "path": path,
                "size": sz,
                "file_count": cnt,
                "annotation": note,
            })

    found.sort(key=lambda x: x["size"], reverse=True)
    return found


def scan_installed_uwp_apps() -> list[dict]:
    """List installed UWP / Store apps with safe tier annotations (read-only)."""
    ps_cmd = (
        "Get-AppxPackage | Select-Object Name, PackageFullName, Version, NonRemovable, IsFramework "
        "| ConvertTo-Json -Depth 2"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=20,
            creationflags=_NO_WINDOW,
        )
        raw = (proc.stdout or "").strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            parsed = [parsed]
    except Exception:
        return []

    rows: list[dict] = []
    for item in parsed:
        name = str(item.get("Name") or "").strip()
        full = str(item.get("PackageFullName") or "").strip()
        ver = str(item.get("Version") or "").strip()
        non_rem = bool(item.get("NonRemovable", False))
        is_fw = bool(item.get("IsFramework", False))
        if not name or not full or is_fw:
            continue

        low = name.lower()
        is_core = non_rem or any(k in low for k in _CORE_UWP_KEYWORDS)
        if name in _UWP_CATALOG:
            cn_name, tier, cat_core = _UWP_CATALOG[name]
            if cat_core:
                is_core = True
            if is_core:
                tier = "系统核心不可删"
        else:
            cn_name = name
            tier = "系统核心不可删" if is_core else "第三方/可选应用"

        rows.append({
            "name": name,
            "cn_name": cn_name,
            "full_name": full,
            "version": ver,
            "tier": tier,
            "is_core": is_core,
        })

    order = {"可手动精简": 0, "第三方/可选应用": 1, "建议保留": 2, "系统核心不可删": 3}
    rows.sort(key=lambda r: (order.get(r["tier"], 2), r["cn_name"].lower()))
    return rows


def remove_uwp_package(package_full_name: str, is_core: bool = False) -> tuple[bool, str]:
    """Manually remove a single user-selected non-core UWP package."""
    if is_core:
        return False, "系统核心组件受保护，禁止精简移除。"
    if not package_full_name:
        return False, "包名无效"
    safe_name = package_full_name.replace("'", "''")
    ps_cmd = f"Remove-AppxPackage -Package '{safe_name}' -ErrorAction Stop"
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=30,
            creationflags=_NO_WINDOW,
        )
        if proc.returncode == 0:
            return True, f"已移除：{package_full_name}"
        err = (proc.stderr or proc.stdout or "").strip()
        return False, f"移除失败：{err[:200]}"
    except Exception as exc:
        return False, f"执行失败：{exc}"


def scan_optional_features() -> list[dict]:
    """List enabled Windows optional features (requires admin for DISM, fails gracefully otherwise)."""
    if not is_admin():
        return []
    ps_cmd = (
        "Get-WindowsOptionalFeature -Online | Where-Object { $_.State -eq 'Enabled' } "
        "| Select-Object FeatureName | ConvertTo-Json -Depth 2"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=25,
            creationflags=_NO_WINDOW,
        )
        raw = (proc.stdout or "").strip()
        if not raw:
            return []
        parsed = json.loads(raw)
        if isinstance(parsed, dict):
            parsed = [parsed]
    except Exception:
        return []

    cn_hints = {
        "Internet-Explorer-Optional-amd64": ("旧版 IE 浏览器模式", False),
        "Printing-XPSServices-Features": ("Microsoft XPS 文档打印", False),
        "WorkFolders-Client": ("工作文件夹客户端", False),
        "FaxServicesClientPackage": ("Windows 传真和扫描", False),
        "MediaPlayback": ("Windows Media Player 传统播放器", False),
        "Microsoft-Hyper-V-All": ("Hyper-V 虚拟化平台", False),
        "Microsoft-Windows-Subsystem-Linux": ("WSL Linux 子系统", False),
        "NetFx3": (".NET Framework 3.5", True),
        "NetFx4-AdvSrvs": (".NET Framework 4.x 核心服务", True),
    }

    rows: list[dict] = []
    for it in parsed:
        fn = str(it.get("FeatureName") or "").strip()
        if not fn:
            continue
        cn, is_core = cn_hints.get(fn, (fn, "netfx" in fn.lower() or "defender" in fn.lower()))
        rows.append({
            "feature_name": fn,
            "cn_name": cn,
            "is_core": is_core,
            "tier": "建议保留/核心" if is_core else "可按需禁用",
        })
    rows.sort(key=lambda r: (1 if r["is_core"] else 0, r["feature_name"].lower()))
    return rows


def disable_optional_feature(feature_name: str, is_core: bool = False) -> tuple[bool, str]:
    """Manually disable an enabled Windows optional feature."""
    if is_core:
        return False, "该组件为系统基础运行库/核心，禁止禁用。"
    if not is_admin():
        return False, "禁用 Windows 可选功能需要管理员权限，请先点击提权。"
    safe_fn = feature_name.replace("'", "''")
    ps_cmd = f"Disable-WindowsOptionalFeature -Online -FeatureName '{safe_fn}' -NoRestart -ErrorAction Stop"
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=45,
            creationflags=_NO_WINDOW,
        )
        if proc.returncode == 0:
            return True, f"已禁用系统功能：{feature_name}（部分功能需重启生效）"
        err = (proc.stderr or proc.stdout or "").strip()
        return False, f"禁用失败：{err[:200]}"
    except Exception as exc:
        return False, f"执行失败：{exc}"
