"""Transparent Apple-minimalist Install & Uninstall Wizard for 马喽净盘 · MalouClean."""

from __future__ import annotations

import argparse
import configparser
import json
import os
import shutil
import subprocess
import sys
import winreg
import zipfile
from datetime import datetime
from typing import Callable, Optional

from PySide6.QtCore import Qt, QThread, QTimer, Signal
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QStackedWidget,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)

# Make parent project imports work in dev mode & frozen mode
_HERE = os.path.dirname(os.path.abspath(__file__))
_PROJ_ROOT = os.path.abspath(os.path.join(_HERE, ".."))
if _PROJ_ROOT not in sys.path:
    sys.path.insert(0, _PROJ_ROOT)

from ui.animations import animate_widget_fade_in, animate_window_fade_in, animate_window_fade_out
from ui.theme import apply_app_theme

_MANIFEST_NAME = "install_manifest.json"
_DATA_INI_NAME = "data_path.ini"
_APP_EXE_NAME = "马喽净盘.exe"
_UNINSTALL_EXE_NAME = "卸载马喽净盘.exe"
_UNINSTALL_REG_SUBKEY = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\MalouClean"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def get_wizard_base_dir() -> str:
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.join(_HERE, "templates")


def resource_icon_path() -> str:
    if hasattr(sys, "_MEIPASS"):
        p = os.path.join(sys._MEIPASS, "assets", "app_icon.ico")  # type: ignore[attr-defined]
        if os.path.isfile(p):
            return p
    return os.path.join(_PROJ_ROOT, "assets", "app_icon.ico")


def read_external_txt(base_dir: str, folder_name: str, file_name: str, fallback: str = "") -> str:
    """Read an editable TXT notice/agreement file from installer directory (UTF-8 / GBK auto)."""
    target = os.path.join(base_dir, folder_name, file_name)
    if not os.path.isfile(target):
        return fallback or f"未找到文件：{target}"
    for enc in ("utf-8-sig", "utf-8", "gb18030", "gbk"):
        try:
            with open(target, "r", encoding=enc) as f:
                return f.read()
        except UnicodeDecodeError:
            continue
        except OSError as exc:
            return f"读取文件失败：{exc}"
    return fallback


def default_install_dir() -> str:
    if os.path.isdir("D:\\"):
        return r"D:\马喽净盘"
    pf = os.environ.get("ProgramFiles", r"C:\Program Files")
    return os.path.join(pf, "马喽净盘")


def _create_shortcut(lnk_path: str, target_exe: str, work_dir: str, icon_path: str = "") -> tuple[bool, str]:
    """Create a Windows .lnk shortcut via WScript.Shell."""
    try:
        os.makedirs(os.path.dirname(lnk_path), exist_ok=True)
        esc = lambda s: s.replace("'", "''")
        ps = (
            "$ws = New-Object -ComObject WScript.Shell; "
            f"$sc = $ws.CreateShortcut('{esc(lnk_path)}'); "
            f"$sc.TargetPath = '{esc(target_exe)}'; "
            f"$sc.WorkingDirectory = '{esc(work_dir)}'; "
        )
        if icon_path and os.path.isfile(icon_path):
            ps += f"$sc.IconLocation = '{esc(icon_path)},0'; "
        ps += "$sc.Save()"
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps],
            capture_output=True,
            text=True,
            timeout=15,
            creationflags=_NO_WINDOW,
        )
        if proc.returncode == 0 and os.path.isfile(lnk_path):
            return True, ""
        return False, (proc.stderr or proc.stdout or "创建快捷方式失败").strip()
    except Exception as exc:
        return False, str(exc)


def register_windows_uninstall(
    install_dir: str,
    main_exe: str,
    uninstaller_exe: str,
    estimated_kb: int,
) -> tuple[bool, str]:
    """Register standard Windows Installed Apps / Programs & Features uninstall entry (HKCU)."""
    try:
        with winreg.CreateKeyEx(
            winreg.HKEY_CURRENT_USER,
            _UNINSTALL_REG_SUBKEY,
            0,
            winreg.KEY_SET_VALUE,
        ) as key:
            winreg.SetValueEx(key, "DisplayName", 0, winreg.REG_SZ, "马喽净盘 (MalouClean)")
            winreg.SetValueEx(key, "DisplayVersion", 0, winreg.REG_SZ, "3.0.0")
            winreg.SetValueEx(key, "Publisher", 0, winreg.REG_SZ, "MalouClean Studio")
            winreg.SetValueEx(key, "InstallLocation", 0, winreg.REG_SZ, install_dir)
            winreg.SetValueEx(key, "DisplayIcon", 0, winreg.REG_SZ, main_exe)
            winreg.SetValueEx(key, "UninstallString", 0, winreg.REG_SZ, f'"{uninstaller_exe}" --uninstall')
            winreg.SetValueEx(key, "QuietUninstallString", 0, winreg.REG_SZ, f'"{uninstaller_exe}" --uninstall')
            winreg.SetValueEx(key, "NoModify", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "NoRepair", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(key, "EstimatedSize", 0, winreg.REG_DWORD, max(1024, int(estimated_kb)))
        return True, f"HKCU\\{_UNINSTALL_REG_SUBKEY}"
    except OSError as exc:
        return False, str(exc)


def unregister_windows_uninstall() -> tuple[bool, str]:
    """Remove standard Windows Uninstall registry key."""
    try:
        winreg.DeleteKey(winreg.HKEY_CURRENT_USER, _UNINSTALL_REG_SUBKEY)
        return True, f"HKCU\\{_UNINSTALL_REG_SUBKEY}"
    except FileNotFoundError:
        return True, ""
    except OSError as exc:
        return False, str(exc)


def perform_install(
    install_dir: str,
    data_dir: str,
    create_desktop_lnk: bool,
    create_startmenu_lnk: bool,
    package_archive_path: Optional[str] = None,
    source_app_dir: Optional[str] = None,
    uninstaller_src_exe: Optional[str] = None,
    register_system_uninstall: bool = True,
    log_cb: Optional[Callable[[str], None]] = None,
    prog_cb: Optional[Callable[[int], None]] = None,
) -> dict:
    """Extract packaged app bundle into install_dir, write config, shortcuts, and Windows uninstall entry."""
    def log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    install_dir = os.path.abspath(install_dir)
    data_dir = os.path.abspath(data_dir)
    os.makedirs(install_dir, exist_ok=True)
    os.makedirs(data_dir, exist_ok=True)

    log(f"[初始化] 创建安装目录：{install_dir}")
    log(f"[初始化] 创建数据存储目录：{data_dir}")
    log("[安全声明] 绝不安装任何后台驻留服务或开机自启动项")

    extracted_files: list[str] = []
    total_bytes = 0

    if package_archive_path and os.path.isfile(package_archive_path):
        log(f"[读取组件包] 正在解压安装程序包：{package_archive_path}")
        with zipfile.ZipFile(package_archive_path, "r") as zf:
            members = [m for m in zf.infolist() if not m.is_dir()]
            total_m = max(1, len(members))
            for idx, member in enumerate(members, start=1):
                rel = member.filename.replace("/", os.sep).lstrip("\\/")
                # Prevent path traversal
                dst = os.path.abspath(os.path.join(install_dir, rel))
                if not dst.startswith(install_dir + os.sep) and dst != install_dir:
                    continue
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                with zf.open(member, "r") as src_f, open(dst, "wb") as dst_f:
                    shutil.copyfileobj(src_f, dst_f)
                total_bytes += member.file_size
                extracted_files.append(dst)
                # Log important files + periodic progress lines so huge _internal file lists stay readable
                if idx <= 12 or idx == total_m or not rel.startswith("_internal" + os.sep) or idx % 35 == 0:
                    log(f"[解压组件] {rel}  ->  {dst}")
                if prog_cb:
                    prog_cb(int(idx * 78 / total_m))
        log(f"[解压完成] 共解压 {len(extracted_files)} 个程序组件文件")
    elif source_app_dir and os.path.isdir(source_app_dir):
        files_to_copy: list[tuple[str, str]] = []
        for root, _dirs, files in os.walk(source_app_dir):
            for fn in files:
                src = os.path.join(root, fn)
                rel = os.path.relpath(src, source_app_dir)
                dst = os.path.join(install_dir, rel)
                files_to_copy.append((src, dst))
        total_steps = max(1, len(files_to_copy))
        for idx, (src, dst) in enumerate(files_to_copy, start=1):
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            shutil.copy2(src, dst)
            total_bytes += os.path.getsize(dst)
            extracted_files.append(dst)
            log(f"[释放文件] {dst}")
            if prog_cb:
                prog_cb(int(idx * 78 / total_steps))
    else:
        raise FileNotFoundError("未找到程序组件包 (packages\\malou_app.pak)")

    # Copy wizard executable itself as uninstaller into install_dir
    uninstaller_dst = os.path.join(install_dir, _UNINSTALL_EXE_NAME)
    if uninstaller_src_exe and os.path.isfile(uninstaller_src_exe):
        shutil.copy2(uninstaller_src_exe, uninstaller_dst)
        total_bytes += os.path.getsize(uninstaller_dst)
        extracted_files.append(uninstaller_dst)
        log(f"[生成系统卸载程序] {uninstaller_dst}")

    # Write data_path.ini
    ini_path = os.path.join(install_dir, _DATA_INI_NAME)
    cp = configparser.ConfigParser()
    cp["storage"] = {"data_dir": data_dir}
    with open(ini_path, "w", encoding="utf-8") as f:
        cp.write(f)
    extracted_files.append(ini_path)
    log(f"[写入数据配置] {ini_path} (数据目录={data_dir})")
    if prog_cb:
        prog_cb(84)

    # Create Desktop & Start Menu shortcuts
    main_exe = os.path.join(install_dir, _APP_EXE_NAME)
    shortcuts: list[str] = []
    if create_desktop_lnk:
        desktop = os.path.join(os.environ.get("USERPROFILE", os.path.expanduser("~")), "Desktop")
        lnk = os.path.join(desktop, "马喽净盘.lnk")
        ok, err = _create_shortcut(lnk, main_exe, install_dir, main_exe)
        if ok:
            shortcuts.append(lnk)
            log(f"[桌面快捷方式] {lnk}")
        else:
            log(f"[提示] 桌面快捷方式未创建：{err}")

    if create_startmenu_lnk:
        appdata = os.environ.get("APPDATA", "")
        if appdata:
            sm_dir = os.path.join(appdata, "Microsoft", "Windows", "Start Menu", "Programs", "马喽净盘")
            lnk_app = os.path.join(sm_dir, "马喽净盘.lnk")
            ok1, _ = _create_shortcut(lnk_app, main_exe, install_dir, main_exe)
            if ok1:
                shortcuts.append(lnk_app)
                log(f"[开始菜单快捷方式] {lnk_app}")
            if os.path.isfile(uninstaller_dst):
                lnk_un = os.path.join(sm_dir, "卸载马喽净盘.lnk")
                ok2, _ = _create_shortcut(lnk_un, uninstaller_dst, install_dir, uninstaller_dst)
                if ok2:
                    shortcuts.append(lnk_un)
                    log(f"[开始菜单卸载入口] {lnk_un}")

    if prog_cb:
        prog_cb(92)

    uninstall_reg_key = ""
    if register_system_uninstall:
        ok_reg, reg_info = register_windows_uninstall(
            install_dir,
            main_exe,
            uninstaller_dst,
            estimated_kb=max(1024, total_bytes // 1024),
        )
        if ok_reg:
            uninstall_reg_key = reg_info
            log(f"[系统应用注册] 已写入标准系统卸载入口：{reg_info}")
            log("  ↳ 现在可在 Windows「设置 → 应用 → 已安装的应用」及「控制面板 → 程序和功能」中直接卸载本软件")
        else:
            log(f"[系统应用注册提示] 未能写入卸载入口：{reg_info}")

    manifest = {
        "app_name": "马喽净盘 (MalouClean)",
        "version": "3.0.0",
        "installed_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "install_dir": install_dir,
        "data_dir": data_dir,
        "uninstall_reg_key": uninstall_reg_key,
        "files": extracted_files,
        "shortcuts": shortcuts,
        "main_exe": main_exe,
        "uninstaller_exe": uninstaller_dst,
    }
    manifest_path = os.path.join(install_dir, _MANIFEST_NAME)
    with open(manifest_path, "w", encoding="utf-8") as f:
        json.dump(manifest, f, ensure_ascii=False, indent=2)
    log(f"[写入安装清单] {manifest_path}")
    log("[完成] 安装全部完成，无任何后台驻留程序或开机自启。")
    if prog_cb:
        prog_cb(100)
    return manifest


def scan_uninstall_residuals(
    install_dir: str,
    data_dir: str = "",
    exclude_paths: Optional[set[str]] = None,
) -> list[str]:
    """Scan install_dir (and optional data_dir) for any leftover files after uninstall."""
    excluded = {os.path.normpath(p).lower() for p in (exclude_paths or set()) if p}
    leftovers: list[str] = []
    for base in (install_dir, data_dir):
        if not base or not os.path.exists(base):
            continue
        for root, _dirs, files in os.walk(base):
            for fn in files:
                fp = os.path.join(root, fn)
                if os.path.normpath(fp).lower() not in excluded:
                    leftovers.append(fp)
    return leftovers


def perform_uninstall(
    install_dir: str,
    remove_data_dir: bool = False,
    running_self_exe: Optional[str] = None,
    unregister_system_uninstall: bool = True,
    log_cb: Optional[Callable[[str], None]] = None,
    prog_cb: Optional[Callable[[int], None]] = None,
) -> dict:
    """Remove installed files, shortcuts, and Windows uninstall entry, then report any residuals."""
    def log(msg: str) -> None:
        if log_cb:
            log_cb(msg)

    install_dir = os.path.abspath(install_dir)
    manifest_path = os.path.join(install_dir, _MANIFEST_NAME)
    manifest: dict = {}
    if os.path.isfile(manifest_path):
        try:
            with open(manifest_path, "r", encoding="utf-8") as f:
                manifest = json.load(f)
        except Exception:
            manifest = {}

    data_dir = manifest.get("data_dir", "")
    files = list(manifest.get("files", []))
    shortcuts = list(manifest.get("shortcuts", []))
    self_norm = os.path.normpath(running_self_exe).lower() if running_self_exe else ""

    if unregister_system_uninstall:
        ok_un, reg_msg = unregister_windows_uninstall()
        if ok_un and reg_msg:
            log(f"[移除系统卸载入口] 已删除 {reg_msg}")
        elif not ok_un:
            log(f"[移除系统卸载入口失败] {reg_msg}")

    total = max(1, len(files) + len(shortcuts) + 2)
    step = 0

    for sc in shortcuts:
        step += 1
        if os.path.isfile(sc):
            try:
                os.remove(sc)
                log(f"[删除快捷方式] {sc}")
            except OSError as exc:
                log(f"[无法删除快捷方式] {sc} ({exc})")
        parent = os.path.dirname(sc)
        if os.path.isdir(parent) and os.path.basename(parent) == "马喽净盘":
            try:
                if not os.listdir(parent):
                    os.rmdir(parent)
                    log(f"[清理空菜单目录] {parent}")
            except OSError:
                pass
        if prog_cb:
            prog_cb(int(step * 75 / total))

    removed_file_count = 0
    for idx, fp in enumerate(files, start=1):
        step += 1
        if self_norm and os.path.normpath(fp).lower() == self_norm:
            log(f"[延迟自清理] {fp}（将在卸载窗口关闭后自动移除）")
            continue
        if os.path.isfile(fp):
            try:
                os.remove(fp)
                removed_file_count += 1
                if removed_file_count <= 12 or idx == len(files) or "_internal" not in fp:
                    log(f"[删除程序文件] {fp}")
            except OSError as exc:
                log(f"[占用/无法删除] {fp} ({exc})")
        if prog_cb:
            prog_cb(int(step * 75 / total))

    if removed_file_count > 12:
        log(f"[删除统计] 共清理 {removed_file_count} 个程序及运行时组件文件")

    if os.path.isfile(manifest_path):
        try:
            os.remove(manifest_path)
            log(f"[删除安装清单] {manifest_path}")
        except OSError:
            pass

    if remove_data_dir and data_dir and os.path.isdir(data_dir):
        try:
            shutil.rmtree(data_dir, ignore_errors=False)
            log(f"[删除数据目录] {data_dir}")
        except OSError as exc:
            log(f"[数据目录部分未能删除] {data_dir} ({exc})")
    elif data_dir and os.path.isdir(data_dir):
        log(f"[按用户选择保留数据目录] {data_dir}")

    # Clean empty subdirectories inside install_dir (including _internal)
    for root, dirs, _f in os.walk(install_dir, topdown=False):
        for d in dirs:
            dp = os.path.join(root, d)
            try:
                if not os.listdir(dp):
                    os.rmdir(dp)
            except OSError:
                pass

    if prog_cb:
        prog_cb(92)

    check_data = data_dir if remove_data_dir else ""
    residuals = scan_uninstall_residuals(
        install_dir,
        check_data,
        exclude_paths={running_self_exe} if running_self_exe else None,
    )
    if not residuals:
        log("[卸载残留检测] ✅ 0 项残留 —— 所有程序组件与系统卸载项已全部清除干净。")
    else:
        log(f"[卸载残留检测] 发现 {len(residuals)} 个残留文件（如被占用或用户自建文件）：")
        for r in residuals[:30]:
            log(f"  · 残留文件：{r}")

    if prog_cb:
        prog_cb(100)
    return {"residuals": residuals, "data_dir": data_dir, "install_dir": install_dir}


class _InstallWorker(QThread):
    log_line = Signal(str)
    progress = Signal(int)
    finished_install = Signal(dict)
    failed = Signal(str)

    def __init__(self, kwargs: dict, parent=None) -> None:
        super().__init__(parent)
        self.kwargs = kwargs

    def run(self) -> None:
        try:
            res = perform_install(
                **self.kwargs,
                log_cb=self.log_line.emit,
                prog_cb=self.progress.emit,
            )
            self.finished_install.emit(res)
        except Exception as exc:
            self.failed.emit(str(exc))


class _UninstallWorker(QThread):
    log_line = Signal(str)
    progress = Signal(int)
    finished_uninstall = Signal(dict)
    failed = Signal(str)

    def __init__(self, kwargs: dict, parent=None) -> None:
        super().__init__(parent)
        self.kwargs = kwargs

    def run(self) -> None:
        try:
            res = perform_uninstall(
                **self.kwargs,
                log_cb=self.log_line.emit,
                prog_cb=self.progress.emit,
            )
            self.finished_uninstall.emit(res)
        except Exception as exc:
            self.failed.emit(str(exc))


class SetupWizardWindow(QMainWindow):
    """Apple-minimalist monochrome Install / Uninstall Wizard."""

    def __init__(self, uninstall_mode: bool = False, smoke_mode: bool = False) -> None:
        super().__init__()
        self._uninstall_mode = uninstall_mode
        self._smoke_mode = smoke_mode
        self._closing_confirmed = False
        self._base_dir = get_wizard_base_dir()
        self._manifest: dict = {}
        self._uninstall_res: dict = {}

        title = "马喽净盘 · 透明卸载向导" if uninstall_mode else "马喽净盘 · 安装向导"
        self.setWindowTitle(title)
        self.resize(740, 560)
        self.setMinimumSize(680, 500)

        ic = resource_icon_path()
        if os.path.isfile(ic):
            self.setWindowIcon(QIcon(ic))

        central = QWidget()
        central.setObjectName("RootCanvas")
        self.setCentralWidget(central)
        root = QVBoxLayout(central)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        # Header
        header = QFrame()
        header.setObjectName("HeaderBar")
        header.setFixedHeight(56)
        hl = QHBoxLayout(header)
        hl.setContentsMargins(24, 0, 24, 0)
        brand = QLabel("■ 马喽净盘 MalouClean")
        brand.setStyleSheet("font-size: 15px; font-weight: 800;")
        self._step_badge = QLabel("卸载模式 · 支持系统应用管理" if uninstall_mode else "第 1 / 5 步 · 安装说明")
        self._step_badge.setObjectName("MonoBadge")
        hl.addWidget(brand)
        hl.addStretch()
        hl.addWidget(self._step_badge)
        root.addWidget(header)

        self._stack = QStackedWidget()
        root.addWidget(self._stack, 1)

        if uninstall_mode:
            self._build_uninstall_pages()
        else:
            self._build_install_pages()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if not self._smoke_mode and not getattr(self, "_shown_once", False):
            self._shown_once = True
            animate_window_fade_in(self, enabled=True, duration=220)

    def closeEvent(self, event) -> None:
        if self._smoke_mode or self._closing_confirmed:
            super().closeEvent(event)
            return
        event.ignore()
        self._closing_confirmed = True
        animate_window_fade_out(self, enabled=True, on_finished=self.close, duration=170)

    def _switch_page(self, idx: int, badge_text: str) -> None:
        self._stack.setCurrentIndex(idx)
        self._step_badge.setText(badge_text)
        if not self._smoke_mode:
            animate_widget_fade_in(self._stack.currentWidget(), enabled=True, duration=160)

    # ==================== INSTALL MODE ====================
    def _build_install_pages(self) -> None:
        # Page 0: 安装说明 (reads 安装说明\安装声明.txt)
        p0 = QWidget()
        l0 = QVBoxLayout(p0)
        l0.setContentsMargins(28, 22, 28, 22)
        l0.setSpacing(12)
        t0 = QLabel("安装说明")
        t0.setObjectName("PageTitle")
        s0 = QLabel("实时读取自安装包内「安装说明\\安装声明.txt」（支持直接用记事本修改）")
        s0.setObjectName("SmallMuted")
        txt0 = QTextEdit()
        txt0.setReadOnly(True)
        txt0.setPlainText(read_external_txt(self._base_dir, "安装说明", "安装声明.txt"))
        b0 = QHBoxLayout()
        b0.addStretch()
        n0 = QPushButton("下一步 →")
        n0.setObjectName("PrimaryBtn")
        n0.clicked.connect(lambda: self._switch_page(1, "第 2 / 5 步 · 用户协议"))
        b0.addWidget(n0)
        l0.addWidget(t0)
        l0.addWidget(s0)
        l0.addWidget(txt0, 1)
        l0.addLayout(b0)
        self._stack.addWidget(p0)

        # Page 1: 用户协议 (reads 用户协议\用户协议.txt)
        p1 = QWidget()
        l1 = QVBoxLayout(p1)
        l1.setContentsMargins(28, 22, 28, 22)
        l1.setSpacing(12)
        t1 = QLabel("用户协议")
        t1.setObjectName("PageTitle")
        s1 = QLabel("实时读取自安装包内「用户协议\\用户协议.txt」（支持随时修改）")
        s1.setObjectName("SmallMuted")
        txt1 = QTextEdit()
        txt1.setReadOnly(True)
        txt1.setPlainText(read_external_txt(self._base_dir, "用户协议", "用户协议.txt"))
        self._agree_chk = QCheckBox("我已完整阅读并同意以上用户协议")
        b1 = QHBoxLayout()
        prev1 = QPushButton("← 上一步")
        prev1.clicked.connect(lambda: self._switch_page(0, "第 1 / 5 步 · 安装说明"))
        n1 = QPushButton("下一步 →")
        n1.setObjectName("PrimaryBtn")
        n1.setEnabled(False)
        self._agree_chk.toggled.connect(n1.setEnabled)
        n1.clicked.connect(lambda: self._switch_page(2, "第 3 / 5 步 · 安装目录"))
        b1.addWidget(prev1)
        b1.addStretch()
        b1.addWidget(n1)
        l1.addWidget(t1)
        l1.addWidget(s1)
        l1.addWidget(txt1, 1)
        l1.addWidget(self._agree_chk)
        l1.addLayout(b1)
        self._stack.addWidget(p1)

        # Page 2: 选择安装目录
        p2 = QWidget()
        l2 = QVBoxLayout(p2)
        l2.setContentsMargins(28, 24, 28, 22)
        l2.setSpacing(14)
        t2 = QLabel("选择软件安装目录")
        t2.setObjectName("PageTitle")
        s2 = QLabel(
            "向导将从组件包（packages\\malou_app.pak）解压完整软件至您选择的目录，并自动在桌面及 Windows「已安装的应用」中创建入口。"
        )
        s2.setObjectName("MutedText")
        s2.setWordWrap(True)

        row2 = QHBoxLayout()
        self._inst_edit = QLineEdit(default_install_dir())
        br2 = QPushButton("浏览...")
        br2.clicked.connect(self._browse_install_dir)
        row2.addWidget(self._inst_edit, 1)
        row2.addWidget(br2)

        self._desk_chk = QCheckBox("在桌面创建「马喽净盘」快捷方式")
        self._desk_chk.setChecked(True)
        self._sm_chk = QCheckBox("在开始菜单创建「马喽净盘」快捷方式")
        self._sm_chk.setChecked(True)

        b2 = QHBoxLayout()
        prev2 = QPushButton("← 上一步")
        prev2.clicked.connect(lambda: self._switch_page(1, "第 2 / 5 步 · 用户协议"))
        n2 = QPushButton("下一步 →")
        n2.setObjectName("PrimaryBtn")
        n2.clicked.connect(self._go_to_data_page)
        b2.addWidget(prev2)
        b2.addStretch()
        b2.addWidget(n2)

        l2.addWidget(t2)
        l2.addWidget(s2)
        l2.addLayout(row2)
        l2.addWidget(self._desk_chk)
        l2.addWidget(self._sm_chk)
        l2.addStretch()
        l2.addLayout(b2)
        self._stack.addWidget(p2)

        # Page 3: 选择数据存储目录
        p3 = QWidget()
        l3 = QVBoxLayout(p3)
        l3.setContentsMargins(28, 24, 28, 22)
        l3.setSpacing(14)
        t3 = QLabel("选择软件数据存储目录")
        t3.setObjectName("PageTitle")
        s3 = QLabel(
            "用于保存扫描历史快照、清理日志与软件设置（建议放在空间充足的非系统盘）。\n"
            "安装完成后，您随时可在软件右上角「设置」中手动更改并迁移此目录。"
        )
        s3.setObjectName("MutedText")
        s3.setWordWrap(True)

        row3 = QHBoxLayout()
        self._data_edit = QLineEdit(os.path.join(default_install_dir(), "Data"))
        self._data_touched = False
        self._data_edit.textEdited.connect(lambda _t: setattr(self, "_data_touched", True))
        br3 = QPushButton("浏览...")
        br3.clicked.connect(self._browse_data_dir)
        row3.addWidget(self._data_edit, 1)
        row3.addWidget(br3)

        b3 = QHBoxLayout()
        prev3 = QPushButton("← 上一步")
        prev3.clicked.connect(lambda: self._switch_page(2, "第 3 / 5 步 · 安装目录"))
        install_btn = QPushButton("开始安装 →")
        install_btn.setObjectName("PrimaryBtn")
        install_btn.clicked.connect(self._start_install)
        b3.addWidget(prev3)
        b3.addStretch()
        b3.addWidget(install_btn)

        l3.addWidget(t3)
        l3.addWidget(s3)
        l3.addLayout(row3)
        l3.addStretch()
        l3.addLayout(b3)
        self._stack.addWidget(p3)

        # Page 4: 透明安装过程与优雅结束
        p4 = QWidget()
        l4 = QVBoxLayout(p4)
        l4.setContentsMargins(28, 22, 28, 22)
        l4.setSpacing(10)
        self._inst_title = QLabel("正在解压并安装马喽净盘...")
        self._inst_title.setObjectName("PageTitle")
        self._inst_bar = QProgressBar()
        self._inst_bar.setRange(0, 100)
        self._inst_log = QTextEdit()
        self._inst_log.setReadOnly(True)
        self._launch_chk = QCheckBox("安装完成后立即启动「马喽净盘」")
        self._launch_chk.setChecked(True)
        self._launch_chk.setVisible(False)
        self._finish_btn = QPushButton("完成并退出")
        self._finish_btn.setObjectName("PrimaryBtn")
        self._finish_btn.setEnabled(False)
        self._finish_btn.clicked.connect(self._finish_install_wizard)

        b4 = QHBoxLayout()
        b4.addWidget(self._launch_chk)
        b4.addStretch()
        b4.addWidget(self._finish_btn)

        l4.addWidget(self._inst_title)
        l4.addWidget(self._inst_bar)
        l4.addWidget(self._inst_log, 1)
        l4.addLayout(b4)
        self._stack.addWidget(p4)

    def _browse_install_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "选择安装目录", self._inst_edit.text())
        if d:
            self._inst_edit.setText(os.path.join(d, "马喽净盘") if os.path.basename(d) != "马喽净盘" else d)

    def _go_to_data_page(self) -> None:
        inst = self._inst_edit.text().strip()
        if not inst:
            QMessageBox.warning(self, "提示", "请先选择安装目录。")
            return
        if not self._data_touched:
            self._data_edit.setText(os.path.join(inst, "Data"))
        self._switch_page(3, "第 4 / 5 步 · 数据目录")

    def _browse_data_dir(self) -> None:
        d = QFileDialog.getExistingDirectory(self, "选择数据存储目录", self._data_edit.text())
        if d:
            self._data_touched = True
            self._data_edit.setText(d)

    def _start_install(self) -> None:
        inst_dir = self._inst_edit.text().strip()
        data_dir = self._data_edit.text().strip()
        if not inst_dir or not data_dir:
            QMessageBox.warning(self, "提示", "安装目录与数据目录不能为空。")
            return

        pak_path = os.path.join(self._base_dir, "packages", "malou_app.pak")
        app_src = os.path.join(self._base_dir, "app")
        if not os.path.isfile(pak_path) and not os.path.isdir(app_src):
            QMessageBox.critical(self, "错误", f"未找到程序组件包：\n{pak_path}")
            return

        self._switch_page(4, "第 5 / 5 步 · 安装进度")
        self._inst_log.clear()
        self._inst_bar.setValue(0)

        self_exe = sys.executable if getattr(sys, "frozen", False) else None
        self._worker = _InstallWorker(
            {
                "install_dir": inst_dir,
                "data_dir": data_dir,
                "create_desktop_lnk": self._desk_chk.isChecked(),
                "create_startmenu_lnk": self._sm_chk.isChecked(),
                "package_archive_path": pak_path if os.path.isfile(pak_path) else None,
                "source_app_dir": app_src if os.path.isdir(app_src) else None,
                "uninstaller_src_exe": self_exe,
                "register_system_uninstall": True,
            },
            self,
        )
        self._worker.log_line.connect(self._inst_log.append)
        self._worker.progress.connect(self._inst_bar.setValue)
        self._worker.finished_install.connect(self._on_install_done)
        self._worker.failed.connect(self._on_install_failed)
        self._worker.start()

    def _on_install_done(self, manifest: dict) -> None:
        self._manifest = manifest
        self._inst_title.setText("安装完成 · 马喽净盘已就绪")
        self._launch_chk.setVisible(True)
        self._finish_btn.setEnabled(True)

    def _on_install_failed(self, err: str) -> None:
        self._inst_title.setText("安装未完成")
        self._inst_log.append(f"\n[错误] {err}")
        self._finish_btn.setEnabled(True)

    def _finish_install_wizard(self) -> None:
        main_exe = self._manifest.get("main_exe", "")
        if self._launch_chk.isVisible() and self._launch_chk.isChecked() and os.path.isfile(main_exe):
            subprocess.Popen([main_exe], cwd=os.path.dirname(main_exe))
        self.close()

    # ==================== UNINSTALL MODE ====================
    def _build_uninstall_pages(self) -> None:
        install_dir = os.path.dirname(os.path.abspath(sys.executable)) if getattr(sys, "frozen", False) else _PROJ_ROOT
        self._un_install_dir = install_dir
        manifest_path = os.path.join(install_dir, _MANIFEST_NAME)
        data_dir = ""
        if os.path.isfile(manifest_path):
            try:
                with open(manifest_path, "r", encoding="utf-8") as f:
                    data_dir = json.load(f).get("data_dir", "")
            except Exception:
                pass

        p0 = QWidget()
        l0 = QVBoxLayout(p0)
        l0.setContentsMargins(28, 22, 28, 22)
        l0.setSpacing(12)

        self._un_title = QLabel("马喽净盘 · 透明卸载与残留检测")
        self._un_title.setObjectName("PageTitle")
        sub = QLabel(
            f"将从「{install_dir}」卸载全部程序组件、快捷方式以及 Windows 系统应用列表中的卸载项。"
        )
        sub.setObjectName("MutedText")
        sub.setWordWrap(True)

        self._un_del_data_chk = QCheckBox(
            f"同时删除数据存储目录（{data_dir or '未设置'}，含历史扫描快照与清理日志）"
        )
        self._un_del_data_chk.setChecked(False)

        self._un_bar = QProgressBar()
        self._un_bar.setRange(0, 100)
        self._un_log = QTextEdit()
        self._un_log.setReadOnly(True)
        self._un_log.setPlainText("点击「开始透明卸载」即可查看每一步删除细节与最终残留检测报告。")

        b0 = QHBoxLayout()
        self._un_open_dir_btn = QPushButton("打开目录查看残留")
        self._un_open_dir_btn.setVisible(False)
        self._un_open_dir_btn.clicked.connect(lambda: os.path.isdir(self._un_install_dir) and os.startfile(self._un_install_dir))

        self._un_start_btn = QPushButton("开始透明卸载")
        self._un_start_btn.setObjectName("PrimaryBtn")
        self._un_start_btn.clicked.connect(self._start_uninstall)

        self._un_close_btn = QPushButton("关闭")
        self._un_close_btn.clicked.connect(self._finish_uninstall)

        b0.addWidget(self._un_open_dir_btn)
        b0.addStretch()
        b0.addWidget(self._un_start_btn)
        b0.addWidget(self._un_close_btn)

        l0.addWidget(self._un_title)
        l0.addWidget(sub)
        l0.addWidget(self._un_del_data_chk)
        l0.addWidget(self._un_bar)
        l0.addWidget(self._un_log, 1)
        l0.addLayout(b0)
        self._stack.addWidget(p0)

    def _start_uninstall(self) -> None:
        self._un_start_btn.setEnabled(False)
        self._un_log.clear()
        self_exe = os.path.abspath(sys.executable) if getattr(sys, "frozen", False) else None
        self._uworker = _UninstallWorker(
            {
                "install_dir": self._un_install_dir,
                "remove_data_dir": self._un_del_data_chk.isChecked(),
                "running_self_exe": self_exe,
                "unregister_system_uninstall": True,
            },
            self,
        )
        self._uworker.log_line.connect(self._un_log.append)
        self._uworker.progress.connect(self._un_bar.setValue)
        self._uworker.finished_uninstall.connect(self._on_uninstall_done)
        self._uworker.failed.connect(lambda e: self._un_log.append(f"\n[错误] {e}"))
        self._uworker.start()

    def _on_uninstall_done(self, res: dict) -> None:
        self._uninstall_res = res
        residuals = res.get("residuals", [])
        if residuals:
            self._un_title.setText(f"卸载完成 · 检测到 {len(residuals)} 个残留文件")
            self._un_open_dir_btn.setVisible(True)
        else:
            self._un_title.setText("卸载完成 · 0 项残留")
        self._un_close_btn.setText("完成退出")
        self._un_close_btn.setObjectName("PrimaryBtn")

    def _finish_uninstall(self) -> None:
        if getattr(sys, "frozen", False) and self._uninstall_res:
            self_exe = os.path.abspath(sys.executable)
            inst_dir = self._un_install_dir
            residuals = self._uninstall_res.get("residuals", [])
            if not residuals:
                cmd = f'ping 127.0.0.1 -n 2 > nul & del /f /q "{self_exe}" & rmdir /s /q "{inst_dir}"'
            else:
                cmd = f'ping 127.0.0.1 -n 2 > nul & del /f /q "{self_exe}"'
            try:
                subprocess.Popen(["cmd.exe", "/c", cmd], creationflags=_NO_WINDOW)
            except Exception:
                pass
        self.close()


def main() -> int:
    parser = argparse.ArgumentParser(description="马喽净盘 MalouClean 安装与卸载向导")
    parser.add_argument("--uninstall", action="store_true")
    parser.add_argument("--test-smoke", action="store_true")
    args = parser.parse_args()

    exe_name = os.path.basename(sys.executable).lower() if getattr(sys, "frozen", False) else ""
    is_uninstall = args.uninstall or exe_name.startswith("卸载")

    app = QApplication(sys.argv)
    apply_app_theme(app, "light")
    win = SetupWizardWindow(uninstall_mode=is_uninstall, smoke_mode=args.test_smoke)

    if args.test_smoke:
        win.show()
        if not is_uninstall:
            for idx in range(win._stack.count()):
                win._stack.setCurrentIndex(idx)
                app.processEvents()
        QTimer.singleShot(50, app.quit)
        return app.exec()

    win.show()
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
