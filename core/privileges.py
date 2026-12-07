"""Windows privilege inspection, SeBackupPrivilege enabling, and UAC elevation."""

from __future__ import annotations

import ctypes
import os
import subprocess
import sys
from ctypes import wintypes


def is_admin() -> bool:
    """Return True if the current process runs with Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def enable_backup_privilege() -> bool:
    """Enable SeBackupPrivilege on the current token when running as admin.

    This allows read-only directory traversal across protected folders
    without modifying any ACLs or ownership.
    """
    if not is_admin():
        return False

    try:
        advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)

        TOKEN_ADJUST_PRIVILEGES = 0x0020
        TOKEN_QUERY = 0x0008
        SE_PRIVILEGE_ENABLED = 0x00000002

        class LUID(ctypes.Structure):
            _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", wintypes.LONG)]

        class LUID_AND_ATTRIBUTES(ctypes.Structure):
            _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]

        class TOKEN_PRIVILEGES(ctypes.Structure):
            _fields_ = [
                ("PrivilegeCount", wintypes.DWORD),
                ("Privileges", LUID_AND_ATTRIBUTES * 1),
            ]

        token = wintypes.HANDLE()
        if not advapi32.OpenProcessToken(
            kernel32.GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            ctypes.byref(token),
        ):
            return False

        try:
            luid = LUID()
            if not advapi32.LookupPrivilegeValueW(None, "SeBackupPrivilege", ctypes.byref(luid)):
                return False

            tp = TOKEN_PRIVILEGES()
            tp.PrivilegeCount = 1
            tp.Privileges[0].Luid = luid
            tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED

            ok = advapi32.AdjustTokenPrivileges(
                token, False, ctypes.byref(tp), 0, None, None
            )
            err = ctypes.get_last_error()
            return bool(ok) and err == 0
        finally:
            kernel32.CloseHandle(token)
    except Exception:
        return False


def relaunch_as_admin(extra_args: list[str] | None = None) -> bool:
    """Trigger UAC elevation prompt to restart the application as Administrator."""
    args = list(extra_args or [])
    if getattr(sys, "frozen", False):
        exe = sys.executable
        params = subprocess.list2cmdline(args)
        workdir = os.path.dirname(exe)
    else:
        exe = sys.executable
        main_script = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "main.py"))
        params = subprocess.list2cmdline([main_script, *args])
        workdir = os.path.dirname(main_script)

    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, params, workdir, 1)
        return int(rc) > 32
    except Exception:
        return False
