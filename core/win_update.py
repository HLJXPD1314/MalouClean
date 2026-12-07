"""Windows Update status inspection, mild/strict blocking, and one-click restore."""

from __future__ import annotations

import subprocess
import winreg
from datetime import datetime, timedelta, timezone

from core.privileges import is_admin

_AU_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU"
_WU_POLICY_KEY = r"SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate"
_UX_SETTINGS_KEY = r"SOFTWARE\Microsoft\WindowsUpdate\UX\Settings"
_NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def _run_sc(args: list[str]) -> tuple[int, str]:
    try:
        proc = subprocess.run(
            ["sc.exe", *args],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="ignore",
            timeout=10,
            creationflags=_NO_WINDOW,
        )
        return proc.returncode, (proc.stdout + "\n" + proc.stderr).strip()
    except Exception as exc:
        return 1, str(exc)


def _read_reg_value(hive, subkey: str, name: str, default=None):
    try:
        with winreg.OpenKey(hive, subkey, 0, winreg.KEY_READ) as k:
            val, _ = winreg.QueryValueEx(k, name)
            return val
    except OSError:
        return default


def get_windows_update_status() -> dict:
    """Inspect current Windows Update policy, pause state, and wuauserv service status."""
    no_auto = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, _AU_POLICY_KEY, "NoAutoUpdate", 0)
    au_opt = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, _AU_POLICY_KEY, "AUOptions", 0)
    pause_end = _read_reg_value(winreg.HKEY_LOCAL_MACHINE, _UX_SETTINGS_KEY, "PauseUpdatesExpiryTime", "")

    _, qc_out = _run_sc(["qc", "wuauserv"])
    _, q_out = _run_sc(["query", "wuauserv"])

    start_type = "未知"
    if "DISABLED" in qc_out.upper():
        start_type = "已禁用 (DISABLED)"
    elif "DEMAND_START" in qc_out.upper():
        start_type = "手动 (DEMAND)"
    elif "AUTO_START" in qc_out.upper():
        start_type = "自动 (AUTO)"

    svc_state = "未知"
    if "RUNNING" in q_out.upper():
        svc_state = "运行中 (RUNNING)"
    elif "STOPPED" in q_out.upper():
        svc_state = "已停止 (STOPPED)"

    if "DISABLED" in qc_out.upper():
        mode_summary = "已彻底屏蔽（更新服务已禁用 + 自动更新策略关闭）"
    elif no_auto == 1:
        mode_summary = "已温和屏蔽（已禁止后台自动更新，Microsoft Store 仍可正常使用）"
    elif pause_end:
        mode_summary = f"已暂停更新至 {pause_end}"
    else:
        mode_summary = "系统默认状态（允许 Windows 自动检查与下载更新）"

    return {
        "mode_summary": mode_summary,
        "no_auto_update": no_auto == 1,
        "au_options": au_opt,
        "pause_expiry": str(pause_end or ""),
        "service_start_type": start_type,
        "service_state": svc_state,
        "is_admin": is_admin(),
    }


def apply_mild_block() -> tuple[bool, str]:
    """Disable automatic Windows Updates via official policy & long pause without breaking Store."""
    if not is_admin():
        return False, "修改 Windows 更新策略需要管理员权限，请点击右上角「点击提权」后重试。"
    try:
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, _AU_POLICY_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "NoAutoUpdate", 0, winreg.REG_DWORD, 1)
            winreg.SetValueEx(k, "AUOptions", 0, winreg.REG_DWORD, 2)

        future = (datetime.now(timezone.utc) + timedelta(days=3650)).strftime("%Y-%m-%dT%H:%M:%SZ")
        with winreg.CreateKeyEx(winreg.HKEY_LOCAL_MACHINE, _UX_SETTINGS_KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, "FlightSettingsMaxPauseDays", 0, winreg.REG_DWORD, 3650)
            winreg.SetValueEx(k, "PauseUpdatesExpiryTime", 0, winreg.REG_SZ, future)
            winreg.SetValueEx(k, "PauseFeatureUpdatesEndTime", 0, winreg.REG_SZ, future)
            winreg.SetValueEx(k, "PauseQualityUpdatesEndTime", 0, winreg.REG_SZ, future)

        # Ensure wuauserv isn't deadlocked if user previously disabled it
        _run_sc(["config", "wuauserv", "start=", "demand"])
        return True, "已启用「温和屏蔽」：已禁止自动更新并暂停推送，Microsoft Store 应用商店可正常使用。"
    except OSError as exc:
        return False, f"写入更新策略失败：{exc}"


def apply_strict_block() -> tuple[bool, str]:
    """Apply mild policy block plus stop & disable wuauserv service."""
    if not is_admin():
        return False, "禁用 Windows Update 服务需要管理员权限，请先点击提权。"
    ok, msg = apply_mild_block()
    if not ok:
        return False, msg

    _run_sc(["stop", "wuauserv"])
    rc, out = _run_sc(["config", "wuauserv", "start=", "disabled"])
    if rc != 0:
        return False, f"策略已写入，但禁用 wuauserv 服务失败：{out}"
    return True, "已启用「彻底屏蔽」：自动更新策略已关闭且 wuauserv 服务已禁用（如需使用商店下载请先点击恢复）。"


def restore_windows_update() -> tuple[bool, str]:
    """Restore Windows Update policies and wuauserv service to default."""
    if not is_admin():
        return False, "恢复 Windows 更新设置需要管理员权限，请先点击提权。"
    try:
        for name in ("NoAutoUpdate", "AUOptions"):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _AU_POLICY_KEY, 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, name)
            except OSError:
                pass
        for name in (
            "FlightSettingsMaxPauseDays",
            "PauseUpdatesExpiryTime",
            "PauseFeatureUpdatesEndTime",
            "PauseQualityUpdatesEndTime",
        ):
            try:
                with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, _UX_SETTINGS_KEY, 0, winreg.KEY_SET_VALUE) as k:
                    winreg.DeleteValue(k, name)
            except OSError:
                pass
        _run_sc(["config", "wuauserv", "start=", "demand"])
        return True, "已恢复为系统默认更新状态（wuauserv 已恢复为手动触发）。"
    except OSError as exc:
        return False, f"恢复更新设置失败：{exc}"
