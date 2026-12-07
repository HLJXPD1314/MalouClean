"""Read-only Win32 PE VersionInfo extractor using ctypes (version.dll)."""

from __future__ import annotations

import ctypes
from ctypes import wintypes

_FIELDS = ("CompanyName", "ProductName", "FileDescription", "FileVersion")


def read_pe_version_info(file_path: str) -> dict[str, str]:
    """Extract CompanyName, ProductName, and FileDescription from a PE file.

    Returns an empty dict safely if the file has no version resource or cannot be read.
    """
    result: dict[str, str] = {}
    try:
        version_dll = ctypes.WinDLL("version", use_last_error=True)
        dummy = wintypes.DWORD(0)
        size = version_dll.GetFileVersionInfoSizeW(file_path, ctypes.byref(dummy))
        if not size:
            return result

        buf = ctypes.create_string_buffer(size)
        if not version_dll.GetFileVersionInfoW(file_path, 0, size, buf):
            return result

        # Query translation table first
        ptr = ctypes.c_void_p()
        length = wintypes.UINT(0)
        translations: list[tuple[int, int]] = []
        if version_dll.VerQueryValueW(
            buf, "\\VarFileInfo\\Translation", ctypes.byref(ptr), ctypes.byref(length)
        ) and length.value >= 4 and ptr.value:
            count = length.value // 4
            arr = (wintypes.WORD * (count * 2)).from_address(ptr.value)
            for i in range(count):
                translations.append((arr[i * 2], arr[i * 2 + 1]))

        # Append standard fallbacks (Chinese/English Unicode)
        for fallback in ((0x0804, 0x04B0), (0x0409, 0x04B0), (0x0409, 0x04E4)):
            if fallback not in translations:
                translations.append(fallback)

        for lang, codepage in translations:
            prefix = f"\\StringFileInfo\\{lang:04x}{codepage:04x}\\"
            for field in _FIELDS:
                if field in result:
                    continue
                val_ptr = ctypes.c_void_p()
                val_len = wintypes.UINT(0)
                if version_dll.VerQueryValueW(
                    buf,
                    prefix + field,
                    ctypes.byref(val_ptr),
                    ctypes.byref(val_len),
                ) and val_len.value > 0 and val_ptr.value:
                    val = ctypes.wstring_at(val_ptr.value).strip()
                    if val:
                        result[field] = val
            if "ProductName" in result and "CompanyName" in result:
                break
    except Exception:
        return result
    return result
