"""User settings persistence (theme, default delete mode, optional AI API config)."""

from __future__ import annotations

import json
import os

from core.web_lookup import get_app_data_dir

_DEFAULT_SETTINGS = {
    "theme": "light",
    "use_recycle_bin": True,
    "max_memory_mb": 512,
    "scan_threads": 0,
    "auto_load_snapshot": True,
    "anim_startup_fade": True,
    "anim_close_fade": True,
    "anim_page_transition": True,
    "anim_button_feedback": True,
    "api_base_url": "",
    "api_key": "",
    "api_model": "",
}


def _settings_path() -> str:
    return os.path.join(get_app_data_dir(), "settings.json")


def load_settings() -> dict:
    fp = _settings_path()
    cfg = dict(_DEFAULT_SETTINGS)
    if os.path.isfile(fp):
        try:
            with open(fp, "r", encoding="utf-8") as f:
                raw = json.load(f)
            if isinstance(raw, dict):
                cfg.update(raw)
        except Exception:
            pass
    return cfg


def save_settings(cfg: dict) -> None:
    fp = _settings_path()
    try:
        with open(fp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
    except OSError:
        pass
