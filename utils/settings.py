# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Persistent configuration for Netspion.

Settings are stored as JSON in the results root directory.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from utils import run_task as rt
from utils.logger import get_logger
from utils.storage import atomic_write


_CONFIG: dict[str, Any] = {}
_CONFIG_PATH: Path | None = None


def _config_path() -> Path:
    global _CONFIG_PATH
    if _CONFIG_PATH is None:
        _CONFIG_PATH = rt.get_results_root() / "config.json"
    return _CONFIG_PATH


def load() -> dict[str, Any]:
    global _CONFIG
    path = _config_path()
    if path.exists():
        try:
            value = json.loads(path.read_text(encoding="utf-8"))
            _CONFIG = value if isinstance(value, dict) else {}
        except (OSError, json.JSONDecodeError):
            _CONFIG = {}
    else:
        _CONFIG = {}
    return _CONFIG


def save() -> None:
    path = _config_path()
    try:
        atomic_write(path, json.dumps(_CONFIG, indent=2, ensure_ascii=False))
    except OSError as exc:
        get_logger().warning("Could not save config: %s", exc)


def get(key: str, default: Any = None) -> Any:
    return _CONFIG.get(key, default)


def set_key(key: str, value: Any) -> None:
    _CONFIG[key] = value
    save()
