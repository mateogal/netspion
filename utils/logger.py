# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
from __future__ import annotations

import logging
import os
import sys
from logging.handlers import RotatingFileHandler
from pathlib import Path

from . import string_format as sf
from .storage import private_directory, private_open

_LOG: logging.Logger | None = None


class PrivateRotatingFileHandler(RotatingFileHandler):
    def _open(self):
        # Rotation creates a new base file; enforce 0600 on every reopen too.
        return private_open(self.baseFilename, "a")


def setup_logger(results_root: str | os.PathLike, level: int = logging.DEBUG) -> logging.Logger:
    global _LOG
    if _LOG is not None:
        return _LOG

    log_dir = private_directory(results_root)
    log_path = log_dir / "netspion.log"
    with private_open(log_path, "a"):
        pass

    _LOG = logging.getLogger("netspion")
    _LOG.setLevel(level)

    fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%dT%H:%M:%S")

    handler = PrivateRotatingFileHandler(str(log_path), maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8")
    handler.setFormatter(fmt)
    _LOG.addHandler(handler)

    console = logging.StreamHandler(sys.stdout)
    console.setFormatter(fmt)
    console.setLevel(logging.INFO)
    _LOG.addHandler(console)

    try:
        log_path.chmod(0o600)
    except OSError:
        pass

    _LOG.info("Logger initialised at %s", log_path)
    return _LOG


def get_logger() -> logging.Logger:
    if _LOG is None:
        from .run_task import get_results_root
        return setup_logger(get_results_root())
    return _LOG


def log(msg: str, *args: object, level: int = logging.INFO) -> None:
    get_logger().log(level, msg, *args)
