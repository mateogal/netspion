# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Small validation helpers for values used in paths and privileged commands."""

from __future__ import annotations

import re
import ipaddress


_INTERFACE_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9_.:-]{0,31}$")


def safe_filename(value: object, fallback: str = "target", limit: int = 96) -> str:
    """Return a value that cannot escape its intended results directory."""
    text = str(value).strip()
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "_", text).strip("._")
    return (cleaned or fallback)[:limit]


def valid_interface(value: object) -> bool:
    return bool(_INTERFACE_RE.fullmatch(str(value).strip()))


def valid_port(value: object) -> int:
    """Return a TCP/UDP port or raise a useful input error."""
    port = int(str(value))
    if not 1 <= port <= 65535:
        raise ValueError("port must be between 1 and 65535")
    return port


def valid_bind_address(value: object) -> str:
    """Require an IP literal: no implicit DNS lookup for local listeners."""
    return str(ipaddress.ip_address(str(value)))
