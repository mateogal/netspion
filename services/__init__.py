# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Netspion service layer: UI-agnostic tool planners shared by the CLI and web.

Importing this package registers every available module in ``REGISTRY`` so a
front end can enumerate modules, actions and their parameters.
"""

from __future__ import annotations

from services.base import (
    ParamSpec,
    PlannedCommand,
    ServiceModule,
    ToolAction,
    ToolInputError,
    REGISTRY,
    register_module,
)
from services import active_info as _active_info  # noqa: F401  registers the module
from services import passive_info as _passive_info  # noqa: F401
from services import evasion as _evasion  # noqa: F401
from services import osint as _osint  # noqa: F401
from services import web as _web  # noqa: F401

__all__ = [
    "ParamSpec",
    "PlannedCommand",
    "ServiceModule",
    "ToolAction",
    "ToolInputError",
    "REGISTRY",
    "register_module",
]
