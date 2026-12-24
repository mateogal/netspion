# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""DEPRECATED — Use utils.string_format instead.

This module is kept for backwards compatibility only.
All new code should import from ``utils.string_format``.
"""

from .string_format import title, warning, success, text, fail, info  # noqa: F401
