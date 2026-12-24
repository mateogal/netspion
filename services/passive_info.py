# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Passive information gathering planners (whois, theHarvester).

Browser shortcuts (Shodan, Censys, ...) stay in the shell as UI actions.
"""

from __future__ import annotations

import os
from pathlib import Path

from utils.validation import safe_filename

from services.base import ParamSpec, PlannedCommand, ServiceModule, ToolAction, optional, required, register_module


def _whois(params: dict, results_dir: Path) -> list[PlannedCommand]:
    domain = required(params, "domain")
    log_dir = str(results_dir / safe_filename(domain)) + os.sep
    return [PlannedCommand(["whois", domain], save_path=log_dir)]


def _theharvester(params: dict, results_dir: Path) -> list[PlannedCommand]:
    domain = required(params, "domain")
    limit = required(params, "limit")
    report = str(results_dir / safe_filename(domain)) + os.sep
    return [PlannedCommand(["theHarvester", "-d", domain, "-l", limit, "-f", report,
                            "-b", optional(params, "sources") or "all"])]


MODULE = ServiceModule(
    name="passive_info",
    title="Passive Information Gathering",
    params=(
        ParamSpec("domain", "Dominio", required=True),
        ParamSpec("limit", "Límite de resultados", default="500"),
        ParamSpec("sources", "Fuentes separadas por comas (all, crtsh, …)", default="all"),
    ),
)
MODULE.add(ToolAction("whois", "WHOIS lookup", _whois, ("domain",), (), ("whois",)))
MODULE.add(ToolAction("theharvester", "theHarvester OSINT", _theharvester, ("domain", "limit"), ("sources",), ("theHarvester",)))

register_module(MODULE)
