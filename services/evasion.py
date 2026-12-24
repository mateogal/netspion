# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Evasion planners (load-balancer and WAF detection).

Only genuine external-tool launches live here; the C# template editor and the
printed reverse-shell cheatsheet remain presentation concerns of the shell.
"""

from __future__ import annotations

from pathlib import Path

from services.base import ParamSpec, PlannedCommand, ServiceModule, ToolAction, required, register_module


def _lb_detector(params: dict, results_dir: Path) -> list[PlannedCommand]:
    return [PlannedCommand(["lbd", required(params, "domain")])]


def _waf_detector(params: dict, results_dir: Path) -> list[PlannedCommand]:
    url = required(params, "url")
    return [PlannedCommand(["wafw00f", url, "-o", str(results_dir / "wafw00f.json")])]


MODULE = ServiceModule(
    name="evasion",
    title="Evasion & WAF detection",
    params=(
        ParamSpec("url", "URL"),
        ParamSpec("domain", "Dominio"),
    ),
)
MODULE.add(ToolAction("lb_detector", "Load Balancer Detector (lbd)", _lb_detector, ("domain",), (), ("lbd",)))
MODULE.add(ToolAction("waf_detector", "WAF detection (wafw00f)", _waf_detector, ("url",), (), ("wafw00f",)))

register_module(MODULE)
