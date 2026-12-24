# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""CVSS v3.1 base score, following the FIRST specification (section 7.1)."""

from __future__ import annotations

_METRICS = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "PR": {"N": 0.85, "L": 0.62, "H": 0.27},
    "UI": {"N": 0.85, "R": 0.62},
    "S": {"U": 0.0, "C": 1.0},
    "C": {"H": 0.56, "L": 0.22, "N": 0.0},
    "I": {"H": 0.56, "L": 0.22, "N": 0.0},
    "A": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_PR_CHANGED = {"N": 0.85, "L": 0.68, "H": 0.5}


def _roundup(value: float) -> float:
    """Smallest one-decimal number not below value, without float artefacts."""
    scaled = round(value * 100000)
    return scaled / 100000 if scaled % 10000 == 0 else (scaled // 10000 + 1) / 10


def base_score(vector: str) -> float:
    """Score a base vector such as CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H."""
    prefix, _, rest = vector.partition("/")
    parts = [item.partition(":") for item in rest.split("/")]
    chosen = {name: value for name, _, value in parts}
    if (prefix != "CVSS:3.1" or len(parts) != len(_METRICS) or set(chosen) != set(_METRICS)
            or any(value not in _METRICS[name] for name, value in chosen.items())):
        raise ValueError("Vector CVSS no válido. Ejemplo: CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    weight = {name: _METRICS[name][value] for name, value in chosen.items()}
    changed = chosen["S"] == "C"
    if changed:
        weight["PR"] = _PR_CHANGED[chosen["PR"]]
    subscore = 1 - (1 - weight["C"]) * (1 - weight["I"]) * (1 - weight["A"])
    impact = 7.52 * (subscore - 0.029) - 3.25 * (subscore - 0.02) ** 15 if changed else 6.42 * subscore
    if impact <= 0:
        return 0.0
    exploitability = 8.22 * weight["AV"] * weight["AC"] * weight["PR"] * weight["UI"]
    return _roundup(min((1.08 if changed else 1.0) * (impact + exploitability), 10.0))


def severity(score: float) -> str:
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    return "low" if score > 0 else "info"
