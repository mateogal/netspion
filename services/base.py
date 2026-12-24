# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Reusable, UI-agnostic service layer for Netspion.

A *planner* turns validated parameters into one or more :class:`PlannedCommand`
objects (an argv list plus optional log directory and working directory). It
never imports cmd2 and never executes anything: running a planned command stays
the exclusive responsibility of :mod:`utils.run_task`.

This lets both the interactive cmd2 CLI and a future local web dashboard share
the same validation and argv-building logic:

    from services.active_info import MODULE
    commands = MODULE.actions["service_scan"].plan({"network": "10.10.10.0/24"}, results_dir)
    for command in commands:
        run_task.runBackground(command.argv, command.save_path, cwd=command.cwd)
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Sequence


# ProjectDiscovery's httpx as Kali packages it; /usr/bin/httpx there is an
# unrelated Python HTTP client.
HTTPX = "httpx-toolkit"
YES_NO = ("No", "Yes")

# Where install_tools.py leaves what the distribution does not package.
_NATIVE = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local/share") / "netspion/tools/src"

# Preferred first. Kali installs none of the big collections by default, so the
# last ones are small lists that come with other tools.
DNS_WORDLISTS = ("/usr/share/seclists/Discovery/DNS/subdomains-top1million-20000.txt",
                 str(_NATIVE / "seclists/Discovery/DNS/subdomains-top1million-20000.txt"),
                 "/etc/theHarvester/wordlists/dns-names.txt", "/usr/share/dnsenum/dns.txt",
                 str(_NATIVE / "dnsenum/dns.txt"))
WEB_WORDLISTS = ("/usr/share/seclists/Discovery/Web-Content/raft-medium-words.txt",
                 str(_NATIVE / "seclists/Discovery/Web-Content/raft-medium-words.txt"),
                 "/usr/share/dirb/wordlists/common.txt", "/usr/share/wordlists/dirb/common.txt",
                 "/usr/share/nmap/nselib/data/http-folders.txt")


class ToolInputError(ValueError):
    """Parameters were missing or invalid; the message is safe to show a user."""


@dataclass(frozen=True)
class ParamSpec:
    """One input a tool action accepts, used by UIs to render and validate forms."""

    name: str
    label: str
    required: bool = False
    kind: str = "text"  # text | path | choice | int | bool
    choices: tuple[str, ...] = ()
    default: str = ""
    secret: bool = False  # mask in UIs; never echo or persist the value
    candidates: tuple[str, ...] = ()  # files a UI may offer as default if they exist


@dataclass(frozen=True)
class PlannedCommand:
    """A validated external command ready to hand to the process boundary.

    ``save_path`` is the directory for Netspion's own stdout/stderr logs; ``None``
    means "use the module's category results directory". ``cwd`` is where the
    tool should run when it writes native output files to the current directory.
    """

    argv: list[str]
    save_path: str | None = None
    cwd: str | Path | None = None


Builder = Callable[[dict, Path], "list[PlannedCommand]"]


@dataclass(frozen=True)
class ToolAction:
    """A single runnable operation (e.g. an Nmap SYN scan).

    ``needs`` and ``accepts`` name the module parameters this action reads, so a
    UI can show only the relevant fields; ``tools`` are the programs it starts.
    """

    name: str
    summary: str
    build: Builder
    needs: tuple[str, ...] = ()
    accepts: tuple[str, ...] = ()
    tools: tuple[str, ...] = ()

    def plan(self, params: dict, results_dir: str | Path) -> list[PlannedCommand]:
        try:
            return self.build(dict(params), Path(results_dir))
        except ToolInputError:
            raise
        except ValueError as exc:  # shared validators (ports, addresses, hashes)
            raise ToolInputError(str(exc)) from exc


@dataclass
class ServiceModule:
    """A category of tool actions sharing a parameter vocabulary."""

    name: str
    title: str
    params: tuple[ParamSpec, ...] = ()
    actions: dict[str, ToolAction] = field(default_factory=dict)

    def add(self, action: ToolAction) -> ToolAction:
        if action.name in self.actions:
            raise ValueError(f"Duplicate action name: {action.name}")
        self.actions[action.name] = action
        return action


# Global registry so a UI can enumerate everything available.
REGISTRY: dict[str, ServiceModule] = {}


def register_module(module: ServiceModule) -> ServiceModule:
    REGISTRY[module.name] = module
    return module


# ── Parameter helpers ────────────────────────────────────────────────────────
#
# Values destined for an argv list must be single-line and free of control
# characters: an argv element is never a shell string, but a stray newline or a
# NUL would still corrupt logs, filenames or a tool's own parsing.


def _clean(value: object) -> str:
    text = "" if value is None else str(value)
    return text.strip()


def _reject_control(value: str, label: str) -> str:
    if any(ord(character) < 32 or ord(character) == 127 for character in value):
        raise ToolInputError(f"{label} cannot contain control characters")
    return value


def required(params: dict, name: str, label: str | None = None) -> str:
    label = label or name
    value = _clean(params.get(name))
    if not value:
        raise ToolInputError(f"Required parameter is empty: {label}")
    return _reject_control(value, label)


def optional(params: dict, name: str, label: str | None = None) -> str:
    value = _clean(params.get(name))
    return _reject_control(value, label or name) if value else ""


def verbatim(params: dict, name: str) -> str:
    """Return opaque data (POST bodies, cookies, passwords) without altering it.

    Whitespace and newlines may be significant; the process boundary still
    rejects NUL bytes.
    """
    value = params.get(name)
    return "" if value is None else str(value)


def choice(params: dict, name: str, choices: Sequence[str], default: str = "") -> str:
    value = _clean(params.get(name)) or default
    if value not in choices:
        raise ToolInputError(f"{name} must be one of: {', '.join(choices)}")
    return value


def flag_value(params: dict, name: str, flag: str) -> list[str]:
    """``[flag, value]`` when the optional parameter was given, else nothing."""
    value = optional(params, name)
    return [flag, value] if value else []


def flag_number(params: dict, name: str, flag: str, minimum: int, maximum: int) -> list[str]:
    if not optional(params, name):
        return []
    return [flag, str(integer(params, name, minimum, maximum))]


def flag_if(params: dict, name: str, flag: str) -> list[str]:
    """``[flag]`` when a Yes/No parameter is Yes."""
    return [flag] if choice(params, name, YES_NO, "No") == "Yes" else []


def flag_header(params: dict, flag: str = "-H") -> list[str]:
    """An HTTP header for authenticated tests, e.g. ``Authorization: Bearer …``."""
    value = verbatim(params, "header").strip()
    if not value:
        return []
    if ":" not in value and not value.startswith("{{"):
        raise ToolInputError("header must look like 'Name: value'")
    return [flag, _reject_control(value, "header")]


def integer(
    params: dict,
    name: str,
    minimum: int,
    maximum: int,
    label: str | None = None,
    multiple_of: int | None = None,
) -> int:
    label = label or name
    try:
        value = int(_clean(params.get(name)))
    except (TypeError, ValueError):
        raise ToolInputError(f"{label} must be an integer") from None
    if value < minimum or value > maximum:
        raise ToolInputError(f"{label} must be between {minimum} and {maximum}")
    if multiple_of and value % multiple_of:
        raise ToolInputError(f"{label} must be a multiple of {multiple_of}")
    return value
