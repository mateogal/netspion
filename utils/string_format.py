# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
try:
    from termcolor import colored
except ImportError:
    # Formatting must not prevent headless/core use without CLI dependencies.
    def colored(text, *args, **kwargs):
        return str(text)


def title(string):
    return colored(string, "yellow", attrs=["bold", "blink"]).rjust(70)


def warning(string):
    return colored(string, "yellow", attrs=["bold"])


def success(string):
    return colored(string, "green", attrs=["bold"])


def text(string):
    return colored(string, "green")


def fail(string):
    return colored(string, "red", attrs=["bold"])


def info(string):
    return colored(string, "blue", attrs=["bold"])
