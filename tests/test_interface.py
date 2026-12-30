# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""The page of the panel in a real browser, without a window or the user's profile."""

from __future__ import annotations

import html
import importlib.util
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from dashboard import server as web
from utils import projects

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("netspion_dashboard_case", HERE / "test_dashboard.py")
_cases = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_cases)


def find_browser() -> str | None:
    """Chrome, Chromium or Edge: the ones that can print a page once its scripts end."""
    for name in ("google-chrome", "google-chrome-stable", "chromium", "chromium-browser", "microsoft-edge"):
        if found := shutil.which(name):
            return found
    for base in filter(None, map(os.environ.get, ("ProgramFiles", "ProgramFiles(x86)", "LocalAppData"))):
        for program in ("Google/Chrome/Application/chrome.exe", "Microsoft/Edge/Application/msedge.exe"):
            if (path := Path(base, program)).is_file():
                return str(path)
    return None


class InterfaceTests(_cases.PanelCase):
    def test_what_is_typed_is_not_lost_and_the_target_follows_the_scope(self):
        browser = find_browser()
        if browser is None:
            self.assertNotIn("CI", os.environ, "the automatic checks need a browser")
            self.skipTest("needs Chrome, Chromium or Edge")
        for title in ("Uno", "Dos", None):
            task = self.launch(f"print({title!r})")
            if title:
                projects.save_evidence(self.id, {"task_id": task, "title": title})
        page = (web.STATIC / "index.html").read_text(encoding="utf-8")
        (self.root / "page.html").write_text(page.replace("</body>", '<script src="/interface.js"></script></body>'), encoding="utf-8")
        profile = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)  # the browser may take a moment to let go of it
        self.addCleanup(profile.cleanup)
        command = [browser, "--headless=new", "--disable-gpu", "--no-first-run", "--disable-extensions", f"--user-data-dir={profile.name}",
                   "--virtual-time-budget=60000", "--dump-dom", self.web.url]
        if hasattr(os, "geteuid") and os.geteuid() == 0:
            command.insert(1, "--no-sandbox")  # as root, which is only the case in a container
        environment = {**os.environ, **dict.fromkeys(("TMPDIR", "TMP", "TEMP"), profile.name)}  # it leaves folders behind
        with patch.dict(web._FILES, {"/": (self.root / "page.html", "text/html"), "/interface.js": (HERE / "interface.js", "text/javascript")}):
            result = subprocess.run(command, capture_output=True, encoding="utf-8", errors="replace", timeout=90, env=environment)
        found = re.search(r'<pre id="problems">(.*?)</pre>', result.stdout, re.DOTALL)
        self.assertIsNotNone(found, f"the page did not finish: {result.stdout[-1500:]} {result.stderr[-1500:]}")
        self.assertEqual(json.loads(html.unescape(found[1])), [])


if __name__ == "__main__":
    unittest.main()
