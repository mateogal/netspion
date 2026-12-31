# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""The license and the authorship notices that it requires stay in place."""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
ORIGIN = "https://github.com/mateogal/netspion"


class LicenseTests(unittest.TestCase):
    def test_every_source_file_names_the_license_and_the_terms(self):
        folders = [path for path in ROOT.iterdir() if path.is_dir() and not path.name.startswith(".")]
        sources = [*ROOT.glob("*.*"), *(path for folder in folders for path in folder.rglob("*.*"))]
        checked = 0
        for path in sources:
            if path.suffix not in {".py", ".js", ".css", ".sh", ".ps1"} or "portals" in path.parts:
                continue
            text = path.read_text(encoding="utf-8")
            if not text.strip():
                continue
            checked += 1
            with self.subTest(path=path.relative_to(ROOT)):
                start = "\n".join(text.splitlines()[:4])
                self.assertIn("SPDX-License-Identifier: AGPL-3.0-only", start)
                self.assertIn("NOTICE.md", start)
        self.assertGreater(checked, 50)

    def test_the_author_and_the_license_are_shown_to_the_user(self):
        self.assertIn("GNU AFFERO GENERAL PUBLIC LICENSE", (ROOT / "LICENSE.md").read_text(encoding="utf-8")[:200])
        for name in ("NOTICE.md", "main.py", "dashboard/static/browse.js"):
            with self.subTest(name=name):
                text = (ROOT / name).read_text(encoding="utf-8")
                for expected in ("Mateo Galagorri", ORIGIN, "AGPL" if name != "NOTICE.md" else "Affero"):
                    self.assertIn(expected, text)
        page = (ROOT / "dashboard" / "static" / "index.html").read_text(encoding="utf-8")
        self.assertIn('<footer id="legal">', page)  # on every page, also before signing in


if __name__ == "__main__":
    unittest.main()
