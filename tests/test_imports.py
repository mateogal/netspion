# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""All product modules must import without optional offensive executables/drivers."""

import ast
import importlib
from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parent.parent
PACKAGES = ("utils", "services", "dashboard", "ActiveDirectory", "Evasion", "Exploitation", "InformationGathering",
            "Osint", "Passwords", "PostExploitation", "Reporting", "WebHacking", "Wifi")


def sources():
    return [ROOT / "main.py", *(path for name in PACKAGES for path in (ROOT / name).rglob("*.py"))]


class ImportTests(unittest.TestCase):
    def test_every_product_python_module_imports(self):
        for path in sources():
            relative = path.relative_to(ROOT).with_suffix("")
            module = ".".join(relative.parts)
            if module.endswith(".__init__"):
                module = module.removesuffix(".__init__")
            with self.subTest(module=module):
                importlib.import_module(module)

    def test_no_product_shell_true_or_os_system(self):
        for path in sources():
            tree = ast.parse(path.read_text(encoding="utf-8"))
            for node in ast.walk(tree):
                if not isinstance(node, ast.Call):
                    continue
                with self.subTest(file=path, line=node.lineno):
                    self.assertFalse(any(keyword.arg == "shell" and isinstance(keyword.value, ast.Constant)
                                         and keyword.value.value is True for keyword in node.keywords))
                    if isinstance(node.func, ast.Attribute) and isinstance(node.func.value, ast.Name):
                        self.assertNotEqual((node.func.value.id, node.func.attr), ("os", "system"))


if __name__ == "__main__":
    unittest.main()
