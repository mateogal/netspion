# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from Wifi.portal import ASSETS, prepare_portal, cleanup_candidates
from utils import run_task as rt


class PortalTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.capture = self.root / "lab capture.cap"
        self.capture.write_bytes(b"harmless fixture")

    def tearDown(self):
        self.temp.cleanup()

    def test_rendered_paths_are_unique_and_use_custom_root(self):
        first = prepare_portal(self.root, "ZTE-Antel", "lab<&", self.capture)
        second = prepare_portal(self.root, "ZTE-Antel", "lab<&", self.capture)
        self.assertNotEqual(first, second)
        text = first.read_text()
        self.assertIn("192.168.2.1", text)
        self.assertNotIn("/tmp/netspion", text)
        self.assertNotIn("@DOCUMENT_ROOT@", text)
        config = json.loads((first.parent / "portal.json").read_text())
        self.assertEqual(config["capture"], str(self.capture.resolve()))
        endpoint = (first.parent / "www" / "check.php").read_text()
        self.assertNotIn("NETSPION_CONFIG_BASE64", endpoint)
        self.assertIn("'POST'", endpoint)
        self.assertFalse((first.parent / "attempt.txt").exists())

    def test_reject_portal_traversal_and_ssid_control_characters(self):
        for name, ssid in (("../ZTE-Antel", "lab"), ("ZTE-Antel", "bad\nconfig")):
            with self.subTest(name=name, ssid=ssid), self.assertRaises(ValueError):
                prepare_portal(self.root, name, ssid, self.capture)

    def test_endpoint_never_uses_shell_or_global_process_kill(self):
        endpoint = (ASSETS / "check.php").read_text()
        for forbidden in ("shell_exec", "killall", "$_GET", "attempt.txt", "hit.txt"):
            self.assertNotIn(forbidden, endpoint)
        self.assertIn("proc_open(", endpoint)
        self.assertIn("unlink($candidate)", endpoint)
        self.assertIn("chmod($candidate, 0600)", endpoint)
        self.assertIn("['/usr/bin/cowpatty'", endpoint)

    def test_unicode_directory_is_not_json_escaped_in_lighttpd(self):
        config = prepare_portal(self.root / "laboratorio-é", "ZTE-Antel", "lab", self.capture)
        self.assertIn("laboratorio-é", config.read_text(encoding="utf-8"))
        self.assertNotIn("\\u00e9", config.read_text(encoding="utf-8"))

    def test_cleanup_only_removes_candidate_files(self):
        directory = self.root / "portal-test"
        directory.mkdir()
        transient = directory / ".candidate-fixture"
        transient.write_text("dummy-secret")
        keep = directory / "success.json"
        keep.write_text("{}")
        with patch.object(rt, "DEFAULT_RESULTS_ROOT", self.root):
            cleanup_candidates(directory)
        self.assertFalse(transient.exists())
        self.assertTrue(keep.exists())


if __name__ == "__main__":
    unittest.main()
