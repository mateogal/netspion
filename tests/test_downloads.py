# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
import hashlib
import io
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

from utils.download import download_verified
from PostExploitation.postexploitation import PostExploitationShell


class DownloadTests(unittest.TestCase):
    def test_verified_stream_published_only_after_digest_check(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            content = b"harmless fixture\n"
            expected = hashlib.sha256(content).hexdigest()
            destination = root / "artifact.bin"
            download_verified("https://example.invalid/fixture", destination, expected,
                              opener=lambda *a, **k: io.BytesIO(content))
            self.assertEqual(destination.read_bytes(), content)
            self.assertEqual(list(root.glob("*.part")), [])
            with self.assertRaises(FileExistsError):
                download_verified("https://example.invalid/fixture", destination, expected)

    def test_mismatch_does_not_publish_or_leave_temp(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            with self.assertRaisesRegex(ValueError, "mismatch"):
                download_verified("https://example.invalid/fixture", root / "bad.bin", "a" * 64,
                                  opener=lambda *a, **k: io.BytesIO(b"other content"))
            self.assertEqual(list(root.iterdir()), [])

    def test_checksum_and_https_are_mandatory(self):
        for url, digest in (("http://example.invalid/x", "a" * 64), ("https://example.invalid/x", "bad")):
            with self.subTest(url=url), self.assertRaises(ValueError):
                download_verified(url, Path("unused"), digest)

    def test_local_enum_requires_confirmation_and_never_uses_shell(self):
        shell = object.__new__(PostExploitationShell)
        shell.run = Mock()
        shell.perror = Mock()
        with patch("PostExploitation.postexploitation.platform.system", return_value="Linux"):
            with patch("builtins.input", return_value="no"):
                shell.do_linux_enum("")
            shell.run.assert_not_called()
            with patch("builtins.input", return_value="LOCAL"):
                shell.do_linux_enum("")
        self.assertGreater(shell.run.call_count, 1)
        for call in shell.run.call_args_list:
            self.assertIsInstance(call.args[0], list)
            self.assertNotIn("bash", call.args[0])
            self.assertNotIn("/etc/shadow", call.args[0])

    def test_download_wrapper_needs_digest_and_does_not_chmod(self):
        shell = object.__new__(PostExploitationShell)
        shell.run = Mock()
        shell.perror = Mock()
        shell.resultsPath = "/tmp/fixture/"
        shell.artifact_sha256 = ""
        shell.do_pspy("")
        shell.run.assert_not_called()
        shell.artifact_sha256 = "a" * 64
        shell.do_pspy("")
        argv = shell.run.call_args.args[0]
        self.assertTrue(argv[1].endswith("download.py"))
        self.assertEqual(argv[-1], "a" * 64)
        self.assertNotIn("chmod", argv)


if __name__ == "__main__":
    unittest.main()
