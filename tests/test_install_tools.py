# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Tools from their official source. Nothing is downloaded: the network is replaced."""

import contextlib
import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

import install_tools as tools


def _zip(**files):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as bundle:
        for name, content in files.items():
            bundle.writestr(name, content)
    return buffer.getvalue()


def _tar(name, content):
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as bundle:
        link = tarfile.TarInfo("ffuf")
        link.type, link.linkname = tarfile.SYMTYPE, "/etc/passwd"
        bundle.addfile(link)
        item = tarfile.TarInfo(name)
        item.size = len(content)
        bundle.addfile(item, io.BytesIO(content))
    return buffer.getvalue()


class InstallToolsTests(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="net spion ")
        self.addCleanup(folder.cleanup)
        self.root = Path(folder.name)
        machine = patch.object(tools, "MACHINE", "amd64")
        machine.start()
        self.addCleanup(machine.stop)

    def install(self, name, archive, published=None):
        repository, pattern, sums, _ = tools.RELEASES[name]
        file = pattern.format(v="1.2.3", m="amd64", x86="x86_64", x64="x64")
        published = published or hashlib.sha256(archive).hexdigest()
        base = f"https://github.com/{repository}/releases/"
        answers = {base + "latest": (b"", base + "tag/v1.2.3"), base + f"download/v1.2.3/{file}": (archive, "https://x"),
                   base + "download/v1.2.3/" + sums.format(v="1.2.3"): (f"{'0' * 64}  other\n{published}  {file}\n".encode(), "https://x")}
        output = io.StringIO()
        with patch.object(tools, "_get", side_effect=lambda url, limit=0: answers[url]), contextlib.redirect_stdout(output):
            return tools.main(["--root", str(self.root), name]), output.getvalue()

    def test_release_is_installed_only_when_the_checksum_matches(self):
        self.assertEqual(self.install("nuclei", _zip(nuclei="program", LICENSE="x")), (0, "+ nuclei\n"))
        self.assertEqual((self.root / "bin/nuclei").read_bytes(), b"program")
        code, output = self.install("subfinder", _zip(subfinder="tampered"), "a" * 64)
        self.assertEqual(code, 1)
        self.assertIn("no coincide", output)
        self.assertEqual([p.name for p in (self.root / "bin").iterdir()], ["nuclei"])

    def test_only_regular_files_are_taken_from_an_archive(self):
        self.assertEqual(self.install("ffuf", _tar("folder/ffuf", b"real"))[0], 0)
        self.assertEqual((self.root / "bin/ffuf").read_bytes(), b"real")
        with self.assertRaises(tools.ToolError):
            tools._program(_zip(other="x"), "nuclei")

    def test_what_is_there_is_kept_unless_updating(self):
        with patch.object(tools.Installer, "install") as install, contextlib.redirect_stdout(io.StringIO()):
            (self.root / "bin").mkdir()
            (self.root / "bin/ffuf").write_text("x")
            (self.root / "bin/ffuf").chmod(0o755)
            tools.main(["--root", str(self.root), "ffuf", "nuclei"])
            self.assertEqual([call.args for call in install.call_args_list], [("nuclei",)])
            install.reset_mock()
            tools.main(["--root", str(self.root), "--update", "ffuf"])
            install.assert_called_once_with("ffuf")

    def test_unknown_machines_and_missing_checksums_are_explained(self):
        installer = tools.Installer(self.root)
        with patch.object(tools, "MACHINE", "arm64"), self.assertRaisesRegex(tools.ToolError, "arm64"):
            installer.release("assetfinder")
        with self.assertRaises(tools.ToolError):
            tools._expected("abc  file.zip\n", "file.zip")

    @unittest.skipIf(os.name == "nt", "needs a POSIX shell")
    def test_wrappers_keep_arguments_and_settings(self):
        installer = tools.Installer(self.root)
        installer.wrap("tool", sys.executable, "-c", "import os,sys; print(os.environ['A'], sys.argv[1:])", A="b c")
        result = subprocess.run([self.root / "bin/tool", "x y", "$z"], capture_output=True, text=True, timeout=30, check=True)
        self.assertEqual(result.stdout.strip(), "b c ['x y', '$z']")


if __name__ == "__main__":
    unittest.main()
