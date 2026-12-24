# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Verified artifact downloads, launched through the task supervisor."""

from __future__ import annotations

import hashlib
import hmac
import os
from pathlib import Path
import re
import sys
import tempfile
import urllib.request

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from utils.storage import private_directory


def download_verified(url: str, destination: Path, sha256: str, *, opener=None) -> None:
    """Stream to a private temporary, verify identity, then publish atomically."""
    if not re.fullmatch(r"[0-9a-fA-F]{64}", sha256):
        raise ValueError("Expected SHA-256 must contain exactly 64 hexadecimal characters")
    if not url.startswith("https://"):
        raise ValueError("Artifact downloads require HTTPS")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError("Destination exists; choose another filename or archive it first")
    directory = private_directory(destination.parent)
    fd, temporary = tempfile.mkstemp(prefix=".download-", suffix=".part", dir=directory)
    digest = hashlib.sha256()
    total = 0
    try:
        with os.fdopen(fd, "wb") as handle:
            with (opener or urllib.request.urlopen)(url, timeout=30) as response:
                if hasattr(response, "geturl") and not response.geturl().startswith("https://"):
                    raise ValueError("Refusing non-HTTPS redirect")
                while chunk := response.read(65536):
                    total += len(chunk)
                    if total > 256 * 1024 * 1024:
                        raise ValueError("Artifact exceeds 256 MiB limit")
                    digest.update(chunk)
                    handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
        if not hmac.compare_digest(digest.hexdigest(), sha256.lower()):
            raise ValueError("SHA-256 mismatch; artifact was not published")
        # Windows rename refuses an existing destination. POSIX rename would
        # clobber, so use an atomic no-clobber link on that platform instead.
        if os.name == "nt":
            os.rename(temporary, destination)
        else:
            os.link(temporary, destination)
    finally:
        Path(temporary).unlink(missing_ok=True)


def main() -> int:
    if len(sys.argv) != 4:
        print("Usage: python -m utils.download HTTPS_URL OUTPUT EXPECTED_SHA256", file=sys.stderr)
        return 2
    try:
        destination = Path(sys.argv[2])
        download_verified(sys.argv[1], destination, sys.argv[3])
        print(f"Verified artifact saved: {destination} (not automatically executed)")
        return 0
    except (OSError, ValueError) as exc:
        print(f"Artifact download failed: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
