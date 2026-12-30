# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2024-2026 Mateo Galagorri. Additional terms: NOTICE.md
"""Private local storage shared by tasks, settings and reports."""

from __future__ import annotations

import os
import stat
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Callable, Iterator


def _is_link(path: Path) -> bool:
    return path.is_symlink() or (hasattr(path, "is_junction") and path.is_junction())


def private_directory(path: str | os.PathLike) -> Path:
    """Create a private directory, refusing links and foreign-owned components.

    Ancestors such as /tmp may be shared; the requested directory itself must
    belong to the current user. Never chmod a foreign-owned directory.
    """
    directory = Path(os.path.abspath(path))
    for component in (*reversed(directory.parents), directory):
        if not component.exists() and not _is_link(component):
            try:
                component.mkdir(mode=0o700)
            except FileExistsError:
                pass
        if _is_link(component):
            raise ValueError(f"Refusing symlinked storage directory: {component}")
        if component.exists() and not component.is_dir():
            raise ValueError(f"Storage component is not a directory: {component}")
        if os.name != "nt" and component.exists():
            info = component.lstat()
            if info.st_uid not in {0, os.geteuid()}:
                raise PermissionError(f"Storage ancestor belongs to another user: {component}")
            shared_sticky = info.st_uid == 0 and bool(info.st_mode & stat.S_ISVTX)
            if component != directory and info.st_mode & 0o022 and not shared_sticky:
                raise PermissionError(f"Storage ancestor allows replacement by other users: {component}")
    info = directory.lstat()
    if os.name != "nt":
        if info.st_uid != os.geteuid():
            raise PermissionError(f"Storage directory belongs to another user: {directory}")
        directory.chmod(0o700)
    return directory


def contained_path(path: str | os.PathLike, root: str | os.PathLike) -> Path:
    """Return an absolute child of root, rejecting every symlink component."""
    base = Path(os.path.abspath(root))
    candidate = Path(os.path.abspath(path))
    if not candidate.is_relative_to(base):
        raise ValueError(f"Path is outside results root: {candidate}")
    for component in (base, *reversed(candidate.parents), candidate):
        if component.is_relative_to(base) and _is_link(component):
            raise ValueError(f"Refusing symlinked result path: {component}")
    return candidate


def private_open(path: str | os.PathLike, mode: str = "x"):
    """Open a regular owned file without following the final symlink."""
    target = Path(path)
    private_directory(target.parent)
    if mode not in {"x", "xb", "a"}:
        raise ValueError("private_open supports exclusive creation or append")
    flags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | (getattr(os, "O_BINARY", 0) if mode == "xb" else 0)
    flags |= os.O_APPEND if mode == "a" else os.O_EXCL
    if _is_link(target):
        raise ValueError(f"Refusing symlinked file: {target}")
    fd = os.open(target, flags, 0o600)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
            raise ValueError(f"Storage file must be a regular unlinked file: {target}")
        if os.name != "nt":
            if info.st_uid != os.geteuid():
                raise PermissionError(f"Storage file belongs to another user: {target}")
            os.fchmod(fd, 0o600)
        if mode == "xb":
            return os.fdopen(fd, "wb")
        return os.fdopen(fd, "a" if mode == "a" else "w", encoding="utf-8", errors="replace")
    except BaseException:
        os.close(fd)
        raise


def patiently(operation: Callable):
    """Run it, waiting briefly on Windows while another program, such as an antivirus, holds the file."""
    deadline = time.monotonic() + 2.0
    while True:
        try:
            return operation()
        except PermissionError:
            if os.name != "nt" or time.monotonic() >= deadline:
                raise
            time.sleep(0.01)


def read_text(path: str | os.PathLike) -> str:
    """Read a file that atomic_write may be replacing at this moment."""
    return patiently(lambda: Path(path).read_text(encoding="utf-8"))


def atomic_write(path: str | os.PathLike, content: str) -> None:
    """Replace a private text file using a unique temporary in the same directory."""
    target = Path(path)
    directory = private_directory(target.parent)
    if _is_link(target):
        raise ValueError(f"Refusing symlinked file: {target}")
    fd, temporary = tempfile.mkstemp(prefix=".netspion-", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        patiently(lambda: os.replace(temporary, target))
    finally:
        Path(temporary).unlink(missing_ok=True)


def _lock(fd: int) -> bool:
    """Take the lock now, or return False if another program holds it."""
    try:
        if os.name == "nt":
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (BlockingIOError, PermissionError):
        return False
    except OSError:
        pass  # a shared folder without locks: saving there is better than refusing to
    return True


@contextmanager
def exclusive(path: str | os.PathLike, timeout: float = 10.0) -> Iterator[None]:
    """Hold a lock file that other programs respect; TimeoutError if it stays taken.

    It does not exclude the threads of this program from each other on every
    system, so those need their own lock. If the program dies, the system frees it.
    """
    with private_open(path, "a") as handle:
        deadline = time.monotonic() + timeout
        while not _lock(handle.fileno()):
            if time.monotonic() >= deadline:
                raise TimeoutError(f"Lock held by another program: {path}")
            time.sleep(0.01)
        try:
            yield
        finally:
            if os.name == "nt":  # elsewhere closing the file is enough
                import msvcrt
                os.lseek(handle.fileno(), 0, os.SEEK_SET)
                try:
                    msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
                except OSError:
                    pass
