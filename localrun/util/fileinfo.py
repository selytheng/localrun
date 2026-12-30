"""File helpers: hashes and Windows file version resources."""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path


def sha256_file(path: str | Path, chunk: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(chunk), b""):
            h.update(block)
    return h.hexdigest()


def get_file_version(path: str | Path) -> str | None:
    """Return the FileVersion from a PE version resource, or None."""
    if sys.platform != "win32":
        return None
    try:
        import win32api  # type: ignore

        info = win32api.GetFileVersionInfo(str(path), "\\")
        ms, ls = info["FileVersionMS"], info["FileVersionLS"]
        return f"{ms >> 16}.{ms & 0xFFFF}.{ls >> 16}.{ls & 0xFFFF}"
    except Exception:
        return None
