"""Make file names from sample data safe to use on disk."""

from __future__ import annotations

import re
import unicodedata

_RESERVED = {"CON", "PRN", "AUX", "NUL"} | {f"COM{i}" for i in range(1, 10)} | {
    f"LPT{i}" for i in range(1, 10)
}
_UNSAFE = re.compile(r"[^A-Za-z0-9._-]+")


def safe_filename(name: str, max_len: int = 100, default: str = "sample") -> str:
    """Keep only A-Z a-z 0-9 . _ -  (everything else becomes "_").

    Also removes path parts, Unicode tricks such as right-to-left override,
    trailing dots/spaces, and Windows reserved device names. The last
    extension is preserved.
    """
    name = name.replace("\\", "/").split("/")[-1]
    name = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode("ascii")
    name = _UNSAFE.sub("_", name)
    name = re.sub(r"_+", "_", name)
    name = re.sub(r"\.{2,}", ".", name)
    name = name.strip(" ._-")

    stem, dot, ext = name.rpartition(".")
    if not dot:
        stem, ext = name, ""
    stem = stem.strip(" ._-")
    ext = ext[:16]
    if not stem:
        stem = default
    if stem.split(".")[0].upper() in _RESERVED:
        stem = "_" + stem

    suffix = f".{ext}" if ext else ""
    room = max(1, max_len - len(suffix))
    return stem[:room] + suffix
