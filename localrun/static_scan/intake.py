"""Copy the selected sample into a working folder under the user profile.

The sample is never run from its original place. The copy keeps the
original (cleaned) file name. If the extension does not match the real type,
the correct extension is appended (invoice.pdf -> invoice.pdf.exe) so the
original name stays visible and Windows treats the file correctly.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import os
from dataclasses import dataclass
from pathlib import Path

from localrun.static_scan.filetype import SCRIPT_EXTENSIONS, TypeCheck, check_extension, detect_type
from localrun.util import proc
from localrun.util.sanitize import safe_filename


class IntakeError(Exception):
    pass


@dataclass
class Intake:
    original_path: Path
    working_dir: Path
    working_path: Path
    safe_name: str
    size: int
    sha256: str
    type_check: TypeCheck
    container: str = ""      # "C:\\x\\mail.zip > a\\b.exe" when the file came out of an archive

    @property
    def shown_path(self) -> str:
        return self.container or str(self.original_path)


def inspect(src: str | Path, max_size_mb: int = 512) -> TypeCheck:
    """Validate the file and detect its type, without copying it."""
    p = Path(src)
    if not p.is_file():
        raise IntakeError(f"Not a file: {p}")
    size = p.stat().st_size
    if size == 0:
        raise IntakeError("The file is empty.")
    if size > max_size_mb * 1024 * 1024:
        raise IntakeError(f"The file is larger than {max_size_mb} MB (limit in config.yaml).")
    return check_extension(p.name, detect_type(p))


def working_name(original_name: str, effective_type: str) -> str:
    name = safe_filename(original_name)
    stem_ext = name.rpartition(".")[2].lower() if "." in name else ""
    if stem_ext != effective_type:
        name = safe_filename(f"{name}.{effective_type}")
    return name


def _copy_and_hash(src: Path, dst: Path) -> str:
    """Byte copy (no alternate data streams, no metadata) while hashing."""
    h = hashlib.sha256()
    with open(src, "rb") as fin, open(dst, "xb") as fout:
        for block in iter(lambda: fin.read(1024 * 1024), b""):
            h.update(block)
            fout.write(block)
    return h.hexdigest()


def _hash(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def prepare_sample(src: str | Path, work_root: str | Path, type_check: TypeCheck,
                   chosen_script_type: str | None = None, now: dt.datetime | None = None,
                   container: str = "") -> Intake:
    src = Path(src)
    if not type_check.accepted:
        raise IntakeError(type_check.rejected_reason or "Unsupported file.")
    if type_check.is_container:
        raise IntakeError("Choose a file inside the archive first.")
    effective = type_check.effective_type
    if type_check.needs_script_choice:
        if chosen_script_type not in SCRIPT_EXTENSIONS:
            raise IntakeError(f"Choose a script type ({', '.join(SCRIPT_EXTENSIONS)}).")
        effective = chosen_script_type
        type_check.effective_type = effective
        type_check.needs_script_choice = False
    assert effective

    root = Path(proc.expand_env(str(work_root)))
    stamp = (now or dt.datetime.now()).strftime("%Y%m%d%H%M%S")
    name = working_name(src.name, effective)
    folder = root / f"{stamp}-{safe_filename(Path(name).stem, max_len=40)}"
    n = 1
    while folder.exists():
        n += 1
        folder = root / f"{stamp}-{safe_filename(Path(name).stem, max_len=40)}-{n}"
    folder.mkdir(parents=True)
    dst = folder / name

    copied_hash = _copy_and_hash(src, dst)
    if _hash(src) != copied_hash or _hash(dst) != copied_hash:
        raise IntakeError("The copy does not match the original (file changed while copying?).")
    return Intake(original_path=src, working_dir=folder, working_path=dst, safe_name=name,
                  size=os.path.getsize(dst), sha256=copied_hash, type_check=type_check, container=container)
