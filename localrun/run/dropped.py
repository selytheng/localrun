"""Dropped files: copies go ONLY into a password-protected zip (7-Zip, AES-256, password "infected").

- Files the sample created that still exist at Stop are copied.
- Files the sample deleted during the run come from the Sysmon archive folder
  (event 23). That folder is readable only by SYSTEM, so LocalRun copies from
  it with robocopy in backup mode (/B, Administrator).
"""

from __future__ import annotations

import hashlib
import json
import re
import shutil
from dataclasses import dataclass, field
from pathlib import Path, PureWindowsPath

from localrun.util import proc
from localrun.util.sanitize import safe_filename

SHA256_RE = re.compile(r"(?i)SHA256=([0-9a-f]{64})")


@dataclass
class DropCandidate:
    path: str
    how: str                    # "exists at Stop" / "deleted, archived by Sysmon"
    process: str = ""
    sha256: str = ""            # from Sysmon (archived files)


@dataclass
class DropResult:
    saved: list[dict] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    zip_path: str = ""
    error: str = ""

    def to_dict(self) -> dict:
        return dict(self.__dict__)


def candidates(classified: list, archive_enabled: bool = True) -> list[DropCandidate]:
    """From Sample-side events: 11 (file created) and 23 (deleted, archived).
    The latest state of each path wins."""
    by_path: dict[str, DropCandidate] = {}
    for c in classified:
        ev = c.event
        target = ev.get("TargetFilename")
        if not target:
            continue
        key = target.lower()
        if ev.event_id == 11:
            by_path[key] = DropCandidate(target, "exists at Stop", c.process)
        elif ev.event_id == 23 and archive_enabled and ev.get("Archived").lower() == "true":
            m = SHA256_RE.search(ev.get("Hashes"))
            by_path[key] = DropCandidate(target, "deleted, archived by Sysmon", c.process, m.group(1) if m else "")
        elif ev.event_id in (23, 26) and key in by_path and by_path[key].how == "exists at Stop":
            by_path[key] = DropCandidate(target, "deleted, no copy", c.process)
    return list(by_path.values())


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _robocopy(src_dir: str, pattern: str, dst_dir: Path, timeout: float) -> list[Path]:
    before = set(dst_dir.iterdir())
    res = proc.run(["robocopy", src_dir, str(dst_dir), pattern, "/B", "/R:0", "/W:0", "/NP", "/NJH", "/NJS",
                    "/NFL", "/NDL"], timeout=timeout)
    if res.returncode is None or res.returncode >= 8:
        return []
    return [p for p in dst_dir.iterdir() if p not in before]


def save_dropped(items: list[DropCandidate], run_dir: Path, seven_zip: str, archive_dir: str,
                 password: str = "infected", max_files: int = 500, max_total_mb: int = 512,
                 timeout: float = 300) -> DropResult:
    result = DropResult()
    stage = run_dir / "_dropped_staging"
    if stage.exists():
        shutil.rmtree(stage, ignore_errors=True)
    stage.mkdir(parents=True)
    total = 0
    try:
        for n, item in enumerate(items, 1):
            if len(result.saved) >= max_files:
                result.skipped.append(f"{item.path}: limit of {max_files} files reached")
                continue
            name = f"{n:03d}_{safe_filename(PureWindowsPath(item.path).name, max_len=80, default='file')}"
            dst = stage / name
            if item.how == "exists at Stop":
                src = Path(item.path)
                if not src.is_file():
                    result.skipped.append(f"{item.path}: no longer exists at Stop")
                    continue
                size = src.stat().st_size
                if total + size > max_total_mb * 1024 * 1024:
                    result.skipped.append(f"{item.path}: total size limit ({max_total_mb} MB) reached")
                    continue
                try:
                    shutil.copyfile(src, dst)
                except OSError as exc:
                    got = _robocopy(str(src.parent), src.name, stage, timeout)
                    if not got:
                        result.skipped.append(f"{item.path}: copy failed ({exc})")
                        continue
                    got[0].rename(dst)
            elif item.how == "deleted, archived by Sysmon":
                if not item.sha256:
                    result.skipped.append(f"{item.path}: deleted; Sysmon event has no SHA256")
                    continue
                got = _robocopy(archive_dir, f"*{item.sha256}*", stage, timeout)
                if not got:
                    result.skipped.append(f"{item.path}: deleted; not found in the Sysmon archive {archive_dir}")
                    continue
                got[0].rename(dst)
                for extra in got[1:]:
                    extra.unlink()
            else:
                result.skipped.append(f"{item.path}: {item.how}")
                continue
            total += dst.stat().st_size
            result.saved.append({"original_path": item.path, "how": item.how, "process": item.process,
                                 "zip_name": name, "size": dst.stat().st_size, "sha256": _sha256(dst)})
        manifest = run_dir / "dropped_files.json"
        manifest.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
        if result.saved:
            zip_path = run_dir / "dropped_files.zip"
            res = proc.run([seven_zip, "a", "-tzip", "-mem=AES256", f"-p{password}", "-y", str(zip_path),
                            str(stage / "*")], timeout=timeout)
            if not res.ok:
                result.error = "7-Zip could not create the zip: " + res.describe_failure()[:500]
            else:
                result.zip_path = str(zip_path)
            manifest.write_text(json.dumps(result.to_dict(), indent=2), encoding="utf-8")
    finally:
        shutil.rmtree(stage, ignore_errors=True)
        if stage.exists():
            result.error = (result.error + "\n" if result.error else "") + (
                f"Could not delete the plain copies in {stage}: delete this folder by hand.")
    return result


def archive_dir_from(cfg) -> str:
    return proc.expand_env(str(cfg.get("sysmon", "archive_dir", default="%SystemDrive%\\LocalRunArchive")))
