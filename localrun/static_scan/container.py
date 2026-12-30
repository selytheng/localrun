"""Archives and disk images (zip, 7z, iso): list the files inside and take out
the ONE file the user picks. 7-Zip reads the archive; nothing is run or mounted.

The file is streamed out of 7-Zip into a path LocalRun chooses, so names inside
the archive never decide where something is written, and a file that unpacks to
more than its listed size (a "zip bomb") is cut off at the limit.
"""

from __future__ import annotations

from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

from localrun.static_scan.filetype import CONTAINER_KINDS, SUPPORTED_EXTENSIONS, file_extension
from localrun.static_scan.tools_run import NO_PASSWORD, parse_7z_list
from localrun.util import proc
from localrun.util.sanitize import safe_filename


class ContainerError(Exception):
    pass


class WrongPassword(ContainerError):
    pass


@dataclass
class Listing:
    path: Path
    entries: list[dict] = field(default_factory=list)     # files only: path, size, encrypted
    password: str = ""                                    # the one that opened an encrypted file list


def _password_problem(text: str) -> bool:
    low = text.lower()
    return "wrong password" in low or "encrypted archive" in low


def usable(entry: dict) -> bool:
    """Judged by the name only; the real type is checked after the file is taken out."""
    return file_extension(entry["path"]) in SUPPORTED_EXTENSIONS


def _order(entry: dict) -> tuple:
    ext = file_extension(entry["path"])
    return (not usable(entry), ext in CONTAINER_KINDS, entry["path"].lower())


def list_files(seven_zip: str, archive: str | Path, passwords: list[str], timeout: float) -> Listing:
    """Files in the archive, the ones LocalRun can analyze first. passwords are
    tried when the list itself is encrypted; WrongPassword if none works."""
    for pw in [NO_PASSWORD, *passwords]:
        res = proc.run([seven_zip, "l", "-slt", "-sccUTF-8", f"-p{pw}", "--", str(archive)], timeout=timeout)
        if res.started and not res.timed_out and res.returncode in (0, 1):
            files = [e for e in parse_7z_list(res.stdout) if not e["folder"]]
            return Listing(Path(archive), sorted(files, key=_order), "" if pw == NO_PASSWORD else pw)
        if not _password_problem(res.output):
            raise ContainerError(f"7-Zip could not read the archive.\n{res.describe_failure()[-800:]}")
    raise WrongPassword("The file list of this archive is protected with a password.")


def extract_file(seven_zip: str, listing: Listing, entry: dict, passwords: list[str], dest_dir: str | Path,
                 max_size_mb: int, timeout: float) -> Path:
    """Take one file out of the archive. Returns its path in dest_dir."""
    name = entry["path"]
    if Counter(e["path"] for e in listing.entries)[name] > 1:
        raise ContainerError(f"The archive holds more than one file named {name!r}. Unpack it by hand and select the "
                             "file you want.")
    limit = max_size_mb * 1024 * 1024
    if entry["size"] > limit:
        raise ContainerError(f"{name} is larger than {max_size_mb} MB (limit in config.yaml).")
    dest_dir = Path(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    out = dest_dir / safe_filename(name)
    tries = [p for p in [listing.password, *passwords] if p] if entry.get("encrypted") else [NO_PASSWORD]
    for pw in tries:
        # -so: write to stdout; -spd: the name is not a wildcard pattern
        res, too_big = proc.run_to_file([seven_zip, "x", "-so", "-spd", "-bd", "-sccUTF-8", f"-p{pw}", f"-i!{name}",
                                         "--", str(listing.path)], out, limit, timeout)
        if too_big:
            out.unlink(missing_ok=True)
            raise ContainerError(f"{name} unpacks to more than {max_size_mb} MB (limit in config.yaml).")
        if res.ok and (out.stat().st_size or not entry["size"]):
            return out
        out.unlink(missing_ok=True)
        if not (entry.get("encrypted") and res.started and not res.timed_out):
            raise ContainerError(f"7-Zip could not take {name} out of the archive.\n{res.describe_failure()[-800:]}")
        # an encrypted file that fails to unpack: with old zip encryption a wrong
        # password shows up only as damaged data, so try the next password
    raise WrongPassword(f"{name} is protected with a password.")
