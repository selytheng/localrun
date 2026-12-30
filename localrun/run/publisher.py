"""Which files written during the run are signed by the sample's own publisher?

An ordinary signed installer writes programs, runs one of them and adds a
service. Those actions get fewer points (signed_severity in run_rules.yaml),
but only for files that pass every check here:

- the sample itself had a valid Authenticode signature BEFORE the run,
- the file has a valid signature with the same publisher (CN and O),
- the file is the one that ran: its SHA256 equals the one Sysmon logged,
- the sample did not add a certificate to a Windows certificate store.

Anything unsigned, unknown or unreadable is left out and scores as usual.
A shortcut (.lnk) cannot be signed, so it counts as the program it points to.
Files deleted during the run are read from the Sysmon archive folder.
"""

from __future__ import annotations

import hashlib
import re
import shutil
import tempfile
from pathlib import Path, PureWindowsPath
from typing import Callable

from localrun.run.dropped import SHA256_RE, _robocopy, archive_dir_from
from localrun.static_scan.lnk import parse_lnk
from localrun.static_scan.tools_run import PRINT_ASCII_JSON
from localrun.util import proc

# Files that can carry an Authenticode signature (a subset of rule run_dropped_executable).
SIGNABLE = (".exe", ".dll", ".scr", ".sys", ".com", ".cpl", ".ocx", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
            ".msi")
CERT_STORE_RE = re.compile(r"(?i)\\SystemCertificates\\[^\\]+\\Certificates\\")

BATCH_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$paths = [IO.File]::ReadAllLines('{list_file}', [Text.Encoding]::UTF8)
$out = foreach ($p in $paths) {{
  try {{
    $s = Get-AuthenticodeSignature -LiteralPath $p
    $c = $s.SignerCertificate
    [pscustomobject]@{{ Status = [string]$s.Status; Signer = $(if ($c) {{ [string]$c.Subject }} else {{ '' }}) }}
  }} catch {{ [pscustomobject]@{{ Status = 'Error'; Signer = '' }} }}
}}
$json = ConvertTo-Json -Compress -InputObject @($out)
""" + PRINT_ASCII_JSON


def publisher_of(sig: dict | None) -> tuple[str, str] | None:
    """(CN, O) of a valid signature, or None. Quoted values ('O="A, Inc."') are supported."""
    if not sig or sig.get("Status") != "Valid":
        return None
    parts: dict[str, str] = {}
    for m in re.finditer(r'(?:^|,\s*)([A-Za-z0-9.]+)=("(?:[^"]|"")*"|[^,]*)', sig.get("Signer") or ""):
        value = m.group(2).strip()
        if value.startswith('"'):
            value = value[1:-1].replace('""', '"')
        parts.setdefault(m.group(1).upper(), value.strip())
    cn = parts.get("CN", "")
    return (cn, parts.get("O", "")) if cn else None


def run_signatures(paths: list[Path], timeout: float) -> dict[str, dict]:
    """Authenticode status of many files with one PowerShell call: {path: {Status, Signer}}."""
    if not paths:
        return {}
    with tempfile.TemporaryDirectory(prefix="localrun_sig_") as tmp:
        listing = Path(tmp) / "files.txt"
        listing.write_text("\n".join(str(p) for p in paths), encoding="utf-8")
        data, res = proc.powershell_json(BATCH_SCRIPT.format(list_file=str(listing).replace("'", "''")), timeout)
    if data is None:
        raise RuntimeError("the signature check timed out" if res.timed_out else res.describe_failure()[:400])
    rows = proc.as_list(data)
    if len(rows) != len(paths):
        raise RuntimeError(f"PowerShell returned {len(rows)} results for {len(paths)} files")
    return {str(p): row for p, row in zip(paths, rows)}


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
    return h.hexdigest()


def _logged_hash(ev) -> str:
    m = SHA256_RE.search(ev.get("Hashes"))
    return m.group(1).lower() if m else ""


def trusted_files(cfg, events: list, sample_signature: dict | None, stage: Path, log_fn=print, max_files: int = 1500,
                  signatures: Callable = run_signatures) -> tuple[dict[str, str], str]:
    """({path in lower case: publisher}, problem text or ''). events: Sample-side Classified events."""
    publisher = publisher_of(sample_signature)
    if publisher is None:
        return {}, ""
    written: dict[str, str] = {}             # lower case -> path as logged
    ran: dict[str, set[str]] = {}            # lower case -> SHA256 of the program when it started / was loaded
    archived: dict[str, str] = {}            # lower case -> SHA256 in the Sysmon archive
    for c in events:
        ev = c.event
        target = ev.get("TargetFilename")
        if ev.event_id == 13 and CERT_STORE_RE.search(ev.get("TargetObject")):
            log_fn("The sample changed a Windows certificate store: signatures of its files are not trusted.")
            return {}, ""
        if ev.event_id == 11 and target:
            written[target.lower()] = target
            archived.pop(target.lower(), None)
        elif ev.event_id == 23 and ev.get("Archived").lower() == "true" and target:
            archived[target.lower()] = _logged_hash(ev)
        elif ev.event_id == 1 and ev.get("Image"):
            ran.setdefault(ev.get("Image").lower(), set()).add(_logged_hash(ev))
        elif ev.event_id == 7 and ev.get("ImageLoaded"):
            ran.setdefault(ev.get("ImageLoaded").lower(), set()).add(_logged_hash(ev))
    wanted = [k for k in written if k.endswith(SIGNABLE)]
    if not wanted:
        return {}, ""
    log_fn(f"Checking the signatures of {min(len(wanted), max_files)} file(s) written by the sample "
           f"(sample signed by {publisher[0]})...")
    problem = f"Signatures: only the first {max_files} of {len(wanted)} written files were checked." \
        if len(wanted) > max_files else ""
    copies: dict[str, Path] = {}
    trusted: dict[str, str] = {}
    timeout = cfg.timeout("signature")
    try:
        for key in wanted[:max_files]:
            path = Path(written[key])
            if path.is_file():
                copies[key] = path
            elif archived.get(key):
                stage.mkdir(parents=True, exist_ok=True)
                name = f"{archived[key]}{PureWindowsPath(written[key]).suffix}"
                got = [stage / name] if (stage / name).is_file() else [
                    p.rename(stage / name) if p.name != name else p
                    for p in _robocopy(archive_dir_from(cfg), f"*{archived[key]}*", stage, timeout)[:1]]
                if got:
                    copies[key] = got[0]
        sigs = signatures(list(dict.fromkeys(copies.values())), max(timeout, len(copies)))
        for key, path in copies.items():
            if publisher_of(sigs.get(str(path))) != publisher:
                continue
            if key in ran and ran[key] != {_sha256(path)}:
                continue                     # another file ran under this name, or its hash is unknown
            trusted[key] = publisher[0]
    except Exception as exc:  # noqa: BLE001 - without signatures everything scores as usual
        return {}, f"The signatures of written files could not be checked ({exc}): no points were reduced."
    finally:
        if stage.exists():
            shutil.rmtree(stage, ignore_errors=True)
    for key, path in written.items():
        if key.endswith(".lnk") and Path(path).is_file():
            try:
                target = parse_lnk(Path(path).read_bytes()).target.lower()
            except Exception:  # noqa: BLE001 - an unreadable shortcut is not trusted
                continue
            if target in trusted:
                trusted[key] = publisher[0]
    log_fn(f"{len(trusted)} written file(s) are signed by the sample's own publisher.")
    return trusted, problem


__all__ = ["trusted_files", "publisher_of", "run_signatures"]
