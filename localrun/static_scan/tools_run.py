"""Run the static analysis tools with timeouts and parse their output.

Each run_* function returns (data, raw_output) or raises ToolError. The
parse_* functions are pure so they can be unit tested with saved output.
"""

from __future__ import annotations

import csv
import json
import os
import re
import sys
from pathlib import Path

from localrun.util import proc


class ToolError(Exception):
    """A tool failed, timed out or printed output LocalRun cannot read."""

    def __init__(self, message: str, timed_out: bool = False):
        super().__init__(message)
        self.timed_out = timed_out


_ANSI = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")


def output_tail(text: str, lines: int = 3) -> str:
    """Last lines a tool printed (progress bars use \\r, colors use ANSI codes)."""
    text = _ANSI.sub("", text or "").replace("\r", "\n")
    kept = [ln.strip() for ln in text.splitlines() if ln.strip()]
    return "\n".join(kept[-lines:])


def _check(res: proc.ProcResult, tool: str, ok_codes=(0,)) -> None:
    if not res.started:
        raise ToolError(f"{tool} could not be started: {res.error}")
    if res.timed_out:
        tail = output_tail(res.stderr) or output_tail(res.stdout)
        last = f"\nLast output before it was stopped:\n{tail}" if tail else ""
        raise ToolError(f"{tool} timed out: {' '.join(res.args)}{last}", timed_out=True)
    if res.returncode not in ok_codes:
        raise ToolError(f"{tool} failed (exit code {res.returncode}):\n{res.output.strip()[-2000:]}")


def _json_from(text: str, tool: str):
    """Tools may print warnings before the JSON document."""
    start = text.find("{")
    if start < 0:
        raise ToolError(f"{tool} printed no JSON:\n{text.strip()[-1500:]}")
    try:
        return json.loads(text[start:])
    except json.JSONDecodeError as exc:
        raise ToolError(f"{tool} printed JSON that cannot be read ({exc}).") from exc


# --------------------------------------------------------------------------
# capa
# --------------------------------------------------------------------------


def parse_capa(doc: dict) -> dict:
    rules = []
    for name, r in (doc.get("rules") or {}).items():
        meta = r.get("meta") or {}
        attack = [a.get("id") for a in meta.get("attack") or [] if a.get("id")]
        mbc = [m.get("id") for m in meta.get("mbc") or [] if m.get("id")]
        matches = r.get("matches")
        rules.append({"name": meta.get("name", name), "namespace": meta.get("namespace") or "",
                      "attack": attack, "mbc": mbc,
                      "matches": len(matches) if isinstance(matches, (list, dict)) else 0})
    rules.sort(key=lambda x: (x["namespace"], x["name"]))
    fmt = ((doc.get("meta") or {}).get("analysis") or {}).get("format", "")
    return {"rules": rules, "format": fmt, "version": (doc.get("meta") or {}).get("version", "")}


def run_capa(exe: str, sample: Path, timeout: int) -> tuple[dict, str]:
    res = proc.run([exe, "-j", str(sample)], timeout=timeout)
    _check(res, "capa")
    return parse_capa(_json_from(res.stdout, "capa")), res.stdout


# --------------------------------------------------------------------------
# FLOSS
# --------------------------------------------------------------------------


def parse_floss(doc: dict, max_static: int = 200000) -> dict:
    s = doc.get("strings") or {}

    def items(key, loc_key):
        out = []
        for x in s.get(key) or []:
            loc = x.get(loc_key)
            if loc is None:
                loc = x.get("function") or x.get("address") or x.get("offset")
            out.append({"string": x.get("string", ""), "location": loc})
        return out

    return {
        "static": items("static_strings", "offset")[:max_static],
        "stack": items("stack_strings", "function"),
        "tight": items("tight_strings", "function"),
        "decoded": items("decoded_strings", "address"),
        "language": (doc.get("metadata") or {}).get("language", ""),
        "version": (doc.get("metadata") or {}).get("version", ""),
    }


def floss_args(exe: str, sample: Path, quick: bool = False) -> list[str]:
    # -L: FLOSS refuses files over 16 MB without it.
    # quick: static strings only; skips the slow code analysis (no stack, tight or decoded strings).
    return [exe, "-j", "-L", *(["--only", "static"] if quick else []), "--", str(sample)]


def run_floss(exe: str, sample: Path, timeout: int, quick: bool = False) -> tuple[dict, str]:
    res = proc.run(floss_args(exe, sample, quick), timeout=timeout)
    _check(res, "FLOSS")
    data = parse_floss(_json_from(res.stdout, "FLOSS"))
    data["quick"] = quick
    return data, res.stdout


# --------------------------------------------------------------------------
# Detect It Easy
# --------------------------------------------------------------------------

PACKER_TYPES = {"packer", "protector", "cryptor", "joiner"}


def parse_die(doc: dict) -> dict:
    found = []

    def walk(node):
        if isinstance(node, dict):
            if "type" in node and "name" in node and "string" in node:
                found.append({"type": str(node.get("type", "")), "name": str(node.get("name", "")),
                              "version": str(node.get("version", "")), "string": str(node.get("string", ""))})
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)

    walk(doc)
    filetypes = [d.get("filetype", "") for d in doc.get("detects", []) if isinstance(d, dict)]
    packers = [f for f in found if f["type"].lower() in PACKER_TYPES]
    return {"filetypes": filetypes, "detections": found, "packers": packers}


def run_die(exe: str, sample: Path, timeout: int, extra_args=()) -> tuple[dict, str]:
    res = proc.run([exe, "-j", *extra_args, str(sample)], timeout=timeout)
    _check(res, "Detect It Easy")
    return parse_die(_json_from(res.stdout, "Detect It Easy")), res.stdout


# --------------------------------------------------------------------------
# pdfid
# --------------------------------------------------------------------------


def run_pdfid(script: str, sample: Path, timeout: int) -> str:
    args = [sys.executable, script, str(sample)] if script.lower().endswith(".py") else [script, str(sample)]
    res = proc.run(args, timeout=timeout)
    _check(res, "pdfid")
    if "PDF Header" not in res.stdout and "Not a PDF" not in res.stdout:
        raise ToolError(f"pdfid printed unexpected output:\n{res.output.strip()[-1500:]}")
    return res.stdout


# --------------------------------------------------------------------------
# LECmd
# --------------------------------------------------------------------------

LECMD_FIELDS = {
    "target": ("LocalPath", "TargetIDAbsolutePath", "NetworkPath", "CommonPath", "RelativePath"),
    "arguments": ("Arguments",),
    "working_dir": ("WorkingDirectory",),
    "relative_path": ("RelativePath",),
    "icon_location": ("IconLocation",),
    "name": ("Name",),
}


def parse_lecmd_csv(text: str) -> dict:
    rows = list(csv.DictReader(text.splitlines()))
    if not rows:
        raise ToolError("LECmd wrote an empty CSV file.")
    row = rows[0]
    out = {"columns": list(row.keys())}
    for key, cols in LECMD_FIELDS.items():
        out[key] = next((row[c] for c in cols if row.get(c)), "")
    return out


def run_lecmd(exe: str, sample: Path, timeout: int, out_dir: Path) -> tuple[dict, str]:
    out_dir.mkdir(parents=True, exist_ok=True)
    res = proc.run([exe, "-f", str(sample), "--csv", str(out_dir), "--csvf", "lecmd.csv", "-q"], timeout=timeout)
    _check(res, "LECmd")
    csv_files = sorted(out_dir.glob("*.csv"))
    if not csv_files:
        raise ToolError(f"LECmd wrote no CSV file.\n{res.output.strip()[-1500:]}")
    text = csv_files[0].read_text(encoding="utf-8-sig", errors="replace")
    return parse_lecmd_csv(text), res.output


# --------------------------------------------------------------------------
# 7-Zip (msi / msix contents)
# --------------------------------------------------------------------------


# A dummy password: an encrypted archive then fails instead of waiting for one to be typed.
NO_PASSWORD = "LocalRun-no-password"


def parse_7z_list(text: str) -> list[dict]:
    """Parse `7z l -slt`. Entries come after the '----------' line."""
    text = text.replace("\r\n", "\n")          # otherwise every name would end with \r
    if "----------" not in text:
        return []
    body = text.split("----------", 1)[1]
    entries = []
    for block in re.split(r"\n\s*\n", body):
        fields = dict(re.findall(r"^(\w[\w ]*?) = (.*)$", block, re.MULTILINE))
        if "Path" in fields:
            entries.append({"path": fields["Path"], "size": int(fields.get("Size") or 0),
                            "folder": fields.get("Folder") == "+" or "D" in fields.get("Attributes", ""),
                            "encrypted": fields.get("Encrypted") == "+"})
    return entries


def parse_7z_types(text: str) -> list[str]:
    """Archive formats 7-Zip found, outermost first, in lower case. An NSIS
    installer gives ['pe', 'nsis']; a normal program gives ['pe']."""
    header = text.replace("\r\n", "\n").split("\n----------", 1)[0]
    return [t.strip().lower() for t in re.findall(r"^Type = (.+)$", header, re.MULTILINE)]


def run_7z_list(exe: str, archive: Path, timeout: int) -> tuple[list[str], list[dict]]:
    """(formats, entries)"""
    res = proc.run([exe, "l", "-slt", "-sccUTF-8", f"-p{NO_PASSWORD}", str(archive)], timeout=timeout)
    _check(res, "7-Zip", ok_codes=(0, 1))
    return parse_7z_types(res.stdout), parse_7z_list(res.stdout)


def run_7z_extract(exe: str, archive: Path, out_dir: Path, timeout: int) -> str:
    out_dir.mkdir(parents=True, exist_ok=True)
    res = proc.run([exe, "x", "-y", f"-p{NO_PASSWORD}", f"-o{out_dir}", str(archive)], timeout=timeout)
    _check(res, "7-Zip", ok_codes=(0, 1))
    return res.output


# --------------------------------------------------------------------------
# Authenticode signature (Windows PowerShell)
# --------------------------------------------------------------------------

# Windows PowerShell prints in the console code page, which turns other letters into "?". The JSON is
# made pure ASCII (\uXXXX escapes) so names in any language arrive unchanged. For str.format().
PRINT_ASCII_JSON = (r"[regex]::Replace($json, '[^\x20-\x7e]', "
                    r"{{ '\u{{0:x4}}' -f [int][char]$args[0].Value }})")

SIGNATURE_SCRIPT = r"""
$ErrorActionPreference = 'Stop'
$s = Get-AuthenticodeSignature -LiteralPath '{path}'
$json = [pscustomobject]@{{
  Status = [string]$s.Status
  StatusMessage = [string]$s.StatusMessage
  SignatureType = [string]$s.SignatureType
  Signer = if ($s.SignerCertificate) {{ [string]$s.SignerCertificate.Subject }} else {{ $null }}
  Issuer = if ($s.SignerCertificate) {{ [string]$s.SignerCertificate.Issuer }} else {{ $null }}
  Thumbprint = if ($s.SignerCertificate) {{ [string]$s.SignerCertificate.Thumbprint }} else {{ $null }}
  NotAfter = if ($s.SignerCertificate) {{ $s.SignerCertificate.NotAfter.ToString('yyyy-MM-dd') }} else {{ $null }}
  TimeStamper = if ($s.TimeStamperCertificate) {{ [string]$s.TimeStamperCertificate.Subject }} else {{ $null }}
}} | ConvertTo-Json -Compress
""" + PRINT_ASCII_JSON


def run_signature(sample: Path, timeout: int) -> dict:
    if sys.platform != "win32":
        raise ToolError("The Authenticode check needs Windows PowerShell.")
    script = SIGNATURE_SCRIPT.format(path=str(sample).replace("'", "''"))
    data, res = proc.powershell_json(script, timeout=timeout)
    if data is None:
        if res.timed_out:
            raise ToolError("Signature check timed out.", timed_out=True)
        raise ToolError("Signature check failed:\n" + res.describe_failure())
    return data


def signature_summary(sig: dict) -> tuple[str, str]:
    """Returns (state, text). state: valid / unsigned / invalid."""
    status = (sig or {}).get("Status", "")
    if status == "Valid":
        return "valid", f"Valid ({sig.get('SignatureType')}) - {sig.get('Signer')}"
    if status == "NotSigned":
        return "unsigned", "Not signed"
    return "invalid", f"{status}: {sig.get('StatusMessage', '')} - signer {sig.get('Signer') or 'unknown'}"


def tool_ok(path: str | None) -> bool:
    return bool(path) and os.path.isfile(path)
