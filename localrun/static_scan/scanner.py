"""Static scan (STEP 3): run every step that applies to the file type, in
parallel, each with a timeout. Nothing here executes the sample.

Retry reruns only the failed steps, optionally with raised timeouts.
"""

from __future__ import annotations

import concurrent.futures as cf
import dataclasses
import datetime as dt
import hashlib
import json
import logging
import mmap
import os
import shutil
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from localrun import paths
from localrun.checks.models import CheckReport
from localrun.checks.tools import find_tool
from localrun.checks.yara_rules import YARA_EXTERNALS, compile_files, rule_files
from localrun.detection.scoring import ScoringConfig
from localrun.detection.static_rules import StaticRules
from localrun.evasion.engine import EvasionConfig
from localrun.static_scan import lnk as lnkmod
from localrun.static_scan import office as officemod
from localrun.static_scan import pdf as pdfmod
from localrun.static_scan import scripts as scriptmod
from localrun.static_scan import tools_run
from localrun.static_scan.analysis import FAILED, OK, SKIPPED, StaticAnalysis, StepResult, analyze
from localrun.static_scan.filetype import (BINARY_KINDS, OFFICE_KINDS, SCRIPT_EXTENSIONS, _looks_like_text, detect_type,
                                           file_extension)
from localrun.static_scan.pe_info import analyze_pe, code_size
from localrun.static_scan.textutil import FoundString, extract_strings, file_entropy
from localrun.util import proc

log = logging.getLogger(__name__)

PE_KINDS = ("exe", "dll")
PACKAGE_KINDS = ("msi", "msix")
ALL = None  # every kind


@dataclass
class StepDef:
    id: str
    name: str
    kinds: tuple | None
    fn: Callable
    timeout_key: str
    tool: str | None = None    # tool id in tools.yaml (path comes from the startup checks)


@dataclass
class ScanContext:
    sample: Path
    kind: str
    out_dir: Path
    tool_paths: dict[str, str]
    cfg: object
    original_name: str
    quick: bool = False      # quick scan: capa skipped, FLOSS static strings only

    def tool(self, tool_id: str) -> str:
        path = self.tool_paths.get(tool_id)
        if not path:
            raise tools_run.ToolError(f"{tool_id} is not Ready in the startup checks.")
        return path


# --------------------------------------------------------------------------
# YARA rules (compiled once per process)
# --------------------------------------------------------------------------

_yara_lock = threading.Lock()
_yara_cache: dict[tuple, object] = {}


def _compiled(files: list[Path]):
    key = tuple((str(f), f.stat().st_mtime) for f in files)
    with _yara_lock:
        if key not in _yara_cache:
            if len(_yara_cache) > 4:
                _yara_cache.clear()
            _yara_cache[key] = compile_files(files)[0]
        return _yara_cache[key]


def forge_rules(cfg):
    folder = paths.resolve_app_path(cfg.get("yara", "ruleset_dir", default="rules/yara/forge"))
    files = rule_files(folder)
    if not files:
        raise tools_run.ToolError(f"No YARA rule files in {folder}.")
    return _compiled(files)


def evasion_rules(cfg):
    path = paths.resolve_app_path(cfg.get("yara", "evasion_rules", default="rules/yara/evasion.yar"))
    if not path.is_file():
        raise tools_run.ToolError(f"{path} is missing.")
    return _compiled([path])


def _show_bytes(data: bytes, limit: int = 80) -> str:
    data = data[:limit]
    if data and all(32 <= b < 127 for b in data):
        return data.decode("ascii")
    if len(data) > 1 and data[1::2] == b"\x00" * (len(data) // 2) and all(32 <= b < 127 for b in data[::2]):
        return data[::2].decode("ascii") + "  (UTF-16)"
    return data.hex(" ")


def yara_scan(rules, path: Path, timeout: int, label: str, kind: str = "") -> list[dict]:
    ext = path.suffix.lower()
    externals = {**YARA_EXTERNALS, "filename": path.name, "filepath": str(path), "extension": ext,
                 "filetype": kind}
    try:
        matches = rules.match(str(path), externals=externals, timeout=max(1, int(timeout)))
    except Exception as exc:  # noqa: BLE001  yara.TimeoutError / yara.Error
        if "timeout" in type(exc).__name__.lower() or "time" in str(exc).lower():
            raise tools_run.ToolError(f"YARA timed out on {label}.", timed_out=True) from exc
        raise tools_run.ToolError(f"YARA failed on {label}: {exc}") from exc
    out = []
    for m in matches:
        strings = []
        for s in m.strings:
            for inst in s.instances[:3]:
                strings.append(f"{s.identifier} at offset 0x{inst.offset:X}: {_show_bytes(inst.matched_data)}")
                if len(strings) >= 10:
                    break
        out.append({"rule": m.rule, "namespace": m.namespace, "tags": list(m.tags),
                    "meta": {k: v for k, v in (m.meta or {}).items()}, "strings": strings, "file": label})
    return out


# --------------------------------------------------------------------------
# Steps. Each returns serializable data (or objects with to_dict) or raises.
# --------------------------------------------------------------------------


def step_hashes(ctx: ScanContext, timeout: int):
    h = {"md5": hashlib.md5(), "sha1": hashlib.sha1(), "sha256": hashlib.sha256()}
    size, padding, previous = 0, 0, b""
    with open(ctx.sample, "rb") as f:
        for block in iter(lambda: f.read(4 * 1024 * 1024), b""):
            size += len(block)
            for i in range(0, len(block), 65536):      # empty or repeated 64 KB pieces
                piece = block[i:i + 65536]
                if piece == previous or piece.count(piece[:1]) == len(piece):
                    padding += len(piece)
                previous = piece
            for x in h.values():
                x.update(block)
    out = {k: v.hexdigest() for k, v in h.items()}
    out["size"] = size
    out["padding"] = padding
    out["entropy"] = round(file_entropy(ctx.sample), 3)
    return out


class StringList(list):
    not_read = 0      # bytes in the middle of a big file that were not searched


def step_strings(ctx: ScanContext, timeout: int):
    """The start of the file and its end; big files hide their data in the end."""
    mb = 1024 * 1024
    head_max = int(ctx.cfg.get("static_scan", "strings_max_mb", default=64)) * mb
    tail_max = int(ctx.cfg.get("static_scan", "strings_tail_mb", default=16)) * mb
    size = os.path.getsize(ctx.sample)
    with open(ctx.sample, "rb") as f:
        out = StringList(extract_strings(f.read(head_max), min_len=6))
        if size > head_max and tail_max > 0:
            start = max(head_max, size - tail_max)
            out.not_read = start - head_max
            f.seek(start)
            out += [FoundString(s.offset + start, s.text, s.encoding)
                    for s in extract_strings(f.read(tail_max), min_len=6, limit=100000)]
        else:
            out.not_read = max(0, size - head_max)
    return out


def step_yara(ctx: ScanContext, timeout: int):
    rules = forge_rules(ctx.cfg)
    return {"matches": yara_scan(rules, ctx.sample, timeout, ctx.original_name, ctx.kind)}


def step_evasion_yara(ctx: ScanContext, timeout: int):
    rules = evasion_rules(ctx.cfg)
    return {"matches": yara_scan(rules, ctx.sample, timeout, ctx.original_name, ctx.kind)}


def step_signature(ctx: ScanContext, timeout: int):
    sig = tools_run.run_signature(ctx.sample, timeout)
    state, summary = tools_run.signature_summary(sig)
    return {**sig, "state": state, "summary": summary}


def step_pe(ctx: ScanContext, timeout: int):
    try:
        return analyze_pe(ctx.sample)
    except Exception as exc:  # noqa: BLE001  pefile.PEFormatError and damaged files
        raise tools_run.ToolError(f"pefile could not read the program: {exc}") from exc


def step_capa(ctx: ScanContext, timeout: int):
    data, raw = tools_run.run_capa(ctx.tool("capa"), ctx.sample, timeout)
    (ctx.out_dir / "capa.json").write_text(raw, encoding="utf-8")
    return data


def step_floss(ctx: ScanContext, timeout: int):
    data, raw = tools_run.run_floss(ctx.tool("floss"), ctx.sample, timeout, quick=ctx.quick)
    (ctx.out_dir / "floss.json").write_text(raw, encoding="utf-8")
    return data


def step_die(ctx: ScanContext, timeout: int):
    data, raw = tools_run.run_die(ctx.tool("die"), ctx.sample, timeout)
    (ctx.out_dir / "die.json").write_text(raw, encoding="utf-8")
    return data


def step_office(ctx: ScanContext, timeout: int):
    try:
        return officemod.analyze_office(ctx.sample, ctx.kind)
    except Exception as exc:  # noqa: BLE001
        raise tools_run.ToolError(f"oletools could not read the document: {exc}") from exc


def step_pdfid(ctx: ScanContext, timeout: int):
    raw = tools_run.run_pdfid(ctx.tool("pdfid"), ctx.sample, timeout)
    (ctx.out_dir / "pdfid.txt").write_text(raw, encoding="utf-8")
    header, counts = pdfmod.parse_pdfid(raw)
    return {"header": header, "counts": counts}


def step_pdf_streams(ctx: ScanContext, timeout: int):
    max_mb = int(ctx.cfg.get("static_scan", "pdf_max_mb", default=256))
    with open(ctx.sample, "rb") as f:
        data = f.read(max_mb * 1024 * 1024)
    return pdfmod.analyze_streams(data)


def step_lecmd(ctx: ScanContext, timeout: int):
    out = ctx.out_dir / "lecmd"
    shutil.rmtree(out, ignore_errors=True)
    data, _ = tools_run.run_lecmd(ctx.tool("lecmd"), ctx.sample, timeout, out)
    return data


def step_lnk(ctx: ScanContext, timeout: int):
    info = lnkmod.parse_lnk_file(ctx.sample)
    if info.errors and not info.target:
        raise tools_run.ToolError("; ".join(info.errors))
    return info


def step_script(ctx: ScanContext, timeout: int):
    return {"text": scriptmod.read_text(ctx.sample), "type": ctx.kind}


# What 7-Zip calls the formats of self-extracting installers (a plain program is only "pe").
INSTALLER_FORMATS = ("nsis", "7z", "zip", "cab", "rar", "rar5", "compound")
INSTALLER_MARKS = {"inno setup": b"Inno Setup Setup Data (", "nsis": b"\xef\xbe\xad\xdeNullsoftInst"}
# Files in a package that hold the real payload: cabinets, 7z archives and, in programs, an msi.
NESTED_KINDS = {b"MSCF": "cab", b"7z\xbc\xaf": "7z", b"\xd0\xcf\x11\xe0": "msi"}
MAX_NESTING = 3
FIRST_EXTENSIONS = set(BINARY_KINDS + SCRIPT_EXTENSIONS) | {"cab", "7z", "sys", "scr", "com", "cpl", "ocx", "jar", "py",
                                                            "psm1", "reg", "inf", "url"}
LAST_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "bmp", "ico", "svg", "webp", "ttf", "otf", "woff", "woff2", "wav", "mp3",
                   "mp4", "ogg", "avi", "css", "html", "htm", "txt", "md", "rtf", "xml", "json", "po", "mo", "resx",
                   "pdb", "map", "pak", "dat"}


def _rank(name: str, kind: str = "") -> int:
    """0 = program, script or document; 2 = known data; 1 = anything else (names in an msi often have no
    extension, so unknown comes before known data)."""
    if kind in BINARY_KINDS or kind in SCRIPT_EXTENSIONS:
        return 0
    ext = file_extension(name)
    return 2 if ext in LAST_EXTENSIONS else 0 if ext in FIRST_EXTENSIONS else 1


def pick_entries(files: list[dict], max_files: int, max_bytes: int) -> tuple[list[dict], list[dict]]:
    """(files to unpack, files left out): programs and scripts first, up to the limits."""
    taken, left_out, total = [], [], 0
    for e in sorted(files, key=lambda x: _rank(x["path"])):
        if len(taken) < max_files and total + e["size"] <= max_bytes:
            taken.append(e)
            total += e["size"]
        else:
            left_out.append(e)
    return taken, left_out


def installer_by_mark(path: Path) -> str:
    """The kind of an installer that 7-Zip did not recognize, or ""."""
    with open(path, "rb") as f, mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ) as m:
        return next((name for name, mark in INSTALLER_MARKS.items() if m.find(mark) >= 0), "")


def _unpack_inno(ctx: ScanContext, dest: Path, timeout: int, problems: list[str]) -> bool:
    """Inno Setup needs an extra tool (7-Zip cannot read it). True if the files were unpacked."""
    found = {}
    if hasattr(ctx.cfg, "tool_spec"):
        found = {t: find_tool(ctx.cfg, t)[0] for t in ("innounp", "innoextract") if ctx.cfg.tool_spec(t)}
    commands = {"innounp": lambda exe: [exe, "-x", "-b", f"-d{dest}", str(ctx.sample)],
                "innoextract": lambda exe: [exe, "-s", "-d", str(dest), str(ctx.sample)]}
    errors = []
    for tool_id, exe in found.items():
        if not exe:
            continue
        shutil.rmtree(dest, ignore_errors=True)
        dest.mkdir(parents=True)
        res = proc.run(commands[tool_id](exe), timeout=timeout)
        if res.ok and any(p.is_file() for p in dest.rglob("*")):
            return True
        errors.append(f"{tool_id} could not unpack it (is this Inno Setup version too new for it?): "
                      + (tools_run.output_tail(res.output, 1) or "no output"))
    problems.append("This is an Inno Setup installer and its files were not unpacked. "
                    + (" ".join(errors) if errors else "Optional: put innounp or innoextract in the tools folder "
                                                       "(see tools\\README.txt) and scan again."))
    return False


def step_archive(ctx: ScanContext, timeout: int):
    """List and extract an msi / msix or a self-extracting installer with 7-Zip
    (nothing is run), then scan the extracted files with YARA, strings and the
    evasion rules. Over the limits, programs and scripts are taken first."""
    scfg = ctx.cfg.get("static_scan", default={}) or {}
    max_files = int(scfg.get("archive_max_files", 2000))
    max_total = int(scfg.get("archive_max_total_mb", 1024)) * 1024 * 1024
    max_scan = int(scfg.get("archive_max_scanned_files", 500))
    exe = ctx.tool("7zip")
    deadline = time.monotonic() + timeout
    problems: list[str] = []
    is_program = ctx.kind in PE_KINDS

    def remaining() -> int:
        left = int(deadline - time.monotonic())
        if left <= 0:
            raise tools_run.ToolError("Package scan timed out.", timed_out=True)
        return left

    out_root = ctx.out_dir / "extracted"
    shutil.rmtree(out_root, ignore_errors=True)
    result = {"format": ctx.kind, "entries": [], "extracted": [], "problems": problems, "string_entries": [],
              "texts": [], "yara_matches": [], "evasion_matches": []}
    budget = {"files": max_files, "bytes": max_total}
    left_out: list[str] = []
    seen_files = 0

    def extract(archive: Path, dest: Path, label: str, names: list[str] | None = None) -> None:
        args = [exe, "x", "-y", f"-p{tools_run.NO_PASSWORD}", f"-o{dest}"]
        listing = ctx.out_dir / "extract_list.txt"
        if names is not None:
            listing.write_text("\n".join(names), encoding="utf-8")
            args += ["-spd", "-scsUTF-8", f"-i@{listing}"]      # -spd: names are not wildcard patterns
        try:
            res = proc.run([*args, str(archive)], timeout=remaining())
        finally:
            listing.unlink(missing_ok=True)
        if res.timed_out:
            raise tools_run.ToolError(f"7-Zip timed out extracting {label}.", timed_out=True)
        if not res.started:
            raise tools_run.ToolError(f"7-Zip could not be started: {res.error}")
        text = res.output
        if res.returncode in (0, 1):
            if res.returncode == 1:
                problems.append(f"7-Zip reported warnings while extracting {label}.")
            return
        if "Wrong password" in text or "encrypted" in text.lower():
            problems.append(f"{label} is password-protected; its files could not be extracted.")
            return
        message = f"7-Zip could not extract {label} (exit code {res.returncode}):\n{text.strip()[-1500:]}"
        if is_program:     # a damaged or unusual installer: say so, but keep the rest of the scan
            problems.append(message)
            return
        raise tools_run.ToolError(message)

    def unpack(archive: Path, dest: Path, label: str, entries: list[dict]) -> None:
        nonlocal seen_files
        files = [e for e in entries if not e["folder"]]
        seen_files += len(files)
        taken, skipped = pick_entries(files, budget["files"], budget["bytes"])
        budget["files"] -= len(taken)
        budget["bytes"] -= sum(e["size"] for e in taken)
        left_out.extend(e["path"] for e in skipped)
        if taken or not files:
            extract(archive, dest, label, [e["path"] for e in taken] if skipped else None)

    try:
        formats, entries = tools_run.run_7z_list(exe, ctx.sample, remaining())
    except tools_run.ToolError as exc:
        if not is_program or exc.timed_out:
            raise
        formats, entries = [], []           # 7-Zip cannot read it: not an installer it knows
    package = out_root / "package"
    if is_program:
        known = [f for f in formats if f in INSTALLER_FORMATS]
        mark = "" if known else installer_by_mark(ctx.sample)
        if known:
            result["format"] = known[-1]
        elif mark == "inno setup":
            result["format"] = mark
            if not _unpack_inno(ctx, package, remaining(), problems):
                return result
            entries = []
        else:
            result["format"] = mark         # "": a normal program
            if mark:
                problems.append("This is an NSIS installer that this 7-Zip could not unpack, so the files inside were not "
                                "checked. The standalone 7za.exe cannot read NSIS: use 7z.exe together with 7z.dll.")
            return result
    result["entries"] = entries
    if result["format"] != "inno setup":
        unpack(ctx.sample, package, ctx.original_name, entries)
    # Unpack the archives inside (an msi keeps its files in cabinets).
    folders = [package]
    for _level in range(MAX_NESTING):
        found = []
        for folder in folders:
            for p in sorted(folder.rglob("*")):
                if not p.is_file():
                    continue
                try:
                    with open(p, "rb") as f:
                        nested = NESTED_KINDS.get(f.read(4), "")
                    if not nested or (nested == "msi" and (not is_program or detect_type(p).kind != "msi")):
                        continue
                    budget["bytes"] += p.stat().st_size      # only its contents count
                except OSError:
                    continue                                 # reported below
                dest = out_root / ("cab" if nested == "cab" else "inner") / p.name
                n = 1
                while dest.exists():
                    n += 1
                    dest = dest.with_name(f"{p.name}-{n}")
                label = f"{'cabinet' if nested == 'cab' else 'inner archive'} {p.name}"
                try:
                    inner = tools_run.run_7z_list(exe, p, remaining())[1]
                except tools_run.ToolError as exc:
                    if exc.timed_out:
                        raise
                    problems.append(f"7-Zip could not read {label}.")
                    continue
                unpack(p, dest, label, inner)
                found.append(dest)
        folders = [d for d in found if d.exists()]
        if not folders:
            break
    if left_out:
        examples = ", ".join(left_out[:5]) + (", ..." if len(left_out) > 5 else "")
        problems.append(f"{len(left_out)} of {seen_files} files were not unpacked (limits {max_files} files / "
                        f"{max_total // (1024 * 1024)} MB in config.yaml static_scan). Programs and scripts were taken "
                        f"first. Left out: {examples}")

    fr, er = forge_rules(ctx.cfg), evasion_rules(ctx.cfg)
    todo = []
    for p in out_root.rglob("*"):
        if not p.is_file():
            continue
        rel = p.relative_to(out_root).as_posix()
        try:
            info = {"path": rel, "size": p.stat().st_size, "kind": detect_type(p).kind, "sha256": ""}
        except OSError as exc:  # e.g. a path longer than 260 characters
            info = {"path": rel, "size": 0, "kind": "unreadable", "sha256": ""}
            problems.append(f"Could not read extracted file {rel}: {exc}")
        todo.append((_rank(p.name, info["kind"]), rel, p, info))
    todo.sort(key=lambda t: t[:2])
    result["extracted"] = [info for *_, info in todo]
    readable = [t for t in todo if t[3]["kind"] != "unreadable"]
    scanned = 0
    for _r, rel, p, info in readable[:max_scan]:
        label = f"extracted {rel}"
        try:
            remaining()
            h = hashlib.sha256()
            with open(p, "rb") as f:
                head = f.read(64 * 1024 * 1024)
                h.update(head)
                for block in iter(lambda: f.read(4 * 1024 * 1024), b""):
                    h.update(block)
            info["sha256"] = h.hexdigest()
            found_yara = yara_scan(fr, p, remaining(), label, info["kind"])
            result["evasion_matches"] += yara_scan(er, p, remaining(), label, info["kind"])
            result["yara_matches"] += found_yara
        except OSError as exc:
            problems.append(f"Could not read extracted file {rel}: {exc}")
            continue
        except tools_run.ToolError as exc:
            if not exc.timed_out or not scanned:
                raise
            problems.append(f"Time limit reached: {scanned} of {len(readable)} unpacked files were scanned, programs "
                            "and scripts first. Raise \"Timeout x\" and scan again to see the rest.")
            break
        scanned += 1
        if _looks_like_text(head[:4096]) and len(head) <= 8 * 1024 * 1024:
            result["texts"].append((scriptmod.decode_bytes(head), label))
        else:
            for s in extract_strings(head, min_len=6, limit=100000):
                result["string_entries"].append((s.text, f"{label} offset 0x{s.offset:X}"))
                if len(result["string_entries"]) >= 300000:
                    break
    if len(readable) > max_scan and scanned >= max_scan:
        problems.append(f"Only {max_scan} of {len(readable)} unpacked files were scanned, programs and scripts first "
                        "(config.yaml static_scan archive_max_scanned_files).")
    return result


STEPS: list[StepDef] = [
    StepDef("hashes", "Hashes and entropy", ALL, step_hashes, "hashes"),
    StepDef("strings", "Strings, URLs and IPs", ALL, step_strings, "strings"),
    StepDef("yara", "YARA rule set", ALL, step_yara, "yara_scan"),
    StepDef("evasion_yara", "Evasion rules (evasion.yar)", ALL, step_evasion_yara, "yara_scan"),
    StepDef("signature", "Digital signature", PE_KINDS + ("msi",), step_signature, "signature"),
    StepDef("pe", "Program structure (pefile)", PE_KINDS, step_pe, "pe_analysis"),
    StepDef("die", "Detect It Easy", PE_KINDS + PACKAGE_KINDS, step_die, "die", tool="die"),
    StepDef("capa", "capa", PE_KINDS, step_capa, "capa", tool="capa"),
    StepDef("floss", "FLOSS", PE_KINDS, step_floss, "floss", tool="floss"),
    StepDef("archive", "Package / installer contents (7-Zip)", PACKAGE_KINDS + ("exe",), step_archive, "7zip_extract", tool="7zip"),
    StepDef("office", "Macros and auto-run triggers (oletools)", OFFICE_KINDS, step_office, "office_analysis"),
    StepDef("pdfid", "pdfid", ("pdf",), step_pdfid, "pdfid", tool="pdfid"),
    StepDef("pdf_streams", "PDF streams and JavaScript", ("pdf",), step_pdf_streams, "pdf_analysis"),
    StepDef("lecmd", "LECmd", ("lnk",), step_lecmd, "lecmd", tool="lecmd"),
    StepDef("lnk", "Shortcut parser", ("lnk",), step_lnk, "lnk_analysis"),
    StepDef("script", "Script text and encoded commands", SCRIPT_EXTENSIONS, step_script, "script_analysis"),
]


def steps_for(kind: str) -> list[StepDef]:
    return [s for s in STEPS if s.kinds is None or kind in s.kinds]


def tool_paths_from(report: CheckReport | None) -> dict[str, str]:
    out = {}
    if report is None:
        return out
    for r in report.results:
        if r.ready and r.path:
            out[r.id] = r.path
    return out


def summarize(step_id: str, data):
    """Step data for static_scan.json, without the bulky parts (raw tool
    output is saved next to it: capa.json, floss.json, die.json, pdfid.txt)."""
    if data is None:
        return None
    if step_id == "strings":
        return f"{len(data)} strings"
    if step_id == "floss":
        return {k: (len(v) if isinstance(v, list) else v) for k, v in data.items()}
    if step_id == "archive":
        return {k: v for k, v in data.items() if k not in ("string_entries", "texts")} | {
            "string_count": len(data.get("string_entries", [])), "text_files": len(data.get("texts", []))}
    if step_id == "script":
        return {"type": data.get("type"), "characters": len(data.get("text", ""))}
    return data


def _jsonable(obj):
    if dataclasses.is_dataclass(obj):
        return obj.to_dict() if hasattr(obj, "to_dict") else dataclasses.asdict(obj)
    if isinstance(obj, (set, tuple)):
        return list(obj)
    if isinstance(obj, Path):
        return str(obj)
    if isinstance(obj, bytes):
        return obj.hex()
    return str(obj)


class StaticScanner:
    def __init__(self, cfg, intake, report: CheckReport | None, scoring: ScoringConfig | None = None,
                 static_rules: StaticRules | None = None, evasion_cfg: EvasionConfig | None = None):
        self.cfg = cfg
        self.intake = intake
        self.kind = intake.type_check.effective_type
        self.scoring = scoring or ScoringConfig.load()
        self.static_rules = static_rules or StaticRules.load(scoring=self.scoring)
        self.evasion_cfg = evasion_cfg or EvasionConfig.load()
        self.out_dir = Path(intake.working_dir) / "static"
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.ctx = ScanContext(Path(intake.working_path), self.kind, self.out_dir, tool_paths_from(report), cfg,
                               intake.original_path.name)
        self.defs = steps_for(self.kind)
        self.steps: dict[str, StepResult] = {d.id: StepResult(d.id, d.name) for d in self.defs}
        self.timeout_factor = 1.0
        self.analysis: StaticAnalysis | None = None
        self.code_bytes, self.is_dotnet = 0, False
        if self.kind in PE_KINDS:
            try:
                self.code_bytes, self.is_dotnet = code_size(self.ctx.sample)
            except Exception:  # noqa: BLE001  damaged file: the pe step reports it
                self.code_bytes = int(getattr(intake, "size", 0) or 0)
        self.log_lines: list[str] = []
        self._log_lock = threading.Lock()
        self.running = False
        self.run_started: float | None = None
        self.run_seconds = 0.0

    def _log(self, message: str) -> None:
        line = f"{dt.datetime.now().strftime('%H:%M:%S')}  {message}"
        with self._log_lock:
            self.log_lines.append(line)
        log.info("static scan: %s", message)

    def log_text(self) -> str:
        with self._log_lock:
            return "\n".join(self.log_lines)

    # ------------------------------------------------------------ code size
    def _code_cfg(self, key: str, default: float) -> float:
        return float(self.cfg.get("code_analysis", key, default=default))

    @property
    def code_mb(self) -> float:
        return self.code_bytes / (1024 * 1024)

    @property
    def slow_code_analysis(self) -> bool:
        """capa and FLOSS use vivisect for native programs (not for .NET)."""
        return self.kind in PE_KINDS and not self.is_dotnet

    def estimate_seconds(self) -> float:
        """Rough time capa / FLOSS need for full analysis (they run side by side)."""
        if not self.slow_code_analysis:
            return 0.0
        return self._code_cfg("seconds_per_mb", 600) * self.code_mb

    def should_ask_quick(self) -> bool:
        return self.estimate_seconds() > 60 * self._code_cfg("ask_above_minutes", 15)

    @property
    def quick(self) -> bool:
        return self.ctx.quick

    @quick.setter
    def quick(self, value: bool) -> None:
        self.ctx.quick = bool(value)

    def timeout_for(self, d: StepDef) -> int:
        base = float(self.cfg.timeout(d.timeout_key))
        if d.id in ("capa", "floss") and self.slow_code_analysis and not self.quick:
            scaled = base + 2 * self._code_cfg("seconds_per_mb", 600) * self.code_mb
            base = max(base, min(self._code_cfg("max_timeout", 14400), scaled))
        return int(base * self.timeout_factor)

    def run(self, progress: Callable[[int, int, str], None] | None = None, only_failed: bool = False,
            timeout_factor: float | None = None) -> StaticAnalysis:
        if timeout_factor:
            self.timeout_factor = float(timeout_factor)
        todo = [d for d in self.defs if not only_failed or self.steps[d.id].status == FAILED]
        workers = max(1, int(self.cfg.get("checks", "parallel_workers", default=4)))
        report = progress or (lambda *_a: None)
        total = len(todo) + 1
        finished = 0
        self.running = True
        self.run_started = time.monotonic()
        size = self.intake.size
        if only_failed:
            self._log(f"Retry of {len(todo)} failed step(s), timeouts x{self.timeout_factor:g}")
        else:
            self._log(f"Static scan of {self.intake.original_path.name} ({size:,} bytes, type .{self.kind}): "
                      f"{len(todo)} steps, {workers} at a time")
        if self.kind in PE_KINDS:
            if not self.slow_code_analysis:
                self._log(f"Program code: {self.code_mb:.2f} MB (.NET: capa and FLOSS do not disassemble it, fast)")
            elif self.quick:
                self._log(f"Program code: {self.code_mb:.2f} MB. QUICK SCAN: capa skipped, FLOSS static strings only")
            else:
                est = self.estimate_seconds()
                when = "under a minute" if est < 60 else f"about {est / 60:.0f} min"
                self._log(f"Program code: {self.code_mb:.2f} MB. capa and FLOSS disassemble all of it: "
                          f"estimated {when} (rough)")
        pool = cf.ThreadPoolExecutor(max_workers=workers, thread_name_prefix="static")

        def runner(d: StepDef, st: StepResult):
            st.started_at = time.monotonic()
            st.status = "running"
            self._log(f"{d.name}: started (timeout {st.timeout} s)")
            return d.fn(self.ctx, st.timeout)

        try:
            pending: dict[cf.Future, StepDef] = {}
            for d in todo:
                st = self.steps[d.id] = StepResult(d.id, d.name, status="waiting", timeout=self.timeout_for(d))
                if self.quick and d.id == "capa":
                    st.status, st.timeout = SKIPPED, 0
                    st.error = "Skipped: quick scan (capa has no fast mode)."
                    finished += 1
                    self._log(f"{d.name}: skipped (quick scan)")
                    continue
                pending[pool.submit(runner, d, st)] = d
            while pending:
                done, _ = cf.wait(list(pending), timeout=1.0, return_when=cf.FIRST_COMPLETED)
                now = time.monotonic()
                for fut in list(pending):
                    d = pending[fut]
                    st = self.steps[d.id]
                    if fut in done:
                        try:
                            st.data = fut.result()
                            st.status = OK
                        except tools_run.ToolError as exc:
                            st.status, st.timed_out, st.error = FAILED, exc.timed_out, str(exc)
                        except Exception as exc:  # noqa: BLE001
                            log.exception("static step %s failed", d.id)
                            st.status, st.error = FAILED, f"{type(exc).__name__}: {exc}"
                    elif st.started_at is not None and now - st.started_at > st.timeout + 60:
                        # External tools enforce their own timeout; this backstop
                        # catches steps that run inside Python and hang.
                        st.status, st.timed_out = FAILED, True
                        st.error = f"{d.name} did not finish within {st.timeout} s."
                        fut.cancel()
                    else:
                        continue
                    st.seconds = round(now - (st.started_at or now), 1)
                    del pending[fut]
                    finished += 1
                    if st.status == OK:
                        self._log(f"{d.name}: done in {st.seconds:.1f} s")
                    else:
                        why = "TIMED OUT" if st.timed_out else "FAILED"
                        self._log(f"{d.name}: {why} after {st.seconds:.1f} s - {st.error.strip()}")
                    report(finished, total, f"{d.name}: {'done' if st.status == OK else 'FAILED'} "
                                            f"({st.seconds:.0f} s)")
        finally:
            pool.shutdown(wait=False, cancel_futures=True)
        report(finished, total, "Evaluating rules...")
        try:
            self.analysis = analyze(self.kind, self.steps, self.scoring, self.static_rules, self.evasion_cfg)
        finally:
            self.run_seconds = round(time.monotonic() - self.run_started, 1)
            self.running = False
        failed = self.failed
        skipped = [x for x in self.steps.values() if x.status == SKIPPED]
        self._log(f"Finished in {self.run_seconds:.1f} s: {len(self.steps) - len(failed) - len(skipped)} step(s) ok, "
                  f"{len(failed)} failed, {len(skipped)} skipped. Verdict: {self.analysis.score.verdict} ({self.analysis.score.score}/100)")
        self.save()
        return self.analysis

    @property
    def failed(self) -> list[StepResult]:
        return [s for s in self.steps.values() if s.status == FAILED]

    def save(self) -> Path:
        a = self.analysis
        doc = {
            "generated": dt.datetime.now().isoformat(timespec="seconds"),
            "sample": {"original_path": self.intake.shown_path, "working_path": str(self.intake.working_path),
                       "type": self.kind},
            "steps": {k: {"name": s.name, "status": s.status, "error": s.error, "timed_out": s.timed_out,
                          "seconds": s.seconds, "timeout": s.timeout,
                          "data": summarize(s.id, s.data)}
                      for k, s in self.steps.items()},
        }
        if a is not None:
            doc["score"] = a.score.to_dict()
            doc["evasion"] = a.evasion.to_dict()
            doc["iocs"] = {"urls": a.iocs.urls, "domains": a.iocs.domains,
                           "ips": [dataclasses.asdict(i) for i in a.iocs.ips]}
            doc["decoded"] = [d.to_dict() for d in a.decoded]
        (self.out_dir / "scan_log.txt").write_text(self.log_text() + "\n", encoding="utf-8")
        doc["scan_seconds"] = self.run_seconds
        doc["log"] = list(self.log_lines)
        path = self.out_dir / "static_scan.json"
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(doc, indent=2, default=_jsonable, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, path)
        return path
