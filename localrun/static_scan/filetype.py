"""Detect the real file type from content (never from the extension), and
compare it with the extension.

Pure Python, reads the file only; nothing is executed or opened by another
program. Works on any OS so it can be unit tested.
"""

from __future__ import annotations

import io
import re
import struct
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO

# Office kinds by the program that opens them.
OFFICE_APPS = {"Word": ("docx", "docm", "doc", "rtf"),
               "Excel": ("xlsx", "xlsm", "xlsb", "xls"),
               "PowerPoint": ("pptx", "pptm", "ppt")}
OFFICE_KINDS = tuple(k for kinds in OFFICE_APPS.values() for k in kinds)
DOCUMENT_KINDS = OFFICE_KINDS + ("pdf",)
SCRIPT_EXTENSIONS = ("bat", "cmd", "ps1", "vbs", "js", "hta", "wsf", "vbe", "jse", "sh")
# Scanned but never run: Windows has no program of its own for them.
SCAN_ONLY_KINDS = ("sh",)
# Opened to pick one file inside; never analyzed as a whole.
CONTAINER_KINDS = ("zip", "7z", "iso")
# Kinds that content identifies reliably and that LocalRun supports.
BINARY_KINDS = ("exe", "dll", "msi", "msix", "lnk") + DOCUMENT_KINDS
SUPPORTED_EXTENSIONS = BINARY_KINDS + SCRIPT_EXTENSIONS + CONTAINER_KINDS

OLE_MAGIC = bytes.fromhex("D0CF11E0A1B11AE1")
LNK_CLSID = uuid.UUID("00021401-0000-0000-C000-000000000046")

OLE_CLSIDS = {
    uuid.UUID("000C1084-0000-0000-C000-000000000046"): ("msi", "Windows Installer package (MSI)"),
    uuid.UUID("000C1086-0000-0000-C000-000000000046"): ("msp", "Windows Installer patch (MSP)"),
    uuid.UUID("000C1082-0000-0000-C000-000000000046"): ("mst", "Windows Installer transform (MST)"),
    uuid.UUID("00020906-0000-0000-C000-000000000046"): ("doc", "Legacy Word document (.doc)"),
    uuid.UUID("00020900-0000-0000-C000-000000000046"): ("doc", "Legacy Word 6 document (.doc)"),
    uuid.UUID("00020820-0000-0000-C000-000000000046"): ("xls", "Legacy Excel workbook (.xls)"),
    uuid.UUID("00020810-0000-0000-C000-000000000046"): ("xls", "Legacy Excel 5 workbook (.xls)"),
    uuid.UUID("64818D10-4F9B-11CF-86EA-00AA00B929E8"): ("ppt", "Legacy PowerPoint file (.ppt)"),
}

OOXML_MAIN_TYPES = {
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml": ("docx", "Word document"),
    "application/vnd.ms-word.document.macroenabled.main+xml": ("docm", "Word macro-enabled document"),
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml": ("xlsx", "Excel workbook"),
    "application/vnd.ms-excel.sheet.macroenabled.main+xml": ("xlsm", "Excel macro-enabled workbook"),
    "application/vnd.openxmlformats-officedocument.wordprocessingml.template.main+xml":
        ("office_other", "Word template (.dotx)"),
    "application/vnd.ms-word.template.macroenabledtemplate.main+xml":
        ("office_other", "Word macro-enabled template (.dotm)"),
    "application/vnd.ms-excel.sheet.binary.macroenabled.main": ("xlsb", "Excel binary workbook"),
    "application/vnd.openxmlformats-officedocument.spreadsheetml.template.main+xml":
        ("office_other", "Excel template (.xltx)"),
    "application/vnd.ms-excel.template.macroenabled.main+xml":
        ("office_other", "Excel macro-enabled template (.xltm)"),
    "application/vnd.openxmlformats-officedocument.presentationml.presentation.main+xml":
        ("pptx", "PowerPoint presentation"),
    "application/vnd.ms-powerpoint.presentation.macroenabled.main+xml":
        ("pptm", "PowerPoint macro-enabled presentation"),
}

PE_MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "ARM64", 0x1C4: "ARM"}


@dataclass
class TypeInfo:
    kind: str
    description: str
    confirmed: bool = True
    arch: str | None = None
    details: list[str] = field(default_factory=list)


@dataclass
class TypeCheck:
    extension: str
    type_info: TypeInfo
    effective_type: str | None
    warnings: list[str] = field(default_factory=list)
    needs_script_choice: bool = False
    rejected_reason: str | None = None
    is_container: bool = False       # zip / 7z / iso: the user picks one file inside

    @property
    def accepted(self) -> bool:
        return self.rejected_reason is None


# --------------------------------------------------------------------------
# Detection
# --------------------------------------------------------------------------


def _read_at(f: BinaryIO, offset: int, size: int) -> bytes:
    f.seek(offset)
    return f.read(size)


def _detect_pe(f: BinaryIO, head: bytes) -> TypeInfo:
    if len(head) < 0x40:
        return TypeInfo("unknown", "MZ header but file too small to be a PE", confirmed=False)
    e_lfanew = struct.unpack_from("<I", head, 0x3C)[0]
    nt = _read_at(f, e_lfanew, 26) if e_lfanew < 64 * 1024 * 1024 else b""
    if len(nt) < 26 or nt[:4] != b"PE\0\0":
        return TypeInfo("unknown", "MZ header but no valid PE header (DOS program or damaged file)",
                        confirmed=False)
    machine, = struct.unpack_from("<H", nt, 4)
    characteristics, = struct.unpack_from("<H", nt, 22)
    magic_raw = _read_at(f, e_lfanew + 24, 2)
    magic = struct.unpack("<H", magic_raw)[0] if len(magic_raw) == 2 else 0
    arch = PE_MACHINES.get(machine, f"machine 0x{machine:04X}")
    fmt = {0x10B: "PE32", 0x20B: "PE32+"}.get(magic, "PE")
    is_dll = bool(characteristics & 0x2000)
    kind = "dll" if is_dll else "exe"
    desc = f"Windows {'DLL' if is_dll else 'executable'} ({fmt}, {arch})"
    return TypeInfo(kind, desc, arch=arch, details=[f"Machine: {arch}", f"Format: {fmt}"])


def _detect_ole(f: BinaryIO) -> TypeInfo:
    header = _read_at(f, 0, 512)
    details = []
    try:
        sector_shift, = struct.unpack_from("<H", header, 0x1E)
        first_dir, = struct.unpack_from("<I", header, 0x30)
        sector_size = 1 << sector_shift
        if sector_size in (512, 4096) and first_dir < 0xFFFFFFFA:
            root = _read_at(f, (first_dir + 1) * sector_size, 128)
            if len(root) == 128:
                clsid = uuid.UUID(bytes_le=root[0x50:0x60])
                details.append(f"Root CLSID: {{{str(clsid).upper()}}}")
                if clsid in OLE_CLSIDS:
                    kind, desc = OLE_CLSIDS[clsid]
                    return TypeInfo(kind, desc, details=details)
    except struct.error:
        pass
    # Fall back to stream names.
    try:
        import olefile  # type: ignore

        f.seek(0)
        ole = olefile.OleFileIO(f)
        try:
            names = {"/".join(e) for e in ole.listdir(streams=True, storages=True)}
        finally:
            ole.close()
        lower = {n.lower() for n in names}
        if "encryptedpackage" in lower:
            return TypeInfo("encrypted_office", "Password-protected (encrypted) Office file", details=details)
        if "worddocument" in lower:
            return TypeInfo("doc", "Legacy Word document (.doc)", details=details)
        if "workbook" in lower or "book" in lower:
            return TypeInfo("xls", "Legacy Excel workbook (.xls)", details=details)
        if "powerpoint document" in lower:
            return TypeInfo("ppt", "Legacy PowerPoint file (.ppt)", details=details)
        if any(n and ord(n[0]) == 0x4840 for n in names):
            return TypeInfo("msi", "Windows Installer package (MSI, by stream names)", details=details)
    except Exception:  # noqa: BLE001 - damaged OLE files are common in malware
        details.append("OLE directory could not be fully read")
    return TypeInfo("ole_unknown", "OLE compound file of unknown type", confirmed=False, details=details)


_CT_RE = re.compile(rb'ContentType\s*=\s*"([^"]{1,200})"', re.IGNORECASE)


def _detect_zip(f: BinaryIO) -> TypeInfo:
    try:
        f.seek(0)
        with zipfile.ZipFile(f) as z:
            names = z.namelist()
            lower = {n.lower(): n for n in names}
            if "appxmanifest.xml" in lower:
                return TypeInfo("msix", "MSIX/AppX package")
            if "appxmetadata/appxbundlemanifest.xml" in lower:
                return TypeInfo("msix", "MSIX/AppX bundle", details=["Bundle package"])
            if "[content_types].xml" in lower:
                with z.open(lower["[content_types].xml"]) as ct:
                    data = ct.read(1024 * 1024)
                types = {m.decode("ascii", "replace").lower() for m in _CT_RE.findall(data)}
                has_vba = any(n.endswith("vbaproject.bin") for n in lower)
                for ctype, (kind, desc) in OOXML_MAIN_TYPES.items():
                    if ctype in types:
                        details = []
                        if has_vba and kind in ("docx", "xlsx", "pptx"):
                            details.append("Contains vbaProject.bin although the content type has no macros")
                        return TypeInfo(kind, desc, details=details)
                return TypeInfo("office_other", "Office Open XML file of unknown type", confirmed=False)
            return TypeInfo("zip", f"ZIP archive ({len(names)} entries)")
    except (zipfile.BadZipFile, OSError, RuntimeError, ValueError, NotImplementedError) as exc:
        return TypeInfo("zip", "ZIP signature, but the archive could not be read", confirmed=False,
                        details=[str(exc)])


def _looks_like_text(sample: bytes) -> bool:
    if sample.startswith(b"#@~^"):         # encoded VBScript / JScript: Windows ends it with a zero byte
        return True
    if sample.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
        return True
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        pass
    printable = sum(1 for b in sample if b in (9, 10, 13) or 32 <= b <= 126 or b >= 0xA0)
    return printable / max(1, len(sample)) >= 0.95


SHELL_LINE = "The first line names a Unix shell (#!...sh)"


def detect_stream(f: BinaryIO) -> TypeInfo:
    head = _read_at(f, 0, 4096)
    if not head:
        return TypeInfo("empty", "Empty file", confirmed=False)
    if head[:2] == b"MZ":
        return _detect_pe(f, head)
    if head[:8] == OLE_MAGIC:
        return _detect_ole(f)
    if head[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return _detect_zip(f)
    if head[:6] == b"7z\xbc\xaf\x27\x1c":
        return TypeInfo("7z", "7-Zip archive")
    if _read_at(f, 0x8001, 5) in (b"CD001", b"BEA01"):      # ISO 9660 / UDF volume descriptor
        return TypeInfo("iso", "Disk image (ISO)")
    if head.lstrip()[:4].lower() == b"{\\rt":               # Word needs no more than this
        return TypeInfo("rtf", "Rich Text Format document (RTF)")
    if b"%PDF-" in head[:1024]:
        return TypeInfo("pdf", "PDF document")
    if len(head) >= 20 and head[:4] == b"\x4c\x00\x00\x00" and head[4:20] == LNK_CLSID.bytes_le:
        return TypeInfo("lnk", "Windows shortcut (.lnk)")
    f.seek(0)
    if _looks_like_text(f.read(65536)):
        first = head.split(b"\n", 1)[0]
        details = [SHELL_LINE] if re.match(rb"(\xef\xbb\xbf)?#!.*\b(ba|da|z|k|a)?sh\b", first) else []
        return TypeInfo("text_script", "Text script (type not confirmed by content)", confirmed=False,
                        details=details)
    return TypeInfo("unknown", "Unknown binary data", confirmed=False)


def detect_type(path: str | Path) -> TypeInfo:
    with open(path, "rb") as f:
        return detect_stream(f)


def detect_bytes(data: bytes) -> TypeInfo:
    return detect_stream(io.BytesIO(data))


# --------------------------------------------------------------------------
# Compare with the extension
# --------------------------------------------------------------------------


def file_extension(name: str) -> str:
    base = name.replace("\\", "/").split("/")[-1]
    return base.rpartition(".")[2].lower() if "." in base else ""


_UNSUPPORTED_HINTS = {
    "encrypted_office": "Password-protected Office files are not supported.",
    "office_other": "This Office format is not supported (only " + ", ".join(OFFICE_KINDS) + ").",
    "msp": "MSI patches are not supported.",
    "mst": "MSI transforms are not supported.",
    "ole_unknown": "Unknown OLE file type.",
    "zip": "The archive is damaged or uses a format LocalRun cannot read.",
    "unknown": "The file type could not be identified.",
    "empty": "The file is empty.",
}


def check_extension(filename: str, info: TypeInfo) -> TypeCheck:
    ext = file_extension(filename)
    shown_ext = f".{ext}" if ext else "(no extension)"
    warnings = list(info.details) if any("vbaProject" in d for d in info.details) else []

    if info.kind in BINARY_KINDS:
        if ext != info.kind:
            warnings.insert(0, f"Extension {shown_ext} does not match the content: {info.description}. "
                               f"LocalRun will treat it as .{info.kind}.")
        return TypeCheck(ext, info, info.kind, warnings)

    if info.kind in CONTAINER_KINDS and info.confirmed:
        return TypeCheck(ext, info, None, warnings, is_container=True)

    if info.kind == "text_script":
        if ext in SCRIPT_EXTENSIONS:
            warnings.append(f"Text script: content cannot confirm it is .{ext} "
                            "(bat/cmd and js/vbs look alike). Using the extension.")
            return TypeCheck(ext, info, ext, warnings)
        if SHELL_LINE in info.details:
            warnings.append(f"{SHELL_LINE}, so LocalRun treats this {shown_ext} file as .sh (scan only).")
            return TypeCheck(ext, info, "sh", warnings)
        warnings.append(f"Text script with extension {shown_ext}, which is not a script type. "
                        "Choose the script type to use.")
        return TypeCheck(ext, info, None, warnings, needs_script_choice=True)

    reason = _UNSUPPORTED_HINTS.get(info.kind, "Unsupported file type.")
    if ext in SUPPORTED_EXTENSIONS:
        warnings.insert(0, f"Extension {shown_ext} does not match the content: {info.description}.")
    return TypeCheck(ext, info, None, warnings, rejected_reason=f"{info.description}. {reason}")
